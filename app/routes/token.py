from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import JSONResponse
from google.cloud.firestore_v1.base_query import FieldFilter
from orso.logging import get_logger
from pydantic import BaseModel

from app import client_credentials
from app.auth.refresh_tokens import rotate_refresh_token
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _check_client_secret_hash
from app.core import _get_client_record
from app.core import _get_firestore_client
from app.core import create_access_token
from app.core import create_user_access_token
from app.validation import validate_client_id

logger = get_logger()

router = APIRouter(tags=["authentication"])


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str | None = None


def _fetch_policies_from_store(db, identity: str, scopes: list[str]) -> list[dict]:
    """Fetch policies from policy store based on identity using collection groups.

    Queries the access collection group across all workspaces for policies
    matching the given identity.

    Args:
        db: Firestore client
        identity: User identity/client_id
        scopes: List of workspace scopes to restrict results to (optional filter)

    Returns:
        List of policy dictionaries with structure: {workspace, role, pattern, policy_id}
    """
    policies = []

    try:
        # Query the access collection group across all workspaces for this identity
        access_query = db.collection_group("access").where(
            filter=FieldFilter("principal", "==", identity)
        )

        for doc in access_query.stream():
            policy_data = doc.to_dict() or {}

            # Extract workspace from document path (format: workspaces/{workspace}/$policies/access/{doc_id})
            path_parts = doc.reference.path.split("/")
            workspace = path_parts[0] if len(path_parts) > 0 else None

            # If scopes are provided, only include policies from those workspaces
            if scopes and workspace not in scopes:
                continue

            policies.append(
                {
                    "workspace": workspace,
                    "role": policy_data.get("role"),
                    "pattern": policy_data.get("pattern"),
                    "policy_id": doc.id,
                }
            )
    except Exception as exc:
        logger.error(f"Failed to fetch policies from store: {type(exc).__name__} {exc}")

    return policies


@router.post("/token", response_model=TokenResponse)
async def token_endpoint(
    request: Request,
    grant_type: str = Form("client_credentials"),
    client_id: str = Form(None),
    client_secret: str = Form(None),
    refresh_token: str = Form(None),
    set_cookie: bool = Query(False),
):
    """OAuth2 token endpoint supporting client_credentials and refresh_token grants.

    For client_credentials: requires client_id and client_secret (PAT or legacy)
    For refresh_token: requires refresh_token parameter
    """
    # Handle refresh_token grant
    if grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(status_code=400, detail="refresh_token required")

        try:
            new_refresh_token, user_data = await rotate_refresh_token(refresh_token)
        except ValueError as e:
            logger.warning(f"Refresh token validation failed: {e}")
            raise HTTPException(
                status_code=401,
                detail="invalid_grant",
                headers={"WWW-Authenticate": 'Bearer error="invalid_grant"'},
            )

        username = user_data.get("username")
        if not username:
            raise HTTPException(status_code=500, detail="username not found in token")

        # TODO: Fetch user policies from policy store
        # For now, return empty policies list
        policies = []

        # Mint new access token with 5-minute lifetime
        access_token = create_user_access_token(username, policies=policies, lifetime_seconds=300)

        return {
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "expires_in": 300,
        }

    # Handle client_credentials grant
    elif grant_type == "client_credentials":
        if not client_id or not client_secret:
            raise HTTPException(status_code=400, detail="client_id and client_secret required")

        # Validate client_id format
        validate_client_id(client_id)

        # Try PAT verification first (new flow)
        credential_data = await client_credentials.verify_credential(
            client_id, "interactive", client_secret
        )

        if not credential_data:
            # Fall back to legacy client record verification
            rec = _get_client_record(client_id)
            if not rec:
                logger.warning(f"Authentication failed: client not found - {client_id}")
                raise HTTPException(
                    status_code=401,
                    detail="authentication failed",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_client"'},
                )

            status = rec.get("status", "active")
            if status != "active":
                logger.warning(f"Authentication failed: client not active - {client_id}, {status}")
                raise HTTPException(
                    status_code=403,
                    detail=f"account status '{status}' does not permit authentication",
                )

            secret_hash = rec.get("secret_hash")
            salt = rec.get("salt")
            if not secret_hash or not _check_client_secret_hash(
                secret_hash, client_secret, salt=salt
            ):
                logger.warning("Authentication failed: invalid secret")
                raise HTTPException(
                    status_code=401,
                    detail="authentication failed",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_client"'},
                )

            # Legacy flow: use create_access_token
            base_url = "https://authenticate.opteryx.app"
            token, kid = create_access_token(client_id, base_url)

            # Update last authenticated timestamp
            try:
                from google.cloud import firestore as _firestore

                ts = _firestore.SERVER_TIMESTAMP
                db = _get_firestore_client()
                try:
                    db.collection("auth_clients").document(client_id).update(
                        {"last_authenticated_at": ts}
                    )
                except Exception as exc:
                    logger.debug(
                        "Failed to update last_authenticated_at for client %s: %s", client_id, exc
                    )
            except Exception as exc:
                logger.debug("Failed to set last_authenticated_at: %s", exc)

            if set_cookie:
                response = JSONResponse({"okay": True})
                response.set_cookie(
                    domain="opteryx.app",
                    key="opteryx_token",
                    value=token,
                    httponly=True,
                    secure=True,
                    samesite="lax",
                    expires=ACCESS_TOKEN_EXPIRATION_SECONDS,
                    path="/",
                )
                return response

            return {
                "access_token": token,
                "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
                "kid": kid,
            }

        # PAT flow: credential verified
        scopes = credential_data.get("scopes", [])

        # Fetch policies from policy store based on scopes
        db = _get_firestore_client(database="catalogs")
        if db is not None:
            policies = _fetch_policies_from_store(db, client_id, scopes)
        else:
            logger.warning("Firestore unavailable; access token will be created without policies")
            policies = []

        access_token = create_user_access_token(client_id, policies=policies, lifetime_seconds=300)

        return {
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": 300,
        }

    else:
        raise HTTPException(status_code=400, detail="unsupported grant_type")


@router.post("/token/new-user")
def token_new_user(
    client_id: str = Form(...),
):
    """Generate a token for a newly registered user (no secret validation).

    This endpoint is called by register.opteryx after creating a new user account.
    Unlike /token, it does NOT validate the client_secret, since new users won't have
    a pre-established secret that can be hashed and verified.

    The client_id must be validated by the caller (register.opteryx) before calling this endpoint.
    """
    # Minimal validation of client_id format
    validate_client_id(client_id)

    # Verify the client exists (was just created by register.opteryx)
    rec = _get_client_record(client_id)
    if not rec:
        logger.warning(f"Token generation failed: client not found - {client_id}")
        raise HTTPException(status_code=404, detail="client not found")

    status = rec.get("status", "active")
    if status != "active":
        logger.warning(f"Token generation failed: client not active - {client_id}, {status}")
        raise HTTPException(
            status_code=403, detail=f"account status '{status}' does not permit token generation"
        )

    # Always use authenticate.opteryx.app as the issuer, not request.base_url
    base_url = "https://authenticate.opteryx.app"

    token, kid = create_access_token(client_id, base_url)

    # Update last authenticated timestamp
    try:
        from google.cloud import firestore as _firestore

        ts = _firestore.SERVER_TIMESTAMP
        db = _get_firestore_client()
        try:
            db.collection("auth_clients").document(client_id).update({"last_authenticated_at": ts})
        except Exception as exc:
            logger.debug("Failed to update last_authenticated_at for client %s: %s", client_id, exc)
    except Exception as exc:
        logger.debug("Failed to set last_authenticated_at: %s", exc)

    return {"access_token": token, "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS, "kid": kid}
