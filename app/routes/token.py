from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import JSONResponse
from app.logging_utils import get_logger
from pydantic import BaseModel

from app import client_credentials
from app.firestore_paths import client_ref
from app.auth.refresh_tokens import rotate_refresh_token
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _check_client_secret_hash
from app.core import _get_client_record
from app.core import _get_firestore_client
from app.core import create_access_token
from app.core import create_user_access_token
from app.docs import docs_metadata
from app.policies import fetch_policies_for_principal
from app.validation import validate_client_id

logger = get_logger()

router = APIRouter(tags=["authentication"])


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str | None = None


_fetch_policies_from_store = fetch_policies_for_principal


@router.post(
    "/token",
    response_model=TokenResponse,
    **docs_metadata(
        summary="Issue an access token",
        description="Creates access tokens for client credentials or refresh-token exchanges used by customer integrations.",
    ),
)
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
            logger.warning(
                f"Token endpoint: refresh token validation failed - error={str(e)}, request_path={request.url.path}"
            )
            raise HTTPException(
                status_code=401,
                detail="invalid_grant",
                headers={"WWW-Authenticate": 'Bearer error="invalid_grant"'},
            )

        username = user_data.get("username")
        if not username:
            raise HTTPException(status_code=500, detail="username not found in token")

        # The username in the refresh token is actually the client_id (set during Google OAuth)
        client_id = username

        # Fetch policies for the principal
        from app.core import _get_firestore_catalogs_client
        from app.policies import fetch_policies_for_principal

        try:
            catalogs_db = _get_firestore_catalogs_client()
            # This is a browser-session refresh (see comment above), i.e. a human
            # user - wildcard-principal grants must reach their token.
            policies = fetch_policies_for_principal(
                db=catalogs_db, principal=client_id, include_wildcard=True
            )
        except Exception:
            policies = []

        # Mint new access token using create_access_token for consistent format
        access_token, _ = create_access_token(
            client_id=client_id,
            base_url="https://authenticate.opteryx.app",
            subject=client_id,
            policies=policies,
        )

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
        credential_data = await client_credentials.verify_any_credential(client_id, client_secret)

        if not credential_data:
            # Fall back to legacy client record verification
            rec = _get_client_record(client_id)
            if not rec:
                logger.warning(f"Token endpoint: client not found - client_id={client_id}")
                raise HTTPException(
                    status_code=401,
                    detail="authentication failed",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_client"'},
                )

            status = rec.get("status", "active")
            if status != "active":
                logger.warning(
                    f"Token endpoint: client not active - client_id={client_id}, status={status}"
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"account status '{status}' does not permit authentication",
                )

            secret_hash = rec.get("secret_hash")
            salt = rec.get("salt")
            if not secret_hash or not _check_client_secret_hash(
                secret_hash, client_secret, salt=salt
            ):
                logger.warning(f"Token endpoint: invalid client secret - client_id={client_id}")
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
                    client_ref(db, client_id).update(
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

        # Fetch policies from policy store for this principal
        from app.core import _get_firestore_catalogs_client

        db = _get_firestore_catalogs_client()
        if db is not None:
            policies = _fetch_policies_from_store(db=db, principal=client_id)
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

    # /token/new-user endpoint removed - SECURITY RISK
    # This endpoint issued tokens without validating client_secret, which is a major
    # security flaw. New user registration should:
    # 1. Go through register.opteryx service
    # 2. Users then authenticate via OAuth (Google/Microsoft/GitHub) or client_credentials
    # 3. No endpoint should issue tokens without proper authentication

    return {"access_token": token, "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS, "kid": kid}
