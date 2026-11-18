from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import JSONResponse
from opteryx_shared_services.logging import get_logger
from pydantic import BaseModel

from app import client_credentials
from app import federated_credentials
from app.audit import METHOD_CLIENT_CREDENTIALS
from app.audit import METHOD_REFRESH
from app.audit import METHOD_TOKEN_EXCHANGE
from app.audit import emit_sign_in
from app.audit import emit_sign_in_failure
from app.firestore_paths import client_ref
from app.auth.refresh_tokens import rotate_refresh_token
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _check_client_secret_hash
from app.core import _get_client_record
from app.core import _get_accounts_firestore_client
from app.core import create_access_token
from app.core import create_user_access_token
from app.docs import docs_metadata
from app.federated_credentials import FederatedCredentialError
from app.policies import fetch_policies_for_principal
from app.validation import validate_client_id

logger = get_logger()

router = APIRouter(tags=["authentication"])

# RFC 8693. Used verbatim rather than a friendlier alias because that is what a
# generic OAuth client already knows how to ask for, and the exchange it names -
# "here is a token another IdP minted for me, give me one of yours" - is exactly
# what the federated grant does.
GRANT_TYPE_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
SUBJECT_TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
SUBJECT_TOKEN_TYPE_ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_token: str | None = None


_fetch_policies_from_store = fetch_policies_for_principal

MACHINE_TOKEN_LIFETIME_SECONDS = 300


def _mint_machine_token(client_id: str) -> dict:
    """Mint the access token a verified machine client receives.

    Shared by every machine grant - stored-secret and federated alike - so a
    workload that proved itself with a CI OIDC token gets exactly the token it
    would have got from a PAT: same subject, same policies claim, same
    lifetime. Nothing downstream should be able to tell the two apart, and the
    only way to keep that true is for there to be one implementation.
    """
    # Fetch policies from policy store for this principal
    from app.core import _get_firestore_catalogs_client

    db = _get_firestore_catalogs_client()
    if db is not None:
        policies = _fetch_policies_from_store(db=db, principal=client_id)
    else:
        logger.warning("Firestore unavailable; access token will be created without policies")
        policies = []

    access_token = create_user_access_token(
        client_id, policies=policies, lifetime_seconds=MACHINE_TOKEN_LIFETIME_SECONDS
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": MACHINE_TOKEN_LIFETIME_SECONDS,
    }



def _resolve_client_id_case(client_id: str) -> str:
    """The stored id `client_id` signs in as, so `Bastian` reaches `bastian`.

    Usernames are stored lowercase, but the sign-in form sends what was typed.
    The exact id is tried first because accounts created before names were
    lowercased (some service accounts) are stored mixed-case and addressed
    exactly. Only when that misses is the lowercase form used.
    """
    if client_id == client_id.lower() or _get_client_record(client_id):
        return client_id
    lowered = client_id.lower()
    return lowered if _get_client_record(lowered) else client_id

@router.post(
    "/token",
    response_model=TokenResponse,
    **docs_metadata(
        summary="Issue an access token",
        description="Creates access tokens for client credentials or refresh-token exchanges used by customer integrations.",
    ),
)
def token_endpoint(
    request: Request,
    grant_type: str = Form("client_credentials"),
    client_id: str = Form(None),
    client_secret: str = Form(None),
    refresh_token: str = Form(None),
    subject_token: str = Form(None),
    subject_token_type: str = Form(SUBJECT_TOKEN_TYPE_JWT),
    set_cookie: bool = Query(False),
):
    """OAuth2 token endpoint supporting client_credentials, refresh_token and token-exchange grants.

    For client_credentials: requires client_id and client_secret (PAT or legacy)
    For refresh_token: requires refresh_token parameter
    For token-exchange: requires subject_token, a workload OIDC token from a
        registered federated credential (see app/federated_credentials.py)
    """
    # Handle refresh_token grant
    if grant_type == "refresh_token":
        if not refresh_token:
            raise HTTPException(status_code=400, detail="refresh_token required")

        try:
            new_refresh_token, user_data = rotate_refresh_token(refresh_token)
        except ValueError as e:
            logger.warning(
                f"Token endpoint: refresh token validation failed - error={str(e)}, request_path={request.url.path}"
            )
            # No subject: the refresh token did not validate, so the username
            # inside it is not an established principal.
            emit_sign_in_failure(METHOD_REFRESH, reason="invalid_refresh_token")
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

        # A refresh is an authentication, but it is NOT a sign-in — see
        # app/audit.py. Recorded with new_session=False so the sign-in count
        # stays a count of people arriving rather than of tabs staying open.
        emit_sign_in(client_id, METHOD_REFRESH, new_session=False)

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
        client_id = _resolve_client_id_case(client_id)

        # Try PAT verification first (new flow)
        credential_data = client_credentials.verify_any_credential(client_id, client_secret)

        if not credential_data:
            # Fall back to legacy client record verification
            rec = _get_client_record(client_id)
            if not rec:
                logger.warning(f"Token endpoint: client not found - client_id={client_id}")
                emit_sign_in_failure(METHOD_CLIENT_CREDENTIALS, reason="unknown_client")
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
                emit_sign_in_failure(
                    METHOD_CLIENT_CREDENTIALS, reason="inactive_client", client_id=client_id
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
                emit_sign_in_failure(
                    METHOD_CLIENT_CREDENTIALS, reason="bad_secret", client_id=client_id
                )
                raise HTTPException(
                    status_code=401,
                    detail="authentication failed",
                    headers={"WWW-Authenticate": 'Bearer error="invalid_client"'},
                )

            # Legacy flow: use create_access_token
            base_url = "https://authenticate.opteryx.app"
            token, kid = create_access_token(client_id, base_url)

            emit_sign_in(client_id, METHOD_CLIENT_CREDENTIALS, detail={"credential": "legacy"})

            # Update last authenticated timestamp
            try:
                from google.cloud import firestore as _firestore

                ts = _firestore.SERVER_TIMESTAMP
                db = _get_accounts_firestore_client()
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
        emit_sign_in(client_id, METHOD_CLIENT_CREDENTIALS, detail={"credential": "pat"})
        return _mint_machine_token(client_id)

    # Handle federated workload identity (RFC 8693 token exchange). The client
    # presents an OIDC token its CI platform minted for it; we verify that
    # token, resolve it to a registered binding, and mint for the client that
    # binding names. No secret is stored anywhere in the exchange.
    elif grant_type == GRANT_TYPE_TOKEN_EXCHANGE:
        if not subject_token:
            raise HTTPException(status_code=400, detail="subject_token required")

        if subject_token_type not in (SUBJECT_TOKEN_TYPE_JWT, SUBJECT_TOKEN_TYPE_ID_TOKEN):
            raise HTTPException(status_code=400, detail="unsupported subject_token_type")

        # Every failure below answers with the same opaque 401 and puts the
        # reason in the log instead. Whether a given repository is registered
        # is not something an unauthenticated prober gets to learn by diffing
        # error messages.
        try:
            claims = federated_credentials.verify_subject_token(subject_token)
        except FederatedCredentialError as exc:
            logger.warning(
                f"Token endpoint: federated token rejected - reason={exc.reason}, error={exc}"
            )
            emit_sign_in_failure(METHOD_TOKEN_EXCHANGE, reason=f"subject_token:{exc.reason}")
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={"WWW-Authenticate": 'Bearer error="invalid_grant"'},
            )

        binding = federated_credentials.find_credential(claims)
        if binding is None:
            logger.warning(
                "Token endpoint: no federated credential registered - "
                f"iss={claims.get('iss')}, sub={claims.get('sub')}, "
                f"repository_id={claims.get('repository_id')}, "
                f"email={claims.get('email')}"
            )
            emit_sign_in_failure(METHOD_TOKEN_EXCHANGE, reason="no_binding")
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={"WWW-Authenticate": 'Bearer error="invalid_grant"'},
            )

        federated_client_id, cred_id, _ = binding
        logger.info(
            f"Token endpoint: federated exchange - client_id={federated_client_id}, "
            f"credential_id={cred_id}, iss={claims.get('iss')}, "
            f"subject={binding[2].get('subject')}, label={binding[2].get('label')}"
        )

        emit_sign_in(
            federated_client_id, METHOD_TOKEN_EXCHANGE, detail={"credential_id": cred_id}
        )
        return _mint_machine_token(federated_client_id)

    else:
        raise HTTPException(status_code=400, detail="unsupported grant_type")

    # /token/new-user endpoint removed - SECURITY RISK
    # This endpoint issued tokens without validating client_secret, which is a major
    # security flaw. New user registration should:
    # 1. Go through register.opteryx service
    # 2. Users then authenticate via OAuth (Google/Microsoft/GitHub) or client_credentials
    # 3. No endpoint should issue tokens without proper authentication

    return {"access_token": token, "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS, "kid": kid}
