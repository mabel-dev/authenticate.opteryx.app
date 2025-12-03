import os
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Any
from typing import Dict
from typing import Optional

from app.core import ACCESS_TOKEN_EXPIRATION_MINUTES
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _check_client_secret_hash
from app.core import _get_client_record
from app.core import _get_firestore_client
from app.keys import get_private_pem_for_date
from app.keys import public_jwk_for_date
from app.validation import validate_client_id
from app.validation import validate_kid
from fastapi import APIRouter
from fastapi import Form
from fastapi import Header
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import ORJSONResponse
from jose import jwt
from orso.logging import get_logger

logger = get_logger()

router = APIRouter()


def _not_implemented(detail: str) -> None:
    """Consistent 501 response for unimplemented OAuth2/OIDC flows."""
    raise HTTPException(status_code=501, detail=detail)


@router.get("/oauth/authorize")
def authorize(
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: Optional[str] = None,
    state: Optional[str] = None,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
    nonce: Optional[str] = None,
):
    _ = (
        response_type,
        client_id,
        redirect_uri,
        scope,
        state,
        code_challenge,
        code_challenge_method,
        nonce,
    )
    _not_implemented("authorization endpoint not yet implemented")


@router.post("/oauth/token")
def oauth_token(
    request: Request,
    grant_type: str = Form(...),
    _code: Optional[str] = Form(None),
    _redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    _code_verifier: Optional[str] = Form(None),
    _scope: Optional[str] = Form(None),
):
    # Support refresh_token grant; authorization_code still unimplemented
    if grant_type == "refresh_token":
        if not client_id or not client_secret:
            raise HTTPException(status_code=400, detail="client authentication required")

        # Validate client_id
        validate_client_id(client_id)

        rec = _get_client_record(client_id)
        if not rec:
            logger.warning(
                "OAuth token failed: client not found",
                extra={"client_id": client_id, "grant_type": grant_type},
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        status = rec.get("status", "active")
        if status != "active":
            logger.warning(
                "OAuth token failed: client not active",
                extra={"client_id": client_id, "status": status},
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        secret_hash = rec.get("secret_hash")
        salt = rec.get("salt")
        if not secret_hash or not _check_client_secret_hash(secret_hash, client_secret, salt=salt):
            logger.warning("OAuth token failed: invalid secret", extra={"client_id": client_id})
            raise HTTPException(status_code=401, detail="authentication failed")

        # Validate refresh token in Firestore
        db = _get_firestore_client()
        docs = list(
            db.collection("oauth_refresh_tokens")
            .where("refresh_token", "==", refresh_token)
            .limit(1)
            .stream()
        )
        if not docs:
            logger.warning(
                "OAuth token failed: refresh token not found", extra={"client_id": client_id}
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        doc = docs[0]
        data = doc.to_dict()
        if data.get("revoked"):
            logger.warning(
                "OAuth token failed: refresh token revoked", extra={"client_id": client_id}
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        expires = data.get("expires_at")
        now_ts = datetime.now(timezone.utc).timestamp()
        if expires and expires.timestamp() < now_ts:
            logger.warning(
                "OAuth token failed: refresh token expired", extra={"client_id": client_id}
            )
            raise HTTPException(status_code=401, detail="authentication failed")

        # Issue a new access token
        now = datetime.now(timezone.utc)
        exp = now + timedelta(minutes=ACCESS_TOKEN_EXPIRATION_MINUTES)
        use_date = now.date()
        kid = use_date.strftime("%Y%m%d")
        private_pem = get_private_pem_for_date(kid)
        if not private_pem:
            raise HTTPException(status_code=500, detail="signing key not available")

        # Build issuer URL, respecting X-Forwarded-Proto for services behind HTTPS terminators
        base_url = str(request.base_url).rstrip("/")
        if request.headers.get("X-Forwarded-Proto") == "https" and base_url.startswith("http://"):
            base_url = base_url.replace("http://", "https://", 1)

        payload = {
            "sub": data.get("sub", rec.get("client_id")),
            # Use request base URL as the issuer so the token reflects the
            # actual service URL being requested.
            "iss": base_url,
            "aud": os.environ.get("DATA_AUDIENCE", "opteryx-api"),
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "scope": data.get("scope", ""),
        }
        token = jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
            "refresh_token": refresh_token,
        }

    if grant_type == "authorization_code":
        _not_implemented("authorization_code grant not implemented yet")
    # All other grants: not implemented here; client_credentials handled at /token
    _not_implemented("oauth2 token endpoint not yet implemented for requested grant_type")


@router.post("/oauth/introspect")
def introspect(token: str = Form(...), _token_type_hint: Optional[str] = Form(None)):
    # Try to decode and verify as an access token JWT (RS256). If valid, return active plus claims
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not kid:
            return {"active": False}

        # Validate KID format
        try:
            validate_kid(kid)
        except HTTPException:
            logger.warning("Introspect failed: invalid KID format", extra={"kid": kid})
            return {"active": False}

        pub_pem = public_jwk_for_date(kid)
        if not pub_pem:
            return {"active": False}
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience=os.environ.get("DATA_AUDIENCE", "opteryx-api"),
        )
        now = int(datetime.now(timezone.utc).timestamp())
        if claims.get("exp", 0) < now:
            return {"active": False}
        # Return the claims for introspection, conforming to RFC7662
        response = {"active": True}
        response.update(
            {k: v for k, v in claims.items() if k in ("sub", "iss", "aud", "exp", "iat", "scope")}
        )
        return response
    except Exception:
        return {"active": False}


@router.post("/oauth/revoke")
def revoke(token: str = Form(...), _token_type_hint: Optional[str] = Form(None)):
    # If the token appears to be a refresh token, mark it revoked in Firestore
    db = _get_firestore_client()
    # Try to find a refresh token entry by the token string
    docs = list(
        db.collection("oauth_refresh_tokens").where("refresh_token", "==", token).limit(1).stream()
    )
    if docs:
        doc = docs[0]
        doc.reference.update({"revoked": True, "revoked_at": datetime.now(timezone.utc)})  # type: ignore
        return {"revoked": True}
    # If not a refresh token, try to parse as access token and fallback (we don't persist access tokens)
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not kid:
            return {"revoked": False}
        pub_pem = public_jwk_for_date(kid)
        if not pub_pem:
            return {"revoked": False}
        # Can't mark JWTs as revoked without a persisted store; return success per RFC7009
        return {"revoked": True}
    except Exception:
        return {"revoked": False}


@router.get("/oauth/userinfo")
def userinfo(authorization: Optional[str] = Header(None)):
    # Expect 'Bearer <token>' as Authorization header
    if not authorization or not authorization.lower().startswith("bearer "):
        logger.warning("Userinfo failed: missing bearer token")
        raise HTTPException(status_code=401, detail="authentication failed")
    token = authorization.split(" ", 1)[1]
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")

        # Validate KID format
        validate_kid(kid)

        pub_pem = public_jwk_for_date(kid)
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience=os.environ.get("DATA_AUDIENCE", "opteryx-api"),
        )
        # Return a minimal userinfo set
        return {
            "sub": claims.get("sub"),
            "scope": claims.get("scope", ""),
            "aud": claims.get("aud"),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.warning("Userinfo failed: token validation error", extra={"error": str(e)})
        raise HTTPException(status_code=401, detail="authentication failed")


def _well_known_metadata(base: str) -> Dict[str, Any]:
    """Return discovery metadata that points to the future OAuth2/OIDC endpoints."""
    return {
        "issuer": base.rstrip("/"),
        "authorization_endpoint": f"{base}oauth/authorize",
        "token_endpoint": f"{base}oauth/token",
        "userinfo_endpoint": f"{base}oauth/userinfo",
        "jwks_uri": f"{base}jwks",
        "revocation_endpoint": f"{base}oauth/revoke",
        "introspection_endpoint": f"{base}oauth/introspect",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "code_challenge_methods_supported": ["S256", "plain"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["sub", "aud", "iss", "exp", "iat", "nonce"],
    }


@router.get("/.well-known/oauth-authorization-server", response_class=ORJSONResponse)
def oauth_discovery(request: Request):
    base = str(request.base_url)
    return _well_known_metadata(base)


@router.get("/.well-known/openid-configuration", response_class=ORJSONResponse)
def oidc_discovery(request: Request):
    base = str(request.base_url)
    return _well_known_metadata(base)
