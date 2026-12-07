from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Form
from fastapi import Header
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
import jwt
from opteryx_shared_services.logging import get_logger

from app.audit import METHOD_AUTHORIZATION_CODE
from app.audit import METHOD_REFRESH
from app.audit import emit_sign_in
from app.audit import emit_sign_out
from app.auth.refresh_tokens import create_oauth_refresh_token
from app.auth.refresh_tokens import revoke_refresh_token
from opteryx_shared_services.config import get_config
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _get_client_record
from app.core import _get_firestore_client
from app.core import create_access_token
from app.docs import docs_metadata
from app.oauth_pending import sign_in_page
from app.keys import public_jwk_for_date
from app.keys import verification_key
from app.keys import public_pem_for_date
from app.validation import validate_client_id
from app.validation import validate_kid

logger = get_logger()

router = APIRouter(tags=["OAuth2/OIDC"])


def _audience() -> str:
    """The `aud` this service issues, and therefore the one it accepts.

    Mirrors `app.routes.auth._audience()` -- same key, same default -- so the
    audience the service mints and the audience these endpoints verify cannot
    drift apart. They previously did: this read `DATA_AUDIENCE`, defaulting to
    "opteryx-api", while `create_access_token` hardcodes `aud: "opteryx"`, so
    introspection and userinfo rejected every token the service issued.
    """
    return get_config("TOKEN_AUDIENCE", "opteryx")


def _not_implemented(detail: str) -> None:
    """Consistent 501 response for unimplemented OAuth2/OIDC flows."""
    raise HTTPException(status_code=501, detail=detail)


def _authenticated_subject(request: Request) -> str:
    """Return the signed-in user's subject, rejecting callers without a session.

    The only session this service issues is the `opteryx_token` cookie minted by the
    IDP callbacks in app/routes/auth.py, so that cookie is what proves a human has
    actually authenticated before an authorization code is created for them.
    """
    session_token = request.cookies.get("opteryx_token")
    if not session_token:
        logger.warning("Authorize failed: no session cookie present")
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"WWW-Authenticate": 'Bearer error="login_required"'},
        )

    try:
        header = jwt.get_unverified_header(session_token)
        kid = header.get("kid")
        validate_kid(kid)
        pub_pem = public_pem_for_date(kid)
        if not pub_pem:
            raise ValueError(f"no public key for kid={kid}")
        # Verifies the signature and rejects an expired session.
        claims = jwt.decode(session_token, pub_pem, algorithms=["RS256"], audience="opteryx")
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning(f"Authorize failed: session cookie not valid - error={exc}")
        raise HTTPException(
            status_code=401,
            detail="authentication required",
            headers={"WWW-Authenticate": 'Bearer error="login_required"'},
        )

    sub = claims.get("sub")
    if not sub:
        logger.warning("Authorize failed: session cookie carries no subject")
        raise HTTPException(status_code=401, detail="authentication required")
    return sub


@router.get(
    "/oauth/authorize",
    **docs_metadata(
        public=False,
        summary="Start OAuth authorization",
        description="Validates the client redirect URI and creates a short-lived authorization code for PKCE-based sign-in flows.",
    ),
)
def authorize(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: Optional[str] = None,
    state: Optional[str] = None,
    code_challenge: Optional[str] = None,
    code_challenge_method: Optional[str] = None,
    nonce: Optional[str] = None,
):
    # Validate the client and where it wants the code sent before anything else:
    # an unknown client or an unregistered redirect URI is refused outright and
    # never reaches sign-in.
    validate_client_id(client_id)
    rec = _get_client_record(client_id)
    if not rec:
        logger.warning(f"Authorize failed: client not found - client_id: {client_id}")
        raise HTTPException(status_code=400, detail="invalid client_id")
    redirect_uris = rec.get("redirect_uris", []) or []
    if redirect_uri not in redirect_uris:
        logger.warning(
            f"Authorize failed: redirect_uri not allowed. {redirect_uri}, client record: {client_id}"
        )
        raise HTTPException(status_code=400, detail="invalid redirect_uri")

    if response_type != "code":
        raise HTTPException(status_code=400, detail="unsupported response_type")

    # PKCE support is required for public clients -- ensure code_challenge present
    if not code_challenge:
        raise HTTPException(status_code=400, detail="code_challenge required for PKCE")

    # A code must only ever be issued to an authenticated user. A browser with no
    # session is sent to sign in, with this (validated) request parked so the
    # provider callback can bring it back here; anything else gets the 401.
    try:
        sub = _authenticated_subject(request)
    except HTTPException:
        if "text/html" not in request.headers.get("accept", ""):
            raise
        return sign_in_page(
            {
                "response_type": response_type,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "scope": scope or "",
                "state": state or "",
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method or "",
                "nonce": nonce or "",
            }
        )

    # Create an authorization code and persist to Firestore
    db = _get_firestore_client()
    import secrets

    code = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + timedelta(minutes=10)
    db.collection("oauth_authorization_codes").document(code).set(
        {
            "client_id": client_id,
            "sub": sub,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method or "S256",
            "scope": scope or "",
            "created_at": datetime.now(timezone.utc),
            "expires_at": expires,
            "used": False,
        }
    )

    # Redirect back to the client with code and state
    from urllib.parse import urlencode

    params = {"code": code}
    if state:
        params["state"] = state
    url = f"{redirect_uri}?{urlencode(params)}"
    return RedirectResponse(url)

    # authorization endpoint implemented above


@router.post(
    "/oauth/token",
    **docs_metadata(
        public=False,
        summary="Exchange OAuth tokens",
        description="Exchanges an authorization code or refresh token for a new access token in the OAuth 2.0 flow.",
    ),
)
def oauth_token(
    request: Request,
    response: Response,
    grant_type: str = Form(...),
    code: Optional[str] = Form(None),
    redirect_uri: Optional[str] = Form(None),
    client_id: Optional[str] = Form(None),
    client_secret: Optional[str] = Form(None),
    refresh_token: Optional[str] = Form(None),
    code_verifier: Optional[str] = Form(None),
    scope: Optional[str] = Form(None),
):
    # Support refresh_token grant; authorization_code still unimplemented
    if grant_type == "refresh_token":
        # Accept refresh_token either from form or from HttpOnly cookie
        if not refresh_token:
            refresh_token = request.cookies.get("opteryx_refresh")

        if not refresh_token:
            raise HTTPException(status_code=400, detail="missing refresh_token")

        # Validate refresh token in Firestore
        db = _get_firestore_client()
        docs = list(
            db.collection("oauth_refresh_tokens")
            .where("refresh_token", "==", refresh_token)
            .limit(1)
            .stream()
        )
        if not docs:
            logger.warning(f"OAuth token endpoint: refresh token not found - client_id={client_id}")
            raise HTTPException(status_code=401, detail="authentication failed")
        doc = docs[0]
        data = doc.to_dict()
        if data.get("revoked"):
            logger.warning(
                f"OAuth token endpoint: refresh token revoked - token={refresh_token}, client_id={client_id}"
            )
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token", error_description="The refresh token has been revoked"'
                },
            )
        # Determine client id from refresh token and load client record
        client_id_from_token = data.get("client_id")
        rec = _get_client_record(client_id_from_token)
        if not rec:
            logger.warning(
                f"OAuth token endpoint: client for refresh token not found - client_id={client_id_from_token}"
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        # If client_id provided, validate it matches the refresh token's client
        if client_id and client_id != client_id_from_token:
            logger.warning(
                f"OAuth token endpoint: provided client_id does not match refresh token - provided={client_id}, expected={client_id_from_token}"
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        # A client_secret is not a credential this endpoint can check any more:
        # the record-level secret is gone, and `auth_tokens` is reached only by
        # the client_credentials grant. Rejecting rather than ignoring one, so a
        # caller is never led to believe a secret it sent was verified.
        if client_secret:
            validate_client_id(client_id_from_token)
            logger.warning(
                f"OAuth token endpoint: client_secret sent to refresh exchange - client_id={client_id_from_token}"
            )
            raise HTTPException(
                status_code=400,
                detail="client_secret is not accepted on the refresh_token grant",
            )
        status = rec.get("status", "active")
        if status != "active":
            logger.warning(
                f"OAuth token endpoint: client status not active - client_id={client_id_from_token}, status={status}"
            )
            raise HTTPException(status_code=401, detail="authentication failed")
        expires = data.get("expires_at")
        now_ts = datetime.now(timezone.utc).timestamp()
        try:
            has_expired = bool(expires) and expires.timestamp() < now_ts
        except Exception as exc:
            # An unreadable expires_at can't be proven valid, so treat it as expired
            logger.warning(
                f"OAuth token endpoint: unreadable expires_at - token={refresh_token}, client_id={client_id}, error={exc}"
            )
            has_expired = True
        if has_expired:
            logger.warning(
                f"OAuth token endpoint: refresh token expired - token={refresh_token}, client_id={client_id}"
            )
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token", error_description="The refresh token expired"'
                },
            )

        # Issue a new access token via central creators
        # Always use create_access_token for OAuth flows to maintain consistent token format
        sub = data.get("sub")
        token_str, _kid = create_access_token(
            client_id=client_id_from_token,
            base_url="https://authenticate.opteryx.app",
            subject=sub,
            include_wildcard=True,
        )

        # The SUBJECT, not the OAuth client. On this endpoint the two are
        # different parties - `client_id` is the application that was
        # authorised and `sub` is the person who authorised it - and the audit
        # table's `subject` column means the person, as it does everywhere
        # else in the fleet. Recording the application here would make one
        # busy integration look like the platform's most active user.
        emit_sign_in(
            sub,
            METHOD_REFRESH,
            new_session=False,
            detail={"client_id": client_id_from_token},
        )

        return {
            "access_token": token_str,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
            "refresh_token": refresh_token,
        }

    if grant_type == "authorization_code":
        # Validate input
        if not code or not redirect_uri:
            raise HTTPException(status_code=400, detail="missing code or redirect_uri")

        # Look up code record in Firestore
        db = _get_firestore_client()
        doc = db.collection("oauth_authorization_codes").document(code).get()
        if not getattr(doc, "exists", False):
            raise HTTPException(status_code=400, detail="invalid_code")
        data = doc.to_dict()
        if data.get("used"):
            raise HTTPException(status_code=400, detail="code_already_used")
        expires = data.get("expires_at")
        now_ts = datetime.now(timezone.utc).timestamp()
        try:
            # Every code is written with an expires_at, so a missing or unreadable one
            # can't be proven live and is treated as expired.
            has_expired = not expires or expires.timestamp() < now_ts
        except Exception as exc:
            logger.warning(
                f"OAuth token endpoint: unreadable expires_at on authorization code - client_id={client_id}, error={exc}"
            )
            has_expired = True
        if has_expired:
            logger.warning(
                f"OAuth token endpoint: authorization code expired - client_id={client_id}"
            )
            raise HTTPException(status_code=400, detail="code_expired")

        # Validate redirect_uri
        if data.get("redirect_uri") != redirect_uri:
            raise HTTPException(status_code=400, detail="redirect_uri_mismatch")

        # Validate PKCE: code_verifier must match code_challenge
        if not code_verifier:
            raise HTTPException(status_code=400, detail="code_verifier required")
        code_challenge = data.get("code_challenge")
        method = data.get("code_challenge_method") or "S256"
        import base64
        import hashlib

        if method.upper() == "S256":
            digest = hashlib.sha256(code_verifier.encode()).digest()
            calc = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if calc != code_challenge:
                raise HTTPException(status_code=400, detail="invalid_code_verifier")
        else:
            # plain
            if code_verifier != code_challenge:
                raise HTTPException(status_code=400, detail="invalid_code_verifier")

        # Mark code as used
        doc.reference.update({"used": True})  # type: ignore

        # Build token response using central minting functions
        # The subject is bound to the code at authorize time. Falling back to client_id
        # here would mint a token for a code that was never tied to a signed-in user.
        sub = data.get("sub")
        if not sub:
            logger.warning(
                f"OAuth token endpoint: authorization code has no subject - client_id={data.get('client_id')}"
            )
            raise HTTPException(status_code=400, detail="invalid_code")
        token_str, _kid = create_access_token(
            client_id=data.get("client_id"),
            base_url="https://authenticate.opteryx.app",
            subject=sub,
            include_wildcard=True,
        )

        # Create oauth refresh token via helper (persisted to oauth_refresh_tokens)
        now = datetime.now(timezone.utc)
        refresh_token, refresh_expires = create_oauth_refresh_token(
            sub=sub, client_id=data.get("client_id"), scope=data.get("scope", ""), now=now
        )

        # Set refresh token cookie for browser clients
        response.set_cookie(
            key="opteryx_refresh",
            value=refresh_token,
            httponly=True,
            secure=True,
            samesite="Lax",
            max_age=int((refresh_expires - now).total_seconds()),
            path="/",
        )
        # `sub` and not `client_id`, for the reason given on the refresh grant
        # above: the person is the subject, the application is context.
        emit_sign_in(
            sub,
            METHOD_AUTHORIZATION_CODE,
            detail={"client_id": data.get("client_id")},
        )

        return {
            "access_token": token_str,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
            "refresh_token": refresh_token,
        }
    # All other grants: not implemented here; client_credentials handled at /token
    _not_implemented("oauth2 token endpoint not yet implemented for requested grant_type")


@router.post(
    "/oauth/introspect",
    **docs_metadata(
        public=False,
        summary="Introspect a token",
        description="Returns whether a token is active and, when valid, exposes a small set of standard claims.",
    ),
)
def introspect(token: str = Form(...), token_type_hint: Optional[str] = Form(None)):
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
            logger.warning(f"Introspect failed: invalid KID format - {kid}")
            return {"active": False}

        pub_pem = public_jwk_for_date(kid)
        if not pub_pem:
            return {"active": False}
        pub_pem = verification_key(pub_pem)
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience=_audience(),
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


@router.post(
    "/oauth/revoke",
    **docs_metadata(
        public=False,
        summary="Revoke a token",
        description="Revokes a refresh token and returns a success response compatible with OAuth token revocation semantics.",
    ),
)
def revoke(token: str = Form(...), token_type_hint: Optional[str] = Form(None)):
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


@router.get(
    "/oauth/userinfo",
    **docs_metadata(
        public=False,
        summary="Get user profile claims",
        description="Validates the bearer token and returns the basic OpenID Connect user claims for the authenticated caller.",
    ),
)
def userinfo(authorization: Optional[str] = Header(None)):
    # Expect 'Bearer <token>' as Authorization header
    if not authorization or not authorization.lower().startswith("bearer "):
        logger.warning("OAuth userinfo: missing or invalid Authorization header")
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    token = authorization.split(" ", 1)[1]
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")

        # Validate KID format
        validate_kid(kid)

        pub_pem = verification_key(public_jwk_for_date(kid))
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience=_audience(),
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
        error_msg = str(e).lower()
        logger.warning(
            f"OAuth userinfo: token validation error - error={str(e)}, sub={claims.get('sub') if 'claims' in locals() else 'unknown'}"
        )

        # Distinguish expired tokens for client-side refresh logic
        if "expired" in error_msg:
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token", error_description="The access token expired"'
                },
            )

        raise HTTPException(status_code=401, detail="authentication failed")


@router.get(
    "/logout",
    **docs_metadata(
        public=False,
        summary="End the current session",
        description="Clears service cookies and revokes the refresh token when one is present.",
    ),
)
def logout(request: Request, next: Optional[str] = None):
    """Logout: revoke refresh token (if present), clear cookies, and redirect.

    Looks for refresh token in the `opteryx_refresh` cookie or `token` query param.
    """
    # Determine redirect target
    target = next or "https://opteryx.app/"

    token = request.cookies.get("opteryx_refresh") or request.query_params.get("token")
    if token:
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            pub_pem = public_pem_for_date(kid)
            if pub_pem:
                payload = jwt.decode(token, pub_pem, algorithms=["RS256"], audience="opteryx")
                username = payload.get("sub")
                jti = payload.get("jti")
                if username and jti:
                    try:
                        revoke_refresh_token(username, jti)
                        logger.info(f"logout: revoked refresh token jti={jti} for user={username}")
                        emit_sign_out(username, sessions_revoked=1)
                    except Exception:
                        logger.warning(
                            f"logout: failed to revoke refresh token jti={jti} for user={username}"
                        )
        except Exception:
            logger.debug("logout: provided token is invalid or could not be parsed")

    response = RedirectResponse(target, status_code=302)
    # Clear cookies set by this service
    response.delete_cookie(key="opteryx_refresh", domain="opteryx.app", path="/")
    response.delete_cookie(key="opteryx_token", domain="opteryx.app", path="/")
    return response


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


@router.get(
    "/.well-known/oauth-authorization-server",
    response_class=JSONResponse,
    **docs_metadata(
        public=False,
        summary="OAuth discovery document",
        description="Returns machine-readable metadata describing the OAuth 2.0 endpoints supported by this service.",
    ),
)
def oauth_discovery(request: Request):
    base = "https://authenticate.opteryx.app/"
    return _well_known_metadata(base)


@router.get(
    "/.well-known/openid-configuration",
    response_class=JSONResponse,
    **docs_metadata(
        public=False,
        summary="OpenID Connect discovery document",
        description="Returns machine-readable metadata describing the OpenID Connect endpoints and capabilities of this service.",
    ),
)
def oidc_discovery(request: Request):
    base = "https://authenticate.opteryx.app/"
    return _well_known_metadata(base)
