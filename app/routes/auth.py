from __future__ import annotations

import secrets
import uuid
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Optional

import requests
from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool
from httpx_oauth.clients.github import GitHubOAuth2
from httpx_oauth.clients.google import GoogleOAuth2

from app import secret_store
from app import secrets as microsoft_secrets
from app.auth.strategies import RSAJWTStrategy
from opteryx_shared_services.config import get_config
from app.firestore_paths import IDENTITIES
from app.firestore_paths import clients_ref
from app.audit import METHOD_GITHUB
from app.audit import METHOD_GOOGLE
from app.audit import METHOD_MICROSOFT
from app.audit import emit_sign_in
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.docs import docs_metadata
from app.oauth_pending import resume_pending_authorize


def _audience() -> str:
    return get_config("TOKEN_AUDIENCE", "opteryx")


def get_jwt_strategy() -> RSAJWTStrategy:
    return RSAJWTStrategy(audience=_audience(), lifetime_seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)


def _encode_state(remember_me: bool) -> str:
    """Pack the remember-me choice into the OAuth state so it survives the IdP round-trip."""
    return f"{secrets.token_urlsafe(16)}.{'1' if remember_me else '0'}"


def _remember_me_from_state(state: Optional[str]) -> bool:
    """Read the remember-me choice back out of the state returned by the IdP.

    Only lengthens the user's own session, so an unrecognised or tampered state
    falls back to the shorter default rather than being rejected.
    """
    return bool(state) and state.endswith(".1")


router = APIRouter(tags=["OAuth Sign-In"])


def _google_client() -> GoogleOAuth2:
    client_id = secret_store.get_secret_value("google-oauth-client-id")
    client_secret = secret_store.get_secret_value("google-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="google oauth not configured")
    return GoogleOAuth2(client_id, client_secret, scopes=["openid", "email", "profile"])


def _github_client() -> GitHubOAuth2:
    client_id = secret_store.get_secret_value("github-oauth-client-id")
    client_secret = secret_store.get_secret_value("github-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="github oauth not configured")
    return GitHubOAuth2(client_id, client_secret, scopes=["read:user", "user:email"])


@router.get(
    "/auth/google/authorize",
    **docs_metadata(
        public=False,
        summary="Start Google sign-in",
        description="Redirects the user to Google so they can sign in and authorize the Opteryx authentication flow.",
    ),
)
async def google_authorize(
    request: Request,
    remember_me: bool = Query(False),
    client: GoogleOAuth2 = Depends(_google_client),
):
    # Always use the production redirect_uri, not request.base_url
    redirect_uri = "https://authenticate.opteryx.app/auth/google/callback"
    state = _encode_state(remember_me)
    auth_url = await client.get_authorization_url(redirect_uri, state)
    return RedirectResponse(auth_url)


@router.get(
    "/auth/google/callback",
    name="google_callback",
    **docs_metadata(
        public=False,
        summary="Handle Google OAuth callback",
        description="Internal callback used after Google authentication to mint Opteryx tokens or route new users to registration.",
    ),
)
async def google_callback(
    request: Request,
    code: str,
    state: Optional[str] = None,
    set_cookie: bool = Query(False),
    client: GoogleOAuth2 = Depends(_google_client),
):
    # Always use the production redirect_uri, not request.base_url
    redirect_uri = "https://authenticate.opteryx.app/auth/google/callback"
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    account_id, email = await client.get_id_email(token["access_token"])
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch google profile")

    # Everything after the provider round-trips is synchronous - Firestore
    # lookups, key loading, signing - so it runs on the threadpool instead of
    # stalling every other request on this instance's event loop.
    return await run_in_threadpool(
        _complete_google_sign_in, request, account_id, email, state, set_cookie
    )


def _complete_google_sign_in(
    request: Request, account_id: str, email: str, state: Optional[str], set_cookie: bool
):
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_accounts_firestore_client
    from app.core import create_access_token

    # Look up identity in Firestore to find the client
    db = _get_accounts_firestore_client()

    # Search for identity document across all clients
    # Structure: /clients/{client_id}/identities/{identity_id}
    client_records = clients_ref(db)
    client_id = None

    for client_doc in client_records.stream():
        identities_ref = client_doc.reference.collection(IDENTITIES)
        for identity_doc in (
            identities_ref.where("email", "==", email).where("provider", "==", "google").stream()
        ):
            identity_data = identity_doc.to_dict()
            if identity_data.get("email") == email and identity_data.get("provider") == "google":
                client_id = client_doc.id

                # Update last authenticated timestamp for this identity using Firestore SERVER_TIMESTAMP
                ts = _firestore.SERVER_TIMESTAMP
                try:
                    identity_doc.reference.update({"last_authenticated_at": ts})
                    # Also update the root client document timestamp
                    try:
                        client_doc.reference.update({"last_authenticated_at": ts})
                    except Exception:
                        # Ignore failures to write to client doc
                        pass
                except Exception:
                    # Ignore failures to write timestamp
                    pass
                break
        if client_id:
            break

    if not client_id:
        # User not found - redirect to register.opteryx for account creation
        from urllib.parse import urlencode

        params = urlencode(
            {
                "email": email,
                "provider": "google",
                "account_id": account_id,
            }
        )
        register_url = f"https://register.opteryx.app/oauth-register?{params}"

        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width,initial-scale=1">
          <meta http-equiv="refresh" content="1;URL='{register_url}'">
          <style>
            body{font-family:Inter,system-ui,Arial;margin:0;padding:20px;box-sizing:border-box;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f7fafc}
            .card{background:#fff;padding:28px;border-radius:12px;box-shadow:0 8px 24px rgba(20,20,30,0.07);max-width:520px;text-align:center;position:relative;z-index:1}
            .logo{display:block;margin:0 auto 12px;width:96px;height:auto;color:currentColor}
            .logo svg{width:96px;height:auto;display:block;max-width:100%}
            h1{margin:0 0 8px;font-size:1.25rem}
            p{margin:0;color:#333}
            a{color:#0b74de;text-decoration:none}
          </style>
        </head>
        <body>
          <div class="card" role="status" aria-live="polite">
            <div class="logo" aria-hidden="false">
              <svg  viewBox="300 300 1533 1533" fill="#07797C" stroke="none" role="img" aria-label="Opteryx logo">
                <g>
                  <polygon class="st0" points="718.6,837.06 651.19,666.76 392.74,628.06 555.18,887.01 555.56,887.61 776.33,1077.22 759.67,900.82 
                      "/>
                  <path class="st1" d="M1403.02,1110.35l-359.82-96.07l194.34-111.64l276.03-220.13l0.54-0.43l77.43-112.13l-500.94,91.17l-1.67,0.31
                    L891.97,900.04l25.22-196.91l-21.44-90.03l-128.98,83.28l-36.69,100.49l81.83-24.91L778.25,917l-0.17,0.74L795.03,1097L987,1208.71
                    l-10.81-53.46l90.16,127.83l-4.67,106.63c-19.2,0.56-34.64,16.35-34.64,35.68v4.66h29.31l0,0.01h43.78l57.89-234.19l256.95-17.4
                    l1.31-0.09l190.99-135.08L1403.02,1110.35z"/>
                  <path class="st1" d="M899.89,1191.19l34.94,89.51l-59.53,108.99h-7.97c-19.68,0-35.7,16.01-35.7,35.7v4.66h65.6l105.18-152.6
                    l-9.51-46.37L899.89,1191.19z"/>
                </g>
              </svg>
            </div>
            <h1>Welcome to Opteryx</h1>
            <p>We don’t have an account for this sign‑in yet. We’ll take you to registration to create one now.</p>
            <p style="margin-top:10px;font-size:0.95em;color:#666"><a href="{register_url}">Click here to register</a></p>
          </div>
          <script>window.location.href = '{register_url}';</script>
        </body>
        </html>
        """.replace("{register_url}", register_url)
        return HTMLResponse(content=html_content)

    # Always use authenticate.opteryx.app as the issuer, not request.base_url
    base_url = "https://authenticate.opteryx.app"

    # Create JWT access token
    # One id for the session and the token minted with it, so the token can say
    # which session it belongs to (`sid`).
    session_id = str(uuid.uuid4())
    access_token, _ = create_access_token(
        client_id, base_url, include_wildcard=True, session_id=session_id
    )

    # Create refresh token
    refresh_token_jwt, refresh_expires_in = create_refresh_token(
        username=client_id,  # Using client_id as username for now
        idp="google",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
        remember_me=_remember_me_from_state(state),
        session_id=session_id,
    )

    # Log token creation for debugging
    from opteryx_shared_services.logging import get_logger

    logger = get_logger()
    logger.info(
        f"Google OAuth: Created tokens for client_id={client_id}, access_token_length={len(access_token)}, refresh_token_length={len(refresh_token_jwt) if refresh_token_jwt else 0}"
    )
    emit_sign_in(client_id, METHOD_GOOGLE)

    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

    # An OAuth authorize request parked before sign-in (see app/oauth_pending.py)
    # takes the user back to the client that asked, not to Studio.
    resumed = resume_pending_authorize(request, access_token)
    if resumed is not None:
        return resumed

    if set_cookie:
        response = JSONResponse({"okay": True})
        response.set_cookie(
            domain="opteryx.app",
            key="opteryx_token",
            value=access_token,
            httponly=True,
            secure=True,
            samesite="lax",
            expires=ACCESS_TOKEN_EXPIRATION_SECONDS,
            path="/",
        )
        return response

    # Return HTML page that redirects with tokens in URL fragment
    # URL fragment is not sent to server but accessible to client-side JavaScript
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Authentication Successful</title>
        <meta charset="utf-8">
    </head>
    <body>
        <p>Authentication successful. Redirecting...</p>
        <script>
            // Redirect to app with tokens in URL fragment
            window.location.href = 'https://opteryx.app/studio/migrate/#token=' + '{access_token}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@router.get(
    "/auth/github/authorize",
    **docs_metadata(
        public=False,
        summary="Start GitHub sign-in",
        description="Redirects the user to GitHub so they can authenticate with their GitHub identity.",
    ),
)
async def github_authorize(
    request: Request,
    remember_me: bool = Query(False),
    client: GitHubOAuth2 = Depends(_github_client),
):
    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    state = _encode_state(remember_me)
    auth_url = await client.get_authorization_url(redirect_uri, state)
    return RedirectResponse(auth_url)


@router.get(
    "/auth/github/callback",
    name="github_callback",
    **docs_metadata(
        public=False,
        summary="Handle GitHub OAuth callback",
        description="Internal callback used after GitHub authentication to mint Opteryx tokens or route new users to registration.",
    ),
)
async def github_callback(
    request: Request,
    code: str,
    state: Optional[str] = None,
    set_cookie: bool = Query(False),
    client: GitHubOAuth2 = Depends(_github_client),
):
    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    account_id, email = await client.get_id_email(token["access_token"])
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch github profile")

    # Everything after the provider round-trips is synchronous - Firestore
    # lookups, key loading, signing - so it runs on the threadpool instead of
    # stalling every other request on this instance's event loop.
    return await run_in_threadpool(
        _complete_github_sign_in, request, account_id, email, state, set_cookie
    )


def _complete_github_sign_in(
    request: Request, account_id: str, email: str, state: Optional[str], set_cookie: bool
):
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_accounts_firestore_client
    from app.core import create_access_token

    # Look up identity in Firestore
    db = _get_accounts_firestore_client()
    client_records = clients_ref(db)
    client_id = None

    for client_doc in client_records.stream():
        identities_ref = client_doc.reference.collection(IDENTITIES)
        for identity_doc in (
            identities_ref.where("email", "==", email).where("provider", "==", "github").stream()
        ):
            identity_data = identity_doc.to_dict()
            if identity_data.get("email") == email and identity_data.get("provider") == "github":
                client_id = client_doc.id

                # Update last authenticated timestamp
                ts = _firestore.SERVER_TIMESTAMP
                try:
                    identity_doc.reference.update({"last_authenticated_at": ts})
                    try:
                        client_doc.reference.update({"last_authenticated_at": ts})
                    except Exception:
                        pass
                except Exception:
                    pass
                break
        if client_id:
            break

    if not client_id:
        # User not found - redirect to register.opteryx for account creation
        from urllib.parse import urlencode

        params = urlencode(
            {
                "email": email,
                "provider": "github",
                "account_id": account_id,
            }
        )
        register_url = f"https://register.opteryx.app/oauth-register?{params}"

        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width,initial-scale=1">
          <meta http-equiv="refresh" content="1;URL='{register_url}'">
          <style>
            body{font-family:Inter,system-ui,Arial;margin:0;padding:20px;box-sizing:border-box;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f7fafc}
            .card{background:#fff;padding:28px;border-radius:12px;box-shadow:0 8px 24px rgba(20,20,30,0.07);max-width:520px;text-align:center;position:relative;z-index:1}
            .logo{display:block;margin:0 auto 12px;width:96px;height:auto;color:currentColor}
            .logo svg{width:96px;height:auto;display:block;max-width:100%}
            h1{margin:0 0 8px;font-size:1.25rem}
            p{margin:0;color:#333}
            a{color:#0b74de;text-decoration:none}
          </style>
        </head>
        <body>
          <div class="card" role="status" aria-live="polite">
            <div class="logo" aria-hidden="false">
              <svg  viewBox="300 300 1533 1533" fill="#07797C" stroke="none" role="img" aria-label="Opteryx logo">
                <g>
                  <polygon class="st0" points="718.6,837.06 651.19,666.76 392.74,628.06 555.18,887.01 555.56,887.61 776.33,1077.22 759.67,900.82 
                      "/>
                  <path class="st1" d="M1403.02,1110.35l-359.82-96.07l194.34-111.64l276.03-220.13l0.54-0.43l77.43-112.13l-500.94,91.17l-1.67,0.31
                    L891.97,900.04l25.22-196.91l-21.44-90.03l-128.98,83.28l-36.69,100.49l81.83-24.91L778.25,917l-0.17,0.74L795.03,1097L987,1208.71
                    l-10.81-53.46l90.16,127.83l-4.67,106.63c-19.2,0.56-34.64,16.35-34.64,35.68v4.66h29.31l0,0.01h43.78l57.89-234.19l256.95-17.4
                    l1.31-0.09l190.99-135.08L1403.02,1110.35z"/>
                  <path class="st1" d="M899.89,1191.19l34.94,89.51l-59.53,108.99h-7.97c-19.68,0-35.7,16.01-35.7,35.7v4.66h65.6l105.18-152.6
                    l-9.51-46.37L899.89,1191.19z"/>
                </g>
              </svg>
            </div>
            <h1>Welcome to Opteryx</h1>
            <p>We don’t have an account for this sign‑in yet. We’ll take you to registration to create one now.</p>
            <p style="margin-top:10px;font-size:0.95em;color:#666"><a href="{register_url}">Click here to register</a></p>
          </div>
          <script>window.location.href = '{register_url}';</script>
        </body>
        </html>
        """.replace("{register_url}", register_url)
        return HTMLResponse(content=html_content)

    base_url = "https://authenticate.opteryx.app"

    # Create JWT access token
    # One id for the session and the token minted with it, so the token can say
    # which session it belongs to (`sid`).
    session_id = str(uuid.uuid4())
    access_token, _ = create_access_token(
        client_id, base_url, include_wildcard=True, session_id=session_id
    )

    # Create refresh token
    refresh_token_jwt, refresh_expires_in = create_refresh_token(
        username=client_id,
        idp="github",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
        remember_me=_remember_me_from_state(state),
        session_id=session_id,
    )

    emit_sign_in(client_id, METHOD_GITHUB)

    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

    # An OAuth authorize request parked before sign-in (see app/oauth_pending.py)
    # takes the user back to the client that asked, not to Studio.
    resumed = resume_pending_authorize(request, access_token)
    if resumed is not None:
        return resumed

    if set_cookie:
        response = JSONResponse({"okay": True})
        response.set_cookie(
            domain="opteryx.app",
            key="opteryx_token",
            value=access_token,
            httponly=True,
            secure=True,
            samesite="lax",
            expires=ACCESS_TOKEN_EXPIRATION_SECONDS,
            path="/",
        )
        return response

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Authentication Successful</title>
        <meta charset="utf-8">
    </head>
    <body>
        <p>Authentication successful. Redirecting...</p>
        <script>
            window.location.href = 'https://opteryx.app/studio/migrate/#token=' + '{access_token}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


# Duplicate GitHub OAuth endpoints removed - kept first instance above
# (lines 218-356 contain the working GitHub OAuth flow)


# Onboarding endpoints removed - unclear security model.
# User registration should go through the separate register.opteryx service.
# OAuth callbacks create onboarding requests but these endpoints allowed
# arbitrary client creation without proper authorization.

# /auth/refresh endpoint removed - use POST /token with grant_type=refresh_token instead.
# All refresh token operations should go through the standard OAuth2 token endpoint.

# ============================================================================
# Microsoft OAuth endpoints
# ============================================================================

# Entra tenant IDs / endpoint aliases. Which accounts may sign in is decided by
# the `microsoft-oauth-tenant-id` secret (see app/secrets.py):
#   <tenant GUID> - single tenant: only that organisation
#   organizations - any work or school account (multi-tenant registration)
#   common        - work/school accounts and personal Microsoft accounts
#   consumers     - personal Microsoft accounts only
_MICROSOFT_PERSONAL_TENANT_ID = "9188040d-6c67-4c5b-b112-36a304b66dad"
_MICROSOFT_TENANT_ALIASES = {"common", "organizations", "consumers"}


def _decode_microsoft_id_token(id_token: Optional[str]) -> dict:
    """Return the claims of an id_token, or {} if it is absent or not a JWT.

    The signature is deliberately not verified: the token is only ever read from
    the response to our own authorization-code redemption (TLS, client secret),
    which OpenID Connect Core 3.1.3.7 accepts as authentication of the issuer.
    The claims are still checked for consistency by `_check_microsoft_claims`.
    """
    import base64
    import json

    if not id_token or not isinstance(id_token, str):
        return {}
    parts = id_token.split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except Exception:
        return {}
    return claims if isinstance(claims, dict) else {}


def _check_microsoft_claims(claims: dict, client_id: str) -> Optional[str]:
    """Validate id_token claims against the configured tenant policy.

    Returns the user's tenant ID (lower-cased) when the token carries one.
    Raises 403 when the token is not acceptable for this deployment.

    With a multi-tenant registration (`organizations` / `common`) the issuer is
    `https://login.microsoftonline.com/<the user's own tenant>/v2.0`, so it can
    not be compared with a fixed value: it must be the template filled in with
    the token's own `tid`. A single-tenant registration additionally pins `tid`.
    """
    if not claims:
        return None

    from opteryx_shared_services.logging import get_logger

    logger = get_logger()

    tid = claims.get("tid")
    tid = tid.lower() if isinstance(tid, str) and tid else None

    iss = claims.get("iss")
    if iss is not None and tid is not None:
        if iss != f"https://login.microsoftonline.com/{tid}/v2.0":
            logger.error("Rejecting Microsoft sign-in: issuer %r does not match tid %r", iss, tid)
            raise HTTPException(status_code=403, detail="Microsoft sign-in rejected")

    aud = claims.get("aud")
    if aud is not None and aud != client_id:
        logger.error("Rejecting Microsoft sign-in: audience mismatch")
        raise HTTPException(status_code=403, detail="Microsoft sign-in rejected")

    configured = (microsoft_secrets.get_microsoft_tenant() or "common").strip().lower()
    if configured not in _MICROSOFT_TENANT_ALIASES:
        # Single tenant: only users of that tenant.
        if tid != configured:
            logger.error("Rejecting Microsoft sign-in: tenant %r is not %r", tid, configured)
            raise HTTPException(status_code=403, detail="Microsoft sign-in rejected")
    elif configured == "organizations" and tid == _MICROSOFT_PERSONAL_TENANT_ID:
        raise HTTPException(
            status_code=403, detail="Personal Microsoft accounts are not supported here"
        )
    elif configured == "consumers" and tid != _MICROSOFT_PERSONAL_TENANT_ID:
        raise HTTPException(status_code=403, detail="Microsoft sign-in rejected")

    return tid


def _legacy_email_tenants() -> set[str]:
    """Tenants whose users may still be matched to a stored identity by email.

    Empty by default. A Microsoft `mail` / `otherMails` value is editable by the
    administrator of the user's tenant and is not verified, so in a multi-tenant
    deployment it must never be an identity key: any tenant admin could claim any
    address. The stable key is the object ID (stored as `account_id`). This list
    exists only to carry over identities recorded before multi-tenant sign-in
    whose `account_id` does not match, and should name tenants you control.
    """
    raw = get_config("MICROSOFT_EMAIL_MATCH_TENANTS", "") or ""
    return {t.strip().lower() for t in raw.split(",") if t.strip()}


def _find_microsoft_identity(db, field: str, value: str):
    """Return (client_doc, identity_doc) for a stored Microsoft identity, or None."""
    for client_doc in clients_ref(db).stream():
        identities_ref = client_doc.reference.collection(IDENTITIES)
        for identity_doc in (
            identities_ref.where(field, "==", value).where("provider", "==", "microsoft").stream()
        ):
            identity_data = identity_doc.to_dict()
            if identity_data.get(field) == value and identity_data.get("provider") == "microsoft":
                return client_doc, identity_doc
    return None



@router.get(
    "/auth/microsoft/authorize",
    status_code=307,
    **docs_metadata(
        public=False,
        summary="Start Microsoft sign-in",
        description="Redirects the user to Microsoft Entra ID so they can authenticate with their Microsoft account.",
    ),
)
def microsoft_authorize(
    request: Request,
    redirect_uri: Optional[str] = None,
    remember_me: bool = Query(False),
):
    """Redirect the user to Microsoft's OAuth2 authorize endpoint.

    Query params:
    - redirect_uri: optional override for the registered redirect URI
    - remember_me: request a long-lived session

    Environment variables required:
    - MICROSOFT_CLIENT_ID
    """
    client_id = microsoft_secrets.get_microsoft_client_id()
    if not client_id:
        raise HTTPException(status_code=500, detail="MICROSOFT_CLIENT_ID not configured")

    # Build redirect URI
    redirect_uri = redirect_uri or get_config(
        "MICROSOFT_REDIRECT_URI", "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    state = _encode_state(remember_me)

    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": microsoft_secrets.get_microsoft_scope(),
        "state": state,
    }

    auth_url = f"https://login.microsoftonline.com/{microsoft_secrets.get_microsoft_tenant()}/oauth2/v2.0/authorize"

    # Construct URL
    from urllib.parse import urlencode

    url = f"{auth_url}?{urlencode(params)}"

    # Return a redirect and set state cookie (HttpOnly) so callback can validate if desired
    response = RedirectResponse(url, status_code=307)
    response.set_cookie("microsoft_oauth_state", state, httponly=True, secure=True)
    return response


@router.get(
    "/auth/microsoft/callback",
    **docs_metadata(
        public=False,
        summary="Handle Microsoft OAuth callback",
        description="Internal callback used after Microsoft authentication to mint Opteryx tokens or route new users to registration.",
    ),
)
def microsoft_callback(
    code: Optional[str] = None,
    state: Optional[str] = None,
    request: Request = None,
    set_cookie: bool = Query(False),
):
    """Callback to exchange authorization code for tokens.

    This endpoint performs a token exchange with Microsoft's token endpoint, fetches
    the user's profile from Microsoft Graph, and mirrors the Google callback logic:
    - If an identity matches an existing client, issue a JWT and redirect/migrate
    - If no identity exists, create an onboarding request and redirect to onboarding

    In production you would probably create a local session and set a cookie instead
    of returning tokens directly; for parity with Google, `set_cookie` is supported.
    """
    if not code:
        raise HTTPException(status_code=400, detail="Missing code parameter")

    # Basic state validation if cookie present
    cookie_state = None
    try:
        cookie_state = request.cookies.get("microsoft_oauth_state")
    except Exception:
        pass
    if cookie_state and state and cookie_state != state:
        raise HTTPException(status_code=400, detail="Invalid state")

    client_id = microsoft_secrets.get_microsoft_client_id()
    client_secret = microsoft_secrets.get_microsoft_client_secret()
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="Microsoft client credentials not configured")

    redirect_uri = get_config(
        "MICROSOFT_REDIRECT_URI", "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    # Discover token endpoint
    try:
        discovery = requests.get(
            f"https://login.microsoftonline.com/{microsoft_secrets.get_microsoft_tenant()}/v2.0/.well-known/openid-configuration",
            timeout=2.0,
        )
        discovery.raise_for_status()
        token_endpoint = discovery.json().get("token_endpoint")
    except requests.RequestException as exc:  # pragma: no cover - network error
        from opteryx_shared_services.logging import get_logger

        logger = get_logger()
        logger.error(f"Failed to discover Microsoft token endpoint: {exc}")
        raise HTTPException(status_code=502, detail="Failed to contact Microsoft")

    # Exchange code for tokens
    payload = {
        "client_id": client_id,
        "scope": microsoft_secrets.get_microsoft_scope(),
        "code": code,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
        "client_secret": client_secret,
    }

    try:
        r = requests.post(token_endpoint, data=payload, timeout=5.0)
    except requests.RequestException as exc:  # pragma: no cover - network error
        from opteryx_shared_services.logging import get_logger

        logger = get_logger()
        logger.error(f"Token exchange request failed: {exc}")
        raise HTTPException(status_code=502, detail="Token exchange failed")

    # Check response status and log body for debugging
    from opteryx_shared_services.logging import get_logger

    logger = get_logger()
    if r.status_code != 200:
        body = None
        try:
            body = r.json()
        except Exception:
            body = r.text
        logger.error(f"Token exchange failed: status={r.status_code}, body={body}")
        raise HTTPException(
            status_code=502, detail=f"Token exchange failed (status={r.status_code})"
        )

    # Parse token response
    try:
        token_resp = r.json()
    except Exception:
        logger.error("Failed to parse Microsoft token response as JSON")
        raise HTTPException(status_code=502, detail="Token exchange failed")

    access_token = token_resp.get("access_token")
    id_token = token_resp.get("id_token")
    if not access_token and not id_token:
        raise HTTPException(status_code=502, detail="Token response missing access_token")

    # Fetch profile from Microsoft Graph using access token if available. If the
    # Graph call fails or access_token is not present, fall back to decoding the
    # `id_token` to extract basic claims (email/sub) when possible.
    profile = None
    if access_token:
        try:
            headers = {"Authorization": f"Bearer {access_token}"}
            profile_r = requests.get(
                "https://graph.microsoft.com/v1.0/me", headers=headers, timeout=5.0
            )
            # If non-200, log body for debugging and fall through to id_token fallback
            if profile_r.status_code != 200:
                body = None
                try:
                    body = profile_r.json()
                except Exception:
                    body = profile_r.text
                # Log any Azure error details if present (log-only)
                err = None
                err_desc = None
                if isinstance(body, dict):
                    err = body.get("error")
                    if isinstance(err, dict):
                        err_desc = err.get("message") or err.get("error_description")
                        err = err.get("code") or err.get("error")
                if err or err_desc:
                    logger.error(
                        "Graph profile fetch failed: status=%s, error=%s, error_description=%s",
                        profile_r.status_code,
                        err,
                        err_desc,
                    )
                else:
                    logger.error(
                        "Graph profile fetch failed: status=%s, body=%s",
                        profile_r.status_code,
                        body,
                    )
            else:
                profile = profile_r.json()
        except requests.RequestException as exc:  # pragma: no cover - network error
            logger.error("Failed to fetch Microsoft profile: %s", exc)

    # Check the id_token (when present) against the tenant policy before trusting
    # anything else. `tid` is also what scopes the legacy email match below.
    claims = _decode_microsoft_id_token(id_token)
    tenant_id = _check_microsoft_claims(claims, client_id)

    # If we couldn't fetch a profile, fall back to the id_token claims
    account_id = None
    email = None
    if not profile and claims:
        # `oid` is the same value Graph returns as `id`; `sub` is pairwise per
        # application so would never match an identity registered via Graph.
        account_id = claims.get("oid") or claims.get("sub")
        email = claims.get("email") or claims.get("preferred_username") or claims.get("upn")
        logger.info(
            "Using id_token claims as fallback for Microsoft profile (sub=%s, email=%s)",
            account_id,
            email,
        )

    # If profile was fetched, prefer it
    if profile:
        account_id = profile.get("id")
        # Try multiple sources for email, in order of preference:
        # 1. mail - actual email address
        # 2. otherMails - array of additional emails
        # 3. userPrincipalName - but unmangle if it's an external B2B user
        email = profile.get("mail")
        if not email:
            other_mails = profile.get("otherMails")
            if other_mails and isinstance(other_mails, list) and len(other_mails) > 0:
                email = other_mails[0]
        if not email:
            upn = profile.get("userPrincipalName")
            if upn:
                # Unmangle external B2B user format: user_domain.com#EXT#@tenant.onmicrosoft.com
                # Extract the real email by replacing _ with @ and removing the #EXT# suffix
                if "#EXT#@" in upn or "#ext#@" in upn:
                    # Format: jane.doe_example.com#EXT#@tenant.onmicrosoft.com
                    # Extract: jane.doe_example.com -> jane.doe@example.com
                    local_part = upn.split("#")[0]  # Get everything before #
                    if "_" in local_part:
                        # Replace the last _ with @
                        parts = local_part.rsplit("_", 1)
                        email = f"{parts[0]}@{parts[1]}"
                    else:
                        email = upn
                else:
                    email = upn

    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch microsoft profile")

    # The Graph profile and the id_token describe the same sign-in; if both name
    # an object ID they must agree.
    token_oid = claims.get("oid")
    if profile and token_oid and token_oid != account_id:
        logger.error("Rejecting Microsoft sign-in: Graph id and id_token oid differ")
        raise HTTPException(status_code=403, detail="Microsoft sign-in rejected")

    # Look up identity in Firestore to find the client
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_accounts_firestore_client
    from app.core import create_access_token

    db = _get_accounts_firestore_client()

    client_id_found = None

    # Match on the immutable object ID. Email is only consulted for tenants the
    # operator has listed as trusted (see `_legacy_email_tenants`).
    found = _find_microsoft_identity(db, "account_id", str(account_id))
    if not found and tenant_id and tenant_id in _legacy_email_tenants():
        found = _find_microsoft_identity(db, "email", email)

    if found:
        client_doc, identity_doc = found
        client_id_found = client_doc.id

        # Update last authenticated timestamp for this identity using Firestore SERVER_TIMESTAMP
        ts = _firestore.SERVER_TIMESTAMP
        try:
            identity_doc.reference.update({"last_authenticated_at": ts})
            # Also update the root client document timestamp
            try:
                client_doc.reference.update({"last_authenticated_at": ts})
            except Exception:
                pass
        except Exception:
            pass

    if not client_id_found:
        # User not found - redirect to register.opteryx for account creation
        from urllib.parse import urlencode

        params = urlencode(
            {
                "email": email,
                "provider": "microsoft",
                "account_id": account_id,
            }
        )
        register_url = f"https://register.opteryx.app/oauth-register?{params}"

        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width,initial-scale=1">
          <meta http-equiv="refresh" content="1;URL='{register_url}'">
          <style>
            body{font-family:Inter,system-ui,Arial;margin:0;padding:20px;box-sizing:border-box;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f7fafc}
            .card{background:#fff;padding:28px;border-radius:12px;box-shadow:0 8px 24px rgba(20,20,30,0.07);max-width:520px;text-align:center;position:relative;z-index:1}
            .logo{display:block;margin:0 auto 12px;width:96px;height:auto;color:currentColor}
            .logo svg{width:96px;height:auto;display:block;max-width:100%}
            h1{margin:0 0 8px;font-size:1.25rem}
            p{margin:0;color:#333}
            a{color:#0b74de;text-decoration:none}
          </style>
        </head>
        <body>
          <div class="card" role="status" aria-live="polite">
            <div class="logo" aria-hidden="false">
              <svg  viewBox="300 300 1533 1533" fill="#07797C" stroke="none" role="img" aria-label="Opteryx logo">
                <g>
                  <polygon class="st0" points="718.6,837.06 651.19,666.76 392.74,628.06 555.18,887.01 555.56,887.61 776.33,1077.22 759.67,900.82 
                      "/>
                  <path class="st1" d="M1403.02,1110.35l-359.82-96.07l194.34-111.64l276.03-220.13l0.54-0.43l77.43-112.13l-500.94,91.17l-1.67,0.31
                    L891.97,900.04l25.22-196.91l-21.44-90.03l-128.98,83.28l-36.69,100.49l81.83-24.91L778.25,917l-0.17,0.74L795.03,1097L987,1208.71
                    l-10.81-53.46l90.16,127.83l-4.67,106.63c-19.2,0.56-34.64,16.35-34.64,35.68v4.66h29.31l0,0.01h43.78l57.89-234.19l256.95-17.4
                    l1.31-0.09l190.99-135.08L1403.02,1110.35z"/>
                  <path class="st1" d="M899.89,1191.19l34.94,89.51l-59.53,108.99h-7.97c-19.68,0-35.7,16.01-35.7,35.7v4.66h65.6l105.18-152.6
                    l-9.51-46.37L899.89,1191.19z"/>
                </g>
              </svg>
            </div>
            <h1>Welcome to Opteryx</h1>
            <p>We don’t have an account for this sign‑in yet. We’ll take you to registration to create one now.</p>
            <p style="margin-top:10px;font-size:0.95em;color:#666"><a href="{register_url}">Click here to register</a></p>
          </div>
          <script>window.location.href = '{register_url}';</script>
        </body>
        </html>
        """.replace("{register_url}", register_url)
        return HTMLResponse(content=html_content)

    base_url = "https://authenticate.opteryx.app"

    # Create JWT with same claims as /token endpoint
    # One id for the session and the token minted with it, so the token can say
    # which session it belongs to (`sid`).
    session_id = str(uuid.uuid4())
    access_token_local, _ = create_access_token(
        client_id_found, base_url, include_wildcard=True, session_id=session_id
    )
    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

    # Mint refresh token for this authenticated user
    refresh_token_jwt, refresh_expires_in = create_refresh_token(
        username=client_id_found,
        idp="microsoft",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
        remember_me=_remember_me_from_state(state),
        session_id=session_id,
    )

    emit_sign_in(client_id_found, METHOD_MICROSOFT)

    # An OAuth authorize request parked before sign-in (see app/oauth_pending.py)
    # takes the user back to the client that asked, not to Studio.
    resumed = resume_pending_authorize(request, access_token_local)
    if resumed is not None:
        return resumed

    if set_cookie:
        response = JSONResponse({"okay": True})
        response.set_cookie(
            domain="opteryx.app",
            key="opteryx_token",
            value=access_token_local,
            httponly=True,
            secure=True,
            samesite="lax",
            expires=ACCESS_TOKEN_EXPIRATION_SECONDS,
            path="/",
        )
        return response

    # Return HTML page that redirects with token in URL fragment
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Authentication Successful</title>
        <meta charset="utf-8">
    </head>
    <body>
        <p>Authentication successful. Redirecting...</p>
        <script>
            // Redirect to app with token in URL fragment
            window.location.href = 'https://opteryx.app/studio/migrate/#token=' + '{access_token_local}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)
