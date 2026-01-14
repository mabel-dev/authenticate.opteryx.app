from __future__ import annotations

import os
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
from httpx_oauth.clients.github import GitHubOAuth2
from httpx_oauth.clients.google import GoogleOAuth2
from pydantic import BaseModel

from app import secret_store
from app import secrets as microsoft_secrets
from app.auth.manager import get_user_manager
from app.auth.refresh_tokens import rotate_refresh_token
from app.auth.strategies import RSAJWTStrategy
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS


def _audience() -> str:
    return os.environ.get("TOKEN_AUDIENCE", "opteryx")


def get_jwt_strategy() -> RSAJWTStrategy:
    return RSAJWTStrategy(audience=_audience(), lifetime_seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)


router = APIRouter()


async def _google_client() -> GoogleOAuth2:
    client_id = secret_store.get_secret_value("google-oauth-client-id")
    client_secret = secret_store.get_secret_value("google-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="google oauth not configured")
    return GoogleOAuth2(client_id, client_secret, scopes=["openid", "email", "profile"])


async def _github_client() -> GitHubOAuth2:
    client_id = secret_store.get_secret_value("github-oauth-client-id")
    client_secret = secret_store.get_secret_value("github-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="github oauth not configured")
    return GitHubOAuth2(client_id, client_secret, scopes=["read:user", "user:email"])


async def _github_client() -> GitHubOAuth2:
    client_id = secret_store.get_secret_value("github-oauth-client-id")
    client_secret = secret_store.get_secret_value("github-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="github oauth not configured")
    return GitHubOAuth2(client_id, client_secret, scopes=["read:user", "user:email"])


@router.get("/auth/google/authorize")
async def google_authorize(request: Request, client: GoogleOAuth2 = Depends(_google_client)):
    # Always use the production redirect_uri, not request.base_url
    redirect_uri = "https://authenticate.opteryx.app/auth/google/callback"
    state = secrets.token_urlsafe(16)
    auth_url = await client.get_authorization_url(redirect_uri, state)
    return RedirectResponse(auth_url)


@router.get("/auth/google/callback", name="google_callback")
async def google_callback(
    request: Request,
    code: str,
    state: Optional[str] = None,
    set_cookie: bool = Query(False),
    client: GoogleOAuth2 = Depends(_google_client),
):
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_firestore_client
    from app.core import create_access_token

    # Always use the production redirect_uri, not request.base_url
    redirect_uri = "https://authenticate.opteryx.app/auth/google/callback"
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    account_id, email = await client.get_id_email(token["access_token"])
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch google profile")

    # Look up identity in Firestore to find the client
    db = _get_firestore_client()

    # Search for identity document across all clients
    # Structure: /auth_clients/{client_id}/identities/{identity_id}
    clients_ref = db.collection("auth_clients")
    client_id = None

    for client_doc in clients_ref.stream():
        identities_ref = client_doc.reference.collection("identities")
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
        # Create an onboarding request so the SPA can display registration options
        onboarding_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=6)
        db.collection("onboarding_requests").document(onboarding_id).set(
            {
                "email": email,
                "provider": "google",
                "account_id": account_id,
                "status": "pending",
                "created_at": _firestore.SERVER_TIMESTAMP,
                "expires_at": expires_at,
            }
        )
        # Redirect user to SPA onboarding page with the onboarding id in the fragment
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Complete Registration</title>
            <meta charset="utf-8">
        </head>
        <body>
            <p>Registration required. Redirecting to onboarding...</p>
            <script>
                window.location.href = 'https://opteryx.app/onboard/#onboard_id=' + '{onboarding_id}';
            </script>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content)

    # Always use authenticate.opteryx.app as the issuer, not request.base_url
    base_url = "https://authenticate.opteryx.app"

    # Create JWT access token
    access_token, _ = create_access_token(client_id, base_url)

    # Create refresh token
    refresh_token_jwt, refresh_expires_in = await create_refresh_token(
        username=client_id,  # Using client_id as username for now
        idp="google",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
    )

    # Log token creation for debugging
    from orso.logging import get_logger
    logger = get_logger()
    logger.info(f"Google OAuth: Created tokens for client_id={client_id}, access_token_length={len(access_token)}, refresh_token_length={len(refresh_token_jwt) if refresh_token_jwt else 0}")

    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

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
            window.location.href = 'https://opteryx.app/app/migrate/#token=' + '{access_token}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@router.get("/auth/github/authorize")
async def github_authorize(request: Request, client: GitHubOAuth2 = Depends(_github_client)):
    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    state = secrets.token_urlsafe(16)
    auth_url = await client.get_authorization_url(redirect_uri, state)
    return RedirectResponse(auth_url)


@router.get("/auth/github/callback", name="github_callback")
async def github_callback(
    request: Request,
    code: str,
    state: Optional[str] = None,
    set_cookie: bool = Query(False),
    client: GitHubOAuth2 = Depends(_github_client),
):
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_firestore_client
    from app.core import create_access_token

    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    account_id, email = await client.get_id_email(token["access_token"])
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch github profile")

    # Look up identity in Firestore
    db = _get_firestore_client()
    clients_ref = db.collection("auth_clients")
    client_id = None

    for client_doc in clients_ref.stream():
        identities_ref = client_doc.reference.collection("identities")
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
        # Create onboarding request
        onboarding_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=6)
        db.collection("onboarding_requests").document(onboarding_id).set(
            {
                "email": email,
                "provider": "github",
                "account_id": account_id,
                "status": "pending",
                "created_at": _firestore.SERVER_TIMESTAMP,
                "expires_at": expires_at,
            }
        )
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Complete Registration</title>
            <meta charset="utf-8">
        </head>
        <body>
            <p>Registration required. Redirecting to onboarding...</p>
            <script>
                window.location.href = 'https://opteryx.app/onboard/#onboard_id=' + '{onboarding_id}';
            </script>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content)

    base_url = "https://authenticate.opteryx.app"

    # Create JWT access token
    access_token, _ = create_access_token(client_id, base_url)

    # Create refresh token
    refresh_token_jwt, refresh_expires_in = await create_refresh_token(
        username=client_id,
        idp="github",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
    )

    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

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
            window.location.href = 'https://opteryx.app/app/migrate/#token=' + '{access_token}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@router.get("/auth/github/authorize")
async def github_authorize(request: Request, client: GitHubOAuth2 = Depends(_github_client)):
    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    state = secrets.token_urlsafe(16)
    auth_url = await client.get_authorization_url(redirect_uri, state)
    return RedirectResponse(auth_url)


@router.get("/auth/github/callback", name="github_callback")
async def github_callback(
    request: Request,
    code: str,
    state: Optional[str] = None,
    set_cookie: bool = Query(False),
    client: GitHubOAuth2 = Depends(_github_client),
):
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_firestore_client
    from app.core import create_access_token

    redirect_uri = "https://authenticate.opteryx.app/auth/github/callback"
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    account_id, email = await client.get_id_email(token["access_token"])
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch github profile")

    # Look up identity in Firestore
    db = _get_firestore_client()
    clients_ref = db.collection("auth_clients")
    client_id = None

    for client_doc in clients_ref.stream():
        identities_ref = client_doc.reference.collection("identities")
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
        # Create onboarding request
        onboarding_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=6)
        db.collection("onboarding_requests").document(onboarding_id).set(
            {
                "email": email,
                "provider": "github",
                "account_id": account_id,
                "status": "pending",
                "created_at": _firestore.SERVER_TIMESTAMP,
                "expires_at": expires_at,
            }
        )
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Complete Registration</title>
            <meta charset="utf-8">
        </head>
        <body>
            <p>Registration required. Redirecting to onboarding...</p>
            <script>
                window.location.href = 'https://opteryx.app/onboard/#onboard_id=' + '{onboarding_id}';
            </script>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content)

    base_url = "https://authenticate.opteryx.app"

    # Create JWT access token
    access_token, _ = create_access_token(client_id, base_url)

    # Create refresh token
    refresh_token_jwt, refresh_expires_in = await create_refresh_token(
        username=client_id,
        idp="github",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
    )

    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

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
            window.location.href = 'https://opteryx.app/app/migrate/#token=' + '{access_token}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


class OnboardingCompleteRequest(BaseModel):
    onboarding_id: str
    action: str  # 'create_personal_client' or 'request_link'
    display_name: Optional[str] = None
    requested_client_id: Optional[str] = None


@router.get("/onboarding/{onboarding_id}")
async def get_onboarding_request(onboarding_id: str):
    from app.core import _get_firestore_client

    db = _get_firestore_client()
    doc = db.collection("onboarding_requests").document(onboarding_id).get()
    if not doc.exists:
        raise HTTPException(status_code=404, detail="onboarding request not found")
    data = doc.to_dict()
    # Return only non-sensitive fields
    return {
        "email": data.get("email"),
        "provider": data.get("provider"),
        "account_id": data.get("account_id"),
        "status": data.get("status"),
        "created_at": data.get("created_at").isoformat(),
        "expires_at": data.get("expires_at").isoformat(),
    }


@router.post("/onboarding/complete")
async def complete_onboarding(body: OnboardingCompleteRequest, request: Request):
    from app.core import _get_firestore_client
    from app.core import create_access_token

    db = _get_firestore_client()
    doc_ref = db.collection("onboarding_requests").document(body.onboarding_id)
    doc = doc_ref.get()
    if not doc.exists:
        raise HTTPException(status_code=404, detail="onboarding request not found")
    data = doc.to_dict()

    if body.action == "create_personal_client":
        # Create a personal client and attach identity
        new_client_id = f"user-{uuid.uuid4().hex[:8]}"
        client_doc = {
            "status": "active",
            "scopes": [],
            "entitlements": [],
            "worker": "",
            "display_name": body.display_name or data.get("email"),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        db.collection("auth_clients").document(new_client_id).set(client_doc)
        # Add identity under the new client
        identities_ref = (
            db.collection("auth_clients").document(new_client_id).collection("identities")
        )
        identities_ref.document(uuid.uuid4().hex).set(
            {
                "email": data.get("email"),
                "provider": data.get("provider"),
                "account_id": data.get("account_id"),
            }
        )
        # Issue token for new client
        base_url = "https://authenticate.opteryx.app"
        access_token, kid = create_access_token(new_client_id, base_url)
        # Mark onboarding as completed
        doc_ref.update({"status": "completed", "linked_client_id": new_client_id})
        return {
            "access_token": access_token,
            "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
            "client_id": new_client_id,
            "kid": kid,
        }

    elif body.action == "request_link":
        # Mark as requested; admins will review
        doc_ref.update({"status": "requested", "requested_client_id": body.requested_client_id})
        return {"ok": True}

    else:
        raise HTTPException(status_code=400, detail="unknown action")


@router.post("/auth/refresh")
async def refresh_refresh_token(refresh_token: str, user_manager=Depends(get_user_manager)):
    try:
        new_token, user_data = await rotate_refresh_token(refresh_token)
    except ValueError:
        raise HTTPException(status_code=401, detail="invalid refresh token")

    username = user_data.get("username")
    user = await user_manager.get(username)
    if user is None or not user.is_active or user.status != "active":
        raise HTTPException(status_code=403, detail="user inactive")
    jwt_strategy = get_jwt_strategy()
    access_token = await jwt_strategy.write_token(user)
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
        "refresh_token": new_token,
    }


# ============================================================================
# Microsoft OAuth endpoints
# ============================================================================


@router.get("/auth/microsoft/authorize", status_code=307)
def microsoft_authorize(request: Request, redirect_uri: Optional[str] = None):
    """Redirect the user to Microsoft's OAuth2 authorize endpoint.

    Query params:
    - redirect_uri: optional override for the registered redirect URI

    Environment variables required:
    - MICROSOFT_CLIENT_ID
    """
    client_id = microsoft_secrets.get_microsoft_client_id()
    if not client_id:
        raise HTTPException(status_code=500, detail="MICROSOFT_CLIENT_ID not configured")

    # Build redirect URI
    redirect_uri = redirect_uri or os.environ.get(
        "MICROSOFT_REDIRECT_URI", "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    state = str(uuid.uuid4())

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


@router.get("/auth/microsoft/callback")
async def microsoft_callback(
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

    redirect_uri = os.environ.get(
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
        from orso.logging import get_logger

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
        from orso.logging import get_logger

        logger = get_logger()
        logger.error(f"Token exchange request failed: {exc}")
        raise HTTPException(status_code=502, detail="Token exchange failed")

    # Check response status and log body for debugging
    from orso.logging import get_logger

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

    # If we couldn't fetch a profile, try to decode id_token (unverified) as a fallback
    account_id = None
    email = None
    if not profile and id_token:
        try:
            import base64
            import json

            parts = id_token.split(".")
            if len(parts) >= 2:
                payload = parts[1]
                # Add padding if necessary
                rem = len(payload) % 4
                if rem:
                    payload += "=" * (4 - rem)
                claims = json.loads(base64.urlsafe_b64decode(payload.encode()))
                account_id = claims.get("sub")
                email = claims.get("email") or claims.get("preferred_username") or claims.get("upn")
                logger.info(
                    "Using id_token claims as fallback for Microsoft profile (sub=%s, email=%s)",
                    account_id,
                    email,
                )
        except Exception as exc:
            logger.error("Failed to decode id_token for profile fallback: %s", exc)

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
                    # Format: justin.scott.joyce_gmail.com#EXT#@tenant.onmicrosoft.com
                    # Extract: justin.scott.joyce_gmail.com -> justin.scott.joyce@gmail.com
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

    # Look up identity in Firestore to find the client
    from google.cloud import firestore as _firestore

    from app.auth.refresh_tokens import create_refresh_token
    from app.core import _get_firestore_client
    from app.core import create_access_token

    db = _get_firestore_client()

    clients_ref = db.collection("auth_clients")
    client_id_found = None

    for client_doc in clients_ref.stream():
        identities_ref = client_doc.reference.collection("identities")
        for identity_doc in (
            identities_ref.where("email", "==", email).where("provider", "==", "microsoft").stream()
        ):
            identity_data = identity_doc.to_dict()
            if identity_data.get("email") == email and identity_data.get("provider") == "microsoft":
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
                break
        if client_id_found:
            break

    if not client_id_found:
        # Create an onboarding request so the SPA can display registration options
        onboarding_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=6)
        db.collection("onboarding_requests").document(onboarding_id).set(
            {
                "email": email,
                "provider": "microsoft",
                "account_id": account_id,
                "status": "pending",
                "created_at": _firestore.SERVER_TIMESTAMP,
                "expires_at": expires_at,
            }
        )

        # Redirect user to SPA onboarding page with the onboarding id in the fragment
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Complete Registration</title>
            <meta charset="utf-8">
        </head>
        <body>
            <p>Registration required. Redirecting to onboarding...</p>
            <script>
                window.location.href = 'https://opteryx.app/onboard/#onboard_id=' + '{onboarding_id}';
            </script>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content)

    base_url = "https://authenticate.opteryx.app"

    # Create JWT with same claims as /token endpoint
    access_token_local, _ = create_access_token(client_id_found, base_url)
    expires_at = int(
        (
            datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)
        ).timestamp()
    )

    # Mint refresh token for this authenticated user
    refresh_token_jwt, refresh_expires_in = await create_refresh_token(
        username=client_id_found,
        idp="microsoft",
        device_metadata={
            "user_agent": request.headers.get("user-agent", ""),
            "ip": request.client.host if request.client else "",
        },
    )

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
            window.location.href = 'https://opteryx.app/app/migrate/#token=' + '{access_token_local}' + '&refresh_token=' + '{refresh_token_jwt}' + '&expires_at=' + '{expires_at}';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)
