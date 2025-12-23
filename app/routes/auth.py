from __future__ import annotations

import os
import secrets
import uuid
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse
from fastapi.responses import RedirectResponse
from fastapi_users import FastAPIUsers
from fastapi_users.authentication import AuthenticationBackend
from fastapi_users.authentication import BearerTransport
from httpx_oauth.clients.google import GoogleOAuth2

from app import secret_store
from app.auth.manager import get_user_manager
from app.auth.models import User
from app.auth.models import UserCreate
from app.auth.models import UserRead
from app.auth.models import UserUpdate
from app.auth.refresh_tokens import exchange_refresh_token
from app.auth.strategies import RSAJWTStrategy
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS

bearer_transport = BearerTransport(tokenUrl="/auth/jwt/login")


def _audience() -> str:
    return os.environ.get("TOKEN_AUDIENCE", "opteryx")


def get_jwt_strategy() -> RSAJWTStrategy:
    return RSAJWTStrategy(audience=_audience(), lifetime_seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)


auth_backend = AuthenticationBackend(
    name="bearer-rsa",
    transport=bearer_transport,
    get_strategy=get_jwt_strategy,
)

fastapi_users = FastAPIUsers[User, uuid.UUID](get_user_manager, [auth_backend])
router = APIRouter()

router.include_router(
    fastapi_users.get_auth_router(auth_backend, requires_verification=False),
    prefix="/auth/jwt",
    tags=["auth"],
)
router.include_router(
    fastapi_users.get_register_router(UserRead, UserCreate), prefix="/auth", tags=["auth"]
)
router.include_router(
    fastapi_users.get_users_router(UserRead, UserUpdate), prefix="/users", tags=["users"]
)


async def _google_client() -> GoogleOAuth2:
    client_id = secret_store.get_secret_value("google-oauth-client-id")
    client_secret = secret_store.get_secret_value("google-oauth-client-secret")
    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="google oauth not configured")
    return GoogleOAuth2(client_id, client_secret, scopes=["openid", "email", "profile"])


@router.get("/auth/google/authorize")
async def google_authorize(request: Request, client: GoogleOAuth2 = Depends(_google_client)):
    redirect_uri = str(request.url_for("google_callback"))
    if request.headers.get("X-Forwarded-Proto") == "https" and redirect_uri.startswith("http://"):
        redirect_uri = redirect_uri.replace("http://", "https://", 1)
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
    from app.core import _get_firestore_client, create_access_token
    
    redirect_uri = str(request.url_for("google_callback"))
    if request.headers.get("X-Forwarded-Proto") == "https" and redirect_uri.startswith("http://"):
        redirect_uri = redirect_uri.replace("http://", "https://", 1)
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
        for identity_doc in identities_ref.where("email", "==", email).where("provider", "==", "google").stream():
            identity_data = identity_doc.to_dict()
            if identity_data.get("email") == email and identity_data.get("provider") == "google":
                client_id = client_doc.id
                break
        if client_id:
            break
    
    if not client_id:
        raise HTTPException(status_code=403, detail="no linked client found for this identity")

    base_url = str(request.base_url).rstrip("/")
    if request.headers.get("X-Forwarded-Proto") == "https" and base_url.startswith("http://"):
        base_url = base_url.replace("http://", "https://", 1)

    # Create JWT with same claims as /token endpoint
    access_token, _ = create_access_token(client_id, base_url)
    expires_at = int((datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_EXPIRATION_SECONDS)).timestamp())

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

    # Return HTML page that stores token in localStorage and redirects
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
            // Store token in localStorage
            localStorage.setItem('opteryx_token', '{access_token}');
            localStorage.setItem('token_expires_at', '{expires_at}');
            
            // Redirect to app
            window.location.href = '/app/';
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@router.post("/auth/refresh")
async def refresh_token(refresh_token: str, user_manager=Depends(get_user_manager)):
    token_record = await exchange_refresh_token(refresh_token)
    if token_record is None:
        raise HTTPException(status_code=401, detail="invalid refresh token")
    user = await user_manager.get(token_record["user_id"])
    if user is None or not user.is_active or user.status != "active":
        raise HTTPException(status_code=403, detail="user inactive")
    jwt_strategy = get_jwt_strategy()
    access_token = await jwt_strategy.write_token(user)
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
        "refresh_token": refresh_token,
    }
