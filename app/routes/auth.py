from __future__ import annotations

import os
import secrets
import uuid
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Request
from fastapi.responses import RedirectResponse
from fastapi_users import FastAPIUsers
from fastapi_users.authentication import AuthenticationBackend
from fastapi_users.authentication import BearerTransport
from fastapi_users.exceptions import UserAlreadyExists
from httpx_oauth.clients.google import GoogleOAuth2

from app import secret_store
from app.auth.manager import get_user_manager
from app.auth.models import User
from app.auth.models import UserCreate
from app.auth.models import UserRead
from app.auth.models import UserUpdate
from app.auth.refresh_tokens import create_refresh_token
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
    user_manager=Depends(get_user_manager),
    client: GoogleOAuth2 = Depends(_google_client),
):
    redirect_uri = str(request.url_for("google_callback"))
    if request.headers.get("X-Forwarded-Proto") == "https" and redirect_uri.startswith("http://"):
        redirect_uri = redirect_uri.replace("http://", "https://", 1)
    token = await client.get_access_token(code, redirect_uri=redirect_uri)
    user_info = await client.get_id_email(token["access_token"])
    account_id = user_info.get("id")
    email = user_info.get("email")
    if not account_id or not email:
        raise HTTPException(status_code=400, detail="unable to fetch google profile")

    existing = await user_manager.user_db.get_by_oauth_account("google", account_id)
    if existing is None:
        existing = await user_manager.user_db.get_by_email(email)

    if existing is None:
        create = UserCreate(
            email=email, password=secrets.token_urlsafe(12), is_active=True, is_verified=True
        )
        create.providers = [{"provider": "google", "account_id": account_id}]
        try:
            existing = await user_manager.create(create, safe=True)
        except UserAlreadyExists:
            existing = await user_manager.user_db.get_by_email(email)
    else:
        # ensure provider linkage exists
        providers = existing.providers or []
        if not any(
            p.get("provider") == "google" and p.get("account_id") == account_id for p in providers
        ):
            providers.append({"provider": "google", "account_id": account_id})
            existing.providers = providers
            await user_manager.user_db.update(existing)

    if existing.status != "active" or not existing.is_active:
        raise HTTPException(status_code=403, detail="user is not active")

    jwt_strategy = get_jwt_strategy()
    access_token = await jwt_strategy.write_token(existing)
    refresh_token, refresh_expires = await create_refresh_token(existing.id)

    base_url = str(request.base_url).rstrip("/")
    if request.headers.get("X-Forwarded-Proto") == "https" and base_url.startswith("http://"):
        base_url = base_url.replace("http://", "https://", 1)

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
        "refresh_token": refresh_token,
        "refresh_expires_in": int(refresh_expires.total_seconds()),
        "issuer": base_url,
    }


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
