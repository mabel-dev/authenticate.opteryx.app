"""Minimal user manager without fastapi-users dependency."""

from __future__ import annotations

import os
from datetime import datetime
from datetime import timezone
from typing import AsyncGenerator

from fastapi import Depends
from passlib.context import CryptContext

from app.auth.firestore_user_db import FirestoreUserDatabase
from app.auth.models import User
from app.email.mailersend import send_verification_email

FASTAPI_USERS_SECRET = os.environ.get("FASTAPI_USERS_SECRET", "change-me")

# Use Argon2 by default
PASSWORD_CONTEXT = CryptContext(schemes=["argon2"], deprecated="auto")


class UserAlreadyExists(Exception):
    pass


class UserManager:
    reset_password_token_secret = FASTAPI_USERS_SECRET
    verification_token_secret = FASTAPI_USERS_SECRET

    def __init__(self, user_db: FirestoreUserDatabase):
        self.user_db = user_db
        self.password_context = PASSWORD_CONTEXT

    async def validate_password(self, password: str, user: User) -> None:
        if len(password) < 5:
            raise ValueError("password must be at least 5 characters")

    async def create(self, user_create, safe: bool = False, **kwargs):
        # Truncate long passwords to bcrypt's 72-byte limit before hashing
        password = getattr(user_create, "password", None)
        if password:
            pw_bytes = password.encode("utf-8")
            if len(pw_bytes) > 72:
                from orso.logging import get_logger

                logger = get_logger()
                logger.warning(
                    "Registration password exceeded 72 bytes and was truncated for hashing"
                )
                user_create.password = pw_bytes[:72].decode("utf-8", errors="ignore")

        existing = await self.user_db.get_by_email(user_create.email)
        if existing is not None:
            raise UserAlreadyExists()

        # Delegate persistence to the FirestoreUserDatabase
        return await self.user_db.create(user_create)

    async def authenticate(self, credentials):
        # credentials expected to have "username"/"password" or similar
        email = getattr(credentials, "username", None) or getattr(credentials, "email", None)
        password = getattr(credentials, "password", None)
        if not email or not password:
            return None
        user = await self.user_db.get_by_email(email)
        if not user:
            return None
        if getattr(user, "status", "active") != "active":
            return None
        hashed = getattr(user, "hashed_password", None) or getattr(user, "password", None)
        if hashed and self.password_context.verify(password, hashed):
            try:
                now = datetime.now(timezone.utc).isoformat()
                user.last_authenticated_at = now
                try:
                    await self.user_db.update(user)
                except Exception:
                    pass
            except Exception:
                pass
            return user
        return None

    async def hash_password(self, password: str) -> str:
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 72:
            from orso.logging import get_logger

            logger = get_logger()
            logger.warning("Password exceeded 72 bytes and was truncated for hashing")
            password = pw_bytes[:72].decode("utf-8", errors="ignore")
        return self.password_context.hash(password)

    async def on_after_register(self, user: User, request=None):
        try:
            await send_verification_email(user.email)
        except Exception:
            pass

    async def on_after_forgot_password(self, user: User, token: str, request=None):
        try:
            await send_verification_email(user.email, reset_token=token)
        except Exception:
            pass


async def get_user_db() -> AsyncGenerator[FirestoreUserDatabase, None]:
    yield FirestoreUserDatabase()


async def get_user_manager(user_db=Depends(get_user_db)) -> AsyncGenerator[UserManager, None]:
    user_manager = UserManager(user_db)
    yield user_manager
