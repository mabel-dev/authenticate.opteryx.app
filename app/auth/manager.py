"""User manager wiring for FastAPI Users with Firestore backend."""

from __future__ import annotations

import os
import uuid
from datetime import datetime
from datetime import timezone
from typing import AsyncGenerator

from fastapi import Depends
from fastapi_users.exceptions import UserAlreadyExists
from fastapi_users.manager import BaseUserManager
from fastapi_users.password import PasswordHelper
from passlib.context import CryptContext

from app.auth.firestore_user_db import FirestoreUserDatabase
from app.auth.models import User
from app.email.mailersend import send_verification_email

FASTAPI_USERS_SECRET = os.environ.get("FASTAPI_USERS_SECRET", "change-me")
# Use Argon2 by default to avoid bcrypt 72-byte truncation issues and provide stronger hashing
PASSWORD_HELPER = PasswordHelper(CryptContext(schemes=["argon2"], deprecated="auto"))


class UserManager(BaseUserManager[User, uuid.UUID]):
    reset_password_token_secret = FASTAPI_USERS_SECRET
    verification_token_secret = FASTAPI_USERS_SECRET
    password_helper = PASSWORD_HELPER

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

        # Enforce email uniqueness manually because Firestore adapter is custom
        existing = await self.user_db.get_by_email(user_create.email)
        if existing is not None:
            raise UserAlreadyExists()
        return await super().create(user_create, safe=safe, **kwargs)

    async def authenticate(self, credentials):
        user = await super().authenticate(credentials)
        if user and getattr(user, "status", "active") != "active":
            return None
        # On successful password authentication, record last_authenticated_at (best-effort)
        if user:
            try:
                now = datetime.now(timezone.utc).isoformat()
                user.last_authenticated_at = now
                try:
                    await self.user_db.update(user)
                except Exception:
                    # Do not fail authentication if persisting timestamp fails
                    pass
            except Exception:
                pass
        return user

    async def hash_password(self, password: str) -> str:
        """Hash password with a truncation to 72 bytes for bcrypt compatibility.

        Bcrypt has a 72-byte input limit; passlib/bcrypt raises ValueError when
        provided longer inputs. To avoid crashing registration/login, we
        truncate the UTF-8 encoded password to 72 bytes before hashing.
        """
        # Truncate by bytes to respect bcrypt 72-byte limit
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 72:
            # Best-effort log; do not expose full password
            from orso.logging import get_logger

            logger = get_logger()
            logger.warning("Password exceeded 72 bytes and was truncated for hashing")
            password = pw_bytes[:72].decode("utf-8", errors="ignore")
        # Use fastapi-users provided password helper
        return self.password_helper.hash(password)

    async def on_after_register(self, user: User, request=None):
        # Non-blocking best-effort verification email
        try:
            await send_verification_email(user.email)
        except Exception:
            # Do not block registration if email fails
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
    # Ensure the configured password helper (argon2) is used rather than fastapi-users default
    user_manager.password_helper = PASSWORD_HELPER
    yield user_manager
