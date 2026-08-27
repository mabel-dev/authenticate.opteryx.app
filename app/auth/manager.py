"""Minimal user manager without fastapi-users dependency."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime
from datetime import timezone
from typing import AsyncGenerator

from fastapi import Depends

from app.auth.firestore_user_db import FirestoreUserDatabase
from app.auth.models import User
from app.email.mailersend import send_verification_email

FASTAPI_USERS_SECRET = os.environ.get("FASTAPI_USERS_SECRET", "change-me")

DEFAULT_PBKDF2_ITERS = 200_000
SALT_BYTES = 16


class UserAlreadyExists(Exception):
    pass


class UserManager:
    reset_password_token_secret = FASTAPI_USERS_SECRET
    verification_token_secret = FASTAPI_USERS_SECRET

    def __init__(self, user_db: FirestoreUserDatabase):
        self.user_db = user_db

    def _hash_pbkdf2(self, password: str) -> str:
        salt = secrets.token_hex(SALT_BYTES)
        iters = DEFAULT_PBKDF2_ITERS
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), iters)
        return f"{salt}${iters}${dk.hex()}"

    def _verify_pbkdf2(self, stored: str, password: str) -> bool:
        try:
            parts = stored.split("$")
            if len(parts) != 3:
                return False
            salt_hex, iters_s, hash_hex = parts
            iters = int(iters_s)
            dk = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iters
            )
            return secrets.compare_digest(dk.hex(), hash_hex)
        except Exception:
            return False

    async def validate_password(self, password: str, user: User) -> None:
        if len(password) < 5:
            raise ValueError("password must be at least 5 characters")

    async def create(self, user_create, safe: bool = False, **kwargs):
        # Truncate long passwords to bcrypt's 72-byte limit before hashing
        password = getattr(user_create, "password", None)
        if password:
            pw_bytes = password.encode("utf-8")
            if len(pw_bytes) > 72:
                from opteryx_shared_services.logging import get_logger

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
        if hashed and self._verify_pbkdf2(hashed, password):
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
            from opteryx_shared_services.logging import get_logger

            logger = get_logger()
            logger.warning("Password exceeded 72 bytes and was truncated for hashing")
            password = pw_bytes[:72].decode("utf-8", errors="ignore")
        return self._hash_pbkdf2(password)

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
