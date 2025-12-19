"""User manager wiring for FastAPI Users with Firestore backend."""

from __future__ import annotations

import os
import uuid
from typing import AsyncGenerator

from fastapi import Depends
from fastapi_users.exceptions import UserAlreadyExists
from fastapi_users.manager import BaseUserManager
from fastapi_users.password import PasswordHelper

from app.auth.firestore_user_db import FirestoreUserDatabase
from app.auth.models import User
from app.email.mailersend import send_verification_email

FASTAPI_USERS_SECRET = os.environ.get("FASTAPI_USERS_SECRET", "change-me")
PASSWORD_HELPER = PasswordHelper()


class UserManager(BaseUserManager[User, uuid.UUID]):
    reset_password_token_secret = FASTAPI_USERS_SECRET
    verification_token_secret = FASTAPI_USERS_SECRET
    password_helper = PASSWORD_HELPER

    async def validate_password(self, password: str, user: User) -> None:
        if len(password) < 5:
            raise ValueError("password must be at least 5 characters")

    async def create(self, user_create, safe: bool = False, **kwargs):
        # Enforce email uniqueness manually because Firestore adapter is custom
        existing = await self.user_db.get_by_email(user_create.email)
        if existing is not None:
            raise UserAlreadyExists()
        return await super().create(user_create, safe=safe, **kwargs)

    async def authenticate(self, credentials):
        user = await super().authenticate(credentials)
        if user and getattr(user, "status", "active") != "active":
            return None
        return user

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
    yield UserManager(user_db)

