"""Refresh token persistence in Firestore."""

from __future__ import annotations

import datetime
import secrets
import uuid
from typing import Optional

from app.core import _get_firestore_client

REFRESH_TTL_DAYS = 30
_COLLECTION = "user_refresh_tokens"


def _collection():
    return _get_firestore_client().collection(_COLLECTION)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _expiry() -> datetime.datetime:
    return _now() + datetime.timedelta(days=REFRESH_TTL_DAYS)


async def create_refresh_token(user_id: uuid.UUID):
    token = secrets.token_urlsafe(48)
    expires_at = _expiry()
    _collection().document(token).set(
        {
            "user_id": str(user_id),
            "expires_at": expires_at,
            "revoked": False,
            "created_at": _now(),
        }
    )
    return token, datetime.timedelta(days=REFRESH_TTL_DAYS)


async def exchange_refresh_token(refresh_token: str) -> Optional[dict]:
    doc = _collection().document(refresh_token).get()
    if not doc.exists:
        return None
    data = doc.to_dict() or {}
    if data.get("revoked"):
        return None
    expires_at = data.get("expires_at")
    try:
        if isinstance(expires_at, datetime.datetime) and expires_at < _now():
            return None
    except Exception:
        return None
    return {"user_id": uuid.UUID(data["user_id"])}

