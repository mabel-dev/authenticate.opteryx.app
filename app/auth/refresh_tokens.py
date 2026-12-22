"""Refresh token persistence and rotation in Firestore.

This module manages refresh tokens using:
- JWT tokens with jti (unique token id) and seq (sequence number) claims
- Firestore documents at clients/{client_id}/refresh_tokens/{jti}
- In-document sequence tracking (incremented atomically on rotation)
- Delete-based revocation (no flags)
- Reuse detection (seq mismatch triggers full revocation)
"""

from __future__ import annotations

import datetime
import uuid
from typing import Optional

import jwt
from jwt import PyJWTError

from app.core import _get_accounts_firestore_client
from app.core import _get_firestore_client
from app.firestore_paths import refresh_token_ref
from app.firestore_paths import refresh_tokens_ref
from app.keys import ensure_key_for_date
from app.keys import get_private_pem_for_date
from app.keys import public_pem_for_date

# Session length is fixed at issue time and never extended by rotation.
REFRESH_TTL_DAYS = 28  # "remember me" sessions
REFRESH_TTL_HOURS = 16  # default sessions
AUDIENCE = "opteryx"


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _expiry(remember_me: bool = False) -> datetime.datetime:
    if remember_me:
        return _now() + datetime.timedelta(days=REFRESH_TTL_DAYS)
    return _now() + datetime.timedelta(hours=REFRESH_TTL_HOURS)


def create_refresh_token(
    username: str,
    idp: str = "credentials",
    device_metadata: Optional[dict] = None,
    remember_me: bool = False,
    session_id: Optional[str] = None,
) -> tuple[str, int]:
    """Create a new refresh token JWT and store metadata in Firestore.

    Args:
        username: User identifier
        idp: Identity provider (google/microsoft/credentials)
        device_metadata: Optional device/browser info
        remember_me: Issue a 28-day session instead of the 16-hour default
        session_id: The session's id (`jti`), when the caller also puts it in the
            access token it mints alongside

    Returns:
        tuple of (refresh_token_jwt, expires_in_seconds)
    """
    jti = session_id or str(uuid.uuid4())
    now = _now()
    exp = _expiry(remember_me)

    # Store metadata in Firestore first
    db = _get_accounts_firestore_client()
    doc_ref = refresh_token_ref(db, username, jti)

    doc_ref.set(
        {
            "sequence-id": 0,  # Initial sequence
            "issued-at": now,
            "expires-at": exp,
            "remember-me": remember_me,
            "device-metadata": device_metadata or {},
            "idp": idp,
        }
    )

    # Mint JWT with jti and sequence
    kid = ensure_key_for_date(now.date())
    private_pem = get_private_pem_for_date(kid)
    if not private_pem:
        raise RuntimeError("signing key not available")

    payload = {
        "sub": username,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "token_type": "refresh",
        "jti": jti,
        "seq": 0,  # Initial sequence
    }

    token = jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
    expires_in = int((exp - now).total_seconds())

    return token, expires_in


def create_oauth_refresh_token(
    sub: str, client_id: str, scope: str, now: Optional[datetime.datetime] = None
) -> tuple[str, datetime.datetime]:
    """Create an OAuth-style refresh token (opaque) and persist to `oauth_refresh_tokens`.

    This mirrors the previous inline behavior in `app/routes/oauth.py` so all oauth refresh
    tokens are minted in one place.
    Returns (refresh_token, expires_at)
    """
    import secrets

    now = now or _now()
    expires = now + datetime.timedelta(days=30)

    refresh_token = secrets.token_urlsafe(64)

    db = _get_firestore_client()
    db.collection("oauth_refresh_tokens").document(refresh_token).set(
        {
            "refresh_token": refresh_token,
            "sub": sub,
            "client_id": client_id,
            "scope": scope or "",
            "created_at": now,
            "expires_at": expires,
            "revoked": False,
        }
    )

    return refresh_token, expires


def rotate_refresh_token(refresh_token: str) -> tuple[str, dict]:
    """Exchange a refresh token for a new one (atomic rotation with sequence check).

    Args:
        refresh_token: The JWT refresh token to rotate

    Returns:
        tuple of (new_refresh_token_jwt, user_data_dict)

    Raises:
        ValueError: If token is invalid, expired, revoked, or reused
    """
    # Decode and validate JWT
    try:
        header = jwt.get_unverified_header(refresh_token)
        kid = header.get("kid")
        pub_pem = public_pem_for_date(kid)
        if not pub_pem:
            raise ValueError("signing key not found")

        payload = jwt.decode(refresh_token, pub_pem, algorithms=["RS256"], audience=AUDIENCE)
    except PyJWTError as e:
        raise ValueError(f"invalid token: {e}")

    username = payload.get("sub")
    jti = payload.get("jti")
    seq_in_token = payload.get("seq")
    token_type = payload.get("token_type")

    if not username or not jti or seq_in_token is None:
        raise ValueError("malformed token payload")

    if token_type != "refresh":
        raise ValueError("not a refresh token")

    # Read document, verify sequence, and update
    db = _get_accounts_firestore_client()
    doc_ref = refresh_token_ref(db, username, jti)

    from opteryx_shared_services.logging import get_logger

    logger = get_logger()
    logger.info(
        f"rotate_refresh_token: starting for username={username}, jti={jti}, seq={seq_in_token}"
    )

    # Read the document
    doc = doc_ref.get()

    if not doc.exists:
        # Token has been deleted (revoked)
        logger.warning(f"rotate_refresh_token: token not found (revoked) - jti={jti}")
        raise ValueError("token revoked")

    data = doc.to_dict()
    seq_in_doc = data.get("sequence-id", 0)
    expires_at = data.get("expires-at")

    logger.info(
        f"rotate_refresh_token: current seq_in_doc={seq_in_doc}, seq_in_token={seq_in_token}, jti={jti}"
    )

    # Check expiry
    if isinstance(expires_at, datetime.datetime) and expires_at < _now():
        logger.warning(f"rotate_refresh_token: token expired - jti={jti}, expires_at={expires_at}")
        raise ValueError("token expired")

    # Reuse detection: seq must match
    if seq_in_doc != seq_in_token:
        # REUSE DETECTED - compromised token
        # Delete ALL refresh tokens for this user
        logger.error(
            f"rotate_refresh_token: REUSE DETECTED - seq_in_doc={seq_in_doc}, seq_in_token={seq_in_token}, jti={jti}, username={username}"
        )
        _revoke_all_user_tokens(username)
        raise ValueError("token reuse detected - all tokens revoked")

    # Increment sequence in-document
    new_seq = seq_in_doc + 1
    doc_ref.update({"sequence-id": new_seq})
    logger.info(f"rotate_refresh_token: updated seq to {new_seq} for jti={jti}")

    doc_data = data

    # Mint new JWT with incremented sequence.
    # The session end is fixed at first login, so the new token carries the stored
    # expires-at rather than a fresh window -- otherwise the token advertises a
    # lifetime the expiry check above will not honour.
    now = _now()
    if isinstance(expires_at, datetime.datetime):
        exp = expires_at
    else:
        exp = _expiry(bool(data.get("remember-me")))
    kid = ensure_key_for_date(now.date())
    private_pem = get_private_pem_for_date(kid)
    if not private_pem:
        raise RuntimeError("signing key not available")

    new_payload = {
        "sub": username,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "token_type": "refresh",
        "jti": jti,  # Same jti, new seq
        "seq": new_seq,
    }

    new_token = jwt.encode(new_payload, private_pem, algorithm="RS256", headers={"kid": kid})

    user_data = {
        "username": username,
        "idp": doc_data.get("idp"),
        "device_metadata": doc_data.get("device-metadata", {}),
        "session_id": jti,
        "sudo_until": doc_data.get("sudo-until"),
    }

    return new_token, user_data


def revoke_refresh_token(username: str, jti: str) -> None:
    """Revoke a specific refresh token by deleting its document.

    Args:
        username: User identifier
        jti: Token ID to revoke
    """
    db = _get_accounts_firestore_client()
    doc_ref = refresh_token_ref(db, username, jti)
    doc_ref.delete()


def _revoke_all_user_tokens(username: str) -> None:
    """Revoke all refresh tokens for a user (compromise scenario).

    Args:
        username: User identifier
    """
    db = _get_accounts_firestore_client()
    tokens_ref = refresh_tokens_ref(db, username)

    # Delete all documents in batch
    batch = db.batch()
    for doc in tokens_ref.stream():
        batch.delete(doc.reference)
    batch.commit()


def list_user_refresh_tokens(username: str) -> list[dict]:
    """List all active refresh tokens for a user (admin/debugging).

    Args:
        username: User identifier

    Returns:
        List of token metadata dicts
    """
    db = _get_accounts_firestore_client()
    tokens_ref = refresh_tokens_ref(db, username)

    tokens = []
    for doc in tokens_ref.stream():
        data = doc.to_dict()
        tokens.append(
            {
                "jti": doc.id,
                "sequence-id": data.get("sequence-id"),
                "issued-at": data.get("issued-at"),
                "expires-at": data.get("expires-at"),
                "idp": data.get("idp"),
                "device-metadata": data.get("device-metadata", {}),
            }
        )

    return tokens
