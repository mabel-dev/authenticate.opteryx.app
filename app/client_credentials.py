"""Client credential (PAT) management with Argon2 hashing.

Credential-less GitHub Actions bindings live beside these in the same
collection - see app/federated_credentials.py. They carry no `secret_hash`, so
every verification path here skips them: a binding can never be presented as a
PAT, and a PAT can never be presented as a binding.

This module manages Personal Access Tokens (PATs) for machine clients:
- Argon2 password hashing for secrets
- Interactive or named credentials
- Max 365-day expiry
- Delete-based revocation
"""

from __future__ import annotations

import datetime
import secrets
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from app.core import _get_accounts_firestore_client
from app.firestore_paths import auth_token_ref
from app.firestore_paths import auth_tokens_ref

# Argon2 hasher with secure defaults
_ph = PasswordHasher()

MAX_CREDENTIAL_DAYS = 365


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def create_credential(
    client_id: str,
    credential_type: str = "interactive",
    expires_in_days: Optional[int] = 90,
    scopes: Optional[list[str]] = None,
    permissions: Optional[list[list[str]]] = None,
    description: Optional[str] = None,
) -> tuple[str, str, dict]:
    """Create a new client credential (PAT).

    Args:
        client_id: Client identifier
        credential_type: Either "interactive" or a named identifier
        expires_in_days: Days until expiry (max 365), or None for a
            credential that never expires
        scopes: Optional list of allowed scopes
        permissions: Optional list of [pattern, role] tuples
        description: Optional free text saying what the credential is for.
            Display only - it plays no part in authentication.

    Returns:
        tuple of (credential_id, plaintext_secret, credential_metadata)
    """
    if expires_in_days is not None:
        if expires_in_days > MAX_CREDENTIAL_DAYS:
            raise ValueError(f"expires_in_days cannot exceed {MAX_CREDENTIAL_DAYS}")

        if expires_in_days < 1:
            raise ValueError("expires_in_days must be at least 1")

    # Generate simple UUID-style credential ID (internal identifier only)
    import uuid

    cred_id = str(uuid.uuid4())

    # Generate secret in format: opt_{random}_01 for detectability by secret scanners
    random_suffix = secrets.token_urlsafe(32)  # 256 bits of entropy
    secret = f"opt_{random_suffix}_01"
    secret_hash = _ph.hash(secret)

    now = _now()
    expires_at = (
        now + datetime.timedelta(days=expires_in_days) if expires_in_days is not None else None
    )

    # Store in Firestore
    db = _get_accounts_firestore_client()
    doc_ref = auth_token_ref(db, client_id, cred_id)

    metadata = {
        "type": credential_type,
        # Blank collapses to None so a listing never has to tell "" from absent.
        "description": (description or "").strip() or None,
        "secret_hash": secret_hash,
        "created_at": now,
        "expires_at": expires_at,
        "scopes": scopes or [],
        "permissions": permissions or [],
        "last_used_at": None,
    }

    doc_ref.set(metadata)

    return cred_id, secret, metadata


def verify_credential(
    client_id: str,
    cred_id: str,
    secret: str,
) -> Optional[dict]:
    """Verify a client credential and return metadata if valid.

    Args:
        client_id: Client identifier
        cred_id: Credential ID
        secret: Plaintext secret to verify

    Returns:
        Credential metadata dict if valid, None otherwise
    """
    db = _get_accounts_firestore_client()
    doc_ref = auth_token_ref(db, client_id, cred_id)
    doc = doc_ref.get()

    if not doc.exists:
        return None

    data = doc.to_dict()
    secret_hash = data.get("secret_hash")
    expires_at = data.get("expires_at")

    if not secret_hash:
        return None

    # Check expiry
    if isinstance(expires_at, datetime.datetime) and expires_at < _now():
        return None

    # Verify secret with Argon2
    try:
        _ph.verify(secret_hash, secret)
    except VerifyMismatchError:
        return None
    except Exception:
        return None

    # Update last_used_at timestamp
    try:
        doc_ref.update({"last_used_at": _now()})
    except Exception:
        pass  # Non-critical

    return data


def verify_any_credential(
    client_id: str,
    secret: str,
) -> Optional[dict]:
    """Verify a secret against any active credential for a client.

    This iterates through all credentials for the client to find one that matches
    the provided secret. Used when the caller only has the secret, not the credential ID.

    Args:
        client_id: Client identifier
        secret: Plaintext secret to verify

    Returns:
        Credential metadata dict if valid, None otherwise
    """
    db = _get_accounts_firestore_client()
    creds_ref = auth_tokens_ref(db, client_id)

    now = _now()
    for doc in creds_ref.stream():
        data = doc.to_dict()
        secret_hash = data.get("secret_hash")
        expires_at = data.get("expires_at")

        if not secret_hash:
            continue

        # Check expiry
        if isinstance(expires_at, datetime.datetime) and expires_at < now:
            continue

        # Verify secret with Argon2
        try:
            _ph.verify(secret_hash, secret)
            # Match found! Update last_used_at and return
            try:
                doc.reference.update({"last_used_at": now})
            except Exception:
                pass  # Non-critical
            return data
        except VerifyMismatchError:
            continue
        except Exception:
            continue

    return None


def list_credentials(client_id: str) -> list[dict]:
    """List all active credentials for a client (without secrets).

    Args:
        client_id: Client identifier

    Returns:
        List of credential metadata dicts (excluding secret_hash)
    """
    db = _get_accounts_firestore_client()
    creds_ref = auth_tokens_ref(db, client_id)

    credentials = []
    for doc in creds_ref.stream():
        data = doc.to_dict()
        # Don't expose secret_hash
        entry = {
            "credential_id": doc.id,
            "type": data.get("type"),
            # Absent on every credential created before the field existed.
            "description": data.get("description"),
            "created_at": data.get("created_at"),
            "expires_at": data.get("expires_at"),
            "scopes": data.get("scopes", []),
            "last_used_at": data.get("last_used_at"),
        }

        # Federated bindings (app/federated_credentials.py) share this
        # collection: they are credentials on the same client, just proved by
        # a workload's OIDC token instead of a stored secret. Surface what each
        # one is bound to, otherwise the only way to tell an operator which
        # repository or service account a listed credential trusts is to read
        # Firestore.
        provider = data.get("provider")
        if provider:
            entry["provider"] = provider
            entry["subject"] = data.get("subject")
            entry["label"] = data.get("label")
            entry["constraints"] = data.get("constraints") or {}

        credentials.append(entry)

    return credentials


def revoke_credential(client_id: str, cred_id: str) -> bool:
    """Revoke a credential by deleting its document.

    Args:
        client_id: Client identifier
        cred_id: Credential ID to revoke

    Returns:
        True if credential was found and deleted, False if not found
    """
    db = _get_accounts_firestore_client()
    doc_ref = auth_token_ref(db, client_id, cred_id)
    doc = doc_ref.get()

    if not doc.exists:
        return False

    doc_ref.delete()
    return True


def cleanup_expired_credentials(client_id: str) -> int:
    """Delete all expired credentials for a client (housekeeping).

    Args:
        client_id: Client identifier

    Returns:
        Number of credentials deleted
    """
    db = _get_accounts_firestore_client()
    creds_ref = auth_tokens_ref(db, client_id)

    now = _now()
    count = 0
    batch = db.batch()

    for doc in creds_ref.stream():
        data = doc.to_dict()
        expires_at = data.get("expires_at")
        if isinstance(expires_at, datetime.datetime) and expires_at < now:
            batch.delete(doc.reference)
            count += 1

    if count > 0:
        batch.commit()

    return count
