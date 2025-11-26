import hmac
import os
import time
from typing import Optional

import orjson
import base64
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException
from google.cloud import firestore  # type: ignore
from orso.logging import get_logger
from orso.logging import set_log_name

# Setup logger
set_log_name("opteryx-auth")
logger = get_logger()
logger.setLevel(5)

# Attempts to load clients from ENV or default


def _load_clients() -> dict:
    """Load clients from AUTH_CLIENTS_JSON environment variable.

    Convert plain-secret mapping into a mapping of client_id -> {"secret_hash":..., "salt":..., "status":...}
    so that downstream code can always rely on a consistent record format.
    """
    env = os.environ.get("AUTH_CLIENTS_JSON")
    if env:
        try:
            raw = orjson.loads(env)
            clients: dict = {}
            for cid, secret in raw.items():
                # generate a random salt per client and store hash of salt+secret
                salt = secrets.token_urlsafe(16)
                secret_hash = _PH.hash(salt + str(secret))
                clients[cid] = {"secret_hash": secret_hash, "salt": salt, "status": "active"}
            return clients
        except Exception:
            pass
    # fallback: use a single dev client with salted hash
    salt = secrets.token_urlsafe(16)
    secret_hash = _PH.hash(salt + "secret123")
    return {"m2m-client": {"secret_hash": secret_hash, "salt": salt, "status": "active"}}


_PH = PasswordHasher()


def _check_client_secret_hash(secret_hash: str, provided: str, salt: Optional[str] = None) -> bool:
    # If argon2 is present, try to verify. If a salt is provided, we expect the secret_hash
    # to be `argon2.hash` of `salt + secret`.
    if _PH is not None:
        try:
            if salt:
                return _PH.verify(secret_hash, salt + str(provided))
            return _PH.verify(secret_hash, str(provided))
        except VerifyMismatchError:
            return False
        except Exception:
            return False
    try:
        # fallback to constant-time compare of raw strings (not recommended)
        if salt:
            return hmac.compare_digest(str(secret_hash), str(salt + provided))
        return hmac.compare_digest(str(secret_hash), str(provided))
    except Exception:
        return False


def _detect_project() -> Optional[str]:
    project = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if project:
        return project
    try:
        import google.auth

        _, proj = google.auth.default()
        if proj:
            return proj
    except Exception:
        pass
    return None


_CLIENT_CACHE: dict = {}
_CLIENT_CACHE_TTL = int(os.environ.get("CLIENT_CACHE_TTL", "60"))


def _get_firestore_client():
    try:
        project = _detect_project()
        logger.info(f"_get_firestore_client: resolved GCP project={project}")
        db = firestore.Client(project=project) if project else firestore.Client()
        return db
    except Exception as exc:
        logger.warning(f"_get_firestore_client: failed to create client: {exc}")
        return None


def _get_client_record(client_id: str) -> Optional[dict]:
    now = time.time()
    entry = _CLIENT_CACHE.get(client_id)
    if entry and now - entry[1] < _CLIENT_CACHE_TTL:
        return entry[0]

    db = _get_firestore_client()
    if db is not None:
        try:
            doc = db.collection("auth_clients").document(client_id).get()
            if doc.exists:
                data = doc.to_dict()
                _CLIENT_CACHE[client_id] = (data, now)
                return data
        except Exception:
            logger.warning(
                f"_get_client_record: firestore get failed for {client_id}", exc_info=True
            )

    if CLIENTS and client_id in CLIENTS:
        # CLIENTS can be loaded as mapping of client -> {secret_hash, salt, status}
        rec = CLIENTS.get(client_id)
        if isinstance(rec, dict):
            data = rec
        else:
            # legacy string case (fallback), convert to dict with generated salt
            salt = secrets.token_urlsafe(16)
            secret_hash = _PH.hash(salt + str(rec)) if _PH is not None else rec
            data = {"secret_hash": secret_hash, "salt": salt, "status": "active"}
        _CLIENT_CACHE[client_id] = (data, now)
        return data
    return None


def _require_admin(token: Optional[str]) -> None:
    admin_token = os.environ.get("AUTH_ADMIN_TOKEN")
    if not admin_token:
        raise HTTPException(status_code=403, detail="admin actions not permitted")
    if not token or not hmac.compare_digest(str(token), str(admin_token)):
        raise HTTPException(status_code=403, detail="invalid admin token")


# Expose clients mapping and constant KID
CLIENTS = _load_clients()
KID = "dev-key-1"

__all__ = [
    "logger",
    "CLIENTS",
    "KID",
    "_check_client_secret_hash",
    "_get_client_record",
    "_get_firestore_client",
    "_detect_project",
]
