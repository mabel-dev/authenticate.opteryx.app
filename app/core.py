import hmac
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import HTTPException

import orjson
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from google.cloud import firestore  # type: ignore
from orso.logging import get_logger, set_log_name

# Setup logger
set_log_name("opteryx-auth")
logger = get_logger()
logger.setLevel(5)

# Attempts to load clients from ENV or default

def _load_clients() -> dict:
    env = os.environ.get("AUTH_CLIENTS_JSON")
    if env:
        try:
            return orjson.loads(env)
        except Exception:
            pass
    # fallback
    return {"m2m-client": "secret123"}

_PH = PasswordHasher()


def _check_client_secret_hash(secret_hash: str, provided: str) -> bool:
    if _PH is not None:
        try:
            return _PH.verify(secret_hash, provided)
        except VerifyMismatchError:
            return False
        except Exception:
            return False
    try:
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
        data = {"secret_hash": CLIENTS[client_id], "status": "active"}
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
