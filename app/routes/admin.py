import secrets
from typing import Optional

from argon2 import PasswordHasher
from fastapi import APIRouter
from fastapi import Form
from fastapi import Header
from fastapi import HTTPException
from google.cloud import firestore  # type: ignore

try:
    from app.core import CLIENTS
    from app.core import _get_firestore_client
    from app.core import _require_admin
    from app.core import logger
except Exception:
    from app.core import CLIENTS
    from app.core import _get_firestore_client
    from app.core import _require_admin
    from app.core import logger

router = APIRouter()

_PH = PasswordHasher()


@router.post("/admin/register")
def admin_register(
    client_id: str = Form(...),
    client_secret: str = Form(None),
    status: str = Form("not-activated"),
    x_admin_token: Optional[str] = Header(None),
):
    _require_admin(x_admin_token)
    if not client_secret:
        client_secret = secrets.token_urlsafe(32)

    # Create a per-client salt and store the Argon2 hash over salt+secret
    salt = secrets.token_urlsafe(16)
    if _PH is None:
        secret_hash = client_secret
    else:
        secret_hash = _PH.hash(salt + client_secret)

    db = _get_firestore_client()
    if db is not None:
        try:
            logger.info(f"admin_register: storing client {client_id} in Firestore")
            db.collection("auth_clients").document(client_id).set(
                {
                    "secret_hash": secret_hash,
                    "salt": salt,
                    "status": status,
                    "created_at": firestore.SERVER_TIMESTAMP,  # type: ignore
                }
            )
            logger.info(f"admin_register: firestore write succeeded for {client_id}")
        except Exception as exc:
            logger.warning(
                f"admin_register: firestore write failed for {client_id}: {exc}", exc_info=True
            )
            CLIENTS[client_id] = {"secret_hash": secret_hash, "salt": salt, "status": status}
    else:
        logger.info(f"admin_register: firestore not available, storing in-memory for {client_id}")
        CLIENTS[client_id] = secret_hash

    return {"client_id": client_id, "client_secret": client_secret, "status": status}


@router.post("/admin/reset")
def admin_reset(
    client_id: str = Form(...),
    new_secret: str = Form(None),
    x_admin_token: Optional[str] = Header(None),
):
    _require_admin(x_admin_token)
    if not new_secret:
        new_secret = secrets.token_urlsafe(32)

    salt = secrets.token_urlsafe(16)
    if _PH is None:
        secret_hash = new_secret
    else:
        secret_hash = _PH.hash(salt + new_secret)

    db = _get_firestore_client()
    if db is not None:
        try:
            logger.info(f"admin_reset: updating secret_hash for {client_id} in Firestore")
            doc_ref = db.collection("auth_clients").document(client_id)
            doc_ref.update(
                {"secret_hash": secret_hash, "salt": salt, "updated_at": firestore.SERVER_TIMESTAMP}
            )  # type: ignore
            logger.info(f"admin_reset: firestore update succeeded for {client_id}")
        except Exception as exc:
            logger.warning(
                f"admin_reset: firestore update failed for {client_id}: {exc}", exc_info=True
            )
            CLIENTS[client_id] = {"secret_hash": secret_hash, "salt": salt, "status": "active"}
    else:
        logger.info(f"admin_reset: firestore not available, updating in-memory for {client_id}")
        CLIENTS[client_id] = {"secret_hash": secret_hash, "salt": salt, "status": "active"}

    return {"client_id": client_id, "client_secret": new_secret}


@router.delete("/admin/clients/{client_id}")
def admin_delete(client_id: str, x_admin_token: Optional[str] = Header(None)):
    _require_admin(x_admin_token)
    db = _get_firestore_client()
    if db is not None:
        try:
            logger.info(f"admin_delete: deleting {client_id} from Firestore")
            db.collection("auth_clients").document(client_id).delete()
            logger.info(f"admin_delete: firestore delete succeeded for {client_id}")
        except Exception as exc:
            logger.warning(
                f"admin_delete: firestore delete failed for {client_id}: {exc}", exc_info=True
            )
            CLIENTS.pop(client_id, None)
    else:
        logger.info(f"admin_delete: firestore not available, removing in-memory {client_id}")
        CLIENTS.pop(client_id, None)
    return {"deleted": client_id}


@router.patch("/admin/clients/{client_id}/status")
def admin_set_status(
    client_id: str, status: str = Form(...), x_admin_token: Optional[str] = Header(None)
):
    _require_admin(x_admin_token)
    allowed = [
        "active",
        "not-activated",
        "billing-suspended",
        "abuse-suspended",
        "inactive-suspended",
        "soft-deleted",
    ]
    if status not in allowed:
        raise HTTPException(status_code=400, detail=f"invalid status; allowed: {allowed}")
    db = _get_firestore_client()
    if db is not None:
        try:
            logger.info(f"admin_set_status: updating status for {client_id} to {status}")
            db.collection("auth_clients").document(client_id).update(
                {"status": status, "updated_at": firestore.SERVER_TIMESTAMP}
            )  # type: ignore
            logger.info(f"admin_set_status: firestore update succeeded for {client_id}")
        except Exception as exc:
            logger.warning(
                f"admin_set_status: firestore update failed for {client_id}: {exc}", exc_info=True
            )
    else:
        logger.info(
            f"admin_set_status: firestore not available, updating in-memory for {client_id}"
        )
        rec = CLIENTS.get(client_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="client not found")
        # if CLIENTS holds plain secret, convert to dict
        if isinstance(rec, str):
            # Convert plain secret to salted hash
            salt = secrets.token_urlsafe(16)
            secret_hash = _PH.hash(salt + rec) if _PH is not None else rec
            CLIENTS[client_id] = {"secret_hash": secret_hash, "salt": salt, "status": status}
        else:
            CLIENTS[client_id]["status"] = status
    return {"client_id": client_id, "status": status}
