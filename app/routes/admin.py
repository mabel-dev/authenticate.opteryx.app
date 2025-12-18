import secrets
from typing import List
from typing import Optional

from argon2 import PasswordHasher
from fastapi import APIRouter
from fastapi import Form
from fastapi import Header
from fastapi import HTTPException
from google.cloud import firestore
from orso.logging import get_logger

from app.core import _get_firestore_client
from app.core import _require_admin
from app.validation import validate_client_id
from app.validation import validate_client_id_for_registration
from app.validation import validate_scopes
from app.validation import validate_worker

logger = get_logger()

router = APIRouter(prefix="/v1/admin", tags=["administration"])

_PH = PasswordHasher()


@router.post("/register")
def admin_register(
    client_id: str = Form(...),
    client_secret: str = Form(...),
    status: str = Form("active"),
    scopes: Optional[str] = Form(None),
    redirect_uris: Optional[str] = Form(None),
    worker: Optional[str] = Form(None),
    x_admin_token: Optional[str] = Header(None),
):
    _require_admin(x_admin_token)

    # Validate inputs
    validate_client_id_for_registration(client_id)
    validate_scopes(scopes)
    validate_worker(worker)
    
    # Validate status
    allowed_statuses = [
        "active",
        "not-activated",
        "billing-suspended",
        "abuse-suspended",
        "inactive-suspended",
        "soft-deleted",
    ]
    if status not in allowed_statuses:
        raise HTTPException(
            status_code=422,
            detail=f"invalid status '{status}'; allowed: {allowed_statuses}"
        )

    # Create a per-client salt and store the Argon2 hash over salt+secret
    salt = secrets.token_urlsafe(16)
    secret_hash = _PH.hash(salt + client_secret)

    db = _get_firestore_client()

    # Check whether client already exists
    doc_ref = db.collection("auth_clients").document(client_id)
    existing = doc_ref.get()
    if existing and getattr(existing, "exists", False):
        raise HTTPException(status_code=409, detail=f"client already exists: {client_id}")

    # Parse incoming scopes string into a list (comma-separated)
    scopes_list: List[str] = []
    if scopes:
        scopes_list = [s.strip() for s in scopes.split(",") if s.strip()]

    # Parse optional redirect_uris string into a list (comma-separated)
    redirect_uris_list: List[str] = []
    if redirect_uris:
        redirect_uris_list = [s.strip() for s in redirect_uris.split(",") if s.strip()]

    logger.info(f"admin_register: storing client {client_id} in Firestore")
    # store additional 'scopes' field
    doc_ref.set(
        {
            "secret_hash": secret_hash,
            "salt": salt,
            "status": status,
            "scopes": scopes_list,
            "worker": worker or "",
            "redirect_uris": redirect_uris_list,
            "created_at": firestore.SERVER_TIMESTAMP,
        }
    )
    logger.info(f"admin_register: firestore write succeeded for {client_id}")

    # Return the client_secret so the caller knows what to use for authentication
    return {
        "client_id": client_id,
        "client_secret": client_secret,
        "status": status,
    }


@router.post("/reset")
def admin_reset(
    client_id: str = Form(...),
    new_secret: str = Form(...),
    x_admin_token: Optional[str] = Header(None),
):
    _require_admin(x_admin_token)

    # Validate client_id
    validate_client_id(client_id)

    salt = secrets.token_urlsafe(16)
    if _PH is None:
        secret_hash = new_secret
    else:
        secret_hash = _PH.hash(salt + new_secret)

    db = _get_firestore_client()

    logger.info(f"admin_reset: updating secret_hash for {client_id} in Firestore")
    doc_ref = db.collection("auth_clients").document(client_id)
    doc_ref.update(
        {
            "secret_hash": secret_hash,
            "salt": salt,
            "updated_at": firestore.SERVER_TIMESTAMP,
        }
    )  # type: ignore
    logger.info(f"admin_reset: firestore update succeeded for {client_id}")

    # Return the new secret so the caller knows what to use for authentication
    return {
        "client_id": client_id,
        "client_secret": new_secret,
    }


@router.patch("/clients/{client_id}/status")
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
    logger.info(f"admin_set_status: updating status for {client_id} to {status}")
    db.collection("auth_clients").document(client_id).update(
        {"status": status, "updated_at": firestore.SERVER_TIMESTAMP}
    )  # type: ignore
    logger.info(f"admin_set_status: firestore update succeeded for {client_id}")
