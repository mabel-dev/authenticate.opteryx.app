from typing import Optional

from fastapi import APIRouter
from fastapi import Form
from fastapi import Header
from fastapi import HTTPException
from google.cloud import firestore
from opteryx_shared_services.logging import get_logger

from app.core import _get_accounts_firestore_client
from app.core import _require_admin
from app.docs import docs_metadata
from app.firestore_paths import client_ref

logger = get_logger()

router = APIRouter(prefix="/v1/admin", tags=["administration"])


@router.patch(
    "/clients/{client_id}/status",
    **docs_metadata(
        public=False,
        summary="Update client status",
        description="Administrative endpoint for suspending, activating, or soft-deleting a client record.",
    ),
)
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
    db = _get_accounts_firestore_client()
    logger.info(f"admin_set_status: updating status for {client_id} to {status}")
    client_ref(db, client_id).update(
        {"status": status, "updated_at": firestore.SERVER_TIMESTAMP}
    )  # type: ignore
    logger.info(f"admin_set_status: firestore update succeeded for {client_id}")
