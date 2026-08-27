"""Notification feed endpoints.

Design: `web.opteryx/NOTIFICATIONS-DESIGN.md`.

Two audiences, two auth schemes, and the split is the point:

  - **The reader** is the account itself, on an ordinary bearer token. Every
    route resolves the feed from `get_authenticated_subject`, never from a
    path or query parameter, so there is no route here that can be pointed at
    another account's notifications.

  - **The writer** is another service - `control` on a grant change, `jobs` on
    a long-running query - on the same `X-Admin-Token` shared secret the admin
    routes use. This service stays the only writer to
    `clients/{client_id}/notifications`: if four services wrote there directly,
    four services would own the document shape, which is the failure
    `firestore_paths.py` exists to prevent.
"""

from typing import Any
from typing import Dict
from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from fastapi import Path
from fastapi import Query
from pydantic import BaseModel
from pydantic import Field

from app import notifications
from app.core import _require_admin
from app.core import get_authenticated_subject
from app.docs import docs_metadata
from opteryx_shared_services.logging import get_logger
from app.validation import validate_client_id

logger = get_logger()

router = APIRouter(tags=["notifications"])

# Long enough that a normal feed arrives in one request, short enough that a
# caller cannot ask this service to serialise an unbounded page.
_MAX_LIMIT = 100


class NotificationCreate(BaseModel):
    """One notification, addressed to one account.

    `client_id` is explicit and singular: this service resolves no audiences.
    A producer that wants to reach several people sends several requests, and
    a producer that wants to reach "the owners of X" resolves that itself
    against the service that owns the membership record (design doc §9).
    """

    client_id: str
    kind: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=200)
    body: str = Field("", max_length=2000)
    target: Optional[Dict[str, Any]] = None
    severity: str = "info"
    expires_at: Optional[int] = None


@router.get(
    "/notifications",
    **docs_metadata(
        summary="List notifications",
        description="The caller's own notification feed, newest first, with the unread count.",
    ),
)
def list_notifications(
    limit: int = Query(50, ge=1, le=_MAX_LIMIT),
    authorization: Optional[str] = Header(None),
):
    client_id = get_authenticated_subject(authorization)
    return notifications.list_for(client_id, limit=limit)


@router.post(
    "/notifications/{notification_id}/read",
    **docs_metadata(
        summary="Mark a notification read",
        description="Marks one of the caller's own notifications as read.",
    ),
)
def read_notification(
    notification_id: str = Path(..., min_length=1, max_length=64),
    authorization: Optional[str] = Header(None),
):
    client_id = get_authenticated_subject(authorization)
    if not notifications.mark_read(client_id, notification_id):
        raise HTTPException(status_code=404, detail="notification not found")
    return {"status": "ok"}


@router.post(
    "/notifications/{notification_id}/dismiss",
    **docs_metadata(
        summary="Dismiss a notification",
        description="Removes one of the caller's own notifications from the feed.",
    ),
)
def dismiss_notification(
    notification_id: str = Path(..., min_length=1, max_length=64),
    authorization: Optional[str] = Header(None),
):
    client_id = get_authenticated_subject(authorization)
    if not notifications.dismiss(client_id, notification_id):
        raise HTTPException(status_code=404, detail="notification not found")
    return {"status": "ok"}


@router.post(
    "/notifications/read-all",
    **docs_metadata(
        summary="Mark all notifications read",
        description="Marks every unread notification in the caller's feed as read.",
    ),
)
def read_all_notifications(authorization: Optional[str] = Header(None)):
    client_id = get_authenticated_subject(authorization)
    return {"status": "ok", "updated": notifications.mark_all_read(client_id)}


@router.post(
    "/internal/notifications",
    status_code=201,
    **docs_metadata(
        public=False,
        summary="Create a notification",
        description="Service-to-service. Writes one notification into one account's feed.",
    ),
)
def create_notification(
    payload: NotificationCreate,
    x_admin_token: Optional[str] = Header(None),
):
    _require_admin(x_admin_token)
    validate_client_id(payload.client_id)

    try:
        created = notifications.create(
            payload.client_id,
            kind=payload.kind,
            title=payload.title,
            body=payload.body,
            target=payload.target,
            severity=payload.severity,
            expires_at=payload.expires_at,
        )
    except ValueError as exc:
        # The caller is another service; a malformed notification is its bug
        # to fix, so say which field rather than returning a generic 400.
        raise HTTPException(status_code=400, detail=str(exc))

    return {"id": created["id"], "status": "created"}
