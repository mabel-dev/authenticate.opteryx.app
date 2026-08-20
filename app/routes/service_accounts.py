"""Service account management endpoints.

Self-service machine principals: a user creates one, grants it access in
policy.opteryx, and attaches credentials to it through the existing
`/clients/{client_id}/credentials` and `/clients/{client_id}/federated-credentials`
endpoints, which accept the owner as well as the client itself.
"""

from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from fastapi import Path
from pydantic import BaseModel
from pydantic import Field

from app import service_accounts
from app.core import _require_admin
from app.core import get_authenticated_subject
from app.docs import docs_metadata
from app.logging_utils import get_logger
from app.validation import CLIENT_ID_PATTERN

logger = get_logger()

router = APIRouter(tags=["service accounts"])

# reason -> HTTP status. Creation failures are the caller's to fix, and they
# are already authenticated as themselves, so unlike the token endpoint there
# is nothing to be gained by making them indistinguishable.
_ERROR_STATUS = {
    "billing_required": 402,
    "plan_limit": 402,
    "name_taken": 409,
    # 503, not 500: nothing is broken, the billing service is unreachable and
    # the right response is to try again.
    "billing_unavailable": 503,
}


class CreateServiceAccountRequest(BaseModel):
    client_id: str = Field(
        ...,
        description=(
            "The name, which becomes the principal string policies are written "
            "against. Shares one namespace with every other account, so it is "
            "first-come: 4-32 characters, starting with a letter, then letters, "
            "digits, underscores or hyphens."
        ),
    )
    description: Optional[str] = Field(
        None, description="Free text, for your own benefit. Not used for anything."
    )

    model_config = {
        "json_schema_extra": {
            "example": {"client_id": "scanbot", "description": "SAST/SCA scan uploads"}
        }
    }


class ServiceAccountResponse(BaseModel):
    client_id: str
    owner: str
    description: str | None = None
    status: str = "active"
    created_at: str | None = None


def _require_owner(client_id: str, authorization: Optional[str], x_admin_token: Optional[str]):
    """Resolve a service account the caller is allowed to manage."""
    from app.core import _get_client_record

    subject = None
    if x_admin_token:
        _require_admin(x_admin_token)
    else:
        subject = get_authenticated_subject(authorization)

    record = _get_client_record(client_id)
    if not service_accounts.is_service_account(record):
        raise HTTPException(status_code=404, detail="service account not found")

    if subject is not None and record.get("owner") != subject:
        # Same answer as a missing one: which names are taken is already
        # discoverable at creation time, but who owns them is not.
        raise HTTPException(status_code=404, detail="service account not found")

    return record


def _serialize(client_id: str, record: dict) -> dict:
    created_at = record.get("created_at")
    return {
        "client_id": client_id,
        "owner": record.get("owner"),
        "description": record.get("description"),
        "status": record.get("status", "active"),
        "created_at": created_at.isoformat() if created_at else None,
    }


@router.post(
    "/service-accounts",
    response_model=ServiceAccountResponse,
    **docs_metadata(
        summary="Create a service account",
        description=(
            "Creates a machine principal owned by the caller. Requires an active "
            "billing account; the service account is billed to it."
        ),
    ),
)
async def create_service_account(
    request: CreateServiceAccountRequest,
    authorization: Optional[str] = Header(None),
):
    """Create a service account owned by the caller."""
    owner = get_authenticated_subject(authorization)

    client_id = request.client_id.strip()
    if not CLIENT_ID_PATTERN.match(client_id):
        raise HTTPException(
            status_code=400,
            detail=(
                "client_id must be 4-32 characters, start with a letter, and contain "
                "only letters, digits, underscores or hyphens"
            ),
        )

    try:
        record = await service_accounts.create_service_account(
            owner=owner,
            client_id=client_id,
            description=request.description,
            authorization=authorization,
        )
    except service_accounts.ServiceAccountError as exc:
        raise HTTPException(status_code=_ERROR_STATUS.get(exc.reason, 400), detail=str(exc))

    return _serialize(client_id, record)


@router.get(
    "/service-accounts",
    response_model=list[ServiceAccountResponse],
    **docs_metadata(
        summary="List your service accounts",
        description="Lists every service account owned by the caller.",
    ),
)
async def list_service_accounts(authorization: Optional[str] = Header(None)):
    """List the caller's service accounts."""
    owner = get_authenticated_subject(authorization)

    return [
        _serialize(account["client_id"], account)
        for account in await service_accounts.list_service_accounts(owner)
    ]


@router.get("/service-accounts/{client_id}", response_model=ServiceAccountResponse)
async def get_service_account(
    client_id: str = Path(..., description="Service account identifier"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Fetch one service account the caller owns."""
    record = _require_owner(client_id, authorization, x_admin_token)

    return _serialize(client_id, record)


@router.delete("/service-accounts/{client_id}")
async def delete_service_account(
    client_id: str = Path(..., description="Service account identifier"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Delete a service account and every credential attached to it.

    Its grants in the policy store are not touched - they are policy.opteryx's
    records, written against a principal string, and this service does not get
    to delete another service's data. Deleting the account does stop anything
    authenticating as it, so the leftover grants apply to nobody; releasing the
    name lets someone else take it, and a new account with the same name would
    inherit them. Revoke the grants first if that matters.
    """
    _require_owner(client_id, authorization, x_admin_token)

    deleted = await service_accounts.delete_service_account(client_id, authorization=authorization)
    if not deleted:
        raise HTTPException(status_code=404, detail="service account not found")

    logger.info(f"delete_service_account: {client_id} deleted")

    return {"status": "deleted", "client_id": client_id}
