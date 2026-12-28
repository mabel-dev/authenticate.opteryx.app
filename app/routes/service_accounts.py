"""Service account management endpoints.

Self-service machine principals: a user creates one, grants it access in
policy.opteryx, and attaches credentials to it through the existing
`/clients/{client_id}/credentials` and `/clients/{client_id}/federated-credentials`
endpoints, which accept the creator as well as the client itself.

Three different permissions, on purpose - see `app/service_accounts.py` for
why the fields they read are separate:

  - READ (list, get, patch): any active member of the billing account. Seeing
    a machine identity, and keeping its contact current, is maintenance.
  - MANAGE (delete, and credentials in `routes/credentials.py`): a
    `billing_admin`, or the creator while they are still on the account and
    still own the workspace it is named after, if any
    (`service_accounts.may_manage`). Minting a credential is acquiring that account's
    grants, so this is the boundary that stops billing membership from
    becoming data access.
  - REPORT (the CSV): `billing_admin` only. It is a full map of every machine
    identity on the account and every credential that can become one, which
    is a different object from any single row - the same reasoning that makes
    policy.opteryx's effective-permissions export owner-only rather than
    admin-visible.
"""

import csv
import io
from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from fastapi import Path
from fastapi import Response
from pydantic import BaseModel
from pydantic import Field

from app import service_accounts
from app.core import _list_billing_admins
from app.core import _lookup_billing_membership
from app.core import _lookup_membership_in_account
from app.core import _require_admin
from app.core import get_authenticated_subject
from app.docs import docs_metadata
from opteryx_shared_services.logging import get_logger
from opteryx_shared_services.usernames import InvalidUsername
from opteryx_shared_services.usernames import validate_username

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
    "catalog_unavailable": 503,
    "not_found": 404,
    "invalid_contact": 400,
}


class CreateServiceAccountRequest(BaseModel):
    client_id: str = Field(
        ...,
        description=(
            "The name, which becomes the principal string policies are written "
            "against. Shares one namespace with every other account, so it is "
            "first-come and case-insensitive: 4-64 characters, starting with a "
            "letter, then letters, digits or underscores. Stored lowercase. A name "
            "that starts with a workspace's name and an underscore is kept for that "
            "workspace's owners."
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
    account_id: str | None = None
    created_by: str | None = None
    # The named contact, verbatim. May name someone no longer on the account -
    # `contact_stale` is how you tell, and `contact_fallback` is who to ask
    # instead. Surfaced rather than smoothed over: "the person responsible for
    # this bot has left" is a finding, not a rendering problem.
    contact: str | None = None
    contact_stale: bool = False
    contact_fallback: list[str] = []
    # `owner` is retained purely so an un-updated client keeps working across
    # the deploy. It mirrors `created_by` and will be dropped.
    owner: str | None = None
    description: str | None = None
    status: str = "active"
    created_at: str | None = None


class UpdateServiceAccountRequest(BaseModel):
    description: str | None = Field(
        None, description="Free text. Send null to clear it."
    )
    contact: str | None = Field(
        None,
        description=(
            "The identity to hold as contact. Must be an active member of the same "
            "billing account. Omit to leave unchanged."
        ),
    )

    model_config = {
        "json_schema_extra": {
            "example": {"description": "SAST/SCA scan uploads", "contact": "dana"}
        }
    }


def _caller_account(authorization: Optional[str]) -> tuple[str, str, str]:
    """(subject, account_id, role) for the caller, or 402 if they have none.

    402 rather than 403: having no billing account is not a permission
    failure, it is the absence of the thing service accounts are sold with,
    and it is the status the create path already returns for it.
    """
    subject = get_authenticated_subject(authorization)
    membership = _lookup_billing_membership(subject)
    account_id = (membership or {}).get("_account_id")

    if not account_id:
        raise HTTPException(
            status_code=402, detail="service accounts require an active billing account"
        )

    return subject, account_id, (membership or {}).get("role") or "member"


def _resolve_in_account(client_id: str, account_id: str) -> dict:
    """The record, if it belongs to `account_id`. 404 otherwise."""
    from app.core import _get_client_record

    record = _get_client_record(client_id)
    if not service_accounts.is_service_account(record):
        raise HTTPException(status_code=404, detail="service account not found")

    if service_accounts.resolve_account_id(record) != account_id:
        # Same answer as a missing one. Which names are taken is already
        # discoverable at creation time; which account holds one is not.
        raise HTTPException(status_code=404, detail="service account not found")

    return record


def _require_member(client_id: str, authorization: Optional[str], x_admin_token: Optional[str]):
    """READ access: any active member of the account the service account is on."""
    if x_admin_token:
        _require_admin(x_admin_token)
        from app.core import _get_client_record

        record = _get_client_record(client_id)
        if not service_accounts.is_service_account(record):
            raise HTTPException(status_code=404, detail="service account not found")
        return record

    _, account_id, _ = _caller_account(authorization)
    return _resolve_in_account(client_id, account_id)


def _require_manage(client_id: str, authorization: Optional[str], x_admin_token: Optional[str]):
    """MANAGE access: `service_accounts.may_manage`.

    Not every member. A manager can mint a credential that authenticates as
    this principal, which inherits every grant the principal holds in
    policy.opteryx - so this check is the only thing standing between "invited
    to the billing account" and "can read whatever the nightly loader reads".

    billing_admin is included precisely so a service account survives its
    creator leaving: without it, an offboarded engineer's bots would be
    permanently unmanageable and undeletable.
    """
    if x_admin_token:
        return _require_member(client_id, authorization, x_admin_token)

    subject, account_id, _ = _caller_account(authorization)
    record = _resolve_in_account(client_id, account_id)

    try:
        if service_accounts.may_manage(subject, client_id, record):
            return record
    except Exception as exc:
        logger.warning(f"_require_manage: manager check failed for {client_id}: {exc}")

    raise HTTPException(
        status_code=403,
        detail=(
            "only the service account's creator or a billing admin may manage it"
        ),
    )


def _iso(value) -> str:
    """A timestamp as ISO-8601, however Firestore handed it over."""
    if not value:
        return ""
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def _serialize(client_id: str, record: dict) -> dict:
    created_at = record.get("created_at")
    contact = service_accounts.effective_contact(record)
    created_by = service_accounts.record_created_by(record)
    return {
        "client_id": client_id,
        "account_id": service_accounts.resolve_account_id(record),
        "created_by": created_by,
        "contact": service_accounts.record_contact(record),
        "contact_stale": contact["stale"],
        "contact_fallback": contact["fallback"],
        "owner": created_by,
        "description": record.get("description"),
        "status": record.get("status", "active"),
        "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else created_at,
    }


@router.post(
    "/service-accounts",
    response_model=ServiceAccountResponse,
    **docs_metadata(
        summary="Create a service account",
        description=(
            "Creates a machine principal on the caller's billing account. Requires an "
            "active billing account; the service account is billed to it, belongs to "
            "it, and stays visible to its members after the creator leaves. The caller "
            "becomes the initial contact."
        ),
    ),
)
def create_service_account(
    request: CreateServiceAccountRequest,
    authorization: Optional[str] = Header(None),
):
    """Create a service account on the caller's billing account."""
    owner = get_authenticated_subject(authorization)

    # The same rule as a human username - they share one namespace - and the
    # same lowercase form, so `Bastian` cannot be created beside `bastian`.
    try:
        client_id = validate_username(request.client_id, field_name="client_id")
    except InvalidUsername as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        record = service_accounts.create_service_account(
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
        summary="List service accounts",
        description=(
            "Lists every service account on the caller's billing account - not just "
            "the ones the caller created. A service account belongs to the account "
            "that pays for it, so it stays visible and manageable when the person "
            "who made it moves on."
        ),
    ),
)
def list_service_accounts(authorization: Optional[str] = Header(None)):
    """List the billing account's service accounts."""
    subject, account_id, _ = _caller_account(authorization)

    return [
        _serialize(account["client_id"], account)
        for account in service_accounts.list_service_accounts(account_id, subject)
    ]


@router.get(
    "/service-accounts.csv",
    **docs_metadata(
        summary="Export service accounts",
        description=(
            "CSV of every service account on the billing account and every credential "
            "attached to it - one row per credential, so an account with three tokens "
            "appears on three rows and one with none appears on a single row with the "
            "credential columns empty. For managing machine identities off-platform: "
            "rotation reviews, access reviews, and finding the bots nobody owns. "
            "billing_admin only."
        ),
    ),
    responses={
        200: {
            "description": "CSV export of service accounts and their credentials.",
            "content": {"text/csv": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
def export_service_accounts(authorization: Optional[str] = Header(None)):
    """Export the billing account's service accounts and credentials as CSV."""
    from app.core import _get_accounts_firestore_client
    from app.firestore_paths import auth_tokens_ref

    subject, account_id, role = _caller_account(authorization)

    # Deliberately stricter than the page this sits on. A single row tells you
    # about one bot; the whole file tells you every way into the account and
    # when each of them expires.
    if role != "billing_admin":
        raise HTTPException(
            status_code=403,
            detail="only a billing admin may export the service account report",
        )

    accounts = service_accounts.list_service_accounts(account_id, subject)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "account_id",
            "client_id",
            "description",
            "contact",
            "contact_status",
            "created_by",
            "created_at",
            "status",
            "credential_id",
            "credential_kind",
            "credential_name",
            "credential_subject",
            "credential_expires_at",
            "credential_last_used_at",
        ]
    )

    db = _get_accounts_firestore_client()
    row_count = 0

    for account in accounts:
        client_id = account["client_id"]
        contact = service_accounts.effective_contact(account)

        # "who do I chase about this" resolved to one cell, because a
        # spreadsheet is read a column at a time and a stale contact that
        # looked like a valid one would defeat the point of the export.
        if contact["stale"]:
            contact_status = "left the account"
        elif contact["contact"]:
            contact_status = "active"
        else:
            contact_status = "unassigned"

        shared = [
            account_id,
            client_id,
            account.get("description") or "",
            account.get("contact") or "",
            contact_status,
            account.get("created_by") or "",
            _iso(account.get("created_at")),
            account.get("status") or "active",
        ]

        try:
            creds = list(auth_tokens_ref(db, client_id).stream())
        except Exception as exc:
            logger.warning(f"export_service_accounts: credential read failed for {client_id}: {exc}")
            creds = []

        if not creds:
            # A service account with nothing attached is a real and
            # interesting state - usually one that was created and never
            # wired up - so it gets a row rather than being absent.
            writer.writerow(shared + ["", "none", "", "", "", ""])
            row_count += 1
            continue

        for cred in creds:
            data = cred.to_dict() or {}
            provider = data.get("provider")
            writer.writerow(
                shared
                + [
                    cred.id,
                    provider or "token",
                    data.get("label") or data.get("type") or "",
                    data.get("subject") or "",
                    _iso(data.get("expires_at")),
                    _iso(data.get("last_used_at")),
                ]
            )
            row_count += 1

    logger.audit(
        {
            "event": "service_accounts.export",
            "actor": subject,
            "account_id": account_id,
            "accounts": len(accounts),
            "rows": row_count,
        }
    )

    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{account_id}-service-accounts.csv"'
        },
    )


@router.patch(
    "/service-accounts/{client_id}",
    response_model=ServiceAccountResponse,
    **docs_metadata(
        summary="Update a service account",
        description=(
            "Update the description and/or contact. Open to any member of the billing "
            "account: neither field grants anything or changes what can authenticate, "
            "and requiring an admin to keep a contact current is how contacts go stale. "
            "A contact must be an active member of the same billing account."
        ),
    ),
)
def update_service_account(
    request: UpdateServiceAccountRequest,
    client_id: str = Path(..., description="Service account identifier"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Update a service account's description and/or contact."""
    _require_member(client_id, authorization, x_admin_token)

    fields = request.model_dump(exclude_unset=True)
    if not fields:
        raise HTTPException(status_code=400, detail="nothing to update")

    kwargs = {}
    if "description" in fields:
        kwargs["description"] = fields["description"]
    if "contact" in fields:
        kwargs["contact"] = fields["contact"]

    try:
        record = service_accounts.update_service_account(client_id, **kwargs)
    except service_accounts.ServiceAccountError as exc:
        raise HTTPException(status_code=_ERROR_STATUS.get(exc.reason, 400), detail=str(exc))

    return _serialize(client_id, record)


@router.get("/service-accounts/{client_id}", response_model=ServiceAccountResponse)
def get_service_account(
    client_id: str = Path(..., description="Service account identifier"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Fetch one service account the caller owns."""
    record = _require_member(client_id, authorization, x_admin_token)

    return _serialize(client_id, record)


@router.delete("/service-accounts/{client_id}")
def delete_service_account(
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
    _require_manage(client_id, authorization, x_admin_token)

    deleted = service_accounts.delete_service_account(client_id, authorization=authorization)
    if not deleted:
        raise HTTPException(status_code=404, detail="service account not found")

    logger.info(f"delete_service_account: {client_id} deleted")

    return {"status": "deleted", "client_id": client_id}
