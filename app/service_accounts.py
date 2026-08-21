"""Service accounts: machine principals a user creates and owns.

A service account is a client record like any other - it appears in the same
`clients/{client_id}` collection as a human account, its `client_id` is the
principal string that policies are written against, and it authenticates with
the same PATs and federated bindings. What makes it a service account is two
fields: `type: "service_account"`, and an `owner` naming the human who may
manage it.

Ownership is the whole point. Before this, the only thing a caller could
manage was itself (`sub == client_id`), so machine principals had to be
provisioned by an admin with a CLI script. An owner field is what lets a user
create one, grant it access, attach credentials to it, and delete it, without
an admin in the loop.

Names are flat and first-come: a service account shares one namespace with
every human account, so `scanbot` is taken the moment anyone takes it. That
keeps the principal a single opaque string - policy.opteryx, the `policies`
claim and every downstream check treat `scanbot` exactly as they treat
`justin`, and none of them need to learn what a service account is.

Service accounts require a billing account. The owner must be an active
member of one, and the service account is attached to that account as a
member of its own - control.opteryx owns that record, and how many of them a
plan may hold is what makes service accounts a paid feature. There is no
unbilled machine principal.
"""

from __future__ import annotations

import datetime
from typing import Optional

import requests
from google.api_core.exceptions import AlreadyExists

from app.config_client import get_config
from app.core import _get_firestore_client
from app.core import _lookup_billing_membership
from app.firestore_paths import auth_tokens_ref
from app.firestore_paths import client_ref
from app.firestore_paths import clients_ref
from app.logging_utils import get_logger

logger = get_logger()

SERVICE_ACCOUNT_TYPE = "service_account"

# The control service, which absorbed billing.opteryx and policy.opteryx.
# Same
# "{SERVICE}_URL" convention as the rest of the fleet's inter-service config.
BILLING_URL_ENV = "BILLING_URL"
BILLING_URL_DEFAULT = "https://control.opteryx.app"
BILLING_TIMEOUT_SECONDS = 5.0

# There is deliberately no local cap on how many an owner may hold. The limit
# is the billing account's, enforced by the service that sells it - two limits
# in two repos is one limit that silently disagrees with the plan the customer
# is actually paying for.


class ServiceAccountError(Exception):
    """A service account could not be created or managed.

    `reason` is a stable short code the routes map to a status; the message is
    safe to return to the caller (unlike the federated-credential errors,
    nothing here is a probing oracle - you have to be authenticated as the
    owner to see any of it).
    """

    def __init__(self, reason: str, message: str):
        self.reason = reason
        super().__init__(message)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def is_service_account(record: Optional[dict]) -> bool:
    """Whether a client record is a service account."""
    return bool(record) and record.get("type") == SERVICE_ACCOUNT_TYPE


def _billing_url() -> str:
    return str(get_config(BILLING_URL_ENV, BILLING_URL_DEFAULT)).rstrip("/")


def claim_billing_seat(account_id: str, client_id: str, authorization: str) -> None:
    """Attach `client_id` to `account_id` as a service account.

    The caller's own JWT is forwarded rather than a service-to-service
    credential, the same choice control.opteryx makes when it calls
    register.opteryx to send an invite: the audit trail should name the human
    who acted, not this service.

    Raises ServiceAccountError. A billing service that cannot be reached is a
    refusal, not a warning - the whole point of the seat is that no service
    account exists unbilled, and failing open here would be the one way to get
    one.
    """
    try:
        response = requests.post(
            f"{_billing_url()}/v1/accounts/{account_id}/service-accounts",
            json={"identity": client_id},
            headers={"Authorization": authorization},
            timeout=BILLING_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        logger.warning(f"claim_billing_seat: could not reach billing service - {exc}")
        raise ServiceAccountError(
            "billing_unavailable",
            "could not reach the billing service; try again in a moment",
        ) from exc

    if response.status_code in (200, 201):
        return

    try:
        detail = response.json().get("detail", "")
    except ValueError:
        detail = ""

    if response.status_code == 402:
        # The plan is out of room. Pass its own words through - control.opteryx
        # knows the limit and this service does not.
        raise ServiceAccountError(
            "plan_limit", detail or "this plan does not allow more service accounts"
        )

    if response.status_code == 409:
        raise ServiceAccountError("name_taken", f"'{client_id}' is not available")

    logger.warning(
        f"claim_billing_seat: billing returned {response.status_code} for {client_id}: {detail}"
    )
    raise ServiceAccountError(
        "billing_unavailable", "the billing service refused; try again in a moment"
    )


def release_billing_seat(account_id: str, client_id: str, authorization: str) -> None:
    """Detach `client_id` from `account_id`. Best effort.

    Failure is logged, not raised. This runs on two paths - rolling back a
    half-made service account, and deleting one - and on both the caller has
    already got what they asked for or lost it. A leftover seat costs its owner
    a slot they can see and remove; raising here would instead leave them
    unable to complete either operation.
    """
    try:
        response = requests.delete(
            f"{_billing_url()}/v1/accounts/{account_id}/service-accounts/{client_id}",
            headers={"Authorization": authorization},
            timeout=BILLING_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        logger.warning(f"release_billing_seat: could not reach billing service - {exc}")
        return

    if response.status_code not in (200, 204, 404):
        logger.warning(
            f"release_billing_seat: billing returned {response.status_code} for {client_id}"
        )


async def create_service_account(
    owner: str,
    client_id: str,
    description: Optional[str] = None,
    authorization: Optional[str] = None,
) -> dict:
    """Create a service account owned by `owner`.

    Args:
        owner: The authenticated identity that will own it
        client_id: The requested name, which becomes the principal string
        description: Optional free text, for the owner's own benefit
        authorization: The caller's bearer header, forwarded to billing

    Returns:
        The created client record

    Raises:
        ServiceAccountError: no billing account, plan out of room, name taken,
            or the billing service could not be reached
    """
    membership = _lookup_billing_membership(owner)
    if not membership:
        raise ServiceAccountError(
            "billing_required",
            "service accounts require an active billing account",
        )

    account_id = membership.get("_account_id")
    if not account_id or not authorization:
        raise ServiceAccountError(
            "billing_required",
            "service accounts require an active billing account",
        )

    db = _get_firestore_client()

    # Claimed before the identity exists, not after. The other order risks the
    # worse failure: a service account that authenticates and is billed to
    # nobody. A seat with no service account behind it is visible, removable,
    # and rolled back below anyway.
    claim_billing_seat(account_id, client_id, authorization)

    record = {
        "type": SERVICE_ACCOUNT_TYPE,
        "owner": owner,
        "description": description,
        "status": "active",
        "created_at": _now(),
        "scopes": [],
        "entitlements": [],
    }

    try:
        # create(), not set(): names are flat and first-come, and set() would
        # overwrite whatever already held this one - a human account included.
        # This is the only check, so it is also the one that has to be atomic.
        client_ref(db, client_id).create(record)
    except AlreadyExists:
        release_billing_seat(account_id, client_id, authorization)
        # The message deliberately does not say what it collided with.
        raise ServiceAccountError("name_taken", f"'{client_id}' is not available")
    except Exception:
        release_billing_seat(account_id, client_id, authorization)
        raise

    logger.info(
        f"create_service_account: created {client_id} owned by {owner} on account {account_id}"
    )

    return {"client_id": client_id, **record}


def list_service_accounts_sync(db, owner: str) -> list[dict]:
    """Every service account owned by `owner`.

    Synchronous, because `create_service_account` needs it for the limit check
    and there is nothing to await in a Firestore query here.
    """
    from google.cloud.firestore import FieldFilter

    query = clients_ref(db).where(filter=FieldFilter("owner", "==", owner))

    accounts = []
    for doc in query.stream():
        data = doc.to_dict() or {}
        if data.get("type") != SERVICE_ACCOUNT_TYPE:
            continue
        accounts.append(
            {
                "client_id": doc.id,
                "owner": data.get("owner"),
                "description": data.get("description"),
                "status": data.get("status", "active"),
                "created_at": data.get("created_at"),
            }
        )

    return accounts


async def list_service_accounts(owner: str) -> list[dict]:
    """Every service account owned by `owner`."""
    return list_service_accounts_sync(_get_firestore_client(), owner)


async def get_service_account(client_id: str) -> Optional[dict]:
    """The service account `client_id`, or None if there isn't one."""
    db = _get_firestore_client()
    doc = client_ref(db, client_id).get()
    if not doc.exists:
        return None

    data = doc.to_dict() or {}
    if not is_service_account(data):
        return None

    return {"client_id": client_id, **data}


async def delete_service_account(client_id: str, authorization: Optional[str] = None) -> bool:
    """Delete a service account and every credential attached to it.

    The credentials go first. A client record with orphaned credentials under
    it is the dangerous order to fail in: the name would be free for someone
    else to claim while PATs and federated bindings still hung off the path,
    and whoever claimed it would inherit them.

    The billing seat is released last, and only after the identity is actually
    gone - releasing first would briefly leave a service account that still
    authenticates while billing nobody.
    """
    db = _get_firestore_client()
    doc_ref = client_ref(db, client_id)
    doc = doc_ref.get()

    if not doc.exists or not is_service_account(doc.to_dict()):
        return False

    owner = (doc.to_dict() or {}).get("owner")

    for cred in auth_tokens_ref(db, client_id).stream():
        cred.reference.delete()

    doc_ref.delete()
    logger.info(f"delete_service_account: deleted {client_id}")

    if authorization and owner:
        membership = _lookup_billing_membership(owner)
        account_id = membership.get("_account_id") if membership else None
        if account_id:
            release_billing_seat(account_id, client_id, authorization)

    return True
