"""Service accounts: machine principals a user creates and owns.

A service account is a client record like any other - it appears in the same
`clients/{client_id}` collection as a human account, its `client_id` is the
principal string that policies are written against, and it authenticates with
the same PATs and federated bindings. What makes it a service account is
`type: "service_account"` plus an `account_id` naming the billing account it
belongs to.

The billing account is the owner, not a person. A service account exists to
outlive the humans who come and go around it - a nightly loader should not
stop being manageable because the engineer who created it changed teams - so
the account it is billed to is the thing that owns it, and three separate
fields carry what used to be crammed into `owner`:

  - `account_id`  - the billing account. Determines who can SEE it.
  - `created_by`  - who made it. An audit fact, and one of the two identities
                    allowed to manage it, for as long as they are still an
                    active member of the account (see `may_manage`). Confers
                    nothing else.
  - `contact`     - who to ask about it. Confers no authority at all; any
                    member of the account can reassign it, and it exists so
                    that a machine identity is never anonymous.

Those are three different questions and they used to have one answer. Keeping
them apart is what stops billing membership from becoming data access: seeing
a service account tells you it exists, managing it means minting credentials
that inherit its grants, and only `created_by` or a `billing_admin` may do
that.

Names are flat and first-come: a service account shares one namespace with
every human account, so `scanbot` is taken the moment anyone takes it. That
keeps the principal a single opaque string - policy.opteryx, the `policies`
claim and every downstream check treat `scanbot` exactly as they treat
`justin`, and none of them need to learn what a service account is.

The exception to first-come is a name that starts with a live workspace's name
and an underscore: `acme_loader` is for whoever owns `acme`. Deleting a service
account leaves its grants behind, so without this anyone could take a freed
`acme_loader` and inherit what it could reach in a workspace that isn't theirs.

Service accounts require a billing account. The creator must be an active
member of one, and the service account is attached to that account as a
member of its own - control.opteryx owns that record, and how many of them a
plan may hold is what makes service accounts a paid feature. There is no
unbilled machine principal.

`account_id` is persisted on the record rather than re-derived from the
creator's membership every time it is needed. The old code re-derived it, and
that is precisely what broke once a creator left: the seat release in
`delete_service_account` looked up a membership that no longer existed, found
None, and silently skipped the release - leaking a seat against the plan
limit permanently, with nothing on any screen to show for it.
"""

from __future__ import annotations

import datetime
from typing import Optional

import requests
from google.api_core.exceptions import AlreadyExists

from opteryx_shared_services.config import get_config
from app.core import _get_accounts_firestore_client
from app.core import _get_firestore_catalogs_client
from app.core import _invalidate_client_record
from app.core import _list_billing_admins
from app.core import _lookup_billing_membership
from app.core import _lookup_membership_in_account
from app.firestore_paths import auth_tokens_ref
from app.firestore_paths import client_ref
from app.firestore_paths import clients_ref
from app.policies import fetch_policies_for_principal
from opteryx_shared_services.logging import get_logger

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


# Field accessors --------------------------------------------------------
#
# Every one of these reads the new field and falls back to `owner`, the single
# field all three used to be. That fallback is what lets the backfill run
# behind the deploy instead of in lockstep with it: a record written last
# month and a record written this morning both answer correctly, and the day
# the backfill finishes nothing changes except that the fallbacks stop firing.


def record_created_by(record: Optional[dict]) -> Optional[str]:
    """Who created this service account."""
    if not record:
        return None
    return record.get("created_by") or record.get("owner")


def record_account_id(record: Optional[dict]) -> Optional[str]:
    """The billing account on the record, or None if it predates the field.

    Deliberately does NOT fall back to deriving one - see `resolve_account_id`,
    which does, and which callers should prefer unless they specifically need
    to know whether this record has been backfilled.
    """
    if not record:
        return None
    account_id = record.get("account_id")
    return account_id if isinstance(account_id, str) and account_id else None


def record_contact(record: Optional[dict]) -> Optional[str]:
    """The human responsible for this service account.

    Falls back to the creator: before contacts existed there was exactly one
    person attached to a service account, and that person is the best
    available answer to "who do I ask about this". Note this is the raw field
    - it may name someone no longer on the account. `effective_contact` is the
    one that has an answer for that case.
    """
    if not record:
        return None
    contact = record.get("contact")
    if isinstance(contact, str) and contact:
        return contact
    return record_created_by(record)


def resolve_account_id(record: Optional[dict]) -> Optional[str]:
    """The billing account this service account belongs to, backfilled or not.

    The fallback re-derives from the creator's membership, which is the old
    broken behaviour - kept only because for an un-backfilled record it is the
    only source there is, and a wrong-for-departed-creators answer beats no
    answer while the backfill is still in flight.
    """
    account_id = record_account_id(record)
    if account_id:
        return account_id

    created_by = record_created_by(record)
    if not created_by:
        return None

    membership = _lookup_billing_membership(created_by)
    return membership.get("_account_id") if membership else None


def _is_live(workspace: str) -> bool:
    """Whether `workspace` exists. Dropping one deletes its `$properties`."""
    db = _get_firestore_catalogs_client()
    return db.collection(workspace).document("$properties").get().exists


def workspace_named_in(client_id: str) -> Optional[str]:
    """The live workspace `client_id` is named after, if there is one.

    `acme_eu_loader` is named after `acme_eu` if that exists, else `acme`. The
    longest wins, so owning `acme` says nothing about `acme_eu`'s accounts.

    Raises if the catalog can't be read. "I don't know" must not pass for "no
    such workspace", so each caller refuses.
    """
    parts = client_id.lower().split("_")
    for end in range(len(parts) - 1, 0, -1):
        workspace = "_".join(parts[:end])
        if _is_live(workspace):
            return workspace
    return None


def owns_workspace(identity: str, workspace: str) -> bool:
    """Whether `identity` owns the whole of `workspace`, from its grants now.

    Owning one collection in it is not enough. A failed read comes back as no
    policies, which is a no.
    """
    policies = fetch_policies_for_principal(_get_firestore_catalogs_client(), identity)
    return any(
        role == "owner" and (pattern or "").lower() == f"{workspace}.*" for role, pattern in policies
    )


def may_manage(subject: str, client_id: str, record: Optional[dict]) -> bool:
    """Whether `subject` may delete this service account or manage its credentials.

    The one rule for both, so the two routes can't drift apart. Either way the
    caller must be an active member of the billing account it belongs to now:

      - a `billing_admin`, which is what lets it outlive its creator;
      - its creator, who must also still own the workspace if it is named after
        one. Having made something is not a reason to keep it: a creator who
        leaves would otherwise go on minting credentials for it for ever.

    Which workspace was settled when it was made (`workspace` on the record), so
    nobody can lock a creator out of `nightly_loader` by making a workspace
    called `nightly` later. Records from before that field go by the name. Once
    the workspace is dropped its grants are gone too, and the creator can tidy up.
    """
    account_id = resolve_account_id(record)
    membership = _lookup_membership_in_account(subject, account_id) if account_id else None
    if not membership:
        return False
    if membership.get("role") == "billing_admin":
        return True
    if record_created_by(record) != subject:
        return False

    workspace = record["workspace"] if "workspace" in record else workspace_named_in(client_id)
    return not workspace or not _is_live(workspace) or owns_workspace(subject, workspace)


def effective_contact(record: Optional[dict]) -> dict:
    """Who to actually ask about this service account.

    Returns `{"contact", "stale", "fallback"}`:

      - `contact` is the named contact when they are still an active member of
        the account, otherwise None.
      - `stale` is True when a contact IS named but is no longer a member -
        the case control.opteryx's removal block is supposed to prevent. It is
        surfaced rather than hidden because "the person responsible for this
        bot has left" is exactly the finding the report exists to produce.
      - `fallback` is the account's billing_admins, populated only when there
        is no valid contact. Never empty in practice: an account without an
        active billing_admin cannot be created.

    A block that can be bypassed is not an invariant, so this never assumes it
    held.
    """
    named = record_contact(record)
    account_id = resolve_account_id(record)

    if named and account_id and _lookup_membership_in_account(named, account_id):
        return {"contact": named, "stale": False, "fallback": []}

    return {
        "contact": None,
        "stale": bool(named),
        "fallback": _list_billing_admins(account_id) if account_id else [],
    }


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


def create_service_account(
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

    try:
        workspace = workspace_named_in(client_id)
    except Exception as exc:
        logger.warning(f"create_service_account: workspace lookup failed for {client_id}: {exc}")
        raise ServiceAccountError(
            "catalog_unavailable", "could not check the name; try again in a moment"
        ) from exc
    if workspace and not owns_workspace(owner, workspace):
        # The rule, not the reason: naming the workspace would confirm it exists.
        raise ServiceAccountError(
            "name_taken",
            f"'{client_id}' is not available. Names that start with a workspace's name "
            "are kept for that workspace's owners.",
        )

    db = _get_accounts_firestore_client()

    # Claimed before the identity exists, not after. The other order risks the
    # worse failure: a service account that authenticates and is billed to
    # nobody. A seat with no service account behind it is visible, removable,
    # and rolled back below anyway.
    claim_billing_seat(account_id, client_id, authorization)

    record = {
        "type": SERVICE_ACCOUNT_TYPE,
        # Both names, for as long as the backfill is in flight: `created_by` is
        # what this service reads, `owner` is what a rolled-back deploy would
        # still be reading. Dropping `owner` is a later, separate change - after
        # the backfill has run and stayed run.
        "created_by": owner,
        "owner": owner,
        # Persisted, not re-derived. See the module docstring for what
        # re-deriving cost.
        "account_id": account_id,
        # The workspace it is named after, or None. See `may_manage`.
        "workspace": workspace,
        # Starts as the creator because that is the only person known here.
        # It is an ordinary field from this point on - any member of the
        # account can reassign it, because it confers no authority.
        "contact": owner,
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


def _summarize(doc_id: str, data: dict) -> dict:
    """The list-shaped view of one service account record."""
    return {
        "client_id": doc_id,
        "account_id": record_account_id(data),
        "created_by": record_created_by(data),
        "contact": record_contact(data),
        "description": data.get("description"),
        "status": data.get("status", "active"),
        "created_at": data.get("created_at"),
    }


def list_service_accounts_sync(db, account_id: str, created_by: Optional[str] = None) -> list[dict]:
    """Every service account belonging to `account_id`.

    Two queries, unioned, for as long as un-backfilled records exist:

      1. `account_id ==` - the real one, and the whole point of the change.
      2. `owner ==` for `created_by`, if given - records written before
         `account_id` existed match nothing in (1) and would vanish from their
         own creator's list the day this deploys. A feature silently
         disappearing is a worse failure than a list that is briefly narrower
         than intended, and this is the cheap way to have neither.

    Query (2) becomes a strict subset of (1) once the backfill has run, at
    which point it and the `created_by` argument can go.

    Synchronous because there is nothing to await in a Firestore query here.
    """
    from google.cloud.firestore import FieldFilter

    found: dict[str, dict] = {}

    queries = [clients_ref(db).where(filter=FieldFilter("account_id", "==", account_id))]
    if created_by:
        queries.append(clients_ref(db).where(filter=FieldFilter("owner", "==", created_by)))

    for query in queries:
        for doc in query.stream():
            data = doc.to_dict() or {}
            if data.get("type") != SERVICE_ACCOUNT_TYPE:
                continue
            # An un-backfilled record reached through query (2) still has to
            # belong to this account - the creator could have moved. Records
            # with no derivable account at all are dropped rather than shown:
            # an unscoped row in a scoped list is the one result nobody can
            # reason about.
            if record_account_id(data) is None and resolve_account_id(data) != account_id:
                continue
            found[doc.id] = _summarize(doc.id, data)

    return sorted(found.values(), key=lambda row: row["client_id"])


def list_service_accounts(account_id: str, created_by: Optional[str] = None) -> list[dict]:
    """Every service account belonging to `account_id`."""
    return list_service_accounts_sync(_get_accounts_firestore_client(), account_id, created_by)


_UNSET = object()


def update_service_account(
    client_id: str,
    description=_UNSET,
    contact=_UNSET,
) -> dict:
    """Update the description and/or contact of a service account.

    Both fields are descriptive - neither grants anything, and neither changes
    what can authenticate. That is why this is open to any member of the
    account rather than to managers only: keeping a bot's contact current is
    maintenance, and requiring an admin for it is how contacts go stale.

    `contact` must name an active member of the SAME billing account. A
    contact outside it would be unreachable through any screen the account's
    members can see, which is the one property a contact has to have.

    `_UNSET` rather than None for "not provided", because None is a legal
    value for `description` - clearing it has to be expressible.
    """
    db = _get_accounts_firestore_client()
    doc_ref = client_ref(db, client_id)
    doc = doc_ref.get()

    if not doc.exists or not is_service_account(doc.to_dict()):
        raise ServiceAccountError("not_found", "service account not found")

    data = doc.to_dict() or {}
    updates: dict = {}

    if description is not _UNSET:
        updates["description"] = description or None

    if contact is not _UNSET:
        new_contact = (contact or "").strip()
        if not new_contact:
            raise ServiceAccountError("invalid_contact", "a contact is required")

        account_id = resolve_account_id(data)
        if not account_id:
            raise ServiceAccountError(
                "billing_required",
                "this service account is not attached to a billing account",
            )

        if not _lookup_membership_in_account(new_contact, account_id):
            raise ServiceAccountError(
                "invalid_contact",
                f"'{new_contact}' is not a member of this billing account",
            )

        updates["contact"] = new_contact

    if not updates:
        return _summarize(client_id, data)

    updates["updated_at"] = _now()
    doc_ref.update(updates)
    # The record is cached with a TTL, and an edit the user cannot see is
    # indistinguishable from one that failed.
    _invalidate_client_record(client_id)

    logger.info(f"update_service_account: {client_id} updated {sorted(updates)}")

    data.update(updates)
    return _summarize(client_id, data)


def get_service_account(client_id: str) -> Optional[dict]:
    """The service account `client_id`, or None if there isn't one."""
    db = _get_accounts_firestore_client()
    doc = client_ref(db, client_id).get()
    if not doc.exists:
        return None

    data = doc.to_dict() or {}
    if not is_service_account(data):
        return None

    return {"client_id": client_id, **data}


def delete_service_account(client_id: str, authorization: Optional[str] = None) -> bool:
    """Delete a service account and every credential attached to it.

    The credentials go first. A client record with orphaned credentials under
    it is the dangerous order to fail in: the name would be free for someone
    else to claim while PATs and federated bindings still hung off the path,
    and whoever claimed it would inherit them.

    The billing seat is released last, and only after the identity is actually
    gone - releasing first would briefly leave a service account that still
    authenticates while billing nobody.
    """
    db = _get_accounts_firestore_client()
    doc_ref = client_ref(db, client_id)
    doc = doc_ref.get()

    if not doc.exists or not is_service_account(doc.to_dict()):
        return False

    # Read from the record, not from whoever created it. This lookup used to
    # go through `_lookup_billing_membership(owner)`, which returned None once
    # the creator left the account - so the seat was never released and the
    # account burned a slot against its plan limit permanently, silently.
    # `resolve_account_id` still falls back to that path for un-backfilled
    # records, which is the best available answer, not a good one.
    account_id = resolve_account_id(doc.to_dict())

    for cred in auth_tokens_ref(db, client_id).stream():
        cred.reference.delete()

    doc_ref.delete()
    _invalidate_client_record(client_id)
    logger.info(f"delete_service_account: deleted {client_id}")

    if authorization and account_id:
        release_billing_seat(account_id, client_id, authorization)
    elif not account_id:
        # Worth a warning rather than silence: this is the leak, and it is now
        # the only path that can still reach it.
        logger.warning(
            f"delete_service_account: {client_id} had no resolvable billing account; "
            "its seat was not released"
        )

    return True
