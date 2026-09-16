"""
Tests for service accounts: machine principals owned by a billing account.

Three things are load-bearing here. The billing gate, because a service
account that bills nobody is the free-tier hole the feature was designed to
not have. The persisted `account_id`, because re-deriving it from the
creator's membership is what silently leaked a billing seat every time a
creator was offboarded. And the contact, because it is the one field that
deliberately confers nothing - if it ever starts granting something, the
separation between "who do I ask" and "who may mint credentials" is gone.
"""

import pytest
import requests

pytest.importorskip("fastapi")
pytest.importorskip("argon2")

from app import service_accounts as sa  # noqa: E402

OWNER = "justin"
ACCOUNT = "acct-1"
MEMBERSHIP = {"_account_id": ACCOUNT, "role": "billing_admin", "eligible_at": 123}


class FakeDoc:
    def __init__(self, doc_id, data=None, exists=False):
        self.id = doc_id
        self._data = dict(data or {})
        self._exists = exists
        self.deleted = False
        self.reference = self

    @property
    def exists(self):
        return self._exists

    def get(self):
        return self

    def to_dict(self):
        return dict(self._data)

    def set(self, data):
        self._data = dict(data)
        self._exists = True

    def create(self, data):
        if self._exists:
            from google.api_core.exceptions import AlreadyExists

            raise AlreadyExists(self.id)
        self.set(data)

    def update(self, data):
        self._data.update(data)

    def delete(self):
        self._exists = False
        self.deleted = True

    def collection(self, name):
        return self._subcollections.setdefault(name, FakeCollection())


class FakeCollection:
    def __init__(self, docs=None):
        self._docs = dict(docs or {})
        self._subcollections = {}

    def document(self, doc_id):
        if doc_id not in self._docs:
            self._docs[doc_id] = FakeDoc(doc_id)
            self._docs[doc_id]._subcollections = {}
        return self._docs[doc_id]

    def where(self, filter=None):  # noqa: A002 - matches the Firestore signature
        matched = {
            doc_id: doc
            for doc_id, doc in self._docs.items()
            if doc.exists and doc.to_dict().get(filter.field_path) == filter.value
        }
        return FakeCollection(matched)

    def stream(self):
        return iter([doc for doc in self._docs.values() if doc.exists])


class FakeFirestore:
    def __init__(self):
        self._collections = {}

    def collection(self, name):
        return self._collections.setdefault(name, FakeCollection())


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeBilling:
    """Stands in for billing.opteryx's service-account seat endpoints.

    Substituted for the whole `requests` module, so it has to carry
    `RequestException` too - that is the name the code under test catches on.
    """

    RequestException = requests.RequestException

    def __init__(self):
        self.claimed = []
        self.released = []
        self.claim_response = FakeResponse(201)
        self.claim_error = None

    def post(self, url, json=None, headers=None, timeout=None):
        if self.claim_error:
            raise self.claim_error
        self.claimed.append((url, json, headers))
        return self.claim_response

    def delete(self, url, headers=None, timeout=None):
        self.released.append((url, headers))
        return FakeResponse(200)


@pytest.fixture
def billing(monkeypatch):
    fake = FakeBilling()
    monkeypatch.setattr(sa, "requests", fake)
    monkeypatch.setattr(sa, "get_config", lambda key, default=None: default)
    return fake


@pytest.fixture
def members():
    """Who is on which billing account. Mutable, so a test can offboard someone."""
    return {OWNER: dict(MEMBERSHIP, identity=OWNER)}


@pytest.fixture
def db(monkeypatch, billing, members):
    store = FakeFirestore()
    monkeypatch.setattr(sa, "_get_accounts_firestore_client", lambda: store)
    monkeypatch.setattr(sa, "_lookup_billing_membership", lambda identity: members.get(identity))
    # Bound at import in `sa`, so patching core would not reach it - and an
    # unpatched one falls through to a real Firestore client.
    monkeypatch.setattr(
        sa,
        "_lookup_membership_in_account",
        lambda identity, account_id: (
            members.get(identity)
            if (members.get(identity) or {}).get("_account_id") == account_id
            else None
        ),
    )
    monkeypatch.setattr(
        sa,
        "_list_billing_admins",
        lambda account_id: sorted(
            identity
            for identity, member in members.items()
            if member.get("_account_id") == account_id and member.get("role") == "billing_admin"
        ),
    )
    return store


def create(owner=None, client_id="scanbot", **kwargs):
    """create_service_account with the bearer header the real routes pass."""
    kwargs.setdefault("authorization", "Bearer caller-token")
    return sa.create_service_account(owner or OWNER, client_id, **kwargs)


def seed(db, client_id, **fields):
    """Put a client record straight into the store."""
    doc = db.collection("clients").document(client_id)
    doc.set(fields)
    doc._subcollections = {}
    return doc


# Creation -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_records_the_owner(db):
    record = await create(description="scan uploads")

    assert record["client_id"] == "scanbot"
    assert record["owner"] == OWNER
    assert record["type"] == "service_account"
    assert record["status"] == "active"

    stored = db.collection("clients").document("scanbot").to_dict()
    assert stored["owner"] == OWNER


@pytest.mark.asyncio
async def test_create_claims_a_billing_seat(db, billing):
    """The seat is what puts the account on somebody's bill."""
    await create()

    assert len(billing.claimed) == 1
    url, payload, headers = billing.claimed[0]
    assert url.endswith("/v1/accounts/acct-1/service-accounts")
    assert payload == {"identity": "scanbot"}
    # The caller's own token, forwarded - so the billing audit trail names the
    # human who acted rather than this service.
    assert headers["Authorization"] == "Bearer caller-token"


@pytest.mark.asyncio
async def test_the_seat_is_claimed_before_the_identity_exists(db, billing):
    """Ordering matters: the failure this avoids is a service account that
    authenticates and is billed to nobody."""
    order = []
    real_post = billing.post

    def recording_post(*args, **kwargs):
        order.append("seat")
        return real_post(*args, **kwargs)

    billing.post = recording_post
    doc = db.collection("clients").document("scanbot")
    real_create = doc.create
    doc.create = lambda data: (order.append("identity"), real_create(data))[1]

    await create()

    assert order == ["seat", "identity"]


@pytest.mark.asyncio
async def test_create_requires_a_billing_account(db, billing, monkeypatch):
    """The gate that makes service accounts a billed feature rather than a
    free way to hold extra principals."""
    monkeypatch.setattr(sa, "_lookup_billing_membership", lambda identity: None)

    with pytest.raises(sa.ServiceAccountError) as exc:
        await create()

    assert exc.value.reason == "billing_required"
    assert not db.collection("clients").document("scanbot").exists
    assert billing.claimed == []


@pytest.mark.asyncio
async def test_a_plan_with_no_room_is_refused_in_billings_own_words(db, billing):
    billing.claim_response = FakeResponse(402, {"detail": "this plan allows 5 service accounts"})

    with pytest.raises(sa.ServiceAccountError) as exc:
        await create()

    assert exc.value.reason == "plan_limit"
    # Passed through: billing knows the limit, this service does not.
    assert "5 service accounts" in str(exc.value)
    assert not db.collection("clients").document("scanbot").exists


@pytest.mark.asyncio
async def test_an_unreachable_billing_service_refuses_rather_than_fails_open(db, billing):
    """Failing open here would be the one way to get an unbilled service
    account."""
    billing.claim_error = requests.RequestException("connection refused")

    with pytest.raises(sa.ServiceAccountError) as exc:
        await create()

    assert exc.value.reason == "billing_unavailable"
    assert not db.collection("clients").document("scanbot").exists


@pytest.mark.asyncio
async def test_create_rejects_a_name_already_taken(db, billing, members):
    """Names are flat and first-come, across billing accounts as well as within one."""
    members["someone-else"] = dict(MEMBERSHIP, identity="someone-else")
    await create()

    with pytest.raises(sa.ServiceAccountError) as exc:
        await create(owner="someone-else")

    assert exc.value.reason == "name_taken"


@pytest.mark.asyncio
async def test_a_collision_releases_the_seat_it_claimed(db, billing):
    """Otherwise a failed create quietly costs its owner a seat."""
    seed(db, "alice", status="active")

    with pytest.raises(sa.ServiceAccountError):
        await create(client_id="alice")

    assert len(billing.released) == 1
    assert billing.released[0][0].endswith("/v1/accounts/acct-1/service-accounts/alice")


@pytest.mark.asyncio
async def test_create_rejects_a_name_held_by_a_human_account(db, billing):
    """Names are flat and first-come, shared with human accounts."""
    seed(db, "alice", status="active")

    with pytest.raises(sa.ServiceAccountError) as exc:
        await create(client_id="alice")

    assert exc.value.reason == "name_taken"


@pytest.mark.asyncio
async def test_create_does_not_overwrite_the_record_it_collides_with(db, billing):
    seed(db, "alice", status="active", secret_hash="argon2...")

    with pytest.raises(sa.ServiceAccountError):
        await create(client_id="alice")

    survivor = db.collection("clients").document("alice").to_dict()
    assert survivor["secret_hash"] == "argon2..."
    assert "owner" not in survivor


# Listing and lookup -------------------------------------------------------


@pytest.mark.asyncio
async def test_list_returns_the_whole_billing_account(db, members):
    """Both accounts, though only one of them was created by the caller."""
    members["alice"] = dict(MEMBERSHIP, identity="alice", role="member")
    await create(client_id="mine")
    await create(owner="alice", client_id="hers")

    listed = await sa.list_service_accounts(ACCOUNT, OWNER)

    assert [account["client_id"] for account in listed] == ["hers", "mine"]


@pytest.mark.asyncio
async def test_list_excludes_other_billing_accounts(db, members):
    members["bob"] = {"_account_id": "acct-2", "role": "member", "identity": "bob"}
    await create(client_id="mine")
    await create(owner="bob", client_id="theirs")

    listed = await sa.list_service_accounts(ACCOUNT, OWNER)

    assert [account["client_id"] for account in listed] == ["mine"]


@pytest.mark.asyncio
async def test_list_ignores_non_service_accounts(db):
    """A human account that happens to carry an `owner` field is not one."""
    seed(db, "odd-one", owner=OWNER, account_id=ACCOUNT, status="active")
    await create(client_id="mine")

    listed = await sa.list_service_accounts(ACCOUNT, OWNER)

    assert [account["client_id"] for account in listed] == ["mine"]


@pytest.mark.asyncio
async def test_list_still_finds_un_backfilled_records(db):
    """A record written before `account_id` existed must not vanish.

    It matches neither `account_id ==` query, so without the creator-scoped
    second query it would drop out of its own creator's list the day this
    deploys - a feature silently disappearing, which is worse than a list that
    is briefly narrower than intended.
    """
    seed(db, "legacy", type="service_account", owner=OWNER, status="active")

    listed = await sa.list_service_accounts(ACCOUNT, OWNER)

    assert [account["client_id"] for account in listed] == ["legacy"]


@pytest.mark.asyncio
async def test_an_un_backfilled_record_whose_creator_moved_is_excluded(db, members):
    """Derived scope still has to agree with the account being listed."""
    seed(db, "legacy", type="service_account", owner="bob", status="active")
    members["bob"] = {"_account_id": "acct-2", "role": "member", "identity": "bob"}

    assert await sa.list_service_accounts(ACCOUNT, OWNER) == []


# Contact ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_creator_is_the_initial_contact(db):
    record = await create(client_id="scanbot")

    assert record["contact"] == OWNER
    assert record["created_by"] == OWNER
    assert record["account_id"] == ACCOUNT


@pytest.mark.asyncio
async def test_contact_can_be_reassigned_to_another_member(db, members):
    members["alice"] = dict(MEMBERSHIP, identity="alice", role="member")
    await create(client_id="scanbot")

    updated = sa.update_service_account("scanbot", contact="alice")

    assert updated["contact"] == "alice"
    # Reassigning who to ask must not reassign who may manage it.
    assert updated["created_by"] == OWNER


@pytest.mark.asyncio
async def test_contact_outside_the_billing_account_is_refused(db, members):
    members["bob"] = {"_account_id": "acct-2", "role": "member", "identity": "bob"}
    await create(client_id="scanbot")

    with pytest.raises(sa.ServiceAccountError) as excinfo:
        sa.update_service_account("scanbot", contact="bob")

    assert excinfo.value.reason == "invalid_contact"


@pytest.mark.asyncio
async def test_description_can_be_cleared(db):
    await create(client_id="scanbot", description="scan uploads")

    assert sa.update_service_account("scanbot", description=None)["description"] is None


@pytest.mark.asyncio
async def test_a_departed_contact_reads_as_stale_with_admins_as_fallback(db, members):
    """The removal block is a check, not an invariant - never assume it held."""
    members["alice"] = dict(MEMBERSHIP, identity="alice", role="member")
    await create(client_id="scanbot")
    sa.update_service_account("scanbot", contact="alice")

    del members["alice"]
    resolved = sa.effective_contact(await sa.get_service_account("scanbot"))

    assert resolved == {"contact": None, "stale": True, "fallback": [OWNER]}


@pytest.mark.asyncio
async def test_get_returns_none_for_a_human_account(db):
    seed(db, "alice", status="active")

    assert await sa.get_service_account("alice") is None


def test_is_service_account_is_false_for_a_missing_record():
    assert sa.is_service_account(None) is False
    assert sa.is_service_account({}) is False


# Deletion -----------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_releases_the_seat_after_the_creator_is_offboarded(db, billing, members):
    """The regression this whole change exists to fix.

    The seat release used to re-derive the billing account from the creator's
    membership. Once the creator was removed from the account that lookup
    returned None, the release was skipped, and the account burned a slot
    against its plan limit permanently - with nothing on any screen to show
    for it. Reading `account_id` off the record is what ends that.
    """
    await create(client_id="scanbot")
    del members[OWNER]

    assert await sa.delete_service_account("scanbot", authorization="Bearer t") is True

    assert [url for url, _ in billing.released] == [
        f"https://control.opteryx.app/v1/accounts/{ACCOUNT}/service-accounts/scanbot"
    ]


@pytest.mark.asyncio
async def test_delete_of_an_un_backfilled_record_still_falls_back_to_the_creator(db, billing):
    """Not good, but the only source an un-backfilled record has."""
    seed(db, "legacy", type="service_account", owner=OWNER, status="active")

    assert await sa.delete_service_account("legacy", authorization="Bearer t") is True

    assert [url for url, _ in billing.released] == [
        f"https://control.opteryx.app/v1/accounts/{ACCOUNT}/service-accounts/legacy"
    ]


@pytest.mark.asyncio
async def test_delete_removes_the_account_and_its_credentials(db):
    await create()

    account = db.collection("clients").document("scanbot")
    credentials = account.collection("auth_tokens")
    pat = credentials.document("cred-1")
    pat.set({"type": "ci", "secret_hash": "argon2..."})
    binding = credentials.document("cred-2")
    binding.set({"type": "github-oidc", "federation_key": "github:repository_id:1"})

    assert await sa.delete_service_account("scanbot") is True

    # Credentials go with it. A freed name whose credentials outlived it would
    # hand them to whoever claimed the name next.
    assert not account.exists
    assert not pat.exists
    assert not binding.exists


@pytest.mark.asyncio
async def test_delete_refuses_a_human_account(db):
    """The endpoint is owner-authorized, but this is the last line before a
    user's own account gets deleted by a path meant for machines."""
    seed(db, "alice", status="active")

    assert await sa.delete_service_account("alice") is False
    assert db.collection("clients").document("alice").exists


@pytest.mark.asyncio
async def test_delete_is_false_for_a_missing_account(db):
    assert await sa.delete_service_account("nope") is False


# Billing attribution ------------------------------------------------------


def test_billing_follows_the_owner_for_a_service_account(monkeypatch):
    """The claim that makes usage land on someone's bill."""
    from app import core

    records = {
        "scanbot": {"type": "service_account", "owner": OWNER},
        OWNER: {"status": "active"},
    }
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: records.get(client_id))

    assert core._billing_identity_for("scanbot") == OWNER


def test_billing_identity_is_unchanged_for_everyone_else(monkeypatch):
    from app import core

    monkeypatch.setattr(core, "_get_client_record", lambda client_id: {"status": "active"})

    assert core._billing_identity_for(OWNER) == OWNER


def test_billing_falls_back_to_the_account_itself_if_owner_is_missing(monkeypatch):
    """A service account written before owners existed, or by hand."""
    from app import core

    monkeypatch.setattr(core, "_get_client_record", lambda client_id: {"type": "service_account"})

    assert core._billing_identity_for("scanbot") == "scanbot"
