"""Tests for JWT minting sourcing `billing_account`/`billing_eligible_at` from
the `billing_accounts` Firestore collection group (AUTH-1), instead of a
cached field on the client/user record.

See billing.opteryx/docs/design/api-v2.md ("authenticate.opteryx change: JWT
minting") and implementation-tickets.md (AUTH-1) for the design this
implements.
"""

import datetime
from types import SimpleNamespace

import pytest
from jose import jwt

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


class FakeMemberDoc:
    """A `billing_accounts/{account_id}/members/{identity}` row, as seen
    through a Firestore collection-group query - `to_dict()` for the row's
    own fields, `reference.parent.parent.id` for the owning account id
    (mirrors billing.opteryx's `find_existing_membership`, which reads the
    account id the same way rather than storing it as a field)."""

    def __init__(self, account_id: str, data: dict):
        self._data = data
        account_ref = SimpleNamespace(id=account_id)
        members_subcollection_ref = SimpleNamespace(parent=account_ref)
        self.reference = SimpleNamespace(parent=members_subcollection_ref)

    def to_dict(self):
        return dict(self._data)


class FakeCollectionGroupQuery:
    """Minimal stand-in for a Firestore `collection_group(...).where(...).where(...).limit(...)`
    chain - enough to support `_lookup_billing_membership`'s query shape."""

    def __init__(self, docs, filters=None, limit=None):
        self._docs = docs
        self._filters = filters or []
        self._limit = limit

    def where(self, field, op, value):
        return FakeCollectionGroupQuery(self._docs, self._filters + [(field, op, value)], self._limit)

    def limit(self, n):
        return FakeCollectionGroupQuery(self._docs, self._filters, n)

    def stream(self):
        def matches(doc):
            data = doc.to_dict()
            for field, op, value in self._filters:
                fval = data.get(field)
                if op == "==":
                    if fval != value:
                        return False
                elif op == "in":
                    if fval not in value:
                        return False
                else:  # pragma: no cover - only == and in are used
                    raise AssertionError(f"unexpected operator {op}")
            return True

        results = [d for d in self._docs if matches(d)]
        if self._limit is not None:
            results = results[: self._limit]
        return iter(results)


class FakeFirestoreClient:
    """Fake Firestore client exposing only `collection_group`, since
    `_lookup_billing_membership` never calls `.collection(...)` directly."""

    def __init__(self, member_docs=None):
        self._member_docs = member_docs or []

    def collection_group(self, name):
        assert name == "members"
        return FakeCollectionGroupQuery(self._member_docs)

    def collection(self, name):  # pragma: no cover - guard against accidental use
        raise AssertionError(
            "billing membership lookup should use collection_group, not collection"
        )


@pytest.fixture
def mock_keys(monkeypatch):
    """Same pattern as tests/test_token_refresh.py's `mock_keys` fixture -
    `core.create_access_token`/`create_user_access_token` resolve
    `app.keys.ensure_key_for_date`/`get_private_pem_for_date` dynamically via
    `__import__`, so patching the attributes on the real `app.keys` module
    is what actually takes effect."""
    from app import keys

    priv, pub = keys.generate_keypair()
    today_kid = datetime.date.today().strftime("%Y%m%d")

    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)

    return priv, pub, today_kid


def _decode(token, pub):
    return jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx", options={"verify_aud": True})


# ---------------------------------------------------------------------------
# create_access_token (client-credentials mint path, core.py ~line 265)
# ---------------------------------------------------------------------------


def test_create_access_token_active_membership_sets_billing_claims(mock_keys, monkeypatch):
    from app import core

    priv, pub, kid = mock_keys

    fake_rec = {"status": "active", "scopes": [], "entitlements": [], "worker": ""}
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: fake_rec)

    member_doc = FakeMemberDoc(
        "acct_123",
        {
            "identity": "client1",
            "role": "member",
            "status": "active",
            "added_at": 1000,
            "eligible_at": 1000 + 86400000,
            "min_age_ms": 86400000,
        },
    )
    fake_db = FakeFirestoreClient(member_docs=[member_doc])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token, _kid = core.create_access_token(
        client_id="client1", base_url="https://authenticate.opteryx.app", policies=[]
    )
    decoded = _decode(token, pub)

    assert decoded["billing_account"] == "acct_123"
    assert decoded["billing_eligible_at"] == 1000 + 86400000
    assert decoded["billing_role"] == "member"


def test_create_access_token_billing_admin_role_is_minted(mock_keys, monkeypatch):
    """The member row's `role` rides along into claims so consumers can tell a
    billing_admin from a plain member without a live lookup."""
    from app import core

    priv, pub, kid = mock_keys

    fake_rec = {"status": "active", "scopes": [], "entitlements": [], "worker": ""}
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: fake_rec)

    member_doc = FakeMemberDoc(
        "opteryx",
        {
            "identity": "client1",
            "role": "billing_admin",
            "status": "active",
            "added_at": 1000,
            "eligible_at": 1000,
            "min_age_ms": 0,
        },
    )
    fake_db = FakeFirestoreClient(member_docs=[member_doc])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token, _kid = core.create_access_token(
        client_id="client1", base_url="https://authenticate.opteryx.app", policies=[]
    )
    decoded = _decode(token, pub)

    assert decoded["billing_account"] == "opteryx"
    assert decoded["billing_role"] == "billing_admin"


def test_create_access_token_no_membership_yields_null_billing_claims(mock_keys, monkeypatch):
    from app import core

    priv, pub, kid = mock_keys

    fake_rec = {"status": "active", "scopes": [], "entitlements": [], "worker": ""}
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: fake_rec)

    fake_db = FakeFirestoreClient(member_docs=[])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token, _kid = core.create_access_token(
        client_id="client1", base_url="https://authenticate.opteryx.app", policies=[]
    )
    decoded = _decode(token, pub)

    assert decoded["billing_account"] is None
    assert decoded["billing_eligible_at"] is None
    assert decoded["billing_role"] is None


def test_create_access_token_pending_membership_yields_null_billing_claims(mock_keys, monkeypatch):
    """A `pending` (not yet accepted) invite must not count - only `status ==
    'active'` rows should resolve to a billing account, per api-v2.md."""
    from app import core

    priv, pub, kid = mock_keys

    fake_rec = {"status": "active", "scopes": [], "entitlements": [], "worker": ""}
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: fake_rec)

    pending_doc = FakeMemberDoc(
        "acct_456",
        {
            "identity": "client1",
            "role": "member",
            "status": "pending",
            "added_at": None,
            "eligible_at": None,
            "min_age_ms": None,
        },
    )
    fake_db = FakeFirestoreClient(member_docs=[pending_doc])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token, _kid = core.create_access_token(
        client_id="client1", base_url="https://authenticate.opteryx.app", policies=[]
    )
    decoded = _decode(token, pub)

    assert decoded["billing_account"] is None
    assert decoded["billing_eligible_at"] is None
    assert decoded["billing_role"] is None


def test_create_access_token_firestore_failure_fails_open(mock_keys, monkeypatch):
    """A transient Firestore error must not break token minting - it should
    fail open to the free-plan default, mirroring the existing policy-fetch
    fail-open behavior in the same function."""
    from app import core

    priv, pub, kid = mock_keys

    fake_rec = {"status": "active", "scopes": [], "entitlements": [], "worker": ""}
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: fake_rec)

    def boom():
        raise RuntimeError("firestore unavailable")

    monkeypatch.setattr(core, "_get_accounts_firestore_client", boom)

    token, _kid = core.create_access_token(
        client_id="client1", base_url="https://authenticate.opteryx.app", policies=[]
    )
    decoded = _decode(token, pub)

    assert decoded["billing_account"] is None
    assert decoded["billing_eligible_at"] is None
    assert decoded["billing_role"] is None


# ---------------------------------------------------------------------------
# create_user_access_token (user/refresh mint path, core.py ~line 346)
# ---------------------------------------------------------------------------


def test_create_user_access_token_active_membership_sets_billing_claims(mock_keys, monkeypatch):
    from app import core

    priv, pub, kid = mock_keys

    monkeypatch.setattr(core, "_get_client_record", lambda username: None)

    member_doc = FakeMemberDoc(
        "acct_789",
        {
            "identity": "alice",
            "role": "billing_admin",
            "status": "active",
            "added_at": 2000,
            "eligible_at": 2000 + 86400000,
            "min_age_ms": 86400000,
        },
    )
    fake_db = FakeFirestoreClient(member_docs=[member_doc])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token = core.create_user_access_token(username="alice", policies=[])
    decoded = _decode(token, pub)

    assert decoded["billing_account"] == "acct_789"
    assert decoded["billing_eligible_at"] == 2000 + 86400000
    assert decoded["billing_role"] == "billing_admin"


def test_create_user_access_token_no_membership_yields_null_billing_claims(mock_keys, monkeypatch):
    from app import core

    priv, pub, kid = mock_keys

    monkeypatch.setattr(core, "_get_client_record", lambda username: None)

    fake_db = FakeFirestoreClient(member_docs=[])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token = core.create_user_access_token(username="brand-new-user", policies=[])
    decoded = _decode(token, pub)

    assert decoded["billing_account"] is None
    assert decoded["billing_eligible_at"] is None
    assert decoded["billing_role"] is None


def test_create_user_access_token_pending_membership_yields_null_billing_claims(
    mock_keys, monkeypatch
):
    from app import core

    priv, pub, kid = mock_keys

    monkeypatch.setattr(core, "_get_client_record", lambda username: None)

    pending_doc = FakeMemberDoc(
        "acct_999",
        {
            "identity": "bob",
            "role": "member",
            "status": "pending",
            "added_at": None,
            "eligible_at": None,
            "min_age_ms": None,
        },
    )
    fake_db = FakeFirestoreClient(member_docs=[pending_doc])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    token = core.create_user_access_token(username="bob", policies=[])
    decoded = _decode(token, pub)

    assert decoded["billing_account"] is None
    assert decoded["billing_eligible_at"] is None
    assert decoded["billing_role"] is None


# ---------------------------------------------------------------------------
# _lookup_billing_membership - direct query-shape checks
# ---------------------------------------------------------------------------


def test_lookup_billing_membership_filters_by_identity_and_active_status(monkeypatch):
    from app import core

    mine_active = FakeMemberDoc(
        "acct_mine", {"identity": "carol", "status": "active", "eligible_at": 555}
    )
    someone_elses_active = FakeMemberDoc(
        "acct_theirs", {"identity": "dave", "status": "active", "eligible_at": 999}
    )
    mine_pending_elsewhere = FakeMemberDoc(
        "acct_other", {"identity": "carol", "status": "pending", "eligible_at": None}
    )
    fake_db = FakeFirestoreClient(
        member_docs=[mine_active, someone_elses_active, mine_pending_elsewhere]
    )
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    result = core._lookup_billing_membership("carol")

    assert result is not None
    assert result["_account_id"] == "acct_mine"
    assert result["eligible_at"] == 555


def test_lookup_billing_membership_returns_none_when_no_active_row(monkeypatch):
    from app import core

    fake_db = FakeFirestoreClient(member_docs=[])
    monkeypatch.setattr(core, "_get_accounts_firestore_client", lambda: fake_db)

    assert core._lookup_billing_membership("nobody") is None
