"""Tests for the notification feed.

The invariant worth defending here is that a feed is reachable only by the
account it belongs to. There is no route that takes a client_id from the
caller on the read side, so the tests assert the *absence* of a way in: a
token for one subject sees that subject's feed and nothing else, whatever it
asks for.

The rest covers the states a bell can be in - unread counting, read, dismissed
- because those are what the Studio renders, and the mock that preceded this
kept them in localStorage where they were per-browser.
"""

from datetime import datetime
from datetime import timezone

import pytest
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("jose")

from app.main import service  # noqa: E402

KID = "12345678"
# Real-shaped client ids: `validate_client_id` requires 4-32 chars starting
# with a letter, and a 3-character name silently turns every cross-account
# assertion below into a vacuous one.
ALICE = "alice_acct"
BOB = "bob_acct"


@pytest.fixture
def client():
    return TestClient(service)


@pytest.fixture(autouse=True)
def admin_secret(monkeypatch):
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")


def _bearer_token_for(subject, monkeypatch):
    from app import keys
    from jose import jwt as jose_jwt

    priv, pub = keys.generate_keypair()
    monkeypatch.setattr("app.keys.public_jwk_for_date", lambda kid: pub)

    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "aud": "opteryx",
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + 60,
    }
    token = jose_jwt.encode(payload, priv, algorithm="RS256", headers={"kid": KID})
    return f"Bearer {token}"


class FakeSnapshot:
    def __init__(self, collection, doc_id, data):
        self._collection = collection
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self):
        return dict(self._data) if self._data is not None else None

    @property
    def reference(self):
        return FakeDocument(self._collection, self.id)


class FakeDocument:
    def __init__(self, collection, doc_id):
        self._collection = collection
        self.id = doc_id

    def set(self, data, **kwargs):
        self._collection.docs[self.id] = dict(data)

    def update(self, data):
        self._collection.docs.setdefault(self.id, {}).update(data)

    def delete(self):
        self._collection.docs.pop(self.id, None)

    def get(self):
        return FakeSnapshot(self._collection, self.id, self._collection.docs.get(self.id))

    def collection(self, name):
        return self._collection.db.collection(f"{self._collection.path}/{self.id}/{name}")


class FakeQuery:
    def __init__(self, collection, descending=False, limit=None):
        self._collection = collection
        self._descending = descending
        self._limit = limit

    def order_by(self, field, direction=None):
        return FakeQuery(self._collection, direction == "DESCENDING", self._limit)

    def limit(self, n):
        return FakeQuery(self._collection, self._descending, n)

    def stream(self):
        items = sorted(
            self._collection.docs.items(),
            key=lambda kv: kv[1].get("created_at", 0),
            reverse=self._descending,
        )
        if self._limit is not None:
            items = items[: self._limit]
        return iter(FakeSnapshot(self._collection, k, v) for k, v in items)


class FakeCollection:
    def __init__(self, db, path):
        self.db = db
        self.path = path
        self.docs = {}

    def document(self, doc_id):
        return FakeDocument(self, doc_id)

    def order_by(self, field, direction=None):
        return FakeQuery(self, direction == "DESCENDING").order_by(field, direction)

    def stream(self):
        return FakeQuery(self).stream()


class FakeFirestore:
    def __init__(self):
        self.collections = {}

    def collection(self, path):
        if path not in self.collections:
            self.collections[path] = FakeCollection(self, path)
        return self.collections[path]

    def feed(self, client_id):
        return self.collection(f"clients/{client_id}/notifications").docs


@pytest.fixture
def db(monkeypatch):
    """An in-memory Firestore standing in for the account tree."""
    fake = FakeFirestore()

    # Patched at both call sites: app.notifications binds the helper at import
    # time, so patching app.core alone reaches nothing and the test falls
    # through to a real client.
    for module in ("app.core", "app.notifications"):
        monkeypatch.setattr(f"{module}._get_firestore_client", lambda: fake, raising=False)

    class _Query:
        DESCENDING = "DESCENDING"

    monkeypatch.setattr(
        "google.cloud.firestore.Query", _Query, raising=False
    )
    return fake


def _create(client, client_id, **overrides):
    payload = {
        "client_id": client_id,
        "kind": "grant.added",
        "title": "Access granted",
        "body": "You were granted READ on the finance collection.",
    }
    payload.update(overrides)
    return client.post(
        "/internal/notifications",
        json=payload,
        headers={"X-Admin-Token": "admin-secret"},
    )


# ---------------------------------------------------------------- document


def test_document_shape_defaults():
    from app import notifications

    doc = notifications.new_notification_doc(
        kind="grant.added", title="Access granted", now_ms=1_000
    )

    assert doc["read_at"] is None
    assert doc["dismissed_at"] is None
    # Reserved for the group fan-out the design defers; present and null now so
    # it never needs backfilling onto documents whose provenance is gone.
    assert doc["dedupe_key"] is None
    assert doc["expires_at"] > doc["created_at"]


def test_document_rejects_unknown_severity():
    from app import notifications

    with pytest.raises(ValueError):
        notifications.new_notification_doc(kind="k", title="t", severity="loud")


def test_transient_kinds_expire_sooner_than_account_events():
    from app import notifications

    account = notifications.new_notification_doc(
        kind="account.created", title="t", now_ms=0
    )
    transient = notifications.new_notification_doc(
        kind="query.finished", title="t", now_ms=0
    )
    assert transient["expires_at"] < account["expires_at"]


# ------------------------------------------------------------------- write


def test_create_requires_admin_token(client, db):
    response = client.post(
        "/internal/notifications",
        json={"client_id": ALICE, "kind": "grant.added", "title": "hi"},
    )
    assert response.status_code == 403
    assert db.feed(ALICE) == {}


def test_create_writes_into_the_named_feed(client, db):
    assert _create(client, ALICE).status_code == 201

    assert len(db.feed(ALICE)) == 1
    assert db.feed(BOB) == {}


def test_create_rejects_a_malformed_notification(client, db):
    response = _create(client, ALICE, severity="loud")
    assert response.status_code == 400
    assert db.feed(ALICE) == {}


# -------------------------------------------------------------------- read


def test_list_returns_own_feed_with_unread_count(client, db, monkeypatch):
    _create(client, ALICE, title="First")
    _create(client, ALICE, title="Second")
    _create(client, BOB, title="Not yours")

    response = client.get(
        "/notifications", headers={"Authorization": _bearer_token_for(ALICE, monkeypatch)}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["unread"] == 2
    assert {n["title"] for n in body["notifications"]} == {"First", "Second"}


def test_list_cannot_be_pointed_at_another_account(client, db, monkeypatch):
    """The feed comes from the token, so a client_id in the query is inert."""
    _create(client, BOB, title="Bob's business")

    response = client.get(
        "/notifications",
        params={"client_id": BOB},
        headers={"Authorization": _bearer_token_for(ALICE, monkeypatch)},
    )

    assert response.status_code == 200
    assert response.json()["notifications"] == []


def test_list_requires_a_token(client, db):
    assert client.get("/notifications").status_code == 401


def test_unread_counts_the_whole_feed_not_the_page(client, db, monkeypatch):
    for i in range(5):
        _create(client, ALICE, title=f"n{i}")

    response = client.get(
        "/notifications",
        params={"limit": 2},
        headers={"Authorization": _bearer_token_for(ALICE, monkeypatch)},
    )

    body = response.json()
    assert len(body["notifications"]) == 2
    assert body["unread"] == 5


# ------------------------------------------------------------- read state


def test_marking_read_clears_it_from_the_unread_count(client, db, monkeypatch):
    _create(client, ALICE)
    token = _bearer_token_for(ALICE, monkeypatch)
    notification_id = client.get("/notifications", headers={"Authorization": token}).json()[
        "notifications"
    ][0]["id"]

    assert (
        client.post(
            f"/notifications/{notification_id}/read", headers={"Authorization": token}
        ).status_code
        == 200
    )

    body = client.get("/notifications", headers={"Authorization": token}).json()
    assert body["unread"] == 0
    # Read, not gone: it stays in the feed.
    assert len(body["notifications"]) == 1


def test_dismissing_removes_it_from_the_feed_but_keeps_the_document(
    client, db, monkeypatch
):
    _create(client, ALICE)
    token = _bearer_token_for(ALICE, monkeypatch)
    notification_id = client.get("/notifications", headers={"Authorization": token}).json()[
        "notifications"
    ][0]["id"]

    client.post(f"/notifications/{notification_id}/dismiss", headers={"Authorization": token})

    assert client.get("/notifications", headers={"Authorization": token}).json() == {
        "notifications": [],
        "unread": 0,
    }
    # The document survives: group suppression, when it lands, needs the
    # decision to outlive the notification that prompted it.
    assert db.feed(ALICE)[notification_id]["dismissed_at"] is not None


def test_cannot_mark_another_accounts_notification_read(client, db, monkeypatch):
    _create(client, BOB)
    notification_id = next(iter(db.feed(BOB)))

    response = client.post(
        f"/notifications/{notification_id}/read",
        headers={"Authorization": _bearer_token_for(ALICE, monkeypatch)},
    )

    assert response.status_code == 404
    assert db.feed(BOB)[notification_id]["read_at"] is None


def test_read_all_marks_every_unread(client, db, monkeypatch):
    for i in range(3):
        _create(client, ALICE, title=f"n{i}")
    token = _bearer_token_for(ALICE, monkeypatch)

    response = client.post("/notifications/read-all", headers={"Authorization": token})

    assert response.json()["updated"] == 3
    assert client.get("/notifications", headers={"Authorization": token}).json()["unread"] == 0


def test_read_all_leaves_dismissed_alone(client, db, monkeypatch):
    _create(client, ALICE)
    token = _bearer_token_for(ALICE, monkeypatch)
    notification_id = next(iter(db.feed(ALICE)))
    client.post(f"/notifications/{notification_id}/dismiss", headers={"Authorization": token})

    assert client.post("/notifications/read-all", headers={"Authorization": token}).json()[
        "updated"
    ] == 0
    assert db.feed(ALICE)[notification_id]["read_at"] is None


# ------------------------------------------------------------------ paths


def test_feed_hangs_off_the_client_record():
    from app import firestore_paths

    fake = FakeFirestore()
    ref = firestore_paths.notification_ref(fake, ALICE, "abc")
    assert ref._collection.path == f"clients/{ALICE}/notifications"
