"""Exercises the collection-consolidation migration against a Firestore fake.

The migration runs once, against production, and deletes data on its last
pass. These tests cover the behaviours that make that survivable: the copy is
complete, it is idempotent, it reaches credentials hanging off phantom parent
documents, and `--delete-legacy` refuses to run when verification fails.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_migration():
    spec = importlib.util.spec_from_file_location(
        "migrate_collections", ROOT / "scripts" / "migrate_collections.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["migrate_collections"] = module
    spec.loader.exec_module(module)
    return module


migrate = _load_migration()


# --- Firestore fake -------------------------------------------------------
#
# Models the two behaviours this migration depends on: `stream()` yields only
# documents that have been written, while `list_documents()` also yields
# "phantom" parents -- ids that exist solely because a subcollection hangs off
# them. The pre-migration code never wrote `clients/{id}` itself, so every
# credential in production lives under a phantom parent.


class FakeDoc:
    def __init__(self, store, path):
        self._store = store
        self.path = path

    @property
    def id(self):
        return self.path.split("/")[-1]

    @property
    def reference(self):
        return self

    @property
    def exists(self):
        return self.path in self._store.docs

    def to_dict(self):
        return dict(self._store.docs.get(self.path, {}))

    def collection(self, name):
        return FakeCollection(self._store, f"{self.path}/{name}")

    def collections(self):
        """Subcollection names directly beneath this document."""
        prefix = self.path + "/"
        seen = []
        for path in self._store.docs:
            if not path.startswith(prefix):
                continue
            rest = path[len(prefix) :].split("/")
            if len(rest) >= 2 and rest[0] not in seen:
                seen.append(rest[0])
        for name in sorted(seen):
            yield FakeCollection(self._store, f"{self.path}/{name}")

    def set(self, data, merge=False):
        if merge and self.path in self._store.docs:
            self._store.docs[self.path].update(data)
        else:
            self._store.docs[self.path] = dict(data)

    def update(self, data):
        self._store.docs.setdefault(self.path, {}).update(data)

    def delete(self):
        self._store.docs.pop(self.path, None)

    def get(self):
        return self


class FakeCollection:
    def __init__(self, store, path):
        self._store = store
        self.path = path

    @property
    def id(self):
        return self.path.split("/")[-1]

    def document(self, doc_id):
        return FakeDoc(self._store, f"{self.path}/{doc_id}")

    def stream(self):
        prefix = self.path + "/"
        for path in sorted(self._store.docs):
            rest = path[len(prefix) :] if path.startswith(prefix) else None
            if rest and "/" not in rest:
                yield FakeDoc(self._store, path)

    def list_documents(self):
        """Direct children, including phantom parents of subcollections."""
        prefix = self.path + "/"
        seen = []
        for path in sorted(self._store.docs):
            if not path.startswith(prefix):
                continue
            child = prefix + path[len(prefix) :].split("/")[0]
            if child not in seen:
                seen.append(child)
        for path in seen:
            yield FakeDoc(self._store, path)


class FakeBatch:
    def __init__(self, store):
        self._store = store
        self._ops = []

    def set(self, ref, data, merge=False):
        self._ops.append(("set", ref, data, merge))

    def delete(self, ref):
        self._ops.append(("delete", ref, None, False))

    def commit(self):
        for op, ref, data, merge in self._ops:
            if op == "set":
                ref.set(data, merge=merge)
            else:
                ref.delete()
        self._store.commits += 1
        self._ops = []


class FakeDB:
    def __init__(self, docs=None):
        self.docs = dict(docs or {})
        self.commits = 0

    def collection(self, name):
        return FakeCollection(self, name)

    def batch(self):
        return FakeBatch(self)


@pytest.fixture
def db():
    return FakeDB(
        {
            # accounts, with identities
            "auth_clients/acme": {"status": "active", "secret_hash": "h1"},
            "auth_clients/acme/identities/i1": {"email": "a@x.com", "provider": "google"},
            "auth_clients/acme/identities/i2": {"email": "a@y.com", "provider": "github"},
            "auth_clients/globex": {"status": "not-activated", "secret_hash": "h2"},
            # credentials, hanging off phantom `clients/{id}` parents
            "clients/acme/credentials/c1": {"type": "interactive", "secret_hash": "s1"},
            "clients/acme/credentials/c2": {"type": "ci", "secret_hash": "s2"},
            "clients/globex/credentials/c3": {"type": "interactive", "secret_hash": "s3"},
            # refresh-token sessions
            "users/acme/refresh-tokens/j1": {"sequence-id": 3, "idp": "google"},
            "users/globex/refresh-tokens/j2": {"sequence-id": 0, "idp": "credentials"},
        }
    )


def _copy(db, dry_run=False):
    batcher = migrate.Batcher(db, dry_run)
    accounts, subcounts = migrate.copy_accounts(db, batcher)
    credentials = migrate.copy_credentials(db, batcher)
    refresh, orphans = migrate.copy_refresh_tokens(db, batcher)
    batcher.flush()
    return {
        "accounts": accounts,
        "identities": subcounts.get("identities", 0),
        "subcounts": subcounts,
        "credentials": credentials,
        "refresh": refresh,
        "orphans": orphans,
    }


# --- copy -----------------------------------------------------------------


def test_copy_moves_every_document_to_the_new_layout(db):
    counts = _copy(db)

    assert counts["accounts"] == 2
    assert counts["identities"] == 2
    assert counts["credentials"] == 3
    assert counts["refresh"] == 2
    assert counts["orphans"] == []

    assert db.docs["clients/acme"] == {"status": "active", "secret_hash": "h1"}
    assert db.docs["clients/globex"] == {"status": "not-activated", "secret_hash": "h2"}
    assert db.docs["clients/acme/identities/i1"] == {"email": "a@x.com", "provider": "google"}
    assert db.docs["clients/acme/identities/i2"] == {"email": "a@y.com", "provider": "github"}
    assert db.docs["clients/acme/auth_tokens/c1"] == {"type": "interactive", "secret_hash": "s1"}
    assert db.docs["clients/acme/auth_tokens/c2"] == {"type": "ci", "secret_hash": "s2"}
    assert db.docs["clients/globex/auth_tokens/c3"] == {"type": "interactive", "secret_hash": "s3"}
    assert db.docs["clients/acme/refresh_tokens/j1"] == {"sequence-id": 3, "idp": "google"}
    assert db.docs["clients/globex/refresh_tokens/j2"] == {"sequence-id": 0, "idp": "credentials"}


def test_subcollections_owned_by_other_services_are_carried_over(db):
    """`auth_clients` is shared: agent.opteryx and jobs.opteryx keep data there.

    The copy must discover these rather than rely on a hardcoded list, or
    --delete-legacy destroys another service's data.
    """
    db.docs["auth_clients/acme/llm_providers/anthropic"] = {"api_key_secret": "sm://k1"}
    db.docs["auth_clients/acme/variables/region"] = {"value": "us-east1"}
    db.docs["auth_clients/globex/variables/tier"] = {"value": "gold"}

    counts = _copy(db)

    assert counts["subcounts"]["llm_providers"] == 1
    assert counts["subcounts"]["variables"] == 2
    assert db.docs["clients/acme/llm_providers/anthropic"] == {"api_key_secret": "sm://k1"}
    assert db.docs["clients/acme/variables/region"] == {"value": "us-east1"}
    assert db.docs["clients/globex/variables/tier"] == {"value": "gold"}


def test_verify_counts_foreign_subcollections(db):
    _copy(db)
    db.docs["auth_clients/acme/variables/region"] = {"value": "us-east1"}

    # Present on the source, never copied -> verification must fail.
    assert migrate.run_verify(db) is False

    _copy(db)
    assert migrate.run_verify(db) is True


def test_delete_removes_foreign_subcollections_only_after_they_are_copied(db):
    db.docs["auth_clients/acme/variables/region"] = {"value": "us-east1"}
    _copy(db)

    assert migrate.run_delete_legacy(db, dry_run=False, confirm="DELETE") == 0

    assert "auth_clients/acme/variables/region" not in db.docs
    assert db.docs["clients/acme/variables/region"] == {"value": "us-east1"}


def test_copy_leaves_the_legacy_paths_intact(db):
    _copy(db)

    # Rollback depends on the old code still finding its data.
    assert db.docs["auth_clients/acme"] == {"status": "active", "secret_hash": "h1"}
    assert db.docs["auth_clients/acme/identities/i1"]["email"] == "a@x.com"
    assert db.docs["clients/acme/credentials/c1"]["secret_hash"] == "s1"
    assert db.docs["users/acme/refresh-tokens/j1"]["sequence-id"] == 3


def test_dry_run_writes_nothing(db):
    before = dict(db.docs)

    counts = _copy(db, dry_run=True)

    assert counts["accounts"] == 2
    assert counts["credentials"] == 3
    assert db.docs == before
    assert db.commits == 0


def test_copy_is_idempotent(db):
    _copy(db)
    snapshot = dict(db.docs)

    _copy(db)

    assert db.docs == snapshot


def test_second_pass_picks_up_the_delta(db):
    """The pre-copy runs live; the in-window pass must catch what changed."""
    _copy(db)

    # A login and a rotation land after the pre-copy.
    db.docs["users/acme/refresh-tokens/j9"] = {"sequence-id": 0, "idp": "microsoft"}
    db.docs["users/acme/refresh-tokens/j1"]["sequence-id"] = 4
    db.docs["auth_clients/acme"]["last_authenticated_at"] = "2026-08-13T10:00:00Z"

    _copy(db)

    assert db.docs["clients/acme/refresh_tokens/j9"] == {"sequence-id": 0, "idp": "microsoft"}
    assert db.docs["clients/acme/refresh_tokens/j1"]["sequence-id"] == 4
    assert db.docs["clients/acme"]["last_authenticated_at"] == "2026-08-13T10:00:00Z"


def test_refresh_tokens_without_a_client_record_are_reported(db):
    db.docs["users/ghost/refresh-tokens/j3"] = {"sequence-id": 0}

    counts = _copy(db)

    assert counts["orphans"] == ["ghost"]
    # Reported, but still copied -- a session is not dropped silently.
    assert db.docs["clients/ghost/refresh_tokens/j3"] == {"sequence-id": 0}


def test_batches_are_committed_within_the_firestore_limit():
    docs = {f"auth_clients/c{i:04d}": {"status": "active"} for i in range(1000)}
    db = FakeDB(docs)

    counts = _copy(db)

    assert counts["accounts"] == 1000
    assert db.commits >= 1000 // migrate.BATCH_LIMIT
    assert all(f"clients/c{i:04d}" in db.docs for i in range(1000))


def test_user_parents_are_phantom_in_the_expected_case(db):
    """`users/{username}` is only ever a parent, so it holds no fields."""
    assert migrate.field_bearing_user_documents(db) == []


def test_field_bearing_user_documents_are_surfaced(db):
    """Anything with fields at `users/*` is unexpected and must not go quietly."""
    db.docs["users/acme"] = {"email": "someone@x.com", "providers": []}

    _copy(db)

    assert migrate.field_bearing_user_documents(db) == ["acme"]


# --- verify ---------------------------------------------------------------


def test_verify_fails_before_the_copy(db):
    assert migrate.run_verify(db) is False


def test_verify_passes_after_the_copy(db):
    _copy(db)

    assert migrate.run_verify(db) is True


def test_verify_catches_a_dropped_document(db):
    _copy(db)
    del db.docs["clients/acme/auth_tokens/c2"]

    assert migrate.run_verify(db) is False


# --- delete ---------------------------------------------------------------


def test_delete_requires_confirmation(db):
    _copy(db)

    assert migrate.run_delete_legacy(db, dry_run=False, confirm=None) == 1
    assert db.docs["auth_clients/acme"]  # untouched


def test_delete_refuses_when_verification_fails(db):
    # No copy has run, so the target is empty.
    assert migrate.run_delete_legacy(db, dry_run=False, confirm="DELETE") == 1
    assert db.docs["auth_clients/acme"]


def test_delete_removes_only_the_legacy_paths(db):
    _copy(db)

    assert migrate.run_delete_legacy(db, dry_run=False, confirm="DELETE") == 0

    assert not any(path.startswith("auth_clients/") for path in db.docs)
    assert not any(path.startswith("users/") for path in db.docs)
    assert not any("/credentials/" in path for path in db.docs)
    assert not any("/refresh-tokens/" in path for path in db.docs)

    # The new layout survives intact.
    assert db.docs["clients/acme"]["secret_hash"] == "h1"
    assert db.docs["clients/acme/identities/i1"]["email"] == "a@x.com"
    assert db.docs["clients/acme/auth_tokens/c1"]["secret_hash"] == "s1"
    assert db.docs["clients/acme/refresh_tokens/j1"]["sequence-id"] == 3
