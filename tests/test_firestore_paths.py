"""Pins the Firestore paths the request path actually touches.

The collection consolidation is a breaking data migration: if the code and the
migration script disagree about a single path segment, the symptom is a silent
auth outage rather than a test failure. These tests record the full document
path of every read and write so a drift shows up here first.
"""

from __future__ import annotations

import importlib

import pytest

from app import firestore_paths


class RecordingCollection:
    def __init__(self, db, path: str):
        self._db = db
        self.path = path

    def document(self, doc_id: str):
        return RecordingDocument(self._db, f"{self.path}/{doc_id}")

    def stream(self):
        self._db.streamed.append(self.path)
        return iter(())

    def list_documents(self):
        return iter(())


class RecordingDocument:
    def __init__(self, db, path: str):
        self._db = db
        self.path = path

    def collection(self, name: str):
        return RecordingCollection(self._db, f"{self.path}/{name}")

    def set(self, data, **kwargs):
        self._db.written.append(self.path)

    def update(self, data):
        self._db.written.append(self.path)

    def delete(self):
        self._db.deleted.append(self.path)

    def get(self):
        self._db.read.append(self.path)
        return RecordingSnapshot()


class RecordingSnapshot:
    exists = False

    def to_dict(self):
        return {}


class RecordingDB:
    def __init__(self):
        self.read: list[str] = []
        self.written: list[str] = []
        self.deleted: list[str] = []
        self.streamed: list[str] = []

    def collection(self, name: str):
        return RecordingCollection(self, name)

    def batch(self):
        return self

    def commit(self):
        pass


@pytest.fixture
def db(monkeypatch):
    recorder = RecordingDB()
    # `app.auth.refresh_tokens` is the only module still holding both handles:
    # the OAuth refresh collection stays on the default database while the
    # account collections moved. Patch whichever names a module actually binds.
    for module in ("app.core", "app.client_credentials", "app.auth.refresh_tokens"):
        for accessor in ("_get_firestore_client", "_get_accounts_firestore_client"):
            mod = importlib.import_module(module)
            if hasattr(mod, accessor):
                monkeypatch.setattr(mod, accessor, lambda: recorder)
    return recorder


# --- path helpers ---------------------------------------------------------


def test_path_helpers_build_the_agreed_layout():
    recorder = RecordingDB()

    assert firestore_paths.client_ref(recorder, "acme").path == "clients/acme"
    assert firestore_paths.identities_ref(recorder, "acme").path == "clients/acme/identities"
    assert firestore_paths.auth_tokens_ref(recorder, "acme").path == "clients/acme/auth_tokens"
    assert firestore_paths.auth_token_ref(recorder, "acme", "c1").path == "clients/acme/auth_tokens/c1"
    assert firestore_paths.refresh_tokens_ref(recorder, "acme").path == "clients/acme/refresh_tokens"
    assert firestore_paths.refresh_token_ref(recorder, "acme", "j1").path == "clients/acme/refresh_tokens/j1"


def test_no_legacy_collection_names_leak_into_helpers():
    recorder = RecordingDB()
    for ref in (
        firestore_paths.client_ref(recorder, "acme"),
        firestore_paths.identities_ref(recorder, "acme"),
        firestore_paths.auth_tokens_ref(recorder, "acme"),
        firestore_paths.refresh_tokens_ref(recorder, "acme"),
    ):
        assert not ref.path.startswith("auth_clients/")
        assert not ref.path.startswith("users/")
        assert "/credentials" not in ref.path
        assert "/refresh-tokens" not in ref.path


# --- request-path reads and writes ----------------------------------------


def test_client_record_lookup_reads_clients(db, monkeypatch):
    from app import core

    monkeypatch.setattr(core, "_CLIENT_CACHE", {})
    core._get_client_record("acme")

    assert db.read == ["clients/acme"]


def test_client_adapter_reads_clients(db):
    from app.adapters import firestore_adapter

    firestore_adapter.get_client_record("acme")

    assert db.read == ["clients/acme"]


@pytest.mark.asyncio
async def test_credential_create_writes_auth_tokens(db):
    from app.client_credentials import create_credential

    cred_id, _secret, _metadata = await create_credential("acme", expires_in_days=30)

    assert db.written == [f"clients/acme/auth_tokens/{cred_id}"]


@pytest.mark.asyncio
async def test_credential_verify_reads_auth_tokens(db):
    from app.client_credentials import verify_credential

    await verify_credential("acme", "cred-1", "secret")

    assert db.read == ["clients/acme/auth_tokens/cred-1"]


@pytest.mark.asyncio
async def test_credential_revoke_targets_auth_tokens(db):
    from app.client_credentials import revoke_credential

    await revoke_credential("acme", "cred-1")

    assert db.read == ["clients/acme/auth_tokens/cred-1"]


@pytest.mark.asyncio
async def test_verify_any_credential_streams_auth_tokens(db):
    from app.client_credentials import verify_any_credential

    await verify_any_credential("acme", "secret")

    assert db.streamed == ["clients/acme/auth_tokens"]


@pytest.mark.asyncio
async def test_list_credentials_streams_auth_tokens(db):
    from app.client_credentials import list_credentials

    await list_credentials("acme")

    assert db.streamed == ["clients/acme/auth_tokens"]


@pytest.mark.asyncio
async def test_refresh_token_revoke_targets_refresh_tokens(db):
    from app.auth.refresh_tokens import revoke_refresh_token

    await revoke_refresh_token("acme", "jti-1")

    assert db.deleted == ["clients/acme/refresh_tokens/jti-1"]


@pytest.mark.asyncio
async def test_list_refresh_tokens_streams_refresh_tokens(db):
    from app.auth.refresh_tokens import list_user_refresh_tokens

    await list_user_refresh_tokens("acme")

    assert db.streamed == ["clients/acme/refresh_tokens"]


def test_revoke_all_user_tokens_streams_refresh_tokens(db):
    from app.auth.refresh_tokens import _revoke_all_user_tokens

    _revoke_all_user_tokens("acme")

    assert db.streamed == ["clients/acme/refresh_tokens"]
