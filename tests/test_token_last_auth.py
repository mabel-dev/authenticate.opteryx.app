"""Tests for /token endpoint ensuring last_authenticated_at is updated on success."""

import types
import sys
from pathlib import Path

# Ensure repo root on sys.path so `import app` works in local pytest runs
ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from conftest import patch_core_symbol
from fastapi.testclient import TestClient
from app.main import service

client = TestClient(service)


def test_token_updates_last_authenticated(monkeypatch):
    # Arrange: fake _get_client_record to return an active client
    patch_core_symbol(
        monkeypatch,
        "_get_client_record",
        lambda cid: {"status": "active", "secret_hash": "hsh", "salt": None, "scopes": []},
    )
    # Bypass secret check
    patch_core_symbol(
        monkeypatch, "_check_client_secret_hash", lambda secret_hash, provided, salt=None: True
    )

    # No stored PAT matches, so the route falls through to the legacy record.
    async def _no_pat(cid, secret):
        return None

    patch_core_symbol(monkeypatch, "verify_any_credential", _no_pat)
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)
    monkeypatch.setattr("app.core._lookup_billing_membership", lambda identity: None)

    # The real sentinel, not a fabricated one: the previous version of this
    # test built a fake `google.cloud.firestore` module and installed it with
    # `sys.modules.setdefault`, which is a no-op once the real module has been
    # imported -- so it asserted against a sentinel the code never used.
    from google.cloud import firestore as _firestore

    sentinel = _firestore.SERVER_TIMESTAMP

    # Fake Firestore DB that records updates to client document
    class FakeDoc:
        def __init__(self):
            self.updated = {}

        def update(self, data):
            self.updated.update(data)

    fake_doc = FakeDoc()

    class FakeCollection:
        def document(self, _id):
            return fake_doc

    class FakeDB:
        def collection(self, name):
            assert name == "clients"
            return FakeCollection()

    patch_core_symbol(monkeypatch, "_get_accounts_firestore_client", lambda: FakeDB())

    # Act
    resp = client.post("/token", data={"client_id": "client1", "client_secret": "s"})

    # Assert
    assert resp.status_code == 200
    assert "last_authenticated_at" in fake_doc.updated
    assert fake_doc.updated["last_authenticated_at"] is sentinel
