"""Tests for /token endpoint ensuring last_authenticated_at is updated on success."""

import types
import sys
import os
import json
import sys
from pathlib import Path
import pytest

# Ensure repo root on sys.path so `import app` works in local pytest runs
ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_token_updates_last_authenticated(monkeypatch):
    # Arrange: fake _get_client_record to return an active client
    monkeypatch.setattr("app.routes.token._get_client_record", lambda cid: {"status": "active", "secret_hash": "hsh", "salt": None})
    # Bypass secret check
    monkeypatch.setattr("app.routes.token._check_client_secret_hash", lambda secret_hash, provided, salt=None: True)

    # Inject fake google.cloud.firestore with SERVER_TIMESTAMP sentinel
    sentinel = object()
    mod_google = types.ModuleType("google")
    mod_cloud = types.ModuleType("google.cloud")
    mod_firestore = types.ModuleType("google.cloud.firestore")
    mod_firestore.SERVER_TIMESTAMP = sentinel
    sys.modules.setdefault("google", mod_google)
    sys.modules.setdefault("google.cloud", mod_cloud)
    sys.modules.setdefault("google.cloud.firestore", mod_firestore)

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
            assert name == "auth_clients"
            return FakeCollection()

    monkeypatch.setattr("app.routes.token._get_firestore_client", lambda: FakeDB())

    # Act
    resp = client.post("/token", data={"client_id": "c1", "client_secret": "s"})

    # Assert
    assert resp.status_code == 200
    assert "last_authenticated_at" in fake_doc.updated
    assert fake_doc.updated["last_authenticated_at"] is sentinel
