from types import SimpleNamespace

import pytest
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


class DummyDoc:
    def __init__(self):
        self.data = None
        self.exists = False

    def get(self):
        return SimpleNamespace(exists=self.exists)

    def set(self, data):
        self.data = data
        self.exists = True


class DummyCollection:
    def __init__(self):
        self.docs = {}

    def document(self, doc_id):
        if doc_id not in self.docs:
            self.docs[doc_id] = DummyDoc()
        return self.docs[doc_id]


class DummyDB:
    def __init__(self):
        self._collections = {"auth_clients": DummyCollection()}

    def collection(self, name):
        return self._collections[name]


def test_admin_register_with_scopes(monkeypatch):
    # prepare environment and monkeypatches
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")

    from app import core

    dummy_db = DummyDB()
    monkeypatch.setattr(core, "_get_firestore_client", lambda: dummy_db)

    client = TestClient(service)
    data = {
        "client_id": "my-client",
        "client_secret": "secret",
        "status": "not-activated",
        "scopes": "read,write",
    }
    headers = {"x-admin-token": "admin-secret"}
    resp = client.post("/v1/admin/register", data=data, headers=headers)
    assert resp.status_code == 200
    stored = dummy_db.collection("auth_clients").document("my-client").data
    assert stored is not None
    assert stored.get("scopes") == ["read", "write"]
    assert stored.get("worker") == ""


def test_admin_register_fails_if_already_exists(monkeypatch):
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")
    from app import core

    dummy_db = DummyDB()
    # create pre-existing doc
    doc = dummy_db.collection("auth_clients").document("my-client")
    doc.exists = True
    doc.data = {"secret_hash": "abc"}
    monkeypatch.setattr(core, "_get_firestore_client", lambda: dummy_db)

    client = TestClient(service)
    data = {"client_id": "my-client", "client_secret": "secret"}
    headers = {"x-admin-token": "admin-secret"}
    resp = client.post("/v1/admin/register", data=data, headers=headers)
    assert resp.status_code == 409


def test_admin_register_with_worker(monkeypatch):
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")
    from app import core

    dummy_db = DummyDB()
    monkeypatch.setattr(core, "_get_firestore_client", lambda: dummy_db)

    client = TestClient(service)
    data = {
        "client_id": "my-client-2",
        "client_secret": "secret",
        "status": "not-activated",
        "scopes": "read",
        "worker": "w-123",
    }
    headers = {"x-admin-token": "admin-secret"}
    resp = client.post("/v1/admin/register", data=data, headers=headers)
    assert resp.status_code == 200
    stored = dummy_db.collection("auth_clients").document("my-client-2").data
    assert stored is not None
    assert stored.get("worker") == "w-123"
