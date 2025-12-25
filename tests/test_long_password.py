"""Ensure registration and login handle passwords longer than 72 bytes (bcrypt limit).

This test uses a mocked Firestore DB (in-memory) to avoid network calls.
"""

from fastapi.testclient import TestClient
from types import SimpleNamespace

from app.main import app


class DummyDoc:
    def __init__(self):
        self._data = None
        self.exists = False

    def get(self):
        return SimpleNamespace(exists=self.exists)

    def set(self, data):
        self._data = data
        self.exists = True

    def to_dict(self):
        return self._data


class DummyCollection:
    def __init__(self):
        self.docs = {}

    def document(self, doc_id):
        if doc_id not in self.docs:
            self.docs[doc_id] = DummyDoc()
        return self.docs[doc_id]

    def where(self, field, op, value):
        # Very small subset: support where("email", "==", email)
        class Query:
            def __init__(self, docs):
                self.docs = docs

            def limit(self, n):
                return self

            def stream(self):
                for doc in self.docs.values():
                    d = doc.to_dict()
                    if not d:
                        continue
                    if d.get(field) == value:
                        # mimic firestore DocumentSnapshot by attaching to_dict method
                        class Snap:
                            def __init__(self, data, id_):
                                self._d = data
                                self.id = id_
                                self.exists = True

                            def to_dict(self):
                                return self._d

                        yield Snap(d, next(k for k, v in self.docs.items() if v is doc))

        return Query(self.docs)


class DummyDB:
    def __init__(self):
        self._collections = {"users": DummyCollection()}

    def collection(self, name):
        return self._collections[name]


def test_long_password_registration_and_login(monkeypatch):
    # Arrange
    dummy_db = DummyDB()
    # The Firestore helper was imported into the firestore_user_db module; patch it directly
    import app.auth.firestore_user_db as userdb_mod

    monkeypatch.setattr(userdb_mod, "_get_firestore_client", lambda: dummy_db)

    client = TestClient(app)

    # Create a very long password (>72 bytes)
    long_password = "p" * 200  # simple ASCII -> 200 bytes
    email = "longpass@example.com"

    # Act: register
    resp = client.post(
        "/auth/register",
        json={"email": email, "password": long_password},
    )

    # Assert registration succeeded (201 or 200 depending on router)
    assert resp.status_code in (200, 201), resp.text

    # Act: login
    resp2 = client.post(
        "/auth/jwt/login",
        data={"username": email, "password": long_password},
    )

    # Assert login succeeded and returned tokens
    assert resp2.status_code == 200, resp2.text
    data = resp2.json()
    assert "access_token" in data
    assert "refresh_token" in data

    # Ensure last_authenticated_at was recorded on the user document
    # Find the user doc in the dummy DB
    user_docs = list(dummy_db._collections["users"].docs.values())
    assert len(user_docs) == 1
    user_doc = user_docs[0]
    ud = user_doc.to_dict()
    assert ud.get("last_authenticated_at") is not None
