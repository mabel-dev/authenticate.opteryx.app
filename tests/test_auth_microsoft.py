"""Tests for Microsoft OAuth endpoints."""

import os
import json
import sys
from pathlib import Path

# Ensure repo root on sys.path so `import app` works in local pytest runs
ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
import requests

from app.main import service

client = TestClient(service)


def test_microsoft_authorize_redirect():
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_REDIRECT_URI"] = (
        "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    resp = client.get("/auth/microsoft/authorize", follow_redirects=False)
    assert resp.status_code == 307 or resp.status_code == 302
    loc = resp.headers.get("location")
    assert loc is not None
    assert "login.microsoftonline.com" in loc
    assert "client_id=test-client-id" in loc
    assert "redirect_uri=" in loc


def test_microsoft_callback_token_exchange_success(monkeypatch):
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "test-secret"
    os.environ["MICROSOFT_REDIRECT_URI"] = (
        "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    # Mock discovery to return a token_endpoint
    def fake_get(url, timeout=2.0, headers=None):
        # Discovery call
        if ".well-known/openid-configuration" in url:

            class Resp:
                status_code = 200

                def raise_for_status(self):
                    return None

                def json(self):
                    return {
                        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                    }

            return Resp()
        # Profile fetch
        if "graph.microsoft.com/v1.0/me" in url:

            class Resp:
                status_code = 200

                def raise_for_status(self):
                    return None

                def json(self):
                    return {
                        "id": "acct-1",
                        "mail": "user@example.com",
                        "userPrincipalName": "user@example.com",
                    }

            return Resp()
        raise AssertionError("unexpected requests.get URL: " + url)

    # Mock token exchange
    def fake_post(url, data=None, timeout=5.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"access_token": "at", "id_token": "id", "refresh_token": "rt"}

        # Validate we got the expected fields
        assert url == "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        assert data["code"] == "abc"
        return Resp()

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr("requests.post", fake_post)

    # Mock Firestore client to simulate an existing client with matching identity
    class FakeIdentityDoc:
        def __init__(self, data):
            self._data = data
            # reference.update will record updates here
            self.reference = self
            self.updated = {}

        def to_dict(self):
            return self._data

        def update(self, data):
            self.updated.update(data)

    class FakeIdentitiesCollection:
        def __init__(self, items):
            self._items = items

        def where(self, *_args, **_kwargs):
            return self

        def stream(self):
            return iter(self._items)

    # create the identity instance so we can assert it was updated
    identity_instance = FakeIdentityDoc(
        {"email": "user@example.com", "provider": "microsoft", "account_id": "acct-1"}
    )

    class FakeClientDoc:
        def __init__(self, id):
            self.id = id
            self.reference = self
            self.updated = {}

        def collection(self, _name):
            # return identities collection with one identity matching the email
            return FakeIdentitiesCollection([identity_instance])

        def update(self, data):
            self.updated.update(data)

    client_instance = FakeClientDoc("client-123")

    class FakeClientsCollection:
        def stream(self):
            return iter([client_instance])

    class FakeDB:
        def collection(self, name):
            if name == "auth_clients":
                return FakeClientsCollection()
            raise AssertionError("unexpected collection: " + name)

    # Inject fake google.cloud.firestore with SERVER_TIMESTAMP sentinel to assert we wrote the sentinel
    import types
    import sys

    sentinel = object()
    mod_google = types.ModuleType("google")
    mod_cloud = types.ModuleType("google.cloud")
    mod_firestore = types.ModuleType("google.cloud.firestore")
    mod_firestore.SERVER_TIMESTAMP = sentinel
    sys.modules.setdefault("google", mod_google)
    sys.modules.setdefault("google.cloud", mod_cloud)
    sys.modules.setdefault("google.cloud.firestore", mod_firestore)

    monkeypatch.setattr("app.routes.auth._get_firestore_client", lambda: FakeDB())
    # Monkeypatch create_access_token to avoid dependence on Firestore internals
    monkeypatch.setattr(
        "app.routes.auth.create_access_token", lambda cid, base: ("fake-token", "kid")
    )

    resp = client.get("/auth/microsoft/callback?code=abc")
    assert resp.status_code == 200
    assert "migrate/#token=" in resp.text
    # Ensure the identity record was updated with last_authenticated_at sentinel
    assert (
        "last_authenticated_at" in identity_instance.updated
        and identity_instance.updated["last_authenticated_at"] is sentinel
    )
    # Ensure the client root document was updated
    assert (
        "last_authenticated_at" in client_instance.updated
        and client_instance.updated["last_authenticated_at"] is sentinel
    )


def test_microsoft_callback_id_token_fallback(monkeypatch):
    import base64
    import json

    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "test-secret"

    def fake_get(url, timeout=2.0, headers=None):
        # Discovery call
        if ".well-known/openid-configuration" in url:

            class Resp:
                status_code = 200

                def raise_for_status(self):
                    return None

                def json(self):
                    return {
                        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                    }

            return Resp()
        raise AssertionError("unexpected requests.get URL: " + url)

    # Build a fake id_token with payload containing sub and email
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"sub": "acct-3", "email": "fallback@example.com"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    fake_id_token = f"{header}.{payload}."

    def fake_post(url, data=None, timeout=5.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"id_token": fake_id_token}

        # Validate we got the expected fields
        assert url == "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        assert data["code"] == "abc"
        return Resp()

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr("requests.post", fake_post)

    # Mock Firestore client to simulate an existing client with matching identity
    class FakeIdentityDoc:
        def __init__(self, data):
            self._data = data
            self.reference = self
            self.updated = {}

        def to_dict(self):
            return self._data

        def update(self, data):
            self.updated.update(data)

    class FakeIdentitiesCollection:
        def __init__(self, items):
            self._items = items

        def where(self, *_args, **_kwargs):
            return self

        def stream(self):
            return iter(self._items)

    identity_instance = FakeIdentityDoc(
        {"email": "fallback@example.com", "provider": "microsoft", "account_id": "acct-3"}
    )

    class FakeClientDoc:
        def __init__(self, cid):
            self.id = cid
            self.reference = self
            self.updated = {}

        def collection(self, _name):
            # return identities collection with one identity matching the email
            return FakeIdentitiesCollection([identity_instance])

        def update(self, data):
            self.updated.update(data)

    client_instance = FakeClientDoc("client-fallback")

    class FakeClientsCollection:
        def stream(self):
            return iter([client_instance])

    class FakeDB:
        def collection(self, name):
            if name == "auth_clients":
                return FakeClientsCollection()
            raise AssertionError("unexpected collection: " + name)

    # Inject fake google.cloud.firestore with SERVER_TIMESTAMP sentinel to assert we wrote the sentinel
    import types
    import sys

    sentinel = object()
    mod_google = types.ModuleType("google")
    mod_cloud = types.ModuleType("google.cloud")
    mod_firestore = types.ModuleType("google.cloud.firestore")
    mod_firestore.SERVER_TIMESTAMP = sentinel
    sys.modules.setdefault("google", mod_google)
    sys.modules.setdefault("google.cloud", mod_cloud)
    sys.modules.setdefault("google.cloud.firestore", mod_firestore)

    monkeypatch.setattr("app.routes.auth._get_firestore_client", lambda: FakeDB())
    monkeypatch.setattr(
        "app.routes.auth.create_access_token", lambda cid, base: ("fake-token", "kid")
    )

    resp = client.get("/auth/microsoft/callback?code=abc")
    assert resp.status_code == 200
    assert "migrate/#token=" in resp.text
    assert (
        "last_authenticated_at" in identity_instance.updated
        and identity_instance.updated["last_authenticated_at"] is sentinel
    )
    assert (
        "last_authenticated_at" in client_instance.updated
        and client_instance.updated["last_authenticated_at"] is sentinel
    )


def test_microsoft_endpoints_use_secret_store(monkeypatch):
    # Clear cached values and remove env vars so we exercise secret store fallback
    from app import secrets as _secrets

    _secrets.clear_cache()
    os.environ.pop("MICROSOFT_CLIENT_ID", None)
    os.environ.pop("MICROSOFT_CLIENT_SECRET", None)
    os.environ.pop("MICROSOFT_REDIRECT_URI", None)

    # Secret store should be used for client id/secret
    monkeypatch.setattr(
        "app.secret_store.get_secret_value",
        lambda name: {
            "microsoft-oauth-client-id": "store-client-id",
            "microsoft-oauth-client-secret": "store-client-secret",
            "microsoft-oauth-tenant-id": "common",
        }.get(name),
    )

    resp = client.get("/auth/microsoft/authorize", follow_redirects=False)
    assert resp.status_code in (302, 307)
    loc = resp.headers.get("location")
    assert "client_id=store-client-id" in loc

    # Mock discovery and token exchange similar to the other test
    def fake_get(url, timeout=2.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {
                    "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                }

        return Resp()

    def fake_post(url, data=None, timeout=5.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"access_token": "at"}

        # Validate we got expected client_id and client_secret
        assert data.get("client_id") == "store-client-id"
        assert data.get("client_secret") == "store-client-secret"
        return Resp()

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr("requests.post", fake_post)

    resp = client.get("/auth/microsoft/callback?code=xyz")
    assert resp.status_code == 200
    assert resp.json().get("access_token") == "at"


def test_microsoft_callback_onboarding(monkeypatch):
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "test-secret"
    os.environ["MICROSOFT_REDIRECT_URI"] = (
        "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    def fake_get(url, timeout=2.0, headers=None):
        # Discovery call
        if ".well-known/openid-configuration" in url:

            class Resp:
                status_code = 200

                def raise_for_status(self):
                    return None

                def json(self):
                    return {
                        "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                    }

            return Resp()
        # Profile fetch
        if "graph.microsoft.com/v1.0/me" in url:

            class Resp:
                status_code = 200

                def raise_for_status(self):
                    return None

                def json(self):
                    return {
                        "id": "acct-2",
                        "mail": "new@example.com",
                        "userPrincipalName": "new@example.com",
                    }

            return Resp()
        raise AssertionError("unexpected requests.get URL: " + url)

    def fake_post(url, data=None, timeout=5.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"access_token": "at"}

        return Resp()

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr("requests.post", fake_post)

    # Mock Firestore with no clients
    class FakeClientsCollectionEmpty:
        def stream(self):
            return iter([])

    class FakeDBEmpty:
        def collection(self, name):
            if name == "auth_clients":
                return FakeClientsCollectionEmpty()

            class Dummy:
                def document(self, _id):
                    class DocRef:
                        def set(self, _data):
                            # record that set was called
                            Dummy.called = True

                    return DocRef()

            return Dummy()

    monkeypatch.setattr("app.routes.auth._get_firestore_client", lambda: FakeDBEmpty())

    resp = client.get("/auth/microsoft/callback?code=abc")
    assert resp.status_code == 200
    assert "Complete Registration" in resp.text


def test_microsoft_callback_token_exchange_failure(monkeypatch):
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "test-secret"
    os.environ["MICROSOFT_REDIRECT_URI"] = (
        "https://authenticate.opteryx.app/auth/microsoft/callback"
    )

    # Mock discovery to return a token_endpoint
    def fake_get(url, timeout=2.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {
                    "token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"
                }

        return Resp()

    # Mock a failed token exchange (400 with JSON error body)
    def fake_post(url, data=None, timeout=5.0):
        class Resp:
            status_code = 400

            def raise_for_status(self):
                raise requests.HTTPError("400 Client Error")

            def json(self):
                return {"error": "invalid_grant", "error_description": "Bad authorization code"}

            @property
            def text(self):
                return json.dumps(self.json())

        return Resp()

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr("requests.post", fake_post)

    resp = client.get("/auth/microsoft/callback?code=bad")
    assert resp.status_code == 502
    # Detail includes the status code for easier debugging
    assert "status=400" in resp.json().get("detail")
