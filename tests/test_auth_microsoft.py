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

from app.main import app

client = TestClient(app)


def test_microsoft_authorize_redirect():
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_REDIRECT_URI"] = "https://authenticate.opteryx.app/auth/microsoft/callback"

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
    os.environ["MICROSOFT_REDIRECT_URI"] = "https://authenticate.opteryx.app/auth/microsoft/callback"

    # Mock discovery to return a token_endpoint
    def fake_get(url, timeout=2.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"}

        return Resp()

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

    resp = client.get("/auth/microsoft/callback?code=abc")
    assert resp.status_code == 200
    data = resp.json()
    assert data.get("access_token") == "at"
    assert data.get("id_token") == "id"
    assert data.get("refresh_token") == "rt"


def test_microsoft_endpoints_use_secret_store(monkeypatch):
    # Clear cached values and remove env vars so we exercise secret store fallback
    from app import secrets as _secrets
    _secrets.clear_cache()
    os.environ.pop("MICROSOFT_CLIENT_ID", None)
    os.environ.pop("MICROSOFT_CLIENT_SECRET", None)
    os.environ.pop("MICROSOFT_REDIRECT_URI", None)

    # Secret store should be used for client id/secret
    monkeypatch.setattr("app.secret_store.get_secret_value", lambda name: {
        "microsoft-oauth-client-id": "store-client-id",
        "microsoft-oauth-client-secret": "store-client-secret",
        "microsoft-oauth-tenant-id": "common",
    }.get(name))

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
                return {"token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"}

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


def test_microsoft_callback_token_exchange_failure(monkeypatch):
    os.environ["MICROSOFT_CLIENT_ID"] = "test-client-id"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "test-secret"
    os.environ["MICROSOFT_REDIRECT_URI"] = "https://authenticate.opteryx.app/auth/microsoft/callback"

    # Mock discovery to return a token_endpoint
    def fake_get(url, timeout=2.0):
        class Resp:
            status_code = 200

            def raise_for_status(self):
                return None

            def json(self):
                return {"token_endpoint": "https://login.microsoftonline.com/common/oauth2/v2.0/token"}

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