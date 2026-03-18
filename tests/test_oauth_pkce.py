import base64
import hashlib
import datetime
import secrets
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

    def to_dict(self):
        return self.data or {}

    def set(self, data):
        self.data = data
        self.exists = True

    def update(self, data):
        if not self.data:
            self.data = {}
        self.data.update(data)
        self.exists = True


class DummyCollection:
    def __init__(self):
        self.docs = {}

    def document(self, doc_id):
        if doc_id not in self.docs:
            self.docs[doc_id] = DummyDoc()
        # Return a dummy object that supports get(), set(), update(), and reference attribute
        return self.docs[doc_id]

    # support where(...).limit(1).stream() pattern
    def where(self, field, op, value):
        class Q:
            def __init__(self, collection, field, op, value):
                self.collection = collection
                self.field = field
                self.value = value

            def limit(self, n):
                return self

            def stream(self):
                # Return docs that have a field value matching
                for doc in self.collection.docs.values():
                    d = doc.to_dict() or {}
                    if d.get(self.field) == self.value:
                        yield SimpleNamespace(exists=True, to_dict=lambda d=d: d, reference=doc)

        return Q(self, field, op, value)


class DummyDB:
    def __init__(self):
        self._collections = {
            "auth_clients": DummyCollection(),
            "oauth_authorization_codes": DummyCollection(),
            "oauth_refresh_tokens": DummyCollection(),
        }

    def collection(self, name):
        return self._collections[name]


def test_admin_register_accepts_redirect_uris(monkeypatch):
    from app import core
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")
    dummy_db = DummyDB()
    monkeypatch.setattr(core, "_get_firestore_client", lambda: dummy_db)

    client = TestClient(service)
    data = {
        "client_id": "my-client",
        "client_secret": "secret",
        "status": "not-activated",
        "scopes": "read,write",
        "redirect_uris": "https://app.example/callback,https://app2.example/cb",
    }
    headers = {"x-admin-token": "admin-secret"}
    resp = client.post("/v1/admin/register", data=data, headers=headers)
    assert resp.status_code == 200
    stored = dummy_db.collection("auth_clients").document("my-client").data
    assert stored is not None
    assert stored.get("redirect_uris") == [
        "https://app.example/callback",
        "https://app2.example/cb",
    ]


def test_oauth_authorization_code_pkce_flow(monkeypatch):
    from app import core
    from app import keys

    # Create dummy DB and monkeypatch firestore functions
    dummy_db = DummyDB()
    monkeypatch.setattr(core, "_get_firestore_client", lambda: dummy_db)

    # Build fake client record with redirect_uris and active status
    client_id = "client-pub"
    redirect_uri = "https://frontend.example/callback"
    fake_rec = {
        "client_id": client_id,
        "secret_hash": None,
        "salt": None,
        "scopes": ["openid"],
        "status": "active",
        "redirect_uris": [redirect_uri],
    }
    monkeypatch.setattr(
        core, "_get_client_record", lambda cid: fake_rec if cid == client_id else None
    )

    # Provide a keypair from app.keys.generate_keypair
    priv, pub = keys.generate_keypair()
    today_kid = datetime.date.today().strftime("%Y%m%d")
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)

    client = TestClient(service)

    # PKCE code verifier and challenge
    code_verifier = secrets.token_urlsafe(64)[:64]
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    # Call authorize endpoint
    resp = client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": "xyz",
        },
        allow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    loc = resp.headers.get("location")
    assert loc is not None
    assert "code=" in loc

    # Extract the code
    from urllib.parse import urlparse, parse_qs

    parsed = urlparse(loc)
    qs = parse_qs(parsed.query)
    assert qs.get("state") == ["xyz"]
    code = qs.get("code")[0]

    # Exchange code for token using authorization_code grant
    token_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": code_verifier,
        },
    )
    assert token_resp.status_code == 200, token_resp.text
    j = token_resp.json()
    assert "access_token" in j
    assert "refresh_token" in j
    # Cookie should be set with the refresh token
    sc = token_resp.headers.get("set-cookie")
    assert sc is not None

    # Introspect the returned access token
    intros = client.post("/oauth/introspect", data={"token": j["access_token"]})
    assert intros.status_code == 200
    assert intros.json().get("active") is True

    # Refresh the access token using the refresh token cookie (no client_secret)
    # TestClient exposes cookies via client.cookies
    refresh_cookie = token_resp.cookies.get("opteryx_refresh")
    assert refresh_cookie is not None
    # Perform refresh by sending the grant_type only; server will pick up cookie
    refresh_resp = client.post(
        "/oauth/token", data={"grant_type": "refresh_token", "client_id": client_id}
    )
    assert refresh_resp.status_code == 200, refresh_resp.text
    refresh_j = refresh_resp.json()
    assert "access_token" in refresh_j
