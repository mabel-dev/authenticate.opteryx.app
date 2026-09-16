import base64
import hashlib
import datetime
import secrets
from types import SimpleNamespace

import pytest
from conftest import patch_core_symbol
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


class DummyDoc:
    def __init__(self):
        self.data = None
        self.exists = False

    def get(self):
        # The real Firestore snapshot carries the data as well as `exists`;
        # the code-exchange path reads `.to_dict()` off it.
        return SimpleNamespace(
            exists=self.exists, to_dict=lambda: self.data or {}, reference=self
        )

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
            "clients": DummyCollection(),
            "oauth_authorization_codes": DummyCollection(),
            "oauth_refresh_tokens": DummyCollection(),
        }

    def collection(self, name):
        return self._collections[name]


# `test_admin_register_accepts_redirect_uris` stood here. It exercised
# POST /v1/admin/register, removed in c2ea8e8 ("registration") when
# self-service registration moved to register.opteryx. The PKCE flow
# below is the part of this file that still has an endpoint behind it.
def test_oauth_authorization_code_pkce_flow(monkeypatch, signing_keypair, signing_kid):
    from app import core
    from app import keys

    # Create dummy DB and monkeypatch firestore functions
    dummy_db = DummyDB()
    patch_core_symbol(monkeypatch, "_get_firestore_client", lambda: dummy_db)
    patch_core_symbol(monkeypatch, "_get_accounts_firestore_client", lambda: dummy_db)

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
    patch_core_symbol(
        monkeypatch, "_get_client_record", lambda cid: fake_rec if cid == client_id else None
    )

    # Sign with the session keypair from conftest, so `public_pem_for_date`
    # (which /oauth/authorize uses to check the session cookie) agrees.
    priv, pub = signing_keypair
    today_kid = signing_kid
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)

    # https base_url, not the default http: the refresh cookie is set with
    # `secure=True`, and a cookie jar will refuse to store -- and therefore
    # never send back -- a Secure cookie received over plain http. Over http
    # the last leg of this flow fails with "missing refresh_token" for a
    # reason that has nothing to do with the service.
    client = TestClient(service, base_url="https://testserver")

    # /oauth/authorize only mints a code for a caller who has already signed
    # in -- the `opteryx_token` cookie the IDP callbacks set is what proves it.
    # Without this the endpoint answers 401 before PKCE is ever considered.
    from jose import jwt as _jwt

    now = datetime.datetime.now(datetime.timezone.utc)
    session_token = _jwt.encode(
        {
            "sub": client_id,
            "iss": "https://authenticate.opteryx.app",
            "aud": "opteryx",
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": today_kid},
    )
    client.cookies.set("opteryx_token", session_token)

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
        follow_redirects=False,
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

    # Introspect the returned access token. This needed a `DATA_AUDIENCE`
    # override until the audience mismatch was fixed; introspection now
    # verifies the same audience the service mints. See test_token_audience.py.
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
