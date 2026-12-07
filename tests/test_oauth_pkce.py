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
    import jwt as _jwt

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
    # A client_secret is refused outright rather than ignored: there is no
    # record-level secret left for this endpoint to check, and silently
    # accepting one would tell the caller its credential had been verified.
    # Asserted before the successful refresh, so the success also shows the
    # rejection did not consume the refresh token.
    secret_resp = client.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": "anything",
        },
    )
    assert secret_resp.status_code == 400, secret_resp.text
    assert "client_secret" in secret_resp.text

    # Perform refresh by sending the grant_type only; server will pick up cookie
    refresh_resp = client.post(
        "/oauth/token", data={"grant_type": "refresh_token", "client_id": client_id}
    )
    assert refresh_resp.status_code == 200, refresh_resp.text
    refresh_j = refresh_resp.json()
    assert "access_token" in refresh_j


# --- sign-in bounce: /oauth/authorize without a session ---------------------


def _pkce_client(monkeypatch, redirect_uri="https://frontend.example/callback"):
    dummy_db = DummyDB()
    patch_core_symbol(monkeypatch, "_get_firestore_client", lambda: dummy_db)
    patch_core_symbol(monkeypatch, "_get_accounts_firestore_client", lambda: dummy_db)
    rec = {"client_id": "client-pub", "status": "active", "redirect_uris": [redirect_uri]}
    patch_core_symbol(
        monkeypatch, "_get_client_record", lambda cid: rec if cid == "client-pub" else None
    )
    return TestClient(service, base_url="https://testserver")


_AUTHORIZE = {
    "response_type": "code",
    "client_id": "client-pub",
    "redirect_uri": "https://frontend.example/callback",
    "code_challenge": "abc123",
    "code_challenge_method": "S256",
    "state": "x y&z",
}


def test_authorize_without_session_parks_request_and_shows_sign_in(monkeypatch):
    client = _pkce_client(monkeypatch)
    resp = client.get(
        "/oauth/authorize", params=_AUTHORIZE, headers={"accept": "text/html"}, follow_redirects=False
    )
    assert resp.status_code == 200
    assert "/auth/google/authorize" in resp.text
    assert "/auth/github/authorize" in resp.text
    # Microsoft is not offered on this page (fieldnotes' sign-in journey).
    assert "/auth/microsoft/authorize" not in resp.text
    cookie = resp.headers.get("set-cookie", "")
    assert "opteryx_oauth_pending=" in cookie
    assert "HttpOnly" in cookie and "Secure" in cookie


def test_authorize_without_session_is_401_for_non_browsers(monkeypatch):
    client = _pkce_client(monkeypatch)
    resp = client.get(
        "/oauth/authorize",
        params=_AUTHORIZE,
        headers={"accept": "application/json"},
        follow_redirects=False,
    )
    assert resp.status_code == 401
    assert "set-cookie" not in resp.headers


def test_authorize_refuses_unregistered_redirect_before_sign_in(monkeypatch):
    client = _pkce_client(monkeypatch)
    params = dict(_AUTHORIZE, redirect_uri="https://evil.example/callback")
    resp = client.get(
        "/oauth/authorize", params=params, headers={"accept": "text/html"}, follow_redirects=False
    )
    assert resp.status_code == 400
    assert "set-cookie" not in resp.headers


def test_resume_goes_only_to_authorize_with_known_parameters():
    from types import SimpleNamespace
    from urllib.parse import parse_qs
    from urllib.parse import urlparse

    from app import oauth_pending

    parked = oauth_pending._encode(dict(_AUTHORIZE, evil="https://evil.example"))
    request = SimpleNamespace(cookies={oauth_pending.PENDING_COOKIE: parked})
    resp = oauth_pending.resume_pending_authorize(request, "session-token")
    assert resp is not None and resp.status_code == 303
    loc = urlparse(resp.headers["location"])
    assert loc.netloc == "" and loc.path == "/oauth/authorize"
    qs = parse_qs(loc.query)
    assert qs["state"] == ["x y&z"] and "evil" not in qs
    cookies = resp.headers.getlist("set-cookie")
    assert any(c.startswith("opteryx_token=session-token") and "HttpOnly" in c for c in cookies)
    assert any(c.startswith("opteryx_oauth_pending=") and "Max-Age=0" in c for c in cookies)


def test_resume_is_a_no_op_without_or_with_a_garbled_parked_request():
    from types import SimpleNamespace

    from app import oauth_pending

    assert oauth_pending.resume_pending_authorize(SimpleNamespace(cookies={}), "t") is None
    garbled = SimpleNamespace(cookies={oauth_pending.PENDING_COOKIE: "%%%not-base64"})
    assert oauth_pending.resume_pending_authorize(garbled, "t") is None
