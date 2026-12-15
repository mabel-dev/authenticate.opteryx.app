"""Microsoft sign-in with a multi-tenant app registration.

With tenant `organizations` / `common` the id_token issuer carries the *user's*
tenant ID, and `mail` is whatever that tenant's administrator typed. These tests
pin the behaviour that makes that safe: issuer/tenant policy, and identity
matching on the object ID rather than on email.
"""

import base64
import json
import os
import sys
from pathlib import Path
from urllib.parse import parse_qs
from urllib.parse import urlparse

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import pytest
from conftest import patch_core_symbol
from fastapi.testclient import TestClient

from app import secrets as _secrets
from app.main import service

client = TestClient(service)

CLIENT_ID = "test-client-id"
PERSONAL_TID = "9188040d-6c67-4c5b-b112-36a304b66dad"
TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"


def _id_token(**claims):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'none'})}.{b64(claims)}."


def _claims(tid, oid="oid-1", **extra):
    base = {
        "tid": tid,
        "iss": f"https://login.microsoftonline.com/{tid}/v2.0",
        "aud": CLIENT_ID,
        "oid": oid,
        "sub": "pairwise-sub",
    }
    base.update(extra)
    return base


class _Resp:
    def __init__(self, body, status=200):
        self._body = body
        self.status_code = status

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


class _IdentityDoc:
    def __init__(self, data):
        self._data = data
        self.reference = self
        self.updated = {}

    def to_dict(self):
        return self._data

    def update(self, data):
        self.updated.update(data)


class _Identities:
    """Honours where() so a wrong query field actually matches nothing."""

    def __init__(self, items, filters=()):
        self._items = items
        self._filters = filters

    def where(self, field, _op, value):
        return _Identities(self._items, self._filters + ((field, value),))

    def stream(self):
        return iter(
            i for i in self._items if all(i.to_dict().get(f) == v for f, v in self._filters)
        )


class _ClientDoc:
    def __init__(self, cid, identities):
        self.id = cid
        self.reference = self
        self.updated = {}
        self._identities = identities

    def collection(self, _name):
        return _Identities(self._identities)

    def update(self, data):
        self.updated.update(data)


class _DB:
    def __init__(self, clients):
        self._clients = clients

    def collection(self, name):
        assert name == "clients"
        clients = self._clients

        class _C:
            def stream(self):
                return iter(clients)

        return _C()


@pytest.fixture
def ms(monkeypatch):
    """Configure the callback with a given tenant, id_token, Graph profile and DB."""
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "test-secret")
    monkeypatch.setenv(
        "MICROSOFT_REDIRECT_URI", "https://authenticate.opteryx.app/auth/microsoft/callback"
    )
    monkeypatch.delenv("MICROSOFT_EMAIL_MATCH_TENANTS", raising=False)
    # Don't let a real secret store answer for the tenant.
    monkeypatch.setattr("app.secret_store.get_secret_value", lambda name: None)
    _secrets.clear_cache()
    # The callback also mints a refresh token, which writes to Firestore.
    patch_core_symbol(
        monkeypatch, "create_refresh_token", lambda *a, **kw: ("fake-refresh", 3600)
    )
    patch_core_symbol(
        monkeypatch,
        "create_access_token",
        lambda cid, base, include_wildcard=False, **kw: ("fake-token", "kid"),
    )

    def run(*, tenant, id_token=None, profile=None, clients=(), email_tenants=None):
        monkeypatch.setenv("MICROSOFT_TENANT", tenant)
        if email_tenants is not None:
            monkeypatch.setenv("MICROSOFT_EMAIL_MATCH_TENANTS", email_tenants)
        _secrets.clear_cache()
        requested = {}

        def fake_get(url, timeout=2.0, headers=None):
            if ".well-known/openid-configuration" in url:
                requested["discovery"] = url
                return _Resp({"token_endpoint": "https://login.microsoftonline.com/x/token"})
            if "graph.microsoft.com/v1.0/me" in url:
                return _Resp(profile, 200) if profile else _Resp({}, 403)
            raise AssertionError("unexpected requests.get URL: " + url)

        def fake_post(url, data=None, timeout=5.0):
            body = {}
            if profile:
                body["access_token"] = "at"
            if id_token:
                body["id_token"] = id_token
            return _Resp(body)

        monkeypatch.setattr("requests.get", fake_get)
        monkeypatch.setattr("requests.post", fake_post)
        monkeypatch.setattr("app.core._get_accounts_firestore_client", lambda: _DB(list(clients)))
        resp = client.get("/auth/microsoft/callback?code=abc")
        resp.requested = requested
        return resp

    return run


def _identity(account_id, email="user@example.com"):
    return _IdentityDoc({"provider": "microsoft", "account_id": account_id, "email": email})


# --- authorize / discovery --------------------------------------------------


@pytest.mark.parametrize("tenant", ["organizations", "common"])
def test_authorize_uses_multi_tenant_endpoint(monkeypatch, tenant):
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("MICROSOFT_TENANT", tenant)
    monkeypatch.setattr("app.secret_store.get_secret_value", lambda name: None)
    _secrets.clear_cache()

    resp = client.get("/auth/microsoft/authorize", follow_redirects=False)
    assert resp.status_code == 307
    url = urlparse(resp.headers["location"])
    assert url.path == f"/{tenant}/oauth2/v2.0/authorize"
    assert parse_qs(url.query)["client_id"] == [CLIENT_ID]


def test_callback_discovers_token_endpoint_on_configured_tenant(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A)),
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert resp.status_code == 200
    assert "/organizations/v2.0/.well-known/openid-configuration" in resp.requested["discovery"]


# --- issuer / tenant policy --------------------------------------------------


@pytest.mark.parametrize("tenant", ["organizations", "common"])
def test_users_from_different_tenants_both_sign_in(ms, tenant):
    """The issuer differs per user's tenant; neither is rejected."""
    for tid in (TENANT_A, TENANT_B):
        resp = ms(
            tenant=tenant,
            id_token=_id_token(**_claims(tid, oid=f"oid-{tid[:2]}")),
            profile={"id": f"oid-{tid[:2]}", "mail": "u@example.com"},
            clients=[_ClientDoc("client-1", [_identity(f"oid-{tid[:2]}")])],
        )
        assert resp.status_code == 200, resp.text
        assert "migrate/#token=" in resp.text


def test_issuer_must_match_the_tokens_own_tenant(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, iss=f"https://login.microsoftonline.com/{TENANT_B}/v2.0")),
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert resp.status_code == 403


def test_audience_must_be_this_app(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, aud="some-other-app")),
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert resp.status_code == 403


def test_single_tenant_pins_tid(ms):
    ok = ms(
        tenant=TENANT_A,
        id_token=_id_token(**_claims(TENANT_A)),
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert ok.status_code == 200
    other = ms(
        tenant=TENANT_A,
        id_token=_id_token(**_claims(TENANT_B)),
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert other.status_code == 403


def test_organizations_rejects_personal_accounts(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(PERSONAL_TID)),
        profile={"id": "oid-1", "mail": "user@outlook.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert resp.status_code == 403


def test_common_accepts_personal_accounts(ms):
    resp = ms(
        tenant="common",
        id_token=_id_token(**_claims(PERSONAL_TID)),
        profile={"id": "oid-1", "mail": "user@outlook.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-1")])],
    )
    assert resp.status_code == 200


def test_graph_id_must_agree_with_token_oid(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, oid="oid-1")),
        profile={"id": "oid-2", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [_identity("oid-2")])],
    )
    assert resp.status_code == 403


# --- identity matching -------------------------------------------------------


def test_matches_existing_identity_by_object_id(ms):
    ident = _identity("oid-1", email="old@example.com")
    client_doc = _ClientDoc("client-1", [ident])
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, oid="oid-1")),
        # The user's email changed; the object ID did not.
        profile={"id": "oid-1", "mail": "renamed@example.com"},
        clients=[client_doc],
    )
    assert resp.status_code == 200
    assert "migrate/#token=" in resp.text
    assert "last_authenticated_at" in ident.updated


def test_email_alone_does_not_log_into_someone_elses_account(ms):
    """A tenant admin can set `mail` to any address (nOAuth). It must not match."""
    victim = _identity("victims-oid", email="victim@example.com")
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_B, oid="attackers-oid")),
        profile={"id": "attackers-oid", "mail": "victim@example.com"},
        clients=[_ClientDoc("victim-client", [victim])],
    )
    assert resp.status_code == 200
    assert "migrate/#token=" not in resp.text
    assert "register.opteryx.app/oauth-register" in resp.text
    assert "account_id=attackers-oid" in resp.text
    assert victim.updated == {}


def test_email_match_allowed_only_for_listed_tenants(ms):
    legacy = _identity("old-style-id", email="user@example.com")
    kwargs = dict(
        tenant="organizations",
        profile={"id": "oid-1", "mail": "user@example.com"},
        clients=[_ClientDoc("client-1", [legacy])],
    )

    listed = ms(
        id_token=_id_token(**_claims(TENANT_A)), email_tenants=f"{TENANT_A.upper()}", **kwargs
    )
    assert listed.status_code == 200
    assert "migrate/#token=" in listed.text

    unlisted = ms(id_token=_id_token(**_claims(TENANT_B)), email_tenants=TENANT_A, **kwargs)
    assert "migrate/#token=" not in unlisted.text
    assert "register.opteryx.app/oauth-register" in unlisted.text


def test_id_token_fallback_keys_on_oid_not_sub(ms):
    ident = _identity("oid-1")
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, oid="oid-1", email="user@example.com")),
        profile=None,  # Graph unavailable
        clients=[_ClientDoc("client-1", [ident])],
    )
    assert resp.status_code == 200
    assert "migrate/#token=" in resp.text
    assert "last_authenticated_at" in ident.updated


def test_unknown_user_is_sent_to_registration_with_object_id(ms):
    resp = ms(
        tenant="organizations",
        id_token=_id_token(**_claims(TENANT_A, oid="new-oid")),
        profile={"id": "new-oid", "mail": "new@example.com"},
        clients=[],
    )
    assert resp.status_code == 200
    assert "register.opteryx.app/oauth-register" in resp.text
    assert "account_id=new-oid" in resp.text
    assert "provider=microsoft" in resp.text
