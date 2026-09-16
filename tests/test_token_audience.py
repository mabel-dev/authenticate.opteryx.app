"""A token this service mints must be accepted by this service's own endpoints.

`/oauth/introspect` (RFC 7662) and `/oauth/userinfo` verify the `aud` claim
before answering. They used to verify it against `DATA_AUDIENCE`, defaulting to
"opteryx-api", while every token the service mints carries `aud: "opteryx"` --
hardcoded in `create_access_token` and `create_user_access_token`, and matched
by `get_authenticated_subject`, `/oauth/authorize`'s session check and
`refresh_tokens.AUDIENCE`.

`DATA_AUDIENCE` appears nowhere else in the repository and is set by nothing in
the build, so unless it was set by hand on the Cloud Run revision, both
endpoints silently rejected every token this service issued: introspection
answered `{"active": false}` for a perfectly good token, and userinfo answered
401. A silent "not active" is indistinguishable from a revoked or forged token,
which is why this is a round-trip test rather than a unit test on the config.
"""

from __future__ import annotations

import pytest
from app.main import service
from conftest import patch_core_symbol
from fastapi.testclient import TestClient


@pytest.fixture
def minted_token(monkeypatch, signing_keypair):
    """A real access token, minted the way the /token endpoint mints one."""
    from app.core import create_access_token

    patch_core_symbol(
        monkeypatch,
        "_get_client_record",
        lambda cid: {"client_id": "client1", "status": "active", "scopes": ["read"]},
    )
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)
    monkeypatch.setattr("app.core._lookup_billing_membership", lambda identity: None)
    monkeypatch.setattr("app.core.fetch_policies_for_principal", lambda **kw: [])

    token, _kid = create_access_token("client1", "https://authenticate.opteryx.app")
    return token


def test_introspect_accepts_a_token_this_service_minted(minted_token):
    client = TestClient(service)

    resp = client.post("/oauth/introspect", data={"token": minted_token})

    assert resp.status_code == 200
    body = resp.json()
    assert body["active"] is True, (
        "introspection rejected a token this service just issued -- the audience "
        "it verifies against does not match the audience it mints"
    )
    assert body["sub"] == "client1"
    assert body["aud"] == "opteryx"


def test_userinfo_accepts_a_token_this_service_minted(minted_token):
    client = TestClient(service)

    resp = client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {minted_token}"})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["sub"] == "client1"
    assert body["aud"] == "opteryx"


def test_introspect_still_rejects_a_token_for_another_audience(monkeypatch, signing_keypair, signing_kid):
    """Fixing the mismatch must not turn the audience check off.

    The point of the check is that a token minted for a different service does
    not open this one; a fix that simply stopped verifying `aud` would make the
    two tests above pass and be strictly worse than the bug.
    """
    import datetime

    from jose import jwt

    priv, _ = signing_keypair
    now = datetime.datetime.now(datetime.timezone.utc)
    foreign = jwt.encode(
        {
            "sub": "client1",
            "iss": "https://authenticate.opteryx.app",
            "aud": "some-other-service",
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": signing_kid},
    )

    client = TestClient(service)

    assert client.post("/oauth/introspect", data={"token": foreign}).json()["active"] is False
    assert (
        client.get("/oauth/userinfo", headers={"Authorization": f"Bearer {foreign}"}).status_code
        == 401
    )


def test_the_audience_remains_configurable(monkeypatch, signing_keypair, signing_kid):
    """`TOKEN_AUDIENCE` overrides the default, as it already does in auth.py."""
    import datetime

    from jose import jwt

    priv, _ = signing_keypair
    now = datetime.datetime.now(datetime.timezone.utc)
    token = jwt.encode(
        {
            "sub": "client1",
            "iss": "https://authenticate.opteryx.app",
            "aud": "bespoke-audience",
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
        },
        priv,
        algorithm="RS256",
        headers={"kid": signing_kid},
    )

    client = TestClient(service)

    # Rejected under the default...
    assert client.post("/oauth/introspect", data={"token": token}).json()["active"] is False

    # ...accepted once the audience is configured to match.
    monkeypatch.setenv("TOKEN_AUDIENCE", "bespoke-audience")
    assert client.post("/oauth/introspect", data={"token": token}).json()["active"] is True
