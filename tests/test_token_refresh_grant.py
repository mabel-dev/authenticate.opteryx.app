"""
Tests for the /token endpoint with refresh_token grant type.
"""

import datetime
import uuid

import pytest
from conftest import patch_core_symbol
from app.main import service
from fastapi.testclient import TestClient
from jose import jwt

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


@pytest.fixture
def mock_keys(monkeypatch, signing_keypair):
    """Fixture providing mock RSA keys."""
    from app import keys

    priv, pub = signing_keypair  # conftest pins this pair for the whole suite
    today_kid = datetime.date.today().strftime("%Y%m%d")

    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)
    monkeypatch.setattr(keys, "public_pem_for_date", lambda kid: pub)

    return priv, pub, today_kid


def test_token_endpoint_refresh_grant(mock_keys, monkeypatch, signing_keypair):
    """Test /token endpoint with grant_type=refresh_token."""
    from app.auth import refresh_tokens

    priv, pub, kid = mock_keys

    username = "test_user"

    # Create a mock refresh token
    now = datetime.datetime.now(datetime.timezone.utc)
    refresh_payload = {
        "sub": username,
        "idp": "google",
        "token_type": "refresh",
        "seq": 0,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(days=28)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx",
    }

    refresh_token = jwt.encode(refresh_payload, priv, algorithm="RS256", headers={"kid": kid})

    # Mock the rotate_refresh_token function
    new_refresh_token = jwt.encode(
        {**refresh_payload, "seq": 1}, priv, algorithm="RS256", headers={"kid": kid}
    )

    new_access_payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(seconds=300)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx",
    }
    new_access_token = jwt.encode(new_access_payload, priv, algorithm="RS256", headers={"kid": kid})

    async def mock_rotate(refresh_token):
        # rotate_refresh_token returns (new_refresh_token, user_data); the
        # route mints the access token itself from the username it finds here.
        return new_refresh_token, {"username": username, "idp": "google"}

    # `app.routes.token` did `from ... import rotate_refresh_token` at import,
    # so patching the defining module alone would leave the route on the real one.
    patch_core_symbol(monkeypatch, "rotate_refresh_token", mock_rotate)
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: {"client_id": username, "scopes": []})
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)

    # Make request to /token endpoint
    client = TestClient(service)
    resp = client.post(
        "/token", data={"grant_type": "refresh_token", "refresh_token": refresh_token}
    )

    assert resp.status_code == 200, resp.text
    j = resp.json()

    # Verify response structure
    assert "access_token" in j
    assert "refresh_token" in j
    assert "expires_in" in j
    assert j["token_type"] == "bearer"

    # Verify tokens are valid
    access_decoded = jwt.decode(
        j["access_token"], pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    assert access_decoded["sub"] == username

    refresh_decoded = jwt.decode(
        j["refresh_token"], pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    assert refresh_decoded["sub"] == username
    assert refresh_decoded["seq"] == 1  # Sequence incremented


def test_token_endpoint_missing_refresh_token(mock_keys, signing_keypair):
    """Test /token endpoint rejects refresh_token grant without refresh_token parameter."""
    client = TestClient(service)

    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token"
            # Missing refresh_token parameter
        },
    )

    assert resp.status_code == 400


def test_token_endpoint_invalid_refresh_token(mock_keys, monkeypatch, signing_keypair):
    """Test /token endpoint rejects invalid refresh tokens."""
    from app.auth import refresh_tokens
    from fastapi import HTTPException

    priv, pub, kid = mock_keys

    # Mock rotate function to raise error
    async def mock_rotate_error(refresh_token):
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    monkeypatch.setattr(refresh_tokens, "rotate_refresh_token", mock_rotate_error)

    client = TestClient(service)
    resp = client.post(
        "/token", data={"grant_type": "refresh_token", "refresh_token": "invalid_token_xyz"}
    )

    assert resp.status_code == 401


def test_token_endpoint_client_credentials_with_pat(mock_keys, monkeypatch, signing_keypair):
    """Test /token endpoint uses PAT verification for client_credentials grant."""
    from app import client_credentials
    from app import core

    priv, pub, kid = mock_keys

    client_id = "test_client"
    client_secret = "test_secret_1234567890abcdef"

    # The route calls `verify_any_credential` (async), not `verify_credential`.
    async def _verify_ok(cid, secret):
        return {"client_id": cid, "credential_id": "cred-1"}

    patch_core_symbol(monkeypatch, "verify_any_credential", _verify_ok)
    # `_mint_machine_token` treats a None catalogs handle as "no policies".
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)

    # Mock core functions for token creation
    fake_rec = {"client_id": client_id, "scopes": ["read"]}
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: fake_rec)

    client = TestClient(service)
    resp = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )

    assert resp.status_code == 200, resp.text
    j = resp.json()

    assert "access_token" in j
    assert "expires_in" in j
    assert j["token_type"] == "bearer"


def test_token_endpoint_client_credentials_fallback(mock_keys, monkeypatch, signing_keypair):
    """Test /token endpoint falls back to legacy client record when PAT fails."""
    from app import client_credentials
    from app import core

    priv, pub, kid = mock_keys

    client_id = "test_client"
    client_secret = "test_secret"

    # No PAT matches, so the route falls through to the legacy client record.
    async def _verify_none(cid, secret):
        return None

    patch_core_symbol(monkeypatch, "verify_any_credential", _verify_none)
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)
    monkeypatch.setattr("app.core._lookup_billing_membership", lambda identity: None)

    # Mock legacy client verification to succeed
    fake_rec = {
        "client_id": client_id,
        "secret_hash": "legacy_hash",
        "salt": None,
        "scopes": ["read"],
    }
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: fake_rec)
    patch_core_symbol(
        monkeypatch, "_check_client_secret_hash", lambda secret_hash, provided, salt=None: True
    )

    client = TestClient(service)
    resp = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )

    assert resp.status_code == 200, resp.text
    j = resp.json()

    assert "access_token" in j
    # Should NOT have refresh_token for client_credentials grant
    assert "refresh_token" not in j or j.get("refresh_token") is None


def test_token_endpoint_unsupported_grant_type(mock_keys, signing_keypair):
    """Test /token endpoint rejects unsupported grant types."""
    client = TestClient(service)

    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",  # Not supported
            "code": "test_code",
        },
    )

    assert resp.status_code == 400
    assert "unsupported" in resp.text.lower() or "invalid" in resp.text.lower()
