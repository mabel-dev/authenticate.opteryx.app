"""
Tests for the /token endpoint with refresh_token grant type.
"""
import datetime
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from app.main import app
from fastapi.testclient import TestClient
from jose import jwt

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


@pytest.fixture
def mock_keys(monkeypatch):
    """Fixture providing mock RSA keys."""
    from app import keys
    
    priv, pub = keys.generate_keypair()
    today_kid = datetime.date.today().strftime("%Y%m%d")
    
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)
    monkeypatch.setattr(keys, "public_pem_for_date", lambda kid: pub)
    
    return priv, pub, today_kid


def test_token_endpoint_refresh_grant(mock_keys, monkeypatch):
    """Test /token endpoint with grant_type=refresh_token."""
    from app.auth import refresh_tokens
    
    priv, pub, kid = mock_keys
    
    username = "test_user"
    
    # Create a mock refresh token
    now = datetime.datetime.now(datetime.timezone.utc)
    refresh_payload = {
        "sub": username,
        "idp": "google",
        "type": "refresh",
        "seq": 0,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(days=28)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx"
    }
    
    refresh_token = jwt.encode(refresh_payload, priv, algorithm="RS256", headers={"kid": kid})
    
    # Mock the rotate_refresh_token function
    new_refresh_token = jwt.encode(
        {**refresh_payload, "seq": 1},
        priv,
        algorithm="RS256",
        headers={"kid": kid}
    )
    
    new_access_payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(seconds=300)).timestamp()),
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx"
    }
    new_access_token = jwt.encode(new_access_payload, priv, algorithm="RS256", headers={"kid": kid})
    
    async def mock_rotate(refresh_token):
        return new_refresh_token, new_access_token, 2419200
    
    monkeypatch.setattr(refresh_tokens, "rotate_refresh_token", mock_rotate)
    
    # Make request to /token endpoint
    client = TestClient(app)
    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token
        }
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
        j["access_token"],
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    assert access_decoded["sub"] == username
    
    refresh_decoded = jwt.decode(
        j["refresh_token"],
        pub,
        algorithms=["RS256"],
        options={"verify_aud": False}
    )
    assert refresh_decoded["sub"] == username
    assert refresh_decoded["seq"] == 1  # Sequence incremented


def test_token_endpoint_missing_refresh_token(mock_keys):
    """Test /token endpoint rejects refresh_token grant without refresh_token parameter."""
    client = TestClient(app)
    
    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token"
            # Missing refresh_token parameter
        }
    )
    
    assert resp.status_code == 400


def test_token_endpoint_invalid_refresh_token(mock_keys, monkeypatch):
    """Test /token endpoint rejects invalid refresh tokens."""
    from app.auth import refresh_tokens
    from fastapi import HTTPException
    
    priv, pub, kid = mock_keys
    
    # Mock rotate function to raise error
    async def mock_rotate_error(refresh_token):
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    
    monkeypatch.setattr(refresh_tokens, "rotate_refresh_token", mock_rotate_error)
    
    client = TestClient(app)
    resp = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": "invalid_token_xyz"
        }
    )
    
    assert resp.status_code == 401


def test_token_endpoint_client_credentials_with_pat(mock_keys, monkeypatch):
    """Test /token endpoint uses PAT verification for client_credentials grant."""
    from app import client_credentials
    from app import core
    
    priv, pub, kid = mock_keys
    
    client_id = "test_client"
    client_secret = "test_secret_1234567890abcdef"
    
    # Mock PAT verification to succeed
    monkeypatch.setattr(
        client_credentials,
        "verify_credential",
        lambda client_id, cred_id, provided_secret: True
    )
    
    # Mock core functions for token creation
    fake_rec = {"client_id": client_id, "scopes": ["read"]}
    monkeypatch.setattr(core, "_get_client_record", lambda cid: fake_rec)
    
    client = TestClient(app)
    resp = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret
        }
    )
    
    assert resp.status_code == 200, resp.text
    j = resp.json()
    
    assert "access_token" in j
    assert "expires_in" in j
    assert j["token_type"] == "bearer"


def test_token_endpoint_client_credentials_fallback(mock_keys, monkeypatch):
    """Test /token endpoint falls back to legacy client record when PAT fails."""
    from app import client_credentials
    from app import core
    
    priv, pub, kid = mock_keys
    
    client_id = "test_client"
    client_secret = "test_secret"
    
    # Mock PAT verification to fail
    monkeypatch.setattr(
        client_credentials,
        "verify_credential",
        lambda client_id, cred_id, provided_secret: False
    )
    
    # Mock legacy client verification to succeed
    fake_rec = {
        "client_id": client_id,
        "secret_hash": "legacy_hash",
        "salt": None,
        "scopes": ["read"]
    }
    monkeypatch.setattr(core, "_get_client_record", lambda cid: fake_rec)
    monkeypatch.setattr(
        core,
        "_check_client_secret_hash",
        lambda secret_hash, provided, salt=None: True
    )
    
    client = TestClient(app)
    resp = client.post(
        "/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret
        }
    )
    
    assert resp.status_code == 200, resp.text
    j = resp.json()
    
    assert "access_token" in j
    # Should NOT have refresh_token for client_credentials grant
    assert "refresh_token" not in j or j.get("refresh_token") is None


def test_token_endpoint_unsupported_grant_type(mock_keys):
    """Test /token endpoint rejects unsupported grant types."""
    client = TestClient(app)
    
    resp = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",  # Not supported
            "code": "test_code"
        }
    )
    
    assert resp.status_code == 400
    assert "unsupported" in resp.text.lower() or "invalid" in resp.text.lower()
