"""The /token endpoint treats a missing grant_type as client_credentials.

Exercised through the `auth_tokens` credential path, which since the removal of
the record-level client secret is the only way the grant can succeed.
"""

import pytest
from conftest import patch_core_symbol
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


def test_token_endpoint_defaults_to_client_credentials(monkeypatch, signing_keypair):
    # A stored credential matches, so the grant succeeds without grant_type
    # ever being named in the request.
    patch_core_symbol(
        monkeypatch, "verify_any_credential", lambda cid, secret: {"type": "pat"}
    )
    patch_core_symbol(
        monkeypatch, "_get_client_record", lambda cid: {"client_id": cid, "status": "active"}
    )
    monkeypatch.setattr("app.core._get_firestore_catalogs_client", lambda: None)
    monkeypatch.setattr("app.core._lookup_billing_membership", lambda identity: None)

    client = TestClient(service)
    resp = client.post("/token", data={"client_id": "client1", "client_secret": "s"})
    assert resp.status_code == 200, resp.text
    j = resp.json()
    assert "access_token" in j
    assert "expires_in" in j
