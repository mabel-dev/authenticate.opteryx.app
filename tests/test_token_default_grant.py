import datetime

import pytest
from conftest import patch_core_symbol
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


def test_token_endpoint_defaults_to_client_credentials(monkeypatch, signing_keypair):
    # Monkeypatch core functions to avoid Firestore and secret backends
    from app import core
    from app import keys

    # Build fake client record
    fake_rec = {"client_id": "client1", "secret_hash": "abc", "salt": None, "scopes": ["x"]}
    patch_core_symbol(monkeypatch, "_get_client_record", lambda client_id: fake_rec)
    patch_core_symbol(monkeypatch, "_check_client_secret_hash", lambda secret_hash, provided, salt=None: True
    )

    # Provide a keypair from app.keys.generate_keypair
    priv, pub = signing_keypair  # conftest pins this pair for the whole suite
    today_kid = datetime.date.today().strftime("%Y%m%d")
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)

    client = TestClient(service)
    resp = client.post("/token", data={"client_id": "client1", "client_secret": "s"})
    assert resp.status_code == 200, resp.text
    j = resp.json()
    assert "access_token" in j
    assert "expires_in" in j
    # Decode and verify worker claim default is blank
    from jose import jwt

    decoded = jwt.decode(
        j["access_token"], pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    assert decoded.get("worker") == ""


def test_token_includes_worker_claim_when_present(monkeypatch, signing_keypair):
    from app import core
    from app import keys

    # Build fake client record with worker
    fake_rec = {
        "client_id": "client2",
        "secret_hash": "abc",
        "salt": None,
        "scopes": ["x"],
        "worker": "worker-42",
    }
    patch_core_symbol(monkeypatch, "_get_client_record", lambda client_id: fake_rec)
    patch_core_symbol(monkeypatch, "_check_client_secret_hash", lambda secret_hash, provided, salt=None: True
    )
    priv, pub = signing_keypair  # conftest pins this pair for the whole suite
    today_kid = datetime.date.today().strftime("%Y%m%d")
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: today_kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)

    client = TestClient(service)
    resp = client.post("/token", data={"client_id": "client2", "client_secret": "s"})
    assert resp.status_code == 200, resp.text
    j = resp.json()
    assert "access_token" in j
    from jose import jwt

    decoded = jwt.decode(
        j["access_token"], pub, algorithms=["RS256"], options={"verify_aud": False}
    )
    assert decoded.get("worker") == "worker-42"
