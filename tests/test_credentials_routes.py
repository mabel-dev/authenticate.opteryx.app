"""Tests for the credential (PAT) HTTP endpoints' authorization rules.

Callers may manage credentials for their own client_id (bearer token whose
`sub` claim matches the :client_id path param), or for any client_id with
the admin token.
"""

from datetime import datetime
from datetime import timezone

import pytest
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")
pytest.importorskip("jose")

KID = "12345678"


@pytest.fixture(autouse=True)
def admin_secret(monkeypatch):
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")


@pytest.fixture
def client():
    return TestClient(service)


def _bearer_token_for(subject, monkeypatch):
    from app import keys
    from jose import jwt as jose_jwt

    priv, pub = keys.generate_keypair()
    monkeypatch.setattr("app.keys.public_jwk_for_date", lambda kid: pub)

    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "aud": "opteryx",
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + 60,
    }
    token = jose_jwt.encode(payload, priv, algorithm="RS256", headers={"kid": KID})
    return f"Bearer {token}"


def test_create_credential_requires_auth(client):
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "interactive", "expires_in_days": 30},
    )
    assert resp.status_code == 401


def test_create_credential_rejects_other_users_token(client, monkeypatch):
    token = _bearer_token_for("someone-else", monkeypatch)
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "interactive", "expires_in_days": 30},
        headers={"Authorization": token},
    )
    assert resp.status_code == 403


def test_create_credential_succeeds_for_own_client_id(client, monkeypatch):
    from app import client_credentials

    def fake_create_credential(**kwargs):
        return "cred-id", "opt_secret_01", {"type": kwargs["credential_type"]}

    monkeypatch.setattr(client_credentials, "create_credential", fake_create_credential)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "interactive", "expires_in_days": 365},
        headers={"Authorization": token},
    )
    assert resp.status_code == 200


def test_create_credential_succeeds_with_admin_token(client, monkeypatch):
    from app import client_credentials

    def fake_create_credential(**kwargs):
        return "cred-id", "opt_secret_01", {"type": kwargs["credential_type"]}

    monkeypatch.setattr(client_credentials, "create_credential", fake_create_credential)

    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "interactive", "expires_in_days": 365},
        headers={"x-admin-token": "admin-secret"},
    )
    assert resp.status_code == 200


def test_create_credential_passes_the_description_through(client, monkeypatch):
    from app import client_credentials

    seen = {}

    def fake_create_credential(**kwargs):
        seen.update(kwargs)
        return "cred-id", "opt_secret_01", {"type": kwargs["credential_type"]}

    monkeypatch.setattr(client_credentials, "create_credential", fake_create_credential)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "laptop", "description": "Nightly export", "expires_in_days": 30},
        headers={"Authorization": token},
    )
    assert resp.status_code == 200
    assert seen["description"] == "Nightly export"


def test_create_credential_rejects_an_overlong_description(client, monkeypatch):
    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "laptop", "description": "x" * 201, "expires_in_days": 30},
        headers={"Authorization": token},
    )
    assert resp.status_code == 422


def test_list_credentials_returns_the_description(client, monkeypatch):
    from app import client_credentials

    def fake_list_credentials(client_id):
        return [
            {"credential_id": "a", "type": "laptop", "description": "Nightly export"},
            # Created before the field existed: no key at all.
            {"credential_id": "b", "type": "old"},
        ]

    monkeypatch.setattr(client_credentials, "list_credentials", fake_list_credentials)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.get("/clients/my-client/credentials", headers={"Authorization": token})
    assert resp.status_code == 200
    assert [row["description"] for row in resp.json()] == ["Nightly export", None]


def test_create_credential_rejects_wrong_admin_token(client):
    resp = client.post(
        "/clients/my-client/credentials",
        json={"type": "interactive", "expires_in_days": 30},
        headers={"x-admin-token": "wrong-secret"},
    )
    assert resp.status_code == 403


def test_list_credentials_requires_auth(client):
    resp = client.get("/clients/my-client/credentials")
    assert resp.status_code == 401


def test_list_credentials_succeeds_for_own_client_id(client, monkeypatch):
    from app import client_credentials

    def fake_list_credentials(client_id):
        return []

    monkeypatch.setattr(client_credentials, "list_credentials", fake_list_credentials)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.get("/clients/my-client/credentials", headers={"Authorization": token})
    assert resp.status_code == 200


def test_revoke_credential_requires_auth(client):
    resp = client.delete("/clients/my-client/credentials/cred-id")
    assert resp.status_code == 401


def test_revoke_credential_rejects_other_users_token(client, monkeypatch):
    token = _bearer_token_for("someone-else", monkeypatch)
    resp = client.delete(
        "/clients/my-client/credentials/cred-id", headers={"Authorization": token}
    )
    assert resp.status_code == 403


# Federated (credential-less) bindings share these endpoints' authorization
# rules - they are credentials on the same client, just proved differently.


def test_register_federated_credential_requires_auth(client):
    resp = client.post(
        "/clients/my-client/federated-credentials",
        json={"subject": "123456789"},
    )
    assert resp.status_code == 401


def test_register_federated_credential_rejects_other_users_token(client, monkeypatch):
    token = _bearer_token_for("someone-else", monkeypatch)
    resp = client.post(
        "/clients/my-client/federated-credentials",
        json={"subject": "123456789"},
        headers={"Authorization": token},
    )
    assert resp.status_code == 403


def test_register_federated_credential_succeeds_for_own_client_id(client, monkeypatch):
    from app import federated_credentials

    captured = {}

    def fake_register(**kwargs):
        captured.update(kwargs)
        return "cred-id", {
            "provider": kwargs["provider_name"],
            "subject": kwargs["subject"],
            "label": kwargs["label"],
            "constraints": kwargs["constraints"],
        }

    monkeypatch.setattr(federated_credentials, "register_credential", fake_register)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.post(
        "/clients/my-client/federated-credentials",
        json={
            "provider": "github",
            "subject": "123456789",
            "label": "mabel-dev/opteryx-core",
            "constraints": {
                "job_workflow_ref": "mabel-dev/opteryx-core/.github/workflows/scan.yaml@refs/heads/main"
            },
            "permissions": [["security.*", "writer"]],
        },
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["credential_id"] == "cred-id"
    assert body["subject"] == "123456789"
    # No secret is minted, so there is none to return.
    assert "secret" not in body
    assert captured["client_id"] == "my-client"
    assert captured["permissions"] == [["security.*", "writer"]]


def test_register_federated_credential_rejects_a_repository_name(client, monkeypatch):
    from app import federated_credentials

    def fake_register(**kwargs):
        raise ValueError("subject must be the numeric GitHub repository id")

    monkeypatch.setattr(federated_credentials, "register_credential", fake_register)

    token = _bearer_token_for("my-client", monkeypatch)
    resp = client.post(
        "/clients/my-client/federated-credentials",
        json={"subject": "mabel-dev/opteryx-core"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 400


def test_admin_token_may_register_for_any_client(client, monkeypatch):
    from app import federated_credentials

    def fake_register(**kwargs):
        return "cred-id", {
            "provider": kwargs["provider_name"],
            "subject": kwargs["subject"],
            "label": None,
            "constraints": {},
        }

    monkeypatch.setattr(federated_credentials, "register_credential", fake_register)

    resp = client.post(
        "/clients/any-client/federated-credentials",
        json={"subject": "123456789"},
        headers={"X-Admin-Token": "admin-secret"},
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["client_id"] == "any-client"
