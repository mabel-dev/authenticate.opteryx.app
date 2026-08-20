"""
Tests for the service account HTTP endpoints, and for the ownership rule that
lets an owner attach credentials to a service account they created.

That last part is the join between this feature and the federated-credential
work: a user creates a service account, then registers a GitHub repository
against it through the ordinary credentials endpoints. If ownership does not
carry across, self-service stops at the first step.
"""

from datetime import datetime
from datetime import timezone

import pytest
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("argon2")
pytest.importorskip("jose")

from app.main import service  # noqa: E402

KID = "12345678"
OWNER = "justin"


@pytest.fixture
def client():
    return TestClient(service)


@pytest.fixture(autouse=True)
def admin_secret(monkeypatch):
    from app import secret_store

    monkeypatch.setattr(secret_store, "get_secret_value", lambda name: "admin-secret")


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


@pytest.fixture
def accounts(monkeypatch):
    """An in-memory stand-in for the service account store."""
    from app import core
    from app import service_accounts

    store = {}

    async def fake_create(owner, client_id, description=None, authorization=None):
        if client_id in store:
            raise service_accounts.ServiceAccountError(
                "name_taken", f"'{client_id}' is not available"
            )
        store[client_id] = {
            "type": "service_account",
            "owner": owner,
            "description": description,
            "status": "active",
            "created_at": datetime.now(timezone.utc),
        }
        return {"client_id": client_id, **store[client_id]}

    async def fake_list(owner):
        return [{"client_id": cid, **data} for cid, data in store.items() if data["owner"] == owner]

    async def fake_delete(client_id, authorization=None):
        return store.pop(client_id, None) is not None

    monkeypatch.setattr(service_accounts, "create_service_account", fake_create)
    monkeypatch.setattr(service_accounts, "list_service_accounts", fake_list)
    monkeypatch.setattr(service_accounts, "delete_service_account", fake_delete)
    # Both the service-account routes and the credentials authz check read the
    # client record through this. `app.routes.credentials` binds the name at
    # import, so patching `app.core` alone would not reach it.
    monkeypatch.setattr(core, "_get_client_record", lambda client_id: store.get(client_id))
    monkeypatch.setattr(
        "app.routes.credentials._get_client_record", lambda client_id: store.get(client_id)
    )

    return store


# Creation -----------------------------------------------------------------


def test_create_requires_auth(client, accounts):
    assert client.post("/service-accounts", json={"client_id": "scanbot"}).status_code == 401


def test_create_records_the_caller_as_owner(client, accounts, monkeypatch):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts",
        json={"client_id": "scanbot", "description": "scan uploads"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["owner"] == OWNER
    assert accounts["scanbot"]["owner"] == OWNER


def test_create_without_billing_is_payment_required(client, accounts, monkeypatch):
    from app import service_accounts

    async def no_billing(owner, client_id, description=None, authorization=None):
        raise service_accounts.ServiceAccountError(
            "billing_required", "service accounts require an active billing account"
        )

    monkeypatch.setattr(service_accounts, "create_service_account", no_billing)
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 402
    assert "billing account" in resp.json()["detail"]


def test_create_rejects_a_taken_name(client, accounts, monkeypatch):
    token = _bearer_token_for(OWNER, monkeypatch)
    client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    resp = client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 409


@pytest.mark.parametrize("name", ["ab", "1bot", "has space", "a" * 40, "bot!"])
def test_create_rejects_malformed_names(client, accounts, monkeypatch, name):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": name}, headers={"Authorization": token}
    )

    assert resp.status_code == 400


# Listing, fetching, deleting ----------------------------------------------


def test_list_returns_only_your_own(client, accounts, monkeypatch):
    accounts["mine"] = {"type": "service_account", "owner": OWNER, "status": "active"}
    accounts["hers"] = {"type": "service_account", "owner": "alice", "status": "active"}

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.get("/service-accounts", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    assert [account["client_id"] for account in resp.json()] == ["mine"]


def test_someone_elses_account_is_not_found_rather_than_forbidden(client, accounts, monkeypatch):
    """403 would confirm the account exists and that you guessed its name."""
    accounts["hers"] = {"type": "service_account", "owner": "alice", "status": "active"}

    token = _bearer_token_for(OWNER, monkeypatch)

    assert client.get("/service-accounts/hers", headers={"Authorization": token}).status_code == 404
    assert (
        client.delete("/service-accounts/hers", headers={"Authorization": token}).status_code == 404
    )
    assert "hers" in accounts


def test_a_human_account_is_not_a_service_account(client, accounts, monkeypatch):
    """The delete route must not become a way to delete a user."""
    accounts["alice"] = {"status": "active"}

    token = _bearer_token_for("alice", monkeypatch)
    resp = client.delete("/service-accounts/alice", headers={"Authorization": token})

    assert resp.status_code == 404
    assert "alice" in accounts


def test_owner_can_delete_their_own(client, accounts, monkeypatch):
    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.delete("/service-accounts/scanbot", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    assert "scanbot" not in accounts


def test_admin_may_fetch_any_service_account(client, accounts):
    accounts["hers"] = {"type": "service_account", "owner": "alice", "status": "active"}

    resp = client.get("/service-accounts/hers", headers={"X-Admin-Token": "admin-secret"})

    assert resp.status_code == 200, resp.text
    assert resp.json()["owner"] == "alice"


# The join: owners manage their service accounts' credentials ---------------


def test_owner_may_register_a_federated_credential_on_their_account(client, accounts, monkeypatch):
    """A user creates a service account, then binds a repository to it - the
    whole self-service flow, end to end."""
    from app import federated_credentials

    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    async def fake_register(**kwargs):
        return "cred-1", {
            "provider": "github",
            "repository_id": kwargs["repository_id"],
            "repository": kwargs["repository"],
            "job_workflow_ref": None,
        }

    monkeypatch.setattr(federated_credentials, "register_github_credential", fake_register)

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.post(
        "/clients/scanbot/federated-credentials",
        json={"repository_id": "123456789", "repository": "mabel-dev/opteryx-core"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["client_id"] == "scanbot"


def test_owner_may_create_a_pat_on_their_account(client, accounts, monkeypatch):
    from app import client_credentials

    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    async def fake_create(**kwargs):
        return "cred-1", "opt_secret_01", {"type": kwargs["credential_type"]}

    monkeypatch.setattr(client_credentials, "create_credential", fake_create)

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.post(
        "/clients/scanbot/credentials",
        json={"type": "ci", "expires_in_days": 30},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text


def test_a_non_owner_may_not_touch_someone_elses_service_account(client, accounts, monkeypatch):
    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    token = _bearer_token_for("alice", monkeypatch)
    resp = client.post(
        "/clients/scanbot/federated-credentials",
        json={"repository_id": "123456789"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 403


def test_ownership_does_not_leak_to_human_accounts(client, accounts, monkeypatch):
    """`owner` on a non-service-account record must not grant anything."""
    accounts["alice"] = {"owner": OWNER, "status": "active"}

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.post(
        "/clients/alice/credentials",
        json={"type": "ci", "expires_in_days": 30},
        headers={"Authorization": token},
    )

    assert resp.status_code == 403


def test_a_plan_with_no_room_is_payment_required(client, accounts, monkeypatch):
    """402, not 403: the caller is permitted, the plan is what refuses."""
    from app import service_accounts

    async def no_room(owner, client_id, description=None, authorization=None):
        raise service_accounts.ServiceAccountError(
            "plan_limit", "this plan allows 5 service accounts"
        )

    monkeypatch.setattr(service_accounts, "create_service_account", no_room)
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 402
    assert "5 service accounts" in resp.json()["detail"]


def test_an_unreachable_billing_service_is_service_unavailable(client, accounts, monkeypatch):
    """503, not 500 - nothing is broken and retrying is the right move."""
    from app import service_accounts

    async def unavailable(owner, client_id, description=None, authorization=None):
        raise service_accounts.ServiceAccountError(
            "billing_unavailable", "could not reach the billing service; try again in a moment"
        )

    monkeypatch.setattr(service_accounts, "create_service_account", unavailable)
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 503
