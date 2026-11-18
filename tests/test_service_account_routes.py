"""
Tests for the service account HTTP endpoints, and for the two-tier access rule
that governs them.

Visibility follows the BILLING ACCOUNT - a service account belongs to the
account that pays for it, so every member can see it and it survives its
creator being offboarded. Management follows the CREATOR or a billing_admin,
because attaching a credential to a principal is acquiring that principal's
grants, and `member` is the default role for anyone who accepts an invite.
Several tests here exist only to hold those two apart.

The credentials join is the other half: a user creates a service account, then
registers a GitHub repository against it through the ordinary credentials
endpoints. If management does not carry across, self-service stops at the
first step.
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
ACCOUNT = "acct_0001"
OTHER_ACCOUNT = "acct_0002"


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


def sa(created_by=OWNER, account_id=ACCOUNT, contact=None, **extra):
    """A service account record, in the shape the store holds them."""
    record = {
        "type": "service_account",
        "created_by": created_by,
        "owner": created_by,
        "account_id": account_id,
        "contact": contact if contact is not None else created_by,
        "status": "active",
    }
    record.update(extra)
    return record


@pytest.fixture
def members(monkeypatch):
    """Billing membership, as the three helpers that read it see it.

    Every module that uses these binds them at import time, so patching
    `app.core` alone reaches none of the call sites. Patching all four is the
    thing that keeps these tests off the network - an unpatched lookup falls
    through to a real Firestore client and spends six seconds failing to find
    credentials before returning None.
    """
    directory = {
        OWNER: {"identity": OWNER, "role": "member", "status": "active", "_account_id": ACCOUNT},
    }

    def lookup(identity):
        return directory.get(identity)

    def lookup_in(identity, account_id):
        found = directory.get(identity)
        return found if found and found["_account_id"] == account_id else None

    def admins(account_id):
        return sorted(
            identity
            for identity, member in directory.items()
            if member["_account_id"] == account_id and member["role"] == "billing_admin"
        )

    for module in (
        "app.core",
        "app.service_accounts",
        "app.routes.service_accounts",
        "app.routes.credentials",
    ):
        monkeypatch.setattr(f"{module}._lookup_billing_membership", lookup, raising=False)
        monkeypatch.setattr(f"{module}._lookup_membership_in_account", lookup_in, raising=False)
        monkeypatch.setattr(f"{module}._list_billing_admins", admins, raising=False)

    return directory


@pytest.fixture
def accounts(monkeypatch, members):
    """An in-memory stand-in for the service account store."""
    from app import core
    from app import service_accounts

    store = {}

    def fake_create(owner, client_id, description=None, authorization=None):
        if client_id in store:
            raise service_accounts.ServiceAccountError(
                "name_taken", f"'{client_id}' is not available"
            )
        store[client_id] = sa(
            created_by=owner,
            account_id=(members.get(owner) or {}).get("_account_id", ACCOUNT),
            description=description,
            created_at=datetime.now(timezone.utc),
        )
        return {"client_id": client_id, **store[client_id]}

    def fake_list(account_id, created_by=None):
        return [
            {"client_id": cid, **data}
            for cid, data in sorted(store.items())
            if data.get("account_id") == account_id
        ]

    def fake_delete(client_id, authorization=None):
        return store.pop(client_id, None) is not None

    def fake_update(client_id, **kwargs):
        record = store.get(client_id)
        if not record or record.get("type") != "service_account":
            raise service_accounts.ServiceAccountError("not_found", "service account not found")
        if "description" in kwargs:
            record["description"] = kwargs["description"] or None
        if "contact" in kwargs:
            contact = (kwargs["contact"] or "").strip()
            if not contact:
                raise service_accounts.ServiceAccountError(
                    "invalid_contact", "a contact is required"
                )
            found = members.get(contact)
            if not found or found["_account_id"] != record.get("account_id"):
                raise service_accounts.ServiceAccountError(
                    "invalid_contact", f"'{contact}' is not a member of this billing account"
                )
            record["contact"] = contact
        return {"client_id": client_id, **record}

    monkeypatch.setattr(service_accounts, "create_service_account", fake_create)
    monkeypatch.setattr(service_accounts, "list_service_accounts", fake_list)
    monkeypatch.setattr(service_accounts, "delete_service_account", fake_delete)
    monkeypatch.setattr(service_accounts, "update_service_account", fake_update)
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


def test_create_records_the_caller_as_creator_and_contact(client, accounts, monkeypatch):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts",
        json={"client_id": "scanbot", "description": "scan uploads"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["created_by"] == OWNER
    assert body["account_id"] == ACCOUNT
    # The creator is the initial contact because they are the only person
    # known at creation time - not because contact and authority are the
    # same thing. They diverge the moment anyone reassigns it.
    assert body["contact"] == OWNER
    assert accounts["scanbot"]["created_by"] == OWNER


def test_create_without_billing_is_payment_required(client, accounts, monkeypatch):
    from app import service_accounts

    def no_billing(owner, client_id, description=None, authorization=None):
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


@pytest.mark.parametrize(
    "name", ["ab", "1bot", "_bot", "has space", "a" * 65, "bot!", "scan-bot", "\u0430dmin"]
)
def test_create_rejects_malformed_names(client, accounts, monkeypatch, name):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": name}, headers={"Authorization": token}
    )

    assert resp.status_code == 400


def test_create_rejection_says_what_is_wrong(client, accounts, monkeypatch):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "scan-bot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 400
    assert resp.json()["detail"] == (
        "client_id may only contain letters, numbers and underscores"
    )


def test_create_stores_the_name_lowercase(client, accounts, monkeypatch):
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "ScanBot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["client_id"] == "scanbot"


def test_a_case_variant_of_a_taken_name_is_refused(client, accounts, monkeypatch):
    """`Bastian` and `bastian` cannot both exist."""
    token = _bearer_token_for(OWNER, monkeypatch)
    client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    resp = client.post(
        "/service-accounts", json={"client_id": "ScanBot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 409


# Listing, fetching, deleting ----------------------------------------------


def test_list_returns_the_whole_billing_account(client, accounts, members, monkeypatch):
    """The point of the change: a colleague's bot is your bot's neighbour.

    `hers` was created by someone else on the same billing account. Before
    scoping moved off `owner` it was invisible here, which is how service
    accounts ended up stranded when their creator was offboarded.
    """
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": ACCOUNT
    }
    accounts["mine"] = sa(created_by=OWNER)
    accounts["hers"] = sa(created_by="alice")

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.get("/service-accounts", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    assert [account["client_id"] for account in resp.json()] == ["hers", "mine"]


def test_another_billing_accounts_is_not_found_rather_than_forbidden(
    client, accounts, members, monkeypatch
):
    """403 would confirm the account exists and that you guessed its name."""
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": OTHER_ACCOUNT
    }
    accounts["hers"] = sa(created_by="alice", account_id=OTHER_ACCOUNT)

    token = _bearer_token_for(OWNER, monkeypatch)

    assert client.get("/service-accounts/hers", headers={"Authorization": token}).status_code == 404
    assert (
        client.delete("/service-accounts/hers", headers={"Authorization": token}).status_code == 404
    )
    assert "hers" in accounts


def test_a_member_may_see_but_not_delete_someone_elses(client, accounts, members, monkeypatch):
    """The whole reason visibility and management are separate checks.

    Deleting is management, and a plain `member` is not a manager - otherwise
    accepting a billing invite would carry the power to destroy every machine
    identity on the account. 403 rather than 404 here on purpose: the caller
    can already see it in the list, so there is nothing left to conceal.
    """
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": ACCOUNT
    }
    accounts["hers"] = sa(created_by="alice")

    token = _bearer_token_for(OWNER, monkeypatch)

    assert client.get("/service-accounts/hers", headers={"Authorization": token}).status_code == 200
    assert (
        client.delete("/service-accounts/hers", headers={"Authorization": token}).status_code == 403
    )
    assert "hers" in accounts


def test_a_billing_admin_may_delete_someone_elses(client, accounts, members, monkeypatch):
    """What makes a service account survive its creator being offboarded."""
    members[OWNER]["role"] = "billing_admin"
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": ACCOUNT
    }
    accounts["hers"] = sa(created_by="alice")

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.delete("/service-accounts/hers", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    assert "hers" not in accounts


def test_a_human_account_is_not_a_service_account(client, accounts, members, monkeypatch):
    """The delete route must not become a way to delete a user."""
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": ACCOUNT
    }
    accounts["alice"] = {"status": "active"}

    token = _bearer_token_for("alice", monkeypatch)
    resp = client.delete("/service-accounts/alice", headers={"Authorization": token})

    assert resp.status_code == 404
    assert "alice" in accounts


def test_creator_can_delete_their_own(client, accounts, monkeypatch):
    accounts["scanbot"] = sa(created_by=OWNER)

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.delete("/service-accounts/scanbot", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    assert "scanbot" not in accounts


def test_a_caller_with_no_billing_account_gets_402(client, accounts, members, monkeypatch):
    """Not 403: this is the absence of the thing service accounts are sold with."""
    token = _bearer_token_for("nomad", monkeypatch)

    assert client.get("/service-accounts", headers={"Authorization": token}).status_code == 402


# Contact and description --------------------------------------------------


def test_any_member_may_reassign_the_contact(client, accounts, members, monkeypatch):
    """Keeping a contact current is maintenance, not administration.

    Gating it on billing_admin is exactly how contacts go stale, and the field
    grants nothing - so a plain member is allowed to do it.
    """
    members["alice"] = {
        "identity": "alice", "role": "member", "status": "active", "_account_id": ACCOUNT
    }
    accounts["scanbot"] = sa(created_by="alice")

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.patch(
        "/service-accounts/scanbot",
        json={"contact": OWNER, "description": "scan uploads"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["contact"] == OWNER
    assert resp.json()["description"] == "scan uploads"
    # Reassigning the contact must not have handed over management.
    assert resp.json()["created_by"] == "alice"


def test_contact_must_be_on_the_same_billing_account(client, accounts, members, monkeypatch):
    """A contact nobody on the account can see is not a contact."""
    members["outsider"] = {
        "identity": "outsider", "role": "member", "status": "active", "_account_id": OTHER_ACCOUNT
    }
    accounts["scanbot"] = sa(created_by=OWNER)

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.patch(
        "/service-accounts/scanbot",
        json={"contact": "outsider"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 400, resp.text
    assert accounts["scanbot"]["contact"] == OWNER


def test_a_contact_who_left_is_reported_stale_with_a_fallback(
    client, accounts, members, monkeypatch
):
    """The block on removing a contact is a check, not an invariant.

    It can be bypassed by a direct write, a race, or a record predating it, so
    the read path never assumes it held: a contact who is no longer a member
    reads as stale, and the account's billing_admins answer instead.
    """
    members[OWNER]["role"] = "billing_admin"
    accounts["scanbot"] = sa(created_by="departed", contact="departed")

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.get("/service-accounts/scanbot", headers={"Authorization": token})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["contact"] == "departed"
    assert body["contact_stale"] is True
    assert body["contact_fallback"] == [OWNER]


def test_admin_may_fetch_any_service_account(client, accounts):
    accounts["hers"] = sa(created_by="alice", account_id=OTHER_ACCOUNT)

    resp = client.get("/service-accounts/hers", headers={"X-Admin-Token": "admin-secret"})

    assert resp.status_code == 200, resp.text
    assert resp.json()["created_by"] == "alice"


# The join: owners manage their service accounts' credentials ---------------


def test_owner_may_register_a_federated_credential_on_their_account(client, accounts, monkeypatch):
    """A user creates a service account, then binds a repository to it - the
    whole self-service flow, end to end."""
    from app import federated_credentials

    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    def fake_register(**kwargs):
        return "cred-1", {
            "provider": kwargs["provider_name"],
            "subject": kwargs["subject"],
            "label": kwargs["label"],
            "constraints": {},
        }

    monkeypatch.setattr(federated_credentials, "register_credential", fake_register)

    token = _bearer_token_for(OWNER, monkeypatch)
    resp = client.post(
        "/clients/scanbot/federated-credentials",
        json={"subject": "123456789", "label": "mabel-dev/opteryx-core"},
        headers={"Authorization": token},
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["client_id"] == "scanbot"


def test_owner_may_create_a_pat_on_their_account(client, accounts, monkeypatch):
    from app import client_credentials

    accounts["scanbot"] = {"type": "service_account", "owner": OWNER, "status": "active"}

    def fake_create(**kwargs):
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
        json={"subject": "123456789"},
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

    def no_room(owner, client_id, description=None, authorization=None):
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

    def unavailable(owner, client_id, description=None, authorization=None):
        raise service_accounts.ServiceAccountError(
            "billing_unavailable", "could not reach the billing service; try again in a moment"
        )

    monkeypatch.setattr(service_accounts, "create_service_account", unavailable)
    token = _bearer_token_for(OWNER, monkeypatch)

    resp = client.post(
        "/service-accounts", json={"client_id": "scanbot"}, headers={"Authorization": token}
    )

    assert resp.status_code == 503
