"""Who may manage a service account, and who may take a workspace's names (KAN-100).

Real rules over a fake catalog, driven through the routes, because the point is
that every way in gives the same answer.
"""

import pytest
from fastapi.testclient import TestClient

from app import service_accounts
from app.main import service
from tests.test_service_account_routes import ACCOUNT
from tests.test_service_account_routes import OTHER_ACCOUNT
from tests.test_service_account_routes import OWNER
from tests.test_service_account_routes import _bearer_token_for
from tests.test_service_account_routes import members  # noqa: F401 - a fixture
from tests.test_service_account_routes import sa

COLLECTOR = "acme_eu_collector"


class Catalog:
    """The two things the rules read: which workspaces are live, and who owns what."""

    def __init__(self):
        self.live, self.owners, self.down = {"acme_eu"}, {OWNER: ["acme_eu.*"]}, False

    def collection(self, workspace):
        self._workspace = workspace
        return self

    def document(self, name):
        assert name == "$properties"
        return self

    def get(self):
        if self.down:
            raise RuntimeError("catalog unavailable")
        self.exists = self._workspace in self.live
        return self


@pytest.fixture
def catalog(monkeypatch):
    fake = Catalog()
    monkeypatch.setattr(service_accounts, "_get_firestore_catalogs_client", lambda: fake)
    monkeypatch.setattr(
        service_accounts,
        "fetch_policies_for_principal",
        lambda db, principal: [["owner", p] for p in fake.owners.get(principal, [])]
        + [["writer", "acme_eu.*"], ["reader", "public.*"]],
    )
    return fake


@pytest.fixture
def store(monkeypatch):
    """Service accounts by name, and stand-ins for what the routes would do to them."""
    from app import client_credentials
    from app import federated_credentials

    records = {COLLECTOR: sa(), "scanbot": sa()}
    for module in ("app.core", "app.routes.credentials"):
        monkeypatch.setattr(f"{module}._get_client_record", records.get)
    monkeypatch.setattr(
        client_credentials, "create_credential", lambda **k: ("cred", "secret", {"type": "x"})
    )
    monkeypatch.setattr(client_credentials, "list_credentials", lambda client_id: [])
    monkeypatch.setattr(client_credentials, "revoke_credential", lambda client_id, cred: True)
    monkeypatch.setattr(
        federated_credentials,
        "register_credential",
        lambda **k: ("cred", {"provider": "google", "subject": "1", "label": None, "constraints": {}}),
    )
    monkeypatch.setattr(federated_credentials, "allowed_audiences", lambda: ["opteryx"])
    monkeypatch.setattr(
        service_accounts, "delete_service_account", lambda client_id, authorization=None: True
    )
    return records


def answers(name, subject, monkeypatch):
    """The status of every request that manages `name`, made by `subject`."""
    client, headers = TestClient(service), {"Authorization": _bearer_token_for(subject, monkeypatch)}
    calls = {
        "make": ("POST", f"/clients/{name}/credentials", {"type": "x"}),
        "trust": (
            "POST",
            f"/clients/{name}/federated-credentials",
            {"provider": "google", "subject": "1"},
        ),
        "list": ("GET", f"/clients/{name}/credentials", None),
        "revoke": ("DELETE", f"/clients/{name}/credentials/cred", None),
        "delete": ("DELETE", f"/service-accounts/{name}", None),
    }
    return {
        what: client.request(method, path, json=body, headers=headers).status_code
        for what, (method, path, body) in calls.items()
    }


ALLOWED = dict.fromkeys(("make", "trust", "list", "revoke", "delete"), 200)
REFUSED = dict.fromkeys(ALLOWED, 403)


@pytest.mark.parametrize("name", [COLLECTOR, "scanbot"])
def test_the_creator_manages_it_while_they_belong(name, catalog, store, members, monkeypatch):  # noqa: F811
    assert answers(name, OWNER, monkeypatch) == ALLOWED


@pytest.mark.parametrize("name", [COLLECTOR, "scanbot"])
def test_a_creator_who_left_the_account_is_refused(name, catalog, store, members, monkeypatch):  # noqa: F811
    """Even one who still owns the workspace, or has joined another account since."""
    del members[OWNER]
    # Deleting looks the caller's account up first: 402, they have none.
    assert answers(name, OWNER, monkeypatch) == {**REFUSED, "delete": 402}

    members[OWNER] = {"identity": OWNER, "role": "billing_admin", "_account_id": OTHER_ACCOUNT}
    # 404: another account's service accounts aren't theirs to know about.
    assert answers(name, OWNER, monkeypatch) == {**REFUSED, "delete": 404}


@pytest.mark.parametrize("left_with", [[], ["acme_eu.findings.*"], ["acme.*"]])
def test_a_creator_who_no_longer_owns_the_workspace_is_refused(
    left_with, catalog, store, members, monkeypatch  # noqa: F811
):
    """Still on the account. Owning part of the workspace, or a namesake, isn't owning it."""
    catalog.owners[OWNER] = left_with
    assert answers(COLLECTOR, OWNER, monkeypatch) == REFUSED
    assert answers("scanbot", OWNER, monkeypatch) == ALLOWED, "not named after a workspace"


def test_a_billing_admin_still_can_after_the_creator_leaves(catalog, store, members, monkeypatch):  # noqa: F811
    del members[OWNER]
    members["ada"] = {"identity": "ada", "role": "billing_admin", "_account_id": ACCOUNT}
    assert answers(COLLECTOR, "ada", monkeypatch) == ALLOWED


def test_an_owner_who_neither_made_it_nor_pays_is_refused(catalog, store, members, monkeypatch):  # noqa: F811
    members["bob"] = {"identity": "bob", "role": "member", "_account_id": ACCOUNT}
    catalog.owners["bob"] = ["acme_eu.*"]
    assert answers(COLLECTOR, "bob", monkeypatch) == REFUSED


def test_a_workspace_made_later_doesnt_lock_the_creator_out(catalog, store, members, monkeypatch):  # noqa: F811
    """Otherwise anyone could take `nightly` to freeze someone's `nightly_loader`."""
    store["nightly_loader"] = sa(workspace=None)
    catalog.live.add("nightly")
    assert answers("nightly_loader", OWNER, monkeypatch) == ALLOWED


def test_the_creator_can_tidy_up_after_the_workspace_is_dropped(
    catalog, store, members, monkeypatch  # noqa: F811
):
    """Its grants went with it, even if a shorter-named workspace is someone else's."""
    store[COLLECTOR] = sa(workspace="acme_eu")
    catalog.live, catalog.owners[OWNER] = {"acme"}, []
    assert answers(COLLECTOR, OWNER, monkeypatch) == ALLOWED

    catalog.live.add("acme_eu")  # remade, by someone else
    assert answers(COLLECTOR, OWNER, monkeypatch) == REFUSED


def test_not_knowing_is_a_no(catalog, store, members, monkeypatch):  # noqa: F811
    catalog.down = True
    assert answers(COLLECTOR, OWNER, monkeypatch) == REFUSED


# Names ----------------------------------------------------------------------


@pytest.fixture
def created(monkeypatch):
    """What reached billing and the store: nothing should, for a refused name."""
    made = []

    class Doc:
        def create(self, record):
            made.append(("record", record["workspace"]))

    monkeypatch.setattr(service_accounts, "claim_billing_seat", lambda *a: made.append("seat"))
    monkeypatch.setattr(service_accounts, "_get_accounts_firestore_client", lambda: None)
    monkeypatch.setattr(service_accounts, "client_ref", lambda db, client_id: Doc())
    return made


def take(name, subject, monkeypatch):
    return TestClient(service).post(
        "/service-accounts",
        json={"client_id": name},
        headers={"Authorization": _bearer_token_for(subject, monkeypatch)},
    )


def test_a_workspaces_owner_can_use_its_name(catalog, created, members, monkeypatch):  # noqa: F811
    assert take(COLLECTOR, OWNER, monkeypatch).status_code == 200
    assert created == ["seat", ("record", "acme_eu")]


@pytest.mark.parametrize("name", [COLLECTOR, "Acme_EU_Collector", "acme_eu_anything"])
def test_nobody_else_can_take_a_workspaces_name(name, catalog, created, members, monkeypatch):  # noqa: F811
    """The freed-name attack: the grants of the last `acme_eu_collector` are still there."""
    members["eve"] = {"identity": "eve", "role": "billing_admin", "_account_id": OTHER_ACCOUNT}
    catalog.owners["eve"] = ["acme.*", "acme_eu.findings.*"]
    response = take(name, "eve", monkeypatch)

    assert response.status_code == 409
    assert "acme_eu'" not in response.json()["detail"], "don't confirm which workspace exists"
    assert created == []


def test_the_longest_live_workspace_name_decides(catalog, created, members, monkeypatch):  # noqa: F811
    catalog.live.add("acme")
    assert take("acme_loader", OWNER, monkeypatch).status_code == 409
    assert take(COLLECTOR, OWNER, monkeypatch).status_code == 200


def test_other_names_are_still_first_come(catalog, created, members, monkeypatch):  # noqa: F811
    for name in ("scanbot", "nightly_loader", "acme_europe_loader"):
        assert take(name, OWNER, monkeypatch).status_code == 200


def test_a_name_that_cant_be_checked_is_not_given_out(catalog, created, members, monkeypatch):  # noqa: F811
    catalog.down = True
    assert take(COLLECTOR, OWNER, monkeypatch).status_code == 503
    assert created == []
