"""Whose entitlements an OAuth token carries.

A token issued through a FIRST-PARTY OAuth client (`first_party: true` on its
record, e.g. opteryx-fieldnotes) carries the signed-in person's entitlements,
as their Studio sign-in does. Any other client's tokens carry the client's
own, so a third-party integration a person authorises never acts with their
admin rights. A client acting as itself is unchanged.
"""

import datetime

import jwt
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("argon2")


@pytest.fixture
def mock_keys(monkeypatch):
    from app import keys

    priv, pub = keys.generate_keypair()
    kid = datetime.date.today().strftime("%Y%m%d")
    monkeypatch.setattr(keys, "ensure_key_for_date", lambda date: kid)
    monkeypatch.setattr(keys, "get_private_pem_for_date", lambda kid: priv)
    return pub


@pytest.fixture
def records(monkeypatch):
    """The accounts store: two OAuth clients and one admin person."""
    from app import core

    store = {
        "opteryx-fieldnotes": {
            "status": "active",
            "kind": "oauth_public_client",
            "first_party": True,
            "scopes": [],
            "entitlements": [],
        },
        "someones-integration": {
            "status": "active",
            "kind": "oauth_public_client",
            "scopes": [],
            "entitlements": [],
        },
        "admin-person": {"status": "active", "scopes": [], "entitlements": ["data_admin", "user_admin"]},
    }
    monkeypatch.setattr(core, "_get_client_record", lambda cid: store.get(cid))
    monkeypatch.setattr(core, "_lookup_billing_membership", lambda identity: None)
    return store


def _entitlement(token, pub):
    claims = jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")
    return claims["entitlement"]


def _mint(client_id, subject=None):
    from app import core

    token, _ = core.create_access_token(
        client_id=client_id,
        base_url="https://authenticate.opteryx.app",
        policies=[],
        subject=subject,
        include_wildcard=True,
    )
    return token


def test_first_party_client_carries_the_persons_entitlements(mock_keys, records):
    assert _entitlement(_mint("opteryx-fieldnotes", "admin-person"), mock_keys) == "data_admin,user_admin"


def test_other_client_carries_only_its_own(mock_keys, records):
    assert _entitlement(_mint("someones-integration", "admin-person"), mock_keys) == ""


def test_first_party_must_be_exactly_true(mock_keys, records):
    records["someones-integration"]["first_party"] = "true"
    assert _entitlement(_mint("someones-integration", "admin-person"), mock_keys) == ""


def test_first_party_person_without_a_record_gets_none(mock_keys, records):
    assert _entitlement(_mint("opteryx-fieldnotes", "nobody-on-record"), mock_keys) == ""


def test_client_acting_as_itself_is_unchanged(mock_keys, records):
    records["someones-integration"]["entitlements"] = ["user_admin"]
    assert _entitlement(_mint("someones-integration"), mock_keys) == "user_admin"


def test_first_party_inactive_person_gets_none(mock_keys, records):
    records["admin-person"]["status"] = "suspended"
    assert _entitlement(_mint("opteryx-fieldnotes", "admin-person"), mock_keys) == ""
