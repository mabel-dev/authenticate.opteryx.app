"""Every token carries what `anonymous` may read; no token is minted FOR `anonymous`.

A policy issued to the principal `anonymous` publishes data to anyone with an
internet connection (`opteryx_access.ANONYMOUS_PRINCIPAL`). odata serves those
reads to tokenless callers; everyone with a token gets them from this service,
added to the `policies` claim of every token it mints -- users and service
accounts alike.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.policies import (
    ANONYMOUS_PRINCIPAL,
    WILDCARD_PRINCIPAL,
    fetch_policies_for_principal,
    refuse_anonymous_subject,
)


class _Doc:
    def __init__(self, doc_id, data):
        self.id = doc_id
        self._data = data

    def to_dict(self):
        return dict(self._data)


class _FakeDb:
    """A collection group that honours the one `in` filter the code issues."""

    def __init__(self, rows):
        self.rows = rows
        self.asked_for = None

    def collection_group(self, name):
        assert name == "access"
        return self

    def where(self, *, filter):
        assert filter.op_string == "in"
        self.asked_for = list(filter.value)
        return self

    def stream(self):
        return [
            _Doc(f"p{i}", row)
            for i, row in enumerate(self.rows)
            if row["principal"] in self.asked_for
        ]


ROWS = [
    {"principal": "alice", "role": "writer", "pattern": "analytics.*"},
    {"principal": "bob", "role": "owner", "pattern": "billing.*"},
    {"principal": ANONYMOUS_PRINCIPAL, "role": "reader", "pattern": "opteryx.benchmarks.*"},
    {"principal": ANONYMOUS_PRINCIPAL, "role": "reader", "pattern": "opteryx.coverage.*"},
    {"principal": WILDCARD_PRINCIPAL, "role": "reader", "pattern": "shared.*"},
]

ANONYMOUS_PAIRS = [["reader", "opteryx.benchmarks.*"], ["reader", "opteryx.coverage.*"]]


def test_a_service_account_token_carries_the_anonymous_policies():
    policies = fetch_policies_for_principal(db=_FakeDb(ROWS), principal="alice")
    assert policies == [["writer", "analytics.*"], *ANONYMOUS_PAIRS]


def test_a_user_token_carries_the_anonymous_and_wildcard_policies():
    policies = fetch_policies_for_principal(
        db=_FakeDb(ROWS), principal="alice", include_wildcard=True
    )
    assert policies == [["writer", "analytics.*"], *ANONYMOUS_PAIRS, ["reader", "shared.*"]]


def test_a_principal_with_no_policies_of_its_own_still_reads_what_is_public():
    assert fetch_policies_for_principal(db=_FakeDb(ROWS), principal="carol") == ANONYMOUS_PAIRS


@pytest.mark.parametrize("role", ["writer", "owner", "admin"])
def test_an_anonymous_policy_above_reader_is_never_minted(role):
    rows = [{"principal": ANONYMOUS_PRINCIPAL, "role": role, "pattern": "opteryx.ops.*"}]
    assert fetch_policies_for_principal(db=_FakeDb(rows), principal="alice") == []


@pytest.mark.parametrize("subject", ["anonymous", "Anonymous", " anonymous "])
def test_no_token_is_minted_for_anonymous(subject):
    with pytest.raises(HTTPException) as raised:
        refuse_anonymous_subject(subject)
    assert raised.value.status_code == 403


def test_ordinary_subjects_are_not_refused():
    refuse_anonymous_subject("alice")
    refuse_anonymous_subject("anonymous_user")


def test_create_access_token_refuses_anonymous(monkeypatch):
    from conftest import patch_core_symbol

    from app.core import create_access_token

    patch_core_symbol(
        monkeypatch,
        "_get_client_record",
        lambda cid: {"client_id": cid, "status": "active", "scopes": []},
    )
    with pytest.raises(HTTPException) as raised:
        create_access_token("anonymous", "https://authenticate.opteryx.app")
    assert raised.value.status_code == 403


def test_create_user_access_token_refuses_anonymous():
    from app.core import create_user_access_token

    with pytest.raises(HTTPException) as raised:
        create_user_access_token("anonymous")
    assert raised.value.status_code == 403
