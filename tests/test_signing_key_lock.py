"""Only one instance mints a day's signing key; tomorrow's is minted today.

On 2026-12-16 and 2026-12-19, at 00:00:06 UTC, racing instances each wrote a
version of the day's key secrets: `store_key` swallowed `AlreadyExists` from
`create_secret` and every caller then added a version. Creating
`<kid>-private` is now the lock: the caller whose create succeeds writes, the
others wait for its `-public` version and write nothing.
"""

from __future__ import annotations

import datetime
import itertools
import json
from types import SimpleNamespace

import pytest
from google.api_core import exceptions as gcp_exceptions

from app import keys
from app import secret_store

KID = "20261219"


class _FakeSecretManager:
    """Enough of the Secret Manager client for store_key, load_key and list_known_kids."""

    def __init__(self):
        self.secrets: dict[str, list] = {}
        self.creates: list[str] = []
        self.adds: list[str] = []
        self._clock = itertools.count(1)
        # Called on every list_secret_versions, to let a test act "meanwhile".
        self.on_list = None

    def create_secret(self, request):
        secret_id = request["secret_id"]
        self.creates.append(secret_id)
        if secret_id in self.secrets:
            raise gcp_exceptions.AlreadyExists(secret_id)
        self.secrets[secret_id] = []

    def add_secret_version(self, request):
        secret_id = request["parent"].rsplit("/", 1)[-1]
        if secret_id not in self.secrets:
            raise gcp_exceptions.NotFound(secret_id)
        self.adds.append(secret_id)
        vers = self.secrets[secret_id]
        vers.append(
            SimpleNamespace(
                name=f"projects/p/secrets/{secret_id}/versions/{len(vers) + 1}",
                create_time=next(self._clock),
                state=SimpleNamespace(name="ENABLED"),
                payload=request["payload"]["data"].decode(),
            )
        )

    def list_secret_versions(self, request):
        if self.on_list:
            self.on_list()
        secret_id = request["parent"].rsplit("/", 1)[-1]
        if secret_id not in self.secrets:
            raise gcp_exceptions.NotFound(secret_id)
        return list(reversed(self.secrets[secret_id]))

    def list_secrets(self, request):
        return [SimpleNamespace(name=f"projects/p/secrets/{s}") for s in self.secrets]

    def access_secret_version(self, request):
        for vers in self.secrets.values():
            for v in vers:
                if v.name == request["name"]:
                    return SimpleNamespace(payload=SimpleNamespace(data=v.payload.encode()))
        raise gcp_exceptions.NotFound(request["name"])

    def write_pair(self, kid, priv, pub):
        """What a winning instance leaves behind."""
        for suffix, pem in (("private", priv), ("public", pub)):
            secret_id = f"{kid}-{suffix}"
            self.secrets.setdefault(secret_id, [])
            self.add_secret_version(
                {
                    "parent": f"projects/p/secrets/{secret_id}",
                    "payload": {"data": json.dumps({"kid": kid, "pem": pem}).encode()},
                }
            )


@pytest.fixture
def fake(monkeypatch):
    fake = _FakeSecretManager()
    monkeypatch.setattr(secret_store, "get_secret_backend", lambda: ("gcp", fake, "p"))
    sleeps: list[float] = []
    monkeypatch.setattr(secret_store, "_sleep", sleeps.append)
    fake.sleeps = sleeps
    # Use the real (Secret Manager backed) loader instead of conftest's pinned key.
    monkeypatch.setattr(
        keys, "load_key_for_date", keys._cache_found(lambda kid: secret_store.load_key(kid))
    )
    monkeypatch.setattr(keys, "_premint_state", {})
    keys._invalidate_key_caches()
    yield fake
    keys._invalidate_key_caches()


def test_winner_writes_one_version_of_each(fake):
    priv, pub = keys.generate_keypair()

    assert secret_store.store_key(KID, priv, pub) is True

    assert fake.adds == [f"{KID}-private", f"{KID}-public"]
    assert secret_store.load_key(KID) == (priv, pub)


def test_loser_writes_nothing_and_uses_the_winners_key(fake):
    winner_priv, winner_pub = keys.generate_keypair()
    loser_priv, loser_pub = keys.generate_keypair()
    # The winner has created the lock but not yet written its versions.
    fake.secrets[f"{KID}-private"] = []
    polls = []

    def winner_finishes_later():
        polls.append(1)
        if len(polls) == 3:
            fake.secrets[f"{KID}-public"] = []
            fake.write_pair(KID, winner_priv, winner_pub)

    fake.on_list = winner_finishes_later

    assert secret_store.store_key(KID, loser_priv, loser_pub) is False

    assert fake.adds == [f"{KID}-private", f"{KID}-public"]  # the winner's only
    assert fake.sleeps, "the loser should have backed off while waiting"
    assert secret_store.load_key(KID) == (winner_priv, winner_pub)


def test_loser_falls_back_when_the_winner_never_finishes(fake):
    priv, pub = keys.generate_keypair()
    fake.secrets[f"{KID}-private"] = []  # created, then the winner died

    assert secret_store.store_key(KID, priv, pub, wait_timeout=0.05) is True

    assert fake.adds == [f"{KID}-private", f"{KID}-public"]
    assert secret_store.load_key(KID) == (priv, pub)


def test_load_key_does_not_create_secrets_on_a_miss(fake):
    # An empty `-private` made by a reader would be taken for the writers' lock.
    assert secret_store.load_key(KID) is None
    assert fake.creates == []


def test_two_instances_minting_the_same_day_agree(fake):
    """Second instance arrives after the first wrote: no new versions."""
    today = datetime.date(2026, 12, 19)
    kid = keys.ensure_key_for_date(today)
    first = keys.get_private_pem_for_date(kid)

    keys._invalidate_key_caches()
    keys._premint_state.clear()
    adds_before = list(fake.adds)
    # A second process, whose load missed (say a transient error), mints anyway.
    priv, pub = keys.generate_keypair()
    assert secret_store.store_key(kid, priv, pub) is False
    assert fake.adds == adds_before
    assert keys.get_private_pem_for_date(kid) == first


def test_ensure_pre_mints_tomorrow_once_but_signs_with_today(fake):
    today = datetime.date(2026, 12, 19)

    kid = keys.ensure_key_for_date(today)

    assert kid == "20261219"
    assert {"20261219-private", "20261219-public", "20261220-private", "20261220-public"} <= set(
        fake.secrets
    )
    assert keys.get_private_pem_for_date("20261219") != keys.get_private_pem_for_date("20261220")

    creates = len(fake.creates)
    for _ in range(3):
        assert keys.ensure_key_for_date(today) == "20261219"
    assert len(fake.creates) == creates, "pre-minting should run once per process per day"


def test_tomorrow_already_minted_makes_midnight_a_read(fake):
    keys.ensure_key_for_date(datetime.date(2026, 12, 19))
    creates = list(fake.creates)

    # Midnight: the new day's key exists already; only the day after is minted.
    assert keys.ensure_key_for_date(datetime.date(2026, 12, 20)) == "20261220"
    assert [c for c in fake.creates[len(creates) :] if c.startswith("20261220")] == []


def test_pre_mint_failure_does_not_fail_today(fake, monkeypatch):
    real_store = secret_store.store_key

    def store(kid, priv, pub, **kw):
        if kid == "20261220":
            raise RuntimeError("secret manager blip")
        return real_store(kid, priv, pub, **kw)

    monkeypatch.setattr(secret_store, "store_key", store)

    assert keys.ensure_key_for_date(datetime.date(2026, 12, 19)) == "20261219"
    assert keys.get_private_pem_for_date("20261219")


def test_jwks_lists_a_pre_minted_kid(fake):
    keys.ensure_key_for_date(datetime.date(2099, 1, 1))

    assert {"20990101", "20990102"} <= set(secret_store.list_known_kids())
    assert keys.public_jwk_for_date("20990102")["kid"] == "20990102"
