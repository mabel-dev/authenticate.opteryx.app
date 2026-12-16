"""The day's signing key when several instances mint it at once.

On 2026-12-16 the secrets for kid 20261216 held more than one version: racing
instances had each written a keypair, and load_key read the newest private and
the newest public independently. Every token signed that day failed to verify
against /jwks and /me. These tests pin the convergence rule: the oldest
private version wins, and the public key is always derived from it.
"""

from __future__ import annotations

import datetime
import json
from types import SimpleNamespace

import jwt

from app import keys
from app import secret_store

KID = "20261216"


class _FakeSecretManager:
    """Just enough of the Secret Manager client for load_key."""

    def __init__(self):
        self.versions: dict[str, list] = {}
        self._clock = datetime.datetime(2026, 12, 16, tzinfo=datetime.timezone.utc)

    def add(self, secret_id: str, kid: str, pem: str) -> None:
        self._clock += datetime.timedelta(seconds=1)
        expires = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
        ).isoformat()
        payload = json.dumps({"kid": kid, "pem": pem, "expires": expires})
        name = f"projects/p/secrets/{secret_id}/versions/{len(self.versions.get(secret_id, [])) + 1}"
        self.versions.setdefault(secret_id, []).append(
            SimpleNamespace(
                name=name,
                create_time=self._clock,
                state=SimpleNamespace(name="ENABLED"),
                payload=payload,
            )
        )

    def list_secret_versions(self, request):
        secret_id = request["parent"].rsplit("/", 1)[-1]
        # Newest first, as the real API returns them.
        return list(reversed(self.versions.get(secret_id, [])))

    def access_secret_version(self, request):
        for vers in self.versions.values():
            for v in vers:
                if v.name == request["name"]:
                    return SimpleNamespace(
                        payload=SimpleNamespace(data=v.payload.encode())
                    )
        raise KeyError(request["name"])


def _interleaved_race(monkeypatch):
    """Two writers, interleaved: A's private, B's private, B's public, A's public."""
    fake = _FakeSecretManager()
    monkeypatch.setattr(secret_store, "get_secret_backend", lambda: ("gcp", fake, "p"))
    a_priv, a_pub = keys.generate_keypair()
    b_priv, b_pub = keys.generate_keypair()
    priv_id = secret_store._date_secret_id_for_kid(KID, "private")
    pub_id = secret_store._date_secret_id_for_kid(KID, "public")
    fake.add(priv_id, KID, a_priv)
    fake.add(priv_id, KID, b_priv)
    fake.add(pub_id, KID, b_pub)
    fake.add(pub_id, KID, a_pub)
    return a_priv, a_pub


def test_oldest_private_wins_and_pair_matches(monkeypatch):
    a_priv, a_pub = _interleaved_race(monkeypatch)

    priv, pub = secret_store.load_key(KID)

    assert priv == a_priv
    assert pub == a_pub
    token = jwt.encode({"aud": "opteryx", "sub": "x"}, priv, algorithm="RS256")
    assert jwt.decode(token, pub, algorithms=["RS256"], audience="opteryx")["sub"] == "x"


def test_misses_are_not_cached(monkeypatch):
    # Undo conftest's pinned loader for this test: exercise the real cache.
    calls = []
    answers = [None, ("priv", "pub")]

    def load(kid):
        calls.append(kid)
        return answers[len(calls) - 1]

    monkeypatch.setattr(secret_store, "load_key", load)
    cached = keys._cache_found(lambda kid: secret_store.load_key(kid))

    assert cached(KID) is None
    assert cached(KID) == ("priv", "pub")
    assert cached(KID) == ("priv", "pub")
    assert len(calls) == 2
