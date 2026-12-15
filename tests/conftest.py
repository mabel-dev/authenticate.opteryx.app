"""Shared fixtures, and the guardrails that keep this suite hermetic.

Two things are enforced here for every test in the suite:

* **No live GCP.** `app.secret_store.get_secret_backend` and the Firestore
  client factories in `app.core` are replaced with functions that raise. A
  test that forgets to mock a boundary therefore fails with a pointed message
  naming the boundary, instead of quietly authenticating with whatever
  credentials happen to be lying around on a developer laptop. That is not a
  hypothetical: before this file existed, `test_token_default_grant.py`
  resolved a real project and read a real Firestore collection, and the only
  reason it failed was that the live database had no `client1` in it.

* **A deterministic signing key.** `app.keys.load_key_for_date` is pinned to
  one RSA keypair generated once per session, so JWT tests can sign and verify
  without Secret Manager and without paying 2048-bit keygen per test.

Both are autouse. A test that genuinely wants a boundary to blow up (missing
signing key, Firestore outage) overrides the specific accessor it cares about,
which reads as the deliberate act it is.
"""

from __future__ import annotations

import datetime

import pytest

# Pin the config the app reads at import time so a developer's shell
# environment cannot change what the tests assert.
import os

os.environ.setdefault("HEALTH_DEPENDENCY_CHECKS", "false")


class LiveGCPAccessError(RuntimeError):
    """Raised when a test reaches for a real GCP backend."""


def _clear_key_caches() -> None:
    """`keys._invalidate_key_caches()`, but tolerant of a patched-out loader."""
    from app import keys

    for name in (
        "load_key_for_date",
        "get_private_pem_for_date",
        "public_jwk_for_date",
        "public_pem_for_date",
    ):
        clear = getattr(getattr(keys, name, None), "cache_clear", None)
        if clear is not None:
            clear()


@pytest.fixture(scope="session")
def signing_keypair() -> tuple[str, str]:
    """One RSA keypair for the whole session, as (private_pem, public_pem).

    Session-scoped deliberately: `generate_keypair()` is a 2048-bit RSA
    keygen, which is tenths of a second, and the suite mints a lot of tokens.
    """
    from app import keys

    return keys.generate_keypair()


@pytest.fixture(scope="session")
def signing_kid() -> str:
    """The kid `app.keys` derives for today, which is what minting will ask for."""
    return datetime.date.today().strftime("%Y%m%d")


@pytest.fixture(autouse=True)
def _pinned_signing_key(monkeypatch, signing_keypair, signing_kid):
    """Serve the session keypair for any kid, and keep the lru_caches honest.

    `app.keys` caches four derived lookups off `load_key_for_date`; patching
    the loader alone would be defeated by a cache populated in an earlier
    test, so the caches are cleared either side.
    """
    from app import keys

    _clear_key_caches()
    monkeypatch.setattr(keys, "load_key_for_date", lambda kid: signing_keypair)
    yield
    # Runs before monkeypatch unwinds, so `load_key_for_date` is still the
    # plain lambda above and has no `.cache_clear()`; clear what is clearable.
    _clear_key_caches()


@pytest.fixture(autouse=True)
def _no_live_gcp(monkeypatch):
    """Turn any unmocked GCP boundary into a loud, specific failure."""

    def _refuse(name):
        def _boom(*args, **kwargs):
            raise LiveGCPAccessError(
                f"{name} was called in a test. This suite is hermetic: mock the "
                f"boundary in your test (or use the `signing_keypair` fixture) "
                f"rather than reaching for a real GCP backend."
            )

        return _boom

    from app import core  # noqa: F401 - imported so every binding below exists
    from app import secret_store

    monkeypatch.setattr(
        secret_store, "get_secret_backend", _refuse("secret_store.get_secret_backend")
    )
    monkeypatch.setattr(secret_store, "_detect_project", lambda: None)
    # Refused in every `app.*` module that binds them, not only in `app.core`:
    # a module that did `from app.core import _get_accounts_firestore_client`
    # holds its own reference, and patching `app.core` alone left that one
    # live. `app.auth.refresh_tokens` is such a module, so the Microsoft
    # callback tests wrote refresh tokens to the real accounts database on any
    # machine with Application Default Credentials, and failed only on CI.
    for accessor in (
        "_get_firestore_client",
        "_get_accounts_firestore_client",
        "_get_firestore_catalogs_client",
    ):
        patch_core_symbol(monkeypatch, accessor, _refuse(f"core.{accessor}"))


def patch_core_symbol(monkeypatch, name: str, value) -> None:
    """Rebind `name` everywhere in `app.*` that holds a reference to it.

    Almost every module here does `from app.core import _get_client_record`,
    which copies the reference at import time. Patching `app.core` alone
    therefore does nothing to the route that actually calls it -- and because
    the unpatched original then runs for real, the symptom is not a clean
    failure but a live Firestore read. Several tests in this suite were
    silently doing exactly that.

    Patching every binding is what the tests meant in the first place.
    """
    import sys

    patched = []
    for mod_name, module in list(sys.modules.items()):
        if not mod_name.startswith("app"):
            continue
        if getattr(module, name, None) is not None and hasattr(module, name):
            monkeypatch.setattr(module, name, value)
            patched.append(mod_name)
    if not patched:
        raise AssertionError(f"no module under `app.` binds {name!r} -- has it been renamed?")


@pytest.fixture
def patch_core(monkeypatch):
    """Fixture form of `patch_core_symbol`."""

    def _patch(name: str, value) -> None:
        patch_core_symbol(monkeypatch, name, value)

    return _patch
