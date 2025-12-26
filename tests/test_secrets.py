import os
import sys
from pathlib import Path

# Ensure repo root on path for local pytest
ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


from app import secrets


def setup_function():
    secrets.clear_cache()
    # Ensure env vars cleared
    for k in ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_TENANT"):
        os.environ.pop(k, None)


def test_secrets_fallback_to_env(monkeypatch):
    os.environ["MICROSOFT_CLIENT_ID"] = "env-cid"
    os.environ["MICROSOFT_CLIENT_SECRET"] = "env-secret"
    os.environ["MICROSOFT_TENANT"] = "env-tenant"

    assert secrets.get_microsoft_client_id() == "env-cid"
    assert secrets.get_microsoft_client_secret() == "env-secret"
    assert secrets.get_microsoft_tenant() == "env-tenant"


def test_secrets_use_secret_store_when_available(monkeypatch):
    # Simulate secret_store providing values
    monkeypatch.setattr(
        "app.secret_store.get_secret_value",
        lambda name: {
            "microsoft-oauth-client-id": "store-cid",
            "microsoft-oauth-client-secret": "store-secret",
            "microsoft-oauth-tenant-id": "store-tenant",
        }.get(name),
    )

    # Ensure env vars are absent
    os.environ.pop("MICROSOFT_CLIENT_ID", None)
    os.environ.pop("MICROSOFT_CLIENT_SECRET", None)
    os.environ.pop("MICROSOFT_TENANT", None)

    assert secrets.get_microsoft_client_id() == "store-cid"
    assert secrets.get_microsoft_client_secret() == "store-secret"
    assert secrets.get_microsoft_tenant() == "store-tenant"


def test_cache_expiration(monkeypatch):
    monkeypatch.setattr("app.secret_store.get_secret_value", lambda name: "store-cid")
    # Very short TTL
    os.environ["MICROSOFT_SECRET_CACHE_TTL"] = "0"
    # Reload module to pick up TTL change
    import importlib

    importlib.reload(secrets)

    # First call populates cache
    v1 = secrets.get_microsoft_client_id()
    assert v1 == "store-cid"

    # Change secret_store to return different value
    monkeypatch.setattr("app.secret_store.get_secret_value", lambda name: "store-cid-2")

    # Because TTL is 0, cache should have expired and new value should be returned
    v2 = secrets.get_microsoft_client_id()
    assert v2 == "store-cid-2"
