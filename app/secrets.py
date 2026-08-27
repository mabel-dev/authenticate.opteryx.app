"""Centralized secret access helpers.

Provide functions to obtain Microsoft OAuth configuration. Values are resolved in
this order:
 1. Secret Manager via `app.secret_store.get_secret_value("<secret-name>")`
 2. Environment variable fallback (e.g., `MICROSOFT_CLIENT_ID`)

Returned values are cached in-memory for `MICROSOFT_SECRET_CACHE_TTL` seconds
(default 60) to avoid frequent Secret Manager calls while still allowing
rotation.
"""

import os
import time
from typing import Optional

from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

_cache: dict[str, tuple[Optional[str], float]] = {}


# Cache TTL in seconds; default 60 seconds to balance freshness and API usage.
# Resolved per use, not at import. A module-level constant is evaluated
# once at startup and then frozen for the life of the process, so config
# changes would never reach it without a redeploy.
def _microsoft_secret_cache_ttl() -> int:
    return int(get_config("MICROSOFT_SECRET_CACHE_TTL", "60"))


def _get_cached(key: str) -> Optional[str]:
    entry = _cache.get(key)
    if not entry:
        return None
    val, ts = entry
    ttl = _microsoft_secret_cache_ttl()
    if ttl >= 0 and (time.time() - ts) > ttl:
        # expired
        _cache.pop(key, None)
        return None
    return val


def _set_cache(key: str, value: Optional[str]) -> None:
    _cache[key] = (value, time.time())


def _fetch_secret_from_store(secret_name: str) -> Optional[str]:
    try:
        from app import secret_store

        val = secret_store.get_secret_value(secret_name)
        if val:
            return val.strip()
    except Exception as exc:
        logger.debug(f"secret_store lookup for {secret_name} failed: {exc}")
    return None


def _resolve(secret_name: str, env_var: str, cache_key: str) -> Optional[str]:
    """Resolve a secret using secret store (preferred) then env var; caches the
    result for a short TTL. Returns None if not found."""
    val = _get_cached(cache_key)
    if val is not None:
        return val

    # Try secret store first
    val = _fetch_secret_from_store(secret_name)
    if not val:
        val = os.environ.get(env_var)
        if val:
            val = val.strip()
    _set_cache(cache_key, val)
    return val


# Public getters


def get_microsoft_client_id() -> Optional[str]:
    return _resolve("microsoft-oauth-client-id", "MICROSOFT_CLIENT_ID", "ms_client_id")


def get_microsoft_client_secret() -> Optional[str]:
    return _resolve("microsoft-oauth-client-secret", "MICROSOFT_CLIENT_SECRET", "ms_client_secret")


def get_microsoft_tenant() -> str:
    # Tenant defaults to 'common' if not found
    val = _resolve("microsoft-oauth-tenant-id", "MICROSOFT_TENANT", "ms_tenant")
    return val or get_config("MICROSOFT_TENANT", "common")


def get_microsoft_scope() -> str:
    # Include 'User.Read' so that access tokens allow calling Microsoft Graph /me
    return get_config("MICROSOFT_SCOPE", "openid profile email offline_access User.Read")


def clear_cache() -> None:
    """Clear cached values (useful for tests)."""
    _cache.clear()


__all__ = [
    "get_microsoft_client_id",
    "get_microsoft_client_secret",
    "get_microsoft_tenant",
    "get_microsoft_scope",
    "clear_cache",
]
