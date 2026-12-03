"""Tests for CORS middleware configuration."""

from fastapi.testclient import TestClient


def test_cors_default_no_origins(monkeypatch):
    """Test that CORS denies requests when no origins are configured."""
    # Ensure CORS env vars are not set
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    monkeypatch.delenv("CORS_ALLOW_ALL", raising=False)

    # Reimport to get fresh app with new env
    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    # OPTIONS preflight request should not include CORS headers
    resp = client.options(
        "/health",
        headers={
            "Origin": "https://evil.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    # With no allowed origins, should not have allow-origin header
    assert "access-control-allow-origin" not in resp.headers


def test_cors_origins_are_hardcoded_not_read_from_env(monkeypatch):
    """The allowlist is the constant in the module, not `CORS_ORIGINS`.

    NOTE: `get_cors_origins()` is docstringed "Get allowed CORS origins from
    environment configuration", but it never reads a `CORS_ORIGINS` value --
    it returns the module-level `CORS_ORIGINS` list. Setting the environment
    variable does nothing. This test pins what the code actually does so the
    gap is visible; whether the env var should be honoured is a decision for
    the service owner, not something a test should quietly assume.
    """
    monkeypatch.setenv("CORS_ORIGINS", "https://app.opteryx.com,https://admin.opteryx.com")
    monkeypatch.delenv("CORS_ALLOW_ALL", raising=False)

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    # The origin named in the environment is NOT allowed...
    resp = client.get("/health", headers={"Origin": "https://app.opteryx.com"})
    assert resp.headers.get("access-control-allow-origin") != "https://app.opteryx.com"

    # ...while an origin from the hardcoded list is.
    resp = client.get("/health", headers={"Origin": "https://opteryx.app"})
    assert resp.headers.get("access-control-allow-origin") == "https://opteryx.app"


def test_cors_rejects_an_unlisted_origin(monkeypatch):
    """An origin outside the allowlist never gets an allow-origin header."""
    monkeypatch.delenv("CORS_ALLOW_ALL", raising=False)

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    resp = client.get("/health", headers={"Origin": "https://evil.com"})
    assert resp.headers.get("access-control-allow-origin") != "https://evil.com"


def test_cors_allow_all_development(monkeypatch):
    """`CORS_ALLOW_ALL=true` allows any origin.

    Starlette before 1.0 answers a cookie-less request with the literal "*" and
    echoes the caller's origin only when the request carries a cookie, because
    the CORS spec forbids pairing a wildcard origin with credentials; 1.x echoes
    the origin either way. Both mean "any origin", which is why the module logs
    this at ERROR, so the cookie-less case accepts either answer.
    """
    monkeypatch.setenv("CORS_ALLOW_ALL", "true")

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    resp = client.get("/health", headers={"Origin": "https://anywhere.com"})
    assert resp.headers.get("access-control-allow-origin") in ("*", "https://anywhere.com")

    resp = client.get("/health", headers={"Origin": "https://anywhere.com", "Cookie": "session=1"})
    assert resp.headers.get("access-control-allow-origin") == "https://anywhere.com"
    assert resp.headers.get("access-control-allow-credentials") == "true"


def test_cors_allowed_methods():
    """Test that only allowed HTTP methods are permitted."""
    from app.main import service

    client = TestClient(service)

    # OPTIONS preflight for GET should work
    resp = client.options(
        "/health",
        headers={
            "Origin": "https://app.opteryx.com",
            "Access-Control-Request-Method": "GET",
        },
    )

    # Should allow GET, POST, PATCH
    allowed_methods = resp.headers.get("access-control-allow-methods", "")
    assert "GET" in allowed_methods
    assert "POST" in allowed_methods
    assert "PATCH" in allowed_methods

    # DELETE is allowed too - the service-account and credential revoke routes
    # use it. PUT is genuinely absent, but this does not assert that: the
    # header lists what is allowed, and asserting on an absence here would
    # break the day a PUT route is legitimately added.


def test_cors_allowed_headers():
    """Test that required headers are allowed in CORS requests."""
    from app.main import service

    client = TestClient(service)

    # Test that Authorization header is allowed
    resp = client.options(
        "/token",
        headers={
            "Origin": "https://app.opteryx.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type",
        },
    )

    allowed_headers = resp.headers.get("access-control-allow-headers", "").lower()
    assert "authorization" in allowed_headers
    assert "content-type" in allowed_headers

    # X-Admin-Token should also be allowed
    resp = client.options(
        "/v1/admin/register",
        headers={
            "Origin": "https://admin.opteryx.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-admin-token",
        },
    )

    allowed_headers = resp.headers.get("access-control-allow-headers", "").lower()
    assert "x-admin-token" in allowed_headers


def test_cors_preflight_allows_patch(monkeypatch):
    """A PATCH preflight must succeed, or the browser never sends the request.

    `PATCH /service-accounts/{client_id}` is preflighted (PATCH is not a
    simple method). A method missing from `allow_methods` makes the OPTIONS
    fail, and the page sees `TypeError: Failed to fetch` - a network error
    carrying no status at all, which reads like an outage rather than like the
    one-line config problem it is. This test is here so adding the route and
    forgetting the method cannot happen twice.
    """
    monkeypatch.delenv("CORS_ORIGINS", raising=False)
    monkeypatch.delenv("CORS_ALLOW_ALL", raising=False)

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    resp = client.options(
        "/service-accounts/scanbot",
        headers={
            "Origin": "https://opteryx.app",
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )

    assert resp.status_code == 200, resp.text
    allowed = resp.headers.get("access-control-allow-methods", "")
    assert "PATCH" in allowed, allowed
    assert resp.headers.get("access-control-allow-origin") == "https://opteryx.app"


def test_fieldnotes_is_an_allowed_origin_and_the_retired_notebooks_host_is_not():
    """opteryx.app#573: the site signs in from fieldnotes.opteryx.app; the old
    notebooks host only 301s there, so it never needs to call this service."""
    from app.middleware.cors import CORS_ORIGINS

    assert "https://fieldnotes.opteryx.app" in CORS_ORIGINS
    assert "https://notebooks.opteryx.app" not in CORS_ORIGINS
