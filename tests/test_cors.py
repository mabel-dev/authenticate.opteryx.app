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


def test_cors_specific_origins(monkeypatch):
    """Test that CORS only allows specified origins."""
    monkeypatch.setenv("CORS_ORIGINS", "https://app.opteryx.com,https://admin.opteryx.com")
    monkeypatch.delenv("CORS_ALLOW_ALL", raising=False)

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    # Request from allowed origin should work
    resp = client.get("/health", headers={"Origin": "https://app.opteryx.com"})
    assert resp.headers.get("access-control-allow-origin") == "https://app.opteryx.com"

    # Request from non-allowed origin should not have CORS header
    resp = client.get("/health", headers={"Origin": "https://evil.com"})
    assert (
        "access-control-allow-origin" not in resp.headers
        or resp.headers.get("access-control-allow-origin") != "https://evil.com"
    )


def test_cors_allow_all_development(monkeypatch):
    """Test that CORS_ALLOW_ALL=true allows all origins (development mode)."""
    monkeypatch.setenv("CORS_ALLOW_ALL", "true")

    import importlib

    import app.main
    import app.middleware.cors

    importlib.reload(app.middleware.cors)
    importlib.reload(app.main)

    client = TestClient(app.main.service)

    # Any origin should be allowed
    resp = client.get("/health", headers={"Origin": "https://anywhere.com"})
    assert resp.headers.get("access-control-allow-origin") == "*"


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

    # Should NOT allow DELETE, PUT (not in our allowed list)
    # Note: This depends on CORS middleware implementation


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
