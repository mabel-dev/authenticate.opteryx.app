"""Tests for rate limiting middleware."""

import pytest
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")


def test_rate_limit_token_endpoint():
    """Test that /token endpoint is rate limited to 10 requests per minute."""
    client = TestClient(service)

    # First 10 requests should succeed (though they'll fail auth, they shouldn't be rate limited)
    for i in range(10):
        resp = client.post("/token", data={"client_id": "test", "client_secret": "test"})
        # Should get 401 (invalid client) not 429 (rate limited)
        assert resp.status_code in (400, 401), (
            f"Request {i + 1} got unexpected status {resp.status_code}"
        )

    # 11th request should be rate limited
    resp = client.post("/token", data={"client_id": "test", "client_secret": "test"})
    assert resp.status_code == 429
    assert "rate limit" in resp.json()["detail"].lower()
    assert "Retry-After" in resp.headers


def test_rate_limit_different_ips():
    """Test that rate limiting is per-IP."""
    client1 = TestClient(service)
    client2 = TestClient(service)

    # Exhaust rate limit for client1
    for _ in range(10):
        client1.post(
            "/token",
            data={"client_id": "test", "client_secret": "test"},
            headers={"X-Forwarded-For": "192.168.1.1"},
        )

    # client1 should be rate limited
    resp = client1.post(
        "/token",
        data={"client_id": "test", "client_secret": "test"},
        headers={"X-Forwarded-For": "192.168.1.1"},
    )
    assert resp.status_code == 429

    # client2 with different IP should still work
    resp = client2.post(
        "/token",
        data={"client_id": "test", "client_secret": "test"},
        headers={"X-Forwarded-For": "192.168.1.2"},
    )
    assert resp.status_code in (400, 401), "Different IP should not be rate limited"


def test_rate_limit_health_endpoint_exempt():
    """Test that /health endpoint is exempt from rate limiting."""
    client = TestClient(service)

    # Should be able to call health check many times without rate limiting
    for _ in range(150):
        resp = client.get("/health")
        assert resp.status_code == 200


def test_rate_limit_jwks_higher_limit():
    """Test that /jwks endpoint has higher rate limit (100 req/min)."""
    client = TestClient(service)

    # Should be able to make many JWKS requests
    for i in range(100):
        resp = client.get("/jwks")
        assert resp.status_code == 200, f"Request {i + 1} should not be rate limited"

    # 101st should be rate limited
    resp = client.get("/jwks")
    assert resp.status_code == 429


def test_rate_limit_respects_x_forwarded_for():
    """Test that rate limiting uses X-Forwarded-For header."""
    client = TestClient(service)

    # Make requests with same X-Forwarded-For
    for _ in range(10):
        resp = client.post(
            "/token",
            data={"client_id": "test", "client_secret": "test"},
            headers={"X-Forwarded-For": "10.0.0.1, 10.0.0.2"},  # Proxy chain
        )
        assert resp.status_code in (400, 401)

    # Next request from same origin IP should be rate limited
    resp = client.post(
        "/token",
        data={"client_id": "test", "client_secret": "test"},
        headers={"X-Forwarded-For": "10.0.0.1, 10.0.0.3"},  # Same client, different proxy
    )
    assert resp.status_code == 429
