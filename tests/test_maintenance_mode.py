"""The maintenance gate is the write-freeze used during the collection migration."""

from __future__ import annotations

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from app.middleware.maintenance import MaintenanceMiddleware


def _app() -> TestClient:
    async def ok(request):
        return JSONResponse({"status": "ok"})

    app = Starlette(
        routes=[
            Route("/health", ok),
            Route("/jwks", ok),
            Route("/token", ok, methods=["POST"]),
        ]
    )
    app.add_middleware(MaintenanceMiddleware)
    return TestClient(app)


@pytest.fixture
def client():
    return _app()


def test_disabled_by_default(client, monkeypatch):
    monkeypatch.delenv("MAINTENANCE_MODE", raising=False)
    assert client.post("/token").status_code == 200


def test_blocks_the_request_path_when_enabled(client, monkeypatch):
    monkeypatch.setenv("MAINTENANCE_MODE", "true")
    resp = client.post("/token")

    assert resp.status_code == 503
    assert resp.headers["Retry-After"] == "900"
    assert resp.json()["error"] == "service_unavailable"


@pytest.mark.parametrize("path", ["/health", "/jwks"])
def test_health_and_jwks_stay_up(client, monkeypatch, path):
    monkeypatch.setenv("MAINTENANCE_MODE", "true")
    assert client.get(path).status_code == 200


@pytest.mark.parametrize("value", ["", "false", "False", "0", "yes"])
def test_only_true_enables_the_gate(client, monkeypatch, value):
    monkeypatch.setenv("MAINTENANCE_MODE", value)
    assert client.post("/token").status_code == 200
