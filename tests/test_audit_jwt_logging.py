import pytest

pytest.importorskip("fastapi")
pytest.importorskip("jose")
from fastapi.testclient import TestClient
from app.main import app


def test_audit_logs_jwt_sub(monkeypatch):
    from app import core
    from app import keys
    from jose import jwt as jose_jwt
    from datetime import datetime, timezone

    # Capture any calls to logger.audit
    captured = []
    monkeypatch.setattr(core.logger, "audit", lambda payload: captured.append(payload))

    # Generate a simple token with 'sub' claim
    priv, pub = keys.generate_keypair()
    now = datetime.now(timezone.utc)
    payload = {"sub": "my-client", "iat": int(now.timestamp()), "exp": int((now.timestamp() + 60))}
    token = jose_jwt.encode(payload, priv, algorithm="RS256")

    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}
    resp = client.get("/health", headers=headers)
    assert resp.status_code == 200
    # Ensure logger.audit was called and the JWT sub was recorded
    assert captured, "expected audit logger to be called"
    # Find last audit payload and assert presence
    last = captured[-1]
    assert last.get("jwt_present") is True
    assert last.get("jwt_sub") == "my-client"
