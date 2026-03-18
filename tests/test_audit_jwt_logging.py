import pytest
from app.main import service
from fastapi.testclient import TestClient

pytest.importorskip("fastapi")
pytest.importorskip("jose")


def test_audit_logs_jwt_sub(monkeypatch):
    from datetime import datetime
    from datetime import timezone

    from app import core
    from app import keys
    from jose import jwt as jose_jwt

    # Capture any calls to logger.audit
    captured = []
    monkeypatch.setattr(core.logger, "audit", lambda payload: captured.append(payload))

    # Generate a simple token with 'sub' claim
    priv, pub = keys.generate_keypair()
    now = datetime.now(timezone.utc)
    payload = {"sub": "my-client", "iat": int(now.timestamp()), "exp": int((now.timestamp() + 60))}
    token = jose_jwt.encode(payload, priv, algorithm="RS256")

    client = TestClient(service)
    headers = {"Authorization": f"Bearer {token}"}
    resp = client.get("/health", headers=headers)
    assert resp.status_code == 200
    # Ensure logger.audit was called and the JWT sub was recorded
    assert captured, "expected audit logger to be called"
    # Find last audit payload and assert presence
    last = captured[-1]
    assert last.get("jwt_present") is True
    assert last.get("jwt_sub") == "my-client"
