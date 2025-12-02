import importlib

import pytest


def test_force_gcp_without_project_raises(monkeypatch):
    try:
        secret_store = importlib.import_module("app.secret_store")
    except Exception:
        pytest.skip("skipping secret store tests; app package/imports not available")
    # Ensure we unset project vars
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GCP_PROJECT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    with pytest.raises(RuntimeError):
        secret_store.get_secret_backend()
