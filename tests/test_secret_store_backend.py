import os
import pytest

from app import secret_store


def test_force_gcp_without_project_raises(monkeypatch):
    monkeypatch.setenv("SECRET_STORE_BACKEND", "gcp")
    # Ensure we unset project vars
    monkeypatch.delenv("GCP_PROJECT", raising=False)
    monkeypatch.delenv("GCP_PROJECT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    with pytest.raises(RuntimeError):
        secret_store.get_secret_backend()
