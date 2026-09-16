"""The ASGI app imports, and exposes the name uvicorn is told to load.

This used to assert `hasattr(mod, "app")` inside a `try` whose `except
Exception` turned any failure into `pytest.skip`. The attribute was renamed
`app` -> `service` in 4bc8135, so the assertion had been failing ever since
and the test reported itself as skipped rather than broken -- which also meant
a genuine import error here would have been invisible.

Nothing is caught now. If `app.main` cannot be imported, that is the failure.
"""

import importlib


def test_service_is_importable_and_named_as_the_dockerfile_expects():
    mod = importlib.import_module("app.main")

    # The Dockerfile runs `uvicorn app.main:service`; a rename that misses the
    # Dockerfile is a revision that fails to start, not a test failure, so the
    # name is pinned here.
    assert hasattr(mod, "service"), "app.main must expose `service` for `uvicorn app.main:service`"
    assert mod.__all__ == ["service"]


def test_importing_the_app_does_not_require_a_reachable_gcp_project():
    """Import must stay side-effect free.

    `app.main` is imported by tests, by tooling and by `export_api_docs.py`.
    The startup probes deliberately live in the lifespan, not at module scope,
    so importing must not need credentials or a metadata server.
    """
    importlib.import_module("app.main")
    importlib.import_module("app.core")
    importlib.import_module("app.keys")
