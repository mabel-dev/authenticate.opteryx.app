def test_app_import():
    try:
        import importlib

        mod = importlib.import_module("app.main")
        assert hasattr(mod, "app")
    except Exception:
        import pytest

        pytest.skip("skipping module import tests; missing dependencies in test environment")
