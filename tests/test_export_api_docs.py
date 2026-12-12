from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

from fastapi import FastAPI

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.docs import docs_metadata
from app.main import service


def _load_export_module():
    module_path = REPO_ROOT / "scripts" / "export_api_docs.py"
    spec = importlib.util.spec_from_file_location("export_api_docs", module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_build_openapi_filters_non_public_routes():
    export_module = _load_export_module()

    app = FastAPI(title="Test API", version="1.0.0")

    @app.get(
        "/public",
        **docs_metadata(
            summary="Public endpoint",
            description="Included in the customer-facing documentation export.",
        ),
    )
    def public_endpoint():
        return {"status": "ok"}

    @app.get(
        "/internal",
        **docs_metadata(
            public=False,
            summary="Internal endpoint",
            description="Only included in the all-endpoints export.",
        ),
    )
    def internal_endpoint():
        return {"status": "ok"}

    @app.get(
        "/hidden",
        include_in_schema=False,
        **docs_metadata(
            summary="Hidden endpoint",
            description="Excluded entirely via FastAPI include_in_schema.",
        ),
    )
    def hidden_endpoint():
        return {"status": "ok"}

    public_schema = export_module._build_openapi(app, "public")
    all_schema = export_module._build_openapi(app, "all")

    assert "/public" in public_schema["paths"]
    assert "/internal" not in public_schema["paths"]
    assert "/hidden" not in public_schema["paths"]
    assert public_schema["paths"]["/public"]["get"]["summary"] == "Public endpoint"
    assert "x-docs-public" not in public_schema["paths"]["/public"]["get"]

    assert "/internal" in all_schema["paths"]
    assert "/hidden" not in all_schema["paths"]


# FastAPI wraps an included router in a lazy `_IncludedRouter`; the old per-route
# filter passed it through whole and published every `public=False` route.
INTERNAL = "/v1/admin/clients/{client_id}/status"


def test_public_export_omits_non_public_routes():
    paths = _load_export_module()._build_openapi(service, "public")["paths"]
    assert INTERNAL not in paths
    assert "/token" in paths


def test_all_export_keeps_them_and_never_leaks_the_flag():
    export_module = _load_export_module()
    paths = export_module._build_openapi(service, "all")["paths"]
    assert INTERNAL in paths
    for path_item in paths.values():
        for operation in path_item.values():
            assert export_module.DOCS_PUBLIC_FLAG not in operation


def test_export_documents_auth_and_server():
    schema = _load_export_module()._build_openapi(service, "public")
    assert schema["servers"] == [{"url": "https://authenticate.opteryx.app"}]
    assert set(schema["components"]["securitySchemes"]) == {"BearerAuth"}

    me = schema["paths"]["/me"]["get"]
    assert me["security"] == [{"BearerAuth": []}]
    assert "parameters" not in me

    creds = schema["paths"]["/clients/{client_id}/credentials"]["get"]
    assert creds["security"] == [{"BearerAuth": []}]
    assert [p["name"] for p in creds["parameters"]] == ["client_id"]
    assert "AdminToken" not in json.dumps(schema)

    internal = _load_export_module()._build_openapi(service, "all")
    assert "AdminToken" in internal["components"]["securitySchemes"]

    assert "security" not in schema["paths"]["/jwks"]["get"]
