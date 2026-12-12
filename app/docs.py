from __future__ import annotations

from typing import Any

DOCS_PUBLIC_FLAG = "x-docs-public"


def docs_metadata(
    *,
    public: bool = True,
    summary: str | None = None,
    description: str | None = None,
    openapi_extra: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    extra = dict(openapi_extra or {})
    extra[DOCS_PUBLIC_FLAG] = public

    route_kwargs = dict(kwargs)
    route_kwargs["openapi_extra"] = extra

    if summary is not None:
        route_kwargs["summary"] = summary
    if description is not None:
        route_kwargs["description"] = description

    return route_kwargs


# The routes read `Authorization` / `X-Admin-Token` as plain headers, so FastAPI
# sees two optional parameters and documents no authentication. Derive the
# security requirement from those parameters rather than restating it per route.
_SECURITY_HEADERS = {"authorization": "BearerAuth", "x-admin-token": "AdminToken"}
_SECURITY_SCHEMES = {
    "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
    "AdminToken": {"type": "apiKey", "in": "header", "name": "X-Admin-Token"},
}
_HTTP_METHODS = {"get", "put", "post", "delete", "patch", "options", "head", "trace"}


def add_security(schema: dict[str, Any], hide: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Replace the auth header parameters with OpenAPI security schemes.

    Schemes named in `hide` are left out of the document (the public spec omits the internal admin token).
    """
    used: set[str] = set()
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method not in _HTTP_METHODS:
                continue
            schemes = [
                _SECURITY_HEADERS[p["name"].lower()]
                for p in operation.get("parameters", [])
                if p.get("in") == "header" and p["name"].lower() in _SECURITY_HEADERS
            ]
            if not schemes:
                continue
            schemes = [x for x in schemes if x not in hide]
            operation["parameters"] = [
                p
                for p in operation["parameters"]
                if not (p.get("in") == "header" and p["name"].lower() in _SECURITY_HEADERS)
            ]
            if not operation["parameters"]:
                del operation["parameters"]
            # Separate entries are alternatives: either credential is accepted.
            if schemes:
                operation["security"] = [{s: []} for s in schemes]
            used.update(schemes)

    if used:
        components = schema.setdefault("components", {})
        components.setdefault("securitySchemes", {}).update({s: _SECURITY_SCHEMES[s] for s in sorted(used)})
    return schema
