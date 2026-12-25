"""The bare service URL.

Someone who opens https://authenticate.opteryx.app in a browser, or a client
probing the host, should learn what this is and where to go - not get a 404. A
browser gets the landing page; anything else gets the same links as JSON.

The page matches the OData service's landing page (odata.opteryx,
app/routes/root.py); it is one self-contained file with its fonts and logo
inlined, so it makes no requests of its own. It reads nothing and needs no
authentication.
"""

from pathlib import Path

from fastapi import APIRouter
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import JSONResponse

router = APIRouter(tags=["service"])

SERVICE_NAME = "Opteryx Auth Service"
LINKS = {
    "openid_configuration": "/.well-known/openid-configuration",
    "jwks": "/jwks",
    "api_reference": "/docs",
    "openapi": "/openapi.json",
    "api_documentation": "https://docs.opteryx.app/docs/reference/api/authentication-api",
    "documentation": "https://docs.opteryx.app",
    "health": "/health",
}

_HTML = (Path(__file__).parent / "landing.html").read_text(encoding="utf-8")


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "").lower()


@router.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def root(request: Request):
    """Say what this service is and link to where to go next."""
    if _wants_html(request):
        return HTMLResponse(_HTML)
    return JSONResponse({"service": SERVICE_NAME, "links": LINKS})
