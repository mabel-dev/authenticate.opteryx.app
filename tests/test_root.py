"""The bare service URL says what this is instead of returning 404."""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.routes.root import LINKS
from app.routes.root import router


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_browser_gets_the_landing_page():
    response = _client().get("/", headers={"Accept": "text/html,application/xhtml+xml"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "This address is for sign-in, not browsing." in response.text
    assert "/.well-known/openid-configuration" in response.text


def test_other_clients_get_json_links():
    response = _client().get("/", headers={"Accept": "application/json"})
    assert response.status_code == 200
    assert response.json()["links"] == LINKS


def test_page_is_self_contained():
    # Fonts and logo are inlined; the page must not pull anything from another host.
    html = _client().get("/", headers={"Accept": "text/html"}).text
    assert 'src="http' not in html
    assert "url(http" not in html


def test_head_is_answered():
    assert _client().head("/").status_code == 200
