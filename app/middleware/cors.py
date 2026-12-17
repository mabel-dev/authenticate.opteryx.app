"""CORS (Cross-Origin Resource Sharing) middleware configuration.

This module provides secure CORS configuration for the authentication service.
By default, CORS is restrictive and requires explicit origin configuration.
"""

from fastapi.middleware.cors import CORSMiddleware
from opteryx_shared_services.config import get_config
from opteryx_shared_services.logging import get_logger

logger = get_logger()

CORS_ORIGINS = [
    "https://opteryx.app",
    "https://docs.opteryx.app",  # "Try it live" widgets on the API reference pages
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://localhost:3000",  # docs site local dev (next dev), and fieldnotes local dev
    # Fieldnotes signs users in with the OAuth PKCE flow: its page exchanges the
    # authorization code, and later the refresh token, at POST /oauth/token.
    # (notebooks.opteryx.app only redirects there now, opteryx.app#573.)
    "https://fieldnotes.opteryx.app",
    # Optyk (optyk.uk), a security product on Opteryx, signs users in with the
    # OAuth PKCE flow and calls Opteryx from the browser, like fieldnotes.
    "https://optyk.uk",
]


def get_cors_origins() -> list[str]:
    """Get allowed CORS origins from environment configuration.

    Returns:
        List of allowed origin URLs, or empty list if none configured.
        Returns ["*"] only if CORS_ALLOW_ALL=true (development mode).
    """
    # Check for development mode first
    if get_config("CORS_ALLOW_ALL", "").lower() == "true":
        logger.error("CORS_ALLOW_ALL is enabled - this should only be used in development!")
        return ["*"]

    if CORS_ORIGINS:
        logger.info(f"CORS enabled for origins: {CORS_ORIGINS}")

    return CORS_ORIGINS


def configure_cors(app) -> None:
    """Configure CORS middleware on the FastAPI app.

    Args:
        app: FastAPI application instance
    """
    allowed_origins = get_cors_origins()

    if allowed_origins == ["*"]:
        logger.warning("CORS enabled for ALL origins - not recommended for production")

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins if allowed_origins else [],
        allow_credentials=True,
        # PATCH is here for `PATCH /service-accounts/{client_id}` (description
        # and contact). Adding a route is not enough on its own: a PATCH from a
        # browser is preflighted, and a method missing from this list makes the
        # OPTIONS fail, which surfaces in the page as `TypeError: Failed to
        # fetch` - a network error with no status, not the 4xx a missing route
        # would give. Any new non-simple method needs a line here too.
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Admin-Token"],
        max_age=3600,  # Cache preflight requests for 1 hour
    )
