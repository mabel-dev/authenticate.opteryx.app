"""Maintenance-mode gate used to freeze writes during a data migration.

Set `MAINTENANCE_MODE=true` on a revision and every request except the
health check and JWKS gets a 503 with `Retry-After`. That gives a migration
a window in which no request-path code can write to Firestore, so a copy
taken inside the window cannot be raced by a login or a token rotation.

`/health` stays up so the platform's health checks keep passing, and `/jwks`
stays up because every other service in the fleet validates tokens against
it -- already-issued access tokens must keep working while this one is down.

Read per request rather than at import so the gate reflects the revision's
current environment without a code change.
"""

from __future__ import annotations

import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from opteryx_shared_services.logging import get_logger

logger = get_logger()

# Paths that stay available while the service is otherwise frozen.
ALLOWED_PATHS = frozenset({"/health", "/jwks"})

RETRY_AFTER_SECONDS = "900"


def maintenance_enabled() -> bool:
    return os.environ.get("MAINTENANCE_MODE", "").strip().lower() == "true"


class MaintenanceMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not maintenance_enabled() or request.url.path in ALLOWED_PATHS:
            return await call_next(request)

        logger.info(f"maintenance_mode: rejected {request.method} {request.url.path}")
        return JSONResponse(
            {
                "error": "service_unavailable",
                "detail": "authentication is temporarily unavailable for scheduled maintenance",
            },
            status_code=503,
            headers={"Retry-After": RETRY_AFTER_SECONDS},
        )
