from fastapi import FastAPI
from fastapi.responses import JSONResponse
from app.logging_utils import get_logger
from app.logging_utils import set_log_name

from app.middleware.audit import AuditMiddleware
from app.middleware.cors import configure_cors
from app.middleware.maintenance import MaintenanceMiddleware
from app.routes import router as routes_router

set_log_name("opteryx.auth")
logger = get_logger()
logger.setLevel(5)

service = FastAPI(title="Opteryx Auth Service", default_response_class=JSONResponse)

# Configure CORS (reads from environment variables)
configure_cors(service)

# Add audit logging
service.add_middleware(AuditMiddleware)

# Freeze the request path when MAINTENANCE_MODE=true (added last so it runs
# first, ahead of the audit middleware).
service.add_middleware(MaintenanceMiddleware)

# include routes
service.include_router(routes_router)

__all__ = ["service"]
