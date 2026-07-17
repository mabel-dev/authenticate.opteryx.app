from fastapi import FastAPI
from fastapi.responses import ORJSONResponse
from app.logging_utils import get_logger
from app.logging_utils import set_log_name

from app.middleware.audit import AuditMiddleware
from app.middleware.cors import configure_cors
from app.routes import router as routes_router

set_log_name("opteryx.auth")
logger = get_logger()
logger.setLevel(5)

service = FastAPI(title="Opteryx Auth Service", default_response_class=ORJSONResponse)

# Configure CORS (reads from environment variables)
configure_cors(service)

# Add audit logging
service.add_middleware(AuditMiddleware)

# include routes
service.include_router(routes_router)

__all__ = ["service"]
