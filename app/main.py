from fastapi import FastAPI
from fastapi.responses import ORJSONResponse
from orso.logging import get_logger
from orso.logging import set_log_name

from app.middleware.audit import AuditMiddleware
from app.middleware.cors import configure_cors
from app.middleware.rate_limit import RateLimitMiddleware
from app.routes import router as routes_router

set_log_name("opteryx.auth")
logger = get_logger()
logger.setLevel(5)

app = FastAPI(title="Opteryx Auth Service", default_response_class=ORJSONResponse)

# Configure CORS (reads from environment variables)
configure_cors(app)

# Add rate limiting (before audit to prevent excessive audit logs from rate-limited requests)
app.add_middleware(RateLimitMiddleware)

# Add audit logging
app.add_middleware(AuditMiddleware)

# include routes
app.include_router(routes_router)

__all__ = ["app"]
