from fastapi import FastAPI
from fastapi.responses import ORJSONResponse

# Import logger and router with a resilient import (auth vs app)
from app.core import logger
from app.routes import router as routes_router
from app.middleware.audit import AuditMiddleware


app = FastAPI(title="Opteryx Auth Service", default_response_class=ORJSONResponse)
app.add_middleware(AuditMiddleware)

# include routes
app.include_router(routes_router)

# Re-export logger for convenience
__all__ = ["app", "logger"]
