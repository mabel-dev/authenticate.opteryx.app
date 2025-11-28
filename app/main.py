from fastapi import FastAPI
from fastapi.responses import ORJSONResponse

from app.middleware.audit import AuditMiddleware
from app.routes import router as routes_router

app = FastAPI(title="Opteryx Auth Service", default_response_class=ORJSONResponse)
app.add_middleware(AuditMiddleware)

# include routes
app.include_router(routes_router)

__all__ = ["app"]
