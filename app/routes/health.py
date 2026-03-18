from fastapi import APIRouter

from app.docs import docs_metadata

router = APIRouter(tags=["service"])


@router.get(
    "/health",
    include_in_schema=False,
    **docs_metadata(
        public=False,
        summary="Health check",
        description="Returns a simple service status payload so monitoring systems can confirm the API is reachable.",
    ),
)
def health():
    return {"status": "ok"}
