from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app import keys
from app.docs import docs_metadata

router = APIRouter(tags=["authentication"])


@router.get(
    "/jwks",
    response_class=JSONResponse,
    **docs_metadata(
        summary="Get signing keys",
        description="Returns the JSON Web Key Set used to verify access tokens issued by this service: the last three days' keys.",
    ),
)
def jwks():
    found = (keys.public_jwk_for_date(kid) for kid in keys.published_kids())
    return {"keys": [jwk for jwk in found if jwk]}
