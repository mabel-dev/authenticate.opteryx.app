from fastapi import APIRouter
from fastapi.responses import ORJSONResponse

from app.docs import docs_metadata

router = APIRouter(tags=["authentication"])


@router.get(
    "/jwks",
    response_class=ORJSONResponse,
    **docs_metadata(
        summary="Get signing keys",
        description="Returns the JSON Web Key Set used to verify access tokens issued by this service.",
    ),
)
def jwks():
    keys_mod = __import__(
        "app.keys", fromlist=["list_known_kids", "public_jwk_for_date", "ensure_key_for_date"]
    )
    kids = keys_mod.list_known_kids()
    if not kids:
        import datetime

        today = datetime.date.today()
        keys_mod.ensure_key_for_date(today)
        kids = keys_mod.list_known_kids()

    keys_list = []
    for kid in kids:
        jwk = keys_mod.public_jwk_for_date(kid)
        if jwk:
            keys_list.append(jwk)
    return {"keys": keys_list}
