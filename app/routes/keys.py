from fastapi import APIRouter
from fastapi.responses import ORJSONResponse

router = APIRouter(tags=["authentication"])


@router.get("/jwks", response_class=ORJSONResponse)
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
