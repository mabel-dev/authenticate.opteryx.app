from fastapi import APIRouter
from fastapi import HTTPException
from fastapi.responses import ORJSONResponse

router = APIRouter()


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


@router.post("/keys/ensure")
def ensure_key(days_ahead: int = 0, key_date: str | None = None):
    import datetime as _dt

    if key_date:
        try:
            use_date = _dt.date.fromisoformat(key_date)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail="invalid key_date format; use YYYY-MM-DD"
            ) from exc
    else:
        use_date = _dt.date.today() + _dt.timedelta(days=int(days_ahead or 0))
    kid = __import__("app.keys", fromlist=["ensure_key_for_date"]).ensure_key_for_date(use_date)
    return {"kid": kid}
