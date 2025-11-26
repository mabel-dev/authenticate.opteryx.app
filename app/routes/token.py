import os
from datetime import datetime
from datetime import timedelta
from datetime import timezone

from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from jose import jwt
from pydantic import BaseModel

from app.core import _check_client_secret_hash
from app.core import _get_client_record

router = APIRouter()


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


@router.post("/token", response_model=TokenResponse)
def token_endpoint(
    grant_type: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    scope: str = Form(None),
    key_date: str = Form(None),
    days_ahead: int = Form(0),
):
    if grant_type != "client_credentials":
        raise HTTPException(status_code=400, detail="unsupported grant_type")

    rec = _get_client_record(client_id)
    if not rec:
        raise HTTPException(status_code=401, detail="invalid client")

    status = rec.get("status", "active")
    if status != "active":
        raise HTTPException(status_code=403, detail=f"client not active: {status}")

    secret_hash = rec.get("secret_hash")
    salt = rec.get("salt")
    if not secret_hash or not _check_client_secret_hash(secret_hash, client_secret, salt=salt):
        raise HTTPException(status_code=401, detail="invalid client")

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
    private_pem = __import__(
        "app.keys", fromlist=["get_private_pem_for_date"]
    ).get_private_pem_for_date(kid)
    if not private_pem:
        raise HTTPException(status_code=500, detail="signing key not available")

    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=15)
    payload = {
        "sub": client_id,
        "iss": os.environ.get("AUTH_URL", "http://localhost:8081"),
        "aud": os.environ.get("DATA_AUDIENCE", "opteryx-api"),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "scope": scope or "",
    }
    token = jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
    return {"access_token": token, "expires_in": 15 * 60, "kid": kid}
