from fastapi import APIRouter
from fastapi import Form
from fastapi import HTTPException
from fastapi import Query
from fastapi import Request
from fastapi.responses import JSONResponse
from orso.logging import get_logger
from pydantic import BaseModel

from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import _check_client_secret_hash
from app.core import _get_client_record
from app.core import _get_firestore_client
from app.core import create_access_token
from app.validation import validate_client_id

logger = get_logger()

router = APIRouter(tags=["authentication"])


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


@router.post("/token", response_model=TokenResponse)
def token_endpoint(
    request: Request,
    grant_type: str = Form("client_credentials"),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    set_cookie: bool = Query(False),
):
    if grant_type != "client_credentials":
        raise HTTPException(status_code=400, detail="unsupported grant_type")

    # Validate client_id format
    validate_client_id(client_id)

    rec = _get_client_record(client_id)
    if not rec:
        logger.warning(
            f"Authentication failed: client not found - {client_id}",
        )
        raise HTTPException(status_code=401, detail="authentication failed")

    status = rec.get("status", "active")
    if status != "active":
        logger.warning(
            f"Authentication failed: client not active - {client_id}, {status}",
        )
        raise HTTPException(
            status_code=403, detail=f"account status '{status}' does not permit authentication"
        )

    secret_hash = rec.get("secret_hash")
    salt = rec.get("salt")
    if not secret_hash or not _check_client_secret_hash(secret_hash, client_secret, salt=salt):
        logger.warning(
            "Authentication failed: invalid secret",
        )
        raise HTTPException(status_code=401, detail="authentication failed")

    # Build issuer URL, respecting X-Forwarded-Proto for services behind HTTPS terminators
    base_url = str(request.base_url).rstrip("/")
    if request.headers.get("X-Forwarded-Proto") == "https" and base_url.startswith("http://"):
        base_url = base_url.replace("http://", "https://", 1)

    token, kid = create_access_token(client_id, base_url)

    # Update last authenticated timestamp on the client root document using Firestore SERVER_TIMESTAMP
    try:
        from google.cloud import firestore as _firestore

        ts = _firestore.SERVER_TIMESTAMP
        db = _get_firestore_client()
        try:
            db.collection("auth_clients").document(client_id).update({"last_authenticated_at": ts})
        except Exception as exc:
            logger.debug("Failed to update last_authenticated_at for client %s: %s", client_id, exc)
    except Exception as exc:
        # If Firestore import fails (shouldn't in production), log but don't fail auth
        logger.debug("Failed to set last_authenticated_at: %s", exc)

    if set_cookie:
        response = JSONResponse({"okay": True})
        response.set_cookie(
            domain="opteryx.app",
            key="opteryx_token",
            value=token,
            httponly=True,
            secure=True,
            samesite="lax",
            expires=ACCESS_TOKEN_EXPIRATION_SECONDS,
            path="/",
        )
        return response

    return {"access_token": token, "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS, "kid": kid}
