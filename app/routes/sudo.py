"""Entering and leaving sudo mode. See app/sudo.py."""

from typing import Any
from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from pydantic import BaseModel
from pydantic import Field

from app import sudo
from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS
from app.core import create_access_token
from app.core import get_authenticated_claims
from app.docs import docs_metadata

router = APIRouter(prefix="/sudo", tags=["Sudo mode"])

ISSUER = "https://authenticate.opteryx.app"


class CodeRequest(BaseModel):
    # The super action that prompted this, for the audit record only.
    action: Optional[str] = Field(None, pattern=r"^[A-Z_]{1,40}$")


class CodeAnswer(BaseModel):
    code: str = Field(pattern=r"^[0-9]{6}$")


def _for_session(authorization: Optional[str], act) -> tuple[Any, str, str]:
    """Run `act(identity, session_id)` for the caller's own sign-in session.

    `sid` is only ever put in a token minted from a person's browser sign-in, so
    requiring it is what keeps out client secrets, service accounts, federated
    workloads, OAuth apps and refresh tokens.
    """
    claims = get_authenticated_claims(authorization)
    identity, session_id = claims["sub"], claims.get("sid")
    if not session_id:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "sudo_unavailable",
                "message": "Sudo mode is only for people signed in to Opteryx in a browser.",
            },
        )
    try:
        return act(identity, session_id), identity, session_id
    except sudo.SessionEnded:
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from None
    except sudo.SudoError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.body) from None


def _token(identity: str, session_id: str, sudo_until: Optional[int] = None) -> dict:
    token, _ = create_access_token(
        identity, ISSUER, include_wildcard=True, session_id=session_id, sudo_until=sudo_until
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRATION_SECONDS,
        "sudo_until": sudo_until,
    }


@router.get("", **docs_metadata(public=False, summary="Sudo mode status"))
def sudo_status(authorization: Optional[str] = Header(None)) -> dict:
    """`off`, `code_sent` or `on`, for the caller's session."""
    return _for_session(authorization, sudo.status)[0]


@router.post("/request", **docs_metadata(public=False, summary="Email a sudo mode code"))
def request_code(body: CodeRequest, authorization: Optional[str] = Header(None)) -> dict:
    return _for_session(
        authorization, lambda identity, sid: sudo.request_code(identity, sid, body.action)
    )[0]


@router.post("/verify", **docs_metadata(public=False, summary="Enter sudo mode"))
def verify_code(body: CodeAnswer, authorization: Optional[str] = Header(None)) -> dict:
    """Trade the emailed code for an access token that carries `sudo_until`."""
    until, identity, session_id = _for_session(
        authorization, lambda identity, sid: sudo.verify_code(identity, sid, body.code)
    )
    return _token(identity, session_id, until)


@router.delete("", **docs_metadata(public=False, summary="Leave sudo mode"))
def leave(authorization: Optional[str] = Header(None)) -> dict:
    """End sudo mode, and return an access token without it."""
    _, identity, session_id = _for_session(authorization, sudo.leave)
    return _token(identity, session_id)
