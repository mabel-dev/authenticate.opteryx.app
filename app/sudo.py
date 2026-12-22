"""Sudo mode: a person confirms intent with a code we email them.

See docs/design/sudo-mode.md. A correct code sets `sudo-until` on the person's
sign-in session, and every access token minted from that session carries it as the
`sudo_until` claim until it passes. opteryx-access decides which actions need it.

All state lives on the session record (`clients/{id}/refresh_tokens/{jti}`), so it
survives a token refresh and goes with the session at sign-out:

    sudo-until   epoch seconds sudo mode ends, or None
    sudo-code    {salt, hash, expires-at, attempts-left, sent-to (masked),
                 resend-after, action} of the code outstanding, or None

Only the rate limit lives elsewhere (`clients/{id}/limits/sudo`), because signing
in again must not reset it.

EVERY WRITE IS CONDITIONAL on the record not having changed since it was read
(`_change`). The code has a million values and five attempts; attempts sent in
parallel would otherwise all read "five left" and each get a guess.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime
from datetime import timezone
from typing import Any
from typing import Callable
from typing import Optional

from google.api_core.exceptions import Aborted
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import FailedPrecondition
from google.api_core.exceptions import NotFound
from opteryx_shared_services.logging import get_logger

from app import audit
from app.core import _get_accounts_firestore_client
from app.email.mailersend import EmailNotSent
from app.email.mailersend import send_sudo_code
from app.firestore_paths import identities_ref
from app.firestore_paths import limit_ref
from app.firestore_paths import refresh_token_ref

logger = get_logger()

SUDO_SECONDS = 15 * 60
CODE_SECONDS = 10 * 60
CODE_ATTEMPTS = 5
RESEND_SECONDS = 60
CODES_PER_HOUR = 5

_WRITE_TRIES = 5


class SudoError(Exception):
    """A refusal the person can be told about. `error` is what the client reads."""

    def __init__(self, status: int, error: str, message: str, **fields: Any) -> None:
        super().__init__(message)
        self.status = status
        self.body = {"error": error, "message": message, **fields}


class SessionEnded(Exception):
    """The session behind this token has been signed out, or has expired."""


def _hash(code: str, salt: bytes) -> bytes:
    # Slow on purpose. A plain hash of six digits is reversed by trying them all.
    return hashlib.scrypt(code.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def _change(db, ref, decide: Callable[[Optional[dict]], tuple[Optional[dict], Any]]) -> Any:
    """Read `ref`, let `decide` choose the fields to write, and write them only if
    nothing else wrote in between; otherwise read again.

    `decide` gets the record (None if there is none) and returns `(fields, result)`.
    No fields means nothing to write.
    """
    for _ in range(_WRITE_TRIES):
        snap = ref.get()
        fields, result = decide(snap.to_dict() if snap.exists else None)
        if not fields:
            return result
        try:
            if snap.exists:
                ref.update(fields, option=db.write_option(last_update_time=snap.update_time))
            else:
                ref.create(fields)
            return result
        except (Aborted, AlreadyExists, FailedPrecondition, NotFound):
            continue
    raise SudoError(503, "busy", "Please try again.")


def _live(session: Optional[dict]) -> dict:
    expires = (session or {}).get("expires-at")
    if session is None or (
        isinstance(expires, datetime) and expires < datetime.now(timezone.utc)
    ):
        raise SessionEnded()
    return session


def _state(session: dict, now: float) -> dict:
    until = session.get("sudo-until")
    if until and until > now:
        return {"state": "on", "sudo_until": until}
    code = session.get("sudo-code")
    if code and code["expires-at"] > now and code["attempts-left"] > 0:
        return {
            "state": "code_sent",
            "sent_to": code["sent-to"],
            "code_expires_at": code["expires-at"],
            "resend_after": code["resend-after"],
        }
    return {"state": "off"}


def status(identity: str, session_id: str) -> dict:
    """Whether this session is in sudo mode, has a code outstanding, or neither.

    When neither, `send_to` is the (masked) address a code would go to, so the
    person can see it before asking; None if there is nowhere to send one.
    """
    db = _get_accounts_firestore_client()
    snap = refresh_token_ref(db, identity, session_id).get()
    session = _live(snap.to_dict() if snap.exists else None)
    state = _state(session, time.time())
    if state["state"] == "off":
        address = _find_address(db, identity, session.get("idp"))
        state["send_to"] = _mask(address) if address else None
    return state


def _find_address(db, identity: str, provider: Optional[str]) -> Optional[str]:
    """Where the code goes: the identity this session's provider vouched for.

    A person can link several identities with one provider, so take the one used
    most recently.
    """
    found = []
    for snap in identities_ref(db, identity).where("provider", "==", provider).stream():
        data = snap.to_dict() or {}
        if data.get("email"):
            used = data.get("last_authenticated_at")
            found.append((used.timestamp() if isinstance(used, datetime) else 0.0, data["email"]))
    return max(found)[1] if found else None


def _mask(email: str) -> str:
    name, _, domain = email.partition("@")
    return f"{name[:1]}****@{domain}"


def _take_send_slot(db, identity: str, now: int) -> None:
    def decide(record):
        sent = [t for t in (record or {}).get("sent-at", []) if t > now - 3600]
        wait = 0
        if sent and max(sent) > now - RESEND_SECONDS:
            wait = max(sent) + RESEND_SECONDS - now
        if len(sent) >= CODES_PER_HOUR:
            wait = max(wait, min(sent) + 3600 - now)
        if wait:
            raise SudoError(
                429, "too_many_codes", "Wait before asking for another code.", retry_after=wait
            )
        return {"sent-at": [*sent, now]}, None

    _change(db, limit_ref(db, identity, "sudo"), decide)


def _return_send_slot(db, identity: str, now: int) -> None:
    def decide(record):
        sent = list((record or {}).get("sent-at", []))
        if now not in sent:
            return None, None
        sent.remove(now)
        return {"sent-at": sent}, None

    try:
        _change(db, limit_ref(db, identity, "sudo"), decide)
    except Exception:
        logger.warning("sudo: could not return an unused send slot", exc_info=True)


def request_code(identity: str, session_id: str, action: Optional[str] = None) -> dict:
    """Email a code and mark the session as having one outstanding."""
    db = _get_accounts_firestore_client()
    ref = refresh_token_ref(db, identity, session_id)
    snap = ref.get()
    session = _live(snap.to_dict() if snap.exists else None)
    now = int(time.time())
    state = _state(session, now)
    if state["state"] == "on":
        return state

    address = _find_address(db, identity, session.get("idp"))
    if not address:
        raise SudoError(409, "no_email", "There is no email address on your sign-in to send a code to.")
    _take_send_slot(db, identity, now)
    code = f"{secrets.randbelow(1_000_000):06d}"
    try:
        send_sudo_code(address, code, CODE_SECONDS // 60)
    except Exception as exc:
        # Nothing was marked outstanding yet, so there is only the slot to undo.
        _return_send_slot(db, identity, now)
        reason = str(exc) if isinstance(exc, EmailNotSent) else type(exc).__name__
        logger.error(f"sudo: code not sent - client_id={identity}, reason={reason}")
        audit.emit_sudo(
            audit.EVENT_SUDO_SEND_FAILED, identity, session_id, action=action, reason="email"
        )
        raise SudoError(
            503, "code_not_sent", "We could not send the email. Please try again."
        ) from None

    salt = secrets.token_bytes(16)
    outstanding = {
        "salt": salt,
        "hash": _hash(code, salt),
        "expires-at": now + CODE_SECONDS,
        "attempts-left": CODE_ATTEMPTS,
        "sent-to": _mask(address),
        "resend-after": now + RESEND_SECONDS,
        "action": action,
    }
    _change(db, ref, lambda record: (_live(record) and {"sudo-code": outstanding}, None))
    audit.emit_sudo(audit.EVENT_SUDO_REQUESTED, identity, session_id, action=action)
    return _state({"sudo-code": outstanding}, now)


def verify_code(identity: str, session_id: str, code: str) -> int:
    """Turn sudo mode on for this session. Returns when it ends (epoch seconds)."""
    db = _get_accounts_firestore_client()

    def decide(record):
        outstanding = _live(record).get("sudo-code")
        action = (outstanding or {}).get("action")
        now = int(time.time())
        if not outstanding or outstanding["expires-at"] <= now:
            return None, (None, "no_code", action, 0)
        if hmac.compare_digest(_hash(code, outstanding["salt"]), outstanding["hash"]):
            until = now + SUDO_SECONDS
            return {"sudo-until": until, "sudo-code": None}, (until, None, action, 0)
        left = outstanding["attempts-left"] - 1
        remaining = {**outstanding, "attempts-left": left} if left > 0 else None
        return {"sudo-code": remaining}, (None, "wrong_code", action, left)

    until, failure, action, left = _change(
        db, refresh_token_ref(db, identity, session_id), decide
    )
    if failure:
        audit.emit_sudo(
            audit.EVENT_SUDO_FAILED, identity, session_id, action=action, reason=failure
        )
        if failure == "no_code" or not left:
            raise SudoError(400, "no_code", "That code can no longer be used. Ask for a new one.")
        raise SudoError(400, "wrong_code", "That code is not right.", attempts_left=left)
    audit.emit_sudo(audit.EVENT_SUDO_GRANTED, identity, session_id, action=action)
    return until


def leave(identity: str, session_id: str) -> None:
    """Turn sudo mode off, and drop any code outstanding."""
    db = _get_accounts_firestore_client()

    def decide(record):
        was_on = _state(_live(record), time.time())["state"] == "on"
        return {"sudo-until": None, "sudo-code": None}, was_on

    if _change(db, refresh_token_ref(db, identity, session_id), decide):
        audit.emit_sudo(audit.EVENT_SUDO_EXITED, identity, session_id)
