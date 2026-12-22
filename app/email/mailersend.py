"""MailerSend helper.

Uses the MailerSend HTTP API. Two ways to send: `send_verification_email` is
best-effort, and a no-op without an API key; `send_sudo_code` raises
`EmailNotSent`, because somebody is waiting for that one.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional

import requests

from app import secret_store
from opteryx_shared_services.config import get_config

logger = logging.getLogger(__name__)


# Resolved per send, not at import. A module-level constant is evaluated
# once at startup and then frozen for the life of the process, so config
# changes would never reach it without a redeploy.
def _secret_name() -> str:
    return get_config("MAILERSEND_SECRET_NAME", "mailersend-api-key")


def _from_address() -> str:
    return get_config("MAILERSEND_FROM", "no-reply@opteryx.app")


def _send_email_sync(to_email: str, subject: str, text: str) -> None:
    api_key = secret_store.get_secret_value(_secret_name())
    if not api_key:
        logger.info("MailerSend API key not configured; skipping email send")
        return
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "from": {"email": _from_address(), "name": "Opteryx Auth"},
        "to": [{"email": to_email}],
        "subject": subject,
        "text": text,
    }
    try:
        resp = requests.post(
            "https://api.mailersend.com/v1/email", headers=headers, json=payload, timeout=5
        )
        if resp.status_code >= 300:
            logger.warning(f"MailerSend responded with {resp.status_code}: {resp.text}")
    except Exception:
        logger.exception("MailerSend request failed")


class EmailNotSent(Exception):
    """The provider did not accept the message."""


def send_sudo_code(to_email: str, code: str, minutes: int) -> None:
    """Email a sudo mode code, or raise `EmailNotSent`.

    Accepted by the provider is as much as this can know; it is not delivery.
    Nothing here logs the message or the provider's reply, either of which can
    hold the code.
    """
    api_key = secret_store.get_secret_value(_secret_name())
    if not api_key:
        raise EmailNotSent("no API key configured")
    try:
        resp = requests.post(
            "https://api.mailersend.com/v1/email",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "from": {"email": _from_address(), "name": "Opteryx"},
                "to": [{"email": to_email}],
                "subject": "Your Opteryx verification code",
                "text": (
                    f"Your verification code is {code}\n\n"
                    f"Enter it in Opteryx to turn on sudo mode. It works once and "
                    f"expires in {minutes} minutes.\n\n"
                    "If you did not ask for this, somebody else is using your signed-in "
                    "session. Do not share the code, and sign out of Opteryx."
                ),
            },
            timeout=5,
        )
    except requests.RequestException as exc:
        raise EmailNotSent(type(exc).__name__) from None
    if resp.status_code >= 300:
        raise EmailNotSent(f"provider answered {resp.status_code}")


async def send_verification_email(email: str, reset_token: Optional[str] = None) -> None:
    """Send a verification or reset email; non-blocking and best-effort."""
    if reset_token:
        subject = "Reset your Opteryx password"
        text = f"Use this token to reset your password: {reset_token}"
    else:
        subject = "Verify your Opteryx email"
        text = "Thanks for verifying your email. You can continue using Opteryx."
    await asyncio.to_thread(_send_email_sync, email, subject, text)
