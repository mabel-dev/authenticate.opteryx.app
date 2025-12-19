"""MailerSend helper (best-effort, non-blocking).

Uses the MailerSend HTTP API. If the API key is absent, the call is a no-op.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Optional

import requests

from app import secret_store

logger = logging.getLogger(__name__)
MAILERSEND_SECRET_NAME = os.environ.get("MAILERSEND_SECRET_NAME", "mailersend-api-key")
MAILERSEND_FROM = os.environ.get("MAILERSEND_FROM", "no-reply@opteryx.app")


def _send_email_sync(to_email: str, subject: str, text: str) -> None:
    api_key = secret_store.get_secret_value(MAILERSEND_SECRET_NAME)
    if not api_key:
        logger.info("MailerSend API key not configured; skipping email send")
        return
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "from": {"email": MAILERSEND_FROM, "name": "Opteryx Auth"},
        "to": [{"email": to_email}],
        "subject": subject,
        "text": text,
    }
    try:
        resp = requests.post(
            "https://api.mailersend.com/v1/email", headers=headers, json=payload, timeout=5
        )
        if resp.status_code >= 300:
            logger.warning("MailerSend responded with %s: %s", resp.status_code, resp.text)
    except Exception:
        logger.exception("MailerSend request failed")


async def send_verification_email(email: str, reset_token: Optional[str] = None) -> None:
    """Send a verification or reset email; non-blocking and best-effort."""
    if reset_token:
        subject = "Reset your Opteryx password"
        text = f"Use this token to reset your password: {reset_token}"
    else:
        subject = "Verify your Opteryx email"
        text = "Thanks for registering. You can continue logging in even before verifying."
    await asyncio.to_thread(_send_email_sync, email, subject, text)
