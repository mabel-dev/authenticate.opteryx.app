"""Auth audit events — the record of who signed in, and when.

WHY THIS EXISTS
---------------
Until now this service recorded authentication only as `last_authenticated_at`
on the client document: one field, OVERWRITTEN on every sign-in. That answers
"when did they last appear" and nothing else. "How many people signed in this
week", "is sign-in volume falling", "which provider do people actually use" had
no source at all, because every previous answer had already been overwritten by
the next one.

An event stream is the fix, and it costs one stdout line per sign-in. These
records ride the pipeline that already exists — Cloud Run stdout -> Cloud
Logging -> `opteryx.ops.stdout_log` -> `opteryx.ops.audit_log` (xb500.opteryx's
`ops.audit_log_ingest` task, which selects `jsonPayload.severity == "AUDIT"`).
Nothing new has to be deployed to carry them, and `opteryx.ops.auth_events` is
a typed projection of the subset where `event` starts `auth.`.

THE WIRE FORMAT IS A CONTRACT, NOT A PREFERENCE
-----------------------------------------------
`severity` must be the literal string "AUDIT", inside the payload. It is not one
of Cloud Logging's recognised severities, which is exactly why it survives in
`jsonPayload` instead of being lifted onto the LogEntry and deleted — and that
survival is the whole selector. See opteryx_shared_services.logging, which owns
the handler that emits these unformatted, and opteryx_catalog.audit, whose
records share this table.

`logger.audit(dict)` stamps the severity for us, so nothing here sets it.

WHAT IS NOT LOGGED, DELIBERATELY
--------------------------------
No email address, and no token, secret or code — not even a truncated one. The
subject is the `client_id`, which is the principal every other audit record in
this fleet is keyed on (`author` in catalog mutations, `actor` in billing
events), so auth activity joins to the rest without carrying a second identifier
for the same person. An email is PII this table has no use for: every question
the dashboard asks is a count or a rate, and a count does not need to name
anyone.

A FAILED sign-in is recorded WITHOUT a subject where one could not be
established. `emit_sign_in_failure` takes the client_id only when the caller was
identified and then rejected (a bad secret for a real client); when the lookup
itself failed there is no principal, and inventing one from the submitted string
would let an attacker write arbitrary values into the audit table.

FAILURE IS SILENT, ON PURPOSE
-----------------------------
Emission is wrapped so that no audit fault can fail an authentication. Losing a
row from a usage chart is not a reason to refuse someone a token. The `except`
is broad for the same reason — a serialisation error on an unexpected value
type must not surface as a 500 on the sign-in path.
"""

from __future__ import annotations

from datetime import datetime
from datetime import timezone
from typing import Any
from typing import Optional

from opteryx_shared_services.logging import get_logger

logger = get_logger()

# How the caller proved who they were. A closed vocabulary: the dashboard groups
# on it, and a free-text value would silently become its own slice.
METHOD_GOOGLE = "oauth_google"
METHOD_GITHUB = "oauth_github"
METHOD_MICROSOFT = "oauth_microsoft"
# An OAuth client exchanging an authorization code. A NEW session for that
# client, distinct from the IdP callback that established the subject earlier:
# the person may have signed in to Opteryx hours ago and only now authorised
# this application.
METHOD_AUTHORIZATION_CODE = "authorization_code"
METHOD_CLIENT_CREDENTIALS = "client_credentials"
METHOD_TOKEN_EXCHANGE = "token_exchange"
METHOD_REFRESH = "refresh_token"

# `event` values. Prefixed `auth.` so the derived table can select the auth
# subset of `ops.audit_log` with a prefix match rather than an enumeration that
# would silently drop an event added later.
EVENT_SIGN_IN = "auth.sign_in"
EVENT_TOKEN_REFRESHED = "auth.token_refreshed"
EVENT_SIGN_IN_FAILED = "auth.sign_in_failed"
EVENT_SIGN_OUT = "auth.sign_out"
EVENT_ACCOUNT_CREATED = "auth.account_created"

# Sudo mode (app/sudo.py). Not `auth.`: nobody signs in, so they do not belong in
# the derived sign-in table.
EVENT_SUDO_REQUESTED = "sudo.requested"
EVENT_SUDO_SEND_FAILED = "sudo.send_failed"
EVENT_SUDO_FAILED = "sudo.failed"
EVENT_SUDO_GRANTED = "sudo.granted"
EVENT_SUDO_EXITED = "sudo.exited"

# Cloud Logging lifts these off the payload and deletes them, so our own
# emission time cannot be called `timestamp` or `time`. Same key opteryx_catalog
# uses, so both kinds of audit record in the shared table carry it under one
# name.
EVENT_TIME_KEY = "event_time"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _emit(event: str, **fields: Any) -> None:
    """Write one audit line, never raising.

    `None` fields are kept rather than dropped: the derived table has a fixed
    column list, and a key that comes and goes makes `json_payload->>'x'` return
    NULL for two different reasons — not set, and not applicable — which are not
    the same answer.

    Every field here is a string, a number or None. No booleans: the derived
    table extracts with `->>`, which yields text, and the cast back is the kind
    of detail that is wrong in one place and silently produces NULL. A
    distinction worth having is worth its own `event` value.
    """
    try:
        logger.audit({"event": event, EVENT_TIME_KEY: _now_iso(), **fields})
    except Exception:  # pragma: no cover - auditing must never break auth
        logger.warning(f"failed to emit audit event {event}", exc_info=True)


def emit_sign_in(
    client_id: str,
    method: str,
    *,
    new_session: bool = True,
    detail: Optional[dict] = None,
) -> None:
    """Record a successful authentication.

    `new_session` chooses the EVENT, and is not itself a field. A refresh is an
    authentication — it mints a token and it proves possession of a credential —
    but counting it as a sign-in would make an idle browser tab look like a
    returning user, and the busiest "user" on any chart would be whichever
    client refreshes most often. So a refresh is `auth.token_refreshed` and an
    arrival is `auth.sign_in`, and "sign-ins today" is a count of one event
    rather than a count of rows that also has to remember a predicate.
    """
    _emit(
        EVENT_SIGN_IN if new_session else EVENT_TOKEN_REFRESHED,
        subject=client_id,
        method=method,
        detail=detail,
    )


def emit_sign_in_failure(
    method: str,
    *,
    reason: str,
    client_id: Optional[str] = None,
) -> None:
    """Record a rejected authentication.

    `client_id` is set ONLY where the principal was established and then
    refused; `None` where the lookup itself failed. See the module docstring —
    the submitted string is attacker-controlled and is not a principal.

    `reason` is one of this module's own short codes, not the caller-facing
    error text: the HTTP responses are deliberately vague about which half of a
    credential was wrong, and the audit table should not be the place that
    distinction leaks back out in a form something could enumerate.
    """
    _emit(
        EVENT_SIGN_IN_FAILED,
        subject=client_id,
        method=method,
        reason=reason,
    )


def emit_sign_out(client_id: Optional[str], *, sessions_revoked: int = 0) -> None:
    """Record a sign-out, with how many refresh sessions it ended."""
    _emit(
        EVENT_SIGN_OUT,
        subject=client_id,
        method=None,
        sessions_revoked=sessions_revoked,
    )


def emit_sudo(
    event: str,
    client_id: str,
    session_id: str,
    *,
    action: Optional[str] = None,
    reason: Optional[str] = None,
) -> None:
    """Record a step in entering or leaving sudo mode. Never the code.

    `action` is the super action that prompted it, as the browser reported it.
    `reason` is a short code for a failure.
    """
    _emit(event, subject=client_id, session=session_id, action=action, reason=reason)
