"""Carrying an OAuth authorize request across sign-in.

`/oauth/authorize` only issues a code to a signed-in user. A browser that
arrives without a session used to get a bare 401, which made the PKCE flow
unusable for a web client: there was no way to sign in and come back.

Now the (already validated) authorize request is parked in a short-lived
cookie, the user is shown the sign-in choices, and the provider callback that
completes the sign-in resumes the request:

    /oauth/authorize            no session -> park request, show sign-in page
    /auth/<provider>/authorize  unchanged
    /auth/<provider>/callback   parked request? -> set session, redirect back
    /oauth/authorize            session present -> issue the code

The parked value is never trusted: it is reduced to the known authorize
parameters and sent back through `/oauth/authorize`, which validates the
client, redirect URI and PKCE challenge again exactly as it does for a
first-hand request. The resume redirect only ever targets this service's own
`/oauth/authorize`.
"""

from __future__ import annotations

import base64
from typing import Optional
from urllib.parse import parse_qsl
from urllib.parse import urlencode

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.responses import RedirectResponse

from app.core import ACCESS_TOKEN_EXPIRATION_SECONDS

PENDING_COOKIE = "opteryx_oauth_pending"
SESSION_COOKIE = "opteryx_token"
PENDING_MAX_AGE_SECONDS = 600
# The only parameters an authorize request may carry across sign-in.
AUTHORIZE_PARAMS = (
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
)
_MAX_PENDING_BYTES = 2048


def _encode(params: dict[str, str]) -> Optional[str]:
    query = urlencode([(k, params[k]) for k in AUTHORIZE_PARAMS if params.get(k)])
    if len(query) > _MAX_PENDING_BYTES:
        return None
    return base64.urlsafe_b64encode(query.encode()).decode("ascii")


def _decode(value: str) -> Optional[str]:
    """The parked request as a query string of known parameters, or None."""
    try:
        if len(value) > _MAX_PENDING_BYTES * 2:
            return None
        raw = base64.urlsafe_b64decode(value.encode("ascii")).decode()
        pairs = dict(parse_qsl(raw, strict_parsing=True))
    except Exception:
        return None
    kept = [(k, pairs[k]) for k in AUTHORIZE_PARAMS if pairs.get(k)]
    if not kept:
        return None
    return urlencode(kept)


_SIGN_IN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex">
  <title>Sign in to Opteryx</title>
  <style>
    body{font-family:Inter,system-ui,Arial,sans-serif;margin:0;padding:20px;box-sizing:border-box;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#f7fafc;color:#1f2e61}
    .card{background:#fff;padding:28px;border-radius:12px;box-shadow:0 8px 24px rgba(20,20,30,0.07);max-width:420px;width:100%;text-align:center}
    h1{margin:0 0 6px;font-size:1.25rem}
    p{margin:0 0 18px;color:#3d4a4e}
    a.btn{display:block;margin:10px 0;padding:11px 14px;border:1px solid #d9e2e8;border-radius:8px;color:#1f2e61;text-decoration:none;font-weight:600}
    a.btn:hover{border-color:#07797c}
    small{display:block;margin-top:16px;color:#5f6b78}
    small a{color:#07797c}
  </style>
</head>
<body>
  <main class="card">
    <h1>Sign in to Opteryx</h1>
    <p>Sign in to continue. You'll be taken back when you're done.</p>
    <a class="btn" href="/auth/google/authorize">Continue with Google</a>
    <a class="btn" href="/auth/github/authorize">Continue with GitHub</a>
    <a class="btn" href="/auth/microsoft/authorize">Continue with Microsoft</a>
    <small>No account yet? <a href="https://opteryx.app/login.html">Start free at opteryx.app</a>.</small>
  </main>
</body>
</html>
"""


def sign_in_page(params: dict[str, str]) -> HTMLResponse:
    """Park a validated authorize request and show the sign-in choices."""
    response = HTMLResponse(content=_SIGN_IN_PAGE, headers={"Cache-Control": "no-store"})
    encoded = _encode(params)
    if encoded:
        response.set_cookie(
            key=PENDING_COOKIE,
            value=encoded,
            httponly=True,
            secure=True,
            samesite="lax",
            max_age=PENDING_MAX_AGE_SECONDS,
            path="/",
        )
    return response


def resume_pending_authorize(request: Request, access_token: str) -> Optional[RedirectResponse]:
    """After a sign-in: if an authorize request is parked, go and finish it.

    Sets the session cookie `/oauth/authorize` checks (host-only, HttpOnly, and
    as short-lived as the access token it holds) and redirects there with the
    parked parameters. Returns None when nothing is parked, so the caller
    carries on with its normal response.
    """
    parked = request.cookies.get(PENDING_COOKIE)
    if not parked:
        return None
    query = _decode(parked)
    if not query:
        return None
    response = RedirectResponse(f"/oauth/authorize?{query}", status_code=303)
    response.delete_cookie(PENDING_COOKIE, path="/")
    response.set_cookie(
        key=SESSION_COOKIE,
        value=access_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=ACCESS_TOKEN_EXPIRATION_SECONDS,
        path="/",
    )
    return response
