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
  <title>Sign in — Opteryx</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;600&family=Space+Grotesk:wght@700&display=swap">
  <style>
    /* Matches opteryx.app/login.html so the sign-in a connected app sends people
       to looks like the one on the main site. */
    :root{
      --opteryx-teal:#07797c;--bg:#fff;--panel:#f6f8fb;--text:#3d4a4e;--text-deep:#1f2e61;--muted:#5f6b78;
      --font-display:"Space Grotesk",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
      --font-body:"IBM Plex Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
    }
    *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
    body{background:var(--panel);min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:var(--font-body);color:var(--text)}
    main{width:min(calc(100vw - 2rem),500px)}
    .login-card{background:var(--bg);border-radius:16px;box-shadow:0 10px 30px rgba(15,23,42,0.08);padding:2rem;width:100%}
    .login-header{text-align:center;margin-bottom:1.35rem}
    .login-logo{display:inline-block;margin-bottom:1rem;line-height:0}
    .login-logo svg{display:block;width:40px;height:40px}
    .login-header h1{font-family:var(--font-display);font-size:1.4rem;font-weight:700;color:var(--text-deep)}
    .login-header p{margin-top:0.5rem;font-size:0.9rem;color:var(--muted)}
    .provider-list{display:flex;flex-direction:column;align-items:center;margin-bottom:1.1rem}
    .provider-btn{display:flex;align-items:center;justify-content:center;gap:0.85rem;width:min(100%,352px);height:40px;margin:8px 0;padding:0 12px;background:#fff;border:1px solid #c7d5e6;border-radius:12px;color:#243754;font-family:var(--font-body);font-size:1rem;font-weight:600;line-height:1;text-decoration:none;transition:background-color .15s,border-color .15s,box-shadow .15s}
    .provider-btn:hover{background:#f8fbff;border-color:#b8cbe3}
    .provider-btn:focus-visible{outline:none;border-color:#9db8da;box-shadow:0 0 0 3px rgba(61,95,148,0.16)}
    .provider-btn svg{width:20px;height:20px;flex-shrink:0}
    .login-terms{font-size:0.8rem;color:var(--muted);text-align:center;margin-bottom:0.6rem}
    .login-terms a{color:var(--opteryx-teal)}
    @media (max-width:700px){.login-card{padding:1.75rem}}
  </style>
</head>
<body>
  <main>
    <div class="login-card">
      <div class="login-header">
        <div class="login-logo">
          <svg viewBox="300 310 1420 1420" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Opteryx">
            <rect fill="#07797C" x="300" y="310" width="1420" height="1420" rx="165" ry="165"/>
            <g fill="#FFFFFF">
              <polygon points="718.6,837.06 651.19,666.76 392.74,628.06 555.18,887.01 555.56,887.61 776.33,1077.22 759.67,900.82"/>
              <path d="M1403.02,1110.35l-359.82-96.07l194.34-111.64l276.03-220.13l0.54-0.43l77.43-112.13l-500.94,91.17l-1.67,0.31L891.97,900.04l25.22-196.91l-21.44-90.03l-128.98,83.28l-36.69,100.49l81.83-24.91L778.25,917l-0.17,0.74L795.03,1097L987,1208.71l-10.81-53.46l90.16,127.83l-4.67,106.63c-19.2,0.56-34.64,16.35-34.64,35.68v4.66h29.31l0,0.01h43.78l57.89-234.19l256.95-17.4l1.31-0.09l190.99-135.08L1403.02,1110.35z"/>
              <path d="M899.89,1191.19l34.94,89.51l-59.53,108.99h-7.97c-19.68,0-35.7,16.01-35.7,35.7v4.66h65.6l105.18-152.6l-9.51-46.37L899.89,1191.19z"/>
            </g>
          </svg>
        </div>
        <h1>Sign in to Opteryx</h1>
        <p>You'll be taken back to the app that sent you here.</p>
      </div>
      <div class="provider-list">
        <a href="/auth/github/authorize" class="provider-btn" role="button">
          <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path fill="currentColor" d="M12 2a10 10 0 0 0-3.16 19.49c.5.09.68-.22.68-.48v-1.7c-2.78.6-3.37-1.34-3.37-1.34-.45-1.14-1.1-1.45-1.1-1.45-.9-.62.07-.6.07-.6 1 .07 1.53 1.03 1.53 1.03.9 1.53 2.36 1.09 2.94.83.09-.65.35-1.09.64-1.34-2.22-.25-4.56-1.11-4.56-4.95 0-1.09.39-1.98 1.03-2.68-.1-.25-.45-1.27.1-2.65 0 0 .84-.27 2.75 1.02a9.55 9.55 0 0 1 5 0c1.91-1.29 2.75-1.02 2.75-1.02.55 1.38.2 2.4.1 2.65.64.7 1.03 1.59 1.03 2.68 0 3.85-2.34 4.7-4.57 4.95.36.31.68.92.68 1.86v2.76c0 .26.18.57.68.48A10 10 0 0 0 12 2z"/></svg>
          <span>Continue with GitHub</span>
        </a>
        <a href="/auth/google/authorize" class="provider-btn" role="button">
          <svg viewBox="-3 0 262 262" xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMidYMid" aria-hidden="true"><path d="M255.878 133.451c0-10.734-.871-18.567-2.756-26.69H130.55v48.448h71.947c-1.45 12.04-9.283 30.172-26.69 42.356l-.244 1.622 38.755 30.023 2.685.268c24.659-22.774 38.875-56.282 38.875-96.027" fill="#4285F4"/><path d="M130.55 261.1c35.248 0 64.839-11.605 86.453-31.622l-41.196-31.913c-11.024 7.688-25.82 13.055-45.257 13.055-34.523 0-63.824-22.773-74.269-54.25l-1.531.13-40.298 31.187-.527 1.465C35.393 231.798 79.49 261.1 130.55 261.1" fill="#34A853"/><path d="M56.281 156.37c-2.756-8.123-4.351-16.827-4.351-25.82 0-8.994 1.595-17.697 4.206-25.82l-.073-1.73L15.26 71.312l-1.335.635C5.077 89.644 0 109.517 0 130.55s5.077 40.905 13.925 58.602l42.356-32.782" fill="#FBBC05"/><path d="M130.55 50.479c24.514 0 41.05 10.589 50.479 19.438l36.844-35.974C195.245 12.91 165.798 0 130.55 0 79.49 0 35.393 29.301 13.925 71.947l42.211 32.783c10.59-31.477 39.891-54.251 74.414-54.251" fill="#EB4335"/></svg>
          <span>Continue with Google</span>
        </a>
      </div>
      <p class="login-terms">By continuing you agree to the <a href="https://opteryx.app/terms.html">Terms</a> and <a href="https://opteryx.app/privacy.html">Privacy Policy</a>.</p>
      <p class="login-terms">No account yet? <a href="https://opteryx.app/login.html">Start free at opteryx.app</a>.</p>
    </div>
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
