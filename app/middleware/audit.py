import json
import time

from jose import JWTError
from jose import jwt as jose_jwt
from app.logging_utils import get_logger
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = get_logger()


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        try:
            response: Response = await call_next(request)
            status = response.status_code
        except Exception:
            status = 500
            raise
        finally:
            duration_ms = int((time.time() - start) * 1000)
            # Avoid logging sensitive headers
            xff = request.headers.get("x-forwarded-for", "-")
            # Minimal context for auditing; avoid logging secrets (authorization, cookies, etc.)
            payload = {
                "method": request.method,
                "path": request.url.path,
                "query": request.url.query,
                "status": status,
                "duration_ms": duration_ms,
                "from": xff,
                "client_ip": request.client.host if request.client else None,
                "user_agent": request.headers.get("user-agent", ""),
                "host": request.headers.get("host", ""),
                "timestamp": int(time.time()),
            }
            # Capture WWW-Authenticate header from the response (useful for 401 cases)
            try:
                payload["www_authenticate"] = response.headers.get(
                    "WWW-Authenticate"
                ) or response.headers.get("www-authenticate")
            except Exception:
                payload["www_authenticate"] = None

            # If this request resulted in a 401, try to extract the 'detail' from the response
            # body (many handlers raise HTTPException(detail=...)). Do this safely and
            # non-destructively so audit can't interfere with the response flow. Prefer an
            # explicit header 'X-Auth-Reason' when present — it's more specific than a generic
            # 'authentication failed' body detail.
            if status == 401:
                # Prefer explicit header first
                try:
                    xreason = response.headers.get("X-Auth-Reason") or response.headers.get(
                        "x-auth-reason"
                    )
                    if xreason:
                        payload["failure_reason"] = xreason
                    else:
                        # Fallback to response body 'detail' if header not set
                        body = getattr(response, "body", None)
                        if body:
                            try:
                                parsed = json.loads(body)
                                if isinstance(parsed, dict):
                                    detail = parsed.get("detail")
                                    if detail:
                                        payload["failure_reason"] = detail
                            except Exception:
                                # not JSON or unexpected shape — ignore
                                pass
                except Exception:
                    # ensure audit never fails the request
                    pass

            # If a bearer token is present, extract minimal claims via unverified claims
            # and include them in the audit payload. We do NOT attempt to verify the token
            # here (audit should not require key fetch) and we avoid logging token contents.
            auth = request.headers.get("authorization")
            if auth and auth.lower().startswith("bearer "):
                try:
                    token = auth.split(" ", 1)[1]
                    claims = jose_jwt.get_unverified_claims(token)
                    if isinstance(claims, dict):
                        sub = claims.get("sub")
                        aud = claims.get("aud")
                        policies = claims.get("policies")
                        if sub:
                            payload["jwt_sub"] = sub
                        if aud:
                            payload["jwt_aud"] = aud
                        if isinstance(policies, (list, tuple)):
                            payload["jwt_policies_len"] = len(policies)
                        payload["jwt_present"] = True
                    else:
                        payload["jwt_present"] = True
                except JWTError:
                    # best-effort: ignore any parsing errors
                    payload["jwt_present"] = True
                except Exception:
                    # Be conservative; don't let audit break the request
                    payload["jwt_present"] = True

            # Prefer a structured audit call; fall back to info if not available
            logger.audit(payload)
        return response
