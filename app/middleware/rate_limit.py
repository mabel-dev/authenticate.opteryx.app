"""Rate limiting middleware powered by Valkey Redis counters."""

import os
from typing import Optional
from typing import Tuple

import redis.asyncio as aioredis  # type: ignore[import]
from app import secret_store
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from orso.logging import get_logger
from starlette.middleware.base import BaseHTTPMiddleware

logger = get_logger()

RATE_LIMIT_REDIS_URL_SECRET_NAME = "connection-throttling-valkey"


def _init_rate_limit_redis_client() -> Optional[aioredis.Redis]:
    url = secret_store.get_secret_value(RATE_LIMIT_REDIS_URL_SECRET_NAME)
    if not url:
        logger.warning("Valkey connection string missing; rate limiting disabled")
        return None
    try:
        return aioredis.from_url(url, encoding="utf-8", decode_responses=True)
    except (aioredis.RedisError, ValueError) as exc:
        logger.warning(
            "Unable to connect to Valkey; rate limiting disabled", extra={"error": str(exc)}
        )
        return None


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Track requests through Valkey Redis counters."""

    def __init__(self, app):
        super().__init__(app)
        self._redis_client = None
        self._redis_init_attempted = False

    @staticmethod
    def _get_limit(path: str) -> Tuple[int, int]:
        if path == "/token" or path == "/oauth/token":
            return 10, 60
        if path.startswith("/v1/admin/"):
            return 30, 60
        if path == "/jwks":
            return 100, 60
        return 100, 60

    @staticmethod
    def _rate_limit_key(ip: str, path: str) -> str:
        sanitized = path if path.startswith("/") else f"/{path}"
        return f"rate_limit:{ip}:{sanitized}"

    async def _check_rate_limit(self, ip: str, path: str) -> bool:
        if not self._redis_init_attempted:
            self._redis_client = _init_rate_limit_redis_client()
            self._redis_init_attempted = True

        max_requests, window = self._get_limit(path)
        if not self._redis_client:
            return True
        key = self._rate_limit_key(ip, path)
        try:
            count = await self._redis_client.incr(key)
            if count == 1:
                await self._redis_client.expire(key, window)
            return count <= max_requests
        except aioredis.RedisError as exc:  # pragma: no cover - fallback path
            logger.warning(
                "Valkey unavailable during request; failing open",
                extra={"error": str(exc)},
            )
            return True

    async def dispatch(self, request: Request, call_next):
        if request.url.path == "/health":
            return await call_next(request)

        client_ip = request.headers.get("x-forwarded-for")
        if client_ip:
            client_ip = client_ip.split(",")[0].strip()
        else:
            client_ip = request.client.host if request.client else "unknown"

        allowed = await self._check_rate_limit(client_ip, request.url.path)
        if not allowed:
            logger.warning(
                "Rate limit exceeded for IP %s on path %s (%s)",
                client_ip,
                request.url.path,
                request.method,
            )
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again later.",
                headers={"Retry-After": "60"},
            )

        response: Response = await call_next(request)
        return response
