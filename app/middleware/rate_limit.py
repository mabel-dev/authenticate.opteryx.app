"""Rate limiting middleware for authentication endpoints.

Implements token bucket algorithm with in-memory storage.
For production, consider using Redis for distributed rate limiting.
"""

import time
from collections import defaultdict
from typing import Dict
from typing import Tuple

from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from orso.logging import get_logger
from starlette.middleware.base import BaseHTTPMiddleware

logger = get_logger()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Rate limiting middleware using token bucket algorithm.

    Default limits:
    - /token endpoint: 10 requests per minute per IP
    - /oauth/token endpoint: 10 requests per minute per IP
    - /v1/admin/* endpoints: 30 requests per minute per IP
    - Other endpoints: 100 requests per minute per IP
    """

    def __init__(self, app):
        super().__init__(app)
        # Structure: {(ip, endpoint_pattern): (tokens, last_refill_time)}
        self._buckets: Dict[Tuple[str, str], Tuple[float, float]] = defaultdict(
            lambda: (0.0, time.time())
        )
        # Cleanup counter to prevent memory leak
        self._request_count = 0
        self._cleanup_threshold = 1000

    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP, respecting X-Forwarded-For header."""
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Take the first IP in the chain (original client)
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def _get_rate_limit_config(self, path: str) -> Tuple[int, int]:
        """Return (max_requests, time_window_seconds) for the given path.

        Returns:
            Tuple of (max_requests, time_window_seconds)
        """
        # Token endpoint - strict limit
        if path == "/token" or path == "/oauth/token":
            return (10, 60)  # 10 requests per minute

        # Admin endpoints - moderate limit
        if path.startswith("/v1/admin/"):
            return (30, 60)  # 30 requests per minute

        # JWKS endpoint - higher limit (frequently accessed by clients)
        if path == "/jwks":
            return (100, 60)  # 100 requests per minute

        # Default for other endpoints
        return (100, 60)  # 100 requests per minute

    def _cleanup_old_buckets(self):
        """Periodically cleanup old bucket entries to prevent memory leak."""
        if self._request_count % self._cleanup_threshold != 0:
            return

        now = time.time()
        # Remove buckets not accessed in the last 5 minutes
        stale_threshold = 300
        stale_keys = [
            key
            for key, (_, last_time) in self._buckets.items()
            if now - last_time > stale_threshold
        ]
        for key in stale_keys:
            del self._buckets[key]

        if stale_keys:
            logger.debug(f"Cleaned up {len(stale_keys)} stale rate limit buckets")

    def _check_rate_limit(self, ip: str, path: str) -> bool:
        """Check if request should be allowed based on rate limit.

        Returns:
            True if request should be allowed, False if rate limited
        """
        max_requests, window = self._get_rate_limit_config(path)
        bucket_key = (ip, path)

        now = time.time()
        tokens, last_refill = self._buckets.get(bucket_key, (max_requests, now))

        # Calculate token refill based on time elapsed
        elapsed = now - last_refill
        refill_rate = max_requests / window  # tokens per second
        tokens = min(max_requests, tokens + elapsed * refill_rate)

        # Try to consume one token
        if tokens >= 1.0:
            self._buckets[bucket_key] = (tokens - 1.0, now)
            return True
        else:
            # Rate limited - update last_refill to prevent drift
            self._buckets[bucket_key] = (tokens, now)
            return False

    async def dispatch(self, request: Request, call_next):
        """Process request with rate limiting."""
        # Skip rate limiting for health check
        if request.url.path == "/health":
            return await call_next(request)

        # Increment request counter and cleanup if needed
        self._request_count += 1
        self._cleanup_old_buckets()

        # Check rate limit
        client_ip = self._get_client_ip(request)
        path = request.url.path

        if not self._check_rate_limit(client_ip, path):
            logger.warning(
                f"Rate limit exceeded for IP {client_ip} on path {path} ({request.method})",
            )
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again later.",
                headers={"Retry-After": "60"},
            )

        response: Response = await call_next(request)
        return response
