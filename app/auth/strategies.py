"""Custom JWT strategies backed by RSA keys."""

from __future__ import annotations

import datetime
import uuid
from typing import Optional

from fastapi_users.authentication.strategy import Strategy
from jose import jwt

from app.auth.models import User
from app.keys import ensure_key_for_date
from app.keys import get_private_pem_for_date
from app.keys import public_pem_for_date


class RSAJWTStrategy(Strategy):
    """Issue and validate JWTs signed with rotating RSA keys."""

    def __init__(self, audience: str, lifetime_seconds: int = 3600):
        self.audience = audience
        self.lifetime_seconds = lifetime_seconds

    async def read_token(self, token: str, user_manager) -> Optional[User]:  # type: ignore[override]
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            pub_pem = public_pem_for_date(kid)
            if not pub_pem:
                return None
            data = jwt.decode(token, pub_pem, algorithms=["RS256"], audience=self.audience)
            user_id = uuid.UUID(data.get("sub"))
            user = await user_manager.get(user_id)
            if user is None:
                return None
            if not user.is_active or user.status != "active":
                return None
            return user
        except Exception:
            return None

    async def destroy_token(self, _token: str, _user: User) -> None:  # pragma: no cover - no-op
        # We don't persist access tokens for revocation in this strategy; refresh tokens are managed separately
        return None

    async def write_token(self, user: User) -> str:  # type: ignore[override]
        now = datetime.datetime.now(datetime.timezone.utc)
        exp = now + datetime.timedelta(seconds=self.lifetime_seconds)
        kid = ensure_key_for_date(now.date())
        private_pem = get_private_pem_for_date(kid)
        if not private_pem:
            raise RuntimeError("signing key not available")
        payload = {
            "sub": str(user.id),
            "aud": self.audience,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
            "email": user.email,
            "memberships": user.memberships,
            "entitlements": user.entitlements,
            "status": user.status,
        }
        return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
