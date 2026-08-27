"""Custom JWT strategies backed by RSA keys (minimal, no fastapi-users)."""

from __future__ import annotations

import datetime
import uuid
from typing import Optional

from jose import jwt
from opteryx_shared_services.logging import get_logger

from app.auth.models import User
from app.keys import ensure_key_for_date
from app.keys import get_private_pem_for_date
from app.keys import public_pem_for_date

logger = get_logger()


class RSAJWTStrategy:
    """Issue and validate JWTs signed with rotating RSA keys."""

    def __init__(self, audience: str, lifetime_seconds: int = 3600):
        self.audience = audience
        self.lifetime_seconds = lifetime_seconds

    async def read_token(self, token: str, user_manager) -> Optional[User]:
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            pub_pem = public_pem_for_date(kid)
            if not pub_pem:
                logger.warning(f"JWT validation failed: public key not found - kid={kid}")
                return None
            data = jwt.decode(token, pub_pem, algorithms=["RS256"], audience=self.audience)
            user_id = uuid.UUID(data.get("sub"))
            user = await user_manager.get(user_id)
            if user is None:
                logger.warning(f"JWT validation failed: user not found - user_id={user_id}")
                return None
            if not user.is_active or user.status != "active":
                logger.warning(
                    f"JWT validation failed: user not active - user_id={user_id}, is_active={user.is_active}, status={user.status}"
                )
                return None
            return user
        except jwt.ExpiredSignatureError:
            logger.warning("JWT validation failed: token expired")
            return None
        except jwt.JWTError as e:
            logger.warning(f"JWT validation failed: JWT error - error={str(e)}")
            return None
        except Exception as e:
            logger.warning(f"JWT validation failed: unexpected error - error={str(e)}")
            return None

    async def destroy_token(self, _token: str, _user: User) -> None:  # pragma: no cover - no-op
        return None

    async def write_token(self, user: User, policies: Optional[list[list[str]]] = None) -> str:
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
        # Add policies claim if provided
        if policies is not None:
            payload["policies"] = policies
        return jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
