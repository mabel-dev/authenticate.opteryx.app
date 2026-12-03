"""User information endpoint."""

from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
import jwt
from opteryx_shared_services.logging import get_logger

from app.docs import docs_metadata
from app.keys import public_jwk_for_date
from app.keys import verification_key
from app.validation import validate_kid

logger = get_logger()
router = APIRouter(tags=["User"])


@router.get(
    "/me",
    **docs_metadata(
        summary="Get current user",
        description="Validates the bearer token and returns the caller identity, billing account and token scope details.",
    ),
)
def get_current_user(authorization: Optional[str] = Header(None)):
    """Get current user information from access token.

    This endpoint expects a Bearer token in the Authorization header
    and returns the user's identity and scope information.
    """
    # Expect 'Bearer <token>' as Authorization header
    if not authorization or not authorization.lower().startswith("bearer "):
        logger.warning("Me endpoint failed: missing bearer token")
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_token"',
                "X-Auth-Reason": "missing_bearer_token",
            },
        )

    token = authorization.split(" ", 1)[1]

    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")

        # Validate KID format
        validate_kid(kid)

        pub_pem = verification_key(public_jwk_for_date(kid))
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience="opteryx",
        )

        # Return full claim details (get_authenticated_subject only returns `sub`)
        return {
            "sub": claims.get("sub"),
            "scope": claims.get("scope", ""),
            # Who the caller's usage is billed to. Consumers must read this and NOT
            # `scope`: `scope` is an OAuth permission list, and reading it as the
            # billing account showed every self-service user as billed to "opteryx".
            # Absent on tokens minted before the claim existed, hence the `sub`
            # fallback — an account-less caller bills to themselves.
            "billing_account": claims.get("billing_account") or claims.get("sub"),
            # Age-gate threshold (epoch ms) from the same billing_accounts membership
            # row `billing_account` is sourced from - see core.py's
            # `_lookup_billing_membership`. `None` on tokens minted before this claim
            # existed, or when there's no active membership (free-plan default).
            "billing_eligible_at": claims.get("billing_eligible_at"),
            # Caller's role on that account ("billing_admin" | "member"), from the
            # same membership row. `None` on tokens minted before this claim existed
            # and whenever there's no active membership - note this does NOT get the
            # `sub` fallback `billing_account` has above, so a self-billed caller
            # reads as account-less here rather than as an admin of themselves.
            # Advisory only: for hiding UI a caller can't use, not for authorization -
            # billing.opteryx re-reads the member doc to enforce.
            "billing_role": claims.get("billing_role"),
            "entitlement": claims.get("entitlement", ""),
            # `[-2:]` not a straight pass-through: policies are minted as
            # [role, pattern] now, but tokens minted before that carry a leading
            # Firestore doc id. Both shapes reduce to the trailing pair.
            "policies": [policy[-2:] for policy in claims.get("policies", [])],
            "aud": claims.get("aud"),
            "exp": claims.get("exp"),
            "iat": claims.get("iat"),
        }
    except HTTPException:
        raise
    except Exception as e:
        error_msg = str(e).lower()
        logger.warning(f"Me endpoint failed: token validation error - {str(e)}")

        # Distinguish expired tokens for client-side refresh logic
        if "expired" in error_msg:
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token", error_description="The access token expired"',
                    "X-Auth-Reason": "token_expired",
                },
            )
        else:
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token"',
                    "X-Auth-Reason": "invalid_token",
                },
            )
