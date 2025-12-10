"""User information endpoint."""

import os
from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from jose import jwt
from orso.logging import get_logger

from app.keys import public_jwk_for_date
from app.validation import validate_kid

logger = get_logger()
router = APIRouter()


@router.get("/me")
def get_current_user(authorization: Optional[str] = Header(None)):
    """Get current user information from access token.
    
    This endpoint expects a Bearer token in the Authorization header
    and returns the user's identity and scope information.
    """
    # Expect 'Bearer <token>' as Authorization header
    if not authorization or not authorization.lower().startswith("bearer "):
        logger.warning("Me endpoint failed: missing bearer token")
        raise HTTPException(status_code=401, detail="authentication required")
    
    token = authorization.split(" ", 1)[1]
    
    try:
        # Decode the JWT header to get the key ID
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        
        if not kid:
            logger.warning("Me endpoint failed: missing kid in token")
            raise HTTPException(status_code=401, detail="invalid token")
        
        # Validate KID format
        validate_kid(kid)
        
        # Get the public key for verification
        pub_pem = public_jwk_for_date(kid)
        if not pub_pem:
            logger.warning("Me endpoint failed: public key not found", extra={"kid": kid})
            raise HTTPException(status_code=401, detail="invalid token")
        
        # Verify and decode the token
        claims = jwt.decode(
            token,
            pub_pem,
            algorithms=["RS256"],
            audience=os.environ.get("DATA_AUDIENCE", "opteryx-api"),
        )
        
        # Return user information
        return {
            "sub": claims.get("sub"),
            "scope": claims.get("scope", ""),
            "aud": claims.get("aud"),
            "exp": claims.get("exp"),
            "iat": claims.get("iat"),
        }
        
    except HTTPException:
        raise
    except jwt.ExpiredSignatureError:
        logger.warning("Me endpoint failed: token expired")
        raise HTTPException(status_code=401, detail="token expired")
    except jwt.InvalidTokenError as e:
        logger.warning("Me endpoint failed: invalid token", extra={"error": str(e)})
        raise HTTPException(status_code=401, detail="invalid token")
    except Exception as e:
        logger.error("Me endpoint failed: unexpected error", extra={"error": str(e)})
        raise HTTPException(status_code=500, detail="internal server error")
