"""Input validation utilities for auth service.

Provides regex-based validation for client_id and KID.
"""

import re
from typing import Optional

from fastapi import HTTPException
from opteryx_shared_services.logging import get_logger
from opteryx_shared_services.usernames import MAX_LENGTH
from opteryx_shared_services.usernames import MIN_LENGTH
from opteryx_shared_services.usernames import PRINCIPAL_PATTERN

logger = get_logger()

# The shape of a client_id this service will try to authenticate: a leading
# letter, then letters/digits/underscores/hyphens, 4-64 characters. Deliberately
# wider than the rule for CREATING a name (opteryx_shared_services.usernames,
# which forbids hyphens): accounts made under the older rule must still sign in.
CLIENT_ID_PATTERN = PRINCIPAL_PATTERN

# KID: exactly 8 digits (YYYYMMDD format)
KID_PATTERN = re.compile(r"^\d{8}$")


def validate_client_id(client_id: str) -> None:
    """Validate client_id format.

    Args:
        client_id: Client identifier to validate

    Raises:
        HTTPException: 401 if validation fails (logs actual reason)
    """
    if not client_id or len(client_id) < MIN_LENGTH or len(client_id) > MAX_LENGTH:
        logger.warning(
            f"Client ID validation failed: invalid length - {len(client_id) if client_id else 0}"
        )
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_request", error_description="Malformed client_id"'
            },
        )

    if not CLIENT_ID_PATTERN.match(client_id):
        logger.warning(f"Client ID validation failed: invalid format - {client_id}")
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_request", error_description="Malformed client_id"'
            },
        )


def validate_kid(kid: Optional[str]) -> None:
    """Validate KID format (must be exactly 8 digits).

    Args:
        kid: Key ID to validate

    Raises:
        HTTPException: 401 if validation fails (logs actual reason)
    """
    if not kid:
        logger.warning("KID validation failed: missing KID")
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    if not KID_PATTERN.match(kid):
        logger.warning(f"KID validation failed: invalid format (expected 8 digits) - {kid}")
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
