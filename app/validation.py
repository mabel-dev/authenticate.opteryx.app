"""Input validation utilities for auth service.

Provides regex-based validation for client_id and KID.
"""

import re
from typing import Optional

from fastapi import HTTPException
from opteryx_shared_services.logging import get_logger

logger = get_logger()

# client_id: starts with letter, followed by alphanumeric/underscore/hyphen, 4-32 chars total
CLIENT_ID_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{3,31}$")

# KID: exactly 8 digits (YYYYMMDD format)
KID_PATTERN = re.compile(r"^\d{8}$")


def validate_client_id(client_id: str) -> None:
    """Validate client_id format.

    Args:
        client_id: Client identifier to validate

    Raises:
        HTTPException: 401 if validation fails (logs actual reason)
    """
    if not client_id or len(client_id) < 4 or len(client_id) > 32:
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
