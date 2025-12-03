"""Input validation utilities for auth service.

Provides regex-based validation for client_id, scopes, worker names, and KID.
"""

import re
from typing import Optional

from fastapi import HTTPException
from orso.logging import get_logger

logger = get_logger()

# client_id: starts with letter, followed by alphanumeric/underscore
CLIENT_ID_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")

# scopes: comma-separated alphabetic strings (with optional hyphens/underscores)
SCOPE_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")

# worker: alphanums, dots, hyphens, must start and end with alphanum
WORKER_PATTERN = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$")

# KID: exactly 8 digits (YYYYMMDD format)
KID_PATTERN = re.compile(r"^\d{8}$")


def validate_client_id(client_id: str) -> None:
    """Validate client_id format.

    Args:
        client_id: Client identifier to validate

    Raises:
        HTTPException: 401 if validation fails (logs actual reason)
    """
    if not client_id or len(client_id) > 64:
        logger.warning(
            "Client ID validation failed: invalid length",
            extra={"client_id_length": len(client_id) if client_id else 0},
        )
        raise HTTPException(status_code=401, detail="authentication failed")

    if not CLIENT_ID_PATTERN.match(client_id):
        logger.warning(
            "Client ID validation failed: invalid format", extra={"client_id": client_id}
        )
        raise HTTPException(status_code=401, detail="authentication failed")


def validate_scopes(scopes: Optional[str]) -> None:
    """Validate scopes format (comma-separated alphabetic strings).

    Args:
        scopes: Comma-separated scope string to validate

    Raises:
        HTTPException: 400 if validation fails (logs actual reason)
    """
    if not scopes:
        return

    scope_list = [s.strip() for s in scopes.split(",") if s.strip()]

    for scope in scope_list:
        if not SCOPE_PATTERN.match(scope):
            logger.warning("Scope validation failed: invalid format", extra={"scope": scope})
            raise HTTPException(status_code=400, detail="invalid scopes format")


def validate_worker(worker: Optional[str]) -> None:
    """Validate worker name format.

    Args:
        worker: Worker name to validate

    Raises:
        HTTPException: 400 if validation fails (logs actual reason)
    """
    if not worker:
        return

    if len(worker) > 253:  # Max DNS label length
        logger.warning("Worker validation failed: too long", extra={"worker_length": len(worker)})
        raise HTTPException(status_code=400, detail="invalid worker name")

    if not WORKER_PATTERN.match(worker):
        logger.warning("Worker validation failed: invalid format", extra={"worker": worker})
        raise HTTPException(status_code=400, detail="invalid worker name")


def validate_kid(kid: Optional[str]) -> None:
    """Validate KID format (must be exactly 8 digits).

    Args:
        kid: Key ID to validate

    Raises:
        HTTPException: 401 if validation fails (logs actual reason)
    """
    if not kid:
        logger.warning("KID validation failed: missing KID")
        raise HTTPException(status_code=401, detail="authentication failed")

    if not KID_PATTERN.match(kid):
        logger.warning(
            "KID validation failed: invalid format (expected 8 digits)", extra={"kid": kid}
        )
        raise HTTPException(status_code=401, detail="authentication failed")
