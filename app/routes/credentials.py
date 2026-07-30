"""Client credential (PAT) management endpoints."""

from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from fastapi import Path
from app.logging_utils import get_logger
from pydantic import BaseModel
from pydantic import Field

from app import client_credentials
from app.core import _require_admin
from app.core import get_authenticated_subject

logger = get_logger()

router = APIRouter(tags=["credentials"])


def _authorize_client_access(
    client_id: str,
    authorization: Optional[str],
    x_admin_token: Optional[str],
) -> None:
    """Allow the client's own authenticated subject, or an admin, to manage its credentials."""
    if x_admin_token:
        _require_admin(x_admin_token)
        return

    subject = get_authenticated_subject(authorization)
    if subject != client_id:
        raise HTTPException(
            status_code=403, detail="not permitted to manage credentials for this client"
        )


class CreateCredentialRequest(BaseModel):
    type: str = Field(
        "interactive",
        description="Credential type: 'interactive', or a named identifier for a machine credential.",
    )
    expires_in_days: Optional[int] = Field(
        90,
        description=(
            "Lifetime of the credential in days. Pass null for a credential that "
            "never expires."
        ),
    )
    scopes: list[str] = Field(
        default_factory=list,
        description="Scopes to grant the credential. Empty grants the caller's default scopes.",
    )
    permissions: list[list[str]] = Field(
        default_factory=list,
        description=(
            "Resource grants as [pattern, role] pairs, e.g. [['analytics.*', 'reader']]. "
            "Roles are 'owner', 'admin', 'writer' or 'reader'."
        ),
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "type": "interactive",
                "expires_in_days": 90,
                "scopes": [],
                "permissions": [["analytics.*", "reader"]],
            }
        }
    }


class CreateCredentialResponse(BaseModel):
    client_id: str
    credential_id: str
    secret: str  # Only shown once
    expires_in_days: Optional[int]


class CredentialMetadata(BaseModel):
    credential_id: str
    type: str
    created_at: str
    expires_at: str
    scopes: list[str]
    last_used_at: str | None


@router.post("/clients/{client_id}/credentials", response_model=CreateCredentialResponse)
async def create_credential(
    client_id: str = Path(..., description="Client identifier"),
    request: CreateCredentialRequest = ...,
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Create a new client credential (PAT).

    This creates a Personal Access Token (PAT) for machine-to-machine authentication.
    The secret is shown only once and must be stored securely by the caller.

    Callers may create credentials for their own client_id (authenticated via bearer
    token) or, with an admin token, for any client_id.

    Args:
        client_id: Client identifier
        request: Credential creation parameters

    Returns:
        Credential metadata with plaintext secret (shown only once)
    """
    _authorize_client_access(client_id, authorization, x_admin_token)

    try:
        cred_id, secret, metadata = await client_credentials.create_credential(
            client_id=client_id,
            credential_type=request.type,
            expires_in_days=request.expires_in_days,
            scopes=request.scopes,
            permissions=request.permissions,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    logger.info(f"Created credential {cred_id} for client {client_id}")

    return {
        "client_id": client_id,
        "credential_id": cred_id,
        "secret": secret,
        "expires_in_days": request.expires_in_days,
    }


@router.get("/clients/{client_id}/credentials", response_model=list[CredentialMetadata])
async def list_credentials(
    client_id: str = Path(..., description="Client identifier"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """List all active credentials for a client (without secrets).

    Args:
        client_id: Client identifier

    Returns:
        List of credential metadata (excluding secrets)
    """
    _authorize_client_access(client_id, authorization, x_admin_token)

    credentials = await client_credentials.list_credentials(client_id)

    # Convert timestamps to ISO strings for JSON serialization
    result = []
    for cred in credentials:
        created_at = cred.get("created_at")
        expires_at = cred.get("expires_at")
        last_used_at = cred.get("last_used_at")

        result.append(
            {
                "credential_id": cred["credential_id"],
                "type": cred.get("type", "unknown"),
                "created_at": created_at.isoformat() if created_at else "",
                "expires_at": expires_at.isoformat() if expires_at else "",
                "scopes": cred.get("scopes", []),
                "last_used_at": last_used_at.isoformat() if last_used_at else None,
            }
        )

    return result


@router.delete("/clients/{client_id}/credentials/{credential_id}")
async def revoke_credential(
    client_id: str = Path(..., description="Client identifier"),
    credential_id: str = Path(..., description="Credential ID to revoke"),
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Revoke a credential by deleting it.

    Args:
        client_id: Client identifier
        credential_id: Credential ID to revoke

    Returns:
        Success message
    """
    _authorize_client_access(client_id, authorization, x_admin_token)

    success = await client_credentials.revoke_credential(client_id, credential_id)

    if not success:
        raise HTTPException(status_code=404, detail="credential not found")

    logger.info(f"Revoked credential {credential_id} for client {client_id}")

    return {"status": "revoked", "credential_id": credential_id}
