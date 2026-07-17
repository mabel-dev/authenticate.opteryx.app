"""Client credential (PAT) management endpoints."""

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Path
from app.logging_utils import get_logger
from pydantic import BaseModel

from app import client_credentials

logger = get_logger()

router = APIRouter(tags=["credentials"])


class CreateCredentialRequest(BaseModel):
    type: str = "interactive"  # "interactive" or a named identifier
    expires_in_days: int = 90
    scopes: list[str] = []
    permissions: list[list[str]] = []  # [[pattern, role], [pattern, role], ...]


class CreateCredentialResponse(BaseModel):
    client_id: str
    credential_id: str
    secret: str  # Only shown once
    expires_in_days: int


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
    # TODO: Add authentication/authorization check - admin_token: str = Depends(...),
):
    """Create a new client credential (PAT).

    This creates a Personal Access Token (PAT) for machine-to-machine authentication.
    The secret is shown only once and must be stored securely by the caller.

    Args:
        client_id: Client identifier
        request: Credential creation parameters

    Returns:
        Credential metadata with plaintext secret (shown only once)
    """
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
    # TODO: Add authentication/authorization check - admin_token: str = Depends(...),
):
    """List all active credentials for a client (without secrets).

    Args:
        client_id: Client identifier

    Returns:
        List of credential metadata (excluding secrets)
    """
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
    # TODO: Add authentication/authorization check - admin_token: str = Depends(...),
):
    """Revoke a credential by deleting it.

    Args:
        client_id: Client identifier
        credential_id: Credential ID to revoke

    Returns:
        Success message
    """
    success = await client_credentials.revoke_credential(client_id, credential_id)

    if not success:
        raise HTTPException(status_code=404, detail="credential not found")

    logger.info(f"Revoked credential {credential_id} for client {client_id}")

    return {"status": "revoked", "credential_id": credential_id}
