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
from app import federated_credentials
from app.core import _get_client_record
from app.core import _require_admin
from app.core import get_authenticated_subject
from app.service_accounts import is_service_account

logger = get_logger()

router = APIRouter(tags=["credentials"])


def _authorize_client_access(
    client_id: str,
    authorization: Optional[str],
    x_admin_token: Optional[str],
) -> None:
    """Allow the client itself, a service account's owner, or an admin.

    The owner case is what makes self-service work: a user creates a service
    account, then attaches PATs and federated bindings to it through these
    same endpoints. Without it the only client anyone could manage would be
    themselves, and every machine principal would need an admin.
    """
    if x_admin_token:
        _require_admin(x_admin_token)
        return

    subject = get_authenticated_subject(authorization)
    if subject == client_id:
        return

    # Fail closed, not loudly. This lookup only ever *widens* access, so a
    # Firestore blip must land the caller back on the plain 403 they would
    # have got before ownership existed - not a 500 that reads as an outage
    # on what is really a permission denial.
    try:
        record = _get_client_record(client_id)
    except Exception as exc:
        logger.warning(f"_authorize_client_access: owner lookup failed for {client_id}: {exc}")
        record = None

    if is_service_account(record) and record.get("owner") == subject:
        return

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
    # Populated only for federated (credential-less) bindings.
    provider: str | None = None
    repository: str | None = None
    repository_id: str | None = None
    job_workflow_ref: str | None = None


class RegisterFederatedCredentialRequest(BaseModel):
    repository_id: str = Field(
        ...,
        description=(
            "Numeric GitHub repository id, as it appears in the `repository_id` claim. "
            "Not the `owner/name` - names are recycled after a rename, transfer or "
            "delete, ids are not."
        ),
    )
    repository: Optional[str] = Field(
        None,
        description=(
            "The `owner/name` this id belongs to. Recorded so a human reading the "
            "credential list can tell what it is; never used for matching."
        ),
    )
    job_workflow_ref: Optional[str] = Field(
        None,
        description=(
            "Optional exact `job_workflow_ref` to pin, narrowing the binding from any "
            "workflow in the repository to one workflow file on one ref, e.g. "
            "'owner/repo/.github/workflows/deploy.yaml@refs/heads/main'."
        ),
    )
    audience: Optional[str] = Field(
        None,
        description=(
            "Optional audience this binding additionally requires, for a deployment "
            "that accepts more than one."
        ),
    )
    expires_in_days: Optional[int] = Field(
        None,
        description=(
            "Lifetime of the binding in days (max 365). Defaults to null - no secret "
            "is stored, so there is nothing to rotate."
        ),
    )
    scopes: list[str] = Field(
        default_factory=list,
        description="Scopes to grant the binding. Empty grants the caller's default scopes.",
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
                "repository_id": "123456789",
                "repository": "mabel-dev/opteryx-core",
                "job_workflow_ref": "mabel-dev/opteryx-core/.github/workflows/scan.yaml@refs/heads/main",
                "expires_in_days": None,
                "scopes": [],
                "permissions": [["security.*", "writer"]],
            }
        }
    }


class RegisterFederatedCredentialResponse(BaseModel):
    client_id: str
    credential_id: str
    provider: str
    repository_id: str
    repository: str | None
    job_workflow_ref: str | None
    audience: str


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


@router.post(
    "/clients/{client_id}/federated-credentials",
    response_model=RegisterFederatedCredentialResponse,
)
async def register_federated_credential(
    client_id: str = Path(..., description="Client identifier"),
    request: RegisterFederatedCredentialRequest = ...,
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Register a GitHub Actions repository as a credential-less credential.

    A workflow in the registered repository can then exchange its GitHub OIDC
    token for an Opteryx access token at `/token`, with no stored client secret
    anywhere in the loop. The token it receives is the one the
    `client_credentials` grant issues for this same `client_id` - same policies,
    same lifetime - so nothing downstream needs to change.

    The workflow must request the audience this service expects and grant
    itself `permissions: id-token: write`.

    Callers may register bindings for their own client_id (authenticated via
    bearer token) or, with an admin token, for any client_id.

    Args:
        client_id: Client the workload authenticates as
        request: Binding parameters

    Returns:
        The registered binding (there is no secret to return)
    """
    _authorize_client_access(client_id, authorization, x_admin_token)

    try:
        cred_id, metadata = await federated_credentials.register_github_credential(
            client_id=client_id,
            repository_id=request.repository_id,
            repository=request.repository,
            job_workflow_ref=request.job_workflow_ref,
            audience=request.audience,
            expires_in_days=request.expires_in_days,
            scopes=request.scopes,
            permissions=request.permissions,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    logger.info(
        f"Registered federated credential {cred_id} for client {client_id} "
        f"(repository_id={request.repository_id}, repository={request.repository})"
    )

    return {
        "client_id": client_id,
        "credential_id": cred_id,
        "provider": metadata["provider"],
        "repository_id": metadata["repository_id"],
        "repository": metadata["repository"],
        "job_workflow_ref": metadata["job_workflow_ref"],
        "audience": request.audience or federated_credentials.allowed_audiences()[0],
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
                # None for PATs; set for federated bindings
                "provider": cred.get("provider"),
                "repository": cred.get("repository"),
                "repository_id": cred.get("repository_id"),
                "job_workflow_ref": cred.get("job_workflow_ref"),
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

    Covers both PATs and federated bindings - they are the same kind of record
    on the same client, so one revocation path serves both.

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
