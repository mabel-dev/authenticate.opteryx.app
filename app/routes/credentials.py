"""Client credential (PAT) management endpoints."""

from typing import Optional

from fastapi import APIRouter
from fastapi import Header
from fastapi import HTTPException
from fastapi import Path
from opteryx_shared_services.logging import get_logger
from pydantic import BaseModel
from pydantic import Field

from app import client_credentials
from app import federated_credentials
from app.core import _get_client_record
from app.core import _require_admin
from app.core import get_authenticated_subject
from app.core import _lookup_membership_in_account
from app.service_accounts import is_service_account
from app.service_accounts import record_created_by
from app.service_accounts import resolve_account_id

logger = get_logger()

router = APIRouter(tags=["credentials"])


def _authorize_client_access(
    client_id: str,
    authorization: Optional[str],
    x_admin_token: Optional[str],
) -> None:
    """Allow the client itself, a service account's manager, or an admin.

    "Manager" is the creator or a `billing_admin` of the billing account the
    service account belongs to - NOT every member of that account. Service
    accounts are visible account-wide, but minting a credential for one is
    acquiring whatever that principal can reach in policy.opteryx, and
    `member` is the default role for anyone who accepts an invite. Widening
    this to match visibility would quietly make "invited to the billing
    account" equivalent to "holds every grant on it".

    The billing_admin arm is what lets a service account outlive its creator:
    once they are offboarded, an admin can still rotate its credentials
    instead of the thing becoming permanently frozen.

    The creator case is what makes self-service work at all: without it the
    only client anyone could manage would be themselves, and every machine
    principal would need an admin.
    """
    if x_admin_token:
        _require_admin(x_admin_token)
        return

    subject = get_authenticated_subject(authorization)
    if subject == client_id:
        return

    # Fail closed, not loudly. These lookups only ever *widen* access, so a
    # Firestore blip must land the caller back on the plain 403 they would
    # have got before ownership existed - not a 500 that reads as an outage
    # on what is really a permission denial.
    try:
        record = _get_client_record(client_id)
    except Exception as exc:
        logger.warning(f"_authorize_client_access: record lookup failed for {client_id}: {exc}")
        record = None

    if is_service_account(record):
        if record_created_by(record) == subject:
            return

        try:
            account_id = resolve_account_id(record)
            membership = (
                _lookup_membership_in_account(subject, account_id) if account_id else None
            )
        except Exception as exc:
            logger.warning(
                f"_authorize_client_access: membership lookup failed for {client_id}: {exc}"
            )
            membership = None

        if membership and membership.get("role") == "billing_admin":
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
            "Lifetime of the credential in days. Pass null for a credential that never expires."
        ),
    )
    description: Optional[str] = Field(
        None,
        max_length=200,
        description=(
            "What the credential is for, shown wherever credentials are listed. "
            "Display only; it plays no part in authentication."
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
                "description": "Nightly export from the reporting box",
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
    # None for credentials created without one, or before the field existed.
    description: str | None = None
    created_at: str
    expires_at: str
    scopes: list[str]
    last_used_at: str | None
    # Populated only for federated (credential-less) bindings.
    provider: str | None = None
    subject: str | None = None
    label: str | None = None
    constraints: dict[str, str] | None = None


class RegisterFederatedCredentialRequest(BaseModel):
    provider: str = Field(
        "github",
        description=(
            "The OIDC provider the workload authenticates with: 'github' (one repository), "
            "'github-org' (every repository one GitHub organization or user owns) or 'google'."
        ),
    )
    subject: str = Field(
        ...,
        description=(
            "The provider's immutable identifier for the workload. For 'github', the "
            "numeric repository id (the `repository_id` claim) - not `owner/name`. For "
            "'github-org', the numeric organization or user id (the `repository_owner_id` "
            "claim) - not its login. For 'google', the service account's numeric unique id (its `sub` claim) - not "
            "its email. Names are recycled after a rename, transfer, or a delete and "
            "recreate; these ids are not."
        ),
    )
    label: Optional[str] = Field(
        None,
        description=(
            "The readable name this id belongs to - `owner/name`, the organization "
            "login, or the service account email. Recorded so a human reading the credential list can tell "
            "what it is; never used for matching."
        ),
    )
    constraints: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Claims to pin exactly, narrowing the binding further. For 'github' and "
            "'github-org': `job_workflow_ref` (one workflow file on one ref), `ref`, "
            "`environment`; an org binding should usually pin `ref`. "
            "For 'google': `email`. Pinning a claim the provider does not issue is "
            "rejected rather than silently never matching."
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
                "provider": "github",
                "subject": "123456789",
                "label": "mabel-dev/opteryx-core",
                "constraints": {
                    "job_workflow_ref": "mabel-dev/opteryx-core/.github/workflows/scan.yaml@refs/heads/main"
                },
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
    subject: str
    label: str | None
    constraints: dict[str, str]
    audience: str


@router.post("/clients/{client_id}/credentials", response_model=CreateCredentialResponse)
def create_credential(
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
        cred_id, secret, metadata = client_credentials.create_credential(
            client_id=client_id,
            credential_type=request.type,
            expires_in_days=request.expires_in_days,
            scopes=request.scopes,
            permissions=request.permissions,
            description=request.description,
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
def register_federated_credential(
    client_id: str = Path(..., description="Client identifier"),
    request: RegisterFederatedCredentialRequest = ...,
    authorization: Optional[str] = Header(None),
    x_admin_token: Optional[str] = Header(None),
):
    """Register a workload as a credential-less credential.

    A GitHub Actions workflow, or a GCP service account, can then exchange the
    OIDC token its platform mints for it for an Opteryx access token at
    `/token`, with no stored client secret anywhere in the loop. The token it
    receives is the one the `client_credentials` grant issues for this same
    `client_id` - same policies, same lifetime - so nothing downstream needs
    to change.

    The workload must request the audience this service expects. A GitHub
    workflow additionally needs `permissions: id-token: write`.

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
        cred_id, metadata = federated_credentials.register_credential(
            client_id=client_id,
            provider_name=request.provider,
            subject=request.subject,
            label=request.label,
            constraints=request.constraints,
            audience=request.audience,
            expires_in_days=request.expires_in_days,
            scopes=request.scopes,
            permissions=request.permissions,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    logger.info(
        f"Registered federated credential {cred_id} for client {client_id} "
        f"(provider={request.provider}, subject={request.subject}, label={request.label})"
    )

    return {
        "client_id": client_id,
        "credential_id": cred_id,
        "provider": metadata["provider"],
        "subject": metadata["subject"],
        "label": metadata["label"],
        "constraints": metadata["constraints"],
        "audience": request.audience or federated_credentials.allowed_audiences()[0],
    }


@router.get("/clients/{client_id}/credentials", response_model=list[CredentialMetadata])
def list_credentials(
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

    credentials = client_credentials.list_credentials(client_id)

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
                "description": cred.get("description"),
                "created_at": created_at.isoformat() if created_at else "",
                "expires_at": expires_at.isoformat() if expires_at else "",
                "scopes": cred.get("scopes", []),
                "last_used_at": last_used_at.isoformat() if last_used_at else None,
                # None for PATs; set for federated bindings
                "provider": cred.get("provider"),
                "subject": cred.get("subject"),
                "label": cred.get("label"),
                "constraints": cred.get("constraints"),
            }
        )

    return result


@router.delete("/clients/{client_id}/credentials/{credential_id}")
def revoke_credential(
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

    success = client_credentials.revoke_credential(client_id, credential_id)

    if not success:
        raise HTTPException(status_code=404, detail="credential not found")

    logger.info(f"Revoked credential {credential_id} for client {client_id}")

    return {"status": "revoked", "credential_id": credential_id}
