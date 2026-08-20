"""Federated (credential-less) credentials for machine clients.

A CI job does not need a stored secret to prove who it is: its platform will
already mint a short-lived, signed OIDC token describing the workload. This
module accepts such a token, verifies it against the issuing platform's JWKS,
and resolves it to a *registered binding* - a document that says "this
workload is allowed to authenticate as this `client_id`".

GitHub Actions is the provider implemented today (`https://token.actions.
githubusercontent.com`). The verifier is looked up by issuer, so a second
platform is a `_VERIFIERS` entry rather than a second code path.

Deliberately NOT a new principal type. A federated binding is a second kind of
credential on an existing machine client, stored beside that client's PATs in
`clients/{client_id}/auth_tokens/{cred_id}`, and the token minted from it is
the one the `client_credentials` grant already mints - same subject, same
`policies` claim, same lifetime. Only the proof of identity differs.

Bindings carry no `secret_hash`, so `client_credentials.verify_credential` and
`verify_any_credential` skip them: a binding can never be presented as a PAT.

Matching is on `repository_id`, the numeric repository identifier, never on
`repository`. Repository *names* are recycled - rename, transfer, or delete a
repo and the name is free for anyone to claim, at which point their workflow
would inherit whatever the old name was granted. The id is immutable and never
reissued. A binding may additionally pin `job_workflow_ref`, narrowing it from
"any workflow in the repo" to one workflow file on one ref.
"""

from __future__ import annotations

import datetime
import threading
import time
import uuid
from typing import Optional

import requests
from jose import JWTError
from jose import jwt

from app.config_client import get_config
from app.core import _get_firestore_client
from app.firestore_paths import AUTH_TOKENS
from app.firestore_paths import auth_token_ref
from app.logging_utils import get_logger

logger = get_logger()

CREDENTIAL_TYPE = "github-oidc"
PROVIDER_GITHUB = "github"

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_JWKS_URL = f"{GITHUB_ISSUER}/.well-known/jwks"

# The audience the workload must ask its platform for. GitHub defaults the
# audience of an Actions OIDC token to the repository owner's URL, and a token
# minted for one relying party must not be spendable at another - so the
# default here is this service's own URL and the client has to request it
# explicitly. Configurable, comma-separated, for services that federate
# against a different name.
DEFAULT_AUDIENCE = "https://authenticate.opteryx.app"

# Bindings never expire by default: there is no secret to leak, so the usual
# reason to time-box a credential does not apply. An explicit expiry is still
# honoured, capped at the same ceiling as a PAT.
MAX_BINDING_DAYS = 365

JWKS_CACHE_TTL_SECONDS = 3600
# Floor between rotation-triggered refetches. Without it, a stream of tokens
# carrying junk `kid`s turns this service into a fetch amplifier pointed at
# the provider.
JWKS_REFRESH_MIN_INTERVAL_SECONDS = 60
JWKS_FETCH_TIMEOUT_SECONDS = 5.0

# Clock skew allowed on exp/nbf/iat, in seconds.
CLOCK_SKEW_SECONDS = 30


class FederatedCredentialError(Exception):
    """A federated token could not be verified or resolved.

    `reason` is a stable short code for logs and tests. It is deliberately not
    returned to the caller - the token endpoint answers every failure with the
    same opaque 401, so a prober cannot use the error text to work out whether
    a repository is registered.
    """

    def __init__(self, reason: str, message: Optional[str] = None):
        self.reason = reason
        super().__init__(message or reason)


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


# JWKS retrieval ------------------------------------------------------------

_jwks_lock = threading.Lock()
_jwks_cache: dict = {}  # url -> {"jwks": dict, "fetched_at": float}


def _fetch_jwks(url: str) -> dict:
    try:
        response = requests.get(url, timeout=JWKS_FETCH_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        raise FederatedCredentialError("jwks_unreachable", f"{url}: {exc}") from exc

    if response.status_code != 200:
        raise FederatedCredentialError("jwks_unreachable", f"{url}: HTTP {response.status_code}")

    try:
        jwks = response.json()
    except ValueError as exc:
        raise FederatedCredentialError("jwks_malformed", f"{url}: {exc}") from exc

    if not isinstance(jwks, dict) or not jwks.get("keys"):
        raise FederatedCredentialError("jwks_malformed", f"{url}: no keys")

    return jwks


def _kid_present(jwks: dict, kid: Optional[str]) -> bool:
    if not kid:
        return True  # nothing to look up; every key is a candidate
    return any(key.get("kid") == kid for key in jwks.get("keys", []))


def get_jwks(url: str, kid: Optional[str] = None) -> dict:
    """Return the provider's JWKS, refreshing on TTL expiry or an unseen `kid`.

    Key rotation is the reason for the `kid` argument: the provider can start
    signing with a key minted after our last fetch, well inside the TTL, and a
    cache that only honours the TTL would reject every token until it lapsed.

    A failed refetch serves the stale key set rather than failing closed. Stale
    keys can only fail to verify a signature, never accept a forged one, so the
    downside is bounded - and the alternative is that a blip at the provider
    stops every CI job authenticating.
    """
    now = time.monotonic()

    with _jwks_lock:
        entry = _jwks_cache.get(url)
        cached = entry.get("jwks") if entry else None
        age = (now - entry["fetched_at"]) if entry else None

        needs_fetch = cached is None or age >= JWKS_CACHE_TTL_SECONDS
        if not needs_fetch and not _kid_present(cached, kid):
            needs_fetch = age >= JWKS_REFRESH_MIN_INTERVAL_SECONDS

        if not needs_fetch:
            return cached

        try:
            jwks = _fetch_jwks(url)
        except FederatedCredentialError:
            if cached is None:
                raise
            logger.warning(f"get_jwks: refresh failed, serving cached keys - url={url}")
            return cached

        _jwks_cache[url] = {"jwks": jwks, "fetched_at": now}
        return jwks


def _reset_jwks_cache() -> None:
    """Drop every cached key set. For tests and key-rotation drills."""
    with _jwks_lock:
        _jwks_cache.clear()


# Token verification --------------------------------------------------------


def allowed_audiences() -> list[str]:
    """The audiences a federated subject token may carry."""
    raw = get_config("GITHUB_OIDC_AUDIENCE", DEFAULT_AUDIENCE) or DEFAULT_AUDIENCE
    audiences = [value.strip() for value in str(raw).split(",") if value.strip()]
    return audiences or [DEFAULT_AUDIENCE]


def _token_audiences(claims: dict) -> list[str]:
    aud = claims.get("aud")
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, (list, tuple)):
        return [str(value) for value in aud]
    return []


def verify_github_token(token: str, audiences: Optional[list[str]] = None) -> dict:
    """Verify a GitHub Actions OIDC token and return its verified claims.

    Raises FederatedCredentialError on anything that is not a currently-valid
    token minted by GitHub for one of `audiences`.
    """
    audiences = audiences or allowed_audiences()

    try:
        header = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise FederatedCredentialError("malformed_token", str(exc)) from exc

    jwks_url = get_config("GITHUB_OIDC_JWKS_URL", GITHUB_JWKS_URL)
    jwks = get_jwks(jwks_url, header.get("kid"))

    try:
        claims = jwt.decode(
            token,
            jwks,
            # Pinned, not read from the header: an attacker-chosen `alg` is how
            # a verifier gets talked into treating a public key as an HMAC
            # secret, or into skipping the signature altogether.
            algorithms=["RS256"],
            issuer=GITHUB_ISSUER,
            options={
                # Audience is checked below against a list; jose only compares
                # against a single value.
                "verify_aud": False,
                "require_exp": True,
                "require_iat": True,
                "require_iss": True,
                "require_sub": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "leeway": CLOCK_SKEW_SECONDS,
            },
        )
    except JWTError as exc:
        message = str(exc).lower()
        reason = "expired_token" if "expire" in message else "invalid_signature"
        raise FederatedCredentialError(reason, str(exc)) from exc

    presented = _token_audiences(claims)
    if not set(presented) & set(audiences):
        raise FederatedCredentialError(
            "audience_mismatch", f"presented={presented} expected={audiences}"
        )

    if not str(claims.get("repository_id") or "").strip():
        raise FederatedCredentialError("missing_repository_id")

    return claims


# Issuer -> verifier, and issuer -> provider name. A second CI platform is an
# entry in each, not a second branch in the token endpoint.
_VERIFIERS = {GITHUB_ISSUER: verify_github_token}
_PROVIDERS = {GITHUB_ISSUER: PROVIDER_GITHUB}


def verify_subject_token(token: str) -> dict:
    """Verify a federated subject token from any supported provider."""
    try:
        unverified = jwt.get_unverified_claims(token)
    except JWTError as exc:
        raise FederatedCredentialError("malformed_token", str(exc)) from exc

    issuer = unverified.get("iss")
    verifier = _VERIFIERS.get(issuer)
    if verifier is None:
        raise FederatedCredentialError("unknown_issuer", f"iss={issuer}")

    return verifier(token)


# Binding storage -----------------------------------------------------------


def federation_key(provider: str, repository_id: str) -> str:
    """The indexed lookup key for a binding.

    One packed field rather than `provider == x AND repository_id == y`: a
    single-field equality filter is served by Firestore's automatic
    collection-group index, so registering a repository needs no index
    deployment.
    """
    return f"{provider}:repository_id:{repository_id}"


async def register_github_credential(
    client_id: str,
    repository_id: str,
    *,
    repository: Optional[str] = None,
    job_workflow_ref: Optional[str] = None,
    audience: Optional[str] = None,
    expires_in_days: Optional[int] = None,
    scopes: Optional[list[str]] = None,
    permissions: Optional[list[list[str]]] = None,
) -> tuple[str, dict]:
    """Register a GitHub Actions repository as a credential for `client_id`.

    Args:
        client_id: Client the workload authenticates as
        repository_id: Numeric GitHub repository id (immutable; not the name)
        repository: `owner/name`, stored for humans reading the record only -
            never matched against, because names are recycled
        job_workflow_ref: Optional exact `job_workflow_ref` to pin, e.g.
            `owner/repo/.github/workflows/deploy.yaml@refs/heads/main`
        audience: Optional audience this binding additionally requires, for a
            service that accepts several
        expires_in_days: Days until the binding lapses (max 365), or None to
            never expire
        scopes: Optional list of allowed scopes
        permissions: Optional list of [pattern, role] tuples

    Returns:
        tuple of (credential_id, credential_metadata)
    """
    repository_id = str(repository_id).strip()
    if not repository_id.isdigit():
        raise ValueError("repository_id must be the numeric GitHub repository id")

    if expires_in_days is not None:
        if expires_in_days > MAX_BINDING_DAYS:
            raise ValueError(f"expires_in_days cannot exceed {MAX_BINDING_DAYS}")

        if expires_in_days < 1:
            raise ValueError("expires_in_days must be at least 1")

    cred_id = str(uuid.uuid4())

    now = _now()
    expires_at = (
        now + datetime.timedelta(days=expires_in_days) if expires_in_days is not None else None
    )

    metadata = {
        "type": CREDENTIAL_TYPE,
        "provider": PROVIDER_GITHUB,
        "federation_key": federation_key(PROVIDER_GITHUB, repository_id),
        "repository_id": repository_id,
        "repository": repository,
        "job_workflow_ref": job_workflow_ref,
        "audience": audience,
        "created_at": now,
        "expires_at": expires_at,
        "scopes": scopes or [],
        "permissions": permissions or [],
        "last_used_at": None,
    }

    db = _get_firestore_client()
    auth_token_ref(db, client_id, cred_id).set(metadata)

    return cred_id, metadata


def _binding_matches(data: dict, claims: dict, provider: str) -> bool:
    """Whether a stored binding accepts these verified claims."""
    if data.get("provider") != provider:
        return False

    expires_at = data.get("expires_at")
    if isinstance(expires_at, datetime.datetime) and expires_at < _now():
        return False

    pinned_workflow = data.get("job_workflow_ref")
    if pinned_workflow and claims.get("job_workflow_ref") != pinned_workflow:
        return False

    pinned_audience = data.get("audience")
    if pinned_audience and pinned_audience not in _token_audiences(claims):
        return False

    return True


async def find_credential(claims: dict) -> Optional[tuple[str, str, dict]]:
    """Resolve verified claims to the binding that accepts them.

    Returns (client_id, credential_id, credential_metadata), or None when the
    repository has no binding or none of its bindings match.
    """
    provider = _PROVIDERS.get(claims.get("iss"))
    if provider is None:
        return None

    repository_id = str(claims.get("repository_id") or "").strip()
    if not repository_id:
        return None

    from google.cloud.firestore import FieldFilter

    db = _get_firestore_client()
    query = db.collection_group(AUTH_TOKENS).where(
        filter=FieldFilter("federation_key", "==", federation_key(provider, repository_id))
    )

    candidates = []
    for doc in query.stream():
        data = doc.to_dict() or {}
        if _binding_matches(data, claims, provider):
            candidates.append((doc, data))

    if not candidates:
        return None

    # A workflow-pinned binding beats a repository-wide one: if an operator has
    # narrowed a repository to one workflow, that record's scopes and
    # permissions are the ones they meant to apply.
    candidates.sort(key=lambda item: bool(item[1].get("job_workflow_ref")), reverse=True)
    doc, data = candidates[0]

    client_id = doc.reference.parent.parent.id

    try:
        doc.reference.update({"last_used_at": _now()})
    except Exception:
        pass  # Non-critical

    return client_id, doc.id, data


async def revoke_credential(client_id: str, cred_id: str) -> bool:
    """Revoke a federated binding by deleting its document.

    Bindings live in the same collection as PATs, so
    `client_credentials.revoke_credential` does the same job; this exists so a
    caller working with bindings does not have to reach into the PAT module.
    """
    from app.client_credentials import revoke_credential as _revoke

    return await _revoke(client_id, cred_id)
