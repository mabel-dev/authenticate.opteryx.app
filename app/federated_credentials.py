"""Federated (credential-less) credentials for machine clients.

A workload does not need a stored secret to prove who it is: its platform will
already mint a short-lived, signed OIDC token describing it. This module
accepts such a token, verifies it against the issuing platform's JWKS, and
resolves it to a *registered binding* - a document saying "this workload may
authenticate as this `client_id`".

Three providers today, each described by a `Provider` record rather than by
its own code path:

- **GitHub Actions** (`token.actions.githubusercontent.com`) - a workflow run
  in one repository.
- **GitHub Actions, org-wide** (same issuer) - a workflow run in any
  repository one GitHub organization or user owns, so a customer with forty
  repositories registers one binding rather than forty. A repository binding
  on the same client that also matches wins over it.

Bindings on more than one client matching one workload is refused unless the
caller names its client: see `find_credential`.
- **Google** (`accounts.google.com`) - a GCP service account, as presented by
  a Cloud Run service, a GCE VM, a Cloud Function, or anything else that can
  reach the metadata server.

Deliberately NOT a new principal type. A federated binding is a second kind of
credential on an existing machine client, stored beside that client's PATs in
`clients/{client_id}/auth_tokens/{cred_id}`, and the token minted from it is
the one the `client_credentials` grant already mints - same subject, same
`policies` claim, same lifetime. Only the proof of identity differs.

Bindings carry no `secret_hash`, so `client_credentials.verify_credential` and
`verify_any_credential` skip them: a binding can never be presented as a PAT.

**Matching is always on an immutable identifier, never on a name.** Each
provider names the claim in `subject_claim`: GitHub's `repository_id`, not
`repository`, and `repository_owner_id`, not `repository_owner`; Google's
`sub`, not `email`. Both names are recycled - rename,
transfer or delete a repo, or delete and recreate a service account, and the
name is free for someone else to hold, at which point their workload would
inherit whatever it was granted. The ids are never reissued. The readable name
is stored as `label` for whoever reads the record, and is never matched.

A binding may additionally pin claims via `constraints`, narrowing it from
"any workload with this identity" to a specific one - for GitHub, a single
workflow file on a single ref.
"""

from __future__ import annotations

import datetime
import re
import threading
import time
import uuid
from dataclasses import dataclass
from dataclasses import field
from typing import Callable
from typing import Optional

import jwt
import requests
from jwt import PyJWTError

from opteryx_shared_services.config import get_config
from app.core import _get_accounts_firestore_client
from app.firestore_paths import AUTH_TOKENS
from app.firestore_paths import auth_token_ref
from opteryx_shared_services.logging import get_logger

logger = get_logger()

PROVIDER_GITHUB = "github"
PROVIDER_GITHUB_ORG = "github-org"
PROVIDER_GOOGLE = "google"

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_JWKS_URL = f"{GITHUB_ISSUER}/.well-known/jwks"

# Google publishes both forms of its issuer and tokens carry either, so both
# are accepted. Its JWKS is served from a fixed URL rather than the OIDC
# discovery document - one fetch instead of two.
GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"

# Every Google service account's email ends here, and no human's does.
GOOGLE_SERVICE_ACCOUNT_SUFFIX = "gserviceaccount.com"

# The audience the workload must ask its platform for. Both providers let the
# caller choose it, and a token minted for one relying party must not be
# spendable at another - so the default is this service's own URL and the
# client has to request it explicitly. Configurable, comma-separated, for
# deployments that federate against a different name.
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


# Providers ----------------------------------------------------------------


def _require_google_service_account(claims: dict) -> None:
    """Refuse a Google token that belongs to a person.

    A human's Google ID token carries the same issuer and a numeric `sub`, so
    without this the only thing standing between "sign in with Google" and "be
    a service account" is the audience allowlist - one config entry away from
    being wrong. Service account emails always end `gserviceaccount.com` and
    no human's does, so this makes the exclusion structural.

    A token with no `email` claim is refused for the same reason: it cannot be
    shown to be a service account.
    """
    email = str(claims.get("email") or "").lower()
    if not email.endswith(GOOGLE_SERVICE_ACCOUNT_SUFFIX):
        raise FederatedCredentialError("not_a_service_account", f"email={email or '(absent)'}")


@dataclass(frozen=True)
class Provider:
    """Everything that differs between one OIDC issuer and the next.

    Adding a provider is a record here, not a branch in the verifier: the
    signature check, audience check, clock checks, JWKS caching and binding
    lookup are identical for all of them, and the only things that vary are
    which claim is the immutable identity, which is the readable name, and
    which may be pinned.
    """

    name: str
    issuers: tuple[str, ...]
    jwks_url: str
    #: `get_config` key overriding `jwks_url`, for tests and for pinning.
    jwks_config_key: str
    #: The immutable claim a binding matches on. Never a name.
    subject_claim: str
    #: What a valid subject looks like. Both providers' are numeric strings;
    #: checked so a name pasted into the wrong field is refused at
    #: registration rather than silently never matching.
    subject_pattern: re.Pattern
    #: Human-readable description of the subject, for error messages.
    subject_description: str
    #: The readable name, stored for whoever reads the record. Never matched.
    label_claim: Optional[str]
    #: Claims a binding may pin, narrowing it further.
    constraint_claims: frozenset = field(default_factory=frozenset)
    #: Extra checks on the verified claims, beyond signature and audience.
    validate: Optional[Callable[[dict], None]] = None


GITHUB = Provider(
    name=PROVIDER_GITHUB,
    issuers=(GITHUB_ISSUER,),
    jwks_url=GITHUB_JWKS_URL,
    jwks_config_key="GITHUB_OIDC_JWKS_URL",
    subject_claim="repository_id",
    subject_pattern=re.compile(r"^\d+$"),
    subject_description="the numeric GitHub repository id",
    label_claim="repository",
    # `job_workflow_ref` narrows a repository to one workflow file on one ref.
    # `ref` and `environment` are offered for the same reason - they are the
    # other two claims an operator plausibly wants to hold fixed.
    constraint_claims=frozenset({"job_workflow_ref", "ref", "environment"}),
)

GITHUB_ORG = Provider(
    name=PROVIDER_GITHUB_ORG,
    issuers=(GITHUB_ISSUER,),
    jwks_url=GITHUB_JWKS_URL,
    jwks_config_key="GITHUB_OIDC_JWKS_URL",
    # The owning organization's (or user's) numeric id. The login is recycled
    # after a rename or delete; the id is not, so a binding can't pass to
    # whoever takes the old name.
    subject_claim="repository_owner_id",
    subject_pattern=re.compile(r"^\d+$"),
    subject_description="the numeric GitHub organization or user id",
    label_claim="repository_owner",
    # Every repository in the org can use this binding, so these pins matter
    # more than on a repository binding: `ref` keeps it to one branch (say
    # `refs/heads/main`), and `job_workflow_ref` to one shared reusable
    # workflow, whichever repository calls it.
    constraint_claims=frozenset({"job_workflow_ref", "ref", "environment"}),
)

GOOGLE = Provider(
    name=PROVIDER_GOOGLE,
    issuers=GOOGLE_ISSUERS,
    jwks_url=GOOGLE_JWKS_URL,
    jwks_config_key="GOOGLE_OIDC_JWKS_URL",
    # The service account's unique id. `email` is the recycled one: delete a
    # service account and recreate it with the same name and the email comes
    # back, the `sub` does not.
    subject_claim="sub",
    subject_pattern=re.compile(r"^\d+$"),
    subject_description="the service account's numeric unique id (its `sub` claim)",
    label_claim="email",
    # Belt and braces for an operator who wants the email held fixed too. It
    # is derived from the subject, so pinning it adds nothing on its own - but
    # it costs nothing and reads as an explicit assertion.
    constraint_claims=frozenset({"email"}),
    validate=_require_google_service_account,
)

PROVIDERS = {provider.name: provider for provider in (GITHUB, GITHUB_ORG, GOOGLE)}

#: Issuer -> its providers, most specific first. Dispatch is by `iss`, so an
#: unrecognised issuer never reaches a verifier at all. One issuer can stand
#: for several kinds of binding (a GitHub repository, a GitHub org); the token
#: is verified once, against the first, and bindings are looked up in order.
_BY_ISSUER: dict[str, tuple[Provider, ...]] = {}
for _provider in PROVIDERS.values():
    for _issuer in _provider.issuers:
        _BY_ISSUER[_issuer] = _BY_ISSUER.get(_issuer, ()) + (_provider,)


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


def _signing_key(jwks: dict, kid: Optional[str]):
    """Pick the RSA key in `jwks` that signed a token with header `kid`.

    Matched on `kid` rather than tried in turn, so a token can only verify
    against the one key its header names. Raises FederatedCredentialError
    (`invalid_signature`) when the set has no usable key for that `kid`.
    """
    for entry in jwks.get("keys", []) if isinstance(jwks, dict) else []:
        if entry.get("kty") != "RSA" or entry.get("kid") != kid:
            continue
        try:
            return jwt.PyJWK(entry, algorithm="RS256").key
        except PyJWTError as exc:
            raise FederatedCredentialError("invalid_signature", f"unusable key kid={kid}") from exc
    raise FederatedCredentialError("invalid_signature", f"no signing key for kid={kid}")


def verify_token(token: str, provider: Provider, audiences: Optional[list[str]] = None) -> dict:
    """Verify a workload token from `provider` and return its verified claims.

    Raises FederatedCredentialError on anything that is not a currently-valid
    token minted by that issuer for one of `audiences`.
    """
    audiences = audiences or allowed_audiences()

    try:
        header = jwt.get_unverified_header(token)
    except PyJWTError as exc:
        raise FederatedCredentialError("malformed_token", str(exc)) from exc

    jwks_url = get_config(provider.jwks_config_key, provider.jwks_url)
    jwks = get_jwks(jwks_url, header.get("kid"))
    signing_key = _signing_key(jwks, header.get("kid"))

    try:
        claims = jwt.decode(
            token,
            signing_key,
            # Pinned, not read from the header: an attacker-chosen `alg` is how
            # a verifier gets talked into treating a public key as an HMAC
            # secret, or into skipping the signature altogether.
            algorithms=["RS256"],
            issuer=provider.issuers,
            leeway=CLOCK_SKEW_SECONDS,
            options={
                # Audience is checked below against a list of accepted values,
                # any one of which may match.
                "verify_aud": False,
                "require": ["exp", "iat", "iss", "sub"],
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_iss": True,
            },
        )
    except PyJWTError as exc:
        reason = (
            "expired_token" if isinstance(exc, jwt.ExpiredSignatureError) else "invalid_signature"
        )
        raise FederatedCredentialError(reason, str(exc)) from exc

    presented = _token_audiences(claims)
    if not set(presented) & set(audiences):
        raise FederatedCredentialError(
            "audience_mismatch", f"presented={presented} expected={audiences}"
        )

    subject = str(claims.get(provider.subject_claim) or "").strip()
    if not subject:
        raise FederatedCredentialError("missing_subject", f"claim={provider.subject_claim}")

    if provider.validate is not None:
        provider.validate(claims)

    return claims


def verify_subject_token(token: str) -> dict:
    """Verify a federated subject token from any supported provider."""
    try:
        unverified = jwt.decode(token, options={"verify_signature": False})
    except PyJWTError as exc:
        raise FederatedCredentialError("malformed_token", str(exc)) from exc

    providers = _BY_ISSUER.get(unverified.get("iss"))
    if not providers:
        raise FederatedCredentialError("unknown_issuer", f"iss={unverified.get('iss')}")

    return verify_token(token, providers[0])


# Binding storage -----------------------------------------------------------


def federation_key(provider: str, subject: str) -> str:
    """The indexed lookup key for a binding.

    One packed field rather than `provider == x AND subject == y`, so the
    lookup is a single equality filter needing only a single-field index
    rather than a composite one. The provider is in the key because subjects
    are only unique within one - two providers could both mint numeric ids,
    and a GitHub repository id must never match a Google service account that
    happens to share the digits.

    **That index still has to exist.** Firestore creates single-field indexes
    automatically, but they are COLLECTION-scoped, while `find_credential`
    queries the `auth_tokens` collection *group* - which needs a
    COLLECTION_GROUP-scoped index on this field, created by hand. Without it
    every federated exchange fails with FailedPrecondition rather than a 401.
    An earlier version of this comment claimed the automatic index covered it;
    it does not, and production 500d on the first real exchange until the
    index was added.

    Firestore index config is not checked into any repo in this fleet, so a
    new environment needs one created before this grant works at all - the
    same footnote control.opteryx's `find_existing_membership` carries about
    its own collection-group query, for the same reason.
    """
    return f"{provider}:{subject}"


def register_credential(
    client_id: str,
    provider_name: str,
    subject: str,
    *,
    label: Optional[str] = None,
    constraints: Optional[dict] = None,
    audience: Optional[str] = None,
    expires_in_days: Optional[int] = None,
    scopes: Optional[list[str]] = None,
    permissions: Optional[list[list[str]]] = None,
) -> tuple[str, dict]:
    """Register a workload as a credential for `client_id`.

    Args:
        client_id: Client the workload authenticates as
        provider_name: "github", "github-org" or "google"
        subject: The provider's immutable identifier - a GitHub numeric
            repository id, a GitHub numeric organization (or user) id, or a
            Google service account's numeric `sub`
        label: The readable name (`owner/name`, or the service account email),
            stored for humans reading the record. Never matched against,
            because names are recycled and ids are not
        constraints: Claims to pin exactly, from the provider's
            `constraint_claims` - e.g. `{"job_workflow_ref": "..."}`
        audience: Optional audience this binding additionally requires, for a
            service that accepts several
        expires_in_days: Days until the binding lapses (max 365), or None to
            never expire
        scopes: Optional list of allowed scopes
        permissions: Optional list of [pattern, role] tuples

    Returns:
        tuple of (credential_id, credential_metadata)
    """
    provider = PROVIDERS.get(provider_name)
    if provider is None:
        raise ValueError(f"unknown provider '{provider_name}'; expected one of {sorted(PROVIDERS)}")

    subject = str(subject).strip()
    if not provider.subject_pattern.match(subject):
        raise ValueError(f"subject must be {provider.subject_description}")

    constraints = {key: value for key, value in (constraints or {}).items() if value}
    unknown = set(constraints) - provider.constraint_claims
    if unknown:
        # A pin on a claim the provider never issues would silently never
        # match, which looks exactly like a binding that does not work.
        raise ValueError(
            f"{provider.name} bindings cannot pin {sorted(unknown)}; "
            f"available: {sorted(provider.constraint_claims)}"
        )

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
        "type": f"{provider.name}-oidc",
        "provider": provider.name,
        "federation_key": federation_key(provider.name, subject),
        "subject": subject,
        "label": label,
        "constraints": constraints,
        "audience": audience,
        "created_at": now,
        "expires_at": expires_at,
        "scopes": scopes or [],
        "permissions": permissions or [],
        "last_used_at": None,
    }

    db = _get_accounts_firestore_client()
    auth_token_ref(db, client_id, cred_id).set(metadata)

    return cred_id, metadata


def _binding_matches(data: dict, claims: dict, provider: Provider) -> bool:
    """Whether a stored binding accepts these verified claims."""
    if data.get("provider") != provider.name:
        return False

    expires_at = data.get("expires_at")
    if isinstance(expires_at, datetime.datetime) and expires_at < _now():
        return False

    for claim, expected in (data.get("constraints") or {}).items():
        if claims.get(claim) != expected:
            return False

    pinned_audience = data.get("audience")
    if pinned_audience and pinned_audience not in _token_audiences(claims):
        return False

    return True


def _matching_bindings(db, provider: Provider, claims: dict) -> list:
    """The bindings of one provider that accept these claims."""
    subject = str(claims.get(provider.subject_claim) or "").strip()
    if not subject:
        return []

    from google.api_core.exceptions import FailedPrecondition
    from google.cloud.firestore import FieldFilter

    query = db.collection_group(AUTH_TOKENS).where(
        filter=FieldFilter("federation_key", "==", federation_key(provider.name, subject))
    )

    candidates = []
    try:
        for doc in query.stream():
            data = doc.to_dict() or {}
            if _binding_matches(data, claims, provider):
                candidates.append((doc, data))
    except FailedPrecondition:
        # Deliberately not converted to a 401. This is a missing index, not a
        # caller who failed to authenticate, and dressing it up as an auth
        # failure sends whoever debugs it looking at the token. Logged as its
        # own line so the cause is readable rather than being the last frame
        # of a traceback - see `federation_key` for the index it wants.
        logger.error(
            f"find_credential: the COLLECTION_GROUP index on {AUTH_TOKENS}."
            "federation_key is missing - no federated authentication can "
            "succeed until it is created"
        )
        raise
    return candidates


def _owner(doc) -> str:
    """The client a binding document belongs to: `clients/{client_id}/auth_tokens/{id}`."""
    return doc.reference.parent.parent.id


def find_credential(
    claims: dict, client_id: Optional[str] = None
) -> Optional[tuple[str, str, dict]]:
    """Resolve verified claims to the binding that accepts them.

    Returns (client_id, credential_id, credential_metadata), or None when the
    workload has no binding or none of its bindings match.

    Every kind of binding the issuer offers is looked up (for GitHub, the
    repository's and the owning org's). With `client_id`, only that client's
    bindings count. Without it, the matching bindings must all belong to one
    client, or the exchange is refused (`ambiguous_binding`).

    The refusal is the point. Repository and org ids are public, so anyone can
    register a binding for somebody else's repository or org on their own
    client. If the most specific or most pinned binding simply won, such a
    binding could take over that workload's token, and its uploads would land
    in the stranger's account. Refusing turns that into a visible failure, and
    a caller that names its client is never affected.

    Among one client's bindings, a repository binding beats an org binding,
    and then the binding with the most pins wins: those are the records its
    owner deliberately narrowed, so their scopes and permissions apply.
    """
    providers = _BY_ISSUER.get(claims.get("iss"))
    if not providers:
        return None

    db = _get_accounts_firestore_client()
    candidates = []
    for rank, provider in enumerate(providers):
        for doc, data in _matching_bindings(db, provider, claims):
            candidates.append((rank, doc, data))

    if client_id:
        wanted = client_id.lower()
        candidates = [c for c in candidates if _owner(c[1]).lower() == wanted]

    if not candidates:
        return None

    owners = sorted({_owner(doc) for _, doc, _ in candidates})
    if len(owners) > 1:
        raise FederatedCredentialError(
            "ambiguous_binding",
            f"bindings on {len(owners)} clients match; the caller must name one with client_id",
        )

    candidates.sort(key=lambda c: (c[0], -len(c[2].get("constraints") or {})))
    _, doc, data = candidates[0]

    try:
        doc.reference.update({"last_used_at": _now()})
    except Exception:
        pass  # Non-critical

    return _owner(doc), doc.id, data


def revoke_credential(client_id: str, cred_id: str) -> bool:
    """Revoke a federated binding by deleting its document.

    Bindings live in the same collection as PATs, so
    `client_credentials.revoke_credential` does the same job; this exists so a
    caller working with bindings does not have to reach into the PAT module.
    """
    from app.client_credentials import revoke_credential as _revoke

    return _revoke(client_id, cred_id)
