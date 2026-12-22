import hmac
import os
import time
from functools import lru_cache
from typing import TYPE_CHECKING
from typing import Optional

from fastapi import HTTPException
from opteryx_shared_services.logging import get_logger

from app import secret_store
from opteryx_shared_services.config import get_config
from app.firestore_paths import client_ref
from app.policies import fetch_policies_for_principal
from app.policies import refuse_anonymous_subject

if TYPE_CHECKING:  # pragma: no cover - import only for typing
    from google.cloud import firestore  # type: ignore

logger = get_logger()
logger.setLevel(5)

ACCESS_TOKEN_EXPIRATION_MINUTES = 5
ACCESS_TOKEN_EXPIRATION_SECONDS = ACCESS_TOKEN_EXPIRATION_MINUTES * 60


def _detect_project() -> Optional[str]:
    project = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if project:
        return project
    try:
        import google.auth

        _, proj = google.auth.default()
        if proj:
            return proj
    except Exception:
        pass
    return None


_CLIENT_CACHE: dict = {}


# Resolved per use, not at import. A module-level constant is evaluated
# once at startup and then frozen for the life of the process, so config
# changes would never reach it without a redeploy.
def _client_cache_ttl() -> int:
    return int(get_config("CLIENT_CACHE_TTL", "60"))


_FIRESTORE_CLIENT: Optional["firestore.Client"] = None
_FIRESTORE_CATALOGS_CLIENT: Optional["firestore.Client"] = None
_FIRESTORE_CLIENTS_CLIENT: Optional["firestore.Client"] = None


@lru_cache(maxsize=1)
def _get_firestore_client():
    """Return a cached Firestore client to avoid recreating gRPC channels per request."""
    global _FIRESTORE_CLIENT
    if _FIRESTORE_CLIENT is not None:
        return _FIRESTORE_CLIENT

    from google.cloud import firestore  # type: ignore

    project = _detect_project()
    database = get_config("CLIENTS_FIRESTORE_DATABASE", "(default)")
    logger.info(f"_get_firestore_client: resolved GCP project={project}, database={database}")
    _FIRESTORE_CLIENT = (
        firestore.Client(project=project, database=database)
        if project
        else firestore.Client(database=database)
    )
    return _FIRESTORE_CLIENT


@lru_cache(maxsize=1)
def _get_firestore_catalogs_client():
    """Return a cached Firestore client for the catalog database (`FIRESTORE_DATABASE`)."""
    global _FIRESTORE_CATALOGS_CLIENT
    if _FIRESTORE_CATALOGS_CLIENT is not None:
        return _FIRESTORE_CATALOGS_CLIENT

    from google.cloud import firestore  # type: ignore

    project = _detect_project()
    database = get_config("FIRESTORE_DATABASE", "catalogs")
    logger.info(f"_get_firestore_catalogs_client: resolved GCP project={project}, database={database}")
    _FIRESTORE_CATALOGS_CLIENT = (
        firestore.Client(project=project, database=database)
        if project
        else firestore.Client(database=database)
    )
    return _FIRESTORE_CATALOGS_CLIENT


@lru_cache(maxsize=1)
def _get_accounts_firestore_client():
    """Return a cached Firestore client for the `accounts` domain: the
    `clients` root (account records and their `identities`/`auth_tokens`/
    `refresh_tokens` subcollections - see `app.firestore_paths`) AND
    `billing_accounts`/its `members` subcollection - the planned layout moves
    both into one `accounts` database (`clients` -> `accounts/principals`,
    `billing_accounts` -> `accounts/billing`), so one client serves both here
    too.

    Reads the `CLIENTS_FIRESTORE_DATABASE` config value (default
    `"(default)"`, today's database) so that future move is a config flip,
    not a code change - the code already speaks to whichever database the
    config names.

    Deliberately a separate client from `_get_firestore_client()`, which
    keeps serving the OAuth authorization-code and refresh-token collections:
    those are not part of this move and must keep resolving to `(default)`
    regardless of where `accounts` ends up.
    """
    global _FIRESTORE_CLIENTS_CLIENT
    if _FIRESTORE_CLIENTS_CLIENT is not None:
        return _FIRESTORE_CLIENTS_CLIENT

    from google.cloud import firestore  # type: ignore

    project = _detect_project()
    database = get_config("CLIENTS_FIRESTORE_DATABASE", "(default)")
    logger.info(
        f"_get_accounts_firestore_client: resolved GCP project={project}, database={database}"
    )
    _FIRESTORE_CLIENTS_CLIENT = (
        firestore.Client(project=project, database=database)
        if project
        else firestore.Client(database=database)
    )
    return _FIRESTORE_CLIENTS_CLIENT


MEMBERS_COLLECTION_GROUP = "members"


def _lookup_billing_membership(identity: str) -> Optional[dict]:
    """Look up `identity`'s active billing_accounts membership, if any.

    billing.opteryx owns the `billing_accounts/{account_id}/members/{identity}`
    schema (see billing.opteryx's `app/billing_accounts.py::find_existing_membership`,
    which this mirrors) - a user belongs to at most one billing account,
    enforced there via a Firestore collection-group query across every
    account's `members` subcollection. This queries the same collection
    group for a `status == "active"` row (a `pending` invite doesn't count -
    the age gate/billing account only apply once accepted).

    billing_accounts and clients are planned to share one `accounts` database
    (`_get_accounts_firestore_client()`, `CLIENTS_FIRESTORE_DATABASE`) -
    authenticate.opteryx and billing.opteryx are deployed into the same GCP
    project (both resolve `_detect_project()` the same way, no service sets
    an explicit override; see docs/design/api-v2.md in billing.opteryx for
    the fleet-wide precedent of policy.opteryx reading a second database
    directly rather than calling out over HTTP), so no new client or project
    override is needed here beyond what `clients` already uses.

    No membership - or only a `pending` one - is a normal, common case (a
    brand-new identity, or one that hasn't accepted an invite yet), not an
    error: returns `None`, and callers should treat that as the free-plan
    default rather than raising. A transient Firestore failure is treated
    the same way (logged, not raised) - the same fail-open pattern already
    used for the policy-fetch call in `create_access_token`/
    `create_user_access_token` below, so a billing lookup hiccup can't take
    down authentication.
    """
    try:
        db = _get_accounts_firestore_client()
        query = (
            db.collection_group(MEMBERS_COLLECTION_GROUP)
            .where("identity", "==", identity)
            .where("status", "==", "active")
            .limit(1)
        )
        docs = list(query.stream())
    except Exception as exc:
        logger.warning(
            f"_lookup_billing_membership: query failed - identity={identity}, error={exc}"
        )
        return None

    if not docs:
        return None

    doc = docs[0]
    data = doc.to_dict() or {}
    data["_account_id"] = doc.reference.parent.parent.id
    return data


def _invalidate_client_record(client_id: str) -> None:
    """Drop `client_id` from the client-record cache.

    `_get_client_record` caches for a TTL, which is fine while records only
    ever change out of band. Service accounts now have fields a user edits and
    immediately expects to see - a contact, a description - and a read-through
    of a stale cache would show the edit failing for as long as the TTL lasts.
    Writers call this; nothing else needs to know the cache exists.
    """
    _CLIENT_CACHE.pop(client_id, None)


def _lookup_membership_in_account(identity: str, account_id: str) -> Optional[dict]:
    """`identity`'s active membership, but only if it is in `account_id`.

    A user belongs to at most one billing account, so this is
    `_lookup_billing_membership` plus an assertion about which one - the check
    behind "the contact has to be someone on this account". Returns None both
    for a non-member and for a member of some other account; the caller wants
    the same refusal either way, and distinguishing them would leak which
    identities belong to accounts the caller cannot see.
    """
    membership = _lookup_billing_membership(identity)
    if not membership or membership.get("_account_id") != account_id:
        return None
    return membership


def _list_billing_admins(account_id: str) -> list[str]:
    """Every active billing_admin on `account_id`.

    The fallback for a service account whose contact is no longer a member.
    Removal is supposed to be blocked while someone is still a contact (see
    control.opteryx's remove_member), but that block is a check, not an
    invariant - it can be bypassed by a direct write, a race, or a record that
    predates it. So the read path never trusts it: no valid contact means the
    account's admins are the contact, which is always answerable.
    """
    try:
        db = _get_accounts_firestore_client()
        query = (
            db.collection("billing_accounts")
            .document(account_id)
            .collection(MEMBERS_COLLECTION_GROUP)
            .where("role", "==", "billing_admin")
            .where("status", "==", "active")
        )
        docs = list(query.stream())
    except Exception as exc:
        logger.warning(f"_list_billing_admins: query failed - account_id={account_id}, error={exc}")
        return []

    admins = []
    for doc in docs:
        identity = (doc.to_dict() or {}).get("identity") or doc.id
        if identity:
            admins.append(identity)
    return sorted(admins)


def _get_client_record(client_id: str) -> Optional[dict]:
    now = time.time()
    entry = _CLIENT_CACHE.get(client_id)
    if entry and now - entry[1] < _client_cache_ttl():
        return entry[0]

    db = _get_accounts_firestore_client()

    doc = client_ref(db, client_id).get()
    if doc.exists:
        data = doc.to_dict()
        _CLIENT_CACHE[client_id] = (data, now)
        return data


def _billing_identity_for(identity: str) -> str:
    """Whose billing account pays for `identity`'s usage.

    A service account holds no membership of its own: it is billed to the
    human who owns it. That is also what makes "service accounts require a
    billing account" enforceable rather than aspirational - there is no way
    to hold one whose usage bills nobody, and moving the owner to a different
    billing account moves its service accounts with them, with nothing to
    migrate.

    For every other principal this is the identity itself.
    """
    from app.service_accounts import is_service_account

    record = _get_client_record(identity)
    if is_service_account(record):
        return record.get("owner") or identity

    return identity


def _require_admin(token: Optional[str]) -> None:
    # Try to read the admin token from GCP Secret Manager path; detect project dynamically
    admin_token = None
    if not admin_token:
        try:
            admin_token = secret_store.get_secret_value("sudo-password")
        except Exception:
            admin_token = None
    if not admin_token:
        raise HTTPException(status_code=403, detail="admin actions not permitted")
    if not token or not hmac.compare_digest(str(token), str(admin_token)):
        raise HTTPException(status_code=403, detail="invalid admin token")


def get_authenticated_subject(authorization: Optional[str]) -> str:
    """Validate a bearer JWT and return the caller's subject (client_id).

    Raises HTTPException(401) if the token is missing, malformed, or invalid.
    """
    return get_authenticated_claims(authorization)["sub"]


def get_authenticated_claims(authorization: Optional[str]) -> dict:
    """Validate a bearer JWT and return its claims.

    Raises HTTPException(401) if the token is missing, malformed, or invalid.
    """
    import jwt

    from app.keys import public_jwk_for_date
    from app.keys import verification_key
    from app.validation import validate_kid

    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_token"',
                "X-Auth-Reason": "missing_bearer_token",
            },
        )

    token = authorization.split(" ", 1)[1]

    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        validate_kid(kid)
        pub_pem = verification_key(public_jwk_for_date(kid))
        claims = jwt.decode(token, pub_pem, algorithms=["RS256"], audience="opteryx")
        claims["sub"]  # a token that names nobody is invalid
        return claims
    except HTTPException:
        raise
    except Exception as e:
        error_msg = str(e).lower()
        if "expired" in error_msg:
            raise HTTPException(
                status_code=401,
                detail="authentication failed",
                headers={
                    "WWW-Authenticate": 'Bearer error="invalid_token", error_description="The access token expired"',
                    "X-Auth-Reason": "token_expired",
                },
            )
        raise HTTPException(
            status_code=401,
            detail="authentication failed",
            headers={
                "WWW-Authenticate": 'Bearer error="invalid_token"',
                "X-Auth-Reason": "invalid_token",
            },
        )


def _entitlements_for_token(client_rec: dict, client_id: str, sub: str) -> list:
    """Whose entitlements a token carries: the person's, or the client's.

    A token minted for a client acting as itself (client credentials) carries
    that client's entitlements. A token minted through an OAuth client for a
    person who signed in (authorization code, refresh) has two parties, and
    which one's entitlements it carries is a decision about trust:

    - A FIRST-PARTY client - one of our own pages, marked `first_party: true`
      on its record by app/scripts/create_oauth_client.py - carries the
      PERSON's, the same as their Studio sign-in does. Without this an admin
      signed in to fieldnotes reads platform data as if they were not one,
      since odata decides `data_admin` from this claim alone.
    - Any other client carries its own, as before: a third-party integration a
      person authorises does not act with their admin rights.

    Only `entitlement`. Scope stays the client's (it is the OAuth grant), and
    policies and billing already follow the subject.
    """
    if sub != client_id and client_rec.get("first_party") is True:
        person = _get_client_record(sub) or {}
        # A suspended or disabled person's rights do not ride along.
        if person.get("status", "active") != "active":
            return []
        return list(person.get("entitlements", []))
    return list(client_rec.get("entitlements", []))


def create_access_token(
    client_id: str,
    base_url: str,
    policies: Optional[list[list[str]]] = None,
    subject: Optional[str] = None,
    include_wildcard: bool = False,
    session_id: Optional[str] = None,
    sudo_until: Optional[int] = None,
) -> tuple[str, str]:
    """Create a JWT access token for a client.

    Args:
        client_id: Client identifier (for fetching scope/entitlement)
        base_url: Token issuer base URL
        policies: Optional list of [role, pattern] pairs for embedded authorization
        subject: Optional subject (username) - if not provided, uses client_id
        include_wildcard: pass True for interactive browser-session logins so
            wildcard-principal ("*") grants reach this human's token, same as
            create_user_access_token. Leave False for client_credentials/service
            callers - see fetch_policies_for_principal's own docstring for why.
        session_id: the sign-in session (refresh token `jti`) this token is
            minted from, as the `sid` claim. Only for a person's own browser
            session: having one is what lets a token enter sudo mode.
        sudo_until: when that session's sudo mode ends (epoch seconds), if it is
            in sudo mode - see app/sudo.py.

    Returns:
        tuple of (token, kid)
    """
    from datetime import datetime
    from datetime import timedelta
    from datetime import timezone

    import jwt

    rec = _get_client_record(client_id)
    if not rec:
        logger.warning(f"create_access_token: client record not found - client_id={client_id}")
        raise HTTPException(
            status_code=401,
            detail="client not found",
            headers={"WWW-Authenticate": 'Bearer error="invalid_client"'},
        )

    status = rec.get("status", "active")
    if status != "active":
        logger.warning(
            f"create_access_token: client status not active - client_id={client_id}, status={status}"
        )
        raise HTTPException(
            status_code=403, detail=f"account status '{status}' does not permit authentication"
        )

    now = datetime.now(timezone.utc)
    use_date = now.date()
    kid = __import__("app.keys", fromlist=["ensure_key_for_date"]).ensure_key_for_date(use_date)

    private_pem = __import__(
        "app.keys", fromlist=["get_private_pem_for_date"]
    ).get_private_pem_for_date(kid)
    if not private_pem:
        raise HTTPException(status_code=500, detail="signing key not available")

    # Use subject if provided, otherwise use client_id
    sub = subject or client_id
    refuse_anonymous_subject(sub)

    # Ensure policies are populated: if caller didn't supply policies, fetch from policy store
    if policies is None:
        try:
            db = _get_firestore_catalogs_client()
            policies = fetch_policies_for_principal(
                db=db, principal=sub, include_wildcard=include_wildcard
            )
            if not policies:
                logger.info(
                    f"create_access_token: no policies found for principal={sub}, client_id={client_id}"
                )
        except Exception as exc:
            logger.warning(
                f"create_access_token: failed to fetch policies for principal={sub}, client_id={client_id}, error={exc}"
            )
            policies = []

    exp = now + timedelta(minutes=ACCESS_TOKEN_EXPIRATION_MINUTES)

    # Who pays for this caller's usage, as its own claim. Deliberately NOT `scope`:
    # `scope` is an OAuth permission list (register.opteryx validates it as comma-
    # separated permission words and writes values like "read,write"), and reusing it
    # as a tenant identity billed every self-service user to whatever happened to be
    # in there. Sourced from the billing_accounts membership collection group, not a
    # cached field on the client record - see `_lookup_billing_membership`. No active
    # membership is the free-plan default (`billing_account: null`), not an error -
    # the previous `rec.get("billing_account") or sub` self-billing fallback is gone;
    # billing_accounts membership is the only source of truth now.
    # `billing_role` ("billing_admin" | "member") rides along off the same
    # membership row - no extra read. It's for cheap read-side decisions
    # (e.g. a UI hiding account-admin controls); it is NOT an enforcement
    # substitute. Roles change mid-token-lifetime, so billing.opteryx keeps
    # re-reading the member doc per request in its own `_require_billing_admin`
    # rather than trusting this claim.
    membership = _lookup_billing_membership(_billing_identity_for(sub))
    billing_account = membership.get("_account_id") if membership else None
    billing_eligible_at = membership.get("eligible_at") if membership else None
    billing_role = membership.get("role") if membership else None

    entitlement = ",".join(_entitlements_for_token(rec, client_id, sub))

    payload = {
        "sub": sub,
        "iss": base_url,
        "aud": "opteryx",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "scope": ",".join(rec.get("scopes", [])),
        "billing_account": billing_account,
        "billing_eligible_at": billing_eligible_at,
        "billing_role": billing_role,
        "entitlement": entitlement,
        "policies": policies or [],
    }
    if session_id:
        payload["sid"] = session_id
        if sudo_until and sudo_until > now.timestamp():
            payload["sudo_until"] = sudo_until

    token = jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
    return token, kid


def create_user_access_token(
    username: str,
    policies: Optional[list[list[str]]] = None,
    lifetime_seconds: int = ACCESS_TOKEN_EXPIRATION_SECONDS,
) -> str:
    """Create a JWT access token for a username (for refresh flow).

    Args:
        username: User identifier
        policies: Optional list of [pattern, role] pairs for embedded authorization
        lifetime_seconds: Token lifetime (default 5 minutes)

    Returns:
        access_token JWT
    """
    from datetime import datetime
    from datetime import timedelta
    from datetime import timezone

    import jwt

    refuse_anonymous_subject(username)

    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=lifetime_seconds)
    use_date = now.date()
    kid = __import__("app.keys", fromlist=["ensure_key_for_date"]).ensure_key_for_date(use_date)

    private_pem = __import__(
        "app.keys", fromlist=["get_private_pem_for_date"]
    ).get_private_pem_for_date(kid)
    if not private_pem:
        logger.error(
            f"create_user_access_token: signing key not available - kid={kid}, username={username}"
        )
        raise HTTPException(status_code=500, detail="signing key not available")

    # Ensure policies are populated for the user when not provided
    if policies is None:
        try:
            db = _get_firestore_catalogs_client()
            # A human user, so wildcard-principal policies apply here. The
            # client_credentials paths deliberately do not opt in.
            policies = fetch_policies_for_principal(
                db=db, principal=username, include_wildcard=True
            )
            if not policies:
                logger.info(f"create_user_access_token: no policies found for principal={username}")
        except Exception as exc:
            logger.warning(
                f"create_user_access_token: failed to fetch policies for username={username}, error={exc}"
            )
            policies = []

    # Mirror create_access_token(): pull scope/entitlement off the same
    # client record so user-issued tokens carry them too. This was
    # previously omitted here, so tokens from this (refresh/PAT) flow never
    # carried entitlements (e.g. data_admin) even when the record had them.
    rec = _get_client_record(username) or {}
    scope = ",".join(rec.get("scopes", []))
    entitlement = ",".join(rec.get("entitlements", []))
    # See create_access_token(): billing account is its own claim, never `scope`,
    # and is sourced from billing_accounts membership, not a cached record field -
    # see `_lookup_billing_membership`. No active membership (common for OAuth
    # sign-ins and brand-new identities) means `billing_account: null`, the
    # free-plan default - not a self-billing fallback.
    # See create_access_token() for why `billing_role` is advisory-only.
    membership = _lookup_billing_membership(_billing_identity_for(username))
    billing_account = membership.get("_account_id") if membership else None
    billing_eligible_at = membership.get("eligible_at") if membership else None
    billing_role = membership.get("role") if membership else None

    payload = {
        "sub": username,
        "iss": "https://authenticate.opteryx.app",
        "aud": "opteryx",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "token_type": "access",
        "scope": scope,
        "billing_account": billing_account,
        "billing_eligible_at": billing_eligible_at,
        "billing_role": billing_role,
        "entitlement": entitlement,
        "policies": policies or [],
    }

    token = jwt.encode(payload, private_pem, algorithm="RS256", headers={"kid": kid})
    return token


__all__ = [
    "_get_client_record",
    "_get_firestore_client",
    "_get_firestore_catalogs_client",
    "_lookup_billing_membership",
    "_lookup_membership_in_account",
    "_list_billing_admins",
    "_invalidate_client_record",
    "_billing_identity_for",
    "_detect_project",
    "get_authenticated_claims",
    "get_authenticated_subject",
    "create_access_token",
    "create_user_access_token",
    "ACCESS_TOKEN_EXPIRATION_MINUTES",
    "ACCESS_TOKEN_EXPIRATION_SECONDS",
]
