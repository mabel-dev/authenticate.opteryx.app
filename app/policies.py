from __future__ import annotations

from typing import List

from opteryx_shared_services.logging import get_logger

logger = get_logger()

WILDCARD_PRINCIPAL = "*"

# The principal a policy names to publish data to anyone with an internet
# connection. Must equal `opteryx_access.ANONYMOUS_PRINCIPAL`, the name the
# engine and odata read as "no identity". Its policies are added to EVERY token
# minted here -- users and service accounts alike, unlike the wildcard above --
# because what the open internet may read, anyone signed in may read too. odata
# reads the same rows for tokenless callers; it is the only service that serves
# a request without a token.
#
# "anonymous" names nobody, so no token is ever minted with it as subject (see
# `refuse_anonymous_subject`).
ANONYMOUS_PRINCIPAL = "anonymous"

# What an anonymous policy may confer. `opteryx_access.grants` refuses to issue
# anything else, and the engine refuses an anonymous caller every action but
# READ; a row that says otherwise was written around both, and is dropped here
# rather than handed to every account on the platform.
ANONYMOUS_ROLE = "reader"


def refuse_anonymous_subject(subject: str) -> None:
    """Raise if `subject` is `ANONYMOUS_PRINCIPAL`: it names nobody, so no token is minted for it."""
    if (subject or "").strip().lower() == ANONYMOUS_PRINCIPAL:
        from fastapi import HTTPException

        logger.warning("refusing to mint a token for the reserved principal 'anonymous'")
        raise HTTPException(
            status_code=403,
            detail=f"{ANONYMOUS_PRINCIPAL!r} is reserved and cannot authenticate",
        )


# Must stay in sync with control.opteryx's own create/update validation
# (app/models/policy.py: ROLES) and with `opteryx_access.roles.ROLES`, the list
# the engine actually enforces — those are the only other places role strings are
# gated before landing in this Firestore collection. Enforced again here because
# this function is the sole path by which policies reach every minted token: a
# bad role written some other way must not be embedded silently.
#
# No `admin`: it is a BILLING role, never a data role. Embedding it in tokens
# meant the data plane received a role `ACTION_ROLES` has no entry for, which
# authorised nothing while reading as though it authorised everything. Any
# `admin` row still in Firestore is now dropped here rather than minted into a
# token — which matches what the engine already did with it.
VALID_ROLES = {"owner", "writer", "reader"}


def fetch_policies_for_principal(
    db=None, principal: str = None, include_wildcard: bool = False
) -> List[list]:
    """Fetch policies for a principal from Firestore collection group `access`.

    Always includes the policies issued to `ANONYMOUS_PRINCIPAL` (reader rows
    only): every token carries what the open internet can read.

    Args:
        principal: the principal to fetch policies for.
        include_wildcard: also return policies written against the wildcard principal
            "*", which grant every *human* user. Off by default so that
            client_credentials/service principals do not pick them up — a service
            account is not "any user", and granting it broad access implicitly is
            exactly the kind of thing nobody would notice. Callers minting user tokens
            opt in explicitly.

    Returns a list of pairs: [role, pattern]. The Firestore doc id is deliberately
    not included - it's an internal policy-store handle nothing downstream can use,
    and every one dropped is bytes off a claim that rides on every request.
    """
    if db is None:
        # Import locally to avoid circular import with app.core
        from app.core import _get_firestore_catalogs_client

        db = _get_firestore_catalogs_client()

    policies: list[list] = []
    try:
        from google.cloud.firestore import FieldFilter

        principals = [principal, ANONYMOUS_PRINCIPAL]
        if include_wildcard:
            principals.append(WILDCARD_PRINCIPAL)
        q = db.collection_group("access").where(
            filter=FieldFilter("principal", "in", list(dict.fromkeys(principals)))
        )
        for doc in q.stream():
            policy_data = doc.to_dict() or {}
            pattern = policy_data.get("pattern")
            role = policy_data.get("role")
            if policy_data.get("principal") == ANONYMOUS_PRINCIPAL and role != ANONYMOUS_ROLE:
                logger.warning(
                    f"fetch_policies_for_principal: skipping policy {doc.id} for "
                    f"principal={ANONYMOUS_PRINCIPAL} - only {ANONYMOUS_ROLE!r} may be "
                    f"issued to it, found role={role!r}"
                )
                continue
            if role not in VALID_ROLES:
                logger.warning(
                    f"fetch_policies_for_principal: skipping policy {doc.id} for "
                    f"principal={principal} - invalid role={role!r}"
                )
                continue
            policies.append([role, pattern])
    except Exception as exc:
        # On error, return empty list; callers should handle logging
        logger.error(
            f"fetch_policies_for_principal: exception querying Firestore - principal={principal} error={exc}"
        )
        return []

    return policies
