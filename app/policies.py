from __future__ import annotations

from typing import List

from opteryx_shared_services.logging import get_logger

logger = get_logger()

WILDCARD_PRINCIPAL = "*"

# Must stay in sync with policy.opteryx's own create/update validation
# (app/routes/v1/access.py: valid_roles) — that's the only other place role
# strings are gated before landing in this Firestore collection. Enforced again
# here because this function is the sole path by which policies reach every
# minted token: a bad role written some other way must not be embedded silently.
VALID_ROLES = {"owner", "admin", "writer", "reader"}


def fetch_policies_for_principal(
    db=None, principal: str = None, include_wildcard: bool = False
) -> List[list]:
    """Fetch policies for a principal from Firestore collection group `access`.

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

        if include_wildcard and principal != WILDCARD_PRINCIPAL:
            q = db.collection_group("access").where(
                filter=FieldFilter("principal", "in", [principal, WILDCARD_PRINCIPAL])
            )
        else:
            q = db.collection_group("access").where(
                filter=FieldFilter("principal", "==", principal)
            )
        for doc in q.stream():
            policy_data = doc.to_dict() or {}
            pattern = policy_data.get("pattern")
            role = policy_data.get("role")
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
