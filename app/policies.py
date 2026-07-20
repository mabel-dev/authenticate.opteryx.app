from __future__ import annotations

from typing import List


WILDCARD_PRINCIPAL = "*"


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

    Returns a list of tuples: [doc_id, role, pattern].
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
            policies.append([doc.id, role, pattern])
    except Exception as exc:
        # On error, return empty list; callers should handle logging
        from app.logging_utils import get_logger

        logger = get_logger()
        logger.error(
            f"fetch_policies_for_principal: exception querying Firestore - principal={principal} error={exc}"
        )
        return []

    return policies
