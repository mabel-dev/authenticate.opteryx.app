from __future__ import annotations

from typing import List


def fetch_policies_for_principal(db=None, principal: str = None) -> List[list]:
    """Fetch policies for a principal from Firestore collection group `access`.

    Returns a list of tuples: [doc_id, role, pattern].
    """
    if db is None:
        # Import locally to avoid circular import with app.core
        from app.core import _get_firestore_catalogs_client

        db = _get_firestore_catalogs_client()

    policies: list[list] = []
    try:
        from google.cloud.firestore import FieldFilter

        q = db.collection_group("access").where(filter=FieldFilter("principal", "==", principal))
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
