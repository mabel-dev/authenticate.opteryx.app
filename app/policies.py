from __future__ import annotations

from typing import List
from typing import Optional


def fetch_policies_for_principal(
    db=None, principal: str = None, scopes: Optional[list[str]] = None
) -> List[list]:
    """Fetch policies for a principal from Firestore collection group `access`.

    Returns a list of tuples: [policy_id, pattern, role]. If `scopes` is provided,
    only policies from workspaces listed in `scopes` are included.
    """
    if db is None:
        # Import locally to avoid circular import with app.core
        from app.core import _get_firestore_client

        db = _get_firestore_client()

    policies: list[list] = []
    try:
        q = db.collection_group("access").where("principal", "==", principal)
        for doc in q.stream():
            policy_data = doc.to_dict() or {}
            # Extract workspace from document path (format: /{workspace}/$policies/access/{doc_id})
            path_parts = doc.reference.path.split("/")
            # path_parts[0] is empty (before first /), path_parts[1] is workspace
            workspace = path_parts[1] if len(path_parts) > 1 else None
            if scopes and workspace and workspace not in scopes:
                continue
            pattern = policy_data.get("pattern")
            role = policy_data.get("role")
            policies.append([doc.id, pattern, role])
    except Exception as exc:
        # On error, return empty list; callers should handle logging
        from orso.logging import get_logger

        logger = get_logger()
        logger.error(
            f"fetch_policies_for_principal: exception querying Firestore - principal={principal} error={exc}"
        )
        return []

    return policies
