from typing import Optional

from app.core import _get_accounts_firestore_client
from app.firestore_paths import client_ref


def get_client_record(client_id: str) -> Optional[dict]:
    db = _get_accounts_firestore_client()
    doc = client_ref(db, client_id).get()
    if doc.exists:
        return doc.to_dict()
    return None
