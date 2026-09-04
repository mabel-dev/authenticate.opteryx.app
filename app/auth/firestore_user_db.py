"""Firestore-backed user database for FastAPI Users.

Stores users in the `users` collection. OAuth provider links are embedded in the
`providers` array on the user document to satisfy BaseOAuthAccountMixin.

UNUSED, AND POINTING AT A DELETED COLLECTION. Its only importer is
`app/auth/manager.py`, which no mounted router pulls in (see
`app/routes/__init__.py`), so nothing in the request path reaches this class
and it appears never to have written a document in production: `users` held
only the refresh-token sessions, keyed by username.

The `users` collection has been deleted. Accounts now live at
`clients/{client_id}` and sessions at `clients/{client_id}/refresh_tokens/{jti}`
(see `app/firestore_paths.py`). Note that this class also keys by `uuid4()`
rather than by the `client_id` the rest of the service uses. Do not wire it up
again without porting it onto `app.firestore_paths` and reconciling that.
"""

from __future__ import annotations

import uuid
from typing import Any
from typing import Dict
from typing import Optional

from app.auth.models import User
from app.core import _get_accounts_firestore_client


class FirestoreUserDatabase:
    def __init__(self, collection_name: str = "users") -> None:
        self.collection_name = collection_name
        self._db = _get_accounts_firestore_client()

    # Firestore helpers -------------------------------------------------
    def _collection(self):
        return self._db.collection(self.collection_name)

    def _doc_ref(self, user_id: uuid.UUID):
        return self._collection().document(str(user_id))

    # BaseUserDatabase implementation ----------------------------------
    async def get(self, id: uuid.UUID) -> Optional[User]:
        doc = self._doc_ref(id).get()
        if not doc.exists:
            return None
        data = doc.to_dict() or {}
        data["id"] = uuid.UUID(str(id))
        return User.parse_obj(data)

    async def get_by_email(self, email: str) -> Optional[User]:
        docs = list(self._collection().where("email", "==", email.lower()).limit(1).stream())
        if not docs:
            return None
        data = docs[0].to_dict() or {}
        data["id"] = uuid.UUID(str(docs[0].id))
        return User.parse_obj(data)

    async def get_by_oauth_account(self, oauth: str, account_id: str) -> Optional[User]:
        # providers is an array of {provider: str, account_id: str}
        docs = list(
            self._collection()
            .where("providers", "array_contains", {"provider": oauth, "account_id": account_id})
            .limit(1)
            .stream()
        )
        if not docs:
            return None
        data = docs[0].to_dict() or {}
        data["id"] = uuid.UUID(str(docs[0].id))
        return User.parse_obj(data)

    async def create(self, user: User | dict) -> User:
        # Support both dicts (fastapi-users default) and User models
        if isinstance(user, dict):
            payload = dict(user)  # copy
            payload["email"] = payload.get("email", "").lower()
            doc_id = payload.get("id") or str(uuid.uuid4())
            payload["id"] = str(doc_id)
            self._collection().document(str(doc_id)).set(payload)
            # Use Pydantic v2 model validation; keep extra fields (like hashed_password) available
            try:
                return User.model_validate(payload)
            except Exception:
                # Fallback for older pydantic versions
                return User.parse_obj(payload)

        # For User model instances
        user.email = user.email.lower()
        self._doc_ref(user.id).set(user.dict(exclude_none=True))
        return user

    async def update(self, user: User) -> User:
        # Pydantic model -> dict
        payload: Dict[str, Any] = user.dict(exclude_none=True)
        self._doc_ref(user.id).set(payload, merge=True)
        return user

    async def delete(self, user: User) -> None:
        self._doc_ref(user.id).delete()
