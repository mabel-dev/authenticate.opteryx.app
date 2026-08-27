"""Single source of truth for Firestore collection paths.

Every account-scoped document hangs off one root, `clients/{client_id}`:

    clients/{client_id}                             account record
    clients/{client_id}/identities/{identity_id}    verified IdP links
    clients/{client_id}/auth_tokens/{cred_id}       PATs / client secrets
    clients/{client_id}/refresh_tokens/{jti}        refresh-token sessions
    clients/{client_id}/notifications/{id}          bell feed (NOTIFICATIONS-DESIGN.md)

This replaces the pre-migration layout, which spread the same account across
three unrelated roots (`auth_clients/{client_id}`, `clients/{client_id}/
credentials/{cred_id}` and `users/{username}/refresh-tokens/{jti}`) keyed by
the same identifier under two different names. The legacy names are kept below
so the migration script and any rollback can still address the old paths;
nothing in the request path should reference them.

Helpers take an explicit `db` so this module stays import-free of `app.core`.
"""

from __future__ import annotations

# Current layout -----------------------------------------------------------
CLIENTS = "clients"
IDENTITIES = "identities"
AUTH_TOKENS = "auth_tokens"
REFRESH_TOKENS = "refresh_tokens"
NOTIFICATIONS = "notifications"

# Pre-migration layout. Referenced only by scripts/migrate_collections.py.
LEGACY_CLIENTS = "auth_clients"
LEGACY_USERS = "users"
LEGACY_CREDENTIALS = "credentials"
LEGACY_REFRESH_TOKENS = "refresh-tokens"


def clients_ref(db):
    """The root collection of client/account records."""
    return db.collection(CLIENTS)


def client_ref(db, client_id: str):
    """The account record for `client_id`."""
    return db.collection(CLIENTS).document(client_id)


def identities_ref(db, client_id: str):
    """Verified IdP identities linked to `client_id`."""
    return client_ref(db, client_id).collection(IDENTITIES)


def auth_tokens_ref(db, client_id: str):
    """PAT / client-secret credentials issued to `client_id`."""
    return client_ref(db, client_id).collection(AUTH_TOKENS)


def auth_token_ref(db, client_id: str, credential_id: str):
    """A single credential belonging to `client_id`."""
    return auth_tokens_ref(db, client_id).document(credential_id)


def notifications_ref(db, client_id: str):
    """The notification feed for `client_id`.

    Every notification is addressed to exactly one account, so this path is
    also the authorization model: a caller can only ever be handed the feed
    under their own client_id. See NOTIFICATIONS-DESIGN.md §2.
    """
    return client_ref(db, client_id).collection(NOTIFICATIONS)


def notification_ref(db, client_id: str, notification_id: str):
    """A single notification belonging to `client_id`."""
    return notifications_ref(db, client_id).document(notification_id)


def refresh_tokens_ref(db, client_id: str):
    """Refresh-token sessions held by `client_id`."""
    return client_ref(db, client_id).collection(REFRESH_TOKENS)


def refresh_token_ref(db, client_id: str, jti: str):
    """A single refresh-token session belonging to `client_id`."""
    return refresh_tokens_ref(db, client_id).document(jti)


__all__ = [
    "CLIENTS",
    "IDENTITIES",
    "AUTH_TOKENS",
    "REFRESH_TOKENS",
    "NOTIFICATIONS",
    "LEGACY_CLIENTS",
    "LEGACY_USERS",
    "LEGACY_CREDENTIALS",
    "LEGACY_REFRESH_TOKENS",
    "clients_ref",
    "client_ref",
    "identities_ref",
    "auth_tokens_ref",
    "auth_token_ref",
    "notifications_ref",
    "notification_ref",
    "refresh_tokens_ref",
    "refresh_token_ref",
]
