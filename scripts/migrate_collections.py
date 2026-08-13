#!/usr/bin/env python3
"""Consolidate the three account collections into one `clients` root.

    auth_clients/{client_id}                     -> clients/{client_id}
    auth_clients/{client_id}/identities/{id}     -> clients/{client_id}/identities/{id}
    clients/{client_id}/credentials/{cred_id}    -> clients/{client_id}/auth_tokens/{cred_id}
    users/{username}/refresh-tokens/{jti}        -> clients/{username}/refresh_tokens/{jti}

Copy, never move. Nothing is deleted until `--delete-legacy` is run as a
separate invocation, so the pre-migration code keeps working against the old
paths for as long as you want a rollback.

The copy is idempotent: re-running it overwrites the destination with the
current source, so it can be run once ahead of the outage to move the bulk of
the data and again inside the window to catch the delta.

Usage:
    python scripts/migrate_collections.py --dry-run          # report, write nothing
    python scripts/migrate_collections.py --copy             # copy legacy -> clients
    python scripts/migrate_collections.py --verify           # compare counts
    python scripts/migrate_collections.py --delete-legacy    # destructive, run last

Requires GOOGLE_APPLICATION_CREDENTIALS or ambient GCP credentials with
Firestore read/write on the (default) database.
"""

from __future__ import annotations

import argparse
import sys
from typing import Iterator
from typing import Optional

from google.cloud import firestore  # type: ignore

# Path names are taken from the application module so the two can never drift.
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))

from app.firestore_paths import AUTH_TOKENS  # noqa: E402
from app.firestore_paths import CLIENTS  # noqa: E402
from app.firestore_paths import IDENTITIES  # noqa: E402
from app.firestore_paths import LEGACY_CLIENTS  # noqa: E402
from app.firestore_paths import LEGACY_CREDENTIALS  # noqa: E402
from app.firestore_paths import LEGACY_REFRESH_TOKENS  # noqa: E402
from app.firestore_paths import LEGACY_USERS  # noqa: E402
from app.firestore_paths import REFRESH_TOKENS  # noqa: E402

# Firestore caps a write batch at 500 operations.
BATCH_LIMIT = 400


class Batcher:
    """Accumulates writes and commits them in Firestore-sized batches."""

    def __init__(self, db, dry_run: bool):
        self._db = db
        self._dry_run = dry_run
        self._batch = None if dry_run else db.batch()
        self._pending = 0
        self.written = 0

    def set(self, ref, data: dict) -> None:
        self.written += 1
        if self._dry_run:
            return
        # merge=True so a re-run tops up a destination that a later write
        # (or a previous partial run) has already touched, rather than
        # dropping fields the source no longer carries.
        self._batch.set(ref, data, merge=True)
        self._pending += 1
        if self._pending >= BATCH_LIMIT:
            self.flush()

    def delete(self, ref) -> None:
        self.written += 1
        if self._dry_run:
            return
        self._batch.delete(ref)
        self._pending += 1
        if self._pending >= BATCH_LIMIT:
            self.flush()

    def flush(self) -> None:
        if self._dry_run or self._pending == 0:
            return
        self._batch.commit()
        self._batch = self._db.batch()
        self._pending = 0


def _log(message: str) -> None:
    print(message, flush=True)


def _stream(ref) -> Iterator:
    return ref.stream()


# ---------------------------------------------------------------------------
# copy
# ---------------------------------------------------------------------------


def copy_accounts(db, batcher: Batcher) -> tuple[int, int]:
    """auth_clients/{id} (+ identities) -> clients/{id} (+ identities)."""
    accounts = 0
    identities = 0

    for legacy in _stream(db.collection(LEGACY_CLIENTS)):
        client_id = legacy.id
        target = db.collection(CLIENTS).document(client_id)
        batcher.set(target, legacy.to_dict() or {})
        accounts += 1

        for identity in _stream(legacy.reference.collection(IDENTITIES)):
            batcher.set(target.collection(IDENTITIES).document(identity.id), identity.to_dict() or {})
            identities += 1

    return accounts, identities


def copy_credentials(db, batcher: Batcher) -> int:
    """clients/{id}/credentials/{cred} -> clients/{id}/auth_tokens/{cred}.

    Same parent document, so this is a subcollection rename. The parent docs
    are listed with `list_documents()` rather than `stream()` because the
    pre-migration code never wrote the `clients/{id}` document itself -- the
    parents are phantom, and `stream()` does not return them.
    """
    copied = 0

    for parent in db.collection(CLIENTS).list_documents():
        for cred in _stream(parent.collection(LEGACY_CREDENTIALS)):
            batcher.set(parent.collection(AUTH_TOKENS).document(cred.id), cred.to_dict() or {})
            copied += 1

    return copied


def copy_refresh_tokens(db, batcher: Batcher) -> tuple[int, list[str]]:
    """users/{username}/refresh-tokens/{jti} -> clients/{username}/refresh_tokens/{jti}.

    Every caller of `create_refresh_token` passes the client_id as `username`,
    so the two keyspaces line up. Any username with no matching client record
    is reported rather than silently dropped.

    The orphan check reads the *legacy* account collection, not the target.
    Accounts copied earlier in this same run are still sitting uncommitted in
    the batch, so testing `clients/{username}` here would report every single
    username as an orphan.
    """
    copied = 0
    orphans: list[str] = []

    for parent in db.collection(LEGACY_USERS).list_documents():
        username = parent.id
        tokens = list(_stream(parent.collection(LEGACY_REFRESH_TOKENS)))
        if not tokens:
            continue

        known = (
            db.collection(LEGACY_CLIENTS).document(username).get().exists
            or db.collection(CLIENTS).document(username).get().exists
        )
        if not known:
            orphans.append(username)

        target = db.collection(CLIENTS).document(username)
        for token in tokens:
            batcher.set(target.collection(REFRESH_TOKENS).document(token.id), token.to_dict() or {})
            copied += 1

    return copied, orphans


def run_copy(db, dry_run: bool) -> None:
    batcher = Batcher(db, dry_run)
    mode = "DRY RUN -- no writes" if dry_run else "COPYING"
    _log(f"=== {mode} ===")

    accounts, identities = copy_accounts(db, batcher)
    _log(f"  {LEGACY_CLIENTS}/*                 -> {CLIENTS}/*                  {accounts} accounts")
    _log(f"  {LEGACY_CLIENTS}/*/{IDENTITIES}/*  -> {CLIENTS}/*/{IDENTITIES}/*   {identities} identities")

    credentials = copy_credentials(db, batcher)
    _log(f"  {CLIENTS}/*/{LEGACY_CREDENTIALS}/* -> {CLIENTS}/*/{AUTH_TOKENS}/*  {credentials} credentials")

    refresh, orphans = copy_refresh_tokens(db, batcher)
    _log(f"  {LEGACY_USERS}/*/{LEGACY_REFRESH_TOKENS}/* -> {CLIENTS}/*/{REFRESH_TOKENS}/* {refresh} refresh tokens")

    batcher.flush()
    _log(f"  {batcher.written} writes {'planned' if dry_run else 'committed'}")

    if orphans:
        _log("")
        _log(f"  WARNING: {len(orphans)} username(s) hold refresh tokens but have no {CLIENTS} record.")
        _log("  Their sessions were copied anyway, under a document that does not exist:")
        for username in orphans[:20]:
            _log(f"    - {username}")
        if len(orphans) > 20:
            _log(f"    ... and {len(orphans) - 20} more")

    unexpected = field_bearing_user_documents(db)
    if unexpected:
        _log("")
        _log(f"  WARNING: {len(unexpected)} document(s) at {LEGACY_USERS}/* carry fields of their own.")
        _log(f"  {LEGACY_USERS}/* is expected to hold nothing but phantom parents for the")
        _log(f"  {LEGACY_REFRESH_TOKENS} subcollection, so these are unexpected. Their fields are")
        _log("  NOT copied anywhere, and --delete-legacy will delete them. Inspect before cutting over:")
        for username in unexpected[:20]:
            _log(f"    - {LEGACY_USERS}/{username}")
        if len(unexpected) > 20:
            _log(f"    ... and {len(unexpected) - 20} more")


def field_bearing_user_documents(db) -> list[str]:
    """Ids of `users/*` documents that actually hold fields.

    `create_refresh_token` only ever writes the `refresh-tokens` subcollection,
    never the `users/{username}` document above it, so every parent should be
    phantom and this should return empty. Anything it does return is data the
    migration does not know how to place -- surfaced here rather than deleted
    silently at the end.
    """
    return [doc.id for doc in _stream(db.collection(LEGACY_USERS))]


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------


def _count(ref) -> int:
    return sum(1 for _ in _stream(ref))


def run_verify(db) -> bool:
    _log("=== VERIFY ===")
    ok = True

    def compare(label: str, source: int, target: int) -> None:
        nonlocal ok
        status = "OK  " if source == target else "FAIL"
        if source != target:
            ok = False
        _log(f"  [{status}] {label}: source={source} target={target}")

    compare(
        "accounts",
        _count(db.collection(LEGACY_CLIENTS)),
        _count(db.collection(CLIENTS)),
    )

    src_identities = 0
    for legacy in _stream(db.collection(LEGACY_CLIENTS)):
        src_identities += _count(legacy.reference.collection(IDENTITIES))
    dst_identities = 0
    src_credentials = 0
    dst_credentials = 0
    dst_refresh = 0
    for parent in db.collection(CLIENTS).list_documents():
        dst_identities += _count(parent.collection(IDENTITIES))
        src_credentials += _count(parent.collection(LEGACY_CREDENTIALS))
        dst_credentials += _count(parent.collection(AUTH_TOKENS))
        dst_refresh += _count(parent.collection(REFRESH_TOKENS))

    compare("identities", src_identities, dst_identities)
    compare("credentials -> auth_tokens", src_credentials, dst_credentials)

    src_refresh = 0
    for parent in db.collection(LEGACY_USERS).list_documents():
        src_refresh += _count(parent.collection(LEGACY_REFRESH_TOKENS))
    compare("refresh tokens", src_refresh, dst_refresh)

    _log("")
    _log("  VERIFIED" if ok else "  MISMATCH -- do not cut over")
    return ok


# ---------------------------------------------------------------------------
# delete
# ---------------------------------------------------------------------------


def run_delete_legacy(db, dry_run: bool, confirm: Optional[str]) -> int:
    if not dry_run and confirm != "DELETE":
        _log("Refusing to delete: re-run with --confirm DELETE")
        return 1

    if not run_verify(db):
        _log("Refusing to delete: verification failed.")
        return 1

    _log("")
    batcher = Batcher(db, dry_run)
    _log("=== DELETING LEGACY PATHS ===")

    for legacy in _stream(db.collection(LEGACY_CLIENTS)):
        for identity in _stream(legacy.reference.collection(IDENTITIES)):
            batcher.delete(identity.reference)
        batcher.delete(legacy.reference)

    for parent in db.collection(CLIENTS).list_documents():
        for cred in _stream(parent.collection(LEGACY_CREDENTIALS)):
            batcher.delete(cred.reference)

    for parent in db.collection(LEGACY_USERS).list_documents():
        for token in _stream(parent.collection(LEGACY_REFRESH_TOKENS)):
            batcher.delete(token.reference)
        # The parent goes too. `users/{username}` exists only to hang the
        # refresh-tokens subcollection off, so it is phantom and this is a
        # no-op; it is issued anyway so the collection is left genuinely empty.
        batcher.delete(parent)

    batcher.flush()
    _log(f"  {batcher.written} deletes {'planned' if dry_run else 'committed'}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="report without writing")
    parser.add_argument("--copy", action="store_true", help="copy legacy paths into clients/")
    parser.add_argument("--verify", action="store_true", help="compare source and target counts")
    parser.add_argument("--delete-legacy", action="store_true", help="destructive; run after cutover")
    parser.add_argument("--confirm", help='pass "DELETE" to arm --delete-legacy')
    parser.add_argument("--project", help="GCP project (defaults to ambient)")
    args = parser.parse_args()

    if not (args.copy or args.verify or args.delete_legacy or args.dry_run):
        parser.error("choose one of --dry-run, --copy, --verify, --delete-legacy")

    db = firestore.Client(project=args.project) if args.project else firestore.Client()

    if args.delete_legacy:
        return run_delete_legacy(db, args.dry_run, args.confirm)

    if args.copy or args.dry_run:
        run_copy(db, args.dry_run or not args.copy)

    if args.verify:
        if args.copy or args.dry_run:
            _log("")
        return 0 if run_verify(db) else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
