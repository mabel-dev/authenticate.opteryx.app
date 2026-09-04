#!/usr/bin/env python3
"""Backfill `account_id`, `created_by` and `contact` onto service accounts.

Service accounts used to carry a single `owner` field, and everything was
derived from it: who could see the account, who could manage it, and - the
expensive one - which billing account to release the seat against when it was
deleted. That last lookup went through the creator's *current* membership, so
the day a creator was offboarded it started returning None and the seat was
silently never released, leaking a slot against the plan limit forever.

This writes the three fields that replace it:

    account_id  <- the creator's current billing account
    created_by  <- owner
    contact     <- owner

ORDERING MATTERS. `account_id` can only be derived from a membership that
still exists, so every service account whose creator has ALREADY left the
billing account is unrecoverable by this route - there is nothing left to read
it from. Run this before the next offboarding, not after. `--report` lists the
ones already past saving; they have to be repaired by hand against
control.opteryx's own seat records, which are the other place the mapping
lives (`billing_accounts/{account_id}/members/{client_id}`).

The service reads new-field-first with a fallback to `owner`, so it is correct
both before and after this runs, and `owner` is left in place - dropping it is
a separate change, once this has run and stayed run.

Idempotent: a record that already has `account_id` is skipped unless
`--force`.

Usage:
    python scripts/backfill_service_account_accounts.py --dry-run
    python scripts/backfill_service_account_accounts.py --report
    python scripts/backfill_service_account_accounts.py --apply

Requires GOOGLE_APPLICATION_CREDENTIALS or ambient GCP credentials with
Firestore read/write on the (default) database.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core import _get_accounts_firestore_client  # noqa: E402
from app.core import _lookup_billing_membership  # noqa: E402
from app.firestore_paths import clients_ref  # noqa: E402
from app.service_accounts import SERVICE_ACCOUNT_TYPE  # noqa: E402


def _service_accounts(db):
    """Every service account record, backfilled or not."""
    for doc in clients_ref(db).stream():
        data = doc.to_dict() or {}
        if data.get("type") == SERVICE_ACCOUNT_TYPE:
            yield doc, data


def _plan(db, force: bool):
    """(to_write, already_done, stranded) for every service account."""
    to_write, already_done, stranded = [], [], []

    for doc, data in _service_accounts(db):
        if data.get("account_id") and not force:
            already_done.append((doc.id, data["account_id"]))
            continue

        creator = data.get("created_by") or data.get("owner")
        if not creator:
            stranded.append((doc.id, "no creator recorded"))
            continue

        membership = _lookup_billing_membership(creator)
        account_id = (membership or {}).get("_account_id")
        if not account_id:
            # The failure this script is racing. Nothing here can recover it.
            stranded.append((doc.id, f"creator '{creator}' has no active membership"))
            continue

        to_write.append((doc, creator, account_id))

    return to_write, already_done, stranded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--dry-run", action="store_true", help="report what would change")
    group.add_argument("--report", action="store_true", help="list stranded records only")
    group.add_argument("--apply", action="store_true", help="write the fields")
    parser.add_argument(
        "--force",
        action="store_true",
        help="rewrite records that already have account_id (normally skipped)",
    )
    args = parser.parse_args()

    db = _get_accounts_firestore_client()
    to_write, already_done, stranded = _plan(db, args.force)

    if args.report:
        if not stranded:
            print("No stranded service accounts: every one has a derivable billing account.")
            return 0
        print(f"{len(stranded)} service account(s) cannot be backfilled automatically:")
        for client_id, why in sorted(stranded):
            print(f"  {client_id}: {why}")
        print("\nRepair these by hand against control.opteryx's seat records:")
        print("  billing_accounts/{account_id}/members/{client_id}")
        return 1

    print(f"{len(already_done)} already backfilled, {len(to_write)} to write, {len(stranded)} stranded")

    for doc, creator, account_id in to_write:
        if args.dry_run:
            print(f"  would write {doc.id}: account_id={account_id} created_by={creator}")
            continue

        data = doc.to_dict() or {}
        updates = {"account_id": account_id, "created_by": creator}
        # Only if absent: a contact reassigned since is the current answer and
        # must not be reverted to the creator.
        if not data.get("contact"):
            updates["contact"] = creator

        clients_ref(db).document(doc.id).update(updates)
        print(f"  wrote {doc.id}: account_id={account_id} created_by={creator}")

    if stranded:
        print(f"\n{len(stranded)} stranded - run with --report for the list.")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
