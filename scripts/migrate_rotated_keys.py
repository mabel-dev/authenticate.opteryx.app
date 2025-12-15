#!/usr/bin/env python3
"""Migrate rotated keys from the local filesystem into configured secret backend.

This script will scan `app/keys/rotated/*` for files named `<kid>_private.pem` and
`<kid>_public.pem` and, when the secret backend doesn't already contain them,
    add a secret version containing the PEM to the daily secret store used by the
`secret_store` implementation.

This is a one-time migration helper and should be run with appropriate
IAM credentials when using the GCP secret backend.
"""

import argparse
import logging
import sys
from pathlib import Path

from app import secret_store as _secret_store

ROOT = Path(__file__).resolve().parents[1]
ROTATED = ROOT / "app" / "keys" / "rotated"


def find_local_kids():
    kids = set()
    for p in ROTATED.glob("**/*_private.pem"):
        kids.add(p.name.split("_")[0])
    return sorted(kids)


def main():
    p = argparse.ArgumentParser()
    p.add_argument(
        "--dry-run", action="store_true", default=False, help="Don't write secrets, only report"
    )
    p.add_argument(
        "--delete-local",
        action="store_true",
        default=False,
        help="Delete local key files after successful migration",
    )
    p.add_argument(
        "--force-gcp",
        action="store_true",
        default=False,
        help="Force using GCP backend (SECRET_STORE_BACKEND=gcp)",
    )
    args = p.parse_args()

    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("migrate_rotated_keys")

    # Decide what kids to migrate
    local_kids = find_local_kids()
    if not local_kids:
        logger.info(f"No local rotated keys found under {ROTATED}")
        return 0

    logger.info(f"Found {len(local_kids)} local rotated kids to inspect")
    for kid in local_kids:
        try:
            logger.info(f"Checking kid={kid}")
            existing = _secret_store.load_key(kid)
            if existing:
                logger.info(f"Kid {kid} already exists in secret store; skipping")
                continue
            # Read local files
            priv_path = ROTATED / f"{kid}_private.pem"
            pub_path = ROTATED / f"{kid}_public.pem"
            if not priv_path.exists() or not pub_path.exists():
                logger.warning(f"Local key files for {kid} missing; skipping")
                continue
            priv = priv_path.read_text()
            pub = pub_path.read_text()
            logger.info(f"Migrating kid={kid} to secret store (dry-run={args.dry_run})")
            if not args.dry_run:
                _secret_store.store_key(kid, priv, pub)
                logger.info(f"Kid {kid} migrated")
                if args.delete_local:
                    try:
                        priv_path.unlink()
                        pub_path.unlink()
                        logger.info(f"Deleted local key files for {kid}")
                    except Exception:
                        logger.exception(f"Failed to delete local files for {kid}")
        except Exception:
            logger.exception(f"Failed to migrate kid={kid}")
    logger.info("Migration complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
