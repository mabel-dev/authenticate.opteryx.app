#!/usr/bin/env python3
"""Register a public OAuth client (authorization code + PKCE) in Firestore.

A public client is a web page: it has no secret, and is identified by the
redirect URIs it is allowed to receive codes at. `/oauth/authorize` matches
`redirect_uri` against this list exactly.

Usage:
  python app/scripts/create_oauth_client.py [--first-party] <client_id> <redirect_uri> [<redirect_uri> ...]

--first-party marks one of our own pages: a token issued through it carries
the signed-in person's entitlements (data_admin among them), as their Studio
sign-in does. Leave it off for anything else - a third-party client's tokens
carry only the client's own. The flag is written on every run, so re-running
without it takes it away.

For the fieldnotes site (formerly notebooks; the old `opteryx-notebooks`
client can be deactivated once nothing signs in through it):
  python app/scripts/create_oauth_client.py --first-party opteryx-fieldnotes \\
      https://fieldnotes.opteryx.app/auth/callback \\
      http://localhost:3000/auth/callback

Re-running with the same client_id replaces its redirect URIs. It refuses to
touch a record that isn't an OAuth client (a user or service account).

Note: requires GOOGLE_APPLICATION_CREDENTIALS or being on GCP with proper IAM,
and CLIENTS_FIRESTORE_DATABASE if the accounts database isn't "(default)".
"""

import os
import sys
from urllib.parse import urlsplit

from google.cloud import firestore  # type: ignore

KIND = "oauth_public_client"


def _check(uri: str) -> None:
    parts = urlsplit(uri)
    local = parts.hostname in ("localhost", "127.0.0.1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise SystemExit(f"{uri}: must be https (http only for localhost)")
    if parts.query or parts.fragment or not parts.path:
        raise SystemExit(f"{uri}: must be an exact URL with a path and no query or fragment")


def main():
    args = sys.argv[1:]
    first_party = "--first-party" in args
    args = [a for a in args if a != "--first-party"]
    if len(args) < 2:
        print(__doc__)
        raise SystemExit(2)
    client_id, redirect_uris = args[0], args[1:]
    if not 4 <= len(client_id) <= 32:
        raise SystemExit("client_id must be 4 to 32 characters")
    for uri in redirect_uris:
        _check(uri)

    db = firestore.Client(database=os.environ.get("CLIENTS_FIRESTORE_DATABASE", "(default)"))
    ref = db.collection("clients").document(client_id)
    existing = ref.get()
    if existing.exists and (existing.to_dict() or {}).get("kind") != KIND:
        raise SystemExit(f"{client_id} exists and is not an OAuth client; not touching it")

    ref.set(
        {
            "client_id": client_id,
            "kind": KIND,
            "status": "active",
            "redirect_uris": redirect_uris,
            "first_party": first_party,
            "updated_at": firestore.SERVER_TIMESTAMP,
        },
        merge=True,
    )
    print(f"Registered {client_id}{' (first-party)' if first_party else ''} with redirect URIs:")
    for uri in redirect_uris:
        print(f"  {uri}")


if __name__ == "__main__":
    main()
