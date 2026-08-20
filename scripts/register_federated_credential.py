#!/usr/bin/env python3
"""Register a GitHub Actions repository as a credential-less credential.

After this, a workflow in that repository can exchange its GitHub OIDC token
for an Opteryx access token - no `client_id`/`client_secret` stored as repo
secrets. The token it gets is the same one the `client_credentials` grant
mints for `client_id`, so nothing downstream changes.

Usage:
  python scripts/register_federated_credential.py <client_id> --repository-id 123456789 \
      [--repository owner/name] \
      [--job-workflow-ref owner/name/.github/workflows/scan.yaml@refs/heads/main] \
      [--audience https://authenticate.opteryx.app] \
      [--expires-in-days 365] \
      [--scope read --scope write] \
      [--permission 'security.*:writer']

The repository *id* is what gets matched, never the name: names are freed for
anyone to claim when a repo is renamed, transferred or deleted. Find it with:

  gh api repos/OWNER/NAME --jq .id

or pass `--repository owner/name` alone and this script will look it up, using
GITHUB_TOKEN / GH_TOKEN if the repository is private.

The workflow then needs:

  permissions:
    id-token: write

Note: requires GOOGLE_APPLICATION_CREDENTIALS or being on GCP with proper IAM.
"""

import argparse
import asyncio
import os
import sys

# Written through app.federated_credentials rather than straight to Firestore
# so the stored record can only ever have the shape the verifier reads. A
# script with its own copy of the field names is a record that drifts.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import federated_credentials  # noqa: E402


def lookup_repository_id(repository: str) -> str:
    """Resolve `owner/name` to its numeric id via the GitHub API."""
    import requests

    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    response = requests.get(
        f"https://api.github.com/repos/{repository}", headers=headers, timeout=10
    )
    if response.status_code == 404:
        raise SystemExit(
            f"repository {repository} not found - if it is private, set GITHUB_TOKEN "
            "to a token that can read it, or pass --repository-id directly"
        )
    if response.status_code != 200:
        raise SystemExit(f"GitHub API returned HTTP {response.status_code} for {repository}")

    return str(response.json()["id"])


def parse_permission(value: str) -> list[str]:
    """Parse a `pattern:role` permission argument."""
    pattern, _, role = value.rpartition(":")
    if not pattern or not role:
        raise argparse.ArgumentTypeError(f"expected 'pattern:role', got {value!r}")
    return [pattern, role]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("client_id", help="Client the workload authenticates as")
    parser.add_argument(
        "--repository-id",
        help="Numeric GitHub repository id (looked up from --repository if omitted)",
    )
    parser.add_argument("--repository", help="owner/name, recorded for humans")
    parser.add_argument(
        "--job-workflow-ref",
        help="Pin to one workflow file on one ref, e.g. owner/name/.github/workflows/x.yaml@refs/heads/main",
    )
    parser.add_argument("--audience", help="Audience this binding additionally requires")
    parser.add_argument(
        "--expires-in-days",
        type=int,
        help="Days until the binding lapses (max 365). Default: never expires",
    )
    parser.add_argument("--scope", action="append", default=[], help="Scope to grant (repeatable)")
    parser.add_argument(
        "--permission",
        action="append",
        default=[],
        type=parse_permission,
        help="Resource grant as 'pattern:role' (repeatable)",
    )
    args = parser.parse_args()

    repository_id = args.repository_id
    if not repository_id:
        if not args.repository:
            parser.error("one of --repository-id or --repository is required")
        repository_id = lookup_repository_id(args.repository)
        print(f"Resolved {args.repository} to repository_id {repository_id}")

    try:
        cred_id, metadata = asyncio.run(
            federated_credentials.register_github_credential(
                client_id=args.client_id,
                repository_id=repository_id,
                repository=args.repository,
                job_workflow_ref=args.job_workflow_ref,
                audience=args.audience,
                expires_in_days=args.expires_in_days,
                scopes=args.scope,
                permissions=args.permission,
            )
        )
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")

    audience = args.audience or federated_credentials.allowed_audiences()[0]

    print(f"Registered federated credential {cred_id} for client {args.client_id}")
    print(f"  repository_id:    {metadata['repository_id']}")
    print(f"  repository:       {metadata['repository'] or '(not recorded)'}")
    print(f"  job_workflow_ref: {metadata['job_workflow_ref'] or '(any workflow in the repo)'}")
    print(f"  expires_at:       {metadata['expires_at'] or 'never'}")
    print()
    print("The workflow needs `permissions: id-token: write` and must request the")
    print(f"audience {audience}. In Python:")
    print()
    print("    from opteryx_upload import GitHubOIDCAuthenticator")
    print()
    print(f'    token = GitHubOIDCAuthenticator(audience="{audience}")')


if __name__ == "__main__":
    main()
