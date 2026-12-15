#!/usr/bin/env python3
"""Register a workload as a credential-less credential.

After this, the workload can exchange the OIDC token its platform already
mints for it for an Opteryx access token - no `client_id`/`client_secret`
stored anywhere. The token it gets is the same one the `client_credentials`
grant mints for `client_id`, so nothing downstream changes.

GitHub Actions:

  python scripts/register_federated_credential.py <client_id> \
      --repository owner/name \
      [--repository-id 123456789] \
      [--job-workflow-ref owner/name/.github/workflows/scan.yaml@refs/heads/main]

  Pass `--repository` alone and this script looks the id up, using GITHUB_TOKEN
  / GH_TOKEN if the repository is private. Or find it yourself with:

      gh api repos/OWNER/NAME --jq .id

  The workflow then needs:

      permissions:
        id-token: write

GitHub Actions, every repository an organization (or user) owns:

  python scripts/register_federated_credential.py <client_id> \
      --org mabel-dev \
      [--org-id 12345678] \
      [--ref refs/heads/main]

  One binding instead of one per repository; new repositories are covered as
  they are created. Pin `--ref` unless every branch of every repository should
  be able to write. A repository binding that also matches still wins. Find
  the id yourself with:

      gh api users/OWNER --jq .id

GCP service account:

  python scripts/register_federated_credential.py <client_id> \
      --service-account scanner@my-project.iam.gserviceaccount.com \
      [--service-account-id 114835721098765432109]

  Pass `--service-account` alone and this script looks the unique id up with
  Application Default Credentials. Or find it yourself with:

      gcloud iam service-accounts describe <email> --format='value(uniqueId)'

  Anything running as that service account - Cloud Run, a GCE VM, a Cloud
  Function - can then fetch a token from the metadata server for the audience
  printed at the end.

Common options:

      [--audience https://authenticate.opteryx.app]
      [--expires-in-days 365]
      [--scope read --scope write]
      [--permission 'security.*:writer']

What gets matched is always the immutable id, never the name: repositories are
renamed, transferred and deleted, service accounts are deleted and recreated,
and in both cases the name becomes available to somebody else. The ids are
never reissued.

Note: requires GOOGLE_APPLICATION_CREDENTIALS or being on GCP with proper IAM.
"""

import argparse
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


def lookup_owner_id(owner: str) -> str:
    """Resolve an organization or user login to its numeric id via the GitHub API.

    `users/{login}` answers for organizations too, and needs no token.
    """
    import requests

    response = requests.get(
        f"https://api.github.com/users/{owner}",
        headers={"Accept": "application/vnd.github+json"},
        timeout=10,
    )
    if response.status_code == 404:
        raise SystemExit(f"no GitHub organization or user {owner}")
    if response.status_code != 200:
        raise SystemExit(f"GitHub API returned HTTP {response.status_code} for {owner}")

    return str(response.json()["id"])


def lookup_service_account_id(email: str) -> str:
    """Resolve a service account email to its immutable `uniqueId`.

    Uses Application Default Credentials, which the operator running this
    already needs for the Firestore write below.
    """
    try:
        import google.auth
        import google.auth.transport.requests
        import requests
    except ImportError as exc:  # pragma: no cover - dependency is installed in the image
        raise SystemExit(f"google-auth is required to look up a service account: {exc}")

    credentials, project = google.auth.default(
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )
    credentials.refresh(google.auth.transport.requests.Request())

    response = requests.get(
        f"https://iam.googleapis.com/v1/projects/-/serviceAccounts/{email}",
        headers={"Authorization": f"Bearer {credentials.token}"},
        timeout=10,
    )
    if response.status_code == 404:
        raise SystemExit(
            f"service account {email} not found - check the email, or pass "
            "--service-account-id directly"
        )
    if response.status_code != 200:
        raise SystemExit(f"IAM API returned HTTP {response.status_code} for {email}")

    return str(response.json()["uniqueId"])


def parse_permission(value: str) -> list[str]:
    """Parse a `pattern:role` permission argument."""
    pattern, _, role = value.rpartition(":")
    if not pattern or not role:
        raise argparse.ArgumentTypeError(f"expected 'pattern:role', got {value!r}")
    return [pattern, role]


def resolve(args, parser) -> tuple[str, str, str, dict]:
    """Work out which provider was asked for, and its subject/label/constraints."""
    github = bool(args.repository or args.repository_id)
    org = bool(args.org or args.org_id)
    google = bool(args.service_account or args.service_account_id)

    if github + org + google > 1:
        parser.error("give one of a repository, an organization or a service account")
    if not (github or org or google):
        parser.error(
            "one of --repository/--repository-id, --org/--org-id or --service-account/"
            "--service-account-id is required"
        )
    if (args.ref or args.job_workflow_ref) and not (github or org):
        parser.error("--ref and --job-workflow-ref need a repository or an organization")

    pins = {"job_workflow_ref": args.job_workflow_ref, "ref": args.ref}
    pins = {claim: value for claim, value in pins.items() if value}

    if org:
        subject = args.org_id
        if not subject:
            subject = lookup_owner_id(args.org)
            print(f"Resolved {args.org} to owner id {subject}")
        return federated_credentials.PROVIDER_GITHUB_ORG, subject, args.org, pins

    if github:
        subject = args.repository_id
        if not subject:
            subject = lookup_repository_id(args.repository)
            print(f"Resolved {args.repository} to repository id {subject}")
        return federated_credentials.PROVIDER_GITHUB, subject, args.repository, pins

    subject = args.service_account_id
    if not subject:
        subject = lookup_service_account_id(args.service_account)
        print(f"Resolved {args.service_account} to unique id {subject}")
    return federated_credentials.PROVIDER_GOOGLE, subject, args.service_account, {}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("client_id", help="Client the workload authenticates as")

    github = parser.add_argument_group("GitHub Actions")
    github.add_argument("--repository", help="owner/name")
    github.add_argument(
        "--repository-id", help="Numeric repository id (looked up from --repository if omitted)"
    )
    github.add_argument(
        "--org", help="Organization or user login: every repository it owns"
    )
    github.add_argument("--org-id", help="Numeric owner id (looked up from --org if omitted)")
    github.add_argument(
        "--job-workflow-ref",
        help="Pin to one workflow file on one ref, e.g. owner/name/.github/workflows/x.yaml@refs/heads/main",
    )
    github.add_argument("--ref", help="Pin to one ref, e.g. refs/heads/main")

    google = parser.add_argument_group("GCP service account")
    google.add_argument("--service-account", help="Service account email")
    google.add_argument(
        "--service-account-id",
        help="Numeric unique id (looked up from --service-account if omitted)",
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

    provider, subject, label, constraints = resolve(args, parser)

    try:
        cred_id, metadata = federated_credentials.register_credential(
            client_id=args.client_id,
            provider_name=provider,
            subject=subject,
            label=label,
            constraints=constraints,
            audience=args.audience,
            expires_in_days=args.expires_in_days,
            scopes=args.scope,
            permissions=args.permission,
        )
    except ValueError as exc:
        raise SystemExit(f"error: {exc}")

    audience = args.audience or federated_credentials.allowed_audiences()[0]

    print(f"Registered federated credential {cred_id} for client {args.client_id}")
    print(f"  provider:    {metadata['provider']}")
    print(f"  subject:     {metadata['subject']}")
    print(f"  label:       {metadata['label'] or '(not recorded)'}")
    print(f"  constraints: {metadata['constraints'] or '(none - any workload with this identity)'}")
    print(f"  expires_at:  {metadata['expires_at'] or 'never'}")
    print()

    if provider in (federated_credentials.PROVIDER_GITHUB, federated_credentials.PROVIDER_GITHUB_ORG):
        print("The workflow needs `permissions: id-token: write` and must request the")
        print(f"audience {audience}. In Python:")
        print()
        print("    from opteryx_upload import GitHubOIDCAuthenticator")
        print()
        print(f'    token = GitHubOIDCAuthenticator(audience="{audience}")')
    else:
        print(f"The workload must fetch an identity token for audience {audience}.")
        print("On any GCP compute surface running as this service account:")
        print()
        print("    curl -H 'Metadata-Flavor: Google' \\")
        print(
            "      'http://metadata.google.internal/computeMetadata/v1/instance/"
            f"service-accounts/default/identity?audience={audience}'"
        )
        print()
        print("or in Python:")
        print()
        print("    from opteryx_upload import GoogleWorkloadAuthenticator")
        print()
        print(f'    token = GoogleWorkloadAuthenticator(audience="{audience}")')


if __name__ == "__main__":
    main()
