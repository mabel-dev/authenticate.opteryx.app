"""Secret store abstraction for dev (filesystem) or GCP Secret Manager.

This module provides a minimal interface: `store_key(kid, priv_pem, pub_pem)` and
`load_key(kid)` returning `(priv_pem, pub_pem)` or `None` if missing.

Behavior:
- If the environment indicates a GCP project is present (via `GCP_PROJECT_ID`,
  `GCP_PROJECT` or `GOOGLE_CLOUD_PROJECT`), enable the GCP Secret Manager
  backend. There is no manual override to prefer GCP; use the environment
  to indicate you are running on GCP.

This is intentionally a simple stub — production code should handle
authentication, permissions, secret naming and versions more robustly.
"""

import datetime
import json
import os
import time
from typing import TYPE_CHECKING
from typing import Optional
from typing import Tuple

if TYPE_CHECKING:  # pragma: no cover - used only for typing
    from google.protobuf import timestamp_pb2


_SECRET_BACKEND: Optional[tuple[str, object, Optional[str]]] = None


def _metadata_project() -> Optional[str]:
    """Try to retrieve the project-id from GCE/Cloud Run metadata server.

    Returns None if metadata is not reachable or the request fails.
    """
    try:
        # Metadata server requires the header Metadata-Flavor: Google
        import requests

        r = requests.get(
            "http://metadata.google.internal/computeMetadata/v1/project/project-id",
            headers={"Metadata-Flavor": "Google"},
            timeout=0.5,
        )
        if r.status_code == 200:
            return r.text.strip()
    except Exception:
        return None
    return None


def _detect_project() -> Optional[str]:
    """Return the GCP project id string from common environment variables.

    Checks common variants used in the repo: `GCP_PROJECT_ID`, `GCP_PROJECT`, and
    `GOOGLE_CLOUD_PROJECT`.
    """
    env = (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )
    if env:
        return env
    # Fall back to metadata server if available
    return _metadata_project()


def get_secret_backend() -> tuple[str, Optional[object], Optional[str]]:
    """Return (backend_name, client, project) for the secret store.

    This factory abstracts the creation of a backend client (GCP SME client)
    from the store/load logic. The backend name is either 'gcp' or 'fs'. The
    client is either the GCP Secret Manager client or None. The project value
    is the resolved GCP project id.
    """
    global _SECRET_BACKEND
    if _SECRET_BACKEND is not None:
        return _SECRET_BACKEND

    project = _detect_project()
    if not project:
        raise RuntimeError(
            "GCP project could not be detected. Ensure GCP_PROJECT.* env vars are set or metadata server is reachable."
        )

    from google.cloud import secretmanager  # type: ignore

    client = secretmanager.SecretManagerServiceClient()
    _SECRET_BACKEND = ("gcp", client, project)
    return _SECRET_BACKEND


def list_known_kids() -> list:
    """Return a list of known kids present in the configured secret backend.

    When backend is GCP, iterate secrets in the project and look for daily secrets
    with payloads containing a JSON {"kid":...} and return unique kids. Fails
    noisily if secret manager is not configured.
    """
    backend, client, project = get_secret_backend()

    kids = set()

    # List all secrets under the project and inspect their enabled versions for kid payloads
    parent = f"projects/{project}"
    for secret in client.list_secrets(request={"parent": parent}):
        secret_id = secret.name.split("/")[-1]
        # Inspect versions for this secret and find any payloads with a kid key
        versions = client.list_secret_versions(
            request={"parent": f"projects/{project}/secrets/{secret_id}"}
        )
        for v in versions:
            if getattr(v, "state", None) and getattr(v.state, "name", "") != "ENABLED":
                continue
            try:
                payload = client.access_secret_version(
                    request={"name": v.name}
                ).payload.data.decode()
                data = json.loads(payload)
                kk = data.get("kid")
                expires = data.get("expires")
                # Only include if not expired (or if no expiry present)
                if expires:
                    try:
                        exp_dt = datetime.datetime.fromisoformat(expires)
                    except Exception:
                        # If parsing fails, ignore expiry and include
                        exp_dt = None
                    if exp_dt and exp_dt < datetime.datetime.now(datetime.timezone.utc):
                        continue
                if kk:
                    kids.add(kk)
            except Exception:
                continue
    return sorted(kids)


def _date_secret_id_for_kid(kid: str, suffix: str) -> str:
    """Return a secret id string for the daily secret corresponding to `kid` and suffix.

    For example, kid=20251126 and suffix=private -> '20251126-private'.
    """
    # Validate format; if invalid, fall back to today's date string
    try:
        _ = datetime.datetime.strptime(kid, "%Y%m%d")
        return f"{kid}-{suffix}"
    except Exception:
        return f"{datetime.date.today().strftime('%Y%m%d')}-{suffix}"


# How long a caller that lost the create race waits for the winner's key.
STORE_WAIT_TIMEOUT_SECONDS = 10.0


def _sleep(seconds: float) -> None:  # seam for tests
    time.sleep(seconds)


def _has_enabled_version(client, project: str, secret_id: str) -> bool:
    """True when `secret_id` holds at least one ENABLED version."""
    try:
        versions = client.list_secret_versions(
            request={"parent": f"projects/{project}/secrets/{secret_id}"}
        )
        return any(getattr(v.state, "name", "") == "ENABLED" for v in versions)
    except Exception:
        return False


def store_key(
    kid: str,
    priv_pem: str,
    pub_pem: str,
    *,
    wait_timeout: float = STORE_WAIT_TIMEOUT_SECONDS,
) -> bool:
    """Store the keypair for `kid`, unless another instance is already doing so.

    Creating the `<kid>-private` secret is the lock. Secret Manager lets only
    one caller create a given secret id, so only the caller whose create
    succeeds adds the private and public versions. A caller that gets
    `AlreadyExists` writes nothing: it waits (short backoff, up to
    `wait_timeout` seconds) for the winner's `<kid>-public` version to appear
    and returns, and the caller then reads the winner's key back.

    Before this, every caller swallowed `AlreadyExists` and added a version,
    so instances racing at midnight each wrote their own keypair: on
    2026-12-16 and 2026-12-19 the day's secrets held two versions, signers
    and verifiers picked different ones, and every token failed verification.

    If the wait times out (the winner died between creating the secret and
    adding its versions), this caller falls back to adding a version itself.
    Several losers can do that at once; the signer's oldest-version rule in
    `load_key` and the verifiers' trying every enabled version keep that safe.

    Returns True if this caller wrote key material, False if it used another
    caller's.
    """
    backend, client, project = get_secret_backend()
    # Each secret version contains JSON {"kid":..., "pem":..., "expires":...}.
    expires_dt = datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(days=30)
    expires_at = expires_dt.isoformat() + "Z"

    from google.api_core import exceptions as gcp_exceptions  # type: ignore
    from google.protobuf import timestamp_pb2

    ts = timestamp_pb2.Timestamp()
    ts.FromDatetime(expires_dt)
    parent = f"projects/{project}"
    priv_id = _date_secret_id_for_kid(kid, "private")
    pub_id = _date_secret_id_for_kid(kid, "public")

    def _create(secret_id: str) -> bool:
        """Create the secret resource; False if it already exists."""
        try:
            client.create_secret(
                request={
                    "parent": parent,
                    "secret_id": secret_id,
                    "secret": {"replication": {"automatic": {}}, "expire_time": ts},
                }
            )
            return True
        except gcp_exceptions.AlreadyExists:
            return False

    def _write_versions() -> None:
        # The public secret is only ever created by whoever holds (or has
        # given up waiting for) the private lock, but tolerate it existing.
        _create(pub_id)
        # Private first: a public version on the secret is the signal that the
        # private one is already there.
        for secret_id, pem in ((priv_id, priv_pem), (pub_id, pub_pem)):
            payload = json.dumps({"kid": kid, "pem": pem, "expires": expires_at})
            client.add_secret_version(
                request={
                    "parent": f"projects/{project}/secrets/{secret_id}",
                    "payload": {"data": payload.encode()},
                }
            )

    if _create(priv_id):
        _write_versions()
        return True

    # Lost the race: someone else is writing this kid's key. Wait for it.
    deadline = time.monotonic() + max(wait_timeout, 0.0)
    delay = 0.1
    while True:
        if _has_enabled_version(client, project, pub_id):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        _sleep(min(delay, remaining))
        delay = min(delay * 2, 1.0)

    # The winner never finished. Write a version ourselves.
    _write_versions()
    return True


def public_pem_from_private(priv_pem: str) -> str:
    """The SubjectPublicKeyInfo PEM of a PEM private key."""
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(priv_pem.encode(), password=None)
    return (
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


def load_key(kid: str) -> Optional[Tuple[str, str]]:
    """Load key material for `kid`. Returns (priv_pem, pub_pem) or None."""
    backend, client, project = get_secret_backend()
    # backend, client, project already retrieved; we use them below

    # Look up in the daily secret for the specified kid, OLDEST version first,
    # and only return versions that haven't expired.
    #
    # Oldest, not newest: every instance that finds no key for the day mints
    # one and adds a version, so at midnight several instances can race and
    # each add their own. Newest-wins let instances disagree (each kept the
    # pair it read or wrote), and reading the private and public secrets
    # separately let the newest private and the newest public come from
    # different writers: on 2026-12-16 every token signed failed
    # verification against /jwks and /me, and nobody could sign in to Studio.
    # The first version written is the one every racer re-reads after its own
    # write, so all of them converge on it. The public half is derived from
    # that private key rather than read from its own secret, so the pair can
    # never be mismatched.
    priv_secret_id = _date_secret_id_for_kid(kid, "private")
    try:
        # helper to find pem for secret id
        def _find_pem(secret_id: str, desired_kid: str) -> Optional[str]:
            parent = f"projects/{project}/secrets/{secret_id}"
            # list versions
            # A missing secret is just a miss. Do not create it here: creating
            # `<kid>-private` is the writers' lock (see store_key), and an
            # empty secret made by a reader would make every writer wait for
            # a key nobody is writing.
            try:
                versions = client.list_secret_versions(request={"parent": parent})
            except Exception:
                return None

            # NOTE: removed embedded get_secret_value; use top-level helper get_secret_value.
            # iterate versions (API returns an iterator; convert to list to sort it)
            vers = [v for v in versions]
            # oldest first: the first writer of the day wins (see above)
            try:
                vers.sort(key=lambda v: v.create_time)
            except Exception:
                pass
            for v in vers:
                if v.state.name != "ENABLED":
                    continue
                ver_name = v.name
                try:
                    payload = client.access_secret_version(
                        request={"name": ver_name}
                    ).payload.data.decode()
                    data = json.loads(payload)
                    if data.get("kid") == desired_kid:
                        expires = data.get("expires")
                        if expires:
                            try:
                                exp_dt = datetime.datetime.fromisoformat(expires)
                            except Exception:
                                exp_dt = None
                            if exp_dt and exp_dt < datetime.datetime.now(datetime.timezone.utc):
                                continue
                        return data.get("pem")
                except Exception:
                    continue
            return None

        priv = _find_pem(priv_secret_id, kid)
        if not priv:
            return None
        return priv, public_pem_from_private(priv)
    except Exception:
        return None


def get_secret_value(secret_name: str) -> Optional[str]:
    """Return the secret payload as a string for a named secret resource.

    Accepts either a full resource path `projects/{project}/secrets/{secret}`
    or a secret identifier; in the latter case the function will use the
    detected project and access `projects/{project}/secrets/{secret}/versions/latest`.
    Returns None on errors.
    """
    try:
        backend, client, project = get_secret_backend()
        if secret_name.startswith("projects/"):
            name = f"{secret_name}/versions/latest"
        else:
            name = f"projects/{project}/secrets/{secret_name}/versions/latest"
        payload = client.access_secret_version(request={"name": name}).payload.data.decode()
        return payload
    except Exception:
        return None
