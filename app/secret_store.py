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


def store_key(kid: str, priv_pem: str, pub_pem: str) -> None:
    """Store key material."""
    # Decide backend via factory
    backend, client, project = get_secret_backend()
    # Store versions under a daily secret (one secret per kid's date). Each
    # secret version contains JSON {"kid":..., "pem":..., "expires":...}.
    expires_dt = datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(days=30)
    expires_at = expires_dt.isoformat() + "Z"

    from google.api_core import exceptions as gcp_exceptions  # type: ignore
    from google.protobuf import timestamp_pb2

    ts = timestamp_pb2.Timestamp()
    ts.FromDatetime(expires_dt)
    for suffix, pem in (("private", priv_pem), ("public", pub_pem)):
        secret_id = _date_secret_id_for_kid(kid, suffix)
        parent = f"projects/{project}"
        # Attempt to create the secret resource if it doesn't exist.
        try:
            client.create_secret(
                request={
                    "parent": parent,
                    "secret_id": secret_id,
                    "secret": {"replication": {"automatic": {}}, "expire_time": ts},
                }
            )
        except Exception as exc:
            # Only ignore if secret already exists, otherwise let it propagate
            if isinstance(exc, gcp_exceptions.AlreadyExists):
                pass
            else:
                # Re-raise non-AlreadyExists exceptions so callers can detect failures
                raise

        payload = json.dumps({"kid": kid, "pem": pem, "expires": expires_at})

        client.add_secret_version(
            request={
                "parent": f"projects/{project}/secrets/{secret_id}",
                "payload": {"data": payload.encode()},
            }
        )

    return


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

    from google.api_core import exceptions as gcp_exceptions  # type: ignore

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
            try:
                versions = client.list_secret_versions(request={"parent": parent})
            except Exception as exc:
                # If the secret resource doesn't exist (NotFound), attempt to create it so future writes succeed
                try:
                    if isinstance(exc, gcp_exceptions.NotFound):
                        parent = f"projects/{project}"
                        # Try to create the two daily secrets (private/public) if missing
                        for suffix in ("private", "public"):
                            secret_id = _date_secret_id_for_kid(kid, suffix)
                            try:
                                # When creating the secret here, set the same expiry into the secret metadata
                                ts_retry = timestamp_pb2.Timestamp()
                                ts_retry.FromDatetime(
                                    datetime.datetime.now(datetime.timezone.utc)
                                    + datetime.timedelta(days=3)
                                )
                                client.create_secret(
                                    request={
                                        "parent": parent,
                                        "secret_id": secret_id,
                                        "secret": {
                                            "replication": {"automatic": {}},
                                            "expire_time": ts_retry,
                                        },
                                    }
                                )
                            except Exception:
                                # ignore any errors creating the resource, best-effort
                                pass
                except Exception:
                    # ignore errors while attempting to create
                    pass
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
