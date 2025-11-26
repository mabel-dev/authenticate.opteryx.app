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
from pathlib import Path
from typing import Optional
from typing import Tuple

KEY_DIR = Path(__file__).parent / "keys" / "rotated"
KEY_DIR.mkdir(parents=True, exist_ok=True)


def _detect_project() -> Optional[str]:
    """Return the GCP project id string from common environment variables.

    Checks common variants used in the repo: `GCP_PROJECT_ID`, `GCP_PROJECT`, and
    `GOOGLE_CLOUD_PROJECT`.
    """
    return (
        os.environ.get("GCP_PROJECT_ID")
        or os.environ.get("GCP_PROJECT")
        or os.environ.get("GOOGLE_CLOUD_PROJECT")
    )


def get_secret_backend() -> tuple[str, Optional[object], Optional[str], Optional[object]]:
    """Return (backend_name, client, project) for the secret store.

    This factory abstracts the creation of a backend client (GCP SME client)
    from the store/load logic. The backend name is either 'gcp' or 'fs'. The
    client is either the GCP Secret Manager client or None. The project value
    is the resolved GCP project id.
    """
    # Allow forcing a backend via env var `SECRET_STORE_BACKEND` with values 'gcp' or 'fs'.
    # When 'gcp' is selected, we will raise if GCP project is not configured or libs missing
    # to avoid silently falling back to the filesystem.
    env_backend = os.environ.get("SECRET_STORE_BACKEND", "").strip().lower()
    project = _detect_project()
    # Respect explicit backend choice
    if env_backend == "gcp":
        if not project:
            raise RuntimeError("SECRET_STORE_BACKEND=gcp but no GCP project detected in environment")
        # fall through to import GCP clients and return gcp backend
    elif env_backend == "fs":
        return ("fs", None, None, None)

    if project:
        # In a containerized environment we should assume dependencies are
        # installed. If project is set, import the GCP Secret Manager libraries
        # and let any ImportError propagate instead of silently falling back
        # to the filesystem.
        from google.api_core import exceptions as gcp_exc  # type: ignore
        from google.cloud import secretmanager  # type: ignore

        client = secretmanager.SecretManagerServiceClient()
        return ("gcp", client, project, gcp_exc)
    return ("fs", None, None, None)


def list_known_kids() -> list:
    """Return a list of known kids present in the configured secret backend.

    When backend is GCP, iterate secrets in the project and look for weekly secrets
    with payloads containing a JSON {"kid":...} and return unique kids. Falls back
    to the filesystem listing if the backend is fs or an error occurs while listing.
    """
    backend, client, project, gcp_exc = get_secret_backend()
    if backend == "gcp":
        kids = set()
        try:
            # List all secrets under the project and inspect their enabled versions for kid payloads
            parent = f"projects/{project}"
            for secret in client.list_secrets(request={"parent": parent}):
                secret_id = secret.name.split("/")[-1]
                # Inspect versions for this secret and find any payloads with a kid key
                versions = client.list_secret_versions(request={"parent": f"projects/{project}/secrets/{secret_id}"})
                for v in versions:
                    if getattr(v, "state", None) and getattr(v.state, "name", "") != "ENABLED":
                        continue
                    try:
                        payload = client.access_secret_version(request={"name": v.name}).payload.data.decode()
                        data = json.loads(payload)
                        kk = data.get("kid")
                        if kk:
                            kids.add(kk)
                    except Exception:
                        continue
            return sorted(kids)
        except Exception:
            # If listing secrets fails for any reason, fall back to fs
            pass
    # Filesystem fallback: list keys in rotated weeks
    kids = []
    for p in KEY_DIR.glob("week_*/**/*_private.pem"):
        try:
            name = p.name
            kids.append(name.split("_")[0])
        except Exception:
            continue
    return sorted(set(kids))


def _fs_path_for(kid: str) -> Tuple[Path, Path]:
    # filesystem fallback: keep per-week directories to avoid proliferating top-level files
    week_start = _week_start_for_kid(kid)
    week_dir = KEY_DIR / f"week_{week_start.strftime('%Y%m%d')}"
    week_dir.mkdir(parents=True, exist_ok=True)
    return (week_dir / f"{kid}_private.pem", week_dir / f"{kid}_public.pem")


def _week_start_for_kid(kid: str) -> datetime.date:
    """Return the Monday (week-start) date for the given kid (YYYYMMDD)."""
    try:
        dt = datetime.datetime.strptime(kid, "%Y%m%d").date()
    except Exception:
        # If parsing fails, fall back to today
        dt = datetime.date.today()
    # Monday is weekday 0
    week_start = dt - datetime.timedelta(days=dt.weekday())
    return week_start


def _week_secret_id_for_kid(kid: str, suffix: str) -> str:
    """Return a secret id string for the week containing `kid` and given suffix ('private'|'public')."""
    week_start = _week_start_for_kid(kid)
    return f"{week_start.strftime('%Y%m%d')}-{suffix}"


def store_key(kid: str, priv_pem: str, pub_pem: str) -> None:
    """Store key material. Filesystem fallback used in most cases."""
    # Decide backend via factory
    backend, client, project, gcp_exc = get_secret_backend()
    if backend == "gcp":
        # Store versions under a weekly secret (one secret per week) to avoid creating
        # a secret resource per day. Each version payload contains JSON {"kid":..., "pem":...}.
        for suffix, pem in (("private", priv_pem), ("public", pub_pem)):
            secret_id = _week_secret_id_for_kid(kid, suffix)
            parent = f"projects/{project}"
            # Attempt to create the secret resource if it doesn't exist.
            try:
                client.create_secret(
                    request={
                        "parent": parent,
                        "secret_id": secret_id,
                        "secret": {"replication": {"automatic": {}}},
                    }
                )
            except Exception as exc:
                # Only ignore if secret already exists, otherwise let it propagate
                if gcp_exc is not None and isinstance(exc, gcp_exc.AlreadyExists):
                    pass
                else:
                    # Re-raise non-AlreadyExists exceptions so callers can detect failures
                    raise

            payload = json.dumps({"kid": kid, "pem": pem})
            try:
                client.add_secret_version(
                    request={
                        "parent": f"projects/{project}/secrets/{secret_id}",
                        "payload": {"data": payload.encode()},
                    }
                )
            except Exception as exc:
                # If the add version fails due to NotFound, attempt to create secret and retry once
                if gcp_exc is not None and isinstance(exc, gcp_exc.NotFound):
                    try:
                        client.create_secret(
                            request={
                                "parent": parent,
                                "secret_id": secret_id,
                                "secret": {"replication": {"automatic": {}}},
                            }
                        )
                    except Exception:
                        # ignore create failure
                        pass
                    # retry add_secret_version; allow exceptions to bubble up if they continue
                    client.add_secret_version(
                        request={
                            "parent": f"projects/{project}/secrets/{secret_id}",
                            "payload": {"data": payload.encode()},
                        }
                    )
                else:
                    # Re-raise non-NotFound errors for callers to handle
                    raise
        return

    # Filesystem fallback
    priv_path, pub_path = _fs_path_for(kid)
    priv_path.write_bytes(priv_pem.encode())
    pub_path.write_bytes(pub_pem.encode())


def load_key(kid: str) -> Optional[Tuple[str, str]]:
    """Load key material for `kid`. Returns (priv_pem, pub_pem) or None."""
    backend, client, project, gcp_exc = get_secret_backend()
    # backend, client, project, gcp_exc already retrieved; we use them below

    if backend == "gcp":
        # Look up in the weekly secrets for the week that contains kid. Search versions newest->oldest
        priv_secret_id = _week_secret_id_for_kid(kid, "private")
        pub_secret_id = _week_secret_id_for_kid(kid, "public")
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
                        if gcp_exc is not None and isinstance(exc, gcp_exc.NotFound):
                            parent = f"projects/{project}"
                            # Try to create the two weekly secrets (private/public) if missing
                            for suffix in ("private", "public"):
                                secret_id = _week_secret_id_for_kid(kid, suffix)
                                try:
                                    client.create_secret(
                                        request={
                                            "parent": parent,
                                            "secret_id": secret_id,
                                            "secret": {"replication": {"automatic": {}}},
                                        }
                                    )
                                except Exception:
                                    # ignore any errors creating the resource, best-effort
                                    pass
                    except Exception:
                        # ignore errors while attempting to create
                        pass
                    return None
                # iterate versions (API returns an iterator; convert to list to inspect newest first)
                vers = [v for v in versions]
                # sort by createTime descending if available
                try:
                    vers.sort(key=lambda v: v.create_time, reverse=True)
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
                            return data.get("pem")
                    except Exception:
                        continue
                return None

            priv = _find_pem(priv_secret_id, kid)
            pub = _find_pem(pub_secret_id, kid)
            if priv and pub:
                return priv, pub
            return None
        except Exception:
            return None

    priv_path, pub_path = _fs_path_for(kid)
    if not priv_path.exists() or not pub_path.exists():
        return None
    return priv_path.read_text(), pub_path.read_text()
