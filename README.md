# Opteryx Auth Service

This repository contains the Opteryx Auth service. The project layout has been reorganized to be modular and easier to maintain.

Structure
- `app/main.py` — minimal FastAPI app entrypoint (wires middleware and routers)
- `app/core.py` — shared utilities (client cache, Firestore helper, hashing methods)
- `app/routes/` — HTTP routes grouped by concern (`token`, `admin`, `health`, `keys`)
- `app/middleware/` — custom middleware (e.g., `audit`)
- `app/adapters/` — adapters for external services (Firestore)
- `app/keys.py`, `app/secret_store.py` — key rotation and secret storage
- `cloudbuild/` — Cloud Build configuration and scripts

Local dev
- Use virtualenv (helper script) and install dependencies from `pyproject.toml`.
- Start the app locally with the helper script:

```bash
./scripts/venv.sh
./scripts/run.sh
```

Note: The project now uses the `app` package name as canonical. Imports should use `app.*`.

Build
- The `cloudbuild/` folder contains a basic `cloudbuild.yaml`. Cloud Build will build and push the Docker image using GCR.

Build and pushing to Artifact Registry
- The `cloudbuild/` folder contains a `cloudbuild.yaml` to build and push a container to Artifact Registry.
- The default Artifact Registry path used is `us-east1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/opteryx-auth:$SHORT_SHA`.
- You can use `cloudbuild/build.sh` locally to build and push like:

```bash
AR_REGION=us-east1 AR_REPOSITORY=cloud-run-source-deploy PROJECT_ID=your-project ./cloudbuild/build.sh
```

Endpoints
- `GET /health` — simple health check
- `GET /jwks` — JWKS for rotated keys
- `POST /token` — client_credentials issuance
- `POST /keys/ensure` — ensure key for a date
- Admin endpoints under `/admin/*`

Security
- Keys are stored in `app/secret_store.py` with either a filesystem fallback or GCP Secret Manager when `GCP_PROJECT` is set.

Secret Manager considerations
- To enforce Secret Manager usage and prevent fallback to the filesystem, set the `SECRET_STORE_BACKEND=gcp` environment variable and ensure `GCP_PROJECT`, credentials, and the `google-cloud-secret-manager` package are available in your environment.
- To list configured kids (key ids) stored in the Secret Manager, use `app.keys.list_known_kids()` which will prefer Secret Manager over local files.
- To migrate existing local rotated keys into Secret Manager, run the helper script:

```bash
./scripts/migrate_rotated_keys.py --force-gcp --dry-run
# When satisfied, run without --dry-run and optionally --delete-local to remove files
``` 
