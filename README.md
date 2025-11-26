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
