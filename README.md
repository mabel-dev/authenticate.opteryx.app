# Opteryx Authentication Service

This repository contains the Opteryx Authentication service. The project layout has been reorganized to be modular and easier to maintain.

## Separation of Concerns

This service is focused on authentication activities. Registration of new clients is handled by a separate `register.opteryx` service to maintain clear separation of concerns.

This service is responsible for:
- Validating client credentials
- Issuing JWT access tokens
- Managing OAuth flows
- Password resets
- Session management
- Key rotation

For client registration, see the `register.opteryx` service.

Structure
- `app/main.py` — minimal FastAPI app entrypoint (wires middleware and routers)
- `app/core.py` — shared utilities (client cache, Firestore helper, hashing methods)
- `app/routes/` — HTTP routes grouped by concern (`token`, `admin`, `health`, `keys`)
- `app/middleware/` — custom middleware (`audit`, `rate_limit`)
- `app/adapters/` — adapters for external services (Firestore)
- `app/keys.py`, `app/secret_store.py` — key rotation and secret storage
- `cloudbuild/` — Cloud Build configuration and scripts

Local dev
- Use virtualenv (helper script) and install dependencies from `pyproject.toml`.
- Start the app locally with the helper script:

```bash
# Create and activate a Python virtual environment and install the package (from the repository root):
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .

# or use the provided helper
./scripts/venv.sh
# and run
./scripts/run.sh
```

Note: The project now uses the `app` package name as canonical. Imports should use `app.*`.

Common pitfall
- If you try to run `pip install ./app` (or similar) from the repo root or another location, you'll get an error like:

```text
Invalid requirement: './app'
Expected package name at the start of dependency specifier
```

This happens because `./app` is a Python package directory that does not contain a `pyproject.toml` or `setup.py` itself; install the project from the repository root with `pip install -e .` instead. The helper script `./scripts/venv.sh` checks for `pyproject.toml` and will warn you if you run the script from the wrong directory.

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
 - `GET /oauth/authorize` — Authorization endpoint (Authorization Code + PKCE) for browser-based flows
 - `POST /oauth/token` — Token endpoint (Authorization Code exchange + refresh token) for OAuth2 flows

 Security
- Keys are stored in `app/secret_store.py` with either a filesystem fallback or GCP Secret Manager when `GCP_PROJECT` is set.
- **Rate limiting** is enabled to prevent brute-force attacks (see `RATE_LIMITING_CORS.md`)
- **CORS** is configurable via `CORS_ORIGINS` environment variable (see `RATE_LIMITING_CORS.md`)
- **Argon2** password hashing with per-client salts for client secrets
- **Audit logging** for all requests via middleware

Browser-based authorization (PKCE)
- The auth service also supports a basic Authorization Code + PKCE flow for browser-based and public clients:
	- `GET /oauth/authorize` — clients redirect the browser here to obtain an authorization code. The endpoint requires `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`, and `code_challenge_method` (S256 preferred).
	- `POST /oauth/token` — exchange an authorization code for an access_token and a refresh_token. Public clients should exchange the code using `code_verifier` instead of a client secret.
	- Refresh tokens are stored server-side and a cookie named `opteryx_refresh` is set on the `POST /oauth/token` response (HttpOnly, Secure, SameSite=Lax). Frontend apps can use the cookie to refresh access tokens by calling the token endpoint with `grant_type=refresh_token`.

Security considerations:
- PKCE must be used for public clients; plain code_challenge may be accepted only for legacy clients.
- Refresh tokens are set as HttpOnly cookies to avoid client-side JS access. Use HTTPS in production so cookies are marked Secure.
- Do not use `client_credentials` from the browser, as it requires a client secret that cannot be kept safe in a public client.

Example browser PKCE client (JavaScript)

```javascript
// Generate a code_verifier and code_challenge
function base64URLEncode(buffer) {
	return btoa(String.fromCharCode(...new Uint8Array(buffer)))
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '');
}

async function pkceChallengeFromVerifier(verifier) {
	const encoder = new TextEncoder();
	const data = encoder.encode(verifier);
	const digest = await crypto.subtle.digest('SHA-256', data);
	return base64URLEncode(digest);
}

// 1. Generate verifier + challenge, then redirect to authorize endpoint:
const verifier = [...crypto.getRandomValues(new Uint8Array(64))].map(x => String.fromCharCode(x)).join('').slice(0,64);
const challenge = await pkceChallengeFromVerifier(verifier);
localStorage.setItem('pkce_verifier', verifier);
window.location = `https://authenticate.example/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`;

// 2. At your redirect_uri: exchange code for tokens
const code = new URLSearchParams(window.location.search).get('code');
const verifierStored = localStorage.getItem('pkce_verifier');
const resp = await fetch('https://authenticate.example/oauth/token', {
	method: 'POST',
	credentials: 'include', // include cookies for refresh token
	headers: {'Content-Type': 'application/x-www-form-urlencoded'},
	body: new URLSearchParams({
		'grant_type': 'authorization_code',
		'code': code,
		'redirect_uri': redirectUri,
		'client_id': clientId,
		'code_verifier': verifierStored,
	})
});
const data = await resp.json();
const accessToken = data.access_token; // keep in memory
```

Rate Limiting & CORS
- See [RATE_LIMITING_CORS.md](./RATE_LIMITING_CORS.md) for detailed configuration
- Configure allowed origins via `CORS_ORIGINS` environment variable
- Rate limits: 10 req/min for `/token`, 30 req/min for admin endpoints
- Example: `.env.example`

Secret Manager considerations
- To enforce Secret Manager usage and prevent fallback to the filesystem, set the `SECRET_STORE_BACKEND=gcp` environment variable and ensure `GCP_PROJECT`, credentials, and the `google-cloud-secret-manager` package are available in your environment.
- To list configured kids (key ids) stored in the Secret Manager, use `app.keys.list_known_kids()` which will prefer Secret Manager over local files.
- To migrate existing local rotated keys into Secret Manager, run the helper script:

```bash
./scripts/migrate_rotated_keys.py --force-gcp --dry-run
# When satisfied, run without --dry-run and optionally --delete-local to remove files
``` 


## JWT

### Header

~~~json
{
  "alg": "RS256",
  "kid": kid,
  "typ": "JWT"
}
~~~

kid is rotated daily

## Payload

{
  "sub": username,
  "iss": "https://authenticate.opteryx.app",
  "aud": "opteryx",
  "iat": timestamp,
  "exp": timestamp,
  "scope": scope,
  "worker": worker,
  "entitlements": entitlements
}