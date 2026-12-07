# Opteryx Authentication Service

This repository contains the Opteryx Authentication service. The project layout has been reorganized to be modular and easier to maintain.

## Separation of Concerns

This service is focused on authentication activities. Registration of new clients is handled by a separate `register.opteryx` service to maintain clear separation of concerns.

This service is responsible for:
- Validating client credentials
- Issuing JWT access tokens
- Managing OAuth flows (PKCE, client credentials)
- Password resets
- Session management
- Key rotation
- Personal Access Token (PAT) management for machine clients

For client registration, see the `register.opteryx` service.

## Table of Contents

- [User Journeys](#user-journeys)
  - [Machine-to-Machine Authentication](#machine-to-machine-authentication)
  - [Credential-less Workload Authentication (OIDC)](#credential-less-workload-authentication-oidc)
  - [Service Accounts](#service-accounts)
  - [Browser/SPA Authentication](#browserspa-authentication)
  - [Token Refresh](#token-refresh)
- [API Overview](#api-overview)
- [Local Development](#local-development)
- [Detailed API Reference](#detailed-api-reference)
- [Security](#security)

---

## User Journeys

### Machine-to-Machine Authentication

**Creating Client Credentials (PATs)**

Personal Access Tokens (PATs) are secrets that allow machine clients (scripts, services, CI/CD pipelines) to authenticate without user interaction.

```mermaid
sequenceDiagram
    participant Admin as Admin/User
    participant Auth as Auth Service
    participant Firestore as Firestore DB
    
    Admin->>Auth: POST /clients/{client_id}/credentials
    Note over Admin,Auth: {type: "interactive", expires_in_days: 90, scopes: [...]}
    Auth->>Auth: Generate random secret (32 bytes)
    Auth->>Auth: Hash secret with Argon2
    Auth->>Firestore: Store credential metadata + hash
    Firestore-->>Auth: Credential created
    Auth-->>Admin: Return {credential_id, secret}
    Note over Auth,Admin: ⚠️ Secret shown only once!
```

**Steps:**

1. **Create a credential** by calling `POST /clients/{client_id}/credentials`:
   ```bash
   curl -X POST https://authenticate.opteryx.app/clients/my-client/credentials \
     -H "Content-Type: application/json" \
     -d '{
       "type": "interactive",
       "expires_in_days": 90,
       "scopes": []
     }'
   ```

2. **Save the secret** — it's only shown once in the response:
   ```json
   {
     "client_id": "my-client",
     "credential_id": "abc-123-def",
     "secret": "xxxxxxxxxxxxxxxxxxxxxxxxxxx",
     "expires_in_days": 90
   }
   ```

3. **Store securely** — save the `credential_id` and `secret` in a secure location (environment variables, secrets manager, etc.)

**Using Client Credentials**

```mermaid
sequenceDiagram
    participant Client as Machine Client
    participant Auth as Auth Service
    participant Firestore as Firestore DB
    participant API as Protected API
    
    Client->>Auth: POST /token (client_credentials grant)
    Note over Client,Auth: client_id + client_secret
    Auth->>Firestore: Lookup credential by client_id
    Auth->>Auth: Verify secret hash with Argon2
    Auth->>Firestore: Update last_used_at timestamp
    Auth->>Auth: Mint access token (5 min lifetime)
    Auth-->>Client: Return access_token
    Client->>API: Request with Authorization: Bearer {token}
    API->>API: Validate JWT signature & expiry
    API-->>Client: Protected resource
```

**Steps:**

1. **Obtain access token** using client credentials:
   ```bash
   curl -X POST https://authenticate.opteryx.app/token \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d "grant_type=client_credentials&client_id=my-client&client_secret=xxxxxxxxxxxxxxxxxxxxxxxxxxx"
   ```

2. **Response** contains a short-lived access token:
   ```json
   {
     "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
     "token_type": "bearer",
     "expires_in": 300
   }
   ```

3. **Use the token** in API requests:
   ```bash
   curl https://api.opteryx.app/resource \
     -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
   ```

**Managing Credentials**

- **List credentials**: `GET /clients/{client_id}/credentials` — shows all active credentials (without secrets)
- **Revoke credential**: `DELETE /clients/{client_id}/credentials/{credential_id}` — immediately revokes access

```bash
# List all credentials for a client
curl https://authenticate.opteryx.app/clients/my-client/credentials

# Revoke a specific credential
curl -X DELETE https://authenticate.opteryx.app/clients/my-client/credentials/abc-123-def
```

---

### Credential-less Workload Authentication (OIDC)

A workload does not need a stored secret to prove who it is. Its platform
already mints a short-lived, signed OIDC token describing it; this service
verifies that token against the platform's JWKS, matches it to a registered
workload, and returns **the same access token the `client_credentials` grant
issues** for that client. The stored secrets go away, and there is nothing
left to rotate or leak.

Two providers:

| Provider | Workload | Matched on | May pin |
|---|---|---|---|
| `github` | A GitHub Actions workflow run | `repository_id` | `job_workflow_ref`, `ref`, `environment` |
| `google` | A GCP service account — Cloud Run, GCE, Cloud Functions, GKE | `sub` (the service account's unique id) | `email` |

**Always the immutable id, never the name.** Repositories get renamed,
transferred and deleted; service accounts get deleted and recreated. In both
cases the *name* becomes available to somebody else, who would inherit
whatever it was granted. The ids are never reissued. The readable name is
stored as `label` for whoever reads the record, and is never matched.

This is not a new principal type. A federated binding is a second kind of
credential on an existing machine client, stored beside that client's PATs.
Same `client_id`, same `policies` claim, same 5-minute lifetime - only the
proof of identity differs, so nothing downstream needs to know.

```mermaid
sequenceDiagram
    participant Job as GitHub Actions job
    participant GH as GitHub OIDC issuer
    participant Auth as Auth Service
    participant Firestore as Firestore DB
    participant API as Protected API

    Job->>GH: Request ID token for audience
    Note over Job,GH: needs `permissions: id-token: write`
    GH-->>Job: Signed OIDC JWT (repository_id, job_workflow_ref, ...)
    Job->>Auth: POST /token (token-exchange grant)
    Auth->>GH: Fetch JWKS (cached, 1h)
    Auth->>Auth: Verify signature, iss, aud, exp/iat/nbf
    Auth->>Firestore: Look up binding by repository_id
    Auth->>Auth: Check job_workflow_ref pin, expiry
    Auth->>Auth: Mint access token for the bound client_id
    Auth-->>Job: Return access_token
    Job->>API: Request with Authorization: Bearer {token}
```

**Registering a GitHub repository**

Find the id with:

```bash
gh api repos/OWNER/NAME --jq .id
```

Then register it against an existing client, either with the script:

```bash
python scripts/register_federated_credential.py my-client \
  --repository mabel-dev/opteryx-core \
  --repository-id 123456789 \
  --job-workflow-ref 'mabel-dev/opteryx-core/.github/workflows/scan.yaml@refs/heads/main' \
  --permission 'security.*:writer'
```

(pass `--repository` alone and the script looks the id up for you, using
`GITHUB_TOKEN` if the repository is private), or over HTTP:

```bash
curl -X POST https://authenticate.opteryx.app/clients/my-client/federated-credentials \
  -H "Authorization: Bearer <token for my-client>" \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "github",
    "subject": "123456789",
    "label": "mabel-dev/opteryx-core",
    "constraints": {
      "job_workflow_ref": "mabel-dev/opteryx-core/.github/workflows/scan.yaml@refs/heads/main"
    }
  }'
```

`constraints` is optional. Without it the binding admits any workflow on any
ref in that repository; with `job_workflow_ref`, exactly one workflow file on
one ref. Pin it for anything that grants more than read access - a
repository-wide binding is claimable by any workflow a contributor can add.
Where two bindings match, the one pinning more claims wins.

Bindings never expire by default: there is no secret to leak, so the usual
reason to time-box a credential does not apply. Pass `expires_in_days` (max
365) if you want one to lapse anyway.

They are listed and revoked through the same endpoints as PATs:

```bash
curl https://authenticate.opteryx.app/clients/my-client/credentials
curl -X DELETE https://authenticate.opteryx.app/clients/my-client/credentials/abc-123-def
```

**Registering a GCP service account**

Anything running as the service account - Cloud Run, a GCE VM, a Cloud
Function, a GKE pod with Workload Identity - can then authenticate with no
stored key. Find its unique id:

```bash
gcloud iam service-accounts describe scanner@my-project.iam.gserviceaccount.com \
  --format='value(uniqueId)'
```

```bash
python scripts/register_federated_credential.py my-client \
  --service-account scanner@my-project.iam.gserviceaccount.com
```

(pass `--service-account` alone and the script looks the id up through
Application Default Credentials), or over HTTP with
`{"provider": "google", "subject": "<uniqueId>", "label": "<email>"}`.

The workload fetches its token from the metadata server:

```bash
curl -H 'Metadata-Flavor: Google' \
  'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://authenticate.opteryx.app'
```

or, in Python, `GoogleWorkloadAuthenticator()` from `opteryx-upload` does the
fetch and the exchange.

**A human's Google token is refused.** A person signing in with Google gets a
token from the same issuer with the same shape of `sub`, so this service
additionally requires the `email` claim to end `gserviceaccount.com` - no
human's does. That makes the exclusion structural rather than dependent on the
audience allowlist being configured correctly. A token with no `email` claim
is refused for the same reason.

**What the workflow needs**

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write    # without this there is no token to present
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/upload_scan_results.py
```

`id-token: write` is what makes GitHub set `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN` in the job environment. Note that adding a
`permissions:` block at all narrows the whole job to what it lists, so include
`contents: read` if the job checks out code.

The `opteryx-upload` client does the rest:

```python
from opteryx_upload import ContractClient, GitHubOIDCAuthenticator

client = ContractClient(token=GitHubOIDCAuthenticator())
```

**Audience**

The workflow must request the audience this service expects - by default
`https://authenticate.opteryx.app`, overridable with the `GITHUB_OIDC_AUDIENCE`
config key (comma-separated to accept more than one). This is what stops a
token minted for another relying party - GCP Workload Identity Federation, say -
from being replayed here. A binding may additionally pin `audience` when the
service accepts several.

---

### Service Accounts

A service account is an identity for a machine — a CI job, a script, a
scheduled task — that a user creates and owns. It is an ordinary principal:
the `client_id` is the string policies are written against, it authenticates
with the same PATs and federated bindings as any other machine client, and
nothing downstream knows it is one.

What makes it useful is that it is *not* you. A PAT on your own account
carries everything your account can reach; a service account carries only what
it has been granted, so a credential that leaks costs you that account rather
than everything.

**Creating one**

```bash
curl -X POST https://authenticate.opteryx.app/service-accounts \
  -H "Authorization: Bearer <your token>" \
  -H "Content-Type: application/json" \
  -d '{"client_id": "scanbot", "description": "uploads scan results"}'
```

Names are flat and first-come — one namespace shared with every other account,
human ones included — and cannot be changed. `409` means the name is taken; it
deliberately does not say by what.

**Service accounts require a billing account.** The owner must be an active
member of one, and the service account is attached to it as a member of its
own, so its usage lands on that bill. How many a plan may hold is
control.opteryx's to decide (`GET /v1/accounts/{id}/service-accounts` reports
the quota). Two failure modes to expect:

| Status | Meaning |
|--------|---------|
| 402 | The owner has no billing account, or the plan has no room for another |
| 503 | The billing service could not be reached — nothing was created, retry |

There is no unbilled service account: the seat is claimed at control.opteryx
*before* the identity is written here, and released if that write fails. The
other order risks the worse failure — an identity that authenticates and bills
nobody.

**Granting it access**

Exactly as you would a person, against the `client_id` as the principal:

```bash
curl -X POST https://policy.opteryx.app/v1/policies/workspace/opteryx/policies \
  -H "Authorization: Bearer <token>" \
  -d '{"principal": {"identity": "scanbot"}, "role": "writer", "pattern": "ops.sast_bandit"}'
```

The exchange grants nothing by itself. A service account with no policies gets
a perfectly valid token that can do nothing, which is the correct default.

**Attaching credentials**

The credentials endpoints accept the owner as well as the client itself, so
the same calls work against a service account you own:

```bash
# a PAT
curl -X POST https://authenticate.opteryx.app/clients/scanbot/credentials ...
# or no secret at all
python scripts/register_federated_credential.py scanbot --repository owner/name
```

**Managing them**

- `GET /service-accounts` — the ones you own
- `GET /service-accounts/{client_id}` — one of them
- `DELETE /service-accounts/{client_id}` — deletes it and every credential
  attached to it, and releases the billing seat

Someone else's service account answers `404`, not `403` — which names are
taken is discoverable at creation time, but who owns them is not.

Deleting one does **not** remove its grants: those are policy.opteryx's
records, written against a principal string, and this service does not delete
another service's data. They will apply to nobody — and to anyone who later
takes the name. Revoke them first if that matters.

---

### Browser/SPA Authentication

Browser-based applications use the **Authorization Code + PKCE** flow to authenticate users securely without exposing secrets.

```mermaid
sequenceDiagram
    participant Browser as Browser/SPA
    participant Auth as Auth Service
    participant Firestore as Firestore DB
    participant IDP as Identity Provider (Google/MS)
    
    Browser->>Browser: Generate code_verifier + code_challenge
    Browser->>Auth: GET /oauth/authorize?response_type=code&...
    Note over Browser,Auth: Includes code_challenge (PKCE)
    Auth->>IDP: Redirect to IDP login
    IDP-->>Browser: User authenticates
    Browser->>Auth: Redirect back with authorization code
    Auth->>Firestore: Store auth code + code_challenge
    Auth-->>Browser: Redirect to client with code
    Browser->>Auth: POST /oauth/token (authorization_code grant)
    Note over Browser,Auth: Includes code + code_verifier
    Auth->>Firestore: Verify code, code_challenge matches verifier
    Auth->>Firestore: Store refresh token (28 day lifetime)
    Auth->>Auth: Mint access token (5 min) + refresh token
    Auth-->>Browser: Set HttpOnly cookie + return tokens
    Note over Browser: Store access token in memory only
```

**Key Points:**

- **PKCE** (Proof Key for Code Exchange) is required for public clients
- **Refresh tokens** are stored as `HttpOnly` cookies (`opteryx_refresh`)
- **Access tokens** have a 5-minute lifetime and should be stored in memory only
- When the access token expires, use the refresh token to get a new one

---

### Token Refresh

```mermaid
sequenceDiagram
    participant Client as Browser/Client
    participant Auth as Auth Service
    participant Firestore as Firestore DB
    
    Note over Client: Access token expires
    Client->>Auth: POST /token (refresh_token grant)
    Note over Client,Auth: Includes refresh_token
    Auth->>Auth: Decode & verify refresh token JWT
    Auth->>Firestore: Lookup refresh token by JTI
    Auth->>Auth: Validate sequence number (reuse detection)
    Auth->>Firestore: Increment sequence atomically
    Auth->>Auth: Mint new refresh token (seq+1)
    Auth->>Auth: Mint new access token (5 min)
    Auth->>Firestore: Update refresh token doc
    Auth-->>Client: Return both new tokens
    Note over Client: Use new access token, store new refresh token
```

**Refresh Token Rotation:**

- Each refresh generates a **new refresh token** with an incremented sequence number
- The old refresh token becomes invalid
- If a token is reused (sequence mismatch), it indicates compromise — all tokens for that user are revoked

---

## Project Structure

- `app/main.py` — minimal FastAPI app entrypoint (wires middleware and routers)
- `app/core.py` — shared utilities (client cache, Firestore helper, hashing methods)
- `app/routes/` — HTTP routes grouped by concern (`token`, `credentials`, `oauth`, `admin`, `health`, `keys`)
- `app/middleware/` — custom middleware (`audit`, `rate_limit`, `cors`)
- `app/adapters/` — adapters for external services (Firestore)
- `app/keys.py`, `app/secret_store.py` — key rotation and secret storage
- `app/client_credentials.py` — PAT management with Argon2 hashing
- `app/federated_credentials.py` — credential-less CI bindings (GitHub Actions OIDC)
- `app/service_accounts.py` — user-owned machine principals, and their billing seats
- `app/auth/` — authentication managers, models, and strategies
- `.github/workflows/deploy.yaml` — build, push and deploy on every push to main

---

## Local Development

Use virtualenv (helper script) and install dependencies from `pyproject.toml`.
Start the app locally with the helper script:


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

**Note:** The project now uses the `app` package name as canonical. Imports should use `app.*`.

**Common pitfall:** If you try to run `pip install ./app` (or similar) from the repo root or another location, you'll get an error like:

```text
Invalid requirement: './app'
Expected package name at the start of dependency specifier
```

This happens because `./app` is a Python package directory that does not contain a `pyproject.toml` or `setup.py` itself; install the project from the repository root with `pip install -e .` instead. The helper script `./scripts/venv.sh` checks for `pyproject.toml` and will warn you if you run the script from the wrong directory.

**Deploy:** `.github/workflows/deploy.yaml` builds the image, pushes it to Artifact Registry and points the Cloud Run service at it on every push to main, then records its SBOM.

---


## API Overview

**Status:** Published

Base URL: https://authenticate.opteryx.app

End Point                                      | GET | POST | PATCH | DELETE
---------------------------------------------- | --- | ---- | ----- | ------
`/health`                                      | Health Check | - | - | -
`/jwks`                                        | Read JWKS | - | - | -
`/token`                                       | - | Token Endpoint (all grants) | - | -
`/oauth/authorize`                             | Start OAuth Flow | - | - | -
`/oauth/token`                                 | - | Exchange Auth Code | - | -
`/auth/google/authorize`                       | Initiate Google OAuth | - | - | -
`/auth/google/callback`                        | Google OAuth Callback | - | - | -
`/auth/github/authorize`                       | Initiate GitHub OAuth | - | - | -
`/auth/github/callback`                        | GitHub OAuth Callback | - | - | -
`/auth/microsoft/authorize`                    | Initiate Microsoft OAuth | - | - | -
`/auth/microsoft/callback`                     | Microsoft OAuth Callback | - | - | -
`/clients/{client_id}/credentials`             | List Credentials | Create PAT | - | -
`/clients/{client_id}/credentials/{cred_id}`   | - | - | - | Revoke PAT or binding
`/clients/{client_id}/federated-credentials`   | - | Register CI binding | - | -
`/service-accounts`                            | List Own | Create | - | -
`/service-accounts/{client_id}`                | Get | - | - | Delete
`/keys/ensure`                                 | - | Ensure Key Exists | - | -
`/admin/*`                                     | Admin Operations | Create | Update | Delete

---

## Detailed API Reference

### Client Credentials Management

#### Create PAT (Personal Access Token)

**Request:**
```
[POST] /clients/{client_id}/credentials
Content-Type: application/json
```

**Body:**
```json
{
  "type": "interactive",
  "expires_in_days": 90,
  "scopes": []
}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| type | string | no | Credential type: "interactive" (auto-generated ID) or custom name |
| expires_in_days | integer | no | Days until expiry (1-90, default: 90) |
| scopes | array[string] | no | List of allowed scopes |

**Response (200 OK):**
```json
{
  "client_id": "my-client",
  "credential_id": "abc-123-def",
  "secret": "xxxxxxxxxxxxxxxxxxxxxxxxxxx",
  "expires_in_days": 90
}
```

⚠️ **The secret is shown only once!** Store it securely.

---

#### List Credentials

**Request:**
```
[GET] /clients/{client_id}/credentials
```

**Response (200 OK):**
```json
[
  {
    "credential_id": "abc-123-def",
    "type": "interactive",
    "created_at": "2026-01-15T10:00:00Z",
    "expires_at": "2026-04-15T10:00:00Z",
    "scopes": [],
    "last_used_at": "2026-01-15T12:00:00Z"
  }
]
```

---

#### Revoke Credential

**Request:**
```
[DELETE] /clients/{client_id}/credentials/{credential_id}
```

**Response (204 No Content):** Credential successfully revoked.

---

### Token Endpoint



### Token Endpoint

**Request:**
```
[POST] /token
Content-Type: application/x-www-form-urlencoded
```

**Supported Grant Types:**

1. **client_credentials** — Machine-to-machine authentication
2. **refresh_token** — Refresh an expired access token
3. **authorization_code** — Exchange authorization code for tokens (via `/oauth/token`)
4. **urn:ietf:params:oauth:grant-type:token-exchange** — Credential-less CI authentication (RFC 8693)

---

#### Grant Type: client_credentials

**Form Parameters:**

| Name | Type | Required | Description |
|------|------|----------|-------------|
| grant_type | string | yes | Must be "client_credentials" |
| client_id | string | yes | Client identifier |
| client_secret | string | yes | A secret stored in the client's `auth_tokens` (PAT or client secret) |

**Example Request:**
```bash
curl -X POST https://authenticate.opteryx.app/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=my-client&client_secret=xxx"
```

**Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "expires_in": 300
}
```

The only credential store for this grant is the client's `auth_tokens`
subcollection. A `secret_hash` on the account record itself authenticates
nothing: a client with no matching entry in `auth_tokens` is refused with
`401 authentication failed` and `WWW-Authenticate: Bearer error="invalid_client"`,
the same answer a wrong secret gets.

---

#### Grant Type: refresh_token

**Form Parameters:**

| Name | Type | Required | Description |
|------|------|----------|-------------|
| grant_type | string | yes | Must be "refresh_token" |
| refresh_token | string | yes | Valid refresh token |

**Example Request:**
```bash
curl -X POST https://authenticate.opteryx.app/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token&refresh_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
```

**Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "expires_in": 300
}
```

**Note:** A new refresh token is returned with each refresh (rotation).

**Refresh Token Rotation Process (Atomic):**

1. Decode refresh JWT and verify signature, expiry, and format
2. Lookup `users/{username}/refresh-tokens/{jti}` document in Firestore
3. **Validate sequence number**: If `seq` in JWT doesn't match `sequence-id` in document, token was reused (compromise)
4. Check if document exists and is not expired; missing/deleted doc means revoked
5. **Atomic update**: Increment `sequence-id` in the same document (Firestore transaction)
6. Mint new refresh token with incremented sequence number (`seq+1`)
7. Fetch user policies and embed in new access token
8. Return both new access token and new refresh token

**Reuse Detection:** If sequence mismatch detected (step 3), ALL refresh tokens for that user are deleted immediately to prevent further compromise.

---

---

#### Grant Type: urn:ietf:params:oauth:grant-type:token-exchange

RFC 8693 token exchange, used for credential-less CI authentication. The caller
presents an OIDC token its CI platform minted for it and receives the access
token the bound client would have got from `client_credentials`. See
[Credential-less Workload Authentication](#credential-less-workload-authentication-oidc).

**Form Parameters:**

| Name | Type | Required | Description |
|------|------|----------|-------------|
| grant_type | string | yes | Must be "urn:ietf:params:oauth:grant-type:token-exchange" |
| subject_token | string | yes | The workload's OIDC token - a GitHub Actions ID token, or a GCP identity token |
| subject_token_type | string | no | `urn:ietf:params:oauth:token-type:jwt` (default) or `...:id_token` |

**Example Request:**
```bash
curl -X POST https://authenticate.opteryx.app/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token=$ACTIONS_ID_TOKEN"
```

**Response (200 OK):** identical to `client_credentials` - deliberately, so a
caller can switch between the two without changing anything else.
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "expires_in": 300
}
```

**Verification performed:**

1. `iss` names a known provider, which decides everything below
2. Signature against that provider's JWKS, algorithm pinned to RS256 (cached
   one hour; refetched when the provider rotates to an unseen `kid`,
   rate-limited so junk `kid`s cannot amplify requests at it)
3. `aud` is one this service accepts (`GITHUB_OIDC_AUDIENCE`)
4. `exp` / `iat` / `nbf`, with 30s of clock skew
5. Any provider-specific check - for Google, that the token belongs to a
   service account rather than a person
6. The provider's subject claim resolves to a registered binding whose
   `constraints`, `audience` pin and expiry all admit the token

Every failure returns the same opaque `401 authentication failed` with
`WWW-Authenticate: Bearer error="invalid_grant"`. The reason goes to the log:
whether a given repository is registered is not something an unauthenticated
prober gets to learn by diffing error messages.

**Error Responses:**

| Status | Error Code | Description |
|--------|-----------|-------------|
| 400 | invalid_request | Missing or malformed parameters |
| 401 | invalid_grant | Token expired, revoked, or reused |
| 401 | invalid_client | Invalid client credentials |
| 429 | - | Rate limit exceeded |

**Headers (on 401):**
```
WWW-Authenticate: Bearer error="invalid_grant"
```

---

### JWKS Endpoint

**Request:**
```
[GET] /jwks
```

**Response (200 OK):**
```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "2026-01-15",
      "use": "sig",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

**Description:** Returns the JSON Web Key Set used to verify JWT signatures. Keys are rotated daily.

---

### OAuth Authorization Flow

#### Start Authorization

**Request:**
```
[GET] /oauth/authorize?response_type=code&client_id=...&redirect_uri=...&code_challenge=...&code_challenge_method=S256
```

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| response_type | string | yes | Must be "code" |
| client_id | string | yes | Client identifier |
| redirect_uri | string | yes | Must match registered redirect URI |
| code_challenge | string | yes | PKCE code challenge (SHA-256 hash) |
| code_challenge_method | string | yes | Must be "S256" |
| state | string | no | Optional state parameter for CSRF protection |
| scope | string | no | Space-separated list of requested scopes |

**Response:** Redirects to identity provider (Google/Microsoft) for authentication, then back to `redirect_uri` with authorization code.

---

#### Exchange Authorization Code

**Request:**
```
[POST] /oauth/token
Content-Type: application/x-www-form-urlencoded
```

**Form Parameters:**

| Name | Type | Required | Description |
|------|------|----------|-------------|
| grant_type | string | yes | Must be "authorization_code" |
| code | string | yes | Authorization code from /oauth/authorize |
| redirect_uri | string | yes | Must match original request |
| client_id | string | yes | Client identifier |
| code_verifier | string | yes | PKCE code verifier (plaintext) |

**Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "expires_in": 300
}
```

**Note:** Refresh token is also set as an `HttpOnly` cookie named `opteryx_refresh`.

---

### OAuth Provider Endpoints

These endpoints handle OAuth flows with specific identity providers (Google, GitHub, Microsoft). They redirect users to the provider for authentication, then handle the callback to issue tokens.

#### Google OAuth

**Initiate Google Login:**
```
[GET] /auth/google/authorize
```

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| redirect_uri | string | yes | URL to redirect after authentication |
| state | string | no | Optional state parameter for CSRF protection |

**Response:** Redirects to Google's OAuth consent screen.

**Callback:**
```
[GET] /auth/google/callback
```

Handles the callback from Google. If the user is registered, issues access and refresh tokens. If not registered, redirects to `https://register.opteryx.app/oauth-register` with email, provider, and account_id query parameters.

---

#### GitHub OAuth

**Initiate GitHub Login:**
```
[GET] /auth/github/authorize
```

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| redirect_uri | string | yes | URL to redirect after authentication |
| state | string | no | Optional state parameter for CSRF protection |

**Response:** Redirects to GitHub's OAuth authorization page.

**Callback:**
```
[GET] /auth/github/callback
```

Handles the callback from GitHub. If the user is registered, issues access and refresh tokens. If not registered, redirects to `https://register.opteryx.app/oauth-register` with email, provider, and account_id query parameters.

---

#### Microsoft OAuth

**Initiate Microsoft Login:**
```
[GET] /auth/microsoft/authorize
```

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| redirect_uri | string | yes | URL to redirect after authentication |
| state | string | no | Optional state parameter for CSRF protection |

**Response:** Redirects to Microsoft's OAuth authorization page.

**Callback:**
```
[GET] /auth/microsoft/callback
```

Handles the callback from Microsoft. If the user is registered, issues access and refresh tokens. If not registered, redirects to `https://register.opteryx.app/oauth-register` with email, provider, and account_id query parameters.

**Which Microsoft accounts can sign in** is set by the `microsoft-oauth-tenant-id` secret (or `MICROSOFT_TENANT`): a tenant GUID (that organisation only), `organizations` (any work/school account), `common` (work/school plus personal), or `consumers` (personal only). Defaults to `common`. The app registration's supported account types must be at least as broad.

The returned id_token is checked for consistency (issuer must be `https://login.microsoftonline.com/<its own tid>/v2.0`, audience must be this app, tenant must satisfy the setting above). Registered users are matched on the Microsoft object ID (`account_id`), never on email: in a multi-tenant deployment `mail` is set by the user's own tenant administrator and is not verified. To carry over identities registered before multi-tenant sign-in whose `account_id` doesn't match, set `MICROSOFT_EMAIL_MATCH_TENANTS` to a comma-separated list of tenant IDs you control; email matching is then allowed for sign-ins from those tenants only.

**Note:** For unregistered users, all OAuth callbacks redirect to the registration service with:
- `email` — User's email from the identity provider
- `provider` — Identity provider name ("google", "github", "microsoft")
- `account_id` — Provider-specific account identifier

---

## JWT Structure

### Access Token

**Header:**
```json
{
  "alg": "RS256",
  "kid": "2026-01-15",
  "typ": "JWT"
}
```

**Payload:**
```json
{
  "sub": "username_or_client_id",
  "iss": "https://authenticate.opteryx.app",
  "aud": "opteryx",
  "iat": 1736928000,
  "exp": 1736928300,
  "token_type": "access",
  "policies": [["role", "workspace:pattern"]],
  "scope": "read write"
}
```

**Lifetime:** 5 minutes (300 seconds)

**Policy Embedding:** The `policies` claim contains user permissions embedded at token issuance time. This enables **fast-path validation** without database lookups on every request. Resource servers can check permissions directly from the JWT, only falling back to the policy store if needed.

---

### Refresh Token

**Header:**
```json
{
  "alg": "RS256",
  "kid": "2026-01-15",
  "typ": "JWT"
}
```

**Payload:**
```json
{
  "sub": "username",
  "iss": "https://authenticate.opteryx.app",
  "aud": "opteryx",
  "iat": 1736928000,
  "exp": 1739347200,
  "token_type": "refresh",
  "jti": "uuid-token-id",
  "seq": 1
}
```

**Lifetime:** 28 days (2,419,200 seconds)

**Key Claims:**
- `jti` — Unique token identifier for tracking and revocation
- `seq` — Sequence number for reuse detection (increments on each refresh)

---

## Data Model

### Firestore Schema

**Refresh Tokens:**
```
users/{username}/
  refresh-tokens/{jti}/
    - sequence-id: integer (incremented atomically on rotation)
    - issued-at: timestamp
    - expires-at: timestamp (28 days from issue)
    - device-metadata: object (optional: user-agent, ip, etc.)
    - idp: string ("google", "microsoft", or "credentials")
```

**Revocation:** Refresh tokens are revoked by deleting the document entirely (no flags).

**Client Credentials:**
```
clients/{client_id}/
  credentials/{cred_id}/
    - type: string ("interactive" or custom name)
    - secret_hash: string (Argon2 hashed)
    - created_at: timestamp
    - expires_at: timestamp (max 90 days from creation)
    - scopes: array[string]
    - last_used_at: timestamp (optional)
```

**Federated Credentials (credential-less CI bindings):**
```
clients/{client_id}/
  auth_tokens/{cred_id}/
    - type: string ("github-oidc" | "google-oidc")
    - provider: string ("github" | "google")
    - federation_key: string ("{provider}:{subject}") - the indexed lookup
      key; one packed field so the collection-group query is a single equality
      filter needing only a single-field index. The provider is in the
      key because both providers mint numeric ids, and a repository id must
      never match a service account that happens to share the digits
    - subject: string (the provider's immutable id - what is matched)
    - label: string ("owner/name", or the service account email; for humans,
      never matched)
    - constraints: map[string]string (claims pinned exactly, e.g.
      {"job_workflow_ref": "..."})
    - audience: string | null (optional extra audience pin)
    - created_at / expires_at / last_used_at: timestamp
    - scopes: array[string]
    - permissions: array[[pattern, role]]
```

Bindings sit in the same collection as PATs and carry no `secret_hash`, so
every PAT verification path skips them: a binding can never be presented as a
PAT, and the federated lookup (which filters on `federation_key`) can never
reach a PAT.

> **A COLLECTION_GROUP index on `auth_tokens.federation_key` is required.**
> Firestore's automatic single-field indexes are collection-scoped, and the
> lookup queries the collection *group*. Without it every federated exchange
> fails with `FailedPrecondition` — a 500, not a 401 — and the auth service
> logs `the COLLECTION_GROUP index on auth_tokens.federation_key is missing`.
> Index config is not checked into any repo in this fleet, so each environment
> needs it created once:
>
> **`gcloud` cannot create it.** Both of its index commands refuse, for
> different reasons, and the errors do not say what to use instead:
>
> - `firestore indexes fields update --index=` accepts only `array-config`
>   and `order`. There is no key for query scope, so it can only ever produce
>   a COLLECTION-scoped index.
> - `firestore indexes composite create --query-scope=collection-group` does
>   understand the scope, but rejects a single-field index outright:
>   *"this index is not necessary, configure using single field index
>   controls"*.
>
> Use the console link in the `FailedPrecondition` error — Firestore generates
> a `create_exemption` URL for the exact query that failed — or PATCH the
> field through the Admin API:
>
> ```
> curl -X PATCH -H "Authorization: Bearer $(gcloud auth print-access-token)" \
>   -H "Content-Type: application/json" \
>   "https://firestore.googleapis.com/v1/projects/<project>/databases/(default)/collectionGroups/auth_tokens/fields/federation_key?updateMask=indexConfig" \
>   -d '{"indexConfig":{"indexes":[
>     {"fields":[{"fieldPath":"federation_key","order":"ASCENDING"}],"queryScope":"COLLECTION"},
>     {"fields":[{"fieldPath":"federation_key","order":"DESCENDING"}],"queryScope":"COLLECTION"},
>     {"fields":[{"arrayConfig":"CONTAINS","fieldPath":"federation_key"}],"queryScope":"COLLECTION"},
>     {"fields":[{"fieldPath":"federation_key","order":"ASCENDING"}],"queryScope":"COLLECTION_GROUP"}
>   ]}}'
> ```
>
> The three COLLECTION entries are the defaults the field already inherits;
> writing an exemption replaces the whole list, so dropping them would remove
> indexes rather than add one. That shape is copied from `identities.email`,
> which already carries a COLLECTION_GROUP index in the live project.

**Service Accounts:**
```
clients/{client_id}/
    - type: string ("service_account")
    - owner: string (the identity that may manage it)
    - description: string | null
    - status: string ("active")
    - created_at: timestamp
```

A service account is a client record like any other - same collection, same
credentials subcollection, same principal string. `type` and `owner` are the
only things that distinguish it, and `owner` is what lets someone other than
the client itself manage its credentials.

Its billing membership lives in control.opteryx
(`billing_accounts/{id}/members/{client_id}`, `role: "service_account"`), not
here.

**Key Design Decisions:**
- `jti` is a UUID for refresh tokens; `cred_id` is randomly generated for credentials
- Sequence numbers are stored in the same document and incremented atomically
- Deletion-based revocation simplifies logic and prevents flag-related bugs
- Firestore TTL policy automatically purges expired tokens based on `expires-at`

---

## Security

### Authentication & Authorization

- **Argon2 Password Hashing**: All PATs and client secrets in `auth_tokens` are hashed using Argon2id with secure defaults
- **Short-lived Access Tokens**: 5-minute lifetime reduces exposure window
- **Refresh Token Rotation**: New refresh token issued on each use; old token becomes invalid
- **Reuse Detection**: Sequence numbers detect token replay attacks; all user tokens revoked on compromise
- **PKCE Required**: Public clients must use PKCE for authorization code flow
- **Rate Limiting**: Protects against brute-force attacks (10 req/min for `/token`, 30 req/min for admin)
- **Audit Logging**: All requests logged via middleware for security monitoring

### Key Management

- **Daily Key Rotation**: Signing keys (`kid`) rotated daily
- **JWKS Endpoint**: Public keys available at `/jwks` for token verification
- **Secret Manager Integration**: Supports GCP Secret Manager or filesystem storage
- **Extended Key Lifetime**: Keys kept for 29 days to support refresh token verification
- **In-Memory Caching**: Signing keys cached for 1 hour; refreshed on demand if `kid` unknown

### Security Checklist

The following security measures are implemented or planned:

- [x] **Atomic refresh transactions** — Firestore transactions prevent double-issue
- [x] **Reuse detection** — Sequence numbers detect replay; all user tokens revoked on compromise
- [x] **Short access token lifetime** — 5 minutes reduces exposure window
- [x] **Refresh token rotation** — New `jti` on each use, old token invalidated
- [ ] **Policy version mismatch handling** — Fallback to policy store if version stale
- [x] **Rate limiting** — 10 req/min for `/token`, 30 req/min for admin endpoints
- [x] **Key rotation + caching** — No outage on key update
- [x] **OAuth-compliant error responses** — Correct status codes and `WWW-Authenticate` headers
- [ ] **Client credentials secret rotation** — Track age, warn/fail if stale
- [ ] **End-to-end tests** — login → refresh → reuse attack → forced re-auth

### Cookie Security

- **HttpOnly**: Refresh tokens stored in HttpOnly cookies (not accessible via JavaScript)
- **Secure**: Cookies marked Secure in production (HTTPS only)
- **SameSite=Lax**: Protects against CSRF attacks

### CORS Configuration

- Configurable via `CORS_ORIGINS` environment variable
- See [RATE_LIMITING_CORS.md](./RATE_LIMITING_CORS.md) for detailed configuration

### Best Practices

**For Browser/SPA Clients:**
- Store refresh tokens in HttpOnly cookies only
- Store access tokens in memory (never localStorage)
- Implement token refresh before expiry (check `exp - now < 30s`)
- Use PKCE for all authorization flows
- Coalesce concurrent refresh requests (queue pending API calls)
- On 401, trigger single refresh and retry; if retry fails, force re-authentication

**Token Refresh Interceptor Pattern (SPA):**
```javascript
// Check if token expires soon and refresh proactively
function shouldRefresh(token) {
  const payload = JSON.parse(atob(token.split('.')[1]));
  const expiresIn = payload.exp - Math.floor(Date.now() / 1000);
  return expiresIn < 30; // refresh if < 30s remaining
}

let refreshPromise = null;

async function ensureFreshToken(currentToken) {
  if (!shouldRefresh(currentToken)) return currentToken;
  
  // Coalesce: reuse in-flight refresh
  if (refreshPromise) return refreshPromise;
  
  refreshPromise = fetch('/token', {
    method: 'POST',
    credentials: 'include', // send refresh cookie
    headers: {'Content-Type': 'application/x-www-form-urlencoded'},
    body: 'grant_type=refresh_token'
  })
  .then(r => r.json())
  .then(data => {
    refreshPromise = null;
    return data.access_token;
  })
  .catch(err => {
    refreshPromise = null;
    throw err;
  });
  
  return refreshPromise;
}

// Use before every API request
const token = await ensureFreshToken(currentAccessToken);
fetch('/api/resource', {headers: {Authorization: `Bearer ${token}`}});
```

**For Machine Clients:**
- Use client credentials grant with PATs
- Store credentials in secure vaults (e.g., AWS Secrets Manager, HashiCorp Vault)
- Cache access tokens in memory; refresh 30s before expiry
- Rotate credentials every 90 days maximum
- Monitor `last_used_at` timestamps for anomalies
- Fail fast if credentials invalid (no user interaction needed)

**General:**
- Always use HTTPS in production
- Monitor audit logs for suspicious activity
- Revoke compromised credentials immediately
- Use scoped tokens with minimal permissions

---

## PKCE Example (JavaScript)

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
const verifier = [...crypto.getRandomValues(new Uint8Array(64))]
  .map(x => String.fromCharCode(x)).join('').slice(0,64);
const challenge = await pkceChallengeFromVerifier(verifier);
localStorage.setItem('pkce_verifier', verifier);

const authUrl = new URL('https://authenticate.opteryx.app/oauth/authorize');
authUrl.searchParams.append('response_type', 'code');
authUrl.searchParams.append('client_id', clientId);
authUrl.searchParams.append('redirect_uri', redirectUri);
authUrl.searchParams.append('code_challenge', challenge);
authUrl.searchParams.append('code_challenge_method', 'S256');
window.location = authUrl.toString();

// 2. At your redirect_uri: exchange code for tokens
const code = new URLSearchParams(window.location.search).get('code');
const verifierStored = localStorage.getItem('pkce_verifier');

const resp = await fetch('https://authenticate.opteryx.app/oauth/token', {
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
const accessToken = data.access_token; // keep in memory only!
```

---

## Secret Manager Migration

To enforce Secret Manager usage and prevent fallback to the filesystem, set the `SECRET_STORE_BACKEND=gcp` environment variable and ensure `GCP_PROJECT`, credentials, and the `google-cloud-secret-manager` package are available.

**List configured keys:**
```python
from app.keys import list_known_kids
kids = list_known_kids()  # Prefers Secret Manager over local files
```

**Migrate existing local rotated keys to Secret Manager:**
```bash
./scripts/migrate_rotated_keys.py --force-gcp --dry-run
# When satisfied, run without --dry-run and optionally --delete-local to remove files
```

---
