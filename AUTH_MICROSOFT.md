# Microsoft OAuth / Azure setup 🔐

This document complements `README.md` with details for configuring Azure AD and how the app reads credentials from environment variables or Google Cloud Secret Manager.

## Quick mapping

- Secret / setting → Env var
  - `microsoft-oauth-client-id` → `MICROSOFT_CLIENT_ID`
  - `microsoft-oauth-client-secret` → `MICROSOFT_CLIENT_SECRET`
  - `microsoft-oauth-tenant-id` → `MICROSOFT_TENANT`
  - `MICROSOFT_REDIRECT_URI` (optional; defaults to `https://authenticate.opteryx.app/auth/microsoft/callback`)
  - `MICROSOFT_SCOPE` (defaults to `openid profile email offline_access`)

## Azure app registration steps
1. Azure Portal → **Azure Active Directory** → **App registrations** → **New registration**
2. Set redirect URI(s) (Web)
   - Production: `https://authenticate.opteryx.app/auth/microsoft/callback`
   - Local: use `ngrok` and register the generated HTTPS URL
3. Under **API permissions** add scopes: `openid`, `profile`, `email`, `offline_access` and optionally `User.Read`.
4. Under **Certificates & secrets**, create a client secret and copy the value.
5. Note the Application (client) ID and Directory (tenant) ID.

## GCP Secret Manager
- The app tries to load the three secrets above using `app.secret_store.get_secret_value` at startup (implemented inline in `app/main.py`).
- Secret names must match the ones listed above (or you can use the full resource path `projects/<project>/secrets/<name>`).
- The service account used by the runtime must have `roles/secretmanager.secretAccessor`.

Example IAM command:

```bash
gcloud projects add-iam-policy-binding <PROJECT_ID> \
  --member=serviceAccount:<SERVICE_ACCOUNT_EMAIL> \
  --role=roles/secretmanager.secretAccessor
```

Access secret from CLI:

```bash
gcloud secrets versions access latest --secret="microsoft-oauth-client-id" --project=<PROJECT_ID>
```

## Local development / ngrok
- Run app locally on `http://localhost:8000`.
- Start `ngrok http 8000` and use the HTTPS URL for redirect and `MICROSOFT_REDIRECT_URI`.
- Note: the app sets `microsoft_oauth_state` cookie with `secure=True`, so `https` is required for the cookie to be set.

## Troubleshooting
- `redirect_uri_mismatch`: ensure exact match (scheme, host, path, trailing slash)
- `invalid_client`: verify client id/secret
- No refresh token: ensure `offline_access` scope and user consent

## Notes & further steps
- The startup loader (in `app/main.py`) is best-effort, does not overwrite existing env vars, and logs debug on errors.
- Consider rotating secrets and storing them in a secure vault (Key Management etc.) for production.
