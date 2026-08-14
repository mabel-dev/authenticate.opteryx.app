# Collection consolidation — migration plan

Consolidates the three account collections into a single `clients` root. This
is a breaking data migration: the new code cannot read the old layout and the
old code cannot read the new one. It is executed inside a planned outage
window with a budget of **30 minutes**; the steps below target ~12.

## 1. The change

| Before | After |
| --- | --- |
| `auth_clients/{client_id}` | `clients/{client_id}` |
| `auth_clients/{client_id}/identities/{identity_id}` | `clients/{client_id}/identities/{identity_id}` |
| `clients/{client_id}/credentials/{cred_id}` | `clients/{client_id}/auth_tokens/{cred_id}` |
| `users/{username}/refresh-tokens/{jti}` | `clients/{client_id}/refresh_tokens/{jti}` |

Everything an account owns now hangs off one document. Document ids are
unchanged throughout: `client_id`, `username` and the phantom `clients/{id}`
parent were always the same string under three names, which is what made the
three-collection split confusable in the first place.

Two collections disappear entirely: `auth_clients` and `users`. Note that
`clients` survives as a *name* but changes meaning — it previously held only
phantom parents for the `credentials` subcollection and had no documents of
its own.

`users` holds nothing but refresh-token sessions. Its `users/{username}`
documents are phantom parents — `create_refresh_token` only ever writes the
`refresh-tokens` subcollection beneath them — exactly like the old
`clients/{client_id}` parents, and `username` is the `client_id`. So the whole
collection goes.

`app/auth/firestore_user_db.py` is dead code that names the same collection
(nothing mounted imports it — `app/routes/__init__.py` never includes
`app/auth/manager.py`) and it keys by `uuid4()` rather than `client_id`. It
appears never to have written a document. Its docstring now records that the
collection is gone. Deleting the module is a separate tidy-up.

As cheap insurance against that being wrong, the copy reports any `users/*`
document that carries fields of its own. Expected output is none. If the
T-24h dry run lists any, inspect them before cutting over — their fields are
not copied anywhere and `--delete-legacy` will remove them.

## 1a. This is a fleet migration, not a service migration

`auth_clients` is **shared**. Seven other services read it directly out of the
same `(default)` database, several of them writing. None of this is reachable
from this repo's code, and all of it breaks the moment the collection is
renamed. Every one of these must ship its own path change and cut over in the
same window.

| Service | What it does with the collection |
| --- | --- |
| **register.opteryx** | **Writes** `auth_clients/{username}` and `identities` — this is where accounts are created (`app/routes/register.py`, `app/routes/account.py`) |
| **control.opteryx** | **Writes** `idp_bound` onto `auth_clients/{identity}` (`app/idp_policy.py`); reads it back for policy decisions |
| **agent.opteryx** | Owns the `auth_clients/{identity}/llm_providers/{provider}` subcollection and a `default_llm_provider` field on the parent (`app/llm_credentials.py`) |
| **jobs.opteryx** | Owns the `auth_clients/{identity}/variables/{name}` subcollection (`app/variables.py`); also reads the account record (`app/adapters/firestore_adapter.py`) |
| **policy.opteryx** | Reads `auth_clients/{identity}`, then falls back to `users/{identity}` and a `users` query by `email` (`app/routes/v1/access.py`) |
| **worker.opteryx** | Reads the account record (`app/adapters/firestore_adapter.py`) |
| **xb500.opteryx** | Exports the whole collection to GCS/Iceberg (`app/operations/extract_firestore_auth_clients.py`) |

Two consequences worth stating plainly:

**The account document has three writers, not one.** authenticate.opteryx,
register.opteryx and control.opteryx all write `auth_clients/{id}`. Freezing
only this service does not freeze the data — a registration landing during the
window writes to the collection being copied. Every writer needs to be frozen,
not just this one.

**`auth_clients` has three subcollections, not one.** `identities` is this
service's; `llm_providers` belongs to agent.opteryx and `variables` to
jobs.opteryx. The migration therefore copies subcollections **discovered at
runtime** rather than from a hardcoded list, and reports any name it does not
recognise. An earlier draft copied only `identities`, which would have left the
other two behind and then deleted them at `--delete-legacy`.

**`policy.opteryx` reads `users/{identity}` directly**, on the belief that OAuth
identities are UUID-keyed documents there with `email` as a secondary lookup.
That contradicts `users` being nothing but refresh-token parents. One of the two
is wrong. The T-24h dry run settles it — it reports any `users/*` document that
carries fields. Resolve this before scheduling the window, because if those
documents do exist, policy.opteryx loses its fallback lookup when `users` is
deleted.

### Sequencing

The 30-minute budget covers *the fleet*, not this service. Practical shape:

1. Every affected service merges its path change and stages a no-traffic
   revision **before** the window. They are all one-line changes against a
   shared constant; do them together.
2. Freeze the writers first — at minimum authenticate, register and control.
3. Copy, verify, then cut all services over.
4. Read-only consumers (worker, policy, xb500) can follow, but they are broken
   between the copy and their own deploy, so keep the gap short.

If that is more than fits one window, the alternative is a **dual-read**
transition: teach every consumer to try `clients/{id}` and fall back to
`auth_clients/{id}`, ship that everywhere first, then migrate the data with no
outage at all, then remove the fallback. It is more code and two more deploys
per service, but it removes the coordinated-window requirement entirely. Worth
considering given seven services are involved.

## 2. Code changes (merged before the window)

All Firestore paths now come from `app/firestore_paths.py`. No request-path
module builds a collection path by hand, so a future rename is one file.

- `app/firestore_paths.py` — **new.** Path helpers plus the legacy names, which
  only the migration script imports.
- `app/core.py`, `app/adapters/firestore_adapter.py`, `app/routes/admin.py`,
  `app/routes/token.py`, `app/routes/auth.py` — `auth_clients` → `clients`.
- `app/client_credentials.py` — `credentials` → `auth_tokens` (6 sites).
- `app/auth/refresh_tokens.py` — `users/…/refresh-tokens` → `clients/…/refresh_tokens`
  (6 sites). The unrelated `oauth_refresh_tokens` collection is untouched.
- `scripts/create_client.py`, `app/scripts/create_client.py` — `auth_clients` → `clients`.
- `app/middleware/maintenance.py` — **new.** The write freeze (§4).
- `scripts/migrate_collections.py` — **new.** The migration itself.

Tests: `tests/test_firestore_paths.py` pins the exact document path of every
request-path read and write, and `tests/test_migrate_collections.py` runs the
migration against an in-memory Firestore fake, including the phantom-parent
case and the delete guards. Existing test mocks were repointed.

The suite has 28 pre-existing failures (missing GCP credentials, missing
signing keys, and a `validate_scopes` import error in `tests/test_validation.py`)
that are unchanged by this work — same set before and after.

### Firestore indexes

Not defined in this repo. **Expected action: none** — verify rather than
recreate.

The service issues exactly one query needing a composite index: the OAuth
callbacks match an identity on `email` + `provider`
(`app/routes/auth.py`, three call sites), which needs
`identities (email ASC, provider ASC)` at **COLLECTION** scope. Composite
indexes are keyed on collection *id*, not document path, so moving
`identities` from under `auth_clients/{id}` to under `clients/{id}` leaves the
existing index applying unchanged.

Nothing else needs one. `auth_tokens` and `refresh_tokens` are only ever
`stream()`ed unfiltered; `oauth_refresh_tokens` and the `access` collection
group filter on a single field, which Firestore indexes automatically; the
`members` collection group is billing.opteryx's data and is untouched.

Confirm before the window:

```bash
gcloud firestore indexes composite list --format="table(name.basename(),queryScope,fields)"
```

An index in `CREATING` state is not usable — it must be **serving** at T+0 or
every OAuth login fails.

## 3. Rollback position

The migration **copies; it never moves**. Nothing is deleted until
`--delete-legacy` is run as a separate invocation days later. For the whole
window and for as long afterwards as you like, the pre-migration data is intact
and the previous Cloud Run revision can serve from it.

Rollback is therefore always "shift traffic to the old revision". The only loss
is data written by the new code after cutover — refresh tokens issued, `seq`
rotations, `last_used_at`/`last_authenticated_at` touches. Users whose sessions
were minted post-cutover would need to log in again. Bounded, and it shrinks the
sooner you decide.

## 4. The write freeze

`MAINTENANCE_MODE=true` on a revision makes every endpoint return
`503` + `Retry-After`, except:

- `/health`, so the platform's health checks keep passing;
- `/jwks`, because the rest of the fleet validates access tokens against it.
  **Already-issued access tokens keep working through the whole window** — only
  issuing new ones stops.

This is what makes the copy safe: with the request path frozen, no login or
rotation can land between the delta copy and the cutover.

## 5. Runbook

Set once:

```bash
export SERVICE=opteryx-authenticate REGION=us-east1
```

### T-24h — rehearse (no outage)

Dry-run against production. Reads only; writes nothing.

```bash
python scripts/migrate_collections.py --dry-run
```

Check the counts look like the service you know, and note any orphan or
legacy-`users` warnings. Then rehearse the whole thing against a copy of the
data (Firestore export → import into a scratch database) and run the new
revision against it.

Record the current revision name — this is the rollback target:

```bash
gcloud run services describe $SERVICE --region $REGION --format='value(status.traffic[0].revisionName)'
```

### T-2h — pre-copy (no outage, live traffic)

Moves the bulk of the data while the old code keeps serving. The old code does
not read the new paths, so this is invisible to it.

```bash
python scripts/migrate_collections.py --copy
```

Build the image and stage **two** revisions carrying no traffic — one frozen,
one live. Both are the new code; they differ only in `MAINTENANCE_MODE`.

```bash
gcloud builds submit --config cloudbuild/cloudbuild.yaml
```

```bash
gcloud run deploy $SERVICE --region $REGION --image us-east1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/opteryx-authenticate:$SHORT_SHA --revision-suffix maint --set-env-vars MAINTENANCE_MODE=true --no-traffic
```

```bash
gcloud run deploy $SERVICE --region $REGION --image us-east1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/opteryx-authenticate:$SHORT_SHA --revision-suffix live --remove-env-vars MAINTENANCE_MODE --no-traffic
```

Both revisions exist and serve nothing. The outage has not started.

### T+0 — freeze (outage starts, ~30s)

```bash
gcloud run services update-traffic $SERVICE --region $REGION --to-revisions $SERVICE-maint=100
```

Confirm the freeze is live before touching data:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://authenticate.opteryx.app/health https://authenticate.opteryx.app/jwks -X GET
```

`/health` and `/jwks` return 200; anything else returns 503.

### T+1 — delta copy (~2–8 min)

Same command as the pre-copy. It is idempotent: unchanged documents are
rewritten identically, and anything that landed since the pre-copy is picked up.

```bash
python scripts/migrate_collections.py --copy --verify
```

`--verify` compares source and destination counts for all four mappings and
exits non-zero on any mismatch.

**If verify fails:** do not cut over. Re-run it once — then abort to §6.

### T+10 — cutover (~30s)

```bash
gcloud run services update-traffic $SERVICE --region $REGION --to-revisions $SERVICE-live=100
```

### T+11 — smoke test (outage ends when this passes)

```bash
curl -s -X POST https://authenticate.opteryx.app/token -d 'grant_type=client_credentials' -d "client_id=$SMOKE_CLIENT_ID" -d "client_secret=$SMOKE_SECRET" | head -c 200
```

Then check, in order: a PAT mints an access token (above); an OAuth login
completes end to end for each of Google, GitHub and Microsoft; a refresh token
rotates; `/jwks` still serves. Watch logs for `client not found` and for
`rotate_refresh_token: token not found (revoked)` — either at volume means the
data did not land where the code is looking, and is your signal to roll back.

### T+7d — delete the legacy paths

Only once you are certain. Re-runs verification first and refuses if it fails.

```bash
python scripts/migrate_collections.py --delete-legacy --dry-run
```

```bash
python scripts/migrate_collections.py --delete-legacy --confirm DELETE
```

This deletes `auth_clients/**`, `clients/*/credentials/**` and `users/**`,
parents included — `auth_clients` and `users` are gone at this point.

## 6. Abort

Before cutover — nothing has changed for users:

```bash
gcloud run services update-traffic $SERVICE --region $REGION --to-revisions <recorded-revision>=100
```

After cutover, same command. Sessions minted since cutover are lost; the
pre-migration data is untouched and correct as of T+0. Copied-but-unused
documents under the new paths are harmless — leave them for the next attempt,
since the copy is idempotent.

## 7. Risks

| Risk | Mitigation |
| --- | --- |
| A missed code path still reads a legacy collection | `tests/test_firestore_paths.py` pins every request-path read/write; `grep -rn 'auth_clients\|refresh-tokens' app/` returns only `firestore_paths.py` |
| Writes land during the copy and are lost | The freeze (§4) is what the window buys; the delta copy runs entirely inside it |
| Copy is partial | `--verify` gates the cutover; `--delete-legacy` re-verifies before deleting |
| `identities` composite index missing or still building at cutover | Carries over automatically (indexes key on collection id, not path); confirmed serving at T-24h — OAuth callbacks fail without it |
| Window overruns 30 min | The expensive part (pre-copy) is outside the window; if the delta copy is still running at T+20, abort to §6 and retry another day with a fresher pre-copy |
| Orphaned refresh tokens (`username` with no client record) | Reported by name at copy time; copied rather than dropped |
| A `users/*` document turns out to hold real fields | Reported by name at copy time, starting from the T-24h dry run — inspect before cutting over |
