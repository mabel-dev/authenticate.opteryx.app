# IdP policy: restricting a billing account to a specific identity provider

Status: proposed
Owner: authenticate.opteryx
Related: billing.opteryx (schema + management API), register.opteryx (sign-up path),
web.opteryx (admin UI), docs.opteryx (documentation), policy.opteryx (naming, audit format),
odata / jobs / worker (claim consumers), terraform-provider-opteryx

## Problem

A corporate customer wants their Opteryx billing account bound to their own
Entra ID (AAD) tenant: "our people sign in with Microsoft, and if the sign-in
did not come from *our* tenant it is denied." Today the service accepts any
Microsoft sign-in — `get_microsoft_tenant()` defaults to `common`
(`app/secrets.py:88`), the multi-tenant endpoint, which accepts every Entra
tenant *and* personal Microsoft accounts — and it never records which tenant a
sign-in came from, so the restriction cannot even be expressed, let alone
enforced.

## Design summary

1. The policy is stored on the billing account document, which is already read
   on every token mint via `_lookup_billing_membership` (`app/core.py:121`).
2. Every authentication path produces an **auth context** — a small record of
   *how* this token is being minted (provider, tenant, MFA, freshness).
3. Enforcement happens at **token mint**, not at the OAuth callback, because
   the callback is only one of four ways to get a token.
4. A denormalised `idp_bound` flag on the client record makes the policy
   **fail closed** without letting a Firestore blip take down unbound accounts.

---

## 1. Schema

### `billing_accounts/{account_id}.idp_policy`

Owned and written by billing.opteryx; read-only here.

```jsonc
{
  "idp_policy": {
    "version": 3,                    // monotonic; bumped on every change
    "enforced": true,                // false = evaluate and log, never deny
    "providers": ["microsoft"],      // allowed IdPs; empty/absent = any
    "microsoft": {
      "tenants": ["72f988bf-86f1-41af-91ab-2d7cd011db47"],  // Entra `tid` GUIDs
      "allow_personal_accounts": false                       // MSA / consumer tid
    },
    "google": {
      "hosted_domains": ["customer.com"]                     // `hd` claim
    },
    "allow_password_auth": false,    // local password credentials
    "machine_credentials": {
      "allowed": true,
      "max_ttl_days": 90,
      "billing_admin_only": true
    },
    "require_mfa": true,             // requires `mfa` in the `amr` claim
    "max_auth_age_hours": 12,        // reject a refresh whose original sign-in
                                     // is older than this
    "max_session_hours": 8,          // caps refresh-token TTL for this account
    "email_domains": ["customer.com"] // claimed domains, see §5
  }
}
```

Every field is optional. An absent `idp_policy` means unrestricted, which is
the behaviour every existing account has today.

`version` exists so that enabling or tightening a policy can invalidate
sessions issued under the old one (§4.3).

### `billing_accounts/{account_id}/members/{identity}` — unchanged

Already carries `identity`, `status`, `role`, `eligible_at`. No change needed;
`_lookup_billing_membership` returns the whole doc plus `_account_id`.

### `auth_clients/{client_id}` — two new denormalised fields

Written by billing.opteryx in the same transaction that writes `idp_policy`,
for every active member of the account:

```jsonc
{
  "idp_bound": true,        // this identity is subject to an idp_policy
  "idp_bound_account": "acct_123"
}
```

This exists purely so the enforcement path can tell "no policy" apart from
"could not read the policy" — see §4.4. The record is already fetched and
cached by `_get_client_record` (`app/core.py:173`), so this costs nothing.

### `auth_clients/{client_id}/identities/{identity_id}` — verified IdP claims

Currently holds `email`, `provider`, `last_authenticated_at`. Add the claims
we verify at sign-in:

```jsonc
{
  "provider": "microsoft",
  "email": "user@customer.com",
  "idp_tenant": "72f988bf-...",   // Entra `tid`
  "idp_subject": "AAaaBB...",     // Entra `oid` — stable per (tenant, user)
  "idp_issuer": "https://login.microsoftonline.com/72f988bf-.../v2.0"
}
```

`idp_subject` + `idp_tenant` is the correct identity key. Email is not — see
§6.

### `users/{username}/refresh-tokens/{jti}` — bind the session to its assertion

The doc already stores `idp` (`app/auth/refresh_tokens.py:73`). Add:

```jsonc
{
  "idp": "microsoft",
  "idp_tenant": "72f988bf-...",
  "amr": ["pwd", "mfa"],
  "auth_time": 1754812800,        // original interactive sign-in, not rotation
  "policy_version": 3             // idp_policy.version at issue time
}
```

This is what makes the refresh grant enforceable without calling back out to
Microsoft on every rotation.

---

## 2. Auth context

A single value threaded from each authentication path into the mint functions.

```python
# app/idp_policy.py

@dataclass(frozen=True)
class AuthContext:
    method: str                     # "oauth" | "password" | "machine" | "refresh"
    provider: Optional[str] = None  # "microsoft" | "google" | "credentials" | None
    tenant: Optional[str] = None    # Entra `tid` / Google `hd`
    subject: Optional[str] = None   # Entra `oid`
    amr: tuple[str, ...] = ()
    auth_time: Optional[int] = None
    policy_version: Optional[int] = None
```

Where each path builds it:

| Path | Source of the context |
|---|---|
| `microsoft_callback` (`app/routes/auth.py:541`) | verified `id_token` claims (§3) |
| `google_callback` (`app/routes/auth.py:99`) | verified `id_token` claims (`hd`, `sub`) |
| refresh grant (`app/routes/token.py:59`) | the refresh-token doc fields above |
| `client_credentials` / PAT (`app/routes/token.py:108`) | `method="machine"`, no provider |
| password login | `method="password"`, `provider="credentials"` |

`AuthContext` is an **optional** parameter on `create_access_token` and
`create_user_access_token`. `None` means "the caller did not say", which is
treated as unknown and denied for policy-bound accounts (§4.4). Existing
callers therefore keep working for unbound accounts and fail safe for bound
ones.

---

## 3. Capturing and verifying the Microsoft assertion

This is the prerequisite for everything else, and it is a real change to the
callback, not a field addition.

Today the callback prefers the Graph `/me` profile (`app/routes/auth.py:709`),
which does not return `tid` at all, and falls back to base64-decoding the
`id_token` payload without verifying the signature
(`app/routes/auth.py:686-706`). That is tolerable while the claims are only
used for display. It is not tolerable once `tid` is a security decision input.

Changes to `microsoft_callback`:

1. **Verify the `id_token` properly.** Fetch the signing keys from the
   tenant's JWKS (`jwks_uri` from the discovery document that is already
   fetched at `app/routes/auth.py:578`), cache them by `kid`, and validate
   signature, `iss`, `aud` (our client id), `exp`, and `nonce`.
2. **Add a `nonce`** to the authorize request (`app/routes/auth.py:509`),
   stored alongside the state cookie, and check it on return. The current
   `_encode_state` carries `remember_me` only.
3. **Take identity from the verified token, not from Graph.** `tid`, `oid`,
   `sub`, `amr`, `auth_time`, `email`/`preferred_username`. Graph `/me` stays
   as a source of *display* attributes only (name, profile photo), and its
   failure stops being security-relevant.
4. **Reject `tid` values for the consumer tenant**
   (`9188040d-6c67-4c5b-b112-36a304b66dad`) when
   `allow_personal_accounts` is false — a personal Microsoft account signing
   in through `common` otherwise looks like a normal Entra user.
5. **Request the tenant-specific authorize URL when we can.** If the sign-in
   is initiated with a `login_hint` or account hint that resolves to a
   policy-bound account, build the authorize URL against that tenant GUID
   instead of `common` (`app/routes/auth.py:520`). This is a UX
   improvement — the user sees their own tenant's branding and Conditional
   Access applies — **not** a control. The `tid` check at callback is the
   control, and it runs regardless.

The same applies to `google_callback` for the `hd` (hosted domain) claim.

---

## 4. Enforcement

### 4.1 Where

At token mint, in `create_access_token` (`app/core.py:255`) and
`create_user_access_token` (`app/core.py:363`), immediately after the existing
`_lookup_billing_membership` call — which already gives us the account id, so
the policy read is one extra document get on an account we have just
identified.

The OAuth callback additionally performs an **early check** so a denied user
gets a comprehensible page instead of a 500 from a mint failure. That check is
for UX; it is not the enforcement point.

Enforcing at mint rather than at the callback closes all four doors at once:

- **OAuth callback** — the obvious one.
- **Refresh grant** (`app/routes/token.py:59-104`) — currently nothing
  re-checks `idp`, and `remember_me` sessions live 28 days
  (`app/auth/refresh_tokens.py:25`). Without this, a user removed from the
  customer's AAD keeps minting access tokens for four weeks.
- **client_credentials / PAT** (`app/routes/token.py:108`) — bypasses
  interactive sign-in entirely. Governed by `machine_credentials`.
- **Password login** — governed by `allow_password_auth`. Without it, the AAD
  requirement is decorative for any account that also has a password.

### 4.2 The check

```python
def evaluate(policy: dict, ctx: AuthContext) -> Optional[str]:
    """Return None if allowed, or a short denial reason code."""
```

Reason codes (logged and audited, never returned verbatim to the caller):
`provider_not_allowed`, `tenant_not_allowed`, `personal_account`,
`password_auth_disabled`, `machine_credentials_disabled`, `mfa_required`,
`auth_too_old`, `policy_version_stale`, `context_unknown`,
`policy_unavailable`.

Order: provider → tenant/domain → method-specific switch → `require_mfa` →
`max_auth_age_hours` → `policy_version`.

When `enforced` is false, `evaluate` still runs and the outcome is logged with
`would_deny=true`, but the mint proceeds. This is how a customer's policy gets
rolled out without locking anyone out on day one.

### 4.3 Session invalidation on policy change

A refresh token issued before the policy tightened must not survive it. The
refresh doc records `policy_version`; if it is lower than the account's current
`idp_policy.version`, the rotation is refused with `policy_version_stale` and
the user is sent back through interactive sign-in. billing.opteryx bumps
`version` on every write.

For an immediate hard cut, billing.opteryx can additionally call the existing
revoke-all path for each member.

### 4.4 Failing closed, without a global outage

The existing reads are deliberately fail-open: `_lookup_billing_membership`
returns `None` on a Firestore error and callers treat that as the free plan
(`app/core.py:145-152`); `fetch_policies_for_principal` returns `[]` on error
(`app/policies.py:66`). That is the right call for entitlements. For an IdP
restriction, fail-open means a Firestore blip silently switches the customer's
tenant lock off.

But naively failing closed is worse: it would mean any Firestore blip denies
authentication for *every* account, bound or not.

The `idp_bound` flag on the client record resolves this. `create_access_token`
already hard-fails 401 when the client record is missing (`app/core.py:277`),
so that read is on the critical path regardless:

| Client record | Policy read | Outcome |
|---|---|---|
| unreadable | — | 401, existing behaviour, unchanged |
| `idp_bound` absent/false | — | proceed, no policy read attempted |
| `idp_bound: true` | succeeds | evaluate normally |
| `idp_bound: true` | fails | **deny** (`policy_unavailable`) |

So the blast radius of a policy-read failure is exactly the accounts that opted
into the restriction, which is the correct trade: those customers have asked
for "deny if uncertain."

`idp_bound` is written transactionally with `idp_policy` by billing.opteryx and
picked up here within the existing `_CLIENT_CACHE` TTL (`app/core.py:75`).
Propagation lag is bounded by that TTL; combined with §4.3's version check, a
stale flag cannot leave a session running under a superseded policy.

### 4.5 Response

Denials are `403` with a stable `X-Auth-Reason` header, which `AuditMiddleware`
already extracts for 401s (`app/middleware/audit.py:52`) — extend that to 403.
The body carries a generic message plus the account's support contact if
configured; the reason code goes to logs and audit only, so a probing caller
cannot enumerate which tenants are allowed.

The OAuth callback renders a branded denial page in the style of the existing
registration redirect page (`app/routes/auth.py:790`), explaining that the
organisation requires sign-in from its own directory.

---

## 5. Registration is a side door

Today a Microsoft sign-in with no matching identity is not denied — it is
redirected to `register.opteryx` (`app/routes/auth.py:783`) with the email and
provider as query parameters. Under a tenant policy that is a bypass: the
wrong-tenant user simply creates a new free-plan account with a corporate email
address.

Required, in register.opteryx:

- **Domain claim.** `idp_policy.email_domains` lists domains the account has
  verified (DNS TXT or equivalent). A sign-up whose email is in a claimed
  domain may only land in that billing account, and only if the sign-up
  satisfies that account's `idp_policy`. Otherwise it is refused with a "your
  organisation manages Opteryx access" message.
- **Pass the verified assertion, not the email.** The redirect currently
  forwards `email`, `provider`, `account_id` as plain query parameters, which
  register.opteryx has no way to authenticate. It should carry a short-lived
  signed token minted by this service containing the verified claims.

This is a cross-service change and is the main reason §7 sequences the
registration work separately.

---

## 6. Identity key migration

The callback matches identities on email:

```python
identities_ref.where("email", "==", email).where("provider", "==", "microsoft")
```

(`app/routes/auth.py:757`, and the Google equivalent at
`app/routes/auth.py:130`.) Email is not a safe join key across tenants. The
`#EXT#` unmangling at `app/routes/auth.py:722` rewrites a B2B guest's
`user_gmail.com#EXT#@tenant.onmicrosoft.com` back to `user@gmail.com`, so a
guest inside the customer's tenant and that same personal address signing in
from anywhere else collapse to one identity.

Target key: `(provider, idp_tenant, idp_subject)`, with email demoted to
display data.

Migration:

1. Write `idp_tenant` / `idp_subject` on every successful sign-in (§3) —
   backfill by observation, no bulk job needed.
2. Match on `(provider, idp_tenant, idp_subject)` first, fall back to the
   email match, and log every time the fallback is used.
3. When fallback usage for an account reaches zero, flip that account to
   strict keying. For policy-bound accounts, flip immediately at enablement
   and require members to re-authenticate once.

This is independent of the policy work and can ship on its own; policy-bound
accounts should not go to `enforced: true` until step 3 is done for them,
because until then the email fallback is a way around the tenant check.

---

## 7. Sequencing

| Phase | Repos | Work | Ships value |
|---|---|---|---|
| 0 | authenticate | Verify `id_token` + nonce; capture `tid`/`oid`/`amr`/`auth_time` on identity and refresh docs (§3) | Security fix on its own; unblocks everything |
| 1 | authenticate, billing | `app/idp_policy.py`, schema, `AuthContext` plumbing, `enforced: false` audit-only mode; policy read/write API and `idp_bound` propagation (§8.2) | Customer can see what a policy *would* do |
| 2 | authenticate, web | Enforce at mint across all four paths; `idp_bound` fail-closed; denial UX; admin UI with preview and lockout guard (§4, §8.3, §9.3) | The feature |
| 3 | authenticate | Identity re-keying (§6) | Closes the email-collision bypass |
| 4 | billing, register, web | Domain claim + verification + signed registration handoff (§5) | Closes the sign-up bypass |
| 5 | billing, docs, terraform | `max_session_hours`, `machine_credentials` limits, tenant-specific authorize URL, denials feed, docs, provider resource | Hardening and operability |
| — | odata, jobs | `billing_account` fallback alignment (§9.5) | Independent; do it whenever |

Phases 0–2 deliver "AAD-only, denied otherwise" for an existing account whose
members already have identities. Phases 3–4 are what make it hold against
someone actively trying to get around it, and should not be treated as
optional if the control is being sold as a security guarantee.

Two things are easy to defer and shouldn't be: the `/preview` call behind the
admin UI (phase 2), without which enabling a policy is a blind lockout, and the
`/denials` feed (phase 5), without which every denial is a support ticket.

## 8. Management surface

### 8.1 Which service owns it

**billing.opteryx owns the API.** This is not obvious — it is "a policy", and
policy.opteryx exists — so the reasoning matters:

- policy.opteryx models *resource grants*: `[role, pattern]` pairs over
  workspaces and datasets, keyed on principal, validated against `ROLES`
  (`app/routes/v1/access.py:673`). An IdP restriction has no pattern, no role
  and no principal. It is an attribute of an account, not a grant to a subject.
- The data lives on `billing_accounts/{account_id}`, a document billing.opteryx
  owns exclusively. Any other writer means two services mutating one document.
- The authorisation to change it is "billing admin of this account", which
  already exists as `_require_billing_admin`
  (billing.opteryx `app/routes/v1/accounts.py:65`). policy.opteryx has no
  concept of a billing admin and would have to grow one.
- The `idp_bound` denormalisation onto `auth_clients` (§1) must be written in
  the same transaction as the policy, and billing.opteryx is already the writer
  of member state.

The cost of this choice is that "policy" now names two things in the product.
That is a documentation and naming problem (§9.4), not an architectural one,
and it is cheaper than splitting ownership of a document.

### 8.2 Endpoints (billing.opteryx, `app/routes/v1/idp_policy.py`)

All gated on `_require_billing_admin`, following the existing accounts routes.

```
GET    /v1/accounts/{account_id}/idp-policy
PUT    /v1/accounts/{account_id}/idp-policy
DELETE /v1/accounts/{account_id}/idp-policy
POST   /v1/accounts/{account_id}/idp-policy/preview
GET    /v1/accounts/{account_id}/idp-policy/denials
GET    /v1/accounts/{account_id}/domains
POST   /v1/accounts/{account_id}/domains
POST   /v1/accounts/{account_id}/domains/{domain}/verify
DELETE /v1/accounts/{account_id}/domains/{domain}
```

`PUT` is a whole-document replace with the schema in §1, and always bumps
`version`. `DELETE` removes the restriction and clears `idp_bound` from every
member's client record.

**`/preview`** evaluates a *candidate* policy against the account's current
members and their most recent recorded assertions, returning who would still be
able to sign in and who would not, without writing anything. An admin enabling
a tenant lock needs to know they are about to lock out the three contractors
who sign in with Google before they find out from a support ticket.

**`/denials`** returns recent denial events for the account: timestamp,
identity, reason code, and the offending value (tenant GUID, provider). Without
this, the customer's admin cannot answer "why can't Bob sign in" and every
denial becomes a support request that requires someone to read our logs. It is
the single most important endpoint for making the feature operable, and it is
the one most likely to be dropped for time. Source it from the audit stream
(§8.4), filtered to this account, with a bounded retention window.

### 8.3 Safety rails on write

These are the difference between a feature and an outage:

1. **Self-lockout guard.** Evaluate the candidate policy against the calling
   admin's own current auth context. If it would deny them, return `409` with
   `would_lock_out_caller` and the preview payload. Honour an explicit
   `?force=true` — an admin migrating to a new tenant may legitimately need to
   lock themselves out — but never do it silently.
2. **Require a fresh interactive session to change it.** A PAT must not be able
   to enable or disable a tenant lock: that inverts the control, since PATs are
   the thing the policy is partly there to constrain. Require
   `method == "oauth"` and an `auth_time` within the hour.
3. **Never leave zero admins.** If the policy would deny every billing admin,
   refuse unconditionally, `force` or not.
4. **Warn on unclaimed domains.** If `email_domains` lists a domain that is not
   verified, accept the policy but return a warning — the registration-side
   protection (§5) is inert until verification completes.

### 8.4 Audit

policy.opteryx already has the right shape in `_audit_policy_change`
(`app/routes/v1/access.py:49`). Mirror it rather than inventing a second
format: actor, account, action, before/after, timestamp, request id. Every
`PUT`/`DELETE`, every domain claim, and every *denial* emitted by
authenticate.opteryx should land in the same stream so a customer's security
review sees one coherent log. Denials carry the reason code; the payload never
echoes the full allowlist back to an unauthenticated caller.

---

## 9. Repository impact

| Repo | Change | Size |
|---|---|---|
| authenticate.opteryx | Assertion capture + verification, `app/idp_policy.py`, enforcement at mint, denial UX, identity re-keying | Large — §§3–4, 6 |
| billing.opteryx | Schema, CRUD API, domain claim/verification, `idp_bound` propagation, preview, denials feed | Large — §8 |
| register.opteryx | Domain-claim honouring, signed assertion handoff | Medium — §5 |
| web.opteryx | Admin UI, denial-reason surfacing on the sign-in failure page | Medium — §9.3 |
| docs.opteryx | Admin guide, security/compliance page, API reference | Medium — §9.4 |
| policy.opteryx | None required; cross-link only | None — §9.2 |
| odata / jobs / worker | None for this feature; one pre-existing inconsistency worth fixing (§9.5) | Small |
| terraform-provider-opteryx | `opteryx_idp_policy` resource | Small — §9.6 |

### 9.1 billing.opteryx (detail)

- `app/billing_accounts.py` — `new_account_doc` gains no field (absent policy
  is the default); add `idp_policy_doc()` builders and a `domains`
  subcollection shape alongside `members`.
- `app/routes/v1/idp_policy.py` — new, per §8.2.
- `app/routes/v1/domains.py` — new, or fold into the above. Verification via
  DNS TXT record containing an account-scoped token.
- `app/routes/v1/members.py` — when a member is added to a policy-bound
  account, write `idp_bound` onto their `auth_clients` record; when removed,
  clear it. This is the propagation half of §4.4 and is easy to forget, which
  is how you get a member whose restriction silently does not apply.
- Bump `idp_policy.version` and optionally revoke sessions on every write
  (§4.3), which needs a call into authenticate.opteryx's revoke path.

### 9.2 policy.opteryx

No schema or route changes. Two things are still worth doing:

- The effective-permissions export (`export_effective_permissions`,
  `app/routes/v1/access.py:485`) is what an admin hands to an auditor. It
  should note when the account carries an IdP restriction — a permissions
  report that omits "and only from this directory" is an incomplete answer to
  the question the auditor is asking. A single line of provenance, not a
  reimplementation.
- `_audit_policy_change` is the format billing.opteryx should copy (§8.4).

If a later decision moves ownership here, the migration is a document move plus
a route; nothing in this design forecloses it.

### 9.3 web.opteryx

The app is static HTML plus per-page JS (`static/js/billing-client.js` is the
existing client for these APIs). Two surfaces:

- **Admin.** Account-level, billing-admin-gated, so it belongs with the account
  administration already on `static/app/billing.html` rather than the
  per-user `settings.html`. A "Sign-in requirements" card: provider selector,
  tenant GUID entry with inline validation, the MFA and password/PAT toggles,
  and domain claim status. The `/preview` call runs on change and renders "N of
  M members would be able to sign in" *before* the save button is live — the
  guard in §8.3 is only useful if the UI actually shows it. Enabling a
  restriction gets a confirm step naming the members who will lose access.
- **Denial.** The sign-in failure page — the counterpart to the existing
  registration-redirect page in authenticate.opteryx
  (`app/routes/auth.py:790`) — needs a real design, not a stack trace. It
  should say the organisation requires sign-in through its directory, name the
  organisation, and offer the account's support contact. Most people hitting
  it will be legitimate users on the wrong account.
- `static/app/permissions.html` should link across to the account-level
  requirements, since an admin debugging access will start there.

### 9.4 docs.opteryx

Content lives in `docs-site/content/docs`. Needed:

- **Admin guide** under `guides/` — "Restrict sign-in to your organisation's
  directory": finding your Entra tenant ID, claiming a domain, the rollout path
  (`enforced: false` first), and what happens to existing sessions.
- **Security/compliance page.** This is the one that gets read during
  procurement. Cover the tenant pinning, and state explicitly that Conditional
  Access, device compliance and IP restrictions are the customer's own AAD
  policies applying at sign-in (§11) — that is a stronger answer than a feature
  list and should not be buried.
- **API reference** for the endpoints in §8.2, generated the same way as the
  other services' references.
- **Naming.** Because "policy" now means both data-access grants and sign-in
  requirements, the docs need to draw that line once, clearly, and then use the
  terms consistently. Suggest "access policies" (policy.opteryx) and "sign-in
  requirements" (this feature) in all customer-facing text, keeping
  `idp_policy` as the internal identifier only.

### 9.5 odata / jobs / worker

**No change is required for this feature.** Enforcement is at token mint; these
services validate the JWT and read claims, and a denied user simply never gets
a token. That is the point of §4.1.

One pre-existing inconsistency surfaced while tracing the claim, and it is
worth fixing alongside because it undermines any account-scoped control:

- odata.opteryx `app/auth/permissions.py:94` and jobs.opteryx
  `app/utils/claims.py:38` both fall back to `sub` when `billing_account` is
  absent. authenticate.opteryx deliberately removed exactly that fallback
  (`app/core.py:330-334`) and now emits `billing_account: null` for the free
  plan. So downstream, a user with no membership is treated as an account named
  after themselves — and both docstrings already note that this puts identities
  and account names in one namespace, where a `sub` matching a tenant's account
  name inherits that tenant's rows through the `Eq` visibility filter.
- worker.opteryx has it right: `billing_account or _DENY_ALL_ACCOUNT`
  (`app/visibility.py:55`) fails closed.
- Align odata and jobs to the worker's behaviour. This is independent of the
  IdP work and arguably more urgent than it.

### 9.6 terraform-provider-opteryx

The provider already has `access_policy_resource.go` against policy.opteryx. An
`opteryx_idp_policy` resource plus an `opteryx_account_domain` resource against
the §8.2 endpoints is a small addition and lands well with exactly the customer
segment asking for tenant pinning — they manage their identity configuration as
code and will not want this to be click-only. Worth doing in phase 5, not
before the API stabilises.

---

## 10. Testing

- `evaluate()` unit matrix: every reason code, plus absent/partial policies.
- Callback: valid tenant, wrong tenant, consumer `tid`, bad signature, bad
  nonce, missing `id_token`, Graph unavailable (must still succeed — Graph is
  no longer security-relevant).
- Refresh: pre-policy token refused after `version` bump; auth-age expiry;
  tenant recorded at issue time is the one enforced.
- Machine credentials: PAT denied when `machine_credentials.allowed` is false,
  even for a member in good standing.
- Fail-closed: policy read raises → bound account denied, unbound account
  unaffected.
- Enforced-false mode denies nothing and logs `would_deny`.

## 11. Out of scope

Conditional Access, device compliance, and IP-range restrictions are not
reimplemented here. Pinning the tenant means the customer's own Conditional
Access policies apply at sign-in, which is a better answer than anything this
service could offer — worth stating explicitly in the customer-facing
documentation.
