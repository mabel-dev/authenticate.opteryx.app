# Sudo mode: show intent before a sensitive action

Status: built, not released. The flow is the architect's (2026-12-22).

Scope: the mechanism only. Which actions are super, and changing services to use it, is decided and done elsewhere.

## The flow

1. A person tries a **super** action. It is blocked, and the prompt says "Enter sudo mode to continue".
2. They continue, and we email a 6-digit code. The session is marked as having a code outstanding, so any super action they hit now, in any tab, goes straight to "Enter the 6 digits".
3. The right code reissues their token with `sudo_until: <timestamp>`, 15 minutes ahead.
4. A super action sees `sudo_until` in the future and goes ahead. The blocked action is retried for them.

While it is on, the time left and an exit button show beside the user icon.

## "Super" in opteryx-access

`ACTION_ROLES` says which roles may do an action. Beside it, `SUPER_ACTIONS` lists the actions that also need sudo mode. It is an extra condition, not a fourth role: a role can be granted, and this must not be.

The checks take the caller's `sudo_until`. The role is judged first:

| Role allows it | `sudo_until` in the future | Answer |
|---|---|---|
| no | either | `False`, as today; the person is never prompted for something they could not do |
| yes | no | raises `SudoRequiredError` |
| yes | yes | `True` |

It raises rather than returning `False` so that a caller which has not been updated refuses the action instead of allowing it, and so that "enter sudo mode" is never confused with "you may not".

`SUPER_ACTIONS` ships empty, so nothing changes for anyone until an action is added to it.

## The token

- `sudo_until` is stored on the person's sign-in session, `clients/{id}/refresh_tokens/{jti}`, and copied into each access token minted from it. It therefore survives the 5-minute refresh, and goes when the session is signed out or revoked.
- Exit removes it from the session and reissues the token without it. A copy of the old token would still work until it expires, at most 5 minutes. That is the cost of trusting the claim, and it saves a database read on every check.
- Access tokens from a browser sign-in also gain `sid`, the session id, which the sudo endpoints need. Only the three browser sign-in callbacks create sessions, so client secrets, service accounts, federated workloads and OAuth apps (Fieldnotes and MCP included) can never have `sudo_until`.

## The code

10 minutes, single use, 5 attempts; a new code replaces the old one. Bound to the person and the session that asked. Stored as a salted scrypt hash and never logged. 60 seconds between codes and 5 an hour per person, which signing in again does not reset. Sent to the address on the identity they signed in with, shown masked.

If the email cannot be sent, the request says so (`503 code_not_sent`), nothing is marked outstanding, and it does not count towards the limit. This uses a new send function that raises; the existing one swallows failures.

It proves intent. It does not protect against someone who also has the mailbox. A passkey can later set the same `sudo_until`.

## Endpoints, in authenticate.opteryx

| | |
|---|---|
| `POST /sudo/request` | sends a code |
| `POST /sudo/verify` | takes the code, returns the new token |
| `GET /sudo` | `off` (with the masked address a code would go to), `code_sent` or `on` (each with its expiry) |
| `DELETE /sudo` | exit, returns the new token |

## What a service that uses it must do

- Pass the token's `sudo_until` claim to the opteryx-access check.
- Turn `SudoRequiredError` into `403 {"error": "sudo_required", "action": ...}`. The web prompt opens on that.
- Never carry `sudo_until` onto work that runs as somebody else, such as a fired trigger or task.

## Audit

`sudo.requested`, `sudo.send_failed`, `sudo.failed`, `sudo.granted`, `sudo.exited`, each with the person, the session and the action that prompted it. Never the code.

## Release order

1. opteryx-access (the check, with an empty list)
2. authenticate (endpoints and claims)
3. web (prompt, indicator, exit)
