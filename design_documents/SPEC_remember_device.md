# Remember this device (2FA): specification

Status: AGREED 2026-12-31 (open questions answered, §15). Not built yet.
Repos: ldap_manager (store, policy, APIs), http_bridge (sign-in, cookie),
frontend (challenge checkbox, policy editor, device lists, help), scripts (config).

## 1. Summary

A member who passes a second factor can choose **Remember this device**. For a
period the tenant administrator sets, later sign-ins from that browser to that
tenant ask only for the password. After the period ends, the next sign-in asks
for the second factor again.

The feature is **off for every tenant until its tenant administrator turns it
on.** Remembering a device never skips the password, only the second factor.

## 2. Decisions this spec builds on

| # | Decision | Source |
|---|---|---|
| D1 | Each tenant administrator decides whether remembering is available and for how long. The deployment only sets the ceiling. | Owner, 2026-12-31 |
| D2 | 2FA is optional per user. A tenant administrator may make it mandatory for the tenant. Remembering works the same either way. | Owner, 2026-12-31 |
| D3 | The cookie holds an opaque code and leaks no system information. | Owner, 2026-12-31 |
| D4 | Device trust skips the second factor only. The password is always checked. | This spec |
| D5 | Trust is per user and per tenant. Remembering a device for tenant A does nothing for tenant B. | This spec (§7) |
| D6 | The period is counted from the second-factor check that remembered the device. Using the device does not extend it. | This spec |
| D7 | The default period is 14 days, under a deployment ceiling of 30 days. | Owner, 2026-12-31 |
| D8 | A password change or reset forgets every remembered device, including the browser it was made from. | Owner, 2026-12-31 |
| D9 | No email is sent when a device is remembered. Notifications for sign-in from a new device will be revisited separately. | Owner, 2026-12-31 |
| D10 | Trust is tracked independently per tenant. A remembered sign-in satisfies 2FA only in the tenant it was made in. | Owner, 2026-12-31 (confirms D5) |

## 3. Scope

In scope:
- browser sign-in to the SPA through the bridge (`POST /v1/auth/token`, then `POST /v1/auth/2fa`);
- the tenant policy that controls it;
- device lists and revocation for the user and for the tenant administrator.

Out of scope:
- WebDAV, MCP and API-key sessions (their own credential tracks are unchanged);
- OAuth and SSO sessions (the identity provider owns the factor);
- the admin console's own 2FA (`__deployment__` stays challenge-every-time);
- binding a device to an IP address (mobile and roaming networks would break it).

## 4. The cookie (D3)

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-dv` (configurable: `MFA_REMEMBER_COOKIE`) | Neutral. No product, version or meaning beyond the standard `__Secure-` prefix, which makes browsers refuse it without `Secure`. |
| Value | 32 bytes from the CSPRNG, base64url without padding (43 characters) | Opaque. |
| `HttpOnly` | yes | Page script, including any injected script, cannot read it. |
| `Secure` | yes | HTTPS only. Browsers also accept it on `http://localhost` for development. |
| `SameSite` | `Strict` | Never sent on cross-site requests. |
| `Path` | `/api/v1/auth/` (configurable: `MFA_REMEMBER_COOKIE_PATH`) | Sent only to the sign-in endpoints. csai, share, ldap_manager and the other services never receive it. |
| `Domain` | not set | The cookie stays on the host that set it. Tenant subdomains do not share it. |
| `Max-Age` | Seconds until the device's expiry | The browser drops it when trust ends. The server stays authoritative (§6). |

What the value does **not** contain:
- the user, tenant, expiry, issue time or device id;
- a version tag, key id or signature;
- JWT structure, or any encoding that decodes to structured data.

Two different browsers' values are unrelated random strings. The value is never
returned in a response body, written to a log, or sent in an audit record.

At rest, the server stores only `SHA-256(value)`. A leaked database therefore
yields no usable cookies. Lookup is by hash equality, so no secret comparison
runs in application code.

## 5. Tenant policy

Two fields are added to `tenant_2fa_policy` with an additive
`ALTER TABLE … ADD COLUMN IF NOT EXISTS`, run by the existing lazy DDL:

| Column | Type | Default | Meaning |
|---|---|---|---|
| `remember_device` | BOOLEAN NOT NULL | `false` | Members may remember a device. |
| `remember_days` | INTEGER NULL | NULL | Days before the second factor is required again. NULL means the deployment default. |

Deployment bounds, set in ldap_manager configuration:

| Variable | Default | Meaning |
|---|---|---|
| `MFA_REMEMBER_MAX_DAYS` | 30 | Ceiling. Stored values are clamped to the range 1 to this ceiling, the same pattern as the WebDAV session TTL. |
| `MFA_REMEMBER_DEFAULT_DAYS` | 14 | Used when a tenant enables the feature without choosing a period. |
| `MFA_REMEMBER_MAX_DEVICES` | 10 | Per user and tenant. Remembering one more evicts the oldest. |

The production rollout changes no tenant's policy, so nobody's sign-in changes
until a tenant administrator opts in.

`GET` and `PUT /v1/admin/2fa-policy` gain:

```json
{ "remember_device": { "allowed": true, "days": 14, "max_days": 30 } }
```

- `PUT` rejects `days` outside 1 to `max_days` with 400 and a reason. It does not clamp silently.
- The change is audited as `2fa_policy_update`, with the new values in the detail.

A policy change takes effect at the next sign-in. It is checked live (§6):
- **Turning remembering off** stops every remembered device in the tenant from being honoured at once. The rows are also deleted.
- **Shortening the period** shortens existing devices too: a device counts as trusted while `now < min(expires_at, remembered_at + current days)`.
- **Lengthening the period** does not extend devices already remembered.

## 6. Server-side record (ldap_manager, same database as `user_2fa`)

```sql
CREATE TABLE IF NOT EXISTS trusted_device (
    id              UUID PRIMARY KEY,          -- random; the id shown in lists and audit
    token_hash      BYTEA NOT NULL,            -- SHA-256 of the cookie value
    uid             TEXT NOT NULL,             -- canonical uid, as user_2fa keys it
    tenant          TEXT NOT NULL,
    label           TEXT NOT NULL,             -- coarse, e.g. "Firefox on Linux"
    method          TEXT NOT NULL,             -- the factor that remembered it: totp | email
    remembered_at   TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    last_used_at    TIMESTAMPTZ,
    UNIQUE (token_hash, uid, tenant)
);
CREATE INDEX IF NOT EXISTS trusted_device_uid ON trusted_device (uid, tenant);
CREATE INDEX IF NOT EXISTS trusted_device_exp ON trusted_device (expires_at);
```

- One cookie per browser host. A second user, or a second tenant on the same
  host, adds a row under the same hash rather than replacing the cookie. A
  shared computer can therefore hold trust for several users, and each user
  still needs their own password.
- The label is derived from the User-Agent. The full User-Agent string and the
  IP address are not stored; the audit trail already records the IP.
- Expired rows are deleted when the user's rows are next read or written, and
  by a bounded sweep (at most 500 rows) on each new remember.

A device counts as **trusted** for (uid, tenant) only if all of these hold:
1. a row matches `(SHA-256(cookie), uid, tenant)`;
2. the tenant's current policy allows remembering;
3. `now < min(expires_at, remembered_at + current days)`;
4. the user still has 2FA enabled;
5. no revocation (§8) has removed the row.

## 7. Sign-in flow

### 7.1 Password step (`POST /v1/auth/token`)

1. The bridge verifies the password and tenant membership, then writes the
   `login_success` audit record. All of this is unchanged.
2. If the 2FA gate requires a factor, the bridge reads the `__Secure-dv` cookie.
   It sends the cookie's value as `device_token` in the existing
   `POST /internal/2fa/required` call. That is one round trip, not a new one.
3. ldap_manager answers with the existing fields, plus:
   ```json
   { "device_trusted": false,
     "device_id": null,
     "remember": { "allowed": true, "days": 14 } }
   ```
4. **Trusted:**
   - the bridge writes `mfa_device_trusted` (fail-closed, like `login_success`);
   - it mints the session with `amr: ["pwd", "rmb"]`;
   - ldap_manager stamps `last_used_at`;
   - no challenge is shown.
5. **Not trusted:**
   - the challenge is issued exactly as today;
   - the challenge response gains `"remember": {"allowed": …, "days": …}` so the SPA knows whether to offer the checkbox;
   - if a cookie was presented but rejected, the bridge audits `mfa_device_rejected`, with the reason (unknown, expired, policy_off, revoked) and never the value;
   - the cookie is **not** cleared: on a shared browser the same value may still be trusted for another account or tenant. The next remember replaces it (§7.2), and `Max-Age` expires it.
6. If ldap_manager is unreachable, the bridge answers 503 and issues no session,
   as today. An unconfirmed device never skips the factor.
7. A user who must enrol (`must_enroll`) gets the grace enrolment as today.
   Remembering can be chosen at the end of it.

### 7.2 Second-factor step (`POST /v1/auth/2fa`)

- **New body field:** `"remember_device": true`. It is honoured on `verify` with
  `totp` or `email`, and on `enroll_complete`.
- **Recovery codes:** a `recovery` sign-in ignores the field. Using a recovery
  code suggests the authenticator is lost, and that is not the moment to extend
  trust.
- **After a successful verify:**
  1. the bridge calls `POST /internal/2fa/device/remember` with `{uid, tenant, method, existing_token?, user_agent}`;
  2. ldap_manager re-checks the policy and always mints a **new** value. Rows the browser already had (other accounts, other tenants) move onto it, so a value planted in the browser can never become a trusted one;
  3. it returns `{token, device_id, expires_at}`;
  4. it writes `mfa_device_remembered`, and treats a failed audit write as no remember.
- **Response:** the bridge sets the cookie and adds
  `"device_remembered_until": "<ISO time>"` to its JSON. The token itself is
  never in the body.
- If the policy forbids remembering, the field is ignored and the session is
  issued normally. The response then has no `device_remembered_until`.

### 7.3 Tenant switching (D5)

`rmb` is **not** added to `satisfiesSecondFactor`:
- A session that signed in on a remembered device counts as 2FA-satisfied only
  in the tenant it signed in to, which is the token's own `tenant` claim.
- Switching into a **different** tenant that requires 2FA returns the existing
  `403 2fa_required`. The SPA's existing handling then sends the user through a
  real sign-in for that tenant.
- Token refresh carries `amr` over unchanged, as today.

## 8. Revocation

| Trigger | Effect | Where |
|---|---|---|
| User forgets one device (Profile → Security) | That row | `DELETE /v1/me/2fa/devices/{id}` |
| User forgets all devices | All of the user's rows, every tenant | `DELETE /v1/me/2fa/devices` |
| "Forget this device" / "Sign out and forget this device" | This browser's rows for the user; cookie cleared | bridge `POST /v1/auth/device/forget`, and `forget_device: true` on sign-out |
| Ordinary sign-out | Nothing. Remembering survives sign-out by design. | none |
| Tenant administrator forgets a user's devices | That user's rows in that tenant only | `DELETE /v1/admin/users/{uid}/2fa/devices` |
| Tenant turns remembering off | Not honoured immediately; rows deleted on save | `PUT /v1/admin/2fa-policy` |
| User disables 2FA, re-enrols, or regenerates recovery codes | All of the user's rows | ldap_manager 2FA routes |
| Password change or reset | All of the user's rows | `/v1/me/password`, `/reset/confirm`, `/invite/accept` |
| User suspended | All of the user's rows, before the revocation epoch is written | `user_suspend` (a new step in its ordered list) |
| User removed from the tenant | That tenant's rows | `admin_users` delete |

- Every revocation is audited as `mfa_device_revoked`, with the actor, the
  device ids, and the reason.
- A revocation that cannot delete its rows fails the request. It does not
  report success.

## 9. API summary

ldap_manager, internal (shared secret, like the other `/internal/2fa/*` routes):
- `POST /internal/2fa/required`, extended: optional `device_token`; adds `device_trusted`, `device_id` and `remember` to the response.
- `POST /internal/2fa/device/remember`: `{uid, tenant, method, existing_token?, user_agent}` → `{token, device_id, expires_at}`.
- `POST /internal/2fa/device/forget`: `{uid, token}` → `{removed: n}`.

ldap_manager, signed-in user:
- `GET /v1/me/2fa/devices` → `[{id, tenant, label, method, remembered_at, last_used_at, expires_at}]`. There are no hashes and no tokens in it.
- `DELETE /v1/me/2fa/devices/{id}` and `DELETE /v1/me/2fa/devices`.

ldap_manager, tenant administrator:
- `GET` and `PUT /v1/admin/2fa-policy`, extended as in §5.
- `GET /v1/admin/users/{uid}/2fa/devices` returns a count and the list, for the administrator's own tenant only.
- `DELETE /v1/admin/users/{uid}/2fa/devices`.

http_bridge:
- `POST /v1/auth/token`: reads the cookie (§7.1).
- `POST /v1/auth/2fa`: takes `remember_device` and sets the cookie (§7.2).
- `POST /v1/auth/device/forget` (new; under the cookie's path, so the browser sends it).
- Sign-out: optional `forget_device: true`.

## 10. SPA

- **Challenge screen:**
  - When `remember.allowed` is true, a checkbox reads "Remember this device for N days". It is unchecked by default.
  - A note underneath reads "Don't use this on a shared or public computer."
  - The checkbox is hidden while the Recovery code method is selected.
- **Remembered sign-in:** the response is an ordinary token, so the existing sign-in path handles it without changes.
- **The SPA never sees the cookie:** HttpOnly and its path keep it out of page script, and nothing is stored in localStorage.
- **Profile → Security, "Remembered devices":** a list showing tenant, label, remembered, last used and expires, with *Forget* on each row, *Forget all*, and *Forget this device*.
- **User menu:** *Sign out and forget this device* next to *Sign out*.
- **Tenant administration → Two-factor:**
  - a checkbox, "Allow members to remember a device";
  - "Days before asking again", from 1 to `max_days`, with the deployment ceiling shown;
  - a note that turning it off forgets every remembered device in the tenant.
- **User profile (tenant administrator):** "Remembered devices: N", with *Forget all*.
- **Help:** end-user help topics for the challenge checkbox and the policy, reviewed against this spec and the code, as the docs ownership rule requires.

## 11. Audit events

| Event | Emitter | Detail (never the token or its hash) |
|---|---|---|
| `mfa_device_remembered` | ldap_manager | device_id, method, expires_at |
| `mfa_device_trusted` | bridge | device_id |
| `mfa_device_rejected` | bridge | reason |
| `mfa_device_revoked` | ldap_manager | device_ids, reason, actor |
| `2fa_policy_update` | ldap_manager | `remember_device` values added |

Principals, tenants and IPs are recorded as every auth event already records them.

## 12. Threats and how this design answers them

| Threat | Answer |
|---|---|
| Script on the page steals the cookie | HttpOnly; not in localStorage; never in a response body. |
| Cookie read from a database or backup | Only SHA-256 hashes are stored. |
| Cookie sent to, or logged by, other services | The path is limited to `/api/v1/auth/`, and the cookie is never logged. |
| Cookie reveals who or what it belongs to | It is 32 random bytes with no structure (D3). |
| Stolen cookie | Still needs the password; lifetime is bounded; the user, the tenant administrator, a password change or a suspension can revoke it. |
| Remembering on a shared computer | Off unless the tenant allows it, unchecked by default, with the warning beside it; per-user rows. |
| One tenant's trust used in another | Trust is per (user, tenant) (D5, §7.3). |
| A tenant sets a very long period | Deployment ceiling (`MFA_REMEMBER_MAX_DAYS`). |
| Lost authenticator plus a remembered device | Recovery sign-ins never remember; re-enrolling revokes all devices. |

Residual risk: a stolen cookie together with a stolen password is a full sign-in
until expiry or revocation. That is the trade the tenant administrator accepts
by turning the feature on, and the policy editor's help text says so.

## 13. Tests

- **ldap_manager unit tests:**
  - the store: hash-only storage, clamping, the per-user device cap, the live policy rules (off, shortened);
  - every revocation trigger in §8;
  - the extended `/internal/2fa/required`;
  - audit fail-closed on remember.
- **http_bridge unit tests:** cookie building and parsing (attributes, `Max-Age`, clearing), `rmb` not satisfying `satisfiesSecondFactor`.
- **Bridge E2E (`test_e2e_2fa.sh`, extended):**
  - remember, then sign in again with no challenge;
  - policy off, then challenged;
  - period shortened below the device's age, then challenged;
  - a password change revokes;
  - forget;
  - switching into a mandating tenant gets `2fa_required`;
  - a recovery sign-in does not remember;
  - the cookie has all attributes in §4;
  - the value is 43 base64url characters and decodes to nothing structured, with no uid, tenant or timestamp in it;
  - the value never appears in a response body, the bridge log or the audit stream.
- **Frontend E2E (`e2e/remember-device.mjs`, Playwright):**
  - the checkbox appears only when the tenant allows it, and not for recovery;
  - the second sign-in skips the challenge;
  - the Profile list and Forget;
  - the administrator's policy editor and the user's device count;
  - page script cannot read the cookie (`document.cookie`).
- **Frontend unit tests** for the new components.

## 14. Rollout

1. ldap_manager: additive DDL; no tenant's policy changes.
2. http_bridge: reads and sets the cookie. With remembering off everywhere, behaviour is unchanged.
3. frontend.
4. Production: every tenant stays off until a tenant administrator enables remembering, per D1.

Rollback: redeploy the previous images. The extra columns and table are unused
by them and can stay.

## 15. Resolved questions

1. **Ceiling and default:** 14 days is the default (D7). The ceiling stays at 30 days, the spec's value; it was not changed.
2. **Password change:** forgets every remembered device (D8).
3. **Notification:** not in this feature. Sign-in notifications for a new device will be revisited (D9).
4. **Tenant switching:** trust is per tenant (D10).
