# ldap_manager: testing report (test/hardening-mutation-fuzz, 2026-12-30)

This branch changes only tests, test helpers and this report. `src/` is untouched.

## Scope and how to run

```bash
.venv/bin/python -m pytest tests -q -rs                    # whole suite
.venv/bin/python tests/mutation/run_mutations.py           # all mutants (about 1 min)
.venv/bin/python tests/mutation/run_mutations.py M13 M22   # selected mutants
.venv/bin/python tests/mutation/run_mutations.py --list
FUZZ_ITERATIONS=2000 FUZZ_SEED=7 .venv/bin/python -m pytest tests/test_fuzz_*.py tests/test_twofa_internal_unit.py -q
```

- Fuzz settings: `FUZZ_ITERATIONS` (default 200 per target) and `FUZZ_SEED` (default 20261230). Every failure message starts with `[FUZZ_SEED=… i=…]`, so a failure can be replayed exactly. Each target gets its own PRNG stream, so adding a target does not change the inputs of any other.
- How the harness works: it refuses to run if the target source file has uncommitted changes. It applies one exact-once replacement at a time, runs only the listed tests with `-x`, and always restores the original bytes (`try/finally`, then a byte comparison). Exit codes: 0 = all killed, 1 = at least one survived, 2 = setup error.

## Baseline vs after

| | passed | failed | errors | skipped | xfailed (strict) |
|---|---|---|---|---|---|
| Baseline (`main` 2026-12-30) | 547 | 0 | 6 | 12 | 0 |
| After (this branch) | 599 | 0 | 0 | 18 | 14 |

- The 6 baseline errors were `test_twofa_endpoints.py`. Postgres on :5434 is **not running** in this environment, and its gate checked only that the URLs were set (see S3). They now skip with that reason.
- The local docker infra the brief describes (Postgres :5434, OpenLDAP :1389, Redis :6379) was **down** when these tests ran. Only another project's look-alikes on :6432 and :2389 are running. Nothing was started.

Skipped suites, not run here:

| suite | count | needs |
|---|---|---|
| `test_oauth_e2e.py` | 12 | `DATABASE_URL` and `REDIS_URL` exported in the environment, plus a reachable Postgres and Redis |
| `test_twofa_endpoints.py` | 6 | Postgres at `.env` `DATABASE_URL` (:5434), Redis at `REDIS_URL`, and `FILEENGINE_JWT_SECRET` |

## Short-circuit findings

| # | file:line (before) | problem | fix |
|---|---|---|---|
| S1 | `tests/test_twofa.py:96-100` | `try: decrypt(wrong key); assert False … except Exception: pass`. `AssertionError` is an `Exception`, so the test could never fail. | Changed to `pytest.raises(InvalidToken)`. **Checked that it can fail:** the original test passes against mutant M21 (decrypt returns `""` under a wrong key), and the fixed test kills M21. |
| S2 | `tests/test_email_subject_rendering.py:129` | The source scan for unrendered subjects passes when it finds **zero** `mailer.send(` sites, for example after a rename or a moved `routers/`. | It now counts the sites it scans and asserts at least 4 (there are 7 today). |
| S3 | `tests/test_twofa_endpoints.py:46` | The gate checked only that the URLs were **configured**. `.env` always sets them, so with Postgres down all 6 tests *errored* with a connection traceback instead of a truthful skip. | Added a reachability probe for Postgres and Redis. The skip reason now names what is unreachable. |
| S4 | `test_email_subject_rendering.py::test_no_send_site_passes_a_raw_subject` (by design) | The scan accepts any argument *named* `subject`. Mutant M24 (`subject = tmpl.subject` in `routers/twofa.py`) survived the whole suite. | Added a behavioural test, `test_twofa_internal_unit.py::test_email_challenge_renders_the_subject…`, which kills M24. |
| S5 | No test file covered the real `TokenStore.issue_code` / `consume_code` | Every router test uses an in-memory double, so a code that stopped being single-use (M23) passed everything. | Added 5 tests to `test_tokens.py` against the real store, using the fake Redis. |
| S6 | `bridge_auth.BridgeTokenVerifier.verify` → `token_revocation.permits` (wiring) | `test_token_revocation` tests the checker. Nothing tested that the **verifier** calls it, so M22 (the call dropped) survived. | Added `test_bridge_auth_revocation_epoch.py::test_a_signed_out_jti_is_refused_by_the_verifier`. |
| S7 | `/internal/2fa/verify` and `enroll-complete` (rate limits, method gate, secret guard) | These were covered only by the live suite, which never runs without Postgres. Dropping the per-uid bucket (M13) or the tenant method gate (M14) would have passed CI. | Added `tests/test_twofa_internal_unit.py`, which runs offline with stub services: secret guard, method gate, single use, the IP bucket and uid bucket at exactly `limit` and `limit+1`, and IP rotation. |

Reviewed and found sound: the `MagicMock` LDAP doubles in `test_role_name_policy.py` and `test_audit.py`, because they assert on calls to the code under test, not on stub return values. Also the template "does not raise" tests (`validate` raising is the failure), the `secret_generation(old) == secret_generation(old)` determinism check, and the `test_tenant_state` C++ header pin (`http_bridge` is checked out, so it runs).

## Mutation results (24/24 killed)

| id | file | mutation | killing tests | result |
|---|---|---|---|---|
| M01 | tenant_access.py | filter escape forgets `*` | test_ldap_filter_escaping, test_fuzz_ldap_escaping | killed |
| M02 | tenant_access.py | only `system_admin` reserved, not the `system_*` family | test_reserved_role_policy, test_fuzz_roles_and_claims | killed |
| M03 | tenant_access.py | role-name normalisation drops whitespace folding | same | killed |
| M04 | tenant_access.py | a tenant group named `system_admin` confers it | same | killed |
| M05 | tenant_access.py | `administrators` mapped to `system_admin` (S12 regression) | same | killed |
| M06 | tenant_access.py | a token for tenant A is admitted to tenant B with `[]` roles | test_jwt_verify, test_fuzz_roles_and_claims | killed |
| M07 | jwt_verify.py | `alg=none` accepted | test_jwt_verify, test_fuzz_tokens_and_codes | killed |
| M08 | jwt_verify.py | signature compared on an 8-byte prefix | same | killed |
| M09 | jwt_verify.py | an hour of expiry leeway | same | killed |
| M10 | twofa.py | TOTP window widened by one step each side | test_twofa, test_fuzz_tokens_and_codes | killed |
| M11 | twofa.py | a tenant can re-enable a method the deployment forbids | test_twofa, test_twofa_internal_unit | killed |
| M12 | tokens.py | rate limit admits `limit+1` | test_tokens | killed |
| M13 | routers/twofa.py | 2FA verify drops the per-uid bucket | test_twofa_internal_unit (**new**) | killed |
| M14 | routers/twofa.py | 2FA verify ignores the tenant method policy | test_twofa_internal_unit (**new**) | killed |
| M15 | routers/twofa.py | internal secret compared case-insensitively | test_twofa_internal_unit (**new**) | killed |
| M16 | password_policy.py | min length off by one | test_password_policy, test_fuzz_tokens_and_codes | killed |
| M17 | webdav_policy.py | TTL clamp loses its floor | test_webdav_policy, test_fuzz_tokens_and_codes | killed |
| M18 | ldap_client.py | DN escape forgets `,` (RDN injection) | test_ldap_client, test_fuzz_ldap_escaping | killed |
| M19 | twofa.py | recovery code no longer space-insensitive | test_twofa, test_fuzz_tokens_and_codes, test_twofa_internal_unit | killed |
| M20 | routers/admin_roles.py | `file_services` protected only in exact case | test_role_name_policy, test_fuzz_roles_and_claims | killed |
| M21 | twofa.py | decrypt under a wrong key returns `""` | test_twofa (after the S1 fix) | killed |
| M22 | bridge_auth.py | revoked-jti check dropped | test_bridge_auth_revocation_epoch (**new test**) | killed (survived before) |
| M23 | tokens.py | email/OTP code no longer single-use | test_tokens (**new tests**) | killed (survived before) |
| M24 | routers/twofa.py | 2FA email subject sent unrendered | test_twofa_internal_unit (**new test**) | killed (survived before) |

## Fuzz targets

All targets run at 200 iterations by default. They passed under seeds 20261230, 1, 42 and 99999 at 500 iterations, and under the default seed at 1000–3000 iterations.

| target (file::test) | property | out-of-range classes | result |
|---|---|---|---|
| `test_fuzz_ldap_escaping::…escape_filter_value…` | output has no raw `*()\0`, every `\` starts a `\hh`, and it unescapes back to the input | empty, 100k chars, NUL, lone surrogates, astral code points, wrong types (None, list, dict, 2**64, NaN, inf), homoglyphs, traversal | pass |
| `…ldap_client_filters_keep_their_template_shape` (8 methods) | a sent filter's count of `(`, `)` and `*` equals the template's | same | pass |
| `…tenant_role_search_keeps_its_shape` | member filter shape is fixed | same | pass |
| `…dn_round_trip`, `…tenant_from_role_dn_round_trip` | uid/tenant → DN → back is the identity, and occupies exactly one RDN | same, excluding the recorded leading/trailing-space and `#` gap | pass |
| `test_fuzz_roles_and_claims::…every_spelling_of_a_reserved_name…` | any case and whitespace variant of a reserved name is reserved and stripped | tabs, VT/FF, U+2003, U+3000 | pass |
| `…reserved_check_matches_the_policy…` | matches an oracle written from the policy text | full hostile set and wrong types | pass |
| `…roles_in_tenant_never_confers_a_reserved_role` | no reserved role, no duplicates, `tenant_admin` iff `administrators`, nothing invented | hostile cns | pass |
| `…scope_claims_to_tenant_attests_only_named_tenants` | an absent tenant returns None (never `[]`), roles ⊆ the claim, nothing reserved | roles as list, str, None or 0; missing sub; hostile tenants | pass |
| `…create_role_admits_exactly_the_policy` (HTTP) | 201 iff the name is policy-valid, otherwise 400/422 with **no LDAP write and no audit** | wrong types, 60-deep nested JSON, 100k chars, surrogates, NaN | pass (surrogates and NaN give 500 with no write: bug B1) |
| `…member_routes_refuse_every_reserved_spelling` (HTTP, 4 routes) | 400 on every route, no write, no audit | case and whitespace variants, `file_services` | pass |
| `test_fuzz_tokens_and_codes::…verify_hs256…` | accepted only with a correct HS256 signature | bit flips, bad alg or header shape, wrong key, `...`, 100k segments | pass (the non-ASCII payload class is bug B3) |
| `…expiry_is_enforced_for_every_exp_shape` | finite past exp is refused, finite future exp accepted, invalid strings refused | 0, -1, ±2**63, 2**64, 1e30, "", numeric strings, list, dict, bool | pass (non-finite exp is bug B4) |
| `…totp_verifies_only_the_window_codes` | True iff the code is one of the three window codes | empty, NUL, signs, spaces, 100k digits, None, 2**32 and 2**33 timestamps | pass (non-ASCII digits are bug B2) |
| `…recovery_hash_is_format_insensitive…` | case, `-` and space insensitive; distinct codes give distinct hashes | n/a | pass |
| `…password_length_bounds_are_exact` | `min_length`/`max_length` verdicts exact at lo-1, lo, lo+1, hi-1, hi, hi+1; `ok` iff nothing unmet | hostile passwords, uids and names | pass |
| `…clamp_ttl_stays_in_bounds` | lo ≤ out ≤ hi, identity inside the range | ±2**63, 2**64, 10**30, 0, -1 | pass |
| `test_twofa_internal_unit::test_fuzz_verify_body_is_answered_cleanly` (HTTP) | only 200/400/422; `ok` is true only for the real uid's window code via TOTP | wrong types, nested JSON, missing fields, 100k code, NUL, signs | pass (known-crash classes are excluded and pinned below) |

## Product bugs found (were pinned by strict xfails; all fixed, see Resolved)

| id | bug | pinned by |
|---|---|---|
| B1 | A JSON body containing a lone surrogate (`\ud800`) or a `NaN`/`Infinity` literal that fails validation gets a **500**, not a 422. FastAPI echoes the input in the 422 body and the response encoder raises. This affects every JSON route. No write happens. | `test_fuzz_roles_and_claims.py::test_a_lone_surrogate_in_a_json_body_is_a_clean_422`, `::test_a_nan_literal_…` |
| B2 | `totp_verify` accepts non-ASCII digits through `str.isdigit()` (for example `١٢٣٤٥٦`, `²²²²²²`, `１２３４５６`), and then `hmac.compare_digest` raises `TypeError`. The result is a **500** from `/internal/2fa/verify` (and `enroll-complete`, `/v1/2fa/*`) instead of `{"ok": false}`. | `test_fuzz_tokens_and_codes.py::test_totp_verify_returns_false_for_non_ascii_digits` (3 cases), `test_twofa_internal_unit.py::test_non_ascii_digits_are_a_clean_denial` |
| B2b | `hash_recovery_code` does `.encode("ascii")`, so a non-ASCII recovery code gives a **500**. | `test_fuzz_tokens_and_codes.py::test_recovery_hash_of_non_ascii_does_not_raise`, `test_twofa_internal_unit.py::test_non_ascii_recovery_code_is_a_clean_denial` |
| B3 | A bearer token with a non-ASCII character in its payload segment raises `UnicodeEncodeError` out of `verify_hs256`: the signing input is encoded `ascii` outside the `try`. The result is a **500** on every authenticated route instead of a 401. | `test_fuzz_tokens_and_codes.py::test_a_non_ascii_bearer_is_a_401_not_a_500` |
| B4 | Low severity, because it needs the signing secret: an `exp` of `"Infinity"`, `"NaN"`, `"inf"` or `"1e999"` passes `float()`, so a signed token never expires. | `test_fuzz_tokens_and_codes.py::test_a_non_finite_exp_is_refused` (5 cases) |

## Remaining gaps and recommendations

- **DN escaping and RFC 4514.** `_escape_dn` does not escape a leading or trailing space or a leading `#`, and `_split_dn` strips RDNs. As a result, uid `"bob "` builds `uid=bob ,…`, which LDAP normalises to **bob's** entry. This is a hardening item, not a filter leak: no route was shown to cross a tenant with it. The fuzz round-trip excludes this class explicitly.
- **TOTP for times before one period.** `totp_verify(for_time < 30)` raises `struct.error` (negative counter). It is unreachable in service, where `for_time` is always the current time.
- **uid rate-limit bucket is not normalised.** `2fa:uid:{uid}` is not normalised (case or whitespace). If the bridge ever forwards the typed spelling, `Ann@x` and `ann@x` would get separate buckets. This was not measured against the bridge.
- **Dev XFF trust.** With `FILEENGINE_TRUSTED_PROXIES` unset, the first X-Forwarded-For hop is trusted, so the IP bucket can be rotated. The uid bucket (now tested) is what holds.
- **Live suites.** Run `test_oauth_e2e.py` and `test_twofa_endpoints.py` once the :5434 Postgres and :6379 Redis are back. They were not run on this branch.

## Resolved (fix/hardening-findings)

2026-12-30. Every strict xfail is now an ordinary passing regression test (no xfail
is left in the repo), and the fuzz exclusions for these classes are gone
(`_known_crash` in `test_twofa_internal_unit.py`, the surrogate branch in
`test_fuzz_roles_and_claims.py` now asserts 400/422, the DN round-trips no longer
skip edge spaces or a leading `#`).

| id | fix |
|---|---|
| B1 | `app.py`: `install_validation_handler` registers a `RequestValidationError` handler (installed by `create_app`) that returns the same `{"detail": [...]}` 422 with type/loc/msg and a repr-truncated `ctx`, never the `input`. Surrogates and NaN/Infinity literals are 422, not 500. |
| B2 | `twofa.py` `totp_verify`: ASCII digits only (`isascii() and isdigit()`). |
| B2b | `twofa.py` `hash_recovery_code`: a non-ASCII code (checked before `upper()`, since `'ß'.upper()=='SS'`) hashes to a NUL-prefixed digest that cannot equal a stored one, so it is a clean `{"ok": false}`. Also `tokens.py` `consume_code`: a non-ASCII email/share-OTP code is a miss (a lone surrogate made `_hash` raise — found by the un-excluded fuzz). |
| B3 | `jwt_verify.py` `verify_hs256`: a non-ASCII token is refused (None -> 401) before any encode. |
| B4 | `jwt_verify.py`: a non-finite `exp` (`Infinity`/`NaN`/`1e999`) is refused. |
| gap: DN escaping | `ldap_client.py` `_escape_dn` escapes a leading space or `#` and a trailing space (RFC 4514 §2.4); `_split_dn`/`_tenant_from_role_dn` keep an escaped trailing space (`_strip_rdn`). See the measured caveat under Decisions needed. |
| gap: uid bucket | `routers/twofa.py` `_uid_bucket`: the per-uid 2FA rate bucket is `strip().lower()` (surrogates backslash-escaped so the key always encodes), used by both verify and enroll-complete. |

Mutants added: M25-M33; M09/M13/M18 re-pointed at the changed source text.
**33/33 killed.**

The fuzz oracle in `test_fuzz_verify_hs256_accepts_only_a_correctly_signed_token`
compared the signature STRING and failed at `FUZZ_SEED=1` x1000: the 43rd base64url
character of an HS256 signature carries two unused bits, so `...v0o` and `...v0p`
decode to the same correct MAC. It now compares decoded bytes. Not a forgery.

### Test counts after

| | passed | failed | skipped |
|---|---|---|---|
| offline (`.env` loaded by `load_settings`, so `test_twofa_endpoints.py` runs live) | 634 | 0 | 12 (`test_oauth_e2e.py`, needs exported `DATABASE_URL` + `REDIS_URL`) |
| with `DATABASE_URL` + `REDIS_URL` exported from `.env` (Postgres :5434, Redis :6379 db 3) | 646 | 0 | 0 |
| fuzz + 2FA unit, `FUZZ_ITERATIONS=1000`, seeds 20261230 / 1 / 7 / 99 | 74 each | 0 | 0 |

Live suites: `test_twofa_endpoints.py` (6) and `test_oauth_e2e.py` (12) passed. They
clean up their own fixture uid (`james@example.com`, the suite's own) and the OAuth
clients they create (`oauth_client` checked empty afterwards). A read-only check
against the dev OpenLDAP (:1389) was used for the DN caveat below; nothing was written
to LDAP.

### Deploy notes

- The per-uid 2FA bucket key changes from `2fa:uid:<as typed>` to
  `2fa:uid:<strip+lower>`: buckets in flight at deploy time restart from zero (one
  window, `MFA_RATE_WINDOW_S`). Different spellings of one uid now share a limit.
- A uid/tenant/role value with a leading `#` now builds a valid escaped DN
  (`noSuchObject`) instead of `invalidDNSyntax` (which surfaced as an LdapError).
- No env key is newly required or refused.

### Decisions needed

(None open. The edge-whitespace uid question was settled by decision 2; see
"Resolved by decision" below.)

### Still open

- DN values with OTHER edge whitespace (tab, newline, ...) still do not round-trip
  for a *tenant or role* value: RFC 4514 needs a hex pair there and `_unescape_dn`
  does not decode hex pairs. For a uid this no longer arises (decision 2 strips it;
  the uid round-trip fuzz now covers every kind of edge whitespace). A request
  tenant cannot carry whitespace at all any more (decision 1).
- `secrets.compare_digest(x_internal_auth, secret)` (internal-secret guards in
  `routers/twofa.py`, `user_suspend.py`, `tenant_onboarding.py`) and the plain-PKCE
  `compare_digest(verifier, challenge)` raise `TypeError` on a non-ASCII str: a 500
  instead of a 403/400. Not pinned, not fixed here (internal callers / OAuth).
- TOTP before one period and the dev XFF trust (above) are unchanged.
- HS256 signatures are accepted in a non-canonical base64url spelling (see above).

## Resolved by decision (2026-12-30)

| item | decision | fix |
|---|---|---|
| edge-whitespace uids resolve to the trimmed entry (was "Decisions needed") | 2: strip leading/trailing whitespace from a uid before it is used | `identity.clean_uid` (`str.strip()`, RFC 4514 escaping unchanged) applied: in `Identity.__post_init__` (the caller's uid from a token); in `schemas.Uid`, used for every uid in a request body (`MemberAdd`, the internal 2FA bodies) and path (`/v1/admin/users/{uid}`, `/reinvite`, `/profile`, `/roles`, `DELETE /v1/admin/roles/{role}/members/{uid}`); in `LdapClient.user_dn` (every DN, so membership filters and adds/removes), `get_user`, `find_users`, `is_pending_invite`, `_fetch_users` and the `uid` attribute `create_user` writes; in the store keys (`tokens.TokenStore` uid index, issued uid and OTP code key; `twofa.TwoFactorStore`; `service_cred.ServiceCredentialStore`). The 2FA rate bucket already stripped. `bob `, ` bob` and `\tbob\n` are now `bob` everywhere |
| tenant names from a request | 1: valid only if it fully matches `[a-z0-9_]+` after lower-casing; never passed through | `tenant_access.valid_tenant_name` (the block shared verbatim with share_service/discussion). `deps.require_identity`: an explicit `X-Tenant` outside the rule is **400** `invalid X-Tenant` (an absent/empty header still means the token's tenant); a case variant is lower-cased. `schemas.RequestTenant` for every tenant body field (internal 2FA `required`/`verify`/`email-challenge`/`enroll-begin`/`enroll-complete`, `/internal/users/suspend`, share OTP `challenge`/`verify`, service-cred `verify`/`status`, `/internal/webdav/session-ttl`): **422**. `POST /internal/tenants/{tenant}/welcome`: **404** `no such tenant`. The suspend body keeps its existing edge-whitespace trim before the rule. Tenants from server-side state (OAuth codes, the client registry, a signed token's own `tenant` claim) are not request input and are unchanged |

Tests: `tests/test_request_names.py` (new): the rule against an oracle (incl.
KELVIN SIGN, fullwidth, `acme\n`, NUL, wrong types) and fuzzed; every LDAP client
call builds the same DN/filter/attributes for `bob` and its edge-whitespace
spellings; the store keys; the 2FA, service-cred, X-Tenant and welcome routes
(refusal codes, nothing looked up or audited on refusal, case variants
lower-cased, one 2FA bucket for every spelling); a fuzz of internal body
tenants. `test_fuzz_ldap_escaping.py`: the uid DN round-trip fuzz now adds edge
whitespace of every kind and expects `uid.strip()` (the exclusion of tab/newline
for uids is gone); the edge-space uid test asserts the stripped DN.

Mutants M34-M44 (X-Tenant, body and path tenant pass-through; `match` for
`fullmatch`; no ASCII check; no lower-casing; `clean_uid` a no-op; `user_dn`,
`get_user`, request `Uid` and the OTP code key not stripped).

Results: offline 743 passed, 12 skipped (`test_oauth_e2e.py`); with `DATABASE_URL`
+ `REDIS_URL` exported from `.env` (Postgres :5434, Redis :6379): **755 passed, 0
skipped**. Fuzz at FUZZ_ITERATIONS=1000, seeds 1 and 7 (fuzz, 2FA unit and
`test_request_names.py`): green. Mutation harness: **44/44 killed**. Read-only
check against the dev OpenLDAP (:1389): `get_user` / `user_tenants` for
`testuser@...`, ` testuser@... ` and `\ttestuser@...` all return the same entry and
tenants. Nothing was written to LDAP.

### Deploy notes (decisions 1 and 2)

- `X-Tenant` values outside `[a-z0-9_]+` (after lower-casing) now get **400** on
  every bearer route instead of being passed to the verifier; internal callers
  (http_bridge, webdav_bridge, mcp, share, audit-rules) sending a tenant body field
  outside the rule now get **422**, and the welcome route **404**. A tenant with a
  hyphen, dot or space was never a valid console tenant id; check that no caller
  sends a display name or a `<tenant>-<iface>` host label as the tenant.
- A case-variant tenant (`ACME`) is now accepted as `acme` on the service-cred
  verify/status routes, where it used to be a 401 (no row).
- Uid edge whitespace is stripped: a `user_2fa`, `service_credential` or Redis
  token/code row whose key had edge whitespace (none expected: every writer took
  the uid from LDAP or a token) would no longer be found. No env key changed.
