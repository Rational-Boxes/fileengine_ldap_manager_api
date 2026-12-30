#!/usr/bin/env python3
# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""A small, curated mutation harness: does the suite notice when the logic breaks?

Each case replaces one exact snippet (which must occur exactly once) in one
source file, runs only the selected tests, and expects them to FAIL (mutant
killed). The original bytes are ALWAYS restored (try/finally), and the harness
refuses to touch a file with uncommitted changes.

    .venv/bin/python tests/mutation/run_mutations.py            # all cases
    .venv/bin/python tests/mutation/run_mutations.py M03 M07    # some
    .venv/bin/python tests/mutation/run_mutations.py --list

Exit status: 0 when every mutant is killed, 1 when any survives, 2 on a setup error.
"""
from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = ROOT / ".venv" / "bin" / "python"
SRC = "src/ldap_manager/"


@dataclass
class Case:
    id: str
    file: str
    old: str
    new: str
    tests: list[str]
    what: str


CASES = [
    Case("M01", SRC + "tenant_access.py",
         r'if ch in "\\*()\x00" else ch', r'if ch in "\\()\x00" else ch',
         ["tests/test_ldap_filter_escaping.py", "tests/test_fuzz_ldap_escaping.py"],
         "filter escape forgets '*'"),
    Case("M02", SRC + "tenant_access.py",
         "n.startswith(RESERVED_ROLE_PREFIX) or n in CORE_ONLY_ROLES",
         "n == RESERVED_ROLE_PREFIX + 'admin' or n in CORE_ONLY_ROLES",
         ["tests/test_reserved_role_policy.py", "tests/test_fuzz_roles_and_claims.py"],
         "only system_admin reserved, not the system_* family"),
    Case("M03", SRC + "tenant_access.py",
         'return " ".join(str(name or "").split()).casefold()',
         'return str(name or "").casefold()',
         ["tests/test_reserved_role_policy.py", "tests/test_fuzz_roles_and_claims.py"],
         "role-name normalisation drops whitespace folding"),
    Case("M04", SRC + "tenant_access.py",
         "if cn and cn not in roles and not is_reserved_role_name(cn):",
         "if cn and cn not in roles:",
         ["tests/test_reserved_role_policy.py", "tests/test_fuzz_roles_and_claims.py"],
         "a tenant group named system_admin confers it"),
    Case("M05", SRC + "tenant_access.py",
         '''    if "administrators" in roles and "tenant_admin" not in roles:
        roles.append("tenant_admin")''',
         '''    if "administrators" in roles and "tenant_admin" not in roles:
        roles.append("system_admin")''',
         ["tests/test_reserved_role_policy.py", "tests/test_fuzz_roles_and_claims.py"],
         "administrators mapped to break-glass (S12 regression)"),
    Case("M06", SRC + "tenant_access.py",
         "        if active not in roles_map:\n            return None",
         "        if active not in roles_map:\n            return user, []",
         ["tests/test_jwt_verify.py", "tests/test_fuzz_roles_and_claims.py"],
         "token for tenant A admitted to tenant B with no roles"),
    Case("M07", SRC + "jwt_verify.py",
         'header.get("alg") != "HS256"', 'header.get("alg") not in ("HS256", "none")',
         ["tests/test_jwt_verify.py", "tests/test_fuzz_tokens_and_codes.py"],
         "alg=none accepted"),
    Case("M08", SRC + "jwt_verify.py",
         "if not hmac.compare_digest(expected, signature):",
         "if not hmac.compare_digest(expected[:8], signature[:8]):",
         ["tests/test_jwt_verify.py", "tests/test_fuzz_tokens_and_codes.py"],
         "signature compared on a prefix only"),
    Case("M09", SRC + "jwt_verify.py",
         "time.time() > exp_f + leeway:", "time.time() > exp_f + leeway + 3600:",
         ["tests/test_jwt_verify.py", "tests/test_fuzz_tokens_and_codes.py"],
         "an hour of silent expiry leeway"),
    Case("M10", SRC + "twofa.py",
         "for w in range(-window, window + 1):", "for w in range(-window - 1, window + 2):",
         ["tests/test_twofa.py", "tests/test_fuzz_tokens_and_codes.py"],
         "TOTP skew window widened by one step each side (off-by-one)"),
    Case("M11", SRC + "twofa.py",
         "allowed = cap if tenant_allowed is None else [m for m in tenant_allowed if m in cap]",
         "allowed = cap if tenant_allowed is None else [m for m in tenant_allowed if m in ALL_METHODS]",
         ["tests/test_twofa.py", "tests/test_twofa_internal_unit.py"],
         "tenant can re-enable a method the deployment forbids"),
    Case("M12", SRC + "tokens.py", "return n <= limit", "return n <= limit + 1",
         ["tests/test_tokens.py"],
         "rate limit admits limit+1 (off-by-one)"),
    Case("M13", SRC + "routers/twofa.py",
         '''    if not (svc.tokens.rate_ok(f"2fa:ip:{ip}", s.mfa_rate_per_ip, s.mfa_rate_window_s)
            and svc.tokens.rate_ok(_uid_bucket(body.uid), s.mfa_rate_per_ip, s.mfa_rate_window_s)):
        raise HTTPException(status_code=429, detail="too many attempts")
    method = body.method.lower()''',
         '''    if not (svc.tokens.rate_ok(f"2fa:ip:{ip}", s.mfa_rate_per_ip, s.mfa_rate_window_s)):
        raise HTTPException(status_code=429, detail="too many attempts")
    method = body.method.lower()''',
         ["tests/test_twofa_internal_unit.py"],
         "2FA verify drops the per-uid bucket (IP rotation buys guesses)"),
    Case("M14", SRC + "routers/twofa.py",
         'if method not in _effective_methods(svc, body.tenant) and method != "recovery":',
         'if method not in ("totp", "email", "recovery"):',
         ["tests/test_twofa_internal_unit.py"],
         "2FA verify ignores the tenant's method policy"),
    Case("M15", SRC + "routers/twofa.py",
         '''    secret = svc.settings.mfa_internal_secret
    if not secret:
        raise HTTPException(status_code=404, detail="internal MFA API not enabled")
    if not x_internal_auth or not secrets.compare_digest(x_internal_auth, secret):''',
         '''    secret = svc.settings.mfa_internal_secret
    if not secret:
        raise HTTPException(status_code=404, detail="internal MFA API not enabled")
    if not x_internal_auth or not secrets.compare_digest(x_internal_auth.lower(), secret.lower()):''',
         ["tests/test_twofa_internal_unit.py"],
         "internal secret compared case-insensitively"),
    Case("M16", SRC + "password_policy.py",
         "if len(pw) < c.min_length:", "if len(pw) < c.min_length - 1:",
         ["tests/test_password_policy.py", "tests/test_fuzz_tokens_and_codes.py"],
         "password min length off-by-one"),
    Case("M17", SRC + "webdav_policy.py",
         "return max(lo, min(hi, value))", "return min(hi, value)",
         ["tests/test_webdav_policy.py", "tests/test_fuzz_tokens_and_codes.py"],
         "TTL clamp loses its floor"),
    Case("M18", SRC + "ldap_client.py",
         r'''if (ch in ',+"\\<>;=' or ch == "\x00"''', r'''if (ch in '+"\\<>;=' or ch == "\x00"''',
         ["tests/test_ldap_client.py", "tests/test_fuzz_ldap_escaping.py"],
         "DN escape forgets ',' (RDN injection)"),
    Case("M19", SRC + "twofa.py",
         'normalized = code.replace("-", "").replace(" ", "").upper()',
         'normalized = code.replace("-", "").upper()',
         ["tests/test_twofa.py", "tests/test_fuzz_tokens_and_codes.py", "tests/test_twofa_internal_unit.py"],
         "recovery code no longer space-insensitive"),
    Case("M20", SRC + "routers/admin_roles.py",
         "or tenant_access.normalise_role_name(name) in _SYSTEM_NORMALISED)",
         "or name in SYSTEM_ROLES)",
         ["tests/test_role_name_policy.py", "tests/test_fuzz_roles_and_claims.py"],
         "file_services protected only in exact case"),
    Case("M21", SRC + "twofa.py",
         '    return _fernet(totp_secret_key).decrypt(bytes(blob)).decode("ascii")',
         '    try:\n        return _fernet(totp_secret_key).decrypt(bytes(blob)).decode("ascii")\n'
         '    except Exception:\n        return ""',
         ["tests/test_twofa.py"],
         "decrypt under the wrong key returns '' instead of raising (the old try/assert-False test could not see this)"),
    Case("M22", SRC + "bridge_auth.py",
         'if not token_revocation.permits(str(claims.get("jti") or "")):',
         'if False and not token_revocation.permits(str(claims.get("jti") or "")):',
         ["tests/test_token_revocation.py", "tests/test_bridge_auth_revocation_epoch.py"],
         "signed-out (revoked jti) token honoured"),
    Case("M23", SRC + "tokens.py",
         "        if secrets.compare_digest(stored, _hash(code)):\n            self._r.delete(key)",
         "        if secrets.compare_digest(stored, _hash(code)):\n            pass",
         ["tests/test_tokens.py", "tests/test_share_otp.py", "tests/test_token_survives_failure.py"],
         "email 2FA / share OTP code no longer single-use"),
    Case("M24", SRC + "routers/twofa.py",
         "subject = email_mod.render_subject(tmpl.subject, ctx)", "subject = tmpl.subject",
         ["tests/test_email_subject_rendering.py", "tests/test_twofa_internal_unit.py"],
         "2FA email subject sent unrendered (the source scan accepts any arg named `subject`)"),
    # ---- fix/hardening-findings regressions (B1-B4 + the two DN/bucket gaps) ----
    Case("M25", SRC + "twofa.py",
         "if not (code.isascii() and code.isdigit()):", "if not code.isdigit():",
         ["tests/test_fuzz_tokens_and_codes.py", "tests/test_twofa_internal_unit.py"],
         "B2: non-ASCII digits reach compare_digest"),
    Case("M26", SRC + "twofa.py",
         "    if not code.isascii():\n        # Never a match",
         "    if False:\n        # Never a match",
         ["tests/test_fuzz_tokens_and_codes.py", "tests/test_twofa_internal_unit.py"],
         "B2b: non-ASCII recovery code reaches .encode('ascii')"),
    Case("M27", SRC + "jwt_verify.py",
         "    if not token.isascii():\n        return None",
         "    if False:\n        return None",
         ["tests/test_fuzz_tokens_and_codes.py"],
         "B3: non-ASCII bearer raises out of verify_hs256"),
    Case("M28", SRC + "jwt_verify.py",
         "if not math.isfinite(exp_f) or time.time() > exp_f + leeway:",
         "if time.time() > exp_f + leeway:",
         ["tests/test_fuzz_tokens_and_codes.py"],
         "B4: a non-finite exp never expires"),
    Case("M29", SRC + "app.py",
         "    install_validation_handler(app)\n\n", "\n",
         ["tests/test_fuzz_roles_and_claims.py"],
         "B1: FastAPI's echoing 422 handler (surrogate/NaN -> 500)"),
    Case("M30", SRC + "ldap_client.py",
         '\n                or (i == 0 and ch in " #") or (i == last and ch == " ")):', "):",
         ["tests/test_fuzz_ldap_escaping.py"],
         "RFC 4514: edge space / leading '#' unescaped in a DN value"),
    Case("M31", SRC + "ldap_client.py",
         '        if bs % 2:\n            s += " "', '        if False:\n            s += " "',
         ["tests/test_fuzz_ldap_escaping.py"],
         "_split_dn strips an escaped trailing space"),
    Case("M32", SRC + "routers/twofa.py",
         'norm = (uid or "").strip().lower()', 'norm = uid or ""',
         ["tests/test_twofa_internal_unit.py"],
         "per-uid 2FA bucket not normalised (each spelling buys more guesses)"),
    Case("M33", SRC + "tokens.py",
         "if self._r is None or not code or not code.isascii():",
         "if self._r is None or not code:",
         ["tests/test_tokens.py"],
         "non-ASCII email/OTP code reaches _hash (surrogate -> 500)"),
    # --- decisions 1 + 2 (2026-12-30): tenant names and uids from a request ---
    Case("M34", SRC + "deps.py",
         "        tenant = valid_tenant_name(tenant)\n", "",
         ["tests/test_request_names.py"], "X-Tenant passed through without the tenant-name rule"),
    Case("M35", SRC + "tenant_access.py",
         "return name if TENANT_NAME.fullmatch(name) else \"\"",
         "return name if TENANT_NAME.match(name) else \"\"",
         ["tests/test_request_names.py"], "tenant rule: match() admits a valid prefix ('acme-x', 'acme\\n')"),
    Case("M36", SRC + "tenant_access.py",
         "if not isinstance(value, str) or not value.isascii():",
         "if not isinstance(value, str):",
         ["tests/test_request_names.py"], "tenant rule: non-ASCII folded by lower() (KELVIN SIGN -> 'k')"),
    Case("M37", SRC + "tenant_access.py",
         "    name = value.lower()\n", "    name = value\n",
         ["tests/test_request_names.py"], "tenant rule: a case variant is refused instead of lower-cased"),
    Case("M38", SRC + "schemas.py",
         "    name = valid_tenant_name(v)\n", "    name = valid_tenant_name(v) or v\n",
         ["tests/test_request_names.py"], "body tenant field passed through when it breaks the rule"),
    Case("M39", SRC + "routers/tenant_onboarding.py",
         "    tenant = valid_tenant_name(tenant)\n", "",
         ["tests/test_request_names.py"], "welcome path tenant passed through"),
    Case("M40", SRC + "identity.py",
         "return uid.strip() if isinstance(uid, str) else uid",
         "return uid",
         ["tests/test_request_names.py", "tests/test_fuzz_ldap_escaping.py"], "clean_uid strips nothing"),
    Case("M41", SRC + "ldap_client.py",
         "uid={_escape_dn(clean_uid(uid))}", "uid={_escape_dn(uid)}",
         ["tests/test_request_names.py", "tests/test_fuzz_ldap_escaping.py"], "user_dn keeps edge whitespace (escaped, but a separate key)"),
    Case("M42", SRC + "ldap_client.py",
         "    def get_user(self, uid: str) -> Optional[LdapUser]:\n        q = escape_filter_chars(clean_uid(uid) or \"\")",
         "    def get_user(self, uid: str) -> Optional[LdapUser]:\n        q = escape_filter_chars(uid)",
         ["tests/test_request_names.py"], "get_user filter keeps edge whitespace"),
    Case("M43", SRC + "schemas.py",
         "Uid = Annotated[str, AfterValidator(clean_uid)]", "Uid = str",
         ["tests/test_request_names.py"], "request uids (bodies, path segments) not stripped"),
    Case("M44", SRC + "tokens.py",
         "        uid = clean_uid(uid)\n        return f\"ldapmgr:{kind}:code:",
         "        return f\"ldapmgr:{kind}:code:",
         ["tests/test_request_names.py"], "OTP code key differs per edge-whitespace spelling"),
]


def _git(*args) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout


def _clean(rel: str) -> bool:
    return _git("status", "--porcelain", "--", rel).strip() == ""


def run(case: Case) -> tuple[str, float, str]:
    path = ROOT / case.file
    original = path.read_bytes()
    text = original.decode("utf-8")
    n = text.count(case.old)
    if n != 1:
        return "SETUP-ERROR", 0.0, f"snippet occurs {n} times"
    if not _clean(case.file):
        return "SETUP-ERROR", 0.0, "file has uncommitted changes; refusing"
    t0 = time.time()
    try:
        path.write_bytes(text.replace(case.old, case.new).encode("utf-8"))
        p = subprocess.run([str(PY), "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider",
                            *case.tests], cwd=ROOT, capture_output=True, text=True, timeout=600)
        out = (p.stdout + p.stderr).strip().splitlines()
        summary = out[-1] if out else ""
        status = "killed" if p.returncode != 0 else "SURVIVED"
    finally:
        path.write_bytes(original)
    if path.read_bytes() != original:
        raise SystemExit(f"FATAL: {case.file} not restored")
    return status, time.time() - t0, summary


def main(argv: list[str]) -> int:
    if "--list" in argv:
        for c in CASES:
            print(f"{c.id}  {c.file}  {c.what}")
        return 0
    wanted = [a for a in argv if not a.startswith("-")]
    cases = [c for c in CASES if not wanted or c.id in wanted]
    results = []
    for c in cases:
        status, secs, summary = run(c)
        results.append((c, status, summary))
        print(f"{c.id} {status:12s} {secs:5.1f}s  {c.what}  [{summary[:90]}]", flush=True)
    print("\n| id | file | mutation | killing tests | result |\n|---|---|---|---|---|")
    for c, status, _ in results:
        print(f"| {c.id} | {c.file.replace(SRC, '')} | {c.what} | {', '.join(Path(t).name for t in c.tests)} | {status} |")
    killed = sum(1 for _, s, _ in results if s == "killed")
    print(f"\n{killed}/{len(results)} killed")
    if any(s == "SETUP-ERROR" for _, s, _ in results):
        return 2
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
