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

"""The bridge-facing 2FA API, offline: secret guard, method gating, the two rate
buckets and their boundary, and a seeded fuzz of the verify body.

``test_twofa_endpoints.py`` covers the same routes against a real Postgres +
Redis and skips without them; before this file, NOTHING exercised the rate limit
or the method gate when those were down, so a dropped bucket check passed CI.
"""
from __future__ import annotations

import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import _fuzz
from ldap_manager import twofa
from ldap_manager.deps import services
from ldap_manager.routers import twofa as twofa_router

SECRET = "internal-secret-for-unit-tests"
AUTH = {"X-Internal-Auth": SECRET}
UID = "ann@acme.test"
TOTP = twofa.random_secret()


class _Tokens:
    def __init__(self):
        self.buckets: dict = {}
        self.codes: dict = {}

    def rate_ok(self, bucket, limit, window_s):
        if limit <= 0:
            return True
        self.buckets[bucket] = self.buckets.get(bucket, 0) + 1
        return self.buckets[bucket] <= limit

    def issue_code(self, kind, uid, code, ttl):
        self.codes[(kind, uid)] = code

    def consume_code(self, kind, uid, code):
        if code and self.codes.get((kind, uid)) == code:
            del self.codes[(kind, uid)]
            return True
        return False


class _TwoFA:
    def __init__(self):
        self.secrets = {UID: TOTP}
        self.recovery = {UID: {twofa.hash_recovery_code("ABCDE-FGHJK")}}

    def get_secret(self, uid):
        return self.secrets.get(uid)

    def is_enabled(self, uid):
        return uid in self.secrets

    def consume_recovery_code(self, uid, code):
        h = twofa.hash_recovery_code(code)
        if h in self.recovery.get(uid, set()):
            self.recovery[uid].discard(h)
            return True
        return False


class _Policy:
    def __init__(self):
        self.by_tenant = {"strict": type("P", (), {"allowed_methods": ["totp"], "require": True})()}

    def get(self, tenant):
        return self.by_tenant.get(tenant, type("P", (), {"allowed_methods": None, "require": False})())


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, **kw):
        self.events.append(kw)
        return True


class _Settings:
    mfa_internal_secret = SECRET
    mfa_rate_per_ip = 5
    mfa_rate_window_s = 300
    mfa_allowed_methods = "totp,email"
    totp_required_tenants = ""
    mfa_email_ttl_s = 300
    totp_secret_key = ""


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("FILEENGINE_TRUSTED_PROXIES", raising=False)
    svc = type("S", (), {})()
    svc.settings = _Settings()
    svc.tokens = _Tokens()
    svc.twofa = _TwoFA()
    svc.twofa_policy = _Policy()
    svc.audit = _Audit()
    app = FastAPI()
    app.include_router(twofa_router.router)
    app.dependency_overrides[services] = lambda: svc
    return TestClient(app, raise_server_exceptions=False), svc


def _verify(c, body, ip="10.0.0.1", headers=AUTH):
    return c.post("/internal/2fa/verify", content=json.dumps(body, ensure_ascii=True),
                  headers={**headers, "Content-Type": "application/json",
                           "X-Forwarded-For": ip})


def _body(code, method="totp", uid=UID, tenant="acme"):
    return {"uid": uid, "tenant": tenant, "method": method, "code": code}


# ------------------------------ the guard ------------------------------------

@pytest.mark.parametrize("hdr", [{}, {"X-Internal-Auth": ""}, {"X-Internal-Auth": SECRET + "x"},
                                 {"X-Internal-Auth": SECRET[:-1]}, {"X-Internal-Auth": SECRET.upper()}])
def test_verify_refuses_without_the_exact_internal_secret(env, hdr):
    c, svc = env
    r = _verify(c, _body(twofa.totp_at(TOTP, time.time())), headers=hdr)
    assert r.status_code == 403
    assert svc.tokens.buckets == {} and svc.audit.events == []


def test_internal_api_is_absent_when_no_secret_is_configured(env):
    c, svc = env
    svc.settings.mfa_internal_secret = ""
    assert _verify(c, _body("000000")).status_code == 404


# ------------------------------ verification ----------------------------------

def test_a_current_totp_code_verifies_and_is_audited(env):
    c, svc = env
    r = _verify(c, _body(twofa.totp_at(TOTP, time.time())))
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert svc.audit.events[-1]["outcome"] == "ok"


def test_a_wrong_totp_code_is_denied_and_audited(env):
    c, svc = env
    good = twofa.totp_at(TOTP, time.time())
    wrong = f"{(int(good) + 500_000) % 1_000_000:06d}"
    r = _verify(c, _body(wrong))
    assert r.json() == {"ok": False}
    assert svc.audit.events[-1]["outcome"] == "denied"


def test_a_user_without_a_secret_never_verifies(env):
    c, _ = env
    r = _verify(c, _body(twofa.totp_at(TOTP, time.time()), uid="nobody@acme.test"))
    assert r.json() == {"ok": False}


def test_a_method_the_tenant_forbids_is_refused(env):
    c, svc = env
    svc.tokens.codes[("2fa_email", UID)] = "123456"
    r = _verify(c, _body("123456", method="email", tenant="strict"))
    assert r.status_code == 400
    assert ("2fa_email", UID) in svc.tokens.codes        # the code was not consumed


def test_email_code_is_single_use(env):
    c, svc = env
    svc.tokens.codes[("2fa_email", UID)] = "123456"
    assert _verify(c, _body("123456", method="EMAIL")).json() == {"ok": True}
    assert _verify(c, _body("123456", method="email")).json() == {"ok": False}


def test_recovery_is_always_permitted_and_single_use(env):
    c, _ = env
    assert _verify(c, _body("abcde fghjk", method="recovery", tenant="strict")).json() == {"ok": True}
    assert _verify(c, _body("ABCDE-FGHJK", method="recovery", tenant="strict")).json() == {"ok": False}


# ------------------------------ rate limits -----------------------------------

def test_the_ip_bucket_admits_exactly_the_limit(env):
    c, svc = env
    limit = svc.settings.mfa_rate_per_ip
    codes = [_verify(c, _body("000000", uid=f"u{i}@x")).status_code for i in range(limit + 1)]
    assert codes == [200] * limit + [429]


def test_the_uid_bucket_holds_across_source_addresses(env):
    """Rotating the source IP must not buy more guesses at one account."""
    c, svc = env
    limit = svc.settings.mfa_rate_per_ip
    codes = [_verify(c, _body("000000"), ip=f"10.0.1.{i}").status_code for i in range(limit + 1)]
    assert codes == [200] * limit + [429]


def test_a_rate_limited_attempt_is_not_verified_even_with_the_right_code(env):
    c, svc = env
    for i in range(svc.settings.mfa_rate_per_ip):
        _verify(c, _body("000000"), ip=f"10.0.2.{i}")
    r = _verify(c, _body(twofa.totp_at(TOTP, time.time())), ip="10.0.3.1")
    assert r.status_code == 429


def test_enroll_complete_shares_the_uid_bucket(env):
    c, svc = env
    for i in range(svc.settings.mfa_rate_per_ip):
        _verify(c, _body("000000"), ip=f"10.0.4.{i}")
    r = c.post("/internal/2fa/enroll-complete", json={"uid": UID, "tenant": "acme", "code": "1"},
               headers={**AUTH, "X-Forwarded-For": "10.0.5.1"})
    assert r.status_code == 429


# ------------------------------ fuzz ------------------------------------------

def _random_code(r):
    roll = r.random()
    if roll < 0.4:
        return "".join(r.choice("0123456789") for _ in range(r.randint(0, 12)))
    if roll < 0.5:
        return r.choice(["", " ", "123 456", "-123456", "+123456", "1e6", "0x1234",
                         "000000\x00", "9" * 100_000, "123456\n", " 123456 "])
    if roll < 0.6:
        return r.choice(_fuzz.WRONG_TYPES + [_fuzz.nested(50)])
    return _fuzz.hostile_str(r, 12)


def _known_crash(body) -> bool:
    """Inputs that hit the bugs pinned (strict xfail) below and in
    test_fuzz_tokens_and_codes.py: a non-ASCII code reaching compare_digest /
    .encode('ascii'), or an unencodable value echoed in a 422."""
    code = body.get("code")
    vals = [v for v in body.values()]
    if any(isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))) for v in vals):
        return True
    if any(isinstance(v, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in v) for v in vals):
        return True
    return isinstance(code, str) and not code.isascii() and (
        body.get("method") == "recovery" or code.strip().isdigit())


def test_fuzz_verify_body_is_answered_cleanly(env):
    c, svc = env
    svc.settings.mfa_rate_per_ip = 10 ** 9
    r, s = _fuzz.rng("2fa_verify")
    good = {twofa.totp_at(TOTP, time.time() + d * 30) for d in (-1, 0, 1)}
    for i in range(_fuzz.iterations()):
        body = _body(_random_code(r), method=r.choice(["totp", "TOTP", "email", "recovery", "sms", "",
                                                      _fuzz.hostile_str(r, 8)]),
                     uid=r.choice([UID, "", _fuzz.hostile_str(r, 20)]),
                     tenant=r.choice(["acme", "strict", "", _fuzz.hostile_str(r, 10)]))
        if r.random() < 0.1:
            body.pop(r.choice(list(body)))
        if _known_crash(body):
            continue
        resp = _verify(c, body)
        t = _fuzz.tag(s, i, body) + f" -> {resp.status_code}"
        assert resp.status_code in (200, 400, 422), t
        if resp.status_code == 200:
            ok = resp.json()["ok"]
            assert isinstance(ok, bool), t
            if ok:      # only the real code for the real account, by a permitted method
                assert body["uid"] == UID and body["method"].lower() == "totp" \
                    and body["code"].strip() in good, t


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: a TOTP code of non-ASCII digits (e.g. Arabic-Indic '١٢٣٤٥٦' or "
    "superscripts) passes str.isdigit() and reaches hmac.compare_digest, which "
    "raises TypeError -> HTTP 500 instead of {'ok': false}."))
def test_non_ascii_digits_are_a_clean_denial(env):
    c, _ = env
    r = _verify(c, _body("١٢٣٤٥٦"))
    assert r.status_code == 200 and r.json() == {"ok": False}


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: a non-ASCII recovery code reaches hash_recovery_code's "
    ".encode('ascii') -> UnicodeEncodeError -> HTTP 500 instead of {'ok': false}."))
def test_non_ascii_recovery_code_is_a_clean_denial(env):
    c, _ = env
    r = _verify(c, _body("ÄBCDE-FGHJK", method="recovery"))
    assert r.status_code == 200 and r.json() == {"ok": False}


# ------------------------------ email challenge --------------------------------

class _Mailer:
    def __init__(self):
        self.sent = []

    def send(self, to, subject, body):
        self.sent.append((to, subject, body))


class _Templates:
    def get(self, tenant, kind):
        return type("T", (), {"subject": "Code for {{display_name}}",
                              "body": "<p>{{code}} ({{expires}})</p>"})()


def test_email_challenge_renders_the_subject_and_issues_the_mailed_code(env):
    """The email_subject_rendering source scan accepts any argument NAMED
    `subject`, so an unrendered subject in this route survived it (M24)."""
    c, svc = env
    svc.mailer, svc.templates = _Mailer(), _Templates()
    r = c.post("/internal/2fa/email-challenge", json={"uid": UID, "tenant": "acme"}, headers=AUTH)
    assert r.status_code == 200 and r.json() == {"sent": True}
    (to, subject, body), = svc.mailer.sent
    assert to == UID and subject == f"Code for {UID}"
    code = svc.tokens.codes[("2fa_email", UID)]
    assert len(code) == 6 and code.isdigit() and code in body


def test_email_challenge_is_refused_where_email_is_not_permitted(env):
    c, svc = env
    svc.mailer, svc.templates = _Mailer(), _Templates()
    r = c.post("/internal/2fa/email-challenge", json={"uid": UID, "tenant": "strict"}, headers=AUTH)
    assert r.status_code == 403 and svc.mailer.sent == [] and svc.tokens.codes == {}
