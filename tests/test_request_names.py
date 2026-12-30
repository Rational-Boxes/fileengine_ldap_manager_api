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

"""Names taken from a request (decisions 1 and 2, 2026-12-30).

1. A tenant named by a request -- the X-Tenant header, a tenant body field, a
   tenant path segment -- is valid only if it FULLY matches ``[a-z0-9_]+`` after
   lower-casing. Anything else is refused (400 for the header, 422 for a body
   field, 404 for a path segment) and never passed on.
2. A uid has its leading/trailing whitespace stripped before it is used: the DN,
   the LDAP filters, the 2FA rate bucket and every store key. ``bob `` and
   `` bob`` are ``bob`` -- which is what the directory already said.
"""
from __future__ import annotations

import json
import re
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import _fuzz
from ldap_manager import tokens as tokens_mod
from ldap_manager.app import install_validation_handler
from ldap_manager.config import Settings
from ldap_manager.deps import require_identity, services
from ldap_manager.identity import Identity, clean_uid
from ldap_manager.ldap_client import LdapClient
from ldap_manager.routers import service_cred as sc_router
from ldap_manager.routers import tenant_onboarding as onboarding_router
from ldap_manager.routers import twofa as twofa_router
from ldap_manager.schemas import MemberAdd
from ldap_manager.tenant_access import valid_tenant_name

N = _fuzz.iterations()
SECRET = "internal-secret-for-unit-tests"
AUTH = {"X-Internal-Auth": SECRET, "Content-Type": "application/json"}
RULE = re.compile(r"[a-z0-9_]+")


def _oracle_tenant(v) -> str:
    if not isinstance(v, str) or not v.isascii():
        return ""
    v = v.lower()
    return v if RULE.fullmatch(v) else ""


# ------------------------------ the tenant rule ------------------------------

@pytest.mark.parametrize("raw,want", [
    ("acme", "acme"), ("ACME", "acme"), ("Acme_1", "acme_1"), ("default", "default"),
    ("a", "a"), ("0", "0"), ("_", "_"),
    ("", ""), (" acme", ""), ("acme ", ""), ("acme\n", ""), ("ac-me", ""), ("ac.me", ""),
    ("ac me", ""), ("acme\x00", ""), ("*", ""), ("ou=x", ""), ("a,b", ""),
    ("Kcme", ""),            # KELVIN SIGN lower()s to 'k'
    ("ａｃｍｅ", ""), ("acmé", ""), ("\ud800", ""), (None, ""), (5, ""), (b"acme", ""),
])
def test_valid_tenant_name_is_the_console_rule(raw, want):
    assert valid_tenant_name(raw) == want


def test_fuzz_valid_tenant_name_matches_the_oracle():
    r, s = _fuzz.rng("valid_tenant_name")
    cases = [_fuzz.hostile_str(r, 20) for _ in range(N)] + list(_fuzz.ODD) + _fuzz.WRONG_TYPES
    cases += ["".join(r.choice("abcXYZ019_-. \n") for _ in range(r.randint(0, 12))) for _ in range(N)]
    for i, v in enumerate(cases):
        got = valid_tenant_name(v)
        t = _fuzz.tag(s, i, v)
        assert got == _oracle_tenant(v), t
        assert got == "" or RULE.fullmatch(got), t


# ------------------------------ uid stripping --------------------------------

@pytest.mark.parametrize("raw", ["bob", "bob ", " bob", "\tbob\n", "  bob  ", "　bob"])
def test_clean_uid_strips_edge_whitespace_only(raw):
    assert clean_uid(raw) == "bob"
    assert clean_uid("b ob") == "b ob"
    assert clean_uid(None) is None and clean_uid(5) == 5


def test_an_identity_from_a_token_carries_the_stripped_uid():
    assert Identity(user=" bob@x ", tenant="acme").user == "bob@x"


def test_a_member_add_body_strips_the_uid():
    assert MemberAdd(uid="  bob ").uid == "bob"


class _Conn:
    def __init__(self):
        self.calls = []
        self.entries = []

    def search(self, base, filt, **kw):
        self.calls.append(("search", base, filt))
        self.entries = []
        return False

    def add(self, dn, oc, attrs):
        self.calls.append(("add", dn, attrs))
        return True

    def modify(self, dn, changes):
        self.calls.append(("modify", dn, changes))
        return True


def _client():
    c = LdapClient(Settings(ldap_endpoint="ldap://m:389", ldap_user_base="ou=people,dc=x",
                            ldap_tenant_base="ou=tenants,dc=x", ldap_domain="dc=x"))
    conn = _Conn()
    c._session = contextmanager(lambda write: (yield conn))
    return c, conn


_LOOKUPS = [
    ("get_user", lambda c, v: c.get_user(v)),
    ("find_users", lambda c, v: c.find_users(v)),
    ("is_pending_invite", lambda c, v: c.is_pending_invite(v)),
    ("is_service_account", lambda c, v: c.is_service_account(v)),
    ("is_tenant_member", lambda c, v: c.is_tenant_member(v, "acme")),
    ("is_tenant_admin", lambda c, v: c.is_tenant_admin(v, "acme")),
    ("user_roles", lambda c, v: c.user_roles("acme", v)),
    ("user_tenants", lambda c, v: c.user_tenants(v)),
    ("fetch_users", lambda c, v: c._fetch_users(c, [v])),
    ("create_user", lambda c, v: c.create_user(v, "b@x", "Bob")),
    ("add_member", lambda c, v: c.add_member("acme", "editors", v)),
    ("remove_member", lambda c, v: c.remove_member("acme", "editors", v)),
    ("update_profile", lambda c, v: c.update_profile(v, display_name="B")),
]


@pytest.mark.parametrize("name,call", _LOOKUPS, ids=[m[0] for m in _LOOKUPS])
def test_every_directory_call_uses_the_stripped_uid(name, call):
    """`bob `, ` bob` and `\\tbob\\n` build exactly the DN/filter/attributes `bob` does."""
    def run(v):
        c, conn = _client()
        if name == "fetch_users":
            c.search = conn.search
            c.entries = []
            call(c, v)
        else:
            call(c, v)
        return conn.calls
    want = run("bob")
    assert want, name
    for v in ("bob ", " bob", "\tbob\n", "  bob  "):
        assert run(v) == want, (name, v)


def test_fuzz_user_dn_ignores_edge_whitespace():
    c, _ = _client()
    r, s = _fuzz.rng("user_dn_strip")
    for i in range(N):
        core = _fuzz.hostile_str(r)
        pad = lambda: "".join(r.choice([" ", "\t", "\n", "\r", "　", "\x0b"]) for _ in range(r.randint(0, 3)))
        v = pad() + core + pad()
        t = _fuzz.tag(s, i, v)
        assert c.user_dn(v) == c.user_dn(core.strip()), t
        dn_value = c.user_dn(v).split(",ou=people", 1)[0]
        assert not dn_value.endswith((" ", "\t", "\n")) or dn_value.endswith("\\ "), t


def test_store_keys_ignore_edge_whitespace():
    ts = tokens_mod.TokenStore.__new__(tokens_mod.TokenStore)
    assert ts._code_key("2fa_email", " bob ") == ts._code_key("2fa_email", "bob")
    assert ts._uid_index("\tbob") == ts._uid_index("bob")


# ------------------------------ the routes -----------------------------------

class _Tokens:
    def __init__(self):
        self.buckets: dict = {}

    def rate_ok(self, bucket, limit, window_s):
        self.buckets[bucket] = self.buckets.get(bucket, 0) + 1
        return self.buckets[bucket] <= limit

    def consume_code(self, kind, uid, code):
        return False


class _TwoFA:
    def __init__(self):
        self.asked = []

    def get_secret(self, uid):
        self.asked.append(uid)
        return None

    def is_enabled(self, uid):
        self.asked.append(uid)
        return False


class _Policy:
    def get(self, tenant):
        return type("P", (), {"allowed_methods": None, "require": False})()


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, **kw):
        self.events.append(kw)
        return True


class _Settings:
    mfa_internal_secret = SECRET
    service_cred_internal_secret = SECRET
    onboarding_internal_secret = SECRET
    mfa_rate_per_ip = 100
    mfa_rate_window_s = 300
    mfa_allowed_methods = "totp,email"
    totp_required_tenants = ""
    mfa_email_ttl_s = 300
    totp_secret_key = ""


class _CredStore:
    def __init__(self):
        self.tenants = []

    def check(self, *, key_id, secret, tenant, scope, source_ip):
        self.tenants.append(tenant)
        return None


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("FILEENGINE_TRUSTED_PROXIES", raising=False)
    svc = type("S", (), {})()
    svc.settings = _Settings()
    svc.tokens = _Tokens()
    svc.twofa = _TwoFA()
    svc.twofa_policy = _Policy()
    svc.audit = _Audit()
    svc.service_cred = _CredStore()
    monkeypatch.setattr(sc_router, "_store", lambda s: s.service_cred)
    app = FastAPI()
    install_validation_handler(app)
    app.include_router(twofa_router.router)
    app.include_router(sc_router.router)
    app.dependency_overrides[services] = lambda: svc
    return TestClient(app, raise_server_exceptions=False), svc


def _post(c, path, body):
    return c.post(path, content=json.dumps(body, ensure_ascii=True), headers=AUTH)


BAD_TENANTS = ["", " acme", "acme ", "ac-me", "ac.me", "acme\n", "a/b", "ou=acme", "*",
               "Kcme", "ａｃｍｅ", "acmé", "x" * 0]
GOOD_TENANTS = [("acme", "acme"), ("ACME", "acme"), ("Acme_2", "acme_2")]


@pytest.mark.parametrize("tenant", BAD_TENANTS)
def test_a_2fa_body_tenant_outside_the_rule_is_422_and_nothing_is_looked_up(env, tenant):
    c, svc = env
    for path, extra in (("/internal/2fa/required", {}),
                        ("/internal/2fa/verify", {"method": "totp", "code": "123456"}),
                        ("/internal/2fa/enroll-complete", {"code": "123456"})):
        r = _post(c, path, {"uid": "bob", "tenant": tenant, **extra})
        assert r.status_code == 422, (path, tenant, r.text)
    assert svc.twofa.asked == [] and svc.audit.events == []
    assert not [b for b in svc.tokens.buckets if b.startswith("2fa:uid:")]


@pytest.mark.parametrize("tenant,want", GOOD_TENANTS)
def test_a_case_variant_tenant_is_lower_cased(env, tenant, want):
    c, svc = env
    r = _post(c, "/internal/2fa/verify", {"uid": "bob", "tenant": tenant, "method": "totp", "code": "1"})
    assert r.status_code == 200, r.text
    assert svc.audit.events[-1]["tenant"] == want


@pytest.mark.parametrize("uid", ["bob", "bob ", " bob", "\tbob\n"])
def test_a_2fa_uid_with_edge_whitespace_is_bob(env, uid):
    c, svc = env
    r = _post(c, "/internal/2fa/verify", {"uid": uid, "tenant": "acme", "method": "totp", "code": "1"})
    assert r.status_code == 200
    assert svc.twofa.asked == ["bob"]
    assert svc.audit.events[-1]["actor"] == "bob"
    assert "2fa:uid:bob" in svc.tokens.buckets


def test_edge_whitespace_spellings_share_one_2fa_bucket(env):
    c, svc = env
    for uid in ("bob", "bob ", " bob", "\tbob"):
        _post(c, "/internal/2fa/verify", {"uid": uid, "tenant": "acme", "method": "totp", "code": "1"})
    assert svc.tokens.buckets["2fa:uid:bob"] == 4


@pytest.mark.parametrize("path", ["/internal/service-cred/verify", "/internal/service-cred/status"])
@pytest.mark.parametrize("tenant", BAD_TENANTS)
def test_a_service_cred_tenant_outside_the_rule_is_422_and_never_checked(env, path, tenant):
    c, svc = env
    r = _post(c, path, {"key_id": "k", "secret": "s", "tenant": tenant, "scope": "webdav"})
    assert r.status_code == 422, r.text
    assert svc.service_cred.tenants == []


def test_a_service_cred_tenant_case_variant_is_checked_lower_cased(env):
    c, svc = env
    r = _post(c, "/internal/service-cred/verify",
              {"key_id": "k", "secret": "s", "tenant": "AcMe", "scope": "webdav"})
    assert r.status_code == 401          # the fake store knows no key
    assert svc.service_cred.tenants == ["acme"]


def test_fuzz_internal_body_tenants(env):
    c, svc = env
    r, s = _fuzz.rng("internal_body_tenant")
    for i in range(N):
        tenant = r.choice([_fuzz.hostile_str(r, 16), r.choice(_fuzz.ODD),
                           "".join(r.choice("aZ09_-. ") for _ in range(r.randint(1, 8)))])
        svc.audit.events.clear()
        svc.tokens.buckets.clear()
        resp = _post(c, "/internal/2fa/verify",
                     {"uid": "bob", "tenant": tenant, "method": "totp", "code": "1"})
        t = _fuzz.tag(s, i, tenant)
        want = _oracle_tenant(tenant)
        if want:
            assert resp.status_code == 200, t
            assert svc.audit.events[-1]["tenant"] == want, t
        else:
            assert resp.status_code == 422, t
            assert svc.audit.events == [], t


# ------------------------------ X-Tenant -------------------------------------

class _Verifier:
    def __init__(self):
        self.tenants = []

    def verify(self, token, tenant):
        self.tenants.append(tenant)
        return Identity(user="bob", tenant=tenant or "default")


@pytest.fixture
def ident_app():
    svc = type("S", (), {})()
    svc.verifier = _Verifier()
    app = FastAPI()
    from fastapi import Depends

    @app.get("/who")
    def who(ident: Identity = Depends(require_identity)):
        return {"tenant": ident.tenant, "user": ident.user}

    app.dependency_overrides[services] = lambda: svc
    return TestClient(app, raise_server_exceptions=False), svc


@pytest.mark.parametrize("hdr", ["ac-me", "ac.me", "a b", "acme\x01", "*", "ou=acme", "ａｃｍｅ".encode()])
def test_an_x_tenant_outside_the_rule_is_400_and_never_verified(ident_app, hdr):
    c, svc = ident_app
    r = c.get("/who", headers={"Authorization": "Bearer t", "X-Tenant": hdr})
    assert r.status_code == 400 and r.json()["detail"] == "invalid X-Tenant"
    assert svc.verifier.tenants == []


def test_an_x_tenant_case_variant_is_lower_cased_and_absent_keeps_the_token_tenant(ident_app):
    c, svc = ident_app
    assert c.get("/who", headers={"Authorization": "Bearer t", "X-Tenant": "ACME"}).json()["tenant"] == "acme"
    assert c.get("/who", headers={"Authorization": "Bearer t"}).json()["tenant"] == "default"
    assert svc.verifier.tenants == ["acme", ""]


# ------------------------------ tenant path segment --------------------------

def test_a_welcome_path_tenant_outside_the_rule_is_404(monkeypatch):
    svc = type("S", (), {})()
    svc.settings = type("C", (), {"onboarding_internal_secret": SECRET, "mfa_internal_secret": SECRET,
                                   "reset_link_base": ""})()
    called = []
    svc.mailer = type("M", (), {"enabled": property(lambda self: called.append("mailer") or False)})()
    svc.tokens = type("T", (), {"enabled": False})()
    app = FastAPI()
    app.include_router(onboarding_router.router)
    app.dependency_overrides[services] = lambda: svc
    c = TestClient(app, raise_server_exceptions=False)
    body = {"email": "a@b.c", "sign_in_url": "https://x"}
    for t in ("ac-me", "ac.me", "ACME%2Ex", "a%20b"):
        r = c.post(f"/internal/tenants/{t}/welcome", json=body, headers={"X-Internal-Auth": SECRET})
        assert r.status_code == 404, (t, r.text)
    assert called == []
    # a valid name gets past the tenant check (to the not-configured 503)
    r = c.post("/internal/tenants/ACME/welcome", json=body, headers={"X-Internal-Auth": SECRET})
    assert r.status_code == 503 and called and set(called) == {"mailer"}
