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

"""Remember this device (design_documents/SPEC_remember_device.md), offline.

The routes run against an in-memory store that keeps rows the way the real one
does; ``test_remember_device_store_live.py`` runs the real store against
Postgres. What matters most is checked from the outside: the cookie value is
opaque, trust is per tenant, the tenant's CURRENT policy decides, and every
revocation trigger really forgets.
"""
from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fake_trusted_devices import FakeTrustedDevices
from ldap_manager import trusted_devices as td
from ldap_manager import twofa
from ldap_manager.app import install_validation_handler
from ldap_manager.deps import require_identity, require_tenant_admin, services
from ldap_manager.identity import Identity
from ldap_manager.routers import twofa as twofa_router

SECRET = "internal-secret-for-unit-tests"
AUTH = {"X-Internal-Auth": SECRET, "Content-Type": "application/json"}
UID = "ann@acme.test"
TOTP = twofa.random_secret()
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


# ------------------------------ the value itself (D3) -------------------------

def test_a_minted_value_is_43_base64url_characters_and_nothing_else():
    seen = set()
    for _ in range(200):
        t = td.new_token()
        assert td.well_formed(t) and len(t) == td.TOKEN_LEN
        raw = base64.urlsafe_b64decode(t + "=")
        assert len(raw) == td.TOKEN_BYTES
        seen.add(t)
    assert len(seen) == 200


def test_a_value_carries_no_user_tenant_time_or_structure():
    t = td.new_token()
    raw = base64.urlsafe_b64decode(t + "=")
    for needle in (b"ann", b"acme", b"{", b"\"", str(int(time.time()))[:6].encode()):
        assert needle not in raw or len(needle) < 3       # random bytes, no fields
    with pytest.raises(Exception):
        json.loads(raw)
    assert t.count(".") == 0                               # not a JWT


@pytest.mark.parametrize("bad", ["", "short", "a" * 42, "a" * 44, "a" * 42 + "=",
                                 "a" * 42 + "/", None, 42, "é" * 43])
def test_malformed_values_are_never_considered(bad):
    assert td.presented([bad]) == []


def test_presented_dedupes_and_caps():
    a, b = td.new_token(), td.new_token()
    many = [td.new_token() for _ in range(10)]
    assert td.presented([a, a, b]) == [a, b]
    assert len(td.presented(many)) == td.MAX_PRESENTED


def test_the_hash_is_not_the_value():
    t = td.new_token()
    assert td.token_hash(t) != t.encode() and len(td.token_hash(t)) == 32


@pytest.mark.parametrize("ua,label", [
    (UA, "Firefox on Linux"),
    ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140 Safari/537.36 Edg/140", "Edge on Windows"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605 Version/18 Safari/605", "Safari on macOS"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18 Mobile Safari/604", "Safari on iOS"),
    ("Mozilla/5.0 (Linux; Android 15) Chrome/140 Mobile Safari/537.36", "Chrome on Android"),
    ("curl/8", "Browser"), ("", "Browser")])
def test_device_labels_are_coarse(ua, label):
    assert td.device_label(ua) == label


def test_days_are_clamped_to_the_deployment_bounds():
    assert td.clamp_days(None, 14, 30) == 14
    assert td.clamp_days(0, 14, 30) == 1
    assert td.clamp_days(90, 14, 30) == 30
    assert td.clamp_days(7, 14, 0) == 1


def test_the_earlier_of_own_expiry_and_current_period_wins():
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert td.effective_expiry(t0, t0 + timedelta(days=14), 30) == t0 + timedelta(days=14)
    assert td.effective_expiry(t0, t0 + timedelta(days=14), 3) == t0 + timedelta(days=3)


# ------------------------------ route fixtures --------------------------------

class _Policy:
    def __init__(self):
        self.p: dict = {}

    def get(self, tenant):
        d = self.p.get(tenant, {})
        return twofa.TenantPolicy(allowed_methods=d.get("allowed"), require=d.get("require", False),
                                  remember_device=d.get("remember", False),
                                  remember_days=d.get("days"))

    def set(self, tenant, allowed, require, remember_device=False, remember_days=None):
        self.p[tenant] = {"allowed": allowed, "require": require, "remember": remember_device,
                          "days": remember_days}


class _TwoFA:
    def __init__(self):
        self.secrets = {UID: TOTP}
        self.disabled = []

    def is_enabled(self, uid):
        return uid in self.secrets

    def get_secret(self, uid):
        return self.secrets.get(uid)

    def status(self, uid):
        return twofa.TwoFactorStatus(uid in self.secrets, False, 10)

    def disable(self, uid):
        self.disabled.append(uid)
        self.secrets.pop(uid, None)

    def enable(self, uid, hashes):
        pass

    def consume_recovery_code(self, uid, code):
        return False


class _Audit:
    def __init__(self):
        self.events: list[dict] = []
        self.ok = True

    def emit(self, **kw):
        self.events.append(kw)
        return self.ok


class _Ldap:
    def __init__(self):
        self.members = {("acme", UID): ["users"], ("acme", "bob@acme.test"): ["users"]}

    def get_user(self, uid):
        return {"uid": uid, "email": uid} if uid.endswith("acme.test") else None

    def user_roles(self, tenant, uid):
        return self.members.get((tenant, uid), [])


class _Settings:
    mfa_internal_secret = SECRET
    mfa_rate_per_ip = 50
    mfa_rate_window_s = 300
    mfa_allowed_methods = "totp,email"
    totp_required_tenants = ""
    mfa_email_ttl_s = 300
    totp_secret_key = ""
    mfa_remember_max_days = 30
    mfa_remember_default_days = 14
    mfa_remember_max_devices = 3


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("FILEENGINE_TRUSTED_PROXIES", raising=False)
    svc = type("S", (), {})()
    svc.settings = _Settings()
    svc.twofa = _TwoFA()
    svc.twofa_policy = _Policy()
    svc.trusted_devices = FakeTrustedDevices()
    svc.audit = _Audit()
    svc.ldap = _Ldap()
    app = FastAPI()
    install_validation_handler(app)
    app.include_router(twofa_router.router)
    app.dependency_overrides[services] = lambda: svc
    who = {"ident": Identity(user=UID, tenant="acme")}
    app.dependency_overrides[require_identity] = lambda: who["ident"]
    app.dependency_overrides[require_tenant_admin] = lambda: Identity(user="admin@acme.test", tenant="acme")
    return TestClient(app, raise_server_exceptions=False), svc


def _allow(svc, tenant="acme", days=None):
    svc.twofa_policy.set(tenant, None, False, True, days)


def _required(c, tokens=(), tenant="acme", uid=UID):
    r = c.post("/internal/2fa/required", headers=AUTH,
               content=json.dumps({"uid": uid, "tenant": tenant, "device_tokens": list(tokens)}))
    assert r.status_code == 200, r.text
    return r.json()


def _remember(c, tokens=(), tenant="acme", method="totp", uid=UID):
    return c.post("/internal/2fa/device/remember", headers=AUTH,
                  content=json.dumps({"uid": uid, "tenant": tenant, "method": method,
                                      "user_agent": UA, "device_tokens": list(tokens)}))


def _no_secret_in_audit(svc, *values):
    blob = json.dumps(svc.audit.events, default=str)
    for v in values:
        assert v not in blob
        assert td.token_hash(v).hex() not in blob


# ------------------------------ the sign-in check -----------------------------

def test_off_by_default_and_said_so(env):
    c, _ = env
    out = _required(c)
    assert out["remember"] == {"allowed": False, "days": 14}
    assert out["device_trusted"] is False and out["device_rejected"] is None


def test_remember_is_refused_while_the_tenant_has_not_allowed_it(env):
    c, svc = env
    r = _remember(c)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "not_allowed"
    assert svc.trusted_devices.rows == {}


def test_a_recovery_sign_in_never_remembers(env):
    c, svc = env
    _allow(svc)
    assert _remember(c, method="recovery").status_code == 400
    assert svc.trusted_devices.rows == {}


def test_an_unenrolled_user_cannot_be_remembered(env):
    c, svc = env
    _allow(svc)
    assert _remember(c, uid="bob@acme.test").status_code == 409


def test_remember_then_the_next_sign_in_is_trusted(env):
    c, svc = env
    _allow(svc, days=7)
    r = _remember(c)
    assert r.status_code == 200
    body = r.json()
    assert td.well_formed(body["token"]) and body["days"] == 7 and body["max_age"] == 7 * 86400
    out = _required(c, [body["token"]])
    assert out["device_trusted"] is True and out["device_id"] == body["device_id"]
    _no_secret_in_audit(svc, body["token"])
    assert any(e["action"] == "2fa_device_remember" for e in svc.audit.events)


def test_trust_is_per_tenant(env):
    c, svc = env
    _allow(svc)
    _allow(svc, "globex")
    tok = _remember(c).json()["token"]
    out = _required(c, [tok], tenant="globex")
    assert out["device_trusted"] is False and out["device_rejected"] == td.UNKNOWN


def test_trust_is_per_user(env):
    c, svc = env
    _allow(svc)
    svc.twofa.secrets["bob@acme.test"] = TOTP
    tok = _remember(c).json()["token"]
    assert _required(c, [tok], uid="bob@acme.test")["device_trusted"] is False


def test_turning_remembering_off_stops_trust_at_once(env):
    c, svc = env
    _allow(svc)
    tok = _remember(c).json()["token"]
    svc.twofa_policy.set("acme", None, False, False, None)
    out = _required(c, [tok])
    assert out["device_trusted"] is False and out["device_rejected"] == td.POLICY_OFF


def test_shortening_the_period_applies_to_remembered_devices(env):
    c, svc = env
    _allow(svc, days=14)
    tok = _remember(c).json()["token"]
    row = next(iter(svc.trusted_devices.rows.values()))
    row["remembered_at"] -= timedelta(days=5)
    row["expires_at"] -= timedelta(days=5)
    assert _required(c, [tok])["device_trusted"] is True
    _allow(svc, days=3)
    out = _required(c, [tok])
    assert out["device_trusted"] is False and out["device_rejected"] == td.EXPIRED
    assert svc.trusted_devices.rows == {}                    # the expired row went


def test_lengthening_the_period_does_not_extend_a_device(env):
    c, svc = env
    _allow(svc, days=2)
    tok = _remember(c).json()["token"]
    row = next(iter(svc.trusted_devices.rows.values()))
    row["remembered_at"] -= timedelta(days=3)
    row["expires_at"] -= timedelta(days=3)
    _allow(svc, days=30)
    assert _required(c, [tok])["device_trusted"] is False


def test_a_planted_value_never_becomes_trusted(env):
    """Fixation: whatever the browser sent, remember mints a NEW value."""
    c, svc = env
    _allow(svc)
    planted = td.new_token()
    body = _remember(c, [planted]).json()
    assert body["token"] != planted
    assert _required(c, [planted])["device_trusted"] is False
    assert _required(c, [body["token"]])["device_trusted"] is True


def test_remembering_again_moves_this_browsers_other_rows(env):
    c, svc = env
    _allow(svc)
    _allow(svc, "globex")
    first = _remember(c).json()["token"]
    second = _remember(c, [first], tenant="globex").json()["token"]
    assert first != second
    assert _required(c, [second])["device_trusted"] is True               # acme moved over
    assert _required(c, [second], tenant="globex")["device_trusted"] is True
    assert _required(c, [first])["device_trusted"] is False               # old value is dead


def test_the_per_user_cap_evicts_the_oldest(env):
    c, svc = env
    _allow(svc)
    toks = [_remember(c).json()["token"] for _ in range(4)]               # cap is 3
    assert _required(c, [toks[0]])["device_trusted"] is False
    assert all(_required(c, [t])["device_trusted"] for t in toks[1:])


def test_a_store_failure_means_a_challenge_not_a_sign_in(env):
    c, svc = env
    _allow(svc)
    tok = _remember(c).json()["token"]
    svc.trusted_devices.fail = RuntimeError("db down")
    out = _required(c, [tok])
    assert out["device_trusted"] is False and out["required"] is True


def test_an_unaudited_remember_leaves_nothing_trusted(env):
    c, svc = env
    _allow(svc)
    svc.audit.ok = False
    r = _remember(c)
    assert r.status_code == 503 and "token" not in r.text
    assert svc.trusted_devices.rows == {}


def test_internal_routes_need_the_secret(env):
    c, _ = env
    for path in ("/internal/2fa/device/remember", "/internal/2fa/device/forget"):
        r = c.post(path, content=json.dumps({"uid": UID, "tenant": "acme", "method": "totp"}),
                   headers={"Content-Type": "application/json"})
        assert r.status_code == 403


def test_oversized_bodies_are_refused(env):
    c, _ = env
    r = c.post("/internal/2fa/required", headers=AUTH,
               content=json.dumps({"uid": UID, "tenant": "acme", "device_tokens": ["x"] * 9}))
    assert r.status_code == 422


def test_forget_this_device_removes_this_browser_only(env):
    c, svc = env
    _allow(svc)
    mine = _remember(c).json()["token"]
    other = _remember(c).json()["token"]
    r = c.post("/internal/2fa/device/forget", headers=AUTH,
               content=json.dumps({"uid": UID, "tenant": "acme", "device_tokens": [mine]}))
    assert r.json() == {"removed": 1}
    assert _required(c, [mine])["device_trusted"] is False
    assert _required(c, [other])["device_trusted"] is True


# ------------------------------ the user's own list ---------------------------

def test_my_devices_lists_no_secret(env):
    c, svc = env
    _allow(svc)
    tok = _remember(c).json()["token"]
    devs = c.get("/v1/me/2fa/devices").json()["devices"]
    assert len(devs) == 1 and devs[0]["label"] == "Firefox on Linux" and devs[0]["tenant"] == "acme"
    assert set(devs[0]) == {"id", "tenant", "label", "method", "remembered_at",
                            "last_used_at", "expires_at"}
    assert tok not in json.dumps(devs) and td.token_hash(tok).hex() not in json.dumps(devs)


def test_forget_one_and_forget_all(env):
    c, svc = env
    _allow(svc)
    a = _remember(c).json()
    b = _remember(c).json()
    assert c.delete(f"/v1/me/2fa/devices/{a['device_id']}").status_code == 204
    assert c.delete(f"/v1/me/2fa/devices/{a['device_id']}").status_code == 404
    assert c.delete("/v1/me/2fa/devices/not-a-uuid").status_code == 404
    assert _required(c, [b["token"]])["device_trusted"] is True
    assert c.delete("/v1/me/2fa/devices").status_code == 204
    assert _required(c, [b["token"]])["device_trusted"] is False


@pytest.mark.parametrize("path,code_ok", [("/v1/me/2fa/disable", True),
                                          ("/v1/me/2fa/recovery-codes", True)])
def test_2fa_changes_forget_every_device(env, path, code_ok):
    c, svc = env
    _allow(svc)
    tok = _remember(c).json()["token"]
    code = twofa.totp_at(TOTP, time.time())
    r = c.post(path, json={"code": code})
    assert r.status_code == 200, r.text
    assert _required(c, [tok])["device_trusted"] is False
    assert any(e.get("action") == "2fa_device_revoke" for e in svc.audit.events)


def test_a_2fa_change_refuses_when_devices_cannot_be_forgotten(env):
    c, svc = env
    _allow(svc)
    _remember(c)
    svc.trusted_devices.fail = RuntimeError("db down")
    r = c.post("/v1/me/2fa/disable", json={"code": twofa.totp_at(TOTP, time.time())})
    assert r.status_code == 503
    assert svc.twofa.disabled == []                        # nothing half-done


# ------------------------------ the tenant admin ------------------------------

def test_policy_get_reports_the_bounds(env):
    c, _ = env
    rd = c.get("/v1/admin/2fa-policy").json()["remember_device"]
    assert rd == {"allowed": False, "days": 14, "max_days": 30, "default_days": 14,
                  "available": True}


def test_policy_put_sets_and_validates_days(env):
    c, svc = env
    r = c.put("/v1/admin/2fa-policy", json={"remember_device": True, "remember_days": 7})
    assert r.status_code == 200 and r.json()["remember_device"]["allowed"] is True
    assert r.json()["remember_device"]["days"] == 7
    for bad in (0, 31, -1):
        r = c.put("/v1/admin/2fa-policy", json={"remember_device": True, "remember_days": bad})
        assert r.status_code == 400 and "between 1 and 30" in r.json()["detail"]


def test_a_client_that_omits_the_fields_keeps_them(env):
    c, svc = env
    c.put("/v1/admin/2fa-policy", json={"remember_device": True, "remember_days": 5})
    c.put("/v1/admin/2fa-policy", json={"allowed_methods": None, "require": True})
    rd = c.get("/v1/admin/2fa-policy").json()["remember_device"]
    assert rd["allowed"] is True and rd["days"] == 5


def test_turning_it_off_forgets_the_tenants_devices(env):
    c, svc = env
    _allow(svc)
    _allow(svc, "globex")
    a = _remember(c).json()["token"]
    g = _remember(c, tenant="globex").json()["token"]
    r = c.put("/v1/admin/2fa-policy", json={"remember_device": False})
    assert r.status_code == 200
    assert ("tenant", "acme") in svc.trusted_devices.forgets
    assert _required(c, [g], tenant="globex")["device_trusted"] is True   # other tenant untouched
    _allow(svc)
    assert _required(c, [a])["device_trusted"] is False                    # gone, not just hidden


def test_enabling_without_a_database_is_refused(env):
    c, svc = env
    svc.trusted_devices.available = False
    r = c.put("/v1/admin/2fa-policy", json={"remember_device": True})
    assert r.status_code == 400


def test_admin_sees_and_forgets_a_members_devices_in_their_tenant_only(env):
    c, svc = env
    _allow(svc)
    _allow(svc, "globex")
    a = _remember(c).json()["token"]
    g = _remember(c, tenant="globex").json()["token"]
    out = c.get(f"/v1/admin/users/{UID}/2fa/devices").json()
    assert out["count"] == 1 and out["devices"][0]["tenant"] == "acme"
    assert c.delete(f"/v1/admin/users/{UID}/2fa/devices").status_code == 204
    assert _required(c, [a])["device_trusted"] is False
    assert _required(c, [g], tenant="globex")["device_trusted"] is True


def test_admin_cannot_reach_a_non_member(env):
    c, _ = env
    assert c.get("/v1/admin/users/eve@other.test/2fa/devices").status_code == 404
    assert c.delete("/v1/admin/users/carl@acme.test/2fa/devices").status_code == 404


# ------------------------------ removal from a tenant -------------------------

def test_removal_forgets_that_tenants_devices_before_dropping_roles(monkeypatch):
    from ldap_manager.routers import admin_users

    order: list[str] = []
    store = FakeTrustedDevices()
    store.remember(UID, "acme", "totp", UA, 14)
    store.remember(UID, "globex", "totp", UA, 14)

    class Ldap:
        def remove_member(self, tenant, role, uid):
            order.append(f"role:{role}")
            assert not store.list_for(UID, "acme")      # already forgotten

    svc = type("S", (), {})()
    svc.audit = _Audit()
    svc.ldap = Ldap()
    svc.trusted_devices = store
    svc.service_cred = type("C", (), {"enabled": lambda self: False})()
    monkeypatch.setattr(admin_users, "_purge_tenant_credentials", lambda *a: 0)
    monkeypatch.setattr(admin_users, "revoke_tenant_oauth", lambda *a: None)
    admin_users.remove_from_tenant(svc, tenant="acme", target=UID, roles=["users"],
                                   actor="admin@acme.test", action="user_remove_tenant",
                                   detail={}, mail=UID)
    assert order == ["role:users"]
    assert [d.tenant for d in store.list_for(UID)] == ["globex"]


def test_removal_refuses_before_dropping_roles_when_devices_cannot_be_forgotten():
    from fastapi import HTTPException
    from ldap_manager.routers import admin_users

    store = FakeTrustedDevices()
    store.fail = RuntimeError("db down")
    dropped: list = []
    svc = type("S", (), {})()
    svc.audit = _Audit()
    svc.ldap = type("L", (), {"remove_member": lambda self, *a: dropped.append(a)})()
    svc.trusted_devices = store
    with pytest.raises(HTTPException) as e:
        admin_users.remove_from_tenant(svc, tenant="acme", target=UID, roles=["users"],
                                       actor="a", action="user_remove_tenant", detail={})
    assert e.value.status_code == 503 and dropped == []
