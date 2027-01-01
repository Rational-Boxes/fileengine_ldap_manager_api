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

"""``POST /internal/users/suspend`` — the audit_service enforcer's one call
(PLAN_security_and_function_gaps.md, Phase 2 §1).

Offline: the directory, audit sink, credential store and consent store are
faked; the revocation epoch and the OAuth grants run their real code over an
in-memory Redis, so the keys asserted here are the bytes the doors will read.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from fake_redis import FakeRedis, FakeRedisError
from fake_trusted_devices import FakeTrustedDevices
from ldap_manager.app import create_app
from ldap_manager.config import Settings, load_settings
from ldap_manager.oauth_codes import OAuthCodeStore
from ldap_manager.user_revocation import UserRevocationStore

SECRET = "suspend-secret"
TENANT = "acme"
URL = "/internal/users/suspend"
HDR = {"X-Internal-Auth": SECRET}


def _user(uid, mail):
    return {"uid": uid, "email": mail, "display_name": uid, "given_name": "",
            "surname": "", "avatar_url": "", "dn": f"uid={uid},ou=users"}


class FakeLdap:
    def __init__(self, log):
        self.log = log
        # uid deliberately differs from mail so both spellings are exercised.
        self.users = {
            "boss": _user("boss", "boss@acme.test"),
            "ann": _user("ann", "ann@acme.test"),
            "deputy": _user("deputy", "deputy@acme.test"),
            "outsider": _user("outsider", "outsider@globex.test"),
            "robot": _user("robot", "robot@acme.test"),
        }
        self.roles = {
            TENANT: {"administrators": ["boss"], "editors": ["ann", "deputy"],
                     "viewers": ["ann"], "file_services": ["robot"]},
            "globex": {"viewers": ["ann", "outsider"]},
        }
        # Entries under ou=services (the workers), found by uid or mail.
        self.service_accounts = {"svc-csai", "svc-csai@services.test", "worker-x"}

    def get_user(self, uid):
        q = (uid or "").lower()
        for u in self.users.values():
            if u["uid"].lower() == q or u["email"].lower() == q:
                return u
        return None

    def is_service_account(self, uid):
        return (uid or "").lower() in self.service_accounts

    def user_roles(self, tenant, uid):
        return sorted(r for r, m in self.roles.get(tenant, {}).items() if uid in m)

    def list_members(self, tenant, role):
        return list(self.roles.get(tenant, {}).get(role, []))

    def remove_member(self, tenant, role, uid):
        self.log.append(("remove_member", tenant, role, uid))
        self.roles[tenant][role].remove(uid)


class FakeAudit:
    def __init__(self, log, ok=True):
        self.ok = ok
        self.log = log
        self.events: list[dict] = []

    def emit(self, **kw):
        self.log.append(("audit", kw["action"]))
        self.events.append(kw)
        return self.ok


class FakeCreds:
    def __init__(self, log):
        self.enabled = True
        self.log = log
        self.purged: list = []

    def revoke_all_for_tenant(self, uid, tenant):
        self.log.append(("purge_creds", uid, tenant))
        self.purged.append((uid, tenant))
        return 3


class FakeConsent:
    def __init__(self, log):
        self.log = log
        self.calls: list = []

    def enabled(self):
        return True

    def revoke_all_for_user(self, tenant, user_ids):
        self.log.append(("consent", tenant))
        self.calls.append((tenant, sorted(user_ids)))
        return 1


@pytest.fixture()
def env():
    log: list = []
    app = create_app(Settings(suspend_internal_secret=SECRET,
                              service_principals="agent@platform.test",
                              auth_user_revocation_ttl_s=777))
    svc = app.state.services
    svc.ldap = FakeLdap(log)
    svc.audit = FakeAudit(log)
    svc.service_cred = FakeCreds(log)
    svc.oauth_consent = FakeConsent(log)
    oauth = OAuthCodeStore("")
    oauth._r = FakeRedis(log)
    svc.oauth_codes = oauth
    broker = FakeRedis(log)
    svc.revocation = UserRevocationStore(client=broker, ttl_seconds=777)
    svc.trusted_devices = FakeTrustedDevices()
    yield TestClient(app), svc, broker, log


def _suspend(c, uid="ann", tenant=TENANT, **extra):
    body = {"uid": uid, "tenant": tenant, "reason": "rule r1 tripped", "incident_id": "inc-1"}
    body.update(extra)
    return c.post(URL, json=body, headers=HDR)


def _seed_sessions(broker):
    for k in ("webdav:session:acme:ann", "webdav:session:acme:ann@acme.test",
              "webdav:roles:acme:ann", "webdav:roles:acme:ann@acme.test",
              "webdav:session:globex:ann"):
        broker.data[k] = b"x"


# ------------------------------- the guard ----------------------------------

def test_404_when_no_secret_is_configured():
    app = create_app(Settings())
    r = TestClient(app).post(URL, json={"uid": "ann", "tenant": TENANT, "reason": "x"},
                             headers=HDR)
    assert r.status_code == 404


def test_403_on_a_wrong_or_missing_secret(env):
    c, svc, broker, log = env
    body = {"uid": "ann", "tenant": TENANT, "reason": "x"}
    assert c.post(URL, json=body, headers={"X-Internal-Auth": "nope"}).status_code == 403
    assert c.post(URL, json=body).status_code == 403
    assert log == []
    assert svc.ldap.user_roles(TENANT, "ann") == ["editors", "viewers"]


def test_falls_back_to_the_mfa_internal_secret():
    app = create_app(Settings(mfa_internal_secret="mfa-secret"))
    app.state.services.ldap = FakeLdap([])
    r = TestClient(app).post(URL, json={"uid": "nobody", "tenant": TENANT, "reason": "x"},
                             headers={"X-Internal-Auth": "mfa-secret"})
    assert r.status_code == 200


def test_the_dedicated_secret_wins_over_the_fallback():
    app = create_app(Settings(suspend_internal_secret=SECRET, mfa_internal_secret="mfa-secret"))
    r = TestClient(app).post(URL, json={"uid": "ann", "tenant": TENANT, "reason": "x"},
                             headers={"X-Internal-Auth": "mfa-secret"})
    assert r.status_code == 403


def test_a_body_missing_uid_or_tenant_is_422(env):
    c, svc, broker, log = env
    assert c.post(URL, json={"tenant": TENANT, "reason": "x"}, headers=HDR).status_code == 422
    assert c.post(URL, json={"uid": " ", "tenant": TENANT, "reason": "x"}, headers=HDR).status_code == 422
    assert c.post(URL, json={"uid": "ann", "tenant": "", "reason": "x"}, headers=HDR).status_code == 422
    assert log == []


# ----------------------------- not a member ---------------------------------

def test_an_account_with_no_role_here_is_not_a_member(env):
    c, svc, broker, log = env
    r = _suspend(c, uid="outsider")
    assert r.status_code == 200
    assert r.json() == {"suspended": False, "reason": "not_a_member"}
    assert log == [] and broker.data == {}


def test_no_such_account_is_not_a_member(env):
    c, svc, broker, log = env
    r = _suspend(c, uid="ghost@nowhere.test")
    assert r.status_code == 200
    assert r.json() == {"suspended": False, "reason": "not_a_member"}
    assert log == []


# ------------------------------- refusals -----------------------------------

@pytest.mark.parametrize("uid", [
    "svc-csai",                 # a worker uid, by name (not under the user base)
    "SVC-Folder-Actions",       # any svc-* spelling, even one the directory lacks
    "svc-csai@services.test",   # the worker's mail spelling
    "worker-x",                 # an entry under ou=services without the svc- prefix
    "Agent@Platform.test",      # a configured service principal
    "robot@acme.test",          # a person-shaped account holding file_services
])
def test_service_principals_are_refused(env, uid):
    c, svc, broker, log = env
    r = _suspend(c, uid=uid)
    assert r.status_code == 409
    assert r.json() == {"detail": {"code": "service_principal"}}
    assert log == [] and broker.data == {}
    assert svc.ldap.user_roles(TENANT, "robot") == ["file_services"]


def test_the_last_administrator_is_refused(env):
    c, svc, broker, log = env
    r = _suspend(c, uid="boss@acme.test")
    assert r.status_code == 409
    assert r.json() == {"detail": {"code": "last_administrator"}}
    assert svc.ldap.user_roles(TENANT, "boss") == ["administrators"]
    assert log == [] and broker.data == {}


def test_an_administrator_who_is_not_the_last_can_be_suspended(env):
    c, svc, broker, log = env
    svc.ldap.roles[TENANT]["administrators"].append("deputy")
    r = _suspend(c, uid="deputy")
    assert r.status_code == 200
    assert r.json()["removed_roles"] == ["administrators", "editors"]
    assert svc.ldap.list_members(TENANT, "administrators") == ["boss"]


# ------------------------------- success ------------------------------------

def test_success_reports_what_was_removed(env):
    c, svc, broker, log = env
    r = _suspend(c)
    assert r.status_code == 200
    assert r.json() == {"suspended": True, "uid": "ann", "tenant": TENANT,
                        "removed_roles": ["editors", "viewers"]}


def test_success_removes_every_role_here_and_only_here(env):
    c, svc, broker, log = env
    _suspend(c)
    assert svc.ldap.user_roles(TENANT, "ann") == []
    assert svc.ldap.user_roles("globex", "ann") == ["viewers"]


def test_success_writes_the_audit_write_ahead(env):
    c, svc, broker, log = env
    _suspend(c)
    [ev] = svc.audit.events
    assert ev["category"] == "user" and ev["action"] == "user_suspend"
    assert ev["outcome"] == "ok" and ev["actor"] == "system:audit-rules"
    assert ev["tenant"] == TENANT and ev["target_uid"] == "ann"
    assert ev["detail"] == {"reason": "rule r1 tripped", "incident_id": "inc-1",
                            "roles": ["editors", "viewers"]}


def test_a_null_incident_id_is_accepted_and_recorded(env):
    c, svc, broker, log = env
    assert _suspend(c, incident_id=None).status_code == 200
    assert svc.audit.events[0]["detail"]["incident_id"] is None


def test_success_purges_this_tenants_door_credentials(env):
    c, svc, broker, log = env
    _suspend(c)
    assert svc.service_cred.purged == [("ann", TENANT)]


def test_success_revokes_oauth_grants_in_this_tenant_only(env):
    c, svc, broker, log = env
    payload = {"client_id": "c1", "scope": "openid offline_access"}
    mine = svc.oauth_codes.issue_refresh({**payload, "user": "ann@acme.test", "tenant": TENANT}, 60)
    by_uid = svc.oauth_codes.issue_refresh({**payload, "user": "ann", "tenant": TENANT}, 60)
    elsewhere = svc.oauth_codes.issue_refresh({**payload, "user": "ann", "tenant": "globex"}, 60)
    _suspend(c)
    assert svc.oauth_codes.peek_refresh(mine) is None
    assert svc.oauth_codes.peek_refresh(by_uid) is None
    assert svc.oauth_codes.peek_refresh(elsewhere) is not None
    assert svc.oauth_consent.calls == [(TENANT, ["ann", "ann@acme.test"])]


def test_success_purges_webdav_sessions_and_role_cache_for_both_spellings(env):
    c, svc, broker, log = env
    _seed_sessions(broker)
    _suspend(c)
    left = [k for k in broker.data if k.startswith("webdav:")]
    assert left == ["webdav:session:globex:ann"]


def test_success_writes_the_revocation_epoch_for_uid_and_mail(env, monkeypatch):
    c, svc, broker, log = env
    import ldap_manager.user_revocation as ur
    monkeypatch.setattr(ur.time, "time", lambda: 1800000000.7)
    _suspend(c)
    for k in ("auth:revoked_user:acme:ann", "auth:revoked_user:acme:ann@acme.test"):
        assert broker.data[k] == b"1800000000"
        assert broker.ttls[k] == 777


def test_lookup_by_mail_resolves_the_same_account(env):
    c, svc, broker, log = env
    r = _suspend(c, uid="ANN@acme.test", tenant=" ACME ")
    assert r.status_code == 200
    assert r.json()["uid"] == "ann" and r.json()["tenant"] == TENANT
    assert svc.ldap.user_roles(TENANT, "ann") == []
    assert "auth:revoked_user:acme:ann" in broker.data
    assert "auth:revoked_user:acme:ann@acme.test" in broker.data


def test_side_effects_happen_in_contract_order(env):
    c, svc, broker, log = env
    _seed_sessions(broker)
    _suspend(c)
    kinds = [e[0] for e in log]
    first = {k: kinds.index(k) for k in ("audit", "remove_member", "purge_creds", "consent")}
    epoch = max(i for i, e in enumerate(log) if e[0] == "set" and e[1].startswith("auth:revoked_user:"))
    webdav = max(i for i, e in enumerate(log) if e[0] == "delete" and e[1].startswith("webdav:"))
    assert first["audit"] < first["remove_member"] < first["purge_creds"] < first["consent"]
    assert first["consent"] < webdav < epoch
    assert log[-1][0] == "set"          # the epoch is the last thing written


def test_a_second_call_is_idempotent(env):
    c, svc, broker, log = env
    assert _suspend(c).json()["suspended"] is True
    before = dict(broker.data)
    n_audit = len(svc.audit.events)
    r = _suspend(c)
    assert r.status_code == 200
    assert r.json() == {"suspended": False, "reason": "not_a_member"}
    assert broker.data == before and len(svc.audit.events) == n_audit


# ------------------------------- failures -----------------------------------

def test_audit_down_refuses_and_changes_nothing(env):
    c, svc, broker, log = env
    svc.audit.ok = False
    _seed_sessions(broker)
    r = _suspend(c)
    assert r.status_code == 503
    assert r.json()["detail"]["code"] == "audit_unavailable"
    assert svc.ldap.user_roles(TENANT, "ann") == ["editors", "viewers"]
    assert svc.service_cred.purged == [] and svc.oauth_consent.calls == []
    assert not any(k.startswith("auth:") for k in broker.data)
    assert "webdav:session:acme:ann" in broker.data


def test_an_unreachable_broker_refuses_before_anything_is_done(env):
    # Checked FIRST so the common outage is retryable: nothing removed, nothing
    # audited, and the enforcer's retry will find the user still a member.
    c, svc, broker, log = env
    broker.down = True
    r = _suspend(c)
    assert r.status_code == 503
    assert r.json()["detail"]["code"] == "revocation_unavailable"
    assert svc.audit.events == []
    assert svc.ldap.user_roles(TENANT, "ann") == ["editors", "viewers"]


def test_no_broker_configured_refuses_before_anything_is_done(env):
    c, svc, broker, log = env
    svc.revocation = UserRevocationStore(client=None)
    r = _suspend(c)
    assert r.status_code == 503
    assert r.json()["detail"]["code"] == "revocation_unavailable"
    assert svc.audit.events == []


def test_epoch_write_failing_after_removal_is_503_and_says_what_was_done(env):
    c, svc, broker, log = env
    _seed_sessions(broker)

    def boom(*a, **kw):
        raise FakeRedisError("connection lost")

    broker.set = boom
    r = _suspend(c)
    assert r.status_code == 503
    d = r.json()["detail"]
    assert d["code"] == "incomplete"
    assert d["uid"] == "ann" and d["tenant"] == TENANT
    assert d["removed_roles"] == ["editors", "viewers"]
    assert d["failed"] == ["revocation_epoch"]
    # The removal stands (it is what revokes access in the directory).
    assert svc.ldap.user_roles(TENANT, "ann") == []
    assert "webdav:session:acme:ann" not in broker.data


def test_oauth_revocation_failing_still_runs_the_later_steps(env):
    c, svc, broker, log = env

    def boom(tenant, subjects):
        raise RuntimeError("redis token store down")

    svc.oauth_codes.revoke_for_user = boom
    r = _suspend(c)
    assert r.status_code == 503
    assert r.json()["detail"]["failed"] == ["oauth_grants"]
    assert "auth:revoked_user:acme:ann" in broker.data


def test_a_disabled_consent_store_is_skipped_not_a_failure(env):
    c, svc, broker, log = env
    svc.oauth_consent.enabled = lambda: False
    assert _suspend(c).status_code == 200
    assert svc.oauth_consent.calls == []


def test_a_failing_credential_purge_does_not_fail_the_suspension(env):
    # Same rule as remove_user: the role removal is what revokes access; leftover
    # keys fail verification once the roles are gone.
    c, svc, broker, log = env

    def boom(uid, tenant):
        raise RuntimeError("postgres is down")

    svc.service_cred.revoke_all_for_tenant = boom
    assert _suspend(c).status_code == 200


# ------------------------------- settings -----------------------------------

def test_settings_read_the_contract_env_vars(monkeypatch):
    monkeypatch.chdir("/")   # no stray .env
    monkeypatch.setenv("SUSPEND_INTERNAL_SECRET", "s3")
    monkeypatch.setenv("AUTH_USER_REVOCATION_TTL_SECONDS", "123")
    monkeypatch.setenv("FILEENGINE_SERVICE_PRINCIPALS", "a@b.c")
    monkeypatch.setenv("FILEENGINE_LDAP_SERVICE_BASE", "ou=svc,dc=x")
    monkeypatch.setenv("FILEENGINE_REDIS_HOST", "broker")
    monkeypatch.setenv("FILEENGINE_REDIS_PORT", "6390")
    monkeypatch.setenv("FILEENGINE_REDIS_PASSWORD", "pw")
    monkeypatch.setenv("FILEENGINE_REDIS_DB", "4")
    s = load_settings()
    assert s.suspend_internal_secret == "s3"
    assert s.auth_user_revocation_ttl_s == 123
    assert s.service_principals == "a@b.c"
    assert s.service_base == "ou=svc,dc=x"
    assert (s.broker_redis_host, s.broker_redis_port, s.broker_redis_password,
            s.broker_redis_db) == ("broker", 6390, "pw", 4)


def test_the_service_base_defaults_under_the_domain():
    s = Settings(ldap_domain="dc=example,dc=com")
    assert s.service_base == "ou=services,dc=example,dc=com"


# ------------------------------- remembered devices --------------------------
# SPEC_remember_device §8: a suspension forgets the browsers remembered for 2FA
# in EVERY tenant, under both spellings, and reports it if it could not.

def test_success_forgets_remembered_devices_in_every_tenant(env):
    c, svc, _, _ = env
    for tenant in (TENANT, "globex"):
        svc.trusted_devices.remember("ann", tenant, "totp", "", 14)
    svc.trusted_devices.remember("ann@acme.test", "globex", "email", "", 14)
    assert _suspend(c).status_code == 200
    assert svc.trusted_devices.rows == {}
    assert ("user", ("ann", "ann@acme.test"), None) in svc.trusted_devices.forgets


def test_a_device_store_failure_is_reported_and_the_epoch_still_written(env):
    c, svc, broker, _ = env
    svc.trusted_devices.fail = RuntimeError("db down")
    r = _suspend(c)
    assert r.status_code == 503
    assert "remembered_devices" in r.json()["detail"]["failed"]
    assert "revocation_epoch" not in r.json()["detail"]["failed"]
