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

"""Re-send invite is a set-password link, so it goes ONLY to a pending member of
the caller's tenant (PLAN_security_and_function_gaps.md S2).

It used to mail a working 72-hour set-password token to any account anywhere —
another tenant's administrator, the platform owner — and its 404-vs-204 told the
caller whether an address had an account at all.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from ldap_manager.app import create_app
from ldap_manager.config import Settings
from ldap_manager.deps import require_tenant_admin, services
from ldap_manager.identity import Identity

TENANT = "acme"
ADMIN = "boss@acme.test"
PENDING = "pending@acme.test"
ACTIVE = "active@acme.test"
OUTSIDER = "outsider@other.test"


class FakeLdap:
    def __init__(self):
        self.users = {u: {"uid": u, "email": u, "display_name": u.split("@")[0].title(),
                          "dn": f"uid={u}"} for u in (ADMIN, PENDING, ACTIVE, OUTSIDER)}
        self.no_password = {PENDING}
        self.roles = {TENANT: {"administrators": [ADMIN], "editors": [PENDING, ACTIVE],
                               "viewers": [PENDING]},
                      "other": {"administrators": [OUTSIDER]}}

    def get_user(self, uid):
        return self.users.get(uid)

    def user_roles(self, tenant, uid):
        return sorted(r for r, m in self.roles.get(tenant, {}).items() if uid in m)

    def is_pending_invite(self, uid):
        return uid in self.no_password


class FakeAudit:
    def __init__(self):
        self.events = []

    def emit(self, **kw):
        self.events.append(kw)
        return True


class FakeTokens:
    enabled = True

    def __init__(self):
        self.issued = []
        self.buckets = {}
        self.limits = []

    def issue(self, kind, uid, ttl):
        self.issued.append((kind, uid))
        return "tok-123"

    def rate_ok(self, bucket, limit, window_s):
        self.limits.append((bucket, limit, window_s))
        self.buckets[bucket] = self.buckets.get(bucket, 0) + 1
        return self.buckets[bucket] <= limit


class FakeMailer:
    enabled = True

    def __init__(self):
        self.sent = []

    def send(self, to, subject, body):
        self.sent.append((to, subject, body))


@pytest.fixture()
def env():
    from ldap_manager.templates import DEFAULTS, NEW_USER
    app = create_app(Settings())
    fake = app.state.services
    fake.ldap = FakeLdap()
    fake.audit = FakeAudit()
    fake.tokens = FakeTokens()
    fake.mailer = FakeMailer()
    fake.templates = SimpleNamespace(get=lambda tenant, kind: DEFAULTS[NEW_USER])
    fake.settings.invite_link_base = "https://login.example/invite"
    app.dependency_overrides[services] = lambda: fake
    app.dependency_overrides[require_tenant_admin] = lambda: Identity(
        user=ADMIN, tenant=TENANT, roles=["administrators"])
    yield TestClient(app), fake
    app.dependency_overrides.clear()


def _outcomes(fake):
    return [(e["action"], e["outcome"], (e.get("detail") or {}).get("reason"))
            for e in fake.audit.events]


def test_a_pending_member_gets_the_invite(env):
    c, fake = env
    r = c.post(f"/v1/admin/users/{PENDING}/reinvite")
    assert r.status_code == 204, r.text
    assert [s[0] for s in fake.mailer.sent] == [PENDING]
    assert fake.tokens.issued == [("invite", PENDING)]
    assert _outcomes(fake) == [("invite_send", "ok", None)]


def test_a_non_member_and_a_missing_account_look_identical(env):
    c, fake = env
    r_out = c.post(f"/v1/admin/users/{OUTSIDER}/reinvite")
    r_gone = c.post("/v1/admin/users/nobody@acme.test/reinvite")
    assert r_out.status_code == r_gone.status_code == 404
    assert r_out.json() == r_gone.json()
    assert fake.mailer.sent == [] and fake.tokens.issued == []
    assert _outcomes(fake) == [("invite_send", "denied", "not_member")] * 2


def test_a_member_with_a_password_gets_nothing_and_the_admin_is_told_why(env):
    c, fake = env
    r = c.post(f"/v1/admin/users/{ACTIVE}/reinvite")
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "has_password"
    assert "Forgot password" in r.json()["detail"]["message"]
    assert fake.mailer.sent == [] and fake.tokens.issued == []
    assert _outcomes(fake) == [("invite_send", "denied", "has_password")]


def test_resends_are_rate_limited_per_tenant_and_uid(env):
    c, fake = env
    codes = [c.post(f"/v1/admin/users/{PENDING}/reinvite").status_code for _ in range(4)]
    assert codes == [204, 204, 204, 429]
    assert len(fake.mailer.sent) == 3
    bucket, limit, window = fake.tokens.limits[0]
    assert TENANT in bucket and PENDING in bucket
    assert (limit, window) == (3, 3600)
    assert _outcomes(fake)[-1] == ("invite_send", "denied", "rate_limited")


def test_the_reinvite_mail_does_not_claim_an_account_was_just_created(env):
    c, fake = env
    c.post(f"/v1/admin/users/{PENDING}/reinvite")
    _, subject, body = fake.mailer.sent[0]
    assert "has been created" not in body
    assert "—" not in body                       # roles are the member's real ones
    assert "editors" in body and "viewers" in body
    assert "https://login.example/invite?token=tok-123" in body


@pytest.mark.parametrize("method,path,body", [
    ("get", "/v1/admin/users/{uid}/profile", None),
    ("put", "/v1/admin/users/{uid}/roles", {"roles": ["editors"]}),
])
def test_every_member_route_answers_a_non_member_like_a_missing_account(env, method, path, body):
    """Not only reinvite: any member route that told "no such account" from
    "not yours" let a tenant admin test whether an address exists anywhere."""
    c, _ = env
    kw = {"json": body} if body is not None else {}
    r_out = getattr(c, method)(path.format(uid=OUTSIDER), **kw)
    r_gone = getattr(c, method)(path.format(uid="nobody@acme.test"), **kw)
    assert r_out.status_code == r_gone.status_code == 404
    assert r_out.json() == r_gone.json()
