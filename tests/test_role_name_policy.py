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

"""A tenant administrator cannot create, join or administer a reserved role
(PLAN_security_and_function_gaps.md S1).

A tenant admin made a group ``system_admin`` under their own tenant, joined it,
and the core honoured it as break-glass. ``tenant_access`` now strips those names
on the way IN; these tests are the other half — the directory never gains such a
group, or a member of one, through this service. Every route that accepts a role
name is covered, each refusal is a 400 issued BEFORE the audit write-ahead (a
refusal is not a privilege change) and before any LDAP write.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from ldap_manager.app import create_app
from ldap_manager.config import Settings
from ldap_manager.deps import require_tenant_admin
from ldap_manager.identity import Identity

TENANT = "acme"
ADMIN = Identity(user="boss@acme.test", tenant=TENANT, roles=["administrators"])
MEMBER = "ann@acme.test"

RESERVED = ["system_admin", "System_Admin", " system_admin ", "system_owner",
            "tenant_admin", "erasure_admin", "accountability_reader",
            # the platform's own worker role, in any case
            "file_services", "File_Services"]

# Every role name that exists in production today must remain creatable.
PROD_NAMES = ["accounting", "administrators", "contributors", "engineering",
              "engineering_manager", "erasure_admins", "management", "marketing",
              "marketing_sales", "media_manager", "Sales", "sales", "share_external"]

_WRITES = ("create_role", "delete_role", "add_member", "remove_member", "create_user")


class _Audit:
    def __init__(self):
        self.events = []

    def emit(self, **kw):
        self.events.append(kw)
        return True


def _ldap(extra_roles=()):
    """A MagicMock directory in which every reserved name ALREADY exists as a
    group (a planted one), so existence is never what refuses it."""
    ldap = MagicMock()
    names = ["administrators", "erasure_admins", "editors", *[r.strip() for r in RESERVED],
             *extra_roles]
    ldap.list_roles.return_value = [{"name": n, "dn": f"cn={n}", "member_count": 1}
                                    for n in names]
    ldap.role_dn.side_effect = lambda t, n: f"cn={n},ou={t}"
    ldap.get_user.side_effect = lambda uid: {"uid": uid, "email": uid, "display_name": uid,
                                             "dn": f"uid={uid}"}
    ldap.user_roles.return_value = ["editors"]
    ldap.user_tenants.return_value = [TENANT]
    ldap.list_members.return_value = [ADMIN.user, "other@acme.test"]
    ldap.is_tenant_member.return_value = True
    return ldap


@pytest.fixture()
def env():
    app = create_app(Settings())
    svc = app.state.services
    svc.audit = _Audit()
    svc.ldap = _ldap()
    svc.home = MagicMock()
    svc.mailer = MagicMock(enabled=False)
    app.dependency_overrides[require_tenant_admin] = lambda: ADMIN
    yield TestClient(app), svc
    app.dependency_overrides.clear()


def _assert_refused(r, svc):
    assert r.status_code == 400, r.text
    assert "reserved" in r.json()["detail"] or "system role" in r.json()["detail"]
    assert svc.audit.events == []
    for m in _WRITES:
        getattr(svc.ldap, m).assert_not_called()


# ------------------------------- refusals -----------------------------------

@pytest.mark.parametrize("name", RESERVED)
def test_create_role_refuses_a_reserved_name(env, name):
    c, svc = env
    _assert_refused(c.post("/v1/admin/roles", json={"name": name}), svc)


@pytest.mark.parametrize("name", RESERVED)
def test_add_member_refuses_a_reserved_role(env, name):
    c, svc = env
    _assert_refused(c.post(f"/v1/admin/roles/{name}/members", json={"uid": MEMBER}), svc)


@pytest.mark.parametrize("name", RESERVED)
def test_remove_member_refuses_a_reserved_role(env, name):
    c, svc = env
    _assert_refused(c.delete(f"/v1/admin/roles/{name}/members/{MEMBER}"), svc)


@pytest.mark.parametrize("name", RESERVED)
def test_delete_role_refuses_a_reserved_role(env, name):
    c, svc = env
    _assert_refused(c.delete(f"/v1/admin/roles/{name}"), svc)


@pytest.mark.parametrize("name", RESERVED)
def test_set_roles_refuses_to_grant_a_reserved_role(env, name):
    c, svc = env
    _assert_refused(c.put(f"/v1/admin/users/{MEMBER}/roles",
                          json={"roles": ["editors", name]}), svc)


@pytest.mark.parametrize("name", RESERVED)
def test_invite_refuses_a_reserved_role(env, name):
    c, svc = env
    svc.ldap.get_user.side_effect = lambda uid: None        # brand-new account path
    r = c.post("/v1/admin/users",
               json={"email": "new@acme.com", "display_name": "New", "roles": ["editors", name]},
               headers={"Authorization": "Bearer x"})
    _assert_refused(r, svc)


@pytest.mark.parametrize("name", RESERVED)
def test_invite_of_an_existing_account_refuses_a_reserved_role(env, name):
    c, svc = env
    r = c.post("/v1/admin/users",
               json={"email": "old@acme.com", "display_name": "Old", "roles": [name]},
               headers={"Authorization": "Bearer x"})
    _assert_refused(r, svc)


# ------------------------------- the pattern --------------------------------

@pytest.mark.parametrize("name", [
    "", " ", "-leading-dash", "_leading", ".dot", " leading space", "a" * 65,
    "semi;colon", "comma,name", "plus+name", "eq=name", "slash/name", "back\\slash",
    "quote\"name", "angle<name", "hash#name", "star*", "paren(", "tab\tname",
    "new\nline", "naïve",
])
def test_create_role_refuses_a_name_outside_the_pattern(env, name):
    c, svc = env
    r = c.post("/v1/admin/roles", json={"name": name})
    assert r.status_code in (400, 422), r.text
    assert svc.audit.events == []
    svc.ldap.create_role.assert_not_called()


@pytest.mark.parametrize("name", PROD_NAMES + ["Field Team", "v1.2", "a", "A" * 64, "x-y_z.9"])
def test_create_role_accepts_every_production_and_ordinary_name(env, name):
    c, svc = env
    r = c.post("/v1/admin/roles", json={"name": name})
    assert r.status_code == 201, r.text
    svc.ldap.create_role.assert_called_once_with(TENANT, name)
    assert [e["action"] for e in svc.audit.events] == ["role_create"]


# --------------------- administrators / erasure_admins ----------------------

@pytest.mark.parametrize("name", ["administrators", "erasure_admins"])
def test_administrators_and_erasure_admins_stay_administrable(env, name):
    # The 2026-10-20 erasure policy: a tenant grants erasure through its own
    # erasure_admins group; administrators is how a tenant has admins at all.
    c, svc = env
    svc.ldap.is_tenant_member.return_value = True
    assert c.post(f"/v1/admin/roles/{name}/members", json={"uid": MEMBER}).status_code == 204
    svc.ldap.add_member.assert_called_once_with(TENANT, name, MEMBER)
    r = c.put(f"/v1/admin/users/{MEMBER}/roles", json={"roles": ["editors", name]})
    assert r.status_code == 200, r.text


def test_reading_a_reserved_groups_members_is_still_allowed(env):
    # Read-only: a planted group is visible in the role list anyway, and being
    # able to see who is in it is what an incident review needs.
    c, svc = env
    svc.ldap.list_members.return_value = ["mallory@acme.test"]
    r = c.get("/v1/admin/roles/system_admin/members")
    assert r.status_code == 200 and r.json() == {"members": ["mallory@acme.test"]}


def test_set_roles_may_still_drop_a_reserved_group_a_member_holds(env):
    # Clearing a planted membership through the editor is a correction, not a
    # grant — the same rule as dropping file_services.
    c, svc = env
    svc.ldap.user_roles.return_value = ["editors", "system_admin"]
    r = c.put(f"/v1/admin/users/{MEMBER}/roles", json={"roles": ["editors"]})
    assert r.status_code == 200, r.text
    svc.ldap.remove_member.assert_called_once_with(TENANT, "system_admin", MEMBER)
