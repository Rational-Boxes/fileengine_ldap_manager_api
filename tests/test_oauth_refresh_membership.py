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

"""The refresh grant re-checks membership in the directory.

A refresh token's payload carries the roles held at authorisation, and the
grant used to re-mint from them without asking LDAP again — so a member removed
from a workspace (by any path: the admin UI, a suspension, a direct LDAP edit)
kept a working OAuth client (BCF) for the whole refresh lifetime. Now the grant
refuses unless the subject still holds a role in the token's tenant, and fails
CLOSED, without burning the token, when the directory cannot answer.
"""
from __future__ import annotations

from types import SimpleNamespace

from fastapi.testclient import TestClient

from ldap_manager.app import create_app
from ldap_manager.config import Settings
from ldap_manager.oauth_store import OAuthClient
from ldap_manager.routers import oauth as oauth_router
from ldap_manager.tenant_state import TenantStateGate
from test_oauth_tenant_state import AUTH, ISS, _Clients, _Codes


class FakeLdap:
    def __init__(self):
        self.users = {"ann": {"uid": "ann", "email": "ann@acme.test"}}
        self.roles = {"acme": {"editors": ["ann"]}, "globex": {"viewers": []}}
        self.down = False

    def get_user(self, uid):
        if self.down:
            raise RuntimeError("LDAP unreachable")
        q = (uid or "").lower()
        return next((u for u in self.users.values()
                     if q in (u["uid"].lower(), u["email"].lower())), None)

    def user_roles(self, tenant, uid):
        if self.down:
            raise RuntimeError("LDAP unreachable")
        return sorted(r for r, m in self.roles.get(tenant, {}).items() if uid in m)


def _env():
    app = create_app(Settings(oauth_enabled=True, oauth_issuer=ISS))
    svc = app.state.services
    svc.oauth_clients = _Clients(OAuthClient(
        client_id="bcf-1", tenant="acme", name="BCF", has_secret=True,
        redirect_uris=["https://bcf.example/cb"], grant_types=["authorization_code", "refresh_token"],
        response_types=["code"], scopes=["openid", "offline_access", "bcf", "roles"],
        token_endpoint_auth_method="client_secret_basic", trusted=True))
    svc.oauth_codes = _Codes()
    svc.ldap = FakeLdap()
    oauth_router.TENANT_GATE = TenantStateGate(SimpleNamespace(
        tenant_state=lambda t: {"found": True, "state": "live"}))
    return TestClient(app), svc


def _rt(svc, user="ann@acme.test", tenant="acme"):
    return svc.oauth_codes.issue_refresh(
        {"client_id": "bcf-1", "user": user, "tenant": tenant,
         "scope": "openid offline_access bcf", "roles": ["editors"]}, 60)


def _refresh(c, rt):
    return c.post("/oauth/token", auth=AUTH, data={"grant_type": "refresh_token",
                                                   "refresh_token": rt})


def test_a_member_still_refreshes():
    c, svc = _env()
    r = _refresh(c, _rt(svc))
    assert r.status_code == 200, r.text
    assert r.json()["refresh_token"]


def test_the_subject_may_be_the_uid_or_the_mail():
    c, svc = _env()
    assert _refresh(c, _rt(svc, user="ann")).status_code == 200
    assert _refresh(c, _rt(svc, user="ANN@acme.test")).status_code == 200


def test_a_removed_member_is_refused_and_the_token_is_burned():
    c, svc = _env()
    rt = _rt(svc)
    svc.ldap.roles["acme"]["editors"].remove("ann")
    r = _refresh(c, rt)
    assert r.status_code == 400
    assert r.json()["detail"]["error"] == "invalid_grant"
    assert rt not in svc.oauth_codes.refresh      # no point keeping it


def test_a_member_of_another_tenant_only_is_refused():
    c, svc = _env()
    svc.ldap.roles["acme"]["editors"].remove("ann")
    svc.ldap.roles["globex"]["viewers"].append("ann")
    assert _refresh(c, _rt(svc)).status_code == 400


def test_a_deleted_account_is_refused():
    c, svc = _env()
    rt = _rt(svc)
    del svc.ldap.users["ann"]
    assert _refresh(c, rt).status_code == 400


def test_an_unreachable_directory_fails_closed_and_keeps_the_token():
    c, svc = _env()
    rt = _rt(svc)
    svc.ldap.down = True
    r = _refresh(c, rt)
    assert r.status_code == 503
    assert r.json()["detail"]["error"] == "temporarily_unavailable"
    assert "access_token" not in r.text
    assert rt in svc.oauth_codes.refresh          # retry works once LDAP is back
    svc.ldap.down = False
    assert _refresh(c, rt).status_code == 200


# --------------------- the refreshed token's roles --------------------------
# The grant mints with the subject's CURRENT roles in the token's tenant, never
# the ones stored at authorisation — or a demoted administrator would stay one
# until the refresh chain ran out.

import jwt as _jwt


def _rt_roles(svc, roles):
    return svc.oauth_codes.issue_refresh(
        {"client_id": "bcf-1", "user": "ann@acme.test", "tenant": "acme",
         "scope": "openid offline_access bcf roles", "roles": roles}, 60)


def _minted_roles(svc, r):
    assert r.status_code == 200, r.text
    body = r.json()
    access = _jwt.decode(body["access_token"], options={"verify_signature": False})
    stored = svc.oauth_codes.refresh[body["refresh_token"]]["roles"]
    return sorted(access["roles"]), sorted(stored)


def test_a_dropped_administrator_refreshes_without_administrators():
    c, svc = _env()
    svc.ldap.roles["acme"]["administrators"] = []          # dropped since sign-in
    rt = _rt_roles(svc, ["administrators", "editors"])
    access, stored = _minted_roles(svc, _refresh(c, rt))
    assert access == ["editors"] and stored == ["editors"]


def test_a_newly_granted_role_appears_on_refresh():
    c, svc = _env()
    svc.ldap.roles["acme"]["reviewers"] = ["ann"]
    access, stored = _minted_roles(svc, _refresh(c, _rt_roles(svc, ["editors"])))
    assert access == ["editors", "reviewers"] and stored == ["editors", "reviewers"]


def test_reserved_names_never_appear_even_if_the_directory_or_token_has_them():
    c, svc = _env()
    for forged in ("system_admin", "Tenant_Admin", "erasure_admin", "accountability_reader"):
        svc.ldap.roles["acme"][forged] = ["ann"]
    rt = _rt_roles(svc, ["editors", "system_admin", "tenant_admin"])
    access, stored = _minted_roles(svc, _refresh(c, rt))
    assert access == ["editors"] and stored == ["editors"]


def test_a_member_holding_only_reserved_names_is_not_a_member():
    # Reserved names confer nothing, so they do not make a member either.
    c, svc = _env()
    svc.ldap.roles["acme"]["editors"] = []
    svc.ldap.roles["acme"]["system_admin"] = ["ann"]
    assert _refresh(c, _rt_roles(svc, ["system_admin"])).status_code == 400
