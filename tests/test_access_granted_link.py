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

"""The "access granted" mail links to the workspace, not to the tokenless
invite page (PLAN_security_and_function_gaps.md F6).

``app_link`` was INVITE_LINK_BASE, so an existing user added to a workspace
clicked through to "This link is missing its token".
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from ldap_manager.app import create_app
from ldap_manager.config import Settings, load_settings
from ldap_manager.deps import require_tenant_admin
from ldap_manager.identity import Identity
from ldap_manager.routers.admin_roles import app_link_for
from ldap_manager.templates import ACCESS_GRANTED, DEFAULTS

INVITE = "https://login.example.com/invite"


def test_the_template_names_the_tenants_own_address():
    s = Settings(invite_link_base=INVITE, app_link_template="https://{tenant}.example.com/")
    assert app_link_for(s, "acme") == "https://acme.example.com/"


def test_without_a_template_it_is_the_auth_origin_root_never_the_invite_path():
    s = Settings(invite_link_base="https://login.example.com:8443/app/invite?x=1")
    assert app_link_for(s, "acme") == "https://login.example.com:8443/"


def test_with_nothing_configured_there_is_no_link():
    assert app_link_for(Settings(), "acme") == ""


def test_a_broken_template_falls_back_to_the_origin_root():
    s = Settings(invite_link_base=INVITE, app_link_template="https://{tenant}.{oops}/")
    assert app_link_for(s, "acme") == "https://login.example.com/"


@pytest.mark.parametrize("tmpl", ["", "https://{tenant}.example.com/"])
def test_the_link_never_ends_with_invite(tmpl):
    s = Settings(invite_link_base=INVITE, app_link_template=tmpl)
    link = app_link_for(s, "acme")
    assert link and not link.rstrip("/").endswith("/invite") and link != INVITE


def test_the_setting_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("APP_LINK_TEMPLATE", "https://{tenant}.files.example/")
    assert load_settings().app_link_template == "https://{tenant}.files.example/"


@pytest.mark.parametrize("tmpl,expected", [
    ("https://{tenant}.example.com/", "https://acme.example.com/"),
    ("", "https://login.example.com/"),
])
def test_the_mail_sent_on_first_grant_carries_it(tmpl, expected):
    app = create_app(Settings(invite_link_base=INVITE, app_link_template=tmpl))
    svc = app.state.services
    svc.audit = SimpleNamespace(emit=lambda **kw: True)
    svc.ldap = MagicMock()
    svc.ldap.is_tenant_member.return_value = False
    svc.ldap.get_user.return_value = {"uid": "ann@x", "display_name": "Ann"}
    sent = []
    svc.mailer = SimpleNamespace(enabled=True, send=lambda to, sub, body: sent.append(body))
    svc.templates = SimpleNamespace(get=lambda t, k: DEFAULTS[ACCESS_GRANTED])
    app.dependency_overrides[require_tenant_admin] = lambda: Identity(
        user="boss", tenant="acme", roles=["administrators"])
    r = TestClient(app).post("/v1/admin/roles/editors/members", json={"uid": "ann@x"})
    assert r.status_code == 204
    assert f'href="{expected}"' in sent[0]
    assert "/invite" not in sent[0]
