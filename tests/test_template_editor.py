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

"""The account email template editor (PLAN_security_and_function_gaps.md F5).

The editor hard-coded one placeholder hint for every email, so the sign-in
and share-code tabs offered placeholders they refuse; the sample data had no
code or sender, so those came out blank; and Send test mailed the SAVED
version, not what the administrator was looking at.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from ldap_manager.app import create_app
from ldap_manager.config import Settings
from ldap_manager.deps import require_tenant_admin
from ldap_manager.identity import Identity
from ldap_manager.routers.admin_templates import _SAMPLE
from ldap_manager.templates import ALLOWED, DEFAULTS, TENANT_KINDS, Template


def _app(saved=None):
    app = create_app(Settings())
    svc = app.state.services
    store = dict(saved or {})
    svc.templates = SimpleNamespace(
        get=lambda t, k: store.get(k, DEFAULTS[k]),
    )
    sent = []
    svc.mailer = SimpleNamespace(enabled=True, send=lambda to, sub, body: sent.append((to, sub, body)))
    svc.ldap = SimpleNamespace(get_user=lambda uid: SimpleNamespace(email="boss@example.com"))
    app.dependency_overrides[require_tenant_admin] = lambda: Identity(
        user="boss", tenant="acme", roles=["tenant_admin"])
    return TestClient(app), sent


# ── each template says which placeholders it accepts ──────────────────────────

def test_the_list_carries_each_kinds_own_placeholders():
    c, _ = _app()
    rows = {r["kind"]: r for r in c.get("/v1/admin/email-templates").json()}
    assert set(rows) == set(TENANT_KINDS)
    for kind, row in rows.items():
        assert row["placeholders"] == sorted(ALLOWED[kind]), kind


def test_the_sign_in_code_does_not_offer_invite_placeholders():
    c, _ = _app()
    row = c.get("/v1/admin/email-templates/2fa_email_code").json()
    assert "code" in row["placeholders"]
    assert "invite_link" not in row["placeholders"]
    assert "tenant" not in row["placeholders"]


# ── the sample fills every placeholder an email accepts ───────────────────────

@pytest.mark.parametrize("kind", TENANT_KINDS)
def test_the_sample_fills_every_allowed_placeholder(kind):
    missing = {p for p in ALLOWED[kind] if not _SAMPLE.get(p)}
    assert not missing, f"{kind}: no sample for {sorted(missing)}"


@pytest.mark.parametrize("kind", ["2fa_email_code", "share_otp_code"])
def test_a_code_email_preview_shows_a_code(kind):
    c, _ = _app()
    r = c.post(f"/v1/admin/email-templates/{kind}/preview")
    assert r.status_code == 200
    assert _SAMPLE["code"] in r.json()["body"]


def test_the_share_code_preview_names_a_sender_and_time():
    c, _ = _app()
    body = c.post("/v1/admin/email-templates/share_otp_code/preview").json()["body"]
    assert _SAMPLE["sent_at"] in body
    # The sender is HTML-escaped in the body.
    assert "Sam Sender" in body


# ── Send test sends what is on screen ─────────────────────────────────────────

def test_send_test_mails_the_draft_when_one_is_given():
    c, sent = _app()
    draft = {"subject": "Draft for {{tenant}}", "body": "<p>Draft body {{display_name}}</p>"}
    r = c.post("/v1/admin/email-templates/access_granted/test", json=draft)
    assert r.status_code == 204
    to, subject, body = sent[0]
    assert to == "boss@example.com"
    assert subject == "[test] Draft for acme"
    assert "Draft body" in body


def test_send_test_validates_the_draft():
    c, sent = _app()
    bad = {"subject": "x", "body": "<p>{{invite_link}}</p>"}   # not allowed here
    r = c.post("/v1/admin/email-templates/access_granted/test", json=bad)
    assert r.status_code == 422
    assert sent == []


def test_send_test_without_a_draft_still_sends_the_saved_version():
    saved = {"access_granted": Template(subject="Saved {{tenant}}", body="<p>saved</p>", customized=True)}
    c, sent = _app(saved)
    r = c.post("/v1/admin/email-templates/access_granted/test")
    assert r.status_code == 204
    assert sent[0][1] == "[test] Saved acme"
