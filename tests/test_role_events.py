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

"""Role-membership events: ldap_manager is the directory's one writer, so it
publishes role.assigned / role.member_removed / role.deleted for the consumers
(discussion, difference_service) that evict cached read decisions on them."""
from __future__ import annotations

import json
from contextlib import contextmanager

from ldap_manager import role_events
from ldap_manager.config import Settings
from ldap_manager.ldap_client import LdapClient, LdapError
from ldap_manager.role_events import RoleEvents

import pytest


class _Stream:
    def __init__(self, fail=False):
        self.added, self.fail = [], fail

    def xadd(self, stream, fields):
        if self.fail:
            raise ConnectionError("broker down")
        self.added.append((stream, json.loads(fields["payload"])))


class _Conn:
    def __init__(self, ok=True):
        self.ok, self.result = ok, {"description": "noSuchObject"}

    def delete(self, dn):
        return self.ok

    def modify(self, dn, changes):
        return self.ok


def _client(conn, stream):
    s = Settings(ldap_endpoint="ldap://m:389", ldap_user_base="ou=people,dc=x",
                 ldap_tenant_base="ou=tenants,dc=x")
    c = LdapClient(s, events=RoleEvents(stream, "fileengine:events"))
    c._session = contextmanager(lambda write: (yield conn))
    return c


def test_payload_has_the_core_wire_shape():
    st = _Stream()
    assert RoleEvents(st, "s").publish(role_events.ASSIGNED, "acme", "eng", "ann@x") is True
    stream, p = st.added[0]
    assert stream == "s"
    assert {k: p[k] for k in ("type", "tenant", "role", "member", "schema")} == \
        {"type": "role.assigned", "tenant": "acme", "role": "eng", "member": "ann@x", "schema": 1}
    assert p["event_id"] and p["ts"]


@pytest.mark.parametrize("call,etype,member", [
    (lambda c: c.add_member("acme", "eng", " ann@x "), "role.assigned", "ann@x"),
    (lambda c: c.remove_member("acme", "eng", "ann@x"), "role.member_removed", "ann@x"),
    (lambda c: c.delete_role("acme", "eng"), "role.deleted", ""),
])
def test_each_membership_write_publishes_once_after_it_succeeds(call, etype, member):
    st = _Stream()
    call(_client(_Conn(ok=True), st))
    assert [(p["type"], p["tenant"], p["role"], p["member"]) for _, p in st.added] == \
        [(etype, "acme", "eng", member)]


@pytest.mark.parametrize("call", [
    lambda c: c.add_member("acme", "eng", "ann@x"),
    lambda c: c.remove_member("acme", "eng", "ann@x"),
    lambda c: c.delete_role("acme", "eng"),
])
def test_a_failed_write_publishes_nothing(call):
    st = _Stream()
    with pytest.raises(LdapError):
        call(_client(_Conn(ok=False), st))
    assert st.added == []


def test_a_broker_failure_never_fails_the_write():
    # The change is in LDAP and audited; a lost hint costs only cache latency.
    _client(_Conn(ok=True), _Stream(fail=True)).add_member("acme", "eng", "ann@x")


def test_no_broker_configured_means_no_publish_and_no_error():
    assert RoleEvents.from_settings(Settings()).publish(role_events.DELETED, "acme", "eng") is False


def test_events_stream_follows_the_core_setting(monkeypatch):
    from ldap_manager.config import load_settings
    monkeypatch.setenv("FILEENGINE_EVENTS_STREAM", "custom:events")
    assert load_settings().events_stream == "custom:events"
    monkeypatch.delenv("FILEENGINE_EVENTS_STREAM")
    assert load_settings().events_stream == "fileengine:events"
