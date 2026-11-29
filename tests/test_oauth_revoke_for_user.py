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

"""Revoking one user's OAuth grants in one tenant (suspension, Phase 2 §1 step 4).

Refresh tokens and authorization codes are stored only as ``sha256 -> payload``
with no per-user index, and the refresh grant re-mints from the payload's
``roles`` WITHOUT re-reading the directory — so a refresh token that survives a
suspension keeps minting tokens carrying the old roles. Revocation therefore
walks the keyspace and drops every grant whose payload names the user (by uid or
mail, any case) in that tenant, and nothing else.
"""
from __future__ import annotations

import pytest

from fake_redis import FakeRedis
from ldap_manager.config import Settings
from ldap_manager.oauth_codes import OAuthCodeStore
from ldap_manager.oauth_consent import OAuthConsentStore


@pytest.fixture()
def store():
    s = OAuthCodeStore("")
    s._r = FakeRedis()
    return s


def _grant(store, user, tenant, client="c1", kind="refresh"):
    payload = {"client_id": client, "user": user, "tenant": tenant, "scope": "openid offline_access"}
    if kind == "refresh":
        return store.issue_refresh(payload, 3600)
    return store.issue_code(payload, 300)


def test_revokes_refresh_tokens_and_codes_for_the_user_in_the_tenant(store):
    r1 = _grant(store, "ann@acme.test", "acme")
    r2 = _grant(store, "ann@acme.test", "acme", client="c2")
    code = _grant(store, "ann@acme.test", "acme", kind="code")
    assert store.revoke_for_user("acme", ["ann", "ann@acme.test"]) == 3
    assert store.peek_refresh(r1) is None and store.peek_refresh(r2) is None
    assert store.consume_code(code) is None


def test_matches_uid_or_mail_case_insensitively(store):
    r1 = _grant(store, "Ann", "ACME")
    r2 = _grant(store, "ANN@acme.test", "acme")
    assert store.revoke_for_user(" acme ", ["ann", "ann@acme.test"]) == 2
    assert store.peek_refresh(r1) is None and store.peek_refresh(r2) is None


def test_leaves_other_users_and_other_tenants_alone(store):
    mine = _grant(store, "ann@acme.test", "acme")
    other_tenant = _grant(store, "ann@acme.test", "globex")
    other_user = _grant(store, "bob@acme.test", "acme")
    assert store.revoke_for_user("acme", ["ann@acme.test"]) == 1
    assert store.peek_refresh(mine) is None
    assert store.peek_refresh(other_tenant) is not None
    assert store.peek_refresh(other_user) is not None


def test_does_not_touch_unrelated_keys(store):
    store._r.data["ldapmgr:invite:abc"] = b"ann@acme.test"
    store._r.data["ldapmgr:oauth:refresh:garbage"] = b"not json"
    assert store.revoke_for_user("acme", ["ann@acme.test"]) == 0
    assert "ldapmgr:invite:abc" in store._r.data
    assert "ldapmgr:oauth:refresh:garbage" in store._r.data


def test_disabled_store_has_nothing_to_revoke():
    assert OAuthCodeStore("").revoke_for_user("acme", ["ann"]) == 0


def test_an_unreachable_store_raises(store):
    store._r.down = True
    with pytest.raises(Exception):
        store.revoke_for_user("acme", ["ann"])


# ------------------------------- consent ------------------------------------

class _Cur:
    def __init__(self, box):
        self.box = box
        self.rowcount = box.get("rowcount", 0)

    def execute(self, sql, params=None):
        self.box.setdefault("calls", []).append((sql, params))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _Conn:
    def __init__(self, box):
        self.box = box

    def cursor(self):
        return _Cur(self.box)

    def commit(self):
        self.box["committed"] = True

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_consent_revoke_all_for_user_deletes_by_tenant_and_any_spelling(monkeypatch):
    box = {"rowcount": 2}
    c = OAuthConsentStore(Settings(database_url="postgresql://x"))
    monkeypatch.setattr(c, "_connect", lambda: _Conn(box))
    assert c.revoke_all_for_user(" ACME ", ["Ann", "ann@acme.test"]) == 2
    sql, params = box["calls"][-1]
    assert sql.startswith("DELETE FROM oauth_consent")
    assert "lower(tenant)" in sql and "lower(user_id)" in sql
    assert params == ("acme", ["ann", "ann@acme.test"])
    assert box["committed"]
