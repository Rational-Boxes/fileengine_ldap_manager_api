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

"""The real ``TrustedDeviceStore`` against Postgres (DATABASE_URL from the .env):
the DDL, hash-only storage, the moves on re-remember, and every forget. Uses a
throwaway tenant name and removes its rows. Skips when Postgres is unreachable."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from ldap_manager import trusted_devices as td
from ldap_manager.config import load_settings
from ldap_manager.twofa import TwoFactorPolicyStore

_settings = load_settings()


def _skip_reason() -> str:
    if not _settings.database_url:
        return "DATABASE_URL required"
    try:
        import psycopg
        psycopg.connect(_settings.database_url, connect_timeout=2).close()
    except Exception as e:
        return f"Postgres at DATABASE_URL unreachable ({e.__class__.__name__})"
    return ""


pytestmark = pytest.mark.skipif(bool(_skip_reason()), reason=_skip_reason() or "n/a")

UID = "Rd.Live@Example.Test "          # edge space + case: the store keys one account


@pytest.fixture
def store():
    s = td.TrustedDeviceStore(_settings)
    tenants = [f"rdlive{uuid.uuid4().hex[:8]}", f"rdlive{uuid.uuid4().hex[:8]}"]
    yield s, tenants
    import psycopg
    with psycopg.connect(_settings.database_url) as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM trusted_device WHERE tenant = ANY(%s)", (tenants,))
        cur.execute("DELETE FROM tenant_2fa_policy WHERE tenant = ANY(%s)", (tenants,))
        conn.commit()


def _rows(tenants):
    import psycopg
    with psycopg.connect(_settings.database_url) as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM trusted_device WHERE tenant = ANY(%s)", (tenants,))
        return cur.fetchall()


def test_round_trip_stores_only_the_hash(store):
    s, (a, _) = store
    rem = s.remember(UID, a, "totp", "Mozilla/5.0 (X11; Linux) Firefox/140", 14)
    rows = _rows([a])
    assert len(rows) == 1
    flat = repr(rows)
    assert rem.token not in flat and "Mozilla" not in flat
    assert td.token_hash(rem.token) in [bytes(c) for c in rows[0] if isinstance(c, (bytes, memoryview))]
    dev, reason = s.check("rd.live@example.test", a, [rem.token], 14)
    assert dev == rem.device_id and reason is None


def test_per_tenant_and_expiry(store):
    s, (a, b) = store
    rem = s.remember(UID, a, "email", "", 14)
    assert s.check(UID, b, [rem.token], 14) == (None, td.UNKNOWN)
    later = datetime.now(timezone.utc) + timedelta(days=4)
    assert s.check(UID, a, [rem.token], 3, now=later) == (None, td.EXPIRED)
    assert _rows([a]) == []                                  # the expired row went


def test_re_remember_moves_rows_and_kills_the_old_value(store):
    s, (a, b) = store
    first = s.remember(UID, a, "totp", "", 14).token
    second = s.remember(UID, b, "totp", "", 14, tokens=[first]).token
    assert s.check(UID, a, [first], 14)[0] is None
    assert s.check(UID, a, [second], 14)[0] is not None
    assert s.check(UID, b, [second], 14)[0] is not None


def test_two_old_values_for_one_user_and_tenant_collapse(store):
    s, (a, b) = store
    x = s.remember(UID, b, "totp", "", 14).token
    y = s.remember(UID, b, "totp", "", 14).token             # a second browser
    new = s.remember(UID, a, "totp", "", 14, tokens=[x, y]).token   # both values presented
    assert len([r for r in _rows([b])]) == 1
    assert s.check(UID, b, [new], 14)[0] is not None


def test_cap_list_and_forgets(store):
    s, (a, b) = store
    toks = [s.remember(UID, a, "totp", "", 14, max_devices=2).token for _ in range(3)]
    assert s.check(UID, a, [toks[0]], 14)[0] is None
    assert len(s.list_for(UID, a)) == 2
    s.remember(UID, b, "totp", "", 14)
    assert s.forget_browser(UID, [toks[1]])
    assert len(s.forget_user([UID], a)) == 1
    assert len(s.list_for(UID)) == 1
    dev = s.list_for(UID)[0]
    assert s.forget_id(UID, "nope") == [] and s.forget_id(UID, dev.id) == [dev.id]
    s.remember(UID, b, "totp", "", 14)
    assert len(s.forget_tenant(b)) == 1


def test_policy_columns_round_trip(store):
    _, (a, _) = store
    p = TwoFactorPolicyStore(_settings)
    assert p.get(a).remember_device is False and p.get(a).remember_days is None
    p.set(a, None, False, True, 9)
    got = p.get(a)
    assert got.remember_device is True and got.remember_days == 9
