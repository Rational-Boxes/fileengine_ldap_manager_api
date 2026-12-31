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

"""The revocation-epoch WRITER (PLAN_security_and_function_gaps.md Phase 2 §2)
and the WebDAV session / role-cache purge that ride the same shared broker.

The key format is a cross-service contract: every door reads
``auth:revoked_user:{tenant}:{subject}`` with both parts lower-cased and
trimmed, so these pin the exact bytes written.
"""
from __future__ import annotations

import pytest

from fake_redis import FakeRedis
from ldap_manager import broker
from ldap_manager import user_revocation as ur
from ldap_manager.config import Settings


def test_key_format_is_the_contract_one():
    assert ur.revocation_key("acme", "ann@acme.test") == "auth:revoked_user:acme:ann@acme.test"


def test_key_lowercases_and_trims_both_parts():
    assert ur.revocation_key("  ACME ", " Ann@Acme.Test\t") == "auth:revoked_user:acme:ann@acme.test"


def test_default_ttl_is_thirty_days():
    assert ur.DEFAULT_TTL_SECONDS == 2592000
    assert Settings().auth_user_revocation_ttl_s == 2592000


def test_writes_the_epoch_for_every_subject_with_the_ttl():
    r = FakeRedis()
    store = ur.UserRevocationStore(client=r, ttl_seconds=600)
    keys = store.write_epoch("Acme", ["ann", "Ann@Acme.Test"], now=1700000000.9)
    assert sorted(keys) == ["auth:revoked_user:acme:ann", "auth:revoked_user:acme:ann@acme.test"]
    for k in keys:
        assert r.data[k] == b"1700000000"      # integer Unix seconds, not a float
        assert r.ttls[k] == 600


def test_duplicate_and_blank_spellings_are_written_once():
    r = FakeRedis()
    store = ur.UserRevocationStore(client=r, ttl_seconds=60)
    keys = store.write_epoch("acme", ["ann@acme.test", "ANN@acme.test ", "", None])
    assert keys == ["auth:revoked_user:acme:ann@acme.test"]


def test_uses_the_current_time_by_default(monkeypatch):
    r = FakeRedis()
    monkeypatch.setattr(ur.time, "time", lambda: 1234.5)
    ur.UserRevocationStore(client=r, ttl_seconds=60).write_epoch("acme", ["ann"])
    assert r.data["auth:revoked_user:acme:ann"] == b"1234"


def test_an_unreachable_broker_raises_rather_than_reporting_success():
    store = ur.UserRevocationStore(client=FakeRedis(down=True), ttl_seconds=60)
    with pytest.raises(ur.RevocationUnavailable):
        store.write_epoch("acme", ["ann"])


def test_not_configured_is_disabled_and_refuses_to_write():
    store = ur.UserRevocationStore(client=None)
    assert store.enabled is False
    assert store.ping() is False
    with pytest.raises(ur.RevocationUnavailable):
        store.write_epoch("acme", ["ann"])


def test_ping_reports_reachability():
    assert ur.UserRevocationStore(client=FakeRedis()).ping() is True
    assert ur.UserRevocationStore(client=FakeRedis(down=True)).ping() is False


def test_purge_webdav_deletes_session_and_role_cache_for_every_spelling():
    r = FakeRedis()
    # As the bridges write them: exact tenant + uid as they saw them.
    for k in ("webdav:session:acme:ann", "webdav:session:acme:Ann@Acme.test",
              "webdav:roles:acme:ann", "webdav:roles:acme:ann@acme.test",
              "webdav:session:other:ann", "webdav:roles:other:ann"):
        r.data[k] = b"x"
    store = ur.UserRevocationStore(client=r)
    n = store.purge_webdav("acme", ["ann", "Ann@Acme.test"])
    assert n == 4
    assert sorted(r.data) == ["webdav:roles:other:ann", "webdav:session:other:ann"]


def test_purge_webdav_raises_when_the_broker_is_down():
    store = ur.UserRevocationStore(client=FakeRedis(down=True))
    with pytest.raises(ur.RevocationUnavailable):
        store.purge_webdav("acme", ["ann"])


def test_settings_build_the_shared_broker_client(monkeypatch):
    # The epoch and the WebDAV keys live on the SHARED broker the doors read
    # (FILEENGINE_REDIS_*), not on this service's REDIS_URL token store, which
    # is a different DB in dev (.env.example: DB 3).
    made = {}

    class _R:
        def __init__(self, **kw):
            made.update(kw)

    monkeypatch.setattr(broker, "redis", type("M", (), {"Redis": _R, "from_url": None}))
    s = Settings(broker_redis_host="redis", broker_redis_port=6380,
                 broker_redis_password="pw", broker_redis_db=2,
                 redis_url="redis://other:6379/3", auth_user_revocation_ttl_s=99)
    store = ur.UserRevocationStore.from_settings(s)
    assert made == {"host": "redis", "port": 6380, "password": "pw", "db": 2,
                    "socket_timeout": broker.SOCKET_TIMEOUT_S,
                    "socket_connect_timeout": broker.SOCKET_TIMEOUT_S}
    assert store.ttl_seconds == 99


def test_settings_fall_back_to_redis_url_without_a_broker_host(monkeypatch):
    seen = {}

    def from_url(url, **kw):
        seen["url"] = url
        return object()

    monkeypatch.setattr(broker, "redis", type("M", (), {"Redis": None, "from_url": staticmethod(from_url)}))
    store = ur.UserRevocationStore.from_settings(Settings(redis_url="redis://r:6379/0"))
    assert seen["url"] == "redis://r:6379/0" and store.enabled


def test_settings_with_no_redis_at_all_are_disabled():
    assert ur.UserRevocationStore.from_settings(Settings()).enabled is False
