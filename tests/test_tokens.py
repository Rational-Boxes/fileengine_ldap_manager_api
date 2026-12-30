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

"""Unit tests for the Redis token store: single-use tokens, the per-uid index
used for bulk revocation, and the fixed-window rate limiter (SPECIFICATION.md §5,
§5.2). Uses a tiny in-memory fake Redis (no server needed)."""
from ldap_manager.tokens import INVITE, RESET, TokenStore


class FakeRedis:
    def __init__(self):
        self.kv: dict[str, str] = {}
        self.sets: dict[str, set] = {}

    # our code uses a pipeline for grouping; applying eagerly is fine for tests
    def pipeline(self):
        return self

    def execute(self):
        return []

    def setex(self, k, ttl, v):
        self.kv[k] = str(v)

    def get(self, k):
        v = self.kv.get(k)
        return v.encode() if v is not None else None

    def delete(self, *ks):
        for k in ks:
            self.kv.pop(k, None)
            self.sets.pop(k, None)

    def sadd(self, k, *vals):
        self.sets.setdefault(k, set()).update(vals)

    def srem(self, k, *vals):
        self.sets.get(k, set()).difference_update(vals)

    def smembers(self, k):
        return set(self.sets.get(k, set()))

    def expire(self, k, ttl, gt=False):
        return True

    def incr(self, k):
        n = int(self.kv.get(k, 0)) + 1
        self.kv[k] = str(n)
        return n


def _store() -> TokenStore:
    s = TokenStore("")          # no real redis
    s._r = FakeRedis()          # inject the fake
    return s


def test_issue_then_consume_is_single_use():
    s = _store()
    tok = s.issue(INVITE, "alice@x", 3600)
    assert s.consume(INVITE, tok) == "alice@x"
    assert s.consume(INVITE, tok) is None      # already consumed


def test_wrong_kind_does_not_consume():
    s = _store()
    tok = s.issue(RESET, "bob@x", 3600)
    assert s.consume(INVITE, tok) is None       # namespaced by kind


def test_revoke_all_for_invalidates_every_token():
    s = _store()
    t1 = s.issue(INVITE, "carol@x", 3600)
    t2 = s.issue(RESET, "carol@x", 3600)
    s.revoke_all_for("carol@x")
    assert s.consume(INVITE, t1) is None
    assert s.consume(RESET, t2) is None


def test_rate_limit_fixed_window():
    s = _store()
    assert s.rate_ok("reset:ip:1.2.3.4", limit=2, window_s=60) is True
    assert s.rate_ok("reset:ip:1.2.3.4", limit=2, window_s=60) is True
    assert s.rate_ok("reset:ip:1.2.3.4", limit=2, window_s=60) is False   # 3rd over limit


def test_rate_limit_disabled_when_limit_zero():
    s = _store()
    assert all(s.rate_ok("b", limit=0, window_s=60) for _ in range(5))


def test_no_redis_is_safe_defaults():
    s = TokenStore("")          # disabled
    assert s.enabled is False
    assert s.rate_ok("b", 1, 60) is True        # allow
    s.revoke_all_for("x")                        # no-op, no error
    assert s.consume(INVITE, "whatever") is None


# ---- short codes (email 2FA): the real TokenStore had no direct test; the
# routers' tests use in-memory doubles, so a code that stopped being single-use
# survived the whole suite (mutation M23). ----

def test_issued_code_is_single_use():
    s = _store()
    s.issue_code("2fa_email", "ann@x", "123456", 300)
    assert s.consume_code("2fa_email", "ann@x", "123456") is True
    assert s.consume_code("2fa_email", "ann@x", "123456") is False


def test_a_wrong_code_does_not_burn_the_right_one():
    s = _store()
    s.issue_code("2fa_email", "ann@x", "123456", 300)
    assert s.consume_code("2fa_email", "ann@x", "654321") is False
    assert s.consume_code("2fa_email", "ann@x", "") is False
    assert s.consume_code("2fa_email", "ann@x", "123456") is True


def test_codes_are_scoped_by_kind_and_uid():
    s = _store()
    s.issue_code("2fa_email", "ann@x", "123456", 300)
    assert s.consume_code("2fa_email", "bob@x", "123456") is False
    assert s.consume_code("share_otp", "ann@x", "123456") is False


def test_a_new_challenge_replaces_the_previous_code():
    s = _store()
    s.issue_code("2fa_email", "ann@x", "111111", 300)
    s.issue_code("2fa_email", "ann@x", "222222", 300)
    assert s.consume_code("2fa_email", "ann@x", "111111") is False
    assert s.consume_code("2fa_email", "ann@x", "222222") is True


def test_the_code_is_stored_hashed_not_in_clear():
    s = _store()
    s.issue_code("2fa_email", "ann@x", "123456", 300)
    assert "123456" not in s._r.kv.values()


def test_a_non_ascii_or_unencodable_code_is_a_clean_miss_and_keeps_the_real_one():
    """Issued codes are ASCII digits. A lone surrogate made _hash's utf-8 encode
    raise (a 500 from /internal/2fa/verify, method email); Arabic-Indic digits must
    simply not match."""
    s = _store()
    s.issue_code("2fa_email", "ann@x", "123456", 300)
    for bad in ["١٢٣٤٥٦", "\ud800", "１２３４５６"]:
        assert s.consume_code("2fa_email", "ann@x", bad) is False
    assert s.consume_code("2fa_email", "ann@x", "123456") is True
