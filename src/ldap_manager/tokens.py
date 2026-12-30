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

"""Single-use invite + reset tokens, stored hashed in Redis (SPECIFICATION.md
§5, §5.2). Separate key namespaces; short TTLs. Only the SHA-256 of the token is
stored, so a Redis dump never exposes a usable secret.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Optional

from .identity import clean_uid

try:
    import redis  # type: ignore
except Exception:  # pragma: no cover
    redis = None  # type: ignore

INVITE = "invite"
RESET = "reset"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenStore:
    def __init__(self, redis_url: str):
        self._url = redis_url
        self._r = redis.from_url(redis_url) if (redis and redis_url) else None

    @property
    def enabled(self) -> bool:
        return self._r is not None

    def _key(self, kind: str, token: str) -> str:
        return f"ldapmgr:{kind}:{_hash(token)}"

    def _uid_index(self, uid: str) -> str:
        uid = clean_uid(uid)
        # Hashed so a Redis dump never exposes the address; indexes a user's live
        # token keys for bulk revocation.
        return f"ldapmgr:byuid:{_hash(uid)}"

    def issue(self, kind: str, uid: str, ttl_seconds: int) -> str:
        """Mint a token for ``uid``, store ``hash → uid`` with TTL, index it under
        the uid, and return the raw token (emailed; never persisted in the clear)."""
        uid = clean_uid(uid)
        token = secrets.token_urlsafe(32)
        if self._r is not None:
            key = self._key(kind, token)
            idx = self._uid_index(uid)
            pipe = self._r.pipeline()
            pipe.setex(key, ttl_seconds, uid)
            pipe.sadd(idx, key)
            # only extend the index's life so it outlives every live token for the uid
            try:
                pipe.expire(idx, ttl_seconds, gt=True)
            except TypeError:  # redis-py without GT support
                pipe.expire(idx, ttl_seconds)
            pipe.execute()
        return token

    def consume(self, kind: str, token: str) -> Optional[str]:
        """Validate + single-use: return the ``uid`` and delete the token (and its
        index entry), or None if unknown/expired."""
        if self._r is None or not token:
            return None
        key = self._key(kind, token)
        uid = self._r.get(key)
        if uid is None:
            return None
        uid = uid.decode("utf-8") if isinstance(uid, bytes) else str(uid)
        pipe = self._r.pipeline()
        pipe.delete(key)
        pipe.srem(self._uid_index(uid), key)
        pipe.execute()
        return uid

    def peek(self, kind: str, token: str) -> Optional[str]:
        """The ``uid`` a token belongs to, WITHOUT consuming it.

        For credentials that are deliberately reusable inside their TTL -- the
        share-link recipient token, which may open several sessions -- where
        ``consume`` would burn it on first use."""
        if self._r is None or not token:
            return None
        raw = self._r.get(self._key(kind, token))
        if raw is None:
            return None
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)

    def revoke_all_for(self, uid: str) -> None:
        """Invalidate every outstanding invite/reset token for a user after a
        successful password set (§5.2), via the per-uid index."""
        uid = clean_uid(uid)
        if self._r is None:
            return
        idx = self._uid_index(uid)
        keys = self._r.smembers(idx)
        pipe = self._r.pipeline()
        for k in keys:
            pipe.delete(k)
        pipe.delete(idx)
        pipe.execute()

    def _code_key(self, kind: str, uid: str) -> str:
        uid = clean_uid(uid)
        return f"ldapmgr:{kind}:code:{_hash(uid)}"

    def issue_code(self, kind: str, uid: str, code: str, ttl_seconds: int) -> None:
        """Store a chosen short code (e.g. a 6-digit email 2FA OTP) for ``uid``,
        hashed, with TTL. One live code per ``(kind, uid)``; a new challenge
        replaces the previous. No-op when Redis is off."""
        if self._r is not None:
            self._r.setex(self._code_key(kind, uid), ttl_seconds, _hash(code))

    def consume_code(self, kind: str, uid: str, code: str) -> bool:
        """Single-use, constant-time verify of a code issued via ``issue_code``.
        A wrong code is not deleted (caller rate-limits retries within the TTL)."""
        # Issued codes are ASCII digits; anything else is a clean miss (a lone
        # surrogate made _hash's utf-8 encode raise).
        if self._r is None or not code or not code.isascii():
            return False
        key = self._code_key(kind, uid)
        stored = self._r.get(key)
        if stored is None:
            return False
        stored = stored.decode("utf-8") if isinstance(stored, bytes) else str(stored)
        if secrets.compare_digest(stored, _hash(code)):
            self._r.delete(key)
            return True
        return False

    def set_marker(self, key: str, value: str, ttl_seconds: int) -> None:
        """Store a small opaque value with a TTL (share-link OTP timing checks).

        Not a credential and not hashed: these hold send/attempt *timestamps*,
        which have to be readable to be compared. No-op when Redis is off."""
        if self._r is not None:
            self._r.setex(f"ldapmgr:marker:{key}", ttl_seconds, value)

    def get_marker(self, key: str) -> Optional[str]:
        """The value set by :meth:`set_marker`, or None if absent/expired."""
        if self._r is None:
            return None
        raw = self._r.get(f"ldapmgr:marker:{key}")
        if raw is None:
            return None
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)

    def rate_ok(self, bucket: str, limit: int, window_s: int) -> bool:
        """Fixed-window rate limit: True if ``bucket`` is under ``limit`` in the
        current ``window_s``. No-op (allow) when Redis is off or limit<=0."""
        if self._r is None or limit <= 0:
            return True
        key = f"ldapmgr:rl:{bucket}"
        n = self._r.incr(key)
        if n == 1:
            self._r.expire(key, window_s)
        return n <= limit
