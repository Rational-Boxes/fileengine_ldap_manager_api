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

"""Short-lived authorization codes + rotating refresh tokens (Redis, Phase 1.7).

Authorization codes are single-use and short (≤10 min); refresh tokens are longer-
lived and **rotated** on each use (the presented refresh is consumed and a fresh one
issued). Both are stored only as ``sha256(token) → JSON payload`` so a Redis dump
never exposes a usable secret, mirroring :class:`TokenStore`. The payload binds the
grant to a client, the FileEngine user + tenant, scope, and (for codes) the PKCE
challenge and redirect_uri that must match at exchange time.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from typing import Optional

try:
    import redis  # type: ignore
except Exception:  # pragma: no cover
    redis = None  # type: ignore

_CODE = "oauth:code"
_REFRESH = "oauth:refresh"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class OAuthCodeStore:
    def __init__(self, redis_url: str):
        self._r = redis.from_url(redis_url) if (redis and redis_url) else None

    @property
    def enabled(self) -> bool:
        return self._r is not None

    def _key(self, kind: str, token: str) -> str:
        return f"ldapmgr:{kind}:{_hash(token)}"

    # ------------------------------------------------------------- auth codes
    def issue_code(self, payload: dict, ttl_seconds: int) -> str:
        token = secrets.token_urlsafe(32)
        if self._r is not None:
            self._r.setex(self._key(_CODE, token), ttl_seconds, json.dumps(payload))
        return token

    def consume_code(self, token: str) -> Optional[dict]:
        """Single-use: return the payload and delete it, or None if unknown/expired.

        Deletion is atomic (``GETDEL``) so a replayed code can't be exchanged twice —
        the classic authorization-code injection defense."""
        if self._r is None or not token:
            return None
        key = self._key(_CODE, token)
        raw = None
        try:
            raw = self._r.getdel(key)          # redis-py ≥4.0 / Redis ≥6.2
        except AttributeError:                 # pragma: no cover
            pipe = self._r.pipeline()
            pipe.get(key)
            pipe.delete(key)
            raw = pipe.execute()[0]
        if raw is None:
            return None
        return json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)

    # --------------------------------------------------------- refresh tokens
    def issue_refresh(self, payload: dict, ttl_seconds: int) -> str:
        token = secrets.token_urlsafe(32)
        if self._r is not None:
            self._r.setex(self._key(_REFRESH, token), ttl_seconds, json.dumps(payload))
        return token

    def peek_refresh(self, token: str) -> Optional[dict]:
        """Read a refresh token's payload WITHOUT consuming it.

        For checks that must run before rotation: a refusal that consumed the token
        would destroy it, and the client would have to re-authorise even after the
        reason for refusing had passed (a suspended tenant being resumed). Rotation
        itself stays the atomic GETDEL in consume_refresh."""
        if self._r is None or not token:
            return None
        raw = self._r.get(self._key(_REFRESH, token))
        if raw is None:
            return None
        return json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)

    def consume_refresh(self, token: str) -> Optional[dict]:
        """Rotation: atomically fetch + delete the presented refresh token (the
        caller issues a fresh one). A reused/rotated token is therefore rejected."""
        if self._r is None or not token:
            return None
        key = self._key(_REFRESH, token)
        try:
            raw = self._r.getdel(key)
        except AttributeError:                 # pragma: no cover
            pipe = self._r.pipeline()
            pipe.get(key)
            pipe.delete(key)
            raw = pipe.execute()[0]
        if raw is None:
            return None
        return json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)

    # ------------------------------------------------------------- revocation
    def revoke_for_user(self, tenant: str, subjects) -> int:
        """Delete every refresh token and authorization code whose payload names
        one of ``subjects`` (uid or mail, any case) in ``tenant``. Returns how many.

        For suspension (PLAN_security_and_function_gaps.md Phase 2 §1 step 4).
        The refresh grant re-mints from the payload's ``roles`` without reading
        the directory again, so a refresh token that outlived a suspension would
        keep minting tokens carrying the roles just removed. There is no per-user
        index (keys are hashes of the token), so this walks the two namespaces;
        they hold only live, TTL-bounded grants. Raises if Redis is unreachable —
        the caller must not report the grants revoked when they were not."""
        if self._r is None:
            return 0
        t = str(tenant or "").strip().lower()
        who = {str(s).strip().lower() for s in (subjects or []) if str(s or "").strip()}
        if not t or not who:
            return 0
        doomed = []
        for kind in (_REFRESH, _CODE):
            for key in self._r.scan_iter(match=f"ldapmgr:{kind}:*", count=500):
                raw = self._r.get(key)
                if raw is None:
                    continue
                try:
                    p = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(p, dict):
                    continue
                if (str(p.get("tenant", "")).strip().lower() == t
                        and str(p.get("user", "")).strip().lower() in who):
                    doomed.append(key)
        return int(self._r.delete(*doomed) or 0) if doomed else 0
