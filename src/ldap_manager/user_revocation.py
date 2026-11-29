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

"""The user revocation epoch — the WRITER (PLAN_security_and_function_gaps.md,
Phase 2 §2) — and the WebDAV session / role-cache purge on the same broker.

A suspension removes the user's roles in the directory, but bridge JWTs carry a
``roles`` map minted at sign-in, so a token issued before the suspension still
claims them. Every door therefore refuses a token acting in tenant T whose
``iat`` is at or before ``auth:revoked_user:{T}:{sub}``. This module writes that
key; the doors read it (``token_revocation.RevocationChecker.permits_user`` and
the bridge's ``token_denylist.h``).

Both parts of the key are lower-cased and trimmed; the value is integer Unix
seconds; the TTL (``AUTH_USER_REVOCATION_TTL_SECONDS``, 30 days) outlives any
session or refresh. It is written for the uid AND the mail, since a token's
``sub`` may be either.

The keys live on the SHARED broker (``FILEENGINE_REDIS_*``) the doors read, not
on this service's ``REDIS_URL`` token store. Every failure raises
:class:`RevocationUnavailable`: a suspension that silently failed to revoke
would report success while the user's live sessions carry on.
"""
from __future__ import annotations

import time
from typing import Iterable, Optional

try:
    import redis  # type: ignore
except Exception:  # pragma: no cover
    redis = None  # type: ignore

KEY_PREFIX = "auth:revoked_user:"
DEFAULT_TTL_SECONDS = 2592000
SOCKET_TIMEOUT_S = 3

# Written by http_bridge (session_store.h: ZADD webdav:session:{tenant}:{uid})
# and webdav_bridge (webdav_hardening.cpp: SETEX webdav:roles:{tenant}:{uid}),
# each with the tenant and uid exactly as that bridge saw them — not normalised.
WEBDAV_SESSION_PREFIX = "webdav:session:"
WEBDAV_ROLES_PREFIX = "webdav:roles:"


class RevocationUnavailable(RuntimeError):
    """The broker could not be reached, or is not configured."""


def _norm(value) -> str:
    return str(value or "").strip().lower()


def revocation_key(tenant: str, subject: str) -> str:
    return f"{KEY_PREFIX}{_norm(tenant)}:{_norm(subject)}"


def _spellings(values: Iterable) -> list[str]:
    """Every distinct non-blank spelling a bridge may have keyed by: as given,
    trimmed, and lower-cased. Order kept, for deterministic writes."""
    out: list[str] = []
    for v in values:
        if v is None:
            continue
        for s in (str(v), str(v).strip(), str(v).strip().lower()):
            if s.strip() and s not in out:
                out.append(s)
    return out


class UserRevocationStore:
    def __init__(self, client=None, ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self._r = client
        self.ttl_seconds = int(ttl_seconds) if ttl_seconds and int(ttl_seconds) > 0 else DEFAULT_TTL_SECONDS

    @classmethod
    def from_settings(cls, settings) -> "UserRevocationStore":
        client = None
        if redis is not None:
            if settings.broker_redis_host:
                client = redis.Redis(host=settings.broker_redis_host,
                                     port=settings.broker_redis_port,
                                     password=settings.broker_redis_password or None,
                                     db=settings.broker_redis_db,
                                     socket_timeout=SOCKET_TIMEOUT_S,
                                     socket_connect_timeout=SOCKET_TIMEOUT_S)
            elif settings.redis_url:
                client = redis.from_url(settings.redis_url,
                                        socket_timeout=SOCKET_TIMEOUT_S,
                                        socket_connect_timeout=SOCKET_TIMEOUT_S)
        return cls(client, settings.auth_user_revocation_ttl_s)

    @property
    def enabled(self) -> bool:
        return self._r is not None

    def ping(self) -> bool:
        if self._r is None:
            return False
        try:
            return bool(self._r.ping())
        except Exception:
            return False

    def _client(self):
        if self._r is None:
            raise RevocationUnavailable("revocation broker not configured")
        return self._r

    def write_epoch(self, tenant: str, subjects: Iterable, now: Optional[float] = None) -> list[str]:
        """Write ``auth:revoked_user:{tenant}:{subject}`` = now for each subject.
        Returns the keys written. Raises :class:`RevocationUnavailable`."""
        r = self._client()
        stamp = str(int(time.time() if now is None else now))
        keys: list[str] = []
        for s in subjects:
            if _norm(s):
                k = revocation_key(tenant, s)
                if k not in keys:
                    keys.append(k)
        try:
            pipe = r.pipeline()
            for k in keys:
                pipe.set(k, stamp, ex=self.ttl_seconds)
            pipe.execute()
        except Exception as e:
            raise RevocationUnavailable(str(e)) from e
        return keys

    def purge_webdav(self, tenant: str, subjects: Iterable) -> int:
        """Delete the WebDAV session-presence set and the WebDAV role-cache entry
        for every spelling of the user in ``tenant``. Returns how many existed.
        Raises :class:`RevocationUnavailable`."""
        r = self._client()
        subs = _spellings(subjects)
        keys = [f"{prefix}{t}:{s}"
                for t in _spellings([tenant]) for s in subs
                for prefix in (WEBDAV_SESSION_PREFIX, WEBDAV_ROLES_PREFIX)]
        if not keys:
            return 0
        try:
            return int(r.delete(*keys) or 0)
        except Exception as e:
            raise RevocationUnavailable(str(e)) from e
