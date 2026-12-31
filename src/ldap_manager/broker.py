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
"""The shared broker (``FILEENGINE_REDIS_*``): the Redis the doors and the core
read, as opposed to this service's own token store (``REDIS_URL``). An empty
broker host falls back to ``REDIS_URL`` for single-Redis deployments."""
from __future__ import annotations

from typing import Optional

try:
    import redis  # type: ignore
except Exception:  # pragma: no cover
    redis = None  # type: ignore

#: Short: every caller is on a request path and must fail fast, not hang it.
SOCKET_TIMEOUT_S = 3


def broker_client(settings) -> Optional["redis.Redis"]:
    """A client for the shared broker, or None when none is configured."""
    if redis is None:
        return None
    if settings.broker_redis_host:
        return redis.Redis(host=settings.broker_redis_host,
                           port=settings.broker_redis_port,
                           password=settings.broker_redis_password or None,
                           db=settings.broker_redis_db,
                           socket_timeout=SOCKET_TIMEOUT_S,
                           socket_connect_timeout=SOCKET_TIMEOUT_S)
    if settings.redis_url:
        return redis.from_url(settings.redis_url,
                              socket_timeout=SOCKET_TIMEOUT_S,
                              socket_connect_timeout=SOCKET_TIMEOUT_S)
    return None
