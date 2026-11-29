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

"""A tiny in-memory stand-in for the redis-py calls the suspension path makes.

Only what is used: get/set/setex/delete/exists/ttl/ping/scan_iter/pipeline.
Values are stored as bytes, like redis-py returns them. ``down=True`` makes every
call raise the way an unreachable broker does; ``log`` (a list) records writes and
deletes in order so a test can pin the ORDER of side effects.
"""
from __future__ import annotations

import fnmatch


class FakeRedisError(ConnectionError):
    pass


class FakeRedis:
    def __init__(self, log: list | None = None, down: bool = False):
        self.data: dict[str, bytes] = {}
        self.ttls: dict[str, int] = {}
        self.log = log if log is not None else []
        self.down = down

    def _check(self):
        if self.down:
            raise FakeRedisError("Error 111 connecting to redis:6379. Connection refused.")

    @staticmethod
    def _b(v) -> bytes:
        return v if isinstance(v, bytes) else str(v).encode("utf-8")

    @staticmethod
    def _k(key) -> str:
        return key.decode("utf-8") if isinstance(key, bytes) else key

    def ping(self):
        self._check()
        return True

    def get(self, key):
        self._check()
        return self.data.get(self._k(key))

    def set(self, key, value, ex=None):
        self._check()
        self.data[key] = self._b(value)
        if ex is not None:
            self.ttls[key] = int(ex)
        self.log.append(("set", key))
        return True

    def setex(self, key, ttl, value):
        return self.set(key, value, ex=ttl)

    def exists(self, *keys):
        self._check()
        return sum(1 for k in keys if k in self.data)

    def ttl(self, key):
        self._check()
        return self.ttls.get(key, -1) if key in self.data else -2

    def delete(self, *keys):
        self._check()
        n = 0
        for k in map(self._k, keys):
            if k in self.data:
                del self.data[k]
                self.ttls.pop(k, None)
                n += 1
            self.log.append(("delete", k))
        return n

    def scan_iter(self, match=None, count=None):
        self._check()
        for k in list(self.data):
            if match is None or fnmatch.fnmatchcase(k, match):
                yield k.encode("utf-8")

    def pipeline(self, transaction=True):
        return _Pipe(self)


class _Pipe:
    def __init__(self, r: FakeRedis):
        self.r = r
        self.ops: list = []

    def __getattr__(self, name):
        def queue(*a, **kw):
            self.ops.append((name, a, kw))
            return self
        return queue

    def execute(self):
        self.r._check()
        return [getattr(self.r, n)(*a, **kw) for n, a, kw in self.ops]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False
