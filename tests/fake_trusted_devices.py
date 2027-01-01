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

"""An in-memory stand-in for ``TrustedDeviceStore`` (ldap_manager.trusted_devices),
for routes whose tests run without Postgres. It keeps rows the way the real store
does: keyed by (token hash, user key, tenant), with the same expiry rule, so a
route test can ask "is this browser trusted now?" and get the real answer."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from ldap_manager import trusted_devices as td


class FakeTrustedDevices:
    def __init__(self, available: bool = True):
        self.available = available
        self.rows: dict[str, dict] = {}       # id -> row
        self.fail: Exception | None = None   # raise this from every call
        self.forgets: list[tuple] = []       # (kind, args) for assertions

    def _guard(self):
        if self.fail:
            raise self.fail

    def enabled(self) -> bool:
        return self.available

    def check(self, uid, tenant, tokens, days, now=None):
        self._guard()
        values = td.presented(tokens)
        if not values:
            return None, None
        now = now or datetime.now(timezone.utc)
        hashes = {td.token_hash(t) for t in values}
        reason = td.UNKNOWN
        for dev_id, r in list(self.rows.items()):
            if r["hash"] in hashes and r["uid"] == td.user_key(uid) and r["tenant"] == tenant:
                if now < td.effective_expiry(r["remembered_at"], r["expires_at"], days):
                    r["last_used_at"] = now
                    return dev_id, None
                del self.rows[dev_id]
                reason = td.EXPIRED
        return None, reason

    def remember(self, uid, tenant, method, user_agent, days, tokens=(), max_devices=10, now=None):
        self._guard()
        now = now or datetime.now(timezone.utc)
        token = td.new_token()
        new_hash = td.token_hash(token)
        old = {td.token_hash(t) for t in td.presented(tokens)}
        key = td.user_key(uid)
        for dev_id, r in list(self.rows.items()):
            if r["hash"] in old:
                if r["uid"] == key and r["tenant"] == tenant:
                    del self.rows[dev_id]
                else:
                    r["hash"] = new_hash
        dev_id = str(uuid.uuid4())
        self.rows[dev_id] = {"hash": new_hash, "uid": key, "tenant": tenant,
                             "label": td.device_label(user_agent), "method": method,
                             "remembered_at": now, "expires_at": now + timedelta(days=days),
                             "last_used_at": None}
        mine = sorted((i for i, r in self.rows.items() if r["uid"] == key and r["tenant"] == tenant),
                      key=lambda i: self.rows[i]["remembered_at"], reverse=True)
        for i in mine[max(1, max_devices):]:
            del self.rows[i]
        return td.Remembered(token=token, device_id=dev_id, expires_at=now + timedelta(days=days))

    def list_for(self, uid, tenant=None, now=None):
        self._guard()
        now = now or datetime.now(timezone.utc)
        out = []
        for i, r in self.rows.items():
            if r["uid"] == td.user_key(uid) and r["expires_at"] > now and tenant in (None, r["tenant"]):
                out.append(td.Device(i, r["tenant"], r["label"], r["method"], r["remembered_at"],
                                     r["last_used_at"], r["expires_at"]))
        return out

    def _drop(self, pred) -> list[str]:
        ids = [i for i, r in self.rows.items() if pred(i, r)]
        for i in ids:
            del self.rows[i]
        return ids

    def forget_id(self, uid, device_id, tenant=None):
        self._guard()
        return self._drop(lambda i, r: i == str(device_id) and r["uid"] == td.user_key(uid)
                          and tenant in (None, r["tenant"]))

    def forget_browser(self, uid, tokens):
        self._guard()
        hashes = {td.token_hash(t) for t in td.presented(tokens)}
        return self._drop(lambda i, r: r["hash"] in hashes and r["uid"] == td.user_key(uid))

    def forget_user(self, subjects, tenant=None):
        self._guard()
        keys = {td.user_key(s) for s in subjects if s}
        self.forgets.append(("user", tuple(sorted(keys)), tenant))
        return self._drop(lambda i, r: r["uid"] in keys and tenant in (None, r["tenant"]))

    def forget_tenant(self, tenant):
        self._guard()
        self.forgets.append(("tenant", tenant))
        return self._drop(lambda i, r: r["tenant"] == tenant)
