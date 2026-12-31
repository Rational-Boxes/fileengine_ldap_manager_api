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
"""Role-membership events on the platform event stream.

The directory is the authority for roles, and this service is its one writer,
so it is the only place that knows a membership changed. Consumers (discussion,
difference_service) evict cached read decisions on these events. They used to
come only from the core's role RPCs, which wrote a table nothing reads, so a
real change made here never reached them.

The wire shape is the core's: one JSON ``payload`` field on
``FILEENGINE_EVENTS_STREAM`` (default ``fileengine:events``), with ``type``
``role.assigned`` / ``role.member_removed`` / ``role.deleted``, the ``tenant``,
the ``role`` and the ``member`` (empty for role.deleted, which affects every
member). Publishing is best-effort and never fatal: the LDAP write has already
happened and been audited, and a consumer's cache expires on its own.
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone

from .broker import broker_client

log = logging.getLogger(__name__)

ASSIGNED = "role.assigned"
MEMBER_REMOVED = "role.member_removed"
DELETED = "role.deleted"
SCHEMA = 1


class RoleEvents:
    def __init__(self, client, stream: str):
        self._r = client
        self.stream = stream

    @classmethod
    def from_settings(cls, settings) -> "RoleEvents":
        return cls(broker_client(settings), settings.events_stream)

    def publish(self, etype: str, tenant: str, role: str, member: str = "") -> bool:
        """XADD one role event. Returns whether it went out."""
        if self._r is None:
            return False
        payload = {
            "event_id": str(uuid.uuid4()),
            "type": etype,
            "tenant": tenant or "default",
            "role": role,
            "member": member or "",
            "actor": "",
            "ts": datetime.now(timezone.utc).isoformat(),
            "schema": SCHEMA,
        }
        try:
            self._r.xadd(self.stream, {"payload": json.dumps(payload)})
            return True
        except Exception:  # noqa: BLE001 — see the module docstring
            log.warning("could not publish %s for role %s in %s", etype, role, tenant,
                        exc_info=True)
            return False
