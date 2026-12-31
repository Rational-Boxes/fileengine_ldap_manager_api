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

"""Remembered devices for 2FA (design_documents/SPEC_remember_device.md).

A member who passes a second factor may ask the browser to be remembered. The
browser then holds an opaque cookie: 32 random bytes and nothing else, no user,
tenant, expiry, version or signature in it (D3). Only its SHA-256 is stored here.
Every fact about the device lives in this table, keyed by that hash plus the
user and tenant, so one browser can hold trust for several users and tenants
and each is judged on its own (D5, D10).

Trust is decided at sign-in against the tenant's CURRENT policy: turning
remembering off, or shortening the period, applies to devices already
remembered (spec §5, §6).

Remembering never reuses a value the browser presented. It always mints a new
one and moves this browser's existing rows onto it, so a value an attacker
planted in the browser can never become a trusted one.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from .identity import clean_uid

try:  # optional at import time so unit tests / no-DB deployments still load
    import psycopg  # type: ignore
except Exception:  # pragma: no cover
    psycopg = None  # type: ignore

TOKEN_BYTES = 32
TOKEN_LEN = 43                       # base64url of 32 bytes, unpadded
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
MAX_PRESENTED = 4                    # cookie values considered per request
REMEMBER_METHODS = ("totp", "email")  # never recovery (spec §7.2)
SWEEP_LIMIT = 500

# Why a device stopped being trusted. Recorded in the audit trail, never the token.
UNKNOWN, EXPIRED, POLICY_OFF, NOT_ENROLLED = "unknown", "expired", "policy_off", "not_enrolled"


def new_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def well_formed(token) -> bool:
    return isinstance(token, str) and bool(_TOKEN_RE.match(token))


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


def presented(tokens: Optional[Iterable]) -> list[str]:
    """The well-formed, distinct values among those the browser sent, capped.
    Anything else is ignored: it cannot match a row, so it is not worth a query."""
    out: list[str] = []
    for t in tokens or []:
        if well_formed(t) and t not in out:
            out.append(t)
        if len(out) == MAX_PRESENTED:
            break
    return out


def user_key(uid: str) -> str:
    """One key per account: the directory matches uid and mail without regard to
    case or edge spaces, so the store does too."""
    return (clean_uid(uid) or "").lower()


def clamp_days(days: Optional[int], default: int, maximum: int) -> int:
    maximum = max(1, maximum)
    value = default if days is None else days
    return max(1, min(maximum, value))


_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
             ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iPadOS"),
            ("CrOS", "ChromeOS"), ("Windows", "Windows"), ("Mac OS X", "macOS"),
            ("Macintosh", "macOS"), ("Linux", "Linux"))


def device_label(user_agent: str) -> str:
    """A coarse name the user can recognise ("Firefox on Linux"). The User-Agent
    itself is not stored (spec §6)."""
    ua = user_agent or ""
    browser = next((name for mark, name in _BROWSERS if mark in ua), "Browser")
    system = next((name for mark, name in _SYSTEMS if mark in ua), "")
    return f"{browser} on {system}" if system else browser


_DDL = """
CREATE TABLE IF NOT EXISTS trusted_device (
    id              UUID PRIMARY KEY,
    token_hash      BYTEA NOT NULL,
    uid             TEXT NOT NULL,
    tenant          TEXT NOT NULL,
    label           TEXT NOT NULL,
    method          TEXT NOT NULL,
    remembered_at   TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    last_used_at    TIMESTAMPTZ,
    UNIQUE (token_hash, uid, tenant)
);
CREATE INDEX IF NOT EXISTS trusted_device_uid ON trusted_device (uid, tenant);
CREATE INDEX IF NOT EXISTS trusted_device_exp ON trusted_device (expires_at);
"""


@dataclass
class Device:
    id: str
    tenant: str
    label: str
    method: str
    remembered_at: datetime
    last_used_at: Optional[datetime]
    expires_at: datetime

    def public(self) -> dict:
        iso = lambda t: t.isoformat() if t else None  # noqa: E731
        return {"id": self.id, "tenant": self.tenant, "label": self.label,
                "method": self.method, "remembered_at": iso(self.remembered_at),
                "last_used_at": iso(self.last_used_at), "expires_at": iso(self.expires_at)}


@dataclass
class Remembered:
    token: str
    device_id: str
    expires_at: datetime


def effective_expiry(remembered_at: datetime, expires_at: datetime, days: int) -> datetime:
    """A device is trusted until the EARLIER of its own expiry and the tenant's
    current period counted from when it was remembered (spec §5)."""
    return min(expires_at, remembered_at + timedelta(days=days))


class TrustedDeviceStore:
    """Postgres-backed, mirroring the other stores' lazy-DDL pattern. Without a
    database nothing is ever trusted and every forget is a no-op."""

    def __init__(self, settings):
        self.s = settings
        self._lock = threading.Lock()
        self._ddl_done = False

    def enabled(self) -> bool:
        return bool(self.s.database_url) and psycopg is not None

    def _connect(self):
        if not self.enabled():
            raise RuntimeError("trusted-device store unavailable (no DATABASE_URL / psycopg)")
        conn = psycopg.connect(self.s.database_url)
        if not self._ddl_done:
            with self._lock:
                if not self._ddl_done:
                    with conn.cursor() as cur:
                        cur.execute(_DDL)
                    conn.commit()
                    self._ddl_done = True
        return conn

    # ---- sign-in ------------------------------------------------------------

    def check(self, uid: str, tenant: str, tokens: Iterable, days: int,
              now: Optional[datetime] = None) -> tuple[Optional[str], Optional[str]]:
        """-> (device_id, None) when one of the presented values is trusted for
        this user in this tenant, else (None, reason). An expired row found on the
        way is deleted. ``reason`` is None when nothing was presented."""
        values = presented(tokens)
        if not values:
            return None, None
        if not self.enabled():
            return None, UNKNOWN
        now = now or datetime.now(timezone.utc)
        key = user_key(uid)
        reason = UNKNOWN
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, remembered_at, expires_at FROM trusted_device "
                "WHERE uid=%s AND tenant=%s AND token_hash = ANY(%s)",
                (key, tenant, [token_hash(t) for t in values]))
            for dev_id, remembered_at, expires_at in cur.fetchall():
                if now < effective_expiry(remembered_at, expires_at, days):
                    cur.execute("UPDATE trusted_device SET last_used_at=%s WHERE id=%s",
                                (now, dev_id))
                    conn.commit()
                    return str(dev_id), None
                cur.execute("DELETE FROM trusted_device WHERE id=%s", (dev_id,))
                reason = EXPIRED
            conn.commit()
        return None, reason

    def remember(self, uid: str, tenant: str, method: str, user_agent: str, days: int,
                 tokens: Iterable = (), max_devices: int = 10,
                 now: Optional[datetime] = None) -> Remembered:
        """Trust this browser for (uid, tenant) for ``days``. Mints a NEW value;
        rows the browser already had (any user, any tenant) move onto it."""
        now = now or datetime.now(timezone.utc)
        key = user_key(uid)
        token = new_token()
        new_hash = token_hash(token)
        old_hashes = [token_hash(t) for t in presented(tokens)]
        expires = now + timedelta(days=days)
        with self._connect() as conn, conn.cursor() as cur:
            if old_hashes:
                # Drop this (user, tenant)'s old row first: the moved rows must not
                # collide with the one being written.
                cur.execute("DELETE FROM trusted_device WHERE uid=%s AND tenant=%s "
                            "AND token_hash = ANY(%s)", (key, tenant, old_hashes))
                # Two old values can each hold a row for one (user, tenant); keep
                # the newest, or the move below would break the unique key.
                cur.execute(
                    "DELETE FROM trusted_device a USING trusted_device b "
                    "WHERE a.token_hash = ANY(%s) AND b.token_hash = ANY(%s) "
                    "AND a.id <> b.id AND a.uid = b.uid AND a.tenant = b.tenant "
                    "AND (a.remembered_at, a.id) < (b.remembered_at, b.id)",
                    (old_hashes, old_hashes))
                cur.execute("UPDATE trusted_device SET token_hash=%s "
                            "WHERE token_hash = ANY(%s)", (new_hash, old_hashes))
            dev_id = uuid.uuid4()
            cur.execute(
                "INSERT INTO trusted_device (id, token_hash, uid, tenant, label, method, "
                "remembered_at, expires_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (dev_id, new_hash, key, tenant, device_label(user_agent), method, now, expires))
            # The per-user cap: keep the newest max_devices in this tenant.
            cur.execute(
                "DELETE FROM trusted_device WHERE id IN (SELECT id FROM trusted_device "
                "WHERE uid=%s AND tenant=%s ORDER BY remembered_at DESC OFFSET %s)",
                (key, tenant, max(1, max_devices)))
            cur.execute(
                "DELETE FROM trusted_device WHERE id IN (SELECT id FROM trusted_device "
                "WHERE expires_at <= %s LIMIT %s)", (now, SWEEP_LIMIT))
            conn.commit()
        return Remembered(token=token, device_id=str(dev_id), expires_at=expires)

    # ---- listing ------------------------------------------------------------

    def list_for(self, uid: str, tenant: Optional[str] = None,
                 now: Optional[datetime] = None) -> list[Device]:
        if not self.enabled():
            return []
        now = now or datetime.now(timezone.utc)
        sql = ("SELECT id, tenant, label, method, remembered_at, last_used_at, expires_at "
               "FROM trusted_device WHERE uid=%s AND expires_at > %s")
        args: list = [user_key(uid), now]
        if tenant is not None:
            sql += " AND tenant=%s"
            args.append(tenant)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(sql + " ORDER BY remembered_at DESC", args)
            rows = cur.fetchall()
        return [Device(str(r[0]), *r[1:]) for r in rows]

    # ---- forgetting (spec §8) ------------------------------------------------
    # Each returns the ids removed, for the audit record. A store failure raises:
    # callers that promise revocation must not report success without it.

    def _delete(self, where: str, args: tuple) -> list[str]:
        if not self.enabled():
            return []
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(f"DELETE FROM trusted_device WHERE {where} RETURNING id", args)
            ids = [str(r[0]) for r in cur.fetchall()]
            conn.commit()
        return ids

    def forget_id(self, uid: str, device_id: str, tenant: Optional[str] = None) -> list[str]:
        try:
            dev = uuid.UUID(str(device_id))
        except ValueError:
            return []
        if tenant is None:
            return self._delete("uid=%s AND id=%s", (user_key(uid), dev))
        return self._delete("uid=%s AND id=%s AND tenant=%s", (user_key(uid), dev, tenant))

    def forget_browser(self, uid: str, tokens: Iterable) -> list[str]:
        """This browser's rows for this user, every tenant."""
        hashes = [token_hash(t) for t in presented(tokens)]
        if not hashes:
            return []
        return self._delete("uid=%s AND token_hash = ANY(%s)", (user_key(uid), hashes))

    def forget_user(self, subjects: Iterable[str], tenant: Optional[str] = None) -> list[str]:
        """Every row for the account, under any of its spellings (uid, mail)."""
        keys = sorted({user_key(s) for s in subjects if s and user_key(s)})
        if not keys:
            return []
        if tenant is None:
            return self._delete("uid = ANY(%s)", (keys,))
        return self._delete("uid = ANY(%s) AND tenant=%s", (keys, tenant))

    def forget_tenant(self, tenant: str) -> list[str]:
        return self._delete("tenant=%s", (tenant,))
