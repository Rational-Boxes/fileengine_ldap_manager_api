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

"""LDAP access layer (SPECIFICATION.md §1.1, §3) — ldap3 implementation.

Owns the connection strategy — **single server or master→replica**, driven by the
same ``FILEENGINE_LDAP_*`` config the bridges read — and all directory reads and
writes with the privileged service bind. DNs are always derived from
``ldap_user_base`` / ``ldap_tenant_base`` (never hard-coded).

- **Reads** may use the replica, with primary failover + cooldown.
- **Writes** always target the writable master; while the master is down (breaker
  tripped) a write raises ``MasterUnavailable`` → HTTP 503.

Kept import-safe when ``ldap3`` isn't installed so unit tests can import the
package without the dependency; the operations then raise at call time.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Optional

from .config import Settings
from .failover import CircuitBreaker, MasterUnavailable
from . import role_events
from .identity import clean_uid

try:
    import ldap3  # type: ignore
    from ldap3 import BASE, LEVEL, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, SUBTREE  # type: ignore
    from ldap3.core.exceptions import LDAPException  # type: ignore
    from ldap3.utils.conv import escape_filter_chars  # type: ignore
except Exception:  # pragma: no cover
    ldap3 = None  # type: ignore

    def escape_filter_chars(v):  # type: ignore
        return v

__all__ = ["LdapClient", "LdapError", "MasterUnavailable", "LdapUser", "LdapRole"]

USER_OBJECT_CLASSES = ["inetOrgPerson", "organizationalPerson", "person", "top"]
GROUP_OBJECT_CLASSES = ["groupOfNames", "top"]


class LdapError(RuntimeError):
    """A directory operation failed; ``description`` carries the ldap3 result name
    (e.g. ``entryAlreadyExists``, ``noSuchObject``) so callers can map to HTTP."""

    def __init__(self, result: Optional[dict]):
        self.result = result or {}
        super().__init__(self.result.get("message") or self.result.get("description") or "LDAP error")

    @property
    def description(self) -> str:
        return self.result.get("description", "")


class LdapUser(dict):
    """A global user entry: ``uid, email, display_name, given_name, surname, avatar_url``."""


class LdapRole(dict):
    """A tenant role group: ``name, dn, member_count``."""


class LdapClient:
    def __init__(self, settings: Settings, events=None):
        self.s = settings
        self._breaker = CircuitBreaker(settings.failover_cooldown_s)
        # role_events.RoleEvents (or None). The three membership writes below
        # publish through it after they succeed: every route that changes a
        # role's members goes through them, so the event cannot be forgotten.
        self._events = events

    def _role_event(self, etype: str, tenant: str, role: str, member: str = "") -> None:
        if self._events is not None:
            self._events.publish(etype, tenant, role, member)

    # ---- DN helpers (derived from the shared base-DN overrides) ----
    # Every uid is clean_uid()'d before it is used (decision 2): the directory
    # treats `bob ` and ` bob` as `bob`, so the DN, the filters and the uid
    # attribute written here do too.
    def user_dn(self, uid: str) -> str:
        return f"uid={_escape_dn(clean_uid(uid))},{self.s.ldap_user_base}"

    def tenant_dn(self, tenant: str) -> str:
        return f"ou={_escape_dn(tenant)},{self.s.ldap_tenant_base}"

    def role_dn(self, tenant: str, role: str) -> str:
        return f"cn={_escape_dn(role)},{self.tenant_dn(tenant)}"

    def admin_group_dn(self, tenant: str) -> str:
        return self.role_dn(tenant, "administrators")

    # ---- connection strategy (§1.1) ----
    def _endpoints(self, write: bool) -> list[str]:
        master = self.s.ldap_endpoint
        if write:
            if self.s.ldap_replicated and self._breaker.is_degraded():
                raise MasterUnavailable("LDAP master unavailable (failover cooldown)")
            return [master]
        if not self.s.ldap_replicated:
            return [master]
        replica = self.s.ldap_endpoint_replica
        return [master, replica] if self._breaker.should_try_primary() else [replica, master]

    def _open(self, write: bool):
        if ldap3 is None:  # pragma: no cover
            raise RuntimeError("ldap3 is not installed")
        last: Optional[Exception] = None
        for url in self._endpoints(write):
            is_master = url == self.s.ldap_endpoint
            try:
                conn = ldap3.Connection(
                    ldap3.Server(url, get_info=ldap3.NONE, connect_timeout=5),
                    user=self.s.ldap_bind_dn, password=self.s.ldap_bind_password,
                    auto_bind=True, receive_timeout=10,
                )
                if is_master:
                    self._breaker.reset()
                return conn
            except LDAPException as e:  # includes socket-open + bind errors
                last = e
                if is_master:
                    self._breaker.trip()
        if write:
            raise MasterUnavailable(f"LDAP master unavailable: {last}")
        raise RuntimeError(f"LDAP unavailable: {last}")

    @contextmanager
    def _session(self, write: bool) -> Iterator["ldap3.Connection"]:
        conn = self._open(write)
        try:
            yield conn
        finally:
            try:
                conn.unbind()
            except Exception:
                pass

    @staticmethod
    def _ok(conn, ok: bool) -> None:
        if not ok:
            raise LdapError(getattr(conn, "result", None))

    def ping_master(self) -> bool:
        """Cheap reachability probe of the writable master, for ``/readyz`` (§1.1).
        Binds the service account; does not affect the failover breaker."""
        if ldap3 is None:  # pragma: no cover
            return False
        try:
            c = ldap3.Connection(
                ldap3.Server(self.s.ldap_endpoint, get_info=ldap3.NONE, connect_timeout=3),
                user=self.s.ldap_bind_dn, password=self.s.ldap_bind_password,
                auto_bind=True, receive_timeout=5,
            )
            c.unbind()
            return True
        except Exception:
            return False

    def _bind_as(self, dn: str, password: str) -> bool:
        """Verify a user's password by binding as them (change-password §5.3)."""
        if ldap3 is None or not password:  # pragma: no cover
            return False
        try:
            c = ldap3.Connection(
                ldap3.Server(self.s.ldap_endpoint, get_info=ldap3.NONE, connect_timeout=5),
                user=dn, password=password, auto_bind=True, receive_timeout=10,
            )
            c.unbind()
            return True
        except LDAPException:
            return False

    # ---- authorization support (§2, §5-B) ----
    def is_tenant_admin(self, uid: str, tenant: str) -> bool:
        return self._is_member(self.admin_group_dn(tenant), self.user_dn(uid))

    def _is_member(self, group_dn: str, user_dn: str) -> bool:
        with self._session(False) as c:
            found = c.search(group_dn, f"(member={escape_filter_chars(user_dn)})",
                             search_scope=BASE, attributes=[])
            return bool(found) and len(c.entries) > 0

    def is_tenant_member(self, uid: str, tenant: str) -> bool:
        user_dn = escape_filter_chars(self.user_dn(uid))
        with self._session(False) as c:
            found = c.search(self.tenant_dn(tenant),
                             f"(&(objectClass=groupOfNames)(member={user_dn}))",
                             search_scope=SUBTREE, attributes=[])
            return bool(found) and len(c.entries) > 0

    # ---- users (global) ----
    def find_users(self, query: str, limit: int = 20) -> list[LdapUser]:
        q = escape_filter_chars(clean_uid(query) or "")
        filt = f"(&(objectClass=inetOrgPerson)(|(uid={q})(uid={q}*)(mail={q})(mail={q}*)(cn={q}*)))"
        with self._session(False) as c:
            c.search(self.s.ldap_user_base, filt, search_scope=SUBTREE,
                     attributes=["uid", "mail", "cn", "displayName"], size_limit=limit)
            return [self._to_user(e) for e in c.entries]

    def get_user(self, uid: str) -> Optional[LdapUser]:
        q = escape_filter_chars(clean_uid(uid) or "")
        attrs = ["uid", "mail", "cn", "displayName", "givenName", "sn", self.s.ldap_avatar_attr]
        with self._session(False) as c:
            c.search(self.s.ldap_user_base, f"(&(objectClass=inetOrgPerson)(|(uid={q})(mail={q})))",
                     search_scope=SUBTREE, attributes=attrs)
            if not c.entries:
                return None
            return self._to_user(c.entries[0])

    def is_service_account(self, uid: str) -> bool:
        """True when ``uid`` names an entry (by uid or mail) under the service
        base — the background workers' accounts, which live outside the user base
        and so are invisible to :meth:`get_user`. Any object class: what makes it
        a service account is where it lives."""
        name = (uid or "").strip()
        if not name:
            return False
        q = escape_filter_chars(name)
        with self._session(False) as c:
            c.search(self.s.service_base, f"(|(uid={q})(mail={q}))",
                     search_scope=SUBTREE, attributes=["uid"])
            return bool(c.entries)

    def is_pending_invite(self, uid: str) -> bool:
        """True when the account has NO password yet — the pending-invite state.

        An invited account is created without ``userPassword`` and gains one only
        when the invite (or a reset) is accepted. Asked as a NEGATED presence
        filter so the answer fails CLOSED: if the bind cannot see
        ``userPassword``, ``(!(userPassword=*))`` evaluates Undefined, nothing
        matches, and the account reads as having a password — so a set-password
        link is withheld, never sent to an account that may already have one.
        The hash itself is never requested.
        """
        q = escape_filter_chars(clean_uid(uid) or "")
        with self._session(False) as c:
            c.search(self.s.ldap_user_base,
                     f"(&(objectClass=inetOrgPerson)(|(uid={q})(mail={q}))(!(userPassword=*)))",
                     search_scope=SUBTREE, attributes=["uid"])
            return bool(c.entries)

    def _to_user(self, entry) -> LdapUser:
        def val(attr: str) -> str:
            v = entry[attr].value if attr in entry else None
            if isinstance(v, (list, tuple)):
                v = v[0] if v else None
            return str(v) if v is not None else ""
        uid = val("uid") or val("mail")
        return LdapUser(
            uid=uid, email=val("mail") or uid,
            display_name=val("displayName") or val("cn"),
            given_name=val("givenName"), surname=val("sn"),
            avatar_url=val(self.s.ldap_avatar_attr),
            # The entry's real DN — a directory entry created outside this service
            # may not use uid= as its RDN, so deletes go by what LDAP reports
            # rather than by a DN we reconstruct.
            dn=str(entry.entry_dn),
        )

    def _fetch_users(self, conn, uids: list[str], chunk: int = 40) -> dict[str, LdapUser]:
        """Resolve many uids in one open session, batched into OR-filters. The
        roster would otherwise open a fresh connection per member."""
        attrs = ["uid", "mail", "cn", "displayName", "givenName", "sn", self.s.ldap_avatar_attr]
        out: dict[str, LdapUser] = {}
        for i in range(0, len(uids), chunk):
            clauses = "".join(f"(uid={escape_filter_chars(clean_uid(u))})" for u in uids[i:i + chunk])
            conn.search(self.s.ldap_user_base, f"(&(objectClass=inetOrgPerson)(|{clauses}))",
                        search_scope=SUBTREE, attributes=attrs)
            for e in conn.entries:
                u = self._to_user(e)
                out[u["uid"].lower()] = u
        return out

    def create_user(self, uid: str, email: str, display_name: str) -> None:
        uid = clean_uid(uid)
        parts = (display_name or "").split()
        sn = parts[-1] if parts else uid
        attrs = {"cn": display_name or uid, "sn": sn, "uid": uid, "mail": email}
        if display_name:
            attrs["displayName"] = display_name
        with self._session(True) as c:
            self._ok(c, c.add(self.user_dn(uid), USER_OBJECT_CLASSES, attrs))

    def set_password(self, uid: str, password: str) -> None:
        with self._session(True) as c:
            self._ok(c, c.extend.standard.modify_password(user=self.user_dn(uid), new_password=password))

    def update_profile(self, uid: str, **fields) -> None:
        attr_map = {
            "display_name": ["displayName", "cn"],
            "given_name": ["givenName"],
            "surname": ["sn"],
            "avatar_url": [self.s.ldap_avatar_attr],
        }
        changes: dict[str, list] = {}
        for key, value in fields.items():
            for attr in attr_map.get(key, []):
                changes[attr] = [(MODIFY_REPLACE, [value] if value else [])]
        if not changes:
            return
        with self._session(True) as c:
            self._ok(c, c.modify(self.user_dn(uid), changes))

    # ---- roles / groups (per tenant) ----
    def list_roles(self, tenant: str) -> list[LdapRole]:
        with self._session(False) as c:
            c.search(self.tenant_dn(tenant), "(objectClass=groupOfNames)",
                     search_scope=LEVEL, attributes=["cn", "member"])
            roles = []
            for e in c.entries:
                members = list(e["member"].values) if "member" in e else []
                real = [m for m in members if not self._is_placeholder(m)]
                roles.append(LdapRole(name=str(e["cn"].value), dn=str(e.entry_dn),
                                      member_count=len(real)))
            return roles

    def create_role(self, tenant: str, name: str) -> None:
        # groupOfNames requires ≥1 member; seed with the service bind DN as a benign
        # placeholder (filtered from member listings, keeps the group valid when the
        # last real member is removed).
        with self._session(True) as c:
            self._ok(c, c.add(self.role_dn(tenant, name), GROUP_OBJECT_CLASSES,
                              {"cn": name, "member": [self.s.ldap_bind_dn]}))

    def delete_role(self, tenant: str, name: str) -> None:
        with self._session(True) as c:
            self._ok(c, c.delete(self.role_dn(tenant, name)))
        self._role_event(role_events.DELETED, tenant, name)

    def list_members(self, tenant: str, role: str) -> list[str]:
        with self._session(False) as c:
            found = c.search(self.role_dn(tenant, role), "(objectClass=groupOfNames)",
                             search_scope=BASE, attributes=["member"])
            if not found or not c.entries:
                raise LdapError({"description": "noSuchObject", "message": "role not found"})
            members = list(c.entries[0]["member"].values) if "member" in c.entries[0] else []
            return [_uid_from_dn(m) for m in members if not self._is_placeholder(m)]

    def add_member(self, tenant: str, role: str, uid: str) -> None:
        with self._session(True) as c:
            self._ok(c, c.modify(self.role_dn(tenant, role),
                                 {"member": [(MODIFY_ADD, [self.user_dn(uid)])]}))
        self._role_event(role_events.ASSIGNED, tenant, role, clean_uid(uid))

    def remove_member(self, tenant: str, role: str, uid: str) -> None:
        with self._session(True) as c:
            self._ok(c, c.modify(self.role_dn(tenant, role),
                                 {"member": [(MODIFY_DELETE, [self.user_dn(uid)])]}))
        self._role_event(role_events.MEMBER_REMOVED, tenant, role, clean_uid(uid))

    def list_tenant_users(self, tenant: str) -> list[LdapUser]:
        """Every user holding at least one role in this tenant, each carrying the
        roles they hold here. This is the tenant's own membership, not the global
        directory §6 refuses to enumerate — a tenant admin already learns exactly
        this by walking their roles one at a time.

        A member DN with no matching entry (a user deleted out from under the
        group) is kept as a uid-only stub so it stays visible and removable
        instead of silently vanishing from the roster.

        Only members under ``ldap_user_base`` are users. The background workers
        (svc-*, in ``ou=services``) hold the tenant's file_services role and are
        members of its group, but they are infrastructure, not people a tenant
        administrator manages — and since their entries are not under the user
        base they would otherwise appear as orphaned stubs.
        """
        with self._session(False) as c:
            c.search(self.tenant_dn(tenant), "(objectClass=groupOfNames)",
                     search_scope=LEVEL, attributes=["cn", "member"])
            roles_by_uid: dict[str, list[str]] = {}
            for e in c.entries:
                role = str(e["cn"].value)
                members = list(e["member"].values) if "member" in e else []
                for m in members:
                    if self._is_placeholder(m) or not _dn_under(m, self.s.ldap_user_base):
                        continue
                    roles_by_uid.setdefault(_uid_from_dn(m), []).append(role)
            entries = self._fetch_users(c, list(roles_by_uid))
        out = []
        for uid, roles in roles_by_uid.items():
            u = LdapUser(entries.get(uid.lower()) or LdapUser(uid=uid, email=uid, display_name="",
                                                             given_name="", surname="",
                                                             avatar_url="", dn=""))
            u["roles"] = sorted(roles)
            u["orphaned"] = not u.get("dn")
            out.append(u)
        return sorted(out, key=lambda u: ((u.get("display_name") or u["uid"]).lower(), u["uid"]))

    def user_roles(self, tenant: str, uid: str) -> list[str]:
        """The roles this user holds in one tenant."""
        user_dn = escape_filter_chars(self.user_dn(uid))
        with self._session(False) as c:
            c.search(self.tenant_dn(tenant),
                     f"(&(objectClass=groupOfNames)(member={user_dn}))",
                     search_scope=LEVEL, attributes=["cn"])
            return sorted(str(e["cn"].value) for e in c.entries)

    def user_tenants(self, uid: str) -> list[str]:
        """Every tenant ou in which this user holds a role. Users are global, so
        this is what tells a tenant admin whether deleting the account would take
        it away from somebody else."""
        user_dn = escape_filter_chars(self.user_dn(uid))
        with self._session(False) as c:
            c.search(self.s.ldap_tenant_base,
                     f"(&(objectClass=groupOfNames)(member={user_dn}))",
                     search_scope=SUBTREE, attributes=[])
            return sorted({t for t in (_tenant_from_role_dn(str(e.entry_dn)) for e in c.entries) if t})

    def _is_placeholder(self, dn: str) -> bool:
        return _dn_eq(dn, self.s.ldap_bind_dn)


# ---- DN utilities ----
def _escape_dn(v: str) -> str:
    """RFC 4514 §2.4 value escaping: the special characters anywhere, plus a
    leading space or '#' and a trailing space. An unescaped leading '#' is parsed
    as a hex BER value (invalidDNSyntax); an unescaped edge space is not even part
    of the value. NOTE: escaping makes the DN well-formed, but it does NOT make
    `uid=bob\\ ` a different entry from `uid=bob` — the directory's uid matching
    rule ignores insignificant spaces (measured on the dev OpenLDAP, 2026-12-30).
    So uids are clean_uid()'d before they reach here (decision 2, 2026-12-30);
    the escaping stays for every other value and as the RFC 4514 guarantee."""
    v = v or ""
    out = []
    last = len(v) - 1
    for i, ch in enumerate(v):
        if (ch in ',+"\\<>;=' or ch == "\x00"
                or (i == 0 and ch in " #") or (i == last and ch == " ")):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _strip_rdn(p: str) -> str:
    """Strip insignificant whitespace around an RDN, keeping an ESCAPED trailing
    space (`uid=bob\\ `) — a plain strip() turned it into a dangling backslash."""
    p = p.lstrip()
    s = p.rstrip()
    if len(s) < len(p):
        bs = len(s) - len(s.rstrip("\\"))
        if bs % 2:
            s += " "
    return s


def _split_dn(dn: str) -> list[str]:
    """Split a DN on its *unescaped* commas, so ``uid=a\\,b,ou=...`` stays one RDN."""
    parts: list[str] = []
    cur: list[str] = []
    esc = False
    for ch in dn or "":
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            cur.append(ch)
            esc = True
        elif ch == ",":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [q for q in (_strip_rdn(p) for p in parts) if q]


def _unescape_dn(v: str) -> str:
    out: list[str] = []
    esc = False
    for ch in v or "":
        if esc:
            out.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        else:
            out.append(ch)
    return "".join(out)


def _uid_from_dn(dn: str) -> str:
    parts = _split_dn(dn)
    if not parts:
        return dn
    rdn = parts[0]
    if "=" in rdn:
        # Unescape: the value round-trips straight back into user_dn(), which
        # re-escapes it.
        return _unescape_dn(rdn.split("=", 1)[1])
    return dn


def _tenant_from_role_dn(dn: str) -> str:
    """``cn=<role>,ou=<tenant>,<tenant_base>`` -> ``<tenant>``."""
    for rdn in _split_dn(dn)[1:]:
        key, _, value = rdn.partition("=")
        if key.strip().lower() == "ou":
            return _unescape_dn(_strip_rdn(value))
    return ""


def _dn_eq(a: str, b: str) -> bool:
    return (a or "").strip().lower() == (b or "").strip().lower()


def _dn_under(dn: str, base: str) -> bool:
    """Whether ``dn`` is an entry strictly below ``base`` (RDN-wise, case-insensitive)."""
    norm = lambda d: [r.strip().lower().replace(" ", "") for r in _split_dn(d or "")]
    child, parent = norm(dn), norm(base)
    return bool(parent) and len(child) > len(parent) and child[-len(parent):] == parent
