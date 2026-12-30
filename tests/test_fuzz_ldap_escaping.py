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

"""Seeded fuzz: nothing a caller types becomes LDAP filter or DN syntax.

The property is structural, not "did not throw": for any input, the filter a
method sends has exactly the parentheses and wildcards of its template (those
characters can only appear escaped as ``\\hh`` once escaped), and escaping is
reversible, so no information is lost or reinterpreted. See
memory ldap-filter-injection: ``testuser*`` once signed in as itself.
"""
from __future__ import annotations

import re
from contextlib import contextmanager

import pytest

import _fuzz
from ldap_manager import tenant_access
from ldap_manager.config import Settings
from ldap_manager.ldap_client import (LdapClient, _escape_dn, _split_dn,
                                      _tenant_from_role_dn, _uid_from_dn)

N = _fuzz.iterations()
_HEX_ESC = re.compile(r"\\([0-9a-f]{2})")


def _unescape_filter(v: str) -> str:
    return _HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), v)


def test_fuzz_escape_filter_value_is_total_and_reversible():
    r, s = _fuzz.rng("escape_filter_value")
    cases = [_fuzz.hostile_str(r) for _ in range(N)] + list(_fuzz.ODD) + _fuzz.WRONG_TYPES
    for i, v in enumerate(cases):
        out = tenant_access.escape_filter_value(v)
        t = _fuzz.tag(s, i, v)
        assert isinstance(out, str), t
        # no raw special survives: every one is inside a \hh escape
        assert not any(ch in out for ch in "*()\x00"), t
        assert "\\" not in _HEX_ESC.sub("", out), t
        assert _unescape_filter(out) == str(v), t


class _Conn:
    def __init__(self):
        self.calls = []
        self.entries = []

    def search(self, base, filt, **kw):
        self.calls.append((base, filt))
        self.entries = []
        return False


def _client():
    c = LdapClient(Settings(ldap_endpoint="ldap://m:389", ldap_user_base="ou=people,dc=x",
                            ldap_tenant_base="ou=tenants,dc=x", ldap_domain="dc=x"))
    conn = _Conn()
    c._session = contextmanager(lambda write: (yield conn))
    return c, conn


_METHODS = [
    ("get_user", lambda c, v: c.get_user(v)),
    ("find_users", lambda c, v: c.find_users(v)),
    ("is_pending_invite", lambda c, v: c.is_pending_invite(v)),
    ("is_service_account", lambda c, v: c.is_service_account(v)),
    ("is_tenant_member", lambda c, v: c.is_tenant_member(v, "acme")),
    ("is_tenant_admin", lambda c, v: c.is_tenant_admin(v, "acme")),
    ("user_roles", lambda c, v: c.user_roles("acme", v)),
    ("user_tenants", lambda c, v: c.user_tenants(v)),
]


def _shape(filt: str) -> tuple[int, int, int]:
    return filt.count("("), filt.count(")"), filt.count("*")


@pytest.mark.parametrize("name,call", _METHODS, ids=[m[0] for m in _METHODS])
def test_fuzz_ldap_client_filters_keep_their_template_shape(name, call):
    c, conn = _client()
    call(c, "benign")
    assert conn.calls, f"{name} made no search"
    want = _shape(conn.calls[-1][1])
    r, s = _fuzz.rng(f"filter:{name}")
    for i in range(N):
        v = _fuzz.hostile_str(r)
        if not v.strip() and name == "is_service_account":
            continue          # a blank name asks nothing (pinned in test_ldap_client)
        conn.calls.clear()
        call(c, v)
        t = _fuzz.tag(s, i, v)
        assert conn.calls, t
        assert _shape(conn.calls[-1][1]) == want, f"{name} filter reshaped {t}: {conn.calls[-1][1][:200]!r}"


def test_fuzz_tenant_role_search_keeps_its_shape():
    r, s = _fuzz.rng("roles_in_tenant")
    cfg = type("C", (), {"ldap_tenant_base": "ou=tenants,dc=x"})()
    for i in range(N):
        dn = _fuzz.hostile_str(r)
        conn = _Conn()
        tenant_access.roles_in_tenant(conn, cfg, dn, "alpha")
        t = _fuzz.tag(s, i, dn)
        assert len(conn.calls) == 1, t
        assert _shape(conn.calls[0][1]) == (3, 3, 0), t


def test_fuzz_dn_round_trip():
    """A uid survives the trip into a DN and back, and occupies exactly one RDN —
    a ``,`` / ``+`` / ``=`` in it can never add or reshape an RDN."""
    c, _ = _client()
    r, s = _fuzz.rng("dn_round_trip")
    base_parts = len(_split_dn(c.s.ldap_user_base))
    for i in range(N):
        uid = _fuzz.hostile_str(r)
        if r.random() < 0.3:      # decision 2: edge whitespace of every kind
            uid = r.choice([" ", "\t", "\n", "  ", "\u3000", "\r\n"]) + uid + r.choice(["", " ", "\t", "\n "])
        # Decision 2 (2026-12-30): the uid is stripped before it is used, so the
        # DN carries uid.strip() -- edge whitespace of any kind never reaches it.
        # (A leading '#' and the specials are still escaped, RFC 4514.)
        dn = c.user_dn(uid)
        t = _fuzz.tag(s, i, uid)
        assert len(_split_dn(dn)) == base_parts + 1, t
        assert _uid_from_dn(dn) == uid.strip(), t
        assert c.user_dn(_uid_from_dn(dn)) == dn, t
        assert dn == c.user_dn(uid.strip()), t


def test_fuzz_tenant_from_role_dn_round_trip():
    c, _ = _client()
    r, s = _fuzz.rng("tenant_dn_round_trip")
    for i in range(N):
        tenant = _fuzz.hostile_str(r, 20)
        if not tenant or tenant.strip() != tenant.strip(" "):
            continue
        dn = c.role_dn(tenant, "editors")
        assert _tenant_from_role_dn(dn) == tenant, _fuzz.tag(s, i, tenant)


@pytest.mark.parametrize("raw,escaped", [
    ("bob ", "bob\\ "), (" bob", "\\ bob"), ("#bob", "\\#bob"), ("a#b", "a#b"),
    ("a b", "a b"), (" ", "\\ "), ("  ", "\\ \\ "),
])
def test_escape_dn_follows_rfc4514_for_edge_spaces_and_a_leading_hash(raw, escaped):
    """RFC 4514 §2.4: a leading space or '#' and a trailing space are escaped. (The
    directory still MATCHES `uid=bob\\ ` to bob's entry — the uid matching rule
    ignores insignificant spaces — so this is DN well-formedness, not isolation.)"""
    assert _escape_dn(raw) == escaped


@pytest.mark.parametrize("uid", ["bob ", " bob", "#bob", " ", "bob\\ ", "a, b ", "\tbob\n", " #bob "])
def test_an_edge_space_uid_is_the_stripped_uid_in_its_dn(uid):
    # Decision 2 (2026-12-30): `bob ` and ` bob` are `bob` -- the directory
    # already matched them to bob's entry; now the DN says so too.
    c, _ = _client()
    dn = c.user_dn(uid)
    assert dn == c.user_dn(uid.strip())
    assert len(_split_dn(dn)) == len(_split_dn(c.s.ldap_user_base)) + 1
    assert _uid_from_dn(dn) == uid.strip()
    assert c.user_dn(_uid_from_dn(dn)) == dn


def test_escape_dn_escapes_every_rdn_separator():
    for ch in ',+"\\<>;=\x00':
        assert _escape_dn(f"a{ch}b") == f"a\\{ch}b"
