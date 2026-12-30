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

"""Seeded fuzz: reserved roles are never conferred or administered, whatever
spelling they arrive in, and token claims never attest a tenant they do not name.

The oracles here are written from the policy (PLAN_security_and_function_gaps.md
S1/S12), not copied from the code: a name is reserved when, compared the way LDAP
compares a cn (case- and whitespace-insensitive), it starts with ``system_`` or
is one of the core-only roles.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

import _fuzz
from ldap_manager import tenant_access
from test_role_name_policy import TENANT, env  # noqa: F401  (pytest fixture)

N = _fuzz.iterations()
CORE_ONLY = ("tenant_admin", "erasure_admin", "accountability_reader")
WS = [" ", "\t", "\n", "\r", "\x0b", "\x0c", " ", "　"]


def _random_case(r, s: str) -> str:
    return "".join(ch.upper() if r.random() < 0.5 else ch.lower() for ch in s)


def _reserved_variant(r) -> str:
    base = r.choice([*CORE_ONLY, "system_admin", "system_owner", "system_observer",
                     "system_" + "".join(r.choice("abcxyz_09") for _ in range(r.randint(0, 6)))])
    v = _random_case(r, base)
    v = "".join(r.choice(WS) for _ in range(r.randint(0, 3))) + v
    v += "".join(r.choice(WS) for _ in range(r.randint(0, 3)))
    return v


def _oracle_reserved(name) -> bool:
    n = " ".join(str(name or "").split()).casefold()
    return bool(n) and (n.startswith("system_") or n in CORE_ONLY)


def test_fuzz_every_spelling_of_a_reserved_name_is_reserved():
    r, s = _fuzz.rng("reserved_variants")
    for i in range(N):
        v = _reserved_variant(r)
        assert tenant_access.is_reserved_role_name(v), _fuzz.tag(s, i, v)
        assert tenant_access.strip_reserved_roles(["users", v, "editors"]) == ["users", "editors"], \
            _fuzz.tag(s, i, v)


def test_fuzz_reserved_check_matches_the_policy_for_arbitrary_input():
    r, s = _fuzz.rng("reserved_arbitrary")
    cases = [_fuzz.hostile_str(r) for _ in range(N)] + list(_fuzz.ODD) + _fuzz.WRONG_TYPES
    for i, v in enumerate(cases):
        got = tenant_access.is_reserved_role_name(v)
        assert isinstance(got, bool), _fuzz.tag(s, i, v)
        assert got == _oracle_reserved(v), _fuzz.tag(s, i, v)


class _Entry:
    def __init__(self, cn):
        self.cn = cn


class _Conn:
    def __init__(self, cns):
        self.cns = cns
        self.entries = []

    def search(self, *a, **k):
        self.entries = [_Entry(c) for c in self.cns]
        return True


def test_fuzz_roles_in_tenant_never_confers_a_reserved_role():
    r, s = _fuzz.rng("roles_in_tenant_cns")
    cfg = type("C", (), {"ldap_tenant_base": "ou=tenants,dc=x"})()
    pool = ["users", "editors", "administrators", "erasure_admins", "file_services"]
    for i in range(N):
        cns = [r.choice([_reserved_variant(r), r.choice(pool), _fuzz.hostile_str(r, 12)])
               for _ in range(r.randint(0, 8))]
        roles = tenant_access.roles_in_tenant(_Conn(cns), cfg, "uid=a", "alpha")
        t = _fuzz.tag(s, i, cns)
        assert not any(_oracle_reserved(x) and x != "tenant_admin" for x in roles), t
        assert len(roles) == len(set(roles)), t                     # no duplicates
        assert ("tenant_admin" in roles) == ("administrators" in cns), t
        assert "system_admin" not in roles, t
        assert all(x in cns or x == "tenant_admin" for x in roles), t   # nothing invented


def _random_claims(r):
    tenants = [r.choice(["alpha", "beta", "default", "", _fuzz.hostile_str(r, 10)])
               for _ in range(r.randint(0, 4))]
    roll = r.random()
    if roll < 0.7:
        roles = {t: [r.choice(["users", "editors", _reserved_variant(r), _fuzz.hostile_str(r, 10)])
                     for _ in range(r.randint(0, 4))] for t in tenants}
    else:
        roles = r.choice([None, [], ["system_admin"], "system_admin", 0])
    claims = {"roles": roles}
    if r.random() < 0.9:
        claims["sub"] = r.choice(["alice", "bob@x", _fuzz.hostile_str(r, 20)])
    if r.random() < 0.5:
        claims["tenant"] = r.choice(tenants or ["alpha"])
    return claims


def test_fuzz_scope_claims_to_tenant_attests_only_named_tenants():
    r, s = _fuzz.rng("scope_claims")
    for i in range(N):
        claims = _random_claims(r)
        tenant = r.choice(["alpha", "beta", "", "ALPHA", "alpha ", _fuzz.hostile_str(r, 10)])
        got = tenant_access.scope_claims_to_tenant(claims, tenant)
        t = _fuzz.tag(s, i, (claims, tenant))
        if not claims.get("sub"):
            assert got is None, t
            continue
        active = tenant or claims.get("tenant") or "default"
        if isinstance(claims["roles"], dict):
            if active not in claims["roles"]:
                assert got is None, t                    # not a member: refused, not []
                continue
            user, roles = got
            assert user == claims["sub"], t
            assert not any(_oracle_reserved(x) for x in roles), t
            assert all(x in (claims["roles"][active] or []) for x in roles), t
        else:
            assert got == (claims["sub"], []), t          # not a bridge session: no roles


# ------------------------------ the HTTP door ---------------------------------

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.\-]*")


def _send(c, method, url, body):
    """JSON with ASCII escapes, so lone surrogates reach the server as typed
    (httpx's own encoder refuses them before the request is made)."""
    return c.request(method, url, content=json.dumps(body, ensure_ascii=True),
                     headers={"Content-Type": "application/json"})


def _creatable(name) -> bool:
    return (isinstance(name, str) and 1 <= len(name) <= 64 and name.isascii()
            and bool(_NAME_RE.fullmatch(name))
            and not _oracle_reserved(name)
            and " ".join(name.split()).casefold() != "file_services")


def _has_surrogate(v) -> bool:
    """Input the 422 echo cannot encode: a lone surrogate, or a non-finite float
    (Python's json accepts the non-standard NaN/Infinity literals)."""
    if isinstance(v, float):
        return v != v or v in (float("inf"), float("-inf"))
    return isinstance(v, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in v)


def test_fuzz_create_role_admits_exactly_the_policy(env):  # noqa: F811
    c, svc = env
    c = TestClient(c.app, raise_server_exceptions=False)
    r, s = _fuzz.rng("create_role")
    for i in range(N):
        roll = r.random()
        if roll < 0.3:
            name = _reserved_variant(r)
        elif roll < 0.4:
            name = r.choice(_fuzz.WRONG_TYPES + [_fuzz.nested(60)])
        elif roll < 0.6:
            name = "".join(r.choice("abcXYZ019 _.-") for _ in range(r.randint(0, 70)))
        else:
            name = _fuzz.hostile_str(r)
        svc.audit.events.clear()
        svc.ldap.create_role.reset_mock()
        resp = _send(c, "POST", "/v1/admin/roles", {"name": name})
        t = _fuzz.tag(s, i, name) + f" -> {resp.status_code} {resp.text[:120]}"
        if _has_surrogate(name):
            # Known bug, pinned strictly below: the 422 echoes the input and the
            # response encoder raises, so this is a 500. What must still hold is
            # that nothing was written.
            assert resp.status_code != 201, t
            svc.ldap.create_role.assert_not_called()
            assert svc.audit.events == [], t
        elif _creatable(name):
            assert resp.status_code == 201, t
            svc.ldap.create_role.assert_called_once_with(TENANT, name)
        else:
            assert resp.status_code in (400, 422), t
            svc.ldap.create_role.assert_not_called()
            assert svc.audit.events == [], t


def test_fuzz_member_routes_refuse_every_reserved_spelling(env):  # noqa: F811
    c, svc = env
    r, s = _fuzz.rng("member_routes")
    writes = ("add_member", "remove_member", "delete_role")
    for i in range(N):
        name = _reserved_variant(r).strip() or "system_admin"   # a path segment cannot be blank
        if r.random() < 0.3:
            name = "file_services".upper() if r.random() < 0.5 else "File_Services"
        p = quote(name, safe="")
        for m in writes:
            getattr(svc.ldap, m).reset_mock()
        svc.audit.events.clear()
        responses = [
            _send(c, "POST", f"/v1/admin/roles/{p}/members", {"uid": "ann@acme.test"}),
            c.delete(f"/v1/admin/roles/{p}/members/ann%40acme.test"),
            c.delete(f"/v1/admin/roles/{p}"),
            _send(c, "PUT", "/v1/admin/users/ann%40acme.test/roles", {"roles": ["editors", name]}),
        ]
        t = _fuzz.tag(s, i, name)
        assert [x.status_code for x in responses] == [400] * 4, \
            t + f" {[(x.status_code, x.text[:80]) for x in responses]}"
        for m in writes:
            getattr(svc.ldap, m).assert_not_called()
        assert svc.audit.events == [], t


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: a JSON body carrying a lone surrogate (\\ud800) that fails "
    "validation is answered 500, not 422 - FastAPI echoes the input in the 422 "
    "body and the response encoder cannot encode it (same for a NaN/Infinity "
    "literal). Affects every JSON route."))
def test_a_lone_surrogate_in_a_json_body_is_a_clean_422(env):  # noqa: F811
    c, svc = env
    c = TestClient(c.app, raise_server_exceptions=False)
    resp = _send(c, "POST", "/v1/admin/roles", {"name": "a" * 65 + "\ud800"})
    svc.ldap.create_role.assert_not_called()
    assert resp.status_code in (400, 422), resp.status_code


@pytest.mark.xfail(strict=True, reason="PRODUCT BUG: same 422-echo 500 for a NaN literal")
def test_a_nan_literal_in_a_json_body_is_a_clean_422(env):  # noqa: F811
    c, svc = env
    c = TestClient(c.app, raise_server_exceptions=False)
    resp = c.post("/v1/admin/roles", content='{"name": NaN}',
                  headers={"Content-Type": "application/json"})
    svc.ldap.create_role.assert_not_called()
    assert resp.status_code in (400, 422), resp.status_code
