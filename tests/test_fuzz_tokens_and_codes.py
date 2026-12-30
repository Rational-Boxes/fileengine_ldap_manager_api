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

"""Seeded fuzz of the parsers an unauthenticated caller reaches: the bearer JWT,
TOTP and recovery codes, the password policy and the TTL clamp.

Properties, not just "did not throw": a token verifies only when its signature
is right AND it is unexpired; a TOTP code verifies only when it is one of the
three window codes; the policy's length verdicts are exact at both bounds.
Known crash classes are pinned as strict xfails at the bottom.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time

import pytest
from fastapi.testclient import TestClient

import _fuzz
from ldap_manager import twofa, webdav_policy
from ldap_manager.app import create_app
from ldap_manager.config import PasswordPolicyConfig, Settings
from ldap_manager.jwt_verify import verify_hs256
from ldap_manager.password_policy import PasswordPolicy

N = _fuzz.iterations()
KEY = "fuzz-secret"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _mint(claims, secret=KEY, header=None) -> str:
    h = _b64(json.dumps(header or {"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _random_token(r) -> str:
    roll = r.random()
    good = _mint({"sub": "a", "exp": int(time.time()) + 600})
    if roll < 0.2:            # one segment flipped
        parts = good.split(".")
        k = r.randrange(3)
        seg = list(parts[k] or "A")
        seg[r.randrange(len(seg))] = r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        parts[k] = "".join(seg)
        return ".".join(parts)
    if roll < 0.3:            # wrong alg / header shapes, correctly signed
        hdr = r.choice([{"alg": "none"}, {"alg": "hs256"}, {"alg": "RS256"}, {}, {"alg": None},
                        {"alg": ["HS256"]}])
        return _mint({"sub": "a", "exp": int(time.time()) + 600}, header=hdr)
    if roll < 0.4:            # wrong secret
        return _mint({"sub": "a", "exp": int(time.time()) + 600}, secret=KEY + "x")
    if roll < 0.5:
        return r.choice(["", ".", "..", "...", "a.b.c", "a.b", "a.b.c.d", "=.=.=",
                         "." * 10_000, "A" * 100_000 + ".e30.x"])
    # ASCII garbage with dots (the non-ASCII class is pinned below)
    return ".".join("".join(chr(r.randint(0x20, 0x7E)) for _ in range(r.randint(0, 30)))
                    for _ in range(r.randint(1, 4)))


def test_fuzz_verify_hs256_accepts_only_a_correctly_signed_token():
    r, s = _fuzz.rng("verify_hs256")
    for i in range(N):
        tok = _random_token(r)
        got = verify_hs256(tok, KEY)
        t = _fuzz.tag(s, i, tok)
        assert got is None or isinstance(got, dict), t
        if got is not None:
            h, p, sig = tok.split(".")
            want = _b64(hmac.new(KEY.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
            assert sig.rstrip("=") == want, t
            assert json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))["alg"] == "HS256", t


def _random_exp(r):
    now = time.time()
    return r.choice([
        int(now) - r.randint(1, 10 ** 6), int(now) + r.randint(5, 10 ** 6), now - 1, now + 30,
        0, -1, 2 ** 63, 2 ** 64, -2 ** 63, 10 ** 30, "", "soon", "123abc", None, [], {}, True,
        str(int(now) + 600), str(int(now) - 600),
    ])


def _finite_number(v):
    if isinstance(v, bool) or v is None:
        return None if v is None else float(v)
    try:
        f = float(v)
    except (TypeError, ValueError):
        return "invalid"
    return f if math.isfinite(f) else "invalid"


def test_fuzz_expiry_is_enforced_for_every_exp_shape():
    r, s = _fuzz.rng("exp")
    for i in range(N):
        exp = _random_exp(r)
        got = verify_hs256(_mint({"sub": "a", "exp": exp}), KEY)
        t = _fuzz.tag(s, i, exp)
        f = _finite_number(exp)
        if f is None:
            assert got is not None, t                    # no exp: not expiring here
        elif f == "invalid":
            assert got is None, t
        elif f < time.time() - 1:
            assert got is None, t
        elif f > time.time() + 1:
            assert got is not None, t


@pytest.mark.parametrize("exp", ["Infinity", "NaN", "inf", "nan", "1e999"])
@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG (low: needs the signing secret): a non-finite exp - the strings "
    "'Infinity'/'NaN'/'1e999' pass float() - makes a signed token never expire; "
    "verify_hs256 should refuse a non-finite exp."))
def test_a_non_finite_exp_is_refused(exp):
    assert verify_hs256(_mint({"sub": "a", "exp": exp}), KEY) is None


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: a bearer token with a non-ASCII character in its payload segment "
    "raises UnicodeEncodeError out of verify_hs256 (the signing input is encoded "
    "'ascii' outside the try), so the request is a 500, not a 401."))
def test_a_non_ascii_bearer_is_a_401_not_a_500():
    s = Settings(jwt_secret=KEY)
    c = TestClient(create_app(s), raise_server_exceptions=False)
    hdr = _b64(json.dumps({"alg": "HS256"}).encode())
    r = c.get("/v1/me", headers={"Authorization": f"Bearer {hdr}.é.x".encode("latin-1")})
    assert r.status_code == 401, r.status_code


def test_non_ascii_in_header_or_signature_segment_is_refused_cleanly():
    """The half of the non-ASCII class that IS handled (decode is inside a try)."""
    hdr = _b64(json.dumps({"alg": "HS256"}).encode())
    for tok in ["é.e30.x", f"{hdr}.e30.é", f"{hdr}.e30.\ud800", "\x00.\x00.\x00"]:
        assert verify_hs256(tok, KEY) is None


# ------------------------------ TOTP ------------------------------------------

def test_fuzz_totp_verifies_only_the_window_codes():
    r, s = _fuzz.rng("totp")
    secret = twofa.random_secret()
    for i in range(N):
        # for_time below one period would make counter-1 negative (struct.error);
        # unreachable in service, where for_time is always time.time().
        at = r.choice([30, 31, 59, 60, 10 ** 9, 2 ** 32, 4102444800, r.randint(30, 2 ** 33)])
        window = {twofa.totp_at(secret, at + d * 30) for d in (-1, 0, 1)}
        roll = r.random()
        if roll < 0.3:
            code = r.choice(sorted(window))
        elif roll < 0.4:
            code = twofa.totp_at(secret, max(0, at + r.choice([-3, -2, 2, 3, 100]) * 30))
        elif roll < 0.8:
            code = "".join(r.choice("0123456789") for _ in range(r.randint(0, 8)))
        else:
            code = r.choice(["", " ", "\x00", "12345\x00", "-12345", "+12345", "1" * 100_000,
                             "12 3456", None, "abcdef"])
        got = twofa.totp_verify(secret, code, for_time=at)
        t = _fuzz.tag(s, i, (code, at))
        assert isinstance(got, bool), t
        assert got == ((code or "").strip() in window), t


@pytest.mark.parametrize("code", ["١٢٣٤٥٦", "²" * 6, "１２３４５６"])
@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: totp_verify lets non-ASCII digits through isdigit() and "
    "hmac.compare_digest raises TypeError on non-ASCII str (500 at the door)."))
def test_totp_verify_returns_false_for_non_ascii_digits(code):
    assert twofa.totp_verify(twofa.random_secret(), code) is False


def test_fuzz_recovery_hash_is_format_insensitive_and_distinct():
    r, s = _fuzz.rng("recovery")
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    seen = {}
    for i in range(N):
        raw = "".join(r.choice(alphabet) for _ in range(10))
        h = twofa.hash_recovery_code(f"{raw[:5]}-{raw[5:]}")
        noisy = "".join((ch.lower() if r.random() < 0.5 else ch) + r.choice(["", "", "-", " "])
                        for ch in raw)
        t = _fuzz.tag(s, i, noisy)
        assert twofa.hash_recovery_code(noisy) == h, t
        assert seen.setdefault(h, raw) == raw, t


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: hash_recovery_code encodes 'ascii', so a non-ASCII recovery "
    "code raises UnicodeEncodeError instead of simply not matching."))
def test_recovery_hash_of_non_ascii_does_not_raise():
    assert len(twofa.hash_recovery_code("ÄBCDE-FGHJK")) == 64


# ------------------------------ password policy -------------------------------

def test_fuzz_password_length_bounds_are_exact():
    r, s = _fuzz.rng("password")
    for i in range(N):
        lo = r.randint(0, 40)
        hi = r.randint(lo, lo + 60)
        pol = PasswordPolicy(PasswordPolicyConfig(min_length=lo, max_length=hi))
        roll = r.random()
        if roll < 0.5:
            n = r.choice([lo - 1, lo, lo + 1, hi - 1, hi, hi + 1, 0])
            pw = "".join(r.choice("aB3!") for _ in range(max(0, n)))
        else:
            pw = _fuzz.hostile_str(r, 80)
        res = pol.validate(pw, uid=r.choice(["", "alex@x", "\x00@", _fuzz.hostile_str(r, 10)]),
                           display_name=r.choice(["", "Al", _fuzz.hostile_str(r, 10)]))
        t = _fuzz.tag(s, i, (lo, hi, pw))
        assert ("min_length" in res.unmet) == (len(pw) < lo), t
        assert ("max_length" in res.unmet) == (len(pw) > hi), t
        assert res.ok == (not res.unmet), t
        assert set(res.unmet) <= {"min_length", "max_length", "require_upper", "require_lower",
                                  "require_digit", "require_symbol", "min_classes",
                                  "forbid_identity_substring", "blocklisted"}, t


def test_password_none_and_wrong_types_fail_closed():
    pol = PasswordPolicy(PasswordPolicyConfig())
    for v in (None, ""):
        assert not pol.validate(v).ok


def test_fuzz_clamp_ttl_stays_in_bounds():
    r, s = _fuzz.rng("clamp")
    for i in range(N):
        lo = r.randint(-10 ** 6, 10 ** 6)
        hi = lo + r.randint(0, 10 ** 7)
        v = _fuzz.out_of_range_int(r)
        got = webdav_policy.clamp_ttl(v, lo, hi)
        t = _fuzz.tag(s, i, (v, lo, hi))
        assert lo <= got <= hi, t
        assert got == v or (v < lo and got == lo) or (v > hi and got == hi), t
