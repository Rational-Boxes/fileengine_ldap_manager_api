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

"""Seeded, bounded random-input helpers for the fuzz tests (no dependencies).

  FUZZ_ITERATIONS  iterations per fuzz target (default 200)
  FUZZ_SEED        PRNG seed (default 20261230)

Every failure message carries ``seed=... i=...`` so a failure reproduces with
``FUZZ_SEED=<seed> pytest tests/test_fuzz_*.py``.
"""
from __future__ import annotations

import os
import random

DEFAULT_SEED = 20261230


def iterations(default: int = 200) -> int:
    try:
        return max(1, int(os.environ.get("FUZZ_ITERATIONS", default)))
    except ValueError:
        return default


def seed() -> int:
    try:
        return int(os.environ.get("FUZZ_SEED", DEFAULT_SEED))
    except ValueError:
        return DEFAULT_SEED


def rng(salt: str) -> tuple[random.Random, int]:
    """A PRNG per target, so adding a target never shifts another's sequence."""
    s = seed()
    return random.Random(f"{s}:{salt}"), s


def tag(s: int, i: int, value) -> str:
    v = repr(value)
    if len(v) > 300:
        v = v[:300] + f"...<{len(v)} chars>"
    return f"[FUZZ_SEED={s} i={i}] input={v}"


# LDAP filter specials, DN specials, separators, control and odd unicode.
FILTER_SPECIALS = "*()\\\x00"
DN_SPECIALS = ',+"\\<>;=#'
ODD = [
    "", " ", "\t", "\n", "\x00", "\x7f", "﻿", "​", "\ud800", "\udfff",
    "../", "..\\", "/etc/passwd", "%2e%2e%2f", "%00", "*", ")(", "(|(uid=*))",
    "ѕystem_admin",        # Cyrillic dze homoglyph for 's'
    "ſystem_admin",        # long s: casefolds to 's'
    "ＳＹＳＴＥＭ_ADMIN",          # fullwidth
    "SYSTEM_ADMİN",         # dotted capital I
    "١٢٣٤٥٦",   # Arabic-Indic digits
    "²" * 6,               # superscript two (isdigit() is True)
    "é", "日本", "😀",
]
ALPHABET = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            "@._- " + FILTER_SPECIALS + DN_SPECIALS)


def hostile_str(r: random.Random, max_len: int = 40) -> str:
    """A short random string biased towards syntax that matters, with the
    deliberately out-of-range cases (empty, huge, NUL, lone surrogates,
    traversal, homoglyphs) mixed in."""
    roll = r.random()
    if roll < 0.05:
        return ""
    if roll < 0.08:
        return r.choice(["a", "*", "\x00", "("]) * 100_000          # very long
    if roll < 0.25:
        return r.choice(ODD) + "".join(r.choice(ALPHABET) for _ in range(r.randint(0, 8)))
    if roll < 0.35:
        return "".join(chr(r.randint(0, 0x10FFFF)) for _ in range(r.randint(1, max_len)))
    return "".join(r.choice(ALPHABET) for _ in range(r.randint(1, max_len)))


def out_of_range_int(r: random.Random):
    return r.choice([0, -1, -2**31, 2**31, 2**63, 2**63 - 1, 2**64, -2**63 - 1,
                     10**30, r.randint(-10**6, 10**6)])


WRONG_TYPES = [None, [], ["x"], {}, {"a": 1}, 0, -1, 2**64, 1.5, float("nan"),
               float("inf"), True, [[[[[]]]]]]


def nested(depth: int):
    v: object = "x"
    for _ in range(depth):
        v = {"a": v}
    return v
