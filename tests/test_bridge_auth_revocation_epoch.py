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

"""S5 auto_disable: a bridge JWT issued before the user's suspension epoch in
the tenant it acts in is refused here (401), not honoured until its exp."""
import base64
import hashlib
import hmac
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import ldap_manager.token_revocation as tr
from ldap_manager.bridge_auth import BridgeTokenVerifier
from ldap_manager.deps import require_identity

SECRET = "shared-test-secret"
NOW = int(time.time())


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint(claims: dict) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def session(iat, sub="Alice", tenants=("acme", "other")):
    claims = {"sub": sub, "exp": NOW + 600, "jti": "j-" + str(iat),
              "roles": {t: ["users"] for t in tenants}}
    if iat is not None:
        claims["iat"] = iat
    return mint(claims)


@pytest.fixture
def epochs(monkeypatch):
    store = {}
    checker = tr.RevocationChecker(
        cache_ttl=0,
        lookup=lambda jti: False,
        epoch_lookup=lambda key: store.get(key, tr.NO_EPOCH),
    )
    monkeypatch.setattr(tr, "_default", checker)
    yield store
    tr.reset_default()


def verifier():
    return BridgeTokenVerifier("", jwt_secret=SECRET)


def test_token_issued_before_the_epoch_is_refused(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(NOW - 100), "acme") is None


def test_token_issued_after_the_epoch_is_allowed(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    ident = verifier().verify(session(NOW - 5), "acme")
    assert ident is not None and ident.user == "Alice"


def test_token_without_iat_is_refused_when_the_epoch_exists(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(None), "acme") is None


def test_another_tenant_is_unaffected(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(NOW - 100), "other") is not None


def test_the_active_tenant_defaults_to_the_token_claim(epochs):
    # No X-Tenant: the request acts in the token's own tenant claim.
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    tok = mint({"sub": "alice", "exp": NOW + 600, "iat": NOW - 100,
                "tenant": "acme", "roles": {"acme": ["users"]}})
    assert verifier().verify(tok, "") is None


def test_require_identity_answers_401(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    svc = SimpleNamespace(verifier=verifier())
    with pytest.raises(HTTPException) as e:
        require_identity(svc=svc, authorization="Bearer " + session(NOW - 100),
                         x_tenant="acme")
    assert e.value.status_code == 401
    assert require_identity(svc=svc, authorization="Bearer " + session(NOW - 1),
                            x_tenant="acme").user == "Alice"


def test_a_signed_out_jti_is_refused_by_the_verifier(monkeypatch):
    """The wiring, not just the checker: ``test_token_revocation`` proves the
    checker answers "revoked", but nothing proved the VERIFIER asks it - a
    dropped call survived the suite (mutation M22)."""
    checker = tr.RevocationChecker(cache_ttl=0, lookup=lambda jti: jti == "j-revoked",
                                   epoch_lookup=lambda key: tr.NO_EPOCH)
    monkeypatch.setattr(tr, "_default", checker)
    try:
        live = mint({"sub": "alice", "exp": NOW + 600, "iat": NOW, "jti": "j-live",
                     "roles": {"acme": ["users"]}})
        revoked = mint({"sub": "alice", "exp": NOW + 600, "iat": NOW, "jti": "j-revoked",
                        "roles": {"acme": ["users"]}})
        assert verifier().verify(live, "acme") is not None
        assert verifier().verify(revoked, "acme") is None
    finally:
        tr.reset_default()
