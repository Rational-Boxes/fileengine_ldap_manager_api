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

"""FastAPI dependencies — the three authorization scopes (SPECIFICATION.md §2):
public (no dep), **self** (any valid bearer token), **tenant admin** (member of
the tenant's ``administrators`` group). Shared services live on ``app.state``.
"""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request

from .audit import AuditEmitter
from .bridge_auth import BridgeTokenVerifier
from .config import Settings
from .email import Mailer
from .homedir import HomeProvisioner
from .identity import Identity
from .ldap_client import LdapClient
from .password_policy import PasswordPolicy
from .templates import TemplateStore
from .tenant_access import valid_tenant_name
from .tokens import TokenStore
from .twofa import TwoFactorStore, TwoFactorPolicyStore
from .service_cred import ServiceCredentialStore
from .webdav_policy import WebDavSessionPolicyStore
from .oauth_store import OAuthClientStore
from .oauth_codes import OAuthCodeStore
from .oauth_keys import OAuthKeys
from .oauth_consent import OAuthConsentStore
from .trusted_devices import TrustedDeviceStore
from .user_revocation import UserRevocationStore


@dataclass
class Services:
    settings: Settings
    verifier: BridgeTokenVerifier
    ldap: LdapClient
    tokens: TokenStore
    mailer: Mailer
    templates: TemplateStore
    policy: PasswordPolicy
    home: HomeProvisioner
    audit: AuditEmitter
    twofa: TwoFactorStore
    twofa_policy: TwoFactorPolicyStore
    trusted_devices: TrustedDeviceStore       # remembered browsers for 2FA
    service_cred: ServiceCredentialStore
    webdav_policy: WebDavSessionPolicyStore
    # OAuth 2.0 / OIDC authority (Phase 1.7)
    oauth_clients: OAuthClientStore
    oauth_codes: OAuthCodeStore
    oauth_keys: OAuthKeys
    oauth_consent: OAuthConsentStore
    # auto_disable suspension: the revocation epoch + WebDAV keys on the shared broker
    revocation: UserRevocationStore


def services(request: Request) -> Services:
    return request.app.state.services


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    return authorization.split(" ", 1)[1].strip()


def bearer_token(authorization: str | None = Header(default=None)) -> str:
    """The caller's raw bearer token — forwarded to the bridge to provision a home
    folder under the admin's own authority."""
    return _bearer(authorization)


def require_identity(
    svc: Services = Depends(services),
    authorization: str | None = Header(default=None),
    x_tenant: str | None = Header(default=None),
) -> Identity:
    """Scope: **self** — any caller with a valid http_bridge bearer token."""
    token = _bearer(authorization)
    # Decision 1 (2026-12-30): an explicit X-Tenant must fully match [a-z0-9_]+
    # (lower-cased first) or the request is refused; it is never passed through.
    # An absent/empty header keeps the token's own tenant.
    tenant = (x_tenant or "").strip()
    if tenant:
        tenant = valid_tenant_name(tenant)
        if not tenant:
            raise HTTPException(status_code=400, detail="invalid X-Tenant")
    ident = svc.verifier.verify(token, tenant)
    if ident is None:
        raise HTTPException(status_code=401, detail="invalid or expired token")
    return ident


def require_tenant_admin(
    svc: Services = Depends(services),
    ident: Identity = Depends(require_identity),
) -> Identity:
    """Scope: **tenant admin** — caller must be a member of
    ``cn=administrators,ou=<tenant>,<tenant_base>`` (authoritative, from LDAP)."""
    if not svc.ldap.is_tenant_admin(ident.user, ident.tenant):
        raise HTTPException(status_code=403, detail="tenant administrator required")
    return ident
