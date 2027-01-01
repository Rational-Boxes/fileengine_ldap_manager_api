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

"""FastAPI application factory + entrypoint (SPECIFICATION.md). Served under the
``/ldapadmin`` same-origin proxy (Vite in dev, nginx in prod), so routes here are
mounted at the app root and the proxy adds the prefix.
"""
from __future__ import annotations

import threading

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .audit import AuditEmitter
from .bridge_auth import BridgeTokenVerifier
from .config import Settings, load_settings
from .deps import Services
from .email import Mailer
from .homedir import HomeProvisioner
from .ldap_client import LdapClient, LdapError, MasterUnavailable
from .role_events import RoleEvents
from .password_policy import PasswordPolicy
from .templates import TemplateStore, check_stored_templates
from .tokens import TokenStore
from .twofa import TwoFactorStore, TwoFactorPolicyStore
from .trusted_devices import TrustedDeviceStore
from .service_cred import ServiceCredentialStore
from .webdav_policy import WebDavSessionPolicyStore
from .oauth_store import OAuthClientStore
from .oauth_codes import OAuthCodeStore
from .oauth_keys import OAuthKeys
from .oauth_consent import OAuthConsentStore
from .user_revocation import UserRevocationStore
from .routers import (admin_roles, admin_templates, admin_users, health, me,
                      public_auth, twofa, service_cred, share_otp, oauth, admin_oauth,
                      tenant_onboarding, user_suspend)


def build_services(settings: Settings) -> Services:
    return Services(
        settings=settings,
        verifier=BridgeTokenVerifier(settings.bridge_url, settings.bridge_introspect_ttl,
                                     jwt_secret=settings.jwt_secret),
        ldap=LdapClient(settings, events=RoleEvents.from_settings(settings)),
        tokens=TokenStore(settings.redis_url),
        mailer=Mailer(settings),
        templates=TemplateStore(settings),
        policy=PasswordPolicy(settings.password_policy),
        home=HomeProvisioner(settings.bridge_url),
        audit=AuditEmitter(settings.audit_enabled),
        twofa=TwoFactorStore(settings),
        twofa_policy=TwoFactorPolicyStore(settings),
        trusted_devices=TrustedDeviceStore(settings),
        service_cred=ServiceCredentialStore(settings),
        webdav_policy=WebDavSessionPolicyStore(settings),
        oauth_clients=OAuthClientStore(settings),
        oauth_codes=OAuthCodeStore(settings.redis_url),
        oauth_keys=OAuthKeys(settings.oauth_signing_key),
        oauth_consent=OAuthConsentStore(settings),
        revocation=UserRevocationStore.from_settings(settings),
    )


def _install_monitoring_allowlist(app: FastAPI) -> None:
    """Route-scoped IP allowlist for the unauthenticated monitoring endpoints
    (security review L2). The endpoints already bind loopback; when
    FILEENGINE_MONITORING_ALLOW_IPS is set (comma-separated client IPs), a request
    to a monitoring path from a non-listed address is refused with 403. Empty =
    allow any host that reaches the bound address."""
    import os
    from fastapi.responses import JSONResponse

    monitor_paths = {"/healthz", "/readyz", "/poolz", "/metrics"}
    allow = {ip.strip() for ip in
             os.environ.get("FILEENGINE_MONITORING_ALLOW_IPS", "").split(",") if ip.strip()}

    @app.middleware("http")
    async def _guard_monitoring(request, call_next):
        if allow and request.url.path in monitor_paths:
            client = request.client.host if request.client else ""
            if client not in allow:
                return JSONResponse({"error": "forbidden"}, status_code=403)
        return await call_next(request)


def _json_safe(v):
    if isinstance(v, str):
        return v.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(v, bool) or v is None or isinstance(v, int):
        return v
    if isinstance(v, (list, tuple)):
        return [_json_safe(x) for x in v]
    return _json_safe(repr(v)[:200])


def _json_safe_error(err: dict) -> dict:
    out = {"type": _json_safe(err.get("type", "")),
           "loc": _json_safe(list(err.get("loc", ()))),
           "msg": _json_safe(err.get("msg", ""))}
    if err.get("ctx"):
        out["ctx"] = {_json_safe(str(k)): _json_safe(repr(x)[:200])
                      for k, x in err["ctx"].items()}
    return out


async def _validation_error(_req: Request, exc: RequestValidationError):
    # FastAPI's default 422 echoes each error's `input` (and `ctx`); a lone
    # surrogate or a NaN/Infinity literal there made the 422 a 500 while the
    # response was encoded. Same envelope and type/loc/msg, input not echoed.
    return JSONResponse(status_code=422,
                        content={"detail": [_json_safe_error(e) for e in exc.errors()]})


def install_validation_handler(app: FastAPI) -> None:
    app.add_exception_handler(RequestValidationError, _validation_error)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    app = FastAPI(
        title="FileEngine LDAP Manager",
        version="0.1.0",
        description="Tenant user & role administration, self-service profile/password, invite/reset.",
    )
    _install_monitoring_allowlist(app)

    # Prometheus scrape endpoint, behind the same allowlist as the other
    # monitoring routes. Reports process and per-thread state so a stuck or
    # leaking service is visible to the same scraper that watches the core.
    from . import metrics as _fe_metrics
    _fe_metrics.install(app, "ldap_manager", [], {"version": "0.1.0"})
    app.state.services = build_services(settings)
    # Log any stored email template that today's rules refuse (S2: a token link
    # outside a plain href). Off the startup path: it opens a DB connection, and
    # an unreachable database must not delay or stop the service.
    threading.Thread(target=check_stored_templates, args=(app.state.services.templates,),
                     name="template-check", daemon=True).start()

    _LDAP_HTTP = {"entryAlreadyExists": 409, "noSuchObject": 404,
                  "insufficientAccessRights": 403, "constraintViolation": 422,
                  # OUR misconfiguration, not the caller's: 389-DS refuses the
                  # RFC 3062 Password Modify extended operation over a plaintext
                  # connection. It reached us as an unmapped LdapError and so
                  # went out as a bare 502, which reads like a crashed upstream
                  # and sent the investigation to nginx instead of to the LDAP
                  # URL scheme. 500 with a named cause is the honest answer.
                  "confidentialityRequired": 500,
                  # Same family: the directory rejects the bind or the operation
                  # for a policy reason we cannot fix by retrying.
                  "strongerAuthRequired": 500,
                  "unwillingToPerform": 500}

    install_validation_handler(app)

    @app.exception_handler(MasterUnavailable)
    async def _master_down(_req: Request, exc: MasterUnavailable):
        # Writes never fail over to a read replica (§1.1).
        return JSONResponse(status_code=503, content={"detail": "LDAP master unavailable"})

    @app.exception_handler(LdapError)
    async def _ldap_error(_req: Request, exc: LdapError):
        status = _LDAP_HTTP.get(exc.description, 502)
        return JSONResponse(status_code=status,
                            content={"detail": str(exc), "ldap": exc.description})

    # public / self / tenant-admin scopes are enforced per-router via deps
    app.include_router(health.router)
    app.include_router(public_auth.router)
    app.include_router(me.router)
    app.include_router(admin_users.router)
    app.include_router(admin_roles.router)
    app.include_router(admin_templates.router)
    app.include_router(twofa.router)
    app.include_router(share_otp.router)  # outside share-link recipient OTP
    app.include_router(service_cred.router)
    app.include_router(oauth.router)          # OAuth/OIDC authority (Phase 1.7)
    app.include_router(admin_oauth.router)    # tenant-admin client registry
    app.include_router(tenant_onboarding.router)  # welcome mail for a new tenant admin
    app.include_router(user_suspend.router)       # auto_disable enforcement (audit_service)
    return app


def main() -> None:  # pragma: no cover
    import uvicorn

    settings = load_settings()
    uvicorn.run(create_app(settings), host=settings.http_host, port=settings.http_port)


if __name__ == "__main__":  # pragma: no cover
    main()
