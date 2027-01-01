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

"""``POST /internal/users/suspend`` — what an ``auto_disable`` security rule
does (PLAN_security_and_function_gaps.md, Phase 2 §1). Server-to-server: the
audit_service enforcer calls it with the internal secret.

A suspension is ``remove_user`` performed by the rules engine, plus the session
teardown a tenant admin's removal never needed to be immediate about: OAuth
grants, WebDAV sessions and role cache, and the revocation epoch that makes
every door refuse a bridge token minted before now.

Order (binding): audit write-ahead (fail-closed) -> remove roles -> purge door
credentials -> revoke OAuth grants -> purge WebDAV keys -> write the epoch.

Failure policy, decided here:

* The broker is pinged BEFORE anything is done. An unreachable broker is the
  common outage, and refusing up front keeps it retryable: nothing removed,
  nothing audited, and the enforcer's retry finds the user still a member.
* Writing the epoch FIRST would be wrong — a later failure (audit, LDAP) would
  leave a user revoked everywhere yet still a member, with an audit trail that
  says nothing happened.
* After the roles are removed, a failing later step does not stop the steps
  after it (each is independent teardown), and the answer is
  ``503 {"code": "incomplete", ..., "failed": [...]}`` so the enforcer records
  ``disable_failed`` with what was and was not done. The removal stands: it is
  what revokes directory access. A retry then answers ``not_a_member`` (the
  contract's idempotence), so a broker that died mid-request is an operator
  follow-up, named by the ``failed`` list.
* The credential purge stays best-effort, as in ``remove_user``: a key fails
  verification once its owner's roles are gone.
"""
from __future__ import annotations

import logging
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, field_validator

from ..deps import Services, services
from ..schemas import RequestTenant
from ..tenant_access import is_service_principal
from ..user_revocation import RevocationUnavailable
from .admin_roles import ADMINS
from .admin_users import is_last_administrator, remove_from_tenant, revoke_tenant_oauth

log = logging.getLogger("ldap_manager.suspend")

router = APIRouter()

ACTOR = "system:audit-rules"
SERVICE_ROLE = "file_services"
SERVICE_UID_PREFIX = "svc-"


def require_suspend_internal(svc: Services = Depends(services),
                             x_internal_auth: str | None = Header(default=None)) -> None:
    secret = svc.settings.suspend_internal_secret or svc.settings.mfa_internal_secret
    if not secret:
        raise HTTPException(status_code=404, detail="internal suspend API not enabled")
    if not x_internal_auth or not secrets.compare_digest(x_internal_auth, secret):
        raise HTTPException(status_code=403, detail="forbidden")


class SuspendIn(BaseModel):
    uid: str
    tenant: RequestTenant
    reason: str = ""
    incident_id: str | None = None

    @field_validator("tenant", mode="before")
    @classmethod
    def _strip_tenant(cls, v):
        # Edge whitespace was always trimmed here; the tenant-name rule
        # (RequestTenant) then applies to what is left.
        return v.strip() if isinstance(v, str) else v

    @field_validator("uid")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            raise ValueError("must not be blank")
        return v


def _refuse(code: str) -> HTTPException:
    return HTTPException(status_code=409, detail={"code": code})


def _names_a_service(svc: Services, *names: str) -> bool:
    """An infrastructure identity: a svc-* uid, a configured service principal,
    or an entry under the service OU (by uid or mail)."""
    for n in {(x or "").strip() for x in names if (x or "").strip()}:
        if n.lower().startswith(SERVICE_UID_PREFIX):
            return True
        if is_service_principal(svc.settings, n):
            return True
        if svc.ldap.is_service_account(n):
            return True
    return False


NOT_A_MEMBER = {"suspended": False, "reason": "not_a_member"}


@router.post("/internal/users/suspend")
def suspend(body: SuspendIn, svc: Services = Depends(services),
            _: None = Depends(require_suspend_internal)) -> dict:
    tenant = body.tenant.lower()

    # Refusals before membership: a worker is not under the user base, so the
    # lookup below would otherwise call it "not a member" and say 200.
    if _names_a_service(svc, body.uid):
        raise _refuse("service_principal")
    user = svc.ldap.get_user(body.uid)
    if not user:
        return NOT_A_MEMBER
    target = user["uid"]
    mail = user.get("email") or target
    if _names_a_service(svc, target, mail):
        raise _refuse("service_principal")
    roles = svc.ldap.user_roles(tenant, target)
    if not roles:
        return NOT_A_MEMBER
    if SERVICE_ROLE in roles:
        raise _refuse("service_principal")
    if ADMINS in roles and is_last_administrator(svc, tenant):
        raise _refuse("last_administrator")

    # Precondition (see module docstring): nothing is done unless the epoch can
    # be written at the end.
    if not svc.revocation.ping():
        raise HTTPException(status_code=503, detail={"code": "revocation_unavailable"})

    # 1-3: audit write-ahead (fail-closed), roles, door credentials.
    remove_from_tenant(svc, tenant=tenant, target=target, roles=roles, actor=ACTOR,
                       action="user_suspend",
                       detail={"reason": body.reason, "incident_id": body.incident_id,
                               "roles": roles},
                       mail=mail, revoke_oauth=False,   # step 4 below, reported
                       forget_tenant_devices=False,     # step 4b below, every tenant
                       audit_failure_detail={"code": "audit_unavailable"})

    subjects = [target, mail]
    failed: list[str] = []

    # 4: OAuth grants (refresh tokens + codes in Redis; remembered consent in PG).
    try:
        revoke_tenant_oauth(svc, tenant, subjects)
    except Exception as e:  # noqa: BLE001
        log.error("suspend %s in %s: OAuth grant revocation failed: %s", target, tenant, e)
        failed.append("oauth_grants")

    # 4b: browsers remembered for 2FA, in EVERY tenant: a suspension is incident
    # response, so no remembered browser may skip the second factor anywhere.
    try:
        ids = svc.trusted_devices.forget_user(subjects)
        if ids:
            svc.audit.emit(action="2fa_device_revoke", outcome="ok", actor=ACTOR,
                           tenant=tenant, target_uid=target, target_type="principal",
                           detail={"device_ids": ids, "reason": "user_suspended"})
    except Exception as e:  # noqa: BLE001
        log.error("suspend %s in %s: remembered devices NOT forgotten: %s", target, tenant, e)
        failed.append("remembered_devices")

    # 5: WebDAV session presence + role cache, every spelling.
    try:
        svc.revocation.purge_webdav(tenant, subjects)
    except RevocationUnavailable as e:
        log.error("suspend %s in %s: WebDAV key purge failed: %s", target, tenant, e)
        failed.append("webdav_sessions")

    # 6: the revocation epoch, uid AND mail — last.
    try:
        svc.revocation.write_epoch(tenant, subjects)
    except RevocationUnavailable as e:
        log.error("suspend %s in %s: revocation epoch NOT written: %s", target, tenant, e)
        failed.append("revocation_epoch")

    if failed:
        raise HTTPException(status_code=503, detail={
            "code": "incomplete", "uid": target, "tenant": tenant,
            "removed_roles": roles, "failed": failed})
    log.info("suspended %s in %s (roles %s)", target, tenant, roles)
    return {"suspended": True, "uid": target, "tenant": tenant, "removed_roles": roles}
