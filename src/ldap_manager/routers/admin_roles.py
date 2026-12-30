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

"""Tenant-admin role management (SPECIFICATION.md §4, §7). Every route requires
``administrators`` membership of the caller's tenant and is scoped to that
tenant's ou. Adding an existing user to a role may trigger the ``access_granted``
email (§5-B); ``administrators`` has self-removal / last-admin / undeletable
guards.
"""
from __future__ import annotations

import logging
import re
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException

from .. import tenant_access
from ..deps import Services, require_tenant_admin, services
from ..identity import Identity
from ..schemas import MemberAdd, RoleCreate, RoleOut, Uid

log = logging.getLogger("ldap_manager.roles")
router = APIRouter(prefix="/v1/admin/roles")
ADMINS = "administrators"

# Roles that exist to make the platform work, not to be administered.
#
# ``file_services`` is the per-tenant role the four background workers hold
# (difference, discussion, csai, folder_actions). The workers themselves live in
# ``ou=services``, outside ``ldap_user_base``, so they are already invisible to
# every user-facing lookup; the role is not, because it is a group under the
# tenant exactly like ``administrators``.
#
# Deleting it strips read/write from all four workers at once, and the symptom
# would surface much later as scattered PermissionDenied rather than as anything
# pointing back here. The SPA hides the role (see the frontend's
# ``utils/systemRoles.ts``), but hiding a control is not a guard: the route is
# still reachable by direct call, so the refusal has to live here too.
SYSTEM_ROLES = frozenset({"file_services"})


# What a NEW role may be called. Letters, digits, space, ``_ . -``, starting
# with a letter or digit, at most 64 characters. Every name in production on
# 2026-11-29 fits. It keeps DN-special characters (``, + = \\ " < > ; #``) and
# filter metacharacters out of a cn that is later spliced into DNs, and keeps
# look-alike Unicode out of a name people check by eye.
ROLE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}")

_SYSTEM_NORMALISED = frozenset(tenant_access.normalise_role_name(n) for n in SYSTEM_ROLES)


def is_unadministrable(name) -> bool:
    """A role no tenant administrator may create, grant, remove or delete.

    Two families, compared the way LDAP compares a cn (any case, any spacing):

      * the reserved names (``system_*``, ``tenant_admin``, ``erasure_admin``,
        ``accountability_reader``): a group carrying one under a tenant's ou is a
        forgery of something only the deployment or the core may confer
        (PLAN_security_and_function_gaps.md S1 — a tenant admin made themselves
        ``system_admin`` this way). ``tenant_access`` strips them on the way in;
        this keeps the directory from gaining them in the first place;
      * :data:`SYSTEM_ROLES`, which the platform's workers depend on.

    ``administrators`` and ``erasure_admins`` are deliberately NOT here: they are
    how a tenant has admins and grants erasure (2026-10-20 policy).
    """
    return (tenant_access.is_reserved_role_name(name)
            or tenant_access.normalise_role_name(name) in _SYSTEM_NORMALISED)


def reject_system_roles(names, action: str) -> None:
    """Refuse any attempt to administer a system or reserved role.

    Every route that can create, assign, remove or delete one funnels through
    here, and ALL of them need it, not just the obvious one:

      * creating one under a tenant forges a name the doors would honour;
      * assigning it (role members, set-roles, invite) hands a person
        worker-level rights, or break-glass, across the whole tenant;
      * removing a member strips a worker of the role it binds with;
      * deleting it does that to all four at once.

    ``file_services`` membership is provisioned by Ansible
    (``playbooks/service_accounts.yml``), which is the only thing that should
    ever write it. A reserved-name group under a tenant is an incident for the
    operator (see S1's ``security_checks/``), not something to tidy up here.

    Callers must invoke this BEFORE the audit write-ahead. That log records a
    privilege change that is about to happen; a refusal is not one.
    """
    hit = sorted({str(n) for n in names if is_unadministrable(n)})
    if hit:
        raise HTTPException(
            status_code=400,
            detail=f"{', '.join(hit)}: reserved or system role, cannot be {action}",
        )


@router.get("", response_model=list[RoleOut])
def list_roles(svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    return [RoleOut(**r) for r in svc.ldap.list_roles(ident.tenant)]


@router.post("", response_model=RoleOut, status_code=201)
def create_role(body: RoleCreate, svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    # Both refusals come before the write-ahead: nothing is about to change.
    reject_system_roles([body.name], "created")
    if not ROLE_NAME_RE.fullmatch(body.name):
        raise HTTPException(
            status_code=400,
            detail="role names start with a letter or digit and use only letters, "
                   "digits, spaces and _ . - (at most 64 characters)")
    # Fail-closed write-ahead (§6): record the privilege change before it applies.
    if not svc.audit.emit(category="user", action="role_create", outcome="ok",
                          actor=ident.user, tenant=ident.tenant, target_uid=body.name,
                          target_type="role"):
        raise HTTPException(status_code=503, detail="audit log unavailable")
    svc.ldap.create_role(ident.tenant, body.name)
    return RoleOut(name=body.name, dn=svc.ldap.role_dn(ident.tenant, body.name), member_count=0)


@router.delete("/{role}", status_code=204)
def delete_role(role: str, svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    if role == ADMINS:
        raise HTTPException(status_code=400, detail="the administrators group cannot be deleted")
    # Refusals are deliberately NOT audited, matching the administrators guard
    # above: the write-ahead below records a privilege change that is about to
    # happen, and nothing happened here.
    reject_system_roles([role], "deleted")
    if not svc.audit.emit(category="user", action="role_delete", outcome="ok",
                          actor=ident.user, tenant=ident.tenant, target_uid=role,
                          target_type="role"):
        raise HTTPException(status_code=503, detail="audit log unavailable")
    svc.ldap.delete_role(ident.tenant, role)


@router.get("/{role}/members")
def list_members(role: str, svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    return {"members": svc.ldap.list_members(ident.tenant, role)}


@router.post("/{role}/members", status_code=204)
def add_member(role: str, body: MemberAdd, svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    reject_system_roles([role], "assigned")
    # First membership in this tenant → access_granted email (§5-B).
    first_grant = not svc.ldap.is_tenant_member(body.uid, ident.tenant)
    if not svc.audit.emit(category="user", action="role_assign_user", outcome="ok",
                          actor=ident.user, tenant=ident.tenant, target_uid=body.uid,
                          target_type="principal", detail={"role": role}):
        raise HTTPException(status_code=503, detail="audit log unavailable")
    svc.ldap.add_member(ident.tenant, role, body.uid)
    if first_grant:
        _notify_access_granted(svc, ident, body.uid, role)


@router.delete("/{role}/members/{uid}", status_code=204)
def remove_member(role: str, uid: Uid, svc: Services = Depends(services), ident: Identity = Depends(require_tenant_admin)):
    # The members here are the svc-* worker accounts; dropping one takes that
    # worker's rights away exactly as deleting the role takes all four.
    reject_system_roles([role], "modified")
    if role == ADMINS:
        if uid == ident.user:
            raise HTTPException(status_code=400, detail="you cannot remove yourself from administrators")
        members = svc.ldap.list_members(ident.tenant, ADMINS)
        if len(members) <= 1:
            raise HTTPException(status_code=400, detail="cannot remove the last administrator")
    if not svc.audit.emit(category="user", action="role_remove_user", outcome="ok",
                          actor=ident.user, tenant=ident.tenant, target_uid=uid,
                          target_type="principal", detail={"role": role}):
        raise HTTPException(status_code=503, detail="audit log unavailable")
    svc.ldap.remove_member(ident.tenant, role, uid)


def app_link_for(settings, tenant: str) -> str:
    """The address an existing user is sent to when granted access to ``tenant``.

    ``APP_LINK_TEMPLATE`` (``{tenant}`` substituted) when set; otherwise the
    origin of ``INVITE_LINK_BASE`` — scheme and host only. The invite base itself
    is a tokenless ``/invite`` page, which is where this used to point and which
    only says "This link is missing its token" (PLAN F6).
    """
    tmpl = (getattr(settings, "app_link_template", "") or "").strip()
    if tmpl:
        try:
            return tmpl.format(tenant=tenant)
        except (KeyError, IndexError, ValueError):
            log.warning("APP_LINK_TEMPLATE %r is not a valid template; using the "
                        "sign-in origin instead", tmpl)
    parts = urlsplit(settings.invite_link_base or "")
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}/"
    return ""


def _notify_access_granted(svc: Services, ident: Identity, uid: str, role: str) -> None:
    """Send the tenant's access_granted template to an existing user (best effort)."""
    if not (svc.mailer.enabled):
        return
    from ..templates import ACCESS_GRANTED
    from .. import email as email_mod
    tmpl = svc.templates.get(ident.tenant, ACCESS_GRANTED)
    user = svc.ldap.get_user(uid) or {}
    # Subject and body share one context; the subject used to skip render() and
    # go out as "You've been granted access to {{tenant}}".
    ctx = {
        "display_name": user.get("display_name", uid),
        "email": uid,
        "tenant": ident.tenant,
        "app_link": app_link_for(svc.settings, ident.tenant),
        "inviter": ident.user,
        "roles": role,
    }
    try:
        svc.mailer.send(uid, email_mod.render_subject(tmpl.subject, ctx),
                        email_mod.render(tmpl.body, ctx))
    except Exception:
        pass
