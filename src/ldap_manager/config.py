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

"""Configuration, read from the environment (SPECIFICATION.md §8).

A ``.env`` in the working directory is loaded automatically (without overriding
values already set in the environment), mirroring convert_search_ai / the MCP
server. **LDAP variables are the same ``FILEENGINE_LDAP_*`` names the HTTP and
WebDAV bridges use** — so one ``docker_unified`` ``.env`` configures all three,
and any deployment override of the user/tenant base DNs applies here too.
Service-specific knobs use plain names (``BRIDGE_URL``, ``SMTP_*``, ``PW_*``, …).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def load_dotenv(path: str = ".env") -> None:
    if not os.path.isfile(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            os.environ.setdefault(key.strip(), _strip_value(val))


def _strip_value(val: str) -> str:
    val = val.strip()
    if val[:1] in ("'", '"'):
        q = val[0]
        end = val.find(q, 1)
        return val[1:end] if end != -1 else val[1:]
    if val.startswith("#"):
        return ""
    hi = val.find(" #")
    if hi != -1:
        val = val[:hi]
    return val.strip()


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, "").strip() or default)
    except ValueError:
        return default


def _bool(key: str, default: bool) -> bool:
    v = os.environ.get(key)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class PasswordPolicyConfig:
    min_length: int = 12
    max_length: int = 128
    require_upper: bool = True
    require_lower: bool = True
    require_digit: bool = True
    require_symbol: bool = True
    min_classes: int = 0          # >0 → require N of the 4 classes instead of specific ones
    blocklist_path: str = ""      # optional file of forbidden passwords (one per line)


@dataclass
class Settings:
    # --- LDAP (shared FILEENGINE_LDAP_* — identical to the bridges, §8) ---
    ldap_endpoint: str = "ldap://localhost:1389"
    ldap_endpoint_replica: str = ""
    failover_cooldown_s: int = 30
    ldap_domain: str = "dc=rationalboxes,dc=com"           # base DN
    ldap_bind_dn: str = "cn=admin,dc=rationalboxes,dc=com"  # privileged service bind
    ldap_bind_password: str = "admin"
    ldap_user_base: str = "ou=users,dc=rationalboxes,dc=com"      # override location
    ldap_tenant_base: str = "ou=tenants,dc=rationalboxes,dc=com"  # override location
    ldap_avatar_attr: str = "labeledURI"                    # self-service avatar link (§5.3)
    # Where the background workers' accounts (svc-*) live. Empty = ou=services
    # under the domain, which is where Ansible's service_accounts play puts them.
    ldap_service_base: str = ""
    # Infrastructure identities (comma-separated uid/mail) that are never a
    # member to suspend — the same FILEENGINE_SERVICE_PRINCIPALS the doors read.
    service_principals: str = ""

    # --- service integrations ---
    bridge_url: str = ""          # http_bridge, for token introspection (§2)
    bridge_introspect_ttl: int = 60
    jwt_secret: str = ""          # shared HS256 secret to verify bearer JWTs locally
    redis_url: str = ""           # invite + reset tokens
    database_url: str = ""        # Postgres — per-tenant email templates (§5.1)

    # --- audit (usage_logging_and_auditing §5) — auth-category emission to the
    # shared security-event sink. Connection comes from the publisher's own
    # FILEENGINE_REDIS_*/AUDIT_STREAM env (the shared broker), not redis_url. ---
    audit_enabled: bool = False

    # --- the shared broker (FILEENGINE_REDIS_*), where the doors read the user
    # revocation epoch and the WebDAV session / role-cache keys. NOT redis_url:
    # that is this service's own token store and a different DB in dev. An empty
    # host falls back to redis_url (single-Redis deployments). ---
    broker_redis_host: str = ""
    broker_redis_port: int = 6379
    broker_redis_password: str = ""
    broker_redis_db: int = 0
    #: The platform event stream (the core's FILEENGINE_EVENTS_STREAM), where
    #: this service publishes role-membership events (role_events.py).
    events_stream: str = "fileengine:events"

    # --- auto_disable suspension (PLAN_security_and_function_gaps.md Phase 2) ---
    suspend_internal_secret: str = ""         # guards /internal/users/suspend (falls back to mfa_internal_secret)
    auth_user_revocation_ttl_s: int = 2592000 # life of auth:revoked_user:* (30 days > any session/refresh)

    # --- two-factor auth (PROPOSAL §4) ---
    mfa_enabled: bool = True                  # on by default, as in http_bridge (read only for parity; the bridge holds the gate)
    totp_secret_key: str = ""                 # base64 urlsafe 32-byte Fernet key; encrypts TOTP secrets at rest
    mfa_allowed_methods: str = "totp,email"   # deployment-wide method cap (§4.8)
    totp_required_tenants: str = ""           # comma-separated tenants whose users must enroll
    mfa_email_ttl_s: int = 300                # email one-time-code lifetime
    mfa_rate_per_ip: int = 5                  # 2FA attempts per window per source IP
    mfa_rate_window_s: int = 300
    mfa_internal_secret: str = ""             # shared secret for http_bridge -> /internal/2fa/*
    # Remember this device (SPEC_remember_device.md §5). Each tenant admin turns it
    # on and picks the period; these are the deployment's bounds on that choice.
    mfa_remember_max_days: int = 30           # ceiling for a tenant's period
    mfa_remember_default_days: int = 14       # used when a tenant enables it without a period
    mfa_remember_max_devices: int = 10        # per user and tenant; the oldest is evicted

    # --- outside share-link recipient OTP (share_service spec §6.9) ---
    # A separate knob set from the 2FA one above, deliberately: the 2FA policy
    # governs whether a TENANT's USERS may use email as a second factor, and it
    # must not decide whether an outside recipient can open a share link. These
    # are siblings of the 2FA settings, not reuses.
    share_otp_ttl_s: int = 600                # 10 minutes (spec §9)
    share_otp_max_attempts: int = 5           # wrong codes per (link,email) per window
    share_otp_attempt_window_s: int = 900
    share_otp_send_per_window: int = 3        # sends per (link,email)
    share_otp_send_window_s: int = 900
    share_otp_send_per_link_day: int = 20     # sends per link per day
    # Rung 0 timing checks (spec §8.4): a submission cannot plausibly precede
    # the mail that carries the code, and a human re-reads before retrying.
    share_otp_min_seconds_after_send: int = 5
    share_otp_min_submit_interval_ms: int = 1500
    share_otp_timing_weight: int = 5          # how heavily a tripped check counts
    share_recipient_ttl_s: int = 86400        # how long a verified recipient may open sessions
    share_internal_secret: str = ""           # guards /internal/share/* (falls back to mfa_internal_secret)

    # --- service credentials (key:secret for the WebDAV/MCP doors, PROPOSAL §15/§16) ---
    service_cred_pepper: str = ""             # HMAC pepper for the secret at rest; unset ⇒ feature 503s
    service_cred_max_per_user: int = 10       # per-user credential cap
    service_cred_internal_secret: str = ""    # guards /internal/service-cred/verify (falls back to mfa_internal_secret)

    # --- tenant onboarding (the welcome mail a newly provisioned tenant's admin gets) ---
    onboarding_internal_secret: str = ""      # guards /internal/tenants/*/welcome (falls back to mfa_internal_secret)
    welcome_reset_ttl_hours: int = 72         # the welcome mail's set-your-password link

    # --- OAuth 2.0 / OIDC authority (Phase 1.7) — FileEngine as an authorization
    # server so CMS/web-portals, ONLYOFFICE, and service integrations delegate to it. ---
    oauth_enabled: bool = False               # master switch for the authority
    oauth_issuer: str = ""                     # public issuer URL (e.g. https://host/ldapadmin); required when enabled
    oauth_authorize_ui: str = ""               # SPA authorize/consent route browsers hit; discovery's authorization_endpoint. Empty ⇒ the API's /oauth/authorize.
    oauth_signing_key: str = ""                # PEM RSA private key; empty ⇒ ephemeral dev key (warned)
    oauth_client_pepper: str = ""              # HMAC pepper for client secrets at rest (falls back to service_cred_pepper)
    oauth_code_ttl: int = 300                  # authorization-code lifetime (≤10 min)
    oauth_access_ttl: int = 3600               # access-token lifetime
    oauth_id_token_ttl: int = 3600             # ID-token lifetime
    oauth_refresh_ttl: int = 1209600           # refresh-token lifetime (14 days)
    oauth_max_clients_per_tenant: int = 50     # per-tenant registered-client cap

    # --- per-tenant WebDAV session TTL (PROPOSAL §14.10) ---
    webdav_session_ttl_default: int = 43200   # deployment default (12h) if a tenant sets no override
    webdav_session_ttl_min: int = 300         # clamp floor a tenant admin may pick (5m)
    webdav_session_ttl_max: int = 86400       # clamp ceiling (24h)

    # --- email / invites / reset (§5) ---
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    invite_link_base: str = ""    # frontend URL that carries the token
    # Where an existing user lands from the "access granted" mail: the tenant's
    # own sign-in address, e.g. "https://{tenant}.example.com/". Empty = the
    # scheme+host of invite_link_base (never its tokenless /invite path).
    app_link_template: str = ""
    invite_ttl_hours: int = 72
    reset_link_base: str = ""
    reset_ttl_hours: int = 2
    reset_rate_per_email: int = 5      # per window, per email
    reset_rate_per_ip: int = 20        # per window, per source IP
    reset_rate_window_s: int = 3600
    reinvite_rate_per_window: int = 3  # re-sent invites, per (tenant, uid)
    reinvite_rate_window_s: int = 3600

    # --- password policy (§5.4) ---
    password_policy: PasswordPolicyConfig = field(default_factory=PasswordPolicyConfig)

    # --- HTTP ---
    http_host: str = "127.0.0.1"
    http_port: int = 8093
    monitoring_host: str = "127.0.0.1"
    monitoring_port: int = 8094

    @property
    def service_base(self) -> str:
        """The subtree holding the workers' service accounts."""
        return self.ldap_service_base.strip() or f"ou=services,{self.ldap_domain}"

    @property
    def ldap_replicated(self) -> bool:
        """True when a read replica is configured (master→replica); else single-server."""
        return bool(self.ldap_endpoint_replica.strip())


def load_settings() -> "Settings":
    load_dotenv()
    return Settings(
        ldap_endpoint=_env("FILEENGINE_LDAP_ENDPOINT", "ldap://localhost:1389"),
        ldap_endpoint_replica=_env("FILEENGINE_LDAP_ENDPOINT_REPLICA", ""),
        failover_cooldown_s=_int("FILEENGINE_FAILOVER_COOLDOWN_S", 30),
        ldap_domain=_env("FILEENGINE_LDAP_DOMAIN", "dc=rationalboxes,dc=com"),
        ldap_bind_dn=_env("FILEENGINE_LDAP_BIND_DN", "cn=admin,dc=rationalboxes,dc=com"),
        ldap_bind_password=_env("FILEENGINE_LDAP_BIND_PASSWORD", "admin"),
        ldap_user_base=_env("FILEENGINE_LDAP_USER_BASE", "ou=users,dc=rationalboxes,dc=com"),
        ldap_tenant_base=_env("FILEENGINE_LDAP_TENANT_BASE", "ou=tenants,dc=rationalboxes,dc=com"),
        ldap_avatar_attr=_env("LDAP_AVATAR_ATTR", "labeledURI"),
        ldap_service_base=_env("FILEENGINE_LDAP_SERVICE_BASE", ""),
        service_principals=_env("FILEENGINE_SERVICE_PRINCIPALS", ""),
        bridge_url=_env("BRIDGE_URL", ""),
        jwt_secret=_env("FILEENGINE_JWT_SECRET", ""),
        bridge_introspect_ttl=_int("BRIDGE_INTROSPECT_TTL", 60),
        redis_url=_env("REDIS_URL", ""),
        database_url=_env("DATABASE_URL", ""),
        audit_enabled=_env("FILEENGINE_AUDIT_ENABLED", "").strip().lower() in ("1", "true", "yes", "on"),
        broker_redis_host=_env("FILEENGINE_REDIS_HOST", ""),
        broker_redis_port=_int("FILEENGINE_REDIS_PORT", 6379),
        events_stream=_env("FILEENGINE_EVENTS_STREAM", "fileengine:events") or "fileengine:events",
        broker_redis_password=_env("FILEENGINE_REDIS_PASSWORD", ""),
        broker_redis_db=_int("FILEENGINE_REDIS_DB", 0),
        suspend_internal_secret=_env("SUSPEND_INTERNAL_SECRET", ""),
        auth_user_revocation_ttl_s=_int("AUTH_USER_REVOCATION_TTL_SECONDS", 2592000),
        mfa_enabled=_bool("MFA_ENABLED", True),
        totp_secret_key=_env("TOTP_SECRET_KEY", ""),
        mfa_allowed_methods=_env("MFA_ALLOWED_METHODS", "totp,email"),
        totp_required_tenants=_env("TOTP_REQUIRED_TENANTS", ""),
        mfa_email_ttl_s=_int("MFA_EMAIL_TTL_S", 300),
        mfa_rate_per_ip=_int("MFA_RATE_PER_IP", 5),
        mfa_rate_window_s=_int("MFA_RATE_WINDOW_S", 300),
        mfa_internal_secret=_env("MFA_INTERNAL_SECRET", ""),
        mfa_remember_max_days=_int("MFA_REMEMBER_MAX_DAYS", 30),
        mfa_remember_default_days=_int("MFA_REMEMBER_DEFAULT_DAYS", 14),
        mfa_remember_max_devices=_int("MFA_REMEMBER_MAX_DEVICES", 10),
        share_otp_ttl_s=_int("SHARE_OTP_TTL_S", 600),
        share_otp_max_attempts=_int("SHARE_OTP_MAX_ATTEMPTS", 5),
        share_otp_attempt_window_s=_int("SHARE_OTP_ATTEMPT_WINDOW_S", 900),
        share_otp_send_per_window=_int("SHARE_OTP_SEND_PER_WINDOW", 3),
        share_otp_send_window_s=_int("SHARE_OTP_SEND_WINDOW_S", 900),
        share_otp_send_per_link_day=_int("SHARE_OTP_SEND_PER_LINK_DAY", 20),
        share_otp_min_seconds_after_send=_int("SHARE_OTP_MIN_SECONDS_AFTER_SEND", 5),
        share_otp_min_submit_interval_ms=_int("SHARE_OTP_MIN_SUBMIT_INTERVAL_MS", 1500),
        share_otp_timing_weight=_int("SHARE_OTP_TIMING_WEIGHT", 5),
        share_recipient_ttl_s=_int("SHARE_RECIPIENT_TTL_S", 86400),
        share_internal_secret=_env("SHARE_INTERNAL_SECRET", ""),
        service_cred_pepper=_env("SERVICE_CRED_HASH_PEPPER", ""),
        service_cred_max_per_user=_int("SERVICE_CRED_MAX_PER_USER", 10),
        service_cred_internal_secret=_env("SERVICE_CRED_INTERNAL_SECRET", ""),
        onboarding_internal_secret=_env("ONBOARDING_INTERNAL_SECRET", ""),
        welcome_reset_ttl_hours=_int("WELCOME_RESET_TTL_HOURS", 72),
        oauth_enabled=_bool("OAUTH_ENABLED", False),
        oauth_issuer=_env("OAUTH_ISSUER", "").rstrip("/"),
        oauth_authorize_ui=_env("OAUTH_AUTHORIZE_UI", "").rstrip("/"),
        oauth_signing_key=_env("OAUTH_SIGNING_KEY", ""),
        oauth_client_pepper=_env("OAUTH_CLIENT_SECRET_PEPPER", "") or _env("SERVICE_CRED_HASH_PEPPER", ""),
        oauth_code_ttl=_int("OAUTH_CODE_TTL", 300),
        oauth_access_ttl=_int("OAUTH_ACCESS_TTL", 3600),
        oauth_id_token_ttl=_int("OAUTH_ID_TOKEN_TTL", 3600),
        oauth_refresh_ttl=_int("OAUTH_REFRESH_TTL", 1209600),
        oauth_max_clients_per_tenant=_int("OAUTH_MAX_CLIENTS_PER_TENANT", 50),
        webdav_session_ttl_default=_int("WEBDAV_IP_BIND_TTL_SECONDS", 43200),
        webdav_session_ttl_min=_int("WEBDAV_SESSION_TTL_MIN_SECONDS", 300),
        webdav_session_ttl_max=_int("WEBDAV_SESSION_TTL_MAX_SECONDS", 86400),
        smtp_host=_env("SMTP_HOST", ""),
        smtp_port=_int("SMTP_PORT", 587),
        smtp_user=_env("SMTP_USER", ""),
        smtp_password=_env("SMTP_PASSWORD", ""),
        smtp_from=_env("SMTP_FROM", ""),
        invite_link_base=_env("INVITE_LINK_BASE", ""),
        app_link_template=_env("APP_LINK_TEMPLATE", ""),
        invite_ttl_hours=_int("INVITE_TTL_HOURS", 72),
        reset_link_base=_env("RESET_LINK_BASE", ""),
        reset_ttl_hours=_int("RESET_TTL_HOURS", 2),
        reset_rate_per_email=_int("RESET_RATE_PER_EMAIL", 5),
        reset_rate_per_ip=_int("RESET_RATE_PER_IP", 20),
        reset_rate_window_s=_int("RESET_RATE_WINDOW_S", 3600),
        reinvite_rate_per_window=_int("REINVITE_RATE_PER_WINDOW", 3),
        reinvite_rate_window_s=_int("REINVITE_RATE_WINDOW_S", 3600),
        password_policy=PasswordPolicyConfig(
            min_length=_int("PW_MIN_LENGTH", 12),
            max_length=_int("PW_MAX_LENGTH", 128),
            require_upper=_bool("PW_REQUIRE_UPPER", True),
            require_lower=_bool("PW_REQUIRE_LOWER", True),
            require_digit=_bool("PW_REQUIRE_DIGIT", True),
            require_symbol=_bool("PW_REQUIRE_SYMBOL", True),
            min_classes=_int("PW_MIN_CLASSES", 0),
            blocklist_path=_env("PW_BLOCKLIST", ""),
        ),
        http_host=_env("HTTP_HOST", "127.0.0.1"),
        http_port=_int("HTTP_PORT", 8093),
        monitoring_host=_env("HTTP_MONITORING_HOST", "127.0.0.1"),
        monitoring_port=_int("HTTP_MONITORING_PORT", 8094),
    )
