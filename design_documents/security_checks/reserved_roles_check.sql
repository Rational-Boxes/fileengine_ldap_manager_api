-- READ-ONLY audit of reserved-role exposure. psql -v ON_ERROR_STOP=1 -f reserved_roles_check.sql
BEGIN READ ONLY;
-- 1. Reserved roles stored in the core's user_roles (honoured by resolve_effective_roles).
SELECT format($q$SELECT %L AS tenant, user_name, role_name, created_at FROM %I.user_roles
  WHERE lower(btrim(role_name)) LIKE 'system\_%%'
     OR lower(btrim(role_name)) IN ('tenant_admin','erasure_admin','accountability_reader','administrators','erasure_admins')$q$,
  table_schema, table_schema)
FROM information_schema.tables
WHERE table_name = 'user_roles' AND table_schema LIKE 'tenant\_%'
\gexec
-- 2. Reserved-name role creations / assignments recorded by ldap_manager.
SELECT format($q$SELECT %L AS tenant, ts, actor, action, target_uid, detail FROM %I.audit_log
  WHERE action IN ('role_create','role_assign_user','role.create','role.assign')
    AND (lower(btrim(target_uid)) LIKE 'system\_%%' OR lower(btrim(coalesce(detail->>'role',''))) LIKE 'system\_%%'
         OR lower(btrim(target_uid)) IN ('tenant_admin','erasure_admin','accountability_reader')
         OR lower(btrim(coalesce(detail->>'role',''))) IN ('tenant_admin','erasure_admin','accountability_reader'))
  ORDER BY ts$q$, table_schema, table_schema)
FROM information_schema.tables
WHERE table_name = 'audit_log' AND table_schema LIKE 'tenant\_%'
\gexec
ROLLBACK;
