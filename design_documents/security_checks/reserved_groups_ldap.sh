#!/bin/sh
# READ-ONLY: list every group under the tenant subtree whose cn is a reserved
# core/deployment role name. cn uses caseIgnoreMatch, so this also catches
# System_Admin, " system_admin " etc. Use a read-only bind.
#   LDAP_URI=ldaps://... BIND_DN=... BASE=ou=tenants,dc=... sh reserved_groups_ldap.sh
ldapsearch -x -H "$LDAP_URI" -D "$BIND_DN" -W -b "$BASE" -s sub -LLL \
  '(&(objectClass=groupOfNames)(|(cn=system_*)(cn=tenant_admin)(cn=erasure_admin)(cn=accountability_reader)))' \
  dn cn member createTimestamp creatorsName modifyTimestamp modifiersName
