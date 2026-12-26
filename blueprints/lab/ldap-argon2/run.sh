#!/usr/bin/env bash
# ES-M1 lab check: the node agent's argon2 password code against a REAL slapd (Ubuntu 24.04 packages), unprivileged, no install.
# Downloads slapd/ldap-utils (+ libs the host lacks) with `apt-get download`, extracts them into a temp dir, starts slapd as the calling
# user on ldapi + 127.0.0.1:38989 configured like a directory from an older agent (no argon2 module, default hash scheme), then runs
# check.py: old {SSHA} bind, ensure_argon2 (module + olcPasswordHash at runtime, idempotent), agent-made {ARGON2} bind, Password Modify
# (as Keycloak) stored as argon2id, old {SSHA} still binds. Usage: blueprints/lab/ldap-argon2/run.sh   (exit 0 = all checks true)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); AGENT=$(cd "$HERE/../../../ics/agent" && pwd)
W=$(mktemp -d); trap 'kill "$(cat "$W/live/run/slapd.pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "$W"' EXIT
X=$W/x; T=$W/live; mkdir -p "$X" "$T/cfg" "$T/db" "$T/run"
( cd "$W" && for p in slapd ldap-utils libltdl7 libodbc2 libargon2-1; do apt-get download -q "$p" >/dev/null 2>&1; done
  for d in ./*.deb; do dpkg-deb -x "$d" "$X"; done )
echo "slapd $(dpkg-deb -f "$W"/slapd_*.deb Version)"
export LD_LIBRARY_PATH=$X/usr/lib/x86_64-linux-gnu
U=$(id -u); G=$(id -g); PEER="gidNumber=$G+uidNumber=$U,cn=peercred,cn=external,cn=auth"
cat > "$T/config.ldif" <<LDIF
dn: cn=config
objectClass: olcGlobal
cn: config
olcPidFile: $T/run/slapd.pid

dn: cn=module{0},cn=config
objectClass: olcModuleList
cn: module{0}
olcModulePath: $X/usr/lib/ldap
olcModuleLoad: back_mdb

dn: cn=schema,cn=config
objectClass: olcSchemaConfig
cn: schema

include: file://$X/etc/ldap/schema/core.ldif
include: file://$X/etc/ldap/schema/cosine.ldif
include: file://$X/etc/ldap/schema/nis.ldif
include: file://$X/etc/ldap/schema/inetorgperson.ldif

dn: olcDatabase={-1}frontend,cn=config
objectClass: olcDatabaseConfig
objectClass: olcFrontendConfig
olcDatabase: {-1}frontend

dn: olcDatabase={0}config,cn=config
objectClass: olcDatabaseConfig
olcDatabase: {0}config
olcAccess: {0}to * by dn.exact=$PEER manage by * none

dn: olcDatabase={1}mdb,cn=config
objectClass: olcDatabaseConfig
objectClass: olcMdbConfig
olcDatabase: {1}mdb
olcSuffix: dc=t
olcDbDirectory: $T/db
olcRootDN: $PEER
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by * none
olcAccess: {1}to * by self read by * none
LDIF
"$X/usr/sbin/slapadd" -n0 -F "$T/cfg" -l "$T/config.ldif" >/dev/null
ENC=$(python3 -I -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$T/run/ldapi"); echo "ldapi://$ENC" > "$T/url"
"$X/usr/sbin/slapd" -F "$T/cfg" -h "ldapi://$ENC ldap://127.0.0.1:38989/"
for _ in $(seq 20); do [ -S "$T/run/ldapi" ] && break; sleep 0.25; done
printf '#!/bin/sh\nLD_LIBRARY_PATH=%s exec %s -o module-path=%s "$@"\n' "$LD_LIBRARY_PATH" "$X/usr/sbin/slappasswd" "$X/usr/lib/ldap" > "$T/slappasswd"
chmod +x "$T/slappasswd"
env -u LD_LIBRARY_PATH /usr/bin/python3 -I "$HERE/check.py" "$T" "$X" "$AGENT"   # asserts every check; non-zero exit on any failure
