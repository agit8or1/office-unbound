#!/usr/bin/python3
"""ES-M1 lab check, run by run.sh (see there). Uses the node agent's own ensure_argon2/password_hash against a real slapd."""
import base64, hashlib, os, secrets, subprocess, sys
T, X, AG = sys.argv[1:4]
sys.path.insert(0, AG)
from ou_agent import cfghelper as h
URL = open(f"{T}/url").read().strip()
ENV = {"LD_LIBRARY_PATH": f"{X}/usr/lib/x86_64-linux-gnu", "PATH": "/usr/bin:/bin"}
def tool(name, *a, input=None):
    return subprocess.run([f"{X}/usr/bin/{name}", *a], input=input, capture_output=True, text=True, env=ENV)
def ldapi(x, ldif, what, add=False):
    r = tool("ldapmodify", "-Q", "-Y", "EXTERNAL", "-H", URL, *(["-a"] if add else []), input=ldif)
    assert r.returncode == 0, (what, r.stderr)
def ldap_search(x, base, flt, attrs, scope="sub", limit=None):
    return tool("ldapsearch", "-LLL", "-Q", "-o", "ldif-wrap=no", "-Y", "EXTERNAL", "-H", URL, "-b", base, "-s", scope, flt, *attrs).stdout
h.ldapi, h.ldap_search = ldapi, ldap_search
h.BIN["slappasswd"] = f"{T}/slappasswd"
class Xr:
    def run(self, argv, input=None, what=None, **kw):
        r = subprocess.run(argv, input=input, capture_output=True, text=True)
        if r.returncode: raise h.Failed(f"{what}: {r.stderr}")
        return r
x = Xr()
def bind(dn, pw):
    return tool("ldapwhoami", "-x", "-H", "ldap://127.0.0.1:38989", "-D", dn, "-w", pw).returncode == 0   # throwaway test passwords
ldapi(x, "dn: dc=t\nobjectClass: dcObject\nobjectClass: organization\no: t\ndc: t\n\ndn: ou=people,dc=t\nobjectClass: organizationalUnit\nou: people\n", "base", add=True)
# an existing user with the OLD hash (exactly the removed ssha() formula)
old_pw = "Old-ssha-" + secrets.token_hex(8); salt = secrets.token_bytes(8)
ssha = "{SSHA}" + base64.b64encode(hashlib.sha1(old_pw.encode() + salt).digest() + salt).decode()
ldapi(x, f"dn: uid=bob,ou=people,dc=t\nobjectClass: inetOrgPerson\nuid: bob\ncn: Bob\nsn: B\nuserPassword: {ssha}\n", "bob", add=True)
ok1 = bind("uid=bob,ou=people,dc=t", old_pw); print("1 old {SSHA} user binds before the upgrade:", ok1); assert ok1
h.ensure_argon2(x)
mod = "argon2 m=19456 t=2 p=1" in ldap_search(x, "cn=module{0},cn=config", "(objectClass=*)", ["olcModuleLoad"], "base")
sch = "olcPasswordHash: {ARGON2}" in ldap_search(x, "olcDatabase={-1}frontend,cn=config", "(objectClass=*)", ["olcPasswordHash"], "base")
assert mod and sch
print("2 after ensure_argon2: module", "argon2 m=19456 t=2 p=1" in ldap_search(x, "cn=module{0},cn=config", "(objectClass=*)", ["olcModuleLoad"], "base"),
      "| scheme", "olcPasswordHash: {ARGON2}" in ldap_search(x, "olcDatabase={-1}frontend,cn=config", "(objectClass=*)", ["olcPasswordHash"], "base"))
h.ensure_argon2(x); print("  ensure_argon2 again: no error (idempotent)")
pw = "New-argon-" + secrets.token_hex(8)
hv = h.password_hash(x, pw)
ldapi(x, f"dn: uid=alice,ou=people,dc=t\nobjectClass: inetOrgPerson\nuid: alice\ncn: Alice\nsn: A\nuserPassword: {hv}\n", "alice", add=True)
assert hv.startswith("{ARGON2}$argon2id$v=19$m=19456,t=2,p=1$") and bind("uid=alice,ou=people,dc=t", pw) and not bind("uid=alice,ou=people,dc=t", pw + "x")
print("3 agent-made hash:", hv.split("$")[0:4], "| bind right pw:", bind("uid=alice,ou=people,dc=t", pw), "| wrong pw:", bind("uid=alice,ou=people,dc=t", pw + "x"))
pw2 = "Changed-" + secrets.token_hex(8)
r = tool("ldappasswd", "-x", "-H", "ldap://127.0.0.1:38989", "-D", "uid=alice,ou=people,dc=t", "-w", pw, "-s", pw2)
stored = [l for l in ldap_search(x, "uid=alice,ou=people,dc=t", "(objectClass=*)", ["userPassword"], "base").splitlines() if l.startswith("userPassword")][0]
val = base64.b64decode(stored.split(":: ", 1)[1]).decode() if ":: " in stored else stored.split(": ", 1)[1]
assert r.returncode == 0 and val.startswith("{ARGON2}$argon2id$v=19$m=19456,t=2,p=1$") and bind("uid=alice,ou=people,dc=t", pw2) and not bind("uid=alice,ou=people,dc=t", pw)
print("4 Password Modify (as Keycloak does) rc", r.returncode, "| stored:", "$".join(val.split("$")[:4]), "| new pw binds:", bind("uid=alice,ou=people,dc=t", pw2), "| old pw:", bind("uid=alice,ou=people,dc=t", pw))
ok5 = bind("uid=bob,ou=people,dc=t", old_pw); print("5 old {SSHA} user still binds after the upgrade:", ok5); assert ok5
print("RESULT: all checks passed")
