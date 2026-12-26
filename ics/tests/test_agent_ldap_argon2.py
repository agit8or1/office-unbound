"""ES-M1: directory passwords are argon2id ({ARGON2}), not salted SHA-1 ({SSHA}); the module and slapd's own hashing scheme are set
before the first argon2 value is written, also on a directory that was set up by an older agent."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402

GOOD = "{ARGON2}$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
PW = "Correct-horse-battery-staple-42"


class X:
    """Records commands; slappasswd answers with `hash_out`."""
    def __init__(self, hash_out=GOOD):
        self.cmds, self.hash_out = [], hash_out

    def run(self, argv, input=None, **kw):
        self.cmds.append((argv, input))
        out = self.hash_out + "\n" if argv[0] == h.BIN["slappasswd"] else ""
        return subprocess.CompletedProcess(argv, 0, out, "")


@pytest.fixture
def directory(monkeypatch):
    """A slapd as an older agent left it: no argon2 module, no olcPasswordHash. Records every LDIF in order."""
    state = {"modules": "dn: cn=module{0},cn=config\nolcModuleLoad: {0}back_mdb\nolcModuleLoad: {1}memberof\n", "frontend": "", "ldif": [],
             "exists": True}

    def search(x, base, flt, attrs, scope="sub", limit=None):
        if base == "cn=module{0},cn=config":
            return state["modules"]
        if base == "olcDatabase={-1}frontend,cn=config":
            return state["frontend"]
        return ""

    def ldapi(x, ldif, what, add=False):
        state["ldif"].append(ldif)
        if "olcModuleLoad: argon2" in ldif:
            state["modules"] += "olcModuleLoad: {2}argon2 m=19456 t=2 p=1\n"
        if "olcPasswordHash: {ARGON2}" in ldif:
            state["frontend"] = "olcPasswordHash: {ARGON2}\n"
    monkeypatch.setattr(h, "ldap_search", search)
    monkeypatch.setattr(h, "ldapi", ldapi)
    monkeypatch.setattr(h, "exists", lambda x, dn: state["exists"])
    return state


def test_password_hash_is_argon2id_with_the_password_on_stdin_only():
    x = X()
    assert h.password_hash(x, PW) == GOOD
    (argv, stdin), = x.cmds
    assert argv == ["/usr/sbin/slappasswd", "-o", "module-load=argon2 m=19456 t=2 p=1", "-h", "{ARGON2}", "-T", "/dev/stdin"]
    assert stdin == PW and PW not in " ".join(argv)


@pytest.mark.parametrize("out", ["", "{SSHA}c2VjcmV0c2VjcmV0", "{ARGON2}$argon2i$v=19$m=4096,t=3,p=1$c2FsdHNhbHQ$DKlexoEJUoZTmkAAC3SaMWk30El9",
                                 GOOD.replace("m=19456", "m=4096"), "slappasswd: unknown scheme"])
def test_anything_but_an_argon2id_hash_with_our_parameters_is_refused(out):
    with pytest.raises(h.Failed, match="argon2id"):
        h.password_hash(X(out), PW)


def test_an_existing_directory_is_upgraded_before_the_first_argon2_password(directory):
    """ldap_user on a directory from an older agent: the module and the scheme are added first, then the {ARGON2} value."""
    r = h.ldap_user({"domain": "e2e.example", "uid": "alice", "given_name": "Alice", "surname": "Doe", "mail": "alice@e2e.example",
                     "password": PW, "groups": []}, X())
    assert r["uid"] == "alice"
    ld = directory["ldif"]
    i_mod = next(i for i, s in enumerate(ld) if "olcModuleLoad: argon2 m=19456 t=2 p=1" in s)
    i_scheme = next(i for i, s in enumerate(ld) if "olcPasswordHash: {ARGON2}" in s)
    i_pw = next(i for i, s in enumerate(ld) if "userPassword:" in s)
    assert i_mod < i_pw and i_scheme < i_pw and f"userPassword: {GOOD}" in ld[i_pw]
    assert not any("{SSHA}" in s or PW in s for s in ld)


def test_ensure_argon2_changes_nothing_when_already_configured(directory):
    directory["modules"] += "olcModuleLoad: {2}argon2 m=19456 t=2 p=1\n"
    directory["frontend"] = "olcPasswordHash: {ARGON2}\n"
    h.ensure_argon2(X())
    assert directory["ldif"] == []


def test_a_module_loaded_without_parameters_is_accepted_but_the_scheme_is_still_set(directory):
    directory["modules"] += "olcModuleLoad: {2}argon2.la\n"
    h.ensure_argon2(X())
    assert len(directory["ldif"]) == 1 and "olcPasswordHash: {ARGON2}" in directory["ldif"][0]


def test_no_sha1_password_code_is_left():
    src = open(h.__file__).read()
    assert "{SSHA}" not in src.replace("Existing {SSHA}", "") and "hashlib.sha1" not in src and not hasattr(h, "ssha")
