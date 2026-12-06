"""cfg.ldap_group (roadmap P4.2): one organisation group created, renamed/described or deleted; system group names refused by the schema AND
the helper. Uses the in-memory directory of test_agent_ldap_accounts, extended with entry adds (ldapmodify -a) and modrdn."""
import subprocess

import pytest

from ics.guest import agentcall, cloudinit

from . import test_agent_ldap_accounts as base   # puts ics/agent on sys.path
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import firstboot  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

D, B, BIND, G, P = base.D, base.B, base.BIND, base.G, base.P


class Dir2(base.Dir):
    def modify(self, ldif):
        lines = ldif.strip("\n").split("\n")
        if len(lines) > 1 and lines[1] == "changetype: modrdn":
            self.ldif.append(ldif)
            dn = lines[0][len("dn: "):]
            new = lines[2][len("newrdn: "):]
            ent = self.e.pop(dn)
            ent["cn"] = [new.partition("=")[2]]
            self.e[new + "," + dn.partition(",")[2]] = ent
            return
        super().modify(ldif)

    def run(self, ctx, argv, input=None, env=None, timeout=300, check=True, what=None):
        if argv == [h.BIN["ldapmodify"], "-Q", "-Y", "EXTERNAL", "-H", "ldapi:///", "-a"]:
            self.ldif.append(input)
            lines = input.strip("\n").split("\n")
            dn = lines[0][len("dn: "):]
            assert dn not in self.e
            ent = {}
            for ln in lines[1:]:
                k, _, v = ln.partition(": ")
                ent.setdefault(k, []).append(v)
            self.e[dn] = ent
            return subprocess.CompletedProcess(argv, 0, "", "")
        return super().run(ctx, argv, input, env, timeout, check, what)


@pytest.fixture()
def d(monkeypatch):
    dd = Dir2()
    for o in ("people", "groups"):
        dd.e[f"ou={o},{B}"] = {"objectClass": ["organizationalUnit"], "ou": [o]}
    monkeypatch.setattr(h.Ctx, "run", lambda self, *a, **k: dd.run(self, *a, **k))
    return dd


def _run(params):
    return h.handle({"action": "cfg.ldap_group", "params": params}, {"runbooks": {"cfg.ldap_list": {"enabled": True}}})   # implied


def test_registered_and_enabled_only_where_the_directory_is():
    assert "cfg.ldap_group" in c.CFG_RUNBOOKS and "cfg.ldap_group" in c.CHECKS and "cfg.ldap_group" in h.DISPATCH
    assert "cfg.ldap_group" in agentcall.GUEST_RUNBOOKS and "cfg.ldap_group" in firstboot.RUNBOOKS
    assert c.IMPLIED["cfg.ldap_group"] == "cfg.ldap_list"                       # identity VMs get it with the agent update
    assert "cfg.ldap_group" not in cloudinit.DIRECTORY_CFG                       # an older golden image would refuse the configuration
    assert "cfg.ldap_group" in c.with_implied({"cfg.ldap_list": {"enabled": True}})
    assert "cfg.ldap_group" not in c.with_implied({"cfg.hosts": {"enabled": True}})


@pytest.mark.parametrize("p", [
    {"domain": D, "op": "create", "cn": "Sales"},
    {"domain": D, "op": "create", "cn": "team-a", "description": "Team A (north) & co."},
    {"domain": D, "op": "update", "cn": "Sales", "new_cn": "Sales-EU"},
    {"domain": D, "op": "update", "cn": "Sales", "description": ""},
    {"domain": D, "op": "delete", "cn": "Sales"},
])
def test_valid_params_pass_unchanged(p):
    assert c.check_ldap_group(dict(p), {"enabled": True}) == p


@pytest.mark.parametrize("p", [
    {"domain": D, "op": "create", "cn": g} for g in ("opencloudUser", "OPENCLOUDADMIN", "opencloudSpaceAdmin", "mail-users", "org-admin",
                                                    "Org-Admin", "opencloudFoo", "admins", "ou-x", "default-roles-ou", "offline_access")
] + [
    {"domain": D, "op": "update", "cn": "Sales", "new_cn": "org-admin"},
    {"domain": D, "op": "update", "cn": "mail-users", "description": "x"},
    {"domain": D, "op": "delete", "cn": "opencloudUser"},
    {"domain": D, "op": "update", "cn": "Sales"},                                  # nothing to change
    {"domain": D, "op": "create", "cn": "Sales", "description": "two\nlines"},
    {"domain": D, "op": "create", "cn": "Sales", "description": ": base64 trick"},
    {"domain": D, "op": "create", "cn": "Sales", "description": "x" * 101},
    {"domain": D, "op": "create", "cn": "Sales,ou=people"},
    {"domain": D, "op": "create", "cn": "Sa les"},
    {"domain": D, "op": "create", "cn": "Sales", "new_cn": "X"},                   # create takes no new_cn
    {"domain": D, "op": "delete", "cn": "Sales", "description": "x"},
    {"domain": D, "op": "rename", "cn": "Sales"},
    {"domain": D, "op": "create", "cn": "Sales", "members": ["jane"]},
])
def test_refusals(p):
    with pytest.raises(Reject):
        c.check_ldap_group(p, {"enabled": True})


def test_create_describe_rename_delete_with_exact_ldif(d):
    d.person("jane")
    assert _run({"domain": D, "op": "create", "cn": "Sales", "description": "Sales team"}) == {"cn": "Sales", "created": True}
    assert d.ldif[-1] == f"dn: {G('Sales')}\nobjectClass: groupOfNames\ncn: Sales\nmember: {BIND}\ndescription: Sales team\n"
    with pytest.raises(h.Failed, match="already exists"):
        _run({"domain": D, "op": "create", "cn": "sales"})                        # LDAP compares cn without case
    r = _run({"domain": D, "op": "update", "cn": "sales", "description": "", "new_cn": "Sales-EU"})
    assert r == {"cn": "Sales-EU", "renamed_from": "Sales", "updated": True}
    assert d.ldif[-2] == f"dn: {G('Sales')}\nchangetype: modify\nreplace: description\n"
    assert d.ldif[-1] == f"dn: {G('Sales')}\nchangetype: modrdn\nnewrdn: cn=Sales-EU\ndeleteoldrdn: 1\n"
    assert G("Sales-EU") in d.e and not d.e[G("Sales-EU")].get("description")
    lst = h.handle({"action": "cfg.ldap_list", "params": {"domain": D}}, {"runbooks": {"cfg.ldap_list": {"enabled": True}}})
    assert lst["groups"] == [{"cn": "Sales-EU", "members": []}]
    _run({"domain": D, "op": "update", "cn": "Sales-EU", "description": "EU"})
    lst = h.handle({"action": "cfg.ldap_list", "params": {"domain": D}}, {"runbooks": {"cfg.ldap_list": {"enabled": True}}})
    assert lst["groups"] == [{"cn": "Sales-EU", "members": [], "description": "EU"}]
    assert _run({"domain": D, "op": "delete", "cn": "Sales-EU"}) == {"cn": "Sales-EU", "deleted": True}
    assert d.ldif[-1] == f"dn: {G('Sales-EU')}\nchangetype: delete\n" and G("Sales-EU") not in d.e
    assert _run({"domain": D, "op": "delete", "cn": "Sales-EU"}) == {"cn": "Sales-EU", "deleted": False}
    with pytest.raises(h.Failed, match="does not exist"):
        _run({"domain": D, "op": "update", "cn": "Ghost", "description": "x"})


def test_rename_onto_another_group_is_refused(d):
    d.group("Sales")
    d.group("Support")
    with pytest.raises(h.Failed, match="already exists"):
        _run({"domain": D, "op": "update", "cn": "Sales", "new_cn": "support"})
    assert d.ldif == []


def test_the_helper_refuses_system_groups_even_if_the_spool_skipped_the_schema(d):
    d.group("org-admin", "jane")
    for p in ({"domain": D, "op": "delete", "cn": "org-admin"}, {"domain": D, "op": "update", "cn": "Sales", "new_cn": "mail-users"}):
        with pytest.raises(h.Failed, match="system group"):
            h.ldap_group(p, h.Ctx({}))
    assert d.ldif == [] and G("org-admin") in d.e
