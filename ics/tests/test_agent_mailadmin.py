"""Mailbox administration runbooks of deployed VMs (roadmap P4.2; ou_agent gwmbxspec.py / gwmbx.py, mbxhelper --stdin): closed schemas,
registration, privilege separation (the mail steps run as the gromox user through runuser, the lab-proven mbxhelper re-validates), and the
helper's behaviour against the sqlite stand-in of test_mbxhelper and in-memory stand-ins for postfix, Keycloak and OpenCloud's Graph API."""
import copy
import io
import json
import os
import sys
import urllib.error
import urllib.parse

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
from ou_agent import cfghelper as h  # noqa: E402
from ou_agent import cfgspec as c  # noqa: E402
from ou_agent import firstboot, gwmbx, gwmbxspec, lchelper, mbxhelper, runbooks  # noqa: E402
from ou_agent.proto import Reject  # noqa: E402

from ics.deploy import configure  # noqa: E402
from ics.guest import agentcall  # noqa: E402

from .test_agent_deprovision import X  # noqa: E402
from .test_mbxhelper import node  # noqa: E402,F401  (fixture: gromox tables in sqlite, domain x.test, people alice/bob)

PW = "B" * 32


def _chk(a, p):
    return c.CHECKS[a](copy.deepcopy(p), {"enabled": True})


# ---------------------------------------------------------------- registration and schemas
def test_registered_everywhere_and_implied_by_the_role_markers():
    for r in gwmbxspec.GW_MBX_RUNBOOKS:
        assert r in c.CFG_RUNBOOKS and r in c.CHECKS and r in h.DISPATCH and r in agentcall.GUEST_RUNBOOKS and r in firstboot.RUNBOOKS
    gw = c.with_implied({"cfg.gromox": {"enabled": True}})
    assert {"cfg.gw_mbx_state", "cfg.gw_aliases", "cfg.gw_shared_create", "cfg.gw_shared_delete", "cfg.gw_shared_access", "cfg.gw_quota"} <= set(gw)
    assert "cfg.oc_quota" not in gw and "cfg.oc_quota" in c.with_implied({"podman.deploy_unit": {"enabled": True}})
    assert "cfg.gw_aliases" not in c.with_implied({"cfg.ldap_list": {"enabled": True}})
    cfg = runbooks.validate_config({"runbooks": {"cfg.hosts": {"enabled": True}, "cfg.gromox": {"enabled": True}}})
    assert "cfg.gw_quota" in runbooks.capabilities(cfg)
    # the admin password of cfg.oc_quota is redacted in the ICS audit and scrubbed on the node
    p = {"files_host": "cloud.acme.example", "auth_host": "auth.acme.example", "realm": "ou", "username": "ou-admin", "admin_password": PW, "set": None}
    assert configure.redact("cfg.oc_quota", p)["admin_password"] == "[redacted]" and h.Ctx(p).scrub("x " + PW) == "x ***"
    # the stdin-only overview is never reachable through the lab unit's allowlist
    assert "gromox.domain_state" not in runbooks.__dict__.get("USER_RUNBOOKS", {}) and "gromox.domain_state" not in mbxhelper.DISPATCH


def test_valid_params_pass_unchanged():
    D = "acme.example"
    for a, p in (("cfg.gw_mbx_state", {"domain": D}),
                 ("cfg.gw_aliases", {"domain": D, "user": "jane", "aliases": ["help@acme.example", "j.doe@acme.example"]}),
                 ("cfg.gw_aliases", {"domain": D, "user": "jane", "aliases": []}),
                 ("cfg.gw_shared_create", {"domain": D, "name": "support", "display_name": "Support desk"}),
                 ("cfg.gw_shared_delete", {"domain": D, "name": "support"}),
                 ("cfg.gw_shared_access", {"domain": D, "name": "support", "user": "jane", "kind": "send_as", "grant": True}),
                 ("cfg.gw_quota", {"domain": D, "user": "jane", "send_kb": 1024, "receive_kb": 1024, "storage_kb": 1024}),
                 ("cfg.gw_quota", {"domain": D, "user": "jane", "send_kb": None, "receive_kb": None, "storage_kb": None}),
                 ("cfg.oc_quota", {"files_host": "cloud.acme.example", "auth_host": "auth.acme.example", "realm": "ou", "username": "ou-admin",
                                   "admin_password": PW, "set": {"uid": "jane", "quota_bytes": 0}})):
        assert _chk(a, p) == p, a


OC = {"files_host": "cloud.acme.example", "auth_host": "auth.acme.example", "realm": "ou", "username": "ou-admin", "admin_password": PW, "set": None}


@pytest.mark.parametrize("a,p", [
    ("cfg.gw_mbx_state", {"domain": "../x"}), ("cfg.gw_mbx_state", {"domain": "acme.example", "all": True}),
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": ["help@other.example"]}),     # only the deployment's own domain
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": ["jane@acme.example"]}),      # its own address
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": ["a@acme.example", "a@acme.example"]}),
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": ["x'; DROP TABLE users;--@acme.example"]}),
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "Jane", "aliases": []}),
    ("cfg.gw_aliases", {"domain": "acme.example", "user": "jane", "aliases": [f"a{i}@acme.example" for i in range(21)]}),
    ("cfg.gw_shared_create", {"domain": "acme.example", "name": "support", "display_name": "<script>"}),
    ("cfg.gw_shared_create", {"domain": "acme.example", "name": "../etc", "display_name": "x"}),
    ("cfg.gw_shared_delete", {"domain": "acme.example", "name": "support", "erase": True}),
    ("cfg.gw_shared_access", {"domain": "acme.example", "name": "support", "user": "support", "kind": "send_as", "grant": True}),
    ("cfg.gw_shared_access", {"domain": "acme.example", "name": "support", "user": "jane", "kind": "owner", "grant": True}),
    ("cfg.gw_shared_access", {"domain": "acme.example", "name": "support", "user": "jane", "kind": "send_as", "grant": "yes"}),
    ("cfg.gw_quota", {"domain": "acme.example", "user": "jane", "send_kb": 0, "receive_kb": None, "storage_kb": None}),
    ("cfg.gw_quota", {"domain": "acme.example", "user": "jane", "send_kb": 2 ** 31, "receive_kb": None, "storage_kb": None}),
    ("cfg.oc_quota", {**OC, "admin_password": "short"}), ("cfg.oc_quota", {**OC, "auth_host": "evil/x"}),
    ("cfg.oc_quota", {**OC, "set": {"uid": "jane", "quota_bytes": -1}}), ("cfg.oc_quota", {**OC, "set": {"uid": "jane"}}),
    ("cfg.oc_quota", {**OC, "set": {"uid": "jane", "quota_bytes": True}}), ("cfg.oc_quota", {**OC, "extra": 1}),
])
def test_refusals(a, p):
    with pytest.raises(Reject):
        _chk(a, p)


# ---------------------------------------------------------------- mbxhelper --stdin (the code that runs as the gromox user)
def _stdin(req):
    out = io.StringIO()
    assert mbxhelper.stdin_main(io.StringIO(json.dumps(req)), out) == 0
    return json.loads(out.getvalue())


def test_stdin_helper_revalidates_and_accepts_only_the_active_domain(node):
    c_, cfg, tmp = node
    r = _stdin({"action": "gromox.set_aliases", "params": {"user": "alice", "aliases": ["a1@x.test"]}, "domain": "x.test"})
    assert r == {"result": {"mail": "alice@x.test", "aliases": ["a1@x.test"]}}
    # the request's domain is the ONLY alias domain (no gromox.json on deployed VMs): another one is refused by the helper itself
    r = _stdin({"action": "gromox.set_aliases", "params": {"user": "alice", "aliases": ["a1@alt.test"]}, "domain": "x.test"})
    assert r["rejected"]["code"] == "domain_not_allowed"
    assert _stdin({"action": "gromox.set_aliases", "params": {"user": "alice", "aliases": []}, "domain": "alt.test"})["rejected"]["code"] == "no_domain"
    c_.execute("UPDATE domains SET domain_status = 1")
    assert _stdin({"action": "gromox.domain_state", "params": {}, "domain": "x.test"})["rejected"]["code"] == "no_domain"
    c_.execute("UPDATE domains SET domain_status = 0")
    for bad, code in (({"action": "service.restart", "params": {}, "domain": "x.test"}, "not_allowed"),
                      ({"action": "gromox.set_aliases", "params": {"user": "alice; id", "aliases": []}, "domain": "x.test"}, "bad_params"),
                      ({"action": "gromox.set_aliases", "params": {"user": "alice", "aliases": []}, "domain": "x.test", "x": 1}, "bad_params"),
                      ({"action": "gromox.domain_state", "params": {}, "domain": "x.test\n"}, "bad_params")):
        assert _stdin(bad)["rejected"]["code"] == code, bad
    out = io.StringIO()
    mbxhelper.stdin_main(io.StringIO("not json"), out)
    assert json.loads(out.getvalue())["rejected"]["code"] == "bad_params"


def test_stdin_domain_state_lists_mailboxes_aliases_shared_rights_and_quotas(node):
    c_, cfg, tmp = node
    _stdin({"action": "gromox.set_aliases", "params": {"user": "alice", "aliases": ["help@x.test"]}, "domain": "x.test"})
    _stdin({"action": "gromox.shared_create", "params": {"name": "support", "display_name": "Support desk"}, "domain": "x.test"})
    _stdin({"action": "gromox.shared_access", "params": {"name": "support", "user": "bob", "kind": "send_as", "grant": True}, "domain": "x.test"})
    _stdin({"action": "gromox.set_quota", "params": {"user": "alice", "send_kb": 1024, "receive_kb": 1024, "storage_kb": 1024}, "domain": "x.test"})
    st = _stdin({"action": "gromox.domain_state", "params": {}, "domain": "x.test"})["result"]
    boxes = {b["mail"]: b for b in st["mailboxes"]}
    assert st["aliases"] == {"alice@x.test": ["help@x.test"]} and st["truncated"] is False
    assert boxes["alice@x.test"]["state"] == "active" and boxes["alice@x.test"]["quota"]["storage_kb"] == 1024
    assert boxes["legacy@x.test"]["state"] == "suspended" and "quota" not in boxes["legacy@x.test"]
    s = boxes["support@x.test"]
    assert s["state"] == "shared" and s["login"] is False and s["display_name"] == "Support desk"
    assert s["members"] == {"full_access": [], "send_as": ["bob@x.test"], "send_on_behalf": []}


# ---------------------------------------------------------------- the root helper: runuser as gromox, then the real helper
def _as_child(argv, inp):
    """What `runuser -u gromox ... python3 -m ou_agent.mbxhelper --stdin` does, run in-process against the sqlite stand-in."""
    assert argv[:9] == [h.BIN["runuser"], "-u", "gromox", "-g", "gromox", "-G", "gromoxcf", "--", "/usr/bin/env"]
    assert argv[9] == "-i" and argv[-4:] == [h.BIN["python3"], "-m", "ou_agent.mbxhelper", "--stdin"] and "PYTHONPATH=/opt/ou-agent" in argv
    out = io.StringIO()
    mbxhelper.stdin_main(io.StringIO(inp), out)
    return 0, out.getvalue()


def _gx(extra=None):
    return X({"runuser": _as_child, "postconf": lambda a, i: (0, ""), "systemctl": lambda a, i: (0, ""), "postfix": lambda a, i: (0, ""),
              **(extra or {})})


def test_mail_runbooks_run_as_gromox_and_check_what_the_helper_did(node, tmp_path, monkeypatch):
    c_, cfg, tmp = node
    vmbox, valias = tmp_path / "mysql-vmbox.cf", tmp_path / "mysql-valias.cf"
    vmbox.write_text("user=gromox\npassword=" + PW + "\ndbname=email\nhosts=127.0.0.1\nquery=SELECT username FROM users WHERE username='%s'\n")
    monkeypatch.setattr(gwmbx, "VMBOX_CF", str(vmbox))
    monkeypatch.setattr(gwmbx, "VALIAS_CF", str(valias))
    monkeypatch.setattr(h, "_gid", lambda name: os.getgid())
    owners = []
    monkeypatch.setattr(h.os, "chown", lambda path, uid, gid: owners.append((uid, gid)))   # root:postfix on the node; not as the test user
    monkeypatch.setattr(lchelper, "_ldap_bind", lambda: ({"ldap_host": "10.0.0.5", "bind_password": PW}, "dc=x"))
    monkeypatch.setattr(h, "_ldap_people", lambda x, p, base, mail: None)
    maps = {"cur": ""}

    def postconf(a, i):
        if a[1] == "-h":
            return 0, maps["cur"] + "\n"
        maps["cur"] = a[2].split("=", 1)[1]
        return 0, ""
    x = _gx({"postconf": postconf})
    r = gwmbx.gw_aliases(_chk("cfg.gw_aliases", {"domain": "x.test", "user": "alice", "aliases": ["help@x.test"]}), x)
    assert r["aliases"] == ["help@x.test"] and r["postfix_map_updated"] is True
    assert maps["cur"] == "mysql:" + str(valias) and ["/usr/bin/systemctl", "reload", "postfix"] in x.calls
    body = valias.read_text()
    assert "query=SELECT mainname FROM aliases WHERE aliasname='%s'" in body and "password=" + PW in body and "username FROM users" not in body
    assert oct(valias.stat().st_mode & 0o777) == "0o640" and (0, os.getgid()) in owners           # root:postfix, 0640
    import inspect
    assert "gwmbx.alias_map(x)" in inspect.getsource(h.gromox)                                    # cfg.gromox installs it on new VMs too
    x2 = _gx({"postconf": postconf})                                           # second time: nothing to change, no reload
    gwmbx.gw_aliases(_chk("cfg.gw_aliases", {"domain": "x.test", "user": "alice", "aliases": []}), x2)
    assert not any(a[0].endswith("systemctl") for a in x2.calls)
    assert all(a[0] != "/bin/sh" and "-c" not in a for a in x.calls + x2.calls)  # argv only, never a shell
    # shared mailbox, rights, quota through the real helper
    r = gwmbx.gw_shared_create(_chk("cfg.gw_shared_create", {"domain": "x.test", "name": "support", "display_name": "Support"}), _gx())
    assert r == {"mail": "support@x.test", "address_status": 4}
    r = gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "bob", "kind": "full_access", "grant": True}), _gx())
    assert r["members"]["full_access"] == ["bob@x.test"]
    r = gwmbx.gw_quota(_chk("cfg.gw_quota", {"domain": "x.test", "user": "alice", "send_kb": 2048, "receive_kb": 2048, "storage_kb": 2048}), _gx())
    assert r["storage_kb"] == 2048
    # the helper's refusal reaches the ICS as a refusal (rights on a PERSONAL mailbox are never changed here)
    with pytest.raises(Reject) as e:
        gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "alice", "user": "bob", "kind": "send_as", "grant": True}), _gx())
    assert e.value.code == "not_shared"


def test_gw_lists_schema_builds_every_address_from_the_own_domain():
    D = "acme.example"
    ok = {"domain": D, "lists": {"sales": ["jane", "bob"], "team": ["bob"]}}
    assert _chk("cfg.gw_lists", ok) == {"domain": D, "lists": {"sales": ["bob", "jane"], "team": ["bob"]}}
    assert _chk("cfg.gw_lists", {"domain": D, "lists": {}}) == {"domain": D, "lists": {}}
    assert "cfg.gw_lists" in c.with_implied({"cfg.gromox": {"enabled": True}})
    for bad in ({"sales": []}, {"sales": ["jane@other.example"]}, {"sales": ["jane", "jane"]}, {"sales": ["sales"]},
                {"Sales": ["jane"]}, {"sales": ["team"], "team": ["bob"]}, {"sales": "jane"}, {"../x": ["jane"]},
                {"sales": [f"u{i}" for i in range(501)]}, {f"g{i}": ["jane"] for i in range(201)}):
        with pytest.raises(Reject):
            _chk("cfg.gw_lists", {"domain": D, "lists": bad})
    with pytest.raises(Reject):
        _chk("cfg.gw_lists", {"domain": D, "lists": {}, "forward": "x@evil.example"})


def test_gw_lists_writes_the_whole_table_adds_it_once_and_reloads_only_on_change(tmp_path, monkeypatch):
    vmbox, table = tmp_path / "mysql-vmbox.cf", tmp_path / "ou-lists"
    monkeypatch.setattr(gwmbx, "VMBOX_CF", str(vmbox))
    monkeypatch.setattr(gwmbx, "LISTS_MAP", str(table))
    monkeypatch.setattr(h.os, "chown", lambda path, uid, gid: None)
    p = _chk("cfg.gw_lists", {"domain": "x.test", "lists": {"sales": ["bob", "alice"]}})
    with pytest.raises(h.Failed):                                    # not a mail server: nothing written
        gwmbx.gw_lists(p, _gx())
    assert not table.exists()
    vmbox.write_text("user=gromox\n")
    maps = {"cur": "mysql:/etc/postfix/mysql-valias.cf"}

    def postconf(a, i):
        if a[1] == "-h":
            return 0, maps["cur"] + "\n"
        maps["cur"] = a[2].split("=", 1)[1]
        return 0, ""
    x = _gx({"postconf": postconf})
    r = gwmbx.gw_lists(p, x)
    assert r == {"lists": {"sales@x.test": 2}, "changed": True}
    assert maps["cur"] == "mysql:/etc/postfix/mysql-valias.cf, texthash:" + str(table)       # gromox's aliases stay first
    assert table.read_text().splitlines()[1:] == ["sales@x.test\talice@x.test, bob@x.test"]
    assert oct(table.stat().st_mode & 0o777) == "0o644" and ["/usr/bin/systemctl", "reload", "postfix"] in x.calls
    x2 = _gx({"postconf": postconf})                                   # same set again: no change, no reload
    assert gwmbx.gw_lists(p, x2)["changed"] is False and not any(a[0].endswith("systemctl") for a in x2.calls)
    x3 = _gx({"postconf": postconf})                                   # the whole set is replaced: a removed list disappears
    gwmbx.gw_lists(_chk("cfg.gw_lists", {"domain": "x.test", "lists": {}}), x3)
    assert table.read_text().splitlines()[1:] == [] and maps["cur"].count("texthash:") == 1
    assert all(a[0] != "/bin/sh" for a in x.calls + x2.calls + x3.calls)


def test_gw_group_mail_schema_names_only_listed_addresses():
    D = "acme.example"
    ok = {"domain": D, "lists": {"sales": ["jane"], "team": ["bob"]}, "internal": ["team", "sales"]}
    assert _chk("cfg.gw_group_mail", ok) == {"domain": D, "lists": {"sales": ["jane"], "team": ["bob"]}, "internal": ["sales", "team"]}
    assert "cfg.gw_group_mail" in c.with_implied({"cfg.gromox": {"enabled": True}})
    for bad in (["other"], ["sales", "sales"], "sales", ["Sales"], ["a@b.example"]):
        with pytest.raises(Reject):
            _chk("cfg.gw_group_mail", {"domain": D, "lists": {"sales": ["jane"]}, "internal": bad})
    with pytest.raises(Reject):                                         # the key is required: no silent default
        _chk("cfg.gw_group_mail", {"domain": D, "lists": {"sales": ["jane"]}})


def test_gw_group_mail_keeps_internal_addresses_to_the_organisation(tmp_path, monkeypatch):
    vmbox, table, senders = tmp_path / "mysql-vmbox.cf", tmp_path / "ou-lists", tmp_path / "ou-lists-senders"
    monkeypatch.setattr(gwmbx, "VMBOX_CF", str(vmbox))
    monkeypatch.setattr(gwmbx, "LISTS_MAP", str(table))
    monkeypatch.setattr(gwmbx, "SENDERS_MAP", str(senders))
    monkeypatch.setattr(gwmbx, "SENDERS_CHECK", "check_recipient_access texthash:" + str(senders))
    monkeypatch.setattr(gwmbx, "MEMBERS_DIR", str(tmp_path / "ou-lists-members"))
    monkeypatch.setattr(h.os, "chown", lambda path, uid, gid: None)
    p = _chk("cfg.gw_group_mail", {"domain": "x.test", "lists": {"sales": ["bob"], "news": ["alice"]}, "internal": ["sales"]})
    with pytest.raises(h.Failed):
        gwmbx.gw_group_mail(p, _gx())
    assert not table.exists() and not senders.exists()
    vmbox.write_text("user=gromox\n")
    conf = {"virtual_alias_maps": "mysql:/etc/postfix/mysql-valias.cf", "smtpd_recipient_restrictions": "",
            "smtpd_restriction_classes": "", "ou_group_internal": ""}
    order = []
    master = {}

    def postconf(a, i):
        if a[1] == "-P":
            if a[2] == "-h":
                return 0, master.get(a[3], "") + "\n"
            k, v = a[2].split("=", 1)
            master[k] = v
            return 0, ""
        if a[1] == "-h":
            return 0, conf.get(a[2], "") + "\n"
        k, v = a[2].split("=", 1)
        conf[k] = v
        order.append(k)
        return 0, ""
    x = _gx({"postconf": postconf})
    r = gwmbx.gw_group_mail(p, x)
    assert r == {"lists": {"news@x.test": 1, "sales@x.test": 1}, "internal": ["sales@x.test"], "members": [], "changed": True}
    assert senders.read_text().splitlines()[1:] == ["sales@x.test\tou_group_internal"]
    assert conf["smtpd_restriction_classes"] == "ou_group_internal, ou_group_senders"
    assert conf["ou_group_internal"] == "permit_mynetworks, permit_sasl_authenticated, reject"
    assert conf["smtpd_recipient_restrictions"] == "check_recipient_access texthash:" + str(senders)
    assert order.index("smtpd_restriction_classes") < order.index("smtpd_recipient_restrictions")   # the class exists before it is used
    names = [a[0].rsplit("/", 1)[-1] + " " + " ".join(a[1:2]) for a in x.calls]
    assert names.index("postfix check") < names.index("systemctl reload")
    x2 = _gx({"postconf": postconf})                                   # the same again: nothing changes, no reload
    assert gwmbx.gw_group_mail(p, x2)["changed"] is False and not any(a[0].endswith("systemctl") for a in x2.calls)
    x3 = _gx({"postconf": postconf})                                   # open again: the row goes, the settings stay (an empty table is harmless)
    gwmbx.gw_group_mail(_chk("cfg.gw_group_mail", {"domain": "x.test", "lists": {"sales": ["bob"]}, "internal": []}), x3)
    assert senders.read_text().splitlines()[1:] == [] and conf["smtpd_recipient_restrictions"].count("check_recipient_access") == 1
    conf["smtpd_recipient_restrictions"] = "permit_mynetworks, reject_unauth_destination"          # something else there: appended after it
    gwmbx.gw_group_mail(p, _gx({"postconf": postconf}))
    assert conf["smtpd_recipient_restrictions"] == "permit_mynetworks, reject_unauth_destination, check_recipient_access texthash:" + str(senders)


def test_gw_group_senders_schema():
    D = "acme.example"
    ok = {"domain": D, "lists": {"sales": ["jane"], "team": ["bob", "jane"]}, "internal": ["sales"], "members": ["team"]}
    assert _chk("cfg.gw_group_senders", ok)["members"] == ["team"]
    assert "cfg.gw_group_senders" in c.with_implied({"cfg.gromox": {"enabled": True}})
    for bad in (["nope"], ["sales"], ["team", "team"], "team", ["Team!"]):   # not a list address, both rules, twice, not a list, bad name
        with pytest.raises(Reject):
            _chk("cfg.gw_group_senders", {**ok, "members": bad})
    with pytest.raises(Reject):
        _chk("cfg.gw_group_senders", {k: v for k, v in ok.items() if k != "members"})


def test_gw_group_senders_keeps_an_address_to_its_members_and_removes_the_rule_again(tmp_path, monkeypatch):
    vmbox, table, senders, mdir = tmp_path / "mysql-vmbox.cf", tmp_path / "ou-lists", tmp_path / "ou-lists-senders", tmp_path / "ou-lists-members"
    vmbox.write_text("user=gromox\n")
    for k, v in (("VMBOX_CF", vmbox), ("LISTS_MAP", table), ("SENDERS_MAP", senders), ("MEMBERS_DIR", mdir)):
        monkeypatch.setattr(gwmbx, k, str(v))
    monkeypatch.setattr(gwmbx, "SENDERS_CHECK", "check_recipient_access texthash:" + str(senders))
    monkeypatch.setattr(h.os, "chown", lambda path, uid, gid: None)
    conf = {"virtual_alias_maps": "", "smtpd_recipient_restrictions": "", "smtpd_restriction_classes": "", "ou_group_internal": ""}
    order = []
    sub = "submission/inet/smtpd_recipient_restrictions"
    master = {sub: "permit_sasl_authenticated,reject"}               # smtps/inet has no override here: main.cf applies, left alone

    def postconf(a, i):
        if a[1] == "-P":
            if a[2] == "-h":
                return 0, (f"{a[3]} = {master[a[3]]}" if a[3] in master else "") + "\n"
            k, v = a[2].split("=", 1)
            master[k] = v
            order.append("-P " + k)
            return 0, ""
        if a[1] == "-h":
            return 0, conf.get(a[2], "") + "\n"
        if a[1] == "-X":
            for k in a[2:]:
                conf.pop(k)
                order.append("-X " + k)
            return 0, ""
        k, v = a[2].split("=", 1)
        conf[k] = v
        order.append(k)
        return 0, ""
    p = _chk("cfg.gw_group_senders", {"domain": "x.test", "lists": {"team": ["bob", "jane"], "news": ["alice"]}, "internal": ["news"],
                                      "members": ["team"]})
    cls = gwmbx.members_class("team")
    assert cls.startswith("ou_gm_") and cls.replace("_", "").isalnum()
    x = _gx({"postconf": postconf})
    r = gwmbx.gw_group_senders(p, x)
    assert r["members"] == ["team@x.test"] and r["internal"] == ["news@x.test"] and r["changed"] is True
    assert senders.read_text().splitlines()[1:] == ["news@x.test\tou_group_internal", f"team@x.test\t{cls}"]
    assert (mdir / cls).read_text().splitlines()[1:] == ["bob@x.test\tou_group_internal", "jane@x.test\tou_group_internal"]
    assert conf[cls] == f"check_sender_access texthash:{mdir}/{cls}, reject"
    assert conf["smtpd_restriction_classes"] == f"ou_group_internal, {cls}, ou_group_senders"
    assert order.index(cls) < order.index("smtpd_recipient_restrictions")                       # the class exists before it is used
    # 587/465 set their own recipient restrictions (permit_sasl_authenticated first): without the gate any signed-in person could write
    assert conf["ou_group_senders"] == "check_recipient_access texthash:" + str(senders)
    assert master == {sub: "ou_group_senders,permit_sasl_authenticated,reject"} and " " not in master[sub]
    assert order.index("ou_group_senders") < order.index("-P " + sub)                          # defined before the service uses it
    names = [a[0].rsplit("/", 1)[-1] + " " + " ".join(a[1:2]) for a in x.calls]
    assert names.index("postfix check") < names.index("systemctl reload")
    x2 = _gx({"postconf": postconf})                                                                # same again: no change, no reload
    assert gwmbx.gw_group_senders(p, x2)["changed"] is False and not any(a[0].endswith("systemctl") for a in x2.calls)
    assert master[sub].count("ou_group_senders") == 1
    master[sub] = "permit_sasl_authenticated,reject"                                                # cfg.gromox rewrote the line
    assert gwmbx.submission_gate(_gx({"postconf": postconf})) is True and master[sub].startswith("ou_group_senders,")
    p2 = _chk("cfg.gw_group_senders", {**p, "lists": {"team": ["jane"], "news": ["alice"]}})        # a member leaves: the table follows
    gwmbx.gw_group_senders(p2, _gx({"postconf": postconf}))
    assert (mdir / cls).read_text().splitlines()[1:] == ["jane@x.test\tou_group_internal"]
    x3 = _gx({"postconf": postconf})                                                                # back to organisation-only
    gwmbx.gw_group_mail(_chk("cfg.gw_group_mail", {"domain": "x.test", "lists": p2["lists"], "internal": ["news", "team"]}), x3)
    assert cls not in conf and conf["smtpd_restriction_classes"] == "ou_group_internal, ou_group_senders" and not (mdir / cls).exists()
    assert senders.read_text().splitlines()[1:] == ["news@x.test\tou_group_internal", "team@x.test\tou_group_internal"]
    assert any(a[0].endswith("systemctl") for a in x3.calls)


def test_shared_create_refuses_a_directory_persons_address(node, monkeypatch):
    monkeypatch.setattr(lchelper, "_ldap_bind", lambda: ({"ldap_host": "10.0.0.5", "bind_password": PW}, "dc=x"))
    monkeypatch.setattr(h, "_ldap_people", lambda x, p, base, mail: {"uuid": "u", "name": "Carol", "groups": set()})
    x = _gx()
    with pytest.raises(h.Failed, match="belongs to a person"):
        gwmbx.gw_shared_create(_chk("cfg.gw_shared_create", {"domain": "x.test", "name": "carol", "display_name": "C"}), x)
    assert x.calls == []


def _submission(monkeypatch, tmp_path):
    """A mail server's postfix for the send-as table: VMBOX_CF and SENDAS_MAP under tmp_path, 587/465 lines as cfg.gromox before 0.10.22
    wrote them (gromox's own sender login map only). Returns (map path, master.cf overrides, a postconf fake)."""
    vmbox, sendas = tmp_path / "mysql-vmbox.cf", tmp_path / "ou-sender-logins"
    vmbox.write_text("user=gromox\n")
    monkeypatch.setattr(gwmbx, "VMBOX_CF", str(vmbox))
    monkeypatch.setattr(gwmbx, "SENDAS_MAP", str(sendas))
    monkeypatch.setattr(h.os, "chown", lambda path, uid, gid: None)
    monkeypatch.setattr(gwmbx, "SENDER_LOGIN_MAPS", f"texthash:{sendas},mysql:/etc/postfix/mysql-sender-login.cf")
    master = {f"{svc}/smtpd_sender_login_maps": "mysql:/etc/postfix/mysql-sender-login.cf" for svc in gwmbx.SUBMISSION_SERVICES}

    def postconf(a, i):
        if a[1] == "-P" and a[2] == "-h":
            return 0, (f"{a[3]} = {master[a[3]]}" if a[3] in master else "") + "\n"
        if a[1] == "-P":
            k, v = a[2].split("=", 1)
            master[k] = v
        return 0, ""
    return sendas, master, postconf


def test_send_as_reaches_587_and_465_and_leaves_with_the_right_or_the_mailbox(node, monkeypatch, tmp_path):
    """Live 2026-12-09: a person granted send as a shared mailbox was refused on 587 (553 not owned by user): postfix's sender login map
    named only the shared mailbox itself. The grant now rebuilds a table of shared mailbox -> people looked up first on 587/465."""
    monkeypatch.setattr(lchelper, "_ldap_bind", lambda: ({}, "dc=x"))
    monkeypatch.setattr(h, "_ldap_people", lambda *a: None)
    sendas, master, postconf = _submission(monkeypatch, tmp_path)
    gwmbx.gw_shared_create(_chk("cfg.gw_shared_create", {"domain": "x.test", "name": "support", "display_name": "S"}), _gx())
    x = _gx({"postconf": postconf})
    r = gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "bob", "kind": "send_as", "grant": True}), x)
    assert r["submission"] == {"send_as_rows": 1, "changed": True}
    assert sendas.read_text().splitlines()[1:] == ["support@x.test\tsupport@x.test, bob@x.test"]
    assert set(master.values()) == {gwmbx.SENDER_LOGIN_MAPS} and " " not in gwmbx.SENDER_LOGIN_MAPS   # the table first, on both services
    names = [os.path.basename(a[0]) + " " + a[1] for a in x.calls]
    assert names.index("postfix check") < names.index("systemctl reload")
    x2 = _gx({"postconf": postconf})                                                           # full access only: the table is not touched
    r2 = gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "alice", "kind": "full_access", "grant": True}), x2)
    assert "submission" not in r2 and not any(a[0].endswith("systemctl") for a in x2.calls)
    gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "alice", "kind": "send_as", "grant": True}), _gx({"postconf": postconf}))
    assert sendas.read_text().splitlines()[1:] == ["support@x.test\tsupport@x.test, alice@x.test, bob@x.test"]
    x3 = _gx({"postconf": postconf})                                                           # the same state again: no reload
    assert gwmbx.sendas_sync(x3, "x.test")["changed"] is False and not any(a[0].endswith("systemctl") for a in x3.calls)
    gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "bob", "kind": "send_as", "grant": False}), _gx({"postconf": postconf}))
    assert sendas.read_text().splitlines()[1:] == ["support@x.test\tsupport@x.test, alice@x.test"]
    monkeypatch.setattr(lchelper, "gw_retire", lambda p, x: {"mail": p["mail"], "retired": True})
    r = gwmbx.gw_shared_delete(_chk("cfg.gw_shared_delete", {"domain": "x.test", "name": "support"}), _gx({"postconf": postconf}))
    assert r["deleted"] is True and r["submission"]["send_as_rows"] == 0 and sendas.read_text() == gwmbx.SENDAS_HEAD


def test_sendas_table_and_service_errors():
    st = {"mailboxes": [{"mail": "b@x.test", "state": "shared", "members": {"send_as": ["Zed@x.test", "amy@x.test", "eve@other.test"]}},
                        {"mail": "a@x.test", "state": "shared", "members": {"send_as": []}},
                        {"mail": "c@x.test", "state": "active", "members": {"send_as": ["amy@x.test"]}},
                        {"mail": "d@x.test", "state": "shared", "members": None}]}
    assert gwmbx.sendas_body(st, "x.test") == gwmbx.SENDAS_HEAD + "b@x.test\tb@x.test, amy@x.test, zed@x.test\n"   # own domain, shared only
    with pytest.raises(h.Failed, match="send as is not available"):
        gwmbx.sendas_services(_gx({"postconf": lambda a, i: (1, "")}))
    assert gwmbx.sendas_services(_gx({"postconf": lambda a, i: (0, "\n")})) is False   # no service lines of their own: left alone


def test_shared_delete_drops_every_right_then_retires_and_resumes_after_a_failed_retire(node, monkeypatch, tmp_path):
    c_, cfg, tmp = node
    monkeypatch.setattr(lchelper, "_ldap_bind", lambda: ({}, "dc=x"))
    monkeypatch.setattr(h, "_ldap_people", lambda *a: None)
    _, _, postconf = _submission(monkeypatch, tmp_path)
    gwmbx.gw_shared_create(_chk("cfg.gw_shared_create", {"domain": "x.test", "name": "support", "display_name": "S"}), _gx())
    gwmbx.gw_shared_access(_chk("cfg.gw_shared_access", {"domain": "x.test", "name": "support", "user": "bob", "kind": "send_as", "grant": True}),
                           _gx({"postconf": postconf}))
    retired = []

    def retire(p, x):
        retired.append(p)
        if len(retired) == 1:
            raise h.Failed("the mailbox's IMAP index is in use")
        return {"mail": p["mail"], "retired": True, "kept_as": "support+retired-1@x.test", "store": "/var/lib/gromox/retired/support@x.test-1", "note": "kept"}
    monkeypatch.setattr(lchelper, "gw_retire", retire)
    p = _chk("cfg.gw_shared_delete", {"domain": "x.test", "name": "support"})
    with pytest.raises(h.Failed, match="in use"):
        gwmbx.gw_shared_delete(p, _gx({"postconf": postconf}))
    row = c_.execute("SELECT address_status FROM users WHERE username = 'support@x.test'").fetchone()
    assert row == (1,) and open(f"{tmp}/support@x.test/config/sendas.txt").read() == ""   # rights gone, no sign-in, content still there
    r = gwmbx.gw_shared_delete(p, _gx({"postconf": postconf}))                                # the second run continues with the retire
    assert r["deleted"] is True and r["kept_as"] == "support+retired-1@x.test" and retired == [{"mail": "support@x.test"}] * 2
    with pytest.raises(h.Failed, match="not a shared mailbox"):
        gwmbx.gw_shared_delete(_chk("cfg.gw_shared_delete", {"domain": "x.test", "name": "alice"}), _gx())
    assert gwmbx.gw_shared_delete(_chk("cfg.gw_shared_delete", {"domain": "x.test", "name": "nobody"}), _gx())["deleted"] is False


def test_as_gromox_reports_a_helper_failure_by_type_only():
    x = X({"runuser": lambda a, i: (0, json.dumps({"error": "OperationalError"}))})
    with pytest.raises(h.Failed, match="OperationalError"):
        gwmbx.as_gromox(x, "gromox.domain_state", {}, "x.test")
    x = X({"runuser": lambda a, i: (1, "")})
    with pytest.raises(h.Failed, match="no answer"):
        gwmbx.as_gromox(x, "gromox.domain_state", {}, "x.test")


# ---------------------------------------------------------------- files VM: OpenCloud personal drive quota
class Graph:
    def __init__(self, users, drives, store=True):
        self.users, self.drives, self.store, self.calls = users, drives, store, []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path.split("?")[0], body))
        if method == "GET" and path.startswith("/graph/v1.0/users?"):
            return 200, json.dumps({"value": [{"id": i, "onPremisesSamAccountName": n} for i, n in self.users.items()]}).encode()
        if method == "GET" and path.startswith("/graph/v1.0/drives?"):
            assert urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["$filter"] == ["driveType eq 'personal'"]
            return 200, json.dumps({"value": [{"id": d, "driveType": "personal", "owner": {"user": {"id": o}}, "quota": q}
                                              for o, (d, q) in self.drives.items()]}).encode()
        if method == "PATCH" and path.startswith("/graph/v1.0/drives/"):
            did = urllib.parse.unquote(path.rsplit("/", 1)[1])
            for o, (d, q) in self.drives.items():
                if d == did and self.store:
                    q["total"] = body["quota"]["total"]
            return 200, b"{}"
        return 404, b""


def _sign(log):
    def sign(p):
        log.append(p["username"])
        return "ACCESS-" + "t" * 40, "REFRESH-" + "r" * 40, lambda: log.append("logout")
    return sign


def test_oc_quota_lists_and_sets_one_persons_drive_with_three_graph_calls_and_logs_out():
    g = Graph({"u-1": "jane", "u-2": "bob"}, {"u-1": ("d$1", {"total": 0, "used": 10}), "u-2": ("d$2", {"total": 5, "used": 1})})
    log, x = [], X({})
    out = gwmbx.oc_quota(_chk("cfg.oc_quota", OC), x, call=g, sign=_sign(log))
    assert out == {"drives": [{"uid": "bob", "total": 5, "used": 1}, {"uid": "jane", "total": 0, "used": 10}], "set": None}
    assert log == ["ou-admin", "logout"] and {m for m, _, _ in g.calls} == {"GET"}
    g.calls.clear()
    out = gwmbx.oc_quota(_chk("cfg.oc_quota", {**OC, "set": {"uid": "jane", "quota_bytes": 1048576}}), x, call=g, sign=_sign(log))
    assert out["set"] == {"uid": "jane", "quota_bytes": 1048576} and g.drives["u-1"][1]["total"] == 1048576
    assert [(m, p) for m, p, _ in g.calls] == [("GET", "/graph/v1.0/users"), ("GET", "/graph/v1.0/drives"), ("PATCH", "/graph/v1.0/drives/d%241"),
                                               ("GET", "/graph/v1.0/drives")]
    assert "ACCESS-" + "t" * 40 in x.secrets and "ACCESS" not in json.dumps(out)
    # refusals: unknown person, no drive yet, not stored -> the session is still ended
    for st, users, drives, msg in ((True, {}, {}, "does not know jane"), (True, {"u-1": "jane"}, {}, "no personal drive yet"),
                                   (False, {"u-1": "jane"}, {"u-1": ("d1", {"total": 0, "used": 0})}, "did not store")):
        log = []
        with pytest.raises(h.Failed, match=msg):
            gwmbx.oc_quota(_chk("cfg.oc_quota", {**OC, "set": {"uid": "jane", "quota_bytes": 7}}), X({}), call=Graph(users, drives, st), sign=_sign(log))
        assert log == ["ou-admin", "logout"]


class _Resp:
    def __init__(self, status, body, url):
        self.status, self._b, self._u = status, body.encode(), url

    def read(self, n=-1):
        return self._b

    def geturl(self):
        return self._u

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


LOGIN_PAGE = ('<html><form id="kc-form-login" action="https://auth.acme.example/realms/ou/login-actions/authenticate?session_code=a&amp;tab_id=b" '
              'method="post"><input name="username"><input name="password" type="password"><input type="hidden" name="credentialId" value="">'
              '</form></html>')


def test_signin_is_pkce_on_the_auth_host_only_and_never_follows_the_loopback(monkeypatch):
    seen = []

    def build_opener(*handlers):
        red = next(x for x in handlers if isinstance(x, gwmbx._Redirects))

        class Op:
            def open(self, req, timeout=30):
                url, data = req.full_url, urllib.parse.parse_qs((req.data or b"").decode())
                seen.append((url.split("?")[0], data))
                if "/protocol/openid-connect/auth" in url:
                    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
                    assert q["client_id"] == ["OpenCloudDesktop"] and q["code_challenge_method"] == ["S256"] and q["redirect_uri"] == ["http://127.0.0.1"]
                    seen.append(q["state"][0])
                    return _Resp(200, LOGIN_PAGE, url)
                if "login-actions/authenticate" in url:
                    assert "session_code=a&tab_id=b" in url and data["username"] == ["ou-admin"] and data["password"] == [PW]
                    loc = f"http://127.0.0.1?state={seen[1]}&code=CODE1"
                    assert red.redirect_request(req, None, 302, "Found", {}, loc) is None     # captured, not requested
                    raise urllib.error.HTTPError(url, 302, "Found", {}, None)
                if url.endswith("/protocol/openid-connect/token"):
                    assert data["code"] == ["CODE1"] and data["code_verifier"] and data["client_id"] == ["OpenCloudDesktop"]
                    return _Resp(200, json.dumps({"access_token": "AT", "refresh_token": "RT"}), url)
                if url.endswith("/protocol/openid-connect/logout"):
                    assert data["refresh_token"] == ["RT"]
                    return _Resp(204, "", url)
                raise AssertionError(url)
        return Op()
    monkeypatch.setattr(gwmbx.urllib.request, "build_opener", build_opener)
    at, rt, logout = gwmbx.signin(_chk("cfg.oc_quota", OC))
    assert (at, rt) == ("AT", "RT")
    logout()
    assert [u for u, *_ in seen if isinstance(u, str) and u.startswith("http")][-1].endswith("/logout")
    # a redirect to another host is refused
    red = gwmbx._Redirects("auth.acme.example")
    with pytest.raises(h.Failed, match="another host"):
        red.redirect_request(None, None, 302, "Found", {}, "https://evil.example/x")


def test_signin_refused_password_is_a_plain_failure(monkeypatch):
    class Op:
        def open(self, req, timeout=30):
            return _Resp(200, LOGIN_PAGE, req.full_url)   # the login page again: wrong password
    monkeypatch.setattr(gwmbx.urllib.request, "build_opener", lambda *hs: Op())
    with pytest.raises(h.Failed, match="sign-in of ou-admin was refused"):
        gwmbx.signin(_chk("cfg.oc_quota", OC))


def test_cfg_gromox_puts_the_group_senders_check_back_on_587_and_465_after_rewriting_them(monkeypatch):
    """cfg.gromox rewrites the submission/smtps lines (postconf -M), which drops their per-service override; while a group senders table
    exists the members-only/organisation-only check must be put first again, or any signed-in person could write to such an address."""
    class Stop(Exception):
        pass

    master, order = {}, []

    def postconf(a, i):
        if a[1] == "-M":
            svc = a[2].split("=", 1)[0]
            master[f"{svc}/smtpd_recipient_restrictions"] = "permit_sasl_authenticated,reject"   # the line's own -o override
            order.append("-M " + svc)
        elif a[1] == "-P" and a[2] == "-h":
            return 0, (f"{a[3]} = {master[a[3]]}" if a[3] in master else "") + "\n"
        elif a[1] == "-P":
            k, v = a[2].split("=", 1)
            master[k] = v
            order.append("-P " + k)
        elif a[1] == "-h":
            return 0, "\n"
        return 0, ""

    def postfix(a, i):
        raise Stop   # everything after `postfix check` (milters, zcore, services) is not part of this test

    class Handlers(dict):
        def __missing__(self, k):
            return lambda a, i: (0, "")

    def run(senders_table: bool):
        master.clear()
        order.clear()
        for k, v in (("_installed", lambda x, pkg: True), ("_gid", lambda n: 0), ("_uid", lambda n: 0), ("_self_resolvable", lambda: None),
                     ("read", lambda path: "x\n"), ("atomic_write", lambda *a, **k: None), ("_sql", lambda *a, **k: "1"),
                     ("_gx_files", lambda *a: {}), ("_cfgfile", lambda *a, **k: False), ("_mailbox", lambda *a: ("existing", "")),
                     ("_dkim", lambda d, x: []), ("_filter", lambda f, x: ([], [])), ("_milters", lambda *a: None)):
            monkeypatch.setattr(h, k, v)
        for k in ("makedirs", "chown", "chmod"):
            monkeypatch.setattr(h.os, k, lambda *a, **kw: None)
        monkeypatch.setattr(h.os.path, "exists", lambda path: senders_table if path == gwmbx.SENDERS_MAP else True)
        x = X(Handlers({"postconf": postconf, "postfix": postfix}))
        p = {"domain": "x.test", "hostname": "mail.x.test", "tls_name": "mail", "db_password": "A" * 24, "ldap_host": "ldap.x.test",
             "mailboxes": [], "dkim": None, "filter": None}
        with pytest.raises(Stop):
            h.gromox(p, x)

    run(True)
    for svc in gwmbx.SUBMISSION_SERVICES:
        key = f"{svc}/smtpd_recipient_restrictions"
        assert master[key] == f"{gwmbx.SENDERS_GATE},permit_sasl_authenticated,reject", svc
        assert order.index("-M " + svc) < order.index("-P " + key), svc                            # after the rewrite, not before it
    assert "smtpd_sender_login_maps=" + gwmbx.SENDER_LOGIN_MAPS in h.SUBMISSION                     # send as a shared mailbox on 587/465 too
    run(False)                                                                                       # no group senders table: left alone
    assert all(v == "permit_sasl_authenticated,reject" for v in master.values()) and not [o for o in order if o.startswith("-P")]
