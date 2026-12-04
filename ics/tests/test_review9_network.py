"""Security review 9 (2026-12-03), network findings: R9-M1 (customer VMs reached the Proxmox node over IPv6 link-local / spoofed sources),
R9-M3 (guest -> ICS traffic SNATed to the node address), R9-L4 (isolation report and firewall rules visible to scoped users).

The owner script and its node guard are exercised with stub commands (no Proxmox, nothing on this host changes): the script's dry run, and
the guard's apply/check/remove against stateful fakes of nft, iptables and pvesh. The ICS side (nodeguard.py, network.vnet.ensure,
network.isolation.verify) runs against the database with the provider and the node reads replaced."""
import json
import os
import pathlib
import stat
import subprocess
import time
import sys
import textwrap

import pytest
from sqlalchemy import text

from ics.network import nodeguard
from ics.network.model import CONSOLE_PORTS, EndpointFlows, EndpointNetwork

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "pve-sdn-prereq.sh"
MARK = "ou:guard:v1 iface-prefix=ouc pool=10.64.0.0/16 nosnat=192.168.22.167"

# one multi-call stub: argv[0]'s basename picks the fake; state lives in $STUB_STATE (JSON files); every call is logged
STUB = r'''#!/usr/bin/env python3
import json, os, sys
name = os.path.basename(sys.argv[0]); a = sys.argv[1:]; st = os.environ["STUB_STATE"]
def load(k, d):
    p = os.path.join(st, k + ".json")
    return json.load(open(p)) if os.path.exists(p) else d
def save(k, v):
    json.dump(v, open(os.path.join(st, k + ".json"), "w"))
with open(os.path.join(st, "calls.log"), "a") as f:
    f.write(json.dumps([name] + a) + "\n")
if name == "id": print("0")
elif name == "hostname": print("pve06")
elif name == "pveversion": print("pve-manager/9.0.10/deadbeef (running kernel: 6.14.8-2-pve)")
elif name == "systemctl":
    sys.exit(0 if a[:1] == ["is-enabled"] and a[1] == "proxmox-firewall" else (1 if a[:1] == ["is-enabled"] else 0))
elif name == "sysctl":
    print("1") if a[:1] == ["-n"] else None
elif name == "pveum":
    if a[:2] == ["role", "list"]:
        print(json.dumps([{"roleid": "OfficeUnboundSDN", "privs": "SDN.Allocate,SDN.Audit,SDN.Use"}, {"roleid": "OfficeUnboundSDNApply", "privs": "SDN.Allocate"},
                          {"roleid": "OfficeUnboundSDNAudit", "privs": "SDN.Audit"}]))
    elif a[:2] == ["user", "list"]: print(json.dumps([{"userid": "officeunbound@pam"}]))
    elif a[:2] == ["acl", "list"]:
        acl = []
        for path, role, prop in (("/sdn/zones/oucust", "OfficeUnboundSDN", 1), ("/sdn", "OfficeUnboundSDNApply", 0), ("/sdn", "OfficeUnboundSDNAudit", 1)):
            for who in ("officeunbound@pam", "officeunbound@pam!ics"):
                acl.append({"path": path, "roleid": role, "ugid": who, "propagate": prop})
        print(json.dumps(acl))
elif name == "pvesh":
    verb, path = a[0], (a[1] if len(a) > 1 else "")
    rules = load("noderules", [])
    if verb == "usage": sys.exit(0)
    if verb == "get":
        out = {"/cluster/sdn/zones/oucust": {"zone": "oucust", "type": "simple", "nodes": "pve06", "ipam": "pve"},
               "/cluster/firewall/options": {"enable": 1, "policy_in": "ACCEPT", "policy_out": "ACCEPT"},
               "/nodes/pve06/firewall/options": {"enable": 1, "nftables": 1},
               "/nodes/pve06/firewall/rules": [dict(r, pos=i) for i, r in enumerate(rules)], **load("get", {})}.get(path)
        if out is None: sys.exit(2)
        print(json.dumps(out))
    elif verb == "create" and path == "/nodes/pve06/firewall/rules":
        kv = dict(zip(a[2::2], a[3::2])); rules.insert(0, {k.lstrip("-"): v for k, v in kv.items()}); save("noderules", rules)
    elif verb == "delete" and path.startswith("/nodes/pve06/firewall/rules/"):
        rules.pop(int(path.rsplit("/", 1)[1])); save("noderules", rules)
    else: sys.exit(3)
elif name == "nft":
    if a == ["-f", "-"]:
        body = sys.stdin.read(); save("guard", body)
    elif a[:3] == ["list", "chain", "inet"]:
        g = load("guard", None)
        if g is None: sys.exit(1)
        print(g)
    elif a == ["list", "ruleset"]:
        print(load("foreign", "")); print("table ip nat {\n\tchain POSTROUTING {\n\t\tip saddr 10.64.1.0/24 oifname \"vmbr0\" snat to 192.168.22.17\n\t}\n}")
        g = load("guard", None)
        print(g or "")
    elif a[:3] == ["delete", "table", "inet"]:
        p = os.path.join(st, "guard.json"); os.path.exists(p) and os.unlink(p)
elif name == "iptables":
    a = [x for x in a if x != "-w"]
    assert a[:2] == ["-t", "nat"], a
    op, rest = a[2], a[3:]
    lines = load("nat", [])
    if op == "-S": print("-P POSTROUTING ACCEPT"); [print(l) for l in lines]
    elif op == "-I": lines.insert(int(rest[1]) - 1, "-A POSTROUTING " + " ".join(rest[2:])); save("nat", lines)
    elif op == "-D":
        l = "-A POSTROUTING " + " ".join(rest[1:])
        if l not in lines: sys.exit(1)
        lines.remove(l); save("nat", lines)
    elif op == "-C": sys.exit(0 if "-A POSTROUTING " + " ".join(rest[1:]) in lines else 1)
'''


@pytest.fixture()
def stubs(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    st = tmp_path / "state"
    st.mkdir()
    src = bin_ / "stub"
    src.write_text(STUB)
    src.chmod(0o755)
    for n in ("id", "hostname", "pveversion", "systemctl", "sysctl", "pveum", "pvesh", "nft", "iptables"):
        (bin_ / n).symlink_to(src)
    env = {**os.environ, "PATH": f"{bin_}:/usr/bin:/bin", "STUB_STATE": str(st)}

    def state(k, v=None):
        p = st / f"{k}.json"
        if v is not None:
            p.write_text(json.dumps(v))
        return json.loads(p.read_text()) if p.exists() else None

    def calls():
        p = st / "calls.log"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
    return {"env": env, "state": state, "calls": calls, "tmp": tmp_path}


def _guard(stubs, conf_nosnat="192.168.22.167"):
    g = stubs["tmp"] / "ou-sdn-guard"
    g.write_text(subprocess.run(["bash", str(SCRIPT), "--print-guard"], capture_output=True, text=True, check=True).stdout)
    g.chmod(0o755)
    conf = stubs["tmp"] / "guard.conf"
    conf.write_text(f"NODE=pve06\nSUPERNET=10.64.0.0/16\nNOSNAT='{conf_nosnat}'\n")
    sysnet = stubs["tmp"] / "sysnet"
    (sysnet / "ouc01").mkdir(parents=True)
    (sysnet / "vmbr0").mkdir()
    env = {**stubs["env"], "OU_SDN_GUARD_CONF": str(conf), "OU_SYSNET": str(sysnet)}
    return lambda *args: subprocess.run(["bash", str(g), *args], capture_output=True, text=True, env=env)


# ---------------------------------------------------------------------------------------------------- R9-M1 / R9-M3: owner script + guard
def test_r9_m1_guard_is_keyed_on_the_interface_and_covers_ipv6():
    g = subprocess.run(["bash", str(SCRIPT), "--print-guard"], capture_output=True, text=True, check=True).stdout
    assert subprocess.run(["bash", "-n"], input=g, text=True).returncode == 0
    assert 'iifname "ouc*" counter drop' in g and 'iifname "ouc*" icmp type echo-request accept' in g
    assert "type filter hook input priority -10" in g                       # before proxmox-firewall (a drop in any base chain is final)
    assert 'iifname "ouc*" meta nfproto ipv6 counter drop' in g and 'oifname "ouc*" meta nfproto ipv6 counter drop' in g
    assert "disable_ipv6=1" in g and "TABLE=ou_vnet_guard" in g and "table inet $TABLE {" in g
    assert "saddr" not in g.split("ruleset()")[1].split("EOF")[1]             # the guard never trusts a source address
    s = SCRIPT.read_text()
    assert "Before=pve-guests.service" in s and "OnUnitActiveSec=2min" in s and "--print-guard" in s


def test_r9_m1_m3_owner_script_dry_run_changes_nothing_and_plans_the_guard(stubs):
    stubs["state"]("noderules", [{"comment": "ou:vnet-to-host-icmp", "enable": 1, "type": "in", "action": "ACCEPT"},
                                 {"comment": "ou:vnet-to-host-deny", "enable": 1, "type": "in", "action": "DROP"}])
    r = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=stubs["env"])
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    assert "no SNAT towards: 192.168.22.167" in out and "node input rules ok" in out
    for f in ("/etc/ou-sdn-guard.conf", "/usr/local/sbin/ou-sdn-guard", "/etc/systemd/system/ou-sdn-guard.service", "/etc/systemd/system/ou-sdn-guard.timer"):
        assert f"[dry-run] write {f}" in out
    assert "[dry-run] systemctl enable ou-sdn-guard.service ou-sdn-guard.timer" in out and "[dry-run] /usr/local/sbin/ou-sdn-guard apply" in out
    assert "dry run: nothing changed" in out
    mutating = [c for c in stubs["calls"]() if (c[0] == "pvesh" and c[1] in ("create", "set", "delete")) or (c[0] == "pveum" and c[2:3] in (["add"], ["modify"], ["delete"]))
                or c[0] in ("nft", "iptables") or (c[0] == "systemctl" and c[1] not in ("is-enabled",)) or (c[0] == "sysctl" and c[1] != "-n")]
    assert mutating == []
    # NOSNAT is validated: an address inside the customer pool is refused before anything else
    bad = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env={**stubs["env"], "NOSNAT": "10.64.1.5"})
    assert bad.returncode == 1 and "NOSNAT must list IPv4 addresses outside" in bad.stderr


def test_r9_m3_guard_exempts_the_ics_from_snat_ahead_of_the_sdn_rules_and_attests(stubs):
    snat = "-A POSTROUTING -s 10.64.1.0/24 -o vmbr0 -j SNAT --to-source 192.168.22.17"
    ex = "-A POSTROUTING -s 10.64.0.0/16 -d 192.168.22.167/32 -m comment --comment ou-nosnat -j RETURN"
    stubs["state"]("nat", [snat])                                            # what the SDN's post-up rendered
    stubs["state"]("noderules", [{"comment": "ou:vnet-to-host-deny", "enable": 1}])
    run = _guard(stubs)
    assert run("check").returncode == 1                                      # nothing enforced yet
    r = run("apply")
    assert r.returncode == 0, r.stdout + r.stderr
    assert stubs["state"]("nat") == [ex, snat]                               # the exemption precedes the SNAT
    assert 'iifname "ouc*" counter drop' in stubs["state"]("guard")
    assert ["sysctl", "-qw", "net.ipv6.conf.ouc01.disable_ipv6=1"] in stubs["calls"]()
    marks = [x for x in stubs["state"]("noderules") if x["comment"].startswith("ou:guard:")]
    assert len(marks) == 1 and marks[0]["comment"] == MARK and marks[0]["enable"] == "0" and marks[0]["source"] == "127.0.0.1"
    assert run("check").returncode == 0
    n = len(stubs["state"]("noderules"))
    assert run("apply").returncode == 0 and len(stubs["state"]("noderules")) == n and stubs["state"]("nat") == [ex, snat]   # idempotent
    # an SDN reload that put an SNAT rule in front: the next run restores the order
    stubs["state"]("nat", [snat, ex])
    assert run("check").returncode == 1
    assert run("apply").returncode == 0 and stubs["state"]("nat") == [ex, snat]
    # an SNAT outside the iptables nat table (the RETURN would not cover it): not attested, marker removed
    stubs["state"]("foreign", "table inet other {\n\tchain post {\n\t\tip saddr 10.64.0.0/16 masquerade\n\t}\n}")
    r = run("apply")
    assert r.returncode == 1 and "UNCOVERED SNAT" in r.stdout
    assert not [x for x in stubs["state"]("noderules") if x["comment"].startswith("ou:guard:")]
    stubs["state"]("foreign", "")
    assert run("apply").returncode == 0
    # removal (the script's --undo): table, exemptions and marker go; the SDN's own rule stays
    assert run("remove").returncode == 0
    assert stubs["state"]("guard") is None and stubs["state"]("nat") == [snat]
    assert not [x for x in stubs["state"]("noderules") if x["comment"].startswith("ou:guard:")]


# ---------------------------------------------------------------------------------------------------- R9-M1 / R9-M3: what the ICS reads
DENY = {"comment": "ou:vnet-to-host-deny", "enable": 1}
ICMP = {"comment": "ou:vnet-to-host-icmp", "enable": "1"}
OPTS = {"enable": 1, "nftables": "1"}


def test_dry_run_reads_guest_firewalls_in_one_pass_and_stops_on_an_enabled_one(stubs, tmp_path):
    """0.13.40, found live: the dry run asked the API once per guest (about a second each) and hit the ICS's limit on a cluster with many
    guests. The guest firewall options are now read from the cluster file system in one pass; an enabled guest firewall still stops it."""
    fw = tmp_path / "pve" / "firewall"
    fw.mkdir(parents=True)
    guests = [{"node": f"pve0{1 + i % 6}", "type": "qemu", "vmid": 100 + i} for i in range(400)] + [{"node": "pve01", "type": "lxc", "vmid": 900},
                                                                                                    {"node": "pve01", "type": "qemu", "vmid": 901, "template": 1}]
    (fw / "105.fw").write_text("[OPTIONS]\n\nenable: 0\n\n[RULES]\n\nIN ACCEPT -p tcp -dport 22 # enable: 1 in a comment\n")
    (fw / "900.fw").write_text("[OPTIONS]\n\npolicy_in: ACCEPT\nenable: 1\n")
    (fw / "901.fw").write_text("[OPTIONS]\nenable: 1\n")          # a template never starts filtering
    (fw / "cluster.fw").write_text("[OPTIONS]\nenable: 1\n")      # not a guest
    stubs["state"]("get", {"/cluster/firewall/options": {"enable": 0}, "/cluster/firewall/rules": [], "/cluster/firewall/groups": [],
                           "/nodes": [{"node": f"pve0{n}"} for n in range(1, 7)], "/cluster/resources": guests,
                           **{f"/nodes/pve0{n}/firewall/rules": [] for n in range(1, 6)}})
    env = {**stubs["env"], "PVE_ETC": str(tmp_path / "pve")}
    t0 = time.monotonic()
    r = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env)
    took = time.monotonic() - t0
    assert r.returncode == 1, r.stdout + r.stderr
    assert "guest lxc/900 on pve01 has its firewall enabled" in r.stdout
    assert "105" not in r.stdout.split("current datacenter options")[1] and "901" not in r.stdout
    assert "rules above would become active" in r.stderr
    per_guest = [c for c in stubs["calls"]() if c[0] == "pvesh" and ("/qemu/" in " ".join(c) or "/lxc/" in " ".join(c))]
    assert per_guest == [] and took < 60
    # with no guest firewall enabled the step passes on to its (dry-run) change
    (fw / "900.fw").write_text("[OPTIONS]\nenable: 0\n")
    ok = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, env=env)
    assert "[dry-run] pvesh set /cluster/firewall/options --enable 1 --policy_in ACCEPT --policy_out ACCEPT" in ok.stdout, ok.stdout + ok.stderr


def test_r9_m1_m3_node_guard_check():
    ok = nodeguard.check("pve06", OPTS, [{"comment": MARK, "enable": 0}, ICMP, DENY], "10.64.0.0/16", "192.168.22.167")
    assert ok["ok"] and ok["marker"]["nosnat"] == ["192.168.22.167"] and ok["fix"] is None
    for rules, opts, want in (
            ([ICMP, DENY], OPTS, "attestation is missing"),
            ([{"comment": MARK.replace("192.168.22.167", "192.168.22.99"), "enable": 0}, ICMP, DENY], OPTS, "not exempted from SNAT"),
            ([{"comment": MARK.replace("10.64.0.0/16", "10.65.0.0/16"), "enable": 0}, ICMP, DENY], OPTS, "exempts pool"),
            ([{"comment": MARK, "enable": 0}, ICMP, {**DENY, "enable": 0}], OPTS, "vnet-to-host-deny missing or disabled"),
            ([{"comment": MARK, "enable": 0}, ICMP, DENY], {"enable": 1}, "nftables backend"),
            ([{"comment": MARK, "enable": 0}, {"comment": MARK, "enable": 0}, ICMP, DENY], OPTS, "more than one")):
        r = nodeguard.check("pve06", opts, rules, "10.64.0.0/16", "192.168.22.167")
        assert not r["ok"] and any(want in p for p in r["problems"]), (want, r)
        assert "pve-sdn-prereq.sh --apply on pve06" in r["fix"]
    got = {}

    def get(path):
        got[path] = True
        if path.endswith("/options"):
            return OPTS
        if "pve07" in path:
            raise RuntimeError("403")
        return [{"comment": MARK, "enable": 0}, ICMP, DENY]
    r = nodeguard.read(get, {"nodes": "pve06"}, "10.64.0.0/16", "192.168.22.167")
    assert r["ok"] and list(got) == ["/nodes/pve06/firewall/options", "/nodes/pve06/firewall/rules"]
    r = nodeguard.read(get, {"nodes": "pve06,pve07"}, "10.64.0.0/16", "192.168.22.167")
    assert not r["ok"] and "Sys.Audit" in r["problems"][0]                 # unreadable = not proven
    assert not nodeguard.read(get, None, "10.64.0.0/16", "192.168.22.167")["ok"]


def test_r9_m3_callback_ports_never_include_a_console_port():
    base = {"ics_ip": "192.168.22.167", "dns": ["192.168.22.1"]}
    for p in CONSOLE_PORTS:
        with pytest.raises(ValueError):
            EndpointFlows(**base, callback_ports=[8444, p])
    assert EndpointFlows(**base, callback_ports=[8444, 8446]).callback_ports == [8444, 8446]
    # settings stored before this rule are still readable (network.isolation.verify reports them)
    n = EndpointNetwork.model_validate({"flows": {**base, "callback_ports": [8444, 443]}}, context={"stored": True})
    assert 443 in n.flows.callback_ports


# ---------------------------------------------------------------------------------------------------- ensure / verify enforce the guard
FLOWS = {"ics_ip": "192.168.22.167", "callback_ports": [8444, 8446], "dns": ["192.168.22.1"], "route_via": "192.168.22.17"}
ROUTE_OK = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            "ens18\t0000400A\t1116A8C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n")


@pytest.fixture()
def netdb(rt, tmp_path, monkeypatch):
    from ics.network import hostroute, store
    from ics.network import actions as na
    route = tmp_path / "route"
    route.write_text(ROUTE_OK)
    monkeypatch.setattr(hostroute, "ROUTE_FILE", str(route))
    with rt.session() as db:
        eid = db.execute(text("INSERT INTO endpoints (name, type, base_url, token_id, token_secret_enc, fingerprint_sha256, allowed_networks, "
                              "allowed_pools, provision_token_id, provision_secret_enc) VALUES ('r9', 'proxmox', 'https://pve.example:8006', 'ics@pve!inv', "
                              ":s, :f, ARRAY['vmbr0','ouc01'], ARRAY['ou'], 'ics@pve!prov', :s) RETURNING id"), {"s": b"x", "f": "ab" * 32}).scalar()
        if db.execute(text("SELECT 1 FROM customers WHERE slug = 'acme'")).first() is None:
            db.execute(text("INSERT INTO customers (name, slug, msp_owned, provisioning_mode) VALUES ('Acme', 'acme', true, 'auto')"))
        store.save_settings(db, eid, EndpointNetwork(flows=EndpointFlows(**FLOWS)), actor="test")
        db.commit()
    guard = {"value": {"ok": False, "nodes": [], "problems": ["pve06: the VNet guard attestation is missing"], "fix": "run it"}}
    monkeypatch.setattr(na, "node_guard", lambda rt_, ep, net, known, zi: guard["value"])
    monkeypatch.setattr(na, "check_privileges", lambda get, zone, vnets: {"ok": True, "missing": [], "fix": None, "checked_at": "x"})
    return {"eid": eid, "guard": guard, "na": na, "store": store}


def test_r9_m1_vnet_ensure_refuses_before_any_cluster_change_without_the_node_guard(rt, netdb, monkeypatch):
    from ics.providers import proxmox
    from ics.providers.proxmox import sdn
    na = netdb["na"]
    writes = []

    class Prov:
        _w = None

        def _get(self, path, client):
            return {}

    class Writer:
        def __init__(self, m, zone):
            self.r = type("R", (), {"zone_info": staticmethod(lambda: {"nodes": "pve06"})})()

        def ensure_vnet(self, *a, **k):
            writes.append(a)
            return []
    monkeypatch.setattr(proxmox, "open_mutations", lambda rt_, ep, known: Prov())
    monkeypatch.setattr(sdn, "SdnWriter", Writer)
    with rt.session() as db:
        from ics.providers.base import ProviderError
        with pytest.raises(ProviderError) as e:
            na.exec_ensure(rt, db, na.VnetEnsure(endpoint_name="r9", customer="acme"), type("P", (), {"id": "p1"})(), [])
        assert "VNet guard is not in place" in e.value.message and e.value.code == "conflict" and writes == []
        a = netdb["store"].assignment(db, netdb["eid"], "acme")
        assert a["state"] == "failed" and a["last_drift"]["node_guard"]["ok"] is False
        assert db.execute(text("SELECT count(*) FROM audit_events WHERE action = 'network.vnet.failed'")).scalar() == 1


def test_r9_m1_isolation_verify_needs_the_node_guard_for_ready(rt, netdb, monkeypatch):
    from ics.providers.proxmox import sdn
    na, store = netdb["na"], netdb["store"]
    with rt.session() as db:
        a, _ = store.allocate(db, netdb["eid"], "acme")
        store.set_state(db, a["id"], "ready")
        db.commit()

    class C:
        def close(self):
            pass

    class Reader:
        def __init__(self, get, zone):
            pass

        def inspect(self, *a):
            return {"in_sync": True, "vnet": "present"}

        def zone_info(self):
            return {"nodes": "pve06"}
    monkeypatch.setattr(na, "_read_get", lambda rt_, ep, known, kind="provision": (lambda p: {}, C()))
    monkeypatch.setattr(sdn, "SdnReader", Reader)
    m = na.IsolationVerify(endpoint_name="r9", customer="acme")
    with rt.session() as db:
        r = na.exec_verify(rt, db, m, None, [])
    assert r["ok"] is False and r["state"] == "drift" and r["report"]["node_guard"]["ok"] is False
    netdb["guard"]["value"] = {"ok": True, "nodes": [], "problems": [], "fix": None}
    with rt.session() as db:
        r = na.exec_verify(rt, db, m, None, [])
    assert r["ok"] is True and r["state"] == "ready" and r["report"]["flows"]["ok"]


# ---------------------------------------------------------------------------------------------------- R9-L4
def test_r9_l4_verify_is_admin_only_and_assignment_rules_are_msp_only(rt, client, netdb, mk_user, login):
    from ics.network import actions as na
    assert na.CATALOG["network.isolation.verify"]["admin_only"] and na.CATALOG["network.isolation.verify"]["all_customers_only"]
    op = login(mk_user("netop", "operator"))
    r = op[0].post("/api/v1/plans", json={"action": "network.isolation.verify", "params": {"endpoint_name": "r9", "customer": "acme"}}, headers=op[1])
    assert r.status_code == 403
    sa = login(mk_user("scopedadm", "admin"))
    with rt.session() as db:
        a, _ = netdb["store"].allocate(db, netdb["eid"], "acme")
        cid = db.execute(text("SELECT id FROM customers WHERE slug = 'acme'")).scalar()
        uid = db.execute(text("SELECT id FROM users WHERE username = 'scopedadm'")).scalar()
        db.execute(text("UPDATE users SET all_customers = false WHERE id = :u"), {"u": uid})
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) VALUES (:u, :c)"), {"u": uid, "c": cid})
        netdb["store"].set_state(db, a["id"], "ready", drift={"vnet": {"in_sync": True}, "privileges": {"ok": True}, "host_route": {"ok": True}})
        db.commit()
    r = sa[0].post("/api/v1/plans", json={"action": "network.isolation.verify", "params": {"endpoint_name": "r9", "customer": "acme"}}, headers=sa[1])
    assert r.status_code == 403 and "all-customers" in r.text
    d = sa[0].get(f"/api/v1/networks/assignments/{a['id']}")
    assert d.status_code == 200, d.text
    body = d.json()
    assert body["vnet"] == "ouc01" and body["firewall"]["rules"] is None and body["firewall"]["rule_count"] > 5
    assert "last_drift" not in body and "last_applied" not in body and "192.168.22.167" not in json.dumps(body)
    full = login(mk_user("fulladm", "admin"))
    d = full[0].get(f"/api/v1/networks/assignments/{a['id']}").json()
    assert d["firewall"]["rules"] and "last_drift" in d
