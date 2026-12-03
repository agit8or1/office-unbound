"""Per-customer network isolation (P2.10), pure parts and the Proxmox side against the PVE simulator: allocator, VNet firewall (golden),
privileges, SDN ensure / drift / idempotency / refusals, live NIC move keeping the MAC, host route check, drift approval of the SDN grants."""
import ipaddress

import pytest

from ics.network import firewall as fw
from ics.network import hostroute
from ics.network.model import EndpointFlows, EndpointNetwork, next_allocation
from ics.providers.base import ProviderError, ScopeViolation, VmConfigSpec, VmRef, NicSpec
from ics.providers.proxmox import privileges as priv
from ics.providers.proxmox.provider import EndpointScope
from ics.providers.proxmox.sdn import SdnReader, SdnWriter, subnet_id

from .infra_fixtures import LAB, job, mutations, sim  # noqa: F401

FLOWS = EndpointFlows(ics_ip="192.168.22.167", callback_ports=[8444, 8446, 443], dns=["192.168.22.1"], ntp=["192.168.22.1"],
                      published_tcp=[25, 465, 587, 993], published_udp=[10000], route_via="192.168.22.17")


# ---------------------------------------------------------------------------------------------------- allocator
def test_allocator_is_deterministic_and_skips_taken_and_reserved():
    a = next_allocation("10.64.0.0/16", set(), set())
    assert (a.vnet, a.subnet, a.gateway) == ("ouc01", "10.64.1.0/24", "10.64.1.1")       # 10.64.0.0/24 stays reserved
    b = next_allocation("10.64.0.0/16", {"ouc01"}, {"10.64.1.0/24"})
    assert (b.vnet, b.subnet) == ("ouc02", "10.64.2.0/24")
    c = next_allocation("10.64.0.0/16", {"ouc01", "ouc03"}, {"10.64.1.0/24", "10.64.3.0/24"})
    assert (c.vnet, c.subnet) == ("ouc02", "10.64.2.0/24")                                  # lowest free number and lowest free /24
    d = next_allocation("10.64.0.0/16", {"ouc01"}, {"10.64.1.0/24"}, [ipaddress.IPv4Network("10.64.2.5/32")])
    assert d.subnet == "10.64.3.0/24"                                                       # a service address inside a /24 makes it unusable
    assert next_allocation("10.64.0.0/16", set(), set()) == a                               # same input, same answer


def test_allocator_exhaustion():
    with pytest.raises(ValueError):
        next_allocation("10.64.0.0/23", {"ouc01"}, {"10.64.1.0/24"})
    with pytest.raises(ValueError):
        next_allocation("10.64.0.0/16", {f"ouc{i:02d}" for i in range(1, 10000)}, set())


def test_endpoint_network_validation():
    EndpointNetwork(flows=FLOWS)
    with pytest.raises(ValueError):
        EndpointNetwork(supernet="10.64.0.0/16", flows=FLOWS.model_copy(update={"dns": ["10.64.9.9"]}))   # resolver inside the pool
    with pytest.raises(ValueError):
        EndpointNetwork(supernet="8.8.0.0/16", flows=FLOWS)
    with pytest.raises(ValueError):
        EndpointNetwork(zone="Bad-Zone", flows=FLOWS)
    with pytest.raises(ValueError):
        EndpointFlows(ics_ip="192.168.22.167", dns=["192.168.22.1"], repo=["1.2.3.4"])
    sf = FLOWS.to_service_flows()
    assert sf.mgmt_sources == ["192.168.22.167/32"] and sf.ics_callback == "192.168.22.167:443"


# ---------------------------------------------------------------------------------------------------- firewall (golden)
GOLDEN = [
    ("ACCEPT", "10.64.1.0/24", "10.64.1.0/24", None, None, "ou:intra:"),
    ("ACCEPT", "192.168.22.167/32", "10.64.1.0/24", "tcp", "8443", "ou:mgmt-agent:"),
    ("ACCEPT", "192.168.22.167/32", "10.64.1.0/24", "tcp", "25,80,443,465,587,993", "ou:edge-tcp-192.168.22.167/32:"),
    ("ACCEPT", "192.168.22.167/32", "10.64.1.0/24", "udp", "10000", "ou:edge-udp-192.168.22.167/32:"),
    ("ACCEPT", "10.64.1.0/24", "192.168.22.167/32", "tcp", "443,8444,8446", "ou:guest-ics:"),
    ("ACCEPT", "10.64.1.0/24", "192.168.22.1/32", "udp", "53", "ou:dns-udp-192.168.22.1:"),
    ("ACCEPT", "10.64.1.0/24", "192.168.22.1/32", "tcp", "53", "ou:dns-tcp-192.168.22.1:"),
    ("ACCEPT", "10.64.1.0/24", "192.168.22.1/32", "udp", "123", "ou:ntp-192.168.22.1:"),
    ("DROP", "10.64.1.0/24", "10.0.0.0/8", None, None, "ou:deny-private-10.0.0.0/8:"),
    ("DROP", "10.64.1.0/24", "172.16.0.0/12", None, None, "ou:deny-private-172.16.0.0/12:"),
    ("DROP", "10.64.1.0/24", "192.168.0.0/16", None, None, "ou:deny-private-192.168.0.0/16:"),
    ("DROP", "10.64.1.0/24", "100.64.0.0/10", None, None, "ou:deny-private-100.64.0.0/10:"),
    ("DROP", "10.64.1.0/24", "169.254.0.0/16", None, None, "ou:deny-private-169.254.0.0/16:"),
    ("DROP", None, "10.64.1.0/24", None, None, "ou:deny-inbound:"),
    ("ACCEPT", "10.64.1.0/24", None, None, None, "ou:internet:"),
]
GOLDEN_DIGESTS = ["41a29a0b2dc5", "53ab55b0b310", "de8633be8fed", "788cba2ebbde", "de6aca8ab66d", "f995b8c98e3e", "d4162362927a", "a5875aa75048",
                  "ea0db8fbe821", "6116db1f160b", "b505d8eae3e5", "7fb94e0072c6", "e541c446cd5d", "2e43e8427eb1", "3fb005c0b730"]


def test_firewall_rules_golden():
    rules = fw.rules("10.64.1.0/24", FLOWS)
    got = [(r["action"], r.get("source"), r.get("dest"), r.get("proto"), r.get("dport"), r["comment"].rsplit(":", 1)[0] + ":") for r in rules]
    assert got == GOLDEN
    assert [r["comment"].rsplit(":", 1)[1] for r in rules] == GOLDEN_DIGESTS          # a rule's content change changes its digest
    assert all(r["type"] == "forward" and r["enable"] == 1 for r in rules)
    assert fw.rules("10.64.1.0/24", FLOWS) == rules                                      # deterministic
    # the deny of other customers' subnets and the LAN comes BEFORE the internet accept; the inbound deny before it too
    idx = {r["comment"].split(":")[1]: i for i, r in enumerate(rules)}
    assert idx["deny-private-10.0.0.0/8"] < idx["internet"] and idx["deny-inbound"] < idx["internet"]
    assert fw.OPTIONS == {"enable": 1, "policy_forward": "DROP"}


def test_firewall_diff():
    want = fw.rules("10.64.1.0/24", FLOWS)
    have = [{**r, "pos": i} for i, r in enumerate(want)]
    assert fw.diff(want, have)["in_sync"]
    pve_style = [{**{k: (str(v) if k == "enable" else v) for k, v in r.items()}, "pos": i} for i, r in enumerate(want)]
    assert fw.diff(want, pve_style)["in_sync"]                                           # PVE answers enable as a string
    d = fw.diff(want, have[1:])
    assert not d["in_sync"] and d["missing"] == [want[0]["comment"]]
    tampered = [dict(x) for x in have]
    tampered[1]["dport"] = "22"
    assert fw.diff(want, tampered)["changed"] == [want[1]["comment"]]
    swapped = [dict(x) for x in have]
    swapped[0]["pos"], swapped[1]["pos"] = 1, 0
    assert not fw.diff(want, swapped)["order_ok"]
    foreign = have + [{"type": "forward", "action": "ACCEPT", "pos": len(have), "comment": "admin rule"}]
    d = fw.diff(want, foreign)
    assert d["rules_ok"] and not d["in_sync"] and d["foreign"] == 1
    on_top = [{"type": "forward", "action": "ACCEPT", "pos": -1, "comment": ""}] + have
    assert not fw.diff(want, on_top)["rules_ok"]                                         # a foreign rule ABOVE ours is not ok
    assert fw.diff(want, have + [{**want[0], "comment": "ou:old:000000000000", "pos": 99}])["extra"] == ["ou:old:000000000000"]
    assert fw.options_diff({"enable": "1", "policy_forward": "DROP"})["in_sync"]
    assert not fw.options_diff({"enable": 1})["in_sync"]


# ---------------------------------------------------------------------------------------------------- privileges
def test_sdn_privileges():
    req = priv.sdn_required("oucust", ["ouc01"])
    assert req == [("/sdn/zones/oucust", ["SDN.Allocate", "SDN.Audit", "SDN.Use"]), ("/sdn/zones/oucust/ouc01", ["SDN.Allocate", "SDN.Audit", "SDN.Use"]),
                   ("/sdn", ["SDN.Allocate", "SDN.Audit"])]
    g = {x["role"]: x for x in priv.sdn_grants("oucust")}
    assert g["OfficeUnboundSDN"]["path"] == "/sdn/zones/oucust" and g["OfficeUnboundSDN"]["propagate"] == 1
    assert g["OfficeUnboundSDNApply"] == {"role": "OfficeUnboundSDNApply", "path": "/sdn", "propagate": 0, "privileges": ["SDN.Allocate"]}
    assert g["OfficeUnboundSDNAudit"]["propagate"] == 1 and g["OfficeUnboundSDNAudit"]["privileges"] == ["SDN.Audit"]
    assert "part A" in priv.fix_hint("/sdn", ["SDN.Allocate"], "t@pam!x")
    assert "PVESDNUser" in priv.fix_hint("/sdn/zones/localnetwork/vmbr0", ["SDN.Use"], "t@pam!x")    # unchanged for bridges
    assert "SDN.Allocate" not in priv.VERB_PRIVS["configure_vm"]["network"]                          # NIC attach stays SDN.Use only


# ---------------------------------------------------------------------------------------------------- SDN against the simulator
ZONE = "oucust"
SCOPE = EndpointScope(pools=("ou-lab",), storage=("local-lvm",), networks=("vmbr1", "ouc01"), nodes=("pve1", "pve2"))


def _grant(s, zone_role=True, apply=True, audit=True):
    """The owner script's grants (roles + ACLs with propagate flags) for the lab token's user."""
    s.sdn_zones[ZONE] = {"zone": ZONE, "type": "simple", "nodes": "pve1", "ipam": "pve"}
    for name, privs in priv.SDN_ROLES.items():
        s.add_role(name, privs)
    s.add_user("ics-lab@pve")
    s.tokens[LAB[0]].update(user="ics-lab@pve", privsep=0)
    for on, (path, role, prop) in ((zone_role, (f"/sdn/zones/{ZONE}", "OfficeUnboundSDN", 1)), (apply, ("/sdn", "OfficeUnboundSDNApply", 0)),
                                   (audit, ("/sdn", "OfficeUnboundSDNAudit", 1))):
        if on:
            s.acl_entries.append({"path": path, "type": "user", "ugid": "ics-lab@pve", "roleid": role, "propagate": prop})


def _writer(sim):  # noqa: F811
    m = mutations(sim, scope=SCOPE)
    return m, SdnWriter(m, ZONE)


def test_sdn_ensure_creates_applies_and_is_idempotent(sim, job):  # noqa: F811
    s = sim.sim
    _grant(s)
    m, w = _writer(sim)
    rules = fw.rules("10.64.1.0/24", FLOWS)
    ch = w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "customer acme")
    assert ch == ["vnet ouc01 created in zone oucust", "subnet 10.64.1.0/24 (gateway 10.64.1.1, SNAT) created"]
    assert s.sdn_vnets["ouc01"]["zone"] == ZONE
    sub = s.sdn_subnets["ouc01"][subnet_id(ZONE, "10.64.1.0/24")]
    assert sub["snat"] == 1 and sub["gateway"] == "10.64.1.1"
    assert w.apply({"ouc01"}) and s.sdn_applies == 1 and not s.sdn_pending
    ch = w.ensure_firewall("ouc01", rules)
    assert ch[0].startswith("firewall options") and "15 written" in ch[1]
    assert s.sdn_vnet_fw["ouc01"]["options"] == {"enable": 1, "policy_forward": "DROP"}
    live = [r["comment"] for r in s.sdn_vnet_fw["ouc01"]["rules"]]
    assert live == [r["comment"] for r in rules] and all(r["enable"] == 1 for r in s.sdn_vnet_fw["ouc01"]["rules"])
    insp = w.r.inspect("ouc01", "10.64.1.0/24", "10.64.1.1", rules)
    assert insp["in_sync"], insp
    # second run: nothing is written at all
    n = len(s.write_calls)
    assert w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "customer acme") == []
    assert w.apply({"ouc01"}) is None
    assert w.ensure_firewall("ouc01", rules) == []
    assert len(s.write_calls) == n


def test_sdn_drift_detected_and_repaired(sim, job):  # noqa: F811
    s = sim.sim
    _grant(s)
    m, w = _writer(sim)
    rules = fw.rules("10.64.1.0/24", FLOWS)
    w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "x")
    w.apply({"ouc01"})
    w.ensure_firewall("ouc01", rules)
    fwc = s.sdn_vnet_fw["ouc01"]
    fwc["rules"].pop(3)                                                            # someone deleted a rule
    fwc["rules"][0]["dport"] = "22"                                                # and changed one
    fwc["rules"].append({"type": "forward", "action": "ACCEPT", "source": "0.0.0.0/0", "enable": 1, "comment": "added by hand"})
    fwc["options"]["policy_forward"] = "ACCEPT"
    s.sdn_subnets["ouc01"][subnet_id(ZONE, "10.64.1.0/24")]["snat"] = 0
    insp = SdnReader(lambda p: m._get(p, m._w), ZONE).inspect("ouc01", "10.64.1.0/24", "10.64.1.1", rules)
    assert not insp["in_sync"] and insp["subnet"] == "changed"
    f = insp["firewall"]
    assert not f["options"]["in_sync"] and f["rules"]["missing"] == [rules[3]["comment"]] and f["rules"]["changed"] == [rules[0]["comment"]]
    assert f["rules"]["foreign"] == 1
    w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "x")
    w.apply({"ouc01"})
    w.ensure_firewall("ouc01", rules)
    after = w.r.inspect("ouc01", "10.64.1.0/24", "10.64.1.1", rules)
    assert after["subnet"] == "ok" and after["firewall"]["rules"]["rules_ok"] and after["firewall"]["options"]["in_sync"]
    assert after["firewall"]["rules"]["foreign"] == 1                              # never deleted by the ICS; reported
    assert [r["comment"] for r in fwc["rules"]][-1] == "added by hand"             # ...and below every rule of ours


def test_sdn_refusals(sim, job):  # noqa: F811
    s = sim.sim
    _grant(s)
    m, w = _writer(sim)
    s.sdn_zones["other"] = {"zone": "other", "type": "simple"}
    s.sdn_vnets["ouc02"] = {"vnet": "ouc02", "zone": "other"}
    with pytest.raises(ProviderError) as e:
        w.ensure_vnet("ouc02", "10.64.2.0/24", "10.64.2.1", "x")                   # exists in another zone: never repurposed
    assert e.value.code == "conflict"
    with pytest.raises(ProviderError):
        w.ensure_vnet("vmbr0", "10.64.2.0/24", "10.64.2.1", "x")                   # not an ouc<NN> name
    w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "x")
    s.sdn_pending.add("vnet:ouc02")                                                 # somebody else's change is pending
    with pytest.raises(ProviderError) as e:
        w.apply({"ouc01"})
    assert "ouc02" in e.value.message and s.sdn_applies == 0
    s.sdn_pending.discard("vnet:ouc02")
    w.apply({"ouc01"})
    s.sdn_subnets["ouc01"]["oucust-10.64.9.0-24"] = {"subnet": "oucust-10.64.9.0-24", "cidr": "10.64.9.0/24", "gateway": "10.64.9.1", "snat": 1}
    with pytest.raises(ProviderError):
        w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "x")                   # a second subnet that is not ours


def test_sdn_permissions_enforced(sim, job):  # noqa: F811
    s = sim.sim
    _grant(s, apply=False)
    m, w = _writer(sim)
    w.ensure_vnet("ouc01", "10.64.1.0/24", "10.64.1.1", "x")                       # the zone grant covers vnet + subnet
    with pytest.raises(ProviderError) as e:
        w.apply({"ouc01"})                                                          # apply needs SDN.Allocate on /sdn itself
    assert e.value.code == "permission"
    s2 = sim.sim
    s2.acl_entries = [x for x in s2.acl_entries if x["roleid"] != "OfficeUnboundSDN"]
    with pytest.raises(ProviderError) as e:
        w.ensure_vnet("ouc03", "10.64.3.0/24", "10.64.3.1", "x")
    assert e.value.code == "permission"


def test_sdn_apply_grant_does_not_propagate(sim, job):  # noqa: F811
    """OfficeUnboundSDNApply is granted on /sdn with propagate 0: it must not allow writing vnets in another zone."""
    s = sim.sim
    _grant(s, zone_role=False)
    s.sdn_zones["other"] = {"zone": "other", "type": "simple"}
    m, w = _writer(sim)
    with pytest.raises(ProviderError) as e:
        m._do("post", "/cluster/sdn/vnets", {"vnet": "x1", "zone": "other"})
    assert e.value.code == "permission"


def test_check_privileges_reports_missing(sim, job):  # noqa: F811
    from ics.network.actions import check_privileges
    s = sim.sim
    _grant(s, apply=False)
    m, _ = _writer(sim)
    r = check_privileges(lambda p: m._get(p, m._w), ZONE, ["ouc01"])
    assert not r["ok"] and r["missing"] == [{"path": "/sdn", "privileges": ["SDN.Allocate"]}]
    _grant(s)
    assert check_privileges(lambda p: m._get(p, m._w), ZONE, ["ouc01"])["ok"]


# ---------------------------------------------------------------------------------------------------- NIC move keeps the MAC
def _vnet_ready(s):
    _grant(s)
    s.sdn_vnets["ouc01"] = {"vnet": "ouc01", "zone": ZONE}
    s.vms[150]["status"] = "running"


def test_set_nic_bridge_keeps_mac_and_options(sim, job):  # noqa: F811
    s = sim.sim
    _vnet_ready(s)
    s.vms[150]["cfg"]["net0"] = "virtio=BC:24:11:00:00:96,bridge=vmbr1,tag=20,firewall=1,queues=2"
    s.vms[150]["cfg"]["ipconfig0"] = "ip=dhcp"
    m = mutations(sim, scope=SCOPE)
    ref = VmRef("pve1", 150, "vm", "d1")
    r = m.set_nic_bridge(ref, 0, "ouc01", expect_bridge="vmbr1")
    assert r == {"previous_bridge": "vmbr1", "bridge": "ouc01", "mac": "bc:24:11:00:00:96", "changed": True}
    assert s.vms[150]["cfg"]["net0"] == "virtio=BC:24:11:00:00:96,bridge=ouc01,firewall=1,queues=2"     # MAC + options kept, VLAN tag dropped
    assert s.vms[150]["cfg"]["ipconfig0"] == "ip=dhcp"                                                    # cloud-init untouched
    assert m.set_nic_bridge(ref, 0, "ouc01")["changed"] is False
    with pytest.raises(ProviderError) as e:
        m.set_nic_bridge(ref, 0, "vmbr1", expect_bridge="vmbr0")                                         # raced: refuse
    assert e.value.code == "conflict"
    with pytest.raises(ScopeViolation):
        m.set_nic_bridge(ref, 0, "ouc09")                                                                # not in the endpoint scope


def test_set_nic_bridge_refuses_a_pending_change(sim, job):  # noqa: F811
    s = sim.sim
    _vnet_ready(s)
    s.vms[150]["no_net_hotplug"] = True
    before = s.vms[150]["cfg"]["net0"]
    m = mutations(sim, scope=SCOPE)
    with pytest.raises(ProviderError) as e:
        m.set_nic_bridge(VmRef("pve1", 150, "vm", "d1"), 0, "ouc01")
    assert e.value.code == "not_hotplugged"
    assert s.vms[150]["cfg"]["net0"] == before and not s.vms[150].get("pending")                         # the staged change was reverted


def test_configure_vm_keeps_the_mac(sim, job):  # noqa: F811
    s = sim.sim
    _vnet_ready(s)
    mac = s.vms[150]["cfg"]["net0"].split(",")[0]
    m = mutations(sim, scope=SCOPE)
    m.configure_vm(VmRef("pve1", 150, "vm", "d1"), VmConfigSpec(nics=(NicSpec(0, "vmbr1", None),)))
    assert s.vms[150]["cfg"]["net0"].startswith(mac + ",bridge=vmbr1")
    m.configure_vm(VmRef("pve1", 150, "vm", "d1"), VmConfigSpec(nics=(NicSpec(1, "vmbr1", None),)))      # a NEW nic gets a new MAC
    assert s.vms[150]["cfg"]["net1"].split(",")[0] != mac


# ---------------------------------------------------------------------------------------------------- host route
ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
ens18\t00000000\t0116A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
ens18\t0016A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
"""


def test_host_route_check(tmp_path):
    p = tmp_path / "route"
    p.write_text(ROUTES)
    r = hostroute.check("10.64.0.0/16", "192.168.22.17", str(p))
    assert not r["ok"] and r["route"]["prefixlen"] == 0 and "10.64.0.0/16 via 192.168.22.17" in r["needed"]
    p.write_text(ROUTES + "ens18\t0000400A\t1116A8C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n")   # 10.64.0.0/16 via 192.168.22.17
    r = hostroute.check("10.64.0.0/16", "192.168.22.17", str(p))
    assert r["ok"] and r["route"]["via"] == "192.168.22.17"
    assert hostroute.check("10.64.1.0/24", "192.168.22.17", str(p))["ok"]
    assert not hostroute.check("10.64.0.0/16", "192.168.22.18", str(p))["ok"]                  # via another host
    assert not hostroute.check("10.64.0.0/16", None, str(tmp_path / "missing"))["ok"]


# ---------------------------------------------------------------------------------------------------- drift approval of the SDN grants
def test_drift_check_approves_only_the_network_grants(rt):
    from sqlalchemy import text

    from ics.provisioning import service
    with rt.session() as db:
        eid = db.execute(text("INSERT INTO endpoints (name, type, base_url, token_id, token_secret_enc, fingerprint_sha256) VALUES "
                              "('netdrift', 'proxmox', 'https://pve.test:8006', 'u@pve!t', :s, :f) RETURNING id"), {"s": b"x", "f": "ab" * 32}).scalar()

        class Ep:
            id = eid

        def report():
            return {"ok": False, "kinds": {"provision": {"ok": False, "missing": [], "forbidden": [],
                                                         "unexpected": [{"path": "/sdn/zones/oucust", "privileges": ["SDN.Allocate", "SDN.Audit", "SDN.Use"]},
                                                                        {"path": "/sdn", "privileges": ["SDN.Allocate", "SDN.Audit"]}],
                                                         "scope_reach": [{"path": "/sdn", "privileges": ["SDN.Allocate", "SDN.Audit"]}]}}}
        r = report()
        service.approve_network_grants(db, Ep, r)
        assert r["ok"] is False                                                     # no network settings: nothing is approved
        db.execute(text("INSERT INTO network_endpoints (endpoint_id, flows) VALUES (:e, '{}')"), {"e": str(eid)})
        r = report()
        service.approve_network_grants(db, Ep, r)
        assert r["ok"] is True and r["kinds"]["provision"]["unexpected"] == [] and r["kinds"]["provision"]["scope_reach"] == []
        r = report()
        r["kinds"]["provision"]["unexpected"].append({"path": "/sdn/zones/other", "privileges": ["SDN.Allocate"]})
        r["kinds"]["provision"]["unexpected"].append({"path": "/sdn", "privileges": ["Sys.Modify"]})
        service.approve_network_grants(db, Ep, r)
        assert r["ok"] is False and len(r["kinds"]["provision"]["unexpected"]) == 2
        db.rollback()


# ---------------------------------------------------------------------------------------------------- owner prerequisite script
def test_owner_script_grants_match_the_code_and_default_is_dry_run():
    import pathlib
    import re
    import subprocess
    p = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "pve-sdn-prereq.sh"
    s = p.read_text()
    assert subprocess.run(["bash", "-n", str(p)]).returncode == 0
    roles = dict(x.split("=") for x in re.search(r'^ROLES="([^"]+)"', s, re.M).group(1).split())
    assert {k: sorted(v.split(",")) for k, v in roles.items()} == {k: sorted(v) for k, v in priv.SDN_ROLES.items()}
    acls = [tuple(x.split(":")) for x in re.search(r'^ACLS="([^"]+)"', s, re.M).group(1).replace("$ZONE", "oucust").split()]
    assert sorted(acls) == sorted((g["path"], g["role"], str(g["propagate"])) for g in priv.sdn_grants("oucust"))
    assert 'MODE=dry' in s and "--nodes \"$NODE\" --ipam pve" in s and "--policy_in ACCEPT --policy_out ACCEPT" in s
    assert "--enable 1 --nftables 1" in s and "Sys.Modify" not in s and "Permissions.Modify" not in s
    assert re.search(r'check_rules \|\| die', s)                                   # stops when rules would become active
