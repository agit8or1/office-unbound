"""deployment.network.move and new deployments on a VNet (P2.10), on a real DB through plan -> approvals -> job -> step executor, with a fake
provider (live NIC bridge switch) and a fake agent that models the guest's confirm-or-revert re-addressing."""
import hashlib
import ipaddress
import json

import pytest
from sqlalchemy import text

from ics import worker
from ics.deploy import ops
from ics.deploy.ports import ExecEnv, StepFailed
from ics.network import hostroute, publicroute, store
from ics.network.model import EndpointFlows, EndpointNetwork

from .test_deploy_exec import FakeAgent, FakeChecks, FakeProvider, create, job, preview, seed_inventory, spec_body, steps, submit  # noqa: F401
from .test_deploy_plan import pinned

H = "/api/v1"
FLOWS = EndpointFlows(ics_ip="192.168.22.167", callback_ports=[8444, 8446], dns=["192.168.22.1"], route_via="192.168.22.17")
ROUTE_OK = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            "ens18\t00000000\t0116A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
            "ens18\t0000400A\t1116A8C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
NET_CAPS = {"cfg.hosts": {"enabled": True}, "net.readdress": {"enabled": True}, "net.readdress.confirm": {"enabled": True}, "guest.facts": {}}


class NetProvider(FakeProvider):
    def __init__(self):
        super().__init__()
        self.bridge: dict[int, str] = {}
        self.fail_switch: set[str] = set()

    def guest_mac(self, ref):
        return f"bc:24:11:00:00:{ref.vmid % 256:02x}"

    def set_nic_bridge(self, ref, index, bridge, expect_bridge=None):
        name = self.vms[ref.vmid]["name"]
        self._rec("set_bridge", name, bridge)
        prev = self.bridge.get(ref.vmid, "vmbr0")
        if expect_bridge is not None and prev != expect_bridge:
            from ics.providers.base import ProviderError
            raise ProviderError("conflict", "raced")
        if name in self.fail_switch:
            from ics.providers.base import ProviderError
            raise ProviderError("not_hotplugged", "staged as pending")
        self.bridge[ref.vmid] = bridge
        return {"previous_bridge": prev, "bridge": bridge, "mac": self.guest_mac(ref), "changed": prev != bridge}

    def bridge_of(self, name):
        vmid = next(v for v, x in self.vms.items() if x["name"] == name)
        return self.bridge.get(vmid, "vmbr0")


class NetAgent(FakeAgent):
    """Each VM's agent answers at ONE address: its base (DHCP) address on vmbr0, or - once a staged static change is applied and its NIC is on
    a VNet - the new address. `never_answer`: that VM's agent never shows up at the new address (the guest then reverts by itself)."""

    def __init__(self, rt, prov):
        super().__init__()
        self.rt, self.prov = rt, prov
        self.vm_of: dict[str, str] = {}
        self.ip: dict[str, str] = {}
        self.pending: dict[str, dict] = {}
        self.never_answer: set[str] = set()
        self.calls: list[tuple] = []

    def wait_enrollment(self, vm, timeout_s):
        with self.rt.session() as db:
            nid = str(db.execute(text("INSERT INTO nodes (name, address, port, tls_fingerprint_sha256, agent_pubkey, agent_key_fp, capabilities) "
                                      "VALUES (:n, :a, 8443, :f, 'k', :f, CAST(:c AS jsonb)) RETURNING id"),
                                 {"n": f"acme-{vm}-{len(self.vm_of)}", "a": self.address(vm), "f": "cd" * 32, "c": json.dumps(NET_CAPS)}).scalar())
            db.commit()
        self.vm_of[nid] = vm
        self.ip[nid] = self.address(vm)
        self.enrolled.append(vm)
        return nid

    def _reachable_at(self, node):
        vm = self.vm_of[node]
        p = self.pending.get(node)
        br = self.prov.bridge_of(vm)
        if p and p["mode"] == "static" and br != "vmbr0":
            return None if vm in self.never_answer else p["ip"]
        if p and p["mode"] == "dhcp" and br == "vmbr0":
            return self.address(vm)
        if br == "vmbr0":
            return self.address(vm) if not p or p["mode"] == "static" else None
        return self.ip[node] if self.ip[node] != self.address(vm) else None

    def run_runbook(self, node, rb, params, address=None):
        self.calls.append((self.vm_of.get(node), rb, address))
        if node in self.vm_of:
            at = self._reachable_at(node)
            if at is None or (address is not None and address != at):
                raise StepFailed(f"{rb}: unreachable", "", retryable=True)
        if rb == "net.readdress":
            cid = hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest()[:16]
            ip = str(ipaddress.IPv4Interface(params["address"]).ip) if params["mode"] == "static" else self.address(self.vm_of[node])
            self.pending[node] = {"id": cid, "mode": params["mode"], "ip": ip}
            return {"id": cid, "status": "staged", "revert_in_seconds": params["revert_seconds"] + params["apply_delay_seconds"]}
        if rb == "net.readdress.confirm":
            p = self.pending.get(node)
            assert p and p["id"] == params["id"]
            self.ip[node] = p["ip"]
            del self.pending[node]
            return {"id": params["id"], "status": "confirmed"}
        return super().run_runbook(node, rb, params)


PUBLIC_ENTRY: list[tuple[str, str]] = []


@pytest.fixture()
def netenv(monkeypatch, rt, tmp_path):
    t = [0.0]
    prov = NetProvider()
    agent = NetAgent(rt, prov)
    e = ExecEnv(provider=prov, agent=agent, checks=FakeChecks(), sleep=lambda s: t.__setitem__(0, t[0] + s), clock=lambda: t[0],
                poll_interval=2, task_timeout=60, max_attempts=3, retry_delay=1)
    monkeypatch.setattr(ops, "get_catalog", pinned)
    ops.set_env_factory(lambda r, d: e)
    route = tmp_path / "route"
    route.write_text(ROUTE_OK)
    monkeypatch.setattr(hostroute, "ROUTE_FILE", str(route))
    PUBLIC_ENTRY.clear()   # the root helper is a socket on the real host; here the calls are recorded (ics/network/publicroute.py)
    monkeypatch.setattr(publicroute, "set_gateway", lambda slug, ip, **kw: PUBLIC_ENTRY.append((slug, ip)) or f"applied: {slug} -> {ip} (2 file(s))")
    yield e
    ops.set_env_factory(lambda r, d: ExecEnv())


@pytest.fixture()
def admins(mk_user, login):
    return login(mk_user("netadm", "admin")), login(mk_user("ap1", "approver")), login(mk_user("ap2", "approver"))


def network_ready(rt, state="ready", privileges_ok=True, enforce=False):
    with rt.session() as db:
        eid = db.execute(text("SELECT id FROM endpoints WHERE name = 'lab'")).scalar()
        db.execute(text("UPDATE endpoints SET allowed_networks = ARRAY['vmbr0', 'ouc01'] WHERE id = :e"), {"e": str(eid)})
        if db.execute(text("SELECT 1 FROM customers WHERE slug = 'acme'")).first() is None:
            db.execute(text("INSERT INTO customers (name, slug, msp_owned, provisioning_mode) VALUES ('Acme', 'acme', false, 'auto')"))
        store.save_settings(db, eid, EndpointNetwork(flows=FLOWS, enforce=enforce), actor="test")
        a, _ = store.allocate(db, eid, "acme")
        store.set_state(db, a["id"], state)
        store.record_privileges(db, eid, {"ok": privileges_ok, "missing": [] if privileges_ok else [{"path": "/sdn", "privileges": ["SDN.Allocate"]}]})
        db.commit()
    return a


def _refs(rt):
    with rt.session() as db:
        return {r.logical_name: r.provider_ref for r in db.execute(text("SELECT logical_name, provider_ref FROM deployment_resources WHERE kind = 'vm'"))}


def _applied(rt):
    with rt.session() as db:
        return db.execute(text("SELECT r.plan FROM deployments d JOIN deployment_revisions r ON r.deployment_id = d.id AND r.revision = d.current_revision "
                               "WHERE d.slug = 'prod'")).scalar()


def _move_preview(adm, **kw):
    return adm[0].post(f"{H}/deployments/prod/network/move/preview", json=kw, headers=adm[1])


def test_move_success_gateway_last_mac_kept_addresses_recorded(client, rt, netenv, admins):
    seed_inventory(rt)
    p, _, jid = create(admins, rt)
    assert job(admins[0], jid)["status"] == "succeeded"
    assert "network" not in _applied(rt)
    network_ready(rt)
    pv = _move_preview(admins[0])
    assert pv.status_code == 200, pv.text
    mv = pv.json()
    gw = [v["name"] for v in p["vms"] if "edge" in v["components"]]
    assert mv["vnet"] == "ouc01" and mv["subnet"] == "10.64.1.0/24" and mv["order"][-1] == gw[0]
    assert all(ipaddress.IPv4Interface(a).ip in ipaddress.IPv4Network("10.64.1.0/24") for a in mv["addresses"].values())
    assert mv["downtime"]["per_vm"][gw[0]]["gateway"] is True and mv["rollback"] and any(h.startswith("automatic:") and "nginx -t" in h for h in mv["host_updates"])
    # plan time: nothing changed anywhere yet
    assert not [c for c in netenv.provider.calls if c[0] in ("set_bridge", "snapshot")]
    r, jid = submit(admins, rt, "deployment.network.move", {"deployment_id": "prod", "plan_hash": mv["plan_hash"]})
    assert r["risk"] == "high"
    j = job(admins[0], jid)
    assert j["status"] == "succeeded", j
    keys = [s["step_key"] for s in steps(admins[0], jid)]
    moves = [k for k in keys if k.startswith("net.move:")]
    assert moves == [f"net.move:{n}" for n in mv["order"]]
    assert keys.index(moves[-1]) < min(i for i, k in enumerate(keys) if k.startswith("comp.upgrade:"))
    # the public entry follows the gateway right after it moved, to its new address, with no hand edit left (owner 2026-12-10)
    assert keys.index(f"public.entry:{gw[0]}") == keys.index(moves[-1]) + 1
    assert PUBLIC_ENTRY == [("prod", mv["addresses"][gw[0]].split("/")[0])]
    assert "operator_must_update" not in j["result"] and j["result"]["public_entry"][0].startswith("automatic:")
    assert any(k.endswith(":@node") for k in keys) and any(k.startswith("health.verify:") and k.endswith(":moved") for k in keys)
    prov = netenv.provider
    assert [c[1] for c in prov.calls if c[0] == "snapshot" and c[2].startswith("ou-pre-vnet-")] == mv["order"]   # one snapshot per VM, before it moves
    assert [(c[1], c[2]) for c in prov.calls if c[0] == "set_bridge"] == [(n, "ouc01") for n in mv["order"]]
    assert not [c for c in prov.calls if c[0] == "configure"][len(p["vms"]):]          # no configure_vm (ipconfig/cloud-init) on the moved VMs
    refs = _refs(rt)
    with rt.session() as db:
        addr = {r.id: r.address for r in db.execute(text("SELECT id::text AS id, address FROM nodes"))}
    for n, a in mv["addresses"].items():
        net = refs[n]["net"]
        assert net["managed_in_guest"] and net["bridge"] == "ouc01" and net["address"] == a.split("/")[0] and net["previous_bridge"] == "vmbr0"
        assert addr[refs[n]["agent_node_id"]] == a.split("/")[0]
    plan = _applied(rt)
    assert plan["network"]["vnet"] == "ouc01"
    with rt.session() as db:
        ev = [r.action for r in db.execute(text("SELECT action FROM audit_events WHERE action LIKE 'deployment.network.%'"))]
    assert ev.count("deployment.network.moved") == len(mv["order"]) and "deployment.network.move" in ev
    # afterwards a normal change plans on the VNet without touching the NICs, and a second move is refused
    ch = admins[0][0].post(f"{H}/deployments/prod/changes/preview", json={"changes": {"backup_retention_days": 9}}, headers=admins[0][1])
    assert ch.status_code == 200, ch.text
    assert not [c for c in ch.json()["diff"]["changed"] if "nics" in c.get("fields", [])]
    assert _move_preview(admins[0]).status_code == 409
    nets = admins[0][0].get(f"{H}/networks").json()
    ep = nets["endpoints"][0]
    assert ep["zone"] == "oucust" and ep["host_route"]["ok"] and ep["privileges"]["ok"] and ep["supernet"] == "10.64.0.0/16"
    a = nets["assignments"][0]
    assert (a["customer"], a["vnet"], a["subnet"], a["state"]) == ("acme", "ouc01", "10.64.1.0/24", "ready")
    assert a["deployments"] == [{"slug": "prod", "status": "active", "on_vnet": True}]
    d = admins[0][0].get(f"{H}/networks/assignments/{a['id']}").json()
    assert d["firewall"]["options"] == {"enable": 1, "policy_forward": "DROP"} and d["firewall"]["rules"][-1]["comment"].startswith("ou:internet:")
    assert admins[0][0].get(f"{H}/networks/assignments/not-a-uuid").status_code == 404


def test_move_timeout_reverts_and_moves_back_the_moved_vms(client, rt, netenv, admins):
    seed_inventory(rt)
    p, _, jid = create(admins, rt)
    network_ready(rt)
    mv = _move_preview(admins[0]).json()
    assert len(mv["order"]) >= 2
    first, second = mv["order"][0], mv["order"][1]
    netenv.agent.never_answer = {second}
    _, jid = submit(admins, rt, "deployment.network.move", {"deployment_id": "prod", "plan_hash": mv["plan_hash"]})
    j = job(admins[0], jid)
    assert j["status"] == "failed"
    assert f"moving {second} to ouc01 failed" in json.dumps(j) and "moved back" in json.dumps(j)
    prov = netenv.provider
    assert prov.bridge_of(second) == "vmbr0" and prov.bridge_of(first) == "vmbr0"
    sw = [(c[1], c[2]) for c in prov.calls if c[0] == "set_bridge"]
    assert sw[:4] == [(first, "ouc01"), (second, "ouc01"), (second, "vmbr0"), (first, "vmbr0")]
    assert not [n for n in mv["order"][2:] if (n, "ouc01") in sw]                   # nothing after the failed VM was touched
    refs = _refs(rt)
    assert refs[first]["net"]["managed_in_guest"] is False and "net" not in refs[second]
    plan = _applied(rt)
    assert "network" not in plan                                                     # the applied revision is still the pre-move one
    with rt.session() as db:
        assert db.execute(text("SELECT status FROM deployments WHERE slug = 'prod'")).scalar() == "active"
        st = db.execute(text("SELECT status FROM job_steps WHERE job_id = :j AND step_key = :k"), {"j": jid, "k": f"net.move:{first}"}).scalar()
    assert st == "failed"                                                            # a retry moves it again (not carried over)
    # the retry of the same move succeeds once the guest answers
    netenv.agent.never_answer = set()
    mv2 = _move_preview(admins[0]).json()
    _, jid2 = submit(admins, rt, "deployment.network.move", {"deployment_id": "prod", "plan_hash": mv2["plan_hash"]})
    assert job(admins[0], jid2)["status"] == "succeeded"
    assert all(prov.bridge_of(n) == "ouc01" for n in mv["order"])


def test_move_switch_failure_fails_cleanly(client, rt, netenv, admins):
    seed_inventory(rt)
    create(admins, rt)
    network_ready(rt)
    mv = _move_preview(admins[0]).json()
    netenv.provider.fail_switch = {mv["order"][0]}
    _, jid = submit(admins, rt, "deployment.network.move", {"deployment_id": "prod", "plan_hash": mv["plan_hash"]})
    j = job(admins[0], jid)
    assert j["status"] == "failed" and "staged as pending" in json.dumps(j)
    assert all(netenv.provider.bridge_of(n) == "vmbr0" for n in mv["order"])


def test_move_refusals(client, rt, netenv, admins, tmp_path, monkeypatch):
    seed_inventory(rt)
    create(admins, rt)
    adm = admins[0]
    r = _move_preview(adm)
    assert r.status_code == 409 and "network settings" in r.text                      # endpoint not configured
    a = network_ready(rt, state="allocated")
    r = _move_preview(adm)
    assert r.status_code == 409 and "no ready VNet" in r.text
    with rt.session() as db:
        store.set_state(db, a["id"], "ready")
        eid = db.execute(text("SELECT id FROM endpoints WHERE name = 'lab'")).scalar()
        store.record_privileges(db, eid, {"ok": False, "missing": [{"path": "/sdn", "privileges": ["SDN.Allocate"]}]})
        db.commit()
    r = _move_preview(adm)
    assert r.status_code == 409 and "SDN privileges" in r.text and "/sdn: SDN.Allocate" in r.text
    with rt.session() as db:
        store.record_privileges(db, eid, {"ok": True, "missing": []})
        db.commit()
    noroute = tmp_path / "noroute"
    noroute.write_text(ROUTE_OK.rsplit("ens18", 1)[0])
    monkeypatch.setattr(hostroute, "ROUTE_FILE", str(noroute))
    r = _move_preview(adm)
    assert r.status_code == 409 and "ip route add 10.64.0.0/16 via 192.168.22.17" in r.text
    monkeypatch.setattr(hostroute, "ROUTE_FILE", str(tmp_path.parent / tmp_path.name / "route"))
    with rt.session() as db:
        db.execute(text("UPDATE nodes SET capabilities = '{\"guest.facts\": {}}'::jsonb"))
        db.commit()
    r = _move_preview(adm)
    assert r.status_code == 409 and "0.10.11" in r.text
    with rt.session() as db:
        db.execute(text("UPDATE nodes SET capabilities = CAST(:c AS jsonb)"), {"c": json.dumps(NET_CAPS)})
        db.commit()
    mv = _move_preview(adm).json()
    submit(admins, rt, "deployment.network.move", {"deployment_id": "prod", "plan_hash": "0" * 64}, expect=409)       # stale hash
    op = admins[1]
    rr = op[0].post(f"{H}/plans", json={"action": "deployment.network.move", "params": {"deployment_id": "prod", "plan_hash": mv["plan_hash"]}},
                    headers=op[1])
    assert rr.status_code == 403                                                    # admin only


def test_legacy_deployment_change_never_rewires_and_new_deployment_boots_then_attaches(client, rt, netenv, admins):
    seed_inventory(rt)
    create(admins, rt)
    network_ready(rt)
    adm = admins[0]
    ch = adm[0].post(f"{H}/deployments/prod/changes/preview", json={"changes": {"backup_retention_days": 9}}, headers=adm[1])
    assert ch.status_code == 200 and "network" not in ch.json()["plan"]               # still legacy: nics unchanged until the move
    assert not [c for c in ch.json()["diff"]["changed"] if "nics" in c.get("fields", [])]
    # a NEW deployment of the same customer boots on vmbr0 (DHCP, callback) and is attached to its VNet before anything is installed
    p = preview(adm, deployment_id="prod2", pool="acme2")
    assert p["network"]["vnet"] == "ouc01" and p["network"]["bootstrap_bridge"] == "vmbr0"
    keys = [s["key"] for s in p["steps"]]
    for v in p["vms"]:
        n = v["name"]
        assert v["nics"][0]["bridge"] == "ouc01" and v["nics"][0]["bootstrap_bridge"] == "vmbr0"
        assert keys.index(f"net.attach:{n}") > keys.index(f"agent.enroll:{n}")
        assert all(keys.index(f"net.attach:{m['name']}") < keys.index(k) for m in p["vms"] for k in keys if k.startswith(f"comp.install:{n}:"))
    _, jid = submit(admins, rt, "deployment.create", {"spec": spec_body(deployment_id="prod2", pool="acme2"), "plan_hash": p["plan_hash"]})
    assert job(adm, jid)["status"] == "succeeded", job(adm, jid)
    prov = netenv.provider
    new = {x["name"]: vid for vid, x in prov.vms.items() if x["dep"] == "prod2"}
    for name, vid in new.items():
        spec = prov.vms[vid]["cfg"]
        assert spec.nics[0].bridge == "vmbr0" and all(ic.ip == "dhcp" for ic in spec.ipconfigs) and spec.nameserver is None
        assert prov.bridge.get(vid) == "ouc01"
    assert not [c for c in prov.calls if c[0] == "snapshot" and c[1] in new]          # net.attach on a fresh VM: no snapshot


def test_enforce_blocks_unassigned_customers(client, rt, netenv, admins):
    seed_inventory(rt)
    network_ready(rt, enforce=True)
    p = preview(admins[0], customer_id="other", deployment_id="oth", pool="oth")
    assert any(e["code"] == "network_unassigned" for e in p["errors"])
    with rt.session() as db:
        db.execute(text("UPDATE network_endpoints SET enforce = false"))
        db.commit()
    p = preview(admins[0], customer_id="other", deployment_id="oth", pool="oth")
    assert "network" not in p and not [e for e in p["errors"] if e["code"].startswith("network")]


def test_networks_lists_tenants_waiting_for_a_vnet(client, rt, netenv, admins):
    seed_inventory(rt)
    create(admins, rt)
    with rt.session() as db:
        eid = db.execute(text("SELECT id FROM endpoints WHERE name = 'lab'")).scalar()
        if db.execute(text("SELECT 1 FROM customers WHERE slug = 'acme'")).first() is None:
            db.execute(text("INSERT INTO customers (name, slug, msp_owned, provisioning_mode) VALUES ('Acme', 'acme', false, 'auto')"))
        store.save_settings(db, eid, EndpointNetwork(flows=FLOWS), actor="test")
        db.commit()
    nets = admins[0][0].get(f"{H}/networks").json()
    assert nets["candidates"] == [{"customer": "acme", "customer_name": "Acme", "endpoint": "lab", "deployments": ["prod"]}]
    network_ready(rt)
    assert admins[0][0].get(f"{H}/networks").json()["candidates"] == []
