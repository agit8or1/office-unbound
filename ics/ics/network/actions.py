"""Typed actions of per-customer network isolation (roadmap P2.10). Each goes plan -> approval -> durable job -> audit (actions.py wires them):

  network.endpoint.configure  high   the endpoint's SDN zone, address pool, bootstrap bridge, service flows, enforcement (optionally importing the
                                     assignments of the OU_NETWORK_MODEL file as a seed). Database only; nothing on the cluster changes.
  network.vnet.ensure         high   allocate the customer's VNet (deterministic), create it with its subnet (SNAT) in the zone, apply the SDN
                                     configuration, write the VNet firewall (enable, policy_forward DROP, rules from the flows), read it back.
                                     Refused before any cluster change unless the node's VNet guard is attested (nodeguard.py, review 9 M1/M3).
  network.isolation.verify    low    read-only: the live VNet, subnet and firewall against the model (missing / extra / changed), the token's
                                     privileges, the node's VNet guard and the ICS host route. Admin only (review 9 L4: its report names
                                     privileges, service addresses and the host route); auto-approved (it changes nothing but the recorded state).
  deployment.network.move     high   move a running deployment onto its VNet VM by VM (ics/network/move.py); planned in deploy/ops style.
"""
from __future__ import annotations

import json
import time

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .. import audit
from . import firewall as fw
from . import hostroute, nodeguard, store
from .model import CONSOLE_PORTS, EndpointFlows, EndpointNetwork, next_allocation

SLUG = r"^[a-z0-9][a-z0-9-]{1,30}$"
EP_NAME = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$"
ACTIONS = ("network.endpoint.configure", "network.vnet.ensure", "network.isolation.verify")


class EndpointConfigure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint_name: str = Field(pattern=EP_NAME, description="the Proxmox endpoint (cluster) whose customers get VNets")
    zone: str = "oucust"
    supernet: str = "10.64.0.0/16"
    bootstrap_bridge: str = Field(default="vmbr0", pattern=r"^[A-Za-z0-9_.-]{1,10}$")
    enforce: bool = Field(default=False, description="true: a customer without a VNet can no longer be planned on the shared bridge")
    flows: EndpointFlows
    import_file_model: bool = Field(default=False, description="also import this endpoint's assignments from the OU_NETWORK_MODEL file (seed)")


class VnetEnsure(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint_name: str = Field(pattern=EP_NAME)
    customer: str = Field(pattern=SLUG, description="customer slug")


class IsolationVerify(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint_name: str = Field(pattern=EP_NAME)
    customer: str = Field(pattern=SLUG)


class NetworkMove(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)
    plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$", description="plan_hash of POST /deployments/{slug}/network/move/preview")
    revert_seconds: int = Field(default=180, ge=60, le=600, description="each VM reverts its address by itself if the ICS has not confirmed it by then")


CATALOG = {
    "network.endpoint.configure": {"model": EndpointConfigure, "risk": "high", "secrets": (), "admin_only": True},
    "network.vnet.ensure": {"model": VnetEnsure, "risk": "high", "secrets": (), "admin_only": True},
    "network.isolation.verify": {"model": IsolationVerify, "risk": "low", "secrets": (), "admin_only": True, "all_customers_only": True},
}


def _err(status: int, msg: str):
    from ..actions import PlanError
    return PlanError(status, msg)


def _endpoint(db, name: str):
    ep = db.execute(text("SELECT * FROM endpoints WHERE name = :n AND detached_at IS NULL"), {"n": name}).first()
    if ep is None:
        raise _err(404, "endpoint not found")
    return ep


def _customer(db, slug: str) -> None:
    if db.execute(text("SELECT 1 FROM customers WHERE slug = :s"), {"s": slug}).first() is None:
        raise _err(404, "customer not found")


# ---------------------------------------------------------------------------------------------------- prechecks (plan time, read-only)
def pre_configure(db, rt, p: EndpointConfigure) -> dict:
    ep = _endpoint(db, p.endpoint_name)
    try:
        net = EndpointNetwork(zone=p.zone, supernet=p.supernet, bootstrap_bridge=p.bootstrap_bridge, enforce=p.enforce, flows=p.flows)
    except ValueError as e:
        raise _err(422, str(e)[:400]) from None
    cur = store.settings(db, ep.id)
    rows = store.assignments(db, ep.id)
    if cur is not None and rows and (cur.zone != net.zone or cur.supernet != net.supernet):
        raise _err(409, f"{len(rows)} VNet assignment(s) exist in zone {cur.zone} / {cur.supernet}; the zone and the address pool cannot change under them")
    if net.bootstrap_bridge not in (ep.allowed_networks or ()):
        raise _err(422, f"the bootstrap bridge {net.bootstrap_bridge!r} is not in the endpoint's allowed networks")
    imp = None
    if p.import_file_model:
        from ..deploy.netmodel import load_network_model
        try:
            m = load_network_model()
        except (OSError, ValueError) as e:
            raise _err(422, f"OU_NETWORK_MODEL cannot be read: {str(e)[:200]}") from None
        if m is None:
            raise _err(422, "OU_NETWORK_MODEL is not set; nothing to import")
        imp = [{"customer": a.customer_id, "vnet": a.vnet, "subnet": a.subnet} for a in m.assignments if a.endpoint == p.endpoint_name]
    return {"endpoint": ep.name, "previous": cur.model_dump(mode="json") if cur else None, "new": net.model_dump(mode="json"),
            "assignments": len(rows), **({"import": imp} if imp is not None else {}),
            "note": "database only: nothing on the cluster changes; network.vnet.ensure creates the VNets"}


def pre_ensure(db, rt, p: VnetEnsure) -> dict:
    from ..providers.proxmox import privileges as priv
    ep = _endpoint(db, p.endpoint_name)
    _customer(db, p.customer)
    net = store.settings(db, ep.id)
    if net is None:
        raise _err(409, "the endpoint has no network settings; plan network.endpoint.configure first")
    if not ep.provision_token_id:
        raise _err(409, "endpoint has no provision credential")
    cur = store.assignment(db, ep.id, p.customer)
    if cur is None:
        taken = store.assignments(db, ep.id)
        try:
            a = next_allocation(net.supernet, {r["vnet"] for r in taken}, {r["subnet"] for r in taken}, net.flows.service_networks())
        except ValueError as e:
            raise _err(409, str(e)) from None
        target = {"vnet": a.vnet, "subnet": a.subnet, "gateway": a.gateway, "new": True}
    else:
        target = {"vnet": cur["vnet"], "subnet": cur["subnet"], "gateway": cur["gateway"], "new": False, "state": cur["state"]}
    rules = fw.rules(target["subnet"], net.flows)
    return {"endpoint": ep.name, "customer": p.customer, "zone": net.zone, "target": target,
            "firewall": {"options": fw.OPTIONS, "rules": [{k: r.get(k) for k in ("action", "source", "dest", "proto", "dport", "comment")} for r in rules]},
            "preconditions": ["the provision token's SDN privileges", "the node's VNet guard attestation (ou-sdn-guard: no node access from VNets "
                              f"over IPv4/IPv6, no SNAT towards {net.flows.ics_ip}); pve-sdn-prereq.sh step 6"],
            "cluster_changes": ["vnet + subnet (SNAT) in zone " + net.zone + " (if missing)", "PUT /cluster/sdn (refused while foreign changes are pending)",
                                "VNet firewall options + rules", f"endpoint allowed networks += {target['vnet']}"],
            "privileges_needed": [{"path": pth, "privileges": pv} for pth, pv in priv.sdn_required(net.zone, [target["vnet"]])]}


def pre_verify(db, rt, p: IsolationVerify) -> dict:
    ep = _endpoint(db, p.endpoint_name)
    _customer(db, p.customer)
    if store.settings(db, ep.id) is None:
        raise _err(409, "the endpoint has no network settings")
    a = store.assignment(db, ep.id, p.customer)
    if a is None:
        raise _err(404, "the customer has no VNet on this endpoint (network.vnet.ensure first)")
    return {"endpoint": ep.name, "customer": p.customer, "vnet": a["vnet"], "read_only": True}


PRECHECK = {"network.endpoint.configure": pre_configure, "network.vnet.ensure": pre_ensure, "network.isolation.verify": pre_verify}


# ---------------------------------------------------------------------------------------------------- executors (job)
def _ep(db, name: str):
    ep = db.execute(text("SELECT * FROM endpoints WHERE name = :n AND detached_at IS NULL"), {"n": name}).first()
    if ep is None:
        raise LookupError("endpoint not found")
    return ep


def exec_configure(rt, db, m: EndpointConfigure, plan, known) -> dict:
    ep = _ep(db, m.endpoint_name)
    net = EndpointNetwork(zone=m.zone, supernet=m.supernet, bootstrap_bridge=m.bootstrap_bridge, enforce=m.enforce, flows=m.flows)
    rows = store.assignments(db, ep.id)
    cur = store.settings(db, ep.id)
    if cur is not None and rows and (cur.zone != net.zone or cur.supernet != net.supernet):
        raise LookupError("VNet assignments exist; the zone and the address pool cannot change under them")
    store.save_settings(db, ep.id, net, actor=f"plan {plan.id}")
    imported = None
    if m.import_file_model:
        from ..deploy.netmodel import load_network_model
        model = load_network_model()
        imported = store.import_file_model(db, model, ep.name, net) if model else []
    audit.append(db, "network.endpoint.configured", actor_name="worker", resource="endpoint", resource_id=str(ep.id),
                 details={"zone": net.zone, "supernet": net.supernet, "enforce": net.enforce, "bootstrap_bridge": net.bootstrap_bridge,
                          "imported": imported})
    db.commit()
    return {"endpoint": ep.name, "zone": net.zone, "supernet": net.supernet, "enforce": net.enforce, **({"imported": imported} if imported is not None else {})}


def check_privileges(get, zone: str, vnets: list[str]) -> dict:
    """Effective privileges of the provision token on the SDN paths (GET /access/permissions?path=, the token's own view)."""
    import urllib.parse

    from ..providers.proxmox import privileges as priv
    missing = []
    for path, need in priv.sdn_required(zone, vnets):
        try:
            d = get("/access/permissions?path=" + urllib.parse.quote(path, safe="/")) or {}
            have = {k for k, v in (d.get(path) or {}).items() if v}
        except Exception:  # noqa: BLE001  - unreadable = missing (reported, never guessed)
            have = set()
        lack = [x for x in need if x not in have]
        if lack:
            missing.append({"path": path, "privileges": lack})
    return {"ok": not missing, "missing": missing, "fix": "run docs/admin/proxmox-sdn-isolation.md part A on the Proxmox node" if missing else None,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def _add_allowed_network(db, ep, vnet: str) -> bool:
    if vnet in (ep.allowed_networks or ()):
        return False
    db.execute(text("UPDATE endpoints SET allowed_networks = array_append(COALESCE(allowed_networks, '{}'), :v) WHERE id = :i"), {"v": vnet, "i": str(ep.id)})
    return True


def exec_ensure(rt, db, m: VnetEnsure, plan, known) -> dict:
    from ..providers.base import ProviderError
    from ..providers.proxmox import open_mutations
    from ..providers.proxmox.sdn import SdnWriter
    ep = _ep(db, m.endpoint_name)
    net = store.settings(db, ep.id)
    if net is None:
        raise LookupError("the endpoint has no network settings")
    prov = open_mutations(rt, ep, known)
    get = lambda p: prov._get(p, prov._w)  # noqa: E731
    a, created = store.allocate(db, ep.id, m.customer)
    db.commit()                                     # the allocation is durable before anything on the cluster changes
    pr = check_privileges(get, net.zone, [a["vnet"]])
    store.record_privileges(db, ep.id, pr)
    db.commit()
    if not pr["ok"]:
        store.set_state(db, a["id"], "failed", drift={"privileges": pr})
        db.commit()
        raise LookupError("the provision token lacks SDN privileges: " + "; ".join(f"{x['path']}: {', '.join(x['privileges'])}" for x in pr["missing"])
                          + ". Run docs/admin/proxmox-sdn-isolation.md part A.")
    w = SdnWriter(prov, net.zone)
    guard = node_guard(rt, ep, net, known, w.r.zone_info())
    if not guard["ok"]:   # review 9 M1/M3: no customer VNet without the node-side guard (nothing on the cluster changed yet)
        store.set_state(db, a["id"], "failed", drift={"node_guard": guard})
        audit.append(db, "network.vnet.failed", actor_name="worker", resource="network", resource_id=a["vnet"],
                     details={"customer": m.customer, "endpoint": ep.name, "error": "node VNet guard not attested", "problems": guard["problems"][:5]})
        db.commit()
        raise ProviderError("conflict", "the Proxmox node's VNet guard is not in place: " + "; ".join(guard["problems"][:3]) + f". Fix: {guard['fix']}")
    rules = fw.rules(a["subnet"], net.flows)
    changes: list[str] = []
    try:
        changes += w.ensure_vnet(a["vnet"], a["subnet"], a["gateway"], alias=f"Office Unbound customer {m.customer}")
        mine = {r["vnet"] for r in store.assignments(db, ep.id)}
        applied = w.apply(mine)
        if applied is not None:
            changes.append(f"SDN configuration applied ({applied})")
        changes += w.ensure_firewall(a["vnet"], rules)
        live = w.r.inspect(a["vnet"], a["subnet"], a["gateway"], rules)
    except ProviderError as e:
        store.set_state(db, a["id"], "failed", drift={"error": e.message[:300], "changes_before_error": changes})
        audit.append(db, "network.vnet.failed", actor_name="worker", resource="network", resource_id=a["vnet"],
                     details={"customer": m.customer, "endpoint": ep.name, "error": e.message[:300], "changes": changes})
        db.commit()
        raise
    if _add_allowed_network(db, ep, a["vnet"]):
        changes.append(f"endpoint allowed networks += {a['vnet']}")
    state = "ready" if live["in_sync"] else "failed"
    store.set_state(db, a["id"], state, applied={"rules": [r["comment"] for r in rules], "options": fw.OPTIONS, "changes": changes},
                    drift={**live, "node_guard": guard}, verified=True)
    audit.append(db, "network.vnet.ensured", actor_name="worker", resource="network", resource_id=a["vnet"],
                 details={"customer": m.customer, "endpoint": ep.name, "vnet": a["vnet"], "subnet": a["subnet"], "allocated": created,
                          "changes": changes, "state": state})
    db.commit()
    if state != "ready":
        raise LookupError(f"VNet {a['vnet']} does not read back as written: {json.dumps(live, default=str)[:400]}")
    return {"customer": m.customer, "vnet": a["vnet"], "subnet": a["subnet"], "gateway": a["gateway"], "allocated": created, "changes": changes,
            "state": state}


def _read_get(rt, ep, known, kind: str = "provision"):
    """GET-only client; never mutates. provision = the token that holds SDN.Audit; inventory = the token with Sys.Audit (node firewall reads)."""
    from ..credentials import service as cred_service
    from ..providers.proxmox import _kw
    from ..providers.proxmox.provider import map_error
    from ..proxmox import ProxmoxError, ProxmoxReadClient
    sec = cred_service.endpoint_secret(rt, ep, kind, actor="job")
    known.append(sec)
    c = ProxmoxReadClient(ep.base_url, ep.provision_token_id if kind == "provision" else ep.token_id, sec, **_kw(rt, ep))

    def get(path):
        try:
            return c._get(path)
        except ProxmoxError as e:
            raise map_error(e, "read") from None
    return get, c


def node_guard(rt, ep, net, known, zone_info: dict | None) -> dict:
    """The node-side VNet guard of every node of the zone (nodeguard.py), read with the endpoint's inventory token. Never raises."""
    try:
        get, c = _read_get(rt, ep, known, "inventory")
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "nodes": [], "problems": [f"the inventory credential could not be used ({type(e).__name__})"], "fix": None}
    try:
        return nodeguard.read(get, zone_info, net.supernet, net.flows.ics_ip)
    finally:
        c.close()


def exec_verify(rt, db, m: IsolationVerify, plan, known) -> dict:
    from ..providers.base import ProviderError
    from ..providers.proxmox.sdn import SdnReader
    ep = _ep(db, m.endpoint_name)
    net = store.settings(db, ep.id)
    a = store.assignment(db, ep.id, m.customer)
    if net is None or a is None:
        raise LookupError("no network settings or no VNet assignment")
    get, c = _read_get(rt, ep, known)
    try:
        rules = fw.rules(a["subnet"], net.flows)
        rd = SdnReader(get, net.zone)
        try:
            live = rd.inspect(a["vnet"], a["subnet"], a["gateway"], rules)
            zinfo = rd.zone_info()
        except ProviderError as e:
            live, zinfo = {"in_sync": False, "error": e.message[:300]}, None
        pr = check_privileges(get, net.zone, [a["vnet"]])
    finally:
        c.close()
    guard = node_guard(rt, ep, net, known, zinfo)
    route = hostroute.check(net.supernet, net.flows.route_via)
    scope_ok = a["vnet"] in (ep.allowed_networks or ())
    flows_ok = not set(net.flows.callback_ports) & set(CONSOLE_PORTS)
    report = {"vnet": live, "privileges": pr, "node_guard": guard, "host_route": route, "endpoint_scope": {"ok": scope_ok},
              "flows": {"ok": flows_ok, **({} if flows_ok else {"problem": "callback_ports include a console port"})}}
    ok = bool(live.get("in_sync")) and pr["ok"] and guard["ok"] and route["ok"] and scope_ok and flows_ok
    good = bool(live.get("in_sync")) and guard["ok"]       # a VNet without the node guard is not "ready": moves onto it are refused
    new_state = "ready" if good else ("drift" if a["state"] in ("ready", "drift") else a["state"])
    store.set_state(db, a["id"], new_state, drift=report, verified=True)
    store.record_privileges(db, ep.id, pr)
    if new_state != a["state"] or not ok:
        audit.append(db, "network.isolation.verified", actor_name="worker", resource="network", resource_id=a["vnet"],
                     details={"customer": m.customer, "ok": ok, "state": new_state, "previous_state": a["state"]})
    db.commit()
    return {"customer": m.customer, "vnet": a["vnet"], "ok": ok, "state": new_state, "report": report}


EXECUTORS = {"network.endpoint.configure": exec_configure, "network.vnet.ensure": exec_ensure, "network.isolation.verify": exec_verify}


# ---------------------------------------------------------------------------------------------------- deployment.network.move
MOVE_ACTION = "deployment.network.move"


def _move_plan(db, slug: str, revert_seconds: int):
    """(dep, spec, old plan, new plan, diff-like move record) without side effects. Raises KeyError / LookupError / ValueError."""
    from ..deploy import ops, state
    from ..deploy.plan import MOVE_APPLY_DELAY_SECONDS, PlanInput, plan_hash
    from . import move
    dep = ops._dep(db, slug)
    if dep is None:
        raise KeyError("deployment not found")
    if ops._busy(db, str(dep.id)):
        raise LookupError("an executor is currently running on this deployment; wait for it to finish")
    if dep.status != "active":
        raise LookupError(f"deployment is {dep.status}; only an active deployment can be moved")
    old = ops._applied_plan(db, dep)
    spec = PlanInput.model_validate(dep.desired_spec)
    ep = db.execute(text("SELECT id, name, allowed_networks FROM endpoints WHERE id = :i"), {"i": str(dep.endpoint_id)}).first()
    net = store.settings(db, ep.id)
    if net is None:
        raise LookupError("the deployment's endpoint has no network settings (network.endpoint.configure)")
    a = store.assignment(db, ep.id, spec.customer_id)
    if a is None or a["state"] != "ready":
        raise LookupError(f"customer {spec.customer_id!r} has no ready VNet on {ep.name} ({a['state'] if a else 'none'}); run network.vnet.ensure "
                          "(and network.isolation.verify) first")
    if (old.get("network") or {}).get("vnet") == a["vnet"]:
        raise LookupError(f"the deployment is already on {a['vnet']}")
    if a["vnet"] not in (ep.allowed_networks or ()):
        raise LookupError(f"{a['vnet']} is not in the endpoint's allowed networks (re-run network.vnet.ensure)")
    pr = (db.execute(text("SELECT last_privileges FROM network_endpoints WHERE endpoint_id = :e"), {"e": str(ep.id)}).scalar() or {})
    if not pr.get("ok"):
        raise LookupError("the provision token's SDN privileges were not confirmed (or are missing): run network.isolation.verify; "
                          + "; ".join(f"{x['path']}: {', '.join(x['privileges'])}" for x in pr.get("missing", []))[:300])
    route = hostroute.check(net.supernet, net.flows.route_via)
    if not route["ok"]:
        raise LookupError(f"the ICS host has no route to the VNets: add `{route['needed']}`")
    caps = {}
    for r in db.execute(text("SELECT dr.logical_name, n.capabilities FROM deployment_resources dr JOIN nodes n "
                             "ON n.id::text = dr.provider_ref->>'agent_node_id' WHERE dr.deployment_id = :d AND dr.kind = 'vm' AND dr.state <> 'removed'"),
                        {"d": str(dep.id)}):
        caps[r.logical_name] = r.capabilities or {}
    lacking = sorted(v["name"] for v in old["vms"] if "net.readdress" not in caps.get(v["name"], {}))
    if lacking:
        raise LookupError("the node agent of " + ", ".join(lacking) + " cannot change its address (needs 0.10.11, ou30): update the deployment's "
                          "agent first (deployment.change after the catalog pin)")
    _, fn = ops.plan_context(db, spec.endpoint, spec.deployment_id, force_network=True)
    new = fn(spec, state.existing_from_resources(db, str(dep.id)))
    if new["errors"]:
        raise ValueError("the plan on the VNet has blocking errors: " + "; ".join(f"{e['code']}: {e['message']}" for e in new["errors"])[:500])
    diff = state.diff_plans(old, new, ops.get_catalog())
    other = [c for c in diff["changed"] if c["kind"] != "vm" or set(c["fields"]) != {"nics"}] + diff["added"] + diff["removed"]
    if other:
        raise LookupError("the deployment has other pending differences (" + ", ".join(f"{c['kind']} {c['name']}" for c in other[:5])
                          + "); apply them with deployment.change first, then move")
    steps = move.move_steps(new, ops.get_catalog(), revert_seconds, MOVE_APPLY_DELAY_SECONDS)
    record = {"kind": "network.move", "added": [], "removed": [], "changed": diff["changed"], "steps": steps, "vnet": a["vnet"],
              "subnet": a["subnet"], "order": move.order_vms(new), "downtime": move.downtime(new, revert_seconds, MOVE_APPLY_DELAY_SECONDS),
              "rollback": ["per VM before its confirm: net0 back to the previous bridge; the guest reverts its address by itself after "
                           f"{revert_seconds} s; the step fails", "a later VM failing: the VMs already moved in this job are moved back (DHCP on the "
                           "previous bridge) automatically", "every VM has an ou-pre-vnet-<time> snapshot taken right before its move"],
              "host_updates": public_entry_updates(old, new), "risk": "high", "empty": False, "requires_maintenance": True,
              "disruptive_steps": [s["key"] for s in steps if s["disruptive"]], "downtime_seconds": sum(s.get("downtime_seconds", 0) for s in steps)}
    record["plan_hash"] = plan_hash({"new": new["plan_hash"], "steps": steps, "revert": revert_seconds})
    return dep, spec, old, new, record


def public_entry_updates(old: dict, new: dict) -> list[str]:
    """What happens on this console server's public entry. Since 0.13.61 the move does it itself (step public.entry:<gateway>, root helper
    ou-public-route): nothing is left to edit by hand. Kept as a list for the preview and the job result."""
    from . import move
    gw = [v for v in new["vms"] if move.GATEWAY_COMPONENT in v["components"]]
    if not gw:
        return []
    ip = gw[0]["nics"][0]["ip"].split("/")[0]
    return [f"automatic: right after {gw[0]['name']} moves, this console server's public entry (ports 443 and 80) is pointed at {ip} "
            "(only lines tagged for this deployment; checked with nginx -t, previous files restored on failure)"]


def move_preview(db, slug: str, revert_seconds: int = 180) -> dict:
    dep, _, old, new, rec = _move_plan(db, slug, revert_seconds)
    return {"deployment_id": slug, "from_revision": dep.current_revision, "vnet": rec["vnet"], "subnet": rec["subnet"], "order": rec["order"],
            "addresses": {v["name"]: v["nics"][0]["ip"] for v in new["vms"]}, "downtime": rec["downtime"], "rollback": rec["rollback"],
            "host_updates": rec["host_updates"], "steps": [s["key"] for s in rec["steps"]], "revert_seconds": revert_seconds, "plan_hash": rec["plan_hash"]}


def pre_move(db, rt, p: NetworkMove) -> dict:
    from ..deploy import ops, state
    dep, spec, old, new, rec = _move_plan(db, p.deployment_id, p.revert_seconds)
    if rec["plan_hash"] != p.plan_hash:
        raise LookupError("the move plan changed since it was previewed; preview again")
    rev = db.execute(text("SELECT COALESCE(max(revision), 0) + 1 FROM deployment_revisions WHERE deployment_id = :d"), {"d": str(dep.id)}).scalar()
    ops._upsert_revision(db, str(dep.id), rev, "change", new, spec, rec, "high", base_revision=dep.current_revision)
    state.add_event(db, str(dep.id), "change_planned", f"network move to {rec['vnet']} planned", None, {"plan_hash": new["plan_hash"]})
    return {"risk": "high", "deployment": p.deployment_id, "plan_hash": new["plan_hash"], "vnet": rec["vnet"], "order": rec["order"],
            "downtime": rec["downtime"], "rollback": rec["rollback"], "host_updates": rec["host_updates"]}


def exec_move(rt, db, m: NetworkMove, plan_row, known) -> dict:
    import hashlib

    from ..deploy import ops, state
    from ..deploy.plan import canon
    from ..deploy.ports import DeployError, StepFailed
    from . import move
    dep = ops._dep(db, m.deployment_id)
    if dep is None:
        raise DeployError("deployment not found")
    rev = db.execute(text("SELECT * FROM deployment_revisions WHERE deployment_id = :d AND kind = 'change' AND status IN ('proposed','failed','applying') "
                          "AND diff->>'kind' = 'network.move' AND diff->>'plan_hash' = :h ORDER BY revision DESC LIMIT 1"),
                     {"d": str(dep.id), "h": m.plan_hash}).first()
    if rev is None:
        raise DeployError("no proposed move matches the approved plan")
    new = ops._verify_integrity(rev)
    rec = rev.diff
    if rev.diff_hash != hashlib.sha256(canon(rec).encode()).hexdigest():
        raise DeployError("stored move record does not match its hash; refusing to execute")
    if rev.base_revision is None or dep.current_revision != rev.base_revision:
        raise DeployError("the deployment changed since the move was planned; preview again")
    did = str(dep.id)
    try:
        res = ops._run(rt, db, plan_row, dep, rev, rec["steps"], new, working="changing", done="active", base_revision=rev.base_revision)
    except (StepFailed, DeployError) as e:
        # moves not all done: the VMs already moved go back (a half-moved deployment cannot talk VM to VM). A failure AFTER every VM moved
        # (configuration pass, health) keeps them on the VNet: the retry carries the moves over and repeats only the rest.
        with rt.session() as d2:
            jid = d2.execute(text("SELECT job_id FROM deployment_revisions WHERE id = :i"), {"i": rev.id}).scalar()
            pending = d2.execute(text("SELECT count(*) FROM job_steps WHERE job_id = :j AND kind = 'network_move' AND status <> 'succeeded'"),
                                 {"j": str(jid)}).scalar() if jid else 0
        back = _compensate(rt, dep, rev, new, rec) if pending else []
        audit.append(db, "deployment.network.move_failed", actor_name="worker", resource="deployment", resource_id=did,
                     details={"slug": dep.slug, "error": str(e)[:300], "moved_back": back})
        db.commit()
        raise DeployError(f"{e}; moved back: {json.dumps(back)[:400]}") from None
    with rt.session() as d2:
        state.sync_resources(d2, did, new)
        d2.execute(text("UPDATE deployment_revisions SET status = 'superseded' WHERE deployment_id = :d AND revision = :r AND status = 'applied'"),
                   {"d": did, "r": dep.current_revision})
        d2.commit()
    ops._set_status(rt, did, "active", rev.id, "applied", res["job_id"], current_revision=rev.revision, spec=rev.spec)
    ops._event(rt, did, "changed", f"moved onto {rec['vnet']} (revision {rev.revision})", res["job_id"])
    audit.append(db, "deployment.network.move", actor_name="worker", resource="deployment", resource_id=did,
                 details={"slug": dep.slug, "vnet": rec["vnet"], "revision": rev.revision, "order": rec["order"]})
    return {"deployment_id": dep.slug, "vnet": rec["vnet"], "revision": rev.revision, "steps": res["steps"],
            "public_entry": rec["host_updates"]}


def _compensate(rt, dep, rev, new: dict, rec: dict) -> list[dict]:
    """Move back the VMs this job moved (reverse order), outside the failed step's lease: a short lease of its own."""
    from ..deploy import ops
    from ..deploy.executor import StepCtx
    from ..deploy.lease import Lease, guard_env
    from . import move
    with rt.session() as d2:
        jid = d2.execute(text("SELECT job_id FROM deployment_revisions WHERE id = :i"), {"i": rev.id}).scalar()
        done = [r.target for r in d2.execute(text("SELECT target FROM job_steps WHERE job_id = :j AND kind = 'network_move' AND status = 'succeeded' "
                                                  "ORDER BY seq DESC"), {"j": str(jid)}).all()]
    if not done:
        return []
    lease = Lease(rt, str(dep.id), str(jid), None)
    try:
        lease.acquire()
    except Exception as e:  # noqa: BLE001
        return [{"moved_back": False, "reason": f"could not take the deployment lock: {str(e)[:100]}"}]
    out = []
    try:
        env = guard_env(ops._env_factory(rt, {"slug": dep.slug, "id": str(dep.id), "created_by": None, "plan": new}), lease)
        for vm in done:
            ctx = StepCtx(rt=rt, env=env, job_id=str(jid), deployment_id=str(dep.id), slug=dep.slug, plan=new, created_by="", row_id=0,
                          step={"target": vm, "params": {}, "key": f"net.moveback:{vm}", "op": "moveback"}, outputs={}, plan_hash=rev.plan_hash, lease=lease)
            ctx.log = lambda msg, progress=None: None   # no step row of its own: the result goes to the audit trail
            r = move.move_back(ctx, vm)
            out.append(r)
            if r.get("moved_back"):
                with rt.session() as d2:   # not "succeeded" any more: a retry of this plan must move it again, not carry the step over
                    d2.execute(text("UPDATE job_steps SET status = 'failed', error_message = 'moved back after a later VM failed' "
                                    "WHERE job_id = :j AND step_key = :k"), {"j": str(jid), "k": f"net.move:{vm}"})
                    d2.commit()
    finally:
        lease.release()
    return out

