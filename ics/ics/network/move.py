"""Moving a RUNNING VM onto its customer's VNet (roadmap P2.10): the step handler `network_move` (used by deployment.network.move for
existing deployments and by `net.attach:<vm>` for new ones), the move plan and the compensation that moves VMs back.

One VM, in this order (each step idempotent, a retried step finds its own state):
  1. snapshot `ou-pre-vnet-<ts>` (a move never runs without a way back to the disk state; skipped for net.attach on a fresh VM)
  2. agent `net.readdress` stages the static address for the NIC with net0's MAC; the agent applies it `apply_delay_seconds` later and reverts it
     by itself after `revert_seconds` unless confirmed (netplan-try semantics, ics/agent/ou_agent/nethelper.py)
  3. Proxmox: net0 is moved to the VNet LIVE (hot-plug), MAC and options kept; ipconfig/cloud-init are not touched
  4. the ICS polls the agent at the NEW address (same TLS pin, same signing key: only the very agent can answer)
  5. `net.readdress.confirm`, then nodes.address and the VM's provider reference (net: managed_in_guest) are updated, audited
On any failure before the confirm: net0 goes back to the previous bridge, the guest reverts itself when the timer fires, the ICS waits for the
agent at the old address and the step fails cleanly."""
from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime

from sqlalchemy import text

from .. import audit
from ..deploy import state
from ..deploy.ports import StepFailed
from ..providers.base import ProviderError

GATEWAY_COMPONENT = "edge"
PROBE_DEADLINE_MARGIN = 20


def _ctx_node(ctx, vm: str) -> str:
    from ..deploy.executor import _node_for
    return _node_for(ctx, vm)


def _capabilities(ctx, node: str) -> dict:
    with ctx.rt.session() as db:
        r = db.execute(text("SELECT capabilities FROM nodes WHERE id::text = :i"), {"i": node}).first()
    return dict(r.capabilities or {}) if r else {}


def _facts_at(ctx, node: str, address: str | None) -> dict | None:
    try:
        if address is None:
            return ctx.env.agent.run_runbook(node, "guest.facts", {})
        return ctx.env.agent.run_runbook(node, "guest.facts", {}, address=address)
    except StepFailed:
        return None


def _wait_agent(ctx, node: str, address: str | None, seconds: float) -> bool:
    end = ctx.env.clock() + seconds
    while True:
        ctx.checkpoint()
        if _facts_at(ctx, node, address) is not None:
            return True
        if ctx.env.clock() >= end:
            return False
        ctx.env.sleep(ctx.env.poll_interval)


def _set_moved(ctx, vm: str, node: str, info: dict) -> None:
    with ctx.rt.session() as db, db.begin():
        ref = dict(state.provider_ref(db, ctx.deployment_id, vm) or {})
        ref["net"] = info
        state.set_resource(db, ctx.deployment_id, "vm", vm, provider_ref=ref)
        if info.get("address"):
            db.execute(text("UPDATE nodes SET address = :a WHERE id::text = :i"), {"a": info["address"], "i": node})
        audit.append(db, "deployment.network.moved" if info.get("managed_in_guest") else "deployment.network.moved_back", actor_name="worker",
                     resource="deployment", resource_id=ctx.deployment_id, details={"vm": vm, **info})


def h_network_move(ctx) -> dict:
    vm, p = ctx.step["target"], ctx.step["params"]
    prov = ctx.env.provider
    ref = ctx.vm_ref(vm)
    with ctx.rt.session() as db:
        pref = state.provider_ref(db, ctx.deployment_id, vm) or {}
    ip = str(ipaddress.IPv4Interface(p["address"]).ip)
    cur = pref.get("net") or {}
    if cur.get("managed_in_guest") and cur.get("bridge") == p["bridge"] and cur.get("address") == ip:
        ctx.log(f"{vm} is already on {p['bridge']} as {ip}")
        return {"vm": vm, "address": ip, "bridge": p["bridge"], "already": True}
    node = _ctx_node(ctx, vm)
    caps = _capabilities(ctx, node)
    if "net.readdress" not in caps or "net.readdress.confirm" not in caps:
        raise StepFailed(f"the node agent on {vm} cannot change its address (needs agent 0.10.11 or later)",
                         "Update the deployment's node agent first (deployment.change after the catalog pin 0.10.11-ou30), then retry.", retryable=False)
    old_addr = ctx.env.agent.address(vm)
    dns = list((ctx.plan.get("network") or {}).get("dns") or [])
    if not dns:
        raise StepFailed("the plan has no resolver for the VNet", "Set the endpoint's network flows (dns).", retryable=False)
    snap = None
    if ctx.step["op"] == "move":
        snap = f"ou-pre-vnet-{datetime.now(UTC):%Y%m%dT%H%M%S}"
        from ..deploy.executor import _poll
        _poll(ctx, prov.snapshot(ref, snap), f"snapshot {vm}")
        ctx.log(f"snapshot {snap} of {vm}")
    try:
        mac = prov.guest_mac(ref)
    except ProviderError as e:
        raise StepFailed(f"cannot read the MAC of {vm}: {e.message}", "", retryable=True) from None
    t0 = ctx.env.clock()
    staged = ctx.env.agent.run_runbook(node, "net.readdress", {"mac": mac, "mode": "static", "address": p["address"], "gateway": p["gateway"],
                                                                "dns": dns[:3], "revert_seconds": int(p["revert_seconds"]),
                                                                "apply_delay_seconds": int(p["apply_delay_seconds"])})
    cid = staged.get("id")
    ctx.log(f"{vm}: address change {cid} staged ({staged.get('status')}); reverts by itself in {staged.get('revert_in_seconds', p['revert_seconds'])} s")
    prev_bridge = p.get("from_bridge") or cur.get("previous_bridge")
    try:
        sw = prov.set_nic_bridge(ref, 0, p["bridge"], expect_bridge=None)
        prev_bridge = sw.get("previous_bridge") or prev_bridge
        ctx.log(f"{vm}: net0 {sw.get('previous_bridge')} -> {p['bridge']} (MAC {sw.get('mac')} kept)")
    except ProviderError as e:
        _rollback(ctx, vm, node, ref, prev_bridge, p, old_addr, f"switching net0 to {p['bridge']} failed: {e.message}", switched=False)
    budget = int(p["revert_seconds"]) + int(p["apply_delay_seconds"]) - PROBE_DEADLINE_MARGIN
    if not _wait_agent(ctx, node, ip, max(10, budget - (ctx.env.clock() - t0))):
        _rollback(ctx, vm, node, ref, prev_bridge, p, old_addr, f"the agent did not answer at {ip} on {p['bridge']} in time")
    confirmed = None
    for _ in range(3):
        try:
            confirmed = ctx.env.agent.run_runbook(node, "net.readdress.confirm", {"id": cid}, address=ip)
            break
        except StepFailed as e:
            ctx.log(f"{vm}: confirm failed ({str(e)[:120]}); retrying")
            ctx.env.sleep(ctx.env.poll_interval)
    if confirmed is None:
        _rollback(ctx, vm, node, ref, prev_bridge, p, old_addr, f"the change could not be confirmed at {ip}")
    took = round(ctx.env.clock() - t0, 1)
    info = {"managed_in_guest": True, "bridge": p["bridge"], "address": ip, "prefix": ipaddress.IPv4Interface(p["address"]).network.prefixlen,
            "gateway": p["gateway"], "previous_bridge": prev_bridge, "previous_address": old_addr, "mac": mac, "change_id": cid,
            "moved_at": datetime.now(UTC).isoformat(timespec="seconds"), **({"snapshot": snap} if snap else {})}
    _set_moved(ctx, vm, node, info)
    ctx.log(f"{vm}: confirmed on {p['bridge']} as {ip} after {took} s")
    return {"vm": vm, "address": ip, "previous_address": old_addr, "bridge": p["bridge"], "previous_bridge": prev_bridge, "seconds": took,
            **({"snapshot": snap} if snap else {})}


def _rollback(ctx, vm: str, node: str, ref, prev_bridge: str | None, p: dict, old_addr: str, reason: str, switched: bool = True):
    """Bridge back, let the guest revert itself, wait for the agent at the old address; always raises StepFailed."""
    back = "not needed"
    if switched and prev_bridge:
        try:
            ctx.env.provider.set_nic_bridge(ref, 0, prev_bridge, expect_bridge=p["bridge"])
            back = f"net0 back on {prev_bridge}"
        except ProviderError as e:
            back = f"switching net0 back to {prev_bridge} FAILED: {e.message}"
    ctx.log(f"{vm}: {reason}; {back}; waiting for the guest to revert its address")
    ok = _wait_agent(ctx, node, None, int(p["revert_seconds"]) + int(p["apply_delay_seconds"]) + 60)
    raise StepFailed(f"moving {vm} to {p['bridge']} failed: {reason}; {back}; "
                     + ("the agent answers at its previous address again" if ok else f"the agent does NOT answer at {old_addr} yet"),
                     "Nothing else was changed. Check the VNet (network.isolation.verify), the ICS route to the VNet and hot-plug, then retry."
                     + ("" if ok else " If the guest stays unreachable, roll back to the ou-pre-vnet snapshot."), retryable=False)


def move_back(ctx, vm: str, revert_seconds: int = 180, apply_delay: int = 5) -> dict:
    """Compensation (a later VM of the same move failed): put a moved VM back on its previous bridge with DHCP (the image's own configuration),
    confirm it at its previous address, restore the records. Best effort: returns what happened, never raises."""
    with ctx.rt.session() as db:
        pref = state.provider_ref(db, ctx.deployment_id, vm) or {}
    info = pref.get("net") or {}
    if not info.get("managed_in_guest") or not info.get("previous_bridge"):
        return {"vm": vm, "moved_back": False, "reason": "not moved"}
    try:
        node = _ctx_node(ctx, vm)
        ref = ctx.vm_ref(vm)
        old, new = info.get("previous_address"), info["address"]
        staged = ctx.env.agent.run_runbook(node, "net.readdress", {"mac": info["mac"], "mode": "dhcp", "revert_seconds": revert_seconds,
                                                                    "apply_delay_seconds": apply_delay}, address=new)
        ctx.env.provider.set_nic_bridge(ref, 0, info["previous_bridge"], expect_bridge=info["bridge"])
        if not _wait_agent(ctx, node, old, revert_seconds - PROBE_DEADLINE_MARGIN):
            ctx.env.provider.set_nic_bridge(ref, 0, info["bridge"], expect_bridge=info["previous_bridge"])
            return {"vm": vm, "moved_back": False, "reason": f"no answer at {old} (DHCP lease differs?); net0 returned to {info['bridge']}, the guest reverts"}
        ctx.env.agent.run_runbook(node, "net.readdress.confirm", {"id": staged["id"]}, address=old)
        _set_moved(ctx, vm, node, {"managed_in_guest": False, "bridge": info["previous_bridge"], "address": old, "moved_back_from": info["bridge"],
                                   "mac": info["mac"]})
        return {"vm": vm, "moved_back": True, "address": old}
    except (StepFailed, ProviderError) as e:
        return {"vm": vm, "moved_back": False, "reason": str(getattr(e, "message", e))[:200]}


# ---- the move plan -----------------------------------------------------------------------------------------------------

def order_vms(plan: dict) -> list[str]:
    """Non-gateway VMs first (by name), the gateway (edge) last: the public entry keeps working until everything behind it has moved."""
    vms = plan["vms"]
    gw = sorted(v["name"] for v in vms if GATEWAY_COMPONENT in v["components"])
    return sorted(v["name"] for v in vms if v["name"] not in gw) + gw


def move_steps(new_plan: dict, cat, revert_seconds: int, apply_delay: int) -> list[dict]:
    """net.move per VM (gateway last), then the address-embedding configuration of EVERY VM through the existing in-place paths: the node
    pass (cfg.hosts + cfg.firewall: names and peer allowances) and a configuration pass of every component (edge upstreams, meetings/telephony
    own address, sign-in clients ...), its checks re-registered and verified."""
    from ..deploy.plan import PlanInput, _step, create_steps, order_steps
    inp = PlanInput.model_validate(new_plan["input"])
    by = {v["name"]: v for v in new_plan["vms"]}
    steps: list[dict] = []
    prev: list[str] = []
    for n in order_vms(new_plan):
        nic = by[n]["nics"][0]
        steps.append(_step(f"net.move:{n}", "network_move", n, "move",
                           {"bridge": nic["bridge"], "address": nic["ip"], "gateway": nic["gw"], "from_bridge": None,
                            "revert_seconds": revert_seconds, "apply_delay_seconds": apply_delay,
                            "subnet": str(ipaddress.IPv4Interface(nic["ip"]).network)},
                           prev, disruptive=True, est_seconds=90, downtime_seconds=apply_delay + 25))
        prev = [f"net.move:{n}"]
        if GATEWAY_COMPONENT in by[n]["components"]:
            # this console server's public entry follows the gateway at once (owner 2026-12-10: no hand edits after a move)
            steps.append(_step(f"public.entry:{n}", "public_entry", n, "route", {"address": nic["ip"]}, prev, est_seconds=5))
            prev = [f"public.entry:{n}"]
    moved = [s["key"] for s in steps]
    nodes = []
    for n in sorted(by):
        nodes.append(_step(f"comp.upgrade:{n}:@node", "agent_runbook", n, "install", {"component": "@node", "runbooks": []}, moved, est_seconds=30))
    steps += nodes
    fresh = [s for s in create_steps(new_plan["vms"], inp, cat) if s["kind"] == "agent_runbook" and s["key"].startswith("comp.install:")]
    chain = [s["key"] for s in nodes]
    for s in fresh:
        _, n, comp = s["key"].split(":", 2)
        k = f"comp.upgrade:{n}:{comp}"
        steps.append(_step(k, "agent_runbook", n, "install", {"component": comp, "runbooks": s["params"]["runbooks"]}, chain, est_seconds=90))
        steps.append(_step(f"checks.register:{n}:{comp}", "register_checks", n, "register", {"component": comp}, [k]))
        steps.append(_step(f"health.verify:{n}:{comp}:moved", "verify_health", n, "verify", {"component": comp, "timeout_seconds": 300},
                           [f"checks.register:{n}:{comp}"]))
        chain = [f"health.verify:{n}:{comp}:moved"]
    return order_steps(steps)


def downtime(new_plan: dict, revert_seconds: int, apply_delay: int) -> dict:
    """What the approver sees: per VM, its own interruption; deployment-wide, VM-to-VM traffic between moved and not-yet-moved VMs is cut
    (the VNet firewall drops the LAN) from the first move until the gateway moved and the configuration passes ran."""
    order = order_vms(new_plan)
    per = {n: {"order": i + 1, "estimated_seconds": apply_delay + 25, "worst_case_seconds": revert_seconds + apply_delay + 60,
               "gateway": i == len(order) - 1 and any(GATEWAY_COMPONENT in v["components"] for v in new_plan["vms"] if v["name"] == n)}
           for i, n in enumerate(order)}
    comps = sum(len([c for c in v["components"] if c != "monitoring-agent"]) for v in new_plan["vms"])
    return {"per_vm": per, "service_interruption_estimated_seconds": len(order) * (apply_delay + 40) + 30 * len(order) + 120 * comps,
            "note": "public services are interrupted from the gateway's move until its configuration pass (and the ICS public entry update) finished"}


def serialise(o) -> str:
    return json.dumps(o, sort_keys=True, default=str)
