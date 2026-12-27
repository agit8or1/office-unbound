"""Desired vs actual state, drift report and change diff (ADR-0009 section 4).

Pure functions (`plan_resources`, `diff_plans`, `drift_findings`) plus thin DB helpers. Drift is REPORT-ONLY: nothing here ever
repairs or destroys anything (same rule as identity reconcile)."""
import json

from sqlalchemy import text

from .catalog import get_catalog
from .plan import ExistingVm

MiB = 1048576


# ---- resources ----------------------------------------------------------------------------------------------

def plan_resources(plan: dict) -> dict[tuple[str, str], dict]:
    """(kind, logical_name) -> desired JSON, for every resource a plan declares."""
    out: dict[tuple[str, str], dict] = {}
    for v in plan["vms"]:
        out[("vm", v["name"])] = {k: v[k] for k in ("cores", "memory_mb", "disks", "nics", "node", "os_image", "tags", "components")}
        for d in v["disks"]:
            if d["name"] != "root":
                out[("volume", f"{v['name']}:{d['name']}")] = {"vm": v["name"], **d}
    # "brand" (brand.digest, on the BRAND_COMPONENTS only) belongs here too: change_steps already upgraded a component whose brand changed,
    # but without it here no resource counted as changed, the diff was "empty" and the rollout preview called the deployment unchanged
    # (0.14.2: the 0.13.83 chat home page wording never reached officeunbound8)
    for c in plan["containers"]:
        out[("container", c["name"])] = {**{k: c[k] for k in ("vm", "component", "image", "digest", "version", "ports", "volumes")},
                                         "config_revision": c.get("config_revision", 1),   # plans before 0.11.0 carry none: revision 1
                                         **({"brand": c["brand"]} if c.get("brand") else {})}
    for s in plan["services"]:
        out[("service", s["name"])] = {**{k: s[k] for k in ("vm", "component", "package", "version", "repo")}, "config_revision": s.get("config_revision", 1),
                                       **({"brand": s["brand"]} if s.get("brand") else {})}
    for d in plan["dns"]:
        out[("dns", f"{d['type']}:{d['name']}:{d['value']}")] = dict(d)
    for c in plan["checks"]:
        out[("check", c["name"])] = {k: c[k] for k in ("kind", "vm", "component", "port", "path", "expect_status", "interval_seconds")}
    return out


def sync_resources(db, deployment_id: str, plan: dict, removed: set[tuple[str, str]] | None = None) -> None:
    """Upsert desired specs from `plan`; new rows start as 'planned'. Rows no longer in the plan are NOT deleted here."""
    for (kind, name), desired in sorted(plan_resources(plan).items()):
        db.execute(text(
            "INSERT INTO deployment_resources (deployment_id, kind, logical_name, desired) VALUES (:d, :k, :n, CAST(:x AS jsonb)) "
            "ON CONFLICT (deployment_id, kind, logical_name) DO UPDATE SET desired = EXCLUDED.desired, updated_at = now()"),
            {"d": deployment_id, "k": kind, "n": name, "x": json.dumps(desired, sort_keys=True)})


def set_resource(db, deployment_id: str, kind: str, name: str, *, state: str | None = None, provider_ref: dict | None = None,
                 actual: dict | None = None) -> None:
    sets, p = ["updated_at = now()"], {"d": deployment_id, "k": kind, "n": name}
    if state:
        sets.append("state = :s")
        p["s"] = state
    if provider_ref is not None:
        sets.append("provider_ref = CAST(:r AS jsonb)")
        p["r"] = json.dumps(provider_ref, sort_keys=True)
    if actual is not None:
        sets.append("actual = CAST(:a AS jsonb)")
        p["a"] = json.dumps(actual, sort_keys=True)
    db.execute(text(f"UPDATE deployment_resources SET {', '.join(sets)} WHERE deployment_id = :d AND kind = :k AND logical_name = :n"), p)  # noqa: S608


def provider_ref(db, deployment_id: str, vm: str) -> dict | None:
    r = db.execute(text("SELECT provider_ref FROM deployment_resources WHERE deployment_id = :d AND kind = 'vm' AND logical_name = :n"),
                   {"d": deployment_id, "n": vm}).first()
    return r.provider_ref if r else None


def add_event(db, deployment_id: str, kind: str, message: str, job_id: str | None = None, details: dict | None = None) -> None:
    db.execute(text("INSERT INTO deployment_events (deployment_id, kind, message, job_id, details) VALUES (:d, :k, :m, :j, CAST(:x AS jsonb))"),
               {"d": deployment_id, "k": kind, "m": message[:2000], "j": job_id, "x": json.dumps(details or {}, sort_keys=True)})


def existing_from_resources(db, deployment_id: str) -> dict[str, ExistingVm]:
    """Current VM allocations (from the applied desired state) for change planning."""
    out = {}
    for r in db.execute(text("SELECT logical_name, desired, provider_ref FROM deployment_resources WHERE deployment_id = :d AND kind = 'vm' "
                             "AND state IN ('present','changing')"), {"d": deployment_id}):
        d = r.desired
        out[r.logical_name] = ExistingVm(d["node"], d["cores"], d["memory_mb"], {x["name"]: (x["size_gb"], x["storage"]) for x in d["disks"]})
    return out


# ---- change diff --------------------------------------------------------------------------------------------

def _fields(a: dict, b: dict) -> dict:
    return {k: {"from": a.get(k), "to": b.get(k)} for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


# changes to these VM fields need a reboot (no hot-plug assumed; conservative); disk growth is online
_REBOOT_FIELDS = {"cores", "memory_mb"}
SNAPSHOT_REQUIRED_KINDS = {"vm"}


def diff_plans(old: dict, new: dict, cat=None) -> dict:
    """Resources added/changed/removed between two plans plus capacity impact, downtime, backup requirement and risk."""
    cat = cat or get_catalog()
    a, b = plan_resources(old), plan_resources(new)
    added = [{"kind": k, "name": n} for (k, n) in sorted(b) if (k, n) not in a]
    removed = [{"kind": k, "name": n} for (k, n) in sorted(a) if (k, n) not in b]
    changed = []
    for key in sorted(set(a) & set(b)):
        f = _fields(a[key], b[key])
        if f:
            changed.append({"kind": key[0], "name": key[1], "fields": f})
    shrink = [c for c in changed if c["kind"] == "vm" and any(
        x["size_gb"] < y["size_gb"] for x in b[("vm", c["name"])]["disks"] for y in a[("vm", c["name"])]["disks"] if x["name"] == y["name"])]
    ov, nv = old["consumption"], new["consumption"]
    impact = {k: nv[k] - ov[k] for k in ("vms", "cores", "memory_mb", "disk_gb")}
    steps = change_steps(old, new, added, changed, removed, cat)
    downtime = sum(s.get("downtime_seconds", 0) for s in steps)
    disruptive = [s["key"] for s in steps if s["disruptive"]]
    stateful_touched = sorted({c["name"] for c in changed if c["kind"] == "vm"} | {r["name"] for r in removed if r["kind"] == "vm"})
    # snapshot policy (P5.1): every existing VM a change touches gets a pre-change snapshot, with or without data disks, so every change can be
    # rolled back from the console (deployment.rollback needs one for each touched VM); removed VMs too (their snapshot goes with them)
    snap_vms = sorted({v for v in stateful_touched if v in {x["name"] for x in old["vms"]}}
                      | {s["key"].split(":", 1)[1] for s in steps if s["key"].startswith("vm.snapshot:")})   # what the steps really snapshot
    risk = "high" if (removed or shrink) else "normal"
    reasons = []
    if removed:
        reasons.append("resources are removed")
    if shrink:
        reasons.append("a disk shrink was requested")
    return {"added": added, "changed": changed, "removed": removed, "capacity_impact": impact, "downtime_seconds": downtime,
            "disruptive_steps": disruptive, "snapshot_required": bool(snap_vms), "snapshot_vms": snap_vms,
            "risk": risk, "risk_reasons": reasons, "requires_maintenance": bool(disruptive), "steps": steps,
            "empty": not (added or changed or removed)}


def change_steps(old: dict, new: dict, added, changed, removed, cat) -> list[dict]:
    """Ordered steps that turn the applied deployment into the new plan. Existing VMs keep their provider refs."""
    from .plan import PlanInput, _step, create_steps, order_steps  # local: avoid import cycle
    steps: list[dict] = []
    old_vms = {v["name"]: v for v in old["vms"]}
    inp = PlanInput.model_validate(new["input"])
    add_vm = [v for v in new["vms"] if v["name"] not in old_vms]
    if add_vm:
        create = create_steps(add_vm, inp, cat)
        keys = {s["key"] for s in create}
        for s in create:  # dependencies on already-existing instances are satisfied by the applied deployment
            s["depends_on"] = [d for d in s["depends_on"] if d in keys]
        steps += create
    new_vms = {v["name"]: v for v in new["vms"]}
    for c in changed:
        if c["kind"] != "vm":
            continue
        n, f = c["name"], c["fields"]
        ov, nv = old_vms[n], new_vms[n]
        old_d = {d["name"]: d for d in ov["disks"]}
        reboot = bool(_REBOOT_FIELDS & set(f))
        grown = [(i, d) for i, d in enumerate(nv["disks"]) if d["name"] in old_d and d["size_gb"] > old_d[d["name"]]["size_gb"]]
        fresh = [d for d in nv["disks"] if d["name"] not in old_d]
        need_cfg = bool({"cores", "memory_mb", "nics"} & set(f)) or bool(fresh)
        # P5.1: every touched VM is snapshotted first, not only those with data disks (a rollback needs a snapshot of each)
        steps.append(_step(f"vm.snapshot:{n}", "provider_task", n, "snapshot", {"name": "ou-pre-change"}, [], est_seconds=60))
        deps = [f"vm.snapshot:{n}"]
        if reboot:
            steps.append(_step(f"vm.stop:{n}", "provider_task", n, "power", {"op": "shutdown"}, deps, disruptive=True, est_seconds=60))
            deps = [f"vm.stop:{n}"]
        for i, d in grown:
            steps.append(_step(f"vm.resize:{n}:{d['name']}", "provider_task", n, "resize_disk",
                               {"disk": d["name"], "disk_index": i, "new_size_gb": d["size_gb"]}, deps, est_seconds=30))
        if need_cfg:
            steps.append(_step(f"vm.configure:{n}", "provider_task", n, "configure_vm",
                               {"cores": nv["cores"], "memory_mb": nv["memory_mb"], "disks": nv["disks"], "nics": nv["nics"], "cloud_init": {},
                                "new_disks": [d["name"] for d in fresh]},
                               deps, est_seconds=20))
        if reboot:
            steps.append(_step(f"vm.start:{n}", "provider_task", n, "power", {"op": "start"}, [s["key"] for s in steps if s["target"] == n],
                               disruptive=True, est_seconds=60, downtime_seconds=120))
    steps += component_steps(old, new, inp, cat, steps)
    steps += _republish_steps(old, new, steps)
    for r in removed:
        if r["kind"] == "vm":
            n = r["name"]
            steps.append(_step(f"vm.snapshot:{n}", "provider_task", n, "snapshot", {"name": "ou-pre-destroy"}, [], est_seconds=60))
            steps.append(_step(f"vm.stop:{n}", "provider_task", n, "power", {"op": "stop"}, [f"vm.snapshot:{n}"], disruptive=True))
            steps.append(_step(f"vm.destroy:{n}", "provider_task", n, "destroy_vm", {}, [f"vm.stop:{n}"], disruptive=True, est_seconds=60))
    keys = {s["key"] for s in steps}
    for s in steps:
        s["depends_on"] = sorted(d for d in s["depends_on"] if d in keys)
    return order_steps(steps)


def _republish_steps(old: dict, new: dict, steps: list[dict]) -> list[dict]:
    """P2.20: a change that adds or removes a public name (a service added to or removed from an existing edge) re-publishes the gateway's
    names on this console server's public entry after the services are verified; before, the new name never routed until someone added it
    by hand. Same best-effort step as deployment.create's last one (network/publicroute.py)."""
    from .configure import edge_served_names
    from .plan import _step
    have = {s["key"] for s in steps}
    old_vms = {v["name"] for v in old["vms"]}
    out = []
    for v in new["vms"]:
        n = v["name"]
        if "edge" not in v["components"] or v.get("tenant") is not None or n not in old_vms or f"public.publish:{n}" in have:
            continue
        if edge_served_names(old, n, None) != edge_served_names(new, n, None):
            out.append(_step(f"public.publish:{n}", "public_entry", n, "publish", {},
                             [s["key"] for s in steps if s["key"].startswith(("health.verify:", "security.verify:"))], est_seconds=5))
    return out


def _artifacts(plan: dict, vm: str, comp: str) -> list:
    """What a component on a VM is made of in a plan: every artifact pin plus the catalog's configuration revision. Per component, not per
    resource name: two components may share an artifact name on one VM (nginx), and only one of them owns the resource row."""
    return sorted((x["name"], x["version"], x.get("digest", ""), x.get("config_revision", 1), x.get("brand", ""))
                  for x in plan["containers"] + plan["services"] if x["vm"] == vm and x["component"] == comp)


def _needs(plan: dict, vm: str) -> set:
    return {("pkg", x["package"]) for x in plan["services"] if x["vm"] == vm} | {("img", x["image"]) for x in plan["containers"] if x["vm"] == vm}


def _deployment_components(plan: dict) -> set:
    return {c for v in plan["vms"] for c in v["components"]}


def component_steps(old: dict, new: dict, inp, cat, vm_steps: list[dict]) -> list[dict]:
    """In-place software steps on VMs that exist in both plans (ADR-0017 follow-up, owner 2026-11-23: "only the apps are updated"):
    - agent.update:<vm>        the node agent's pin changed (the agent upgrades itself) and/or the VM gets a package or image it never had
                               (its allowlists grow); the ICS waits for the agent and records its new capabilities
    - comp.install:<vm>:<c>    a component added to an existing VM: installed exactly as at creation (+ checks.register, health.verify)
    - comp.upgrade:<vm>:<c>    a component's artifacts or config_revision changed, or (config_scope deployment) the deployment's component
                               set changed: its install runbooks re-run with the configuration built from the new plan
    - comp.upgrade:<vm>:@node  the component set changed: name resolution and VM-to-VM firewall of every other existing VM
    Every step on a VM waits for that VM's agent upgrade; a stateful VM is snapshotted first. Nothing is removed from a VM here."""
    from .plan import _step, create_steps
    old_vms = {v["name"]: v for v in old["vms"]}
    every = {c.name for c in cat.components.values() if c.placement == "every_vm"} if cat else {"monitoring-agent"}
    comps_changed = _deployment_components(old) != _deployment_components(new)
    out: list[dict] = []
    # VMs created by this change: the other VMs' name resolution needs their enrolled address, and the deployment-scoped reconfiguration
    # (edge sites, sign-in clients, portal apps) needs their components healthy (northstar-demo meetings VM, 2026-11-30: the @node pass on an
    # existing VM ran before the new VM existed and failed "the address of ... is unknown (not enrolled)")
    enrolls = [s["key"] for s in vm_steps if s["key"].startswith("agent.enroll:")]
    installs: list[str] = [s["key"] for s in vm_steps if s["key"].startswith("health.verify:")]
    for v in new["vms"]:
        n = v["name"]
        if n not in old_vms:
            continue
        ov = old_vms[n]
        pre = [s["key"] for s in vm_steps if s["target"] == n]   # snapshot/resize/configure of this VM come first
        mine: list[dict] = []
        upd: dict = {}
        for comp in v["components"]:
            if comp in every and comp in ov["components"] and _artifacts(old, n, comp) != _artifacts(new, n, comp):
                pkg = next(x for x in new["services"] if x["vm"] == n and x["component"] == comp)
                upd.update(package=pkg["package"], version=pkg["version"])
        if _needs(new, n) - _needs(old, n):   # a new package or image on this VM: the agent's allowlists (fixed at creation) grow first
            upd["allow"] = True
        if upd:
            mine.append(_step(f"agent.update:{n}", "agent_update", n, "update", {**upd, "timeout_seconds": 300}, list(pre), est_seconds=90))
        gate = [s["key"] for s in mine] or list(pre)
        fresh = create_steps([v], inp, cat)
        by = {s["key"]: s for s in fresh}
        for comp in v["components"]:
            if comp in every:
                continue
            c = cat.components[comp] if cat else None
            if comp not in ov["components"]:
                for k in (f"comp.install:{n}:{comp}", f"checks.register:{n}:{comp}", f"health.verify:{n}:{comp}", f"security.verify:{n}:{comp}"):
                    if k not in by:   # security.verify: only components held to a security baseline
                        continue
                    s = dict(by[k])
                    s["depends_on"] = [d for d in s["depends_on"] if not d.startswith("agent.enroll:")] + gate
                    mine.append(s)
                installs.append(f"health.verify:{n}:{comp}")
            elif _artifacts(old, n, comp) != _artifacts(new, n, comp) or (comps_changed and c is not None and c.config_scope == "deployment"):
                # an artifact change restarts the component (its declared upgrade downtime); a configuration-only pass does not: an unchanged
                # unit is started, not restarted (guesthelper deploy_unit), and the cfg runbooks reload their service themselves
                art = [x[:3] for x in _artifacts(old, n, comp)] != [x[:3] for x in _artifacts(new, n, comp)]
                dt = (c.upgrade.downtime_seconds if c else 60) if art else 0
                key = f"comp.upgrade:{n}:{comp}"
                mine.append(_step(key, "agent_runbook", n, "install", {"component": comp, "runbooks": by[f"comp.install:{n}:{comp}"]["params"]["runbooks"]},
                                  list(gate), disruptive=art, downtime_seconds=dt, est_seconds=dt + 60))
                mine.append(_step(f"health.verify:{n}:{comp}:upgrade", "verify_health", n, "verify", {"component": comp, "timeout_seconds": 300}, [key]))
                if c is not None and c.security:   # an upgrade that leaves a known-vulnerable runtime fails (and halts a rollout)
                    mine.append(_step(f"security.verify:{n}:{comp}:upgrade", "verify_security", n, "verify",
                                      {"component": comp, "baselines": list(c.security), "enforce": True}, [f"health.verify:{n}:{comp}:upgrade"],
                                      est_seconds=30))
        if comps_changed and not any(s["key"].startswith(f"comp.install:{n}:") for s in mine):
            mine.append(_step(f"comp.upgrade:{n}:@node", "agent_runbook", n, "install", {"component": "@node", "runbooks": []}, [*gate, *enrolls],
                              est_seconds=30))
        if any(s["kind"] == "agent_runbook" for s in mine) and f"vm.snapshot:{n}" not in pre:   # P5.1: also VMs without data disks
            snap = _step(f"vm.snapshot:{n}", "provider_task", n, "snapshot", {"name": "ou-pre-change"}, [], est_seconds=60)
            for s in mine:
                if not s["depends_on"] or s["key"].startswith("agent.update:"):
                    s["depends_on"] = [*s["depends_on"], snap["key"]]
            mine.insert(0, snap)
        out += mine
    # deployment-scoped reconfiguration (edge certificate names and sites, sign-in clients, portal apps) after the new components are healthy
    for s in out:
        if s["key"].startswith("comp.upgrade:") and not s["key"].endswith(":@node") and \
                cat is not None and cat.components[s["params"]["component"]].config_scope == "deployment":
            s["depends_on"] = sorted({*s["depends_on"], *installs})
    return out


def new_resource_vm(plan: dict, c: dict) -> str:
    return next((x["vm"] for x in plan["containers"] + plan["services"] if f"{x['name']}" == c["name"]), "")


def new_resource_component(plan: dict, c: dict) -> str:
    return next((x["component"] for x in plan["containers"] + plan["services"] if x["name"] == c["name"]), "")


def destroy_steps(plan: dict) -> list[dict]:
    from .plan import order_steps, _step
    steps = []
    # PA-03 (0.13.64): the public names stop routing to the deployment first (best effort; see network/publicroute.py)
    edge = next((v["name"] for v in plan["vms"] if "edge" in (v.get("components") or []) and v.get("tenant") is None), None)
    if edge:
        steps.append(_step(f"public.unpublish:{edge}", "public_entry", edge, "unpublish", {}, [], est_seconds=5))
    for v in sorted(plan["vms"], key=lambda x: x["name"]):
        n = v["name"]
        steps.append(_step(f"vm.stop:{n}", "provider_task", n, "power", {"op": "stop"}, [f"public.unpublish:{edge}"] if edge else [],
                           disruptive=True, est_seconds=60))
        steps.append(_step(f"vm.destroy:{n}", "provider_task", n, "destroy_vm", {}, [f"vm.stop:{n}"], disruptive=True, est_seconds=60))
    return order_steps(steps)


# ---- drift (report only) ------------------------------------------------------------------------------------

def drift_findings(resources: list[dict], guests: list[dict], slug: str) -> list[dict]:
    """resources: rows {kind, name, desired, actual, state, provider_ref}; guests: Proxmox qemu rows (inventory snapshot)."""
    out: list[dict] = []
    by_vmid = {int(g["vmid"]): g for g in guests if isinstance(g, dict) and "vmid" in g}
    managed = set()
    for r in resources:
        k, n, d, act = r["kind"], r["name"], r["desired"], r["actual"]
        if r["state"] == "removed":
            continue
        if r["state"] == "failed":
            out.append({"kind": k, "name": n, "type": "failed", "detail": "last operation on this resource failed"})
        if k == "vm":
            ref = r["provider_ref"] or {}
            if r["state"] == "planned" and not ref:
                continue
            g = by_vmid.get(int(ref["vmid"])) if ref.get("vmid") is not None else None
            if ref.get("vmid") is not None:
                managed.add(int(ref["vmid"]))
            if g is None:
                out.append({"kind": k, "name": n, "type": "missing", "detail": "VM is not present in the latest inventory"})
                continue
            f = {}
            if int(g.get("cpus", d["cores"])) != d["cores"]:
                f["cores"] = {"desired": d["cores"], "actual": int(g.get("cpus"))}
            if "maxmem" in g and int(g["maxmem"]) // MiB != d["memory_mb"]:
                f["memory_mb"] = {"desired": d["memory_mb"], "actual": int(g["maxmem"]) // MiB}
            if "maxdisk" in g and int(g["maxdisk"]) // (1024 ** 3) != d["disks"][0]["size_gb"]:
                f["root_disk_gb"] = {"desired": d["disks"][0]["size_gb"], "actual": int(g["maxdisk"]) // (1024 ** 3)}
            tags = set(str(g.get("tags", "")).split(";"))
            if not {"ou-managed", f"ou-deployment-{slug}"} <= tags:
                f["tags"] = {"desired": sorted(d["tags"]), "actual": sorted(t for t in tags if t)}
            if f:
                out.append({"kind": k, "name": n, "type": "changed", "fields": f})
            if g.get("status") not in (None, "running") and r["state"] == "present":
                out.append({"kind": k, "name": n, "type": "not_running", "detail": f"status is {g.get('status')}"})
        elif k in ("container", "service") and r["state"] == "present":
            if not act:
                out.append({"kind": k, "name": n, "type": "unobserved", "detail": "no agent report recorded yet"})
            elif act.get("version") not in (None, d["version"]):
                out.append({"kind": k, "name": n, "type": "changed", "fields": {"version": {"desired": d["version"], "actual": act.get("version")}}})
            elif k == "container" and act.get("digest") not in (None, d["digest"]):
                out.append({"kind": k, "name": n, "type": "changed", "fields": {"digest": {"desired": d["digest"], "actual": act.get("digest")}}})
        elif k == "check" and r["state"] == "present" and act and act.get("state") not in (None, "ok"):
            out.append({"kind": k, "name": n, "type": "unhealthy", "detail": f"check state {act.get('state')}"})
    for g in guests:
        if isinstance(g, dict) and f"ou-deployment-{slug}" in str(g.get("tags", "")).split(";") and int(g.get("vmid", -1)) not in managed:
            out.append({"kind": "vm", "name": str(g.get("name")), "type": "unexpected",
                        "detail": "guest carries this deployment's tag but is not a deployment resource (report only; not touched)"})
    return sorted(out, key=lambda x: (x["kind"], x["name"], x["type"]))
