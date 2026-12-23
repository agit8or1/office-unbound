"""Step executor (ADR-0009 section 4, Execution).

An approved plan becomes an ordered list of idempotent steps persisted in `job_steps` (status, progress, attempts, log excerpt,
error + operator explanation). The executor:
- resumes after a crash from the last completed step (a step left 'running' is in doubt and is simply re-run: every handler is
  idempotent), and carries over steps already succeeded by an earlier job of the same deployment revision (re-submitting a failed
  deployment.create continues instead of starting over);
- honours cancellation between steps AND inside long steps (lease.check() before every provider/agent call and in every poll loop);
- is the ONLY caller of providers/agents: handlers receive them through ExecEnv.

Every step uses its own short transaction, so progress is durable immediately and never blocks the audit chain."""
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import text

from ..providers.base import IpConfig, NicSpec, ProviderError, ProviderTimeout, ScopeViolation, TaskRef, VmCloneSpec, VmConfigSpec, VmRef
from ..guest import probe as guestprobe
from . import configure, state
from .ports import Cancelled, DeployError, ExecEnv, Fenced, StepFailed

log = logging.getLogger("ics.deploy.executor")
LOG_MAX = 2000


# ---- persistence ---------------------------------------------------------------------------------------------

def _ipconfigs(p: dict, boot: bool) -> tuple:
    n = (p.get("nics") or [{}])[0]
    if n.get("ip"):   # per-customer VNet: static address from the plan (no DHCP on customer VNets)
        return (IpConfig(0, n["ip"], n.get("gw")),)
    return (IpConfig(0, "dhcp"),) if boot else ()


def _nameserver(ctx) -> str | None:
    dns = (ctx.plan.get("network") or {}).get("dns") or []
    return dns[0] if dns else None


def seed_steps(rt, job_id: str, deployment_id: str, revision: int, steps: list[dict], plan_hash: str = "") -> None:
    """Create the job's step rows (idempotent). Steps already succeeded in an earlier job of the same (deployment, revision, plan_hash)
    are carried over; a different approved plan never reuses another plan's steps (review 3 M3)."""
    with rt.session() as db:
        for s in steps:
            if db.execute(text("SELECT 1 FROM job_steps WHERE job_id = :j AND step_key = :k"), {"j": job_id, "k": s["key"]}).first():
                continue
            prev = db.execute(text("SELECT result, job_id FROM job_steps WHERE deployment_id = :d AND revision = :r AND step_key = :k "
                                   "AND status = 'succeeded' AND job_id <> :j AND plan_hash = :h "
                                   # a step that succeeded before the deployment was rolled back (deployment.rollback) describes a state
                                   # the snapshot restore undid: re-applying that revision runs it again
                                   "AND NOT EXISTS (SELECT 1 FROM deployment_events e WHERE e.deployment_id = :d AND e.kind = 'rolled_back' "
                                   "AND e.at >= job_steps.finished_at) ORDER BY id DESC LIMIT 1"),
                              {"d": deployment_id, "r": revision, "k": s["key"], "j": job_id, "h": plan_hash}).first()
            db.execute(text(
                "INSERT INTO job_steps (job_id, deployment_id, revision, seq, step_key, kind, target, op, params, depends_on, disruptive, est_seconds, "
                "status, progress, result, carried_from_job, log_excerpt, finished_at, plan_hash) VALUES "
                "(:j, :d, :r, :q, :k, :kd, :t, :o, CAST(:p AS jsonb), CAST(:dp AS jsonb), :dis, :est, :st, :pg, CAST(:res AS jsonb), :cf, :lg, "
                "CASE WHEN :st = 'succeeded' THEN now() END, :h)"),
                {"j": job_id, "d": deployment_id, "r": revision, "q": s["seq"], "k": s["key"], "kd": s["kind"], "t": s["target"], "o": s["op"],
                 "p": json.dumps(s["params"], sort_keys=True), "dp": json.dumps(s["depends_on"]), "dis": s["disruptive"], "est": s["est_seconds"],
                 "st": "succeeded" if prev else "pending", "pg": 100 if prev else 0,
                 "res": json.dumps(prev.result) if prev and prev.result is not None else None,
                 "cf": str(prev.job_id) if prev else None, "lg": "carried over from an earlier job of this plan" if prev else "", "h": plan_hash})
        db.commit()


def _update(rt, row_id: int, **f) -> None:
    sets = ", ".join(f"{k} = CAST(:{k} AS jsonb)" if k == "result" else f"{k} = :{k}" for k in f)
    with rt.session() as db:
        db.execute(text(f"UPDATE job_steps SET {sets} WHERE id = :_id"), {**f, "_id": row_id})  # noqa: S608 (column names are constants here)
        db.commit()


def request_cancel(rt, job_id: str) -> bool:
    """Ask a running deployment job to stop before its next step. (Exposed to a typed action later; no unauthenticated path calls this.)"""
    with rt.session() as db:
        n = db.execute(text("UPDATE jobs SET cancel_requested = true WHERE id = :j AND status IN ('queued','running')"), {"j": job_id}).rowcount
        db.commit()
    return n == 1


def _cancel_requested(rt, job_id: str) -> bool:
    with rt.session() as db:
        return bool(db.execute(text("SELECT cancel_requested FROM jobs WHERE id = :j"), {"j": job_id}).scalar())


# ---- step context & handlers -----------------------------------------------------------------------------------

@dataclass
class StepCtx:
    rt: object
    env: ExecEnv
    job_id: str
    deployment_id: str
    slug: str
    plan: dict
    created_by: str
    row_id: int
    step: dict
    outputs: dict
    buf: list[str] = field(default_factory=list)
    plan_hash: str = ""
    lease: object = None

    def checkpoint(self) -> None:
        if self.lease is not None:
            self.lease.check()

    def log(self, msg: str, progress: int | None = None) -> None:
        self.buf.append(msg)
        text_ = "\n".join(self.buf)[-LOG_MAX:]
        f = {"log_excerpt": text_}
        if progress is not None:
            f["progress"] = max(0, min(99, progress))
        _update(self.rt, self.row_id, **f)

    def resource(self, kind: str, name: str, **kw) -> None:
        with self.rt.session() as db:
            state.set_resource(db, self.deployment_id, kind, name, **kw)
            db.commit()

    def vm_ref(self, vm: str) -> VmRef:
        with self.rt.session() as db:
            ref = state.provider_ref(db, self.deployment_id, vm)
        if not ref or ref.get("vmid") is None:
            raise StepFailed(f"VM {vm} has no provider reference yet", "The VM was never created; re-run the deployment.", retryable=False)
        return VmRef(ref["node"], int(ref["vmid"]), "vm", self.slug)  # the slug is the ownership tag the provider re-checks live


def _poll(ctx: StepCtx, task: TaskRef, what: str) -> TaskRef:
    env = ctx.env
    t0 = env.clock()
    while True:
        ctx.checkpoint()
        st = env.provider.task_status(task)
        if st.state == "ok":
            return task
        if st.state == "error":
            raise StepFailed(f"{what} failed: {(st.message or st.exitstatus or 'unknown error')[:200]}",
                             "The infrastructure provider reported the task as failed.", retryable=True)
        if env.clock() - t0 > env.task_timeout:
            raise StepFailed(f"{what} did not finish within {int(env.task_timeout)} s", "The provider task is still running or stuck; "
                             "check the task on the infrastructure and re-run.", retryable=True)
        ctx.log(f"{what}: {st.state}")
        env.sleep(env.poll_interval)


_TRANSIENT = {"timeout", "unreachable", "node_unreachable", "locked"}


def provider_failure(e: ProviderError) -> StepFailed:
    """Provider errors are operator-readable and secret-free (providers.base); scope refusals and bad requests never retry."""
    if isinstance(e, ScopeViolation):
        return StepFailed(f"refused by the provider scope check: {e.message}"[:300],
                          "The action touches something outside this endpoint's approved pool/storage/network, or a guest this deployment does not own.",
                          retryable=False)
    return StepFailed(e.message[:300], "The infrastructure provider refused or could not complete the operation.",
                      retryable=isinstance(e, ProviderTimeout) or e.code in _TRANSIENT)


def _find_guest(ctx: StepCtx, name: str) -> dict | None:
    tag = f"ou-deployment-{ctx.slug}"
    return next((g for g in ctx.env.provider.discover().guests if g["name"] == name and tag in g["tags"] and "ou-managed" in g["tags"]), None)


def _disk_key(index: int) -> str:
    """Plan disks are ordered: index 0 = the template's root disk (scsi0), then scsi1.. in plan order."""
    return f"scsi{index}"


def _owned_guest(ctx: StepCtx, ref: VmRef, name: str):
    """Review 3 L3: ownership is by VMID + tags (+ name), never by name alone: a recycled vmid carrying someone else's guest is not ours."""
    live = getattr(ctx.env.provider, "guest_owned", None)
    if live is not None:   # the live guest config, not the /cluster/resources cache (it lags behind tag changes on real PVE)
        return live(ref, name, ctx.slug)
    d = ctx.env.provider.discover()
    tag = f"ou-deployment-{ctx.slug}"
    return next((g for g in d.guests if int(g["vmid"]) == int(ref.vmid) and g["name"] == name and tag in g["tags"] and "ou-managed" in g["tags"]), None)


def _untagged_own_clone(ctx: StepCtx, ref: VmRef, name: str) -> dict | None:
    """The guest with the RECORDED vmid and this VM's name that carries ou-managed (copied from the golden image) but no deployment tag,
    when this deployment recorded cloning exactly that vmid: its own clone whose tagging step never ran. Anything else is not ours."""
    g = next((x for x in ctx.env.provider.discover().guests if int(x["vmid"]) == int(ref.vmid)), None)
    if g is None or g.get("name") != name or "ou-managed" not in (g.get("tags") or []):
        return None
    if any(str(t).startswith("ou-deployment-") for t in g.get("tags") or []):
        return None
    return g if _recorded_clone_task(ctx, name, int(ref.vmid)) is not None else None


def _require_owned(ctx: StepCtx, ref: VmRef, name: str):
    g = _owned_guest(ctx, ref, name)
    if g is None:
        raise StepFailed(f"VM {name} (vmid {ref.vmid}) is not a guest of this deployment (tags/name do not match)",
                         "The recorded VM id no longer belongs to this deployment; nothing was changed. Check the infrastructure.", retryable=False)
    return g


def _intent(ctx: StepCtx, vm: str) -> dict | None:
    with ctx.rt.session() as db:
        r = db.execute(text("SELECT actual FROM deployment_resources WHERE deployment_id = :d AND kind = 'vm' AND logical_name = :n"),
                       {"d": ctx.deployment_id, "n": vm}).first()
    return ((r.actual or {}).get("clone_intent")) if r else None


def _record_intent(ctx: StepCtx, vm: str, intent: dict) -> None:
    """Durable 'about to clone' marker written before the provider call; the first attempt's marker is kept on retries."""
    if _intent(ctx, vm) is None:
        ctx.resource("vm", vm, actual={"clone_intent": intent})


def _recorded_clone_task(ctx: StepCtx, vm: str, vmid: int) -> dict | None:
    """The clone TaskRef this deployment recorded for this exact VM id in an earlier job (any plan). Steps carry over only within one
    plan, so a VM cloned by a failed change and reused by the next change would otherwise lose the task its ownership tags need."""
    with ctx.rt.session() as db:
        rows = db.execute(text("SELECT result FROM job_steps WHERE deployment_id = :d AND step_key = :k AND status = 'succeeded' "
                               "AND result ? 'task' ORDER BY id DESC"), {"d": ctx.deployment_id, "k": f"vm.clone:{vm}"}).all()
    for r in rows:
        t = (r.result or {}).get("task") or {}
        if t.get("upid") and t.get("vmid") is not None and int(t["vmid"]) == vmid:
            return t
    return None


def h_provider_task(ctx: StepCtx) -> dict:
    s, p, vm = ctx.step, ctx.step["params"], ctx.step["target"]
    prov, op = ctx.env.provider, s["op"]
    if op == "clone_vm":
        with ctx.rt.session() as db:
            ref = state.provider_ref(db, ctx.deployment_id, vm)
        if ref and ref.get("vmid") is not None:
            ctx.log(f"VM {vm} already exists (vmid {ref['vmid']}); not cloning again")
            out = {"node": ref["node"], "vmid": ref["vmid"], "reused": True}
            t = _recorded_clone_task(ctx, vm, int(ref["vmid"]))
            if t is not None:     # cloned by an earlier job of another plan, maybe never tagged: the tag step needs this task
                out["task"] = t
            return out
        g = _find_guest(ctx, vm)
        if g is not None:  # a previous attempt cloned but crashed before recording it: adopt (tag-verified), never clone twice
            ctx.resource("vm", vm, state="creating", provider_ref={"node": g["node"], "vmid": g["vmid"]})
            ctx.log(f"adopted existing tagged guest vmid {g['vmid']} left by an interrupted attempt")
            return {"node": g["node"], "vmid": g["vmid"], "adopted": True}
        d = prov.discover()
        tpl = pick_template(d.templates, p["template"])
        stray = next((x for x in d.guests if x["name"] == vm), None)
        if stray is not None:
            # crash window between the clone and the ownership tag: the clone intent (with the VM ids that existed before) was recorded
            # BEFORE the provider call, so an untagged guest of that name with a NEW vmid is our own clone. Recover its clone task from the
            # provider and tag it via finalize_clone; anything else (no intent, vmid already existed, no task) is never adopted.
            intent = _intent(ctx, vm)
            recover = getattr(prov, "recover_clone_task", None)
            task = None
            if (intent and tpl is not None and int(stray["vmid"]) not in set(intent.get("pre_vmids", [])) and recover is not None
                    and "ou-managed" not in stray["tags"] and not any(t.startswith("ou-deployment-") for t in stray["tags"])):
                task = recover(int(tpl["vmid"]), tpl["node"], int(stray["vmid"]), vm, ctx.slug)
            if task is None:
                raise StepFailed(f"a guest named {vm} (vmid {stray['vmid']}) already exists and is not tagged as owned by this deployment",
                                 "ICS never adopts or overwrites an untagged guest. If it is a leftover of an interrupted deployment, remove it in "
                                 f"Proxmox (or tag it ou-managed + ou-deployment-{ctx.slug}), then re-run.", retryable=False)
            ctx.resource("vm", vm, state="creating", provider_ref={"node": stray["node"], "vmid": stray["vmid"]})
            ctx.log(f"recovered the clone task of an interrupted attempt for vmid {stray['vmid']}; it will be tagged next")
            return {"node": stray["node"], "vmid": stray["vmid"], "recovered": True,
                    "task": {"node": task.node, "upid": task.upid, "vmid": task.vmid, "kind": task.kind,
                             "template_vmid": task.template_vmid, "name": task.name}}
        if tpl is None:
            raise StepFailed(f"template {p['template']!r} was not found in the approved pool(s)",
                             "The OS image template is not visible to the provisioning credential; add it to an allowed pool "
                             "(or list its VM id in the endpoint's allowed templates). If it does not exist yet, import the signed golden image "
                             "first: action image.import (Administration > Images; GET /api/v1/images/releases lists the verified releases).", retryable=False)
        _record_intent(ctx, vm, {"pre_vmids": sorted(int(x["vmid"]) for x in d.guests), "template_vmid": int(tpl["vmid"])})
        spec = VmCloneSpec(template_vmid=int(tpl["vmid"]), template_node=tpl["node"], new_vmid=None, name=vm, pool=p["pool"],
                           storage=p["storage"], deployment_id=ctx.slug, target_node=p["node"])
        task = _poll(ctx, prov.clone_vm(spec), f"clone {vm}")
        ctx.resource("vm", vm, state="creating", provider_ref={"node": p["node"], "vmid": task.vmid})
        # the whole clone TaskRef is persisted in the step result so the tag step can resume after a crash
        return {"node": p["node"], "vmid": task.vmid, "task": {"node": task.node, "upid": task.upid, "vmid": task.vmid, "kind": task.kind,
                                                                 "template_vmid": task.template_vmid, "name": task.name}}
    ref = ctx.vm_ref(vm)
    if op == "finalize_clone":  # PVE cannot tag at clone time: ownership tags are applied here, from the persisted clone TaskRef
        if _find_guest(ctx, vm) is not None:
            ctx.log(f"{vm} already carries the ownership tags")
            return {"tagged": True, "already": True}
        t = (ctx.outputs.get(f"vm.clone:{vm}") or {}).get("task")
        if not t or not t.get("upid"):
            raise StepFailed(f"cannot tag {vm}: the clone task was not recorded",
                             "The guest exists but is not tagged as owned by this deployment and its clone task is unknown. Remove it in Proxmox "
                             "(or tag it ou-managed + ou-deployment-" + ctx.slug + ") and re-run.", retryable=False)
        task = TaskRef(t["node"], t["upid"], t["vmid"], t["kind"], ctx.slug, t.get("template_vmid"), t.get("name"))
        _poll(ctx, prov.finalize_clone(task), f"tag {vm}")
        return {"tagged": True}
    if op != "destroy_vm":
        if ctx.plan.get("kind") == "destroy" and op == "power" and _owned_guest(ctx, ref, vm) is None:
            ctx.log(f"{vm} (vmid {ref.vmid}) is not a guest of this deployment any more; not touching it")
            return {"power": p["op"], "skipped": "not owned"}
        _require_owned(ctx, ref, vm)
    if op == "configure_vm":
        ci = p.get("cloud_init") or {}
        new = p.get("new_disks")  # change steps list only the disks to add; create adds every non-root disk
        # first-contact material for the guest (only public data + the per-VM proof secret derived from the ICS key); fakes without it skip it
        boot = getattr(ctx.env.agent, "bootstrap_config", None)
        bc = boot(vm) if (boot and ci.get("agent_enrollment")) else {}
        managed = False
        if (ctx.plan or {}).get("network"):   # only a plan on a VNet can have a VM whose address lives in the guest
            with ctx.rt.session() as db:
                managed = bool(((state.provider_ref(db, ctx.deployment_id, vm) or {}).get("net") or {}).get("managed_in_guest"))
        nics = p["nics"]
        if managed or any(n.get("bootstrap_bridge") for n in nics):
            # P2.10: the address lives in the guest (net.readdress). A VM already moved stays on its VNet; a VM not moved yet (creation) boots
            # on the bootstrap bridge with DHCP and is moved by net.attach. ipconfig/nameserver are never written for either.
            nics = [{**n, "bridge": n["bridge"] if managed else n.get("bootstrap_bridge") or n["bridge"], "ip": None} for n in nics]
        spec = VmConfigSpec(cores=p["cores"], memory_mb=p["memory_mb"],
                            nics=tuple(NicSpec(i, n["bridge"], n.get("vlan")) for i, n in enumerate(nics)),
                            new_disks=tuple((_disk_key(i), d["storage"], d["size_gb"]) for i, d in enumerate(p["disks"])
                                            if i > 0 and (new is None or d["name"] in new)),
                            cloudinit_storage=p["disks"][0]["storage"] if ci else None,
                            ciuser=bc.get("ciuser"), sshkeys=tuple(bc.get("sshkeys", ())), smbios_serial=bc.get("smbios_serial"), smbios_sku=bc.get("smbios_sku"), smbios_family=bc.get("smbios_family"),
                            ipconfigs=_ipconfigs({"nics": nics}, bool(bc)) if not managed else (),
                            nameserver=_nameserver(ctx) if nics[0].get("ip") else None, ciupgrade=False if bc else None,
                            description=_vm_notes(ctx, vm) if ci else None)
        done = _poll(ctx, prov.configure_vm(ref, spec), f"configure {vm}")
        leaked = False
        if spec.smbios_serial or spec.sshkeys:
            # review 5 M2 / hardening: PVE logs the parameter VALUES of every config update in the cluster log and the node syslog (docs/status/hardening-results.md);
            # the log is PVE's (not ours to edit) and the value is the BASE64 form. Flag it so the operator knows; the secret is single-use and short-lived.
            import base64
            needles = [x for v in (spec.smbios_serial, spec.smbios_sku) if v for x in (v, base64.b64encode(v.encode()).decode())]
            if getattr(prov, "cluster_log_mentions", None):
                leaked = bool(prov.cluster_log_mentions(needles))
            if not leaked and getattr(prov, "task_log_mentions", None):
                leaked = bool(prov.task_log_mentions(done, needles))
            if leaked:
                ctx.log(f"WARNING: the Proxmox cluster log / task log of {vm}'s configuration contains bootstrap material (single use, expires); see docs/status/hardening-results.md")
        return {"configured": True, **({"pve_log_has_bootstrap_material": True} if leaked else {})}
    if op == "power":
        want = p["op"]
        g = _owned_guest(ctx, ref, vm)
        if g is not None and ((want == "start" and g["status"] == "running") or (want in ("stop", "shutdown") and g["status"] == "stopped")):
            ctx.log(f"{vm} is already {g['status']}")
        else:
            _poll(ctx, prov.power(ref, want), f"{want} {vm}")
        if want == "start":
            ctx.resource("vm", vm, state="present")
        return {"power": want}
    if op == "snapshot":
        # one snapshot per run, never a name taken before: a fixed `ou-pre-change` failed on the second change of a VM (PVE: name exists),
        # and a retried change must not overwrite the snapshot of the state before its first attempt
        name = f"{p['name']}-{datetime.now(UTC):%Y%m%dT%H%M%S}"
        _poll(ctx, prov.snapshot(ref, name), f"snapshot {vm}")
        ctx.log(f"snapshot {name} of {vm}")
        return {"snapshot": name}
    if op == "safety_snapshot":
        # deployment.rollback (deploy/rollback.py): the VM as it is now, before it is rolled back; whether it runs is recorded durably here,
        # so a re-run of the restore after a crash still knows to start it again
        g = _require_owned(ctx, ref, vm)
        name = f"{p['name']}-{datetime.now(UTC):%Y%m%dT%H%M%S}"
        _poll(ctx, prov.snapshot(ref, name), f"safety snapshot {vm}")
        ctx.log(f"safety snapshot {name} of {vm} (the way back to the state before this rollback)")
        return {"snapshot": name, "was_running": g.get("status") == "running"}
    if op == "rollback":
        from .rollback import SNAP_RE
        name = p["snapshot"]
        if not SNAP_RE.match(name):   # only the change executor's own pre-change snapshots are ever rolled back to
            raise StepFailed(f"refusing to roll back {vm} to {name!r}: not an ou-pre-change snapshot", "", retryable=False)
        _require_owned(ctx, ref, vm)
        _poll(ctx, prov.rollback(ref, name), f"rollback {vm} to {name}")
        ctx.log(f"{vm} rolled back to {name}")
        was = bool((ctx.outputs.get(f"rollback.safety:{vm}") or {}).get("was_running"))
        started = False
        if was:
            g = _owned_guest(ctx, ref, vm)
            if g is None or g.get("status") != "running":
                _poll(ctx, prov.power(ref, "start"), f"start {vm}")
                started = True
        ctx.resource("vm", vm, state="present")
        return {"rolled_back_to": name, "started": started, "was_running": was}
    if op == "resize_disk":
        cur = prov.disk_size_gb(ref, _disk_key(p["disk_index"])) if hasattr(prov, "disk_size_gb") else None
        if cur is not None and cur >= p["new_size_gb"]:   # idempotent: a re-run after a crash, or a template that is already big enough
            ctx.log(f"{vm}/{p['disk']} is already {cur:g} GB (wanted {p['new_size_gb']} GB); not resizing")
            return {"disk": p["disk"], "size_gb": p["new_size_gb"], "already": True}
        _poll(ctx, prov.resize_disk(ref, _disk_key(p["disk_index"]), p["new_size_gb"]), f"resize {vm}/{p['disk']}")
        return {"disk": p["disk"], "size_gb": p["new_size_gb"]}
    if op == "destroy_vm":
        try:
            ref = ctx.vm_ref(vm)
        except StepFailed:
            return {"destroyed": True, "note": "no provider reference; nothing to destroy"}
        if _owned_guest(ctx, ref, vm) is not None:  # ownership guard: only the ou-managed + ou-deployment-<id> guest with the RECORDED vmid
            _poll(ctx, prov.destroy_vm(ref), f"destroy {vm}")
        elif (g := _untagged_own_clone(ctx, ref, vm)) is not None:
            # a clone whose tagging step never ran (a create that failed first): before 0.13.59 destroy called it "already gone" and left it
            # on Proxmox (beta-rc2, 2026-12-01: four stopped VMs found and removed with guest.remove on 2026-12-10)
            ctx.log(f"{vm} (vmid {ref.vmid}) is this deployment's own clone that was never tagged; removing it")
            if g.get("status") != "stopped":
                _poll(ctx, prov.power(ref, "stop"), f"stop {vm}")
            _poll(ctx, prov.destroy_vm(ref), f"destroy {vm}")
            ctx.resource("vm", vm, state="removed")
            return {"destroyed": True, "untagged_clone": True}
        else:
            ctx.log("guest already gone (no guest of this deployment has that VM id)")
        ctx.resource("vm", vm, state="removed")
        return {"destroyed": True}
    raise StepFailed(f"unknown provider operation {op!r}", "", retryable=False)


def h_await_callback(ctx: StepCtx) -> dict:
    """`guest.await_callback`: the golden image's first-boot unit reports in (HMAC-verified, single use). Fakes without it skip the step."""
    vm = ctx.step["target"]
    fn = getattr(ctx.env.agent, "await_callback", None)
    if fn is None:
        return {"skipped": "no callback bootstrap on this port"}
    res = fn(vm, int(ctx.step["params"].get("timeout_seconds", 600)))
    ctx.log(f"guest {vm}: " + ("bootstrap callback received" if res.get("reported") else str(next(iter(res), "done"))))
    return res


def h_wait_enroll(ctx: StepCtx) -> dict:
    vm = ctx.step["target"]
    node_id = ctx.env.agent.wait_enrollment(vm, int(ctx.step["params"].get("timeout_seconds", 600)))
    ctx.log(f"agent enrolled as node {node_id}")
    with ctx.rt.session() as db:   # remembered so that destroy can decommission the node
        ref = state.provider_ref(db, ctx.deployment_id, vm) or {}
    ctx.resource("vm", vm, provider_ref={**ref, "agent_node_id": node_id})
    from .catalog import get_catalog   # every_vm components (the node agent) are installed by the bootstrap itself: mark them present now
    every = {c.name for c in get_catalog().components.values() if c.placement == "every_vm"}
    for x in ctx.plan.get("services", []):
        if x["vm"] == vm and x["component"] in every:
            ctx.resource("service", x["name"], state="present", actual={"version": x["version"], "package": x["package"], "installed_by": "guest bootstrap"})
    return {"node_id": node_id}


def _node_for(ctx: StepCtx, vm: str) -> str:
    r = ctx.outputs.get(f"agent.enroll:{vm}")
    if not r:
        with ctx.rt.session() as db:
            r = db.execute(text("SELECT result FROM job_steps WHERE deployment_id = :d AND step_key = :k AND status = 'succeeded' "
                                "AND plan_hash = :h ORDER BY id DESC LIMIT 1"),
                           {"d": ctx.deployment_id, "k": f"agent.enroll:{vm}", "h": ctx.plan_hash}).scalar()
    if not r:
        # a change revision (in-place upgrade) has its own plan hash: the node is the one the VM's resource recorded at enrollment
        with ctx.rt.session() as db:
            nid = (state.provider_ref(db, ctx.deployment_id, vm) or {}).get("agent_node_id")
        if nid:
            return nid
        raise StepFailed(f"no enrolled agent for {vm}", "The node agent has not enrolled; re-run the deployment.", retryable=False)
    return r["node_id"]


def _vm_notes(ctx, vm: str) -> str:
    from .plan import vm_description
    v = next((x for x in ctx.plan.get("vms", []) if x["name"] == vm), {})
    return vm_description(ctx.slug, [c for c in v.get("components", []) if c != "monitoring-agent"], v.get("tenant"))


def template_base(name: str) -> str:
    """Templates are named <base>-v<N> since 0.7.2 (version visible in Proxmox); the catalog names the base."""
    import re
    return re.sub(r"-v\d+$", "", name or "")


def pick_template(templates: list[dict], name: str) -> dict | None:
    """Several templates may carry the catalog name after a newer golden image was imported (image.import never deletes the previous one): take
    the Office Unbound image (tag ou-image) with the newest release tag (ou-rel-<os>-<YYYYMMDD>), then the highest signed manifest version
    (ou-ver-<N>; an untagged older import counts 0), then the highest VM id. The VM id is only the last resort: Proxmox reuses freed ids, so a
    newer import can get a LOWER id (2026-11-19: image v8 became VMID 131 while v7 was 148). Deterministic."""
    def key(t):
        tags = t.get("tags") or []
        rel = max((x.rsplit("-", 1)[-1] for x in tags if x.startswith("ou-rel-")), default="")
        ver = max((int(x[7:]) for x in tags if x.startswith("ou-ver-") and x[7:].isdigit()), default=0)
        return ("ou-image" in tags, rel, ver, int(t.get("vmid") or 0))
    cands = [t for t in templates if template_base(t.get("name") or "") == template_base(name)]
    return max(cands, key=key) if cands else None


def h_agent_runbook(ctx: StepCtx) -> dict:
    vm, p = ctx.step["target"], ctx.step["params"]
    node = _node_for(ctx, vm)
    results = []
    try:
        rbs = configure.expand(ctx, vm, p["component"], p["runbooks"])   # node-local configuration, built now (secrets/addresses never in the plan)
    except configure.ConfigError as e:
        raise StepFailed(f"configuration of {p['component']} on {vm}: {e}", "Re-run the deployment once the cause is fixed.", retryable=True) from None
    for i, rb in enumerate(rbs):
        ctx.checkpoint()
        ctx.log(f"runbook {rb['runbook']}", progress=int(100 * i / max(1, len(rbs))))
        results.append({"runbook": rb["runbook"], "result": ctx.env.agent.run_runbook(node, rb["runbook"], rb["params"])})
    comp = p["component"]
    plan_c = [c for c in ctx.plan["containers"] if c["vm"] == vm and c["component"] == comp]
    plan_s = [x for x in ctx.plan["services"] if x["vm"] == vm and x["component"] == comp]
    for c in plan_c:
        ctx.resource("container", c["name"], state="present", actual={"version": c["version"], "digest": c["digest"]})
    for x in plan_s:
        ctx.resource("service", x["name"], state="present", actual={"version": x["version"], "package": x["package"]})
    return {"component": comp, "runbooks": [r["runbook"] for r in results]}


def h_agent_update(ctx: StepCtx) -> dict:
    """In-place node agent update; the VM, its disks and every configuration stay as they are.
    1. upgrade (params package/version): the agent installs its own pinned package (pkg.install_pinned); the package restarts the agent ~20 s
       after apt finished, outside the runbook's process; the ICS waits until the agent answers with the new version.
    2. allow (params allow): the packages and signed image repositories the new plan puts on this VM are added to the agent's allowlists
       (cfg.agent_allow, agent >= 0.10.1; additive), then the agent restarts and the ICS waits for the new process.
    3. the agent's capabilities (guest.facts, agent >= 0.10.1) replace the ones recorded at enrollment."""
    vm, p = ctx.step["target"], ctx.step["params"]
    node = _node_for(ctx, vm)
    facts = _facts(ctx, node) or {}
    out: dict = {}
    if p.get("version"):
        want = str(p["version"]).split("-", 1)[0]   # package 0.10.1-ou20 = agent 0.10.1
        if facts.get("agent_version") != want:
            ctx.log(f"installing node agent {p['version']} (running {facts.get('agent_version', 'unknown')})")
            ctx.env.agent.run_runbook(node, "pkg.install_pinned", {"packages": [{"name": p["package"], "version": p["version"]}]})
            # guest.facts runs in a helper process that imports the agent from disk: right after apt unpacked the package it reports the NEW
            # version while the OLD server still answers. Only the server (>= 0.10.1) adds `started`, so wait for the restarted server itself.
            t0 = facts.get("started", 0)
            facts = _await_agent(ctx, node, vm, lambda f: f.get("agent_version") == want and (not _server_reports(want) or f.get("started", 0) > t0),
                                 f"version {want}", p)
        out["agent_version"] = want
        for x in ctx.plan.get("services", []):
            if x["vm"] == vm and x["package"] == p["package"]:
                ctx.resource("service", x["name"], state="present", actual={"version": x["version"], "package": x["package"], "installed_by": "agent.update"})
    if p.get("allow"):
        if isinstance(facts.get("capabilities"), dict):
            _record_capabilities(ctx, node, facts)   # first: the ICS sends only runbooks the node RECORD offers (agentcall.execute)
        want_allow = allowlist(ctx.plan, vm, getattr(ctx.env.agent, "registry_prefix", lambda: None)())
        if "cfg.agent_allow" not in (facts.get("capabilities") or {}):
            raise StepFailed(f"the node agent on {vm} cannot extend its allowlists (needs agent 0.10.1 or later)",
                             "Upgrade the deployment's node agent pin first.", retryable=False)
        r = ctx.env.agent.run_runbook(node, "cfg.agent_allow", want_allow)
        res = r.get("result", r)
        ctx.log(f"allowlisted packages {res.get('packages') or 'none new'}, image repositories {res.get('image_repos') or 'none new'}")
        if res.get("restart_scheduled"):
            t0 = facts.get("started", 0)
            facts = _await_agent(ctx, node, vm, lambda f: f.get("started", 0) > t0, "the restart", p)
        out["allowed"] = {k: res.get(k, []) for k in ("packages", "image_repos")}
    if not isinstance(facts.get("capabilities"), dict):   # an agent before 0.10.1 reports none: enrollment's record stays
        ctx.log(f"node agent {facts.get('agent_version', 'unknown')} running (capabilities as recorded at enrollment)")
        return {**out, "runbooks": None}
    _record_capabilities(ctx, node, facts)
    ctx.log(f"node agent {facts.get('agent_version')} running; {len(facts['capabilities'])} runbook(s) recorded")
    return {**out, "runbooks": sorted(facts["capabilities"])}


def _record_capabilities(ctx: StepCtx, node: str, facts: dict) -> None:
    """The running agent's runbooks replace the enrollment record that `agentcall.execute` checks every call against (officeunbound8 job
    66c48b4a: the 0.9.4 record refused cfg.agent_allow on the upgraded 0.10.1 agent, "node does not offer this runbook")."""
    with ctx.rt.session() as db, db.begin():
        db.execute(text("UPDATE nodes SET capabilities = CAST(:c AS jsonb), agent_version = :v WHERE id::text = :i"),
                   {"c": json.dumps(facts["capabilities"]), "v": facts.get("agent_version"), "i": node})


def _server_reports(version: str) -> bool:
    """True when agent `version` adds its server fields (capabilities, started) to guest.facts (0.10.1 and later)."""
    try:
        return tuple(int(x) for x in version.split(".")[:3]) >= (0, 10, 1)
    except ValueError:
        return True


def allowlist(plan: dict, vm: str, registry_prefix: str | None) -> dict:
    """What cfg.agent_allow takes for `vm`: the same lists the guest bootstrap derives at creation (agentport._artifact_fields)."""
    pre = (registry_prefix or "").rstrip("/") + "/"
    return {"packages": sorted({x["package"] for x in plan.get("services", []) if x.get("vm") == vm and x.get("package")}),
            "image_repos": sorted({c["image"][len(pre):] for c in plan.get("containers", []) if c.get("vm") == vm and registry_prefix
                                   and c["image"].startswith(pre)})}


def _await_agent(ctx: StepCtx, node: str, vm: str, ok, what: str, p: dict) -> dict:
    deadline = ctx.env.clock() + float(p.get("timeout_seconds", 300))
    while True:
        ctx.checkpoint()
        f = _facts(ctx, node)
        if f and ok(f):
            return f
        if ctx.env.clock() > deadline:
            raise StepFailed(f"node agent on {vm} did not come back with {what} (reports {(f or {}).get('agent_version', 'nothing')})",
                             "Check ou-agent.service on the VM; the previous agent stays installed if apt failed.", retryable=True)
        ctx.env.sleep(ctx.env.poll_interval)


def _facts(ctx: StepCtx, node: str) -> dict | None:
    try:
        return ctx.env.agent.run_runbook(node, "guest.facts", {})
    except StepFailed:   # restarting, or not answering yet
        return None


def h_await_agent(ctx: StepCtx) -> dict:
    """deployment.rollback: the VM's node agent answers again after the restore (guest.facts); its reported runbooks replace the node record
    (the snapshot may carry an older agent)."""
    vm, p = ctx.step["target"], ctx.step["params"]
    node = _node_for(ctx, vm)
    facts = _await_agent(ctx, node, vm, lambda f: True, "an answer", p)
    if isinstance(facts.get("capabilities"), dict):
        _record_capabilities(ctx, node, facts)
    ctx.log(f"node agent on {vm} answers (version {facts.get('agent_version', 'unknown')})")
    return {"agent_version": facts.get("agent_version")}


def h_register_checks(ctx: StepCtx) -> dict:
    vm, comp = ctx.step["target"], ctx.step["params"]["component"]
    node = _node_for(ctx, vm)
    host = ctx.env.agent.address(vm)
    names = []
    probes = getattr(ctx.env.agent, "local_probes", False)   # the node agent probes its own services on loopback (guest.probe, agent >= 0.5.0)
    vm_names = configure.names_by_vm(ctx.plan, configure.domain_of(ctx.plan, vm)).get(vm, []) if probes else []
    for c in ctx.plan["checks"]:
        if c["vm"] != vm or c["component"] != comp:
            continue
        trust = None
        if probes and c["kind"] in ("http", "tcp_tls"):
            # service ports are loopback-only or open to the deployment's own VMs: probed by the agent, TLS verified against the deployment CA
            sn = next((n for n in vm_names if n.startswith("ldap.")), None) if c["port"] == 636 else None
            # a component whose names resolve to another VM (chat: matrix/chat/mas point at the gateway) still serves them here: the
            # check's own host is the name its certificate carries (officeunbound8 job 8b19638e, 2026-11-24)
            own = c["host"] if c.get("host") and not str(c["host"]).startswith("vm:") else None
            c = {**c, "kind": "agent_probe", "config": guestprobe.from_plan_check(c, node, sn or (vm_names[0] if vm_names else None) or own)}
        elif c["kind"] in ("http", "tcp_tls", "sip_options_tls", "jitsi_jwt"):
            trust = ctx.env.agent.tls_trust(node, c["port"])
        ctx.env.checks.register(ctx.rt, c, host, trust, ctx.created_by, ctx.deployment_id)
        ctx.resource("check", c["name"], state="present")
        names.append(c["name"])
    ctx.log(f"registered {len(names)} check(s)")
    return {"checks": names}


def h_verify_health(ctx: StepCtx) -> dict:
    vm, p = ctx.step["target"], ctx.step["params"]
    names = [c["name"] for c in ctx.plan["checks"] if c["vm"] == vm and c["component"] == p["component"]]
    env = ctx.env
    t0 = env.clock()
    while True:
        ctx.checkpoint()
        res = env.checks.verify(ctx.rt, names)
        bad = [(n, m) for n, ok, m in res if not ok]
        if not bad:
            for n, ok, m in res:
                ctx.resource("check", n, actual={"state": "ok", "message": m})
            return {"verified": names}
        if env.clock() - t0 >= int(p.get("timeout_seconds", 300)):
            raise StepFailed("health verification failed: " + "; ".join(f"{n}: {m}" for n, m in bad)[:400],
                             "The service did not become healthy in time. Check the service logs on the VM, then re-run the deployment; "
                             "completed steps are kept.", retryable=False)
        ctx.log(f"waiting for {len(bad)} check(s): " + ", ".join(n for n, _ in bad))
        env.sleep(env.poll_interval)


def h_verify_security(ctx: StepCtx) -> dict:
    """security.verify (new and upgraded components held to a runtime security baseline) and security.record (rollback). The node agent
    reports its PHP state (pkg.security_status, read-only); ics/security/php.py compares it with the reviewed baseline. The node's daily
    `php_security` check is registered (or kept) and gets this result, so the console and the monitor show it at once.
    enforce=True: a RED result (known vulnerable, untrusted source, php-mapi ABI mismatch, old binaries running) or no verifiable result
    fails the step: a new deployment does not go into service, an upgrade or rollout stops. enforce=False (rollback): availability first:
    the result is recorded, alerted through the check, and the step succeeds."""
    from .. import monitor
    from ..security import php as phpsec
    vm, p = ctx.step["target"], ctx.step["params"]
    node = _node_for(ctx, vm)
    try:
        resp = ctx.env.agent.run_runbook(node, phpsec.RUNBOOK, {"profile": "php"})
        rep = resp.get("result", resp) if isinstance(resp, dict) else None
        res = phpsec.evaluate(rep, phpsec.load_baseline(), required=True)
    except StepFailed as e:
        res = phpsec.evaluate(None, phpsec.load_baseline(), required=True, error=f"the node agent did not answer the security check: {e}")
    msg = phpsec.summary(res)
    ctx.log(msg)
    name = f"{vm}-php-security"
    try:
        cid = ctx.env.checks.register(ctx.rt, {"name": name, "kind": phpsec.CHECK_KIND, "config": phpsec.check_config(node, vm),
                                               "interval_seconds": phpsec.CHECK_INTERVAL}, "", None, ctx.created_by, ctx.deployment_id)
        from .. import checks as checkmod
        o = checkmod.Outcome({"green": "ok", "na": "ok", "yellow": "warning", "gray": "warning", "red": "critical"}[res["status"]], msg[:300],
                             None, {"php": res})
        with ctx.rt.session() as db:
            monitor.apply_result(db, ctx.rt, cid, o, remediate=False)
    except StepFailed:
        raise
    except Exception as e:  # noqa: BLE001 - recording is best effort in tests without a monitoring store; the verdict below is what counts
        ctx.log(f"security result not recorded in monitoring: {type(e).__name__}")
    out = {"component": p.get("component"), "status": res["status"], "installed": res.get("installed"), "required": res.get("required"),
           "pending_restart": res.get("pending_restart", False), "check": name}
    stop = phpsec.blocking(res)
    if stop and p.get("enforce", True):
        raise StepFailed(f"PHP security on {vm}: " + "; ".join(stop)[:400],
                         next((i.get("action") for i in res["issues"] if i["severity"] in ("red", "gray") and i.get("action")),
                              "Apply the security update, then re-run.") + " Details: the deployment's Security panel.", retryable=True)
    if stop:
        ctx.log(f"NOT COMPLIANT after the rollback (kept in service; remediation required): {'; '.join(stop)[:300]}")
        out["remediation_required"] = True
    return out


def h_network_move(ctx: StepCtx) -> dict:
    from ..network import move   # P2.10; local import (the move module uses this one)
    return move.h_network_move(ctx)


def h_public_entry(ctx: StepCtx) -> dict:
    from ..network import publicroute   # the console server's public entry follows a moved gateway VM (root helper over a socket)
    return publicroute.h_public_entry(ctx)


HANDLERS = {"provider_task": h_provider_task, "wait_guest_callback": h_await_callback, "wait_agent_enrollment": h_wait_enroll, "agent_runbook": h_agent_runbook,
            "agent_update": h_agent_update, "register_checks": h_register_checks, "verify_health": h_verify_health, "network_move": h_network_move,
            "await_agent": h_await_agent, "public_entry": h_public_entry, "verify_security": h_verify_security}


# ---- the loop --------------------------------------------------------------------------------------------------

def run_steps(rt, *, job_id: str, deployment_id: str, slug: str, revision: int, plan: dict, steps: list[dict], env: ExecEnv,
              created_by: str, plan_hash: str = "", lease=None, step_deadline: float = 1800.0) -> dict:
    """Run `steps` (already ordered) for a job. Raises StepFailed on the first failed step, Cancelled when cancelled between steps.
    Returns {'steps': n, 'carried': k}."""
    seed_steps(rt, job_id, deployment_id, revision, steps, plan_hash)
    with rt.session() as db:
        # a step left 'running' by a crashed worker is in doubt: reset it to pending (handlers are idempotent)
        db.execute(text("UPDATE job_steps SET status = 'pending', progress = 0 WHERE job_id = :j AND status = 'running'"), {"j": job_id})
        rows = db.execute(text("SELECT id, seq, step_key, kind, target, op, params, depends_on, status, result, attempts, carried_from_job "
                               "FROM job_steps WHERE job_id = :j ORDER BY seq"), {"j": job_id}).all()
        db.commit()
    outputs = {r.step_key: r.result for r in rows if r.status == "succeeded"}
    for r in rows:
        if r.status == "succeeded":
            continue
        if lease is not None:
            lease.check()  # Fenced / Cancelled (between steps)
        if _cancel_requested(rt, job_id):
            with rt.session() as db:
                db.execute(text("UPDATE job_steps SET status = 'cancelled', finished_at = now() WHERE job_id = :j AND status IN ('pending','running')"),
                           {"j": job_id})
                state.add_event(db, deployment_id, "cancelled", f"job cancelled before step {r.step_key}", job_id)
                db.commit()
            raise Cancelled(f"cancelled by operator before step {r.step_key}; completed steps are kept and the deployment can be resumed")
        missing = [d for d in r.depends_on if d not in outputs]
        if missing:
            raise StepFailed(f"step {r.step_key} cannot run: unfinished dependencies {missing}", "", retryable=False)
        step = {"key": r.step_key, "kind": r.kind, "target": r.target, "op": r.op, "params": r.params}
        ctx = StepCtx(rt, env, job_id, deployment_id, slug, plan, created_by, r.id, step, outputs, plan_hash=plan_hash, lease=lease)
        attempts = r.attempts
        while True:
            attempts += 1
            _update(rt, r.id, status="running", attempts=attempts, started_at=_now(), error_message=None, error_explanation=None)
            if lease is not None:
                lease.begin_step(step_deadline)
            try:
                res = HANDLERS[r.kind](ctx)
                ctx.checkpoint()   # a step that overran its deadline (or lost its lease) inside one blocking call does not count as done
            except Fenced:
                raise  # lost ownership: write NOTHING more (the job was already failed/reaped by whoever took over)
            except Cancelled:
                with rt.session() as db:
                    db.execute(text("UPDATE job_steps SET status = 'cancelled', finished_at = now() WHERE job_id = :j AND status IN ('pending','running')"),
                               {"j": job_id})
                    state.add_event(db, deployment_id, "cancelled", f"job cancelled during step {r.step_key}", job_id)
                    db.commit()
                raise
            except StepFailed as e:
                if e.retryable and attempts - r.attempts < env.max_attempts:
                    ctx.log(f"attempt {attempts} failed: {e.message}; retrying")
                    env.sleep(env.retry_delay * (attempts - r.attempts))
                    continue
                _fail(rt, r.id, e.message, e.explanation, deployment_id, job_id, r.step_key)
                raise
            except ProviderError as e:
                sf = provider_failure(e)
                if sf.retryable and attempts - r.attempts < env.max_attempts:
                    ctx.log(f"attempt {attempts} failed: {sf.message}; retrying")
                    env.sleep(env.retry_delay * (attempts - r.attempts))
                    continue
                _fail(rt, r.id, sf.message, sf.explanation, deployment_id, job_id, r.step_key)
                raise sf from None
            except DeployError as e:
                _fail(rt, r.id, str(e)[:300], "", deployment_id, job_id, r.step_key)
                raise StepFailed(str(e)) from e
            except Exception as e:  # noqa: BLE001  never leak arbitrary exception text (may embed parameters)
                log.exception("step %s crashed with %s", r.step_key, type(e).__name__)
                _fail(rt, r.id, "internal error; see the server log", "An unexpected error occurred in the ICS.", deployment_id, job_id, r.step_key)
                raise StepFailed("internal error in step " + r.step_key) from None
            if lease is not None:
                lease.end_step()
            _update(rt, r.id, status="succeeded", progress=100, result=json.dumps(res or {}, sort_keys=True), finished_at=_now())
            outputs[r.step_key] = res or {}
            break
    return {"steps": len(rows), "carried": sum(1 for r in rows if r.carried_from_job)}


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def _fail(rt, row_id, message, explanation, deployment_id, job_id, key) -> None:
    _update(rt, row_id, status="failed", error_message=message[:2000], error_explanation=explanation[:500], finished_at=_now())
    with rt.session() as db:
        state.add_event(db, deployment_id, "step_failed", f"{key}: {message}", job_id)
        db.commit()


__all__ = ["run_steps", "seed_steps", "request_cancel", "StepFailed", "Cancelled", "Fenced", "time"]
