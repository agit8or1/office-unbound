"""deployment.rollback: put a deployment back on its previous applied revision by restoring the pre-change VM snapshots the change
executor took (`ou-pre-change-<UTC time>`, roadmap P5.1). Typed action -> approval -> durable job -> audit, like every mutation.

Eligibility (one function, `build`, for the preview, the plan-time precheck and the re-check in the job):
  * the deployment is active and its applied revision N is a `deployment.change` (not the first revision, not a network move);
  * the target is N's base revision (the one N was planned against and superseded): only ONE step back, never an older revision;
  * both revisions have the same VMs: a rollback cannot un-create a VM the change added or re-create one it removed;
  * every VM the change touched has the pre-change snapshot the job that applied N recorded, and it was not pruned
    (deployment.snapshots.prune); the job re-checks each snapshot on Proxmox before touching anything;
  * nothing else runs on the deployment (no live executor lease) and it is not part of an unfinished rollout.
The approval is bound to the exact plan (plan_hash): applied revision, the job that applied it, and the snapshot of every VM.

Execution, VM by VM (a linear chain of durable job steps, so a failed job re-submitted with the same plan continues where it stopped):
  1. rollback.safety:<vm>   a fresh snapshot `ou-pre-rollback-<UTC time>` of the VM as it is now (records whether it was running)
  2. rollback.restore:<vm>  Proxmox snapshot rollback to the recorded `ou-pre-change-<time>`; the VM is started again if it was running
  3. rollback.agent:<vm>    wait until the VM's node agent answers again
  4. health.verify:<vm>:<component>:rollback  the target revision's health checks of that VM's components
A failed step stops the job: later VMs are not touched, the deployment keeps its revision N records and the job, its events and the audit
name the VMs already rolled back. The way forward from there is the safety snapshot (roll that VM back to `ou-pre-rollback-<time>` in
Proxmox to return it to revision N) or re-submitting the rollback (docs/admin/upgrades.md).

Data written on a rolled-back VM after its pre-change snapshot is lost (mail, files): the preview and the plan say so."""
from __future__ import annotations

import re
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .. import audit
from . import executor, state
from .lease import Lease, guard_env
from .plan import _step, canon, order_steps, plan_hash
from .ports import Cancelled, DeployError, Fenced, StepFailed

ACTION = "deployment.rollback"
SNAP_RE = re.compile(r"^ou-pre-change-(\d{8}T\d{6})$")
SAFETY_PREFIX = "ou-pre-rollback"
VM_DOWNTIME_SECONDS = 180          # stop + rollback + boot + agent back, per VM (estimate shown to the approver)
AGENT_TIMEOUT_SECONDS = 600
HEALTH_TIMEOUT_SECONDS = 600
SLUG = r"^[a-z0-9][a-z0-9-]{1,30}$"
DATA_LOSS = ("Each VM returns to its disk and configuration at its pre-change snapshot: anything written on these VMs after that time "
             "(mail, files, chat, settings) is lost. A fresh ou-pre-rollback snapshot of every VM is taken first, so the current state can "
             "be restored in Proxmox if needed.")


class DeploymentRollback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)
    target_revision: int = Field(ge=1, description="the revision to return to: the applied revision's base (GET /deployments/{slug}/rollback/preview)")
    plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$", description="plan_hash of GET /deployments/{slug}/rollback/preview (binds the approval "
                                                                  "to the applied revision, its job and every VM's snapshot)")


class NotEligible(LookupError):
    pass


def _dep(db, slug: str):
    return db.execute(text("SELECT * FROM deployments WHERE slug = :s"), {"s": slug}).first()


def blocked(db, dep) -> str | None:
    """Live conditions that make a rollback wait (not part of the plan): a running executor, an unfinished rollout."""
    if db.execute(text("SELECT 1 FROM deployment_locks WHERE deployment_id = :d AND lease_expires_at > now()"), {"d": str(dep.id)}).first():
        return "another job is running on this deployment (it holds the deployment's lease); wait for it to finish"
    r = db.execute(text("SELECT r.name FROM rollout_targets t JOIN rollouts r ON r.id = t.rollout_id WHERE r.status IN ('running','paused','halted') "
                        "AND t.slug = :s ORDER BY r.created_at LIMIT 1"), {"s": dep.slug}).first()
    if r:
        return f"the deployment is part of the unfinished rollout {r.name!r}; abort the rollout first (rollout.abort), then roll back"
    return None


def _pruned(db, did: str) -> set[str]:
    """`<vm>/<snapshot>` names deployment.snapshots.prune deleted (its audit records them)."""
    out: set[str] = set()
    for (d,) in db.execute(text("SELECT details FROM audit_events WHERE action = 'deployment.snapshots.pruned' AND resource_id = :d"), {"d": did}):
        out |= set((d or {}).get("deleted") or [])
    return out


def build(db, dep) -> dict:
    """The rollback plan of `dep`, or NotEligible with the reason. Read-only."""
    if dep.status == "destroyed":
        raise NotEligible("the deployment is destroyed")
    if dep.status != "active":
        raise NotEligible(f"the deployment is {dep.status}; only an active deployment can be rolled back")
    did = str(dep.id)
    cur = db.execute(text("SELECT * FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'applied' ORDER BY id DESC LIMIT 1"),
                     {"d": did, "r": dep.current_revision}).first()
    if cur is None:
        raise NotEligible("the deployment has no applied revision")
    if cur.kind != "change" or cur.base_revision is None:
        raise NotEligible(f"revision {cur.revision} is the deployment's first; there is no earlier revision to return to")
    if (cur.diff or {}).get("kind") == "network.move":
        raise NotEligible(f"revision {cur.revision} is a network move; move the deployment back with deployment.network.move instead")
    tgt = db.execute(text("SELECT * FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'superseded' "
                          "AND kind IN ('create','change') ORDER BY id DESC LIMIT 1"), {"d": did, "r": cur.base_revision}).first()
    if tgt is None:
        raise NotEligible(f"revision {cur.base_revision}, the one revision {cur.revision} replaced, is not a previously applied revision")
    for r in (cur, tgt):
        if plan_hash(r.plan) != r.plan_hash:
            raise NotEligible(f"the stored plan of revision {r.revision} does not match its hash; refusing")
    old_vms, new_vms = {v["name"] for v in tgt.plan["vms"]}, {v["name"] for v in cur.plan["vms"]}
    if old_vms != new_vms:
        parts = ([f"created {', '.join(sorted(new_vms - old_vms))}"] if new_vms - old_vms else []) + \
                ([f"removed {', '.join(sorted(old_vms - new_vms))}"] if old_vms - new_vms else [])
        raise NotEligible(f"revision {cur.revision} {' and '.join(parts)}; a rollback cannot un-create or re-create a VM "
                          f"(plan a deployment.change instead)")
    touched = sorted({s["target"] for s in (cur.diff or {}).get("steps", []) if s.get("target") in new_vms})
    if not touched:
        raise NotEligible(f"revision {cur.revision} changed no VM; nothing to restore")
    if cur.job_id is None:
        raise NotEligible(f"revision {cur.revision} has no recorded job")
    pruned = _pruned(db, did)
    refs = {r.logical_name: r.provider_ref for r in db.execute(text(
        "SELECT logical_name, provider_ref FROM deployment_resources WHERE deployment_id = :d AND kind = 'vm' AND state <> 'removed'"), {"d": did})}
    vms, missing, agent_only = [], [], []
    for vm in touched:
        row = db.execute(text("SELECT result FROM job_steps WHERE job_id = :j AND step_key = :k AND status = 'succeeded'"),
                         {"j": str(cur.job_id), "k": f"vm.snapshot:{vm}"}).first()
        name = (row.result or {}).get("snapshot") if row else None
        m = SNAP_RE.match(name or "")
        if not m:
            # a VM whose only change was the node agent's update takes no pre-change snapshot (nothing of the service changed): it is left
            # as it is (the newer agent keeps working with the older revision) instead of blocking the rollback of the VMs that did change
            if _agent_only(cur.diff, vm):
                agent_only.append(vm)
                continue
            missing.append(f"{vm} (the change took no pre-change snapshot of it)")
            continue
        if f"{vm}/{name}" in pruned:
            missing.append(f"{vm} ({name} was deleted by deployment.snapshots.prune)")
            continue
        ref = refs.get(vm) or {}
        if ref.get("vmid") is None:
            missing.append(f"{vm} (no provider reference)")
            continue
        comps = sorted({c["component"] for c in tgt.plan["checks"] if c["vm"] == vm})
        sec = _secured(tgt.plan, vm)
        vms.append({"name": vm, "vmid": int(ref["vmid"]), "node": ref.get("node"), "restore_snapshot": name,
                    "snapshot_taken_at": datetime.strptime(m.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=UTC).isoformat(),
                    "safety_snapshot": f"{SAFETY_PREFIX}-<time of the run>", "health_checks": comps, "downtime_seconds": VM_DOWNTIME_SECONDS,
                    **({"security": sec} if sec else {})})
    if missing:
        raise NotEligible("no usable pre-change snapshot for: " + "; ".join(missing) + f". Revision {cur.revision} cannot be rolled back from the console")
    if not vms:
        raise NotEligible(f"revision {cur.revision} only updated the node agent ({', '.join(agent_only)}); there is nothing to restore")
    plan = {"kind": "rollback", "deployment": dep.slug, "from_revision": cur.revision, "from_plan_hash": cur.plan_hash, "from_job": str(cur.job_id),
            "target_revision": tgt.revision, "target_plan_hash": tgt.plan_hash, "vms": vms, "kept_agent_only": agent_only, "steps": steps_for(vms),
            "downtime_seconds": VM_DOWNTIME_SECONDS * len(vms), "data_loss": DATA_LOSS}
    plan["plan_hash"] = plan_hash(plan)
    return plan


def _secured(plan: dict, vm: str) -> list[str]:
    """Components of `vm` held to a runtime security baseline (catalog `security`)."""
    from .catalog import get_catalog
    cat = get_catalog()
    comps = next((v.get("components", []) for v in plan.get("vms", []) if v.get("name") == vm), [])
    return sorted(c for c in comps if c in cat.components and cat.components[c].security)


def _agent_only(diff: dict | None, vm: str) -> bool:
    """True when every step the change ran on this VM was the node agent's update (agent.update:<vm>)."""
    keys = [s.get("key", "") for s in (diff or {}).get("steps", []) if s.get("target") == vm]
    return bool(keys) and all(k == f"agent.update:{vm}" for k in keys)


def steps_for(vms: list[dict]) -> list[dict]:
    """One linear chain, VM after VM: a VM starts only after the previous one is restored, back and healthy."""
    steps: list[dict] = []
    prev: list[str] = []
    for v in vms:
        n = v["name"]
        steps.append(_step(f"rollback.safety:{n}", "provider_task", n, "safety_snapshot", {"name": SAFETY_PREFIX}, prev, est_seconds=60))
        steps.append(_step(f"rollback.restore:{n}", "provider_task", n, "rollback", {"snapshot": v["restore_snapshot"]}, [f"rollback.safety:{n}"],
                           disruptive=True, downtime_seconds=VM_DOWNTIME_SECONDS, est_seconds=120))
        steps.append(_step(f"rollback.agent:{n}", "await_agent", n, "await", {"timeout_seconds": AGENT_TIMEOUT_SECONDS}, [f"rollback.restore:{n}"],
                           est_seconds=60))
        health = []
        for c in v["health_checks"]:
            k = f"health.verify:{n}:{c}:rollback"
            steps.append(_step(k, "verify_health", n, "verify", {"component": c, "timeout_seconds": HEALTH_TIMEOUT_SECONDS}, [f"rollback.agent:{n}"]))
            health.append(k)
        # a restored snapshot may carry an older, vulnerable runtime (PHP): recorded and alerted, never a failed rollback (availability
        # first); the deployment's php_security check stays RED until the next upgrade applies the fix
        for c in v.get("security", []):
            k = f"security.record:{n}:{c}:rollback"
            steps.append(_step(k, "verify_security", n, "verify", {"component": c, "baselines": ["php"], "enforce": False},
                               health or [f"rollback.agent:{n}"], est_seconds=30))
            health = [*health, k]
        prev = health or [f"rollback.agent:{n}"]
    return order_steps(steps)


def _target_plan(db, dep, rev: int) -> dict:
    return db.execute(text("SELECT plan FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'superseded' "
                           "AND kind IN ('create','change') ORDER BY id DESC LIMIT 1"), {"d": str(dep.id), "r": rev}).scalar()


def preview(db, slug: str) -> dict:
    dep = _dep(db, slug)
    if dep is None:
        raise KeyError("deployment not found")
    out = {"deployment_id": slug, "current_revision": dep.current_revision, "eligible": False, "reason": None}
    try:
        plan = build(db, dep)
    except NotEligible as e:
        return {**out, "reason": str(e)}
    why = blocked(db, dep)
    return {**out, "eligible": why is None, "reason": why, "target_revision": plan["target_revision"], "plan_hash": plan["plan_hash"],
            "vms": plan["vms"], "kept_agent_only": plan["kept_agent_only"], "steps": plan["steps"], "downtime_seconds": plan["downtime_seconds"], "data_loss": plan["data_loss"],
            "order": [v["name"] for v in plan["vms"]]}


def _check(db, dep, p: DeploymentRollback, *, live: bool = True) -> dict:
    if live and (why := blocked(db, dep)):
        raise LookupError(why)
    plan = build(db, dep)
    if p.target_revision != plan["target_revision"]:
        raise LookupError(f"only revision {plan['target_revision']} (the revision before the applied revision {plan['from_revision']}) can be "
                          f"rolled back to, not {p.target_revision}")
    if p.plan_hash != plan["plan_hash"]:
        raise LookupError("the rollback plan changed since it was previewed (applied revision, its job or a snapshot differ); preview again")
    return plan


def precheck(db, rt, p: DeploymentRollback) -> dict:
    dep = _dep(db, p.deployment_id)
    if dep is None:
        raise KeyError("deployment not found")
    plan = _check(db, dep, p)
    state.add_event(db, str(dep.id), "rollback_planned", f"rollback to revision {plan['target_revision']} planned ({len(plan['vms'])} VM(s))",
                    None, {"plan_hash": plan["plan_hash"], "from_revision": plan["from_revision"]})
    return {"risk": "high", "deployment": dep.slug, "from_revision": plan["from_revision"], "target_revision": plan["target_revision"],
            "plan_hash": plan["plan_hash"], "downtime_seconds": plan["downtime_seconds"], "data_loss": plan["data_loss"],
            "vms": [{k: v[k] for k in ("name", "restore_snapshot", "snapshot_taken_at", "downtime_seconds")} for v in plan["vms"]]}


def _live_snapshots(env, slug: str, plan: dict) -> None:
    """Before anything changes: every recorded snapshot still exists on Proxmox (prune, or someone deleting it by hand)."""
    lst = getattr(env.provider, "list_snapshots", None)
    if lst is None:
        return
    from ..providers.base import VmRef
    gone = []
    for v in plan["vms"]:
        names = {s["name"] for s in lst(VmRef(v["node"], int(v["vmid"]), "vm", slug))}
        if v["restore_snapshot"] not in names:
            gone.append(f"{v['name']} ({v['restore_snapshot']})")
    if gone:
        raise DeployError("the pre-change snapshot no longer exists on Proxmox for: " + ", ".join(gone) + "; nothing was changed")


def _done(rt, job_id: str) -> tuple[list[str], dict]:
    with rt.session() as db:
        rows = db.execute(text("SELECT step_key, target, result FROM job_steps WHERE job_id = :j AND status = 'succeeded' AND "
                               "(step_key LIKE 'rollback.restore:%' OR step_key LIKE 'rollback.safety:%')"), {"j": job_id}).all()
    restored = sorted(r.target for r in rows if r.step_key.startswith("rollback.restore:"))
    safety = {r.target: (r.result or {}).get("snapshot") for r in rows if r.step_key.startswith("rollback.safety:")}
    return restored, safety


def exec_rollback(rt, db, m: DeploymentRollback, plan_row, known) -> dict:
    from . import ops
    dep = _dep(db, m.deployment_id)
    if dep is None:
        raise DeployError("deployment not found")
    try:
        plan = _check(db, dep, m, live=False)     # the lease below is the live "nothing else runs" check
    except LookupError as e:
        raise DeployError(str(e)) from None
    r = db.execute(text("SELECT r.name FROM rollout_targets t JOIN rollouts r ON r.id = t.rollout_id WHERE r.status IN ('running','paused','halted') "
                        "AND t.slug = :s LIMIT 1"), {"s": dep.slug}).first()
    if r:
        raise DeployError(f"the deployment is part of the unfinished rollout {r.name!r}; nothing was changed")
    did, jid = str(dep.id), ops._job_id(db, plan_row)
    target = _target_plan(db, dep, plan["target_revision"])
    lease = Lease(rt, did, jid, ops.STOP_EVENTS.get(jid))
    lease.acquire()      # DeployError when another executor holds the deployment; nothing is changed then
    try:
        if ops.rt_current_revision(rt, did) != plan["from_revision"]:
            raise DeployError("the deployment changed since this rollback was approved; preview it again")
        env = guard_env(ops._env_factory(rt, {"slug": dep.slug, "id": did, "created_by": str(plan_row.requested_by), "plan": target}), lease)
        _live_snapshots(env, dep.slug, plan)
        ops._set_status(rt, did, "changing")
        ops._event(rt, did, "job_started", f"rollback to revision {plan['target_revision']} started", jid)
        try:
            res = executor.run_steps(rt, job_id=jid, deployment_id=did, slug=dep.slug, revision=plan["from_revision"], plan=target,
                                     steps=plan["steps"], env=env, created_by=str(plan_row.requested_by), plan_hash=plan["plan_hash"], lease=lease,
                                     step_deadline=float(rt.settings.deployment_step_deadline_seconds))
        except Fenced:
            raise
        except (StepFailed, Cancelled, DeployError) as e:
            restored, safety = _done(rt, jid)
            ops._set_status(rt, did, "active")
            msg = (f"rollback stopped: {str(e)[:200]}. Rolled back: {', '.join(restored) or 'none'}; the remaining VMs were not touched. "
                   "Each touched VM has its ou-pre-rollback snapshot (the state before this job)")
            ops._event(rt, did, "rollback_failed", msg[:1900], jid, {"restored": restored, "safety_snapshots": safety})
            with rt.session() as d2:   # its own transaction: the job's session is rolled back when the job fails
                audit.append(d2, "deployment.rollback_failed", actor_name="worker", resource="deployment", resource_id=did,
                             details={"slug": dep.slug, "from_revision": plan["from_revision"], "target_revision": plan["target_revision"],
                                      "plan_hash": plan["plan_hash"], "restored": restored, "safety_snapshots": safety, "error": str(e)[:300]})
                d2.commit()
            raise
    finally:
        lease.release()
    _, safety = _done(rt, jid)
    _record(rt, dep, plan, target, jid, safety)
    audit.append(db, "deployment.rolled_back", actor_name="worker", resource="deployment", resource_id=did,
                 details={"slug": dep.slug, "from_revision": plan["from_revision"], "target_revision": plan["target_revision"],
                          "plan_hash": plan["plan_hash"], "vms": {v["name"]: v["restore_snapshot"] for v in plan["vms"]}, "safety_snapshots": safety})
    return {"deployment_id": dep.slug, "from_revision": plan["from_revision"], "revision": plan["target_revision"],
            "restored": {v["name"]: v["restore_snapshot"] for v in plan["vms"]}, "safety_snapshots": safety, "steps": res["steps"]}


def _record(rt, dep, plan: dict, target: dict, jid: str, safety: dict) -> None:
    """The deployment is on the target revision again: its revision row applied, desired spec and resources from it. The rolled-back
    revision is superseded; its job steps are never carried over into a later job again (executor.seed_steps, event 'rolled_back')."""
    did = str(dep.id)
    a, b = state.plan_resources(target), None
    with rt.session() as db:
        cur = db.execute(text("SELECT plan FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'applied'"),
                         {"d": did, "r": plan["from_revision"]}).scalar()
        b = state.plan_resources(cur or {"vms": [], "containers": [], "services": [], "dns": [], "checks": []})
        spec = db.execute(text("SELECT spec FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'superseded' "
                               "AND kind IN ('create','change') ORDER BY id DESC LIMIT 1"), {"d": did, "r": plan["target_revision"]}).scalar()
        db.execute(text("UPDATE deployment_revisions SET status = 'superseded' WHERE deployment_id = :d AND revision = :r AND status = 'applied'"),
                   {"d": did, "r": plan["from_revision"]})
        db.execute(text("UPDATE deployment_revisions SET status = 'applied', applied_at = now() WHERE deployment_id = :d AND revision = :r "
                        "AND status = 'superseded' AND kind IN ('create','change')"), {"d": did, "r": plan["target_revision"]})
        db.execute(text("UPDATE deployments SET current_revision = :r, desired_spec = CAST(:s AS jsonb), status = 'active', updated_at = now() WHERE id = :i"),
                   {"r": plan["target_revision"], "s": canon(spec), "i": did})
        state.sync_resources(db, did, target)
        for kind, name in sorted(set(b) - set(a)):   # what the rolled-back change added on an existing VM is gone with the snapshot
            state.set_resource(db, did, kind, name, state="removed")
        for kind, name in sorted(a):
            if kind != "check":
                state.set_resource(db, did, kind, name, state="present")
        gone_checks = sorted(n for k, n in set(b) - set(a) if k == "check")
        if gone_checks:   # only this deployment's own checks (review 3 L4), as on destroy
            db.execute(text("DELETE FROM checks WHERE deployment_id = :d AND name = ANY(:n)"), {"d": did, "n": gone_checks})
        state.add_event(db, did, "rolled_back", f"rolled back from revision {plan['from_revision']} to revision {plan['target_revision']}", jid,
                        {"from_revision": plan["from_revision"], "to_revision": plan["target_revision"], "plan_hash": plan["plan_hash"],
                         "vms": {v["name"]: v["restore_snapshot"] for v in plan["vms"]}, "safety_snapshots": safety, "removed_checks": gone_checks})
        db.commit()
