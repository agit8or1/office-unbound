"""Patch rings and staged rollouts (roadmap P5.1).

A deployment belongs to one patch ring: 0 canary, 1 early, 2 broad (the default), up to 9. A rollout applies ONE in-place change (the same
`deployment.change` ChangeSet, typically `{}` = "bring the deployment to the current reviewed catalog") ring by ring:

  1. `POST /rollouts/preview` (no side effects) plans the change for every selected deployment and returns, per deployment, its ring and the
     sha256 of the exact change diff (steps, disruptive steps, capacity impact). `rollout.create` binds those hashes into the plan digest, so
     the approver approves exactly these per-deployment changes. Its risk is the highest risk of any target (maintenance override = high).
  2. When the rollout is approved and its job ran, the controller (`tick`, worker monitor loop, every TICK_SECONDS) starts the deployments of
     the lowest ring, at most `max_parallel` at a time. Each one is a NORMAL deployment.change plan (precheck, revision, scope and customer
     policy, audit) requested as the rollout's requester. It is approved by the rollout's approval ONLY when its re-planned diff hash equals
     the approved one, its risk is not above the rollout's and it needs no customer approval or extra approvers (audited as plan.approve
     via rollout); otherwise it waits in Approvals for an explicit decision. The job then runs exactly like any other change.
  3. After a job succeeded the deployment's health checks must all report ok on a run after the job finished, within
     `health_timeout_minutes`. When every deployment of the ring succeeded (or had nothing to change), the ring soaks for `soak_minutes`; a
     check that turns critical during the soak halts the rollout. Then the next ring starts. After the last ring the rollout is completed.
  4. A failed or rejected plan, a failed job or a failed health verification HALTS the rollout: nothing new starts. `rollout.pause`,
     `rollout.resume` (retries the failed deployments) and `rollout.abort` are typed actions like everything else.

Not done here: undoing a change on deployments that already took it. That is deployment.rollback (deploy/rollback.py), per deployment, and
only once the deployment is no longer part of an unfinished rollout.
Jobs already running when a rollout is paused or aborted finish; the deployment executor's lease makes interrupting them unsafe."""
from __future__ import annotations

import hashlib
import logging
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import audit, auth
from .auth import User, get_db, require
from .deploy import ops as deploy_ops
from .deploy.plan import canon
from .tenancy import scope as tscope

log = logging.getLogger("ics.rollouts")

API = "/api/v1"
SLUG = deploy_ops.SLUG
RING_NAMES = {0: "canary", 1: "early", 2: "broad"}
ACTIVE = ("running", "paused", "halted")
INFLIGHT = ("awaiting_approval", "queued", "running", "verifying")
DONE_OK = ("succeeded", "skipped")
TICK_SECONDS = 15.0
_RISK = {"low": 0, "normal": 1, "high": 2}


def ring_name(r: int) -> str:
    return RING_NAMES.get(r, f"ring {r}")


def diff_hash(diff: dict) -> str:
    return hashlib.sha256(canon(diff).encode()).hexdigest()


# ---- typed action models ---------------------------------------------------------------------------------------------

class PatchRingSet(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)
    ring: int = Field(ge=0, le=9, description="0 canary, 1 early, 2 broad (default); a rollout updates lower rings first")


class RolloutTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)
    ring: int = Field(ge=0, le=9)
    diff_hash: str = Field(pattern=r"^[0-9a-f]{64}$", description="from POST /rollouts/preview: binds the approval to this exact change")


class RolloutCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 _.,:()+-]{0,79}$")
    changes: deploy_ops.ChangeSet
    targets: list[RolloutTarget] = Field(min_length=1, max_length=200)
    soak_minutes: int = Field(default=60, ge=0, le=10080, description="wait after a ring is healthy before the next ring starts")
    health_timeout_minutes: int = Field(default=30, ge=1, le=1440, description="time a changed deployment has to report all checks ok")
    max_parallel: int = Field(default=1, ge=1, le=20, description="deployments of one ring changed at the same time")
    maintenance: Literal["override"] | None = Field(default=None, description="required when a target's change has disruptive steps (high risk)")

    @model_validator(mode="after")
    def _unique(self):
        names = [t.deployment_id for t in self.targets]
        if len(set(names)) != len(names):
            raise ValueError("each deployment may appear only once in a rollout")
        return self


class RolloutControl(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rollout_id: UUID
    reason: str | None = Field(default=None, max_length=300)


class RolloutResume(RolloutControl):
    retry_failed: bool = Field(default=True, description="start the failed deployments of the current ring again (re-planned, re-approved)")


# ---- preview (no side effects) -----------------------------------------------------------------------------------------

def _deployments(db, slugs: list[str] | None):
    rows = db.execute(text("SELECT id, slug, status, patch_ring, customer_id FROM deployments WHERE status NOT IN ('destroyed','destroying') "
                           f"AND {tscope.endpoint_clause(db)} ORDER BY patch_ring, slug")).all()
    if slugs is not None:
        want = set(slugs)
        missing = sorted(want - {r.slug for r in rows})
        if missing:
            raise KeyError("deployment not found: " + ", ".join(missing))
        rows = [r for r in rows if r.slug in want]
    return rows


def _plan_one(db, slug: str, changes: deploy_ops.ChangeSet) -> dict:
    """{ok, empty, executable, plan_hash, diff, diff_hash, reason} for one deployment; never raises for an expected refusal."""
    try:
        pv = deploy_ops.change_preview(db, slug, changes)
    except KeyError:
        return {"ok": False, "reason": "deployment not found"}
    except LookupError as e:
        return {"ok": False, "reason": str(e)[:300], "busy": "executor" in str(e)}
    except (ValueError, ValidationError) as e:
        return {"ok": False, "reason": str(e)[:300]}
    d = pv["diff"]
    errs = pv["plan"].get("errors") or []
    return {"ok": True, "empty": d["empty"], "executable": pv["executable"], "plan_hash": pv["plan"]["plan_hash"], "diff": d,
            "diff_hash": diff_hash(d), "reason": "; ".join(f"{e['code']}: {e['message']}" for e in errs)[:300] if errs else None}


class PreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    changes: deploy_ops.ChangeSet = Field(default_factory=deploy_ops.ChangeSet)
    deployments: list[str] | None = Field(default=None, max_length=200, description="slugs; default every active deployment")
    maintenance: Literal["override"] | None = None


def preview(db, body: PreviewIn) -> dict:
    targets, unchanged, blocked = [], [], []
    risk = "normal"
    for r in _deployments(db, body.deployments):
        if r.status not in ("active", "changing"):
            blocked.append({"deployment_id": r.slug, "ring": r.patch_ring, "reason": f"deployment is {r.status}"})
            continue
        p = _plan_one(db, r.slug, body.changes)
        if not p["ok"]:
            blocked.append({"deployment_id": r.slug, "ring": r.patch_ring, "reason": p["reason"]})
            continue
        if p["empty"]:
            unchanged.append({"deployment_id": r.slug, "ring": r.patch_ring})
            continue
        if not p["executable"]:
            blocked.append({"deployment_id": r.slug, "ring": r.patch_ring, "reason": p["reason"] or "the plan is not executable"})
            continue
        d = p["diff"]
        trisk = "high" if (d["risk"] == "high" or (d["requires_maintenance"] and body.maintenance == "override")) else d["risk"]
        risk = max(risk, trisk, key=_RISK.__getitem__)
        targets.append({"deployment_id": r.slug, "ring": r.patch_ring, "ring_name": ring_name(r.patch_ring), "diff_hash": p["diff_hash"],
                        "plan_hash": p["plan_hash"], "risk": trisk, "risk_reasons": d["risk_reasons"], "disruptive_steps": d["disruptive_steps"],
                        "needs_maintenance": d["requires_maintenance"], "downtime_seconds": d["downtime_seconds"], "steps": len(d["steps"]),
                        "summary": {"added": len(d["added"]), "changed": len(d["changed"]), "removed": len(d["removed"])},
                        "step_keys": [s["key"] for s in d["steps"]][:60]})
    need_mw = [t["deployment_id"] for t in targets if t["needs_maintenance"]]
    return {"targets": targets, "unchanged": unchanged, "blocked": blocked, "risk": risk, "rings": sorted({t["ring"] for t in targets}),
            "needs_maintenance_override": bool(need_mw) and body.maintenance != "override", "disruptive_deployments": need_mw,
            "params": {"changes": body.changes.model_dump(exclude_none=True), "maintenance": body.maintenance,
                       "targets": [{"deployment_id": t["deployment_id"], "ring": t["ring"], "diff_hash": t["diff_hash"]} for t in targets]}}


# ---- prechecks (called by actions.create_plan) ---------------------------------------------------------------------------

def _conflicting(db, slugs: list[str], exclude: str | None = None) -> list[str]:
    rows = db.execute(text("SELECT t.slug, r.name FROM rollout_targets t JOIN rollouts r ON r.id = t.rollout_id WHERE r.status IN ('running','paused','halted') "
                           "AND t.slug = ANY(:s) AND (CAST(:x AS uuid) IS NULL OR r.id <> CAST(:x AS uuid))"), {"s": slugs, "x": exclude}).all()
    return sorted(f"{r.slug} (rollout {r.name!r})" for r in rows)


def pre_create(db, rt, p: RolloutCreate) -> dict:
    from .actions import PlanError
    slugs = [t.deployment_id for t in p.targets]
    try:
        deps = {r.slug: r for r in _deployments(db, slugs)}
    except KeyError as e:
        raise PlanError(404, str(e.args[0])) from None
    if busy := _conflicting(db, slugs):
        raise PlanError(409, "already part of an unfinished rollout: " + ", ".join(busy[:10]))
    risk = "normal"
    for t in p.targets:
        d = deps[t.deployment_id]
        if d.patch_ring != t.ring:
            raise PlanError(409, f"{t.deployment_id} is in ring {d.patch_ring} now, not {t.ring}; preview the rollout again")
        x = _plan_one(db, t.deployment_id, p.changes)
        if not x["ok"]:
            raise PlanError(409, f"{t.deployment_id}: {x['reason']}")
        if x["empty"]:
            raise PlanError(422, f"{t.deployment_id}: the change produces no difference (leave it out of the rollout)")
        if not x["executable"]:
            raise PlanError(422, f"{t.deployment_id}: the plan has blocking errors: {x['reason']}")
        if x["diff_hash"] != t.diff_hash:
            raise PlanError(409, f"{t.deployment_id}: the change differs from the preview (catalog, inventory or deployment changed); preview again")
        diff = x["diff"]
        if diff["requires_maintenance"] and p.maintenance != "override":
            raise PlanError(422, f"{t.deployment_id}: the change has disruptive steps (" + ", ".join(diff["disruptive_steps"][:3]) +
                                 "); set maintenance='override' (high risk) to include it")
        trisk = "high" if diff["risk"] == "high" or (diff["requires_maintenance"] and p.maintenance == "override") else diff["risk"]
        risk = max(risk, trisk, key=_RISK.__getitem__)
    rings = sorted({t.ring for t in p.targets})
    return {"risk_floor": risk, "rollout": {"targets": len(p.targets), "rings": rings, "max_risk": risk}}


def pre_ring(db, rt, p: PatchRingSet) -> dict:
    from .actions import PlanError
    d = db.execute(text(f"SELECT slug, patch_ring FROM deployments WHERE slug = :s AND status NOT IN ('destroyed') AND {tscope.endpoint_clause(db)}"),
                   {"s": p.deployment_id}).first()
    if d is None:
        raise PlanError(404, "deployment not found")
    if d.patch_ring == p.ring:
        raise PlanError(422, f"{p.deployment_id} is already in ring {p.ring}")
    if busy := _conflicting(db, [p.deployment_id]):
        raise PlanError(409, "the deployment is part of an unfinished rollout: " + ", ".join(busy))
    return {"from_ring": d.patch_ring, "to_ring": p.ring}


def _rollout(db, rid, lock: bool = False):
    return db.execute(text("SELECT * FROM rollouts WHERE id = :i" + (" FOR UPDATE" if lock else "")), {"i": str(rid)}).first()


def _pre_control(allowed: tuple[str, ...]):
    def pre(db, rt, p: RolloutControl) -> dict:
        from .actions import PlanError
        r = _rollout(db, p.rollout_id)
        if r is None:
            raise PlanError(404, "rollout not found")
        if r.status not in allowed:
            raise PlanError(409, f"the rollout is {r.status}")
        return {"rollout_name": r.name, "rollout_status": r.status}
    return pre


pre_pause, pre_abort = _pre_control(("running",)), _pre_control(ACTIVE)
_pre_resume_state = _pre_control(("paused", "halted"))


def pre_resume(db, rt, p) -> dict:
    """Continuing a rollout lets it approve further changes at its own risk: the resume needs (at least) the rollout's risk (review 9 L2)."""
    out = _pre_resume_state(db, rt, p)
    r = _rollout(db, p.rollout_id)
    return {**out, "rollout_risk": r.risk, "risk_floor": r.risk}


# ---- executors (run inside a job) --------------------------------------------------------------------------------------------

class RolloutError(Exception):
    """A rollout action could not be applied; the message is safe to show."""


def exec_ring(rt, db, m: PatchRingSet, plan_row, known) -> dict:
    if _conflicting(db, [m.deployment_id]):
        raise RolloutError("the deployment joined an unfinished rollout since this was planned; nothing was changed")
    d = db.execute(text("UPDATE deployments SET patch_ring = :r, updated_at = now() WHERE slug = :s AND status <> 'destroyed' "
                        "RETURNING id, patch_ring"), {"r": m.ring, "s": m.deployment_id}).first()
    if d is None:
        raise RolloutError("deployment not found")
    audit.append(db, "deployment.patch_ring_set", actor_name="worker", resource="deployment", resource_id=str(d.id),
                 details={"slug": m.deployment_id, "ring": m.ring, "ring_name": ring_name(m.ring)})
    return {"deployment_id": m.deployment_id, "ring": m.ring}


def exec_create(rt, db, m: RolloutCreate, plan_row, known) -> dict:
    slugs = [t.deployment_id for t in m.targets]
    if busy := _conflicting(db, slugs):
        raise RolloutError("already part of an unfinished rollout: " + ", ".join(busy[:10]))
    ids = {r.slug: r.id for r in db.execute(text("SELECT id, slug FROM deployments WHERE slug = ANY(:s)"), {"s": slugs})}
    rid = db.execute(text(
        "INSERT INTO rollouts (name, plan_id, status, changes, maintenance, risk, soak_seconds, health_timeout_seconds, max_parallel, current_ring, created_by) "
        "VALUES (:n, :p, 'running', CAST(:c AS jsonb), :mw, :rk, :s, :h, :mp, :cr, :u) RETURNING id"),
        {"n": m.name, "p": str(plan_row.id), "c": canon(m.changes.model_dump(exclude_none=True)), "mw": m.maintenance, "rk": plan_row.risk,
         "s": m.soak_minutes * 60, "h": m.health_timeout_minutes * 60, "mp": m.max_parallel, "cr": min(t.ring for t in m.targets),
         "u": str(plan_row.requested_by)}).scalar()
    for t in m.targets:
        db.execute(text("INSERT INTO rollout_targets (rollout_id, deployment_id, slug, ring, diff_hash, status) VALUES (:r, :d, :s, :g, :h, 'pending')"),
                   {"r": str(rid), "d": str(ids[t.deployment_id]) if t.deployment_id in ids else None, "s": t.deployment_id, "g": t.ring, "h": t.diff_hash})
    audit.append(db, "rollout.created", actor_name="worker", resource="rollout", resource_id=str(rid),
                 details={"name": m.name, "plan_id": str(plan_row.id), "targets": [t.model_dump() for t in m.targets], "risk": plan_row.risk,
                          "soak_minutes": m.soak_minutes, "max_parallel": m.max_parallel})
    return {"rollout_id": str(rid), "targets": len(m.targets), "rings": sorted({t.ring for t in m.targets})}


def _control(event: str, allowed: tuple[str, ...], new: str):
    def run(rt, db, m: RolloutControl, plan_row, known) -> dict:
        r = _rollout(db, m.rollout_id, lock=True)
        if r is None:
            raise RolloutError("rollout not found")
        if r.status not in allowed:
            raise RolloutError(f"the rollout is {r.status} now; nothing was changed")
        extra: dict = {}
        if new == "aborted":
            # nothing new starts; changes waiting for approval are withdrawn. Jobs already running finish (deployment lease).
            pend = db.execute(text("UPDATE rollout_targets SET status = 'cancelled', message = 'rollout aborted', updated_at = now() "
                                   "WHERE rollout_id = :r AND status IN ('pending','awaiting_approval') RETURNING plan_id, slug"), {"r": str(r.id)}).all()
            for t in pend:
                if t.plan_id is not None:
                    w = db.execute(text("UPDATE plans SET status = 'rejected', decided_at = now(), secret_enc = NULL WHERE id = :p "
                                        "AND status = 'pending_approval' RETURNING id"), {"p": str(t.plan_id)}).first()
                    if w is not None:
                        audit.append(db, "plan.reject", actor_name="rollout", resource="plan", resource_id=str(t.plan_id),
                                     details={"action": "deployment.change", "reason": "rollout aborted", "rollout_id": str(r.id)})
            extra["cancelled"] = sorted(t.slug for t in pend)
            db.execute(text("UPDATE rollouts SET status = 'aborted', finished_at = now(), updated_at = now(), halt_reason = :h WHERE id = :i"),
                       {"i": str(r.id), "h": (m.reason or "aborted by an operator")[:300]})
        elif new == "running":
            retried = []
            if getattr(m, "retry_failed", True):
                retried = [x.slug for x in db.execute(text(
                    "UPDATE rollout_targets SET status = 'pending', message = 'retry after resume', plan_id = NULL, job_id = NULL, "
                    "started_at = NULL, finished_at = NULL, verified_at = NULL, updated_at = now() WHERE rollout_id = :r AND status = 'failed' RETURNING slug"),
                    {"r": str(r.id)}).all()]
            extra["retried"] = sorted(retried)
            # a soak interrupted by a halt starts over: the ring has to stay healthy for the whole soak time after the resume
            db.execute(text("UPDATE rollouts SET status = 'running', halt_reason = NULL, ring_soak_until = NULL, updated_at = now() WHERE id = :i"),
                       {"i": str(r.id)})
        else:
            db.execute(text("UPDATE rollouts SET status = :s, updated_at = now() WHERE id = :i"), {"s": new, "i": str(r.id)})
        audit.append(db, event, actor_name="worker", resource="rollout", resource_id=str(r.id),
                     details={"name": r.name, "from": r.status, "to": new, "reason": m.reason, "plan_id": str(plan_row.id), **extra})
        return {"rollout_id": str(r.id), "status": new, **extra}
    return run


exec_pause = _control("rollout.paused", ("running",), "paused")
exec_resume = _control("rollout.resumed", ("paused", "halted"), "running")
exec_abort = _control("rollout.aborted", ACTIVE, "aborted")

ACTIONS = ("patch_ring.set", "rollout.create", "rollout.pause", "rollout.resume", "rollout.abort")
SPECS = {
    "patch_ring.set": {"model": PatchRingSet, "risk": "low", "secrets": ()},
    "rollout.create": {"model": RolloutCreate, "risk": "normal", "secrets": (), "admin_only": True},
    "rollout.pause": {"model": RolloutControl, "risk": "low", "secrets": (), "admin_only": True},      # stopping is never blocked by an approval
    "rollout.resume": {"model": RolloutResume, "risk": "normal", "secrets": (), "admin_only": True},   # continuing past a halt is a decision
    "rollout.abort": {"model": RolloutControl, "risk": "low", "secrets": (), "admin_only": True},
}
PRECHECK = {"patch_ring.set": pre_ring, "rollout.create": pre_create, "rollout.pause": pre_pause, "rollout.resume": pre_resume,
            "rollout.abort": pre_abort}
EXECUTORS = {"patch_ring.set": exec_ring, "rollout.create": exec_create, "rollout.pause": exec_pause, "rollout.resume": exec_resume,
             "rollout.abort": exec_abort}


# ---- health ----------------------------------------------------------------------------------------------------------

def health(db, deployment_id, since) -> tuple[str, list[str]]:
    """('ok' | 'pending' | 'failed', names). ok = every enabled check of the deployment reported ok on a run after `since`;
    failed = a check is critical; pending = not yet (unknown, warning, or no run since the change)."""
    rows = db.execute(text("SELECT name, kind, state, last_run_at FROM checks WHERE deployment_id = :d AND enabled ORDER BY name"),
                      {"d": str(deployment_id)}).all()
    crit = [r.name for r in rows if r.state == "critical"]
    if crit:
        return "failed", crit
    # the daily php_security check is not waited for: the change job's own security.verify step already gated the node, and a YELLOW
    # (update available, stale lists) must not hold a rollout for a day; a RED one above still halts it
    pend = [r.name for r in rows if r.kind != "php_security" and
            (r.state != "ok" or r.last_run_at is None or (since is not None and r.last_run_at < since))]
    return ("pending", pend) if pend else ("ok", [])


# ---- the controller (worker monitor loop) ---------------------------------------------------------------------------------

def _set(db, tid: int, **f) -> None:
    cols = ", ".join(f"{k} = :{k}" for k in f)
    db.execute(text(f"UPDATE rollout_targets SET {cols}, updated_at = now() WHERE id = :_id"), {**f, "_id": tid})  # noqa: S608 (fixed column names)


def _halt(db, r, reason: str) -> None:
    db.execute(text("UPDATE rollouts SET status = 'halted', halt_reason = :h, updated_at = now() WHERE id = :i"), {"h": reason[:500], "i": str(r.id)})
    audit.append(db, "rollout.halted", actor_name="rollout", resource="rollout", resource_id=str(r.id), details={"name": r.name, "reason": reason[:500]})


def _requester(db, r):
    """The rollout's requester, as the principal of its generated change plans; None when they may no longer request changes."""
    u = db.execute(text("SELECT id, username, role, disabled, all_customers FROM users WHERE id = :i"), {"i": str(r.created_by)}).first() if r.created_by else None
    if u is None or u.disabled or auth.RANK[u.role] < auth.RANK["admin"] or not u.all_customers:
        return None
    return SimpleNamespace(id=u.id, username=f"{u.username}(rollout)", role=u.role, customer_ids=None)


def _authorize(db, rt, r, plan_id: str, dh: str, t, user) -> tuple[bool, str]:
    """Approve a generated deployment.change plan through the rollout's approval, when it is exactly what was approved."""
    from . import actions
    if dh != t.diff_hash:
        return False, "the change differs from what was approved for this rollout (the deployment, catalog or inventory changed); approve it in Approvals"
    p = db.execute(text("SELECT * FROM plans WHERE id = :i FOR UPDATE"), {"i": plan_id}).first()
    if p.status == "approved":
        return True, ""
    if p.customer_approval_id is not None or (p.extra_approvals or 0) > 0:
        return False, "the tenant's policy requires its own approval for this change; approve it in Approvals"
    if _RISK[p.risk] > _RISK[r.risk]:
        return False, f"the change is {p.risk} risk, above the rollout's {r.risk}; approve it in Approvals"
    rp = db.execute(text("SELECT status FROM plans WHERE id = :i"), {"i": str(r.plan_id)}).first() if r.plan_id else None
    if rp is None or rp.status != "approved":
        return False, "the rollout's own approval is not on record; approve the change in Approvals"
    # review 9 L1: an approver of the rollout counts for a generated change only while it may still approve THAT change: enabled, approver
    # or admin, and all-customers or scoped to the change's customer (a plan without a customer needs an all-customers approver)
    appr = [a.approver_id for a in db.execute(text(
        "SELECT DISTINCT a.approver_id FROM plan_approvals a JOIN users u ON u.id = a.approver_id WHERE a.plan_id = :p AND NOT u.disabled "
        "AND u.role IN ('approver','admin') AND (u.all_customers OR (CAST(:c AS text) IS NOT NULL AND EXISTS (SELECT 1 FROM operator_customers oc "
        "WHERE oc.user_id = u.id AND oc.customer_id::text = CAST(:c AS text)))) ORDER BY a.approver_id"),
        {"p": str(r.plan_id), "c": str(p.customer_id) if p.customer_id else None}).all()]
    if not actions.single_admin(rt):
        appr = [a for a in appr if a != p.requested_by]
    if len(appr) < actions.needed_approvals(rt, p):
        return False, "the rollout's approvers are not enough for this change any more (an approver was disabled or demoted); approve it in Approvals"
    for a in appr:
        db.execute(text("INSERT INTO plan_approvals (plan_id, approver_id, params_hash) VALUES (:p, :u, :h) ON CONFLICT DO NOTHING"),
                   {"p": plan_id, "u": str(a), "h": p.params_hash})
    db.execute(text("UPDATE plans SET status = 'approved', decided_by = :u, decided_at = now() WHERE id = :i"), {"u": str(appr[0]), "i": plan_id})
    audit.append(db, "plan.approve", actor_name="rollout", resource="plan", resource_id=plan_id,
                 details={"action": "deployment.change", "params_hash": p.params_hash, "via": "rollout", "rollout_id": str(r.id),
                          "rollout_plan_id": str(r.plan_id), "deployment": t.slug, "diff_hash": dh, "approvers": [str(a) for a in appr]})
    actions._enqueue(db, plan_id, "deployment.change", user, None)
    return True, ""


def _start(db, rt, r, t, user) -> str:
    """Plan (and, when it matches, approve) one target's change. Returns the target's new status."""
    from . import actions
    # review 9 I1: the deployment the rollout was approved for (stored id), not whatever now carries the slug
    dep = db.execute(text("SELECT id, slug, status FROM deployments WHERE id = CAST(:i AS uuid)"), {"i": str(t.deployment_id)}).first() \
        if t.deployment_id else None
    if dep is not None and dep.slug != t.slug:
        _set(db, t.id, status="failed", message="the deployment was renamed since the rollout was approved", finished_at=datetime.now(timezone.utc))
        return "failed"
    if dep is None or dep.status in ("destroyed", "destroying"):
        _set(db, t.id, status="skipped", message="the deployment no longer exists", finished_at=datetime.now(timezone.utc))
        return "skipped"
    changes = deploy_ops.ChangeSet.model_validate(r.changes)
    x = _plan_one(db, t.slug, changes)
    if not x["ok"]:
        if x.get("busy"):
            _set(db, t.id, message="waiting: another change is running on this deployment")
            return "pending"
        _set(db, t.id, status="failed", message=x["reason"], finished_at=datetime.now(timezone.utc))
        return "failed"
    if x["empty"]:
        _set(db, t.id, status="skipped", message="nothing to change (already up to date)", finished_at=datetime.now(timezone.utc))
        return "skipped"
    if not x["executable"]:
        _set(db, t.id, status="failed", message=f"the plan has blocking errors: {x['reason']}", finished_at=datetime.now(timezone.utc))
        return "failed"
    params = {"deployment_id": t.slug, "changes": changes.model_dump(exclude_none=True), "plan_hash": x["plan_hash"]}
    if r.maintenance == "override" and x["diff"]["requires_maintenance"]:
        params["maintenance"] = "override"
    try:
        with db.begin_nested():
            res = actions.create_plan(db, rt, user, actions.ActionType.deployment_change, params, None, commit=False)
    except actions.PlanError as e:
        _set(db, t.id, status="failed", message=f"the change plan was refused: {e.msg}"[:500], finished_at=datetime.now(timezone.utc))
        return "failed"
    except ValidationError:
        _set(db, t.id, status="failed", message="the change plan was refused (invalid parameters)", finished_at=datetime.now(timezone.utc))
        return "failed"
    pid = res["plan_id"]
    ok, why = _authorize(db, rt, r, pid, x["diff_hash"], t, user)
    job = db.execute(text("SELECT id FROM jobs WHERE plan_id = :p"), {"p": pid}).scalar()
    status = "queued" if ok and job else "awaiting_approval"
    _set(db, t.id, status=status, plan_id=pid, job_id=str(job) if job else None, attempts=t.attempts + 1, started_at=datetime.now(timezone.utc),
         message=why or "change approved through the rollout")
    audit.append(db, "rollout.target_started", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                 details={"deployment": t.slug, "ring": t.ring, "plan_id": pid, "status": status, "diff_hash": x["diff_hash"]})
    return status


def _sync(db, rt, r, t, now: datetime) -> tuple[str, str | None]:
    """Follow one in-flight target's plan, job and health. Returns (status, failure reason or None)."""
    if t.status == "verifying":
        st, names = health(db, t.deployment_id, t.finished_at) if t.deployment_id else ("ok", [])
        if st == "ok":
            _set(db, t.id, status="succeeded", verified_at=now, message="changed; health checks ok")
            return "succeeded", None
        if st == "failed":
            msg = "health checks critical after the change: " + ", ".join(names[:5])
            _set(db, t.id, status="failed", message=msg)
            return "failed", msg
        if t.finished_at and (now - t.finished_at).total_seconds() > r.health_timeout_seconds:
            msg = f"health checks not ok within {r.health_timeout_seconds // 60} min of the change: " + ", ".join(names[:5])
            _set(db, t.id, status="failed", message=msg)
            return "failed", msg
        return "verifying", None
    p = db.execute(text("SELECT status, created_at FROM plans WHERE id = :i"), {"i": str(t.plan_id)}).first() if t.plan_id else None
    if p is None:
        msg = "the change plan is gone"
        _set(db, t.id, status="failed", message=msg, finished_at=now)
        return "failed", msg
    if p.status == "rejected":
        msg = "the change plan was rejected (or expired)"
        _set(db, t.id, status="failed", message=msg, finished_at=now)
        return "failed", msg
    j = db.execute(text("SELECT id, status, finished_at, result, error FROM jobs WHERE plan_id = :p"), {"p": str(t.plan_id)}).first()
    if j is None:
        if p.status == "pending_approval" and (now - p.created_at).total_seconds() > rt.settings.plan_expiry_seconds:
            msg = "the change plan expired without a decision"
            _set(db, t.id, status="failed", message=msg, finished_at=now)
            return "failed", msg
        return t.status, None
    if j.status in ("queued", "running"):
        if t.status != j.status or t.job_id is None:
            _set(db, t.id, status=j.status, job_id=str(j.id))
        return j.status, None
    if j.status == "succeeded":
        _set(db, t.id, status="verifying", job_id=str(j.id), finished_at=j.finished_at or now, revision=(j.result or {}).get("revision"),
             message="changed; waiting for the health checks")
        return _sync(db, rt, r, db.execute(text("SELECT * FROM rollout_targets WHERE id = :i"), {"i": t.id}).first(), now)
    msg = "the change job failed: " + str((j.error or {}).get("message") or j.status)[:300]
    _set(db, t.id, status="failed", job_id=str(j.id), finished_at=j.finished_at or now, message=msg)
    return "failed", msg


def advance(db, rt, rid, now: datetime | None = None) -> str | None:
    """One controller pass over one rollout (row-locked; concurrent passes skip it). Returns the rollout's status afterwards."""
    now = now or datetime.now(timezone.utc)
    r = db.execute(text("SELECT * FROM rollouts WHERE id = :i FOR UPDATE SKIP LOCKED"), {"i": str(rid)}).first()
    if r is None:
        return None
    targets = db.execute(text("SELECT * FROM rollout_targets WHERE rollout_id = :r ORDER BY ring, slug"), {"r": str(r.id)}).all()
    failures = []
    for t in targets:
        if t.status in INFLIGHT:
            st, why = _sync(db, rt, r, t, now)
            if why:
                failures.append(f"{t.slug}: {why}")
                audit.append(db, "rollout.target_failed", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                             details={"deployment": t.slug, "ring": t.ring, "reason": why[:500]})
            elif st == "succeeded":
                audit.append(db, "rollout.target_succeeded", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                             details={"deployment": t.slug, "ring": t.ring})
    if failures and r.status in ("running", "paused"):
        _halt(db, r, "; ".join(failures))
        return "halted"
    if r.status != "running":
        return r.status
    targets = db.execute(text("SELECT * FROM rollout_targets WHERE rollout_id = :r ORDER BY ring, slug"), {"r": str(r.id)}).all()
    ring = r.current_ring
    cur = [t for t in targets if t.ring == ring]
    if cur and all(t.status in DONE_OK for t in cur):
        later = sorted({t.ring for t in targets if t.ring > ring})
        if not later:
            db.execute(text("UPDATE rollouts SET status = 'completed', finished_at = now(), updated_at = now() WHERE id = :i"), {"i": str(r.id)})
            audit.append(db, "rollout.completed", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                         details={"name": r.name, "succeeded": sum(t.status == "succeeded" for t in targets),
                                  "skipped": sum(t.status == "skipped" for t in targets)})
            return "completed"
        if r.ring_soak_until is None:
            until = now + timedelta(seconds=r.soak_seconds)
            db.execute(text("UPDATE rollouts SET ring_soak_until = :u, updated_at = now() WHERE id = :i"), {"u": until, "i": str(r.id)})
            audit.append(db, "rollout.ring_soaking", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                         details={"ring": ring, "until": until.isoformat()})
        else:
            until = r.ring_soak_until
        bad = []
        for t in cur:
            if t.status == "succeeded" and t.deployment_id:
                st, names = health(db, t.deployment_id, None)
                if st == "failed":
                    bad.append(f"{t.slug}: " + ", ".join(names[:5]))
        if bad:
            _halt(db, r, f"health checks turned critical while {ring_name(ring)} was soaking: " + "; ".join(bad))
            return "halted"
        if now < until:
            return "running"
        ring = later[0]
        db.execute(text("UPDATE rollouts SET current_ring = :g, ring_soak_until = NULL, updated_at = now() WHERE id = :i"), {"g": ring, "i": str(r.id)})
        audit.append(db, "rollout.ring_started", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                     details={"ring": ring, "ring_name": ring_name(ring), "deployments": [t.slug for t in targets if t.ring == ring]})
        cur = [t for t in targets if t.ring == ring]
    inflight = sum(t.status in INFLIGHT for t in cur)
    user = None
    for t in cur:
        if t.status != "pending" or inflight >= r.max_parallel:
            continue
        user = user or _requester(db, r)
        if user is None:
            _halt(db, r, "the rollout's requester is no longer an enabled all-tenants administrator; nothing new was started")
            return "halted"
        st = _start(db, rt, r, t, user)
        if st == "failed":
            msg = db.execute(text("SELECT message FROM rollout_targets WHERE id = :i"), {"i": t.id}).scalar() or "failed"
            audit.append(db, "rollout.target_failed", actor_name="rollout", resource="rollout", resource_id=str(r.id),
                         details={"deployment": t.slug, "ring": t.ring, "reason": msg[:500]})
            _halt(db, r, f"{t.slug}: {msg}")
            return "halted"
        if st in INFLIGHT:
            inflight += 1
    return "running"


_next = [0.0]


def tick(rt, force: bool = False) -> int:
    """Called from the worker's monitor loop; does work at most every TICK_SECONDS. Each rollout is advanced in its own transaction."""
    if not force and time.monotonic() < _next[0]:
        return 0
    _next[0] = time.monotonic() + TICK_SECONDS
    with rt.session() as db:
        ids = [x.id for x in db.execute(text(
            "SELECT DISTINCT r.id FROM rollouts r LEFT JOIN rollout_targets t ON t.rollout_id = r.id WHERE r.status IN ('running','paused','halted') "
            "OR (r.status = 'aborted' AND t.status IN ('queued','running','verifying'))")).all()]
    n = 0
    for rid in ids:
        try:
            with rt.session() as db:
                advance(db, rt, rid)
                db.commit()
                n += 1
        except Exception:  # noqa: BLE001
            log.exception("rollout %s: controller pass failed", rid)
    return n


# ---- read API --------------------------------------------------------------------------------------------------------------

def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def _row(r) -> dict:
    return {k: (str(v) if isinstance(v, UUID) else _iso(v)) for k, v in r._mapping.items()}


def _visible(db, user) -> bool:
    """Rollouts span tenants: only all-tenants principals see them (a scoped operator sees its deployments' changes in Approvals)."""
    return getattr(user, "customer_ids", None) is None


def detail(db, rid) -> dict | None:
    r = db.execute(text("SELECT r.*, u.username AS created_by_name, p.status AS plan_status FROM rollouts r LEFT JOIN users u ON u.id = r.created_by "
                        "LEFT JOIN plans p ON p.id = r.plan_id WHERE r.id = :i"), {"i": str(rid)}).first()
    if r is None:
        return None
    ts = db.execute(text("SELECT t.*, p.status AS plan_status, j.status AS job_status FROM rollout_targets t LEFT JOIN plans p ON p.id = t.plan_id "
                         "LEFT JOIN jobs j ON j.plan_id = t.plan_id WHERE t.rollout_id = :r ORDER BY t.ring, t.slug"), {"r": str(r.id)}).all()
    out = _row(r)
    out["targets"] = [{**_row(t), "ring_name": ring_name(t.ring)} for t in ts]
    rings = sorted({t.ring for t in ts})
    out["rings"] = [{"ring": g, "ring_name": ring_name(g), "total": sum(t.ring == g for t in ts),
                     "done": sum(t.ring == g and t.status in DONE_OK for t in ts), "failed": sum(t.ring == g and t.status == "failed" for t in ts)}
                    for g in rings]
    return out


def register_routes(app: FastAPI, rt) -> None:
    @app.get(f"{API}/patch-rings")
    def patch_rings(user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        rows = db.execute(text("SELECT slug, status, patch_ring, current_revision, updated_at FROM deployments WHERE status NOT IN ('destroyed') "
                               f"AND {tscope.endpoint_clause(db)} ORDER BY patch_ring, slug")).all()
        return {"rings": RING_NAMES, "deployments": [{**_row(r), "ring_name": ring_name(r.patch_ring)} for r in rows]}

    @app.post(f"{API}/rollouts/preview")
    def rollout_preview(body: PreviewIn, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        """Dry run: the change per deployment, its ring and the diff hash rollout.create binds. Writes nothing."""
        if not _visible(db, user):
            raise HTTPException(403, "rollouts span tenants: only an all-tenants administrator can plan one")
        try:
            return preview(db, body)
        except KeyError as e:
            raise HTTPException(404, str(e.args[0]))
        finally:
            db.rollback()

    @app.get(f"{API}/rollouts")
    def list_rollouts(limit: int = 50, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        if not _visible(db, user):
            return []
        rows = db.execute(text(
            "SELECT r.id, r.name, r.status, r.risk, r.current_ring, r.ring_soak_until, r.halt_reason, r.created_at, r.updated_at, r.finished_at, "
            "u.username AS created_by_name, count(t.id) AS total, count(t.id) FILTER (WHERE t.status IN ('succeeded','skipped')) AS done, "
            "count(t.id) FILTER (WHERE t.status = 'failed') AS failed FROM rollouts r LEFT JOIN users u ON u.id = r.created_by "
            "LEFT JOIN rollout_targets t ON t.rollout_id = r.id GROUP BY r.id, u.username ORDER BY r.created_at DESC LIMIT :n"),
            {"n": min(max(limit, 1), 200)}).all()
        return [_row(r) for r in rows]

    @app.get(f"{API}/rollouts/{{rollout_id}}")
    def get_rollout(rollout_id: UUID, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        d = detail(db, rollout_id) if _visible(db, user) else None
        if d is None:
            raise HTTPException(404, "rollout not found")
        return d
