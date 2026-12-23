"""deployment.public.publish: publish a deployment's public names on this console server's public entry again (P2.20, owner 2026-12-17
"simplify ALL processes").

deployment.create (and a change that adds or removes a public name) ends with the best-effort step public.publish:<gateway>: a refusal by the
root helper ou-public-route (no grant yet, a name already routed, the helper not installed) is logged and the deployment still goes active. Until
now the only ways to try again were an unrelated change that happened to alter the names, or a hand edit of nginx. This action is the retry: it
asks the same helper, through the same signed socket request (network/publicroute.py), to route the gateway's names to its enrolled address.
Unlike the step it is not best effort: a refusal fails the job, so the reason is on the job and in the audit log.

Fences, checked when the plan is made and again in the job: the deployment is active, no executor holds its lock, its applied plan has a
gateway (an edge VM of the deployment itself, not of a tenant) with names, and that VM has an enrolled address. Normal risk, operators: it
changes only the lines the helper tags for this deployment, and the helper's own grant still decides which names and address are allowed."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from .. import audit
from . import state
from .ports import DeployError

ACTION = "deployment.public.publish"
SLUG = r"^[a-z][a-z0-9-]{1,30}$"


class PublicPublish(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)


def gateway(plan: dict) -> tuple[str, list[str]] | None:
    """(gateway VM, its public names) of an applied plan: the same VM deployment.create publishes (plan.py, public.publish:<vm>)."""
    from .configure import edge_served_names
    for v in plan.get("vms", []):
        if "edge" in (v.get("components") or []) and v.get("tenant") is None:
            names = edge_served_names(plan, v["name"], None)
            if names:
                return v["name"], names
    return None


def address(db, deployment_id: str, vm: str) -> str | None:
    """The gateway VM's enrolled address (the address its node agent enrolled with), or None."""
    row = db.execute(text("SELECT n.address FROM deployment_resources r JOIN nodes n ON n.id::text = r.provider_ref->>'agent_node_id' "
                          "WHERE r.deployment_id = :d AND r.kind = 'vm' AND r.logical_name = :n AND r.state <> 'removed'"),
                     {"d": deployment_id, "n": vm}).first()
    return str(row.address) if row is not None and row.address else None


def _last(db, deployment_id: str) -> dict | None:
    """The newest publish attempt: the last public.publish step of a create/change job, or the last deployment.public.publish."""
    step = db.execute(text("SELECT finished_at AS at, status, result, error_message FROM job_steps WHERE deployment_id = :d "
                           "AND step_key LIKE 'public.publish:%' AND status IN ('succeeded', 'failed') ORDER BY finished_at DESC NULLS LAST LIMIT 1"),
                      {"d": deployment_id}).first()
    ev = db.execute(text("SELECT at, details FROM deployment_events WHERE deployment_id = :d AND kind = 'public_published' ORDER BY id DESC LIMIT 1"),
                    {"d": deployment_id}).first()
    out = None
    if step is not None and step.at is not None:
        res = step.result or {}
        ok = step.status == "succeeded" and not res.get("error")
        out = {"at": step.at, "ok": ok, "message": (res.get("result") if ok else (res.get("error") or step.error_message or "failed")) or ""}
    if ev is not None and (out is None or ev.at >= out["at"]):
        out = {"at": ev.at, "ok": True, "message": (ev.details or {}).get("result", "")}
    if out is not None:
        out["at"] = out["at"].isoformat()
        out["message"] = str(out["message"])[:400]
    return out


def _load(db, slug: str):
    dep = db.execute(text("SELECT * FROM deployments WHERE slug = :s"), {"s": slug}).first()
    if dep is None:
        raise KeyError("deployment not found")
    return dep


def _target(db, dep) -> tuple[str, list[str], str]:
    """(gateway, names, address) or LookupError naming what is missing."""
    if dep.status != "active":
        raise LookupError(f"the deployment is {dep.status}; only an active deployment can be published")
    if db.execute(text("SELECT 1 FROM deployment_locks WHERE deployment_id = :d AND lease_expires_at > now()"), {"d": str(dep.id)}).first():
        raise LookupError("an executor is running on this deployment; wait for it to finish")
    r = db.execute(text("SELECT plan FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'applied'"),
                   {"d": str(dep.id), "r": dep.current_revision}).first()
    gw = gateway(r.plan) if r is not None else None
    if gw is None:
        raise LookupError("this deployment has no gateway with public names (no edge VM of its own)")
    ip = address(db, str(dep.id), gw[0])
    if ip is None:
        raise LookupError(f"{gw[0]} has no enrolled address yet")
    return gw[0], gw[1], ip


def status(db, slug: str) -> dict:
    """GET /deployments/{slug}/public-entry: what is published where, the last attempt, and whether Publish again is possible."""
    dep = _load(db, slug)
    try:
        vm, names, ip = _target(db, dep)
        can, why = True, ""
    except LookupError as e:
        vm, names, ip, can, why = None, [], None, False, str(e)
        r = db.execute(text("SELECT plan FROM deployment_revisions WHERE deployment_id = :d AND revision = :r AND status = 'applied'"),
                       {"d": str(dep.id), "r": dep.current_revision}).first()
        gw = gateway(r.plan) if r is not None else None
        if gw is not None:
            vm, names = gw
    return {"deployment_id": slug, "gateway": vm, "address": ip, "names": names, "last": _last(db, str(dep.id)),
            "can_publish": can, "reason": why, "grant_command": grant_command(slug, ip, names)}


def grant_command(slug: str, ip: str | None, names: list[str]) -> str | None:
    """The root command that allows exactly this publish (the helper's own hint, public_route_core.grant_hint): shown on the DNS tab so
    the owner can copy it into their own terminal when the publish was refused for want of a grant. The console never runs it."""
    if not ip or not names:
        return None
    from .. import public_route_core as core
    hint = core.grant_hint(("publish", slug, ip, sorted(names)))
    return hint[hint.index("sudo "):] if "sudo " in hint else None


def precheck(db, rt, p: PublicPublish) -> dict:
    dep = _load(db, p.deployment_id)
    vm, names, ip = _target(db, dep)
    return {"risk": "normal", "deployment": dep.slug, "gateway": vm, "address": ip, "names": names}


def exec_publish(rt, db, m: PublicPublish, plan_row, known) -> dict:
    from ..network import publicroute
    dep = _load(db, m.deployment_id)
    try:
        vm, names, ip = _target(db, dep)
    except LookupError as e:
        raise DeployError(f"not published: {e}") from None
    try:
        msg = publicroute.publish(dep.slug, ip, names)
    except (publicroute.PublicRouteError, ValueError) as e:
        raise DeployError(f"the public entry was not updated: {e}") from None
    did = str(dep.id)
    state.add_event(db, did, "public_published", f"public entry: {len(names)} name(s) routed to {vm} ({ip})", None,
                    {"gateway": vm, "address": ip, "names": names, "result": msg[:300]})
    audit.append(db, "deployment.public_published", actor_name="worker", resource="deployment", resource_id=did,
                 details={"slug": dep.slug, "gateway": vm, "address": ip, "names": names, "result": msg[:300]})
    return {"deployment_id": dep.slug, "gateway": vm, "address": ip, "names": names, "result": msg}
