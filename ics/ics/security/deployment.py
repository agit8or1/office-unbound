"""The Security panel of a deployment (console, roadmap P2.21): PHP security compliance per node, history, check now, remediation preview.

Read paths are scoped like every deployment read (the caller resolves the deployment through the tenant scope first). "Check security now"
asks each groupware node's agent for its read-only report (pkg.security_status) and records it as the node's php_security check result:
nothing on the node changes. Remediation is never done here: it is the ordinary in-place change to the current reviewed catalog
(deployment.change with no other changes, or a rollout across patch rings), with its approval, maintenance window, snapshot, audit and the
security.verify step that fails the job when PHP is still vulnerable afterwards."""
from __future__ import annotations

from sqlalchemy import text

from .. import audit, checks as checkmod, monitor
from ..deploy import appaccess
from ..deploy.catalog import get_catalog
from . import php as phpsec

HISTORY = 10


def _nodes(db, d) -> list[dict]:
    """Every live VM of the deployment with its components, enrolled node and whether PHP security applies to it."""
    plan = appaccess._applied_plan(db, d) or {}
    cat = get_catalog()
    comps = {v.get("name"): list(v.get("components") or []) for v in plan.get("vms", [])}
    rows = db.execute(text("SELECT r.logical_name, r.provider_ref->>'agent_node_id' AS node, n.capabilities, n.agent_version FROM deployment_resources r "
                           "LEFT JOIN nodes n ON n.id::text = r.provider_ref->>'agent_node_id' "
                           "WHERE r.deployment_id = :d AND r.kind = 'vm' AND r.state <> 'removed' ORDER BY r.logical_name"), {"d": str(d.id)}).all()
    out = []
    for r in rows:
        cs = comps.get(r.logical_name, [])
        sec = [c for c in cs if c in cat.components and "php" in cat.components[c].security]
        out.append({"vm": r.logical_name, "components": cs, "node_id": r.node, "agent_version": r.agent_version, "applies": bool(sec),
                    "capable": bool(r.node) and phpsec.RUNBOOK in (r.capabilities or {})})
    return out


def status(db, d) -> dict:
    bl = phpsec.load_baseline()
    ring = db.execute(text("SELECT patch_ring FROM deployments WHERE id = :d"), {"d": str(d.id)}).scalar()
    nodes = []
    for n in _nodes(db, d):
        name = f"{n['vm']}-php-security"
        row = db.execute(text("SELECT id, state, last_run_at, last_message FROM checks WHERE name = :n AND deployment_id = :d"),
                         {"n": name, "d": str(d.id)}).first()
        hist = []
        result = None
        if row is not None:
            for h in db.execute(text("SELECT at, status, message, details FROM check_results WHERE check_id = :c ORDER BY at DESC LIMIT :k"),
                                {"c": row.id, "k": HISTORY}).all():
                php = (h.details or {}).get("php") or {}
                if result is None:
                    result = php
                hist.append({"at": h.at.isoformat(), "status": php.get("status") or {"ok": "green", "warning": "yellow"}.get(h.status, "red"),
                             "message": h.message})
        rem = db.execute(text("SELECT s.status, s.finished_at, s.job_id, s.error_message FROM job_steps s WHERE s.deployment_id = :d AND s.kind = 'verify_security' "
                              "AND s.target = :v ORDER BY s.id DESC LIMIT 1"), {"d": str(d.id), "v": n["vm"]}).first() if n["applies"] else None
        if not n["applies"]:
            st = "na"
        elif result:
            st = result.get("status", "gray")
        else:
            st = "gray"
        nodes.append({"vm": n["vm"], "components": n["components"], "applies": n["applies"], "agent_version": n["agent_version"],
                      "capable": n["capable"], "status": st, "check": name if row is not None else None,
                      "last_checked": row.last_run_at.isoformat() if row is not None and row.last_run_at else None,
                      "result": result, "history": hist,
                      "last_remediation": ({"status": rem.status, "at": rem.finished_at.isoformat() if rem.finished_at else None,
                                            "job_id": str(rem.job_id) if rem.job_id else None,
                                            "error": rem.error_message} if rem else None)})
    worst = max((x["status"] for x in nodes), key=lambda s: phpsec._RANK[s], default="na")
    return {"deployment": d.slug, "status": worst, "patch_ring": ring, "nodes": nodes,
            "baseline": {"reviewed": bl.reviewed, "sha256": bl.sha256[:16], "advisories": [a.model_dump() for a in bl.advisories]},
            "legend": {"green": "verified and patched", "yellow": "update available or attention needed", "red": "known vulnerable or unsupported",
                       "gray": "unable to verify", "na": "PHP not required on this node"}}


def check_now(rt, db, d, user, ip: str | None) -> dict:
    """Run the read-only check on every node it applies to and record the results (registers the node's daily check when a deployment
    predates it). Audited with the outcome per node."""
    done = []
    for n in _nodes(db, d):
        if not n["applies"]:
            continue
        name = f"{n['vm']}-php-security"
        if not n["node_id"]:
            res = phpsec.evaluate(None, phpsec.load_baseline(), error="this VM has no enrolled node agent")
        else:
            res = phpsec.run_node(rt, n["node_id"])
            cid = db.execute(text("SELECT id FROM checks WHERE name = :n AND deployment_id = :d"), {"n": name, "d": str(d.id)}).scalar()
            if cid is None:
                cid = db.execute(text(
                    "INSERT INTO checks (name, kind, config, interval_seconds, fail_threshold, recover_threshold, created_by, deployment_id, customer_id) "
                    "VALUES (:n, :k, CAST(:c AS jsonb), :iv, 1, 1, :cb, :dp, COALESCE((SELECT e.customer_id FROM deployments x JOIN endpoints e ON e.id = x.endpoint_id "
                    "WHERE x.id = CAST(:dp AS uuid)), '00000000-0000-0000-0000-00000000a001')) RETURNING id"),
                    {"n": name, "k": phpsec.CHECK_KIND, "c": audit.canon(checkmod.validate_config(phpsec.CHECK_KIND, phpsec.check_config(n["node_id"], n["vm"]))),
                     "iv": phpsec.CHECK_INTERVAL, "cb": str(user.id), "dp": str(d.id)}).scalar()
                db.commit()
            o = checkmod.Outcome(phpsec._OUTCOME[res["status"]], phpsec.summary(res)[:300], None, {"php": res})
            monitor.apply_result(db, rt, cid, o, remediate=False)
        done.append({"vm": n["vm"], "status": res["status"], "summary": phpsec.summary(res)})
    audit.append(db, "deployment.security_check", actor_id=user.id, actor_name=user.username, ip=ip, resource="deployment", resource_id=str(d.id),
                 details={"deployment": d.slug, "profile": "php", "nodes": [{"vm": x["vm"], "status": x["status"]} for x in done]})
    db.commit()
    return {"deployment": d.slug, "checked": done}


def remediation_preview(db, d) -> dict:
    """What applying the security update would do: the in-place change to the current reviewed catalog (no side effects). The steps that
    touch PHP are listed; `submit_as` is the deployment.change the console submits for approval (or the operator schedules as a rollout)."""
    from ..deploy import ops
    st = status(db, d)
    below = [{"vm": n["vm"], "packages": [p["name"] for p in (n.get("result") or {}).get("packages", []) if p.get("below_floor")],
              "installed": (n.get("result") or {}).get("installed"), "required": (n.get("result") or {}).get("required"),
              "available": (n.get("result") or {}).get("available"), "status": n["status"]} for n in st["nodes"] if n["applies"]]
    try:
        pv = ops.change_preview(db, d.slug, ops.ChangeSet())
    except (LookupError, KeyError, ValueError) as e:
        return {"deployment": d.slug, "nodes": below, "executable": False, "reason": str(e)[:300], "steps": []}
    diff = pv["diff"]
    steps = [{"key": s["key"], "disruptive": s.get("disruptive", False)} for s in diff.get("steps", [])]
    return {"deployment": d.slug, "nodes": below, "executable": bool(pv["executable"]), "steps": steps,
            "downtime_seconds": diff.get("downtime_seconds", 0), "requires_maintenance": diff.get("requires_maintenance", False),
            "snapshot_vms": diff.get("snapshot_vms", []), "risk": diff.get("risk"),
            "reason": None if pv["executable"] else ("already at the current catalog: nothing to change" if diff.get("empty") else "the plan has errors"),
            "submit_as": {"action": "deployment.change", "params": {"deployment_id": d.slug, "changes": {}, "plan_hash": pv["plan"]["plan_hash"]}}}
