"""deployment.forget: remove the console's records of a DESTROYED deployment (owner 2026-12-10: "remove old deployments/unused deployments").

A destroyed deployment stays listed ("Show N destroyed") and its events fill Deployment history. Forgetting it deletes the deployments row and
what hangs off it (events, revisions, resource records, locks, its job steps and its sealed secrets, by the schema's ON DELETE CASCADE; checks
and rollout targets keep their rows with the reference cleared). Its guest bootstrap records are kept, as everywhere (the app role may not
delete them, migration 0009b), but any encrypted one-time credential still in them is wiped. The slug becomes free again.

What it never touches: the hash-chained audit log (every earlier event stays, and this action adds deployment.forgotten with a summary of what
was removed), jobs and plans (their parameters still name the slug), nodes, and anything on Proxmox.

Fences, checked when the plan is made and again inside the job under a row lock:
  * the deployment is 'destroyed' (never active, failed, changing, provisioning or destroying);
  * every resource it tracked is 'removed' (a destroy that left a VM behind keeps the deployment visible);
  * no VM in the latest inventory still carries this deployment (infra_guests.ou_deployment_id, the slug);
  * no executor holds its lock.
High risk (it cannot be undone) and administrators only."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import text

from .. import audit
from .ports import DeployError

ACTION = "deployment.forget"
SLUG = r"^[a-z][a-z0-9-]{1,30}$"


class DeploymentForget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment_id: str = Field(pattern=SLUG)
    confirm: str = Field(description="must equal deployment_id")

    @model_validator(mode="after")
    def _c(self):
        if self.confirm != self.deployment_id:
            raise ValueError("confirm must equal deployment_id")
        return self


def _problems(db, dep) -> list[str]:
    did = str(dep.id)
    out = []
    if dep.status != "destroyed":
        out.append(f"the deployment is {dep.status}, not destroyed; destroy it first")
    left = db.execute(text("SELECT logical_name, state FROM deployment_resources WHERE deployment_id = :d AND state <> 'removed' "
                           "ORDER BY logical_name"), {"d": did}).all()
    if left:
        out.append("it still tracks resources that were not removed: " + ", ".join(f"{r.logical_name} ({r.state})" for r in left[:8]))
    # the inventory tags a VM with the deployment's SLUG (ou-deployment-<slug>), not its id; match both to be safe
    vms = db.execute(text("SELECT name, vmid FROM infra_guests WHERE ou_deployment_id IN (:d, :s) ORDER BY vmid"), {"d": did, "s": dep.slug}).all()
    if vms:
        out.append("the latest inventory still shows its VMs: " + ", ".join(f"{v.name} ({v.vmid})" for v in vms[:8]))
    if db.execute(text("SELECT 1 FROM deployment_locks WHERE deployment_id = :d AND lease_expires_at > now()"), {"d": did}).first():
        out.append("an executor is running on it")
    return out


def _load(db, slug: str, lock: bool = False):
    dep = db.execute(text("SELECT * FROM deployments WHERE slug = :s" + (" FOR UPDATE" if lock else "")), {"s": slug}).first()
    if dep is None:
        raise KeyError("deployment not found")
    return dep


def counts(db, did: str) -> dict[str, int]:
    """What forgetting removes, by table (shown in the plan and recorded in the audit event)."""
    q = {"events": "deployment_events", "revisions": "deployment_revisions", "resources": "deployment_resources",
         "secrets": "deployment_secrets", "job_steps": "job_steps"}
    out = {k: int(db.execute(text(f"SELECT count(*) FROM {t} WHERE deployment_id = :d"), {"d": did}).scalar()) for k, t in q.items()}
    out["bootstrap_secrets_wiped"] = int(db.execute(text(
        "SELECT count(*) FROM guest_bootstrap WHERE deployment_id = :d AND (secret_enc IS NOT NULL OR ssh_key_enc IS NOT NULL OR token_enc IS NOT NULL)"),
        {"d": did}).scalar())
    return out


def precheck(db, rt, p: DeploymentForget) -> dict:
    dep = _load(db, p.deployment_id)
    bad = _problems(db, dep)
    if bad:
        raise LookupError("cannot forget " + p.deployment_id + ": " + "; ".join(bad))
    return {"risk": "high", "deployment": dep.slug, "destroyed_at": dep.updated_at.isoformat(), "removes": counts(db, str(dep.id))}


def exec_forget(rt, db, m: DeploymentForget, plan_row, known) -> dict:
    dep = _load(db, m.deployment_id, lock=True)
    bad = _problems(db, dep)
    if bad:
        raise DeployError("not forgotten: " + "; ".join(bad))
    did = str(dep.id)
    removed = counts(db, did)
    db.execute(text("UPDATE guest_bootstrap SET secret_enc = NULL, ssh_key_enc = NULL, token_enc = NULL, secret_deleted_at = COALESCE(secret_deleted_at, now()), "
                    "state = CASE WHEN state IN ('pending', 'reported') THEN 'revoked' ELSE state END WHERE deployment_id = :d"), {"d": did})
    db.execute(text("DELETE FROM deployments WHERE id = :d"), {"d": did})
    audit.append(db, "deployment.forgotten", actor_name="worker", resource="deployment", resource_id=did,
                 details={"slug": dep.slug, "customer": dep.customer_id, "profile": dep.profile, "created_at": dep.created_at.isoformat(),
                          "destroyed_at": dep.updated_at.isoformat(), "removed": removed})
    return {"deployment_id": dep.slug, "forgotten": True, "removed": removed}
