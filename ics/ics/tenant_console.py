"""ADR-0021 §3: the console in a tenant context ("Switch to tenant") and the multi-tenant control center (roadmap P4.2).

ConsoleTenantCtx sits beside tenant_admin's Ctx (customer bound to an identity stack) and DeploymentCtx (a deployed portal). It is built
from the signed-in ICS session only (no tenant token), the tenant id in the request path (scope.assert_customer: an out-of-scope tenant
answers 404) and a minimum role (viewer to read, operator to request a change; the action catalogue's own role rules still apply, so the
directory actions need admin as everywhere else). The client's "acting in tenant" state is presentation only: every route re-derives it.

What it does NOT do: it never signs in as a tenant user, never reads mail, files or chat, and never creates accounts or tokens in the
tenant's Keycloak or LDAP by "switching". Switching in and out only writes the audit events tenant.switch_in / tenant.switch_out.

Changes are the existing typed actions (directory.account.set / .lock / .delete) through actions.create_plan with the platform admin's own
ICS user as the requester, so they follow ICS approval (approver role, single-admin mode per ADR-0017) and never the tenant's
self_service_auto. Each one also gets a tenant_requests row (requester_name = platform:<username>, approval_mode = msp) so the tenant's own
administrators see who acted in their Requests list, and `acting_in_tenant` in the plan.create and tenant.request audit details. Making
or changing an administrator (the org-admin group), or setting the password of an existing administrator, is a HIGH-risk plan.
A tenant in monitoring_only mode, or a disabled tenant, gets a read-only context: change routes answer 409 with the reason.

The control center (GET /control-center) summarises every tenant in the caller's scope: deployments, health, open alerts, pending
approvals, the versions the deployments run against the current catalogue, and people counts (kept from the last live read; an admin can
ask for a live count with ?users=true, which reads each deployment's directory through its agent)."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import actions, audit, tenants_api
from .deploy import accounts as deploy_accounts
from .auth import RANK, User, client_ip, get_db, require
from .tenancy import scope as tscope

API = "/api/v1"
SLUG = r"^[a-z0-9][a-z0-9-]{1,30}$"
UID = r"^[a-z][a-z0-9.-]{0,30}[a-z0-9]$"
HOOKS = deploy_accounts.HOOKS     # the SAME dict as the action layer's live read (tests replace "people"); None = deploy.accounts.people
USERS_TTL = 15 * 60                # a kept people count older than this is shown as stale
_people_seen: dict[str, tuple[float, dict]] = {}   # deployment slug -> (time, {"active": n, "locked": n}) from the last live read
SECTIONS = ["overview", "users", "apps", "domains", "requests"]   # the deployed portal's organisation admin, same order and words


# ------------------------------------------------------------------------------------------------------------------------- context
class ConsoleTenantCtx:
    """One request of a platform admin acting in a tenant. Built per request; holds no state between requests."""

    kind = "console"

    def __init__(self, db, rt, user: User, customer, ip: str | None):
        self.db, self.rt, self.user, self.c, self.ip = db, rt, user, customer, ip
        self.customer_id = str(customer.id)
        self.deployments = tenants_api._deployments(db, customer)

    @property
    def read_only_reason(self) -> str | None:
        if self.c.disabled_at is not None:
            return "This tenant is disabled: nothing can be changed in it."
        if self.c.provisioning_mode == "monitoring_only":
            return "This tenant is monitoring only: changes are turned off by its approval policy."
        return None

    @property
    def can_change(self) -> bool:
        """The directory actions are admin-only in the action catalogue; the context never lowers that."""
        return self.read_only_reason is None and RANK[self.user.role] >= RANK["admin"]

    def deployment(self, slug: str):
        d = next((x for x in self.deployments if x.slug == slug), None)
        if d is None:
            raise HTTPException(404, "deployment not found for this tenant")
        return d

    def acting(self) -> dict:
        return {"tenant_id": self.customer_id, "tenant": self.c.name, "platform_admin": self.user.username, "platform_admin_id": str(self.user.id)}


def _customer(db, user, tenant_id: UUID):
    return tenants_api._customer(db, user, tenant_id)   # scope first (404), then existence (404)


def _ctx(request: Request, tenant_id: UUID, user: User, db: Session) -> ConsoleTenantCtx:
    return ConsoleTenantCtx(db, request.app.state.rt, user, _customer(db, user, tenant_id), client_ip(request))


# ------------------------------------------------------------------------------------------------------------------------- reads
def _apps(plan: dict | None) -> dict[str, bool]:
    from .deploy import configure
    if plan is None:
        return {}
    out = {}
    if configure.vm_of(plan, "groupware", None):
        out["mail"] = True
    if configure.vm_of(plan, "files", None):
        out["files"] = True
    return out


def _people(ctx: ConsoleTenantCtx, d) -> dict:
    from .agentclient import AgentError
    from .deploy import accounts
    from .gateway import GatewayError
    try:
        res = accounts.live_people(ctx.rt, ctx.db, d.slug)
    except (GatewayError, AgentError, KeyError, LookupError) as e:
        return {"deployment": d.slug, "available": False, "reason": f"The directory could not be read: {e}", "domain": None, "people": [], "truncated": False}
    people = [p for p in res.get("people", []) if p.get("username")]
    _people_seen[d.slug] = (time.time(), {"active": sum(1 for p in people if not p.get("locked") and not p.get("system")),
                                          "locked": sum(1 for p in people if p.get("locked") and not p.get("system"))})
    return {"deployment": d.slug, "available": True, "reason": None, "domain": res.get("domain"), "people": people, "truncated": bool(res.get("truncated"))}


def summary(ctx: ConsoleTenantCtx) -> dict:
    from .deploy import appaccess
    deps = []
    for d in ctx.deployments:
        plan = appaccess._applied_plan(ctx.db, d)
        deps.append({"slug": d.slug, "status": d.status, "domain": (plan or {}).get("input", {}).get("domain"), "apps": _apps(plan)})
    pending = ctx.db.execute(text("SELECT count(*) FROM tenant_requests t JOIN plans p ON p.id = t.plan_id "
                                  "WHERE t.customer_id = :c AND p.status = 'pending_approval'"), {"c": ctx.customer_id}).scalar()
    return {"tenant": {"id": ctx.customer_id, "name": ctx.c.name, "slug": ctx.c.slug, "provisioning_mode": ctx.c.provisioning_mode,
                       "disabled": ctx.c.disabled_at is not None},
            "acting_as": {"username": ctx.user.username, "role": ctx.user.role},
            "read_only": ctx.read_only_reason is not None, "read_only_reason": ctx.read_only_reason, "can_change": ctx.can_change,
            "can_read_people": RANK[ctx.user.role] >= RANK["admin"],
            "customer_approval": ctx.c.provisioning_mode == "customer_approval" and not ctx.c.msp_owned,
            "deployments": deps, "domains": sorted({x["domain"] for x in deps if x["domain"]}), "pending_requests": int(pending or 0),
            "sections": SECTIONS}


def requests_view(ctx: ConsoleTenantCtx, limit: int = 100) -> list[dict]:
    from .tenant_admin.service import _state
    rows = ctx.db.execute(text(
        "SELECT t.*, p.status AS plan_status, p.risk, p.params->>'deployment' AS deployment, j.status AS job_status, j.error AS job_error "
        "FROM tenant_requests t JOIN plans p ON p.id = t.plan_id LEFT JOIN jobs j ON j.plan_id = p.id "
        "WHERE t.customer_id = :c ORDER BY t.created_at DESC LIMIT :n"), {"c": ctx.customer_id, "n": limit}).all()
    out = []
    for r in rows:
        code, label = _state(r)
        if code == "waiting_msp":
            label = "Waiting for approval"
        out.append({"id": str(r.plan_id), "kind": r.kind, "target_uid": r.target_uid, "summary": r.summary, "state": code, "state_label": label,
                    "approval_mode": r.approval_mode, "requested_by": r.requester_name, "platform": r.requester_name.startswith("platform:"),
                    "deployment": r.deployment, "created_at": r.created_at.isoformat(), "risk": r.risk,
                    "error": (r.job_error or {}).get("message") if r.job_status == "failed" else None})
    return out


# ------------------------------------------------------------------------------------------------------------------------- changes
class PersonSet(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    password: SecretStr
    role: Literal["admin", "user"] = "user"
    display_name: str | None = Field(default=None, max_length=61)


class PersonLock(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)
    locked: bool


class PersonDelete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    deployment: str = Field(pattern=SLUG)
    username: str = Field(pattern=UID)


def _current(ctx: ConsoleTenantCtx, d, username: str) -> dict | None | Literal[False]:
    """The person as the directory has them now; None = not there; False = the directory could not be read (then the caller assumes
    the worst: an administrator)."""
    res = _people(ctx, d)
    if not res["available"]:
        return False
    return next((p for p in res["people"] if p["username"] == username), None)


def _submit(ctx: ConsoleTenantCtx, kind: str, action: str, params: dict, summary_: str, target: str, min_risk: str | None) -> dict:
    if ctx.read_only_reason:
        raise HTTPException(409, ctx.read_only_reason + " Nothing was changed.")
    db = ctx.db
    acting = ctx.acting()
    try:
        res = actions.create_plan(db, ctx.rt, ctx.user, actions.ActionType(action), params, ctx.ip, commit=False, min_risk=min_risk,
                                  context={"acting_in_tenant": acting})
    except ValidationError as e:
        db.rollback()
        raise HTTPException(422, "Please check the details: " + "; ".join(f"{x['loc'][-1]} {x['msg']}" for x in e.errors()[:3])) from None
    except actions.PlanError as e:
        db.rollback()
        raise HTTPException(e.status, e.msg) from None
    db.execute(text("INSERT INTO tenant_requests (plan_id, customer_id, kind, target_uid, summary, requester_sub, requester_name, approval_mode) "
                    "VALUES (:p, :c, :k, :t, :s, :sub, :n, 'msp')"),
               {"p": res["plan_id"], "c": ctx.customer_id, "k": kind, "t": target, "s": summary_[:200], "sub": f"platform:{ctx.user.id}",
                "n": f"platform:{ctx.user.username}"[:200]})
    audit.append(db, "tenant.request", actor_id=ctx.user.id, actor_name=ctx.user.username, ip=ctx.ip, resource="plan", resource_id=res["plan_id"],
                 details={"kind": kind, "action": action, "target_uid": target, "deployment": params.get("deployment"), "approval_mode": "msp",
                          "risk": res["risk"], "acting_in_tenant": acting})
    db.commit()
    return res


# ------------------------------------------------------------------------------------------------------------------------- overview
def _worst(states) -> str:
    states = list(states)
    for s in ("critical", "warning", "unknown"):
        if s in states:
            return s
    return "ok" if states else "unknown"


def tenant_row(db, c, catalog_version: str | None, live_people=None) -> dict:
    from .deploy import appaccess
    deps = tenants_api._deployments(db, c)
    dep_ids = [str(d.id) for d in deps]
    checks = db.execute(text("SELECT state, last_run_at FROM checks WHERE enabled AND (customer_id = :c OR CAST(deployment_id AS text) = ANY(:d))"),
                        {"c": str(c.id), "d": dep_ids}).all()
    inc = db.execute(text("SELECT i.severity, count(*) AS n FROM incidents i JOIN checks k ON k.id = i.check_id WHERE i.status IN ('open','acked') "
                          "AND (k.customer_id = :c OR CAST(k.deployment_id AS text) = ANY(:d)) GROUP BY i.severity"),
                     {"c": str(c.id), "d": dep_ids}).all()
    pending = db.execute(text("SELECT count(*) FROM plans WHERE customer_id = :c AND status = 'pending_approval'"), {"c": str(c.id)}).scalar()
    failed = db.execute(text("SELECT count(*) FROM jobs j JOIN plans p ON p.id = j.plan_id WHERE p.customer_id = :c AND j.status = 'failed' "
                             "AND j.finished_at > :t"), {"c": str(c.id), "t": datetime.now(timezone.utc) - timedelta(hours=24)}).scalar()
    versions, domains, users = [], set(), {"active": 0, "locked": 0}
    seen_at, unknown = None, 0
    for d in deps:
        plan = appaccess._applied_plan(db, d)
        dom = (plan or {}).get("input", {}).get("domain")
        if dom:
            domains.add(dom)
        applied = ((plan or {}).get("catalog") or {}).get("version")
        portal = next((s.get("version") for s in (plan or {}).get("services", []) if s.get("component") == "portal"), None)
        versions.append({"deployment": d.slug, "status": d.status, "catalog": applied, "portal": portal,
                         "update_available": bool(applied and catalog_version and applied != catalog_version)})
        if live_people is not None and d.status not in ("planned",):
            live_people(d)
        hit = _people_seen.get(d.slug)
        if hit is None:
            unknown += 1
            continue
        users["active"] += hit[1]["active"]
        users["locked"] += hit[1]["locked"]
        seen_at = hit[0] if seen_at is None else min(seen_at, hit[0])
    stacks = db.execute(text("SELECT u.state, count(*) AS n FROM idm_users u JOIN idm_stacks s ON s.id = u.stack_id WHERE s.customer_id = :c "
                             "AND u.state IN ('active','disabled') GROUP BY u.state"), {"c": str(c.id)}).all()
    for r in stacks:   # a customer bound to an identity stack: the ICS's own table is the record
        users["active" if r.state == "active" else "locked"] += r.n
    known = bool(stacks) or (deps and unknown < len(deps))
    runs = [k.last_run_at for k in checks if k.last_run_at is not None]
    return {"id": str(c.id), "slug": c.slug, "name": c.name, "provisioning_mode": c.provisioning_mode, "disabled": c.disabled_at is not None,
            "msp_owned": c.msp_owned, "domains": sorted(domains),
            "deployments": {"total": len(deps), "active": sum(1 for d in deps if d.status == "active"),
                            "failed": sum(1 for d in deps if d.status == "failed"),
                            "in_progress": sum(1 for d in deps if d.status in ("planned", "provisioning", "changing", "destroying"))},
            "health": {"status": _worst(k.state for k in checks), "checks": len(checks), "failing": sum(1 for k in checks if k.state in ("critical", "warning")),
                       "last_check_at": max(runs).isoformat() if runs else None},
            "alerts": {"open": sum(r.n for r in inc), "critical": sum(r.n for r in inc if r.severity == "critical")},
            "pending_approvals": int(pending or 0), "failed_jobs_24h": int(failed or 0),
            "versions": versions, "update_available": any(v["update_available"] for v in versions),
            "users": {**users, "known": bool(known), "complete": unknown == 0 or not deps,
                      "as_of": datetime.fromtimestamp(seen_at, timezone.utc).isoformat() if seen_at else None}}


def _audit_read(ctx: ConsoleTenantCtx, where: str, dirs: list[dict]) -> None:
    """Review 9 I2: a live read of a tenant's directories is audited. Ids and counts only, never a name, address or group."""
    audit.append(ctx.db, "tenant.directory_read", actor_id=ctx.user.id, actor_name=ctx.user.username, ip=ctx.ip, resource="customer",
                 resource_id=ctx.customer_id, details={"where": where, "tenant_id": ctx.customer_id, "platform_admin_id": str(ctx.user.id),
                                                      "directories": [{"deployment": x["deployment"], "available": x["available"],
                                                                       "people": len(x["people"])} for x in dirs]})
    ctx.db.commit()


def control_center(db, rt, user: User, live: bool, ip: str | None = None) -> dict:
    from . import tenancy_mode
    from .deploy.catalog import get_catalog
    try:
        cat = get_catalog().version
    except Exception:   # noqa: BLE001 - a broken catalogue must not hide the tenants; versions then show without a comparison
        cat = None
    rows = db.execute(text(f"SELECT * FROM customers WHERE {tscope.clause(db, 'id')} ORDER BY name")).all()
    out = []
    for c in rows:
        live_fn, read = None, []
        if live:
            ctx = ConsoleTenantCtx(db, rt, user, c, ip)
            live_fn = (lambda d, ctx=ctx: read.append(_people(ctx, d)) or read[-1])
        out.append(tenant_row(db, c, cat, live_fn))
        if live and read:
            _audit_read(ctx, "control_center", read)
    tot = {"tenants": len(out), "deployments": sum(t["deployments"]["total"] for t in out),
           "unhealthy": sum(1 for t in out if t["health"]["status"] in ("critical", "warning")),
           "alerts": sum(t["alerts"]["open"] for t in out), "pending_approvals": sum(t["pending_approvals"] for t in out),
           "updates": sum(1 for t in out if t["update_available"]), "users": sum(t["users"]["active"] for t in out)}
    return {"mode": tenancy_mode.get(db), "catalog_version": cat, "totals": tot, "tenants": out,
            "checked_at": datetime.now(timezone.utc).isoformat()}


# ------------------------------------------------------------------------------------------------------------------------- routes
def mount(app: FastAPI) -> None:
    @app.get(f"{API}/control-center")
    def control(request: Request, users: bool = False, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        if users and RANK[user.role] < RANK["admin"]:
            raise HTTPException(403, "reading the tenants' directories needs the admin role")
        return control_center(db, request.app.state.rt, user, users, client_ip(request))

    @app.post(f"{API}/tenants/{{tenant_id}}/switch")
    def switch_in(tenant_id: UUID, request: Request, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        audit.append(db, "tenant.switch_in", actor_id=user.id, actor_name=user.username, ip=ctx.ip, resource="customer", resource_id=ctx.customer_id,
                     details={"acting_in_tenant": ctx.acting(), "read_only": ctx.read_only_reason is not None})
        db.commit()
        return summary(ctx)

    @app.post(f"{API}/tenants/{{tenant_id}}/switch/exit")
    def switch_out(tenant_id: UUID, request: Request, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        audit.append(db, "tenant.switch_out", actor_id=user.id, actor_name=user.username, ip=ctx.ip, resource="customer", resource_id=ctx.customer_id,
                     details={"acting_in_tenant": ctx.acting()})
        db.commit()
        return {"ok": True}

    @app.get(f"{API}/tenants/{{tenant_id}}/admin")
    def ctx_summary(tenant_id: UUID, request: Request, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        return summary(_ctx(request, tenant_id, user, db))

    @app.get(f"{API}/tenants/{{tenant_id}}/admin/users")
    def ctx_users(tenant_id: UUID, request: Request, user: User = Depends(require("admin")), db: Session = Depends(get_db)):
        """The tenant's people, per deployment, read live from each directory (admin, like the deployment's People panel). No password."""
        ctx = _ctx(request, tenant_id, user, db)
        dirs = [_people(ctx, d) for d in ctx.deployments if d.status not in ("planned",)]
        _audit_read(ctx, "tenant_admin_users", dirs)
        return {"directories": dirs, "can_change": ctx.can_change, "read_only_reason": ctx.read_only_reason}

    @app.get(f"{API}/tenants/{{tenant_id}}/admin/requests")
    def ctx_requests(tenant_id: UUID, request: Request, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        return requests_view(_ctx(request, tenant_id, user, db))

    @app.post(f"{API}/tenants/{{tenant_id}}/admin/users", status_code=202)
    def ctx_person_set(tenant_id: UUID, b: PersonSet, request: Request, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        d = ctx.deployment(b.deployment)
        if ctx.read_only_reason:
            raise HTTPException(409, ctx.read_only_reason + " Nothing was changed.")
        cur = _current(ctx, d, b.username)
        if cur and cur.get("system"):
            raise HTTPException(409, "This is the deployment's own administrator account: its password is managed under the deployment's apps.")
        # making an administrator, or changing an administrator's password, is a credential takeover risk: HIGH (ADR-0021 §3)
        privileged = b.role == "admin" or cur is False or (cur is not None and cur.get("role") == "admin")
        what = "Change" if cur else "Add"
        return _submit(ctx, "user.set", "directory.account.set",
                       {"deployment": d.slug, "username": b.username, "password": b.password.get_secret_value(), "role": b.role,
                        **({"display_name": b.display_name} if b.display_name else {})},
                       f"{what} {b.username} ({'administrator' if b.role == 'admin' else 'user'})", b.username, "high" if privileged else None)

    @app.post(f"{API}/tenants/{{tenant_id}}/admin/users/lock", status_code=202)
    def ctx_person_lock(tenant_id: UUID, b: PersonLock, request: Request, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        d = ctx.deployment(b.deployment)
        return _submit(ctx, "user.lock" if b.locked else "user.unlock", "directory.account.lock",
                       {"deployment": d.slug, "username": b.username, "locked": b.locked},
                       f"{'Lock' if b.locked else 'Unlock'} {b.username}", b.username, None)

    @app.post(f"{API}/tenants/{{tenant_id}}/admin/users/delete", status_code=202)
    def ctx_person_delete(tenant_id: UUID, b: PersonDelete, request: Request, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        d = ctx.deployment(b.deployment)
        return _submit(ctx, "user.delete", "directory.account.delete", {"deployment": d.slug, "username": b.username},
                       f"Delete {b.username}", b.username, None)

    # ---- groups and branding of a tenant's deployment (roadmap P4.2): the same typed actions as the deployment page, submitted in the
    # tenant context so the tenant's administrators see them in their Requests list as made by this platform admin
    @app.post(f"{API}/tenants/{{tenant_id}}/admin/directory", status_code=202)
    def ctx_directory(tenant_id: UUID, b: DirectoryChange, request: Request, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        ctx = _ctx(request, tenant_id, user, db)
        dep = b.params.get("deployment")
        d = ctx.deployment(dep if isinstance(dep, str) else "")
        name = str(b.params.get("name") or "")[:64]
        kind, text_ = CTX_DIRECTORY[b.action]
        return _submit(ctx, kind, b.action, {**b.params, "deployment": d.slug}, text_.format(name=name, deployment=d.slug), name or None, None)


# action -> (tenant_requests kind, summary shown in the tenant's Requests list)
CTX_DIRECTORY = {"directory.group.create": ("group.create", "Create the group {name}"),
                 "directory.group.update": ("group.update", "Change the group {name}"),
                 "directory.group.delete": ("group.delete", "Delete the group {name}"),
                 "directory.group.set_members": ("group.members", "Change the members of {name}"),
                 "directory.group.set_mail": ("group.mail", "Change the mail address of {name}"),
                 "directory.branding.set": ("branding.set", "Change the colour and logo of {deployment}")}


class DirectoryChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["directory.group.create", "directory.group.update", "directory.group.delete", "directory.group.set_members",
                    "directory.group.set_mail", "directory.branding.set"]
    params: dict
