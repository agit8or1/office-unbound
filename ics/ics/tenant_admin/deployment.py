"""Organization Admin for a deployment the ICS created: the deployed portal's admin area (owner: "create tenant admin accounts from the console;
those accounts can login and do admin functions").

Same two proofs as service.py, with both trust anchors DERIVED from the deployment instead of configured by hand:
  * the portal's credential `tdk_<deployment id>.<secret>` (configure.portal_key; a per-deployment secret, vault-encrypted, wiped with the
    deployment). It names the deployment and nothing else; compared in constant time.
  * the administrator's own Keycloak access token, verified against the realm signing key the ICS generated for that deployment
    (configure.realm_key: the key Keycloak imported), issuer = https://<auth name of the applied plan>/realms/ou, azp = ou-portal, realm role
    org-admin (the LDAP group org-admin that directory.account.set gives an administrator, mapped to a realm role). No JWKS fetch: the ICS
    need not reach the deployment's Keycloak at all.

Reads (who am I, people, apps, groups, domain) come live from the deployment's directory through its agent (deploy/accounts.people).

Changes to PEOPLE (roadmap P4.2): add, lock / unlock and delete become the deployment's own typed actions directory.account.set / .lock / .delete
(actions.create_plan: the same validation, live risk floor, approval, durable job and hash-chained audit as from the console). They are
requested by a per-deployment principal: an ICS users row that is never enrolled (cannot log in), scoped to exactly the deployment's customer
(created on the first change, `tenant-dep-<id>-req` / `-appr`; disabling it in the console stops every change from that portal). The
deployment is never taken from the request: every plan names ctx.slug, the deployment the portal key proves. On every change the signed-in
administrator is re-checked LIVE in the deployment's directory (exists, not locked, still in org-admin), the equivalent of service.py's
Keycloak re-check without the ICS reaching the deployment's Keycloak.
Approval: an everyday change (normal risk: add a regular user, lock or unlock a regular user) is approved by the organisation's own authority
(plans.tenant_required, approved by the -appr principal), like a bound customer's default self_service_auto. Anything high risk (delete,
touching an administrator, an unreadable directory) and anything the customer's policy sends to its own approval or extra approvers waits
for the service provider in the ICS console (approval_mode msp) under the normal ICS rules. Not offered here: making administrators, apps per
person, password/2-step resets, aliases, shared mailboxes, quotas, groups, branding (they answer 409, see CHANGES)."""
from __future__ import annotations

import hmac
import re
import uuid
from typing import Callable

from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException, Request
from pydantic import ValidationError
from sqlalchemy import text

from .. import actions, audit, auth
from ..deploy import appaccess, configure
from . import jwtv

KEY_RE = re.compile(r"^tdk_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})$")
CHANGES_LATER = ("This change is made by your service provider for now. Nothing was changed.")
SELF_SERVICE_AUTO = True   # normal-risk people changes are approved by the organisation's own administrator (high risk always waits for the MSP)
APP_GROUPS = {"mail": configure.MAIL_GROUP, "files": "opencloudUser"}
FILES_GROUPS = {"opencloudUser", "opencloudAdmin", "opencloudSpaceAdmin"}
HOOKS = {"people": None}   # replaced in tests; None = deploy.accounts.people (agent cfg.ldap_list)


class DeploymentCtx:
    """What an authenticated request of a deployed portal may see: its deployment, the applied plan, the signed-in administrator."""

    kind = "deployment"

    def __init__(self, db, rt, d, plan: dict, ip):
        self.db, self.rt, self.d, self.plan, self.ip = db, rt, d, plan, ip
        self.slug = d.slug
        self.domain = configure.scope(plan, None)["domain"]
        self.sub = self.username = self.name = None
        self.roles: set = set()

    @property
    def issuer(self) -> str:
        return f"https://{configure.fq(self.plan, None, 'auth')}/realms/{configure.REALM}"

    def apps(self) -> dict[str, str]:
        """app -> directory group, only for the apps this deployment has."""
        out = {}
        if configure.vm_of(self.plan, "groupware", None):
            out["mail"] = APP_GROUPS["mail"]
        if configure.vm_of(self.plan, "files", None):
            out["files"] = APP_GROUPS["files"]
        return out

    def identity_details(self) -> dict:
        return {"tenant_user_sub": self.sub, "tenant_user": self.username, "deployment": self.slug, "realm": configure.REALM}


def _pinned_key(rt, db, dep_id: str):
    """The public half of the realm signing key the ICS made (never created here: a deployment without one has no realm to trust)."""
    pem = appaccess._secret_if_present(rt, db, dep_id, configure.sname(None, "realm-signing-key"))
    if pem is None:
        return None
    return serialization.load_pem_private_key(pem.encode(), password=None).public_key()


def authenticate(db, rt, request: Request, key: str, *, need_user: bool = True, mutating: bool = False) -> DeploymentCtx:
    from . import service
    m = KEY_RE.match(key)
    d = None
    if m:
        d = db.execute(text("SELECT * FROM deployments WHERE id = :i AND status NOT IN ('destroyed', 'destroying')"),
                       {"i": str(uuid.UUID(m.group(1)))}).first()
    want = appaccess._secret_if_present(rt, db, str(d.id), configure.PORTAL_ICS_KEY) if d is not None else None
    if want is None or not hmac.compare_digest(want.encode(), m.group(2).encode()):
        service._fail_unauth(db, request)   # same throttle and summary as a bad customer credential (no audit row per attempt)
    plan = appaccess._applied_plan(db, d)
    if plan is None or configure.vm_of(plan, "identity", None) is None:
        raise HTTPException(503, "the organization's sign-in service is not set up yet")
    ctx = DeploymentCtx(db, rt, d, plan, auth.client_ip(request))
    if not need_user:
        return ctx
    pub = _pinned_key(rt, db, str(d.id))
    if pub is None:
        raise HTTPException(503, "the organization's sign-in service is not set up yet")
    try:
        claims = jwtv.verify(request.headers.get("x-ou-user-token", ""), None, issuer=ctx.issuer, client_id=configure.PORTAL_CLIENT, pinned=pub)
    except jwtv.TokenError as e:
        service._fail(db, request, "bad_user_token", 401, detail=str(e), deployment=d.slug)
    roles = jwtv.realm_roles(claims)
    if configure.ORG_ADMIN_GROUP not in roles:
        service._fail(db, request, "missing_org_admin_role", 403, sub=claims["sub"], deployment=d.slug)
    ctx.sub, ctx.roles = claims["sub"], roles
    ctx.username = str(claims.get("preferred_username") or claims["sub"])[:64]
    ctx.name = str(claims.get("name") or ctx.username)[:100]
    if mutating:
        # the stack model re-checks the admin live in Keycloak; here the directory is the source of the org-admin group (fail closed)
        me_ = next((p for p in _people(ctx) if p.get("username") == ctx.username), None)
        if me_ is None or me_.get("locked") or configure.ORG_ADMIN_GROUP not in (me_.get("groups") or []):
            service._fail(db, request, "admin_no_longer_valid", 403, sub=ctx.sub, deployment=d.slug)
    return ctx


# ---- reads ---------------------------------------------------------------------------------------------------------------------
def _people(ctx: DeploymentCtx) -> list[dict]:
    from ..agentclient import AgentError
    from ..gateway import GatewayError
    from ..deploy import accounts
    fn = HOOKS["people"] or accounts.people
    try:
        return fn(ctx.rt, ctx.db, ctx.slug)["people"]
    except (GatewayError, AgentError):
        raise HTTPException(503, "The directory of your organization could not be reached. Please try again in a minute.") from None


def user_view(ctx: DeploymentCtx, p: dict) -> dict:
    g = set(p.get("groups") or [])
    apps = ctx.apps()
    return {"uid": p["username"], "display_name": p.get("name") or p["username"], "mail": p.get("email") or "",
            "state": "disabled" if p.get("locked") else "active", "groups": sorted(x for x in g if x in set(apps.values())),
            "apps": {a: (bool(g & FILES_GROUPS) if a == "files" else grp in g) for a, grp in apps.items()},
            "administrator": configure.ORG_ADMIN_GROUP in g, "created_at": None, "disabled_at": None, "is_you": p["username"] == ctx.username,
            "history": [], "system": bool(p.get("system")), "offers": offers(ctx, p)}


def _protected() -> str:
    from ..deploy import accounts
    return accounts.PROTECTED


def offers(ctx: DeploymentCtx, p: dict) -> list[str]:
    """The portal's person actions for this person (keys of the portal's ACTIONS). Never on yourself or the deployment's own administrator."""
    if p.get("system") or p.get("username") in (ctx.username, _protected()):
        return []
    if p.get("locked"):
        return [x for x, op in (("enable", "user.enable"), ("delete", "user.delete")) if op in CHANGES]
    return ["disable"] if "user.disable" in CHANGES else []


def users(ctx: DeploymentCtx) -> list[dict]:
    return sorted((user_view(ctx, p) for p in _people(ctx) if p.get("username")), key=lambda u: (u["display_name"].lower(), u["uid"]))


def user(ctx: DeploymentCtx, uid: str) -> dict:
    for u in users(ctx):
        if u["uid"] == uid:
            return u
    raise HTTPException(404, "user not found")


def me(ctx: DeploymentCtx) -> dict:
    counts: dict[str, int] = {}
    for u in users(ctx):
        counts[u["state"]] = counts.get(u["state"], 0) + 1
    return {"customer": ctx.domain, "user": {"sub": ctx.sub, "username": ctx.username, "name": ctx.name}, "domain": ctx.domain, "users": counts,
            "policy": {"self_service_auto": SELF_SERVICE_AUTO, "destructive_approval": "msp"}, "pending": 0,
            "planned": ["Making administrators, choosing apps per person and password resets (for now your service provider does this)"],
            "features": {"aliases": "user.aliases" in CHANGES, "shared": "shared.create" in CHANGES, "mail_quota": "quota.mail" in CHANGES,
                         "files_quota": "quota.files" in CHANGES, "people": people_features()}}


def people_features() -> dict:
    """What the portal offers for people (the portal shows only these). create = "password": the administrator sets the first password
    (directory.account.set needs one; there is no one-time sign-up link on a deployment yet)."""
    return {"create": "password" if "user.create" in CHANGES else None, "lock": "user.disable" in CHANGES,
            "delete": "user.delete" in CHANGES, "apps": "user.groups" in CHANGES, "reset": "user.reset" in CHANGES}


def branding(ctx: DeploymentCtx) -> dict:
    """The deployment's own branding (deploy/branding.py, set from the console with directory.branding.set; roadmap P4.2)."""
    apps = ctx.apps()
    from .service import APP_LABELS
    from ..deploy import branding as dbrand
    b = dbrand.get(ctx.db, ctx.d.id)
    return {"display_name": ctx.domain, "accent": b["accent"], "has_logo": b["has_logo"], "apps": {a: True for a in apps},
            "app_labels": {a: APP_LABELS.get(a, a) for a in apps}}


def logo(ctx: DeploymentCtx) -> tuple[bytes, str] | None:
    from ..deploy import branding as dbrand
    return dbrand.logo(ctx.db, ctx.d.id)


def apps_view(ctx: DeploymentCtx) -> dict:
    from .service import APP_LABELS
    return {"apps": {a: {"label": APP_LABELS.get(a, a), "enabled": True, "group": g} for a, g in ctx.apps().items()}}


def groups(ctx: DeploymentCtx) -> list[dict]:
    from .service import APP_LABELS
    people = _people(ctx)
    return [{"name": g, "label": APP_LABELS.get(a, a), "members": sum(1 for p in people if g in (p.get("groups") or []) and not p.get("locked"))}
            for a, g in ctx.apps().items()]


def domains(ctx: DeploymentCtx, check: bool) -> dict:
    from . import dnscheck, service
    out = {"domains": [{"name": ctx.domain, "primary": True}], "managed_by": "Your service provider adds or removes domains."}
    if check:
        mail = configure.fq(ctx.plan, None, "mail") if configure.vm_of(ctx.plan, "groupware", None) else None
        dk = configure.dkim_record(ctx.rt, str(ctx.d.id), ctx.domain) if mail else None   # None until the mail server's configuration made the key
        out["dns"] = {ctx.domain: dnscheck.check_domain(ctx.domain, mail, configure.DKIM_SELECTOR, resolver=service.HOOKS.get("dns", dnscheck.query),
                                                            dkim_available=dk is not None, dkim_value=dk and dk["value"])}
    return out


def requests(ctx: DeploymentCtx, plan_id=None, limit: int = 100) -> list[dict]:
    """The changes requested for this deployment's directory (today: by platform admins acting in the tenant from the console, ADR-0021
    §3), so the organisation's own administrators see who did what. Read-only here: they are decided by the ICS approval, never here."""
    from .service import _state
    rows = ctx.db.execute(text(
        "SELECT t.*, p.status AS plan_status, p.risk, j.status AS job_status, j.error AS job_error "
        "FROM tenant_requests t JOIN plans p ON p.id = t.plan_id LEFT JOIN jobs j ON j.plan_id = p.id "
        "JOIN customers c ON c.id = t.customer_id "
        "WHERE (c.slug = :cs OR CAST(c.id AS text) = :cs) AND p.params->>'deployment' = :d "
        "AND (CAST(:p AS text) IS NULL OR t.plan_id = CAST(:p AS uuid)) ORDER BY t.created_at DESC LIMIT :n"),
        {"cs": ctx.d.customer_id, "d": ctx.slug, "p": str(plan_id) if plan_id else None, "n": limit}).all()
    out = []
    for r in rows:
        code, label = _state(r)
        who = r.requester_name
        if who.startswith("platform:"):
            who = f"{who[len('platform:'):]} (your service provider)"
        out.append({"id": str(r.plan_id), "kind": r.kind, "target_uid": r.target_uid, "summary": r.summary, "state": code,
                    "state_label": label, "approval_mode": r.approval_mode, "requested_by": who, "requested_by_sub": None, "decided_by": None,
                    "created_at": r.created_at.isoformat(), "risk": r.risk, "can_decide": False,
                    "error": (r.job_error or {}).get("message") if r.job_status == "failed" else None})
    return out


def not_here() -> HTTPException:
    return HTTPException(404, "This is not available for your organization yet.")


# ---- changes (people) -----------------------------------------------------------------------------------------------------------
def _customer(ctx: DeploymentCtx):
    """The deployment's customer row (deployments.customer_id holds the customer's slug; a legacy UUID value still resolves)."""
    c = ctx.db.execute(text("SELECT * FROM customers WHERE slug = :s OR CAST(id AS text) = :s ORDER BY (slug = :s) DESC LIMIT 1"),
                       {"s": ctx.d.customer_id}).first()
    if c is None:
        raise HTTPException(503, "Your organization is not linked to a customer record yet. Ask your service provider. Nothing was changed.")
    if c.disabled_at is not None:
        raise HTTPException(409, "Your organization is disabled: nothing can be changed. Nothing was changed.")
    if c.provisioning_mode == "monitoring_only":
        raise HTTPException(409, "Changes are turned off for your organization by your service provider. Nothing was changed.")
    return c


PRINCIPAL_ROLES = {"req": "admin", "appr": "approver"}   # directory.account.* is admin-only in the catalogue; neither can ever log in


def principal(ctx: DeploymentCtx, cust, which: str) -> auth.User:
    """The deployment's requesting (req) / approving (appr) principal, created on first use. Refused unless it is still exactly what was
    made: never enrolled, not disabled, the expected role and scoped to this one customer only (the MSP switches a portal's changes off
    by disabling its principal)."""
    db = ctx.db
    name = f"tenant-dep-{uuid.UUID(str(ctx.d.id)).hex[:20]}-{which}"
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:n))"), {"n": name})
    row = db.execute(text("SELECT * FROM users WHERE username = :u"), {"u": name}).first()
    if row is None:
        uid = auth.create_invite(db, ctx.rt, name, PRINCIPAL_ROLES[which], created_by=None, actor="tenant-api", commit=False,
                                 extra={"tenant_principal_for": str(cust.id), "deployment": ctx.slug, "deployment_id": str(ctx.d.id)})
        db.execute(text("UPDATE users SET all_customers = false WHERE id = :i"), {"i": uid})
        db.execute(text("INSERT INTO operator_customers (user_id, customer_id) VALUES (:u, :c)"), {"u": uid, "c": str(cust.id)})
        row = db.execute(text("SELECT * FROM users WHERE id = :i"), {"i": uid}).first()
    scope = {str(r.customer_id) for r in db.execute(text("SELECT customer_id FROM operator_customers WHERE user_id = :i"), {"i": str(row.id)}).all()}
    if row.enrolled or row.disabled or row.all_customers or row.role != PRINCIPAL_ROLES[which] or scope != {str(cust.id)}:
        db.rollback()
        raise HTTPException(409, "Changes from this portal are switched off by your service provider. Nothing was changed.")
    u = auth.User(row)
    u.customer_ids = frozenset({str(cust.id)})
    return u


def submit(ctx: DeploymentCtx, kind: str, action: str, params: dict, summary: str, target: str | None) -> dict:
    """One change as the deployment's own typed action. The deployment is always ctx.slug (the one the portal key proves)."""
    from . import service
    db, rt = ctx.db, ctx.rt
    cust = _customer(ctx)
    req = principal(ctx, cust, "req")
    acting = {"tenant_id": str(cust.id), "tenant": cust.name, "org_admin": ctx.username, "org_admin_sub": ctx.sub, "via": "deployment_portal",
              "deployment": ctx.slug}
    try:
        res = actions.create_plan(db, rt, req, actions.ActionType(action), {**params, "deployment": ctx.slug}, ctx.ip, commit=False,
                                  context={"acting_in_tenant": acting})
    except ValidationError as e:
        db.rollback()
        raise HTTPException(422, "Please check the details: " + "; ".join(f"{x['loc'][-1]} {x['msg']}" for x in e.errors()[:3])) from None
    except actions.PlanError as e:
        db.rollback()
        raise HTTPException(e.status if e.status in (403, 404, 409, 422) else 422, e.msg) from None
    pid = res["plan_id"]
    auto = (SELF_SERVICE_AUTO and res["risk"] != "high" and res["status"] == "pending_approval" and not res.get("customer_approval_required")
            and not res.get("extra_approvals"))
    mode = "auto" if auto else "msp"
    if auto:   # the organisation's authority supplies the tier approval (actions.needed_approvals); high risk keeps the ICS rules
        db.execute(text("UPDATE plans SET tenant_required = 1 WHERE id = :i"), {"i": pid})
    db.execute(text("INSERT INTO tenant_requests (plan_id, customer_id, kind, target_uid, summary, requester_sub, requester_name, approval_mode) "
                    "VALUES (:p, :c, :k, :t, :s, :sub, :n, :m)"),
               {"p": pid, "c": str(cust.id), "k": kind, "t": target, "s": summary[:200], "sub": ctx.sub, "n": ctx.username, "m": mode})
    audit.append(db, "tenant.request", actor_name=f"tenant:{ctx.username}", ip=ctx.ip, resource="plan", resource_id=pid,
                 details={"kind": kind, "action": action, "target_uid": target, "approval_mode": mode, "risk": res["risk"],
                          "acting_in_tenant": acting, **ctx.identity_details()})
    job = None
    if auto:
        job = service._insert_approval(db, rt, pid, principal(ctx, cust, "appr"), ctx.ip)
        audit.append(db, "tenant.auto_approved", actor_name=f"tenant:{ctx.username}", ip=ctx.ip, resource="plan", resource_id=pid,
                     details={"policy": "self_service_auto", **ctx.identity_details()})
    db.commit()
    return {"id": pid, "state": "working" if job else "waiting_msp", "approval_mode": mode, "risk": res["risk"]}


def _person(ctx: DeploymentCtx, uid: str) -> dict:
    p = next((x for x in _people(ctx) if x.get("username") == uid), None)
    if p is None:
        raise HTTPException(404, "user not found")
    if p.get("system") or uid == _protected():
        raise HTTPException(409, "This is your organization's built-in administrator account. It is managed by your service provider. "
                                 "Nothing was changed.")
    return p


def _not_you(ctx: DeploymentCtx, uid: str, what: str) -> None:
    if uid == ctx.username:
        raise HTTPException(409, f"You cannot {what} your own account. Ask another administrator.")


def create_user(ctx: DeploymentCtx, uid: str, display_name: str, password: str | None = None, **_ignored) -> dict:
    """A new REGULAR person (every app of the deployment, like the console's People panel). Never changes an existing account: the same
    action would replace that person's password and role."""
    if not password:
        raise HTTPException(422, "Please choose a first password for the new person (8 to 128 letters, digits, - or _).")
    if any(x.get("username") == uid for x in _people(ctx)):
        raise HTTPException(409, f"{uid} already exists in your organization. Nothing was changed.")
    return submit(ctx, "user.set", "directory.account.set", {"username": uid, "password": password, "role": "user", "display_name": display_name},
                  f"Add {display_name} ({uid})", uid)


def set_locked(ctx: DeploymentCtx, uid: str, locked: bool) -> dict:
    if locked:
        _not_you(ctx, uid, "disable")
    _person(ctx, uid)
    return submit(ctx, "user.lock" if locked else "user.unlock", "directory.account.lock", {"username": uid, "locked": locked},
                  f"{'Disable' if locked else 'Re-enable'} {uid}", uid)


def delete_user(ctx: DeploymentCtx, uid: str, **_ignored) -> dict:
    _not_you(ctx, uid, "delete")
    _person(ctx, uid)
    return submit(ctx, "user.delete", "directory.account.delete", {"username": uid}, f"Delete {uid}", uid)


# PLUG-IN POINT for further changes on an ICS-created deployment (aliases, shared mailboxes, quotas, groups, branding): register the
# tenant-API operation here as op -> function(ctx, **route arguments) returning submit()'s answer (build the deployment's own typed action
# through submit(), which fixes the deployment, the principal, the approval mode, tenant_requests and the audit), then switch that route in
# api.py from ctx_stack_write to ctx_write with an `if isinstance(ctx, DeploymentCtx): return dep.change(ctx, "<op>", ...)` dispatch.
# me()["features"], user_view()["offers"] and therefore the portal follow this table. Reads go in the matching GET route (today not_here()).
CHANGES: dict[str, Callable[..., dict]] = {
    "user.create": create_user,
    "user.disable": lambda ctx, uid, **_kw: set_locked(ctx, uid, True),
    "user.enable": lambda ctx, uid, **_kw: set_locked(ctx, uid, False),
    "user.delete": delete_user,
}


def change(ctx: DeploymentCtx, op: str, **kw) -> dict:
    fn = CHANGES.get(op)
    if fn is None:
        raise HTTPException(409, CHANGES_LATER)
    return fn(ctx, **kw)

