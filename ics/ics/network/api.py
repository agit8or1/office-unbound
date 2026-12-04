"""Read-only API of per-customer network isolation (P2.10): Infrastructure > Networks in the console. Every change is a typed plan via POST /plans
(network.endpoint.configure, network.vnet.ensure, network.isolation.verify, deployment.network.move)."""
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..auth import User, get_db, require
from ..tenancy import scope as tscope
from . import actions as netactions
from . import firewall as fw
from . import hostroute, store


class MovePreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revert_seconds: int = Field(default=180, ge=60, le=600)


def register(app: FastAPI, rt, api: str) -> None:
    @app.get(f"{api}/networks")
    def networks(user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        """Endpoints with network settings and every VNet assignment the caller may see (a scoped operator: its customers only; the endpoint
        settings - zone, pool, flows - are MSP infrastructure and shown to all-customer users only)."""
        all_customers = tscope.clause(db, "customer_id") == "TRUE"
        cust = db.execute(text(f"SELECT id::text AS id, slug, name FROM customers WHERE {tscope.clause(db, 'id')}")).all()
        visible = {c.slug: c for c in cust}
        mine = [a for a in store.assignments(db) if a["customer"] in visible]
        used = {a["endpoint_id"] for a in mine}
        eps = []
        for r in db.execute(text("SELECT e.id, e.name, e.allowed_networks, n.zone, host(n.supernet) || '/' || masklen(n.supernet) AS supernet, "
                                 "n.bootstrap_bridge, n.enforce, n.flows, n.last_privileges, n.last_privileges_at, n.updated_at, "
                                 f"({tscope.endpoint_clause(db, 'e.id')}) AS in_scope "
                                 "FROM network_endpoints n JOIN endpoints e ON e.id = n.endpoint_id WHERE e.detached_at IS NULL ORDER BY e.name")).all():
            if not (r.in_scope or str(r.id) in used):   # another customer's cluster: not even its name
                continue
            d = {"endpoint_id": str(r.id), "endpoint": r.name, "zone": r.zone, "enforce": r.enforce}
            if all_customers:
                route = hostroute.check(r.supernet, (r.flows or {}).get("route_via"))
                d.update(supernet=r.supernet, bootstrap_bridge=r.bootstrap_bridge, flows=r.flows, privileges=r.last_privileges,
                         privileges_checked_at=r.last_privileges_at.isoformat() if r.last_privileges_at else None, host_route=route,
                         updated_at=r.updated_at.isoformat() if r.updated_at else None)
            eps.append(d)
        rows = []
        for a in mine:
            ep = next((e for e in eps if e["endpoint_id"] == a["endpoint_id"]), None)
            deps = db.execute(text("SELECT d.slug, d.status, r.plan->'network'->>'vnet' AS vnet FROM deployments d LEFT JOIN deployment_revisions r "
                                   "ON r.deployment_id = d.id AND r.revision = d.current_revision AND r.status = 'applied' "
                                   "WHERE d.customer_id = :c AND d.endpoint_id = CAST(:e AS uuid) AND d.status NOT IN ('destroyed') ORDER BY d.slug"),
                              {"c": a["customer"], "e": a["endpoint_id"]}).all()
            drift = a["last_drift"] or {}
            vn = (drift["vnet"] if isinstance(drift.get("vnet"), dict) else drift) if isinstance(drift, dict) else {}
            ng = drift.get("node_guard") if isinstance(drift, dict) else None
            rows.append({**{k: a[k] for k in ("id", "customer", "zone", "vnet", "subnet", "gateway", "state", "last_verified_at", "updated_at")},
                         "customer_name": visible[a["customer"]].name, "endpoint": ep["endpoint"] if ep else None,
                         "in_sync": vn.get("in_sync") if isinstance(vn, dict) else None,
                         "drift": (_drift_summary(vn) if isinstance(vn, dict) else [])
                         + (["node VNet guard not attested (owner script step 6)"] if isinstance(ng, dict) and not ng.get("ok") else []),
                         "deployments": [{"slug": d.slug, "status": d.status, "on_vnet": d.vnet == a["vnet"]} for d in deps]})
        # tenants with live deployments on a configured cluster but no VNet there yet: what network.vnet.ensure is offered for (all-customer
        # users only, like the endpoint settings; the ensure itself is admin-only and re-checked at plan time)
        candidates = []
        if all_customers and eps:
            have = {(a["endpoint_id"], a["customer"]) for a in mine}
            for r in db.execute(text("SELECT d.customer_id AS customer, CAST(d.endpoint_id AS text) AS endpoint_id, array_agg(d.slug ORDER BY d.slug) AS slugs "
                                     "FROM deployments d WHERE d.status NOT IN ('destroyed') AND d.endpoint_id = ANY(CAST(:e AS uuid[])) "
                                     "GROUP BY d.customer_id, d.endpoint_id ORDER BY d.customer_id"),
                                {"e": [e["endpoint_id"] for e in eps]}).all():
                if (r.endpoint_id, r.customer) in have or r.customer not in visible:
                    continue
                ep = next(e for e in eps if e["endpoint_id"] == r.endpoint_id)
                candidates.append({"customer": r.customer, "customer_name": visible[r.customer].name, "endpoint": ep["endpoint"],
                                   "deployments": list(r.slugs)})
        return {"endpoints": eps, "assignments": rows, "candidates": candidates}

    @app.get(f"{api}/networks/assignments/{{assignment_id}}")
    def assignment(assignment_id: str, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        try:
            a = next((x for x in store.assignments(db) if x["id"] == assignment_id), None)
        except Exception:  # noqa: BLE001  - a malformed id is simply not found
            a = None
        if a is None:
            raise HTTPException(404, "assignment not found")
        c = db.execute(text("SELECT id FROM customers WHERE slug = :s"), {"s": a["customer"]}).first()
        if c is None or not tscope.allowed(user, c.id):
            raise HTTPException(404, "assignment not found")
        net = store.settings(db, a["endpoint_id"])
        rules = fw.rules(a["subnet"], net.flows) if net else []
        if tscope.clause(db, "customer_id") != "TRUE":
            # review 9 L4: a scoped user sees its own VNet, state and drift summary; the rules (service addresses: ICS, repositories,
            # backup, resolvers, edge), the token's privileges, the node guard and the ICS host route are MSP infrastructure, as on /networks
            drift = a["last_drift"] or {}
            vn = (drift["vnet"] if isinstance(drift.get("vnet"), dict) else drift) if isinstance(drift, dict) else {}
            return {**{k: a[k] for k in ("id", "customer", "zone", "vnet", "subnet", "gateway", "state", "last_verified_at", "created_at", "updated_at")},
                    "in_sync": vn.get("in_sync") if isinstance(vn, dict) else None,
                    "drift": (_drift_summary(vn) if isinstance(vn, dict) else [])
                    + (["node VNet guard not attested"] if isinstance(drift, dict) and isinstance(drift.get("node_guard"), dict)
                       and not drift["node_guard"].get("ok") else []),
                    "firewall": {"options": fw.OPTIONS, "rule_count": len(rules), "rules": None}}
        return {**a, "firewall": {"options": fw.OPTIONS, "rules": [{k: r.get(k) for k in ("action", "source", "dest", "proto", "dport", "comment")}
                                                                   for r in rules]}}

    @app.post(f"{api}/deployments/{{slug}}/network/move/preview")
    def move_preview(slug: str, body: MovePreviewIn, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        """Dry run of deployment.network.move: order (gateway last), addresses, downtime, rollback, the plan_hash an approval binds to."""
        d = db.execute(text(f"SELECT 1 FROM deployments WHERE slug = :s AND {tscope.endpoint_clause(db)}"), {"s": slug}).first()
        if d is None:
            raise HTTPException(404, "deployment not found")
        try:
            return netactions.move_preview(db, slug, body.revert_seconds)
        except KeyError:
            raise HTTPException(404, "deployment not found") from None
        except LookupError as e:
            raise HTTPException(409, str(e)[:600]) from None
        except ValueError as e:
            raise HTTPException(422, str(e)[:600]) from None


def _drift_summary(v: dict) -> list[str]:
    out = []
    if not v:
        return out
    if v.get("error"):
        return [f"error: {v['error']}"]
    if v.get("vnet") in ("missing", "other_zone"):
        return [f"vnet {v['vnet']}"]
    if v.get("subnet") not in (None, "ok"):
        out.append(f"subnet {v['subnet']}")
    if v.get("extra_subnets"):
        out.append("extra subnets " + ", ".join(v["extra_subnets"]))
    if v.get("pending"):
        out.append("SDN change pending (not applied)")
    f = v.get("firewall") or {}
    if isinstance(f.get("options"), dict) and not f["options"].get("in_sync", True):
        out.append("firewall options changed")
    r = f.get("rules") if isinstance(f.get("rules"), dict) else {}
    for k in ("missing", "extra", "changed"):
        if r.get(k):
            out.append(f"{len(r[k])} rule(s) {k}")
    if r.get("foreign"):
        out.append(f"{r['foreign']} rule(s) not created by the ICS")
    if r and not r.get("order_ok", True):
        out.append("rule order differs")
    return out
