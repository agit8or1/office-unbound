"""Database side of the network model (tables network_endpoints / network_assignments, migration 0022v). Reads are plain functions; every
write happens inside an approved job (ics/network/actions.py) except `allocate`, which the ensure job calls under a row lock."""
from __future__ import annotations

import ipaddress
import json

from sqlalchemy import text

from ..deploy import netmodel
from .model import EndpointNetwork, next_allocation, to_netmodel

PLANNABLE = ("ready", "drift")   # the address of a drifted VNet does not change: planning keeps working while the drift is repaired


def endpoint_row(db, name: str | None = None, endpoint_id: str | None = None):
    if name is not None:
        return db.execute(text("SELECT id, name, customer_id, allowed_networks FROM endpoints WHERE name = :n AND detached_at IS NULL"), {"n": name}).first()
    return db.execute(text("SELECT id, name, customer_id, allowed_networks FROM endpoints WHERE id = CAST(:i AS uuid) AND detached_at IS NULL"),
                      {"i": str(endpoint_id)}).first()


def settings(db, endpoint_id) -> EndpointNetwork | None:
    r = db.execute(text("SELECT zone, host(supernet) || '/' || masklen(supernet) AS supernet, bootstrap_bridge, flows, enforce "
                        "FROM network_endpoints WHERE endpoint_id = CAST(:e AS uuid)"), {"e": str(endpoint_id)}).first()
    if r is None:
        return None
    return EndpointNetwork.model_validate({"zone": r.zone, "supernet": r.supernet, "bootstrap_bridge": r.bootstrap_bridge, "enforce": r.enforce,
                                           "flows": r.flows}, context={"stored": True})


def save_settings(db, endpoint_id, net: EndpointNetwork, actor: str) -> None:
    db.execute(text(
        "INSERT INTO network_endpoints (endpoint_id, zone, supernet, bootstrap_bridge, flows, enforce, updated_by) "
        "VALUES (CAST(:e AS uuid), :z, CAST(:s AS cidr), :b, CAST(:f AS jsonb), :en, :u) "
        "ON CONFLICT (endpoint_id) DO UPDATE SET zone = EXCLUDED.zone, supernet = EXCLUDED.supernet, bootstrap_bridge = EXCLUDED.bootstrap_bridge, "
        "flows = EXCLUDED.flows, enforce = EXCLUDED.enforce, updated_by = EXCLUDED.updated_by, updated_at = now()"),
        {"e": str(endpoint_id), "z": net.zone, "s": net.supernet, "b": net.bootstrap_bridge, "f": json.dumps(net.flows.model_dump(mode="json"), sort_keys=True),
         "en": net.enforce, "u": actor})


def _row(r) -> dict:
    return {"id": str(r.id), "endpoint_id": str(r.endpoint_id), "customer": r.customer, "zone": r.zone, "vnet": r.vnet, "subnet": str(r.subnet),
            "gateway": str(r.gateway), "state": r.state, "last_applied": r.last_applied, "last_drift": r.last_drift,
            "last_verified_at": r.last_verified_at.isoformat() if r.last_verified_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None, "updated_at": r.updated_at.isoformat() if r.updated_at else None}


def assignments(db, endpoint_id=None, customer: str | None = None, states: tuple[str, ...] | None = None) -> list[dict]:
    q, p = ["SELECT * FROM network_assignments WHERE true"], {}
    if endpoint_id is not None:
        q.append("AND endpoint_id = CAST(:e AS uuid)")
        p["e"] = str(endpoint_id)
    if customer is not None:
        q.append("AND customer = :c")
        p["c"] = customer
    if states:
        q.append("AND state = ANY(:st)")
        p["st"] = list(states)
    q.append("ORDER BY endpoint_id, vnet")
    return [_row(r) for r in db.execute(text(" ".join(q)), p).all()]


def assignment(db, endpoint_id, customer: str) -> dict | None:
    rows = assignments(db, endpoint_id, customer)
    return rows[0] if rows else None


def allocate(db, endpoint_id, customer: str) -> tuple[dict, bool]:
    """The customer's assignment on the endpoint, allocated deterministically when missing. Serialised by locking the endpoint's network row
    (two concurrent ensures can never take the same VNet or subnet; the UNIQUE constraints are the second line). -> (row, created)."""
    net_row = db.execute(text("SELECT endpoint_id FROM network_endpoints WHERE endpoint_id = CAST(:e AS uuid) FOR UPDATE"), {"e": str(endpoint_id)}).first()
    if net_row is None:
        raise LookupError("the endpoint has no network settings (network.endpoint.configure first)")
    cur = assignment(db, endpoint_id, customer)
    if cur is not None:
        return cur, False
    net = settings(db, endpoint_id)
    taken = assignments(db, endpoint_id)
    a = next_allocation(net.supernet, {r["vnet"] for r in taken}, {r["subnet"] for r in taken}, net.flows.service_networks())
    r = db.execute(text("INSERT INTO network_assignments (endpoint_id, customer, zone, vnet, subnet, gateway) "
                        "VALUES (CAST(:e AS uuid), :c, :z, :v, CAST(:s AS cidr), CAST(:g AS inet)) RETURNING *"),
                   {"e": str(endpoint_id), "c": customer, "z": net.zone, "v": a.vnet, "s": a.subnet, "g": a.gateway}).first()
    return _row(r), True


def set_state(db, assignment_id: str, state: str, *, applied: dict | None = None, drift: dict | None = None, verified: bool = False) -> None:
    sets, p = ["state = :s", "updated_at = now()"], {"i": assignment_id, "s": state}
    if applied is not None:
        sets.append("last_applied = CAST(:a AS jsonb)")
        p["a"] = json.dumps(applied, sort_keys=True, default=str)
    if drift is not None:
        sets.append("last_drift = CAST(:d AS jsonb)")
        p["d"] = json.dumps(drift, sort_keys=True, default=str)
    if verified:
        sets.append("last_verified_at = now()")
    db.execute(text(f"UPDATE network_assignments SET {', '.join(sets)} WHERE id = CAST(:i AS uuid)"), p)  # noqa: S608


def record_privileges(db, endpoint_id, result: dict) -> None:
    db.execute(text("UPDATE network_endpoints SET last_privileges = CAST(:p AS jsonb), last_privileges_at = now() WHERE endpoint_id = CAST(:e AS uuid)"),
               {"p": json.dumps(result, sort_keys=True, default=str), "e": str(endpoint_id)})


def planner(db, endpoint_name: str) -> tuple[netmodel.NetworkModel, EndpointNetwork] | None:
    """The planner's NetworkModel for one endpoint from the DB (plannable assignments), or None when the endpoint does not use the DB model."""
    ep = endpoint_row(db, name=endpoint_name)
    if ep is None:
        return None
    net = settings(db, ep.id)
    if net is None:
        return None
    rows = assignments(db, ep.id, states=PLANNABLE)
    return to_netmodel(endpoint_name, net, rows), net


def import_file_model(db, model: netmodel.NetworkModel, endpoint_name: str, net: EndpointNetwork) -> list[dict]:
    """Seed: the assignments of the OU_NETWORK_MODEL file for one endpoint become DB rows in state `allocated` (ensure makes them ready).
    Existing rows are never overwritten; a conflicting one is reported."""
    ep = endpoint_row(db, name=endpoint_name)
    if ep is None:
        raise LookupError("endpoint not found")
    out = []
    sn = ipaddress.IPv4Network(net.supernet)
    for a in model.assignments:
        if a.endpoint != endpoint_name:
            continue
        cur = assignment(db, ep.id, a.customer_id)
        if cur is not None:
            out.append({"customer": a.customer_id, "result": "exists" if (cur["vnet"], cur["subnet"]) == (a.vnet, a.subnet) else "conflict"})
            continue
        from .model import VNET_RE
        if not VNET_RE.fullmatch(a.vnet):
            out.append({"customer": a.customer_id, "result": "vnet name must be ouc<NN>"})
            continue
        if not ipaddress.IPv4Network(a.subnet).subnet_of(sn) or a.zone != net.zone:
            out.append({"customer": a.customer_id, "result": "outside the endpoint's zone / address pool"})
            continue
        db.execute(text("INSERT INTO network_assignments (endpoint_id, customer, zone, vnet, subnet, gateway) "
                        "VALUES (CAST(:e AS uuid), :c, :z, :v, CAST(:s AS cidr), CAST(:g AS inet))"),
                   {"e": str(ep.id), "c": a.customer_id, "z": a.zone, "v": a.vnet, "s": a.subnet, "g": a.gateway})
        out.append({"customer": a.customer_id, "result": "imported"})
    return out
