"""Permission drift runner (periodic, read-only) and the read API for provisioned integrations.

The drift check uses the integration's OWN token(s): GET /access/permissions compared with the stored policy. It never restores or widens
anything: a finding is recorded (audit + endpoint_policy.last_drift) and the correction is a plan (provider.permissions.reconcile) that needs
approval. A 401 from Proxmox is a *token failure* (revoked/expired/disabled) and is reported as such, distinct from the cluster being unreachable.
"""
from __future__ import annotations

import io
import json
import logging
import time
import zipfile
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from ..auth import User, get_db, require
from ..providers.proxmox import provisioning as pp
from ..proxmox import ProxmoxError, ProxmoxHTTPError
from ..runtime import Runtime
from ..tenancy import scope as tscope
from .model import Policy

log = logging.getLogger("ics.provisioning")
API = "/api/v1"
DRIFT_INTERVAL = 6 * 3600
_next: dict[str, float] = {}


def check_endpoint(rt: Runtime, db: Session, ep, st) -> dict:
    """Run one drift check; persist and audit the outcome. Returns the stored report."""
    from ..actions import _new_client
    policy = Policy.model_validate(st.policy)
    d = pp.design_from_stored(policy, st.design)
    report: dict = {"ok": True, "kinds": {}}
    status = "ok"
    try:
        for kind, t in st.tokens.items():
            sec = _secret(rt, ep, kind)
            c = _new_client(rt, ep.base_url, t["id"], sec, ep.ca_pem, ep.fingerprint_sha256)
            try:
                r = pp.drift_check(_R(c), policy, {}, d, kind)
            finally:
                c.close()
            report["kinds"][kind] = r
            if not r["ok"]:
                report["ok"] = False
                status = "drift"
        approve_network_grants(db, ep, report)
        status = "ok" if report["ok"] else "drift"
        ics = ics_scope_check(ep, policy)
        report["ics_scope"] = ics
        if not ics["ok"]:
            report["ok"] = False
            status = "drift"
    except ProxmoxHTTPError as e:
        report = {"ok": False, "error": "token failure" if e.status == 401 else f"Proxmox answered HTTP {e.status}",
                  "error_code": "token_failed" if e.status == 401 else "pve_error", "kinds": report["kinds"]}
        status = "token_failed" if e.status == 401 else "error"
    except ProxmoxError as e:
        report = {"ok": False, "error": str(e)[:200], "error_code": "unreachable", "kinds": report["kinds"]}
        status = "unreachable"
    report["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    prev = st.status
    db.execute(text("UPDATE endpoint_policy SET last_drift = CAST(:d AS jsonb), last_drift_at = now(), status = :s WHERE endpoint_id = :e"),
               {"d": json.dumps(audit.sanitize(report), default=str), "s": status if st.status != "revoked" else "revoked", "e": str(ep.id)})
    if status != prev and status in ("drift", "token_failed"):
        _notify(db, ep, status, report)
    if status != prev:
        ev = {"drift": "provider.permissions.drift", "token_failed": "provider.token.failed"}.get(status, "provider.permissions.check")
        audit.append(db, ev, actor_name="worker", resource="endpoint", resource_id=str(ep.id),
                     details={"status": status, "previous": prev, "error": report.get("error"),
                              "missing": {k: v.get("missing") for k, v in report["kinds"].items()},
                              "unexpected": {k: v.get("unexpected") for k, v in report["kinds"].items()}})
    return report


def approve_network_grants(db, ep, report: dict) -> None:
    """P2.10: an endpoint that uses per-customer VNets (network_endpoints row) holds the SDN grants of the owner prerequisite script
    (privileges.sdn_grants: the zone, and /sdn for the apply). They are approved by that configuration, not by the provisioning policy, so they
    are not drift: without this the drift check marked them `unexpected` / beyond scope and open_mutations stopped EVERY change of the endpoint.
    Anything else on /sdn (another zone, more privileges) is still reported."""
    from ..providers.proxmox import privileges as priv
    row = db.execute(text("SELECT zone FROM network_endpoints WHERE endpoint_id = :e"), {"e": str(ep.id)}).first()
    if row is None:
        return
    zone_path = f"/sdn/zones/{row.zone}"
    allowed = set(priv.SDN_ZONE_PRIVS)

    def approved(e: dict) -> bool:
        path, privs = e.get("path", ""), set(e.get("privileges") or [])
        if path == zone_path or path.startswith(zone_path + "/"):
            return privs <= allowed
        if path == "/sdn":
            return privs <= set(priv.SDN_APPLY_PRIVS) | set(priv.SDN_AUDIT_PRIVS)
        return False

    for k in (report.get("kinds") or {}).values():
        changed = False
        for key in ("unexpected", "scope_reach"):
            kept = [e for e in k.get(key) or [] if not approved(e)]
            if len(kept) != len(k.get(key) or []):
                k[key], changed = kept, True
        if changed:
            k["network_grants_approved"] = [zone_path, "/sdn"]
            k["ok"] = not (k.get("missing") or k.get("unexpected") or k.get("forbidden") or k.get("scope_reach"))
    report["ok"] = all(k.get("ok") for k in (report.get("kinds") or {}).values())


def ics_scope_check(ep, policy: Policy) -> dict:
    """The ICS-side allowlists (what the broker enforces) must equal the approved policy. A difference is drift in the ICS, not in Proxmox."""
    want_n = sorted(policy.scope.nodes)
    want_s = sorted(pp.scope_storages(policy))
    have_n, have_s = sorted(ep.allowed_nodes or []), sorted(ep.allowed_storage or [])
    ok = want_n == have_n and want_s == have_s
    return {"ok": ok, "enforced_by": "ics", "nodes": {"policy": want_n, "endpoint": have_n}, "storages": {"policy": want_s, "endpoint": have_s},
            "note": "" if ok else "the broker allowlists differ from the approved scope; re-run the scope change or reconcile"}


def _notify(db: Session, ep, status: str, report: dict) -> int:
    """Route drift / token failure to the alert outbox (alert_channels -> notifications -> monitor.dispatch_notifications). No secrets."""
    kind = {"drift": "provider.permissions.drift", "token_failed": "provider.token.failed"}[status]
    detail = (f"Integration '{ep.name}': " + ("the token(s) were rejected by Proxmox (revoked, expired or disabled)." if status == "token_failed"
              else "permissions drifted from the approved policy (missing/unexpected privileges). Review and reconcile with an approved plan."))
    chans = db.execute(text("SELECT id FROM alert_channels WHERE enabled")).all()
    for ch in chans:
        db.execute(text("INSERT INTO notifications (incident_id, channel_id, event, status, detail) VALUES (NULL, :ch, :e, 'pending', :d)"),
                   {"ch": str(ch.id), "e": kind, "d": detail})
    return len(chans)


class _R:
    def __init__(self, c):
        self.get = c._get


def _secret(rt, ep, kind):
    from .actions import _vault_token
    return _vault_token(rt, ep, kind)


def tick(rt: Runtime) -> None:
    now = time.monotonic()
    with rt.session() as db:
        rows = db.execute(text("SELECT e.id FROM endpoints e JOIN endpoint_policy p ON p.endpoint_id = e.id "
                               "WHERE e.enabled AND e.detached_at IS NULL AND p.status <> 'revoked'")).all()
    for r in rows:
        if _next.get(str(r.id), 0) > now:
            continue
        _next[str(r.id)] = now + DRIFT_INTERVAL
        try:
            with rt.session() as db:
                ep = db.execute(text("SELECT * FROM endpoints WHERE id = :i"), {"i": str(r.id)}).first()
                st = db.execute(text("SELECT * FROM endpoint_policy WHERE endpoint_id = :i"), {"i": str(r.id)}).first()
                check_endpoint(rt, db, ep, st)
                db.commit()
        except Exception:  # noqa: BLE001
            log.exception("permission drift check failed")


def effective_grants(d, policy) -> list[dict]:
    """The full effective grant set the design assigns: one row per (ACL path, role) with its privileges, the propagate flag, which tokens
    carry it and who enforces it. /pool, /storage, /vms, /sdn grants are enforced by Proxmox itself; node paths only give VISIBILITY (Proxmox
    does not confine pooled guests to nodes), so the node allowlist is enforced by the ICS broker."""
    out = []
    for a in d.acl:
        name, privs = d.roles[a.cap]
        node_path = a.path.startswith("/nodes")
        whole = a.path == "/nodes"
        out.append({"path": a.path, "capability": a.cap, "role": name, "privileges": sorted(privs), "propagate": bool(a.propagate),
                    "tokens": ["user"] + list(a.tokens), "enforced_by": "proxmox",
                    "note": ("visibility of every node, including nodes that join later; which nodes ICS may change is enforced by the ICS node allowlist" if whole
                             else "visibility of this node only; which nodes ICS may change is enforced by the ICS node allowlist" if node_path
                             else "enforced by Proxmox ACL")})
    out.sort(key=lambda r: (r["path"], r["role"]))
    if policy.scope.nodes:
        out.append({"path": "(ICS node allowlist)", "capability": "scope", "role": "-", "privileges": [], "propagate": False, "tokens": [],
                    "enforced_by": "ics", "note": "nodes: " + ", ".join(policy.scope.nodes)})
    return out


def permissions_view(db: Session, eid) -> dict:
    ep = db.execute(text("SELECT id, name, token_id, provision_token_id, enabled FROM endpoints WHERE id = :i AND detached_at IS NULL"), {"i": str(eid)}).first()
    if ep is None:
        raise HTTPException(404, "endpoint not found")
    st = db.execute(text("SELECT * FROM endpoint_policy WHERE endpoint_id = :i"), {"i": str(eid)}).first()
    if st is None:
        return {"endpoint_id": str(eid), "managed_by_provisioning": False,
                "note": "this endpoint was registered with manually supplied tokens; no provisioning policy is stored"}
    policy = Policy.model_validate(st.policy)
    d = pp.design_from_stored(policy, st.design)
    expected = {k: {p: sorted(v) for p, v in pp.expected_permissions(d, k).items()} for k in d.tokens}
    return {
        "grants": effective_grants(d, policy), "custom_grants": [g.model_dump(mode="json") for g in policy.custom_grants],
        "ics_enforced": [e.__dict__ for e in pp.enforcement_matrix(policy) if e.enforced_by in ("ics", "both")],
        "endpoint_id": str(eid), "managed_by_provisioning": True, "mode": st.mode, "status": st.status, "preset": policy.preset,
        "service_user": d.userid, "tokens": st.tokens, "plan_hash": st.plan_hash,
        "roles": {cap: {"name": n, "privileges": sorted(p)} for cap, (n, p) in d.roles.items()},
        "expected": expected,
        "actual": {k: {"expected_paths": sorted(v)} for k, v in expected.items()},
        "last_verification": st.last_verification, "last_verified_at": st.last_verified_at, "last_drift": st.last_drift, "last_drift_at": st.last_drift_at,
        "enforcement": [e.__dict__ for e in pp.enforcement_matrix(policy)],
        "scope": policy.scope.model_dump(mode="json"), "scope_mode": policy.mode(), "scope_risk_overrides": policy.scope_risk_overrides,
        "scope_enforcement": [e.__dict__ for e in pp.scope_enforcement(policy)],
        "never_granted": sorted(pp.FORBIDDEN), "managed_objects": st.managed,
    }


def mount(app: FastAPI, rt: Runtime) -> None:
    @app.get(f"{API}/providers/{{provider_id}}/permissions")
    def permissions(provider_id: UUID, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        tscope.assert_endpoint(db, user, provider_id)
        return permissions_view(db, provider_id)

    @app.post(f"{API}/providers/{{provider_id}}/permissions/check")
    def check_now(provider_id: UUID, user: User = Depends(require("operator")), db: Session = Depends(get_db)):
        """Read-only live check with the integration's own token (no plan needed: it changes nothing in Proxmox)."""
        tscope.assert_endpoint(db, user, provider_id)
        ep = db.execute(text("SELECT * FROM endpoints WHERE id = :i AND detached_at IS NULL AND enabled"), {"i": str(provider_id)}).first()
        st = db.execute(text("SELECT * FROM endpoint_policy WHERE endpoint_id = :i"), {"i": str(provider_id)}).first()
        if ep is None or st is None or st.status == "revoked":
            raise HTTPException(404, "no active provisioned integration")
        rep = check_endpoint(rt, db, ep, st)
        db.commit()
        return rep

    @app.get(f"{API}/providers/{{provider_id}}/provisioning/packages/{{package_id}}")
    def package(provider_id: str, package_id: UUID, format: str = "json", user: User = Depends(require("admin")), db: Session = Depends(get_db)):
        row = db.execute(text("SELECT * FROM provision_artifacts WHERE id = :i AND kind = 'package'"), {"i": str(package_id)}).first()
        if row is None:
            raise HTTPException(404, "package not found")
        if not tscope.allowed(user, row.customer_id) if row.customer_id else getattr(user, "customer_ids", None) is not None:
            raise HTTPException(404, "package not found")
        bound = str(row.endpoint_id) if row.endpoint_id else "unbound"
        if provider_id != bound:
            raise HTTPException(404, "package not found")
        files = row.data["files"]
        audit.append(db, "provider.provision.package_downloaded", actor_id=user.id, actor_name=user.username, resource="package",
                     resource_id=str(package_id), details={"format": format})
        db.commit()
        if format == "json":
            return {"package_id": str(package_id), "plan_hash": row.plan_hash, "files": files}
        if format == "zip":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                for n, c in files.items():
                    z.writestr(n, c)
            return Response(buf.getvalue(), media_type="application/zip",
                            headers={"Content-Disposition": f'attachment; filename="ou-proxmox-package-{str(package_id)[:8]}.zip"'})
        if format not in files:
            raise HTTPException(404, f"no such file; choose one of json, zip, {', '.join(sorted(files))}")
        ctype = "text/html" if format.endswith(".html") else "text/plain"
        return Response(files[format], media_type=ctype + "; charset=utf-8", headers={"X-Content-Type-Options": "nosniff",
                                                                                      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
