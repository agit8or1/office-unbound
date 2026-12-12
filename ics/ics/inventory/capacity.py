"""Capacity analytics and forecasting (roadmap P5.2).

Source: the time series the read-only collectors ALREADY record in `metric_samples` (collector.py: Proxmox rrddata for nodes and guests every
`metrics_interval_seconds`, storage used/total from each discovery; rolled up to 5 min and 1 h, 1 h kept `metrics_retention_days`). Nothing here
polls Proxmox, an agent or a guest: every number comes from the database, so opening the view or evaluating an alert costs a few indexed
queries, never a provider call.

Per resource the trend is the least-squares line through the hourly averages of the window (default 30 days; 5-minute averages over at most 7
days when the hourly history is shorter). The forecast is when that line reaches `threshold_pct` of the capacity (and 100 %), counted from the
latest recorded value. The fit starts after the latest step in the series (VMs created or removed, a disk grown or freed: a jump of more
than 5 % of the series' peak between two samples), so a step is never read as growth. Shown only with >= 24 h of history and >= 6 samples; a flat or shrinking trend is "not growing", never a date. r^2 of
the fit is reported as the confidence. Resources:

  storage       a Proxmox storage (used bytes / total bytes)
  node_memory   memory of a Proxmox node (used / total)
  node_cpu      average CPU % of a node (capacity 100 %)
  node_disk     root file system of a node (used / total)
  guest_disk    disk of a VM or container as Proxmox reports it (only where Proxmox reports usage: containers, VMs with the guest agent)

Alerts: the `capacity_forecast` rule of check kind `infra` (infra_checks.py) evaluates the same forecasts and feeds the existing check state
machine (incidents, notifications, maintenance windows). Scaling plan: each forecast carries a concrete next step; for a disk of a deployment
VM that is the approval-gated resize plan (POST /deployments/{slug}/resize-plan)."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..auth import User, get_db, require
from ..tenancy import scope as tscope

API = "/api/v1"
MIN_SPAN_S, MIN_SAMPLES = 86400, 6
DAY = 86400.0
Resource = Literal["storage", "node_memory", "node_cpu", "node_disk", "guest_disk"]
RESOURCES: dict[str, tuple[str, str]] = {          # resource -> (scope_type, metric)
    "storage": ("storage", "used_bytes"),
    "node_memory": ("node", "mem_used_bytes"),
    "node_cpu": ("node", "cpu_pct"),
    "node_disk": ("node", "disk_used_bytes"),
    "guest_disk": ("guest", "disk_used_bytes"),
}
_BY_SCOPE = {v: k for k, v in RESOURCES.items()}
_PAIRS = ", ".join(f"('{s}','{m}')" for s, m in RESOURCES.values())   # fixed literals, no user input


def confidence(r2: float | None) -> str:
    if r2 is None:
        return "none"
    return "high" if r2 >= 0.7 else "medium" if r2 >= 0.3 else "low"


def project(last: float, slope_per_s: float | None, capacity: float | None, threshold_pct: float) -> dict:
    """Pure forecast arithmetic: days until `threshold_pct` of `capacity` and until full, from the latest value and the trend slope."""
    if not capacity or capacity <= 0:
        return {"days_to_threshold": None, "days_to_full": None, "pct": None, "trend": "unknown"}
    pct = 100.0 * last / capacity
    thr = capacity * threshold_pct / 100.0
    per_day = (slope_per_s or 0.0) * DAY
    if last >= thr:
        dfull = 0.0 if last >= capacity else ((capacity - last) / per_day if per_day > 0 else None)
        return {"days_to_threshold": 0.0, "days_to_full": None if dfull is None else round(dfull, 1), "pct": round(pct, 1),
                "growth_per_day": per_day, "trend": "growing" if per_day > 0 else "not_growing"}
    if per_day <= 0:
        return {"days_to_threshold": None, "days_to_full": None, "pct": round(pct, 1), "growth_per_day": per_day, "trend": "not_growing"}
    return {"days_to_threshold": round((thr - last) / per_day, 1), "days_to_full": round((capacity - last) / per_day, 1), "pct": round(pct, 1),
            "growth_per_day": per_day, "trend": "growing"}


def classify(days: float | None, warn_days: float, crit_days: float) -> str:
    if days is None:
        return "ok"
    return "critical" if days <= crit_days else "warning" if days <= warn_days else "ok"


# Owner 2026-12-12 ("still getting alerts for capacity warning that are false alerts. maybe recalibrate?"): pve06's memory rose for 40 h
# after deployments were created (ZFS ARC and guest memory filling up, which levels off) and that 40 h line was extended 33 days ahead into a
# warning. A trend may only predict as far ahead as MAX_EXTRAPOLATION times the history it is fitted on: 40 h of growth can warn about the
# next 5 days, a 30-day warning needs 10 days of sustained growth. Being at or over the threshold (days_to_threshold 0) always counts.
MAX_EXTRAPOLATION = 3.0


def within_horizon(days: float | None, history_days: float) -> bool:
    """True when a forecast `days` ahead is backed by enough history to be believed (see MAX_EXTRAPOLATION)."""
    return days is None or days <= 0 or days <= MAX_EXTRAPOLATION * history_days


STEP_FRAC = 0.05   # a change between two consecutive samples larger than 5 % of the series' peak is a step (VMs created/removed, disk grown/freed);
                   # not for CPU %, which is not allocated in steps, and not when jumps are frequent (more than 1 in 10 samples: noise, not steps)


def _fits(db, endpoint_id: str, window_days: int, scope_id: str | None = None) -> dict:
    """(scope_type, scope_id, metric) -> fit over the window: one grouped query per resolution, hourly preferred. `scope_id`: one resource only.

    Owner 2026-12-10 ("the forecast is incorrect, fix"): pve06's memory rose in steps as deployments were created and then fell when the demo
    was destroyed, and one straight line through the whole window read the creations as steady growth. The fit now starts AFTER the latest
    step in the series (a jump between consecutive samples larger than STEP_FRAC of the series' peak); the transitional sample is left out.
    Right after a step there is too little history, so the resource reports "changed recently" until a new trend has 24 h of samples."""
    out: dict = {}
    for res, days in (("1h", window_days), ("5m", min(window_days, 7))):
        rows = db.execute(text(
            "WITH s AS (SELECT scope_type, scope_id, metric, ts, value, vmax, "
            "  abs(value - lag(value) OVER (PARTITION BY scope_type, scope_id, metric ORDER BY ts)) AS jump, "
            "  max(value) OVER (PARTITION BY scope_type, scope_id, metric) AS top "
            "  FROM metric_samples WHERE endpoint_id = :e AND resolution = :r AND ts > now() - make_interval(days => :d) "
            f"  AND (scope_type, metric) IN ({_PAIRS}) AND (CAST(:s AS text) IS NULL OR scope_id = CAST(:s AS text))), "
            "cut AS (SELECT scope_type, scope_id, metric, CASE WHEN count(*) FILTER (WHERE jump > :f * top) * 10 <= count(*) "   # rare jumps are steps;
            "  THEN max(ts) FILTER (WHERE jump > :f * top AND top > 0 AND metric <> 'cpu_pct') END AS step_at, "                # frequent ones are noise
            "  (array_agg(value ORDER BY ts DESC))[1] AS latest, max(ts) AS latest_ts FROM s GROUP BY 1, 2, 3) "
            "SELECT c.scope_type, c.scope_id, c.metric, c.step_at, c.latest, c.latest_ts, "
            "  regr_slope(s.value, extract(epoch FROM s.ts)) AS slope, regr_r2(s.value, extract(epoch FROM s.ts)) AS r2, count(s.ts) AS n, "
            "  extract(epoch FROM max(s.ts) - min(s.ts)) AS span, max(s.vmax) AS peak "
            "FROM cut c LEFT JOIN s ON s.scope_type = c.scope_type AND s.scope_id = c.scope_id AND s.metric = c.metric "
            "  AND (c.step_at IS NULL OR s.ts > c.step_at) "
            "GROUP BY c.scope_type, c.scope_id, c.metric, c.step_at, c.latest, c.latest_ts"),   # noqa: S608 (fixed literals)
            {"e": endpoint_id, "r": res, "d": days, "s": scope_id, "f": STEP_FRAC}).all()
        for x in rows:
            k = (x.scope_type, x.scope_id, x.metric)
            enough = x.n >= MIN_SAMPLES and (x.span or 0) >= MIN_SPAN_S
            if k not in out or (enough and not out[k]["enough"]):
                out[k] = {"slope": x.slope, "r2": x.r2, "n": x.n, "span": float(x.span or 0), "last_ts": x.latest_ts, "last": float(x.latest),
                          "peak": float(x.peak or 0), "res": res, "enough": enough, "step_at": x.step_at}
    return out


def _subjects(db, endpoint_id: str) -> dict:
    """scope row id -> (resource kind, name, node, capacity, extra) for the endpoint's nodes, storage and guests."""
    s: dict = {}
    for r in db.execute(text("SELECT id, name, mem_total, disk_total FROM infra_nodes WHERE endpoint_id = :e"), {"e": endpoint_id}):
        s[("node", str(r.id))] = {"name": r.name, "node": r.name, "cap": {"mem_used_bytes": r.mem_total, "cpu_pct": 100, "disk_used_bytes": r.disk_total}}
    for r in db.execute(text("SELECT id, name, node, total, shared FROM infra_storage WHERE endpoint_id = :e AND enabled IS NOT FALSE"), {"e": endpoint_id}):
        s[("storage", str(r.id))] = {"name": r.name, "node": "" if r.shared else r.node, "cap": {"used_bytes": r.total}}
    for r in db.execute(text("SELECT id, vmid, kind, name, node, disk_max, ou_deployment_id FROM infra_guests WHERE endpoint_id = :e"), {"e": endpoint_id}):
        s[("guest", str(r.id))] = {"name": r.name or str(r.vmid), "node": r.node, "vmid": r.vmid, "guest_kind": r.kind,
                                   "deployment": r.ou_deployment_id, "cap": {"disk_used_bytes": r.disk_max}}
    return s


def recommendation(item: dict) -> str | None:
    st, res, name = item["status"], item["resource"], item["name"]
    if st not in ("warning", "critical"):
        return None
    when = "now" if not item.get("days_to_threshold") else f"within {item['days_to_threshold']:.0f} days"
    if res == "storage":
        return f"Storage {name} reaches {item['threshold_pct']} % {when}: grow the storage, move VM disks to another storage, or prune old snapshots/backups on it."
    if res == "node_memory":
        return f"Node {name} memory reaches {item['threshold_pct']} % {when}: add memory, migrate VMs to another node, or keep new deployments off this node (allowed_nodes)."
    if res == "node_cpu":
        return f"Node {name} CPU reaches {item['threshold_pct']} % on average {when}: add capacity or migrate busy VMs to another node."
    if res == "node_disk":
        return f"The root file system of node {name} reaches {item['threshold_pct']} % {when}: remove old ISO images, logs or local backups, or grow it."
    if item.get("deployment"):
        return (f"Disk of {name} (deployment {item['deployment']}) reaches {item['threshold_pct']} % {when}: open the deployment and propose a resize "
                "(resize plan; approval-gated deployment.change).")
    return f"Disk of {name} reaches {item['threshold_pct']} % {when}: grow the disk or clean up inside the guest."


def forecasts(db, endpoint_id: str, *, window_days: int = 30, threshold_pct: float = 90, warn_days: float = 30, crit_days: float = 7,
              resource: str | None = None, scope_id: str | None = None) -> list[dict]:
    subj = _subjects(db, endpoint_id)
    out = []
    for (st, sid, metric), f in _fits(db, endpoint_id, window_days, scope_id).items():
        kind = _BY_SCOPE.get((st, metric))
        meta = subj.get((st, sid))
        if kind is None or meta is None or (resource and kind != resource):
            continue
        if kind == "guest_disk" and f["peak"] <= 0:
            continue   # Proxmox reports no disk usage for this guest (a VM without the guest agent): nothing to forecast
        cap = meta["cap"].get(metric)
        item = {"endpoint_id": endpoint_id, "resource": kind, "scope": st, "scope_id": sid, "metric": metric, "name": meta["name"],
                "node": meta.get("node") or "", "vmid": meta.get("vmid"), "deployment": meta.get("deployment"), "current": f["last"],
                "capacity": float(cap) if cap else None, "unit": "pct" if metric == "cpu_pct" else "bytes", "threshold_pct": threshold_pct,
                "samples": f["n"], "history_hours": round(f["span"] / 3600, 1), "resolution": f["res"], "r2": None if f["r2"] is None else round(f["r2"], 3),
                "confidence": confidence(f["r2"]), "last_sample_at": f["last_ts"].isoformat() if f["last_ts"] else None,
                "trend_since": f["step_at"].isoformat() if f.get("step_at") else None}
        if not f["enough"]:
            item.update(status="insufficient", days_to_threshold=None, days_to_full=None, growth_per_day=None,
                        pct=round(100.0 * f["last"] / float(cap), 1) if cap else None,
                        note="changed recently (for example VMs added or removed); a new trend needs 24 h of history" if f.get("step_at")
                        else "needs at least 24 h of history")
        else:
            p = project(f["last"], f["slope"], item["capacity"], threshold_pct)
            item.update(p)
            item["growth_per_day"] = None if p.get("growth_per_day") is None else round(p["growth_per_day"], 3)
            if p["trend"] == "unknown":
                item.update(status="unknown", note="capacity not reported")
            else:
                item["status"] = classify(p["days_to_threshold"], warn_days, crit_days)
                if item["status"] in ("warning", "critical") and not within_horizon(p["days_to_threshold"], f["span"] / DAY):
                    item["status"] = "ok"
                    item["note"] = (f"growing, but {f['span'] / 3600:.0f} h of trend cannot predict {p['days_to_threshold']:.0f} days ahead "
                                    f"(alerts need at least {p['days_to_threshold'] / MAX_EXTRAPOLATION:.1f} days of sustained growth)")
                if item["status"] == "ok" and p["trend"] == "not_growing":
                    item["status"] = "not_growing"
                if p["days_to_threshold"] is not None and f["last_ts"]:
                    item["threshold_date"] = (datetime.now(timezone.utc) + timedelta(days=p["days_to_threshold"])).date().isoformat()
        item["recommendation"] = recommendation(item)
        out.append(item)
    order = {"critical": 0, "warning": 1, "ok": 2, "not_growing": 3, "unknown": 4, "insufficient": 5}
    return sorted(out, key=lambda x: (order[x["status"]], x.get("days_to_threshold") if x.get("days_to_threshold") is not None else 1e9,
                                      x["resource"], x["name"]))


# a console that refreshes every minute in several tabs must not multiply the queries: answers are reused for CACHE_SECONDS
CACHE_SECONDS = 60.0
_cache: dict = {}


def _cached(key, fn):
    now = time.monotonic()
    hit = _cache.get(key)
    if hit and now - hit[0] < CACHE_SECONDS:
        return hit[1]
    v = fn()
    if len(_cache) > 256:
        _cache.clear()
    _cache[key] = (now, v)
    return v


def register_routes(app: FastAPI, rt) -> None:
    @app.get(f"{API}/capacity/forecast")
    def capacity_forecast(window_days: int = 30, threshold_pct: int = 90, warn_days: int = 30, crit_days: int = 7, endpoint: UUID | None = None,
                          resource: str | None = None, user: User = Depends(require("viewer")), db: Session = Depends(get_db)):
        """Trend + forecast per node, storage and guest disk from recorded samples. Read-only; no provider is contacted."""
        if not (1 <= window_days <= 90 and 50 <= threshold_pct <= 100 and 0 <= crit_days <= warn_days <= 365):
            raise HTTPException(422, "window_days 1-90, threshold_pct 50-100, 0 <= crit_days <= warn_days <= 365")
        if resource is not None and resource not in RESOURCES:
            raise HTTPException(422, "resource must be one of " + ", ".join(RESOURCES))
        eps = db.execute(text(f"SELECT e.id, e.name, e.display_name FROM endpoints e WHERE e.detached_at IS NULL AND {tscope.clause(db, 'e.customer_id')} "
                              "AND (CAST(:e AS uuid) IS NULL OR e.id = CAST(:e AS uuid)) ORDER BY e.name"), {"e": str(endpoint) if endpoint else None}).all()
        if endpoint and not eps:
            raise HTTPException(404, "endpoint not found")
        items = []
        for e in eps:
            key = (str(e.id), window_days, threshold_pct, warn_days, crit_days, resource)
            rows = _cached(key, lambda e=e: forecasts(db, str(e.id), window_days=window_days, threshold_pct=threshold_pct, warn_days=warn_days,
                                                      crit_days=crit_days, resource=resource))
            items += [{**x, "endpoint": e.display_name or e.name} for x in rows]
        summary = {k: sum(1 for x in items if x["status"] == k) for k in ("critical", "warning", "ok", "not_growing", "unknown", "insufficient")}
        return {"generated_at": datetime.now(timezone.utc).isoformat(), "items": items, "summary": summary,
                "params": {"window_days": window_days, "threshold_pct": threshold_pct, "warn_days": warn_days, "crit_days": crit_days},
                "source": "recorded metric samples (no provider call)", "cache_seconds": CACHE_SECONDS}

    @app.get(f"{API}/capacity/series")
    def capacity_series(resource: str, id: UUID, window_days: int = 30, threshold_pct: int = 90, user: User = Depends(require("viewer")),
                        db: Session = Depends(get_db)):
        """The daily series of one resource with its fitted trend line and the projection to the threshold."""
        if resource not in RESOURCES or not (1 <= window_days <= 90) or not (50 <= threshold_pct <= 100):
            raise HTTPException(422, "invalid resource, window_days (1-90) or threshold_pct (50-100)")
        st, metric = RESOURCES[resource]
        table = {"node": "infra_nodes", "guest": "infra_guests", "storage": "infra_storage"}[st]
        row = db.execute(text(f"SELECT e.id AS endpoint_id FROM {table} x JOIN endpoints e ON e.id = x.endpoint_id WHERE x.id = :i "   # noqa: S608
                              f"AND {tscope.clause(db, 'e.customer_id')}"), {"i": str(id)}).first()
        if row is None:
            raise HTTPException(404, "resource not found")
        eid = str(row.endpoint_id)
        pts = db.execute(text(
            "SELECT date_bin('6 hours', ts, TIMESTAMPTZ '2000-01-01') AS b, avg(value) AS a, max(vmax) AS mx FROM metric_samples WHERE endpoint_id = :e "
            "AND scope_type = :t AND scope_id = :s AND metric = :m AND resolution = '1h' AND ts > now() - make_interval(days => :d) GROUP BY 1 ORDER BY 1"),
            {"e": eid, "t": st, "s": str(id), "m": metric, "d": window_days}).all()
        # review 9 L5: only this resource's forecast (one scope in the regression query), cached like the overview
        f = next((x for x in _cached(("series", eid, str(id), resource, window_days, threshold_pct),
                                     lambda: forecasts(db, eid, window_days=window_days, threshold_pct=threshold_pct, resource=resource,
                                                       scope_id=str(id)))
                  if x["scope_id"] == str(id)), None)
        trend = []
        if f and f["status"] not in ("insufficient", "unknown") and f.get("growth_per_day") is not None and pts:
            now = datetime.now(timezone.utc)
            start = pts[0].b
            per_s = f["growth_per_day"] / DAY
            trend = [{"ts": start.isoformat(), "value": f["current"] - per_s * (now - start).total_seconds()}, {"ts": now.isoformat(), "value": f["current"]}]
            if f.get("days_to_threshold") and per_s > 0:
                end = now + timedelta(days=min(f["days_to_threshold"], 365))
                trend.append({"ts": end.isoformat(), "value": f["current"] + per_s * (end - now).total_seconds()})
        return {"resource": resource, "id": str(id), "metric": metric, "points": [{"ts": p.b.isoformat(), "avg": p.a, "max": p.mx} for p in pts],
                "trend": trend, "forecast": f}
