"""Check kind `infra`: infrastructure alert rules evaluated from what the inventory and metrics collectors ALREADY recorded (no extra Proxmox polling,
no agent, nothing installed in guests). Results feed the existing check state machine: flap damping, incidents, escalation, maintenance windows,
notifications (email / webhook; SMS and Pushover stay opt-in per ADR-0007).

Rules (target = a node name / VMID / storage name, or "*" for every one the read token can see):
  node_offline     node status is not "online"
  guest_stopped    guest is not running (for guests that should run; "unexpectedly stopped" = configure it on the guests you expect to run)
  node_cpu         node CPU % >= warn_pct / crit_pct
  node_memory      node memory % >= warn_pct / crit_pct
  storage_used     storage used % >= warn_pct / crit_pct; an inactive storage is critical
  cluster_quorum   the cluster has lost quorum
  ha_state         an HA service is in error / fence / recovery (critical) or in transition (warning); an HA LRM reported dead
  backup_age       newest backup of a guest is older than max_age_hours, or no backup is visible on the readable backup storage
  backup_failed    a vzdump task finished with an error within the last max_age_hours
  capacity_forecast the trend of a node's memory / CPU / root disk, a storage or a guest disk reaches threshold_pct within crit_days
                   (critical) / warn_days (warning); from the recorded history only (inventory/capacity.py, roadmap P5.2)
HA and backup rules need the read token to see them (whole-cluster read-only monitoring, or Datastore.Audit on the backup storage):
without that the rule reports "no data", never "no backup".
Data older than `stale_after_seconds` is reported as STALE (warning), never as a reading: no value is ever estimated or fabricated.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import text

RULES = ("node_offline", "guest_stopped", "node_cpu", "node_memory", "storage_used", "cluster_quorum", "ha_state", "backup_age", "backup_failed",
         "capacity_forecast")
_GUEST_RULES = ("guest_stopped", "backup_age", "backup_failed")
_HA_CRIT, _HA_OK = {"error", "fence", "recovery"}, {"started", "stopped", "disabled", "ignored"}
_COMPLETE_NEEDED = {"ha_state": "ha", "backup_age": "backups", "backup_failed": "backup_tasks"}


class InfraCheckConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    endpoint_id: UUID
    rule: Literal["node_offline", "guest_stopped", "node_cpu", "node_memory", "storage_used", "cluster_quorum", "ha_state", "backup_age",
                  "backup_failed", "capacity_forecast"]
    target: str = Field(default="*", max_length=64)
    warn_pct: int = Field(default=85, ge=1, le=100)
    crit_pct: int = Field(default=95, ge=1, le=100)
    stale_after_seconds: int = Field(default=900, ge=120, le=86400)
    max_age_hours: int = Field(default=26, ge=1, le=2160)
    # capacity_forecast only
    resource: Literal["any", "storage", "node_memory", "node_cpu", "node_disk", "guest_disk"] = "any"
    threshold_pct: int = Field(default=90, ge=50, le=100)
    warn_days: int = Field(default=30, ge=0, le=365)
    crit_days: int = Field(default=7, ge=0, le=365)
    window_days: int = Field(default=30, ge=1, le=90)
    min_r2: float = Field(default=0.3, ge=0.0, le=1.0, description="ignore trends whose fit explains less of the variation (noise)")

    @model_validator(mode="after")
    def _v(self):
        if self.target != "*" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", self.target):
            raise ValueError("target is '*' or a node / VMID / storage name")
        if self.rule in _GUEST_RULES and self.target != "*" and not self.target.isdigit():
            raise ValueError(f"{self.rule} targets a VMID or '*'")
        if self.warn_pct > self.crit_pct:
            raise ValueError("warn_pct must not exceed crit_pct")
        if self.crit_days > self.warn_days:
            raise ValueError("crit_days must not exceed warn_days")
        return self


def _pct(used, total):
    return None if not total else round(100.0 * float(used or 0) / float(total), 1)


def evaluate(rt, cfg: dict):
    from ..checks import Outcome
    c = InfraCheckConfig.model_validate(cfg)
    now = datetime.now(timezone.utc)
    q = {"e": str(c.endpoint_id), "t": c.target}
    if c.rule == "capacity_forecast":
        return _forecast(rt, c)
    with rt.session() as db:
        need = _COMPLETE_NEEDED.get(c.rule)
        if need:
            comp = db.execute(text("SELECT complete FROM infra_collect_state WHERE endpoint_id = :e"), q).scalar()
            if need not in (comp or []):
                if need == "ha":   # HA status is cluster-wide; a token scoped to selected nodes is not allowed to read it (the administrator's choice)
                    return Outcome("ok", "not monitored: HA status is outside Office Unbound's read access (Manage access > enable whole-cluster "
                                   "read-only monitoring to watch it)", None, {"cause": "not_monitored", "rule": c.rule, "ok": 0})
                return Outcome("warning", f"no {need.replace('_', ' ')} data: the read token cannot see it (enable whole-cluster read-only "
                               "monitoring, or grant Datastore.Audit on the backup storage)", None, {"cause": "no_data", "rule": c.rule})
        if c.rule == "cluster_quorum":
            rows = db.execute(text("SELECT name AS key, quorate, observed_at FROM infra_clusters WHERE endpoint_id = :e"), q).all()
        elif c.rule == "ha_state":
            rows = db.execute(text("SELECT sid AS key, kind, node, state, observed_at FROM infra_ha WHERE endpoint_id = :e AND (:t = '*' OR sid = :t "
                                   "OR sid LIKE '%:' || :t OR node = :t) ORDER BY sid"), q).all()
            if not rows and c.target == "*":
                return Outcome("ok", "no HA resources configured", None, {"rule": c.rule, "ok": 0})
        elif c.rule == "backup_age":
            rows = db.execute(text("SELECT g.vmid::text AS key, g.name, g.observed_at, b.last_at, b.storage FROM infra_guests g LEFT JOIN infra_backups b "
                                   "ON b.endpoint_id = g.endpoint_id AND b.vmid = g.vmid WHERE g.endpoint_id = :e AND (:t = '*' OR g.vmid::text = :t) "
                                   "ORDER BY g.vmid"), q).all()
        elif c.rule == "backup_failed":
            rows = db.execute(text("SELECT upid AS key, node, vmid, status, ended_at, observed_at FROM infra_backup_tasks WHERE endpoint_id = :e "
                                   "AND (:t = '*' OR vmid = :t) AND ended_at > now() - make_interval(hours => :h) ORDER BY ended_at"),
                              {**q, "h": c.max_age_hours}).all()
            if not rows:
                return Outcome("ok", f"no backup task finished in the last {c.max_age_hours} h", None,
                               {"rule": c.rule, "ok": 0})
            latest: dict = {}
            for r in rows:                   # ordered by ended_at: a later successful backup of the same guest supersedes an earlier failure
                latest[(r.node, r.vmid or r.key)] = r
            rows = list(latest.values())
        elif c.rule in ("node_offline", "node_cpu", "node_memory"):
            rows = db.execute(text("SELECT name AS key, status, cpu_pct, mem_used, mem_total, observed_at, managed FROM infra_nodes WHERE endpoint_id = :e "
                                   "AND (:t = '*' OR name = :t) ORDER BY name"), q).all()
            if c.rule != "node_offline":
                unmonitored = sorted(r.key for r in rows if r.managed is False)
                rows = [r for r in rows if r.managed is not False]
                if not rows and unmonitored:
                    return Outcome("ok", f"not monitored: {', '.join(unmonitored)} outside Office Unbound's read access", None,
                                   {"cause": "not_monitored", "rule": c.rule, "ok": 0, "not_monitored": unmonitored})
        elif c.rule == "guest_stopped":
            rows = db.execute(text("SELECT vmid::text AS key, name, node, status, observed_at FROM infra_guests WHERE endpoint_id = :e "
                                   "AND (:t = '*' OR vmid::text = :t) ORDER BY vmid"), q).all()
        else:
            rows = db.execute(text("SELECT name AS key, node, active, enabled, used, total, observed_at FROM infra_storage WHERE endpoint_id = :e "
                                   "AND (:t = '*' OR name = :t) ORDER BY name, node"), q).all()
    if not rows:
        return Outcome("warning", f"no {c.rule.split('_')[0]} data recorded for target {c.target!r} (not visible to the read token, or never discovered)",
                       None, {"cause": "no_data", "rule": c.rule})
    crit, warn, stale, ok = [], [], [], 0
    for r in rows:
        age = (now - r.observed_at).total_seconds() if r.observed_at else None
        label = f"{r.key}" + (f"@{r.node}" if getattr(r, "node", None) and c.rule == "storage_used" else "")
        if age is None or age > c.stale_after_seconds:
            stale.append(f"{label} (last data {int(age // 60) if age is not None else '?'} min ago)")
            continue
        if c.rule == "cluster_quorum":
            if r.quorate is False:
                crit.append(f"cluster {label} has lost quorum")
            else:
                ok += 1
        elif c.rule == "ha_state":
            st = (r.state or "").split(" ")[0].lower()
            if r.kind == "lrm":
                if "dead" in (r.state or "").lower() or "old timestamp" in (r.state or "").lower():
                    crit.append(f"HA manager on {r.node} reports {r.state}")
                else:
                    ok += 1
            elif st in _HA_CRIT:
                crit.append(f"HA {label} on {r.node or '?'} is in state {st}")
            elif st not in _HA_OK:
                warn.append(f"HA {label} on {r.node or '?'} is {st}")
            else:
                ok += 1
        elif c.rule == "backup_age":
            if r.last_at is None:
                crit.append(f"{label} {r.name or ''} has no visible backup".replace("  ", " "))
            else:
                h = (now - r.last_at).total_seconds() / 3600
                if h > c.max_age_hours:
                    crit.append(f"{label} {r.name or ''} last backup {int(h)} h ago (> {c.max_age_hours} h)".replace("  ", " "))
                else:
                    ok += 1
        elif c.rule == "backup_failed":
            if r.status is not None and r.status != "OK":
                crit.append(f"backup of {r.vmid or 'job'} on {r.node} failed: {r.status[:80]}")
            else:
                ok += 1
        elif c.rule == "node_offline":
            if r.status != "online":
                crit.append(f"{label} is {r.status}")
            else:
                ok += 1
        elif c.rule == "guest_stopped":
            if r.status != "running":
                crit.append(f"{label} {r.name or ''} is {r.status}".replace("  ", " "))
            else:
                ok += 1
        else:
            if c.rule == "node_cpu":
                v = None if r.cpu_pct is None else round(float(r.cpu_pct), 1)
            elif c.rule == "node_memory":
                v = _pct(r.mem_used, r.mem_total)
            else:
                if r.enabled is False:
                    ok += 1
                    continue
                if r.active is False:
                    crit.append(f"{label} is inactive")
                    continue
                v = _pct(r.used, r.total)
            if v is None:
                stale.append(f"{label} (metric not reported by Proxmox)")
            elif v >= c.crit_pct:
                crit.append(f"{label} {v}% >= {c.crit_pct}%")
            elif v >= c.warn_pct:
                warn.append(f"{label} {v}% >= {c.warn_pct}%")
            else:
                ok += 1
    d = {"rule": c.rule, "critical": crit[:50], "warning": warn[:50], "stale": stale[:50], "ok": ok}
    if crit:
        return Outcome("critical", "; ".join(crit[:5]) + (f" (+{len(crit) - 5} more)" if len(crit) > 5 else ""), None, d)
    if warn or stale:
        msg = "; ".join((warn + [f"STALE {s}" for s in stale])[:5])
        return Outcome("warning", msg, None, {**d, "cause": "stale" if stale and not warn else "threshold"})
    return Outcome("ok", f"{ok} ok", None, d)


def _forecast(rt, c: InfraCheckConfig):
    """capacity_forecast: the same trend + forecast as GET /capacity/forecast; a trend whose fit is weaker than min_r2 never alerts."""
    from ..checks import Outcome
    from . import capacity
    with rt.session() as db:
        items = capacity.forecasts(db, str(c.endpoint_id), window_days=c.window_days, threshold_pct=c.threshold_pct, warn_days=c.warn_days,
                                   crit_days=c.crit_days, resource=None if c.resource == "any" else c.resource)
    if c.target != "*":
        items = [x for x in items if c.target in (x["name"], str(x.get("vmid") or ""), x["node"] if x["resource"].startswith("node_") else None)]
    if not items:
        return Outcome("ok", "no recorded history to forecast yet", None, {"rule": c.rule, "ok": 0, "cause": "no_history"})

    def line(x):
        what = {"storage": "storage", "node_memory": "memory of", "node_cpu": "CPU of", "node_disk": "root disk of", "guest_disk": "disk of"}[x["resource"]]
        when = "already" if not x["days_to_threshold"] else f"in {x['days_to_threshold']:.0f} d"
        return f"{what} {x['name']} reaches {c.threshold_pct}% {when} (now {x['pct']}%, fit r2 {x['r2']})"
    strong = [x for x in items if x["status"] in ("critical", "warning") and (x["days_to_threshold"] == 0 or (x["r2"] or 0) >= c.min_r2)]
    crit = [line(x) for x in strong if x["status"] == "critical"]
    warn = [line(x) for x in strong if x["status"] == "warning"]
    weak = sum(1 for x in items if x["status"] in ("critical", "warning")) - len(strong)
    ins = sum(1 for x in items if x["status"] == "insufficient")
    d = {"rule": c.rule, "critical": crit[:50], "warning": warn[:50], "ok": len(items) - len(crit) - len(warn), "weak_trends": weak,
         "insufficient_history": ins}
    if crit:
        return Outcome("critical", "; ".join(crit[:5]) + (f" (+{len(crit) - 5} more)" if len(crit) > 5 else ""), None, d)
    if warn:
        return Outcome("warning", "; ".join(warn[:5]) + (f" (+{len(warn) - 5} more)" if len(warn) > 5 else ""), None, {**d, "cause": "forecast"})
    return Outcome("ok", f"{len(items)} forecast(s) ok" + (f", {ins} without enough history" if ins else ""), None, d)
