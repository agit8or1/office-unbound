"""Diagnostic report (PA-81, directive §21): one JSON file an administrator can attach to a bug report.

Contents: the System page's data (version, commit, schema, readiness, threads, artifact service), the host OS, every deployment's state and
revision, and the last failed jobs with their errors. With `?deployment=<slug>` (P2.16) also the last node-agent journal lines of each VM of
that deployment, read through the same allowlisted, redacted and audited guest.journal path as the deployment's Diagnostics tab. Everything passes through `redact()` before it leaves: credential-looking keys,
known secret shapes (tokens, passwords in URLs or key=value form, private keys, PVE API tokens, bearer/cookie headers, long random strings)
and e-mail addresses are replaced. Read-only, all-customers admins only; the export is audited without its content."""
import json
import platform
import re
from datetime import datetime, timezone
from typing import Any

from types import SimpleNamespace

from fastapi import Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import audit
from .auth import User, client_ip, get_db, require

R = "[redacted]"
_SECRET_KEY = re.compile(r"pass(word|wd|phrase)?|secret|token|api[_-]?key|private|credential|cookie|session|authorization|bearer|otp|totp|"
                         r"salt|signature|cert(ificate)?_?key|^key$|_key$", re.I)
_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S), "[redacted private key]"),
    (re.compile(r"PVEAPIToken=\S+"), "PVEAPIToken=" + R),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + R),
    (re.compile(r"(?i)\b(authorization|cookie|set-cookie|x-csrf-token)\s*:\s*[^\r\n\"\\]+"), r"\1: " + R),   # to the end of the header (or of a JSON string)
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"), r"\1" + R + "@"),                      # user:password@ in URLs
    (re.compile(r"(?i)\b([a-z0-9_.-]*(pass(word|wd)?|secret|token|api[_-]?key|otp|pin)[a-z0-9_.-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\"'}]+)"),
     r"\1\4" + R),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email]"),
    # long random strings (tokens, keys): 32+ characters mixing letters and digits; not git/sha256 hashes or UUIDs, and "/" ends a match so
    # file paths stay readable
    (re.compile(r"(?<![A-Za-z0-9_+=-])(?![0-9a-f]{40}(?![A-Za-z0-9_+=-]))(?![0-9a-f]{64}(?![A-Za-z0-9_+=-]))"
                r"(?![0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![A-Za-z0-9_+=-]))"
                r"(?=[A-Za-z0-9_+=-]*[0-9])(?=[A-Za-z0-9_+=-]*[A-Za-z])[A-Za-z0-9_+=-]{32,}"), R),
]
MAX_JOBS = 20
MAX_ERROR = 4000
NODE_LOG_LINES = 100        # per VM: the ou-agent journal of the last 24 hours
NODE_LOG_DEADLINE = 30.0    # seconds per VM; an unreachable agent is reported, never fails the report
SLUG = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"


def redact(v: Any, depth: int = 0) -> Any:
    """Recursively remove secrets: values under credential-looking keys, then known secret shapes inside every string."""
    if depth > 40:
        return "[truncated]"
    if isinstance(v, dict):
        return {str(k): (R if _SECRET_KEY.search(str(k)) and v[k] not in (None, "", False, True) and not isinstance(v[k], (int, float))
                         else redact(x, depth + 1)) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [redact(x, depth + 1) for x in v]
    if isinstance(v, str):
        for rx, rep in _PATTERNS:
            v = rx.sub(rep, v)
        return v
    return v


def _os() -> dict:
    out = {"kernel": platform.release(), "python": platform.python_version()}
    try:
        for line in open("/etc/os-release"):
            if line.startswith("PRETTY_NAME="):
                out["os"] = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return out


def _iso(t) -> str | None:
    return t.isoformat() if t is not None else None


def build(rt, db: Session, worker) -> dict:
    from .sysinfo import collect
    deps, jobs = [], []
    try:
        for r in db.execute(text("SELECT slug, status, profile, profile_version, current_revision, updated_at FROM deployments ORDER BY slug")):
            deps.append({"slug": r.slug, "status": r.status, "profile": r.profile, "profile_version": r.profile_version,
                         "revision": r.current_revision, "updated_at": _iso(r.updated_at)})
        for r in db.execute(text("SELECT id, action, status, created_at, finished_at, error FROM jobs WHERE status = 'failed' "
                                 "ORDER BY coalesce(finished_at, created_at) DESC LIMIT :n"), {"n": MAX_JOBS}):
            err = json.dumps(r.error, default=str) if r.error is not None else None
            jobs.append({"id": str(r.id), "action": r.action, "created_at": _iso(r.created_at), "finished_at": _iso(r.finished_at),
                         "error": err[:MAX_ERROR] if err else None})
    except Exception:  # noqa: BLE001
        db.rollback()
    s = rt.settings
    report = {"report": "office-unbound-diagnostic-report", "format": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
              "host": _os(), "settings": {"approval_mode": getattr(s, "approval_mode", None), "role": getattr(s, "role", None)},
              "system": collect(rt, db, worker), "deployments": deps, "failed_jobs": jobs,
              "note": "Redacted automatically (tokens, passwords, keys, cookies, e-mail addresses, long random strings). Check before sharing."}
    return redact(report)


def node_logs(rt, db: Session, slug: str, user, ip: str | None) -> dict:
    """The ou-agent journal (last NODE_LOG_LINES lines of 24 h) of every VM of one deployment, VM by VM. Each read is one audited
    guest.journal call (deploy/diagnostics.read_logs); a VM that cannot be read gets its reason instead of lines."""
    from .deploy import diagnostics
    row = db.execute(text("SELECT id, slug FROM deployments WHERE slug = :s"), {"s": slug}).first()
    if row is None:
        raise HTTPException(404, f"deployment {slug} not found")
    d = SimpleNamespace(id=row.id, slug=row.slug)
    out = []
    for name in diagnostics._vms(db, d):
        req = diagnostics.LogsIn(vm=name, unit="ou-agent", lines=NODE_LOG_LINES, since_minutes=1440)
        try:
            r = diagnostics.read_logs(rt, db, d, req, user, ip, deadline=NODE_LOG_DEADLINE)
            out.append({"vm": name, "unit": "ou-agent", "lines_returned": r["lines_returned"], "truncated": r["truncated"], "log": r["log"]})
        except diagnostics.DiagError as e:
            out.append({"vm": name, "unit": "ou-agent", "unavailable": str(e)[:300]})
    return {"deployment": row.slug, "since_minutes": 1440, "vms": out}


def register(app, rt, API: str, worker) -> None:
    @app.get(f"{API}/system/diagnostic-report")
    def diagnostic_report(request: Request, deployment: str | None = Query(None, pattern=SLUG), user: User = Depends(require("admin")),
                          db: Session = Depends(get_db)):
        if getattr(user, "customer_ids", None) is not None:
            raise HTTPException(404, "not found")     # host-wide data: all-customers admins only (as /system)
        body = build(rt, db, worker)
        if deployment:
            body["node_logs"] = redact(node_logs(rt, db, deployment, user, client_ip(request)))   # redacted on the VM and here again
        audit.append(db, "system.diagnostic_report", actor_id=user.id, actor_name=user.username, ip=client_ip(request),
                     resource="system", details={"deployments": len(body["deployments"]), "failed_jobs": len(body["failed_jobs"]),
                                                 "node_logs_of": deployment})
        db.commit()
        name = "office-unbound-diagnostics-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".json"
        return Response(json.dumps(body, indent=1, sort_keys=True, default=str) + "\n", media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
