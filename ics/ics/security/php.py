"""PHP security compliance of groupware nodes (owner brief 2026-12-22, roadmap P2.21).

The node agent reports what is installed and running (`pkg.security_status`, profile php, agent >= 0.10.34: READ-ONLY, no apt update, no
restart). This module compares that report with the version-controlled baseline blueprints/catalog/security/php.yaml and returns one status:

    green   verified and patched
    yellow  a security update is available, support ends soon, data is stale, or something needs attention that is not a known vulnerability
    red     known vulnerable (installed revision below the floor, old binary still running), unsupported, or from an untrusted source
    gray    unable to verify (agent unreachable or too old, no baseline for this OS)
    na      PHP is not required on this node and not installed

Distributions backport fixes into their own branch (Ubuntu 24.04 keeps 8.3.6 and adds revisions), so the floor is a distribution PACKAGE
REVISION compared with dpkg's rules (dpkg_compare), never the upstream number `php -v` prints. Nothing here contacts the network or runs a
command: remote data never supplies commands, and refreshing the baseline is a reviewed commit (docs/admin/php-security.md).

Used by: the `php_security` monitoring check (daily, incidents and notifications like any check), the deployment step `verify_security`
(new and upgraded groupware is not operational with RED; rollback records instead of failing), and the console's Security panel."""
from __future__ import annotations

import hashlib
import re
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Literal
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, Field

RUNBOOK = "pkg.security_status"
CHECK_KIND = "php_security"
CHECK_INTERVAL = 86400            # daily
LISTS_STALE_SECONDS = 7 * 86400   # older package lists: "available update" is unknown (offline node or mirror)
STATUSES = ("green", "yellow", "red", "gray", "na")
_RANK = {"na": 0, "green": 1, "gray": 2, "yellow": 3, "red": 4}

# ---- Debian version comparison (Debian Policy 5.6.12; the same order `dpkg --compare-versions` uses) ------------------------------------

_VER_RE = re.compile(r"^(?:(\d+):)?([0-9][A-Za-z0-9.+~:-]*?)(?:-([A-Za-z0-9.+~]+))?$")


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not diff:
                diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def _split(v: str) -> tuple[int, str, str]:
    m = _VER_RE.fullmatch(v.strip())
    if not m:
        raise ValueError(f"not a Debian version: {v!r}")
    return int(m.group(1) or 0), m.group(2), m.group(3) or ""


def dpkg_compare(a: str, b: str) -> int:
    """-1, 0 or 1 as a sorts before, equal to or after b under dpkg's rules (epoch, upstream, revision; '~' sorts before everything)."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_part(ua, ub) or _cmp_part(ra, rb)


# ---- baseline ---------------------------------------------------------------------------------------------------------------------------

class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Advisory(_M):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9-]{2,40}$")
    title: str = Field(max_length=200)
    date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    url: str = Field(pattern=r"^https://[a-z0-9.-]+/[A-Za-z0-9._~/#?=&%-]*$")


class Upstream(_M):
    min: str | None = Field(default=None, pattern=r"^\d+\.\d+\.\d+$")
    eol: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")


class Distro(_M):
    os: Literal["ubuntu", "debian"]
    release: str = Field(pattern=r"^\d{1,2}(\.\d{2})?$")
    branch: str = Field(pattern=r"^\d+\.\d+$")
    min_revision: str = Field(pattern=r"^[0-9][A-Za-z0-9.+~:-]{0,63}$")
    advisories: list[str] = []
    support_until: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")


class Baseline(_M):
    schema_: int = Field(alias="schema", ge=1, le=1)
    reviewed: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    stale_after_days: int = Field(ge=1, le=365)
    eol_warning_days: int = Field(ge=0, le=730)
    advisories: list[Advisory]
    cves: list[str] = Field(default=[], max_length=500)
    upstream: dict[str, Upstream]
    distributions: list[Distro]
    packages: list[str] = Field(min_length=1)
    fpm_pools: list[str] = []
    sha256: str = ""

    def distro(self, os_id: str | None, release: str | None) -> Distro | None:
        return next((d for d in self.distributions if d.os == os_id and d.release == release), None)

    def advisory(self, ident: str) -> Advisory | None:
        return next((a for a in self.advisories if a.id == ident), None)


def baseline_path() -> Path:
    from ..deploy.catalog import default_dir
    return default_dir() / "security" / "php.yaml"


def parse_baseline(raw: bytes) -> Baseline:
    b = Baseline.model_validate(yaml.safe_load(raw))
    for d in b.distributions:
        _split(d.min_revision)   # a floor that is not a Debian version is a broken baseline, not a passing check
        if d.branch not in b.upstream:
            raise ValueError(f"baseline: branch {d.branch} of {d.os} {d.release} has no upstream entry")
        for a in d.advisories:
            if b.advisory(a) is None:
                raise ValueError(f"baseline: unknown advisory {a}")
    b.sha256 = hashlib.sha256(raw).hexdigest()
    return b


@lru_cache(maxsize=1)
def load_baseline() -> Baseline:
    return parse_baseline(baseline_path().read_bytes())


# ---- evaluation -------------------------------------------------------------------------------------------------------------------------

_PKG_RE = re.compile(r"^php(\d+\.\d+)(?:-([a-z0-9]+))?$")


def _issue(out: list, sev: str, cat: str, msg: str, action: str | None = None) -> None:
    out.append({"severity": sev, "category": cat, "message": msg[:300], **({"action": action[:300]} if action else {})})


def _days(a: str, today: date) -> int:
    return (date.fromisoformat(a) - today).days


def evaluate(report: dict | None, bl: Baseline, today: date | None = None, *, required: bool = True, error: str | None = None) -> dict:
    """The compliance verdict for one node. `required`: the node runs a component that needs PHP (groupware). `error`: why there is no
    report (agent unreachable, runbook not offered). Never raises on a malformed report: that is GRAY, never GREEN."""
    today = today or datetime.now(timezone.utc).date()
    issues: list[dict] = []
    base = {"baseline": {"reviewed": bl.reviewed, "sha256": bl.sha256[:16]}, "pending_restart": False, "os": None, "branch": None,
            "installed": None, "required": None, "available": None, "advisories": [], "cves": [], "packages": [], "fpm": [], "mapi": None}
    if _days(bl.reviewed, today) < -bl.stale_after_days:
        _issue(issues, "yellow", "baseline", f"the PHP security baseline was last reviewed on {bl.reviewed}: newer advisories may be missing",
               "Review the vendor advisories and update blueprints/catalog/security/php.yaml (docs/admin/php-security.md).")
    if report is None or not isinstance(report, dict) or not isinstance(report.get("packages"), list):
        why = error or "the node returned no security report"
        return {**base, "status": "gray", "issues": [{"severity": "gray", "category": "verification", "message": why[:300],
                "action": "Make sure the node agent runs 0.10.34 or later and answers (Diagnostics), then run the check again."}] + issues}
    try:
        return _evaluate(report, bl, today, required, issues, base)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return {**base, "status": "gray", "issues": [{"severity": "gray", "category": "verification",
                                                       "message": f"the security report could not be read ({type(e).__name__})"}] + issues}


def _evaluate(report: dict, bl: Baseline, today: date, required: bool, issues: list, base: dict) -> dict:
    osr = report.get("os") or {}
    out = {**base, "os": f"{osr.get('id', '?')} {osr.get('version_id', '?')}"}
    pk = [p for p in report["packages"] if isinstance(p, dict) and _PKG_RE.fullmatch(str(p.get("name", "")))]
    installed = [p for p in pk if str(p.get("status", "")).endswith(" installed")]
    half = [p["name"] for p in pk if not str(p.get("status", "")).endswith((" installed", " config-files"))]
    branches = sorted({_PKG_RE.fullmatch(p["name"]).group(1) for p in installed})
    if not installed:
        if not required:
            return {**out, "status": "na", "issues": issues}
        _issue(issues, "red", "availability", "PHP is not installed: webmail, ActiveSync and calendar/contacts cannot run",
               "Re-run the groupware installation (deployment upgrade), then check again.")
    if half:
        _issue(issues, "red", "security", "PHP packages are not fully installed: " + ", ".join(sorted(half)[:8]) +
               " (an interrupted update; the running code may be old)", "Run 'Repair packages' (Diagnostics), then apply the security update again.")
    if len(branches) > 1:
        _issue(issues, "yellow", "compatibility", "several PHP branches are installed: " + ", ".join(branches),
               "Only one branch may serve the groupware; remove the other through a reviewed change.")
    d = bl.distro(osr.get("id"), osr.get("version_id"))
    if d is None:
        if installed:
            _issue(issues, "gray", "verification", f"no PHP security baseline for {out['os']}",
                   "Add the distribution to blueprints/catalog/security/php.yaml after checking its advisories.")
        return _finish(out, issues, today, bl, None)
    out.update(branch=d.branch, required=d.min_revision,
               advisories=[a.model_dump() for a in (bl.advisory(x) for x in d.advisories) if a is not None])
    rep = report.get("repo") or {}
    if rep.get("ok") is False:
        _issue(issues, "red", "trust", f"the package sources are not as created ({str(rep.get('code'))[:40]}): updates cannot be trusted",
               "Do not install anything on this node; investigate the apt sources and keyrings under /etc/ou-agent/apt.")
    vulnerable, avail = _package_rows(installed, d, issues, out)
    if installed:
        cur = [p.get("installed") for p in installed if _PKG_RE.fullmatch(p["name"]).group(1) == d.branch and p.get("installed")]
        out["installed"] = min(cur, key=_Key) if cur else None
    out["available"] = avail
    if vulnerable:
        low = sorted(r["name"] for r in out["packages"] if r.get("below_floor"))
        out["cves"] = list(bl.cves)
        fix = f"Apply the security update (deployment upgrade or rollout); the archive offers {avail}." if avail and dpkg_compare(avail, d.min_revision) >= 0 \
            else "The configured archive does not offer the fixed revision yet: check the node's mirror (it may be offline or behind), then apply."
        _issue(issues, "red", "security", f"{len(low)} PHP package(s) below {d.min_revision}: " + ", ".join(low[:10]), fix)
    elif avail:
        _issue(issues, "yellow", "security", f"a newer PHP security revision is available: {avail}",
               "Schedule the update (rollout in the next maintenance window).")
    need = {f"php{d.branch}-{s}" for s in bl.packages}
    have = {p["name"] for p in installed}
    if required and installed:
        miss = sorted(need - have)
        if miss:
            _issue(issues, "yellow", "compatibility", "PHP extensions the groupware needs are missing: " + ", ".join(miss[:10]),
                   "Re-run the groupware installation (deployment upgrade).")
    _freshness(report, issues)
    if report.get("truncated"):
        _issue(issues, "yellow", "verification", "the report lists only the first 64 PHP packages")
    _fpm(report, d.branch, bl, issues, out, required)
    _mapi(report, d.branch, issues, out)
    _lifecycle(d, bl, today, issues)
    return _finish(out, issues, today, bl, d)


def _package_rows(installed: list, d, issues: list, out: dict) -> tuple[bool, str | None]:
    """Each installed PHP package against the floor and its origin; returns (any below the floor, newest distro candidate)."""
    vulnerable, avail = False, None
    for p in installed:
        n, b, inst, cand = p["name"], _PKG_RE.fullmatch(p["name"]).group(1), p.get("installed"), p.get("candidate")
        frm, cfrom = p.get("installed_from"), p.get("candidate_from")
        row = {"name": n, "installed": inst, "candidate": cand, "installed_from": frm}
        out["packages"].append(row)
        if b != d.branch:
            _issue(issues, "red", "trust", f"{n} {inst}: PHP {b} is not {d.os} {d.release}'s own branch ({d.branch}); no backported fixes are "
                   "tracked for it", "Remove the third-party PHP branch through a reviewed change.")
            continue
        if not inst:
            _issue(issues, "gray", "verification", f"{n}: installed version unknown")
            continue
        if dpkg_compare(inst, d.min_revision) < 0:
            vulnerable = True
            row["below_floor"] = True
        if frm in ("ou", "mixed"):
            _issue(issues, "red", "trust", f"{n} {inst} comes from the Office Unbound repository, which never ships PHP",
                   "Investigate the repository contents; reinstall PHP from the distribution archive.")
        elif frm == "local" and not (cand and cfrom == "distro" and dpkg_compare(cand, inst) > 0):
            _issue(issues, "red", "trust", f"{n} {inst} is not served by any configured distribution archive (unknown origin)",
                   "Reinstall the package from the distribution archive through the security update.")
        if cand and cfrom == "distro" and dpkg_compare(cand, inst) > 0:
            avail = cand if avail is None or dpkg_compare(cand, avail) > 0 else avail
    return vulnerable, avail


def _freshness(report: dict, issues: list) -> None:
    age = report.get("lists_age_seconds")
    if not isinstance(age, int) or age > LISTS_STALE_SECONDS:
        _issue(issues, "yellow", "freshness", "the node's package lists are " + (f"{age // 86400} days old" if isinstance(age, int) else "missing") +
               ": whether a newer security update exists is unknown (offline node or mirror)",
               "The next security update fetches fresh lists; check the node's mirror if this persists.")


def _lifecycle(d, bl: Baseline, today: date, issues: list) -> None:
    left = _days(d.support_until, today)
    if left < 0:
        _issue(issues, "red", "lifecycle", f"{d.os} {d.release} security support ended on {d.support_until}", "Plan the move to a supported release.")
    elif left <= bl.eol_warning_days:
        _issue(issues, "yellow", "lifecycle", f"{d.os} {d.release} security support ends on {d.support_until} ({left} days)",
               "Plan the move to a supported release.")


class _Key:
    def __init__(self, v: str):
        self.v = v

    def __lt__(self, o: _Key) -> bool:
        return dpkg_compare(self.v, o.v) < 0


def _fpm(report: dict, branch: str, bl: Baseline, issues: list, out: dict, required: bool) -> None:
    for f in report.get("fpm") or []:
        if not isinstance(f, dict):
            continue
        row = {k: f.get(k) for k in ("branch", "unit", "active", "processes", "stale_processes", "config_test", "pools", "sockets")}
        out["fpm"].append(row)
        if int(f.get("stale_processes") or 0) > 0:
            out["pending_restart"] = True
            _issue(issues, "red", "security", f"{f['stale_processes']} PHP-FPM process(es) still run the replaced binary of {f.get('unit')}: the old code is in memory",
                   f"Reload {f.get('unit')} (the security update does this; or apply it again).")
        if f.get("config_test") not in (None, "ok"):
            _issue(issues, "yellow", "availability", f"{f.get('unit')}: configuration test failed ({str(f.get('config_test'))[:120]})",
                   "Re-apply the groupware configuration (deployment upgrade).")
        if required and f.get("branch") == branch:
            if f.get("active") != "active":
                _issue(issues, "yellow", "availability", f"{f.get('unit')} is {f.get('active') or 'not running'}", "Check the service on the Diagnostics tab.")
            miss = sorted(set(bl.fpm_pools) - set(f.get("pools") or []))
            if miss:
                _issue(issues, "yellow", "availability", "PHP-FPM pools missing: " + ", ".join(miss), "Re-apply the groupware configuration.")
    fb = sorted({str(f.get("branch")) for f in report.get("fpm") or [] if isinstance(f, dict)})
    if len(fb) > 1:
        _issue(issues, "yellow", "compatibility", "PHP-FPM of several branches is installed: " + ", ".join(fb),
               "The groupware configuration needs exactly one; remove the other through a reviewed change.")


def _mapi(report: dict, branch: str, issues: list, out: dict) -> None:
    m = report.get("mapi")
    if not isinstance(m, dict):
        return
    prov = (m.get("provided") or {}).get(branch) or []
    ok = bool(m.get("requires")) and m.get("requires") in prov
    out["mapi"] = {"installed": m.get("installed"), "requires": m.get("requires"), "provided": prov, "compatible": ok, "module": m.get("module")}
    if not ok:
        _issue(issues, "red", "compatibility", f"php-mapi {m.get('installed')} needs {m.get('requires')}, PHP {branch} provides "
               + (", ".join(prov) or "nothing"), "Do not change the PHP branch: php-mapi must be rebuilt for it first (blueprints/build/gromox).")
    elif m.get("module") is False:
        _issue(issues, "yellow", "compatibility", "the php-mapi module file is missing", "Re-run the groupware installation.")


def _finish(out: dict, issues: list, today: date, bl: Baseline, d: Distro | None) -> dict:
    status = "green"
    for i in issues:
        if _RANK[i["severity"]] > _RANK[status]:
            status = i["severity"]
    return {**out, "status": status, "issues": issues}


def blocking(result: dict) -> list[str]:
    """What stops a new or upgraded groupware node from going into service: any RED issue, or not being able to verify at all."""
    return [i["message"] for i in result.get("issues", []) if i["severity"] == "red"] or \
        ([i["message"] for i in result.get("issues", []) if i["severity"] == "gray"] if result.get("status") == "gray" else [])


def summary(result: dict) -> str:
    s = result.get("status", "gray")
    head = {"green": "patched", "yellow": "attention", "red": "VULNERABLE or untrusted", "gray": "cannot verify", "na": "PHP not used"}[s]
    first = next((i["message"] for i in result.get("issues", []) if i["severity"] == s), None)
    ver = f" (PHP {result.get('branch')} {result.get('installed')}, floor {result.get('required')})" if result.get("installed") else ""
    return f"{s.upper()} {head}{ver}" + (f": {first}" if first else "")


# ---- monitoring check kind `php_security` (daily) ---------------------------------------------------------------------------------------

class PhpSecurityCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: UUID
    vm: str = Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")
    required: bool = True


def check_config(node_id: str, vm: str, required: bool = True) -> dict:
    return PhpSecurityCheck.model_validate({"node_id": node_id, "vm": vm, "required": required}).model_dump(mode="json")


def run_node(rt, node_id: str, *, required: bool = True, deadline: float = 120.0) -> dict:
    """Ask the node agent for its report (read-only) and evaluate it. Never raises: an unreachable agent is GRAY."""
    from ..agentclient import AgentError
    from ..guest import agentcall
    try:
        resp = agentcall.execute(rt, node_id, RUNBOOK, {"profile": "php"}, deadline=deadline)
    except (AgentError, ValueError) as e:
        return evaluate(None, load_baseline(), required=required, error=f"node agent did not answer the security check: {str(e)[:160]}")
    res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
    if resp.get("status") != "ok" or "rejected" in res or res.get("error"):
        why = (res.get("rejected") or {}).get("code") or res.get("error") or resp.get("code") or resp.get("status")
        return evaluate(None, load_baseline(), required=required,
                        error=f"the node agent refused or failed the security check ({str(why)[:60]}); it needs agent 0.10.34 or later")
    inner = res.get("result") if isinstance(res.get("result"), dict) else res   # the agent wraps the root helper's result
    return evaluate(inner, load_baseline(), required=required)


_OUTCOME = {"green": "ok", "na": "ok", "yellow": "warning", "gray": "warning", "red": "critical"}


def evaluate_check(rt, cfg: dict):
    """monitor._run_one for kind php_security."""
    from .. import checks
    c = PhpSecurityCheck.model_validate(cfg)
    r = run_node(rt, str(c.node_id), required=c.required)
    return checks.Outcome(_OUTCOME[r["status"]], summary(r)[:300], None, {"php": r})
