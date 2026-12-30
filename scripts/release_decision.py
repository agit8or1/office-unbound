#!/usr/bin/env python3
"""Machine-readable release decision for one exact commit (secure development directive 2026-12-30, section 25; docs/RELEASE_CHECKLIST.md).

    python3 scripts/release_decision.py --version 0.14.15 [--commit SHA] [--out decision.json]

Exit status: 0 = allow, 1 = block, 2 = the decision could not be computed (missing data or tools: never treated as a pass).

Every control is evaluated from evidence bound to the commit: GitHub check runs whose head_sha is the commit, the repository's own
security alerts (read-only API), and files read from the commit itself (`git show <sha>:<path>`, not the working tree). Controls the
tool cannot run (the full local gate, install and upgrade tests) are `not_verified` and block until a record for the commit is given
(`--evidence`, written by scripts/release_gate.py) in which every step passed and whose log still matches its recorded SHA-256.
Prose, status names or flags given on the command line are never accepted as proof. The decision expires after 24 hours and names the policy digest
(this script, the release checklist, the remediation register, the dated exceptions) it was computed under; recompute after any change.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "agit8or1/office-unbound"
RULESET = 30372177
POLICY_FILES = ["scripts/release_decision.py", "docs/RELEASE_CHECKLIST.md", "docs/status/SECURITY-REMEDIATION.md", ".github/pip-audit-exceptions.txt"]
# Workflows the checklist requires green on the release commit, by check-run name (in addition to the ruleset's required checks).
CHECKLIST_RUNS = {"calculate": "dev-status", "check": "roadmap"}      # job name -> workflow (frontend's job "build" is required already)
# A required check that only runs on pull requests may be `skipped` on a push to main; nothing else may be skipped.
PR_ONLY = {"dependency-review"}
# What the tool cannot verify; each needs evidence produced for this commit (docs/RELEASE_CHECKLIST.md "Tests" and "Install").
MANUAL = {
    "full-local-gate": "pytest (full suite), portal, migration, vitest, typecheck, build with no static drift, Playwright e2e, doc links",
    "install-upgrade": "fresh install of the bundle where the installer changed; upgrade from the previous release",
}
BLOCKING = {"Critical", "High"}
OPEN_STATES = ("Open", "Partial")


class Unavailable(Exception):
    """Data needed for a control could not be obtained: the decision cannot be computed."""


def _run(*argv: str) -> str:
    r = subprocess.run(list(argv), cwd=ROOT, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        # Neither output stream is safe to echo on an API failure.
        raise Unavailable(f"{argv[0]} failed (exit {r.returncode})")
    return r.stdout


def gh_json(path: str):
    return json.loads(_run("gh", "api", "-H", "Accept: application/vnd.github+json", path))


def at_commit(sha: str, path: str) -> str:
    return _run("git", "show", f"{sha}:{path}")


# --- controls: pure functions over the gathered evidence (tested in ics/tests/test_release_decision.py) ---------------------------------

def check_runs_control(sha: str, required: list[str], runs: list[dict]) -> dict:
    by_name: dict[str, list[dict]] = {}
    for r in runs:
        if r.get("head_sha") == sha:
            by_name.setdefault(r["name"], []).append(r)
    failed, evidence = [], []
    for name in list(required) + [n for n in CHECKLIST_RUNS if n not in required]:
        rs = by_name.get(name, [])
        if not rs:
            failed.append(f"{name}: no check run on {sha[:12]}")
            continue
        # A pending rerun has no completion timestamp. An earlier success cannot cover it.
        latest = max(rs, key=lambda r: (r.get("status") != "completed", r.get("completed_at") or ""))
        concl = latest.get("conclusion")
        if latest.get("status") != "completed":
            failed.append(f"{name}: still {latest.get('status')}")
        elif concl == "success" or (concl == "skipped" and name in PR_ONLY):
            evidence.append({"check": name, "conclusion": concl, "url": latest.get("html_url"), "id": latest.get("id")})
        else:
            failed.append(f"{name}: {concl}")
    return {"control": "ci-checks", "status": "fail" if failed else "pass", "failures": failed, "evidence": evidence}


def register_control(register_md: str) -> dict:
    failed = []
    for line in register_md.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 4 or not re.fullmatch(r"[A-Z0-9]+(-[A-Z0-9]+)+", cells[0]):
            continue
        fid, sev, status = cells[0], cells[1], cells[3]
        if sev in BLOCKING and status.startswith(OPEN_STATES):
            failed.append(f"{fid} ({sev}) is {status.split('(')[0].strip()}: needs a fix or an approved, dated exception")
    return {"control": "remediation-register", "status": "fail" if failed else "pass", "failures": failed,
            "evidence": [{"file": "docs/status/SECURITY-REMEDIATION.md"}]}


def exceptions_control(problems: list[str]) -> dict:
    return {"control": "dated-exceptions", "status": "fail" if problems else "pass", "failures": problems,
            "evidence": [{"file": ".github/pip-audit-exceptions.txt"}]}


def credential_alert_control() -> dict:
    """Ask gh for counts only. Every open alert blocks, on every page."""
    counts = _run("gh", "api", "--paginate", "--jq", 'if type == "array" then length else -1 end',
                  "-H", "Accept: application/vnd.github+json",
                  f"repos/{REPO}/secret-scanning/alerts?state=open&per_page=100").splitlines()
    if not counts or not all(re.fullmatch(r"[0-9]{1,3}", n) and int(n) <= 100 for n in counts):
        raise Unavailable("Could not verify the open credential alert count")
    total = sum(int(n) for n in counts)
    return {"control": "secret-scanning", "status": "fail" if total else "pass",
            "failures": ["Open credential alerts require review in GitHub"] if total else [],
            "evidence": [{"open_alerts": total}]}


def alerts_control(name: str, alerts: list[dict], severity_of) -> dict:
    bad = [f"#{a.get('number')} {severity_of(a)}" for a in alerts if a.get("state") == "open" and severity_of(a) in ("critical", "high", None)]
    return {"control": name, "status": "fail" if bad else "pass", "failures": bad, "evidence": [{"open_alerts": len(alerts)}]}


def version_control(version: str, files: dict[str, str]) -> dict:
    failed = []
    if files["VERSION"].strip() != version:
        failed.append(f"VERSION is {files['VERSION'].strip()!r}, not {version!r}")
    if f"## [{version}]" not in files["CHANGELOG.md"]:
        failed.append(f"CHANGELOG.md has no section for {version}")
    if json.loads(files["docs/progress.json"]).get("current_version") != version:
        failed.append(f"docs/progress.json current_version is not {version}")
    return {"control": "version-records", "status": "fail" if failed else "pass", "failures": failed, "evidence": []}


def _log_digest(path: str) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def evidence_problem(e: dict | None, sha: str, log_digest=_log_digest) -> str | None:
    """Why this record does not prove the control for `sha` (None: it does). Records are written by scripts/release_gate.py."""
    if not e:
        return "no evidence"
    if e.get("commit") != sha:
        return f"evidence is for {str(e.get('commit'))[:12]}"
    if e.get("result") != "pass":
        return f"result is {e.get('result')!r}"
    if not isinstance(e.get("log"), str) or not e["log"].strip() or not e.get("log_sha256"):
        return "no log with its SHA-256"
    if log_digest(e["log"]) != e["log_sha256"]:
        return "the log is missing or does not match its recorded SHA-256"
    steps = e.get("steps")
    if not steps or any(s.get("status") != "pass" for s in steps):
        return "not every step ran and passed"
    return None


def manual_controls(evidence: dict[str, dict], sha: str, log_digest=_log_digest) -> list[dict]:
    out = []
    for name, what in MANUAL.items():
        e = evidence.get(name)
        why = evidence_problem(e, sha, log_digest)
        if why is None:
            # Retain a reference to the supplied record, never arbitrary fields or log contents.
            digest = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()
            out.append({"control": name, "status": "pass", "failures": [],
                        "evidence": [{"commit": sha, "record_sha256": digest, "log_sha256": e["log_sha256"]}]})
        else:
            out.append({"control": name, "status": "not_verified", "failures": [f"{why} ({sha[:12]}): {what}"], "evidence": []})
    return out


def decide(sha: str, tree: str, version: str, controls: list[dict], policy_digest: str, now: dt.datetime) -> dict:
    failing = [c for c in controls if c["status"] != "pass"]
    allow = not failing
    return {
        "project": REPO, "version": version, "commit": sha, "tree": tree, "policy_digest": policy_digest,
        "generated_at": now.isoformat(timespec="seconds"), "expires_at": (now + dt.timedelta(hours=24)).isoformat(timespec="seconds"),
        "decision": "allow" if allow else "block",
        "allowed_actions": ["tag", "release"] if allow else ["edit", "test", "remediation-branch"],
        "failed_controls": [{"control": c["control"], "status": c["status"], "failures": c["failures"]} for c in failing],
        "controls": controls,
        "next_safe_action": "tag this exact commit and publish the same artifacts" if allow else
            f"resolve {failing[0]['control']}: {failing[0]['failures'][0]}",
    }


def policy_digest(sha: str) -> str:
    """The evaluating script as it runs (load it from a protected revision: main or the release tag), plus the policy files at the commit."""
    h = hashlib.sha256()
    for p in POLICY_FILES:
        body = Path(__file__).read_text() if p == "scripts/release_decision.py" else at_commit(sha, p)
        h.update(p.encode() + b"\0" + body.encode() + b"\0")
    return "sha256:" + h.hexdigest()


def _exception_problems(sha: str, today: dt.date) -> list[str]:
    spec = importlib.util.spec_from_file_location("pae", ROOT / "scripts/pip_audit_exceptions.py")
    pae = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pae)
    entries = pae.entries(at_commit(sha, ".github/pip-audit-exceptions.txt"))
    return pae.problems(entries, today, register=at_commit(sha, "docs/status/SECURITY-REMEDIATION.md"))


def gather(sha: str, version: str, evidence_files: list[str], now: dt.datetime) -> dict:
    ruleset = gh_json(f"repos/{REPO}/rulesets/{RULESET}")
    required = [c["context"] for r in ruleset["rules"] if r["type"] == "required_status_checks"
                for c in r["parameters"]["required_status_checks"]]
    runs = gh_json(f"repos/{REPO}/commits/{sha}/check-runs?per_page=100")["check_runs"]
    dependabot = gh_json(f"repos/{REPO}/dependabot/alerts?state=open&per_page=100")
    codeql = gh_json(f"repos/{REPO}/code-scanning/alerts?state=open&per_page=100")
    files = {p: at_commit(sha, p) for p in ("VERSION", "CHANGELOG.md", "docs/progress.json")}
    evidence = {}
    for f in evidence_files:
        e = json.loads(Path(f).read_text())
        evidence[e.get("control", "")] = e
    controls = [
        check_runs_control(sha, required, runs),
        register_control(at_commit(sha, "docs/status/SECURITY-REMEDIATION.md")),
        exceptions_control(_exception_problems(sha, now.date())),
        credential_alert_control(),
        alerts_control("dependabot", dependabot, lambda a: (a.get("security_advisory") or {}).get("severity")),
        # The checklist's rule is about CodeQL; OpenSSF Scorecard posture alerts (branch protection, maintained, ...) are listed, not blocking.
        alerts_control("code-scanning", [a for a in codeql if (a.get("tool") or {}).get("name") == "CodeQL"],
                       lambda a: (a.get("rule") or {}).get("security_severity_level") or "low"),
        version_control(version, files),
        *manual_controls(evidence, sha),
    ]
    return {"controls": controls}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", required=True)
    ap.add_argument("--commit", default="HEAD")
    ap.add_argument("--evidence", action="append", default=[], help="JSON evidence file for a manual control, bound to the commit")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        sha = _run("git", "rev-parse", "--verify", f"{a.commit}^{{commit}}").strip()
        tree = _run("git", "rev-parse", f"{sha}^{{tree}}").strip()
        controls = gather(sha, a.version, a.evidence, now)["controls"]
        result = decide(sha, tree, a.version, controls, policy_digest(sha), now)
    except (Unavailable, KeyError, ValueError) as e:
        print(json.dumps({"decision": "unavailable", "reason": str(e)[:300]}), file=sys.stderr)
        return 2
    text = json.dumps(result, indent=2)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(text)
    return 0 if result["decision"] == "allow" else 1


if __name__ == "__main__":
    sys.exit(main())
