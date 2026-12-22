#!/usr/bin/env python3
"""Weekly audit report: turns the results of the weekly quality workflow's jobs into one human-readable summary ($GITHUB_STEP_SUMMARY)
and one machine-readable file (audit-report.json). States: PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE, UNAVAILABLE. A job that was
skipped, cancelled or never finished is NOT RUN, never PASS. Inputs come from the environment: NEEDS (toJSON(needs)), and the
GitHub context variables. usage: audit_report.py <out.json>"""
import datetime
import json
import os
import sys

STATES = ("PASS", "FAIL", "WARNING", "NOT RUN", "NOT APPLICABLE", "UNAVAILABLE")


def state_of(job: dict) -> str:
    result = job.get("result")
    declared = (job.get("outputs") or {}).get("state", "")
    if result == "success":
        return declared if declared in STATES else "PASS"
    if result == "failure":
        return "UNAVAILABLE" if declared == "UNAVAILABLE" else "FAIL"
    return "NOT RUN"   # skipped, cancelled, or no result


def main() -> int:
    needs = json.loads(os.environ.get("NEEDS") or "{}")
    version = open("VERSION").read().strip() if os.path.exists("VERSION") else "unknown"
    checks = []
    for name, job in sorted(needs.items()):
        o = job.get("outputs") or {}
        checks.append({"check": name, "state": state_of(job), "tool": o.get("tool", ""), "detail": o.get("detail", "")})
    report = {
        "repository": os.environ.get("GITHUB_REPOSITORY", ""), "version": version, "commit": os.environ.get("GITHUB_SHA", ""),
        "executed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run": f"{os.environ.get('GITHUB_SERVER_URL', '')}/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}",
        "checks": checks,
        "not_in_this_workflow": {
            "unit/integration tests and Python coverage": "backend workflow (weekly schedule + every pull request); coverage artifact there",
            "CodeQL": "codeql workflow (weekly + every pull request)",
            "secret scan, pip-audit, npm audit, cargo-audit, licences": "security workflow (weekly + every pull request)",
            "frontend coverage": "UNAVAILABLE: no coverage provider in the frontend lock file yet (docs/TESTING.md)",
            "duplicate-code measurement": "UNAVAILABLE: no duplicate-code tool adopted yet (docs/TESTING.md)",
        },
    }
    json.dump(report, open(sys.argv[1], "w"), indent=1)
    md = [f"## Weekly audit report: {report['repository']} {version} @ {report['commit'][:12]}", "",
          f"Executed {report['executed_at']}.", "", "| Check | State | Tool | Detail |", "|---|---|---|---|"]
    md += [f"| {c['check']} | **{c['state']}** | {c['tool']} | {c['detail']} |" for c in checks]
    md += ["", "Covered by other workflows or not yet available:", ""] + [f"- {k}: {v}" for k, v in report["not_in_this_workflow"].items()]
    text = "\n".join(md) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text)
    return 1 if any(c["state"] in ("FAIL", "NOT RUN", "UNAVAILABLE") for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
