#!/usr/bin/env python3
"""OSV-Scanner result gate (weekly quality workflow). Every advisory found in a lock file must be either absent or listed, by its ID,
in a reviewed exception register (docs/status/rust-dependency-exceptions.md for crates; the register states scope, reason, owner and
review date). An unlisted advisory fails. Writes a Markdown table to $GITHUB_STEP_SUMMARY when set.
usage: osv_check.py <osv.json> <exception register.md> [...]            exit 1 on an unlisted advisory"""
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import pip_audit_exceptions as pae  # noqa: E402


def dated_exception(src, pkg, vulnerability, entries, today):
    """Only an exact, unexpired advisory + package + lock match qualifies (PyPI, or crates.io for a RustSec line on a Cargo.lock)."""
    def normalize(name):
        return re.sub(r"[-_.]+", "-", name).lower()
    if pkg.get("ecosystem") not in ("PyPI", "crates.io"):
        return None
    ids = {vulnerability["id"], *vulnerability.get("aliases", [])}
    return next((entry for entry in entries if entry["id"] in ids and src in entry["locks"]
                 and normalize(entry["pkg"]) == normalize(pkg["name"]) and entry["exp"] >= today), None)


def main(argv: list[str]) -> int:
    data = json.load(open(argv[1]))
    listed: set[str] = set()
    for reg in argv[2:]:
        listed |= set(re.findall(r"\b(?:RUSTSEC-\d{4}-\d{4}|GHSA-[\w-]{14}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+)\b", open(reg).read()))
    today = dt.date.today()
    entries = pae.entries(pae.FILE.read_text()) if pae.FILE.exists() else []
    problems = pae.problems(entries, today)
    if problems:
        print("Invalid dated dependency exceptions:\n" + "\n".join(problems), file=sys.stderr)
        return 1
    rows, unlisted = [], 0
    for res in data.get("results", []):
        src = os.path.relpath(res["source"]["path"], ROOT)
        for p in res.get("packages", []):
            for v in p.get("vulnerabilities", []):
                rust_ok = src == "desktop/Cargo.lock" and (v["id"] in listed or any(a in listed for a in v.get("aliases", [])))
                dated = dated_exception(src, p["package"], v, entries, today)
                ok = rust_ok or dated is not None
                state = f"documented exception until {dated['exp']}" if dated else ("documented exception" if rust_ok else "UNLISTED")
                unlisted += not ok
                rows.append((src, p["package"]["name"], p["package"]["version"], v["id"], (v.get("summary") or "")[:80],
                             state))
    md = ["| Lock file | Package | Version | Advisory | Summary | State |", "|---|---|---|---|---|---|"]
    md += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} |" for r in rows] or ["| - | - | - | - | no known advisories | PASS |"]
    out = "### OSV-Scanner: advisories in lock files\n\n" + "\n".join(md) + f"\n\n{len(rows)} advisories, {unlisted} unlisted.\n"
    print(out)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(out)
    return 1 if unlisted else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
