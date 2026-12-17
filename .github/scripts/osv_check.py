#!/usr/bin/env python3
"""OSV-Scanner result gate (weekly quality workflow). Every advisory found in a lock file must be either absent or listed, by its ID,
in a reviewed exception register (docs/status/rust-dependency-exceptions.md for crates; the register states scope, reason, owner and
review date). An unlisted advisory fails. Writes a Markdown table to $GITHUB_STEP_SUMMARY when set.
usage: osv_check.py <osv.json> <exception register.md> [...]            exit 1 on an unlisted advisory"""
import json
import os
import re
import sys


def main(argv: list[str]) -> int:
    data = json.load(open(argv[1]))
    listed: set[str] = set()
    for reg in argv[2:]:
        listed |= set(re.findall(r"\b(?:RUSTSEC-\d{4}-\d{4}|GHSA-[\w-]{14}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+)\b", open(reg).read()))
    rows, unlisted = [], 0
    for res in data.get("results", []):
        src = res["source"]["path"].split(os.getcwd() + "/")[-1]
        for p in res.get("packages", []):
            for v in p.get("vulnerabilities", []):
                ok = v["id"] in listed or any(a in listed for a in v.get("aliases", []))
                unlisted += not ok
                rows.append((src, p["package"]["name"], p["package"]["version"], v["id"], (v.get("summary") or "")[:80],
                             "documented exception" if ok else "UNLISTED"))
    md = ["| Lock file | Package | Version | Advisory | Summary | State |", "|---|---|---|---|---|---|"]
    md += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} |" for r in rows] or ["| - | - | - | - | no known advisories | PASS |"]
    out = "### OSV-Scanner: advisories in lock files\n\n" + "\n".join(md) + f"\n\n{len(rows)} advisories, {unlisted} unlisted.\n"
    print(out)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(out)
    return 1 if unlisted else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
