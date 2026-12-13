#!/usr/bin/env python3
"""Fails when `cargo audit --json` reports a warning (unmaintained, unsound, yanked, notice) for a crate that has no row in the
exceptions document, or a vulnerability at all. Rows for crates no longer reported are listed as stale (they must be removed), so the
document always matches the lock file. usage: rust_audit_check.py <cargo-audit.json> <rust-dependency-exceptions.md>"""
import json
import re
import sys


def main(report: str, doc: str) -> int:
    d = json.load(open(report))
    text = open(doc).read()
    documented = set(re.findall(r"^\| `([A-Za-z0-9_-]+)` \| (RUSTSEC-\d{4}-\d{4})", text, re.M))
    reported = {(w["package"]["name"], w["advisory"]["id"]) for ws in d.get("warnings", {}).values() for w in ws if w.get("advisory")}
    vulns = [(v["package"]["name"], v["advisory"]["id"]) for v in d.get("vulnerabilities", {}).get("list", [])]
    rc = 0
    for name, adv in vulns:
        print(f"VULNERABILITY {adv} in {name}: fix it, it cannot be documented away")
        rc = 1
    for name, adv in sorted(reported - documented):
        print(f"UNDOCUMENTED {adv} ({name}): add a row to {doc} (parent, targets, why it cannot be removed yet) or remove the crate")
        rc = 1
    for name, adv in sorted(documented - reported):
        print(f"STALE row {adv} ({name}) in {doc}: no longer reported, remove the row")
        rc = 1
    print(f"rust audit: {len(vulns)} vulnerabilities, {len(reported)} warnings, all documented" if rc == 0 else "rust audit: FAILED")
    return rc


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
