#!/usr/bin/env python3
"""Dated exceptions for the dependency audit gates (.github/pip-audit-exceptions.txt): pip-audit (owner decision 2026-12-24) and
cargo audit for desktop/Cargo.lock (owner decision 2026-12-27).

  pip_audit_exceptions.py args <lock file>   -> the ignore arguments for that lock file (one per line), nothing if none:
                                                --ignore-vuln=<id> for pip-audit, --ignore=<RUSTSEC id> for a Cargo.lock
  pip_audit_exceptions.py check              -> exit 1 if a line is malformed, expired, names a lock file that does not exist, or has no
                                                register row in docs/status/SECURITY-REMEDIATION.md
No wildcard, no package-wide or repository-wide exception: an advisory id, the lock files, an expiry at most 90 days ahead."""
from __future__ import annotations

import datetime as dt
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / ".github/pip-audit-exceptions.txt"
REGISTER = ROOT / "docs/status/SECURITY-REMEDIATION.md"
MAX_DAYS = 90
LINE = re.compile(r"^(?P<id>(GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d{1,6}|CVE-\d{4}-\d{4,7}|RUSTSEC-\d{4}-\d{4})) (?P<pkg>[A-Za-z0-9._-]+) "
                  r"(?P<exp>\d{4}-\d{2}-\d{2}) (?P<locks>[^ ]+) (?P<row>[A-Z0-9]+-[A-Z0-9-]+)$")


def entries(text: str) -> list[dict]:
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        m = LINE.match(ln)
        if not m:
            raise ValueError(f"line {n}: not '<advisory> <package> <YYYY-MM-DD> <lock>[,<lock>] <register row>'")
        e = m.groupdict()
        e["exp"] = dt.date.fromisoformat(e["exp"])
        e["locks"] = e["locks"].split(",")
        out.append(e)
    return out


def problems(es: list[dict], today: dt.date, root: Path = ROOT, register: str | None = None) -> list[str]:
    reg = register if register is not None else REGISTER.read_text()
    bad = []
    for e in es:
        if e["exp"] < today:
            bad.append(f"{e['id']} ({e['pkg']}): exception expired on {e['exp']}; lock a fixed version or renew it with the owner")
        elif (e["exp"] - today).days > MAX_DAYS:
            bad.append(f"{e['id']}: expiry {e['exp']} is more than {MAX_DAYS} days ahead")
        bad += [f"{e['id']}: lock file {lk} does not exist" for lk in e["locks"] if not (root / lk).is_file()]
        rust = e["id"].startswith("RUSTSEC-")
        bad += [f"{e['id']}: {'a RustSec advisory needs a Cargo.lock' if rust else 'a Cargo.lock needs a RustSec advisory id'}, not {lk}"
                for lk in e["locks"] if lk.endswith("Cargo.lock") != rust]
        if not re.search(rf"^\| {re.escape(e['row'])} \|.*{re.escape(e['id'])}", reg, re.M):
            bad.append(f"{e['id']}: register row {e['row']} in SECURITY-REMEDIATION.md does not name it")
    return bad


def ignore_args(es: list[dict], lock: str, today: dt.date) -> list[str]:
    flag = "--ignore" if lock.endswith("Cargo.lock") else "--ignore-vuln"   # cargo audit / pip-audit
    return [f"{flag}={e['id']}" for e in es if lock in e["locks"] and e["exp"] >= today]


def main(argv: list[str]) -> int:
    today = dt.date.today()
    try:
        es = entries(FILE.read_text()) if FILE.exists() else []
    except ValueError as e:
        print(f"pip-audit exceptions: {e}", file=sys.stderr)
        return 1
    if argv[1:2] == ["args"] and len(argv) == 3:
        for a in ignore_args(es, argv[2], today):   # nothing at all when there is none (no empty argument for pip-audit)
            print(a)
        return 0
    if argv[1:] == ["check"]:
        bad = problems(es, today)
        for b in bad:
            print(f"pip-audit exceptions: {b}", file=sys.stderr)
        for e in es:
            print(f"exception {e['id']} ({e['pkg']}) until {e['exp']} in {', '.join(e['locks'])} [{e['row']}]")
        return 1 if bad else 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
