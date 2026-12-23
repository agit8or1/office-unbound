#!/usr/bin/env python3
"""PHP security baseline freshness (roadmap P2.21): compare blueprints/catalog/security/php.yaml with what the distributions' security
pockets serve NOW, and the groupware catalog floors with the baseline. Read-only: it downloads the public, signed-archive Packages indexes
(data only, never executed), changes no file and proposes nothing automatically. A newer security revision means: read the vendor advisory,
then raise the floor in a reviewed commit (docs/admin/php-security.md).

States (docs/ENGINEERING-STANDARDS.md P9): PASS - every floor is the archive's current security revision; WARNING - an archive has a newer
revision, or the baseline is older than its stale_after_days; FAIL - a floor the archive does not have (older archive) or a catalog floor that
differs from the baseline; UNAVAILABLE - an index could not be read after the retries.

  python3 scripts/php_baseline_check.py [--summary FILE] [--json FILE] [--offline DIR]
    --offline DIR  read <DIR>/<os>-<release>.Packages (plain text) instead of downloading (tests, air-gapped review)
Prints `state=...` and `detail=...` lines for GitHub Actions outputs."""
from __future__ import annotations

import argparse
import json
import lzma
import sys
import time
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ics"))
from ics.security.php import dpkg_compare, parse_baseline  # noqa: E402

CODENAME = {("ubuntu", "24.04"): "noble", ("ubuntu", "22.04"): "jammy", ("debian", "12"): "bookworm", ("debian", "13"): "trixie"}
TIMEOUT, ATTEMPTS, MAX_BYTES = 60, 3, 64 * 1024 * 1024


def index_urls(os_id: str, release: str) -> list[str]:
    c = CODENAME[(os_id, release)]
    if os_id == "ubuntu":
        return [f"https://archive.ubuntu.com/ubuntu/dists/{c}-security/{comp}/binary-amd64/Packages.xz" for comp in ("main", "universe")]
    return [f"https://deb.debian.org/debian-security/dists/{c}-security/main/binary-amd64/Packages.xz"]


def fetch(url: str) -> str:
    last = None
    for n in range(ATTEMPTS):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "office-unbound-php-baseline-check"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:   # noqa: S310 - fixed https archive URLs only
                raw = r.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("index larger than expected")
            return lzma.decompress(raw).decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 - retried, then reported as UNAVAILABLE
            last = e
            time.sleep(2 * (n + 1))
    raise RuntimeError(f"{url}: {type(last).__name__}: {str(last)[:120]}")


def versions(text: str, names: set[str]) -> dict[str, str]:
    """Highest version per package name in a Packages index."""
    out: dict[str, str] = {}
    pkg = None
    for ln in text.splitlines():
        if ln.startswith("Package: "):
            pkg = ln[9:].strip()
        elif ln.startswith("Version: ") and pkg in names:
            v = ln[9:].strip()
            if pkg not in out or dpkg_compare(v, out[pkg]) > 0:
                out[pkg] = v
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary")
    ap.add_argument("--json")
    ap.add_argument("--offline")
    ap.add_argument("--today")
    a = ap.parse_args(argv)
    raw = (ROOT / "blueprints/catalog/security/php.yaml").read_bytes()
    bl = parse_baseline(raw)
    today = date.fromisoformat(a.today) if a.today else date.today()
    rows, worst = [], "PASS"
    rank = {"PASS": 0, "WARNING": 1, "FAIL": 2, "UNAVAILABLE": 3}

    def note(state, what, detail):
        nonlocal worst
        rows.append({"state": state, "check": what, "detail": detail})
        worst = state if rank[state] > rank[worst] else worst

    age = (today - date.fromisoformat(bl.reviewed)).days
    note("WARNING" if age > bl.stale_after_days else "PASS", "baseline age", f"reviewed {bl.reviewed} ({age} days; limit {bl.stale_after_days})")
    for d in bl.distributions:
        want = {f"php{d.branch}-{p}" for p in bl.packages}
        try:
            if a.offline:
                text = (Path(a.offline) / f"{d.os}-{d.release}.Packages").read_text()
            else:
                text = "\n".join(fetch(u) for u in index_urls(d.os, d.release))
        except Exception as e:  # noqa: BLE001
            note("UNAVAILABLE", f"{d.os} {d.release} security pocket", str(e)[:200])
            continue
        have = versions(text, want)
        missing = sorted(want - set(have))
        cur = have.get(f"php{d.branch}-common")
        if cur is None:
            note("FAIL", f"{d.os} {d.release} php{d.branch}", "php-common is not in the security pocket")
            continue
        c = dpkg_compare(cur, d.min_revision)
        if c < 0:
            note("FAIL", f"{d.os} {d.release} php{d.branch}", f"the floor {d.min_revision} is newer than the archive's {cur}")
        elif c > 0:
            note("WARNING", f"{d.os} {d.release} php{d.branch}", f"the archive has {cur}, newer than the floor {d.min_revision}: review its advisory and raise the floor")
        else:
            note("PASS", f"{d.os} {d.release} php{d.branch}", f"floor {d.min_revision} = archive")
        if missing and (d.os, d.release) == ("ubuntu", "24.04"):
            note("FAIL", f"{d.os} {d.release} packages", "not in the security pocket: " + ", ".join(missing))
    # the groupware catalog must install exactly the baseline floor (Ubuntu 24.04 is what every service VM runs)
    import yaml
    g = yaml.safe_load((ROOT / "blueprints/catalog/components/groupware.yaml").read_text())
    floor = bl.distro("ubuntu", "24.04").min_revision
    php = {x["package"]: x["version"] for x in g["artifacts"] if x.get("kind") == "package" and str(x.get("package", "")).startswith("php8.3-")}
    bad = sorted(p for p, v in php.items() if v != floor)
    absent = sorted({f"php8.3-{p}" for p in bl.packages} - set(php))
    note("FAIL" if bad or absent else "PASS", "groupware catalog floors",
         ("differ from the baseline: " + ", ".join(bad) if bad else "") + (" missing: " + ", ".join(absent) if absent else "") or f"{len(php)} packages at {floor}")
    detail = "; ".join(f"{r['check']}: {r['state']}" for r in rows if r["state"] != "PASS") or f"{len(rows)} checks pass"
    md = ["## PHP security baseline", "", "| State | Check | Detail |", "|---|---|---|"] + [f"| {r['state']} | {r['check']} | {r['detail']} |" for r in rows]
    if a.summary:
        with open(a.summary, "a") as f:
            f.write("\n".join(md) + "\n")
    else:
        print("\n".join(md), file=sys.stderr)
    if a.json:
        Path(a.json).write_text(json.dumps({"state": worst, "rows": rows}, indent=2))
    print(f"state={worst}")
    print(f"detail={detail[:300]}")
    return 0 if worst in ("PASS", "WARNING") else 1


if __name__ == "__main__":
    sys.exit(main())
