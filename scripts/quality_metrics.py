#!/usr/bin/env python3
"""Code-quality ratchet (engineering standards, docs/TESTING.md). Measures, over production code only:
  complexity   functions with a McCabe complexity above 15 (ruff C901)
  dead_code    unused imports and unused local variables (ruff F401, F841)
  big_modules  source files over 1500 lines (Python, Vue, TypeScript, shell)
  shellcheck   ShellCheck findings at warning level or above, over every tracked shell script
  bundle_kb    the console's built JavaScript + CSS (ics/ics/static/assets, committed), gzip-compressed, in KiB; may grow 5 % before failing
and compares each count with docs/status/quality-baseline.json. A count above its baseline fails (new debt); a count below it is
reported so the baseline can be lowered (`--update`, reviewed in the same commit). A tool that is missing is reported as NOT RUN,
never as passing.
usage: quality_metrics.py [--update] [--json OUT] [--summary OUT]          exit 1 when a metric grew or a tool failed"""
import argparse
import gzip
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "docs/status/quality-baseline.json"
PY_DIRS = ["ics/ics", "ics/agent", "portal/app", "migration/ou_migration"]
SRC_GLOBS = ["ics/ics/**/*.py", "ics/agent/**/*.py", "portal/app/**/*.py", "migration/ou_migration/**/*.py",
             "ics/frontend/src/**/*.vue", "ics/frontend/src/**/*.ts", "desktop/app/src/**/*.ts", "desktop/app/src/**/*.vue"]
BIG = 1500


def ruff(select: str, extra: list[str] | None = None) -> list[dict] | None:
    exe = shutil.which("ruff")
    if not exe:
        return None
    r = subprocess.run([exe, "check", "--no-cache", "--isolated", "--output-format", "json", "--select", select, *(extra or []), *PY_DIRS],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    if r.returncode not in (0, 1):
        raise SystemExit("ruff failed: " + r.stderr[-500:])
    return json.loads(r.stdout or "[]")


def tracked(*pathspec: str) -> list[str]:
    return subprocess.run(["git", "ls-files", "-z", *pathspec], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\0")[:-1]


def shell_scripts() -> list[str]:
    out = []
    for f in tracked():
        p = ROOT / f
        if f.startswith("reference/") or "node_modules" in f or not p.is_file() or p.is_symlink():
            continue
        if f.endswith(".sh"):
            out.append(f)
            continue
        try:
            head = p.open("rb").read(64)
        except OSError:
            continue
        if head.startswith(b"#!") and (b"bash" in head.split(b"\n")[0] or head.split(b"\n")[0].rstrip().endswith((b"/sh", b" sh"))):
            out.append(f)
    return sorted(out)


def measure() -> dict:
    m: dict = {}
    c = ruff("C901", ["--config", "lint.mccabe.max-complexity=15"])
    m["complexity"] = None if c is None else {"count": len(c), "items": sorted(f"{x['filename'].replace(str(ROOT) + '/', '')}: {x['message']}" for x in c)}
    d = ruff("F401,F841")
    m["dead_code"] = None if d is None else {"count": len(d), "items": sorted(f"{x['filename'].replace(str(ROOT) + '/', '')}:{x['location']['row']} {x['code']}" for x in d)}
    big = []
    for g in SRC_GLOBS:
        for p in ROOT.glob(g):
            n = sum(1 for _ in p.open(encoding="utf-8", errors="replace"))
            if n > BIG:
                big.append(f"{p.relative_to(ROOT)}: {n} lines")
    m["big_modules"] = {"count": len(big), "items": sorted(big)}
    assets = [p for p in (ROOT / "ics/ics/static/assets").glob("*") if p.suffix in (".js", ".css")]
    kb = round(sum(len(gzip.compress(p.read_bytes(), 9, mtime=0)) for p in assets) / 1024)
    m["bundle_kb"] = {"count": kb, "items": [f"{len(assets)} files"]}
    sc = shutil.which("shellcheck")
    if sc:
        files = shell_scripts()
        r = subprocess.run([sc, "-S", "warning", "-f", "gcc", *files], cwd=ROOT, capture_output=True, text=True, timeout=900)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        m["shellcheck"] = {"count": len(lines), "errors": sum(": error:" in ln for ln in lines), "files": len(files), "items": lines}
    else:
        m["shellcheck"] = None
    return m


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--summary")
    a = ap.parse_args()
    m = measure()
    base = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    rows, failed = [], False
    for k, v in m.items():
        b = base.get(k)
        if v is None:
            rows.append((k, "NOT RUN", "-", b if b is not None else "-", "tool not installed"))
            failed = True
            continue
        n = v["count"]
        if k == "shellcheck" and v["errors"]:
            state, note = "FAIL", f"{v['errors']} ShellCheck errors (errors are never baselined)"
            failed = True
        elif b is None:
            state, note = "WARNING", "no baseline yet"
        elif k == "bundle_kb" and n <= b * 1.05:
            state, note = "PASS", f"{n - b:+d} KiB (within 5 %)"
        elif n > b:
            state, note = "FAIL", f"grew by {n - b}: fix the new finding(s) or justify and raise the baseline"
            failed = True
        elif n < b:
            state, note = "PASS", f"improved by {b - n}: lower the baseline (--update)"
        else:
            state, note = "PASS", "unchanged"
        rows.append((k, state, n, b if b is not None else "-", note))
    if a.update:
        BASELINE.write_text(json.dumps({k: v["count"] for k, v in m.items() if v is not None}, indent=2, sort_keys=True) + "\n")
    md = ["| Metric | State | Now | Baseline | Note |", "|---|---|---|---|---|"] + [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |" for r in rows]
    print("\n".join(md))
    for k, v in m.items():
        if v and v["count"] and (base.get(k) is None or v["count"] > base[k]):
            print(f"\n{k}:\n  " + "\n  ".join(v["items"][:60]))
    if a.summary:
        Path(a.summary).open("a").write("### Code-quality ratchet\n\n" + "\n".join(md) + "\n\n")
    if a.json:
        Path(a.json).write_text(json.dumps({"metrics": m, "baseline": base, "rows": rows}, indent=1))
    return 1 if failed and not a.update else 0


if __name__ == "__main__":
    sys.exit(main())
