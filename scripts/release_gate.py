#!/usr/bin/env python3
"""Full local release gate on a clean checkout of one commit, with evidence bound to that commit (docs/RELEASE_CHECKLIST.md "Tests";
secure development directive 2026-12-30, section 25).

    python3 scripts/release_gate.py --commit <sha> --out-dir DIR --ics-python PY --ics-test-env FILE \
        [--portal-python PY] [--migration-python PY] [--skip-e2e-reason TEXT]

It clones the commit from this repository into DIR/checkout (never the working tree), runs every step below in order and writes
DIR/gate-<sha12>.log (all output) and DIR/gate-<sha12>.json (the evidence `scripts/release_decision.py --evidence` reads). The result
is "pass" only when every step ran and exited 0. A step whose interpreter or tool is missing is UNAVAILABLE, never a pass; a skipped
step (only Playwright, and only with a stated reason) makes the result "fail" too, so a reduced gate is recorded but cannot allow a
release. Interpreters and the test database are arguments: nothing about the host is assumed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Step:
    name: str
    argv: list[str]
    cwd: str = "."                      # relative to the clean checkout
    timeout: int = 1800
    env: dict[str, str] = field(default_factory=dict)
    needs: list[str] = field(default_factory=list)      # executables that must exist, else UNAVAILABLE
    needs_modules: tuple[str, list[str]] | None = None  # (python, modules) that must import, else UNAVAILABLE


def steps(a: argparse.Namespace, checkout: Path) -> list[Step]:
    npm = ["npm", "--no-audit", "--no-fund"]
    pyt = ["-m", "pytest", "-q", "-p", "no:cacheprovider", "-rs"]
    out = [
        Step("roadmap", ["bash", "scripts/roadmap_check.sh", "HEAD~1", "HEAD"], timeout=300),
        Step("remediation-register", [sys.executable, "scripts/security_remediation_check.py"], timeout=300),
        Step("doc-links", [sys.executable, "scripts/check_doc_links.py"], timeout=300),
        Step("ics-pytest", [a.ics_python, *pyt], cwd="ics", timeout=4 * 3600, env={"ICS_TEST_ENV_FILE": a.ics_test_env},
             needs=[a.ics_python], needs_modules=(a.ics_python, ["pytest", "ics"])),
        Step("portal-pytest", [a.portal_python, *pyt], cwd="portal", timeout=900,
             needs=[a.portal_python], needs_modules=(a.portal_python, ["pytest", "fastapi", "jwt", "multipart"])),
        Step("migration-pytest", [a.migration_python, *pyt], cwd="migration", timeout=900,
             needs=[a.migration_python], needs_modules=(a.migration_python, ["pytest"])),
        Step("console-install", [*npm, "ci", "--ignore-scripts"], cwd="ics/frontend", timeout=900, needs=["npm"]),
        Step("console-typecheck", ["npm", "run", "typecheck"], cwd="ics/frontend", timeout=900),
        Step("console-lint", ["npm", "run", "lint"], cwd="ics/frontend", timeout=900),
        Step("shipped-scripts-lint", ["npm", "run", "lint:shipped"], cwd="ics/frontend", timeout=300),
        Step("console-vitest", ["npm", "test"], cwd="ics/frontend", timeout=900),
        Step("console-build", ["npm", "run", "build"], cwd="ics/frontend", timeout=900),
        # The committed bundle must be exactly what the source builds: any change or new file under ics/ics/static fails.
        Step("static-drift", ["git", "status", "--porcelain", "--untracked-files=all", "--", "ics/ics/static"], timeout=60),
    ]
    if not a.skip_e2e_reason:
        out.append(Step("playwright-e2e", ["sh", "ics/e2e/run.sh", str(checkout)], timeout=3 * 3600,
                        env={"E2E_ROOT": str(Path(a.out_dir).resolve() / "e2e"), "E2E_PY": a.ics_python,
                             "E2E_ENV_FILE": a.ics_test_env}, needs=["npm", a.ics_python]))
    return out


def _available(step: Step, cwd: Path) -> str | None:
    for exe in step.needs:
        if not (shutil.which(exe) or (os.path.isabs(exe) and os.access(exe, os.X_OK))):
            return f"{exe} not found"
    if step.needs_modules:
        py, mods = step.needs_modules
        code = "import importlib.util,sys; m=[n for n in sys.argv[1:] if importlib.util.find_spec(n) is None]; print(*m); sys.exit(bool(m))"
        r = subprocess.run([py, "-c", code, *mods], capture_output=True, text=True, timeout=60, cwd=cwd)
        if r.returncode != 0:
            return f"{py}: missing module(s) {r.stdout.strip() or r.stderr.strip()[:200]}"
    return None


def run_step(step: Step, checkout: Path, log) -> dict:
    t0 = time.monotonic()
    log.write(f"\n===== {step.name}: {' '.join(step.argv)} (cwd {step.cwd}) =====\n")
    log.flush()
    missing = _available(step, checkout / step.cwd)     # run in the step's directory, so `import ics` finds the checkout's package
    if missing:
        log.write(f"UNAVAILABLE: {missing}\n")
        return {"step": step.name, "status": "unavailable", "rc": None, "seconds": 0, "detail": missing}
    output = b""
    try:
        r = subprocess.run(step.argv, cwd=checkout / step.cwd, env={**os.environ, **step.env}, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=step.timeout)
        rc, output = r.returncode, r.stdout
    except subprocess.TimeoutExpired as e:
        rc, output = None, e.stdout or b""
    log.write(output.decode(errors="replace"))
    secs = round(time.monotonic() - t0, 1)
    if rc is None:
        log.write(f"\nTIMEOUT after {step.timeout} s\n")
        return {"step": step.name, "status": "fail", "rc": None, "seconds": secs, "detail": f"timeout after {step.timeout} s"}
    if step.name == "static-drift" and output.strip():
        return {"step": step.name, "status": "fail", "rc": rc, "seconds": secs, "detail": "the build changed the committed bundle"}
    tail = [ln for ln in output.decode(errors="replace").splitlines() if ln.strip()][-1:] or [""]
    return {"step": step.name, "status": "pass" if rc == 0 else "fail", "rc": rc, "seconds": secs, "detail": tail[0][:200]}


def result_of(results: list[dict]) -> str:
    return "pass" if results and all(r["status"] == "pass" for r in results) else "fail"


def _git(*argv: str, cwd: Path = ROOT) -> str:
    return subprocess.run(["git", *argv], cwd=cwd, capture_output=True, text=True, check=True, timeout=600).stdout.strip()


def _version(argv: list[str]) -> str:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip().splitlines()[0][:80] if r.returncode == 0 else "unavailable"
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return "unavailable"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--commit", default="HEAD")
    ap.add_argument("--out-dir", required=True, help="new or empty directory for the checkout, log and evidence")
    ap.add_argument("--ics-python", required=True, help="Python with the ICS requirements (ics/requirements*.lock)")
    ap.add_argument("--ics-test-env", required=True, help="env file naming the throwaway PostgreSQL test database")
    ap.add_argument("--portal-python", default="/usr/bin/python3", help="Python with the portal's Ubuntu 24.04 packages and pytest")
    ap.add_argument("--migration-python", help="Python with migration/requirements-dev.lock (default: --ics-python)")
    ap.add_argument("--skip-e2e-reason", help="record Playwright as skipped with this reason (the result is then 'fail')")
    a = ap.parse_args(argv)
    a.migration_python = a.migration_python or a.ics_python
    sha = _git("rev-parse", "--verify", f"{a.commit}^{{commit}}")
    out = Path(a.out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    checkout = out / "checkout"
    if checkout.exists():
        print(f"{checkout} exists: use a new --out-dir (the gate runs on a fresh clone only)", file=sys.stderr)
        return 2
    _git("clone", "--quiet", "--no-checkout", "--no-hardlinks", str(ROOT), str(checkout))
    _git("checkout", "--quiet", "--detach", sha, cwd=checkout)
    if _git("rev-parse", "HEAD", cwd=checkout) != sha or _git("status", "--porcelain", cwd=checkout):
        print("the clean checkout is not the requested commit", file=sys.stderr)
        return 2
    log_path, ev_path = out / f"gate-{sha[:12]}.log", out / f"gate-{sha[:12]}.json"
    started = dt.datetime.now(dt.timezone.utc)
    results = []
    with log_path.open("w") as log:
        log.write(f"release gate for {sha} (tree {_git('rev-parse', f'{sha}^{{tree}}')}) started {started.isoformat(timespec='seconds')}\n")
        for step in steps(a, checkout):
            res = run_step(step, checkout, log)
            results.append(res)
            print(f"{res['status']:>11}  {step.name}  {res['seconds']} s  {res['detail']}", flush=True)
        if a.skip_e2e_reason:
            results.append({"step": "playwright-e2e", "status": "skipped", "rc": None, "seconds": 0, "detail": a.skip_e2e_reason})
            log.write(f"\n===== playwright-e2e: SKIPPED: {a.skip_e2e_reason} =====\n")
    evidence = {
        "control": "full-local-gate", "commit": sha, "tree": _git("rev-parse", f"{sha}^{{tree}}"),
        "result": result_of(results), "log": str(log_path), "log_sha256": hashlib.sha256(log_path.read_bytes()).hexdigest(),
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "gate_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "tools": {"ics-python": _version([a.ics_python, "--version"]), "portal-python": _version([a.portal_python, "--version"]),
                  "migration-python": _version([a.migration_python, "--version"]), "node": _version(["node", "--version"]),
                  "npm": _version(["npm", "--version"])},
        "steps": results,
    }
    ev_path.write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"result: {evidence['result']}  evidence: {ev_path}")
    return 0 if evidence["result"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
