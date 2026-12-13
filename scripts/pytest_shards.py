#!/usr/bin/env python3
"""Run the ICS backend tests in N parallel shards, one isolated test database per shard (2026-12-12 maintenance, Phase 7).

Why shards and not pytest-xdist: every test module shares one PostgreSQL test database through session fixtures (tests/conftest.py
refuses anything but ics_test[_slot]); a shard = a separate pytest process with its own database slot (ICS_TEST_ENV_FILE), its own
short --basetemp under /tmp and the unchanged fixtures, so isolation is exactly that of a serial run. Every listener in the tests binds port 0 or a unix
socket under its tmp dir (checked), so shards cannot collide. Files are balanced by measured duration (tests/durations.json, longest
first onto the least-loaded shard); unknown files count as 5 s.

usage: pytest_shards.py --env-files /etc/office-unbound/ics-test-{a,b,c,d}.env [--python .venv/bin/python] [--junit-dir DIR] [pytest args]
       pytest_shards.py --update-durations JUNIT.xml [...]     rewrite tests/durations.json from junit reports
exit status: 0 only if every shard passed; the merged summary line is printed last."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ICS = Path(__file__).resolve().parents[1] / "ics"
DUR = ICS / "tests" / "durations.json"


def plan(files: list[str], n: int, dur: dict[str, float]) -> list[list[str]]:
    shards: list[tuple[float, list[str]]] = [(0.0, []) for _ in range(n)]
    for f in sorted(files, key=lambda f: -dur.get(f, 5.0)):
        i = min(range(n), key=lambda k: shards[k][0])
        shards[i] = (shards[i][0] + dur.get(f, 5.0), shards[i][1] + [f])
    return [s for _, s in shards if s]


def update(junits: list[str]) -> int:
    per: dict[str, float] = {}
    for j in junits:
        for tc in ET.parse(j).getroot().iter("testcase"):
            cls = tc.get("classname", "")
            m = re.match(r"(tests\.[A-Za-z0-9_]+)", cls)
            if m:
                f = m.group(1).replace(".", "/") + ".py"
                per[f] = per.get(f, 0.0) + float(tc.get("time") or 0)
    DUR.write_text(json.dumps({k: round(v, 1) for k, v in sorted(per.items())}, indent=0) + "\n")
    print(f"durations: {len(per)} files, {sum(per.values()) / 60:.1f} min in total -> {DUR.relative_to(ICS.parent)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--env-files", nargs="+")
    ap.add_argument("--python", default=str(ICS / ".venv" / "bin" / "python"))
    ap.add_argument("--junit-dir")
    ap.add_argument("--update-durations", nargs="+")
    a, rest = ap.parse_known_args()
    if a.update_durations:
        return update(a.update_durations)
    if not a.env_files:
        ap.error("--env-files is required")
    files = sorted(str(p.relative_to(ICS)) for p in (ICS / "tests").glob("test_*.py"))
    dur = json.loads(DUR.read_text()) if DUR.exists() else {}
    shards = plan(files, len(a.env_files), dur)
    jdir = Path(a.junit_dir or tempfile.mkdtemp(prefix="ou-shards-"))
    jdir.mkdir(parents=True, exist_ok=True)
    procs = []
    t0 = time.monotonic()
    for i, (envf, part) in enumerate(zip(a.env_files, shards)):
        env = dict(os.environ, ICS_TEST_ENV_FILE=envf)
        for line in Path(envf).read_text().splitlines():       # the shard's own database (same as `set -a; . envf`)
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
        log = open(jdir / f"shard{i}.log", "w")
        # basetemp stays short and apart from the report directory: tests bind unix sockets under it and AF_UNIX paths are limited to
        # 108 bytes (a basetemp under a long --junit-dir failed 5 socket tests with "AF_UNIX path too long")
        bt = tempfile.mkdtemp(prefix=f"ous{i}-", dir="/tmp")
        cmd = [a.python, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={bt}", f"--junitxml={jdir}/shard{i}.xml", *rest, *part]
        procs.append((i, part, subprocess.Popen(cmd, cwd=ICS, env=env, stdout=log, stderr=subprocess.STDOUT), log, bt))
    rc, total = 0, {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    for i, part, p, log, bt in procs:
        p.wait()
        log.close()
        shutil.rmtree(bt, ignore_errors=True)
        last = (jdir / f"shard{i}.log").read_text().strip().splitlines()[-1:] or [""]
        print(f"shard {i}: {len(part)} files, rc={p.returncode}: {last[0]}")
        rc = rc or p.returncode
        for k in total:
            m = re.search(rf"(\d+) {k[:-1] if k == 'errors' else k}", last[0])
            total[k] += int(m.group(1)) if m else 0
    print(f"shards: {total['passed']} passed, {total['failed']} failed, {total['skipped']} skipped, {total['errors']} errors "
          f"in {(time.monotonic() - t0) / 60:.1f} min ({len(shards)} shards; junit + logs in {jdir})")
    return rc


if __name__ == "__main__":
    sys.exit(main())
