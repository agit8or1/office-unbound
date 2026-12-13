#!/usr/bin/env python3
"""Python dependency consistency (P1.13 maintenance, 2026-12-12). Checks, for every lock file in the repository:
  1. every entry is pinned (==) and carries at least one sha256 hash (installs use --require-hashes);
  2. a requirements.txt / requirements.in next to it is fully covered: each direct pin appears in the lock at the same version;
  3. locks that copy hashes from ics/requirements.lock (migration, scripts/tests) agree with it on version AND hashes;
  4. every `pip install -r <lock>` in shipped scripts, workflows and image builds uses --require-hashes.
usage: check_python_locks.py [repo-root]   exit 1 on any finding."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1])
MASTERS = ["ics/requirements.lock", "ics/requirements-dev.lock"]   # runtime, runtime + test tools
COPIES = ["migration/requirements.lock", "migration/requirements-dev.lock", "scripts/tests/requirements-test.lock",
          "blueprints/lab/tests/requirements.lock"]
PAIRS = {"ics/requirements.txt": "ics/requirements.lock", "ics/requirements-dev.txt": "ics/requirements-dev.lock", "migration/requirements.txt": "migration/requirements.lock",
         "blueprints/build/collab/synapse/requirements.in": "blueprints/build/collab/synapse/requirements.lock",
         "blueprints/lab/tests/requirements.txt": "blueprints/lab/tests/requirements.lock"}


def norm(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def parse_lock(path: Path) -> dict[str, tuple[str, set[str]]]:
    out, cur = {}, None
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\[\],]+)==([^\s\;]+)", line)
        if m:
            cur = norm(re.sub(r"\[.*\]", "", m.group(1)))
            out[cur] = (m.group(2), set())
        for h in re.findall(r"--hash=sha256:([0-9a-f]{64})", line):
            if cur:
                out[cur][1].add(h)
    return out


def parse_reqs(path: Path) -> dict[str, str]:
    out = {}
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;]+)", line)
        if not m:
            yield_err.append(f"{path.relative_to(ROOT)}: '{line}' is not pinned with ==")
            continue
        out[norm(m.group(1))] = m.group(2)
    return out


yield_err: list[str] = []


def main() -> int:
    errs = yield_err
    locks = [p for p in ROOT.glob("**/requirements*.lock") if "reference" not in p.parts and "node_modules" not in p.parts]
    parsed = {}
    for p in locks:
        rel = str(p.relative_to(ROOT))
        parsed[rel] = d = parse_lock(p)
        if not d:
            errs.append(f"{rel}: no pinned entries")
        for name, (ver, hashes) in d.items():
            if not hashes:
                errs.append(f"{rel}: {name}=={ver} has no sha256 hash")
    for req, lock in PAIRS.items():
        if not (ROOT / req).exists():
            continue
        if lock not in parsed:
            errs.append(f"{req}: no lock file {lock}")
            continue
        for name, ver in parse_reqs(ROOT / req).items():
            got = parsed[lock].get(name)
            if got is None:
                errs.append(f"{lock}: direct requirement {name}=={ver} ({req}) missing")
            elif got[0] != ver:
                errs.append(f"{lock}: {name}=={got[0]} but {req} pins {ver}")
    master: dict = {}
    for m in MASTERS:
        for name, (ver, hashes) in parsed.get(m, {}).items():
            master.setdefault(name, (ver, set()))[1].update(hashes)
    runtime, dev = parsed.get(MASTERS[0], {}), parsed.get(MASTERS[1], {})
    for name, (ver, _h) in runtime.items():
        if name not in dev or dev[name][0] != ver:
            errs.append(f"{MASTERS[1]}: must contain {name}=={ver} exactly as {MASTERS[0]} (tests run on the runtime versions)")
    for name in ("pytest", "iniconfig", "pluggy", "httpx2"):
        if name in runtime:
            errs.append(f"{MASTERS[0]}: test-only package {name} in the production lock (belongs in {MASTERS[1]})")
    for c in COPIES:
        for name, (ver, hashes) in parsed.get(c, {}).items():
            if name in master and master[name][0] != ver:
                errs.append(f"{c}: {name}=={ver} differs from the ICS locks ({master[name][0]}); update the copy")
            elif name in master and not hashes <= master[name][1]:
                errs.append(f"{c}: {name}=={ver} carries hashes not in the ICS locks")
    files = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    for f in files:
        if not re.search(r"(\.sh|\.ya?ml|Containerfile|Dockerfile|/rules)$", f) or f.startswith(("reference/", "docs/")):
            continue
        try:
            text = (ROOT / f).read_text(errors="replace")
        except (IsADirectoryError, FileNotFoundError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r"pip3?\s+install\b[^#\n]*-r\s+\S*requirements[^\s]*\.lock", line) and "--require-hashes" not in line:
                errs.append(f"{f}:{n}: pip install from a lock without --require-hashes")
    for e in errs:
        print(e)
    print(f"python locks: {len(parsed)} lock files, {sum(len(v) for v in parsed.values())} pins, {len(errs)} findings")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
