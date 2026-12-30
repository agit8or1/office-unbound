"""Execution contract for runtime Python (secure development directive 2026-12-30, section 13; ENGINEERING-STANDARDS section 3).

Every place that starts a process in shipped Python code (ICS, node agent, portal, migration engine) is listed below with the reason it
is allowed. A new call site fails this test until it is reviewed and added. Each call site must:
- pass an argument vector, never one command string (no shell parsing), and never `shell=True`;
- bound its run time (`timeout=`), except the SSH bootstrap session, which enforces its own deadline with `communicate(timeout=...)`.
Remote commands go through typed helpers (the SSH bootstrap sends only names from `guest/sshboot.OPERATIONS`, base64-encoded and
quoted at the final boundary; node-agent runbooks take typed parameters). There is no generic command API (CLAUDE.md)."""
import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ["ics/ics", "ics/agent", "portal/app", "migration/ou_migration"]
SUBPROCESS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
OS = {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
      "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "spawnvp", "posix_spawn", "posix_spawnp"}

# (file, enclosing function) -> number of call sites and why they exist. Reviewed 2026-12-30.
ALLOWED = {
    ("ics/agent/deploy/runbooks/ou-backup-canary.py", "run"): (1, "restore-drill canary: fixed tools (slapcat, psql) with typed arguments"),
    ("ics/agent/ou_agent/cfghelper.py", "run"): (1, "root configuration helper's single runner: argv only, scrubbed errors, ROOT_ENV, cwd /"),
    ("ics/agent/ou_agent/cfghelper.py", "volume_files"): (1, "lists a volume with a fixed argv"),
    ("ics/agent/ou_agent/diaghelper.py", "read_journal"): (1, "journalctl with an argv built from an allowlisted unit and bounded counts"),
    ("ics/agent/ou_agent/firstboot.py", "__init__"): (1, "first-boot runner (replaceable for tests): argv only"),
    ("ics/agent/ou_agent/guesthelper.py", "run"): (1, "unprivileged guest helper runner: argv only, user environment"),
    ("ics/agent/ou_agent/mbxhelper.py", "shared_create"): (1, "groupware admin tool with a fixed argv and validated names"),
    ("ics/agent/ou_agent/nethelper.py", "_run"): (1, "network helper runner: argv only, fixed ENV, cwd /"),
    ("ics/agent/ou_agent/runbooks.py", "_systemctl"): (1, "systemctl with an allowlisted unit"),
    ("ics/ics/console_access_core.py", "apply"): (2, "nginx -t and reload with operator-configured argv lists; previous file restored on failure"),
    ("ics/ics/guest/sshboot.py", "_session"): (1, "SSH bootstrap: typed operations only, HMAC proof before any payload, own deadline"),
    ("ics/ics/promote.py", "_pg"): (1, "standby promotion: constant SQL only (pg_is_in_recovery, pg_promote, wal receiver status)"),
    ("ics/ics/promote.py", "promote"): (1, "restarts ics.service after promotion (fixed argv)"),
    ("ics/ics/public_route_core.py", "_run"): (1, "public-entry publisher runner: argv lists from this module"),
    ("ics/ics/release.py", "exec_promote"): (1, "admin-configured release pipeline command plus a signed manifest file; fixed PATH/HOME"),
    ("ics/ics/sshonboard/ou_pve_helper.py", "run"): (1, "Proxmox helper (runs on the node): fixed pveum/pvesh argv"),
    ("ics/ics/sshonboard/ou_pve_helper.py", "main"): (1, "Proxmox helper token removal: fixed pveum argv"),
}


def runtime_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", *[f"{r}/*.py" for r in RUNTIME]], cwd=ROOT, capture_output=True, text=True, check=True)
    return sorted(out.stdout.split())


def spawns(path: str, source: str) -> list[dict]:
    found, stack = [], []

    class Visitor(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            stack.append(node.name)
            self.generic_visit(node)
            stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            f = node.func
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
                mod, attr = f.value.id, f.attr
                if (mod == "subprocess" and attr in SUBPROCESS) or (mod == "os" and attr in OS) \
                        or (mod == "asyncio" and attr.startswith("create_subprocess")) or (mod == "pty" and attr == "spawn"):
                    found.append({"file": path, "func": stack[-1] if stack else "<module>", "call": f"{mod}.{attr}", "line": node.lineno, "node": node})
            self.generic_visit(node)

    Visitor().visit(ast.parse(source))
    return found


def problems(site: dict) -> list[str]:
    node, where = site["node"], f"{site['file']}:{site['line']} {site['call']}"
    bad = []
    if site["call"] in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell"}:
        bad.append(f"{where}: runs a command string through a shell")
    for kw in node.keywords:
        if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
            bad.append(f"{where}: shell= must be absent or False")
    first = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
    if isinstance(first, (ast.JoinedStr, ast.BinOp)) or (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        bad.append(f"{where}: pass an argument list, not a command string")
    if site["call"] != "subprocess.Popen" and not any(k.arg == "timeout" for k in node.keywords):
        bad.append(f"{where}: no timeout")
    return bad


def all_sites() -> list[dict]:
    return [s for f in runtime_files() for s in spawns(f, (ROOT / f).read_text())]


def test_the_scan_sees_the_runtime_code():
    files = runtime_files()
    assert len(files) > 200 and "ics/ics/main.py" in files, len(files)


def test_every_process_launch_is_reviewed():
    seen: dict = {}
    for s in all_sites():
        seen[(s["file"], s["func"])] = seen.get((s["file"], s["func"]), 0) + 1
    new = {k: n for k, n in seen.items() if k not in ALLOWED or ALLOWED[k][0] != n}
    gone = [k for k in ALLOWED if k not in seen]
    assert not new, f"unreviewed process launches (review, then add them to ALLOWED with the reason): {new}"
    assert not gone, f"listed call sites no longer exist; remove them from ALLOWED: {gone}"


def test_every_process_launch_keeps_the_contract():
    bad = [p for s in all_sites() for p in problems(s)]
    assert bad == []


@pytest.mark.parametrize("source, why", [
    ("import os\ndef f(x):\n    os.system('ls ' + x)\n", "through a shell"),
    ("import subprocess\ndef f(x):\n    subprocess.run(['ls', x], shell=True, timeout=5)\n", "shell= must be absent"),
    ("import subprocess\ndef f(x):\n    subprocess.run(f'ls {x}', timeout=5)\n", "argument list"),
    ("import subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n", "no timeout"),
    ("import asyncio\nasync def f(x):\n    await asyncio.create_subprocess_shell(x)\n", "through a shell"),
])
def test_violations_are_detected(source, why):
    sites = spawns("x.py", source)
    assert sites and any(why in p for s in sites for p in problems(s))


def test_a_compliant_call_passes():
    sites = spawns("x.py", "import subprocess\ndef f(x):\n    subprocess.run(['ls', '--', x], shell=False, timeout=5)\n")
    assert [p for s in sites for p in problems(s)] == []
