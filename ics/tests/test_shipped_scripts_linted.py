"""Every first-party browser script under blueprints/ is linted by `npm run lint:shipped` (secure development directive 2026-12-30,
sections 9 and 22). Vendored bundles and lab/e2e scripts are classified, with a reason, instead of silently skipped."""
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# path prefix or suffix -> why it is not linted as shipped first-party code
NOT_SHIPPED = {
    ".min.js": "vendored third-party bundle (jssip 3.13.9), pinned by version in its file name; not modified by this project",
    "blueprints/lab/": "lab spikes and lab test drivers; never installed on a deployment",
}


def _config_list() -> list[str]:
    text = (ROOT / "blueprints/eslint.config.mjs").read_text()
    block = re.search(r"export const SHIPPED = \[(.*?)\];", text, re.S).group(1)
    return sorted(re.findall(r'"([^"]+)"', block))


def test_every_shipped_script_is_linted():
    out = subprocess.run(["git", "ls-files", "blueprints/*.js", "blueprints/*.mjs"], cwd=ROOT, capture_output=True, text=True, check=True)
    tracked = [p for p in out.stdout.split() if p != "blueprints/eslint.config.mjs"]
    shipped = sorted(p.removeprefix("blueprints/") for p in tracked
                     if not p.endswith(".min.js") and not p.startswith("blueprints/lab/"))
    assert shipped == _config_list(), "add the new script to SHIPPED in blueprints/eslint.config.mjs (or classify it here with a reason)"
    assert len(shipped) >= 6


def test_the_npm_script_lints_exactly_that_list():
    script = json.loads((ROOT / "ics/frontend/package.json").read_text())["scripts"]["lint:shipped"]
    assert script.startswith("cd ../../blueprints && ")          # ESLint matches files only below the config's directory
    assert "--no-warn-ignored" not in script                     # an unmatched file must not pass silently
    assert sorted(script.split()[-len(_config_list()):]) == _config_list()
