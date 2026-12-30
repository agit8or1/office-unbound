"""Full local release gate (scripts/release_gate.py; docs/RELEASE_CHECKLIST.md "Tests"). Offline: the step list, the result rule and
the handling of a missing interpreter; the gate itself is run by the release manager, not by this suite."""
import argparse
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("rg", ROOT / "scripts/release_gate.py")
rg = sys.modules["rg"] = importlib.util.module_from_spec(_spec)   # dataclasses look the module up
_spec.loader.exec_module(rg)


def _args(**kw):
    base = {"ics_python": sys.executable, "ics_test_env": "/nonexistent.env", "portal_python": sys.executable,
            "migration_python": sys.executable, "out_dir": "/tmp/gate", "skip_e2e_reason": None}
    return argparse.Namespace(**{**base, **kw})


def test_the_gate_covers_every_item_of_the_checklist():
    names = [s.name for s in rg.steps(_args(), Path("/x"))]
    for item in ("ics-pytest", "portal-pytest", "migration-pytest", "console-vitest", "console-typecheck", "console-lint",
                 "shipped-scripts-lint", "console-build", "static-drift", "playwright-e2e", "roadmap", "doc-links",
                 "remediation-register"):
        assert item in names
    assert names.index("console-build") < names.index("static-drift")      # drift is checked after the rebuild
    assert all(s.timeout > 0 for s in rg.steps(_args(), Path("/x")))       # every step is bounded
    assert "playwright-e2e" not in [s.name for s in rg.steps(_args(skip_e2e_reason="no browser"), Path("/x"))]


def test_only_a_complete_green_run_passes():
    ok = {"status": "pass"}
    assert rg.result_of([ok, ok]) == "pass"
    assert rg.result_of([]) == "fail"
    assert rg.result_of([ok, {"status": "unavailable"}]) == "fail"
    assert rg.result_of([ok, {"status": "skipped"}]) == "fail"
    assert rg.result_of([ok, {"status": "fail"}]) == "fail"


def test_a_missing_interpreter_or_module_is_unavailable_not_a_pass(tmp_path):
    step = rg.Step("x", ["/nonexistent/python", "-V"], needs=["/nonexistent/python"])
    with (tmp_path / "log").open("w") as log:
        assert rg.run_step(step, tmp_path, log)["status"] == "unavailable"
        step = rg.Step("y", [sys.executable, "-V"], needs=[sys.executable], needs_modules=(sys.executable, ["no_such_module_ou"]))
        res = rg.run_step(step, tmp_path, log)
        assert res["status"] == "unavailable" and "no_such_module_ou" in res["detail"]
        res = rg.run_step(rg.Step("z", [sys.executable, "-c", "raise SystemExit(3)"]), tmp_path, log)
        assert (res["status"], res["rc"]) == ("fail", 3)


def test_static_drift_fails_on_any_output(tmp_path):
    with (tmp_path / "log").open("w") as log:
        res = rg.run_step(rg.Step("static-drift", [sys.executable, "-c", "print(' M ics/ics/static/index.html')"]), tmp_path, log)
        assert res["status"] == "fail"
        assert rg.run_step(rg.Step("static-drift", [sys.executable, "-c", "pass"]), tmp_path, log)["status"] == "pass"


def test_a_timeout_fails_the_step(tmp_path):
    with (tmp_path / "log").open("w") as log:
        res = rg.run_step(rg.Step("slow", [sys.executable, "-c", "import time; time.sleep(5)"], timeout=1), tmp_path, log)
    assert res["status"] == "fail" and "timeout" in res["detail"]
