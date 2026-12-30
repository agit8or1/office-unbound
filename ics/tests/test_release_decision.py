"""Release decision contract (secure development directive 2026-12-30, section 25): scripts/release_decision.py. Offline: the controls are
pure functions over gathered evidence; no network."""
import datetime as dt
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("rd", ROOT / "scripts/release_decision.py")
rd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rd)

SHA, OTHER = "a" * 40, "b" * 40
NOW = dt.datetime(2026, 12, 30, 12, tzinfo=dt.timezone.utc)


def run(name, concl="success", sha=SHA, status="completed", at="2026-12-30T10:00:00Z"):
    return {"name": name, "conclusion": concl, "head_sha": sha, "status": status, "completed_at": at, "html_url": "u", "id": 1}


GREEN = [run(n) for n in ("build", "gitleaks", "calculate", "check")] + [run("dependency-review", "skipped")]


def test_green_runs_on_the_exact_commit_pass():
    assert rd.check_runs_control(SHA, ["build", "gitleaks", "dependency-review"], GREEN)["status"] == "pass"


@pytest.mark.parametrize("runs, why", [
    ([r for r in GREEN if r["name"] != "gitleaks"], "gitleaks: no check run"),                       # missing
    ([*GREEN[:1], run("gitleaks", sha=OTHER), *GREEN[2:]], "gitleaks: no check run"),               # evidence from another commit
    ([*GREEN, run("gitleaks", None, status="queued", at=None)], "gitleaks: still queued"),
    ([*GREEN, run("gitleaks", "failure", at="2026-12-30T11:00:00Z")], "gitleaks: failure"),          # a later re-run failed
    ([*GREEN, run("build", None, status="in_progress", at="2026-12-30T11:00:00Z")], "build: still in_progress"),
    ([*[r for r in GREEN if r["name"] != "build"], run("build", "skipped")], "build: skipped"),       # only PR-only checks may skip
    ([*[r for r in GREEN if r["name"] != "build"], run("build", "neutral")], "build: neutral"),
])
def test_missing_failed_skipped_stale_or_foreign_checks_block(runs, why):
    c = rd.check_runs_control(SHA, ["build", "gitleaks", "dependency-review"], runs)
    assert c["status"] == "fail" and any(why in f for f in c["failures"]), c["failures"]


def test_open_or_partial_critical_and_high_findings_block():
    md = ("| ID | Severity | Finding | Status |\n|---|---|---|---|\n| IMG-H1 | High | x | Partial (recipes fixed) |\n"
          "| DEP-M4 | Medium | y | Accepted risk |\n| R1-C1 | Critical | z | Fixed on main |\n| X-H2 | High | w | Accepted risk (owner, until 2027-01-31) |\n")
    c = rd.register_control(md)
    assert c["status"] == "fail" and c["failures"] == ["IMG-H1 (High) is Partial: needs a fix or an approved, dated exception"]
    assert rd.register_control(md.replace("Partial (recipes fixed)", "Fixed on main"))["status"] == "pass"


def test_alerts_block_on_high_critical_and_unknown_severity():
    sev = lambda a: a.get("sev")  # noqa: E731
    assert rd.alerts_control("x", [{"number": 1, "state": "open", "sev": "medium"}], sev)["status"] == "pass"
    assert rd.alerts_control("x", [{"number": 2, "state": "open", "sev": "high"}], sev)["status"] == "fail"
    assert rd.alerts_control("x", [{"number": 3, "state": "open", "sev": None}], sev)["status"] == "fail"


def test_version_records_must_agree():
    files = {"VERSION": "0.14.15\n", "CHANGELOG.md": "## [0.14.15] - 2026-12-30", "docs/progress.json": json.dumps({"current_version": "0.14.15"})}
    assert rd.version_control("0.14.15", files)["status"] == "pass"
    assert len(rd.version_control("0.14.16", files)["failures"]) == 3


def test_manual_controls_need_evidence_bound_to_the_commit():
    digest = {"/g.log": "d" * 64}.get                                                # a fake log store: path -> SHA-256
    good = {"commit": SHA, "result": "pass", "log": "/g.log", "log_sha256": "d" * 64, "steps": [{"step": "ics-pytest", "status": "pass"}]}

    def status(e):
        return rd.manual_controls({"full-local-gate": e}, SHA, digest)[0]

    assert {c["status"] for c in rd.manual_controls({}, SHA, digest)} == {"not_verified"}
    assert status(good)["status"] == "pass" and "log" not in status(good)["evidence"][0]   # a reference, never the log path or text
    assert status({**good, "commit": OTHER})["status"] == "not_verified"              # evidence for another commit
    assert status({"commit": SHA, "result": "pass"})["status"] == "not_verified"      # a bare success flag without a log is no proof
    assert status({**good, "log_sha256": "e" * 64})["status"] == "not_verified"       # the log was changed after the gate
    assert status({**good, "log": "/gone.log"})["status"] == "not_verified"           # the log is missing
    assert status({**good, "result": "fail"})["status"] == "not_verified"
    assert status({**good, "steps": []})["status"] == "not_verified"
    reduced = {**good, "steps": [{"step": "ics-pytest", "status": "pass"}, {"step": "playwright-e2e", "status": "skipped"}]}
    assert "not every step" in status(reduced)["failures"][0]                         # a reduced gate never proves the control


def test_a_real_gate_log_is_checked_against_its_digest(tmp_path):
    log = tmp_path / "gate.log"
    log.write_text("2912 passed\n")
    e = {"commit": SHA, "result": "pass", "log": str(log), "log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
         "steps": [{"step": "ics-pytest", "status": "pass"}]}
    assert rd.evidence_problem(e, SHA) is None
    log.write_text("2912 passed, edited\n")
    assert "does not match" in rd.evidence_problem(e, SHA)


def test_the_decision_allows_only_when_every_control_passes_and_expires():
    passing = [{"control": "a", "status": "pass", "failures": [], "evidence": []}]
    d = rd.decide(SHA, "t" * 40, "0.14.15", passing, "sha256:p", NOW)
    assert d["decision"] == "allow" and d["commit"] == SHA and d["policy_digest"] == "sha256:p"
    assert dt.datetime.fromisoformat(d["expires_at"]) - NOW == dt.timedelta(hours=24)
    blocked = rd.decide(SHA, "t" * 40, "0.14.15", passing + rd.manual_controls({}, SHA), "sha256:p", NOW)
    assert blocked["decision"] == "block" and "tag" not in blocked["allowed_actions"]
    assert blocked["next_safe_action"].startswith("resolve full-local-gate")
