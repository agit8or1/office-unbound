"""Development status dashboard: calculations, classifications, public-data safety, determinism, reconciliation rule, widget."""
import copy
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys

import pytest

S = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("dev_status", S / "dev_status.py")
ds = importlib.util.module_from_spec(spec); sys.modules["dev_status"] = ds; spec.loader.exec_module(ds)
FEED = json.loads((S.parent / "docs" / "progress.json").read_text())


def it(i, status, areas=("email",), kind=None, impl=None, release=None, evidence=None):
    x = {"id": i, "title": f"item {i}", "status": status, "areas": list(areas), "evidence": list(evidence or []),
         "release": release or ("future" if status == "deferred" else "current")}
    if kind:
        x["kind"] = kind
    else:
        x["implementation"] = impl or ("not_started" if status in ("planned", "researching", "deferred", "blocked") else "complete")
        if x["implementation"] != "not_started":
            x["implementation_evidence"] = ["ics/ics/main.py"]
    return x


def feed(items, acceptance=(), stage="alpha", beta=None):
    d = {"project": "Office Unbound", "updated": "2026-11-30", "stage": stage, "current_version": "0.13.20",
         "areas": {"email": "Email", "files": "Files"}, "phases": [{"id": "P1", "name": "p", "status": "implementing", "items": list(items)}],
         "acceptance": [{"id": f"A{n}", "title": "t", "status": s} for n, s in enumerate(acceptance)]}
    if beta:
        d["beta"] = beta
    return d


@pytest.mark.parametrize("status,cls,mat", [
    ("production", "complete", "production_verified"), ("beta", "operational", "integration_testing"),
    ("alpha", "operational", "integration_testing"), ("tested", "awaiting_verification", "integration_testing"),
    ("integrated_lab", "partial", "integration_testing"), ("implementing", "in_progress", "implementation"),
    ("researching", "planned", "architecture"), ("planned", "planned", "not_started"), ("deferred", "deferred", "not_started"),
    ("blocked", "blocked", "not_started")])
def test_feature_classification(status, cls, mat):
    assert ds.classify(it("X", status)) == cls and ds.maturity(it("X", status)) == mat


@pytest.mark.parametrize("kind,mat", [("research", "architecture"), ("documentation", "architecture"), ("design", "mockup")])
def test_research_documents_and_mockups_are_never_working_functionality(kind, mat):
    for st in ("implementing", "integrated_lab", "tested", "alpha", "beta", "production"):
        assert ds.maturity(it("X", st, kind=kind)) == mat                      # never implementation or above
    s = ds.compute(feed([it("A", "tested", kind=kind), it("B", "integrated_lab")]))
    assert s["scope"]["features"] == 1 and s["scope"]["non_feature_items"] == 1   # a document is not a feature
    assert all(a["features"] == (1 if a["key"] == "email" else 0) for a in s["areas"])


def test_three_separate_indicators():
    items = [it("A", "production"), it("B", "beta", impl="substantial"), it("C", "tested", impl="complete"),
             it("D", "integrated_lab", impl="partial"), it("E", "implementing", impl="complete", evidence=["x.md"]),   # built, not tested: full credit
             it("F", "implementing", impl="early"), it("G", "planned", areas=("files",)), it("H", "deferred")]
    s = ds.compute(feed(items))
    assert s["scope"] == {**s["scope"], "features": 7, "future_features": 1, "items_total": 8}
    # development: 100 + 75 + 100 + 50 + 100 + 25 + 0 = 450 / 7
    assert s["development"]["percent"] == 64.3
    assert {l["key"]: l["count"] for l in s["development"]["levels"]} == {"complete": 3, "substantial": 1, "partial": 1, "early": 1, "not_started": 1}
    # testing comes from evidence-backed statuses only: 100 + 100 + 75 + 50 + 25 + 0 + 0 = 350 / 7
    assert s["testing"]["percent"] == 50.0
    # production: 100 + 50 + 0... = 150 / 7
    assert s["production_readiness"]["percent"] == 21.4
    assert "completion" not in s                                               # no single combined number


def test_untested_but_built_counts_fully_for_development_and_not_for_testing():
    s = ds.compute(feed([it("A", "implementing", impl="complete")]))
    assert s["development"]["percent"] == 100.0 and s["testing"]["percent"] == 0.0 and s["production_readiness"]["percent"] == 0.0


def test_future_work_is_excluded_but_started_work_can_never_be():
    s = ds.compute(feed([it("A", "implementing", impl="complete"), it("B", "planned", release="future"), it("C", "deferred")]))
    assert s["development"]["percent"] == 100.0 and s["scope"]["future_features"] == 2
    for bad in (it("B", "implementing", impl="partial", release="future"),        # started work stays in the release
                it("B", "planned", impl="substantial", release="future"),
                it("B", "deferred", release="current")):                            # owner-deferred is future
        with pytest.raises(ds.FeedError):
            ds.compute(feed([it("A", "implementing"), bad]))


def test_implementation_credit_needs_code_evidence():
    x = it("A", "implementing", impl="partial"); x.pop("implementation_evidence")
    with pytest.raises(ds.FeedError, match="implementation_evidence"):
        ds.compute(feed([x]))
    with pytest.raises(ds.FeedError, match="not_started"):                       # evidence of tests without any code is inconsistent
        ds.compute(feed([it("A", "integrated_lab", impl="not_started")]))


def test_readiness_is_reported_separately():
    s = ds.compute(feed([it("A", "production"), it("B", "integrated_lab"), it("C", "deferred")],
                        acceptance=("integrated_lab", "implementing", "tested"), beta={"readiness_percent": 47, "as_of": "2026-11-19", "target_date": "2026-12-31"}))
    r = s["readiness"]
    assert r["alpha"]["reached"] and (r["alpha"]["done"], r["alpha"]["total"]) == (2, 3)
    assert not r["beta"]["reached"] and r["beta"]["percent"] == 47.0 and r["beta"]["as_of"] == "2026-11-19"
    assert ds.compute(feed([it("A", "production")], beta=None))["readiness"]["beta"]["percent"] is None


@pytest.mark.parametrize("bad", [
    lambda d: d.pop("areas"), lambda d: d["phases"][0]["items"][0].update(areas=[]),
    lambda d: d["phases"][0]["items"][0].update(areas=["nope"]), lambda d: d["phases"][0]["items"][0].update(areas=["email", "email"]),
    lambda d: d["phases"][0]["items"][0].update(kind="stub"), lambda d: d["phases"][0]["items"][0].update(status="done"),
    lambda d: d["phases"][0]["items"][0].update(implementation="mostly"), lambda d: d["phases"][0]["items"][0].pop("release"),
    lambda d: d["phases"][0]["items"][0].pop("implementation")])
def test_invalid_feed_is_refused(bad):
    d = feed([it("A", "planned")]); bad(d)
    with pytest.raises((ds.FeedError, KeyError)):
        ds.compute(d)


@pytest.mark.parametrize("leak", ["mail on 192.168.22.167", "node pve06", "the officeunbound8 deployment", "ask admin@example.com",
                                  "host ou-cfg1", "db.internal", "password: x", "-----BEGIN PRIVATE KEY", "VM 145", "fe80::1"])
def test_sensitive_details_never_reach_public_data(leak):
    with pytest.raises(ds.FeedError):
        ds.compute(feed([dict(it("A", "planned"), title=f"Item about {leak}")]))


def test_public_data_excludes_notes_and_evidence():
    d = feed([dict(it("A", "planned"), note="internal detail", evidence=["docs/status/x.md"])])
    s = ds.compute(d)
    assert set(s["items"][0]) == {"id", "title", "phase", "areas", "kind", "status", "class", "maturity", "release", "implementation",
                                  "testing", "production"}


def test_real_feed_is_valid_public_and_honest():
    s = ds.compute(copy.deepcopy(FEED))
    assert s["scope"]["items_total"] == sum(len(p["items"]) for p in FEED["phases"])
    assert len(s["areas"]) == 13
    assert all(i["areas"] for i in s["items"])
    for i in s["items"]:
        if i["kind"] == "feature":
            assert i["production"] == "not_ready" or i["status"] == i["production"]    # production credit only from the verified status
            if i["testing"] in ("deployment_verified", "lab_verified", "lab_partial"):
                assert i["status"] in ("production", "beta", "alpha", "tested", "integrated_lab")
    # Production credit only for features verified on a real deployment; none is beta or production yet, so the indicator is
    # exactly the alpha credit (25) of those features. (Was "== 0.0" until features were verified on real deployments, 2026-12-01.)
    feats = [i for i in s["items"] if i["kind"] == "feature" and i["release"] == "current"]
    credited = [i for i in feats if i["production"] != "not_ready"]
    assert all(i["testing"] == "deployment_verified" and i["production"] == "alpha" for i in credited)
    assert s["production_readiness"]["percent"] == round(25 * len(credited) / len(feats), 1)


def test_output_is_deterministic_and_committed_files_are_current():
    a, b = ds.outputs(copy.deepcopy(FEED)), ds.outputs(copy.deepcopy(FEED))
    assert a == b
    for p, c in a.items():
        assert p.read_text() == c, f"{p.name} is stale: run python3 scripts/dev_status.py"


def test_svg_has_both_themes_and_an_accessible_name():
    s = ds.compute(copy.deepcopy(FEED))
    light, dark = ds.render_svg(s, "light"), ds.render_svg(s, "dark")
    assert ds.PALETTE["light"]["bg"] in light and ds.PALETTE["dark"]["bg"] in dark and light != dark
    assert '<title id="t">' in light and "<desc" in light
    for k in ("development completion", "testing and validation", "production readiness"):
        assert k in light                                                       # the three indicators are named separately


def test_readme_block_replaces_only_between_markers():
    t = f"top\n{ds.START}\nold\n{ds.END}\nbottom\n"
    out = ds.update_readme(t, f"{ds.START}\nnew\n{ds.END}")
    assert out == f"top\n{ds.START}\nnew\n{ds.END}\nbottom\n"
    with pytest.raises(ds.FeedError):
        ds.update_readme("no markers", "x")


IDS = {"P6.2", "P1.3"}


@pytest.mark.parametrize("paths,msg,ok", [
    (["portal/app/meet.py"], "Add meet\n", False),
    (["portal/app/meet.py", "docs/progress.json"], "Add meet\n", True),
    (["portal/app/meet.py"], "Add meet\n\nRoadmap: P6.2\n", True),
    (["portal/app/meet.py"], "Add meet\n\nRoadmap: P6.2, P1.3\n", True),
    (["portal/app/meet.py"], "Add meet\n\nRoadmap: P99.1\n", False),
    (["portal/app/meet.py"], "Refactor\n\nRoadmap: none - internal rename, no behaviour change\n", True),
    (["portal/app/meet.py"], "Refactor\n\nRoadmap: none\n", False),                      # a reason is required
    (["portal/tests/test_meet.py", "ics/tests/test_x.py"], "Tests\n", True),            # tests only
    (["docs/admin/guide.md", "README.md", "ics/README.md"], "Docs\n", True),             # docs only
    (["ics/ics/deploy/configure.py"], "Fix\n", False)])
def test_reconciliation_rule(paths, msg, ok):
    assert (ds.check_commit(paths, msg, IDS) is None) == ok


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_reconciliation_on_a_real_history(tmp_path, monkeypatch):
    g = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True, text=True).stdout.strip()
    g("init", "-q"); g("config", "user.email", "t@example.invalid"); g("config", "user.name", "t")
    (tmp_path / "docs").mkdir(); (tmp_path / "portal").mkdir(); (tmp_path / "scripts").mkdir()
    (tmp_path / "docs" / "progress.json").write_text(json.dumps({"phases": [{"items": [{"id": "P6.2"}]}]}))
    (tmp_path / "portal" / "a.py").write_text("1")
    g("add", "-A"); g("commit", "-qm", "before the policy: not checked")
    base = g("rev-parse", "HEAD")
    (tmp_path / "scripts" / "dev_status.py").write_text("# policy"); (tmp_path / "portal" / "a.py").write_text("2")
    g("add", "-A"); g("commit", "-qm", "feature without roadmap")
    (tmp_path / "portal" / "a.py").write_text("3"); g("add", "-A"); g("commit", "-qm", "feature\n\nRoadmap: P6.2")
    monkeypatch.setattr(ds, "ROOT", tmp_path); monkeypatch.setattr(ds, "SRC", tmp_path / "docs" / "progress.json")
    bad = ds.reconcile(base, "HEAD")
    assert len(bad) == 1 and "feature without roadmap" in bad[0]
    assert ds.reconcile("0" * 40, "HEAD")                    # a new branch checks its whole history (policy commits only)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_website_widget():
    r = subprocess.run(["node", str(S / "tests" / "dev_status_widget.test.mjs")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr


# ---- roadmap guard (owner rule 2026-11-30: no inflation by removal or by claim) ---------------------------------------------------
def _feed(*items, releases=("0.1.0",)):
    return {"phases": [{"id": "P1", "items": [dict(it) for it in items]}], "releases": [{"version": v} for v in releases]}


def _it(i, status="implementing", evidence=None, kind="feature", release="current"):
    d = {"id": i, "title": i, "status": status, "kind": kind, "areas": ["email"], "release": release}
    if evidence is not None:
        d["evidence"] = evidence
    return d


def test_guard_refuses_removing_an_unfinished_item_or_a_release():
    old = _feed(_it("P1.1"), _it("P1.2"), releases=("0.1.0", "0.2.0"))
    new = _feed(_it("P1.1"), releases=("0.2.0",))
    bad = ds.guard(old, new, exists=lambda p: True)
    assert any("P1.2" in b and "never deleted" in b for b in bad)
    assert any("release 0.1.0" in b for b in bad)
    # deferring keeps the item (and the total): allowed
    assert ds.guard(old, _feed(_it("P1.1"), _it("P1.2", "deferred"), releases=("0.1.0", "0.2.0")), exists=lambda p: True) == []


def test_guard_refuses_complete_without_existing_evidence():
    done = [s for s in ds.FEATURE_CLASS if ds.classify(_it("x", s)) == "complete"][0]
    assert ds.guard(None, _feed(_it("P1.1", done)), exists=lambda p: True)[0].endswith("add the executed-test or result documents to 'evidence'")
    bad = ds.guard(None, _feed(_it("P1.1", done, ["docs/status/nope.md#x"])), exists=lambda p: False)
    assert bad == ["P1.1 cites evidence 'docs/status/nope.md#x', which does not exist"]
    assert ds.guard(None, _feed(_it("P1.1", done, ["docs/status/STATUS.md"])), exists=lambda p: p == "docs/status/STATUS.md") == []


def test_guard_passes_on_the_committed_feed():
    assert ds.guard(json.loads(ds.SRC.read_text()), json.loads(ds.SRC.read_text())) == []


def test_desktop_code_needs_reconciliation():
    assert ds.needs_reconciliation(["desktop/crates/ou-agent/src/sync.rs"])
    assert not ds.needs_reconciliation(["desktop/app/src/app.test.ts", "docs/desktop/x.md"])


def test_guard_refuses_leaving_the_release_without_deferral_and_credit_without_evidence():
    old = _feed(_it("P1.1", "planned"))
    assert "without being deferred" in ds.guard(old, _feed(_it("P1.1", "planned", release="future")), exists=lambda p: True)[0]
    assert ds.guard(old, _feed(_it("P1.1", "deferred", release="future")), exists=lambda p: True) == []
    assert "gets testing credit" in ds.guard(None, _feed(_it("P1.1", "integrated_lab")), exists=lambda p: True)[0]
    x = _it("P1.1"); x["implementation_evidence"] = ["ics/nope.py", "https://github.com/agit8or1/office-unbound/releases/tag/x"]
    assert ds.guard(None, _feed(x), exists=lambda p: False) == ["P1.1 cites implementation evidence 'ics/nope.py', which does not exist"]


def test_dependency_squash_requires_its_own_trailer(tmp_path):
    """A valid individual commit can lose its trailer when a PR is squashed."""
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Test")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/progress.json").write_text('{"phases": []}')
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for script in ("check_squash.py", "dev_status.py"):
        shutil.copyfile(S / script, scripts / script)
    git("add", "-A")
    git("commit", "-qm", "baseline")
    for directory in ("ics/e2e", "ics/frontend"):
        root = tmp_path / directory
        root.mkdir(parents=True)
        for filename in ("package.json", "package-lock.json"):
            (root / filename).write_text("{}")
    git("add", "ics")
    title = "Update frontend and browser test dependencies"
    valid = title + "\n\nRoadmap: none - dependency maintenance only"
    git("commit", "-qm", valid)
    for message, expected in ((title, 1), (title + "\n\nRoadmap: none", 1), (valid, 0)):
        result = subprocess.run([sys.executable, str(scripts / "check_squash.py"), "HEAD~1"],
                                cwd=tmp_path, input=message, text=True, capture_output=True)
        assert result.returncode == expected, result.stderr
        if expected:
            assert "Proposed squash" in result.stderr


def test_merge_reconciles_earlier_dependency_commits(tmp_path):
    """A valid last push and merge message must not hide a missing roadmap record."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Test")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/progress.json").write_text('{"phases": [{"items": [{"id":"P2.6"}]}]}')
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts/dev_status.py"
    shutil.copyfile(S / "dev_status.py", script)
    git("add", "-A")
    git("commit", "-qm", "baseline")
    base = git("rev-parse", "HEAD")
    git("checkout", "-qb", "compiler-update")
    frontend = tmp_path / "ics/frontend"
    frontend.mkdir(parents=True)
    (frontend / "package.json").write_text("{}")
    git("add", "-A")
    git("commit", "-qm", "Bump compiler without trailer")
    missing = git("rev-parse", "HEAD")
    (frontend / "package-lock.json").write_text("{}")
    git("add", "-A")
    git("commit", "-qm", "Pin native compiler\n\nRoadmap: P2.6")

    def reconcile(start):
        return subprocess.run([sys.executable, str(script), "--reconcile", start, "HEAD"],
                              cwd=tmp_path, capture_output=True, text=True)

    assert reconcile(missing).returncode == 0
    git("checkout", "-q", "--detach", base)
    git("merge", "--no-ff", "compiler-update", "-qm", "Merge compiler update\n\nRoadmap: P2.6")
    result = reconcile(base)
    assert result.returncode == 1
    assert missing[:10] in result.stdout + result.stderr


def test_branch_sync_checks_imported_history_separately(tmp_path):
    """A branch with no outgoing product changes can still import a bad historical commit."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True, text=True).stdout.strip()

    def check(base, branch):
        return subprocess.run([sys.executable, "scripts/check_branch_sync.py", base, branch],
                              cwd=tmp_path, capture_output=True, text=True)

    git("init", "-q")
    git("config", "user.email", "ci@example.invalid")
    git("config", "user.name", "Test")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/progress.json").write_text('{"phases":[{"items":[{"id":"P2.6"}]}]}')
    (tmp_path / "scripts").mkdir()
    for name in ("dev_status.py", "check_branch_sync.py"):
        shutil.copyfile(S / name, tmp_path / "scripts" / name)
    git("add", "-A")
    git("commit", "-qm", "Baseline")
    baseline = git("rev-parse", "HEAD")
    git("checkout", "-qb", "actions-update")
    (tmp_path / "CONTRIBUTING.md").write_text("Workflow checklist")
    git("add", "CONTRIBUTING.md")
    git("commit", "-qm", "Checklist")
    assert check(baseline, "actions-update").returncode == 0
    git("checkout", "-qb", "updated-base", baseline)
    (tmp_path / "desktop").mkdir()
    (tmp_path / "desktop/Cargo.lock").write_text("version = 4")
    git("add", "desktop/Cargo.lock")
    git("commit", "-qm", "Unrecorded dependency")
    missing = git("rev-parse", "HEAD")
    git("commit", "--allow-empty", "-qm", "Later record\n\nRoadmap: P2.6")
    for base, branch, direction in (("updated-base", "actions-update", 0), ("actions-update", "updated-base", 1)):
        result = check(base, branch)
        assert result.returncode == 1
        parts = result.stdout.split("Outgoing to base")
        assert len(parts) == 2
        assert missing[:10] + " Unrecorded dependency" in parts[direction]
        assert "Unrecorded dependency" not in parts[1 - direction]
    assert check("unknown-ref", "HEAD").returncode != 0
    assert git("rev-parse", "HEAD") == git("rev-parse", "updated-base")

    # After syncing, updated-base..HEAD no longer includes the imported
    # dependency. The previous branch head still identifies the actual push.
    git("checkout", "-q", "actions-update")
    before = git("rev-parse", "HEAD")
    git("merge", "--no-ff", "updated-base", "-qm", "Sync main")
    after = git("rev-parse", "HEAD")
    assert check("updated-base", "HEAD").returncode == 0

    def pushed(previous):
        return subprocess.run([sys.executable, "scripts/check_branch_sync.py", "updated-base", "HEAD", previous],
                              cwd=tmp_path, capture_output=True, text=True)

    result = pushed(before)
    assert result.returncode == 1
    assert "Branch update" in result.stdout
    assert missing[:10] + " Unrecorded dependency" in result.stdout.split("Branch update")[1]
    assert pushed("updated-base").returncode == 0
    assert pushed("unknown-ref").returncode != 0
    git("checkout", "-qb", "unrelated-update", baseline)
    git("commit", "--allow-empty", "-qm", "Independent change")
    git("checkout", "-q", "actions-update")
    assert pushed("unrelated-update").returncode != 0
    assert git("rev-parse", "HEAD") == after
