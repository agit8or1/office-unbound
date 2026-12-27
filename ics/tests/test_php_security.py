"""PHP security compliance (roadmap P2.21, owner brief 2026-12-22): the baseline, dpkg version order, the verdict for every kind of node
report, the catalog floors, the install transaction and the steps that hold new, upgraded and rolled-back groupware to the baseline."""
import shutil
import subprocess
from datetime import date

import pytest

from ics.deploy.catalog import load_catalog
from ics.deploy.plan import _install_params
from ics.security import php as phpsec

from .phpsec_reports import FLOOR, OLD, report

TODAY = date(2026, 12, 22)


@pytest.fixture(scope="module")
def bl():
    return phpsec.load_baseline()


def ev(r, bl, **kw):
    return phpsec.evaluate(r, bl, kw.pop("today", TODAY), **kw)


def sev(res, s):
    return [i["message"] for i in res["issues"] if i["severity"] == s]


# ---- dpkg order ----------------------------------------------------------------------------------------------------------------------

PAIRS = [("8.3.6-0ubuntu0.24.04.15", "8.3.6-0ubuntu0.24.04.5", 1), ("8.3.6-0ubuntu0.24.04.15", "8.3.6-0maysync1", 1),
         ("8.3.6-0ubuntu0.24.04.15~esm1", "8.3.6-0ubuntu0.24.04.15", -1), ("8.3.6-0ubuntu0.24.04.15+esm1", "8.3.6-0ubuntu0.24.04.15", 1),
         ("8.2.37-1~deb12u1", "8.2.37-1", -1), ("8.2.37-1~deb12u1", "8.2.36-1+deb12u1", 1), ("1:1.0", "9.9", 1), ("1.0~rc1", "1.0", -1),
         ("1.0", "1.00", 0), ("1.2-3-4", "1.2-3-5", -1), ("2.11.0~beta2-9build4", "2.11.0-1", -1), ("1.0a", "1.0+b1", -1),
         ("8.1.2-1ubuntu2.30", "8.1.2-1ubuntu2.3", 1), ("8.4.29-1~deb13u1", "8.4.28-1", 1)]


@pytest.mark.parametrize("a,b,want", PAIRS)
def test_dpkg_compare_follows_debian_policy(a, b, want):
    assert phpsec.dpkg_compare(a, b) == want and phpsec.dpkg_compare(b, a) == -want


@pytest.mark.skipif(shutil.which("dpkg") is None, reason="dpkg is not installed on this machine")
def test_dpkg_compare_agrees_with_dpkg_itself():
    vs = sorted({x for a, b, _ in PAIRS for x in (a, b)})
    for a in vs:
        for b in vs:
            want = 0
            for op, val in (("lt", -1), ("gt", 1)):
                if subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False).returncode == 0:
                    want = val
            assert phpsec.dpkg_compare(a, b) == want, (a, b)


def test_dpkg_compare_refuses_what_is_not_a_version():
    with pytest.raises(ValueError):
        phpsec.dpkg_compare("latest", "1.0")


# ---- baseline -----------------------------------------------------------------------------------------------------------------------

def test_the_baseline_holds_the_verified_floors(bl):
    want = {("ubuntu", "24.04"): "8.3.6-0ubuntu0.24.04.15", ("ubuntu", "22.04"): "8.1.2-1ubuntu2.30",
            ("debian", "12"): "8.2.37-1~deb12u1", ("debian", "13"): "8.4.29-1~deb13u1"}
    assert {(d.os, d.release): d.min_revision for d in bl.distributions} == want
    assert {k: v.min for k, v in bl.upstream.items() if v.min} == {"8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29", "8.5": "8.5.14", "8.6": "8.6.1"}
    assert {a.id for a in bl.advisories} == {"PHP-2026-12-17", "USN-9888-1", "DLA-4993-1"} and len(bl.cves) == 15 and len(bl.sha256) == 64


def test_a_broken_baseline_is_refused():
    raw = phpsec.baseline_path().read_bytes()
    with pytest.raises(ValueError):
        phpsec.parse_baseline(raw.replace(b'min_revision: "8.3.6-0ubuntu0.24.04.15"', b'min_revision: "latest"'))
    with pytest.raises(ValueError):
        phpsec.parse_baseline(raw.replace(b"advisories: [DLA-4993-1, PHP-2026-12-17]", b"advisories: [DSA-0000-1]"))


def test_the_catalog_floors_every_php_package_at_the_baseline_in_one_transaction(bl):
    g = load_catalog().components["groupware"]
    floor = bl.distro("ubuntu", "24.04").min_revision
    php = [a for a in g.artifacts if a.kind == "package" and a.package.startswith("php")]
    assert {a.package for a in php} == {f"php8.3-{x}" for x in bl.packages}
    assert all(a.version == floor and a.repo == "ubuntu-noble" and a.txn == "php" for a in php)
    assert g.security == ["php"]
    txn = [r for r in _install_params(g, "acme.example") if len(r["params"]["packages"]) > 1]
    assert len(txn) == 1 and {p["name"] for p in txn[0]["params"]["packages"]} == {a.package for a in php}
    assert all(p["match"] == "floor" and p["version"] == floor for p in txn[0]["params"]["packages"])
    # our own packages stay exact pins, one install each
    ou = [r["params"]["packages"][0] for r in _install_params(g, "acme.example") if r["params"]["packages"][0]["name"].startswith("ou-")]
    assert ou and all("match" not in p for p in ou)
    # independent version schemes are never held to the PHP revision
    assert not any(a.package in ("php-redis", "php-common") for a in g.artifacts if a.kind == "package")


# ---- verdicts -----------------------------------------------------------------------------------------------------------------------

def test_patched_node_is_green(bl):
    r = ev(report(), bl)
    assert r["status"] == "green" and r["installed"] == FLOOR and r["required"] == FLOOR and not r["cves"] and r["mapi"]["compatible"]
    assert phpsec.blocking(r) == [] and phpsec.summary(r).startswith("GREEN")


def test_vulnerable_node_is_red_with_the_advisories_and_the_fix(bl):
    r = ev(report(OLD, FLOOR), bl)
    assert r["status"] == "red" and r["available"] == FLOOR and r["installed"] == OLD
    assert len(r["cves"]) == 15 and {a["id"] for a in r["advisories"]} == {"USN-9888-1", "PHP-2026-12-17"}
    assert any("below 8.3.6-0ubuntu0.24.04.15" in m for m in sev(r, "red"))
    assert any("Apply the security update" in i.get("action", "") for i in r["issues"]) and phpsec.blocking(r)


def test_archive_behind_the_floor_is_red_and_points_at_the_mirror(bl):
    r = ev(report(OLD, OLD), bl)     # offline mirror: the candidate is the old revision
    assert r["status"] == "red" and r["available"] is None
    assert any("does not offer the fixed revision" in i.get("action", "") for i in r["issues"])


def test_newer_security_revision_available_is_yellow(bl):
    r = ev(report(FLOOR, "8.3.6-0ubuntu0.24.04.16"), bl)
    assert r["status"] == "yellow" and r["available"] == "8.3.6-0ubuntu0.24.04.16" and not phpsec.blocking(r)


def test_debian_and_older_ubuntu_backports(bl):
    assert ev(report("8.2.37-1~deb12u1", os_id="debian", release="12", branch="8.2"), bl)["status"] == "green"
    assert ev(report("8.2.36-1~deb12u1", "8.2.37-1~deb12u1", os_id="debian", release="12", branch="8.2"), bl)["status"] == "red"
    assert ev(report("8.4.29-1~deb13u1", os_id="debian", release="13", branch="8.4"), bl)["status"] == "green"
    assert ev(report("8.1.2-1ubuntu2.30", os_id="ubuntu", release="22.04", branch="8.1"), bl)["status"] == "green"
    assert ev(report("8.1.2-1ubuntu2.29", "8.1.2-1ubuntu2.30", os_id="ubuntu", release="22.04", branch="8.1"), bl)["status"] == "red"


def test_unknown_distribution_cannot_be_verified(bl):
    r = ev(report(os_id="fedora", release="41"), bl)
    assert r["status"] == "gray" and phpsec.blocking(r)


def test_end_of_support(bl):
    assert ev(report("8.1.2-1ubuntu2.30", os_id="ubuntu", release="22.04", branch="8.1"), bl, today=date(2027, 5, 1))["status"] == "red"
    soon = ev(report("8.1.2-1ubuntu2.30", os_id="ubuntu", release="22.04", branch="8.1"), bl, today=date(2027, 2, 1))
    assert soon["status"] == "yellow" and any("security support ends" in m for m in sev(soon, "yellow"))


def test_untrusted_origins_are_red(bl):
    assert ev(report(frm="ou", cfrom="ou"), bl)["status"] == "red"            # PHP from our own repository: never shipped there
    r = ev(report("8.3.99-1", "8.3.6-0ubuntu0.24.04.15", frm="local"), bl)     # newer than any archive, from nowhere configured
    assert r["status"] == "red" and any("unknown origin" in m for m in sev(r, "red"))
    # a superseded distro version (the archive now serves a newer update) is not an untrusted one
    r = ev(report(FLOOR, "8.3.6-0ubuntu0.24.04.16", frm="local"), bl)
    assert r["status"] == "yellow" and not any("unknown origin" in m for m in sev(r, "red"))


def test_invalid_signing_keys_or_sources_are_red(bl):
    r = ev(report(repo_ok=False), bl)
    assert r["status"] == "red" and any("cannot be trusted" in m for m in sev(r, "red"))


def test_third_party_branch_and_mixed_branches(bl):
    r = ev(report(branch="8.4"), bl)     # ondrej-style 8.4 on noble: no distribution backports tracked
    assert r["status"] == "red" and any("not ubuntu 24.04's own branch" in m for m in sev(r, "red"))
    rep = report()
    rep["packages"] += report(branch="8.4", ext=["cli"])["packages"][:1]
    rep["fpm"] += report(branch="8.4")["fpm"]
    r = ev(rep, bl)
    assert r["status"] == "red" and any("several PHP branches" in m for m in sev(r, "yellow"))


def test_missing_extension_and_pools_are_yellow(bl):
    r = ev(report(ext=[e for e in ("common", "cli", "fpm", "opcache", "readline", "gd", "intl", "mbstring", "xml", "curl", "zip", "sqlite3")]), bl)
    assert r["status"] == "yellow" and any("php8.3-soap" in m for m in sev(r, "yellow"))
    r = ev(report(pools=["grommunio-web"]), bl)
    assert r["status"] == "yellow" and any("grommunio-dav" in m for m in sev(r, "yellow"))


def test_php_mapi_abi_mismatch_is_red(bl):
    r = ev(report(phpapi="20240924"), bl)
    assert r["status"] == "red" and not r["mapi"]["compatible"] and any("rebuilt" in i.get("action", "") for i in r["issues"])


def test_old_binaries_still_running_are_red_and_pending_restart(bl):
    r = ev(report(stale=3), bl)
    assert r["status"] == "red" and r["pending_restart"] and any("Reload php8.3-fpm" in i.get("action", "") for i in r["issues"])


def test_interrupted_upgrade_is_red(bl):
    rep = report()
    rep["packages"][2]["status"] = "install ok half-configured"
    r = ev(rep, bl)
    assert r["status"] == "red" and any("Repair packages" in i.get("action", "") for i in r["issues"])


def test_offline_or_stale_package_lists(bl):
    assert ev(report(lists_age=30 * 86400), bl)["status"] == "yellow"
    r = ev(report(lists_age=None), bl)
    assert r["status"] == "yellow" and any("missing" in m for m in sev(r, "yellow"))
    # offline does not hide a known vulnerability: the installed revision alone decides RED
    assert ev(report(OLD, OLD, lists_age=None), bl)["status"] == "red"


def test_stale_baseline_is_flagged(bl):
    r = ev(report(), bl, today=date(2027, 3, 1))
    assert r["status"] == "yellow" and any("last reviewed" in m for m in sev(r, "yellow"))


def test_nodes_that_do_not_need_php(bl):
    empty = report(ext=[])
    empty["packages"] = []
    empty["fpm"] = []
    empty["mapi"] = None
    assert ev(empty, bl, required=False)["status"] == "na"
    r = ev(empty, bl, required=True)
    assert r["status"] == "red" and any("PHP is not installed" in m for m in sev(r, "red"))


def test_no_or_malformed_report_is_gray_never_green(bl):
    r = ev(None, bl, error="node agent did not answer")
    assert r["status"] == "gray" and phpsec.blocking(r) == ["node agent did not answer"]
    assert ev({"packages": [{"name": "php8.3-fpm", "status": "install ok installed", "installed": 7}]}, bl)["status"] == "gray"
    assert ev({"os": "x"}, bl)["status"] == "gray"


def test_evaluation_is_idempotent(bl):
    rep = report(OLD, FLOOR)
    assert ev(rep, bl) == ev(rep, bl) and rep == report(OLD, FLOOR)   # pure: the report is not modified


# ---- the check kind and the monitor ----------------------------------------------------------------------------------------------------

def test_the_check_kind_maps_verdicts_to_check_states(monkeypatch):
    from ics.guest import agentcall
    calls = []

    def fake(rt, node, action, params, deadline=0.0):
        calls.append((node, action, params))
        return {"status": "ok", "result": {"result": report(OLD, FLOOR)}}
    monkeypatch.setattr(agentcall, "execute", fake)
    cfg = phpsec.check_config("00000000-0000-0000-0000-000000000001", "acme-prod-mail")
    o = phpsec.evaluate_check(None, cfg)
    assert o.status == "critical" and o.message.startswith("RED") and o.details["php"]["status"] == "red"
    assert calls == [("00000000-0000-0000-0000-000000000001", "pkg.security_status", {"profile": "php"})]
    monkeypatch.setattr(agentcall, "execute", lambda *a, **k: {"status": "ok", "result": {"rejected": {"code": "not_allowed"}}})
    o = phpsec.evaluate_check(None, cfg)
    assert o.status == "warning" and "GRAY" in o.message and "0.10.34" in o.message

    def boom(*a, **k):
        raise ValueError("node does not offer this runbook")
    monkeypatch.setattr(agentcall, "execute", boom)
    assert phpsec.evaluate_check(None, cfg).status == "warning"


def test_php_security_checks_cannot_be_created_by_hand():
    from ics.actions import CheckCreate
    with pytest.raises(Exception):
        CheckCreate.model_validate({"name": "x", "kind": "php_security", "config": {}})


# ---- baseline freshness (scripts/php_baseline_check.py, weekly audit) -----------------------------------------------------------------------

def _indexes(tmp_path, bl, bump=None, drop=None):
    for d in bl.distributions:
        v = d.min_revision if (d.os, d.release) != bump else d.min_revision + "+1"
        pk = [f"php{d.branch}-{p}" for p in bl.packages if p != drop]
        (tmp_path / f"{d.os}-{d.release}.Packages").write_text("".join(f"Package: {n}\nVersion: {v}\n\n" for n in pk) +
                                                               f"Package: php{d.branch}-common\nVersion: 8.0.0-1\n\n")
    return str(tmp_path)


def _run(args, capsys):
    import importlib.util
    spec = importlib.util.spec_from_file_location("phpbc", str(phpsec.baseline_path().parents[3] / "scripts" / "php_baseline_check.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    rc = m.main(args)
    out = capsys.readouterr().out
    return rc, dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)


def test_baseline_freshness_states(tmp_path, bl, capsys):
    rc, o = _run(["--offline", _indexes(tmp_path, bl), "--today", "2026-12-22"], capsys)
    assert rc == 0 and o["state"] == "PASS"
    rc, o = _run(["--offline", _indexes(tmp_path, bl, bump=("ubuntu", "24.04")), "--today", "2026-12-22"], capsys)
    assert rc == 0 and o["state"] == "WARNING" and "ubuntu 24.04" in o["detail"]
    rc, o = _run(["--offline", _indexes(tmp_path, bl), "--today", "2027-03-01"], capsys)
    assert o["state"] == "WARNING" and "baseline age" in o["detail"]
    rc, o = _run(["--offline", _indexes(tmp_path, bl, drop="soap"), "--today", "2026-12-22"], capsys)
    assert rc == 1 and o["state"] == "FAIL"
    rc, o = _run(["--offline", str(tmp_path / "nowhere"), "--today", "2026-12-22"], capsys)
    assert rc == 1 and o["state"] == "UNAVAILABLE"      # a check that could not run is never a pass
