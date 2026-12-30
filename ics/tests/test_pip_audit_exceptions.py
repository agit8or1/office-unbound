"""The pip-audit gate's dated exceptions (owner decision 2026-12-24): exactly one advisory, named lock files, an expiry, a register row."""
import datetime as dt
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("pae", ROOT / "scripts/pip_audit_exceptions.py")
pae = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pae)

REG = "| DEP-M2 | Medium | `pillow` GHSA-rr9w-vmjp-9cg9: ... |\n"
LINE = "GHSA-rr9w-vmjp-9cg9 pillow 2027-01-31 blueprints/build/collab/synapse/requirements.lock DEP-M2"


def test_the_shipped_exception_is_narrow_and_dated():
    es = pae.entries(pae.FILE.read_text())
    assert [e["id"] for e in es] == ["GHSA-rr9w-vmjp-9cg9", "GHSA-g75f-g53v-794x"]
    today = dt.date(2026, 12, 30)
    assert pae.problems(es, today) == []
    assert pae.ignore_args(es, "blueprints/build/collab/synapse/requirements.lock", today) == [
        "--ignore-vuln=GHSA-rr9w-vmjp-9cg9", "--ignore-vuln=GHSA-g75f-g53v-794x"]
    assert pae.ignore_args(es, "blueprints/lab/tests/requirements.lock", today) == ["--ignore-vuln=GHSA-rr9w-vmjp-9cg9"]   # bleach: Synapse only
    assert pae.ignore_args(es, "ics/requirements.lock", today) == []          # any other lock file: still fails on it
    assert pae.ignore_args(es, "desktop/Cargo.lock", today) == []             # zbus fixed in 5.19.2 (DEP-M3): cargo audit ignores nothing


@pytest.mark.parametrize("line, why", [
    ("RUSTSEC-2026-0724 zbus 2027-01-31 ics/requirements.lock DEP-M3", "a RustSec advisory needs a Cargo.lock"),
    ("GHSA-rr9w-vmjp-9cg9 pillow 2027-01-31 desktop/Cargo.lock DEP-M2", "a Cargo.lock needs a RustSec advisory id"),
])
def test_an_advisory_only_applies_to_its_own_ecosystem(line, why):
    assert any(why in p for p in pae.problems(pae.entries(line), dt.date(2026, 12, 27), register=REG + "\n| DEP-M3 | RUSTSEC-2026-0724 |"))


def test_an_expired_exception_fails_the_gate_and_stops_ignoring():
    es = pae.entries(LINE)
    after = dt.date(2027, 2, 1)
    assert "expired" in pae.problems(es, after, register=REG)[0]
    assert pae.ignore_args(es, "blueprints/build/collab/synapse/requirements.lock", after) == []


@pytest.mark.parametrize("line, why", [
    ("GHSA-rr9w-vmjp-9cg9 pillow 2027-01-31 * DEP-M2", "lock file * does not exist"),
    ("GHSA-rr9w-vmjp-9cg9 pillow 2027-06-30 blueprints/build/collab/synapse/requirements.lock DEP-M2", "more than 90 days"),
    ("GHSA-rr9w-vmjp-9cg9 pillow 2027-01-31 blueprints/build/collab/synapse/requirements.lock DEP-X9", "register row DEP-X9"),
])
def test_wide_far_or_unrecorded_exceptions_are_refused(line, why):
    assert any(why in p for p in pae.problems(pae.entries(line), dt.date(2026, 12, 24), register=REG))


@pytest.mark.parametrize("line", ["pillow 2027-01-31 a.lock DEP-M2", "GHSA-rr9w-vmjp-9cg9 pillow tomorrow a.lock DEP-M2", "ALL pillow 2027-01-31 a.lock DEP-M2"])
def test_malformed_lines_are_refused(line):
    with pytest.raises(ValueError):
        pae.entries(line)


def test_a_lock_file_without_exceptions_gets_no_argument_at_all():
    import subprocess
    import sys
    out = subprocess.run([sys.executable, str(ROOT / "scripts/pip_audit_exceptions.py"), "args", "ics/requirements.lock"], capture_output=True,
                         text=True, check=True).stdout
    assert out == ""                                                         # not "\n": mapfile would pass pip-audit an empty argument
