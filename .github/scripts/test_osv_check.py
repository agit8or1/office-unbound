"""Regression tests for scope and expiry of OSV's dated Python and Rust exceptions."""
import datetime as dt
import unittest
from osv_check import dated_exception, pae

ADVISORY = "GHSA-rr9w-vmjp-9cg9"
LOCK = "blueprints/build/collab/synapse/requirements.lock"
PACKAGE = {"ecosystem": "PyPI", "name": "Pillow", "version": "13.0.0"}
TODAY = dt.date(2026, 12, 26)
ENTRIES = pae.entries(f"{ADVISORY} pillow 2027-01-31 {LOCK} DEP-M2")


class DatedExceptionTests(unittest.TestCase):
    def test_exact_match_remains_visible(self):
        self.assertIsNotNone(dated_exception(LOCK, PACKAGE, {"id": ADVISORY}, ENTRIES, TODAY))

    def test_alias_match(self):
        self.assertIsNotNone(dated_exception(LOCK, PACKAGE, {"id": "PYSEC-2026-1", "aliases": [ADVISORY]}, ENTRIES, TODAY))

    def test_other_lock_fails(self):
        self.assertIsNone(dated_exception("ics/requirements.lock", PACKAGE, {"id": ADVISORY}, ENTRIES, TODAY))

    def test_other_package_or_ecosystem_fails(self):
        for pkg in ({**PACKAGE, "name": "other"}, {**PACKAGE, "ecosystem": "npm"}):
            self.assertIsNone(dated_exception(LOCK, pkg, {"id": ADVISORY}, ENTRIES, TODAY))

    def test_other_advisory_fails(self):
        self.assertIsNone(dated_exception(LOCK, PACKAGE, {"id": "GHSA-aaaa-bbbb-cccc"}, ENTRIES, TODAY))

    def test_expiration_fails(self):
        self.assertIsNone(dated_exception(LOCK, PACKAGE, {"id": ADVISORY}, ENTRIES, dt.date(2027, 2, 1)))


    def test_rust_exception_matches_only_its_crate_and_cargo_lock(self):
        rust = pae.entries("RUSTSEC-2026-0724 zbus 2027-01-31 desktop/Cargo.lock DEP-M3")
        zbus = {"ecosystem": "crates.io", "name": "zbus", "version": "5.19.0"}
        self.assertIsNotNone(dated_exception("desktop/Cargo.lock", zbus, {"id": "RUSTSEC-2026-0724"}, rust, TODAY))
        self.assertIsNone(dated_exception("desktop/Cargo.lock", {**zbus, "name": "zvariant"}, {"id": "RUSTSEC-2026-0724"}, rust, TODAY))
        self.assertIsNone(dated_exception("desktop/Cargo.lock", zbus, {"id": "RUSTSEC-2026-0724"}, rust, dt.date(2027, 2, 1)))


if __name__ == "__main__":
    unittest.main()
