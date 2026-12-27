"""Regression tests for scope and expiry of OSV's dated Python exceptions."""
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


if __name__ == "__main__":
    unittest.main()
