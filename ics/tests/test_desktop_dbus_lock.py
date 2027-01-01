"""Guard the desktop lock against reintroducing the D-Bus denial-of-service advisories."""
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class DesktopLockTest(unittest.TestCase):
    def test_all_dbus_versions_are_patched(self):
        # RustSec 2026-0740 also covers the earlier 0724 fix; RUSTSEC-2026-0752 (deadlock) is fixed in
        # 5.19.3 and 6.12.0. Check every transitive copy.
        packages = tomllib.loads((ROOT / "desktop/Cargo.lock").read_text())["package"]
        for package in packages:
            name = package["name"]
            if name not in ("zbus", "zvariant"):
                continue
            with self.subTest(package=name, version=package["version"]):
                version = tuple(map(int, package["version"].split("+")[0].split(".")))
                if name == "zbus":
                    self.assertTrue((5, 19, 3) <= version < (6, 0, 0) or version >= (6, 12, 0))
                else:
                    self.assertGreaterEqual(version, (5, 15, 2))  # RUSTSEC-2026-0741
