import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from uuid import uuid4

from ics.mail_snapshot import capture, recover
from ics.vault import Vault, VaultError


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.src, self.bundle, self.dest = root / "src", root / "backup", root / "restore"
        self.src.mkdir()
        self.scope = (uuid4(), uuid4(), Vault(os.urandom(32)))
        self.raw = b"Subject: confidential test\r\n\r\nbody\r\n"
        for i in range(2):
            (self.src / f"{i}.eml").write_bytes(self.raw)
        capture(self.src, self.bundle, *self.scope)

    def test_roundtrip(self):
        self.assertNotIn(self.raw, self.bundle.read_bytes())
        self.assertEqual(recover(self.bundle, None, *self.scope), 2)
        self.assertEqual(recover(self.bundle, self.dest, *self.scope), 2)
        for i in range(2):
            path = self.dest / f"{i}.eml"
            self.assertEqual(path.read_bytes(), self.raw)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_wrong_scope(self):
        c, m, key = self.scope
        for scope in [(uuid4(), m, key), (c, uuid4(), key), (c, m, Vault(os.urandom(32)))]:
            with self.assertRaises(VaultError):
                recover(self.bundle, self.dest, *scope)
            self.assertFalse(self.dest.exists())

    def test_no_overwrites(self):
        with self.assertRaises(FileExistsError):
            capture(self.src, self.bundle, *self.scope)
        self.dest.mkdir()
        with self.assertRaises(FileExistsError):
            recover(self.bundle, self.dest, *self.scope)

    def test_swapped_messages(self):
        with zipfile.ZipFile(self.bundle) as archive:
            data = [archive.read(n) for n in ("1", "0", "index")]
        with zipfile.ZipFile(self.bundle, "w") as archive:
            for name, raw in zip(("0", "1", "index"), data):
                archive.writestr(name, raw)
        with self.assertRaises(VaultError):
            recover(self.bundle, self.dest, *self.scope)
        self.assertFalse(self.dest.exists())

    def test_symlink(self):
        (self.src / "other.eml").symlink_to(self.bundle)
        with self.assertRaises(OSError):
            capture(self.src, self.dest, *self.scope)
        self.assertFalse(self.dest.exists())
