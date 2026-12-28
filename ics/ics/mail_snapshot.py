"""Offline, mailbox-scoped EML recovery bundles. Use a dedicated archive key."""
import argparse
import hashlib
import json
import os
import stat
import tempfile
import zipfile
from pathlib import Path
from uuid import UUID, uuid4

from .vault import Vault, VaultError

MAX_MESSAGE = 128 * 1024 * 1024
MAX_MANIFEST = 16 * 1024 * 1024


def _read(path: Path) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("regular files only")
        raw = stream.read(MAX_MESSAGE + 1)
    if not raw or len(raw) > MAX_MESSAGE:
        raise ValueError("empty or oversized message")
    return raw


def _context(customer: UUID, mailbox: UUID) -> str:
    return f"ou-eml-v1:{UUID(str(customer))}:{UUID(str(mailbox))}"


def capture(source: Path, target: Path, customer: UUID, mailbox: UUID, vault: Vault) -> int:
    """Capture one flat directory. Publish only after the complete bundle is flushed."""
    context = _context(customer, mailbox)
    batch = str(uuid4())
    if source.is_symlink() or not source.is_dir():
        raise ValueError("expected export directory")
    digests = []
    with tempfile.TemporaryDirectory(dir=target.parent) as staging:
        tmp = Path(staging) / "snapshot"
        with tmp.open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            with zipfile.ZipFile(out, "w") as bundle:
                for path in sorted(source.iterdir()):
                    if path.suffix.lower() != ".eml":
                        raise ValueError("expected only EML files")
                    raw = _read(path)
                    index = str(len(digests))
                    bundle.writestr(index, vault.encrypt(raw, f"{context}:{batch}:{index}"))
                    digests.append(hashlib.sha256(raw).hexdigest())
                manifest = json.dumps([batch, digests]).encode()
                if not digests or len(manifest) > MAX_MANIFEST:
                    raise ValueError("empty or oversized snapshot")
                bundle.writestr("index", vault.encrypt(manifest, context))
            out.flush()
            os.fsync(out.fileno())
        os.link(tmp, target)
    return len(digests)


def _entry(bundle, name, limit):
    info = bundle.getinfo(name)
    if info.compress_type != zipfile.ZIP_STORED or info.file_size > limit + 64:
        raise ValueError("unexpected archive entry")
    return bundle.read(info)


def recover(source: Path, target: Path | None, customer: UUID, mailbox: UUID, vault: Vault) -> int:
    """None verifies only. Restore to a new private directory without extracting ZIP paths."""
    context = _context(customer, mailbox)
    with zipfile.ZipFile(source) as bundle:
        batch, digests = json.loads(vault.decrypt(_entry(bundle, "index", MAX_MANIFEST), context))
        UUID(batch)
        if not digests or bundle.namelist() != [str(i) for i in range(len(digests))] + ["index"]:
            raise ValueError("incomplete snapshot")
        with tempfile.TemporaryDirectory(dir=target.parent if target else None) as staging:
            for i, digest in enumerate(digests):
                blob = _entry(bundle, str(i), MAX_MESSAGE)
                raw = vault.decrypt(blob, f"{context}:{batch}:{i}")
                if hashlib.sha256(raw).hexdigest() != digest:
                    raise ValueError("message mismatch")
                if target:
                    with (Path(staging) / f"{i}.eml").open("xb") as out:
                        os.fchmod(out.fileno(), 0o600)
                        out.write(raw)
            if target:
                target.mkdir(mode=0o700)
                created = []
                try:
                    for path in Path(staging).iterdir():
                        os.link(path, target / path.name)
                        created.append(target / path.name)
                except OSError:
                    for path in created:
                        path.unlink(missing_ok=True)
                    target.rmdir()
                    raise
    return len(digests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("capture", "verify", "restore"))
    parser.add_argument("customer", type=UUID)
    parser.add_argument("mailbox", type=UUID)
    parser.add_argument("key")
    parser.add_argument("source", type=Path)
    parser.add_argument("target", nargs="?", type=Path)
    args = parser.parse_args()
    if (args.operation == "verify") != (args.target is None):
        parser.error("provide a new target for capture and restore only")
    try:
        vault = Vault.from_file(args.key)
        fn = capture if args.operation == "capture" else recover
        print(fn(args.source, args.target, args.customer, args.mailbox, vault), "messages")
    except (OSError, KeyError, ValueError, VaultError, zipfile.BadZipFile):
        parser.exit(1, "Snapshot operation failed. Check permissions, scope, key and archive integrity.\n")


if __name__ == "__main__":
    main()
