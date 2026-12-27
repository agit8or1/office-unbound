"""Check a proposed squash message against the net PR diff, without writing to Git."""
import json
import subprocess
import sys
from pathlib import Path

import dev_status

ROOT = Path(__file__).resolve().parent.parent


def check(base: str, message: str) -> str | None:
    # Treat renames as deletion + addition so moving out of a product tree is checked too.
    raw = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", "--end-of-options", f"{base}...HEAD", "--"],
        cwd=ROOT, capture_output=True, check=True,
    ).stdout
    paths = raw.decode("utf-8", "surrogateescape").split("\0")
    inventory = json.loads((ROOT / "docs/progress.json").read_text(encoding="utf-8"))
    ids = {it["id"] for phase in inventory["phases"] for it in phase["items"]}
    return dev_status.check_commit(paths, message, ids)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 scripts/check_squash.py BASE < proposed-message.txt")
    reason = check(sys.argv[1], sys.stdin.read())
    if reason:
        sys.exit(f"Proposed squash {reason}")
    print("Squash roadmap check passed")
