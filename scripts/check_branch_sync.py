"""Preflight both sides of a branch update without merging or changing refs."""
import subprocess
import sys

import dev_status


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=dev_status.ROOT, capture_output=True,
                          text=True, check=True).stdout.strip()


def commit(ref: str) -> str:
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def check(base_ref: str, branch_ref: str) -> int:
    if git("rev-parse", "--is-shallow-repository") != "false":
        sys.exit("Fetch full history before checking a branch update.")
    base, branch = commit(base_ref), commit(branch_ref)
    git("merge-base", base, branch)  # refuse unrelated histories
    failed = False
    for label, start, end in (("Incoming from base", branch, base), ("Outgoing to base", base, branch)):
        errors = dev_status.reconcile(start, end)
        print(f"{label} ({start}..{end})")
        for error in errors:
            print(f"  {error}")
        failed |= bool(errors)
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 scripts/check_branch_sync.py BASE BRANCH")
    try:
        sys.exit(check(sys.argv[1], sys.argv[2]))
    except subprocess.CalledProcessError:
        sys.exit("Could not verify both histories. Check the refs and fetch complete branches.")
