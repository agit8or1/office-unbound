"""Preflight both sides of a branch update without merging or changing refs."""
import subprocess
import sys

import dev_status


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=dev_status.ROOT, capture_output=True,
                          text=True, check=True).stdout.strip()


def commit(ref: str) -> str:
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")


def check(base_ref: str, branch_ref: str, before_ref: str | None = None) -> int:
    if git("rev-parse", "--is-shallow-repository") != "false":
        sys.exit("Fetch full history before checking a branch update.")
    base, branch = commit(base_ref), commit(branch_ref)
    git("merge-base", base, branch)  # refuse unrelated histories
    ranges = [("Incoming from base", branch, base), ("Outgoing to base", base, branch)]
    if before_ref is not None:
        # Once the base has been merged, neither side of the current
        # comparison contains the commits imported by that push.
        before = commit(before_ref)
        git("merge-base", "--is-ancestor", before, branch)
        ranges.append(("Branch update", before, branch))
    failed = False
    for label, start, end in ranges:
        errors = dev_status.reconcile(start, end)
        print(f"{label} ({start}..{end})")
        for error in errors:
            print(f"  {error}")
        failed |= bool(errors)
    return int(failed)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit("Usage: python3 scripts/check_branch_sync.py BASE BRANCH [BEFORE]")
    try:
        sys.exit(check(*sys.argv[1:]))
    except subprocess.CalledProcessError:
        sys.exit("Check the refs, fetch complete histories and ensure BEFORE is an ancestor of BRANCH.")
