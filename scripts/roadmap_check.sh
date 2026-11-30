#!/usr/bin/env bash
# The roadmap and development-statistics checks CI runs (dev-status.yml, roadmap.yml), for one commit range. Run before every push
# (the .githooks/pre-push hook does: git config core.hooksPath .githooks). Usage: scripts/roadmap_check.sh [BASE [HEAD]]
# BASE defaults to the upstream of the current branch (or origin/main), HEAD to HEAD.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
HEAD_REV=${2:-HEAD}
BASE=${1:-$(git rev-parse -q --verify '@{upstream}' 2>/dev/null || git merge-base HEAD origin/main)}
rc=0
python3 scripts/render_roadmap.py --check >/dev/null || { echo "ROADMAP.md is stale or docs/progress.json is invalid: run python3 scripts/render_roadmap.py"; rc=1; }
python3 scripts/dev_status.py --check || { echo "run python3 scripts/dev_status.py and commit the generated files with the change"; rc=1; }
python3 scripts/release_notes.py --check >/dev/null || { python3 scripts/release_notes.py --check; rc=1; }
python3 scripts/dev_status.py --reconcile "$BASE" "$HEAD_REV" || rc=1
python3 scripts/dev_status.py --guard "$BASE" "$HEAD_REV" || rc=1
if [ -n "$(git status --porcelain -- docs/progress.json ROADMAP.md README.md docs/dev-status.json docs/dev-status.svg docs/dev-status-dark.svg)" ]; then
  echo "roadmap or generated files have uncommitted changes: commit them with the change"; rc=1
fi
[ $rc -eq 0 ] && echo "roadmap check: ok" || echo "roadmap check: FAILED (push refused; see above)"
exit $rc
