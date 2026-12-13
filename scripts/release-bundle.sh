#!/bin/bash
# Attach the signed release bundle (PA-01, ADR-0020) to the GitHub release vX.Y.Z. Run on the ICS that holds the release's signed artifacts
# (its artifact service), as the administrator with sudo and an authenticated `gh`, AFTER `gh release create vX.Y.Z`:
#
#   scripts/release-bundle.sh 0.13.67
#
# 1. builds the bundle (blueprints/build/bundle/make-bundle.py) into /var/lib/office-unbound/bundles/X.Y.Z, unless `ou-ics-upgrade`
#    already built it from the owner-approved commit (then it is only signed and uploaded); files identical to ones already
#    attached to an earlier release are referenced by that release's tag, not packed again (every earlier manifest there is passed as --previous)
# 2. signs the manifest with the beta bundle key (/usr/local/sbin/ou-bundle-sign) and verifies it with the committed public key
#    (the importer's own check)
# 3. checks that every referenced file really is attached to its release with the same size (else refuses: an installer would fail)
# 4. uploads only the new files, then the manifest and its signature (last, so the manifest never names a file that is not there yet)
set -euo pipefail
umask 022
V="${1:?usage: $0 X.Y.Z}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must be X.Y.Z" >&2; exit 2; }
TREE="$(cd "$(dirname "$0")/.." && pwd)"
BASE=/var/lib/office-unbound/bundles
OUT="$BASE/$V"
PY=/opt/office-unbound/ics/.venv/bin/python
REPO="${OU_RELEASE_REPO:-agit8or1/office-unbound}"
TAG="v$V"
log() { printf 'release-bundle: %s\n' "$*"; }

gh release view "$TAG" --repo "$REPO" --json tagName >/dev/null || { echo "GitHub release $TAG does not exist yet (gh release create first)" >&2; exit 1; }
MAN="$OUT/ou-release-$V.json"
BUILT=0
if [ -e "$MAN" ]; then
  # built by `sudo ou-ics-upgrade run X.Y.Z` (steps=bundle) from the owner-approved commit: sign and upload it, do not rebuild
  [ ! -e "$MAN.sig" ] && [ "$(stat -c %u "$MAN")" = 0 ] || { echo "$MAN exists already (signed, or not built by root); remove $OUT to rebuild" >&2; exit 1; }
  BUILT=1
fi

prev=()
for m in "$BASE"/*/ou-release-*.json; do
  [ -e "$m" ] || continue
  case "$m" in "$OUT"/*) continue;; esac
  prev+=(--previous "$m")
done
if [ "$BUILT" = 1 ]; then
  log "using the bundle built by ou-ics-upgrade (owner-approved commit)"
else
  # after privilege separation (OA-1) this needs the owner's sudo password; without it, build the bundle with the owner's signed
  # approval instead: `sudo ou-ics-upgrade run $V` with steps=bundle (docs/admin/ics-upgrade-approval.md), then re-run this script
  log "building bundle $V (${#prev[@]} option words naming earlier manifests)"
  sudo "$PY" -I "$TREE/blueprints/build/bundle/make-bundle.py" --version "$V" --out "$OUT" "${prev[@]}"
fi
sudo -n /usr/local/sbin/ou-bundle-sign sign "$MAN"

log "verifying the signature with the committed public key"
"$PY" -I - "$TREE/ics/deploy/artifacts/ou-bundle-import" "$MAN" "$V" "$TREE/blueprints/build/keys" <<'EOF'
import importlib.machinery, importlib.util, sys
imp, man, ver, keys = sys.argv[1:5]
loader = importlib.machinery.SourceFileLoader("ou_bundle_import", imp)
mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("ou_bundle_import", loader))
loader.exec_module(mod)
m = mod.verify_manifest(open(man, "rb").read(), open(man + ".sig", "rb").read(), ver, keys)
print(f"release-bundle: signature ok, {len(m['files'])} files, {len(m.get('sboms', []))} SBOM archive(s)")
EOF

log "checking that referenced files are attached to their releases"
"$PY" -I - "$MAN" "$TAG" "$REPO" <<'EOF'
import json, subprocess, sys
man, tag, repo = sys.argv[1:4]
mj = json.load(open(man))
files = mj["files"] + mj.get("sboms", [])   # the SBOM archive is signed in the same manifest and must be downloadable too
sizes = {}
for t in sorted({f["tag"] for f in files if f["tag"] != tag}):
    out = subprocess.run(["gh", "release", "view", t, "--repo", repo, "--json", "assets"], check=True, capture_output=True, text=True).stdout
    sizes[t] = {a["name"]: a["size"] for a in json.loads(out)["assets"] if a.get("state", "uploaded") == "uploaded"}
bad = [f"{f['name']} on {f['tag']}" for f in files if f["tag"] != tag and sizes[f["tag"]].get(f["name"]) != f["size"]]
if bad:
    sys.exit("release-bundle: missing or different on GitHub (refusing; an installer would fail): " + ", ".join(bad))
print(f"release-bundle: {sum(f['tag'] != tag for f in files)} referenced files present")
EOF

mapfile -t NEW < <(sed '/^$/d' "$OUT/UPLOAD")
if [ ${#NEW[@]} -gt 0 ]; then
  log "uploading ${#NEW[@]} new file(s)"
  ( cd "$OUT" && gh release upload "$TAG" --repo "$REPO" "${NEW[@]}" )
fi
( cd "$OUT" && gh release upload "$TAG" --repo "$REPO" "ou-release-$V.json" "ou-release-$V.json.sig" )
log "done: $TAG carries ou-release-$V.json (+ .sig) and ${#NEW[@]} new file(s)"
