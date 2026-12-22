#!/bin/sh
# Owner, on YOUR computer (Linux/macOS): approve one ICS update with your SSH key, in one command.
#   sh approve-ics-upgrade.sh 0.14.5                 # steps: bundle,install (the usual update)
#   sh approve-ics-upgrade.sh 0.14.5 install         # other steps: bundle, install, restart-nginx, restart-postgresql (comma-separated)
# It looks up the release's commit on GitHub itself (you do not have to trust a commit id someone sends you), writes the approval line
# (valid 3 days, one-time nonce), signs it with ~/.ssh/id_ed25519 (OU_KEY=path for another key) and prints ONE block: paste it back
# to the operator. Nothing is sent anywhere by this script except the read-only GitHub lookup. Windows: approve-ics-upgrade.ps1.
set -eu
V=${1:?usage: approve-ics-upgrade.sh X.Y.Z [steps]}
STEPS=${2:-bundle,install}
KEY=${OU_KEY:-$HOME/.ssh/id_ed25519}
REPO=https://api.github.com/repos/agit8or1/office-unbound
echo "$V" | grep -Eq '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$' || { echo "not a version: $V" >&2; exit 2; }
echo "$STEPS" | grep -Eq '^(bundle|install|restart-nginx|restart-postgresql)(,(bundle|install|restart-nginx|restart-postgresql))*$' \
  || { echo "steps must be among bundle, install, restart-nginx, restart-postgresql" >&2; exit 2; }
[ -f "$KEY" ] || { echo "no SSH key at $KEY (set OU_KEY)" >&2; exit 2; }

field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" | head -1; }
ref=$(curl -fsS "$REPO/git/ref/tags/v$V") || { echo "release v$V not found on GitHub" >&2; exit 1; }
sha=$(printf '%s' "$ref" | tr -d '\n' | sed 's/.*"object": *{//' | field sha)
typ=$(printf '%s' "$ref" | tr -d '\n' | sed 's/.*"object": *{//' | field type)
[ "$typ" = tag ] && sha=$(curl -fsS "$REPO/git/tags/$sha" | tr -d '\n' | sed 's/.*"object": *{//' | field sha)
echo "$sha" | grep -Eq '^[0-9a-f]{40}$' || { echo "could not read the commit of v$V" >&2; exit 1; }

exp=$(date -u -d '+3 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+3d +%Y-%m-%dT%H:%M:%SZ)
nonce=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'office-unbound ics-upgrade v1 version=%s commit=%s steps=%s expires=%s nonce=%s\n' "$V" "$sha" "$STEPS" "$exp" "$nonce" > "$tmp/approval.txt"
echo "Approving: $(cat "$tmp/approval.txt")" >&2
ssh-keygen -q -Y sign -f "$KEY" -n office-unbound-ics-upgrade "$tmp/approval.txt" >&2
echo "----- paste everything below back to the operator -----" >&2
cat "$tmp/approval.txt" "$tmp/approval.txt.sig"
