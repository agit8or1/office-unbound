#!/bin/sh
# Owner, on YOUR computer (Linux/macOS): approve one ICS update with your SSH key, in one command.
#   sh approve-ics-upgrade.sh 0.14.5                 # steps: bundle,install (the usual update)
#   sh approve-ics-upgrade.sh 0.14.5 install         # other steps: bundle, install, restart-nginx, restart-postgresql (comma-separated)
#   sh approve-ics-upgrade.sh 0.14.10 install auto   # ALSO consent to automatic updates from then on (signed once; see below)
# It looks up the release's commit on GitHub itself (you do not have to trust a commit id someone sends you), writes the approval line
# (valid 3 days, one-time nonce), signs it with ~/.ssh/id_ed25519 (OU_KEY=path for another key) and prints ONE block: paste it back
# to the operator. Nothing is sent anywhere by this script except the read-only GitHub lookup. Windows: approve-ics-upgrade.ps1.
#
# One-time setup (once, before the first approval):
#   sh approve-ics-upgrade.sh setup [X.Y.Z]          # default: the newest release
# makes ~/.ssh/id_ed25519 if you have none (asks for a passphrase) and prints ONE command for the ICS host. Run that command there in
# your own terminal (it asks for your sudo password there, never here): as root it fetches that release's commit from GitHub itself into
# a root-owned temporary directory (git checks the commit id), installs the helper with your PUBLIC key, and removes the directory. No
# checkout of the operator's, no file to copy.
set -eu
KEY=${OU_KEY:-$HOME/.ssh/id_ed25519}
REPO=https://api.github.com/repos/agit8or1/office-unbound
GIT_URL=https://github.com/agit8or1/office-unbound.git

field() { sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" | head -1; }
is_version() { echo "$1" | grep -Eq '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$'; }
commit_of() {   # the commit a release tag points at, read from GitHub (annotated tags are followed)
  ref=$(curl -fsS "$REPO/git/ref/tags/v$1") || { echo "release v$1 not found on GitHub" >&2; exit 1; }
  c=$(printf '%s' "$ref" | tr -d '\n' | sed 's/.*"object": *{//' | field sha)
  t=$(printf '%s' "$ref" | tr -d '\n' | sed 's/.*"object": *{//' | field type)
  [ "$t" = tag ] && c=$(curl -fsS "$REPO/git/tags/$c" | tr -d '\n' | sed 's/.*"object": *{//' | field sha)
  echo "$c" | grep -Eq '^[0-9a-f]{40}$' || { echo "could not read the commit of v$1" >&2; exit 1; }
  printf '%s' "$c"
}

if [ "${1:-}" = setup ]; then
  V=${2:-}
  if [ -z "$V" ]; then
    V=$(curl -fsS "$REPO/releases?per_page=1" | tr -d '\n' | field tag_name | sed 's/^v//') || true
  fi
  is_version "$V" || { echo "could not find the newest release; name one: setup X.Y.Z" >&2; exit 2; }
  sha=$(commit_of "$V")
  if [ ! -f "$KEY" ]; then
    echo "No SSH key at $KEY yet: making one now. Choose a passphrase (it never leaves this computer)." >&2
    ssh-keygen -q -t ed25519 -f "$KEY" >&2
  fi
  [ -f "$KEY.pub" ] || { echo "no public key at $KEY.pub" >&2; exit 2; }
  # type and key exactly; the comment reduced to characters that are safe inside the printed command
  pub=$(head -n 1 "$KEY.pub" | awk '{ c = $3; gsub(/[^A-Za-z0-9@._-]/, "", c); printf "%s %s%s", $1, $2, (c == "" ? "" : " " c) }')
  echo "$pub" | grep -Eq '^(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,}( [A-Za-z0-9@._-]{1,100})?$' \
    || { echo "$KEY.pub is not an ed25519, ecdsa or security-key public key" >&2; exit 2; }
  echo "Release v$V = commit $sha. Your public key: $(ssh-keygen -l -f "$KEY.pub")" >&2
  echo "----- run this ONE command on the ICS host, in your own terminal (it asks for your sudo password there) -----" >&2
  printf '%s\n' "sudo sh -c 'd=\$(mktemp -d) && cd \"\$d\" && git init -q && git fetch -q --depth 1 $GIT_URL $sha && git checkout -q FETCH_HEAD && test \"\$(git rev-parse HEAD)\" = $sha && test -f ics/deploy/privsep/install-upgrade-helper.sh && bash ics/deploy/privsep/install-upgrade-helper.sh \"$pub\"; r=\$?; cd / && rm -rf \"\$d\"; exit \$r'"
  exit 0
fi

V=${1:?usage: approve-ics-upgrade.sh X.Y.Z [steps] [auto]   |   approve-ics-upgrade.sh setup [X.Y.Z]}
STEPS=${2:-bundle,install}
AUTO=${3:-}
[ -z "$AUTO" ] || [ "$AUTO" = auto ] || { echo "the third argument can only be: auto" >&2; exit 2; }
is_version "$V" || { echo "not a version: $V" >&2; exit 2; }
echo "$STEPS" | grep -Eq '^(bundle|install|restart-nginx|restart-postgresql)(,(bundle|install|restart-nginx|restart-postgresql))*$' \
  || { echo "steps must be among bundle, install, restart-nginx, restart-postgresql" >&2; exit 2; }
[ -f "$KEY" ] || { echo "no SSH key at $KEY (set OU_KEY, or run: sh approve-ics-upgrade.sh setup)" >&2; exit 2; }
sha=$(commit_of "$V")

exp=$(date -u -d '+3 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+3d +%Y-%m-%dT%H:%M:%SZ)
nonce=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'office-unbound ics-upgrade v1 version=%s commit=%s steps=%s expires=%s nonce=%s\n' "$V" "$sha" "$STEPS" "$exp" "$nonce" > "$tmp/approval.txt"
echo "Approving: $(cat "$tmp/approval.txt")" >&2
ssh-keygen -q -Y sign -f "$KEY" -n office-unbound-ics-upgrade "$tmp/approval.txt" >&2
if [ "$AUTO" = auto ]; then
  # Automatic updates (owner decision 2026-12-23): after this install, the ICS installs every newer release tag on main by itself, with
  # no signature per update. Whoever controls the GitHub repository can then run code as root on the ICS. Off: delete
  # /etc/office-unbound/ics-upgrade-auto on the ICS (root).
  printf 'office-unbound ics-auto-upgrade v1 enable nonce=%s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > "$tmp/consent.txt"
  echo "Also consenting to AUTOMATIC updates from GitHub after this install (no signature per update; off: delete /etc/office-unbound/ics-upgrade-auto)" >&2
  ssh-keygen -q -Y sign -f "$KEY" -n office-unbound-ics-upgrade "$tmp/consent.txt" >&2
fi
echo "----- paste everything below back to the operator -----" >&2
cat "$tmp/approval.txt" "$tmp/approval.txt.sig"
[ "$AUTO" != auto ] || cat "$tmp/consent.txt" "$tmp/consent.txt.sig"
