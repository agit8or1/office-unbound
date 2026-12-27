#!/bin/sh
# Operator, on the ICS: install an update the owner approved with approve-ics-upgrade.sh / .ps1, in one command.
#   sh scripts/apply-ics-approval.sh < pasted.txt       (or paste into the terminal and end with Ctrl-D)
# The pasted block is the approval line followed by the SSH signature, and optionally the owner's consent to automatic updates (its
# line and signature). The version is read from the line; the files go to /var/lib/office-unbound/approvals/<version>/ (the consent to
# approvals/auto/, which the installer verifies as root), then the root helper verifies the signature (check) and runs the approved steps
# (run). Nothing here needs or asks for a password: the signature is the authorization.
set -eu
in=$(cat | tr -d '\r')
# split into blocks: each signed line followed by its own signature
nth_sig() { printf '%s\n' "$in" | awk -v n="$1" '/^-----BEGIN SSH SIGNATURE-----$/ { k++ } k == n { print } k == n && /^-----END SSH SIGNATURE-----$/ { exit }'; }
line=$(printf '%s\n' "$in" | grep -m1 '^office-unbound ics-upgrade v1 ') || { echo "no approval line in the input" >&2; exit 2; }
consent=$(printf '%s\n' "$in" | grep -m1 '^office-unbound ics-auto-upgrade v1 ' || true)
sig=$(nth_sig 1)
[ -n "$sig" ] || { echo "no SSH signature in the input" >&2; exit 2; }
v=$(printf '%s\n' "$line" | sed -n 's/.* version=\([0-9]\{1,4\}\.[0-9]\{1,4\}\.[0-9]\{1,6\}\) .*/\1/p')
[ -n "$v" ] || { echo "the approval line has no valid version" >&2; exit 2; }
A=/var/lib/office-unbound/approvals
d=$A/$v
mkdir -p "$d"
umask 022
printf '%s\n' "$line" > "$d/approval.txt"
printf '%s\n' "$sig" > "$d/approval.sig"
echo "approval for $v saved in $d"
if [ -n "$consent" ]; then
  csig=$(nth_sig 2)
  [ -n "$csig" ] || { echo "the consent to automatic updates has no signature" >&2; exit 2; }
  mkdir -p "$A/auto"
  printf '%s\n' "$consent" > "$A/auto/consent.txt"
  printf '%s\n' "$csig" > "$A/auto/consent.sig"
  echo "consent to automatic updates saved in $A/auto (verified as root by the installer)"
fi
sudo -n /usr/local/sbin/ou-ics-upgrade check "$v"
sudo -n /usr/local/sbin/ou-ics-upgrade run "$v"
