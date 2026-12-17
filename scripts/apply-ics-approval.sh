#!/bin/sh
# Operator, on the ICS: install an update the owner approved with approve-ics-upgrade.sh / .ps1, in one command.
#   sh scripts/apply-ics-approval.sh < pasted.txt       (or paste into the terminal and end with Ctrl-D)
# The pasted block is the approval line followed by the SSH signature. The version is read from the line; the files go to
# /var/lib/office-unbound/approvals/<version>/, then the root helper verifies the signature (check) and runs the approved steps
# (run). Nothing here needs or asks for a password: the signature is the authorization.
set -eu
in=$(cat | tr -d '\r')
line=$(printf '%s\n' "$in" | grep -m1 '^office-unbound ics-upgrade v1 ') || { echo "no approval line in the input" >&2; exit 2; }
sig=$(printf '%s\n' "$in" | sed -n '/^-----BEGIN SSH SIGNATURE-----$/,/^-----END SSH SIGNATURE-----$/p')
[ -n "$sig" ] || { echo "no SSH signature in the input" >&2; exit 2; }
v=$(printf '%s\n' "$line" | sed -n 's/.* version=\([0-9]\{1,4\}\.[0-9]\{1,4\}\.[0-9]\{1,6\}\) .*/\1/p')
[ -n "$v" ] || { echo "the approval line has no valid version" >&2; exit 2; }
d=/var/lib/office-unbound/approvals/$v
mkdir -p "$d"
umask 022
printf '%s\n' "$line" > "$d/approval.txt"
printf '%s\n' "$sig" > "$d/approval.sig"
echo "approval for $v saved in $d"
sudo -n /usr/local/sbin/ou-ics-upgrade check "$v"
sudo -n /usr/local/sbin/ou-ics-upgrade run "$v"
