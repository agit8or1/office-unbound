#!/usr/bin/env bash
# One-time setup for signed ICS upgrades (docs/admin/ics-upgrade-approval.md). OWNER-RUN as root, from a checkout of a released tag:
#
#   sudo bash ics/deploy/privsep/install-upgrade-helper.sh 'ssh-ed25519 AAAA... you@your-pc'
#
# Installs /usr/local/sbin/ou-ics-upgrade (root 0755), the owner's PUBLIC key as /etc/office-unbound/ics-upgrade-approvers (root 0644,
# principal "owner"), the operator's approval drop directory and /etc/sudoers.d/ou-priv-upgrade (validated with visudo first).
# Re-run to replace the key or update the helper. Undo: delete those four paths.
set -euo pipefail
umask 022
if [ $# -lt 1 ]; then
  echo "usage: $0 \"ssh-ed25519 AAAA... comment\"   (the PUBLIC key of the owner, from ~/.ssh/id_ed25519.pub on the computer of the owner)" >&2
  exit 2
fi
KEY="$1"
OPERATOR="${2:-administrator}"
HERE="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
id "$OPERATOR" >/dev/null 2>&1 || { echo "no such account: $OPERATOR" >&2; exit 1; }
[[ "$KEY" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/=]{40,}( [^[:cntrl:]]{0,100})?$ ]] \
  || { echo "that does not look like one SSH public key line (ssh-ed25519 / ecdsa / security-key types)" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
printf 'owner namespaces="office-unbound-ics-upgrade" %s\n' "$KEY" > "$tmp/approvers"
ssh-keygen -l -f <(printf '%s\n' "$KEY") >/dev/null || { echo "ssh-keygen cannot read that key" >&2; exit 1; }
sed "s/@OPERATOR@/$OPERATOR/" "$HERE/sudoers/ou-priv-upgrade" > "$tmp/ou-priv-upgrade"
visudo -cf "$tmp/ou-priv-upgrade" >/dev/null || { echo "sudoers fragment does not validate" >&2; exit 1; }
install -d -m 0755 /etc/office-unbound /var/log/office-unbound
install -o root -g root -m 0755 "$HERE/ou-ics-upgrade" /usr/local/sbin/ou-ics-upgrade
install -o root -g root -m 0644 "$tmp/approvers" /etc/office-unbound/ics-upgrade-approvers
install -d -o "$OPERATOR" -g "$OPERATOR" -m 0755 /var/lib/office-unbound/approvals
install -d -o root -g root -m 0700 /var/lib/office-unbound/ics-upgrade
install -d -o root -g sudo -m 0750 /var/log/office-unbound/ics-upgrade   # logs: administrators (group sudo) only
install -o root -g root -m 0440 "$tmp/ou-priv-upgrade" /etc/sudoers.d/ou-priv-upgrade
visudo -c >/dev/null || { rm -f /etc/sudoers.d/ou-priv-upgrade; echo "full sudoers check failed; rule removed" >&2; exit 1; }
echo "installed. Owner key: $(ssh-keygen -l -f /etc/office-unbound/ics-upgrade-approvers 2>/dev/null || ssh-keygen -l -f <(printf '%s\n' "$KEY"))"
echo "check as $OPERATOR: sudo -n -l | grep ou-ics-upgrade"
