#!/bin/sh
# Install/refresh the service. Run as root:  sudo sh deploy/install.sh
# Code and venv are copied to /opt/office-unbound/ics, owned by root and read-only to the service user, so neither the service
# account nor the interactive user can alter what runs as root (migrations) or as ics. Re-run after code changes.
set -eu
umask 022   # code and venv must be readable by the service user whatever the caller's umask (secrets are not written here)
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST=/opt/office-unbound/ics
# ADR-0011 amendment: every deployed build has its own version. Refuse a DIFFERENT commit under the version that is already installed.
NEWV="$(tr -d '[:space:]' < "$SRC/../VERSION")"
NEWC="$(git -C "$SRC/.." rev-parse HEAD 2>/dev/null || true)"
if [ -f "$DST/BUILD_INFO.json" ] && [ "${OU_ALLOW_SAME_VERSION:-0}" != 1 ]; then
  OLDV="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("version", ""))' "$DST/BUILD_INFO.json")"
  OLDC="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("commit") or "")' "$DST/BUILD_INFO.json")"
  if [ "$OLDV" = "$NEWV" ] && [ -n "$NEWC" ] && [ "$OLDC" != "$NEWC" ]; then
    echo "install.sh: version $NEWV is already installed from commit ${OLDC:-unknown}; bump VERSION (ADR-0011: one version per deployed build)" >&2
    exit 1
  fi
fi
getent passwd ics >/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ics
install -d -o root -g root -m 0755 /opt/office-unbound "$DST"
rsync -a --delete --exclude .venv --exclude __pycache__ --exclude .pytest_cache --exclude tests --exclude node_modules "$SRC"/ "$DST"/
[ -x "$DST/.venv/bin/python" ] || python3 -m venv "$DST/.venv"
"$DST/.venv/bin/pip" install -q --require-hashes -r "$DST/requirements.lock"
# build metadata is computed here (install time), never by the running service (ADR-0011)
python3 "$SRC/deploy/write_build_info.py" "$SRC/.." "$DST/BUILD_INFO.json"
chown -R root:root "$DST"; chmod -R go-w,a+rX "$DST"   # a+rX repairs a tree copied from a clone made under umask 077
# Deployment catalog (blueprints/catalog) — read by ics.deploy.catalog at /opt/office-unbound/blueprints/catalog.
# Found in production 2026-11-15: it was never installed (tests run from the checkout, where it sits next to the code) -> /catalog/* 500.
CAT_SRC="$SRC/../blueprints/catalog"
CAT_DST=/opt/office-unbound/blueprints/catalog
[ -d "$CAT_SRC" ] || { echo "install.sh: deployment catalog missing at $CAT_SRC" >&2; exit 1; }
install -d -m 0755 /opt/office-unbound/blueprints
rsync -a --delete "$CAT_SRC"/ "$CAT_DST"/
chown -R root:root /opt/office-unbound/blueprints; chmod -R go-w,a+rX /opt/office-unbound/blueprints
install -m 0644 "$DST/deploy/ics.service" "$DST/deploy/ics-migrate.service" "$DST/deploy/ics-bootstrap.service" /etc/systemd/system/
# console access rules helper (Settings -> Network & domains -> Management access): root, one request per connection, group ics only
install -m 0644 "$DST/deploy/ou-console-access.socket" "$DST/deploy/ou-console-access@.service" /etc/systemd/system/
# public entry gateway address helper (a deployment moved onto its tenant network): root, one request per connection, group ics only.
# Also publishes/unpublishes a deployment's public entry (generated files in /etc/nginx/ou-public.d). Only addresses inside the ranges of the
# root-owned allow file are accepted.
install -m 0644 "$DST/deploy/ou-public-route.socket" "$DST/deploy/ou-public-route@.service" /etc/systemd/system/
install -d -m 0755 /etc/office-unbound
# private ranges: a new deployment's gateway VM is on the Proxmox LAN, later on a tenant network (10.64.0.0/16); this host's own addresses and
# loopback are always refused by the helper
[ -f /etc/office-unbound/public-route.allow ] || printf '# gateway VM addresses ou-public-route may point public names at (one range per line)\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n' \
  > /etc/office-unbound/public-route.allow
chmod 0644 /etc/office-unbound/public-route.allow
# generated per-deployment public entry files (ou-public-route publish); the public entry's main files include them
[ ! -d /etc/nginx ] || install -d -o root -g root -m 0755 /etc/nginx/ou-public.d
# OU-1212-01 (0.13.76): routing changes need (1) a request signed by the ICS's routing key and (2) a root-owned grant per deployment.
# The ICS reads only the private key (root:ics 0640); the helper reads only the root-owned public key and the root-owned grants, which the
# ICS cannot write. Grants are added with `sudo ou-public-route grant ...`; the first install imports what this host routes today.
if [ ! -s /etc/office-unbound/public-route-signer.key ]; then
  (umask 077; /usr/bin/python3 -I -c 'import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = Ed25519PrivateKey.generate()
open(sys.argv[1], "wb").write(k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()))
open(sys.argv[2], "wb").write(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))' \
    /etc/office-unbound/public-route-signer.key /etc/office-unbound/public-route-signer.pub)
fi
chown root:ics /etc/office-unbound/public-route-signer.key; chmod 0640 /etc/office-unbound/public-route-signer.key
chown root:root /etc/office-unbound/public-route-signer.pub; chmod 0644 /etc/office-unbound/public-route-signer.pub
install -d -o root -g root -m 0755 /etc/office-unbound/route-grants
install -d -o root -g root -m 0700 /var/lib/ou-public-route
install -d -o root -g adm -m 0750 /var/log/office-unbound
chmod 0755 "$DST/deploy/public-entry/ou-public-route"
ln -sfn "$DST/deploy/public-entry/ou-public-route" /usr/local/sbin/ou-public-route
[ ! -d /etc/nginx/ou-public.d ] || /usr/bin/python3 -I "$DST/deploy/public-entry/ou-public-route" import-existing
rm -f /etc/systemd/system/ics-callback.service   # renamed to ics-bootstrap.service
# Signed upgrades (install-upgrade-helper.sh ran once on this host): keep the helper current and, ONLY if the owner signed the consent
# to automatic updates (approve-ics-upgrade.sh X.Y.Z install auto; owner decision 2026-12-23), switch on the daily root timer that
# installs newer release tags from GitHub. Without the consent nothing changes: every update still needs a signed approval.
if [ -f /etc/office-unbound/ics-upgrade-approvers ]; then
  install -o root -g root -m 0755 "$DST/deploy/privsep/ou-ics-upgrade" /usr/local/sbin/ou-ics-upgrade
  install -m 0644 "$DST/deploy/ou-ics-auto-upgrade.service" "$DST/deploy/ou-ics-auto-upgrade.timer" /etc/systemd/system/
  [ -f /etc/office-unbound/ics-upgrade-auto ] || [ ! -f /var/lib/office-unbound/approvals/auto/consent.txt ] \
    || /usr/local/sbin/ou-ics-upgrade consent || true
fi
systemctl daemon-reload
if [ -f /etc/office-unbound/ics-upgrade-auto ] && [ -f /etc/systemd/system/ou-ics-auto-upgrade.timer ]; then
  systemctl enable --now ou-ics-auto-upgrade.timer
fi
systemctl enable ics-migrate.service ics.service ics-bootstrap.service
systemctl enable --now ou-console-access.socket
systemctl enable --now ou-public-route.socket
systemctl restart ics-migrate.service ics.service
# the guest-bootstrap listener only runs once /etc/office-unbound/callback.env exists (ConditionPathExists; written by bootstrap.sh --callback-listen)
if [ -f /etc/office-unbound/callback.env ]; then systemctl restart ics-bootstrap.service; else systemctl stop ics-bootstrap.service 2>/dev/null || true; fi
