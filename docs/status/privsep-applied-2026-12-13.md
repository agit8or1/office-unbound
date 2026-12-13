# OA-1 privilege separation applied on the ICS host (2026-12-13)

**Authorization.** Owner, 2026-12-12: OA-1 is to be applied after the beta install, as the last step. The beta install happened as
0.14.0, then 0.14.1 and 0.14.2.

**Method.** `ics/deploy/privsep/apply-privsep.sh` from tag `v0.14.3`:
1. Dry run: clean, nothing changed.
2. `--apply` at 2026-12-13 06:20Z, exit 0.

The script:
- validated the new rule files together before it moved the old ones out;
- backed up the old rules to `/root/sudoers-backup-20261213T062001Z`;
- verified that `sudo -l -U administrator` lists no `NOPASSWD: ALL`, with automatic restore if that check failed (it did not).

No unit was restarted. Undo: `sudo ics/deploy/privsep/revert-privsep.sh --apply`, which needs the owner's password from now on.

**What changed.**
- **Removed:** `/etc/sudoers.d/90-cloud-init-users`, `90-claude-administrator`, `ou-release` and `ou-image-sign`. The first two were
  the two `NOPASSWD: ALL` grants; all four are now in the backup.
- **Installed:** `ou-priv-signers`, `ou-priv-lab`, `ou-priv-testrunner` and `ou-priv-release`. These are exact, argument-validated
  rules for the signers, the test runner and the lab shims under `/usr/local/lib/ou-priv`.
- **Also installed:**
  - polkit rule `50-ou-privsep.rules`;
  - `10-privsep.conf` sandbox drop-ins for ics, ics-bootstrap, ics-migrate, ics-admin-fw, ou-lab-fw, ou-rb-backup@, ou-repo-resign,
    nginx and postgresql@.

**Executed checks, run as administrator right after the apply.**

| Check | Result |
|---|---|
| `sudo -n true` | `sudo: a password is required`, rc 1 |
| `sudo -n -l` lines containing `NOPASSWD: ALL` | 0 |
| `sudo -n -u ou-release /usr/local/sbin/ou-release-sign status` (an allowed exact rule) | rc 0 |
| groups of administrator | administrator sudo users admin (the owner keeps sudo **with** their password) |
| ICS `/readyz` | 200 |

`sudo -n -l` after the apply, rules only:
```
User administrator may run the following commands on ou:
    (ALL) ALL
    (ALL : ALL) ALL
    (ou-testrunner) NOPASSWD: /usr/local/sbin/ou-test-attest run oci-scan *
    (ou-testrunner) NOPASSWD: /usr/local/sbin/ou-test-attest run image-first-boot *
    (ou-ocisign) NOPASSWD: /usr/local/sbin/ou-oci-sign sign
    (ou-ocisign) NOPASSWD: /usr/local/sbin/ou-oci-sign pubkey dev
    (ou-ocisign) NOPASSWD: /usr/local/sbin/ou-oci-sign pubkey staging
    (ou-ocisign) NOPASSWD: /usr/local/sbin/ou-oci-sign pubkey stable
    (root) NOPASSWD: /usr/local/lib/ou-priv/bin/machinectl, /usr/local/lib/ou-priv/bin/systemd-run, /usr/local/lib/ou-priv/bin/systemctl, /usr/local/lib/ou-priv/bin/tee, /usr/local/lib/ou-priv/bin/test
    (root) NOPASSWD: /usr/local/sbin/ou-bundle-sign ^sign /var/lib/office-unbound/bundles/[0-9]+\.[0-9]+\.[0-9]+/ou-release-[0-9]+\.[0-9]+\.[0-9]+\.json$, /usr/local/sbin/ou-artifact-publish ^apt --src /var/lib/office-unbound/pkgbuild/repo --channels (dev|stable|dev,stable)$
    (ou-release) NOPASSWD: /usr/local/sbin/ou-release-sign sign dev, /usr/local/sbin/ou-release-sign sign staging, /usr/local/sbin/ou-release-sign sign stable, /usr/local/sbin/ou-release-sign admit dev, /usr/local/sbin/ou-release-sign seed-meta dev, /usr/local/sbin/ou-release-sign seed-meta staging, /usr/local/sbin/ou-release-sign seed-meta stable, /usr/local/sbin/ou-release-sign pubkey dev, /usr/
    (ou-imgsign) NOPASSWD: /usr/local/sbin/ou-image-sign sign, /usr/local/sbin/ou-image-sign record-test, /usr/local/sbin/ou-image-sign pubkey
    (ou-testrunner) NOPASSWD: /usr/local/sbin/ou-test-attest ^run deb-install-smoke [0-9a-f]{64}$, /usr/local/sbin/ou-test-attest ^run image-first-boot /var/lib/ou-imgbuild/out/[A-Za-z0-9._-]+$
```
`(ALL) ALL` and `(ALL : ALL) ALL` carry no NOPASSWD: they are the password-required rules of the groups `sudo` and `admin`.

**Not yet in effect.** These units still run their old sandbox until they are restarted:
- `ics.service`;
- `nginx.service`;
- `postgresql@16-main.service`.

The next ICS install restarts `ics.service`; nginx and PostgreSQL wait for the owner. The separation has not had an independent review
since it was applied.

**Consequence for operations.** These now need the owner's sudo password:
- an ICS install (`ics-backup.sh`, `install.sh`);
- a release bundle (`release-bundle.sh` runs make-bundle as root);
- any host change outside the exact rules.

Releases, gates and rollouts through the console do not.
