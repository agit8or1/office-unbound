# Installing ICS updates with a signed approval (no sudo password)

Since privilege separation was applied (OA-1, 2026-12-13), the operator account on the ICS host can no longer become root without a
password. Installing a new console version, building a release bundle and restarting nginx or PostgreSQL all run code as root.

To do these steps without anyone typing or sharing the owner's password, the owner **signs a one-line approval** with an SSH key that
stays on the owner's own computer. Signatures and public keys are not secret: they can be pasted into a chat or an e-mail.

Owner decision 2026-12-13 ("option 2"). Deployment VMs are not affected: they are updated by console rollouts, which never needed root
on the ICS host.

## What the approval allows, and what it does not
- It allows exactly one install of exactly the **commit** named in the line, with the **steps** named in the line, before the **expiry**
  (at most 14 days ahead).
- It works **once**: a one-time nonce is recorded before anything runs.
- The helper (`/usr/local/sbin/ou-ics-upgrade`, root-owned) fetches that commit **itself** from the public GitHub repository over
  verified TLS, into its own root-owned copy, and checks the commit and the VERSION file. It runs nothing from the operator's checkout
  or environment.
- Steps: `bundle` (build the release bundle), `install` (backup, then `install.sh`), `restart-nginx`, `restart-postgresql`. They always
  run in that order.
- The operator account cannot make an approval itself. It can sign dev and beta bundles, so those keys are deliberately **not** trusted
  here: only the owner's key in the root-owned `/etc/office-unbound/ics-upgrade-approvers` counts.

## One-time setup (owner: one command on your computer, one on the ICS host)
1. **On your computer**, download `approve-ics-upgrade.sh` (Linux, macOS) or `approve-ics-upgrade.ps1` (Windows) once from `scripts/`
   in the repository, and run:
   ```
   sh approve-ics-upgrade.sh setup                                                    # Linux / macOS
   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 setup             # Windows
   ```
   If you have no SSH key yet it makes one (`~/.ssh/id_ed25519`) and asks for a passphrase; the private key never leaves your computer.
   It looks up the newest release's commit on GitHub itself (or the one you name: `setup 0.14.5`) and prints **one command**.
2. **On the ICS host**, paste that command into your own terminal. It asks for your sudo password there. As root it:
   - fetches exactly that release commit from GitHub into a new root-owned temporary directory (git checks the commit id; nothing comes
     from the operator's checkout);
   - runs `ics/deploy/privsep/install-upgrade-helper.sh` from it with your **public** key, then deletes the directory.

   The installer puts the helper, your public key, the approval drop directory and `/etc/sudoers.d/ou-priv-upgrade` in place. That sudo
   rule allows the operator account exactly `ou-ics-upgrade check X.Y.Z` and `ou-ics-upgrade run X.Y.Z`, nothing else; it is checked
   with `visudo` before it is installed.

By hand, the same result: from a checkout of a released tag (0.14.4 or later),
`sudo bash ics/deploy/privsep/install-upgrade-helper.sh 'ssh-ed25519 AAAA... you@your-pc'` (your key line from `~/.ssh/id_ed25519.pub`;
never share the file without `.pub`).

Both scripts are tested: the Linux/macOS one in the test suite (including a run of the printed command against a repository fetched by
commit), the Windows one with PowerShell 7 (its `setup` command is byte-identical to the shell one; its approval and consent blocks verify
with `ssh-keygen` and the helper). Windows PowerShell 5.1 itself has not been run.

## Each update (one command for you, one for the operator)
1. **On your computer** (needs only the SSH key from the setup), run the approval script for the version you want installed:
   ```
   sh approve-ics-upgrade.sh 0.14.5                                                   # Linux / macOS
   powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.5            # Windows
   ```
   (Download them once from `scripts/` in the repository; a second argument chooses other steps, default `bundle,install`.)
   The script reads the release's commit from GitHub **itself**, so you never have to check a commit id someone sends you. It writes
   the approval line (valid 3 days, one-time nonce), signs it with your key and prints **one block**: send that block back.
   Both scripts are tested (Windows: with PowerShell 7).
2. **The operator** pastes the block into `sh scripts/apply-ics-approval.sh` on the ICS. It saves the approval, verifies it and runs
   the approved steps through the root helper (`check`, then `run`). No password is asked for anywhere.

## Automatic updates (owner decision 2026-12-23: "fully automatic, no signing")
Sign **once** more, together with the next approval:
```
sh approve-ics-upgrade.sh 0.14.10 install auto                                           # Linux / macOS
powershell -ExecutionPolicy Bypass -File approve-ics-upgrade.ps1 0.14.10 install auto    # Windows
```
The block then also holds a consent line (`office-unbound ics-auto-upgrade v1 enable nonce=...`) signed with the same key. When that
release installs, its installer (root) verifies the consent against your key, writes `/etc/office-unbound/ics-upgrade-auto` and switches
on `ou-ics-auto-upgrade.timer`. From then on, once a day (04:30 UTC, up to 30 min later), the helper:
- lists the release tags of the public repository and takes the highest `vX.Y.Z`;
- if it is newer than the installed version, fetches it itself, checks that the commit is on `main` and that `VERSION` matches, then runs
  the backup and `install.sh` (the same `install` step as a signed update); the log is in `/var/log/office-unbound/ics-upgrade/`;
- leaves a release whose automatic install failed twice for a person.

**What you accept:** no signature per update. Whoever can push a release tag to the repository can run code as root on this host
(before, that also needed your key). **Off again** (root, in your own terminal): `sudo rm /etc/office-unbound/ics-upgrade-auto`; signed
updates keep working. The operator's sudo rule is unchanged (`check` and `run` only): `consent` and `auto` run only as root, from the
installer and the timer.

### By hand (the same result, step by step)
1. The operator (or Claude) prepares the approval line, for example:
   ```
   office-unbound ics-upgrade v1 version=0.14.4 commit=<40 hex> steps=install expires=2026-12-20T12:00:00Z nonce=<hex>
   ```
   and says which gate the commit passed.
2. **On your computer**, put that one line into a file `approval.txt`, then sign it:
   ```
   ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n office-unbound-ics-upgrade approval.txt
   ```
   (Windows PowerShell: the same command, with `$HOME\.ssh\id_ed25519`). It writes `approval.txt.sig`. The line ending does not
   matter: LF, CRLF or none are all accepted.
3. Send the content of `approval.txt.sig` back. It starts with `-----BEGIN SSH SIGNATURE-----`.
4. The operator saves the line as `/var/lib/office-unbound/approvals/<version>/approval.txt` and the signature as `approval.sig`, then
   runs:
   ```
   sudo -n /usr/local/sbin/ou-ics-upgrade check 0.14.4    # verifies only
   sudo -n /usr/local/sbin/ou-ics-upgrade run 0.14.4      # runs the approved steps
   ```
   The log is in `/var/log/office-unbound/ics-upgrade/` (mode 0640, group `sudo`: administrators only). For a release bundle (`steps=bundle`), `scripts/release-bundle.sh X.Y.Z`
   then signs and uploads the bundle the helper built.

## Revoking or changing the key
- Replace the key: run `install-upgrade-helper.sh` again with the new public key.
- Remove the mechanism:
  ```
  sudo rm /etc/sudoers.d/ou-priv-upgrade /usr/local/sbin/ou-ics-upgrade /etc/office-unbound/ics-upgrade-approvers
  ```
  `revert-privsep.sh` also removes the sudo rule.

Tests: `ics/tests/test_ics_upgrade_helper.py`, which covers real SSH signatures, another key or namespace, changed fields, expiry,
one-time use, symlinks, no fetch from a local checkout, and the exact sudo rule.
