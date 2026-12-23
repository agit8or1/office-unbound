# Upgrades and rollback

Label: ICS upgrade by re-running the installer: **Integrated in lab**. Signed-package upgrade and rollback of a groupware node: **Integrated in lab** (acceptance A21, one node). In-place `deployment.change` of a running deployment: **Alpha** (P5.4). Patch rings and staged rollouts across deployments ([section 4](#4-patch-rings-and-staged-rollouts-across-deployments)): **Implementing** (built and tested with a fake provider and agent; not yet run on a real deployment). Rolling a deployment back to its previous revision from the console ([section 5](#5-roll-a-deployment-back-to-its-previous-revision)): **Implementing** (built and tested with a fake provider and the Proxmox simulator; not yet run on a real deployment).
Evidence: [ics-installer-results.md](../status/ics-installer-results.md), [upgrade-drill-results.md](../status/upgrade-drill-results.md), [package-pipeline-results.md](../status/package-pipeline-results.md), [RELEASING.md](../RELEASING.md), [ADR-0008](../adr/0008-build-release-pipeline.md), [ADR-0011](../adr/0011-versioning-and-releases.md).

## 1. Rules that always apply
1. **Back up first and check the backup** ([Day-2 operations](day-2-operations.md), [Backup and restore](backup-and-restore.md)).
2. Deploy only a **tagged, gated release from a clean checkout**, never from a working tree.
3. Releases are tagged and published by the owner. There is no production release yet (`docs/progress.json` has no released version); until the owner's signing key exists, tags are unsigned and release notes say so ([RELEASING.md](../RELEASING.md)).
4. Record the change in `docs/status/host-changes.md`.

## 2. Upgrade the ICS
1. Get the release: `git clone --branch vX.Y.Z <repository> /tmp/ou-release && cd /tmp/ou-release`, then check `git status` is clean.
2. Back up: `sudo ics/deploy/backup/ics-backup.sh`.
3. Re-run the installer with the **same arguments you used the first time**:
```
sudo ics/deploy/bootstrap.sh --listen-ip <ip> --allow-cidr <cidr> --hostname <fqdn>
```
(`sudo sh ics/deploy/install.sh` refreshes the code only.) Migrations run through `ics-migrate`. Data, keys, certificates and your edits to the env files are kept; a re-run with nothing to change prints `changes this run: none`. Proven: an upgrade across several migrations with users, passwords, TOTP and the audit chain intact.
4. Confirm: `GET /readyz`, and signed in, `GET /api/v1/version` shows the tag's commit and `dirty: false`. **Administration > System** lists component versions and compares them with the releases bundled at install time. It makes no network request, so it cannot know about newer releases ([RELEASING.md](../RELEASING.md)).
5. Run `verify-chain`: `cd /opt/office-unbound/ics && sudo -u ics .venv/bin/python -m ics.cli verify-chain`.
**Rollback of the ICS:** restore the backup ([ICS recovery and warm standby](ics-recovery-and-standby.md)). Migrations are not reversed in place. Restore to a new machine and cut over; do not downgrade the code over a migrated database.
**Node agents:** upgrade agents before the ICS if the release says so. Once agents have seen a newer controller epoch (standby feature) the ICS cannot be rolled back without keeping the epoch; roll forward instead.

## 3. Upgrade and roll back signed packages on a node (lab procedure)
The groupware packages (`ou-gromox`, `ou-grommunio-web`, ...) are built, scanned and published to a **signed apt repository** with three channels, `dev`, `staging` and `stable`. A package reaches a channel only after test records and a named approver; the signing key is held by a separate system user, not by the build user.
| Role | Command (from `blueprints/build/repo/repo.sh`) |
|---|---|
| Builder | `blueprints/build/build.sh <component>` then `blueprints/build/repo/repo.sh publish <component>` |
| Tester | `blueprints/build/tests/pkgtest.sh` installs on a fresh machine and records the result |
| Release owner | `blueprints/build/repo/repo.sh promote dev staging <component>` then `promote staging stable <component> --approved-by <name>` |
On a node (the drill ran from the ICS host into the lab machine; there is no ICS action for this yet):
```
blueprints/lab/upgrade/gw-pkg-upgrade.sh pre                       # records the current state and a recovery copy on the node
sudo blueprints/lab/backup/gw-backup.sh <machine>                  # official logical backup
blueprints/lab/upgrade/gw-pkg-upgrade.sh migrate                   # one-time move from a source build to pinned packages
blueprints/lab/upgrade/gw-pkg-upgrade.sh change <gromox-version>   # upgrade, rollback or roll forward to an exact version
blueprints/lab/upgrade/gw-pkg-upgrade.sh status
```
Set `REPO_URL` to the repository and (optionally) `CHANNEL` (default `stable`) first. Versions are **pinned** (apt preferences) and **held**, so a routine `apt upgrade` cannot move them. The script downloads first, then stops services, swaps packages, restarts in order and checks every unit.
Measured in the drill: in-place web package upgrade 14.9 s (11.6 s of service stop); **rollback by pinned downgrade** 19.5 s (16.2 s stop); roll forward 20.4 s. Rollback works because promotion keeps the previous version in the channel. It is only valid when the two versions share data formats; for a package pair that migrates data, restore from the backup instead.
Lessons: the pipeline's install test passed while 3 of 9 end-to-end checks failed for one package, so run the lab suite (`gw_run_all.sh`) after each upgrade. The first migration from a source build stopped service for 181 s (mostly the data snapshot).
Not done: the whole-node restore was not run on that node (one mailbox was restored from the backup), a second node was not migrated, and the migration is a script, not an approved ICS action.

## 4. Patch rings and staged rollouts across deployments
After the ICS itself is upgraded, each deployment is brought to the new release with an in-place `deployment.change` (empty change set = "the current reviewed catalog": app versions, configuration revisions, node agents). With more than one deployment, use a **rollout** instead of changing them one by one: **Operations > Rollouts**.

**Patch rings.** Every deployment is in one ring: **0 canary**, **1 early**, **2 broad** (default; rings 3-9 exist for larger estates). Move one with the ring selector on the Rollouts page (typed action `patch_ring.set`, low risk, audited). Put an internal or test deployment in the canary ring. A deployment that is part of an unfinished rollout keeps its ring.

**Starting a rollout** (admin; typed action `rollout.create`):
1. **New rollout > Preview** plans the change for every active deployment and shows, per ring, what changes (added / changed / removed resources, steps, downtime, disruptive steps). Deployments already up to date and deployments that cannot be included (with the reason) are listed separately. The preview writes nothing.
2. Set the pacing: **soak time** per ring (default 60 min), **health timeout** (default 30 min), **deployments changed at the same time** (default 1). A change with disruptive steps needs **Allow disruptive steps** (maintenance override; the rollout becomes high risk).
3. **Propose rollout.** The plan carries, per deployment, the sha256 of the exact change diff from the preview; its risk is the highest of any deployment. Approve it in Approvals (single-admin: **Approve and start**).

**What the ICS then does** (worker, every 15 s, database only):
- Starts the deployments of the lowest ring. Each one is a normal `deployment.change` plan requested as you, with its own precheck, revision, tenant policy, job steps and audit. It is approved **by the rollout's approval only if** the re-planned diff hash equals the approved one, its risk is not above the rollout's and the tenant needs no approval of its own (audited as `plan.approve` with `via: rollout`). Otherwise it waits in **Approvals** for an explicit decision; the rollout shows "Waiting for approval".
- After the job succeeds, every enabled health check of the deployment must report **ok on a run after the change** within the health timeout.
- When the whole ring is done (a deployment with nothing to change counts as done), the ring **soaks**; a check turning critical during the soak halts the rollout. Then the next ring starts. After the last ring the rollout is **completed**.
- **Halts automatically** on a failed or rejected change plan, a failed job, a critical check after the change or a health timeout. Nothing new starts while halted.

**Operator controls** (admin, typed actions): **Pause** (`rollout.pause`, low risk, takes effect at once), **Resume** (`rollout.resume`, normal risk: continuing past a failure is a decision; it retries the failed deployments, which are re-planned, and restarts the ring's soak), **Abort** (`rollout.abort`, low risk: pending deployments are cancelled and their waiting plans rejected). A job that is already running finishes; it is never interrupted.

**Undoing a change** that a deployment already took is a separate, per-deployment decision: abort the rollout first (a deployment in an unfinished rollout cannot be rolled back), then roll the deployment back ([section 5](#5-roll-a-deployment-back-to-its-previous-revision)). Abort stops the rollout, it does not roll back by itself.
Evidence: `ics/tests/test_rollouts.py` (fake provider and agent on a real database).

### PHP security updates
Groupware nodes are held to a PHP security baseline: an upgrade that leaves PHP below the floor fails its `security.verify` step and halts a rollout; the
deployment's **Security** tab previews and requests the update. Procedure and status meanings: [PHP security on groupware nodes](php-security.md).

## 5. Roll a deployment back to its previous revision
Every `deployment.change` snapshots each VM it touches before the first step on it (`ou-pre-change-<UTC time>`), with or without data disks (since 0.13.72; before, only VMs with data disks). **deployment.rollback** restores those snapshots and puts the deployment back on the revision the change replaced. Admin only, always **high risk** (single-admin: you approve your own plan). Tenant policy treats it like a storage removal (`remove_storage` extra approvals).

**What can be rolled back.** Only the change applied last, and only one step back: the target is the revision that change was planned against. The console offers it only when all of this holds (otherwise the deployment's **Activity** tab says why):
- the deployment is active and its applied revision is a `deployment.change` (not the first revision, not a network move: use `deployment.network.move` to move back);
- the change neither created nor removed a VM (a snapshot cannot un-create a VM; plan a `deployment.change` instead);
- every VM the change touched has the pre-change snapshot recorded by the job that applied it, and `deployment.snapshots.prune` did not delete it. A change applied before 0.13.72 on a VM without data disks took no snapshot, so it cannot be rolled back this way. A VM whose only change was the node agent update takes no snapshot and is left as it is by a rollback;
- no other job holds the deployment (lease) and the deployment is not part of a running, paused or halted rollout.

A rollback never fails because of PHP security: a restored snapshot with PHP below the security floor is recorded (`security.record:<vm>:groupware:rollback`,
the daily `php_security` check turns RED and alerts) and stays in service until the next upgrade fixes it ([PHP security](php-security.md#4-recovery-and-rollback)).

**How.** Deployment > **Activity** > **Revisions** > **Roll back to revision N** shows, per VM in restore order, the snapshot that will be restored and when it was taken, the health checks and the expected downtime (about 3 minutes per VM). The same is readable at `GET /api/v1/deployments/{slug}/rollback/preview` (read-only, tenant-scoped like every deployment read). Confirm the data-loss notice and submit; the plan binds to the preview's `plan_hash` (applied revision, the job that applied it, each snapshot), so if anything changes in between, preview again.

**What the job does**, VM by VM; the next VM starts only when the previous one is healthy:
1. live check: every recorded snapshot still exists on Proxmox (nothing is changed if one is gone);
2. a fresh **safety snapshot** `ou-pre-rollback-<UTC time>` of the VM as it is now;
3. Proxmox snapshot rollback to `ou-pre-change-<time>` (the snapshots carry no RAM state: the disks come back crash-consistent, the VM is stopped), then the VM is started if it was running;
4. wait for the VM's node agent to answer, then run the target revision's health checks of that VM's components.
When all VMs are back, the target revision is the applied one again (desired state, resources and health checks follow it; checks the rolled-back change added are deleted), the rolled-back revision is marked superseded, and the event `rolled_back` and the audit record `deployment.rolled_back` name every snapshot. Re-applying the same change later runs every step again (no step result is reused from the job the rollback undid).

**Data written after the snapshot is lost** on every rolled-back VM: mail received, files uploaded, settings changed since the change started. Prefer fixing forward (a new `deployment.change`) when the deployment has been in use since the change.

**When a VM fails** (rollback refused, VM does not start, agent or health check does not come back): the job stops at that VM. Later VMs are not touched; the deployment stays on its current revision, and the event `rollback_failed` and the audit record `deployment.rollback_failed` list the VMs already rolled back and each touched VM's safety snapshot. Then either:
- fix the cause and **submit the same rollback again**: the VMs already done are carried over and the job continues with the failed VM; or
- **return a VM to where it was** before the rollback: in Proxmox, roll that VM back to its `ou-pre-rollback-<time>` snapshot and start it. That is the way back for the VMs already rolled back, too.
The safety snapshots stay until you delete them in Proxmox (`deployment.snapshots.prune` deletes only `ou-pre-change` snapshots).

Not verified yet: a rollback on a real Proxmox cluster, including disks the change grew (on some storage types a rolled-back disk keeps its larger size). Evidence: `ics/tests/test_deploy_rollback.py` (fake provider and agent; the provider calls of the happy path through the real Proxmox provider against the simulator).

## 6. Release signing key (owner items)
The lab key is passphrase protected but lives on the build host, is used by the same host, and expires. Offline or hardware signing, per-channel keys and a rotation and revocation process are open ([Security model](security-model.md), owner actions).
