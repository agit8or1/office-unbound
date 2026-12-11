# ADR-0024 (proposed): Mounting data disks

Status: **Proposed: PLANNED** (draft for PA-62, 2026-12-11; not reviewed by the owner, nothing built or tested). Status words: ADR-0000.
Number: 0023 is the highest in `docs/adr/` (0022 is used twice), so 0024 is next.
Builds on ADR-0017 (single-admin approval) and the in-place change rule (deployment.change; never destroy and recreate).

## 1. Current behaviour (read from the code, not checked on a VM)

**Planned disks.** `_size` (ics/ics/deploy/plan.py:350-354 legacy, 356-363 sizing engine) gives each VM a `root` disk and then one disk
`<component>-<volume>` per catalog `volumes:` entry, with purpose `volume:<path>`. A VM with any data disk is marked `stateful` (plan.py:970).

**Attached.** At creation `configure_vm` gets every disk (plan.py:778-782). The executor maps plan index i to `scsi<i>` (executor.py:169-171)
and attaches disks 1..n (executor.py:317-318). Proxmox writes `<storage>:<size>` with no serial (providers/proxmox/provider.py:939-948).
On a change, only new disks are attached (`new_disks`, ics/ics/deploy/state.py:146-163; executor.py:302).

**Nothing mounts them.** No step between `vm.configure` and `comp.install` (plan.py:783-815) touches a disk. The agent has no disk runbook
(ics/agent/ou_agent/runbooks.py:15, guestspec.py `GUEST_RUNBOOKS`). A search of ics/agent/ou_agent, ics/ics/guest and
blueprints/build/guest-image for mkfs, fstab, blkid and by-id finds no disk setup (ou-bootcfg:5 reads only the root PARTUUID). So the
disks stay raw and unused. officeunbound8 already carries attached, unused disks (docs/status/host-changes.md:250).

**Where data lives today** (small profile, blueprints/catalog/profiles/small.yaml:11-16):

| VM | Planned disk(s) | Real data location | Kind |
|---|---|---|---|
| id | identity-ldap-data, identity-pgdata, edge-certs | /var/lib/ldap, /var/lib/postgresql (packages, identity.yaml:8-9,35-37); /etc/ou/tls (cfghelper.py:33) | host paths |
| id | (none) | Keycloak data: podman volume `ou-identity-data` (identity.yaml:30) | not declared |
| groupware | groupware-mailstore, groupware-mariadb-data | /var/lib/gromox/user (cfghelper.py:737, 1272), /var/lib/mysql | host paths |
| files | files-files-data | catalog says /var/lib/opencloud, but that is the **container** path (files.yaml:24); the data is in the rootless podman volume `ou-files-data` (guestspec.py:230, 239-259) under ou-svc's home /var/lib/ou-svc (assumed default storage location; to confirm on the VM) | podman volume |
| chat | chat-pgdata | /var/lib/postgresql; media in `ou-chat-media` (chat.yaml:33, 52) | host path + not declared |
| pbx | (none) | podman volumes ou-telephony-* (telephony.yaml:66-68) | not declared |

Two gaps in the model: the catalog `Volume.path` (ics/ics/deploy/catalog.py:121-125) mixes host paths and container paths, and identity
and chat both declare /var/lib/postgresql, which would be two disks for one directory if a custom profile places them on one VM.

## 2. New deployments

**Catalog.** Replace the ambiguous `path` with a closed `backing`: `{kind: host_path, path: /var/lib/mysql}` or
`{kind: podman_volume, unit_volume: data}`. Validation refuses a VM where two volumes resolve to the same host path (or merges them, Q8).

**Identity.** The ICS gives each data disk a Proxmox `serial=ou<10 hex>` (hash of deployment, VM and disk name; recorded in the plan),
added to `<storage>:<size>,serial=...` in provider.py:948. The guest finds it only at `/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_<serial>`
(exact name under virtio-scsi-single to confirm in the lab). Never /dev/sdX.

**Layout.** One layout for both kinds: the disk is mounted at `/srv/ou/<disk-name>`; the component sees `/srv/ou/<disk-name>/data`
(no lost+found in a data directory, ownership set on `data`). For a host path, a bind mount puts `data` on the path (e.g. /var/lib/mysql).
For a podman volume, the Quadlet `.volume` gets `Type=none, Options=bind, Device=/srv/ou/<disk-name>/data`. The device path is derived from
component and volume names, never taken from the request, so guestspec's "no host paths" rule (guestspec.py:127) still holds. Rootless bind
volumes and their ownership must be proven in the lab first.

**Mount.** Systemd units written by the helper, not fstab: `srv-ou-<disk>.mount` (What=/dev/disk/by-uuid/<uuid>, ext4, `nofail`,
`x-systemd.device-timeout=30s`, WantedBy local-fs.target, so a missing disk never stops boot), plus the bind mount
(Requires= and After= on the disk mount). The empty directory on the root disk is made immutable (`chattr +i`), so nothing can write to the
root disk when the disk is missing. Component services get `RequiresMountsFor=<target>` drop-ins. For rootless podman: a drop-in on
`user@<ou-svc uid>.service`.

**Runbook.** New typed runbook `disk.prepare` (family `disk`, root helper unit `ou-rb-disk@.service`, new `diskspec.py` and `diskhelper.py`,
same spool, re-validation and result pattern as `_guest_runbook`, runbooks.py:235-264). Closed schema:
`{disk: NAME, serial: ^ou[0-9a-f]{10}$, size_gb: int, fs: "ext4", backing: "host_path"|"podman_volume", target: <must match the
root-owned allowlist in agent.json>, mode: "new"}`. Allowed targets reach agent.json the way package allowlists do today (`agent.update`
with `allow`, executor.py:505-526). The helper runs mkfs only if all of these are true:
- the by-id path resolves to a whole disk with no partitions, and it is not the root disk;
- its size equals `size_gb` GiB exactly;
- `blkid -p` and `wipefs -n` find no signature;
- it is not mounted.

It reports the UUID and is idempotent: if the disk already has our label and UUID and the mount is in place, it does nothing.

**ICS plan.** New step `disk.prepare:<vm>:<disk>` (`agent_runbook`), after `agent.update` and `net.attach` and before every `comp.install`
on that VM (plan.py:804-815). This matters because package postinst scripts (slapd, postgresql, mariadb) create their data at
`pkg.install_pinned` (plan.py:733). The plan's disk entries carry `serial`, `backing` and `target`.

## 3. Existing deployments (officeunbound8): migration

New typed action **`deployment.disks.adopt`**: one VM and one volume per plan, needs approval, audited, bound to plan_hash, never automatic and
never part of `deployment.change`. Steps:
1. Preflight, read-only. Identify the disk by Proxmox slot (`drive-scsiN` by-id) **and** the volid the controller recorded **and** exact size
   **and** blkid empty (existing disks have no serial; Q6). Data size must be at most 80% of the disk, otherwise refuse and offer a disk grow
   (vm.resize exists). Record the source byte and file counts.
2. Snapshot `ou-pre-disk-adopt` (all of the VM's disks).
3. `disk.prepare` (mode new), mount at `/srv/ou/<disk>` only.
4. Warm `rsync -aHAXS --numeric-ids` while running (no downtime).
5. Stop the component units, then a final `rsync --delete`. Verify: `rsync -c --dry-run` shows no differences; counts match.
6. Rename the old directory to `<target>.pre-pa62`, then create the bind mount, `chattr +i`, the drop-ins, and start. For podman: recreate
   the volume definition as bind.
7. Health check. If it fails, roll back automatically: stop, unmount, rename back, start. The old copy stays.
8. A separate approved action, `deployment.disks.release_old`, deletes `<target>.pre-pa62` (Q7).

Rollback after step 6 is a reverse rsync or the step-7 rename. The snapshot is the last resort, and restoring it loses mail received since.
Order on officeunbound8: run a lab rehearsal first, then files, chat, id, and groupware last.

## 4. Components added later

`deployment.change` already attaches the new disks (state.py:146-163) and reuses the `comp.install` steps from creation (state.py:232-240).
Add `disk.prepare:<vm>:<disk>` for each new disk: it depends on `vm.configure` and the agent allowlist update, and `comp.install` depends on it.
The disk is hot-plugged on virtio-scsi; whether the guest sees it without a reboot must be checked in the lab (if not, the helper rescans the
SCSI host). A component added to a VM never touches data that is already there.

## 5. Failure modes

- **Wrong disk:** the serial plus exact size plus empty-signature check refuses. The root disk is excluded by its PARTUUID.
- **Disk already has a filesystem:** refused and reported. No force flag in the schema.
- **Partial copy:** the source is untouched until step 6. A rerun repeats the rsync, and step 5 verification gates the switch.
- **Full root disk:** the copy goes to the new disk, so it cannot fill root. After adoption, data growth no longer hits root.
  Not-yet-adopted VMs keep the current limitation.
- **Missing disk at boot:** nofail lets the VM boot. The immutable mountpoint and RequiresMountsFor keep the component down and
  writing nothing. Health checks report it.
- **Agent restart mid-run:** the helper is idempotent (label and UUID check), so the ICS can safely retry.
- **Snapshot or storage full:** the preflight checks the pool's free space (provider capability) before step 2.

## 6. Tests and work estimate

Unit tests:
- diskspec schema refusals (bad serial, target not allowed, extra keys);
- helper decisions against a fake lsblk/blkid (has a filesystem, wrong size, partitioned, root disk, already prepared);
- rendered mount units;
- plan ordering (`disk.prepare` before `pkg.install_pinned` and units, at creation and on change);
- provider serial string;
- catalog validation of duplicate host paths;
- adopt plan and approval binding;
- rollback branch.

Lab tests (only with the full lab env; a SKIP is not a pass):
- create a deployment and see the data on the disks (`findmnt`, `df`);
- reboot with a disk detached: VM up, component down, root untouched;
- add a component later;
- adopt on a copy of an officeunbound8-like VM with seeded mail and files, including a forced failure at step 7.

| Step | Work | Estimate |
|---|---|---|
| 1 | Catalog `backing`, collision check, plan fields, provider serial | 1 day |
| 2 | diskspec, diskhelper, systemd unit, polkit, agent allowlist | 2 days |
| 3 | Podman bind volumes (guestspec), lab proof of rootless ownership | 1-2 days |
| 4 | Plan steps for create and change | 1 day |
| 5 | `deployment.disks.adopt` and `release_old` (actions, executor, UI confirm) | 3 days |
| 6 | Lab runs, docs (known-limitations, ROADMAP, progress.json), release | 2 days |
| 7 | officeunbound8 adoption, one VM at a time, with approvals | 1 day |

Total is about 11-12 working days.

## 7. Owner decisions

1. Mount at creation for every new deployment from the next release? **Recommend yes.**
2. Migrate officeunbound8 before beta, or leave it on the root disk and document? **Recommend migrate after a lab rehearsal, one VM per
   approved plan, groupware last.**
3. Declare the data that has no disk today (chat media, telephony state, Keycloak data)? **Recommend chat media and telephony state yes;
   Keycloak data stays on root (small, rebuildable from PostgreSQL).**
4. Keep the 1 GB `edge-certs` disk at /etc/ou/tls? **Recommend dropping it from the catalog (tiny; fewer moving parts in /etc).**
5. Filesystem? **Recommend ext4 only** (online grow; matches the image).
6. Existing disks have no serial. Set one (needs a stop and start of each VM) or identify by slot, volid and size? **Recommend slot, volid,
   size and empty check for adoption; serials only for new disks.**
7. How long to keep `<target>.pre-pa62`, and who deletes it? **Recommend at least 14 days, deleted only by the approved `release_old`
   action.**
8. identity and chat on one VM both want /var/lib/postgresql: refuse the plan, or share one disk? **Recommend one shared disk, sized as the
   sum** (they already share one PostgreSQL cluster there).
9. A missing disk at boot: VM up with the component down (proposed), or stop the boot? **Recommend VM up, component down.**
