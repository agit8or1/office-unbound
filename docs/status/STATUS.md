# Office Unbound — status

**Current (2026-12-13): 0.14.2 "Nimbus" installed, invite-only beta (launched 2026-12-12 as 0.14.0, owner: "lets get beta launched").**
0.14.1/0.14.2 fixed two bugs that kept brand-only changes (the chat start page) from reaching running deployments; officeunbound8 shows the
new chat start page. 0.14.3 (maintenance from the Dec 12 audit) is released, not installed. OA-1 privilege separation was applied on
2026-12-13 (`privsep-applied-2026-12-13.md`): ICS installs and release bundles now need the owner's sudo password. PBS backup/restore and
device tests are out of the beta gate by owner decision; network isolation (SDN) and external mail wait on the owner's Proxmox login and
DNS (`docs/admin/known-limitations.md#beta-scope-0140`).

**Previously (2026-12-11): 0.13.67 "Meridian", invite-only beta preparation.** Fresh installs need no help from the project: the
copy-paste installer (`install.sh`) sets up the console, its artifact service and downloads the release's signed bundle (golden image,
packages, container images; manifest signed with a labelled beta key until OA-7) from GitHub. Proven with the released one-liner on
brand-new Ubuntu 24.04 machines and on Debian 12 (`ics-installer-results.md`). A new deployment publishes its own public names on the
console server (no nginx hand edits, live on the reference install). Reference deployment: officeunbound8 on pve06. Tracker:
`PUBLIC-ALPHA-READINESS.md`; beta state: `BETA-REPORT.md`; open owner items: OA-7 (key ceremony), OA-11
(disposable capacity for clean-room deployments, PA-02).

**Milestone (2026-11-23): alpha, 0.10.0 "Juniper".** The full stack deploys through the ICS onto pve06 from signed golden image 14 and is reachable from the internet with a Let's Encrypt certificate kept by the ICS for rebuilds (officeunbound7). Install guide: `docs/admin/alpha-install.md`; limitations: `docs/admin/known-limitations.md`.

**Milestone (2026-11-20):** first deployment of the full stack including mail (identity, edge, files, Office, groupware: gromox, Postfix, webmail, ActiveSync, CalDAV/CardDAV) through ICS 0.5.0 onto pve06, all ten health checks green (`groupware-deploy-results.md`). Current release 0.5.0.

**Milestone (2026-11-19):** first repeatable multi-VM deployment of the core stack (identity, edge, files, Office) through the production ICS onto real Proxmox pve06, 3 of 3 green with clean destroy (`multi-vm-deploy-results.md`). Next: external mail (owner: public IP + domain). Beta plan and scorecard: `ALPHA-EXECUTION-QUEUE.md`; public roadmap: ROADMAP.md / docs/progress.json.
**Constraints:** ADR-0007 zero mandatory licensing cost / no artificial limits. Proxmox: cluster agit8or1 connected (pve06 only; pve01-05, ha-zfs, PBS1 never touched; VM 126 = the ICS, protected).

## Component status (ADR-0000)
| Component | Status | Evidence |
|---|---|---|
| ICS backend (auth/TOTP, vault, HMAC hash-chained audit, typed actions, 2-approver plans, jobs, PVE read-only client) | Tested (unit/integration; 329 tests on main as of 2026-11-15 19:05 UTC) | security-review-ics-2026-11-15.md incl. remediation; service `ics` on 127.0.0.1:8088 |
| ICS console (Vue, redesigned shell/dashboard/users) | Integrated in lab — deployed 2026-11-15 | vitest 32/32, typecheck, build; screenshots docs/screenshots/ |
| ICS monitoring, alerts, node agent, remediation | Integrated in lab | ics-monitoring-results.md; review fixes H1, H2, M1–M4, Lows merged |
| ICS identity lifecycle (create / update_groups / disable+VERIFY / enable / delete / reconcile) | Integrated in lab | user-lifecycle-results.md: acceptance script PASS (all paths refused <= 7 s), pytest suite; open gaps: OpenCloud app tokens resurrect on enable, ActiveSync wipe, Gromox open-session kill is a quarantine workaround |
| Proxmox pve06 (real) | Integrated: ICS deploys and destroys 2-VM core stacks (identity+edge, files+office) from signed golden image v7; leftovers cleanup with temporary admin sign-in | multi-vm-deploy-results.md, provider-proxmox-real.md, host-changes.md |
| Groupware: own source build of gromox 3.13 + sync/dav/web | Integrated in lab | groupware-lab-results.md — 57 automated checks pass (lead re-run): MAPI/HTTP Connect, EWS, ActiveSync, Autodiscover, IMAP/SMTP, CalDAV/CardDAV, shared mailbox, restart, export/import restore; 7 users (no cap) |
| Groupware ↔ OpenLDAP single user store | Implementing | groupware-ldap-results.md (pending) |
| Identity: OpenLDAP + Keycloak 26.8.2 | Integrated in lab | identity-files-lab-results.md (T01 36/0) |
| Files: OpenCloud 9.1.0 | Integrated in lab | T02 11/0 incl. restart, T05 versions 9/0 |
| Documents: Collabora via WOPI | Integrated in lab with vendor CODE (lab-only) | T03 28/0 standalone, T04 13/0 (real edit → PutFile → content verified). KI-1 below |
| Collabora own source build (unlimited, rebranded) | Implementing | docengine-build-results.md (pending) |
| Desktop sync engine (opencloudcmd 4.0): upload/download/offline/conflict/delete | Integrated in lab | T07 11/0 |
| Backup → restore to separate machine: files tier | Tested in lab | restore-drill-results.md: 18 s restore, content + version history byte-identical |
| Backup → restore to separate machine: identity tier | Tested in lab | online backup; 79 s restore; logins via restored KC+LDAP, DB-only canary, identical realm keys + entryUUIDs |
| Thunderbird + Evolution/EWS desktop clients | Tested in lab (automated, GUI not clicked) | client-compat-results.md: Thunderbird mail 12/13, DAV 12/12; Evolution calendar/contacts/free-busy PASS, mail partly inconclusive |
| Real Outlook (classic/new/Mac/mobile), Apple, iOS/Android EAS, DAVx5 | Not tested - needs vendor client/licence or device | blueprints/lab/tests/MANUAL-CHECKLIST.md |
| Build/release pipeline | Implementing (design ADR-0008; first recipe = Collabora) | |
| MSP center, migration, chat/meetings | Planned | |

## Known issues
- KI-1 (diagnosed): ~5 s window after OpenCloud restart before the editor app re-registers; tests now wait on `/app/list`; ICS check must use it. No data loss.
- KI-2: LDAP lock alone does not end Keycloak SSO/offline refresh tokens (>420 s). Deprovisioning must revoke in Keycloak (<1 s measured).
- KI-3: Collabora CODE in nspawn runs without chroot jails (unshare fails in unprivileged container) — lab-only acceptable; production VM must have jails.
- Lab install scripts: clean-room one-pass re-runs of identity, files, office (vendor + own editor) and groupware DONE on fresh machines in a separate domain (A22), 12 script fixes, all tiers idempotent; see docs/status/clean-room-results.md. Not covered: t07 desktop sync, manual checklist, collab/pbx spikes.
- KI-4 (worked around, root cause not diagnosed): on a real Ubuntu 24.04 VM (podman 4.9.3) a rootless unit on a private podman network failed to start: "failed to mount runtime directory for rootless netns: no such file or directory" (Collabora, e2e-fo5, 2026-11-19). Since 0.4.6 every catalog unit uses host networking behind the guest firewall's default drop (`test_every_catalog_unit_uses_host_networking`). To diagnose: report podman's runtime/tmp directories and rootless-netns state from the node (guest.facts) and reproduce on a disposable VM.

## Open owner items
1. Gateway resolver 192.168.22.1 SERVFAILs officeunbound.com (local workaround in host-changes.md).
2. Counsel questions consolidated in third-party-inventory.md (GPL-2.0-only gromox files, trademarks, AGPL §13, ONLYOFFICE §7, fonts).
3. Proxmox access when ready (proxmox-setup.md).

## Next tasks
- Integrate monitoring/remediation demo (acceptance 15–16), Collabora own build, Gromox↔LDAP.
- ~~ICS provisioning action: one user lifecycle~~ done (user-lifecycle-results.md); next: OpenCloud app-token revoke path, ActiveSync wipe, mailbox purge/export action, clean-room re-run.
- Restore drill for groupware tier to separate machine; clean-room reinstall (22).
- Fix monitoring security review findings (security-review-ics-monitoring-2026-11-15.md: H1 agent idle-connection DoS, H2 approval mode ineffective, M1–M5) once user-lifecycle work lands.
- Rebranding patch queues + package recipes for gromox stack (ADR-0008).

## Future roadmap (not available)
- **P9 Office Unbound PDF Studio**: deferred, the final item of the current development queue. `docs/requirements/P9-pdf-reader-editor.md`.
- **P10 Post-Core Expansion**: ten planned modules after P9 (workflow/apps, intranet, optional AI, security operations, compliance, endpoint management, advanced meetings, advanced office, BI, advanced identity). Planning only. `docs/roadmap/post-core-expansion.md`.
