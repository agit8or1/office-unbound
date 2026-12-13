# Office Unbound: beta execution queue and scorecard

This is the one authoritative queue. Owner directive 2026-11-16: **invite-only beta by 2026-12-31**.

How it is run:
- A single controller does the work. No agents unless the owner approves one.
- Feature freeze: P9 PDF Studio and P10 Post-Core stay deferred.
- Evidence levels: Unit · Integration · Lab · Real infrastructure · Production.
- Every evidence row records the commit it was produced on.

## Beta scorecard (evidence-based, weighted)

Readiness is the weighted share of each area's beta requirements that are **tested on the relevant level**. Implementation without tests counts zero. Data comes from this file and `docs/progress.json`.

| Area | Weight | Status (2026-12-02) | Evidence-based score |
|---|---|---|---|
| Security (no Critical/High; review 8; least privilege applied; signing verified) | 20 | 0 Critical. Of the five Highs, R7-H5 is fixed (witness lease, lab partition proof); R4-H2, R5-H2, R6-H1 and R7-H3 are Fixed on main since the privilege separation (OA-1) was applied on the ICS host on 2026-12-13 (privsep-applied-2026-12-13.md). Artifacts and PBX/meeting images signed and verified on install. Not 100%: no independent review of the applied separation; nginx/PostgreSQL on their old sandbox until restarted | 85% (was 70%) |
| Installation and full-stack deploy through ICS (fresh, repeated) | 20 | Clean-room beta candidate 2026-12-01: a fresh deployment from 0.13.25 with every beta component (identity, edge, portal, files, Office, chat, mail with filtering, meetings, telephony) created by the ICS in one pass (67/67 steps, 23 min), 19/19 checks, destroyed cleanly (`clean-room-beta-candidate-results.md`). Two long-lived deployments kept current by in-place changes (officeunbound8 revision 22, northstar-demo revision 14, meetings and phone added in place). Repeated the same day from 0.13.26 (beta-rc3: 67/67 in 17 min, 19/19, phone and meeting PASS, destroyed); one attempt in between (beta-rc2) failed on a stalled Ubuntu mirror, fixed by agent 0.10.9 (apt retry). Not yet: a fresh run with public names and certificates | 85% (was 80%) |
| Data integrity and recovery (backup and restore of tenant and ICS; upgrade and rollback; failover) | 15 | Unchanged: lab-verified restores, ICS controller tier, rollback, HA partition proof. **Owner decision 2026-12-02: production backups of the deployments are done with Proxmox Backup Server (PBS), run by the owner, not by the ICS**; no credit until a PBS backup and restore of a deployment VM is evidenced | 55% |
| Tenant isolation (identity, mail, files, docs, chat, meetings, admin, API, backups, network) | 15 | Unchanged: app and backup isolation lab-verified (209/0). Network (SDN) not applied; both deployments warn "no VLAN isolation" | 45% |
| Core services working together (identity, mail incl. external, calendar and contacts, files and sync, docs, chat, meetings, telephony) | 15 | On real deployments: sign-in, portal, mail with DKIM and filtering, calendar and contacts, files, documents, chat (demo seeded with 20 people). Meetings and telephony live with audio/video on the demo and on the clean-room deployment; mail between two people on the clean-room deployment. Live acceptance on the demo (`live-acceptance-demo-results.md`): portal, single sign-on into Files, IMAP, CalDAV/CardDAV create-read-delete, Files upload/download, a document created, edited, saved and reopened; mail filter refuses GTUBE and EICAR. P1.17 (one lost first message on beta-rc1) not reproduced on beta-rc3. Restart persistence for documents PASS (A12, 2026-12-01: editor restarted through the ICS, document intact). 2026-12-02: single sign-on into chat tested live on the demo (P6.4: the portal's chat bubble signs in with no password and no consent screen and reaches the E2EE identity confirm, which fits the bubble). Open: the owner's own Edge with enhanced security (P1.18 fix live, not re-tested by the owner), external mail delivery, desktop app sync on a real PC or Mac, real Outlook/phone clients | 73% (was 72%) |
| MSP and Org admin (control center, Org Admin, provisioning API, quotas, audit) | 8 | Built and lab-tested; the tenants model (ADR-0021: switch to tenant, multi-tenant overview) is built with e2e tests (08e-tenant-context) but not exercised by a person against a second live tenant: the reference install has one tenant | 50% |
| Operations (monitoring, alerts incl. email/SMS/webhook, updates, capacity) | 7 | Monitoring and incidents exist; in-place updates proven on real deployments; first e-mail alert channel on the production ICS delivered a test alert to a demo mailbox over verified STARTTLS (2026-12-01, `ics-monitoring-results.md`); SMS/push disabled by design (ADR-0007); **capacity forecasts live** (0.13.33, 2026-12-03): a `capacity_forecast` check on the production ICS opened a warning incident "memory of pve06 reaches 90% in 49 d" (`capacity-forecast-results.md`); staged rollouts installed, demo set to the canary ring; **four staged rollouts ran live** (d81c9b64, afd190f1, 932a3e28, 81defc3a, 2026-12-03 to 12-04: demo ring 0, 15 min soak, officeunbound8 ring 2, health-checked, `host-changes.md`) 2026-12-13: automatic remediation by policy ran on officeunbound8 (two automatic agent jobs, verification, escalation at the attempt limit; `ics-monitoring-results.md`); an automatic repair of a real app failure is not shown live | 65% (was 60%) |
| **Overall** | **100** | | **≈ 68%** (2026-12-13: OA-1 applied; ≈ 65% on 2026-12-06; ≈ 64% on 2026-12-02 and 2026-12-01, ≈ 57% on 2026-11-30) |

Weighted (2026-12-06, after 0.13.42 and agent 0.10.16 went live; report: [BETA-REPORT.md](BETA-REPORT.md)): 20×0.70 + 20×0.85 + 15×0.55 + 15×0.45 + 15×0.73 + 8×0.50 + 7×0.60 = 65.15 (≈ 65%).

Weighted (2026-12-03, after 0.13.33 went live): 20×0.70 + 20×0.85 + 15×0.55 + 15×0.45 + 15×0.73 + 8×0.50 + 7×0.50 = 64.45 (≈ 64%).

Weighted (2026-12-02, after the live chat single sign-on check): 20×0.70 + 20×0.85 + 15×0.55 + 15×0.45 + 15×0.73 + 8×0.50 + 7×0.40 = 63.75. The two areas held back by owner scope (backups, a second customer with SDN) and the owner-run privilege separation (OA-1) account for most of the remaining distance; see the beta work list.

| Tracker | Value (commit) |
|---|---|
| Security findings open | Critical 0 · High 5 Partial · Medium/Low: see `SECURITY-REMEDIATION.md` (140 rows) |
| Backend / frontend / e2e | Last green: d7792f5 (1546 / 203 / 463+27); deployed 0.4.10 (d7792f5) 2026-11-19 21:43Z |
| Full-stack deploy success | Core stack (no mail/chat/meetings/telephony): 3 of 3 since 0.4.7 (e2e-fo7/fo8/fo9, 2026-11-19); 1 of 15 before the Office fix |
| Tenant isolation | 209 pass / 0 fail (lab, branch evidence); network isolation pending |
| External mail | Not tested; needs owner domain/DNS |
| Backup and recovery | Lab restores verified (RTO 29–127 s); ICS tier verified |
| **Critical blockers** | Owner prerequisites for pve06 (connect via SSH onboarding, image import, SDN); external mail domain; privsep apply |
| **Estimated beta date** | 2026-12-31. On track only if the pve06 onboarding and the external-mail domain arrive in Stage 1–2 |

## Beta work list (owner 2026-11-30)

In scope: mail filtering (done, 0.13.20); the five Highs (four wait only on OA-1); meetings (0.13.20) and telephony (0.13.21) deployed by
the ICS; clean-room beta candidate, user guide and known limitations; this scorecard; obsolete image cleanup; **the Windows desktop app**
(owner: "yes, add the windows app to the beta list"); OA-1 privilege separation last.
Out of scope until the owner says otherwise: internet mail tests, a second customer and SDN isolation, real Outlook and phone clients,
backups, installs outside this lab.

**Windows desktop app** (Office Unbound Desktop, 0.1.0-alpha.3 developer preview, ADR-0022). Beta needs:
1. File sync: the OpenCloud sync engine bundled and supervised by the agent. **Done** (alpha.3; CI installer smoke test on Windows).
2. Sign-in, chat and sync tested on the owner's Windows PC against a real deployment. **Owner action, open.**
3. Merged to main through the gate. **Done** (desktop/ on main).
4. Installer offered from the portal. **Done** (dashboard and Set up devices, live since portal 0.5.13; unsigned for the beta).
Added 2026-12-02 (owner: "also macos"): the Mac build (P11.13), offered from the portal since 0.13.32; a test on a real Mac is open.

**Beta this week (owner 2026-12-02: "code everything you can. I want a beta this week"):** backups via PBS (owner); per-customer
network isolation applied on pve06 and both live deployments moved onto their VNets (owner approved); parallel workstreams: MSP control
center (P4.2/ADR-0021), patch rings and capacity analytics (P5.1/P5.2), SDN automation (P2.10).

**State of the work list (2026-12-02, before the beta-this-week push):** every engineering item in scope is done and live. Open: OA-1 (owner-run, "I'll do OA-1
later"), the owner's Windows PC / Mac test. P1.19 decided 2026-12-06 (lookups stay on, documented).

## Stages (owner schedule)

| Stage | Dates | Scope | State |
|---|---|---|---|
| 1 | Nov 16–22 | Security and repo stabilization: integrate remediation branches, review 8, gitleaks full history, signing/attestation verified, fencing, least privilege, SSH onboarding restrictions, no exposed secrets | **in progress** |
| 2 | Nov 23–29 | ICS complete: connection wizard, credentials, golden-image deploy, signed artifacts, profiles, VM and container deploy, change/rollback wizards, health verification, capacity. **Full-stack deploy demonstrated** | queued |
| 3 | Nov 30–Dec 6 | Integrated stack incl. email: external in/out, SMTP auth, IMAP, MAPI/HTTP, EWS, EAS, autodiscover, CalDAV/CardDAV, SPF/DKIM/DMARC, TLS, rspamd, ClamAV, queues, mailbox backup/restore, real Outlook where available | queued |
| 4 | Dec 7–13 | MSP and multi-tenant: two real customers, SDN/firewall applied, cross-tenant tests across every service | queued |
| 5 | Dec 14–20 | Alerts (email/SMS/webhook/in-product, escalation, routing, delivery status), backup and recovery RPO/RTO, updates and rollback, client compatibility, migration (mail first), onboarding | queued |
| 6 | Dec 21–27 | Clean-room beta candidate (24-step flow), guides, known limitations, release notes, freeze | queued |
| 7 | Dec 28–31 | Invite-only launch: 1–2 MSP partners, two isolated customers, ~20–30 users | queued |

## Stage 1 queue (next actions in order)

1. Gate 5504775 (integration-8 merged) → backup → deploy.
2. Integrate, with targeted tests then a full gate:
   - `ssh-onboard`: run its unrun tests first.
   - `oci-signing`, then `golden-prod`, then `artifacts-core`, then `artifact-dist`.
   - `gw-fixes`: `ou-gromox` ou3 still has to go through the signed pipeline.
   - `docs-reliability`.
   - `ha-proof`.
3. Fix gitleaks full-history scanning in CI.
4. Prepare the batched owner-action sheet (`docs/admin/OWNER-ACTIONS.md`).
5. ~~Independent security review 8~~ **done 2026-11-16** (one reviewer agent, owner-approved): `docs/status/security-review-8-2026-11-16.md`; fixes on `image-import` (fdd5aaa).
6. ~~Refresh `SECURITY-REMEDIATION.md`~~ done (R8 rows). Stage 1 exit still needs: owner privsep apply (OA-1). Smoke-test helper re-installed 2026-11-16 (R8-H-1 closed).
7. Follow-ups:
   - ~~R1~~ done (81a7d44): promotion fails in-flight replica jobs as `uncertain_after_promotion`.
   - ~~`wal_receiver_timeout` 5 s~~ done (81a7d44).
   - Triage OSV findings so artifacts can be promoted to staging/stable. **Triage 2026-11-16:** all 50 critical ids (same set in Keycloak and OpenCloud) are `UBUNTU-CVE-*` in the base image's openssl family, back to 2024: the base was built without the updates/security pockets. Containerfiles now refuse a base without `noble-security` and run `apt-get upgrade`. Next: rebuild both images on the lab build host, re-scan and re-sign (dev), then a two-approver `release.promote`.

**Stage 2 must-do (found during integration-9) — DONE 2026-11-16 (0956d33, 0df8ae4: action + console Images page):** `image.import` was not wired to any approved action or executor step. The verb, verification (`golden.verify_for_import`) and DB floors exist and are tested, but nothing calls them. Add an `image.import` typed action (high risk; Settings trust; DB floor; `FloorStore.record` after success) and a deployment step that imports when the template is missing.

**Owner directive 2026-11-16: Proxmox connection and access wizard** (ADR-0016, branch `pve-wizard`, commit 474b373). Sign-in with password + TOTP/recovery (ticket only), discovery tree, per-guest Operations level + `guest.power`, inventory ledger, incremental Manage access, repair/rotate/disconnect, excess-privilege stop. Simulator-tested; gate running. Remaining: browser e2e against the simulator; Monitoring <-> Operations/Deployment level change (needs a new token); opt-in cluster-wide read visibility. Real-cluster evidence = pve06.

**Frozen work:** PIM migration (`worktree-agent-a1c66e0c…`, WIP 247f94d; verification failed). It is preserved and re-enters in Stage 5 (migration) only after it verifies.

## Owner actions known now

1. **Remove `administrator` NOPASSWD: ALL.** The agent-prepared script `ics/deploy/privsep/apply-privsep.sh` (dry-run by default) is coming on branch privsep.
2. **pve06 golden-image import prerequisite.** Exact commands are in `docs/status/golden-image-results.md` §5.
3. **pve06 SDN/VLAN isolation.** Exact commands will be in `docs/admin/proxmox-sdn-isolation.md`.
4. **External mail delivery test.** Needs a real domain with MX/SPF/DKIM DNS you control and outbound TCP 25 from the lab network.
5. **Outlook and mobile clients.** Licences and devices (issue #1).
6. Rotate the Proxmox token; copy the release revocation certificate offline; invite approvers.

## Decisions recorded
- 2026-11-16, network isolation (owner accepted the recommendation): use **option A** (a per-customer SDN VNet plus the Proxmox firewall, with datacenter policies left at ACCEPT) **if** the pre-flight shows no node-level firewall rules on pve01–05. Otherwise use **option B** (VNets with no host gateway plus an ICS-deployed router/firewall VM per customer). The pre-flight comes from the SSH onboarding read-only discovery.
- 2026-11-16, CPU: the owner says pve06 CPU is sufficient. Plan the full two-customer layout.
- 2026-11-16, thin-pool totals: gathered by SSH onboarding discovery once the owner connects pve06.
- 2026-11-16, **P9 (PDF reader/editor) is DEFERRED** and is the final development priority. No agents or worktrees until stages 1–8 are complete and verified. Requirements: `docs/requirements/P9-pdf-reader-editor.md`.
- 2026-11-16, **P10 Post-Core Expansion** (10 modules) added to the roadmap as planned future capabilities after P9. Planning only; no change to current priorities. Plan: `docs/roadmap/post-core-expansion.md`. Foundations to keep in mind during core work: customer_id on every new model (already enforced), and signed events from new features where cheap.
- 2026-11-16, HA proof complete (branch ha-proof, `docs/status/ha-partition-results.md`): split-brain execution prevented with the lease. Follow-up queued: **R1** (mark jobs queued/running in the replica as `uncertain` at promotion; operator resolves them before re-run) and set `wal_receiver_timeout` to ~5 s on standbys (the 60 s default delays promotion).
