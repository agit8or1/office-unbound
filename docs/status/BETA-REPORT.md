# Beta report (2026-12-06, updated 2026-12-12: beta launched; 2026-12-13: OA-1 applied)

## Launch (2026-12-12): 0.14.0 "Nimbus", invite-only beta
Owner, 2026-12-12: "a PBS backup and restore, device tests, - dont worry about these. do everything else. lets get beta launched".
- **Out of the beta gate by owner decision**, listed as untested in [known-limitations.md](../admin/known-limitations.md#beta-scope-0140):
  the PBS backup and restore (step 3 below) and the client checks on the owner's devices (step 4).
- **Done for the launch:** chat without encryption keys (0.13.82, ADR-0025, live on officeunbound8); the console test admin's password and
  authenticator rotated (step 6, `claude-e2e` re-enrolled 2026-12-12, nothing printed); beta stage in README, release notes, install guide
  and ADR-0011; OA-1 privilege separation applied last (step 2; result recorded in host-changes.md and SECURITY-REMEDIATION.md).
- **Still needs the owner** (cannot be done without their credentials, now known limitations of the beta): network isolation on pve06
  (step 1: the console wizard asks for a root SSH login to pve06) and external mail (step 5: MX, SPF and DKIM on the apex
  officeunbound.com, reverse DNS from the ISP; the console's DNS check lists the exact records).
- The scorecard below was not re-scored upward for the launch: it counts tested requirements only. **2026-12-13:** OA-1 was applied
  and verified on the ICS host ([privsep-applied-2026-12-13.md](privsep-applied-2026-12-13.md)); security moves from 70% to 85% (the four
  Highs it blocked are Fixed on main; not 100%: no independent review of the applied separation, nginx/PostgreSQL still on their old
  sandbox until restarted, signing not verified by an outside party). Overall ≈ 68%. The chat start-page wording reached officeunbound8
  with 0.14.2 (two rollout bugs fixed in 0.14.1 and 0.14.2), verified live. Maintenance release 0.14.3 (Dec 12 audit) is released and not
  deployed.

Owner goal (2026-12-02): "code everything you can. I want a beta this week". This report says what is built and live, what the weighted
scorecard is, and what is still open. Every claim points to executed evidence; status words follow ADR-0000. Kind: **invite-only beta**.

## Verdict
**Every engineering task that does not need the owner is done and live.** The beta scorecard is **≈ 65%** (weighted, tested requirements
only; [ALPHA-EXECUTION-QUEUE.md](ALPHA-EXECUTION-QUEUE.md#beta-scorecard-evidence-based-weighted)). Most of the remaining distance waits on
owner steps: the network-isolation run on pve06, privilege separation (OA-1), a PBS backup and restore, the owner's Windows PC, Mac and
Edge tests, and an external mail domain. The public alpha tracker ([PUBLIC-ALPHA-READINESS.md](PUBLIC-ALPHA-READINESS.md)) is a separate,
stricter bar (public signed artifacts, clean-room install from them) and is not met.

## What is live
| Component | Version | Evidence |
|---|---|---|
| ICS (console, API, worker) | 0.13.49 "Meridian" (tag `v0.13.49`) | [host-changes.md](host-changes.md) 2026-12-08; gate 0201 |
| Node agent on all 8 live nodes | 0.10.19 | rollout f53507d4 (demo ring 0, 15 min soak, officeunbound8 ring 2), 2026-12-07 17:16 |
| Deployment portal | 0.5.20 | portal rollout of 0.13.49 (host-changes.md), both gateways |
| Deployments | northstar-demo (demo, internal), officeunbound8 | both kept current by in-place changes and staged rollouts |

Shipped in the beta week (0.13.36 to 0.13.49), all live:
- **Simpler console**: six sidebar entries (Overview, Tenants, Deploy, Approvals, Infrastructure, Settings); everything else is a tab row on those pages (P3.1).
- **Network-isolation wizard in three steps** (Connect, Review, Apply): the review runs the discovery and the dry run by itself; the dry run reads every guest's firewall in one pass instead of one call per guest (it timed out at 180 s before) (P2.10).
- **Quick job lane**: discovery, isolation preview and isolation checks no longer wait behind a long rollout.
- **Account lifecycle**: lock and delete revoke sessions across the services (a live IMAP session ended in about 4 s on the demo); kept mailboxes can be retired from the console, verified live on two test accounts (P1.8).
- **Staged rollouts with rings and soak** used for every agent update since 0.13.38 (P5.1).
- **Tenant settings for console-created deployments** (0.13.43, P4.2): groups, other email addresses, shared mailboxes with rights,
  mailbox and file storage sizes, colour and logo, and people management from the deployment's own portal. Groups, aliases (with a
  delivered message), shared mailboxes (with a delivered message), sizes and the accent colour were exercised live on the demo through
  approved plans and reverted.
- **Mail to a group** (0.13.44/0.13.45, agent 0.10.18, P4.2): a group can have its own address; mail to it reaches the current
  members. Seen live on the demo: delivery to both members, then after removing one member delivery to the remaining member only.
  0.13.45 fixes a stall of the job worker found in the first live test (recovered on the console, see host-changes.md).
  0.13.46: a group address takes mail only from the organisation by default; mail from outside is refused (seen live), or the
  address can be opened to anyone. 0.13.50/0.13.51 (agent 0.10.21): an address can also take mail only from the group's own members;
  seen live: a member's message delivered, a signed-in person outside the group refused (554). The first live test of 0.13.50 found
  that people signed in on 587/465 skipped the check; 0.13.51 fixed it. The address follows a group rename (seen live).
- **The organisation's own portal administers its deployment** (0.13.47 to 0.13.49, P4.2): other addresses, shared mailboxes,
  storage sizes, colour and logo, and the organisation's own groups (members, address, who may write, rename, delete) from the portal's
  admin area, each change a request the organisation approves (deletes and changes to administrators wait for the service provider).
  Used live on the demo by an organisation admin (0.13.52): every admin page, a group created and deleted (the delete waited for the
  service provider), a logo uploaded and removed. The first live use found that the first change from a portal stalled the console;
  0.13.52 fixes it.
- **Simpler Downloads page on the main menu** (0.13.49, owner request): one device at a time, numbered steps, details folded away.
- **Security review 9**: ten findings fixed with regression tests (P1.13).

## Scorecard (2026-12-06)
| Area | Weight | Score | Change since 2026-12-03 |
|---|---|---|---|
| Security | 20 | 85% | was 70%: OA-1 applied 2026-12-13, the four remaining Highs are Fixed on main; no independent review of the applied separation yet |
| Installation and full-stack deploy | 20 | 85% | unchanged |
| Data integrity and recovery | 15 | 55% | unchanged: no credit until a PBS backup and restore is evidenced |
| Tenant isolation | 15 | 45% | unchanged: SDN wizard built and dry-run tested by the owner's session, not applied |
| Core services | 15 | 73% | unchanged |
| MSP and org admin | 8 | 50% | unchanged |
| Operations | 7 | 65% | was 60%: automatic remediation by policy ran on officeunbound8 (2026-12-13: automatic agent jobs, verification, escalation at the limit); an automatic repair of a real app failure is not shown live |
| **Overall** | 100 | **≈ 68%** | 20×0.85 + 20×0.85 + 15×0.55 + 15×0.45 + 15×0.73 + 8×0.50 + 7×0.65 = 68.50 (2026-12-13; was 65.15) |

## Owner steps that move the score (in order)
1. **Network isolation on pve06** (P2.10, tenant isolation +): console → Infrastructure → Networks → "Set up network isolation". Connect, let Review finish, Apply. Then Claude moves the demo onto its VNet (snapshot first, rollback ready), verifies, and repeats for officeunbound8.
2. ~~**OA-1 privilege separation**~~ done 2026-12-13 ([privsep-applied-2026-12-13.md](privsep-applied-2026-12-13.md)); restart nginx and PostgreSQL when convenient so their new sandbox takes effect.
3. **One PBS backup and restore** of a deployment VM to a scratch VM ID (data integrity +). PBS has not been tested by this project; record it in host-changes.
4. **Client checks on your own devices** (core services +): Windows app sign-in, chat and file sync (P11.10/P11.12); the Mac build (P11.13); chat in Edge with enhanced security (P1.18).
5. **External mail domain and DNS** (core services +): [OWNER-ACTIONS.md](../admin/OWNER-ACTIONS.md) step 6.
6. **Rotate the console test credentials** that were exposed during testing.

## Decisions recorded this week
- Backups: Proxmox / PBS, run by the owner, never claimed tested by the ICS.
- Mail filter outside lookups (P1.19): stay on, documented in [known-limitations.md](../admin/known-limitations.md) (privacy, Spamhaus terms).
- Chat stays end-to-end encrypted; mail and calendar in the desktop app are shortcuts; desktop releases are GitHub pre-releases.
- The demo stays internal.

## Open, not owner-blocked but not done
- P1.17 (one first message on a fresh mail server not delivered on beta-rc1): not reproduced on beta-rc3; delivery logging stays on; needs another clean-room run, which needs DNS names (OA-11).
- P4.2: mail to a group is live, including after a member change, a rename and a person delete (2026-12-09). Send-as from mail apps
  is live on 587 and 465, and refused after the right is removed (2026-12-10). Mailbox size limits are live: a full mailbox refuses
  new mail with a bounce to the sender, and accepts mail again once space is freed (2026-12-10). The deployed portal's admin area covers people, other addresses, shared
  mailboxes, storage sizes, colour and logo, and the organisation's own groups (0.13.47 to 0.13.49); all admin pages, groups, the logo
  and adding, switching off, switching on and deleting people were used live by an organisation admin on the demo (0.13.52, 2026-12-09).
- P2.13 (updates from GitHub) and the public-alpha gates (PA-01 signed public artifacts, PA-02 clean-room install from them) are after the beta.
- The full list of limitations: [known-limitations.md](../admin/known-limitations.md).
