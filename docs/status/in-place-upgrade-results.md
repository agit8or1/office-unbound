# In-place upgrades on real deployments (roadmap P5.4)

Status vocabulary: ADR-0000. **Status: alpha** (verified on the two real deployments, 2026-12-01). Every change below went through the
normal path: `deployment.change` preview (diff, disruptive steps) -> plan -> approval -> durable job -> hash-chained audit. Nothing was
rebuilt; the VMs, their data and their sign-ins stayed. Source of every row: `host-changes.md` (job ids, revisions, outside checks).

## Executed changes
| Deployment | Changes that succeeded | Revisions | What they shipped |
|---|---|---|---|
| officeunbound8 (public, officeunbound.com) | 11 (2026-11-25 to 2026-12-01) | 9 -> 22 | node agents 0.10.2 -> 0.10.8, portal 0.5.2 -> 0.5.13, webmail 5.2-ou5 -> 5.2-ou10, Office Unbound Docs ou5 -> ou6, chat added to an existing VM, identity realm reconciled, groupware configuration 3 -> 4 (rspamd, ClamAV added) |
| northstar-demo (internal) | 8 (2026-11-27 to 2026-12-01) | 2 -> 14 | the same, plus two new VMs (meetings, telephony) added to a running deployment |

After each change the outside checks in `host-changes.md` passed (portal healthz 200, `/about` version, sign-in redirect, webmail summary
401 without a token); the console's health checks stayed ok.

## Failures and what they left behind
| When | Deployment | Failure | State afterwards |
|---|---|---|---|
| 2026-11-30 19:35, 22:43; 2026-12-01 00:12, 01:36, 03:15 | northstar-demo | adding the meetings and phone VMs: name resolution, lost clone task, nginx order, phone health, meeting-secret form (each fixed in a release with a test) | running services untouched; the next change adopted the half-made VMs and succeeded (revision 14) |
| 2026-12-01 14:24, 14:29 | officeunbound8, northstar-demo | agent 0.10.8 -> 0.10.9: `apt update timed out after 300 s` (Canonical's archive unreachable from the lab at that time) | failed at the first step; nothing changed; officeunbound8 40/40 checks ok |

## Not claimed
- A rollback to a previous revision through the console (the job's VM snapshots exist; restoring one is a manual Proxmox step today).
- Independence from the upstream Ubuntu archive: a change that installs packages needs it reachable (P5.1 patch rings).
