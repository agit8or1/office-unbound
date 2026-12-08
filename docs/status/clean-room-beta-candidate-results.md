# Clean-room beta candidate: fresh full-stack deployment from 0.13.25 (2026-12-01)

Status vocabulary: ADR-0000. Executed on the production ICS (0.13.25, c19ac366) against the reference cluster (pve06), as the operator
`claude-e2e`, through the normal path only: `POST /deployments/plan` (dry run) -> `deployment.create` plan -> approval -> durable job ->
hash-chained audit. Nothing was configured by hand on the VMs.

## What was deployed
Deployment `beta-rc1`, domain `beta-rc1.example` (a reserved test name: no public DNS, deployment CA), custom layout with every
beta component, 10 users:

| VM | Components |
|---|---|
| `beta-rc1-gateway` | identity (OpenLDAP, Keycloak), edge, portal |
| `beta-rc1-files` | files (OpenCloud), office (Office Unbound Docs), chat (Synapse, MAS, Element) |
| `beta-rc1-mail` | groupware (gromox, webmail, ActiveSync, CalDAV/CardDAV, postfix with rspamd and ClamAV) |
| `beta-rc1-meet` | meetings (Jitsi) |
| `beta-rc1-phone` | telephony (Asterisk, browser phone) |

Each VM also runs the monitoring agent (node agent 0.10.8). Five VMs, 40 cores, 40 GB memory, 309 GB disk planned.

## Results (executed)
| Step | Result |
|---|---|
| Dry-run plan | executable, 67 steps, 0 errors; warnings are the documented notices (backup not drilled for chat/edge, TURN, no outside phone line) |
| `deployment.create` (plan 85b50906, job ec3065d5) | **succeeded, 67/67 steps, first attempt**, 12:14:14-12:37:41 UTC (23 min 27 s), revision 1 |
| Health checks | **19/19 ok**, 0 incidents: Keycloak ready + OIDC, LDAPS, edge TLS, portal, OpenCloud, WOPI discovery, chat TLS + Matrix versions + login flows, IMAPS, SMTP, submission, webmail TLS, meetings config + TLS + XMPP, phone health + TLS |
| Two people created (`directory.account.set`, plans 67c382a3, 8d876bd8) | both jobs succeeded |
| Phone call (Chromium, fake devices, TLS verified against the deployment CA) | **PASS**: both registered (1001, 1002), call answered, ICE connected, about 23.6 KB of audio each way in 8 s, hang-up reached the other side |
| Meeting through the portal (portal-issued token) | **PASS**: both joined as moderators, 2 participants, about 18-20 KB audio and 330-360 KB video received each |
| Mail between the two (authenticated submission 587 + STARTTLS, read over IMAPS, CA verified) | **PASS** for a well-formed message (in Bob's inbox after 2 s). **Defect found:** a message without `Date` and `Message-ID` headers was accepted by the mailbox store (LMTP `250 Ok queue-id: 1`) and never appeared in any folder; the delivery agent logged nothing. Tracked as P1.17; see the follow-up below |
| `deployment.destroy` (plan 5d1c594a, job 551923cb) | **succeeded**, 5 VMs destroyed in 40 s; 0 checks left |

Browser checks resolved the deployment's names with Chromium's `--host-resolver-rules` (no change to `/etc/hosts`) and trusted only the
deployment CA in a throwaway NSS store (verification never disabled). The two test passwords lived only in a 0600 scratch file, never printed,
and were shredded after the destroy.

## Follow-up on the lost message (same day)
The header explanation was tested on the demo and **disproven**: messages without any headers, with only `Date`, with only `Message-ID`,
and first messages to a brand-new mailbox before its first sign-in (temporary person `qa.firstmail`, created and deleted through approved
plans) all arrived. What remains specific to beta-rc1: it was the first message the freshly deployed mail server ever handled
(`queue-id: 1`), one minute after the recipient's account job had restarted the mail services. A second clean-room deployment is used to
reproduce it.

## Observations
- The phone page showed the people by user name (`rc.alice`), not the display name given at creation ("Alice Tester").
- Inventory listed the destroyed VMs as running until its next refresh (snapshot taken one minute before the destroy).

## Not claimed
- Public names, Let's Encrypt and the public entry (the domain is a reserved test name); internet mail in and out.
- Files, documents and chat were checked by their health probes only in this run (they are browser-tested on the live deployments:
  `portal-results.md`, `collaboration-lab-results.md`).
- A second customer next to this one (network isolation), backups of this deployment, real clients (Outlook, phones).
- Only Chromium was used.

## What the run exercised (from the approved plan, 67 steps)
| Platform part (roadmap) | Steps in the plan | Result |
|---|---|---|
| Proxmox provider (P2.1) | 25 provider tasks: `vm.clone`, `vm.tag`, `vm.configure`, `vm.resize`, `vm.start` (5 each); destroy at the end | all succeeded on pve06 |
| Guest bootstrap (P2.3) | 5 `guest.await_callback`, 5 `agent.enroll`, 5 `agent.update` (cloud-init, signed agent, enrollment) | all succeeded |
| Signed artifacts (P2.8) | 9 `comp.install` steps running 15 `podman.pull_verified` (signature and digest checked by the agent), 15 `podman.deploy_unit` (rootless Podman), 27 `pkg.install_pinned` from the signed apt channel | all succeeded; a refused signature would have stopped the job |
| Deployment engine (P2.2) | dependency-ordered plan with 9 `checks.register` and 9 `health.verify` | 19/19 checks ok |

The same mechanisms built and run the two standing deployments (officeunbound8, northstar-demo; `host-changes.md`,
`in-place-upgrade-results.md`).

## Repeat: beta-rc3 from 0.13.26 (2026-12-01, same day)
Same layout and path as beta-rc1, created from ICS 0.13.26 with node agent 0.10.9 (apt retry; gromox delivery at log level info).
The second attempt of the day, beta-rc2, had failed at its first agent update on a stalled `apt update` (slow Ubuntu mirror) and was
destroyed; 0.10.9 is the fix.

| Step | Result |
|---|---|
| `deployment.create` (plan fa62ac7e, job e95f333a) | **succeeded, 67/67 steps, first attempt**, 15:20:32-15:37:24 UTC (16 min 52 s) |
| Health checks | **19/19 ok** |
| Two people (`directory.account.set`, jobs 591c4e73, 07146ccb) | both succeeded (15:37:45-15:39:20) |
| **P1.17 reproduction**: the server's first message, sent 14 s after the second account job ended, without `Date`/`Message-ID`, then a well-formed one | **both arrived at once** (found on the first IMAP poll) |
| Phone call | **PASS**: registered 1001/1002, answered, ICE connected, about 23 KB audio each way in 8 s, hang-up seen |
| Meeting through the portal | **PASS**: 2 participants, portal token, about 19-20 KB audio and 304-308 KB video received each |
| `deployment.destroy` (plan 87add68f, job 32eb9f87) | **succeeded**, 5 VMs in 34 s |

P1.17 did not reproduce under the conditions of beta-rc1 (first message on a fresh server, right after account jobs). It stays open as
"not reproduced": the delivery agent now logs its retry queue, so a recurrence will show where the message went.

## Repeat: beta-rc4 from 0.13.49 (2026-12-08)
Same layout and path as beta-rc1/rc3, created from ICS 0.13.49 (798c9484) with node agent 0.10.19 and portal 0.5.20, as `claude-e2e`.

| Step | Result |
|---|---|
| Dry-run plan | executable, 67 steps, 0 errors; the same documented warnings |
| `deployment.create` (plan d9f7a1ee, job 6d78c8c5) | **succeeded, first attempt**, 16:31:31-16:48:59 UTC (17 min 28 s) |
| Health checks | **19/19 ok** |
| Two people (`directory.account.set`, jobs 1dcc43e0, 7b7bd409) | both succeeded (16:50:52, 16:51:42) |
| **P1.17 reproduction**: the server's first message, sent 1 s after the second account job ended, without `Date`/`Message-ID`, then a well-formed one; mailbox polled for up to 15 min | **both arrived at once** (first IMAP poll) |
| `deployment.destroy` (plan b9a4e1b4, job 7fbd92fd) | **succeeded**, 5 VMs, finished 16:53:02; audit `deployment.destroyed` carries `portal_principals_disabled: []` (0.13.49; no organisation admin had signed in to this portal, so there was none to disable) |

Not run this time: phone call and meeting (unchanged since rc3). P1.17 is now "not reproduced" in two runs under the rc1 conditions; the
test passwords were kept in a 0600 file and shredded after the destroy.
