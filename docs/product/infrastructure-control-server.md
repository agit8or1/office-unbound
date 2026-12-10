# The Infrastructure Control Server (ICS)

The ICS is what makes Office Unbound more than a bundle of open-source apps. It is one server, run by you or your MSP, that deploys
every customer's workplace onto your own Proxmox VE, keeps it running and changes it only through reviewed, recorded steps. There is no
shell access through it and no free-form command box.

Status words follow [ADR-0000](../adr/0000-status-values.md). Office Unbound is **alpha**: everything below runs on one reference
installation (one ICS, one Proxmox VE node, two deployments for one reference customer), not yet at scale and not with production data
([known limitations](../admin/known-limitations.md)).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/console/desktop-overview-dark.png">
  <img alt="ICS console Overview: overall health, infrastructure, deployments and needs-attention counts, a Needs attention list with a critical incident and changes waiting for approval, quick actions and recent jobs" src="../assets/screenshots/console/desktop-overview-light.png" width="880">
</picture>

<sub>Console Overview, e2e lab data ([capture notes](../assets/screenshots/README.md)).</sub>

## How a change happens

```mermaid
flowchart LR
  A[Typed action<br/>with validated fields] --> B[Change preview<br/>the plan]
  B --> C{Approval}
  C -->|approved| D[Durable job<br/>steps, retries, timeline]
  C -->|rejected| X[Nothing changes]
  D --> E[Hash-chained audit<br/>who asked, who approved, what ran]
  D --> F[Signed node agent<br/>fixed runbooks on the VM]
```

1. **Typed action.** Every change is one of a closed list of actions with validated parameters, for example `deployment.create`,
   `deployment.change`, `directory.account.lock` or `gateway.certificates.issue` (`ics/ics/actions.py`). There is no API that runs an
   arbitrary command ([security model](../admin/security-model.md)).
2. **Change preview.** The ICS builds a plan first: for a deployment, the machines, sizes, the node, the ordered steps and warnings,
   computed from the latest inventory. Building a plan changes nothing ([deploying a customer](../admin/deploying-a-customer.md)).
3. **Approval.** The plan is approved or rejected in the console. The approval is bound to the exact parameters (a hash), so it cannot
   be reused for something else. Risky actions need two different approvers; the reference installation runs in single-administrator
   mode ([ADR-0017](../adr/0017-single-admin-approval-mode.md)) and the two-person rule is covered by automated tests.
4. **Durable job.** The approved plan runs as a job with a timeline and an operator-readable result. Steps are idempotent; a job that
   fails is marked failed and is never re-run on its own.
5. **Audit.** Sign-ins, plans, approvals and job results are written to an append-only, hash-chained audit log with a per-entry
   signature; `ics.cli verify-chain` proves nothing was altered.

Status: the core (operator sign-in with MFA, vault, audit, approvals, durable jobs) is **Tested**
([security review](../status/security-review-ics-2026-11-15.md), roadmap P1.1).

| | |
|---|---|
| <img src="../assets/screenshots/console/desktop-plan-preview-light.png" alt="Approvals: four pending high-risk plans and one plan's review panel with action, risk, requester, parameters hash, parameters and the Approve and Reject buttons; a note says the requester cannot approve their own plan"> **Review before anything changes.** A pending plan with its parameters; the requester cannot approve it. | <img src="../assets/screenshots/console/desktop-job-details-light.png" alt="Job details drawer: requested, approved, queued, started and finished times, and the job result"> **Every change is a job** with its timeline and result. |
| <img src="../assets/screenshots/console/desktop-audit-light.png" alt="Audit log table: sequence number, time, action such as auth.login, incident.opened and job.succeeded, actor, IP and resource, with a Verify chain button"> **Tamper-evident audit log** with a one-click chain check. | <img src="../assets/screenshots/console/desktop-command-palette-light.png" alt="Command palette open over the overview with actions, pages and deployments matching the search dep"> **Command palette** (Ctrl/Cmd+K) for actions, pages and deployments. |

## What the ICS does

| Capability | What it means | Status | Evidence |
|---|---|---|---|
| Proxmox VE as the provider | Read-only inventory and a separately scoped provisioning identity (one pool, storage and bridge); never `root@pam` | **Alpha** (P2.1) | [provider-proxmox-real.md](../status/provider-proxmox-real.md), [connecting Proxmox](../admin/connecting-proxmox.md) |
| Deployment from blueprints | Profiles and components in `blueprints/catalog/` become a plan with sizing, placement and a dependency graph | **Alpha** (P2.2) | [multi-vm-deploy-results.md](../status/multi-vm-deploy-results.md), [groupware-deploy-results.md](../status/groupware-deploy-results.md) |
| Guest bootstrap | Golden image with the node agent; a one-time signed first-boot callback; no inbound SSH | **Alpha** (P2.3) | [golden-image-prod-results.md](../status/golden-image-prod-results.md), [bootstrap-v2.md](../status/bootstrap-v2.md) |
| Signed node agents | An unprivileged agent on each VM accepts only signed, single-use, time-limited requests for fixed runbooks | **Integrated in lab** (part of P1.2) | [ics-monitoring-results.md](../status/ics-monitoring-results.md) |
| Signed packages and images | Own apt repository and OCI registry, per-channel key pins checked on the guest | **Alpha** (P2.8) | [artifact-dist-results.md](../status/artifact-dist-results.md) |
| Encrypted secrets | Every stored secret encrypted (AES-256-GCM) with a key in a root-only file; never in logs, plans or API answers | **Tested** (P1.1) | [security model](../admin/security-model.md) |
| In-place upgrades | New app versions, agents and settings reach a running deployment without rebuilding it; a snapshot is taken first | **Alpha** (P5.4) | [in-place-upgrade-results.md](../status/in-place-upgrade-results.md) |
| Staged rollouts | Patch rings (canary, early, broad) with a soak time and health checks between rings | **Tested** (P5.1) | [upgrades](../admin/upgrades.md), `ics/tests/test_rollouts.py` |
| Monitoring and incidents | Service-level health checks, incidents and alerts per deployment | **Integrated in lab** (P1.2) | [ics-monitoring-results.md](../status/ics-monitoring-results.md), [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) |
| Bounded repair | A restart runbook can be bound to a check; automatic remediation by policy is not yet exercised on a real deployment | **Integrated in lab** (P1.2) | [day-2 operations](../admin/day-2-operations.md) |
| Certificates on one public IP | Gateway routing and Let's Encrypt certificates kept by the ICS across rebuilds; DNS automation is missing | **Implementing** (P2.12) | [ADR-0018](../adr/0018-gateway-certificates-dns.md) |
| Network isolation per customer | A Proxmox SDN VNet per tenant with default deny; wizard built, not yet applied on the reference node | **Implementing** (P2.10) | [proxmox-sdn-isolation.md](../admin/proxmox-sdn-isolation.md), [tenant-isolation-results.md](../status/tenant-isolation-results.md) |
| Warm standby | A second controller with fenced, operator-triggered promotion | **Integrated in lab** (P1.15) | [ics-recovery-and-standby.md](../admin/ics-recovery-and-standby.md) |

## What it does not do (yet)

- It does not back up deployments. Deployment backups are done with Proxmox Backup Server, outside the ICS, by the operator; this project
  has not recorded a PBS restore of a deployment ([known limitations](../admin/known-limitations.md#operations)).
- It does not edit the public entry by itself: the ICS host's name-to-gateway map is edited by hand after a rebuild.
- It is not a high-availability cluster: one controller, with a lab-proven warm standby.

More: [MSP operations](msp-operations.md) · [customer deployment workflow](deployment-workflow.md) ·
[security and data ownership](security-and-data-ownership.md) · [operating the ICS](../admin/operating-the-ics.md).
