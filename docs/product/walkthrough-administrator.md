# Deploying and running a customer (administrator and MSP walkthrough)

What an administrator or MSP does in the Infrastructure Control Server (ICS) console to give an organisation its workplace and keep it
running. Console images are real captures of the console against the e2e lab backend (test data such as `e2e-boot`); the organisation
admin pages are the demo deployment with fictional data ([capture notes](../assets/screenshots/README.md)). Instructions:
[admin guide](../admin/index.md). Which steps are proven on real infrastructure: [deployment workflow](deployment-workflow.md).

## 1. Overview: what needs you

Six entries in the sidebar: Overview, Tenants, Deploy, Approvals, Infrastructure, Settings. The Overview shows health, infrastructure,
deployments and one *Needs attention* list, most urgent first.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/console/desktop-overview-dark.png">
  <img alt="Console overview with overall health, infrastructure, deployments, needs attention, a guided-setup card for connecting Proxmox, quick actions and recent activity" src="../assets/screenshots/console/desktop-overview-light.png" width="880">
</picture>

## 2. Connect Proxmox VE

A guided setup signs in to Proxmox once and creates the ICS's own limited access (read-only inventory and a provisioning identity scoped to
one pool, storage and bridge). Guide: [connecting Proxmox](../admin/connecting-proxmox.md). *No screenshot:* the lab backend has no
cluster, and the reference installation's console is not captured for this page.

## 3. Deploy an organisation

*Deploy* opens a five-step wizard: deployment type, workload and capacity, infrastructure, backup and options, plan review. Nothing is
created until the plan is approved.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/console/desktop-deploy-dark.png">
  <img alt="New deployment wizard step 1: deployment type, customer, environment name and domain" src="../assets/screenshots/console/desktop-deploy-light.png" width="880">
</picture>

## 4. Review and approve

Every change, from a whole deployment to locking one person, waits under *Approvals* with its exact parameters. The requester cannot
approve their own plan; high-risk plans need two approvers unless the installation runs in single-administrator mode.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/console/desktop-plan-preview-dark.png">
  <img alt="Approvals with a pending plan's review panel: action, risk, requester, parameters hash and parameters, with Approve and Reject" src="../assets/screenshots/console/desktop-plan-preview-light.png" width="880">
</picture>

## 5. Follow the job

The approved plan runs as a job with a timeline: requested, approved, queued, started, finished, and its result.

| | |
|---|---|
| <img src="../assets/screenshots/console/desktop-jobs-light.png" alt="Jobs list with filters"> **Jobs** | <img src="../assets/screenshots/console/desktop-job-details-light.png" alt="A job's details drawer with its timeline and result"> **Job details** |

## 6. Hand over to the organisation

When the job is done, the organisation's people sign in at their portal ([employee walkthrough](walkthrough-employee.md)). The
organisation's own admins manage people, groups, addresses, storage and branding there; deletes and changes to admins wait for the
service provider.

| | |
|---|---|
| <img src="../assets/screenshots/demo/org-admin-1440-light.png" alt="Organisation admin overview in the portal"> **Organisation admin** (demo) | <img src="../assets/screenshots/demo/org-admin-users-1440-light.png" alt="People list of the demo organisation with apps and access"> **People** (demo, fictional names) |

## 7. Keep it running

| | |
|---|---|
| <img src="../assets/screenshots/console/desktop-tenants-light.png" alt="Tenants with health, alerts, versions and people"> **Tenants**: every organisation at a glance | <img src="../assets/screenshots/console/desktop-incidents-light.png" alt="Incidents list"> **Incidents** from health checks |
| <img src="../assets/screenshots/console/desktop-rollouts-light.png" alt="Rollouts and patch rings"> **Rollouts**: updates ring by ring | <img src="../assets/screenshots/console/desktop-customer-networks-light.png" alt="Customer networks page with Set up network isolation"> **Customer networks**: isolation wizard (not yet applied on real infrastructure) |
| <img src="../assets/screenshots/console/desktop-audit-light.png" alt="Audit log with Verify chain"> **Audit log** with chain verification | <img src="../assets/screenshots/console/desktop-command-palette-light.png" alt="Command palette"> **Ctrl/Cmd+K** to jump anywhere |

Backups of deployments are made with Proxmox Backup Server, outside the ICS ([backup and restore](../admin/backup-and-restore.md)).

## On a phone

| | |
|---|---|
| <img src="../assets/screenshots/console/phone-overview-light.png" alt="Console overview on a phone" width="260"> | <img src="../assets/screenshots/console/phone-approvals-dark.png" alt="Approvals on a phone, dark theme" width="260"> |
