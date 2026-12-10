# Running many organisations: MSP operations

Office Unbound is built for one administrator or MSP who runs the workplaces of several organisations from one control server. Status
words follow [ADR-0000](../adr/0000-status-values.md). The reference installation serves **one** reference customer with two
deployments; running many customers side by side on real infrastructure is not yet proven.

| Area | What the ICS does | Status | Evidence |
|---|---|---|---|
| **Several organisations** | Platform administrators, tenants and tenant admins; the console switches into one tenant's view | **Integrated in lab** (P4.1, P4.2); one reference customer on real infrastructure | [ADR-0021](../adr/0021-platform-admins-and-tenants.md), [tenant-isolation-results.md](../status/tenant-isolation-results.md) |
| **Separate customer VMs** | Every deployment gets its own virtual machines (identity, gateway, files and documents, mail; chat, meetings and phone when chosen) | **Alpha** (P2.2) | [multi-vm-deploy-results.md](../status/multi-vm-deploy-results.md) |
| **Provisioning and offboarding** | People, groups, group mail addresses, shared mailboxes, aliases and storage sizes from the console or from the organisation's own portal; locking or deleting a person ends their sessions | **Integrated in lab** (P1.8, P4.2); exercised live on the demo | [org-admin-results.md](../status/org-admin-results.md), [user-lifecycle-results.md](../status/user-lifecycle-results.md), [BETA-REPORT.md](../status/BETA-REPORT.md) |
| **Organisation self-administration** | The organisation's admins manage their people, groups, addresses, storage and branding in their portal; deletes and admin changes wait for the service provider | **Integrated in lab** (P4.2); used live on the demo | [BETA-REPORT.md](../status/BETA-REPORT.md) |
| **Provisioning API** | A versioned API for an MSP's own tooling | **Integrated in lab** (P4.3) | [msp-api-results.md](../status/msp-api-results.md) |
| **Health and incidents** | Service checks per deployment, incidents with severity and duration, alert channels | **Integrated in lab** (P1.2) | [ics-monitoring-results.md](../status/ics-monitoring-results.md) |
| **Approved repair** | Typed runbooks (restart, status, disk usage) on allow-listed services; a restart through the console ran on a real deployment; automatic repair by policy is not yet exercised there | **Integrated in lab** (P1.2) | [day-2 operations](../admin/day-2-operations.md) |
| **Upgrades in place** | New app versions, node agents and settings reach running deployments; a snapshot is taken first | **Alpha** (P5.4) | [in-place-upgrade-results.md](../status/in-place-upgrade-results.md), [upgrades](../admin/upgrades.md) |
| **Staged rollouts** | Rings (canary, early, broad) with soak time and health checks; used for every agent update since 0.13.38 | **Tested** (P5.1); rollback one revision, not yet run on a real deployment | [BETA-REPORT.md](../status/BETA-REPORT.md), `ics/tests/test_rollouts.py` |
| **Capacity** | Forecasts and scaling plans from the Proxmox inventory | **Tested** (P5.2) | [capacity-forecast-results.md](../status/capacity-forecast-results.md) |
| **Backups** | Deployment backups are done with **Proxmox Backup Server, run by the operator outside the ICS**. The ICS neither schedules nor checks them, and this project has not tested a PBS restore of a deployment. ICS controller backups are taken by hand | Not claimed | [backup and restore](../admin/backup-and-restore.md), [known limitations](../admin/known-limitations.md#operations) |

| | |
|---|---|
| <img src="../assets/screenshots/console/desktop-tenants-light.png" alt="Tenants page: tenant count, needs attention, waiting for approval and updates, and a tenant table with health, alerts, deployments, version, people and a Switch to tenant button"> **Tenants**: health, alerts, versions and people per organisation. | <img src="../assets/screenshots/console/desktop-rollouts-light.png" alt="Rollouts page with patch rings canary, early and broad, and each deployment's ring"> **Rollouts and patch rings.** |
| <img src="../assets/screenshots/console/desktop-incidents-light.png" alt="Incidents page listing one open critical incident for a failing listener check"> **Incidents** from health checks. | <img src="../assets/screenshots/demo/org-admin-1440-light.png" alt="An organisation's own administration page in its portal: people with access, mail domain, common tasks and how changes are approved"> **The organisation's own admin page** in its portal (demo). |

Console images: e2e lab data. Organisation admin page: the demo deployment, fictional data ([capture notes](../assets/screenshots/README.md)).
