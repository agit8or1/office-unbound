# Security and data ownership

What Office Unbound does to protect an organisation's data, and what it does not claim. Status words follow
[ADR-0000](../adr/0000-status-values.md). Technical detail: [security model](../admin/security-model.md) and
[security (technical)](../admin/security.md). Open findings are published: [SECURITY-REMEDIATION.md](../status/SECURITY-REMEDIATION.md).

## What is in place

| Control | What it means | Status | Evidence |
|---|---|---|---|
| **MFA for administrators** | Console sign-in needs a password and an authenticator code (TOTP); local accounts, independent of any customer's directory | **Tested** (P1.1) | [security model](../admin/security-model.md), [security review](../status/security-review-ics-2026-11-15.md) |
| **Central identity for people** | One directory (OpenLDAP) and one sign-in (Keycloak) for every app; two-step sign-in from the portal; locking a person ends their sessions across the services | **Alpha** (P1.4, P3.5); lifecycle **Integrated in lab** (P1.8) | [user-lifecycle-results.md](../status/user-lifecycle-results.md), [BETA-REPORT.md](../status/BETA-REPORT.md) |
| **Encrypted secrets** | Stored secrets are encrypted (AES-256-GCM) with a key in a root-only file; no plaintext fallback; never in logs, plans or API answers | **Tested** (P1.1) | [security model](../admin/security-model.md) |
| **Signed packages and agents** | Packages and images come from Office Unbound's own signed repository and registry; node agents accept only signed, single-use, time-limited requests | **Alpha** (P2.8); agents **Integrated in lab** (P1.2) | [artifact-dist-results.md](../status/artifact-dist-results.md), [ics-monitoring-results.md](../status/ics-monitoring-results.md) |
| **Approvals** | Every change is a plan that is approved before it runs; the approval is bound to the exact parameters; nobody approves their own request | **Tested** (P1.1) | [customers and approvals](../admin/customers-and-approvals.md) |
| **Hash-chained audit** | Append-only audit log, hash-chained with a per-entry signature; the application cannot update or delete audit rows | **Tested** (P1.1) | [security model](../admin/security-model.md) |
| **Typed actions, not shell** | A closed list of typed actions with validated fields; no terminal, no SSH-with-sudo, no command API | **Tested** (P1.1) | [ADR-0002](../adr/0002-ics-security-model.md) |
| **Customer VM separation** | Each organisation's apps run on its own virtual machines, never shared with another organisation | Two isolated stacks **Integrated in lab** (P4.1); several customers side by side on real Proxmox not yet proven | [tenant-isolation-results.md](../status/tenant-isolation-results.md) |
| **Network isolation between customers** | A Proxmox SDN network per customer with default deny | **Implementing** (P2.10): built and dry-run tested, not applied on the reference node | [proxmox-sdn-isolation.md](../admin/proxmox-sdn-isolation.md) |
| **Monitoring** | Service-level health checks, incidents and alerts | **Integrated in lab** (P1.2) | [ics-monitoring-results.md](../status/ics-monitoring-results.md) |
| **Bounded auto-repair** | Only fixed runbooks (restart, status, disk usage) on allow-listed units, with attempt limits and escalation to a person | **Integrated in lab** (P1.2) | [day-2 operations](../admin/day-2-operations.md) |
| **TLS always verified** | Against a CA you give or a pinned fingerprint; no skip-verification option | **Tested** | [security model](../admin/security-model.md) |

## Security & Code Quality

Security, reliability and code quality are ongoing priorities in how Office Unbound is built. Every change runs automated tests
(including tenant isolation, approvals and the audit log), CodeQL and security-focused linting, a secret scan of the full history,
dependency audits and a review of any added or updated dependency; a weekly run adds a scan of every dependency lock file, container
build files, a software bill of materials and code-quality tracking. Reviews, AI-assisted and conventional, and routine audits
complement the automation, and reported concerns are prioritised by severity, exposure and impact. No software can be guaranteed free
of vulnerabilities; please report a concern privately as described in [SECURITY.md](../../SECURITY.md). Details:
[README](../../README.md#security--code-quality) · [testing and automated checks](../TESTING.md).

## What we do not claim

- **No independent audit.** There has been no external penetration test and no production hardening review. The reviews in
  `docs/status/security-review-*.md` are the project's own.
- **No compliance certification** of any kind.
- **No guaranteed recovery.** Deployment backups are done with Proxmox Backup Server by the operator, outside the ICS; this project has not
  recorded a PBS restore of a deployment. ICS controller backups are taken by hand ([backup and restore](../admin/backup-and-restore.md)).
- **No claim of complete tenant isolation.** Network isolation between customers is not yet applied on real infrastructure, and four High
  findings are fixed in code but wait for a privilege-separation step on the ICS host
  ([known limitations](../admin/known-limitations.md#security)).
- **The mail filter uses outside lookup services** by default (fuzzy hashes and DNS blocklists); no message body leaves the server, but
  those services see metadata ([details](../admin/known-limitations.md#deployments)).

## Your data, your servers

- Each organisation's mail, files, documents and chat live on virtual machines on **your** Proxmox VE, under your backup policy.
- Customer data stays in open formats and open-source servers (gromox, OpenCloud, Matrix, OpenLDAP), so it can be exported with standard
  tools.

## Licensing and costs

- **Office Unbound's own code** is licensed under the **GNU Affero General Public License v3.0** ([LICENSE](../../LICENSE)).
- **Third-party components keep their own licences** (gromox, grommunio, OpenCloud, Collabora Online, Keycloak, OpenLDAP, Matrix, Jitsi,
  Asterisk and others): see the [third-party inventory](../status/third-party-inventory.md), which also lists the open legal review items.
- **No per-user Office Unbound subscription and no artificial user limits** in what the project ships: every component must be
  source-available, self-hostable and free of per-user licences and connection caps ([ADR-0007](../adr/0007-zero-cost-unlimited.md)).
  The groupware build has no user cap (tested with more users than the upstream admin tool's limit:
  [groupware-lab-results.md](../status/groupware-lab-results.md)) and the document editor is built from source without connection caps
  (P1.7).
- **What still costs money is yours to run:** hardware, power, bandwidth, domains and certificates are infrastructure costs, and any
  support or services you buy are separate. Free software does not mean free operation.

Reporting a vulnerability: [SECURITY.md](../../SECURITY.md).
