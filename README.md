<p align="center">
  <img src="blueprints/catalog/templates/brand/ou-mark.svg" width="64" alt="">
</p>

<h1 align="center">Office Unbound</h1>

<p align="center">
  <b>Your own Microsoft 365, on your own servers.</b><br>
  Mail, calendar, contacts, files, documents, chat and meetings for businesses and MSPs: open source, self-hosted,<br>
  with <b>no mandatory licence fees and no artificial user limits</b>.
</p>

<p align="center">
  <a href="https://github.com/agit8or1/office-unbound/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/agit8or1/office-unbound?include_prereleases&label=release&color=b5562c"></a>
  <img alt="Stage: alpha" src="https://img.shields.io/badge/stage-alpha-1f3a5f">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-1f3a5f"></a>
  <a href="ROADMAP.md"><img alt="Roadmap" src="https://img.shields.io/badge/roadmap-public-b5562c"></a>
</p>

<p align="center">
  <a href="https://officeunbound.com"><b>officeunbound.com</b></a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#try-it">Try it</a> ·
  <a href="#documentation">Docs</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/demo-0.13.18/portal-home-1600-dark.png">
  <img alt="The Office Unbound portal: a person's start page with today's meetings, upcoming meetings, mail needing attention and recent files" src="docs/screenshots/demo-0.13.18/portal-home-1600-light.png">
</picture>

<sub>The user portal on the public demo deployment. All screenshots on this page show <b>fictional demo data</b> (the made-up company
"Northstar Advisory Group") or lab test data; never a customer. How each was captured: <a href="docs/screenshots/demo-0.13.18/README.md">demo captures</a>,
<a href="docs/screenshots/ics-ux-redesign/README.md">console captures</a>.</sub>

> [!IMPORTANT]
> **Alpha software.** It installs from a release tag and deploys the full stack onto your own Proxmox VE, reachable from the internet
> with a trusted certificate, and it runs on a reference installation and a demo deployment. It is **not yet for production data**.
> Start with the [alpha install guide](docs/admin/alpha-install.md) and read the [known limitations](docs/admin/known-limitations.md).

## Why Office Unbound

- **No per-user licences.** Every component is open source or built by us from source. No mailbox caps, no connection caps, no
  "community edition" limits ([ADR-0007](docs/adr/0007-zero-cost-unlimited.md), [ADR-0008](docs/adr/0008-build-release-pipeline.md)).
- **Your data stays on your servers.** Each organisation gets its own virtual machines on your Proxmox cluster.
- **Works with the clients people already use.** Outlook (MAPI/HTTP, EWS, Autodiscover), phones (ActiveSync), Thunderbird and
  any IMAP, CalDAV or CardDAV client, plus a browser for everything.
- **Built for MSPs.** One control server deploys and runs many organisations. Every change is an approved, audited action, never a
  shell session.
- **Security first.** MFA for administrators, an encrypted secrets vault, a tamper-evident audit chain, signed packages and
  signed node agents, and tenant isolation. Reviewed regularly: [security model](docs/admin/security-model.md), [SECURITY.md](SECURITY.md).

## Screenshots

| | |
|---|---|
| **Mail** (webmail, dark) <br><img src="docs/screenshots/demo-0.13.16/mail-1600-dark.png" alt="Webmail inbox, dark theme"> | **Calendar** (week view) <br><img src="docs/screenshots/demo-0.13.16/calendar-week-1600-dark.png" alt="Calendar week view with meetings"> |
| **Files** (sync and share) <br><img src="docs/screenshots/demo-0.13.16/files-1600-light.png" alt="Files: a person's folders and documents"> | **Chat** (end-to-end encrypted) <br><img src="docs/screenshots/demo-0.13.16/chat-room-1600-light.png" alt="Team chat room with decrypted messages"> |
| **Contacts** <br><img src="docs/screenshots/demo-0.13.16/contacts-1600-light.png" alt="Address book with client contacts"> | **Shared calendars** (month) <br><img src="docs/screenshots/demo-0.13.16/calendar-month-1600-light.png" alt="Month view beside a shared team calendar"> |

**Infrastructure Control Server**: the administrator's console that deploys and runs everything.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ics-ux-redesign/after/desktop-dark-overview.png">
  <img alt="ICS console overview: health, infrastructure, deployments and one Needs attention list" src="docs/screenshots/ics-ux-redesign/after/desktop-light-overview.png">
</picture>

| | |
|---|---|
| **Command palette** (Ctrl/Cmd+K) <br><img src="docs/screenshots/ics-ux-redesign/after/desktop-light-command-palette.png" alt="Console command palette"> | **Jobs** (every change is a durable, audited job) <br><img src="docs/screenshots/ics-ux-redesign/after/desktop-light-jobs.png" alt="Console jobs activity center"> |
| **Approvals** (preview and approve before anything changes) <br><img src="docs/screenshots/ics-ux-redesign/after/desktop-light-plans.png" alt="Console approvals: changes waiting for review"> | **Phone** <br><img src="docs/screenshots/ics-ux-redesign/after/mobile-light-overview.png" alt="Console overview on a phone" width="220"> |

More: [demo deployment captures](docs/screenshots/demo-0.13.16/README.md) (light and dark), [console before and after the
redesign](docs/screenshots/ics-ux-redesign/README.md).

## What you get

| For the people in an organisation | Built on |
|---|---|
| **Portal**: one start page with today's meetings, mail needing attention, recent files and shares; single sign-on to every app | Office Unbound portal |
| **Mail, calendar, contacts, tasks**: webmail plus Outlook, mobile and standard clients | gromox stack and grommunio-web, built from source |
| **Files**: sync, share, versions, desktop and mobile apps | OpenCloud |
| **Documents**: edit Word, Excel and PowerPoint files in the browser, together | Office Unbound Docs (Collabora Online, built from source, no connection caps) |
| **Chat**: end-to-end encrypted team chat | Matrix Synapse, MAS, Element |
| **Meetings** (lab) and **telephony** (prototype) | Jitsi Meet; Asterisk |
| **One sign-in** with MFA for every app | Keycloak with OpenLDAP |
| **Migration** from Microsoft 365 and Google Workspace (in development) | Migration Center |

| For the administrator or MSP | |
|---|---|
| **Deploy an organisation** from a blueprint onto Proxmox VE: VMs, DNS, certificates (Let's Encrypt), the whole stack | [Deploying a customer](docs/admin/deploying-a-customer.md) |
| **Approve every change**: preview, approve, then a durable job; everything in a hash-chained audit log | [Customers and approvals](docs/admin/customers-and-approvals.md) |
| **Monitor and heal**: service checks, incidents, alerts, bounded automatic repair through signed node agents | [Day-2 operations](docs/admin/day-2-operations.md) |
| **Upgrade in place**: new app versions and settings roll out to running deployments, no rebuilds | [Upgrades](docs/admin/upgrades.md) |
| **Back up and restore**, including the control server itself | [Backup and restore](docs/admin/backup-and-restore.md) |
| **Users and access**: create people once, they get every app; leavers lose access everywhere | [Users and access](docs/admin/users-and-access.md) |

## How it works

```mermaid
flowchart LR
  admin([Administrator / MSP]) -->|console, MFA| ICS[Infrastructure Control Server<br/>approvals · jobs · audit · vault]
  ICS -->|Proxmox API| PVE[(Your Proxmox VE)]
  ICS -.->|signed agent, typed runbooks| VMs
  subgraph VMs[One organisation's virtual machines]
    direction TB
    EDGE[Edge: TLS, reverse proxy] --> PORTAL[Portal]
    EDGE --> ID[Identity: Keycloak + OpenLDAP]
    EDGE --> GW[Groupware: mail, calendar, contacts]
    EDGE --> FILES[Files: OpenCloud]
    EDGE --> DOCS[Documents]
    EDGE --> CHAT[Chat]
  end
  PVE --- VMs
  people([People: browser, Outlook, phone]) --> EDGE
```

The **Infrastructure Control Server** (ICS: Python, FastAPI, PostgreSQL, Vue) holds the blueprints, the secrets vault and the audit
log. It never runs arbitrary commands: every change is a typed action that is previewed, approved and carried out as a durable job by a
signed agent on each VM. Packages come from Office Unbound's own signed repository. Details: [architecture](docs/ARCHITECTURE.md) and
the [architecture decision records](docs/adr/).

## Roadmap

The full, evidence-linked roadmap is in **[ROADMAP.md](ROADMAP.md)** (generated from [docs/progress.json](docs/progress.json)). A
feature counts as working only when executed tests prove it. Target: **invite-only beta by 31 December 2026**.

| Phase | | Status |
|---|---|---|
| P0 | Discovery and architecture | ✅ Tested |
| P1 | Control server and core platform: security, groupware, identity, files, documents, backups | 🛠️ Mostly integrated in lab |
| P2 | Infrastructure orchestration and repeatable deployment | 🛠️ Implementing |
| P3 | First working user experience: portal, redesigned console, one look across apps | 🛠️ Implementing |
| P4 | MSP and organisation administration (platform admins, tenants) | ⚪ Planned, next |
| P5 | Operational maturity | ⚪ Planned |
| P6 | Chat, meetings and telephony | 🛠️ Implementing |
| P7 | Migration Center (Microsoft 365, Google Workspace) | 🛠️ Implementing |
| P8 | MSP pilot and production hardening | ⚪ Planned |
| P11 | Microsoft 365 parity programme | ⚪ Proposed |
| P9, P10 | PDF Studio, post-core expansion | Deferred |

Release history: [CHANGELOG.md](CHANGELOG.md) and [GitHub releases](https://github.com/agit8or1/office-unbound/releases).

## Try it

You need a Proxmox VE cluster and a fresh Ubuntu 24.04 or Debian 12 machine for the control server.

```bash
git clone https://github.com/agit8or1/office-unbound.git && cd office-unbound
sudo ics/deploy/bootstrap.sh --listen-ip <console-ip> --allow-cidr <admin-network> \
     --hostname <ics-name> --admin <your-username>
```

Then follow the [quick start](docs/admin/quick-start.md) (first administrator, connecting Proxmox) and the
[alpha install guide](docs/admin/alpha-install.md) (from an empty host to people signing in).

## Documentation

- **Administrators:** [guide index](docs/admin/index.md) · [quick start](docs/admin/quick-start.md) · [alpha install](docs/admin/alpha-install.md) · [operating the ICS](docs/admin/operating-the-ics.md) · [troubleshooting](docs/admin/troubleshooting.md) · [glossary](docs/admin/glossary.md)
- **Engineering:** [architecture](docs/ARCHITECTURE.md) · [ADRs](docs/adr/) · [status](docs/status/STATUS.md) · [releasing](docs/RELEASING.md)

## Repository layout

| Path | What |
|---|---|
| `ics/` | Infrastructure Control Server: API, Vue console, node agent, tests |
| `portal/` | The user portal |
| `blueprints/catalog/` | The components a deployment is made of, with pinned versions |
| `blueprints/build/` | Source-build recipes for everything we package ourselves |
| `blueprints/lab/` | Lab deployments, acceptance tests, backup and restore drills |
| `docs/` | Admin guide, ADRs, status and test evidence, security reviews |

## Contributing and security

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off) and open an issue before larger changes. Please report
vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Office Unbound's own code is licensed under the **GNU Affero General Public License v3.0** ([LICENSE](LICENSE)). Third-party
components keep their own licences: see the [third-party inventory](docs/status/third-party-inventory.md).
