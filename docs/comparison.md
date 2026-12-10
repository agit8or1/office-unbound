# How Office Unbound compares

Office Unbound is **alpha software**. This page compares it with hosted suites (Microsoft 365, Google Workspace) and with self-hosted
mail and collaboration products that MSPs already run. It is meant to help you decide whether Office Unbound is worth evaluating, not to
claim it can replace any of them today.

Reviewed: **2026-12-10**. Every claim about another product links to that vendor's official documentation, pricing or licensing page
(or its official source repository), listed under [Sources](#sources). Claims we could not confirm on an official page say
**not verified**. Office Unbound's own column comes only from evidence in this repository.

## How to read this

**Office Unbound cells** use the project's evidence levels ([ADR-0000](adr/0000-status-values.md),
[development status method](dev-status.md)):

| Label | Meaning |
|---|---|
| **[Real] Verified on a real deployment** | Exercised on the project's reference installation (one ICS host, one Proxmox VE node, two deployments for one reference customer). Still alpha: no production data, one installation. |
| **[Lab] Lab-tested** | Automated or scripted tests pass in the lab; not yet shown on a real deployment. |
| **[Partial] Partial** | Built, but only part of it is tested, or tests remain. |
| **[Planned] Planned** | Not built yet. |

**Other products' cells** use plain words: **Yes**, **Partial**, **Add-on / paid tier** (exists but costs extra or needs a higher
edition), **No** (the vendor's documentation describes it as absent, or it is clearly outside the product's scope), **not verified**
(we could not confirm it on an official page; it may well exist).

Nothing here is a claim of feature parity, production readiness, an independent security audit, regulatory compliance or complete
tenant isolation for Office Unbound. None of those exist yet.

## Summary

Office Unbound's column, with links to the evidence, is explained per dimension below.

### Office Unbound and the large suites

| Dimension | Office Unbound (alpha) | Microsoft 365 | Google Workspace | Nextcloud Hub | openDesk |
|---|---|---|---|---|---|
| Email and calendar | [Real] basic mail, CalDAV, CardDAV; internet mail not verified end to end | Yes (Exchange Online) | Yes (Gmail, Calendar) | Partial: calendar and contacts yes; Mail is a client for an outside mail server | Yes (OX App Suite) |
| Document collaboration | [Real] browser editing (Collabora-based build) | Yes (web and desktop apps) | Yes (Docs, Sheets, Slides) | Yes (Nextcloud Office) | Yes (Collabora) |
| Files | [Partial] lab-integrated; basic checks on a real deployment | Yes (OneDrive, SharePoint) | Yes (Drive) | Yes | Yes (Nextcloud) |
| Team chat | [Real] end-to-end encrypted chat (Matrix) | Yes (Teams) | Yes (Chat) | Yes (Talk) | Yes (Element) |
| Meetings | [Real] Jitsi, limited (Chromium only, no TURN, no recording) | Yes (Teams) | Yes (Meet) | Yes (Talk; larger calls need its High Performance Backend) | Yes (Jitsi) |
| Identity and SSO | [Real] Keycloak + OpenLDAP, one sign-in with MFA | Yes (Entra ID) | Yes (Google identity) | not verified | Yes (Nubus) |
| Central multi-customer (MSP) operation | [Partial] lab-tested; one reference customer on real infrastructure | Yes (Lighthouse for CSP partners) | Yes (Partner Sales Console for resellers) | not verified | not verified |
| Infrastructure automation (VMs, DNS, TLS) | [Real] Proxmox VMs and Let's Encrypt; [Planned] DNS | Not applicable (vendor-hosted) | Not applicable (vendor-hosted) | Partial: All-in-One automates TLS and containers; no VM provisioning | Partial: Kubernetes/Helm deployment; cluster is yours |
| Admin approvals and change control | [Lab] every change is a previewed, approved, audited job | Add-on (PIM approvals, Entra ID Governance licence) | Yes, some editions (multi-party approval) | not verified | not verified |
| Upgrade management | [Real] in-place upgrades; [Lab] staged rollouts and rollback | Vendor-managed (release preferences) | Vendor-managed (release tracks) | Yes (AIO updates, own schedule) | not verified |
| Self-hosted ownership | [Real] on your Proxmox VE; signed artifacts not yet publicly downloadable | No (Microsoft cloud) | No (Google cloud) | Yes | Yes |
| Licensing and per-user cost | AGPL-3.0, no per-user fees | Per user per month | Per user per month | AGPL server; paid Enterprise from 100 users | Apache-2.0 deployment; Enterprise Edition recommended for production |
| Client compatibility | [Lab] protocol tests and Thunderbird/Evolution; [Planned] real Outlook and phones | Yes (Outlook, EAS, IMAP); EWS being disabled; no CalDAV/CardDAV listed | IMAP, CalDAV, CardDAV with OAuth; Outlook via GWSMO; Google Sync (EAS) retired | CalDAV, CardDAV | not verified |

### Self-hosted mail and groupware products

| Dimension | Office Unbound (alpha) | grommunio | Zimbra | Mailcow | iRedMail | SOGo | ONLYOFFICE Workspace |
|---|---|---|---|---|---|---|---|
| Email and calendar | [Real] basic | Yes | Yes | Yes (Postfix, Dovecot, SOGo) | Yes | Groupware front end (needs mail servers) | Yes (Mail, Calendar modules) |
| Document collaboration | [Real] | Yes (vendor site) | Yes (Office editors, Daffodil 10) | No | No | No | Yes (Docs) |
| Files | [Partial] | Yes (vendor site) | Partial (Briefcase) | No | No | No | Yes |
| Team chat | [Real] | Yes (vendor site) | SaaS option (Daffodil 10) | No | No | No | not verified |
| Meetings | [Real] limited | Yes (vendor site) | SaaS option (Daffodil 10) | No | No | No | not verified |
| Identity and SSO | [Real] | Yes (Keycloak SSO guide) | Yes (per-domain SAML IdP, 10.1.21) | not verified | not verified | not verified | not verified |
| Central multi-customer (MSP) | [Partial] | Partial (orgs and domains in one install; partner channel) | Partial (domains, delegated admin in Network Edition) | Partial (many domains, domain admins) | Partial (many domains) | not verified | not verified |
| Infrastructure automation (VMs, DNS, TLS) | [Real] VMs and TLS; [Planned] DNS | Partial (appliance ISO/OVA, containers, Helm) | not verified | Partial (built-in ACME) | Partial (installer script) | No | not verified |
| Admin approvals and change control | [Lab] | not verified | not verified | not verified | not verified | not verified | not verified |
| Upgrade management | [Real] in place; [Lab] staged | Packages (not verified further) | not verified | Manual `update.sh` | iRedAdmin-Pro needs latest release; upgrade not included | not verified | not verified |
| Self-hosted ownership | [Real] Proxmox only | Yes | Yes (Network Edition) | Yes | Yes | Yes | Yes |
| Licensing and per-user cost | AGPL-3.0, no per-user fees | Community free up to 5 users; from EUR 1.99/user/month | Network Edition licence required for v10; open-source edition end-of-life | GPL-3.0, free; paid support | GPL-3.0, free; iRedAdmin-Pro USD 499/server | GPL/LGPL v2, free; paid support | Community edition; Enterprise by quote |
| Client compatibility | [Lab] protocol level | MAPI/HTTP, EWS, EAS, IMAP, POP3, CalDAV/CardDAV | ZCO (Outlook), EWS, EAS, IMAP, CalDAV, CardDAV | IMAP, POP3, CalDAV, CardDAV, EAS via SOGo (not for desktop Outlook) | IMAP, CalDAV, CardDAV, EAS via SOGo | CalDAV, CardDAV, GroupDAV, EAS | IMAP, POP3, SMTP; others not verified |

## What is actually different about Office Unbound

The groupware itself is not new: Office Unbound packages established open-source components (the gromox stack that grommunio also uses,
Collabora Online, OpenCloud, Keycloak, Matrix, Jitsi). The part that is Office Unbound's own work is the **Infrastructure Control Server
(ICS)**, which deploys and operates those components for many customers. What the repository shows today:

- **Typed actions, plan preview, approval, durable job, hash-chained audit.** The ICS has no "run a shell command" API. A change is a
  typed action that produces a plan you can preview, approve or reject (`POST /plans/{id}/approve`, [`ics/ics/main.py`](../ics/ics/main.py)),
  and then runs as a durable job. Each audit entry is chained to the previous one by SHA-256 and MAC'd
  ([`ics/ics/audit.py`](../ics/ics/audit.py)). Status: **[Lab] lab-tested** ([P1.1](progress.json),
  [security review](status/security-review-ics-2026-11-15.md)); in daily use on the reference installation. The reference installation
  runs in single-administrator mode ([ADR-0017](adr/0017-single-admin-approval-mode.md)); the two-person rule is covered by automated
  tests only ([known limitations](admin/known-limitations.md#operations)).
- **Proxmox VE deployment from blueprints.** A customer's stack is described by catalog components and a blueprint, and the ICS creates
  the VMs on Proxmox VE, bootstraps them with cloud-init and installs signed, digest-pinned packages and images. Status: **[Real] verified
  on a real deployment** ([P2.1, P2.2, P2.3](progress.json); [multi-VM deploy](status/multi-vm-deploy-results.md),
  [clean-room beta candidate](status/clean-room-beta-candidate-results.md)).
- **Signed node agents and packages.** ICS requests to node agents are signed with Ed25519 and responses must be signed
  ([`ics/ics/agentclient.py`](../ics/ics/agentclient.py)); guests install from Office Unbound's own signed apt repository and OCI
  registry with per-channel key pins. Status: **[Real]** ([P2.8](progress.json), [artifact distribution](status/artifact-dist-results.md)).
  Production signing keys still need the owner's key ceremony and one High finding on the signed OCI registry is open
  ([P2.5](progress.json), [SECURITY-REMEDIATION.md](status/SECURITY-REMEDIATION.md)).
- **Staged rollouts across customer deployments.** A change can be rolled out ring by ring (canary, early, broad) with health checks and
  a soak period that halts the rollout if a check turns critical ([`ics/ics/rollouts.py`](../ics/ics/rollouts.py)). Status: **[Lab]
  lab-tested**, and staged rollouts ran on the two live deployments ([P5.1](progress.json), [BETA-REPORT](status/BETA-REPORT.md)).
  Rollback goes back one revision only and has not been run on a real deployment.
- **In-place upgrades.** Apps, agents and configuration of a running deployment are updated without rebuilding VMs. Status: **[Real]**
  ([P5.4](progress.json), [in-place upgrade results](status/in-place-upgrade-results.md)).

None of the other self-hosted products reviewed here document VM provisioning on a hypervisor, approval-gated change plans or ring-based
rollouts across customers in the pages we read. That is a statement about the pages we read, not proof that no such feature exists; and
those products are far more mature at the things users touch every day (mail, calendar, files, clients).

## Per dimension

### Email and calendar

- **Office Unbound: [Real] basic.** On the demo deployment, IMAP sign-in, authenticated submission, CalDAV and CardDAV create/read/delete
  passed ([live acceptance](status/live-acceptance-demo-results.md)). Group addresses, shared mailboxes with send-as and mailbox size
  limits were exercised live ([BETA-REPORT](status/BETA-REPORT.md)). **Internet mail (MX in and out, SPF, DKIM, DMARC) is not verified end
  to end**, and one message was lost on a freshly deployed mail server (under investigation, P1.17)
  ([known limitations](admin/known-limitations.md#deployments)). Spam and virus filtering (rspamd, ClamAV) is deployed; rspamd uses
  outside lookup services by default, and Spamhaus' free mirrors are for non-commercial use.
- **Microsoft 365:** Exchange Online in all Business plans [S2]. **Google Workspace:** Gmail and Calendar in all plans [S4].
- **Nextcloud Hub:** Calendar and Contacts over CalDAV/CardDAV [S14]; Nextcloud Mail is an IMAP/SMTP client that connects to a mail server
  you run elsewhere [S12].
- **openDesk:** groupware is OX App Suite [S24]; published by ZenDiS for public administration [S25].
- **grommunio:** full groupware on the gromox server [S8]. **Zimbra:** full mail and calendar [S16]. **Mailcow:** Postfix, Dovecot, SOGo,
  Rspamd and ClamAV in containers [S19]. **iRedMail:** mail server with Roundcube and/or SOGo [S21]. **SOGo:** a groupware front end;
  its site says it "sits in the middle of your servers" (it relies on separate mail servers) [S23].
  **ONLYOFFICE Workspace:** Mail and Calendar modules [S26].

### Document collaboration

- **Office Unbound: [Real].** Create, edit, save, close and reopen a .docx in the browser, and survive an editor restart, verified on the
  demo deployment with Chromium ([live acceptance](status/live-acceptance-demo-results.md); [P1.6, P1.7](progress.json)). The editor is
  Office Unbound's own source build of Collabora Online without connection caps
  ([docengine build](status/docengine-build-results.md)). Only Chromium was tested.
- **Microsoft 365:** Microsoft 365 Apps for the web in all Business plans; desktop apps from Business Standard [S2].
  **Google Workspace:** Docs collaborative editing in all plans [S4].
- **Nextcloud Hub:** Nextcloud Office; the Hub page says "Powered by Euro-Office" and lists Collabora Online as an option [S13]; the
  All-in-One README describes its included Office as Collabora [S15].
- **openDesk:** Collabora [S24]. **ONLYOFFICE Workspace:** Documents module; from Docs 9.4 the Community version no longer has the
  20-simultaneous-connection limit [S26, S27]. **grommunio:** "online office" on the vendor site; the engine was not verified [S8].
  **Zimbra:** Daffodil 10 release notes describe document editors installable on each mail store [S17].
- **Mailcow, iRedMail, SOGo:** not part of these products.

### Files

- **Office Unbound: [Partial].** OpenCloud with sync, sharing and versions is integrated in the lab ([P1.5](progress.json)); on the demo
  deployment, upload, download and delete through the Files API passed ([live acceptance](status/live-acceptance-demo-results.md)).
  The Windows and Mac desktop app is a developer preview, unsigned, smoke-tested on CI runners only, not on a real PC or Mac
  ([known limitations](admin/known-limitations.md#office-unbound-desktop-windows-and-mac)).
- **Microsoft 365:** OneDrive and SharePoint [S2]. **Google Workspace:** Drive, 30 GB pooled per user on Starter, 2 TB on Standard [S4].
- **Nextcloud Hub:** Files is the core product [S13]. **openDesk:** Nextcloud [S24]. **ONLYOFFICE Workspace:** Documents module [S26].
  **grommunio:** file sharing on the vendor site [S8]. **Zimbra:** Briefcase [S17].

### Team chat

- **Office Unbound: [Real].** Matrix Synapse with MAS and Element, end-to-end encrypted, single sign-on from the portal
  ([P6.2, P6.4](progress.json)). Federation is off, chat media are not backed up yet, no mobile app is tested, and each new browser
  must confirm the person's encryption identity ([known limitations](admin/known-limitations.md)).
- **Microsoft 365:** Teams in all Business plans [S2]. **Google Workspace:** Chat in all plans [S4]. **Nextcloud:** Talk [S28].
  **openDesk:** Element [S24]. **grommunio:** chat on the vendor site [S8]. **Zimbra:** Daffodil 10 release notes describe "an
  enterprise video and chat solution" offered as a SaaS option [S17].

### Meetings

- **Office Unbound: [Real], limited.** Jitsi deployed by the ICS on its own VM; two demo people joined one meeting with audio and video
  ([meetings results](status/meetings-results.md)). Tested with Chromium and fake devices only; one videobridge, no TURN relay, no
  recording or dial-in. Browser telephony (Asterisk) works between extensions but has **no outside line and no emergency calls**
  ([known limitations](admin/known-limitations.md#deployments)).
- **Microsoft 365:** Teams; Phone System and Audio Conferencing are in E5, calling plans cost extra [S2]. **Google Workspace:** Meet, 100
  participants on Starter up to 1,000 on Enterprise [S4]. **Nextcloud Talk:** video calls; webinars, public calls with a lobby and SIP
  dial-in need the High Performance Backend [S28]. **openDesk:** Jitsi [S24]. **grommunio:** video meetings on the vendor site [S8].

### Identity and SSO

- **Office Unbound: [Real].** OpenLDAP is the directory for Keycloak, files and groupware; one sign-in with MFA; portal-to-Files single sign-on passed on the demo
  deployment ([P1.4](progress.json), [live acceptance](status/live-acceptance-demo-results.md)), and chat opens from the portal without a
  second sign-in ([P6.4](progress.json)). Leavers lose access across services;
  a live IMAP session ended in about 4 seconds on the demo ([BETA-REPORT](status/BETA-REPORT.md)). No conditional access, passkeys or
  identity governance (proposed, not started: [P11.6](progress.json)).
- **Microsoft 365:** Entra ID, with Privileged Identity Management on higher licences [S6]. **openDesk:** Nubus from Univention [S24].
  **grommunio:** admin documentation has Keycloak and Kerberos SSO guides [S9]. **Zimbra:** 10.1.21 adds per-domain identity provider
  and SAML routing [S18]. Others: not verified.

### Central multi-customer (MSP) operation

- **Office Unbound: [Partial].** One ICS deploys and runs separate VM stacks per customer. Two isolated customer stacks passed
  cross-customer access-denial tests in the lab (153 pass, 1 known fail) ([tenant isolation](status/tenant-isolation-results.md),
  [P4.1](progress.json)); a versioned MSP provisioning API is lab-tested ([MSP API](status/msp-api-results.md), [P4.3](progress.json));
  organisation admins can administer their own deployment from its portal ([P4.2](progress.json)). On real infrastructure only one
  reference customer exists, and per-customer network isolation (Proxmox SDN) is built but not applied
  ([P2.10](progress.json), [known limitations](admin/known-limitations.md#scope-of-what-was-proven)). Platform admins and tenants
  (phase P4) are next.
- **Microsoft 365:** Lighthouse, free for CSP partners, multi-tenant views and baselines across customer tenants [S5].
  **Google Workspace:** Partner Sales Console for resellers to add and manage customers and open their Admin console [S7].
- **Zimbra:** the FAQ lists delegated admin among Network Edition features [S16]. **Mailcow:** many domains with a domain-administrator
  role [S19]. **iRedMail:** many domains and mailboxes [S21]. **grommunio:** `org` and `domain` admin commands; sold only through
  certified partners [S9, S10]. Nextcloud, openDesk, SOGo, ONLYOFFICE: not verified.

### Infrastructure automation (VM provisioning, DNS, TLS)

- **Office Unbound:** **[Real]** VM provisioning on Proxmox VE, cloud-init bootstrap and signed images ([P2.1-P2.3](progress.json));
  **[Real]** Let's Encrypt certificates for the gateway, with the certificate restored to a rebuilt gateway in 17 s
  ([known limitations](admin/known-limitations.md#deployments)). **[Planned]** DNS automation, DNS-01 and wildcard certificates; the public
  entry map on the ICS host is edited by hand ([P2.12](progress.json)). Proxmox VE is the only provider.
- **Microsoft 365, Google Workspace:** vendor-hosted, so this does not apply; you configure DNS records for your domains.
- **Nextcloud All-in-One:** automatic TLS with Let's Encrypt, optional BorgBackup, container updates from its interface [S15].
  **openDesk:** deployed to your Kubernetes cluster with Helm/helmfile; "basic knowledge of Kubernetes and DevOps processes is
  required" [S24]. **grommunio:** appliance ISO/OVA, Docker Compose, Helm chart, Pacemaker/DRBD reference cluster [S9].
  **Mailcow:** built-in ACME [S19]. **iRedMail:** installer for several Linux and BSD systems [S21]. Others: not verified.
  None of the reviewed pages describe creating VMs on a hypervisor.

### Administrative approvals and change control

- **Office Unbound: [Lab].** Every mutation is a typed action, previewed as a plan, approved, run as a durable job and recorded in a
  hash-chained audit log ([P1.1](progress.json)). Organisation admins' changes from the deployed portal become requests the organisation
  approves; deletes and admin changes wait for the service provider ([BETA-REPORT](status/BETA-REPORT.md)). Single-admin mode on the
  reference installation; four High security findings wait on host privilege separation
  ([known limitations](admin/known-limitations.md#security)).
- **Microsoft 365:** Privileged Identity Management gives approval-based, time-bound role activation with audit history; it needs Entra
  ID Governance licensing [S6]. **Google Workspace:** multi-party approval for some sensitive security, Groups, Domains, Calendar and
  Vault settings, in Enterprise and some Education editions [S29].
- Others: not verified (none of the pages we read describe approval workflows for admin changes).

### Upgrade management

- **Office Unbound:** **[Real]** in-place upgrades of apps, agents and configuration, with a snapshot of each VM first
  ([P5.4](progress.json), [in-place upgrades](status/in-place-upgrade-results.md)); **[Lab]** patch rings, staged rollouts and one-step
  rollback ([P5.1](progress.json)); **[Planned]** the controller fetching signed releases from GitHub ([P2.13](progress.json)).
  Pre-change snapshots are not pruned automatically, and some VMs still carry kernel packages left unconfigured by an earlier agent
  ([P5.4](progress.json) gaps).
- **Microsoft 365:** Microsoft updates the service; admins choose Standard, Deferred or (until January 2027) Targeted release [S30].
  **Google Workspace:** Rapid or Scheduled release track [S31].
- **Nextcloud All-in-One:** updates from its interface, optionally after daily backups [S15]. **Mailcow:** `./update.sh` run by the
  admin [S20]. **iRedAdmin-Pro:** requires the latest iRedMail release; upgrading iRedMail is not included in the price [S22].

### Self-hosted ownership

- **Office Unbound: [Real] on one reference installation.** Each organisation gets its own VMs on your Proxmox VE cluster
  ([README](../README.md)). **Release artifacts (golden image, signed packages) are not publicly downloadable yet**; an outside
  installation needs the project's help ([known limitations](admin/known-limitations.md#installing)). Installation without internet
  access, IPv6 and multi-node placement are not tested.
- **Microsoft 365, Google Workspace:** vendor clouds only.
- **All other products here** are self-hosted; Zimbra's current release needs a Network Edition licence [S17].

### Licensing and per-user cost model

- **Office Unbound:** own code AGPL-3.0; every component is open source or built from source with no user or connection caps
  ([ADR-0007](adr/0007-zero-cost-unlimited.md), [README](../README.md)). You pay for your hardware and your time. Legal review items
  (GPL-2.0-only files in gromox, trademarks, AGPL section 13, fonts) are open
  ([third-party inventory](status/third-party-inventory.md)). There is no commercial support offering documented in this repository.
- **Microsoft 365:** from 1 July 2026, Business Basic USD 7, Standard USD 14, Premium USD 22 per user per month (paid yearly); Business
  plans are capped at 300 users [S1, S2].
- **Google Workspace:** Starter USD 7, Standard USD 14, Plus USD 22 per user per month list (US page; introductory discounts shown);
  Business plans up to 300 users; Enterprise by quote [S4].
- **Nextcloud:** server is AGPL-3.0 [S32]; Enterprise subscriptions from 100 users, e.g. Standard EUR 71.29 per user per year at
  100 users, with Talk, Groupware and Office as paid options [S11].
- **grommunio:** Community edition free for up to 5 users; Basic EUR 1.99, Plus EUR 3.99, Business EUR 5.49 per user per month, sold
  through partners [S10].
- **Zimbra:** core server and web client GPLv2 on GitHub, but the open-source edition is "end-of-life ... with no updates or support";
  Daffodil (v10) requires a Network Edition licence; prices not published [S16, S17].
- **Mailcow:** GPL-3.0 [S32], free; paid support contracts available [S19]. **iRedMail:** GPL-3.0 [S32]; iRedAdmin-Pro USD 499 per
  server for one year, USD 250 per year to renew [S22]. **SOGo:** GNU GPL/LGPL v2, paid support available [S23].
- **openDesk:** deployment code Apache-2.0, components under their own open-source licences; Enterprise Edition recommended for
  production [S24]. **ONLYOFFICE Workspace:** Community version for home use; pricing by quote [S26].

### Client compatibility

- **Office Unbound: [Lab] at protocol level, [Planned] for real clients.** The groupware answers MAPI/HTTP, EWS, Autodiscover,
  ActiveSync, IMAP/SMTP and CalDAV/CardDAV; protocol tests pass in the lab ([groupware lab results](status/groupware-lab-results.md)) and
  ActiveSync answers on a deployment ([groupware deploy](status/groupware-deploy-results.md)). Thunderbird and Evolution (EWS) were
  driven automatically in the lab ([client compatibility](status/client-compat-results.md)). **No real Outlook, phone or Apple client has
  been tested** ([P1.11](progress.json)). New Outlook for Windows and Outlook mobile cannot use MAPI/EWS against a non-Microsoft server
  ([known limitations](admin/known-limitations.md#apps-and-clients)). Webmail has no phone layout.
- **Microsoft 365:** Outlook (MAPI over HTTP, EWS), ActiveSync, IMAP/POP, all with modern authentication only [S3]. EWS starts to be
  disabled in Exchange Online in October 2026 and is fully disabled in April 2027 [S33]. CalDAV and CardDAV are not among the Exchange
  Online client access methods Microsoft lists [S34].
- **Google Workspace:** IMAP with OAuth or app passwords; Outlook through Google Workspace Sync for Microsoft Outlook [S35]; CalDAV and
  CardDAV with OAuth 2.0 only [S36, S37]. Google Sync (ActiveSync) is no longer supported for Workspace accounts (2025) [S38].
- **grommunio:** MAPI/HTTP, EWS, ActiveSync, IMAP, POP3, SMTP; CalDAV/CardDAV through grommunio-dav [S8].
- **Zimbra:** Zimbra Connector for Outlook, EWS (macOS clients), ActiveSync, IMAP, POP3, CalDAV, CardDAV [S16].
- **Mailcow:** IMAP, POP3, CalDAV, CardDAV; ActiveSync through SOGo, which its docs advise against for desktop Outlook (Outlook 2019 and
  later do not work with it) [S19, S39].
- **iRedMail:** SOGo provides CalDAV, CardDAV and ActiveSync [S21]. **SOGo:** CalDAV, CardDAV, GroupDAV, ActiveSync [S23].
- **Nextcloud:** CalDAV and CardDAV [S14]. **ONLYOFFICE Workspace:** IMAP, POP3, SMTP for Mail [S26]. **openDesk:** not verified.

## Where Office Unbound is behind

Plainly: on everything a user touches, every product in this comparison is more mature than Office Unbound.

- **Maturity and scale.** Microsoft 365 and Google Workspace are global services; grommunio, Zimbra, Nextcloud, Mailcow, iRedMail and SOGo
  have years of production use. Office Unbound runs on one reference installation with no production data, and 0.x releases may change
  data formats ([known limitations](admin/known-limitations.md)).
- **Real clients.** No real Outlook, iPhone, Android or Apple client has been tested; grommunio and Zimbra document Outlook connectivity
  that is in real use. Office Unbound's groupware is built from the same gromox code as grommunio, which is the more complete and
  supported way to get that stack today.
- **Internet mail.** Deliverability (MX, SPF, DKIM, DMARC) is not verified end to end, and one lost-message case is open (P1.17).
- **Features the large suites have and Office Unbound does not:** compliance and eDiscovery, data loss prevention, conditional access,
  device management, mail archiving, meeting recording and dial-in, PSTN calling, intranet sites, business apps, and much more. These are
  proposed or deferred ([P10, P11](progress.json)).
- **Multi-customer operation** is lab-proven, not proven on real infrastructure with several customers; network isolation between
  customers is not applied yet ([P2.10](progress.json)). Do not treat it as complete tenant isolation.
- **Security assurance.** Security reviews are internal; there is no independent audit. Four High findings remain open pending host
  privilege separation ([SECURITY-REMEDIATION.md](status/SECURITY-REMEDIATION.md)).
- **Backups.** Deployment backups rely on Proxmox Backup Server outside the ICS, and no PBS restore of a deployment has been recorded;
  ICS controller backups are manual ([known limitations](admin/known-limitations.md#operations)).
- **Installation.** Proxmox VE is required; signed release artifacts are not publicly downloadable; DNS and the public entry are
  configured by hand.
- **Support.** No commercial support exists, unlike grommunio, Zimbra, Mailcow, Nextcloud, SOGo or the hosted suites.
- **Beta status.** The invite-only beta targets 31 December 2026; the weighted beta scorecard was about 65% on 2026-12-06
  ([BETA-REPORT](status/BETA-REPORT.md)).

## Sources

All reviewed 2026-12-10. Vendor pages change; check them before relying on a price.

| ID | Source |
|---|---|
| S1 | Microsoft, [2026 Microsoft 365 packaging and pricing updates](https://www.microsoft.com/en-us/licensing/news/2026-m365-packaging-pricing-updates) |
| S2 | Microsoft Learn, [Microsoft 365 and Office 365 plan options](https://learn.microsoft.com/en-us/office365/servicedescriptions/office-365-platform-service-description/office-365-plan-options) |
| S3 | Microsoft Learn, [Deprecation of Basic authentication in Exchange Online](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online) |
| S4 | Google, [Google Workspace pricing](https://workspace.google.com/pricing) |
| S5 | Microsoft Learn, [Overview of Microsoft 365 Lighthouse](https://learn.microsoft.com/en-us/microsoft-365/lighthouse/m365-lighthouse-overview) |
| S6 | Microsoft Learn, [What is Privileged Identity Management?](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) |
| S7 | Google Workspace Help, [About the Partner Sales Console](https://knowledge.workspace.google.com/reseller/getting-started/about-the-partner-sales-console) |
| S8 | grommunio, [product site](https://grommunio.com/) |
| S9 | grommunio, [Administration documentation](https://docs.grommunio.com/admin/) |
| S10 | grommunio, [Pricing](https://grommunio.com/pricing/) |
| S11 | Nextcloud, [Pricing](https://nextcloud.com/pricing/) |
| S12 | Nextcloud, [Mail app admin manual](https://docs.nextcloud.com/server/latest/admin_manual/groupware/mail.html) |
| S13 | Nextcloud, [Nextcloud Hub](https://nextcloud.com/hub/) |
| S14 | Nextcloud, [Syncing with iOS (CalDAV/CardDAV)](https://docs.nextcloud.com/server/latest/user_manual/en/groupware/sync_ios.html) |
| S15 | Nextcloud, [All-in-One README](https://github.com/nextcloud/all-in-one) |
| S16 | Zimbra, [FAQs](https://www.zimbra.com/faqs/) |
| S17 | Zimbra, [Zimbra Releases/10.0.0](https://wiki.zimbra.com/wiki/Zimbra_Releases/10.0.0) |
| S18 | Zimbra blog, [What's new in Zimbra 10.1.21 (Daffodil)](https://blog.zimbra.com/2026/09/whats-new-in-zimbra-10-1-21-daffodil/) |
| S19 | mailcow, [mailcow: dockerized documentation](https://docs.mailcow.email/) |
| S20 | mailcow, [Update](https://docs.mailcow.email/maintenance/update/) |
| S21 | iRedMail, [home page](https://www.iredmail.org/) |
| S22 | iRedMail, [Pricing](https://www.iredmail.org/pricing.html) |
| S23 | SOGo, [home page](https://www.sogo.nu/) |
| S24 | openDesk, [deployment README](https://gitlab.opencode.de/bmi/opendesk/deployment/opendesk/-/blob/develop/README.md) |
| S25 | openDesk, [product site](https://www.opendesk.eu/en) (publisher ZenDiS) |
| S26 | ONLYOFFICE, [Workspace](https://www.onlyoffice.com/workspace.aspx) |
| S27 | ONLYOFFICE blog, [ONLYOFFICE Docs 9.4 released](https://www.onlyoffice.com/blog/2026/05/onlyoffice-docs-9-4) |
| S28 | Nextcloud, [Talk](https://nextcloud.com/talk/) |
| S29 | Google Workspace Help, [Multi-party approval for sensitive actions](https://knowledge.workspace.google.com/admin/security/multi-party-approval-for-sensitive-actions) |
| S30 | Microsoft Learn, [Standard or Targeted release options](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/release-options-in-office-365) |
| S31 | Google Workspace Help, [Choose when users get new features](https://support.google.com/a/answer/172177) |
| S32 | GitHub repository licence metadata: [nextcloud/server](https://github.com/nextcloud/server) (AGPL-3.0), [mailcow/mailcow-dockerized](https://github.com/mailcow/mailcow-dockerized) (GPL-3.0), [iredmail/iRedMail](https://github.com/iredmail/iRedMail) (GPL-3.0) |
| S33 | Microsoft Learn, [Deprecation of Exchange Web Services in Exchange Online](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-ews-exchange-online) |
| S34 | Microsoft Learn, [Clients and mobile in Exchange Online](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/clients-and-mobile-in-exchange-online) |
| S35 | Google Workspace Help, [Set up Gmail with a third-party email client](https://knowledge.workspace.google.com/admin/sync/set-up-gmail-with-a-third-party-email-client) |
| S36 | Google for Developers, [CalDAV API guide](https://developers.google.com/workspace/calendar/caldav/v2/guide) |
| S37 | Google for Developers, [CardDAV API](https://developers.google.com/people/carddav) |
| S38 | Google Workspace Help, [Transition your organization off Google Sync](https://support.google.com/a/answer/9750173) |
| S39 | mailcow, [Microsoft Outlook client guide](https://docs.mailcow.email/client/client-outlook/) |

Office Unbound evidence: [docs/progress.json](progress.json) (roadmap item statuses, ADR-0000), [BETA-REPORT](status/BETA-REPORT.md),
[known limitations](admin/known-limitations.md), the `docs/status/*results*.md` files linked above, and the [README](../README.md).
