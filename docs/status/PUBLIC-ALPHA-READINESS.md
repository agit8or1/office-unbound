# Public alpha readiness (authoritative tracker)

Owner directive 2026-11-25: "Office Unbound — Public Alpha Release Directive". This file is the one place that says whether the public
alpha may be published. It supersedes the scorecard in `ALPHA-EXECUTION-QUEUE.md` for the public alpha. That file remains as history.
**2026-12-06:** the gate table below was established on 2026-11-25 and is re-checked only when public-alpha work resumes; the invite-only beta state is in [BETA-REPORT.md](BETA-REPORT.md). Since then: PA-31 done, the Highs of PA-10 wait only on OA-1, multi-tenant network isolation (PA-20) is built but not applied.
Status words: ADR-0000. "Verified" means executed evidence at the named commit. A row with no evidence is not done.

**Established 2026-11-25 on `ui-redesign` @ 64e0951** (after 0.13.6 "Meridian", released 2026-11-25, tag `v0.13.6` = 9374d80).
- Current version: `VERSION` = 0.13.6. The next public alpha is planned as **0.14.0**.
- Stabilization cycle: from 2026-11-25. New features are frozen, as in directive §3. Exceptions: the UI-audit release already in flight,
  and ADR-0021 step 1 (tenant naming, settings and DNS checker), an administration usability fix.

## Decision so far
**Re-checked 2026-12-11 (0.13.68): the public alpha is still NOT publishable, but two of the three original blockers are closed.**
* Closed: **public signed artifacts** (PA-01, with a labelled beta key) and an **install from public artifacts alone** for the console:
  the released one-liner on brand-new machines downloads, verifies and imports everything from GitHub (ics-installer-results.md).
* Still blocking:
  1. **Least privilege** (PA-10, five Highs Partial): owner action OA-1 (`administrator` still has `NOPASSWD: ALL`).
  2. **Clean-room deployments** (PA-02): a deployment from a console installed from public artifacts, three cycles; needs disposable
     Proxmox capacity and DNS names (OA-11).
  3. **Fresh independent security assessment** (PA-11) and the credential-revocation gaps (PA-12).
  4. **Production release key** (OA-7): today's bundles carry the beta key, which is labelled as such everywhere.
* Advertised scope stays single-tenant (multi-tenant and remote wipe are experimental and off: PA-20, PA-30). Internet mail (PA-40),
  anti-spam (PA-41), scheduled off-host backups (PA-60, owner: later) and data-disk mounts (PA-62) are documented limitations.

<details><summary>As established on 2026-11-25</summary>

**The public alpha is NOT publishable yet.** Three mandatory gates fail outright. Each needs owner action or new work:
1. **No public signed artifacts** (PA-01). GitHub releases carry notes only (0 assets on v0.13.6). An outside installation stops at
   alpha-install step 4.
2. **No clean-room install from public artifacts** (PA-02). It depends on PA-01 and on disposable infrastructure.
3. **Five High findings Partial** (PA-10). Their common root is OA-1: `administrator` still has `NOPASSWD: ALL`. Verified 2026-11-25
   with `sudo -n -l`.
</details>

## Gate status (directive §22)
| Gate | State | Evidence / blocker |
|---|---|---|
| 0 unresolved Critical | **Met** (no review found one) | SECURITY-REMEDIATION.md counts |
| 0 unresolved High in scope | **Not met** | PA-10 |
| Least privilege verified | **Not met** | OA-1 |
| Secret scanning (full history) | **Met** 2026-11-25 | gitleaks 8.30.1 over 531 commits: 0 findings after triaging 1 false positive (64e0951). CI `security` had failed on main since the finding was introduced (5f38cee, 76cdee6) |
| Artifact signing verified | **Partial** | the signed apt repo and OCI path are verified in the lab (ADR-0015). The public release key and public distribution do not exist yet (PA-01, OA-7) |
| Supported isolation verified | **Not met for multi-tenant** | PA-20. Single-tenant (one deployment per installation) is the only mode to advertise |
| Unverified destructive functions gated | **Met (re-checked 2026-12-11)** | PA-30: remote wipe refused unless `ICS_EXPERIMENTAL=remote-wipe` (test_experimental.py) |
| Public signed artifacts available | **Met with a beta key (2026-12-11)** | PA-01: bundle on GitHub Releases, signed manifest; production key after OA-7 |
| Public install docs complete | **Met for the console (2026-12-11)** | alpha-install.md: one-liner, automatic artifacts (step 4); deploy steps need PA-02 to be proven from a fresh console |
| No dependency on private infrastructure | **Not met** | PA-01, PA-03 |
| Clean-room install successful | **Not met** | PA-02 (the lab clean-room runs of A22 used internal scripts, not public artifacts) |
| Repeatable deployment | **Met (reference install)** | officeunbound..officeunbound8, the 3/3 core runs (multi-vm-deploy-results.md); in-place change succeeded on officeunbound8 (job 9dbe8139, 0.13.6) |
| Unauthenticated download access | **Met (2026-12-11)** | the one-liner downloads the bundle from GitHub without credentials (ics-installer-results.md) |
| Identity/SSO, portal, files, documents | **Met (reference)** | officeunbound8 live 2026-11-25: 14/14 checks ok, SSO into portal, webmail, files, office, chat |
| Mail/calendar/contacts in documented scope | **Partial** | webmail, EAS, DAV answer. Internet mail in and out is not verified (PA-40); anti-spam and AV are not deployed (PA-41) |
| Every advertised feature verified | **Not met** | PA-50 (docs and website reconciliation) |
| Backup and restore of core components | **Partial** | lab restores verified (restore-drill-results.md). Not scheduled, not encrypted, not off-host, and no restore of a real deployment (PA-60) |
| Upgrade verified or unsafe paths blocked | **Partial** | the in-place change works (0.13.6). Failure and interruption cases are untested on real infrastructure (PA-61) |
| Mandatory automated tests passing | **Met at 9374d80** | gate0121: pytest 1874, vitest 211, e2e 463+27, portal 52, all rc=0 |
| No unexplained skips | **Met (2026-12-11)** | PA-70, skip-audit.md |
| Version metadata, SBOMs, license compliance | **Partial** | SBOMs are attached to every release bundle from 0.13.71 (sbom-<version>.tar, signed manifest key `sboms`). Counsel items are open (third-party-inventory.md) |
| Website accurate | **Owner** | paste-ready copy supplied 2026-12-11 (PA-80, docs/website/download-and-alpha.md); the owner publishes |
| Security reporting available | **Met** | SECURITY.md, private vulnerability reporting enabled on the repo |

## Issues
Severity: P0 = release blocker, P1 = operational blocker, P2 = quality, P3 = after the alpha. "Blocks" = blocks the public alpha.

| ID | Description | Sev | Component | Status | Required remediation | Verification | Blocks | Commit / evidence | Owner action |
|---|---|---|---|---|---|---|---|---|---|
| PA-01 | No public, signed, downloadable artifacts (golden image, `ou-*` debs, OCI images, manifest, SBOMs, public key) | P0 | release pipeline | **Verified 2026-12-11 (beta key)**; SBOMs attached from 0.13.71; production key open | Done: release bundle on GitHub Releases (13 files, 4.56 GB, attached once to v0.13.64 and referenced by later manifests), manifest signed with a separate labelled beta key, `ou-bundle-import` verifies signature, sizes and hashes before anything, then the channel keys again; `scripts/release-bundle.sh` attaches it per release. Open: production key (OA-7), SBOMs on the release | Done: the released one-liner on brand-new Ubuntu 24.04 machines downloaded and imported everything from GitHub (ics-installer-results.md); tampered manifests refused (test_bundle_import.py) | Partly (production key) | v0.13.65, v0.13.66; ics-installer-results.md | OA-7 key ceremony |
| PA-02 | Clean-room installs from public artifacts only (3 cycles; Ubuntu 24.04 and Debian 12; a different network) | P0 | installation | Open | Run after PA-01 | Recorded per directive §15 | Yes | — | disposable Proxmox capacity and DNS names (OA-11) |
| PA-03 | Public entry (nginx SNI map on the ICS) is hand-edited and repeated after every rebuild | P1 | gateway | **Implemented 0.13.64; live on the reference install 2026-12-11**; a rebuild through it pending | The ICS writes, validates (`nginx -t`), atomically activates and rolls back the map (ADR-0018 G1, GitHub #23) | Unit tests; reference install converted, officeunbound8 published by the helper, all 9 names answer (host-changes.md 2026-12-11 13:58). Pending: a deployment created or rebuilt end to end through it | No (helper in place) | host-changes.md | — |
| PA-10 | High findings: 4 Partial (R4-H2, R5-H2, R6-H1, R7-H3), all about signer and test-runner separation on this host; R5-H1, R5-H3, R6-H2, R7-H1, R7-H2, R7-H4 and R7-H5 Fixed on main (re-checked 2026-12-11 against SECURITY-REMEDIATION.md, `security_remediation_check.py` rc 0 in gate 0226) | P0 | signing, privsep | Partial: waits on OA-1 | Apply privsep (OA-1), then separate the signer and the test runner as the four rows describe | `scripts/security_remediation_check.py` plus each row's tests | Yes | SECURITY-REMEDIATION.md | OA-1 |
| PA-11 | Fresh independent security assessment of the integrated platform (directive §5, incl. OWASP/API, auth, disable-revokes-everywhere) | P0 | all | Open | Owner approval is needed for a reviewer agent (§25); otherwise the controller does it, slower | A new review document with findings and fixes | Yes | — | approve the reviewer agent |
| PA-12 | Disabling a user must revoke every credential: known gaps are OpenCloud app tokens resurrecting on enable, the Gromox open-session workaround, and KI-2 Keycloak offline tokens | P0 | identity lifecycle | Partial (0.13.70: chat sessions that outlive the Keycloak session are now ended by the lock; live on officeunbound8 2026-12-12: chat token refused 3 s after the lock, chat account closed on delete) | Close the gaps or document them as limitations with the exact scope | user-lifecycle acceptance script on a deployment | Yes (account takeover class) | user-lifecycle-results.md | — |
| PA-20 | Multi-tenant on shared infrastructure: network isolation (SDN) not applied or verified on real Proxmox | P0 | tenancy | **Gated experimental**; isolation built (0.13.5x: "Isolate a tenant" wizard, per-tenant VNet, firewall, verified move), not yet applied on pve06 (owner: "Prepare the node") | Gate multi-tenant mode as **experimental** (explicit opt-in); advertise single-tenant only | Test: multi mode needs an experimental acknowledgement (test_experimental.py); two disposable organisations cross-tenant test (directive §5.5) after the node is prepared | No while gated | tenant-isolation-results.md (lab 209/0) | Prepare the node (OA-8) |
| PA-30 | ActiveSync remote wipe was a plain flag on `idm.user.disable` | P0 | identity | **Done (gated)**, re-checked 2026-12-11 | Experimental and off: refused unless the host owner sets `ICS_EXPERIMENTAL=remote-wipe`; the error names the risk (a FULL wipe that can erase a personal phone); `directory.account.wipe_devices` asks only for the named devices | test_experimental.py `test_remote_wipe_is_refused`; test_agent_deprovision.py (named devices only, refusals change nothing) | No (gated) | known-limitations.md | — |
| PA-31 | Meetings and telephony catalog components (lab prototypes) | P1 | catalog | Done | Both were `experimental` (off unless the host owner opted in). Each became supported after a lab rehearsal of the ICS-rendered configuration with signed images: meetings in 0.13.20 ([meetings-results.md](meetings-results.md)), telephony in 0.13.21 ([telephony-deploy-results.md](telephony-deploy-results.md)). Both remain off by default (optional components); their limits are catalog notices | `ics/tests/test_experimental.py` | Yes (claims) | `experimental.RETIRED` | — |
| PA-40 | Internet mail (MX in and out, SPF, DKIM, DMARC, no open relay, no spoofing) not verified end to end | P1 | groupware | Open | Test on officeunbound.com (has public DNS) with a dedicated test address; open-relay and spoof tests | Recorded delivery and headers | No (documented scope) / Yes for a mail claim | — | OA-6 outbound 25 and PTR |
| PA-41 | Anti-spam and antivirus (rspamd, ClamAV) not deployed | P1 | groupware | Open | Catalog component or documented limitation | Spam and EICAR tests | Claim-dependent | — | — |
| PA-50 | README, ROADMAP, STATUS, alpha-install, known-limitations, website disagreed (STATUS said 0.10.0) | P1 | docs | **Done for the repository (2026-12-11)**; website: PA-80 | README (install, limitations), STATUS (current milestone), alpha-install (installer, artifacts, public entry), known-limitations (install section) reconciled with this tracker | `doclinks` (gate), manual review | No | README.md, STATUS.md | — |
| PA-51 | GitHub community files: CODE_OF_CONDUCT, SUPPORT, issue and PR templates, labels (alpha, installation, deployment, …) | P2 | repo | **Done 2026-12-11** | CODE_OF_CONDUCT.md, SUPPORT.md, `.github/ISSUE_TEMPLATE` (bug, installation problem, feature; blank issues off, security and install-guide links), PULL_REQUEST_TEMPLATE.md; labels `alpha`, `installation`, `deployment` created | Visible on GitHub after the release | No | CODE_OF_CONDUCT.md | Choose a dedicated conduct contact if wanted (reports use the private reporting form for now) |
| PA-60 | Backups: ICS backups are manual, unencrypted and on-host; deployment backups lack a schedule and a verified full restore | P1 | backup | Partial | Scheduled, encrypted, off-host-capable ICS backup; a deployment backup plus a restore to disposable VMs with data checks | Restore report with RPO/RTO | Yes (data-integrity gate) | restore-drill-results.md (lab) | off-host target (OA-12) |
| PA-61 | Upgrade failure paths (interrupted, failed, retry, controller restart, artifact verification failure) untested on real infrastructure | P1 | deploy | Partial | Drill on a disposable deployment | Upgrade report | Yes | upgrade-drill-results.md (lab) | — |
| PA-62 | Data disks are attached but not mounted (at creation and for components added later): component data lives on the root disk | P1 | deploy | Open: design proposed 2026-12-11 (ADR-0024), waits on 9 owner decisions | Mounting them is a data move on running deployments (officeunbound8): needs a design (mount at creation for new deployments; an approved, snapshotted migration for existing ones) and an owner decision. Until then: documented in known-limitations, size the root disk accordingly | Test plus a real change | Yes (data) | known-limitations.md, docs/adr/0024-mounting-data-disks.md | owner decision (ADR-0024 section 7) |
| PA-70 | Skip audit of all suites | P2 | tests | **Done 2026-12-11** | Counted per suite from gate 0225: pytest 0, vitest 0, portal 0 skipped; Playwright 148, all intentional (desktop-only flows not repeated on tablet/mobile; README screenshots only on request), none hiding a missing feature | skip-audit.md | No | skip-audit.md | — |
| PA-71 | Webmail calendar deep link opened an empty calendar (dashboard Calendar tile) | P1 | groupware | **Done (released 0.13.7)** | webmail 5.2-ou6 built, published and deployed with 0.13.7 | CHANGELOG 0.13.7 | No | 6ba3d6a, f236a52 | — |
| PA-72 | UI audit (portal, org admin mobile, console, files, sign-in, chat, groupware) | P2 | UI | **Done (released 0.13.7)** | Merged (console, portal, groupware) and released | CHANGELOG 0.13.7 | No | 503b2ee, f236a52 | — |
| PA-80 | Website update (download, alpha testing, progress, MSP pages) | P2 | website | **Copy ready (2026-12-11)**, owner publishes | Paste-ready Download and Alpha testing pages with an evidence table per claim: docs/website/download-and-alpha.md | Owner review | Yes (§22) | docs/website/download-and-alpha.md | publish on officeunbound.com |
| PA-81 | Optional diagnostic report with redaction (§21) | P2 | ICS | **Done 0.13.68** (tests + live) | Administration > System > Download diagnostic report: versions, health, deployment states, last failed jobs; redacted on the server, admins only, audited | test_diagreport.py seeds secrets in a failed job: none reaches the file. Live download on the reference console scanned clean (docs/status/diagnostic-report-live.md) | No | test_diagreport.py, docs/status/diagnostic-report-live.md | — |
| PA-82 | Client compatibility matrix with directive §14 levels | P2 | docs | Partial | Restructure client-compat-results.md | — | No | — | OA-9 devices and licences |
| PA-90 | Counsel items: GPL-2.0-only gromox files, trademarks, AGPL §13, ONLYOFFICE §7, fonts | P1 | legal | Open | Owner or counsel | — | Yes (license compliance) | third-party-inventory.md | OA-13 |

## Owner actions (consolidated; details and commands in `docs/admin/OWNER-ACTIONS.md`)
| ID | Action | Why | Blocks |
|---|---|---|---|
| OA-1 | Apply privilege separation: remove `NOPASSWD: ALL` from `administrator` (`ics/deploy/privsep/apply-privsep.sh`, dry-run first) | Root of the Partial Highs; least-privilege gate | Yes |
| OA-6 | Outbound TCP 25 and a PTR record for the public IP; a test mailbox at an external provider | Internet mail verification | Mail claim |
| OA-7 | Release signing-key ceremony: an offline primary key and a release subkey; publish the public key | Public signed artifacts | Yes |
| OA-8 | pve06 SDN or VLAN isolation | Multi-tenant (otherwise experimental) | No (if gated) |
| OA-9 | Outlook licence and devices for client tests | Compatibility matrix | No |
| OA-11 | Disposable capacity and DNS names for 3 clean-room cycles; a Debian 12 host | Clean-room gate | Yes |
| OA-12 | Off-host backup target (any SFTP, S3-compatible or NFS share) | Backup gate | Yes |
| OA-13 | Counsel answers (third-party-inventory.md) | License compliance | Yes |
| OA-14 | Approve one independent reviewer agent for the final security review (§25) | Independent review | Yes |

## Order of work (controller)
1. In flight: the UI-audit release (merge groupware, gate, deploy; owner authorised).
2. P0 work the controller can do without owner action:
   - PA-20 and PA-30 experimental gating; PA-31 check;
   - PA-10 re-verification against current main;
   - PA-01 bundle design and size measurement, then implementation (it ends at OA-7);
   - PA-03 gateway map;
   - PA-12 revocation gaps.
3. P1: PA-60 backups, PA-62, PA-61 drills, PA-40 once OA-6 arrives.
4. P2: docs reconciliation, community files and labels, diagnostics, skip audit, compatibility matrix.
5. Final: clean-room cycles (OA-11), independent review (OA-14), release 0.14.0 "Public Alpha" as a GitHub pre-release, website copy.
