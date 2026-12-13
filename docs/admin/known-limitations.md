# Known limitations (0.14 "Nimbus", invite-only beta)

What not to promise yet. Updated 2026-12-12 (0.14.0); each line says where it is tracked. Install steps: [Install guide](alpha-install.md).

## Beta scope (0.14.0)
The beta (owner 2026-12-12: "lets get beta launched"; ADR-0011 amendment) is invite-only and runs on one reference installation.
**Not tested for the beta, by owner decision (never claimed):**
- **Backup and restore with Proxmox Backup Server.** Backups are the owner's Proxmox/PBS job; no PBS backup or restore of a deployment
  has been run by this project. Treat VM backups as your own responsibility and test a restore before relying on it.
- **Client apps on real devices**: the Windows app (sign-in, file sync, chat), the Mac build and chat in Edge with enhanced security
  were built and tested on build machines, not on the owner's own devices (P11.10, P11.12, P11.13, P1.18).

**Not in place yet (needs the owner's Proxmox login or DNS):**
- **Network isolation between customers** (Proxmox SDN, P2.10): the wizard is built and dry-run tested, not applied on pve06. Customers'
  VMs share one network; separation is by their own sign-in, certificates and firewall rules on each VM, not by network.
- **External mail for a public domain**: the reference domain publishes "no mail" (null MX, SPF -all), so mail works inside a
  deployment and between its people, not to or from the internet, until its MX, SPF, DKIM and reverse DNS are published (OWNER-ACTIONS step 6).

## Scope of what was proven
- **One reference installation.** Everything below "works" means: run on one ICS host, one Proxmox VE node (pve06) and one public IP. One
  deployment (officeunbound8, public names) is live; the internal demo deployment northstar-demo was removed on 2026-12-10. Multi-node placement, several customers side by side on real Proxmox and
  network isolation between them (SDN) are not proven on real infrastructure (isolation is tested in the lab: [tenant-isolation-results.md](../status/tenant-isolation-results.md)).
- **No production data.** 0.x releases may change data formats and the deployment layout.

## Installing
- **Release artifacts are signed with a beta key.** Since 0.13.65 the installer downloads the release's golden image, packages and container
  images (about 4.5 GB) from GitHub; the bundle manifest is signed with the project's beta release-bundle key, which is replaced by the
  production key after the key ceremony. Tested 2026-12-11 with the released one-liner on brand-new Ubuntu 24.04 machines, downloading
  everything from GitHub ([ics-installer-results.md](../status/ics-installer-results.md)); a deployment from a console installed this
  way has not been run yet ([alpha-install.md](alpha-install.md) step 4).
- **The public entry is set up by the installer when asked** (since 0.13.69: question or `--public-entry`); proven on a lab console with
  a test deployment routed from outside. It treats the router's own address as "outside" (so hairpin traffic cannot reach the console):
  if your VPN ends on the router and the router hides VPN clients behind its own address, the console refuses them; end the VPN on
  another machine, or delete the router line from `/etc/nginx/ou-public-sni.conf` (then remove its first line so bootstrap leaves it alone).
- **Data disks are not mounted** (PA-62): each VM gets its data disks, but the components keep their data on the root disk; size the
  root disk accordingly. Mounting them on running deployments is a data move that needs a design first.
- `--tls-cert/--tls-key`, IPv6 and installation without internet access are not tested ([installing-the-ics.md](installing-the-ics.md)).

## Deployments
- **In-place upgrades** (`deployment.change`) update the node agent, the apps and their configuration, and add components or whole VMs
  (meetings, phone) to a running deployment without rebuilding it: accounts, mail and files stay. Proven on both deployments
  (officeunbound8 at revision 22, northstar-demo at revision 14, 2026-12-01). Each of the first real changes stopped once on a gap the
  test doubles did not have; every stop left the running apps working, and each gap was fixed with a regression test
  ([host-changes.md](../status/host-changes.md)). Every change takes a snapshot of each VM first (`ou-pre-change*`); those snapshots
  are not pruned automatically yet. Not yet in place: removing a component from a VM, moving one to another VM, a new golden image for
  existing VMs (the OS is patched by package updates, not replaced). Data disks of components added later are attached but, as at
  creation, not mounted.
- Branding/skin changes (0.13.1) reach a running deployment with its next change: the plan records a digest of the brand sources on
  identity, files, groupware and chat, and a different digest reconfigures those in place (no automatic push; each change is approved).
- **Certificates:** Let's Encrypt allows 5 certificates for the same set of names per week. Since 0.9.4 the ICS keeps an encrypted copy of the
  gateway's certificate and gives it back to a rebuilt gateway; verified live on 2026-11-23 (officeunbound7 rebuilt as officeunbound8: same
  certificate restored in 17 s, no new order; GitHub #24). Certificates are reused only while valid for more than 30 days. DNS-01, wildcard certificates and DNS automation are **Planned** (GitHub #25, #26).
- **Account self-service** (0.11.0): people edit their name, display name, phone and mobile and change their password from the portal
  only on deployments built with node agent 0.10.0 or later; older ones keep a read-only directory. "Forgot password?" on the sign-in
  page (P3.5, identity configuration revision 4, node agent 0.10.12) is offered only when the deployment has groupware; Keycloak sends the
  message through the deployment's own mail server (port 25, STARTTLS) to the person's own mailbox, because outbound internet mail is not
  enabled; someone with no other signed-in mail client still needs an administrator's one-time link. Not yet verified live.
- **Chat** (0.11.0) is deployed by the ICS when the layout includes it; its media and configuration are not backed up yet, Matrix ids are
  `@user:matrix.<domain>`, federation is off, no mobile app is tested.
- **Not deployed by the ICS:** mail archiving (**Planned**).
- **Telephony** (Asterisk, 0.13.21): deployed by the ICS on its own VM; verified on northstar-demo (2026-12-01): two demo people signed
  in, one called the other and audio flowed both ways ([results](../status/telephony-deploy-results.md)). **No outside line: emergency numbers (112, 911, 999) do not
  work**, and there is no PSTN trunk or number porting. Browser phone only (no desk phones or phone apps); calls ring only while the phone
  page is open. No TURN relay: callers whose network blocks UDP 10000-10200 have no audio. Voicemail is not sent by e-mail. Extensions
  are assigned automatically (1001-8999) and cannot be chosen yet. The PBX state (extensions, voicemail) is **not backed up** yet (podman volumes; backup is Planned).
- **Meetings** (Jitsi, 0.13.20): deployed by the ICS on their own VM; verified on northstar-demo (2026-12-01): two demo people
  joined one meeting from the portal with audio and video through the videobridge ([results](../status/meetings-results.md)). Meetings
  and telephony are tested with Chromium only (fake camera and microphone); no other browser and no real devices yet. Only signed-in people start meetings (through the portal's **Meet**); guests join running
  ones. One videobridge and no TURN relay: participants whose network blocks UDP 10000 cannot send audio or video. No recording,
  dial-in or breakout persistence.
- **Mail filtering** (rspamd and ClamAV, 0.13.20): spam over the reject score and viruses are refused, likely spam goes to Junk.
  There are no per-organisation thresholds or allow/block lists yet, and ClamAV needs outbound internet for its signatures
  ([mail-filter-results.md](../status/mail-filter-results.md)).
- **The mail filter uses outside lookup services** (owner decision 2026-12-06: rspamd's upstream defaults stay on). For every
  incoming message, rspamd sends fuzzy hashes of the message to `fuzzy1.rspamd.com`/`fuzzy2.rspamd.com` and looks up the sending
  address and the links in it in public DNS blocklists (Spamhaus ZEN, Mailspike, SenderScore, SpamEatingMonkey, SURBL); its maps load
  from `maps.rspamd.com`. No message body leaves the server, but these services see metadata about mail your customers receive.
  **Spamhaus' free public mirrors are for low-volume, non-commercial use only**: a commercial provider needs its own Spamhaus Data
  Query Service (DQS) agreement, and there is no console setting for a DQS key or for turning the lookups off yet.
- **Under investigation: one message was lost on a freshly deployed mail server.** The first message the new server handled was
  accepted and never reached the mailbox; later messages arrived normally, and the case did not reproduce on the demo
  ([clean-room results](../status/clean-room-beta-candidate-results.md), roadmap P1.17).
- **Group mail addresses: who may write.** A group address takes mail from people of the organisation (the default), only from the
  group's own members (from 0.13.51 with node agent 0.10.21; agent 0.10.20 checked it only on port 25, so a signed-in non-member could still write; a member must send from their own main address, not from an alternative
  address or a shared mailbox), or from anyone. Addresses set before 0.13.46 stay open to anyone until saved again. Members without a mailbox are skipped, and a group address only delivers inside the deployment's own
  domain (roadmap P4.2).
- **Send as a shared mailbox from mail apps** (Outlook with IMAP, Thunderbird, phones) works from 0.13.53 with node agent 0.10.22;
  before that only webmail could use the right. A right granted before the agent update reaches mail apps after the next send-as
  change on that deployment (grant or remove any send-as right once) (roadmap P4.2).
- **Internet mail** (MX delivery in and out, SPF/DKIM/DMARC) is not verified end to end. On a deployment, webmail, ActiveSync and
  CalDAV/CardDAV answer and pass their health checks ([groupware-deploy-results.md](../status/groupware-deploy-results.md)).

- **Passwords with symbols** (0.13.80): people's passwords set from the console or the portal's admin area may contain symbols and inner
  spaces (8-128 printable characters, no space at the start or end). A deployment whose directory VM still runs a node agent older than
  0.10.32 accepts only letters, digits, `-` and `_`; the console then refuses a password with symbols with a message to update the agent
  (Rollouts), and nothing is changed.

## Look and design (0.13 redesign)
- **One design, three upstream apps.** The portal is Office Unbound's own; webmail/calendar/contacts (grommunio-web), Files (OpenCloud),
  sign-in (Keycloak) and chat (Element) are restyled only through their supported theming hooks (colours, borders, type), never their
  layouts, dialogs or settings pages ([design-system.md](../design/design-system.md)). Upstream wording and layout show through there.
- **Chat is not end-to-end encrypted by default** (owner decision 2026-12-12: chat "should just WORK", no keys). New rooms and direct
  messages are protected in transit (TLS) and stored on the organisation's chat server, where its administrators could read them, as in
  Teams or Slack. Anyone can turn end-to-end encryption on for a room (room settings, *Encrypted*; it cannot be turned off). People in
  an encrypted room get Element's usual "Confirm your digital identity" on each new browser or computer (another signed-in device or a
  recovery key; without either, earlier encrypted messages stay unreadable there); everyone else sees no key prompt
  (element-web 1.12.35-ou3). Rooms that were encrypted before 0.13.82 stay encrypted. Sign-in needs no second password.
- **Light/dark is per app.** The portal's Appearance switch does not reach the apps; webmail, Files and chat each keep their own choice.
  Until a user chooses, Files and (from webmail 5.2-ou5) webmail follow the browser like the portal; chat always opens light, its dark
  theme is under Settings, Appearance. Seen live on officeunbound8 (2026-11-25); a person who already chose
  Light or Dark in webmail keeps that choice (choose System to follow the browser).
- **Chat in a browser that lacks a feature Element needs** (seen in Microsoft Edge, in the chat window and in the portal's chat bubble,
  as "Office Unbound Chat does not support this browser"). Since 0.13.28 a check runs before chat and names the missing feature, with
  steps for Edge, and "Open chat anyway". The usual cause in Edge is "Enhance your security on the web", which switches off JavaScript's
  JIT compiler for sites it treats as unfamiliar; without the JIT, Chromium has no WebAssembly (reproduced 2026-12-01: `Browser missing
  feature: wasm`), and chat's encryption runs in WebAssembly. Microsoft documents a WebAssembly interpreter in that mode on x64 Windows,
  so on some Edge versions another feature may be the cause: the check reports which one (gateway access log, `/ou/browser-check`).
  Fix per person: Edge Settings, Privacy, search, and services, Security, Enhance your security on the web, Exceptions, add your
  domain (for example `example.com`, which covers chat, sign-in and the portal). Fix for a managed fleet: the Edge policy
  `EnhanceSecurityModeBypassListDomains` with your domain. Roadmap P1.18.
- **Adding chat to a deployment with a public certificate needs the certificate issued again** (gateway.certificates.issue, staging then
  production): until then chat, matrix and mas are served with the deployment certificate and browsers warn. The in-place change does not
  do it by itself (officeunbound8, issued again by hand 2026-11-25); since 0.13.19 the console's Overview lists the names the certificate
  does not cover under Needs attention, with a link to Network and domains.
- **The dashboard** reads the person's calendar and the mail needing attention through the webmail reader (0.13.18, ADR-0023); a Join
  button appears only for links to known meeting services or the organisation's own domain (0.13.19). Notifications in the bell are the
  Files ones only. No tasks or notes app exists, so none is shown.
- **Webmail on phones:** grommunio-web 5.2 has no phone layout (its page sets no viewport), so a phone shows the desktop layout scaled
  down. There is no sideways scrolling, but it needs zooming. Use the phone's own mail, calendar and contacts apps (ActiveSync,
  CalDAV/CardDAV; portal **Devices**). Changing the webmail's measured layout is not done: ExtJS measures its panels itself.
- The calendar toolbar does not mark the chosen view (upstream's view buttons carry no pressed state); the date range shows it. In dark
  mode the day and week grid keeps upstream's inverted calendar colours (neutral grey, not the suite navy). Contacts' empty columns are
  hidden per person through the column chooser.
- Files (OpenCloud): text-file thumbnails stay white in dark mode; the phone search placeholder is cut short at 768 px; disabled buttons
  keep upstream's style.
- Portal menus close by a click outside them or a second click (0.13.19), not by Escape (the portal
  ships no script, by its content security policy).
- Since 0.13.7 a changed sign-in skin restarts Keycloak during the change that brings it (about a minute without sign-in), and the skin's
  file name follows its content, so no cache serves the old one.
- Chat's dark accent: white text on its accent buttons is 3:1 (large-text level, not 4.5:1), the accent as text on menus about 4.3:1.

## Apps and clients
- Webmail is grommunio-web with the Office Unbound look; the upstream name can still appear where the skin does not reach (texts inside
  dialogs are not rewritten).
- New Outlook for Windows and Outlook mobile cannot use MAPI/EWS against a non-Microsoft server (IMAP/SMTP only). Classic Outlook and Outlook for
  Mac are the targets, but **no real Outlook, phone or Apple client has been tested**; Thunderbird and Evolution were tested automatically
  ([client-compat-results.md](../status/client-compat-results.md)).
- Device onboarding profiles are unsigned and untested on real devices.
- Mail migration: the assessment has never run against a real Microsoft 365 or Google tenant, and the IMAP mover is lab-proven for one
  mailbox, with no calendar, contact or file migration ([migration.md](migration.md)).

## Office Unbound Desktop (Windows and Mac)
- A developer preview (0.1.0-alpha.3): sign-in, a background agent, file sync with the bundled OpenCloud sync engine 4.0.0, and a basic chat
  view. Windows: GitHub pre-release `desktop-v0.1.0-alpha.3`, **unsigned** (SmartScreen warns). Mac (macOS 13.3 or later, Apple silicon and
  Intel): pre-release `desktop-v0.1.0-alpha.3-macos`, **not signed with a Developer ID and not notarized** (the user allows it once under
  Privacy & Security). Both are offered from the portal's dashboard and *Set up devices* page (0.13.32). Built and smoke-tested on GitHub's
  Windows and macOS runners only: **not yet tested on a real Windows PC or Mac against a deployment**. No Files On-Demand, no Linux build.

## Operations
- The reference installation runs with one administrator (`ICS_APPROVAL_MODE=single_admin`, [ADR-0017](../adr/0017-single-admin-approval-mode.md)); the
  two-person rule is covered by automated tests.
- **Deployment backups are done with Proxmox Backup Server (PBS), outside the ICS** (owner decision 2026-12-02); the ICS neither schedules
  nor checks them, and no PBS restore of a deployment has been recorded yet.
- ICS controller backups (`ics-backup.sh`) are taken by hand before each change; they are not yet scheduled, encrypted or copied off the host
  ([backup-and-restore.md](backup-and-restore.md)). No HA controller; a warm standby with operator-triggered promotion exists and is lab-proven
  ([ics-recovery-and-standby.md](ics-recovery-and-standby.md)).
- Pushover and SMS alert channels cannot be enabled (ADR-0007); the webhook channel is tested locally only.
- No mailbox purge or export action; revocation gaps are listed in [users-and-access.md](users-and-access.md).
- **ActiveSync remote wipe is experimental and off** (since 0.14: refused unless `ICS_EXPERIMENTAL=remote-wipe`). **It is not device management.** `idm.user.disable` with `wipe_devices` asks **every** ActiveSync device of the user for a
  full remote wipe, `directory.account.wipe_devices` (People > Devices, node agent 0.10.12) the named devices; depending on the phone's mail app that can erase the whole phone, including a personally owned one. It was tested only with a
  scripted client (no real phone), the device's acknowledgement is not proof of erasure, an offline device never receives it, and in
  `single_admin` mode the administrator approves it alone. Use it only on company-owned devices you intend to erase
  ([lifecycle-gaps-results.md](../status/lifecycle-gaps-results.md); planned replacement: [mobile-remote-wipe-security.md](../requirements/mobile-remote-wipe-security.md)).

## Security
- No Critical or High findings are open: the last four Highs (R4-H2, R5-H2, R6-H1, R7-H3) are fixed since the privilege separation OA-1
  was applied on the reference ICS host on 2026-12-13 (no independent review of the applied separation yet). Medium and Low items remain; the full list with evidence is [SECURITY-REMEDIATION.md](../status/SECURITY-REMEDIATION.md).
- Legal review items (GPL-2.0-only gromox files, trademarks, AGPL section 13, fonts) are open: [third-party-inventory.md](../status/third-party-inventory.md).
