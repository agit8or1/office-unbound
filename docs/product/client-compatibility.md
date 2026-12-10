# Client compatibility

Which mail, calendar, file and browser clients work with an Office Unbound deployment, and how sure we are. Every row links to the
evidence. **Office Unbound is not Microsoft Exchange and does not claim full Exchange or Microsoft 365 compatibility**: the mail server
(gromox) speaks the Exchange protocols, but no real Outlook has been tested against it yet.

Roadmap item: P1.11 (**Implementing**). Updated 2026-12-10.

## How to read it

| Level | Meaning |
|---|---|
| **Verified on a real deployment** | Exercised against a deployment made by the ICS (the reference installation or the demo), with protocol-level or browser checks. Still alpha: one installation, no production data. |
| **Lab-tested** | Automated tests pass against a lab server build; not yet shown on a real deployment. |
| **Partial** | Some functions pass, others fail or were not run; the evidence says which. |
| **Not tested** | Expected to work from the protocol, but nobody has run it. Needs a device, a licence or the owner's hardware. |
| **Planned** | Not built yet. |

## Protocols

| Protocol | Level | What was checked | Evidence |
|---|---|---|---|
| **IMAP** (993, TLS) | **Verified on a real deployment** | Sign-in with the directory password, read the inbox, wrong password refused | [groupware-deploy-results.md](../status/groupware-deploy-results.md), [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) (A5) |
| **SMTP submission** (587 STARTTLS, 465) | **Verified on a real deployment** | Authenticated send and receive; send-as a shared mailbox from mail apps on 587 and 465 | [groupware-deploy-results.md](../status/groupware-deploy-results.md), [BETA-REPORT.md](../status/BETA-REPORT.md) |
| Internet mail (MX in and out, SPF/DKIM/DMARC) | **Not tested** end to end | Outbound internet mail is not enabled on the reference installation | [known limitations](../admin/known-limitations.md#deployments) |
| **CalDAV** | **Verified on a real deployment** | Create, read back and delete an event | [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) (A7) |
| **CardDAV** | **Verified on a real deployment** | Create, read back and delete a contact | [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) (A8) |
| **ActiveSync** (Exchange ActiveSync) | **Lab-tested** | OPTIONS, FolderSync and Sync with a scripted client in the lab; on a deployment the endpoint answers its health check. No real phone tested | [groupware-lab-results.md](../status/groupware-lab-results.md) (GW03), [groupware-deploy-results.md](../status/groupware-deploy-results.md) |
| **EWS** (Exchange Web Services) | **Partial** (lab) | Folder, item and calendar operations with raw EWS; Evolution-EWS calendar, contacts and free/busy pass; follow-up flags and some mail operations fail or are inconclusive | [groupware-lab-results.md](../status/groupware-lab-results.md) (GW02), [client-compat-results.md](../status/client-compat-results.md) (section 4) |
| **MAPI/HTTP** (Outlook's protocol) | **Lab-tested** at protocol level only | Connect and Disconnect handshake; no Outlook session | [groupware-lab-results.md](../status/groupware-lab-results.md) (GW02) |
| **Autodiscover** | **Lab-tested** | Returns the MAPI/HTTP and EWS URLs; also consumed by Evolution | [groupware-lab-results.md](../status/groupware-lab-results.md), [client-compat-results.md](../status/client-compat-results.md) |
| Mail autoconfig (Thunderbird) | **Lab-tested** | Thunderbird found the settings automatically (lab shim for the DNS name) | [client-compat-results.md](../status/client-compat-results.md) (3.3) |

## Clients

| Client | Level | Notes | Evidence |
|---|---|---|---|
| **Browser apps** (portal, webmail, Files, Docs, chat, meetings, phone) | **Verified on a real deployment** in Chromium | Other browsers not tested; chat in Microsoft Edge's enhanced security mode needs a site exception | [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md), [meetings-results.md](../status/meetings-results.md), [known limitations](../admin/known-limitations.md#look-and-design-013-redesign) |
| **Thunderbird** (IMAP, SMTP, CalDAV, CardDAV) | **Lab-tested** (automated, GUI not clicked) | Mail 12 of 13 checks pass (the failure: the lab server had no submission port; deployments have one); calendar and contacts 12 pass, invitations not exercised | [client-compat-results.md](../status/client-compat-results.md) (section 3) |
| Evolution with EWS | **Partial** (lab) | Calendar, contacts and free/busy pass; mail through EWS partly inconclusive | [client-compat-results.md](../status/client-compat-results.md) (section 4) |
| **Classic Outlook for Windows**, Outlook for Mac | **Not tested** | The targets for MAPI/HTTP and EWS; need a Windows PC or Mac with an Office licence | [client-compat-results.md](../status/client-compat-results.md) (section 6) |
| New Outlook for Windows, Outlook for iOS and Android | **Not tested** | These cannot use MAPI or EWS against a non-Microsoft server; IMAP and SMTP only | [known limitations](../admin/known-limitations.md#apps-and-clients) |
| **iPhone and Android** mail, calendar and contacts (ActiveSync, CalDAV/CardDAV) | **Not tested** on a real device | The portal's *Downloads* page gives the settings; device profiles are unsigned and untested | [known limitations](../admin/known-limitations.md#apps-and-clients) |
| Webmail on a phone | **Partial** | Works, but grommunio-web has no phone layout (needs zooming); use the phone's own apps | [known limitations](../admin/known-limitations.md#look-and-design-013-redesign) |
| **File sync**: OpenCloud desktop sync engine | **Lab-tested** | Upload, download, offline, conflict and delete with the sync engine (11 checks) | [identity-files-lab-results.md](../status/identity-files-lab-results.md) (T07) |
| File sync: Office Unbound Desktop for Windows and Mac | **Partial** | Built and smoke-tested on GitHub's Windows and macOS runners; not tested on a real PC or Mac against a deployment | [known limitations](../admin/known-limitations.md#office-unbound-desktop-windows-and-mac), [desktop-macos-results.md](../status/desktop-macos-results.md) |
| File sync on phones (OpenCloud mobile apps) | **Not tested** | | |
| Chat mobile app (Element) | **Not tested** | | [known limitations](../admin/known-limitations.md#deployments) |
| Mapped network drive (WebDAV) | **Planned** (future, P11.8) | Researching | [ROADMAP.md](../../ROADMAP.md) |

The owner-run checks still open (real Outlook, phones, the Windows and Mac apps on real machines) are listed in the
[beta report](../status/BETA-REPORT.md#owner-steps-that-move-the-score-in-order).
