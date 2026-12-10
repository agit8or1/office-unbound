# The workplace apps

Office Unbound does not write its own mail server, file server or office suite. It takes established open-source projects, builds the
ones it ships from source where it can, and adds what a business needs around them: one sign-in, one portal, one look, and a control
server that deploys, upgrades, monitors and repairs them for every organisation. The goal is to replace dependence on subscription
suites for the everyday work, **not** to claim feature parity with Microsoft 365 or Google Workspace.

Status words follow [ADR-0000](../adr/0000-status-values.md). **Alpha** here means "runs on the project's reference installation and the
demo deployment"; it is not production support.

## What people get

| App | Built on | What Office Unbound adds | Status | Evidence |
|---|---|---|---|---|
| **Portal**: one start page, today's meetings, mail needing attention, recent files and shares, app launcher | Office Unbound's own portal | Written by the project | **Alpha** (P3.2) | [portal-results.md](../status/portal-results.md), [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) |
| **Mail, calendar, contacts, tasks** in the browser and in mail apps | gromox and grommunio-web, grommunio-sync (ActiveSync), grommunio-dav (CalDAV/CardDAV), Postfix | Own source build with no user cap, directory integration, Office Unbound look, deployed and upgraded by the ICS | Mail on a real deployment: **Alpha**; full protocol set: **Integrated in lab** (P1.3) | [groupware-deploy-results.md](../status/groupware-deploy-results.md), [groupware-lab-results.md](../status/groupware-lab-results.md) |
| **Spam and virus filtering** for incoming mail | rspamd, ClamAV | Deployed with mail; uses outside lookup services by default ([limitations](../admin/known-limitations.md#deployments)) | **Alpha** (P1.16) | [mail-filter-results.md](../status/mail-filter-results.md) |
| **Files**: sync, sharing, versions, spaces | OpenCloud | Single sign-on, Office Unbound look, editor integration, deployed by the ICS | **Integrated in lab** (P1.5); used live on the demo | [identity-files-lab-results.md](../status/identity-files-lab-results.md), [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) |
| **Documents**: Word, Excel and PowerPoint files edited in the browser, together | Collabora Online, built from source and rebranded as Office Unbound Docs | Own build without connection caps; opens from Files and the portal | **Alpha** (P1.6, P1.7) | [docengine-build-results.md](../status/docengine-build-results.md), [live-acceptance-demo-results.md](../status/live-acceptance-demo-results.md) |
| **Chat**: end-to-end encrypted team chat | Matrix Synapse, Matrix Authentication Service, Element | One sign-in from the portal, deployed by the ICS; federation off | **Alpha** (P6.2); single sign-on **Tested** (P6.4) | [collaboration-lab-results.md](../status/collaboration-lab-results.md), `ics/tests/test_deploy_chat.py` |
| **Meetings**: video meetings from the portal's Meet | Jitsi Meet | Sign-in-issued meeting tokens, deployed on its own VM | **Alpha** (P6.2): two demo people met with audio and video, Chromium only | [meetings-results.md](../status/meetings-results.md) |
| **Telephony**: browser phone between colleagues | Asterisk | Deployed on its own VM, extensions assigned automatically | **Alpha** (P6.3): one internal call verified; **no outside line, no emergency calls** | [telephony-deploy-results.md](../status/telephony-deploy-results.md) |
| **One sign-in** with two-step verification for every app | Keycloak with OpenLDAP | One directory for all apps; people edit their profile and password from the portal | **Alpha** (P1.4, P3.5) | [groupware-ldap-results.md](../status/groupware-ldap-results.md), [self-service-account-results.md](../status/self-service-account-results.md) |
| **Desktop app** for Windows and Mac: sign-in, file sync, chat | Tauri app with the OpenCloud sync engine | Written by the project | Windows **Implementing** (P11.10, P11.12); Mac build **Tested** on CI runners (P11.13). Developer preview, unsigned, not yet tested on a real PC or Mac | [desktop-macos-results.md](../status/desktop-macos-results.md), [known limitations](../admin/known-limitations.md#office-unbound-desktop-windows-and-mac) |
| **Migration** from Microsoft 365 and Google Workspace | Office Unbound Migration Center | Assessment and an IMAP mail mover | Assessment **Implementing** (P7.1); mover **Integrated in lab** (P7.2), one mailbox, no calendar, contact or file migration | [migration](../admin/migration.md), [migration-engine-results.md](../status/migration-engine-results.md) |

The portal links mail apps, phones and desktop sync to the right settings (*Downloads*). Which clients are verified is in the
[client compatibility matrix](client-compatibility.md).

| | |
|---|---|
| <img src="../assets/screenshots/demo/portal-docs-1440-light.png" alt="Docs page of the portal: new document, spreadsheet and presentation buttons and a list of recent documents"> **Docs in the portal**: new documents and recent files. | <img src="../assets/screenshots/demo/docs-editor-1440-light.png" alt="A proposal document open in Office Unbound Docs, the browser editor, with a comment beside the text"> **Office Unbound Docs** (Collabora Online): editing a .docx with a comment. |
| <img src="../screenshots/demo-0.13.16/mail-1600-light.png" alt="Webmail inbox of a demo person with client project mail"> **Mail** (grommunio-web with the Office Unbound look). | <img src="../screenshots/demo-0.13.16/chat-room-1600-light.png" alt="Chat room with decrypted messages between two demo colleagues"> **Chat** (Element), end-to-end encrypted. |

Fictional demo data, real captures ([capture notes](../assets/screenshots/README.md)).

## What Office Unbound adds by integration

- **One directory, one sign-in.** People are created once; every app takes them from the same directory, and locking or deleting a
  person ends their sessions across the services (an open IMAP session ended in about 4 seconds on the demo:
  [beta report](../status/BETA-REPORT.md)).
- **One look.** The portal is the project's own; webmail, Files, sign-in and chat are restyled only through their supported theming hooks,
  so upstream layouts still show through ([design system](../design/design-system.md)).
- **Deployment and central operation.** The [ICS](infrastructure-control-server.md) deploys each organisation's apps onto its own virtual
  machines, keeps certificates, rolls out upgrades in place and watches every service.

## Not there yet

No mail archiving, no recording or dial-in for meetings, no outside phone line, no tested mobile chat app, and no real Outlook or phone
tested against the server. The full list: [known limitations](../admin/known-limitations.md).
