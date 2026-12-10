# A working day with Office Unbound (employee walkthrough)

What a person at an organisation sees, from signing in to the end of the day. Every image is a real capture of the demo deployment
`northstar-demo` with the fictional company **Northstar Advisory Group**; no real person or customer appears
([capture notes](../assets/screenshots/README.md)). How-to steps: the [user guide](../user/README.md).

Office Unbound is **alpha**. The screens below run on the project's demo deployment; [known limitations](../admin/known-limitations.md)
lists what is not there yet.

## 1. Sign in once, land on the portal

One sign-in (with two-step verification) opens every app. The portal's home page gathers what needs the person today: the next meeting,
mail that needs a response, recent and shared files, and a *Get started* checklist for a new person.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/demo/portal-home-1440-dark.png">
  <img alt="Portal home for demo person Marcus Oyelaran: greeting with today's meeting and unread count, Get started checklist, desktop apps, Today, Needs your attention and Upcoming meetings" src="../assets/screenshots/demo/portal-home-1440-light.png" width="880">
</picture>

On a phone the same portal has a bottom bar for Mail, Calendar, Contacts and Files:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/demo/portal-home-390-dark.png">
  <img alt="Portal home on a phone: greeting, quick actions, Get started cards and a bottom navigation bar" src="../assets/screenshots/demo/portal-home-390-light.png" width="260">
</picture>

## 2. Mail, calendar and contacts

Mail, calendar and contacts open in the web app (grommunio-web with the Office Unbound look). Mail apps and phones connect with IMAP,
SMTP, ActiveSync, CalDAV and CardDAV; what is verified is in the [client compatibility matrix](client-compatibility.md).

| | |
|---|---|
| <img src="../screenshots/demo-0.13.16/mail-1600-light.png" alt="Webmail inbox with client project threads"> **Inbox** | <img src="../screenshots/demo-0.13.16/calendar-week-1600-light.png" alt="Calendar week view with client meetings"> **Calendar week** |
| <img src="../screenshots/demo-0.13.16/calendar-month-1600-light.png" alt="Month view beside a shared team calendar"> **A shared team calendar** | <img src="../screenshots/demo-0.13.16/contacts-1600-light.png" alt="Address book with client contacts"> **Contacts** |

<sub>Captured on release 0.13.16 at 1600x900.</sub>

## 3. Files and documents

Files (OpenCloud) keeps personal files, shares and team spaces. Word, Excel and PowerPoint files open in **Office Unbound Docs**, the
browser editor built from Collabora Online, where colleagues can edit and comment together.

| | |
|---|---|
| <img src="../screenshots/demo-0.13.16/files-shared-1600-light.png" alt="Files: folders shared with the person by two colleagues"> **Shared with me** (0.13.16) | <img src="../assets/screenshots/demo/portal-docs-1440-light.png" alt="Portal Docs page with new document, spreadsheet and presentation buttons and recent documents"> **Docs**: new and recent documents |

<img alt="A proposal document open in Office Unbound Docs with the ribbon toolbar, the text and a comment from Marcus Oyelaran" src="../assets/screenshots/demo/docs-editor-1440-light.png" width="880">

## 4. Chat, meetings and the phone

Chat is end-to-end encrypted (Element on Matrix) and opens without a second sign-in. *Meet* starts a video meeting (Jitsi); *Phone* is a
browser phone for calls between colleagues, with no outside line.

| | |
|---|---|
| <img src="../screenshots/demo-0.13.16/chat-room-1600-light.png" alt="Chat room with decrypted messages between two colleagues"> **Chat room** (0.13.16) | <img src="../assets/screenshots/demo/meet-1440-light.png" alt="Meet page: start a meeting now or join one by name or link"> **Meet** |

A new browser asks the person to confirm their chat identity once, because messages are end-to-end encrypted
([details](../admin/known-limitations.md#look-and-design-013-redesign)).

## 5. Set up devices

*Downloads* walks through one device at a time: the Windows and Mac app (developer preview), phones, mail apps and the Files desktop app.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/screenshots/demo/devices-1440-dark.png">
  <img alt="Downloads page with tabs for Windows, Mac, iPhone and iPad, Android and Linux, and numbered steps for mail and file sync" src="../assets/screenshots/demo/devices-1440-light.png" width="880">
</picture>

Next: the [administrator walkthrough](walkthrough-administrator.md) shows how this workplace was deployed and is kept running.
