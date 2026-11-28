# Demo data: Office Unbound 0.13.15 on the demo deployment (2026-11-28)

**Every image here shows demo data.** The people, the company "Northstar Advisory Group" and all content are fictional
(`ics/ics/demo/org.py`). These are real captures of the isolated demo deployment `northstar-demo` (demo.officeunbound.com, release
0.13.15: portal 0.5.5, webmail 5.2-ou7, files configuration 3, chat configuration 2), not of `officeunbound8` or any customer deployment.

- **What was captured:** Chromium headless at 1600x900, en-US, Europe/Berlin. The browser was signed in through Keycloak as a seeded person,
  using the password from the vault export (`demo-seed --export-passwords`; never printed, file deleted afterwards).
- **TLS:** verified against the demo deployment's own CA, with no certificate override.
- **Nothing injected:** no request routing and no injected CSS or scripts.
- **Light and dark:** both come from the same browser session. The browser's colour-scheme preference is switched and the page reloaded.
  No page scrolls sideways (checked by the capture script).
- **Changes made while capturing:** on each person's first webmail sign-in, the welcome dialog was completed with Appearance set to
  "System" (that person's own preference). Nothing else was changed.

| File | Person | What it shows |
|---|---|---|
| `portal-home-*` | Avery Lindqvist (Managing Partner) | Portal dashboard: app shell (bar + rail), shares needing attention, recent files, shared with me |
| `mail-*` | Avery Lindqvist | Inbox with a meeting request open (Harborview steering committee prep) |
| `calendar-week-*` | Marcus Oyelaran | Week 30 Nov - 6 Dec 2026 |
| `calendar-month-*` | Grace Abernathy | December 2026, her calendar beside the team calendar she keeps |
| `files-*` | Avery Lindqvist | My files |
| `files-shared-*` | Avery Lindqvist | Shared with me: folders from Hannah Okafor and Leah Castellano |
| `chat-home-*` | Leah Castellano | Chat home page and room list |
| `chat-room-*` | Leah Castellano | The "Project Harborview" room |

## What these captures show that still needs work (not hidden, not retouched)

1. **Calendars are sparse.** Invitations become tentative calendar entries only once the person opens the request, and the seed accepts
   few of them. So a person's week shows only the meetings they organise plus the few they have opened.
2. **The team calendar is labelled with its internal name `ou-demo-team`.** The display name "Northstar Team Calendar" that the seed sends
   is not applied (cause not yet investigated).
3. **The seeded chat rooms are not end-to-end encrypted.** Element warns about this in each room. The seed posts through the plain
   Matrix client API, which cannot encrypt, so it creates the rooms unencrypted.
4. **Chat stays light when the browser prefers dark.** Chat's configuration sets `use_system_theme: false` with the light Office Unbound
   theme as default (`ics/ics/deploy/configure.py`). The dark Office Unbound theme exists but has to be picked in Chat's settings, so the
   `chat-*-dark` images are light.
5. **Webmail's first-run dialog preselects Appearance "Light"** instead of following the browser.
6. **Contacts are empty** (the seed creates no personal contacts), so no contacts view was captured.
7. **Portal:**
   - "Needs your attention" says "Someone shared a folder with you" without the sharer's name.
   - The calendar and mail widgets stay empty until a per-user groupware reader exists.
8. **Files and Chat** do not have the app rail of `docs/design/app-shell.md` yet.
