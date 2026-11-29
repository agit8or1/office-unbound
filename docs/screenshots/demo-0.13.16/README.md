# Demo data: Office Unbound 0.13.16 on the demo deployment (2026-11-29)

**Every image here shows demo data.** The people, the company "Northstar Advisory Group" and all content are fictional
(`ics/ics/demo/org.py`). These are real captures of the isolated demo deployment `northstar-demo` (demo.officeunbound.com, release
0.13.16, deployment revision 3), not of `officeunbound8` or any customer deployment.

The capture method is the same as [demo-0.13.15](../demo-0.13.15/README.md): Chromium headless at 1600x900, signed in through
Keycloak as a seeded person, TLS verified against the demo deployment's own CA, nothing injected, and light and dark captured in one
browser session by switching the colour-scheme preference. No page scrolls sideways (checked by the capture script).

**Changes made for these captures (demo only):**
- Chat was reset and reseeded.
- Avery Lindqvist's and Leah Castellano's Chat identities were reset (approved by the owner).
- 25 end-to-end encrypted messages were posted by `ics/e2e/demo/chat-post.cjs`, signed in as the seeded people. A message counts as
  posted only once the server has it.

| File | Person | What it shows |
|---|---|---|
| `portal-home-*` | Avery Lindqvist | Portal dashboard: the sharer's name on each share, recent files, shared with me |
| `mail-*` | Avery Lindqvist | Inbox |
| `calendar-week-*` | Marcus Oyelaran | Week 30 Nov - 6 Dec 2026 with the meetings he organises and has accepted |
| `calendar-month-*` | Grace Abernathy | December 2026: her calendar beside "Northstar Team Calendar" |
| `files-*`, `files-shared-*` | Avery Lindqvist | My files; shared with me |
| `contacts-*` | Avery Lindqvist | Address book: five client contacts |
| `chat-home-*` | Leah Castellano | Chat with unread counts and the "IT help" room, messages decrypted |
| `chat-room-*` | Leah Castellano | "Project Harborview": messages from Leah and Daniel Achterberg, decrypted |

## Still open (not hidden, not retouched)
1. **Chat stays light in a dark browser** (`chat-*-dark.png` are light). Cause found: Element treats `default_theme` in config.json as an
   explicit choice, so it never reaches `use_system_theme`. Fixed on branch `chat-system-theme` (not released or deployed yet).
2. **The portal's Today and Upcoming meetings cards** still say "Not on the dashboard yet". The calendar itself has the events.
