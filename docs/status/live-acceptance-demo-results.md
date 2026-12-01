# Live acceptance checks on a real deployment: northstar-demo (2026-12-01)

Status vocabulary: ADR-0000. Executed from the ICS against the ICS-deployed `northstar-demo` (5 VMs on pve06, internal names under
`demo.officeunbound.com`, deployment CA) as demo person Marcus Oyelaran, whose password came from the ICS vault into a 0600 scratch file
(never printed, shredded afterwards). TLS was verified against the demo CA throughout (Python `ssl` with the CA file; Chromium with a
throwaway NSS store that trusts only that CA). Chromium only.

| Acceptance | Check | Result |
|---|---|---|
| A4 portal | sign in at `app.` through Keycloak | **PASS**: portal home "Home · demo.officeunbound.com", chat bubble present |
| A3/P1.4 single sign-on | open `cloud.` after the portal sign-in | **PASS**: Files opened the personal space without asking for a password again |
| A5 mail | IMAPS sign-in, read INBOX | **PASS**: 19 messages; the filter check's ordinary message had arrived |
| A6 send and receive | authenticated submission and IMAP (also beta-rc1, `clean-room-beta-candidate-results.md`) | **PASS** |
| A7 calendar | CalDAV on `mail.`/dav: create an event, read it back, delete it | **PASS**: PUT 201, GET 200 with the content, DELETE 204, GET 404 |
| A8 contacts | CardDAV: create a contact, read it back, delete it | **PASS**: PUT 201, GET 200 with the content, DELETE 204, GET 404 |
| P1.5 files | Files API with the web app's own token: upload, download, delete | **PASS**: PUT 201, GET 200 with identical content, DELETE 204, GET 404 |
| A9 create a document | Files app provider `/app/new` (.docx) | **PASS**: 200, file id returned |
| A10 edit and save | open in Office Unbound Docs (`office.`, `cool.html`), type a unique line, save | **PASS** |
| A11 close and reopen | close the editor, open again, then download the file | **PASS**: the saved `.docx` contains the typed line (`word/document.xml`) |
| P1.16 mail filter | see `mail-filter-results.md` | **PASS** |

## Not claimed
- A12 (content survives a service restart) was not repeated on this deployment: the deployed nodes do not allowlist the `service.restart` runbook for any unit (`runbook.execute` answered 422 "not on that node's agent allowlist"), so a restart through the ICS is not possible there yet (P1.2).
- Real clients (Outlook, phones, desktop sync on Windows), MAPI/HTTP, EWS and ActiveSync on a real deployment (P1.11, owner scope).
- Internet mail in and out; other browsers than Chromium.
- The two test documents stayed locked by the editor for a few minutes after closing (delete answered 423); both were removed ten minutes later.
