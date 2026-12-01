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
- A12 (content survives a service restart): see the section below (PASS on 2026-12-01 with node agent 0.10.10). Before that, the deployed nodes had no restart action (`runbook.execute` 422), finding P1.2.
- Real clients (Outlook, phones, desktop sync on Windows), MAPI/HTTP, EWS and ActiveSync on a real deployment (P1.11, owner scope).
- Internet mail in and out; other browsers than Chromium.
- The two test documents stayed locked by the editor for a few minutes after closing (delete answered 423); both were removed ten minutes later.

## A12: a document survives a restart of the editor (2026-12-01, node agent 0.10.10)

northstar-demo revision 16 (in-place change job 20302cda: agent 0.10.9 → 0.10.10 on all five VMs; every node then offered
`podman.restart_unit`). As Marcus Oyelaran, headless Chromium, verified TLS:

| Time (UTC) | Step | Result |
|---|---|---|
| 19:07:22–19:08:08 | New `.docx` through Files' app provider, opened in Office Unbound Docs, text `Live check 1796152042271` typed, saved | saved, 5036 bytes |
| 19:08:16 | `runbook.execute` `podman.restart_unit` unit `ou-office-collabora` on the Files VM (node e998c2c1), plan 35822148 (low risk, auto-approved), job 12ad0319 | **succeeded** 19:08:18 → 19:08:29: agent returncode 0, unit `active/running` |
| 19:08:37 | Editor log (read-only diagnostics, `guest.journal`) | fresh start: `coolforkit version details: 26.04.6.1`, `Init vcl` under a new process |
| 19:17:35–19:17:56 | Same document reopened in the editor and fetched | editor opened it; the saved `word/document.xml` contains `Live check 1796152042271` |

**PASS.** No monitoring incident opened (the restart was shorter than the checks' failure threshold). The test document was deleted
afterwards (204). Observation, not judged here: after the restart the editor logs "Failed to stat or chown 65534:65534 /opt/ou-docs" from
its spare worker processes about every 31 s; documents open and save normally. Whether these lines also appeared before the restart is
not visible (the diagnostics read is capped at the newest lines).

