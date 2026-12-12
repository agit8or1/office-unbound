# Diagnostic report: live check on the reference console (PA-81)

Release 0.13.68 (commit b090f0c9) was installed on the reference ICS on 2026-12-11 at 21:12 UTC, with a backup first
(/var/backups/office-unbound/ics/20261211T211158Z). Readiness: ready, all three checks healthy.

| Check | Result |
|---|---|
| Administration > System shows the "Diagnostic report" card and its download button | yes (live screenshot at 1440 px, signed in as an administrator) |
| `GET /api/v1/system/diagnostic-report` as an all-customers administrator | 200, `application/json`, `attachment; filename="office-unbound-diagnostics-<UTC>.json"`, `Cache-Control: no-store` |
| Contents | 16.5 kB; keys `deployments, failed_jobs, format, generated_at, host, note, report, settings, system`; 1 deployment, 20 failed jobs |
| Private keys, PVE API tokens, bearer tokens, credentials in URLs, e-mail addresses | 0 each (scanned by pattern; the values were never displayed) |
| Strings of 32+ random-looking characters | 21, located by JSON path without showing them: 20 are `failed_jobs[].id` (job UUIDs), 1 is the `report` format name |
| E-mail addresses replaced | 2 `[email]` markers |

The downloaded copy was kept in a 0600 file during the scan and shredded afterwards. Node-agent logs are not part of the report
(a deployment's Diagnostics tab reads them).

## 2026-12-12: node-agent logs (0.13.74, P2.16)

`GET /api/v1/system/diagnostic-report?deployment=officeunbound8` on the console (v0.13.74, 09873c45), as an all-customers admin:
HTTP 200, attachment, `Cache-Control: no-store`, 52037 bytes. `node_logs`: deployment officeunbound8, since 1440 minutes;
officeunbound8-files, -gateway and -mail each returned 100 lines of the `ou-agent` journal, not truncated, none unavailable.
Leak scan of `node_logs` alone: 0 long random strings, 0 e-mail addresses, 0 private keys, bearer tokens or URL credentials. Whole file:
the same 21 long-string matches as the first report (job UUIDs and the report format name). The file was shredded after the check.
