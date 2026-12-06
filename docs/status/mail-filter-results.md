# Incoming-mail filtering: rspamd + ClamAV (agent 0.10.6, groupware configuration 4)

Status: **alpha** (2026-12-01): deployed by the ICS on officeunbound8 and northstar-demo (in-place change, groupware configuration 4) and checked live on the demo, below.

## What it does

- rspamd runs as the **first Postfix milter** on `127.0.0.1:11332`, OpenDKIM second; mail Postfix makes itself is only signed.
- Actions: **reject at 15** (a certain spam is refused during the SMTP dialogue: the sender gets the bounce, nobody's mailbox does),
  **add_header at 6** (`X-Spam: Yes`, filed into **Junk** by gromox `lda_junk_rules=X-Spam=Yes`), **no greylisting** (a first mail is
  never delayed). Bayes and history in the VM's local Redis, database 2.
- ClamAV scans attachments through rspamd's antivirus module; a virus is refused. `clamd` starts when `freshclam` has downloaded its
  signatures (`ou-clamd-start.path`), so a fresh VM never fails its configuration while the first download runs.
- `milter_default_action=accept`: if rspamd or clamd is down, mail flows unfiltered rather than stopping.
- The ICS turns antivirus on when the mail VM has at least 3 GB of memory (`configure.ANTIVIRUS_MIN_MEMORY_MB`); smaller VMs get rspamd only.
- Sent only to agents that report `cfg.gromox` feature `mail_filter` (older agents keep working without it).

## Lab evidence (ou-cfg1, Ubuntu 24.04, the catalog's pinned packages: rspamd 3.8.1-1ubuntu3, ClamAV 1.5.4+dfsg-0ubuntu0.24.04.1)

The agent's own `_filter` and `_milters` code was run against the real packages:

| Check | Result |
|---|---|
| `rspamadm configtest` on the generated `local.d` | `syntax OK` |
| Listeners | rspamd 127.0.0.1:11332 (milter) and 127.0.0.1:11334 (controller) only |
| clamd starts by itself after the first signature download | yes (path unit), within the freshclam run |
| GTUBE through Postfix port 25 | `554 5.7.1 Gtube pattern` |
| EICAR as a base64 PDF attachment through Postfix | `554 5.7.1 clamav: virus found: "Eicar-Test-Signature"` (rspamd score 4.4: refused by the virus verdict alone) |
| Ordinary message through Postfix | accepted |
| OpenDKIM milter not running on the lab machine | mail still accepted (`milter_default_action=accept`) |
| clamd memory | 996 MB RSS with the 2026-11-30 signatures |

The lab machine was restored afterwards (packages purged, milters cleared).

Unit tests: `ics/tests/test_mail_filter.py` (schema, feature gating, memory rule, generated files, milter order, Junk rule, catalog pins).

## Limitations

- **Junk filing** (score 6–15) is covered by unit tests and gromox's documented `lda_junk_rules`; a live message in that band has not
  been delivered yet.
- `freshclam` downloads from `database.clamav.net` and rspamd queries public DNS blocklists: guests need outbound internet (true on the
  current bridge; a customer VNet without internet needs a signature mirror, not built).
- No per-organisation thresholds or allow/block lists in the console yet; quarantine is the person's Junk folder.

## Outside lookups (P1.19, owner decision 2026-12-06: on, documented)
The ICS writes only `actions`, `greylist`, `redis` and `antivirus` into `/etc/rspamd/local.d`, so rspamd 3.8.1's upstream modules stay
as shipped: `fuzzy_check` (hashes of each incoming message to `fuzzy1/2.rspamd.com`), `rbl` (Spamhaus ZEN, Mailspike, SenderScore,
SpamEatingMonkey, SURBL) and maps from `maps.rspamd.com`. The owner chose to keep them on for the best spam detection and to state
them in [known-limitations.md](../admin/known-limitations.md). Spamhaus' free mirrors are for low-volume, non-commercial use; a
commercial operator needs its own DQS agreement. Not built: a console switch to turn the lookups off or to enter a DQS key. The list
above is read from the upstream configuration of the pinned version, not from a running mail VM.

## Live check on a real deployment (2026-12-01, northstar-demo)
From the ICS to `mail.demo.officeunbound.com:25` with STARTTLS (demo CA verified), recipient a demo person, sender `filter-check@example.org`:

| Message | Result |
|---|---|
| GTUBE in the body | refused `554 5.7.1 Gtube pattern` |
| EICAR as an attachment | refused `554 5.7.1 clamav: virus found: "Eicar-Test-Signature"` |
| ordinary text message | accepted (`[OU-TEST]` subject, left in the demo person's inbox) |

Not claimed: the Junk band (score 6-15) live; mail from the internet (P1.17 and internet mail are separate items).
