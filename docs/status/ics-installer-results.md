# ICS installer (`ics/deploy/bootstrap.sh`) - lab results, 2026-11-15 (agent V)

Machines: `ou-icsinst1` (192.168.186.137) and `ou-icsinst2` (192.168.186.34), clones of `ou-base-noble` (Ubuntu 24.04), zone oulab, `PrivateUsers=pick`, `MemoryMax=1500M`.
Nothing was run against the production ICS on this host. Commands are in [installing-the-ics.md](../admin/installing-the-ics.md#bootstrap-single-command-fresh-ubuntu-2404).
Run from the host with `systemd-run -M <machine> --wait -P --pipe`; source tree copied into `/root/src/ics` of the machine (owner = the machine's shifted root uid).

| # | Test | Result (executed) |
|---|---|---|
| 1 | Fresh install on icsinst1: `--listen-ip 192.168.186.137 --allow-cidr 192.168.186.0/24 --hostname ics1.ou-lab.internal --admin alice` | rc 0 on the first run. Packages, user, keys, roles, DB, CA + cert, nft table, nginx, migrations, units all created. `curl --cacert ca.crt https://<ip>/readyz` and `--resolve ics1.ou-lab.internal` -> 200 `{"ready":true,...}`; without the CA curl refuses (000). CA constraints as requested (IP, 127.0.0.1, localhost, hostname), `CA:TRUE, pathlen:0`, 5 y. Token printed last; `client.py` (python, pyotp, TLS verified against the generated CA): enroll + confirm TOTP + login -> `login ok: alice admin`, cookie `__Host-ics_session`. Modes/owners as the lab host (keys `root:ics 640`, `ics-migrate.env root:root 600`, `tls/*.key 600`, dir `711`/`700`) |
| 2 | Re-run, same arguments | `changes this run: none`. Snapshot (sha256 + mode + owner of `/etc/office-unbound`, `/opt/office-unbound` code, units, nginx site/links, `/var/lib/office-unbound`; venv file list hash; `pg_authid` role hashes; MainPID/start of ics, nginx, postgres, ics-admin-fw; `nft list table` hash; 493 lines) before vs after: **identical** (done on a first run, and again on a final purge + fresh install with HEAD). A run after editing the installer (new code) reports only `ICS release ... installed` and the next run is `none` again |
| 3 | Upgrade: purge, install commit `8cade08` (parent of the identity-lifecycle commit; Alembic head 0003, 20 tables, 9 audit rows) with HEAD's bootstrap overlaid, enroll alice, then run bootstrap from HEAD | Head `0003` -> `0006b`, 29 tables, only the `ICS release` change reported; user and password+TOTP still log in; CA/cert unchanged; `verify-chain` ok (11 rows). Admin not re-issued (`account 'alice' already exists`) |
| 4 | Restore drill: `ics-backup.sh` run **inside** icsinst1 (needed the tar list made tolerant of absent optional files for `--skip-tls`); archive copied to icsinst2; `ics-restore-inner.sh` (what `ics-restore.sh` runs after cloning) | MANIFEST archive sha256 matched; restore rc 0; passive (`ICS_WORKER_ENABLED=false`, `ICS_MONITOR_ENABLED=false`), readyz 503 only on worker (expected). `verify-chain` ok, checked 12, **head == MANIFEST audit_head_hash**; head `0006b`, 1 user. alice logged in with her original password + TOTP (vault + audit key proven; chain extends to 13, ok). Then `bootstrap.sh --skip-tls` on the restored host adopted it: kept keys/DB/passive env, installed code, accepted the passive readyz; second run `none` |
| 5 | Key safety (icsinst1) | truncated audit.key -> refused (10 < 32 bytes); vault.key missing with data in DB -> refused; symlinked signing key -> refused; mode 0666 on a key -> repaired to `root:ics 640` content untouched; key hashes identical before/after all attempts. "Unreadable" is enforced by a `head -c1` as root and as user `ics` (not separately simulated) |
| 6 | Argument safety | `0.0.0.0/0`, missing `--allow-cidr`, `--listen-ip` not on the host, a hostname outside the existing CA's name constraints -> each refused with an explanation, nothing changed |
| 7 | Uninstall / purge | `--uninstall`: ics, ics-migrate, ics-admin-fw, units, nginx site, nft table, `/opt` gone; keys, tls, env files, DB (1 user) kept, key/CA hashes identical; reinstall restored service and alice logged in with the same credentials. `--purge` with wrong answer -> aborted, nothing changed; with `purge ou-icsinst1` -> DB, roles, `/etc/office-unbound`, user removed |

## nspawn quirks hit
- New machines failed to boot: `Failed to create control group inotify object: Too many open files` (host `fs.inotify.max_user_instances=128` exhausted by the other lab machines + agents). Raised at runtime to 512 (`sysctl -w`, **not persistent**; see host-changes).
- `machinectl start` returns before the machine is usable; `systemd-run -M` says "Host is down" until boot finishes (poll). Clones keep hostname `ou-base`: set it with `hostnamectl` and fix `/etc/hosts`.
- `PrivateUsers=pick`: files placed from the host must be chowned to the machine's shifted root uid (stat of `<machine>/root`), else the machine sees them as nobody.
- nftables works inside a zone-networked machine (CAP_NET_ADMIN is granted with private networking): `ics-admin-fw` loaded without `--skip-firewall`.
- No `policy-rc.d` in the base image; the installer adds a temporary one so nginx never listens on :80 with the default site.
- Single-use TOTP: logging in right after enrolling with the same 30 s code is rejected, and repeated retries hit the login throttle (429; cleared with `ics.cli unlock`). The test client waits for the next step.

## Limits / not proven
- Package "pinning" is by Ubuntu release and package major version; exact versions are printed and not frozen (no apt snapshot). Python deps are hash-pinned.
- Not exercised: `--tls-cert/--tls-key`, certificate renewal near expiry, a connection from a source outside `--allow-cidr` (the nft/nginx rules are generated from the same list as on the lab host but not attacked from a denied address), IPv6, a never-before-seen apt mirror outage.
- The restore drill used the existing passive restore (`ics-restore-inner.sh`); cut-over of the front end onto the restored host (new IP => new CA) is still the manual runbook step. A restored host whose IP differs from the CA's constraints makes `bootstrap.sh` refuse (by design: a name-constrained CA cannot be widened).
- First fresh run took ~2 min on this host (apt + pip dominate). Evidence logs were kept in the agent scratchpad, not in the repo.

## Copy-paste installer on fresh machines (2026-12-11)

Root `install.sh` (P2.14), first real runs. Machines: `ou-inst-n` (clone of `ou-base-noble`, Ubuntu 24.04) and `ou-inst-d` (clone of
`ou-base-bookworm`, Debian 12), zone oulab (internet only, no private addresses), `PrivateUsers=pick`, MemoryMax 3G. Run as root through
`systemd-run -M <machine> --wait -P` (no terminal, like `curl ... | sudo bash` from a script). Release installed: v0.13.63 from GitHub.

| # | Test | Result (executed) |
|---|---|---|
| 1 | Ubuntu: `curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh \| bash -s -- --yes` (v0.13.63 script) | git installed, newest tag v0.13.63 picked, then **rc 1**: `missing: --admin USER`. Run as root there is no `SUDO_USER`, so `--yes` had no admin default. **Fixed:** the default is the sudo user, else `admin` |
| 2 | Ubuntu: fixed script, `--yes` | rc 0. Packages, keys, DB, CA + certificate, firewall, nginx, admin `admin` with token. `curl --cacert ca.crt https://192.168.186.234/readyz`: ready, database/worker/audit chain ok; `/ui/` 200 |
| 3 | Debian 12, same, as root without sudo | rc 0, same changes. `readyz` ready, all checks ok |
| 4 | Debian: enroll the first administrator with the printed token (`/auth/enroll`, `/auth/enroll/confirm` with a TOTP code), then `/auth/login` | 200 / 200 / 200, role admin (script inside the machine; token, password and TOTP secret never printed) |
| 5 | Ubuntu: run the one-liner again on the installed host | `version 0.13.63 is already installed; nothing to do`, rc 0 |
| 6 | Ubuntu: changed `bootstrap.sh` re-run with `--admin owner2 --single-admin` | changes: `ICS_APPROVAL_MODE=single_admin` written, ics restarted, admin owner2 created; the summary ends with three sign-in steps and the link `https://ou-inst-n/ui/#/enroll?user=owner2` (the page pre-fills the name; the token never goes in a URL) |
| 7 | The questions on a terminal (pseudo-terminal through `script`, `--dry-run`, answers: Enter x3, `owner`, `yes`) | defaults offered for address, network, host name and admin; the plan ends `--admin owner --single-admin`. Default answer to "only administrator?" is no |

Found and fixed by these runs: the root-run admin default (1); the closing message described API calls instead of how to sign in (now
numbered steps with the certificate command and the enrollment link); the single-admin choice needed a hand edit of `ics.env` (now a
question in the installer, default **no**, and `--single-admin`). Not yet run: an upgrade from one release tag to the next through the
one-liner (needs the next release), and an interactive install end to end (the questions were checked with --dry-run, row 7).

## Signed release bundle on a fresh console (2026-12-11)

PA-01 / P2.15 (owner 2026-12-11: "yes, use a beta key"). Bundle built on the reference ICS from its live artifact service
(`blueprints/build/bundle/make-bundle.py --version 0.13.64`): 13 files, 4.56 GB (golden image 178 MB, apt repository 1.69 GB, 11 container
images 147-560 MB each). Manifest `ou-release-0.13.64.json` signed with the beta bundle key (`ou-bundle-sign`, fingerprint
`87c8bf934a173c8846dc3e1a2b6811519274a1a545d7d8e55ef8d62c2f343193`); verified with the committed public key, a tampered copy refused.

| # | Test (lab machine `ou-inst-d`, Debian 12, the fresh install above) | Result (executed) |
|---|---|---|
| 1 | `bootstrap.sh ... --artifacts-listen-ip 192.168.186.211 --artifacts-channel-key dev=<tree>/blueprints/build/keys/ou-release-dev.pub.asc --artifacts-image-key dev=<tree>/.../ou-image-dev.pub.pem` | rc 0: artifact service on :8446, `OU_ARTIFACT_*` written |
| 2 | `ou-bundle-import 0.13.64 --from <dir>` (files copied into the machine instead of downloaded) | signature ok, all 13 files match, apt and 11 images published through `ou-artifact-publish` (its own channel-key and cosign checks), golden release copied, golden trust settings written, ics restarted; rc 0 |
| 3 | From the machine: `InRelease` and the office image manifest over HTTPS (artifact CA) | 200 / 200 |
| 4 | The console's own golden check (`golden.verify_release` with the trust from `load_settings()`) | `ou-golden-ubuntu-24.04-20261123.qcow2` verifies (signature, hashes, boot-test attestation) |

Not yet: the download from GitHub (the files are uploaded with the release that carries the importer), a golden-image import into Proxmox
and a deployment from a console installed this way (needs disposable Proxmox capacity: PA-02).

## The public one-liner end to end, downloading from GitHub (2026-12-11)

Release v0.13.65 (manifest signed with the beta key, attached to v0.13.65; its 13 files are the identical ones attached to v0.13.64, 4.56 GB,
uploaded once). Lab machine `ou-inst-f`: a new clone of `ou-base-noble` (fresh Ubuntu 24.04, nothing installed), commands run as root
under `umask 077` (as on hardened hosts), output kept in a 0600 log inside the machine (it holds the enrollment token) and shredded afterwards.

| # | Test | Result (executed) |
|---|---|---|
| 1 | `curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh \| bash -s -- --yes --listen-ip 192.168.186.92 --allow-cidr 192.168.186.0/24 --hostname ou-inst-f.lab --admin admin` | **failed**, rc 1: `bootstrap: ERROR: /readyz did not become ready within 120 s`. `ics.service` looped on `status=200/CHDIR`: the clone and `/opt/office-unbound/ics` were mode 0700 (the caller's umask) and the service user could not read its code |
| 2 | The same one-liner again (v0.13.65's `install.sh`) | would have said `already installed; nothing to do` (the failed install left `/etc/office-unbound`): a failed first install could not be retried |
| 3 | Fixed `install.sh` (0.13.66) under `umask 077`, release v0.13.65 | `an earlier install on this host did not finish (no running console): running the install again`; clone repaired to 0755; v0.13.65's bootstrap then skipped the code copy (same release stamp) and failed the same way: bootstrap now also reinstalls when the service user cannot read its code |
| 4 | Fixed `install.sh`, `bootstrap.sh` and `ics/deploy/install.sh` (0.13.66) under `umask 077` | rc 0: code installed (`/opt/office-unbound/ics` 0755), readyz ok, summary with sign-in steps, `/etc/office-unbound/install-complete` written; then `ou-bundle-import 0.13.65` **downloaded all 13 files from GitHub** (release v0.13.64), verified the beta signature and every sha256, published the apt repository and 11 images, installed the golden release and wrote the golden-image trust settings |
| 5 | From the reference ICS, TLS verified against the machine's own CAs | `/readyz` ready (database, worker, audit chain ok); artifact service `InRelease` 200 and the office image manifest (by digest) 200 |
| 6 | First administrator: enroll with the printed token, confirm a TOTP code, sign in (console CA, host name checked) | 200 / 200 / 200, user `admin`, role admin |

| 7 | **Released v0.13.66, unmodified**, on another brand-new machine `ou-inst-g` (clone of `ou-base-noble`), `umask 077`: `curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh \| bash -s -- --yes --listen-ip 192.168.186.212 --allow-cidr 192.168.186.0/24 --hostname ou-inst-g.lab --admin admin` | rc 0 in one pass: `/opt/office-unbound/ics` 0755, ics active, `install-complete` written, 13 of 13 bundle files downloaded from GitHub and imported, golden trust written; `InRelease` 200 over the artifact CA; first admin enrolled, TOTP confirmed, signed in (200/200/200) |

Found and fixed (0.13.66): the installer depended on the caller's umask (rows 1, 3) and a half-finished first install could not be re-run
(row 2). Row 7 is the released one-liner with no patched files. Not yet: an upgrade from one release tag to the next through the one-liner, a golden-image import into Proxmox and a deployment
from a console installed this way (PA-02).

## Public entry set up by the installer (`--public-entry`, 2026-12-11)

Lab machine `ou-inst-g` (installed above), changed `bootstrap.sh` re-run with its original options plus `--public-entry`:

| # | Test | Result (executed) |
|---|---|---|
| 1 | `bootstrap.sh --listen-ip 192.168.186.212 --allow-cidr 192.168.186.0/24 --hostname ou-inst-g.lab --public-entry` | rc 0: `libnginx-mod-stream` installed; `ics-admin-fw.nft`, `ics.conf` (console on `127.0.0.1:4443 proxy_protocol`), `ou-public-sni.conf`, `ou-public-http.conf` written; site enabled; include added to `nginx.conf`; `nginx -t` ok; bootstrap's own readiness check through the router ok |
| 2 | From an allowed machine (`ou-inst-f`), console CA verified: `https://192.168.186.212/readyz` and `https://ou-inst-g.lab/readyz` | ready / ready (SNI log `lan=1 up=127.0.0.1:4443`) |
| 3 | From the lab host, which is the lab machines' router (treated as outside): same request | connection closed (`lan=0 up=127.0.0.1:4459`) |
| 4 | Port 80, unknown name | connection closed (444) |
| 5 | Helper: `publish demo 192.168.186.92 app.demo.lab mail.demo.lab`, then from outside `openssl s_client -servername app.demo.lab` with the *gateway's* CA (`-verify_return_error`) | `published: ... local port 4460`; SNI log `sni="app.demo.lab" lan=0 up=127.0.0.1:4460`; certificate chain verifies against the gateway's own CA (passed through, not decrypted) |
| 6 | `unpublish demo` | files removed; leftover `.prev` copies found, now removed after a successful unpublish (0.13.69) |
