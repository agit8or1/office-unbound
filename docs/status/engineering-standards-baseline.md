# Engineering standards: baseline, check coverage and retained exceptions

How Office Unbound meets [docs/ENGINEERING-STANDARDS.md](../ENGINEERING-STANDARDS.md), which the owner adopted on 2026-12-16. Update
this page whenever a check is added, removed or changes scope, and at every weekly audit (section 8).

## Baseline audit 2026-12-16 (main at 0.14.4, `5c4d2c93`)

| Tool, run locally on this date | Scope | Result |
|---|---|---|
| ruff 0.14.10 `F,E9` | `ics/ics`, `ics/agent`, `portal/app`, `migration/ou_migration` | 0 |
| ruff 0.14.10 `S` (flake8-bandit), minus the exceptions below | same | 1: the tracked finding ES-M1, see below |
| Bandit 1.8.6 (all rules) | same | 241 items: 1 confirmed finding (ES-M1). Triage below. |
| actionlint 1.7.12 | all workflows, including the new `codeql.yml` | 0 |
| shellcheck 0.10.0 `-S warning` | installers + `ics/deploy/privsep/install-upgrade-helper.sh` | 0 |
| gitleaks 8.30.1, pip-audit, npm audit, cargo-audit | as in `security.yml` | Green on CI. They run on every push and weekly, and were last green on `5c4d2c93`. |

CodeQL and Dependabot were added in this change. Their first run on `main` (2026-12-17) is triaged below.

### Bandit triage (241 items)

**Confirmed finding: 1.**
- **ES-M1** (Medium; **fixed 2026-12-17 in 0.14.5**, node agent 0.10.33, verified against a real slapd with `blueprints/lab/ldap-argon2/run.sh`; not yet rolled out): `ics/agent/ou_agent/cfghelper.py` `ssha()` stores the passwords of directory **users**
  as `{SSHA}`. That is one salted SHA-1, which is fast to brute-force for human-chosen passwords if the directory database or a
  backup of it leaks. Read access to `userPassword` is limited by the slapd ACLs. Service-account passwords use the same hash, but
  they are random 16–128 character strings, so the hash speed does not matter for them.
  - Plan: load the slapd `argon2` module and let slapd hash passwords itself (`olcPasswordHash: {ARGON2}`, Password Modify
    operation).
  - Existing `{SSHA}` hashes keep working and are replaced at the next password change.
  - Needs a node-agent rollout to deployments and a live check on officeunbound8.

**Not findings, with the reason for each group:**

| Rule | Items | Why it is not a finding |
|---|---|---|
| B608 SQL built from strings | 125 | Every interpolated value is a column or table name from a constant, a number, or a tenant scope clause (`tenancy/scope.clause` inlines UUIDs that were validated with `UUID()`). Agent helpers quote with `_q()` (MySQL/SQLite literal escaping), and their inputs are validated by `cfgspec` regexes (`DBNAME_RE`, `PASSWORD_RE`). User values are bound parameters. |
| B103 file permissions | 11 | `0o755`/`0o644` on web roots and TLS **certificate** directories, which must be world-readable for the services. Key files are written `0o600`/`0o640` with explicit groups. |
| B314 `xml.etree` | 8 | Parses DAV/XML responses from our own deployment services, either in demo seeding or bounded by size checks. The system expat (2.6.1) refuses external entities and entity-expansion bombs by default. |
| B310 `urlopen` | 4 (ruff: 7) | Fixed loopback URLs or URLs whose scheme the code sets (`https`, or `http` only for an operator-listed registry). TLS uses verified contexts. |
| B324 SHA-1 (2 of 3) | 2 | OpenPGP v4 key fingerprints are defined as SHA-1 (RFC 4880 §12.2), and they are used only to identify a key. They are not used for integrity checks. |
| B104 bind all interfaces | 3 | Strings in configuration templates for listeners that are behind the host firewall (default deny). There is no socket bound in-process. |
| B108 `/tmp` paths | 2 | Gromox's own mailbox subdirectory named `tmp` inside the mailbox directory. This is not the system `/tmp`. |
| B601 paramiko `exec_command` | 1 | SSH onboarding runs only commands from the fixed allowlist (`sshonboard`, ADR-0014), quoted with `shlex`. Tests cover the allowlist. |
| B105/B106/B107 "password" strings | 11 | Names of actions, regexes and field names. None are credentials (gitleaks agrees). |
| Low: B110/B112 try-except-pass, B603/B607/B404 subprocess, B101 assert, B311 random, B405/B406 XML imports | 73 | Subprocess calls use argument lists without a shell and fixed absolute binaries (`BIN[...]`). `random` is used only for jitter. `assert` appears only in non-security invariants. |

**Defense in depth, not a vulnerability:** `ics/agent/deploy/runbooks/ou-backup-canary.py` puts canary names from
`/etc/ou-backup/*.json` into psql/mysql queries without validating them. That configuration file is root-owned and written by root, so
the caller already has more power than the query gives. It is tracked as a backlog item: validate the names against a pattern.

## CodeQL first run (2026-12-17, `main` at `6c66e612`): 146 open alerts triaged

Results for every rule group. "Fixed" alerts close on their own when CodeQL reruns on `main` with 0.14.5. False positives are
dismissed on GitHub with the reason below, never in bulk without a reason.

| Rule | Alerts | Decision |
|---|---|---|
| py/redos | 1 | **Real, Medium (ES-M2), fixed.** The logo SVG check (`tenant_admin/service.py`) backtracked exponentially: a 1.4 KB upload ran for more than 5 minutes. It is now a linear scan that accepts the same forms (11-sample equivalence check). The crafted 196 KB input takes 0.04 s. Tests: `test_tenant_admin.py::test_logo_sniffing_*`. |
| py/partial-ssrf | 2 | **Real, Low (ES-L3), fixed** in `portal/app/icsclient.py`: a `..` path parameter was collapsed by httpx into another tenant-API endpoint. The request still used the user's own token. `ICS.call` now refuses dot segments and `? # % \` and control characters; 10 tests. The other alert is in `blueprints/lab/spike-desk` (a lab spike that is not shipped): not applicable. |
| py/incomplete-url-substring-sanitization | 7 | **Real, Low (ES-L2), fixed** for the 3 runtime alerts. The CAA readiness check now needs exactly `letsencrypt.org` in an `issue` record, and the migration MX classifier matches whole domains. 4 alerts are false positives in test assertions. |
| py/weak-sensitive-data-hashing | 7 | 1 is ES-M1 (fixed: argon2id). The backup key fingerprint hashes a random recovery key, not a password: false positive. 5 are SIP digest authentication in the PBX and its probes: MD5 is what RFC 2617/8760 digest uses, and those are lab/telephony components. Accepted, review 2027-03-16. |
| py/insecure-protocol | 16 | `ssl.create_default_context()`/`SSLContext` already require TLS 1.2+ on Python 3.12 + OpenSSL 3. Runtime: `netsettings.py` now sets `minimum_version` explicitly. The other 15 are in tests, mocks and lab tools: false positives. |
| py/clear-text-logging-sensitive-data, py/clear-text-storage | 10 | By design. The CLI prints a node secret or key-bundle passphrase only to the operator who asked for it (`/dev/tty`, or a 0600 file on another medium). The demo seed prints demo accounts. The rest are lab scripts. False positives. |
| py/overly-permissive-file | 77 | Checked line by line in runtime code. These are public web roots, CA and certificate directories, group-readable configuration (0640/0750 with explicit groups), and runbook **result/request** files that hold no secrets (secrets go through `write_secret` 0600 or podman secrets by name). The new upgrade log was 0644 and is **changed** to 0640, group `sudo`. The rest are build, lab and test files. |
| py/url-redirection | 7 | Redirects to `/admin/...` paths with a fixed prefix, `safe_next()` (blocks `//`, `\`, schemes and control characters), or the meeting URL with a validated room name. The lab spike is not shipped. False positives. |
| py/path-injection, py/http-response-splitting | 4 | `ics/scripts/lab_registry.py`: a lab-only registry, not shipped. Not applicable. |
| py/tarslip | 1 | A test extracting its own fixture: false positive. |
| py/log-injection | 1 | `portal/app/main.py`: `kind` is checked against the fixed `KINDS` set before it is logged: false positive. |
| actions/artifact-poisoning, cache-poisoning | 4 | The engine workflow cannot be triggered from forks (push to `desktop-*`, manual, or the monthly schedule on the default branch, added 2027-01-01 because engine artifacts expire). **Hardened anyway**: the installer build takes the engine only from a push or manual run on a `desktop-*` branch or a scheduled run on `main`, never from a pull request run. Caches written by PR runs are scoped to the PR ref. |
| js/* (9 rules) | 9 | 8 are in e2e test scripts (not shipped). `ics/frontend/src/api.ts` fetches only app-defined same-origin API paths. The chat `precheck.js` loads only a strictly matched same-origin `bundles/<id>/bundle.js`. False positives. |

## Check coverage (section 5)

| Check | Applies to | Where it runs | Status |
|---|---|---|---|
| Gitleaks (full history) | everything | `security.yml`, every push + weekly | in place |
| pip-audit (hash-pinned locks) | Python runtime and test dependencies | `security.yml` | in place |
| npm audit (`--omit=dev`, fails on high/critical) | console frontend | `security.yml` | in place |
| cargo-audit + unmaintained-crate list | desktop app | `security.yml` | in place |
| License allowlists (Python, npm) | dependencies | `security.yml` | in place |
| ShellCheck `-S warning` | installers and root scripts (warnings fail); **every tracked shell script** via the quality ratchet (errors fail, warnings may not grow) | `lint.yml`, `quality-weekly.yml` | in place; G3 **closed 2026-12-17**: 191 scripts, 6 errors fixed, baseline 71 warnings |
| actionlint (pinned, checksum) | workflows | `lint.yml` | in place |
| ruff `F,E9,S` with the exceptions below | runtime Python | `lint.yml` | **new 2026-12-16** |
| CodeQL `security-extended` (python, javascript-typescript, actions) | all code | `codeql.yml`, push + PR + weekly | **new 2026-12-16**; first run 2026-12-17: 146 alerts triaged (section above) |
| Dependabot version updates (actions, npm, cargo) | dependencies | `.github/dependabot.yml`, monthly | **new 2026-12-16** |
| Type checking (`tsc`), unit tests, e2e, pytest, Alembic upgrade | console, ICS | `frontend.yml`, `backend.yml`, release gate | in place |
| SBOMs | release bundles | `make-bundle.py` (signed in the bundle manifest) | in place |
| Trivy 0.76.2 (pinned, checksum) | manifests (HIGH/CRITICAL with a fix fail) and Containerfile/config misconfiguration (WARNING) | `quality-weekly.yml` | G1 **closed 2026-12-17** for the source tree; built images keep the OSV scan at build time (`blueprints/build/lib/vulnscan.py`) because they are not in a registry CI can reach. Misconfiguration baseline below |
| OSV-Scanner 2.7.1 (tools.env pin) | all 13 lock files incl. dev, test, lab, build and e2e | `quality-weekly.yml` | G2 **closed 2026-12-17**; first run (local): 5 advisories, all unmaintained crates already in `rust-dependency-exceptions.md`; Python and npm clean |
| Hadolint 2.15.1 (pinned, checksum) | 17 Containerfiles | `quality-weekly.yml` (errors fail) | **new 2026-12-17**; 0 errors, 20 warnings (baseline below) |
| Dependency review (`actions/dependency-review-action` v5.0.1, SHA-pinned) | dependencies added or changed by a pull request | `security.yml` (PRs; high/critical fail) | **new 2026-12-17** |
| Code-quality ratchet (`scripts/quality_metrics.py`) | complexity > 15, unused imports/variables, modules > 1500 lines, ShellCheck, console bundle gzip size | `lint.yml` (every PR) + weekly | **new 2026-12-17**; baseline `quality-baseline.json`: 71 / 0 / 4 / 71 / 374 KiB |
| Python coverage (coverage 7.18.0, hash-pinned) | `ics/ics` + node agent, line + branch | `backend.yml` 3.12 (summary + artifact) | **new 2026-12-17**; **baseline** (CI run 50105858393, commit `09a6e5aa`): **88.8 % lines (34 442 / 38 777), 80.4 % branches (10 103 / 12 560)**; security-sensitive modules (file names with auth, tenancy, approval, audit, credential, vault, keybundle, sshonboard, privsep, plans) 84.4 % lines, below the 95 % target (open). Lowest large modules: `network/actions.py` 62 %, agent `cfghelper.py` 67 %, `cli.py` 68 %. A drop below the baseline needs an explanation from now on |
| Portal and migration tests in CI | `portal/`, `migration/` | `backend.yml` | **new 2026-12-17**: until now they ran only in the local release gate |
| SBOM of the source tree (syft 1.57.1, CycloneDX) | every manifest and lock file | `quality-weekly.yml` artifact | **new 2026-12-17**; local run: 1092 components |
| PHP security baseline freshness (`scripts/php_baseline_check.py`) | `blueprints/catalog/security/php.yaml` vs the Ubuntu/Debian security pockets, groupware catalog floors | `quality-weekly.yml` job `php-baseline` (FAIL / WARNING / UNAVAILABLE) | **new 2026-12-22**; local run: 6 checks PASS |
| Weekly audit report (PASS/FAIL/WARNING/NOT RUN/NOT APPLICABLE/UNAVAILABLE) | the weekly checks | `quality-weekly.yml` | **new 2026-12-17** |
| ESLint | console frontend (`ics/frontend`) | `npm run lint` in `frontend.yml` (since 0.14.14): ESLint 10 recommended, typescript-eslint recommended, Vue essential; warnings fail | closed for the console (reviewed rule changes in `ics/frontend/eslint.config.js`); desktop app and e2e not linted |
| PHP lint / PHPStan | `blueprints/build/grommunio-web/**.php` (small plugins) | `php -l` in `lint.yml` (since 0.14.14); PHPStan 2.4.1 level 6 in `lint.yml` (since 0.14.19; first run found one real defect, fixed; two narrow ignores with reasons in `phpstan/phpstan.neon`) | G5 closed |
| Semgrep | Python/TS | none | **gap G6, owner decision pending.** Recommendation (2027-01-01): do not add it now. CodeQL (Python, JS/TS, Actions) plus ruff S, PHPStan, PSScriptAnalyzer, shellcheck and cargo-deny cover the same rule families, and Semgrep's rule registry (semgrep.dev) is not an authorized endpoint, so it could run only with rules we write ourselves. Revisit if CodeQL drops a language we ship. |
| Bandit | Python | local only (this audit) | ruff `S` runs the same rules on CI. Bandit is rerun at the weekly audit. |
| ExploitHound (section 6) | repository | external service | No results or integration available yet. None are claimed. |
| GitHub secret scanning + push protection | repository | GitHub setting | enabled |
| Dependabot security updates | repository | GitHub setting | enabled 2026-12-17 at the owner's request (`automated-security-fixes`: enabled, not paused); each PR still passes the full gate before merging |

## Container build findings (Trivy config + Hadolint), baseline 2026-12-17

Reported weekly as WARNING; none fails the build. Owner: the project maintainer. Review by 2027-03-17.

| Finding | Count | Assessment |
|---|---|---|
| Trivy DS-0031 "secret in ENV" (CRITICAL) | 4 | False positive: `CLIENT_SECRET_FILE`, `JWT_SECRET_FILE` hold **paths** to podman secrets under `/run/secrets`, `TOKEN_TTL` is a number. Hadolint DL3064 (2) is the same pattern. |
| Trivy DS-0002 "image runs as root" (HIGH) | 1 | False positive: `oci/jitsi/web-ou2` is a layer on the pinned web image, which sets `USER 10080:10080`; Trivy cannot see the base image. |
| Trivy DS-0001 "`:latest` tag" (MEDIUM) | 14 | Accepted: `localhost/ou-base-noble` is our own base image, built in the same pipeline run; every resulting image is pinned by digest in the catalog. |
| Trivy DS-0026 "no HEALTHCHECK" (LOW) | 4 | Accepted: health is checked by the systemd/podman units and the node agent, not by the image. |
| Hadolint DL3008 "pin apt versions" | 15 | Open (debt): apt is the non-reproducible part of the image builds until a snapshot mirror exists; versions are recorded in each build's SBOM. |
| Hadolint DL4006 "pipefail" | 3 | False positive: in each pipeline the checking command (`sha256sum -c`, or the count compared by `[ ... = 1 ]`) is last, so its failure fails the `RUN`; only `echo`/`grep` precede it. |

## Retained exceptions (section 9)

Each exception has a justification, its evidence, its scope, a review date and an owner. Owner of all rows: the project maintainer
(agit8or1). The next review is the weekly audit, and at the latest the date in the table.

| Rule (ruff) | Scope | Justification | Evidence | Review by |
|---|---|---|---|---|
| S608 | runtime Python | Interpolates only identifiers, constants and validated UUIDs; values are bound parameters (Bandit triage above). New SQL is reviewed in code review. | this page, B608 row; `tenancy/scope.py:37` | 2027-01-16 |
| S103 | `ics/agent` | Public web and certificate directories must be world-readable. | B103 row | 2027-01-16 |
| S310 | 7 call sites | The code chooses the scheme (loopback or https). | B310 row; inline `noqa: S310` reasons | 2027-01-16 |
| S314 | 8 call sites | Trusted XML sources; expat 2.6 has the protections enabled. Replacing it with `defusedxml` would add a dependency for no gain. | B314 row | 2027-01-16 |
| S101, S104–S108, S110, S112, S311, S404, S603, S607 | runtime Python | Low-signal rules: the reasons are in the triage table. Real credential leaks are caught by gitleaks, and shell use is caught by the remaining S rules (S602, S604–S606). | triage table | 2027-03-16 |
| ~~S324 at `cfghelper.py` `ssha()`~~ | removed | ES-M1 is fixed (0.14.5). The SHA-1 code is gone, and so is its annotation. | ES-M1 row | done 2026-12-17 |
| PSScriptAnalyzer `PSAvoidUsingWriteHost` | `desktop/ci/engine/craft.ps1:22` only (named in `lint.yml`; any other PowerShell warning fails CI) | The script has no param block on purpose, so Craft's own options in `$args` pass through untouched; a script-level suppression needs a param block. The line writes the Craft command to the job log. | triage 2027-01-01: 35 warnings to 1 (11 naming/ShouldProcess fixed; 23 `Write-Host` in three scripts suppressed per script with a written justification) | 2027-04-01 |

## Remediation targets in use (section 9)
Critical 48 h · High 7 days · Medium 30 days · Low 90 days, counted from discovery. Findings are tracked in
[SECURITY-REMEDIATION.md](SECURITY-REMEDIATION.md).
