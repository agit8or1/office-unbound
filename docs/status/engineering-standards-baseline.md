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

CodeQL and Dependabot were added in this change. They have not run yet: their first results will appear on GitHub after the push.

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

## Check coverage (section 5)

| Check | Applies to | Where it runs | Status |
|---|---|---|---|
| Gitleaks (full history) | everything | `security.yml`, every push + weekly | in place |
| pip-audit (hash-pinned locks) | Python runtime and test dependencies | `security.yml` | in place |
| npm audit (`--omit=dev`, fails on high/critical) | console frontend | `security.yml` | in place |
| cargo-audit + unmaintained-crate list | desktop app | `security.yml` | in place |
| License allowlists (Python, npm) | dependencies | `security.yml` | in place |
| ShellCheck `-S warning` | installers and root scripts | `lint.yml` | in place; covers 6 scripts, not all of them (gap G3) |
| actionlint (pinned, checksum) | workflows | `lint.yml` | in place |
| ruff `F,E9,S` with the exceptions below | runtime Python | `lint.yml` | **new 2026-12-16** |
| CodeQL `security-extended` (python, javascript-typescript, actions) | all code | `codeql.yml`, push + PR + weekly | **new 2026-12-16**; first results pending |
| Dependabot version updates (actions, npm, cargo) | dependencies | `.github/dependabot.yml`, monthly | **new 2026-12-16** |
| Type checking (`tsc`), unit tests, e2e, pytest, Alembic upgrade | console, ICS | `frontend.yml`, `backend.yml`, release gate | in place |
| SBOMs | release bundles | `make-bundle.py` (signed in the bundle manifest) | in place |
| Trivy (image and OS packages) | `blueprints/build/**/Containerfile` images | none | **gap G1** |
| OSV-Scanner | all lock files (cross-check of the audits above) | none | **gap G2**; pip-audit, npm audit and cargo-audit cover the same advisories per ecosystem |
| ESLint | console frontend | none | **gap G4** (`tsc --strict` runs) |
| PHP lint / PHPStan | `blueprints/build/grommunio-web/**.php` (small plugins) | none | **gap G5** |
| Semgrep | Python/TS | none | **gap G6**: CodeQL plus ruff S cover the same rule families. Revisit at the monthly review. |
| Bandit | Python | local only (this audit) | ruff `S` runs the same rules on CI. Bandit is rerun at the weekly audit. |
| ExploitHound (section 6) | repository | external service | No results or integration available yet. None are claimed. |
| GitHub secret scanning + push protection | repository | GitHub setting | enabled |
| Dependabot security updates | repository | GitHub setting | enabled 2026-12-17 at the owner's request (`automated-security-fixes`: enabled, not paused); each PR still passes the full gate before merging |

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

## Remediation targets in use (section 9)
Critical 48 h · High 7 days · Medium 30 days · Low 90 days, counted from discovery. Findings are tracked in
[SECURITY-REMEDIATION.md](SECURITY-REMEDIATION.md).
