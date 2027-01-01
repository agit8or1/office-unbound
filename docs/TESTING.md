# Testing and automated checks

How Office Unbound is tested, which automated checks run where, and how to run them locally. Policy (what is required and why):
[ENGINEERING-STANDARDS.md](ENGINEERING-STANDARDS.md), part "Security & Code Quality program". Current findings, triage and retained
exceptions: [status/engineering-standards-baseline.md](status/engineering-standards-baseline.md).

A test or scan counts only when it ran: report PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE or UNAVAILABLE, never "passed" for a
check that was skipped, cancelled or could not start. Test data is synthetic; no test contacts customer systems or production.

## Test suites

| Suite | What it covers | Run locally | CI |
|---|---|---|---|
| ICS (pytest, PostgreSQL) | API, approvals, jobs, audit chain, tenancy isolation, providers (mocked), node agent, deploy scripts, migrations | `cd ics && .venv/bin/python -m pytest -q` (needs a test database: `ICS_TEST_ENV_FILE`, see `ics/tests/conftest.py`) | `backend.yml`, Python 3.11 + 3.12 |
| Alembic upgrade on an empty database | migrations with production grants | `python -m ics.migrate` | `backend.yml` |
| Portal (pytest) | sign-in (OIDC, PKCE), sessions, admin pages, dashboard, About | `cd portal && python3 -m pytest -q` with the Ubuntu 24.04 packages from `portal/deploy/install-portal.sh` | `backend.yml` (`portal`) |
| Migration tool (pytest) | mailbox migration, DNS checks | `cd migration && python -m pytest -q` | `backend.yml` (`migration`) |
| Playwright configuration | Compile the harness config and check Node, DOM and Playwright declarations together, without starting browsers | `cd ics/e2e && npm ci --ignore-scripts && ./node_modules/.bin/tsc -p tsconfig.playwright.json` | `frontend.yml` |
| Playwright TypeScript | Check setup, helpers and specs with the locked compiler, without a live lab | `cd ics/e2e && npm ci --ignore-scripts && npm run typecheck` | `frontend.yml` |
| Console (vitest, vue-tsc, ESLint, vite build) | components, stores, API client, typecheck, lint, production build | `cd ics/frontend && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test && npm run build` | `frontend.yml` |
| End-to-end (Playwright) | the console against a seeded ICS, screenshots | `ics/e2e/run.sh` | release gate (local; needs a running ICS and database) |
| Full local release gate | every row above except lab and desktop, on a fresh clone of one commit; writes a log and a JSON record bound to the commit | `python3 scripts/release_gate.py --commit <sha> --out-dir <new dir> --ics-python <python> --ics-test-env <env file>` (docs/RELEASE_CHECKLIST.md) | local, before each tag |
| Lab acceptance and drills | real VMs: deployments, backup/restore, upgrades, LDAP argon2 | `blueprints/lab/**` | owner/lab only (never CI) |
| Desktop (cargo test, Windows/macOS builds) | sync engine, chat, installer | `cd desktop && cargo test` | `desktop-*.yml` on `desktop-*` branches |

## Coverage

`backend.yml` (Python 3.12) measures line and branch coverage of `ics/ics` and the node agent (`ics/.coveragerc`); the total and the
per-module table are in the run summary and `coverage.xml` is kept as an artifact for 30 days. Nothing is excluded from measurement.
Code the tests start as separate processes is not traced, so the figure is a floor. Targets and how they are enforced: standards part
P5 (reported until the first baseline is recorded in `docs/status/engineering-standards-baseline.md`, enforced against drops after).
Baseline 2026-12-17: 88.8 % lines, 80.4 % branches; security-sensitive modules 84.4 % (target 95 %): details in the baseline document.
Locally: `cd ics && python -m coverage run -m pytest -q && python -m coverage report`.

Not measured yet (UNAVAILABLE): frontend coverage (needs a coverage provider in the frontend lock file) and the duplicate-code share
(no tool adopted yet). Both are open items in the baseline document.

## Static analysis and security checks

| Check | Scope | Gate | Workflow |
|---|---|---|---|
| CodeQL `security-extended` | Python, JavaScript/TypeScript, GitHub Actions | alerts triaged one by one | `codeql.yml` (PR, push, weekly) |
| ruff `F,E9,S` (pyflakes + flake8-bandit) | ICS, agent, portal, migration | any finding fails (reviewed rule exceptions in the baseline document) | `lint.yml` |
| Code-quality ratchet (`scripts/quality_metrics.py`) | complexity > 15, unused code, modules > 1500 lines, ShellCheck over every script, console bundle size | a metric above `docs/status/quality-baseline.json` fails; ShellCheck errors always fail | `lint.yml`, `quality-weekly.yml` |
| ShellCheck `-S warning` | installers and root scripts | any warning fails | `lint.yml` |
| actionlint | workflows | any finding fails | `lint.yml` |
| PSScriptAnalyzer (runner image module) | every PowerShell file | errors and any warning outside the one retained exception fail; a missing module fails | `lint.yml` |
| Gitleaks | full git history | any finding fails | `security.yml` |
| pip-audit, npm audit, cargo-audit | Python locks, console runtime deps, desktop crates | known vulnerability fails (unmaintained crates need a register entry) | `security.yml` |
| Dependency review | dependencies added or changed by a pull request | high or critical advisory fails | `security.yml` |
| Licence allowlists | Python and npm dependencies | unknown or proprietary fails | `security.yml` |
| OSV-Scanner | every lock file (runtime, dev, test, lab, build; Python, npm, Rust) | an advisory without a register entry fails | `quality-weekly.yml` |
| Trivy | manifests (vulnerabilities), Containerfiles and configuration (misconfiguration) | HIGH/CRITICAL with a fix fails; misconfigurations WARNING | `quality-weekly.yml` |
| Hadolint | every Containerfile | errors fail, warnings listed | `quality-weekly.yml` |
| SBOM (syft, CycloneDX) | source tree; per artifact in each release bundle | must contain components | `quality-weekly.yml`; `scripts/release-bundle.sh` |

All tools are pinned to an exact version and checksum-verified (or installed from a hash-pinned lock file); third-party actions are pinned
to commit SHAs.

## Performance measurements

The quality ratchet tracks the console bundle (gzip, KiB). `quality-weekly.yml` records the console's import time (median of 5). Larger
performance work carries before-and-after numbers from a real run in its pull request; no benchmark is quoted without one.

## Weekly audit report

`quality-weekly.yml` (weekend, and on demand from the Actions tab) ends with a report: repository, version, commit, date, each check's
tool, version, state and detail, plus the checks covered by other workflows. Run summary and `audit-report.json` artifact (90 days).
