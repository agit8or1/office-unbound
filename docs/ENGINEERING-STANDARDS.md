<!-- Adopted for Office Unbound by the owner on 2026-12-16. How this repository meets each section, which checks run where, and the
     retained exceptions: docs/status/engineering-standards-baseline.md. Project-specific rules (section 12): CLAUDE.md / AGENTS.md. -->
# AGIT0R ENGINEERING, SECURITY & CODE QUALITY STANDARDS

## Purpose

All development in this repository must follow consistent security, software engineering, performance and reliability standards.

These requirements apply to:
- Claude Code
- OpenAI Codex
- Other AI coding agents
- Human developers
- Automated development and CI/CD workflows

Security and code quality are ongoing development requirements, not activities performed only before a release.

The goal is to prevent vulnerabilities, exploitable defects, poor code construction, dependency risks, performance problems and regressions before they reach production.

## 1. Secure Development Requirements

Before implementing changes, understand the existing architecture, security controls, dependencies and application behavior.

Review new and modified code for:

- SQL injection and unsafe database queries.
- Command injection and unsafe process execution.
- Cross-site scripting (XSS).
- Cross-site request forgery (CSRF).
- Server-side request forgery (SSRF).
- Path traversal and unsafe file operations.
- Authentication and authorization bypasses.
- Insecure session and token handling.
- Cross-customer or cross-tenant data exposure.
- Insecure cryptography and TLS validation.
- Unsafe deserialization and input handling.
- Privilege escalation.
- Exposed secrets, passwords and API credentials.
- Insecure defaults and configuration.
- Race conditions and concurrency problems.
- Resource exhaustion and denial-of-service conditions.

Use secure, framework-supported implementations rather than custom security mechanisms when reliable established solutions exist.

Follow OWASP guidance and applicable industry security standards.

## 2. CVE and Dependency Management

Continuously review direct and transitive dependencies.

Check applicable:
- CVE records.
- GitHub Security Advisories.
- OSV vulnerability database.
- CISA Known Exploited Vulnerabilities.
- EPSS exploitability information where available.
- Language-specific dependency advisories.
- Container and operating system package vulnerabilities.

Include runtime, development, testing, build and CI dependencies.

Determine whether an affected dependency is actually used in a production or shipped component.

Requirements:
- Maintain current, supported dependency versions.
- Prefer security patches and compatible maintenance releases.
- Remove obsolete and unnecessary dependencies.
- Keep lockfiles synchronized.
- Preserve reproducible builds.
- Review abandoned and unsupported packages.
- Validate dependency licenses and provenance.
- Generate and maintain an SBOM where appropriate.

Never blindly upgrade major dependencies without compatibility testing.

## 3. Code Construction and Best Practices

All new and modified code must be maintainable, efficient and consistent with the project's established architecture.

Require:

- Strong typing and appropriate validation.
- Clear function and module responsibilities.
- Consistent naming and formatting.
- Appropriate error handling.
- Safe database transactions.
- Efficient database queries.
- Proper resource and connection cleanup.
- Secure logging and error messages.
- Appropriate concurrency controls.
- Timeouts and retry limits.
- No hardcoded credentials.
- No unnecessary duplication.
- No unused or abandoned code.
- No unnecessary dependencies.
- No unexplained security suppressions.

Avoid excessively complex functions, deeply nested logic, unnecessary abstraction and inefficient processing.

Do not introduce shortcuts that compromise maintainability or security.

## 4. Performance and Efficiency

Review code for unnecessary resource consumption.

Consider:
- N+1 database queries.
- Missing or inefficient indexes.
- Repeated API requests.
- Excessive polling.
- Blocking operations in asynchronous code.
- Memory leaks.
- Unbounded queues.
- Inefficient algorithms.
- Excessive frontend rendering.
- Large initial application bundles.
- Unnecessary background processing.

Use profiling and benchmarks when making material performance changes.

Preserve application functionality, monitoring accuracy and security controls.

## 5. Automated Security and Quality Checks

Maintain appropriate automated checks for the languages and technologies used by this project.

Use applicable tools such as:

- CodeQL.
- Semgrep.
- OSV-Scanner.
- Trivy.
- Gitleaks.
- Bandit.
- Ruff.
- ESLint.
- PHPStan.
- Composer audit.
- npm audit.
- govulncheck.
- cargo-audit.
- ShellCheck.
- Language-specific type checkers and linters.

Also validate:
- GitHub Actions security and permissions.
- Dockerfiles and container dependencies.
- Infrastructure configuration.
- Dependency lockfiles.
- Release and update integrity.
- Secret handling.
- Installation and upgrade procedures.

Do not assume every tool applies to every repository. Select the appropriate scanners for the actual technology stack.

Ensure security checks execute successfully. A scanner that fails to execute must never be reported as passing.

## 6. ExploitHound Independent Security Scanning

ExploitHound.com is an independent repository scanning service used alongside this project's own security checks.

When its results or supported integration are available:

- Review its findings.
- Correlate findings with existing scanners.
- Investigate potentially exploitable code.
- Remove duplicate reports while retaining evidence.
- Track confirmed findings through remediation.
- Verify fixes with appropriate regression tests.

Do not assume ExploitHound findings are automatically correct or automatically false positives.

Do not treat ExploitHound as a replacement for dependency audits, static analysis, testing or independent code review.

Never claim an ExploitHound scan completed without actual evidence.

## 7. Testing and Regression Prevention

Every meaningful code change must include appropriate tests.

Depending on the change, verify:

- Unit tests.
- Integration tests.
- Authentication and authorization.
- Customer and tenant isolation.
- Database migrations.
- API compatibility.
- Installation and upgrades.
- Backup and recovery.
- Error handling.
- Concurrency.
- Cross-platform compatibility.
- Existing application functionality.

Security fixes must include regression tests demonstrating that the original vulnerability or failure is prevented.

Do not remove or weaken tests merely to achieve a passing build.

Do not introduce new warnings or failures without documenting and resolving them.

Existing technical debt should be tracked and reduced progressively.

## 8. Continuous Security and Audit Schedule

This project participates in the following independent review processes:

**Every development change**
- Review security implications.
- Run applicable tests and quality checks.
- Check new dependencies.
- Preserve existing security controls.

**Daily**
- Incremental GitHub security and code review by ChatGPT.
- Review recent changes, advisories, alerts and outstanding findings.

**Weekly**
- Comprehensive repository security and code-quality audit.
- Full dependency and CVE review.
- Static analysis and secret scanning.
- Performance and maintainability review.
- Regression and test coverage review.
- ExploitHound findings correlation.
- Comparison with previous audit results.

**Monthly**
- Architecture and technical debt review.
- Dependency lifecycle review.
- Security control and release process review.

These audits are independent. Passing one does not establish that the others passed.

## 9. Vulnerability Severity and Remediation

Use severity, exploitability, exposure and business impact to prioritize findings.

Internal remediation targets:

- Actively exploited vulnerabilities: immediate triage.
- Critical: 48 hours.
- High: 7 days.
- Medium: 30 days.
- Low: 90 days.

Never silently dismiss a finding.

Every retained exception must have:
- A clear justification.
- Supporting evidence.
- An identifiable scope.
- A review date.
- A documented owner or responsible team.

Do not use blanket exclusions to achieve green security dashboards.

## 10. Development and Release Rules

Before completing development work:

1. Review existing implementation and requirements.
2. Identify security and compatibility implications.
3. Implement the change using established project conventions.
4. Add appropriate regression tests.
5. Run relevant static analysis and dependency checks.
6. Run applicable unit and integration tests.
7. Review the final changes for unintended effects.
8. Update relevant documentation and changelog.
9. Report actual verification results.
10. Identify remaining limitations.

Do not deploy to production, alter customer data, rotate live credentials, weaken security policies or publish releases without appropriate authorization.

Use focused commits and preserve unrelated work.

## 11. Reporting Requirements

At the end of each meaningful development task, report:

- What changed.
- Security implications.
- Vulnerabilities discovered and corrected.
- Dependencies added or updated.
- Tests executed and results.
- New warnings or technical debt.
- Performance implications.
- Remaining limitations.

Distinguish confirmed vulnerabilities from potential issues and false positives.

Never claim a test, scan, benchmark or security review was performed unless it actually was.

## 12. Project-Specific Requirements

In addition to these shared standards, follow the security and reliability requirements specific to this product.

Preserve existing architecture and functionality. Identify product-specific risks before making changes.

**Final principle: Security, maintainability, performance and reliability are mandatory characteristics of every feature, not optional improvements to be postponed until release.**

---

# Office Unbound: Security & Code Quality program (owner, 2026-12-17)

This part applies the standards above to this repository. It is the single authoritative engineering policy; `AGENTS.md` (Codex and
other agents) and `CLAUDE.md` (Claude Code) point here instead of repeating it. How each check is run and what it currently finds:
[docs/TESTING.md](TESTING.md) and [docs/status/engineering-standards-baseline.md](status/engineering-standards-baseline.md). Release
steps: [docs/RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## P1. Engineering requirements for every change

Every feature, fix and refactor, by a person or an AI agent, is complete only when it:

- follows established secure development practice and the existing architecture: typed actions → approval → durable job →
  hash-chained audit; no shell or arbitrary-command APIs; supported libraries and frameworks only;
- validates input at every trust boundary and enforces authorization server-side, including tenant scope on every query;
- keeps each customer (tenant) isolated: data, credentials, VMs, networks, audit and support access;
- protects credentials (encrypted at rest, never logged or printed, 0600 or root-owned) and always validates certificates;
- uses efficient database access (no N+1 loops, bounded queries, indexes for new filters), bounded background work, timeouts and
  retry limits on every network call, and cleans up files, processes and connections;
- avoids duplication and unnecessary complexity (the quality ratchet below may not grow), with appropriate error handling;
- stays backward compatible (API, agent ↔ ICS protocol, database migrations, upgrade from the previous release) and preserves
  existing functionality;
- adds regression tests for the behaviour it changes, and resolves every new warning it introduces;
- keeps builds reproducible (pinned, hash-checked dependencies; pinned and checksum-verified tools; actions pinned to commit SHAs);
- documents significant changes (CHANGELOG, roadmap item, admin or user docs) and keeps upgrade and migration paths intact.

## P2. Product-specific requirements (Office Unbound)

- **Authentication and identity:** one directory (OpenLDAP) and one sign-in (Keycloak OIDC) with MFA; argon2id password storage;
  locking a person ends their sessions everywhere; administrators need MFA, roles, and cannot approve their own changes.
- **Mail and collaboration protocols:** IMAP/SMTP/EAS/EWS/MAPI, CalDAV/CardDAV, WOPI, Matrix and Jitsi keep working with standard
  clients after every change (client-compatibility matrix); TLS everywhere, no plaintext authentication.
- **Customer isolation:** each organisation on its own VMs and network; ICS queries are tenant-scoped; cross-tenant access is a
  Critical finding.
- **Encryption:** secrets encrypted at rest on the ICS; signed packages, agents and release bundles; TLS verified on every connection.
- **Migration integrity:** mailbox and file migrations are verifiable (counts, checksums), resumable and never delete source data.
- **Data privacy:** customer data stays on the customer's infrastructure; diagnostics and logs are redacted; tests use synthetic data.
- **Protocol compatibility:** upgrades of upstream components (gromox, Keycloak, Collabora, OpenCloud, Synapse, Jitsi) pass the
  compatibility and upgrade tests before they ship.
- **ICS operations:** deployments, upgrades and rollbacks are typed, approved, audited actions; the node agent and its updates are
  signed; an upgrade can be rolled back.

## P3. Automated checks and schedule

| When | What | Workflow |
|---|---|---|
| Every pull request and push to `main` | ICS tests on Python 3.11 + 3.12 with Alembic upgrade; portal and migration tests; console typecheck, unit tests, build | `backend.yml`, `frontend.yml` |
| | ruff (pyflakes + security rules), ShellCheck on installers, bash syntax, code-quality ratchet, actionlint | `lint.yml` |
| | Gitleaks (full history), pip-audit, npm audit, cargo-audit, licence allowlists; dependency review of added or changed dependencies (pull requests) | `security.yml` |
| | CodeQL `security-extended` (Python, JavaScript/TypeScript, Actions) | `codeql.yml` |
| | Roadmap and development-statistics consistency | `roadmap.yml`, `dev-status.yml` |
| Weekly (weekend) and on demand | OSV-Scanner over every lock file (runtime, development, test, build), Trivy (vulnerabilities + misconfiguration), Hadolint, full-tree quality ratchet, console import time, CycloneDX SBOM, audit report | `quality-weekly.yml` |
| Weekly | full ICS suite with coverage, frontend build, security and CodeQL reruns (new advisories and queries without code changes) | scheduled runs of the workflows above |
| Monthly | Dependabot version updates (actions, npm, cargo); security updates as advisories appear | `.github/dependabot.yml` |
| Each release | the full local gate (pytest, portal, migration, vitest, e2e, roadmap, docs links, remediation register) | `docs/RELEASE_CHECKLIST.md` |

These repository checks supplement the owner's external daily and weekly reviews. Container images built from
`blueprints/build/**/Containerfile` are additionally scanned at build time (`blueprints/build/lib/vulnscan.py`, OSV) and ship with an SBOM
in the signed release bundle.

## P4. Code quality and performance

`scripts/quality_metrics.py` measures, against `docs/status/quality-baseline.json`: functions with complexity > 15, unused imports and
variables, modules over 1500 lines, ShellCheck warnings over every script (errors always fail), and the gzip size of the console bundle
(may grow 5 %). A metric that grows fails `lint.yml`; when it falls, lower the baseline in the same commit. Database efficiency (N+1,
bounded queries), polling and background work are reviewed in code review and covered by the tests named in docs/TESTING.md.
Substantial performance changes carry before-and-after measurements; no benchmark is quoted without a run.

## P5. Release quality targets

A release ships only with: no unresolved Critical vulnerability; no High one without an approved, dated exception; no confirmed exposed
credential; no unexpected failed required test; no new unexplained compiler or lint warning; successful applicable install, upgrade and
migration tests; all required security checks passing (not skipped, not unavailable); no unexplained drop in coverage.

Coverage targets (progressive, measured from the first CI baseline; nothing is excluded to raise the figure): production code ≥ 80 %
(long-term 90 %), security-sensitive code (auth, tenancy, approvals, audit, credentials, vault, agent signing) 95 %, new code 90 %,
duplicate code < 5 %. Until a baseline exists the numbers are reported, not enforced; afterwards a drop needs an explanation.

## P6. Vulnerability management

Sources: GitHub code scanning, Dependabot and secret scanning; the audits in `security.yml` and `quality-weekly.yml`; AI-assisted
reviews; the owner's external daily and weekly audit reports; ExploitHound once configured; private disclosures (SECURITY.md).
Targets: actively exploited and applicable → immediate triage and mitigation plan; Critical 48 h; High 7 days; Medium 30 days; Low 90
days. Prioritise by exposure, affected versions, impact and available fix. Confirmed findings are tracked to verified remediation in
`docs/status/SECURITY-REMEDIATION.md`. Each exception has a specific scope, justification, evidence, owner and review date
(`engineering-standards-baseline.md`, `rust-dependency-exceptions.md`). No broad suppressions; CodeQL alerts are dismissed one by
one with a written reason.

## P7. GitHub Actions and supply chain

Least-privilege `permissions` (default `contents: read`); third-party actions pinned to commit SHAs; tools downloaded by exact version
with a verified checksum; `persist-credentials: false`; no secrets in pull-request workflows; no workflow contacts customer systems or
production infrastructure; synthetic test data only; scanner output that could be sensitive stays in run artifacts with limited
retention. Repository billing, visibility and account security settings change only with the owner's authorization.

## P8. Audit reporting

`quality-weekly.yml` ends with an audit report (run summary + `audit-report.json`: repository, version, commit, date, tools and versions,
per-check state and detail, checks covered elsewhere or unavailable). States: PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE,
UNAVAILABLE. A skipped, cancelled or incomplete scan is never PASS. Test counts and coverage are in the `backend` and `frontend` run
summaries. Detailed findings stay in the repository's status documents and run artifacts, not in the README or the About page.

## P9. Public statement

The README, the portal's About page and `docs/product/security-and-data-ownership.md` carry the public "Security & Code Quality"
statement. Only practices that run are listed. Never claim certification (SOC 2, ISO 27001, …), penetration tests, independent audits
or freedom from vulnerabilities; never publish exceptions, sensitive findings or internal infrastructure there.

**ExploitHound: not configured** (no account, integration or results exist; 2026-12-17). When it is configured and a scan result is in
hand, add this sentence to the README section and the About page, and change the status here:
> Additional repository security analysis is performed using [ExploitHound](https://exploithound.com), providing another layer of
> automated vulnerability detection and code review.
