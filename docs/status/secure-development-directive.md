# Secure development directive: Office Unbound implementation (2026-12-30)

The owner asked on 2026-12-30 for the secure development directive (a cross-project security implementation directive) to be applied to
Office Unbound. This page records what was done in this repository, the evidence, and what remains. Platform-level parts of the directive
(a central policy engine, agent isolation, private Git hosting, a Security Center dashboard, intake automation) belong to the
development platform, not to this repository; they are listed as NOT APPLICABLE here and were not implemented or claimed.

Status words: COMPLETE, PARTIAL, BLOCKED, NOT APPLICABLE, NOT VERIFIED. "Prepared" means code in a pull request; "enforced" means a
required CI check on `main`; nothing in this page is deployed to a running system.

## Project row (section 34)

| Field | Value |
|---|---|
| Project | Office Unbound, `github.com/agit8or1/office-unbound` (public, FOSS: AGPL-3.0-only) |
| Branch / commit baselined | `main` @ `96500b24` (merge of PR #63, tag `v0.14.14`, unsigned) |
| Environments | ICS reference host (0.14.2 installed); one reference deployment. Neither was changed by this work. |
| Tracked files | 3 445 (table below) |
| Policy | [MSZ-SDS v1.0](../../SECURITY-ASSURANCE.md) + [ENGINEERING-STANDARDS](../ENGINEERING-STANDARDS.md) + this directive's project controls |
| Enforcement mode | GitHub ruleset on `main` (active, no bypass actors): pull request, 16 required checks, no deletion, no force push |
| Release status | 0.14.14 published as a pre-release; the new release decision tool **blocks** it (see "Release decision") |
| Owner | the project maintainer (single admin) |

### File inventory and denominators (section 9)

Categories at `96500b24` (`git ls-files`; each file counted once):

| Category | Files | Checked by |
|---|---|---|
| First-party Python | 362 | ruff `F,E9,S` (runtime), CodeQL, pytest; process launches by `test_execution_contract.py` |
| First-party TypeScript / Vue / JS | 223 | ESLint + vue-tsc + TypeScript 7 (console), `lint:shipped` (6 shipped browser scripts and the ou3 browser check, since 0.14.19), CodeQL |
| First-party shell (by name or shebang) | 83 + maintainer scripts | `bash -n`, ShellCheck (installers: warnings fail; all scripts: errors fail, ratchet) |
| First-party Rust (desktop app) | 47 | cargo-audit, desktop CI (separate workflows) |
| First-party PHP | 3 | `php -l` |
| First-party PowerShell | 5 | PSScriptAnalyzer in CI (0.14.16): errors fail, warnings listed. First run (PR #66, PowerShell 7.6.10, PSScriptAnalyzer 1.25.0): 0 errors, 35 warnings (24 `AvoidUsingWriteHost`, 5 `UseSingularNouns`, 5 `UseApprovedVerbs`, 1 `UseShouldProcessForStateChangingFunctions`). Triaged 2027-01-01 (0.14.19; same versions, run locally): naming and ShouldProcess fixed, `Write-Host` suppressed per script with a justification, 1 retained exception (`craft.ps1`); CI now fails on any other warning |
| Container recipes | 17 | Hadolint, Trivy config, `test_image_security_updates.py` |
| CI workflows and repo config | 24 | actionlint, CodeQL `actions` |
| Lock / dependency manifests | 20 | pip-audit, npm audit, cargo-audit, OSV-Scanner, dependency review, license allowlists |
| Config, templates and data | 216 | tests per component; not linted as a class |
| Tests and fixtures | 420 | run by CI |
| Lab tooling (never shipped) | 115 | `py_compile`, `bash -n` |
| Generated: console bundle | 107 | rebuilt from source; drift checked at release (manual) |
| Evidence and logs | 250 | records, not code |
| Documentation and records | 256 | doc-link check |
| Binary and image assets | 1 114 | not code |
| Vendored third-party (`jssip` bundle) | 2 | version-pinned file name; not modified |
| Other (Debian packaging, patches, checksums, signatures, units) | 181 | packaging builds; maintainer scripts by ShellCheck |

### Local work found on the host (sections 4 and 30)

Read-only survey of the 174 registered worktrees of this repository on the ICS host: 132 clean, 35 registered but gone (prunable),
7 holding work that is not on any remote branch (3 single local commits from November agent sessions, a 124-file uncommitted
portal change, a gate checkout with 83 changed files, one changed record and one untracked file). The main checkout is on a detached
`HEAD` (0.14.3). **Nothing was staged, cleaned, reset, stashed or pruned.** These need an owner decision (keep, turn into a pull request, or
discard); a clean `origin` does not cover them.

## Controls (sections 13 to 27): what is enforced and where

| Section | Control | Status | Evidence (test or check) |
|---|---|---|---|
| 13 | Every process launch in shipped Python is reviewed; argv only, no shell, bounded time | COMPLETE (new) | `ics/tests/test_execution_contract.py`: 18 call sites in 17 functions, each with a reason; a new site fails |
| 13 | No generic command API; mutations are typed actions → approval → job → hash-chained audit | COMPLETE (existing) | CLAUDE.md rule; `test_review5.py`, `test_auth.py`, audit chain tests |
| 14 | Remote execution through typed helpers; remote quoting at the final boundary | COMPLETE (existing) | SSH bootstrap sends only `OPERATIONS` names, base64 body, `shlex.quote`; HMAC proof replaces host keys (documented); `test_ssh_onboard.py`, `test_lab_ssh_bootstrap.py` |
| 15 | Server-side schemas, bounded and canonical inputs | PARTIAL (existing) | Pydantic models on the API; validators per action. Not measured route by route. |
| 16 | Files, archives, paths, database access | PARTIAL (existing) | parameterized SQL (ruff S608 exception reviewed), symlink/containment tests (5 files), `O_EXCL`/`O_NOFOLLOW` writes; archives and input bounds inventoried 2027-01-01 (below) |
| 17 | Deny by default for every route and method | COMPLETE (new) | `ics/tests/test_route_access.py`: 221 non-public route×method pairs (of 236) refuse anonymous and forged-cookie callers (401/403), 15 public routes listed with reasons, refused requests change no rows, an injected open route is caught |
| 17 | Tenant/customer scope, sessions, CSRF, MFA, revocation | COMPLETE (existing) | `test_review5.py` (every GET route, scoped users), `test_auth.py` (CSRF, roles, throttle, logout), `test_msp_api.py`, `test_tenant_admin.py` |
| 18 | Safe rendering; no secrets in URLs, storage or source maps | COMPLETE (new rules) | ESLint `vue/no-v-html`, raw-HTML property bans, `no-eval`/`no-implied-eval`/`no-new-func` (console); `lint:shipped` for the 6 shipped browser scripts with `test_shipped_scripts_linted.py`; `sourcemap: false`, 0 `.map` files; storage holds preferences and the tenant view only |
| 18 | Restrictive browser headers | COMPLETE (existing) | `test_m6_docs_disabled_and_security_headers` |
| 19 | Typed jobs, leases, idempotency, limits | PARTIAL (existing) | job/lease/idempotency tests (35 files); resource limits not inventoried as a whole |
| 20 | Secrets, redaction, audit | COMPLETE (existing) | Gitleaks (full history), secret scanning + push protection, redaction tests (22 files), hash-chained audit |
| 21 | Installers, images, supply chain | PARTIAL | pinned actions and tools, hash-locked dependencies, SBOMs, signed bundles; **IMG-H1 open** (deployed images not rebuilt) |
| 22 | Stack check profiles | PARTIAL | Python, TS/Vue, shell, PHP (syntax), Rust, containers, workflows covered; PowerShell by PSScriptAnalyzer in CI (0.14.16; errors and new warnings fail since 0.14.19); PHPStan level 6 in CI (0.14.19, G5); Semgrep not run (G6) |
| 23 | Repository rules verified (read-only) | PARTIAL | `main` ruleset active, no bypass; **release tags are not protected** (owner action below) |
| 25 | Machine-readable release decision bound to the commit | COMPLETE (new) | `scripts/release_decision.py`, `ics/tests/test_release_decision.py` (cases include pending reruns, missing, failed, skipped, in-progress, foreign-commit evidence, bare success flags, a changed or missing gate log and a reduced gate). `ics/tests/test_release_decision_privacy.py` checks that only alert counts and manual evidence digests are retained and failed commands omit response bodies. |
| 25 | Full local gate on a clean checkout writes evidence bound to the commit | COMPLETE (new, 0.14.16) | `scripts/release_gate.py`: fresh clone of the commit, bounded steps, log plus JSON record with the log's SHA-256; an unavailable or skipped step fails the result; `ics/tests/test_release_gate.py` |
| 26 | Exceptions: scope, owner, expiry, no self-approval | COMPLETE (existing) | `pip_audit_exceptions.py check`, register rows; DEP-M4 still awaits explicit owner confirmation |
| 27 | Security regression library | COMPLETE (new, 0.14.17) | the tests above plus the backend test modules; `ics/tests/test_authz_matrix.py`: all 236 route/method pairs classified by declared authentication (public, own session, minimum role, tenant key, MSP signature); viewer, operator and approver refused (403, no rows changed) on every route above them; a console admin session refused by all 73 tenant and MSP routes; fails on a disabled role check (mutation run) |
| 32 | Feature contract in every pull request | COMPLETE (new) | `.github/PULL_REQUEST_TEMPLATE.md` "Security contract"; CONTRIBUTING.md |
| 6, 7, 11, 12, 24, 29, 30, 31, 33 | Platform policy engine, data model, agent isolation, intake, rollout, Security Center, platform proofs | NOT APPLICABLE | platform scope; not implemented here |
| 5 | Private storage | NOT APPLICABLE | public FOSS repository on its GitHub original |
| 28 | Item for another project | NOT APPLICABLE | not part of this repository |

## Release decision (section 25)

`python3 scripts/release_decision.py --version 0.14.14 --commit 96500b24` on 2026-12-30: **block**.
- `ci-checks`: the backend tests on the merge commit were still running at that moment.
- `remediation-register`: IMG-H1 (High) is Partial, with no approved, dated exception. The release checklist requires one of the two.
- `full-local-gate`, `install-upgrade`: no evidence bound to the commit (`not_verified`).

First gate run (`scripts/release_gate.py`, 2026-12-30) on `v0.14.15` (`ebec33a5`), fresh clone, Python 3.12.3, Node 22.23.5:
**result `fail`**, because the portal step was `unavailable` (this host has no pytest/FastAPI system packages; CI's `portal` job passed
on the same tree). Every other step ran and passed: roadmap, remediation register (169 rows, 0 errors), doc links, ICS pytest
**2918 passed, 1 skipped** (`nft -c` needs root), migration pytest 96 tests, console install, typecheck, ESLint, shipped-script lint,
vitest 336 passed, build with **no static drift**, Playwright 588 passed and 152 skipped (viewport projects) plus 27 flow tests passed.
The 152 Playwright skips were audited on 2027-01-01 from that run's list output: 150 are specs that run once on the desktop project and skip on the phone and tablet projects (04-actions 33 each, 03-no-fake-data and 08d-shell 8 each, 08c-tenants 7, 08-ia 5, and smaller ones; 08j-network-isolate-wizard skips only on tablet), and 2 are the README screenshot generator skipping without `README_SHOT_DIR`. No data-dependent skip fired on desktop. One stale skip was removed: the setup wizard test skipped on "not found" although the wizard is merged, so a broken route would have been skipped; it now fails instead (08-ia.spec.ts).

Finding from applying the decision to past work: 0.14.13 and 0.14.14 were tagged and published as pre-releases while IMG-H1 was
open and without the full local gate (the notes disclosed both). Under the checklist they should have waited, or the owner should have
accepted IMG-H1 as a dated exception. From now on `release_decision.py` runs before every tag.

## Owner actions (authority gaps)

1. **Protect release tags** (MSZ-SDS "Protect release tags"): a tag ruleset for `refs/tags/v*` with `deletion`, `non_fast_forward` and
   `update` restricted. Repository settings change: not applied.
2. **IMG-H1**: rebuild, re-sign and re-pin the chat, meeting, office and PBX images (root on the ICS), or approve a dated exception.
3. **DEP-M4** (bleach, not reachable): confirm or reject the dated exception.
4. **Local work on the host** (7 worktrees above): keep, publish as a pull request, or discard.

## Remaining work in the repository

- The owner's decision on Semgrep (G6; recommendation in engineering-standards-baseline.md: not now). (PHPStan runs in CI since 0.14.19; the 35 PSScriptAnalyzer warnings were triaged on 2027-01-01: 1 retained exception.)
- The gate's portal step needs the portal's Ubuntu 24.04 packages (`python3-fastapi`, `python3-jwt`, ...), which this host lacks and
  cannot install without root. Until the owner installs them (or names another host for the gate), the gate result on this host is
  `fail` with the portal step `unavailable`, and CI's `portal` job is the only portal evidence.
- ~~Inventory of archive extraction limits and per-route input bounds~~ done 2027-01-01 (0.14.19):
  - **Archives.** No runtime Python extracts an archive: every `zipfile`/`tarfile` use creates one (tenant export, provisioning bundle,
    cloud-init agent bundle, agent config tar). The shell extractions outside build and lab scripts take only archives the system made
    itself, each checked before extraction: the guest agent bundle (sha256 in cloud-init), ICS backups (MANIFEST archive sha256, then
    SHA256SUMS of the content; root-only paths), the portal source staged by the operator, and the agent's own config tar streamed into
    a container.
  - **Input bounds.** Every request is capped at 256 KiB before any route (413, by Content-Length and by streamed bytes; tested). Of
    184 request-body fields in 53 models, 101 have a max length, 34 a regex, 34 are closed types; six had no bound at all and got one;
    six free fields remain, each listed with the reason it is safe. A new free field fails `tests/test_input_bounds.py`.

## Exports

Machine-readable copies of the project row and the control table: [secure-development/project.json](secure-development/project.json),
[secure-development/controls.csv](secure-development/controls.csv).
