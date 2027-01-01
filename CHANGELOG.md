# Changelog

All notable changes to Office Unbound are recorded here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/) as defined in [ADR-0011](docs/adr/0011-versioning-and-releases.md).
While the major version is 0 the project is pre-alpha: MINOR releases may contain breaking changes.

Every entry links to the document that holds its evidence (executed tests, lab results, review reports). An entry without
evidence is a plan, not a change (ADR-0000). Release 0.1.0 is a **lab pre-alpha**: everything below was demonstrated in an
isolated lab; nothing is production supported ([ROADMAP.md](ROADMAP.md)).

## [Unreleased]

## [0.14.19] - 2027-01-01
Prepared, not yet tagged or installed anywhere. Node agent unchanged (0.10.34); the ICS is unchanged at runtime. **No deployed image
changes until the owner builds, signs and re-pins Element Web 1.12.38-ou3** (root on the builder).

### Security
- **Element Web 1.12.38** (widget advisories GHSA-8fmh-74r3-896m and GHSA-89q7-hxw8-r9wg High, three Medium; register EW-H1): recipe
  moved (tarball sha256 matches GitHub's digest; build.sh checks its PGP signature on the builder). The ou3 patch (no key prompts unless
  the user is in an encrypted room) is ported: in 1.12.38 the device listeners moved to the chunk `5438.js` and the minifier renamed
  the post-login code, so the layer now replaces two files, each checked against its upstream and patched sha256.
- Checked in a browser (`element-web-ou3/check/run.sh`, headless Chromium, fake homeserver on loopback): upstream 1.12.38 asks for keys
  at sign-in with or without an encrypted room; the patched build goes straight to the room list with only an unencrypted room and keeps
  Element's key set-up in an encrypted room. Not exercised: the two toasts (the fake homeserver has no cross-signing).
- Compared with 1.12.35 and unchanged: index.html apart from the bundle hash, the browser feature checks, and every CSS class, string
  and config key our chat front uses (`feature_group_calls` is not a setting in either version; left as is).

### CI
- **Windows desktop installer job could not run**: it reuses the sync engine from the newest green engine build, and the 2026-11-30
  engine expired on 2026-12-30. The engine workflow now also runs monthly on the default branch and keeps its output 90 days; the
  installer accepts that scheduled run (still never a pull request run). **The rebuild (run 53186185632, branch
  `desktop-engine-refresh`) failed**: KDE's prebuilt Craft package cache for the pinned recipe (Qt6 26.05, MSVC 2022) now answers
  404 for its manifests, so Craft gets no MSYS bash and stops in setup. The pinned engine recipe (OpenCloud Desktop v4.0.0) can no
  longer be rebuilt; it needs a newer upstream tag and Craft revisions (follow-up). Until then the Windows installer job cannot run.
- **PSScriptAnalyzer warnings triaged** (35 to 1; PowerShell 7.6.10 and PSScriptAnalyzer 1.25.0 run locally from their GitHub releases,
  checksums verified): CI-only helper functions renamed to approved verbs and singular nouns, `Stop-OurProcess` supports `-WhatIf`
  (checked locally: -WhatIf leaves the process running), `Write-Host` suppressed per script with a written justification. The one
  retained exception is `craft.ps1` (no param block by design). CI now fails on any other warning (checked locally both ways).
- **Playwright skip audit**: all 152 skips in the last gate run are intended (150 desktop-only specs skipped on phone and tablet, 2 README
  screenshot runs without `README_SHOT_DIR`). One stale skip removed: the setup wizard test skipped on "not found"; it now fails.
- **PHPStan** on our PHP (secure development directive G5): level 6 on the grommunio-web plugin and the groupware reader, in
  `lint.yml`; phpstan.phar 2.4.1 from its GitHub release (checksum pinned), grommunio's mapi-header-php at the commit the build pins,
  with upstream's own stub of the mapi extension. Its first run found one real defect, fixed: the groupware reader checked only for
  `null` after `mapi_openmsgstore()`, which returns `false` when the store cannot be opened, so such a failure reached the MAPI calls
  instead of the intended "no mailbox" answer. Type declarations added (PHPDoc on the plugin's overrides, which grommunio-web's base
  class declares untyped); one narrow ignore for the reader's runtime `require_once` path.
- **Input bounds inventory** (`tests/test_input_bounds.py`): every request-body field of the ICS API is classified; six fields that had
  no bound beyond the 256 KiB body cap now have one (the two step-up TOTP codes at 32 characters as at sign-in, the tenant-admin
  binding's stack and approval mode, the app maps and the optional-component maps, all far above any valid value). The six remaining
  free fields are listed with their reasons; a new one fails the test. The 413 body cap is tested with and without Content-Length.
- **Fixed: an oversized request without Content-Length got 400, not 413.** The body cap stopped reading at 256 KiB as intended, but
  FastAPI turned the cap's signal into "error parsing the body" (400). The cap now drops the app's answer and sends 413 (tested; the
  test failed with 400 before the fix).
- **Archive inventory**: no runtime code extracts an untrusted archive (details in the secure development directive, section 16).
- The ou3 browser check (`signin.mjs`) is linted with the shipped scripts.

## [0.14.18] - 2027-01-01
Tagged v0.14.18 on 2027-01-01 (unsigned; the release decision returned block, published as a pre-release on the owner's instruction),
not installed anywhere. Node agent unchanged (0.10.34). The ICS itself is unchanged at runtime; the chat
configuration changes (revision 13) and image recipes move. **No deployed image changes until the owner rebuilds, signs and re-pins the
images** (root on the builder).

### Security
- **Keycloak 26.8.3** (CVE-2026-127227 / GHSA-rhfc-r2wr-85hh, Critical: after an identity-provider broker login plus password reset a
  brokered user can sign in as any local user, administrators included). Recipes (image, lab) at 26.8.3; tarball verified (Maven Central
  sha256 and sha1, GitHub sha1 and asset digest agree); our sign-in theme overrides compared key by key and unchanged. The deployed
  26.8.2 image stays pinned until rebuilt (register KC-C1); meanwhile the ICS configures no identity provider (tested) and the Keycloak
  admin API is not served on the public name. CVE-2024-9666 does not apply (fixed in 26.0.6).
- **Synapse 1.167.1** (four Critical federation flaws and a Medium legacy-SSO XSS, GHSA-x5rg-w87j-96q7, GHSA-5932-7xvf-gh5q,
  GHSA-85qm-j8xp-c5c8, GHSA-8rmq-64fp-85fp, GHSA-g6m5-2jr6-xcjx): lock regenerated with only matrix-synapse changed. Not reachable while
  1.165.0 is deployed: federation off, legacy SSO answered by MAS (register SYN-C1, tested).
- **MAS 1.31.1** (GHSA-8ww5-r5jp-fv6r Critical XSS through dynamic client registration, GHSA-fvp4-5fmc-7qx7 High GraphQL CSRF): recipe
  moved and the consent layer rebased onto the 1.31.1 template. The upstream workarounds are in the chat front now (configuration
  revision 13): `script-src 'self'` on the MAS name and no GraphQL over GET; checked with a local nginx (register MAS-C1).
- **OpenCloud 9.1.2** (GHSA-wrv2-rmfx-j2jv, Medium: other users' private attributes through the Graph API): recipe moved, binary verified
  (register OC-M1). GHSA-wj8x-m9gv-8fw9 (Critical) needs `remote_user_header`, which we never set (tested).
- **Element Web 1.12.38** widget flaws (2 High, 3 Medium): not reachable (widgets off); recipe not moved yet because our bundle patch
  (ou3) must be rewritten for 1.12.38 (register EW-H1, Open).
- **Desktop app: zbus 5.19.3** (RUSTSEC-2026-0752, published 2026-12-31: a D-Bus service can deadlock; Linux-only dependency, in no
  released desktop build). Only zbus and zbus_macros changed in `desktop/Cargo.lock` (register DEP-M5).
- Checked and not affected: the Ubuntu package pins are floors (the agent installs the archive's current security build) and guests run
  unattended security upgrades; Collabora 26.04.6 is past its 2026 advisories; OpenCloud GO-2026-4447 covers 4.x and 5.x only.

## [0.14.17] - 2026-12-31
Tagged v0.14.17 on 2026-12-31 (unsigned; the release decision returned block, published as a pre-release on the owner's instruction),
not installed anywhere. Node agent unchanged (0.10.34). No change to what the ICS does at runtime: a test and
documentation.

### Security
- **Identity x resource x operation matrix** (`ics/tests/test_authz_matrix.py`; secure development directive, section 27). Every one of
  the 236 route/method pairs is classified by its declared dependencies: public (15, listed with reasons), own session only (3), a
  minimum console role (viewer 78, operator 30, approver 5, admin 32), tenant key (39) or MSP signature (34). A route in no class, a
  tenant or MSP route with console authentication, a route open to every signed-in role, or a change a viewer may make fails unless
  it is listed with its reason (two: entering and leaving the tenant view of one's own session). With real sessions, viewer, operator
  and approver are each sent every route above their role (67, 37 and 32 routes) and must get 403 with no rows changed, and a console
  admin session is refused by all 73 tenant and MSP routes. Checked against a mutation: with the role comparison in `require()`
  disabled, all three role cases fail.

## [0.14.16] - 2026-12-30
Tagged v0.14.16 on 2026-12-30 (unsigned; the release decision returned block, published as a pre-release on the owner's instruction),
not installed anywhere. Node agent unchanged (0.10.34). No change to what the ICS does at runtime: a release
tool, its tests, a CI lint step and documentation.

### Added
- **Full local release gate with commit-bound evidence** (`scripts/release_gate.py`; secure development directive, section 25): clones
  the commit into a new directory (never the working tree) and runs the checklist's local gate there: ICS, portal and migration pytest,
  console install, typecheck, ESLint, shipped-script lint, vitest and build, static-bundle drift, Playwright end to end, roadmap,
  documentation links and the remediation register. Every step is bounded in time. It writes the full log and a JSON record (commit,
  tree, each step's status and exit code, tool versions, the log's SHA-256). A step whose interpreter or module is missing is
  `unavailable`, a skipped Playwright run is `skipped`, and either makes the result `fail`: a reduced gate is recorded but cannot
  allow a release. Interpreters and the test database are arguments; no host path is built in.
- **PowerShell lint in CI** (directive section 22): the lint workflow runs PSScriptAnalyzer (shipped with the runner image; nothing is
  installed from the PowerShell Gallery) on every tracked PowerShell file. Errors fail, warnings are listed, and a missing module or an
  empty file list fails the step.

### Changed
- `scripts/release_decision.py` accepts gate evidence only when it names the commit, every step passed and the log still matches its
  recorded SHA-256; a record without a log digest, with a changed or missing log, or with a skipped or unavailable step stays
  `not_verified`.

## [0.14.15] - 2026-12-30
Tagged v0.14.15 on 2026-12-30 (unsigned; the release decision returned block, published as a pre-release on the owner's instruction),
not installed anywhere. Node agent unchanged (0.10.34). No change to what the ICS does at runtime: tests, lint
rules, a release tool and documentation.

### Security
- **Secure development directive applied to Office Unbound** ([report](docs/status/secure-development-directive.md), roadmap P2.22):
  - Execution contract: `ics/tests/test_execution_contract.py` lists all 18 process launches in shipped Python with their reason; a new one
    fails until reviewed. Each passes an argument vector, never a shell, and bounds its run time.
  - Deny by default: `ics/tests/test_route_access.py` sends every one of the 221 non-public route/method pairs an anonymous and a
    forged-cookie request (each from its own address, so throttles cannot hide a route) and requires 401/403 with no rows changed; the 15
    public routes are listed with their reasons. An injected open route is caught.
  - Release decision per commit: `scripts/release_decision.py` computes allow/block from check runs on the exact commit, the
    remediation register, dated exceptions, open security alerts and version records; the full local gate and install/upgrade items stay
    `not_verified` without evidence bound to the commit. First run: **0.14.14 is blocked** (IMG-H1 High open; no full-gate evidence).
  - Safe rendering: the console's ESLint forbids `v-html`, raw-HTML properties, `eval` and `new Function`; the six first-party browser
    scripts shipped from `blueprints/` (chat and meeting add-ons, brand script, webmail plugin, phone page) are linted by
    `npm run lint:shipped` in CI, and a test keeps that list complete.
  - Pull requests carry a security contract (authorization, input contract, side effects, failure behaviour, secrets, tests).
- [Every locked copy of zbus and zvariant is checked](ics/tests/test_desktop_dbus_lock.py) so the desktop D-Bus fixes of 0.14.14 cannot
  regress (PR #64).
- Release process finding: 0.14.13 and 0.14.14 were tagged while IMG-H1 was open and without the full local gate (both disclosed in the
  notes). The release checklist now starts with the decision tool.

## [0.14.14] - 2026-12-29
Tagged v0.14.14 on 2026-12-30 (unsigned), not installed anywhere. Node agent unchanged (0.10.34). No ICS backend code change.

### Security
- **Desktop app: zbus 5.19.2 and zvariant 5.15.2** (RUSTSEC-2026-0740 and RUSTSEC-2026-0741, both Medium, published 2026-12-29; Linux-only
  dependencies, in no released desktop build). zbus 5.19.2 also fixes RUSTSEC-2026-0724, so its dated exception (DEP-M3) is removed and
  the rust-audit gate ignores no advisory. Only the four zbus/zvariant crates changed in `desktop/Cargo.lock`.
- **bleach GHSA-g75f-g53v-794x (Synapse image, DEP-M4): dated exception until 2027-01-31.** No fixed release exists. The advisory needs
  `linkify(..., parse_email=True)`; Synapse 1.165.0 calls `bleach.linkify` only with the default `parse_email=False` (read in the PyPI
  sdist), so the slow path is not reachable. The exception applies only to the Synapse lock.

### Added
- **ESLint for the console** (engineering-standards gap G4): `npm run lint` in `ics/frontend` (ESLint 10.17, typescript-eslint 8.76,
  eslint-plugin-vue 10.13 essential rules; all pinned exactly, each released at least two weeks ago) runs in the frontend workflow and
  fails on any warning. Rule changes are reviewed and commented in `eslint.config.js`: `no-undef` is left to TypeScript; the wizards' shared
  step model may be updated by its step components, but reassigning a prop still fails; tests may use `any` for fakes on `window`.
- **PHP syntax check in CI** (engineering-standards gap G5, part 1): the lint workflow runs `php -l` (PHP 8.3, as on the Ubuntu 24.04
  targets) on every tracked PHP file (the grommunio-web dashboard plugin and the reader page) and fails on a syntax error or when it finds
  no files. PHPStan is still not run.

### Removed
- Dead console code found by ESLint: the old sign-in account form logic in the apps panel (replaced by the People panel in 0.8.0 and no
  longer shown), and unused imports in six views. The console bundle is rebuilt (two builds identical, 370 KiB).

## [0.14.13] - 2026-12-29
Tagged v0.14.13 on 2026-12-29 (unsigned), not installed anywhere. Node agent unchanged (0.10.34). No ICS backend code change.

### Security
- **Finding IMG-H1 (High): image recipes now take the Ubuntu security updates.** OpenSSF Scorecard's Vulnerabilities alert and an
  osv-scanner 2.7.1 run showed that the shipped OCI images keep the base image's release-day packages: the recipes ran `apt-get install`
  without `upgrade`. The SBOM of the deployed Synapse image lists openssl 3.0.13-0ubuntu3, python3.12 3.12.3-1, curl and others with
  critical- and high-rated advisories; Element Web carries the same base with nginx 1.24.0-2ubuntu7. The same gap was in Jitsi (4 images),
  MAS, the office image and the PBX image. Every apt recipe now refuses a base without `noble-security` and runs `apt-get -y upgrade` before
  installing, as Keycloak and OpenCloud already did; `ics/tests/test_image_security_updates.py` keeps it that way.
  **The deployed images do not change until they are rebuilt, re-signed and re-pinned**, which needs root on the ICS (owner action).
- Jitsi web layer (ou2) states its non-root user explicitly (it already inherited uid 10080; Trivy flagged the layer file).

## [0.14.12] - 2026-12-28
Tagged v0.14.12 on 2026-12-28 (unsigned tag, GitHub pre-release); not installed on the ICS yet. Node agent unchanged (0.10.34). No ICS backend code change; the console is rebuilt
with the same sources and a stricter type check.

### Security
- **Build inputs pinned** (#54, #59): the identity image build checks local SHA-256 pins for Keycloak 26.8.2 and OpenCloud 9.1.0 and reads
  release metadata as data; the unpinned pip self-upgrade is gone; the NSIS 3.13 installer is verified against SHA-256 before it runs.
  Addresses Scorecard alerts #152, #153 and #154.
- **Windows installer CI job isolated** (#38): no Cargo or npm cache sharing in the job that consumes artifacts from other runs, and
  previous installers are taken only from successful builds.
- **CI actions updated** (#38): ten pinned GitHub Actions updates (for example actions/checkout 7.0.1, setup-python 7.1.0), still pinned by
  full commit SHA.

### Changed
- **Desktop app: quick-xml 0.42** (#58, P11.8). WebDAV file names and references are preserved as before; and **windows-sys 0.101.0**
  (#60) for the Windows bindings.
- **Console type check** (#42): `npm run typecheck` now runs vue-tsc (TypeScript 6 compiler API, needed for Vue templates), a compiler
  lock test and the TypeScript 7 compiler on the same project; all three must pass.
- **Console bundle rebuilt** from the locked dependencies. The dependency updates since 0.14.10 (#52, #42) were merged without rebuilding
  `ics/ics/static`, so the shipped files no longer matched a build of `main`. Two builds produce identical files.
- **Roadmap tooling**: `scripts/check_branch_sync.py` checks incoming and outgoing roadmap history separately before syncing a branch.

## [0.14.11] - 2026-12-27
Tagged v0.14.11 on 2026-12-28 (unsigned tag, GitHub pre-release); not installed on the ICS yet. Node agent unchanged (0.10.34). No ICS code change.

### Security
- **Desktop lock file: yanked `field-offset` 0.3.6 replaced by 0.3.8.** The required rust-audit check (`--deny yanked`) failed on it.
  It reaches only Linux builds (through gtk), and the desktop app ships only Windows and macOS builds.
- **rust-audit gate: one dated exception** (owner decision 2026-12-27, "Dated exception"). RUSTSEC-2026-0724 in `zbus` 5.19.0
  (a D-Bus message with an unknown header field can cut a program off from D-Bus) is fixed only in zbus 6.9.0. The only parent,
  `tauri-plugin-single-instance` 2.5.5 (its newest release), still requires zbus 5, and only on Linux, so no shipped binary contains it.
  `.github/pip-audit-exceptions.txt` now also holds RustSec ids: they apply only to a `Cargo.lock` and become `cargo audit --ignore=<id>`;
  the line expires 2027-01-31 (DEP-M3). Every pull request was blocked by this check until now.
- **Weekly OSV gate reads the same dated Rust exception** (it knew only Python ones), so it lists zbus as a documented exception until
  2027-01-31 instead of failing; any other crate, lock file or an expired line still fails.

### Changed (CI)
- `dev-status`: a branch's first push reconciles only its own commits (from the merge base with `main`), so new branches no longer fail
  on an older commit already on `main`.

## [0.14.10] - 2026-12-23
Tagged v0.14.10 on 2026-12-25 (unsigned tag, GitHub pre-release); not installed on the ICS yet. Node agent unchanged (0.10.34).

### Added
- **Automatic ICS updates from GitHub, by the owner's choice** (owner decision 2026-12-23, "fully automatic, no signing"). With one more
  signature (`approve-ics-upgrade.sh X.Y.Z install auto`, also `.ps1`), the owner consents once; the installer verifies that consent as
  root and switches on a daily root timer that installs every newer release tag on `main`, backup first, without a signature per update.
  A release whose automatic install fails twice is left for a person. Off again: delete `/etc/office-unbound/ics-upgrade-auto`. Accepted
  risk AUTO-1: whoever can push a release tag can run code as root on the ICS.

### Security
- **pip-audit gate: one dated exception** (owner decision 2026-12-24). The main ruleset now requires the Python audit to pass; it failed only
  on pillow GHSA-rr9w-vmjp-9cg9, for which no fixed release exists (a crash in ImageMath, which neither Synapse's thumbnailer nor the lab
  tests use). `.github/pip-audit-exceptions.txt` exempts exactly that advisory in the two lock files that contain pillow until 2027-01-31;
  the gate fails again by itself after that date, and every other vulnerability still fails it (register row DEP-M2, accepted risk).

### Changed
- The Windows approval script is tested (PowerShell 7): its setup command is identical to the shell one, its blocks verify.
- Remediation register: file:line fix locations for PHP-2026-12 and DEP-H2.

## [0.14.9] - 2026-12-23
Published as part of v0.14.10 (2026-12-25, unsigned tag); not installed on the ICS yet. Node agent unchanged (0.10.34).

### Changed
- **Public entry: the grant command is on the DNS tab.** Until a deployment's names are published, its *Public entry* line shows the
  exact `sudo ou-public-route grant ...` command (its gateway address and names only) with **Copy**. Run it in your own terminal, then
  choose Publish again. Before, the command was only at the end of the job log. The console never runs it; granting stays root's decision.

## [0.14.8] - 2026-12-23
Published as part of v0.14.10 (2026-12-25, unsigned tag); not installed on the ICS yet. Node agent unchanged (0.10.34).

### Changed
- **One-time setup for signed ICS upgrades is two pastes.** `sh approve-ics-upgrade.sh setup` (Windows: `approve-ics-upgrade.ps1 setup`)
  on the owner's computer makes the SSH key if there is none and prints one command for the ICS host. Run in the owner's own terminal,
  that command fetches the release commit from GitHub itself into a root-owned temporary directory (git checks the commit id), installs
  the upgrade helper with the owner's public key and removes the directory. Before, the owner checked out a tag in the operator's
  checkout and copied the key line by hand. The Windows `setup` has not been run yet.

## [0.14.7] - 2026-12-23
Published as part of v0.14.10 (2026-12-25, unsigned tag); not installed on the ICS yet. Node agent unchanged (0.10.34).

### Added
- **Publish again for the public entry.** A deployment's **DNS** tab now shows a *Public entry* line: its gateway, its public names and
  the last publish attempt (Published, or Not published with the reason the host gave, for example a missing grant). **Publish again**
  retries it as the approved action `deployment.public.publish` (operators, normal risk, job and audit `deployment.public_published`).
  Before, a refused publish could only be fixed by an unrelated change or by editing nginx by hand. The retry takes only the deployment
  name; the names and the address come from the applied plan, and the host's own grant still decides what may be routed. Unlike the
  best-effort step of a new deployment, a refusal fails the job so its reason stays on the job.

## [0.14.6] - 2026-12-22
Published as part of v0.14.10 (2026-12-25, unsigned tag); not installed on the ICS yet. Node agent 0.10.34 (`0.10.34-ou53`).

### Security
- **Desktop app chat: matrix-sdk 0.20.1** (RUSTSEC-2026-0699 to -0704: a homeserver could inject signing keys during verification or read
  encrypted history through verification invites; a message could be sent unencrypted in a new encrypted room).
- **PHP security floor for groupware nodes** (PHP 2026-12-17 security releases, USN-9888-1, DLA-4993-1; 15 CVEs): every `php8.3-*`
  package the groupware uses is pinned at `8.3.6-0ubuntu0.24.04.15` or newer and installed in one apt transaction. The next
  deployment upgrade brings existing nodes up to it, even when no Office Unbound package changed. Node agent **0.10.34** reports
  each node's PHP state read-only (`pkg.security_status`): revisions, package origin, PHP-FPM processes still running a replaced
  binary, and the php-mapi ABI. The ICS compares the report with a reviewed baseline (`blueprints/catalog/security/php.yaml`):
  - a new or upgraded groupware node that is still vulnerable fails its `security.verify` step: it is not published, and a rollout halts;
  - a rollback records the result instead of failing;
  - a daily `php_security` check alerts like any other check;
  - the deployment's new **Security** tab shows GREEN / YELLOW / RED / GRAY / N/A per node, with history, "Check security now" and a
    remediation preview;
  - the weekly audit checks the baseline against the distributions' security archives.

  Not yet on any deployment: [procedure](docs/admin/php-security.md), [tests](ics/tests/test_php_security.py).

### Added
- **Security & Code Quality program** ([engineering standards, part P1–P9](docs/ENGINEERING-STANDARDS.md), [testing](docs/TESTING.md),
  [release checklist](docs/RELEASE_CHECKLIST.md)): a weekly workflow (`quality-weekly.yml`) with OSV-Scanner over every lock file,
  Trivy, Hadolint, a CycloneDX SBOM of the source tree and an audit report that distinguishes PASS/FAIL/WARNING/NOT RUN; dependency
  review on pull requests; a code-quality ratchet on every pull request (complexity, unused code, oversized modules, ShellCheck over
  all 191 scripts, console bundle size; [baseline](docs/status/quality-baseline.json)); Python coverage in CI; the portal and
  migration test suites now run in CI. Evidence: [baseline](docs/status/engineering-standards-baseline.md).
- **Express deployment path** in the New deployment wizard (and **New deployment** on a customer's page opens it with that customer
  and domain filled in): enter the domain and the number of users on step 1 and choose **Skip to
  plan review**; the customer identifier and environment name fill in from the domain, and steps 2-4 use their recommended values
  (each validated, each still editable). ([guide](docs/admin/deploying-a-customer.md), [e2e](ics/e2e/specs/08k-deploy-express.spec.ts))
- **One-command ICS update approval**: `scripts/approve-ics-upgrade.sh` (Linux/macOS; `.ps1` for Windows, not yet run) looks up
  the release commit on GitHub, writes and signs the approval line and prints one block; `scripts/apply-ics-approval.sh` on the ICS
  files it and runs the helper's check and run. ([guide](docs/admin/ics-upgrade-approval.md), [tests](ics/tests/test_ics_upgrade_helper.py))
- **DNS records in one paste**: the DNS check lists every record that is missing or wrong as one zone-file block with **Copy all**
  (required records first, long TXT values split correctly), so the customer's DNS provider gets them in one import instead of row by row
  ([test](ics/frontend/src/views/tenants/tenants.test.ts)).
- Security & Code Quality section in the README (with live workflow badges), SECURITY.md, the security product page and the
  portal's About page ([test](portal/tests/test_portal.py)).

### Fixed
- Public entry: an in-place change that adds a service with a public name (for example chat on an existing VM) now publishes the
  new name on the console server's public entry after the services are verified (`public.publish:<gateway>`); before, the name only
  routed once someone added it by hand ([test](ics/tests/test_deploy_inplace.py)).
- Portal: chat bubble and Phone entry stayed hidden for the first 5 minutes after the portal VM booted (the availability cache
  started at monotonic time 0); found when the portal tests first ran in CI on freshly booted runners
  ([regression test](portal/tests/test_portal.py)).
- Portal tests left signed-in test clients open; with Ubuntu 24.04's anyio the test process then never exited (CI hang).
- Desktop: `@tauri-apps/api`/`cli` 2.13.0 to match the tauri 2.13.1 crate from 0.14.3; every desktop build stopped at Tauri's
  version-match check since then.
- Six ShellCheck errors in deploy scripts (a misplaced directive that stopped `pve-sdn-prereq.sh` from being checked, ambiguous
  `$var[` expansions in the ICS package scripts, two sourced env files without a shell directive).

## [0.14.5] - 2026-12-17

### Security
- **Directory passwords are hashed with argon2id instead of salted SHA-1** (finding ES-M1, P2.19; node agent 0.10.33-ou52).
  - The agent loads slapd's `argon2` module (19 MiB, 2 passes, 1 lane: the OWASP minimum) and sets `olcPasswordHash: {ARGON2}`, so
    password changes made in sign-in (Keycloak's Password Modify request) are also stored as argon2id. It hashes the passwords it
    sets with `slappasswd`, reading the password on stdin.
  - A directory set up by an older agent is upgraded before its first new password is written. Existing `{SSHA}` passwords keep
    working until they are next changed.
  - Checked against a real slapd 2.6.10 (`blueprints/lab/ldap-argon2/run.sh`). New tests in `test_agent_ldap_argon2.py`.
  - Reaches deployments only after this ICS release is installed and the agent is rolled out.
- **First CodeQL run triaged (146 alerts).** Findings fixed:
  - ES-M2 (Medium): the logo upload's SVG check could be made to backtrack for minutes with a 1.4 KB file. It is now a linear scan.
  - ES-L3 (Low): portal admin paths with `..` could reach other tenant-API endpoints. They are refused before any request is sent.
  - ES-L2 (Low): the CAA and MX checks now match whole domains.

  Hardening: the Windows installer takes the sync engine only from a trusted engine run; the upgrade log is administrators-only; the
  console's TLS check sets TLS 1.2 explicitly. Every other alert has a recorded reason in
  [engineering-standards-baseline.md](docs/status/engineering-standards-baseline.md).
- **Engineering standards adopted** ([ENGINEERING-STANDARDS.md](docs/ENGINEERING-STANDARDS.md), owner 2026-12-16), with a baseline
  audit, a check-coverage map and an exception register ([engineering-standards-baseline.md](docs/status/engineering-standards-baseline.md)).
- New CI checks: a ruff gate on runtime Python (pyflakes errors and flake8-bandit security rules; reviewed exceptions are documented),
  CodeQL `security-extended` for Python, TypeScript and Actions, and Dependabot version updates for Actions, npm and Cargo.
- Bandit baseline: 241 items triaged.
  - ES-M1 (Medium): directory user passwords were stored as salted SHA-1. Fixed in this release (above).
  - ES-L1 (Low, fixed): the migration DNS checker used predictable query ids and accepted answers from any source. It now uses
    `secrets` and connected UDP, with a regression test that fails on the old code.

## [0.14.4] - 2026-12-13

### Security
- **ICS updates with the owner's signed approval instead of the sudo password** (owner decision 2026-12-13, "option 2";
  [ics-upgrade-approval.md](docs/admin/ics-upgrade-approval.md)). `ou-ics-upgrade` (root-owned, installed once by the owner with
  `install-upgrade-helper.sh`) runs the root steps (bundle, install, restart-nginx, restart-postgresql) only when the owner signed a
  one-line approval with an SSH key that stays on the owner's computer:
  - the approval names the exact commit, the steps, an expiry (at most 14 days ahead) and a one-time nonce;
  - the helper fetches that commit itself from GitHub (https only; a local checkout is refused) and checks HEAD and VERSION;
  - everything runs with a clean environment.

  The sudo rule `ou-priv-upgrade` allows exactly `check|run X.Y.Z`. The operator's own dev and beta signing keys are not trusted.
  `release-bundle.sh` signs and uploads a bundle the helper built. 26 tests (`test_ics_upgrade_helper.py`).

### Tests
- The kernel syntax check of the guest firewall ruleset (`nft -c`, needs root) is its own test and is skipped, with the reason, where
  there is no passwordless sudo, which is the ICS host since OA-1. The ruleset content assertions run everywhere. Gate 0248 had failed
  on it after OA-1.

### Operations
- OA-1 privilege separation applied on the reference ICS host (2026-12-13): no `NOPASSWD: ALL` for the operator account; the last four
  High findings are Fixed on main ([privsep-applied-2026-12-13.md](docs/status/privsep-applied-2026-12-13.md)). Beta scorecard ≈ 68%.

## [0.14.3] - 2026-12-13

Maintenance release from the Dec 12 audit; details and before/after numbers are in
[maintenance-2026-12-12.md](docs/status/maintenance-2026-12-12.md). Nothing in it is deployed by this release on request.

### Security
- **Desktop dependencies updated** (`cargo update`: tauri 2.13.1, glib 0.22.11 and the GTK stack): the glib `VariantStrIter`
  unsoundness (RUSTSEC-2024-0429, GHSA-wrw7-89jp-8q8g) is gone; `proc-macro-error` (unmaintained) dropped out. `cargo audit`: 0
  vulnerabilities, 0 unsound, 5 unmaintained, each documented in
  [rust-dependency-exceptions.md](docs/status/rust-dependency-exceptions.md) with its parent chain.
- **Weekly Rust audit in CI** (`security.yml` job `rust-audit`, cargo-audit 0.23.0 pinned): fails on a vulnerability, an unsound or
  yanked crate, or an unmaintained crate missing from the exceptions file (`.github/scripts/rust_audit_check.py`). pip-audit now
  checks every hash-pinned lock file in the repo, not only the ICS runtime lock.
- **Secret-pattern review**: the full history, scanned with gitleaks' default rules and no allowlists, has 27 flagged lines. None is
  a credential: they are public key fingerprints and pins, a test JWT, a PEM header check, prose, and unit-test fakes. No allowlist
  was widened and no value was displayed.

### Fixed
- **Phone app**: the async sign-in callback and back-channel logout no longer block the event loop. OIDC discovery and JWKS use a
  shared async client with a 10 s timeout. Keys are cached for 5 min, with at most one refetch per 10 s when an unknown `kid` arrives.
  Revocation runs in worker threads. An unreachable sign-in service gives 502 instead of a 500. This is fixed in both copies (image
  and lab spike); `test_phone_app_async.py` has 13 tests.
- **Desktop (Windows)**: Tauri 2.13 renamed `Error::InvalidWindowUrl` to `InvalidWebviewUrl`, and the Windows-only profile code no
  longer compiled. The Linux build hid this. The Windows cross-build is verified.
- `tenant_admin/service.py`: the `authenticate()` return annotation resolves (`deployment` imported at module level; no cycle).
- Tenant VM view (`tenants_api._vms`): one query for all node agents instead of one per VM.
- Runtime lint (pyflakes): 82 findings → 0 in `ics/ics`, `ics/agent`, `portal/app` and `migration`. Unused imports and dead
  variables are removed. Where the call had a purpose, the call stays and only the unused name goes:
  - the policy validation in SSH offboarding;
  - the absolute-URL check of `PORTAL_BASE_URL`.

  Also fixed: 5 unused `dict.items()` keys and a duplicate `"usermod"` in a test set.

### Changed
- **Python dependencies**: test tools left the runtime lock (`requirements.lock` has no pytest any more). New hash-locked
  `requirements-dev.txt` / `requirements-dev.lock` add pytest and httpx2 (Starlette's TestClient backend, no deprecation warning).
  The lab tests got a hashed lock. `scripts/check_python_locks.py` keeps all 8 locks consistent: hashes, copies equal to the masters,
  and `--require-hashes` on every install. It runs in CI.
- **Faster tests**:
  - `scripts/pytest_shards.py` runs the backend suite in N processes, each with its own test database, balanced by measured
    durations (`ics/tests/durations.json`). 4 shards: 25 min instead of 91 min serial.
  - The SSH test node's fake tools import `ssl`/`urllib` only when they call the simulator: about a quarter less time per
    onboarding test.

## [0.14.2] - 2026-12-13

### Fixed
- **A brand-only change now reaches running deployments.**
  - **The bug:** `state.plan_resources` recorded each component's `config_revision` but not its brand fingerprint. The upgrade steps
    for the branded components were built, but no resource counted as changed. So the diff was "empty" and the rollout preview called
    the deployment unchanged.
  - **The effect:** after 0.14.1, officeunbound8 still showed the 0.13.83 chat home page as "unchanged", and the old wording ("chats
    are end-to-end encrypted, confirm each new device") stayed live.
  - **The fix:** the brand fingerprint is now a resource field. The first rollout after this release reconfigures identity, files,
    groupware and chat in place, with no restart of their data. `test_deploy_inplace.py` asserts that the diff is not empty and that
    brand is the only field that changed.

## [0.14.1] - 2026-12-13

### Fixed
- **Chat home page wording now reaches running deployments.** The brand fingerprint that reconfigures branded apps in place
  (`brand.digest()`) covered only the template folder, not the text `brand.py` generates. So 0.13.83's chat home page ("no keys or
  codes, encryption optional per room") never rolled out, and running deployments still said chats were end-to-end encrypted and asked
  users to confirm each new device. The fingerprint now also covers the generated chat home page, sign-in theme, and Files and webmail
  skins (rendered for a fixed placeholder address, so it is the same for every deployment). Rolling out 0.14.1 reconfigures the four
  branded components (identity, files, groupware, chat) in place, once. Regression test: `test_brand_digest_covers_text_generated_in_python`.

## [0.14.0] - 2026-12-12

### Beta
- **The invite-only beta opens** (owner 2026-12-12: "lets get beta launched"; ADR-0011 amendment: beta from 0.14.0 "Nimbus").
  README, release notes, the install guide and STATUS say beta; GitHub releases are titled "(beta)" and stay pre-releases.
- **Beta scope** in [known limitations](docs/admin/known-limitations.md#beta-scope-0140): PBS backup/restore and device tests are out of
  the gate by owner decision and listed as untested; network isolation between customers and external mail wait on the owner's Proxmox
  login and DNS. [BETA-REPORT.md](docs/status/BETA-REPORT.md) has the launch section; the scorecard is not re-scored upward.
- Console test admin (`claude-e2e`) re-enrolled: new password and authenticator, nothing printed (BETA-REPORT step 6).
- Known limitations: the removed demo deployment is no longer described as running.

## [0.13.83] - 2026-12-12

### Fixed
- **Chat start page** still said every direct message and private room is end-to-end encrypted and that chat asks to confirm each new
  device (seen in the 0.13.82 live check). It now says chat works on every device with no keys, and how to turn encryption on for a
  sensitive room (P6.5).

### Verified live (0.13.82 on officeunbound8)
- Rollout "chat without encryption keys" (snapshot, chat upgrade, health check; completed). The well-known serves
  `io.element.e2ee.default=false`; chat serves the patched Element bundle (sha256 `c7acfacb…`, `Cache-Control: no-cache`).
- A new person signed in to chat in a fresh browser: Element loaded in 5 s with **no** security screen and **no** key toast; the
  *New room* dialog shows *Enable end-to-end encryption* off and available
  (`docs/screenshots/chat-0.13.82/`). The person was created with a password containing spaces and symbols (0.13.80) and deleted after.
- ICS 0.13.82 installed after a backup.

## [0.13.82] - 2026-12-12

### Changed
- **Chat just works, no encryption keys** (owner 2026-12-12: "chat is WAY too complicated with encryption keys, etc. it should just
  WORK"; decision [ADR-0025](docs/adr/0025-chat-encryption-optional.md), P6.5). New rooms and direct messages are no longer end-to-end
  encrypted (well-known `io.element.e2ee.default=false`): history on every browser and computer, server search, no recovery key, no
  "Confirm your digital identity". Anyone can still turn encryption on for a room (never `force_disable`). Element **1.12.35-ou3**
  (one layer on the signed ou2 image; `blueprints/build/collab/element-web-ou3/`, refuses any but the exact upstream bundle) shows its key
  screens and toasts only to people in an encrypted room. Rooms already encrypted stay encrypted; nothing is decrypted or escrowed.
  Image `sha256:fd0dc51f…`: runner scan pass (236 ids, max CVSS 9.8, same base as ou2), dev-signed, published to the artifact service.
  Chat `config_revision` 12; Element bundles now revalidate instead of being cached heuristically.
- **Demo organisation**: the seed creates unencrypted rooms and posts their messages itself (earlier encrypted rooms: unchanged procedure).
- Docs: user guide chat section, known limitations (unencrypted chat is readable by the organisation's server administrators).

### Tests
- `ics/tests/test_chat_encryption_optional.py` (10): well-known default without force_disable, catalog pin, both image hash checks, all
  three prompts gated, wrong or changed bundle refused; `ics/tests/test_demo_seed.py` updated for unencrypted rooms.

## [0.13.81] - 2026-12-12

### Fixed
- **Routing requests reset by systemd** (OU-1212-02 follow-up, P2.12): seen live after the 0.13.80 install: a second routing request one
  second after the first was reset by `ou-public-route.socket` (`MaxConnections=1`, the first helper instance was still exiting) and never
  reached the helper. Up to 4 connections may now wait; the helper's lock serializes them. Evidence:
  `ics/tests/test_public_route_security.py::test_a_second_request_queues_on_the_lock_instead_of_being_reset`.
- **Add a person**: a hint under one field (0.13.79) no longer lifts that field above the others (seen in the live screenshot).

### Verified live (0.13.80 on the ICS, officeunbound8)
- Routing helper: signed `set` from the ICS service user allowed and audited; a gateway outside the grant refused with the grant hint and
  audited, nginx unchanged; the install imported officeunbound8's grant (192.168.22.125/32, 9 names).
- Passwords with symbols: all three officeunbound8 VMs on agent 0.10.32 with `any_password`; portal 0.5.24 live; the console form lower-cases
  `Jane.Doe`, explains a short password and enables *Add person* for `Spring 2026! #ok` (screenshot, nothing submitted).
- `pkg.repair` on officeunbound8-files: nothing unfinished before or after (P5.4).

## [0.13.80] - 2026-12-12

### Changed
- **Passwords with symbols** (owner request, P4.2; node agent 0.10.32, catalog pin `0.10.32-ou51`; portal 0.5.24): a person's password
  set from the console (People, *Add a person*, Apps panel) or the deployed portal's admin area may now be 8 to 128 printable characters,
  symbols and inner spaces included (passphrases); control and line characters and a space at the start or end are refused. The password
  still reaches the directory only as a salted hash and is checked by an LDAP bind, so nothing needs escaping. A deployment whose directory
  VM runs an older agent keeps the old rule: the console refuses a password with symbols with "update the deployment's agent (Rollouts)"
  before anything is changed. Evidence: `ics/tests/test_deploy_accounts.py`, `ics/frontend/src/components/peopleForm.test.ts`,
  `portal/tests/test_admin.py`.

## [0.13.79] - 2026-12-12

### Fixed
- **"Add person" greyed out with no reason** (owner bug report, P4.2): the console's *Add a person* form (deployment People tab and the
  tenant view) kept the button disabled while a field did not meet the directory's rules, without saying which. Each field now shows what
  it needs (for example "At least 8 characters (5 so far)", "Only the part before @", "symbols such as ! @ # are not accepted yet"), the
  missing items are listed next to the button and in its tooltip, and the user name is lower-cased as it is typed instead of being refused.
  The rules themselves are unchanged (passwords: letters, digits, - and _; allowing symbols needs a node-agent change, tracked as a known
  limitation). Evidence: `ics/frontend/src/components/peopleForm.test.ts`.

## [0.13.78] - 2026-12-12

### Fixed
- **Routing helper time limits** (OU-1212-02 follow-up, P2.12): systemd stopped the helper after 120 s, shorter than a worst-case change
  with a slow nginx (90 s lock wait, `nginx -t`, reload and check, then a full restore: about 570 s), and the console gave up after 120 s.
  The helper unit now allows 600 s and the console waits 600 s, so a slow change is finished or restored, never cut off half way (an
  interrupted run was already undone at the next request). Evidence: `ics/tests/test_public_route_security.py::test_the_unit_and_the_client_wait_for_a_worst_case_transaction`.

## [0.13.77] - 2026-12-12

### Fixed
- **False capacity forecast warnings** (P5.2, owner report): after deployments were created, pve06's memory rose for about 40 hours (ZFS
  cache and guest memory filling up, which levels off) and that short line was extended 33 days ahead into a capacity warning. A forecast now
  alerts only for a date within 3x the history its trend is fitted on: 40 h of growth can warn about the next 5 days; a 30-day warning
  needs 10 days of sustained growth. A resource already at or over its threshold still alerts at once. The forecast view keeps showing the
  projected date with the note "growing, but N h of trend cannot predict N days ahead". Evidence: `ics/tests/test_capacity.py`.

## [0.13.76] - 2026-12-12

### Security
- **Routing helper authorization (OU-1212-01, High).** The root helper behind `ou-public-route.socket` no longer trusts the ICS. Every
  `publish`, gateway change (`set`) and `unpublish` must (1) be signed with the ICS routing key (Ed25519, valid at most 120 s, single-use
  nonce, exact field allowlist) and (2) stay inside the deployment's **root-owned grant** in `/etc/office-unbound/route-grants/` (gateway
  ranges and host names; `*.domain` covers names below it, not the apex). Missing, unsafe (not root-owned, writable by others, symlink)
  or malformed grants and keys fail closed. Root manages grants: `sudo ou-public-route grant|revoke|grants`; a refused job ends with the
  exact grant command. Every decision goes to a hash-chained audit log (`/var/log/office-unbound/public-route.audit`). The plain line
  language works only for root on the command line. Evidence: `ics/tests/test_public_route_security.py`, `ics/tests/test_public_route.py`.
- **Transactional routing changes (OU-1212-02, High).** One lock serializes changes; a fsynced recovery journal is written before the
  first file changes; files are replaced atomically; `nginx -t`, reload and `systemctl is-active nginx` must pass. Any failure (refused
  configuration, failed reload, timeout, write error, a crash noticed at the next start) restores the previous files and verifies nginx.
  A failed restore is **CRITICAL** (journal priority crit + audit), keeps the journal and refuses further changes until recovered; a last
  known good copy is kept. Evidence: `ics/tests/test_public_route_security.py`.
- **Desktop 0.1.0-alpha.5 (OU-1212-03/04, Medium).** The app's own sign-ins (Keycloak, MAS) always run in the system browser (code +
  PKCE, loopback redirect, state/nonce/issuer/audience checked; no embedded authorization page). Each account gets its own web profile
  (cookies, storage, caches); windows of one account share it, other accounts never do; sign-out and account removal clear and delete
  it. Trade-off: the first service window of an account asks for the web sign-in once. Evidence: `ics/tests/test_desktop_session_isolation.py`,
  `cargo test --workspace` (`desktop/crates/ou-core/src/webprofile.rs`). Not yet run on a real Windows PC or Mac.
- **Privilege separation (OA-1, still an owner action).** `ics/deploy/privsep/sudoers/ou-priv-release` adds exact-argument rules for
  release-bundle signing and apt publishing, so the release flow keeps working once privsep is applied; the key manifest lists the routing
  and beta keys. Evidence: `ics/tests/test_privsep_release.py`. Not applied on this host.

### Upgrade notes
- `install.sh` creates the routing key pair (once), `/etc/office-unbound/route-grants`, `/var/lib/ou-public-route` and the audit
  directory, links `/usr/local/sbin/ou-public-route` and imports a grant for every route the host serves today (current gateway as /32,
  current names). A later move onto a tenant network needs a wider grant. See `ics/deploy/public-entry/README.md`.
- Rollback: reinstalling 0.13.75 brings the old helper back (grants and key are left in place, ignored); do not run a 0.13.76 console
  against an older helper (its signed requests are refused).

## [0.13.75] - 2026-12-12

### Added
- **Finish interrupted package installs on a VM** (P5.4, node agent 0.10.31, catalog pin `0.10.31-ou50`): new agent runbook `pkg.repair`
  (`dpkg --configure -a`, configuration files kept, no parameters, implied wherever the agent installs packages) offered as
  `runbook.execute` (normal risk: one approval) from the deployment's Diagnostics tab. The job lists the unfinished packages before and
  after and fails with dpkg's own reason when one stays unfinished. Evidence: `ics/tests/test_guest_bootstrap.py`, `test_monitor.py`,
  `test_deploy_diagnostics.py`.

## [0.13.74] - 2026-12-12

### Added
- **Node-agent logs in the diagnostic report** (P2.16): Administration > System > Diagnostic report has an optional deployment choice.
  With it, the file also holds the last 100 lines (24 hours) of the `ou-agent` journal of each VM of that deployment, read VM by VM
  through the same allowlisted, redacted and audited `guest.journal` path as the deployment's Diagnostics tab (30 s per VM; an
  unreachable or too-old agent is listed with the reason, the report never fails for it). API: `GET /api/v1/system/diagnostic-report?deployment=<slug>`.
  Evidence: `ics/tests/test_deploy_diagnostics.py`.

## [0.13.73] - 2026-12-12

### Added
- **CI: shellcheck on the installers** (P2.14): `lint.yml` runs shellcheck on `install.sh`, `ics/deploy/install.sh`, `bootstrap.sh`, the
  ICS backup script and `release-bundle.sh`; any warning fails. The six findings were resolved (one unused variable removed, five
  intended cases carry a directive with the reason). No behaviour change.
- **CI: cargo deny gate for the macOS desktop build** (P11.13): a `supply-chain` job in `desktop-macos.yml` checks advisories, licences,
  bans and sources for `aarch64-apple-darwin` and `x86_64-apple-darwin` with the same policy file as Windows.

### Documentation
- Who receives `postmaster@<domain>` (bounces, DMARC reports): add it as another address of a person (`docs/admin/users-and-access.md`).
- Tracker corrections: HA residual R1 fixed in code since 81a7d444; backup targets and schedules exist as typed actions (no console form);
  R6-H1 is code-fixed and waits on OA-1.

## [0.13.72] - 2026-12-12

### Changed
- **Every change can be rolled back from the console** (P5.1): a `deployment.change` now snapshots every existing VM it touches before the
  first step on it, also VMs without data disks (before, only VMs with data disks were snapshotted, so a change on, for example, a
  document-editing VM could not be rolled back). The plan's `snapshot_required` / `snapshot_vms` now list exactly the VMs the steps
  snapshot (component upgrades included). A VM whose only change is the node agent update still takes none. Evidence:
  `ics/tests/test_deploy_inplace.py`.

## [0.13.71] - 2026-12-12

### Added
- **SBOMs with every release** (PA-01): the release bundle now carries `sbom-<version>.tar`, one CycloneDX document per bundled artifact:
  the golden VM image (the SBOM its build made), the apt repository (from its signed Packages index: every package with version,
  architecture and sha256) and each container image (made by the pinned, checksum-verified syft from the exact image digest). The archive
  is listed in the signed bundle manifest under its own `sboms` key, so installing never downloads it and older importers ignore it;
  `scripts/release-bundle.sh` checks it is attached like every other file. The SBOMs name images by repository, never the build host's
  address. Evidence: `ics/tests/test_bundle_import.py`, a trial bundle (docs/status/host-changes.md, 2026-12-12 01:10).

## [0.13.70] - 2026-12-11

### Security
- **Locking or deleting a person now also ends their chat** (PA-12). A chat app on a phone or desktop keeps its own session at the chat
  sign-in service long after the Keycloak session that started it has ended; the back-channel logout that a lock sent reached only
  sessions Keycloak still knew, so such an app could keep reading and sending messages. A lock and a delete now lock the person's chat
  account and finish every chat session (new revocation step `chat.sessions`, node agent 0.10.30 runbook `cfg.chat_lock` on the chat VM,
  through the chat sign-in service's loopback admin API); the session list is read again and the step fails if any remains. A delete
  also closes the chat account (deactivated), so a later person with the same user name never inherits it; an unlock gives a locked chat
  account back, never a closed one. The chat administrator secret is only read, never created, by these steps; a missing one is a recorded
  failure of the step. On a chat VM with an older agent the step is reported as skipped with the version it needs. Evidence:
  `ics/tests/test_agent_chat_lock.py`, `ics/tests/test_deploy_accounts.py`.

## [0.13.69] - 2026-12-11

### Added
- **The installer sets up the public entry** (the last manual step of a fresh install). Answer yes to "Does your router forward ports 80
  and 443 from the internet to this host?" (or `--public-entry`): bootstrap installs the SNI router on the console address (each
  deployment's names pass to its gateway VM without decrypting), port 80 for their redirects and certificates, moves the console behind it
  with the PROXY protocol (still reachable only from the allowed networks; the router's own address counts as outside), opens 80/443 in
  the console firewall and adds the include to `nginx.conf`. Files a person wrote are never replaced. Lab evidence:
  [ics-installer-results.md](docs/status/ics-installer-results.md).

### Fixed
- Removing a deployment's public entry left `.prev` copies of its files behind; they are now removed once nginx accepted the removal.

## [0.13.68] - 2026-12-11

### Added
- **Diagnostic report for bug reports** (PA-81): Administration > System > **Download diagnostic report** gives one JSON file with the
  console's version, health, background services and artifact service, the host OS, every deployment's state and revision, and the last
  20 failed jobs with their errors. Redacted on the server before it leaves: values under credential-looking names, passwords in
  `key=value` form or in URLs, bearer and cookie headers, private keys, Proxmox API tokens, e-mail addresses and long random strings
  (commit and sha256 hashes, UUIDs and file paths stay readable). All-customers administrators only; each download is recorded in the audit
  log without its content. Tests seed secrets into a failed job and check that none reaches the file.

### Changed
- **Skip audit** (PA-70, [skip-audit.md](docs/status/skip-audit.md)): per suite from the 0.13.66 release gate. pytest, vitest and the
  portal skip nothing; the 148 Playwright skips are all intentional (desktop-only flows not repeated at tablet and phone widths, README
  screenshots only on request) and none hides a missing feature.
- Troubleshooting and SUPPORT point to the report; the tracker states PA-62 precisely (data disks are not mounted at creation either;
  mounting them on running deployments is a data move that needs a design and an owner decision).

## [0.13.67] - 2026-12-11

### Added
- **One command attaches a release's signed bundle** (`scripts/release-bundle.sh X.Y.Z`, [RELEASING.md](docs/RELEASING.md) step 8): builds
  it from the live artifact service, signs the manifest with the beta bundle key, verifies it with the committed public key, refuses if a
  file it references on an earlier release is missing or different on GitHub, and uploads only new files, the manifest last. The bundle
  builder no longer keeps local copies of files that are already attached to an earlier release (4.3 GB per release before).
- **Community files** (PA-51): code of conduct, support page, issue templates (bug, installation problem, feature request; security goes to
  the private form) and a pull request checklist; labels `alpha`, `installation` and `deployment`.

### Changed
- STATUS and the public-readiness tracker reflect the 2026-12-11 state: signed public artifacts and unauthenticated downloads verified
  with the beta key, the public entry live on the reference install (PA-01, PA-03, PA-50, PA-51).
- Evidence: the released v0.13.66 one-liner on another brand-new machine under `umask 077` succeeded in one pass
  ([ics-installer-results.md](docs/status/ics-installer-results.md) row 7).

## [0.13.66] - 2026-12-11

### Fixed
- **The one-line install works whatever the host's umask.** Found on the first fully public run (fresh Ubuntu 24.04, release v0.13.65 from
  GitHub, run under `umask 077`): the source clone and `/opt/office-unbound/ics` were readable by root only, so the console service could
  not start (`200/CHDIR`) and bootstrap stopped with "/readyz did not become ready". `install.sh`, `ics/deploy/install.sh` and
  `bootstrap.sh` now set `umask 022` themselves (every secret is still written under its own `umask 077` or `chmod`), and the code trees are
  made world-readable, never writable (`go-w,a+rX`), which also repairs a host left in that state.
- **A first install that stopped half way can simply be run again.** Re-running the one-liner said "already installed; nothing to do".
  A finished fresh install now leaves `/etc/office-unbound/install-complete`; without it and with no running console, the installer runs
  the fresh install again (bootstrap is idempotent and keeps existing keys and data). Earlier installs with a running console still upgrade.
  Evidence: [ics-installer-results.md](docs/status/ics-installer-results.md).

## [0.13.65] - 2026-12-11

### Added
- **A fresh install gets everything it needs to deploy** (PA-01; owner 2026-12-11: "yes, use a beta key"). Each release can carry a signed
  bundle: the golden VM image, the signed package repository and the container images, exactly as built and signed by the release pipeline
  (about 4.5 GB; files already attached to an earlier release are referenced, not uploaded again). Its manifest is signed with a separate,
  clearly labelled **beta** release-bundle key (`blueprints/build/keys/ou-release-beta.*`) until the production key ceremony. The
  copy-paste installer now sets up the artifact service and runs `ou-bundle-import`, which verifies the manifest signature before anything
  else, every file by size and sha256, unpacks plain files only, publishes through `ou-artifact-publish` (channel-key and image-signature
  checks again) and fills in the golden-image trust settings. `--no-artifacts` skips it; a failed download never undoes the install.
- The public keys a fresh console needs (image signing key, golden-image release key, test-runner key) are now in `blueprints/build/keys`.

## [0.13.64] - 2026-12-11

### Added
- **No hand edits of nginx for a new deployment** (PA-03; owner: "make sure install is simple"). The last step of creating a deployment
  publishes its gateway's public names on this console server (`public.publish:<gateway>`): the root helper `ou-public-route` writes three
  generated files in `/etc/nginx/ou-public.d/` (the names, the second hop on 443, port 80), checks with `nginx -t` and rolls back on failure.
  Destroying a deployment removes them first; moving it onto a tenant network rewrites them. Names already routed (the console's own name,
  another deployment) and addresses of this host are refused. Best effort: a refusal is written to the job log and never fails the deployment.
- **`--single-admin`** for the installer and `bootstrap.sh`, and the question "Will you be the only administrator?" (default no): sets
  `ICS_APPROVAL_MODE=single_admin` (ADR-0017) instead of a hand edit of `ics.env`.

### Fixed
- **The one-line installer on a fresh machine** (first real runs, Ubuntu 24.04 and Debian 12): run as root (no `sudo`, e.g. minimal
  Debian) `--yes` stopped with "missing: --admin USER"; the first administrator now defaults to `admin`. Both systems then installed, the
  first administrator enrolled and signed in, and a re-run was a no-op ([results](docs/status/ics-installer-results.md)).
- The installer's closing message described API calls; it now gives three sign-in steps: the certificate command, the enrollment link (the
  page pre-fills the user name from `?user=`) and the sign-in address.

## [0.13.63] - 2026-12-11

### Fixed
- **The console's screens from 0.13.61 and 0.13.62 now actually ship.** The console's built pages are kept in the repository
  (`ics/ics/static`), and both releases were tagged without rebuilding them: their server changes were live, but the Incidents page's
  Dismiss and Remove, the plain-language network explainer, the capacity "Changed recently" text and the "Isolate a tenant" wizard were
  not (the wizard's address answered "Page not found"). This release is the rebuilt bundle only; it is byte-for-byte the bundle the
  0.13.62 release gate built and tested (gate 0222: e2e 586 passed).

## [0.13.62] - 2026-12-11

### Added
- **"Isolate a tenant" wizard** (owner: "we should have a simple wizard to do that"). One guided path on Customer networks: **Node**
  (is the node prepared and can this console reach the tenant networks; if not, a button to the prepare wizard, which now ends with
  "Continue: isolate a tenant"), **Tenant** (chosen for you when there is one), **Network** (creates the tenant's network and checks its
  isolation), **Move** (shows the order, the expected interruption, the new addresses and what happens on failure, then moves the
  deployment) and **Done**. Each change is the same approved plan and job as before; the wizard only chains them and shows their
  progress, and it cannot skip a step that is not finished (`ics/e2e/specs/08j-network-isolate-wizard.spec.ts`; accessibility scan of the
  new page in light and dark).

## [0.13.61] - 2026-12-10

### Added
- **Dismiss an incident that is not a real problem** (owner: "incidents that show up are kind of false positives, they also need a way
  to dismiss"). New action `incident.dismiss` closes an open or acknowledged incident with a required reason: it stops its
  notifications, and a new incident opens only if the check recovers and then fails again. Low risk like acknowledging, and
  dismissals count toward the same per-person hourly burst limit, after which someone else has to approve (review M4: one person
  must not silence alerting alone). The Incidents page shows **Dismiss** with a reason field, and its filter is now
  Active / Closed / All (migration `0022x`; `ics/tests/test_cleanup_actions.py`).
- **Clean up old incidents and node-agent records** (owner: "cleanup old deployments, incidents, etc."). `incident.forget` removes a
  recovered or dismissed incident (**Remove incident** on the Incidents page), and `node.forget` removes the record of a
  decommissioned node agent. Both are for administrators, need an approval, and are written to the audit log, which keeps every
  earlier event.

- **Network isolation explained in plain words** (owner: "it should explain in SIMPLE terms HOW to do. Will it be vlan tagged/etc").
  Customer networks and the setup wizard now say what it is: no VLANs and nothing to change on your switch or router (the tenant
  networks live inside the Proxmox node, which routes and NATs them), what the firewall allows and blocks, the one-node limit, and a
  four-step checklist that ticks itself off from the real state (`ics/e2e/specs/08i-network-howto.spec.ts`).

- **Moving a deployment onto its tenant network leaves nothing to edit by hand** (owner: "yes, do that"). Right after the gateway VM
  moves, a new step `public.entry:<gateway VM>` points this console server's public entry (port 443 name map and the port-80 site) at the
  gateway's new address. The console service still never runs anything as root: like the console access helper, it hands one line
  (`<deployment> <address>`) to a root helper over a socket (`ou-public-route.socket`). The helper accepts only an address inside
  `/etc/office-unbound/public-route.allow` (default `10.64.0.0/16`), changes only lines tagged `# ou-gateway:<deployment>`, checks with
  `nginx -t`, and puts the previous files back on failure (`ics/tests/test_public_route.py`, `ics/tests/test_network_move.py`).

### Fixed
- **The capacity forecast no longer reads VMs being added or removed as growth** (owner: "the forecast is incorrect, fix"). pve06's memory
  rose in steps as deployments were created (98 to 142 GB in three weeks) and fell to 113 GB when the demo was destroyed, and one straight
  line through the whole month kept warning "memory reaches 90% in 51 days". The trend now starts after the latest step in each series (a
  rare jump of more than 5% of its peak between two readings; not for CPU, and not for series that jump all the time, which are noise).
  Right after a step the resource shows "Changed recently: a new trend needs 24 hours" and raises no alert (`ics/tests/test_capacity.py`).
- **`deployment.forget` now really refuses while the inventory still shows the deployment's VMs.** The guard compared the
  deployment's id, but the inventory tags VMs with the deployment's name, so the check could never match. Found while removing the
  demo deployment (its VMs had already been destroyed, so nothing was affected). Regression test in `ics/tests/test_deploy_forget.py`.

## [0.13.60] - 2026-12-10

### Fixed
- **DNS check results on the tenant Domains page fit their table** (owner report: "dns check results have layout/formatting issue").
  The DKIM key (about 400 characters with no spaces) squeezed the Mail table's *Should be* column, stretched its row over 1000px
  and pushed *Found* and *Status* out of view; `CNAME` wrapped to two lines. Columns now have fixed widths, a long value shows its
  start with **Show all N characters** (Copy still copies the whole value), record types never wrap, and on a phone each record is
  a card. The e2e Domains test now uses a real-length DKIM key and fails when a table overflows or a row is stretched
  (`ics/e2e/specs/08c-tenants.spec.ts`).

- **Chat accounts made in advance now work** (0.13.59 shipped broken). The node agent sent the MAS admin API calls to MAS's public
  listener, which has no admin API, so `directory.chat.sync` failed on the demo with "not JSON". MAS now serves its admin API on its
  own loopback listener, `127.0.0.1:8081`, which nothing proxies (chat configuration revision 11), and node agent **0.10.29** sends
  the admin calls there. The unit tests' stand-in MAS now has the same two listeners, and a regression test reproduces the failure
  (`ics/tests/test_agent_chat_users.py`).

### Added
- **Remove a destroyed deployment from the console** (owner request: "remove old deployments/unused deployments"). New action
  `deployment.forget` (administrators only, high risk, plan, approval, job and audit like every change) deletes a destroyed
  deployment's records: its events, revisions, resource records, job steps and sealed secrets. It is refused unless the deployment is
  destroyed, every resource it tracked was removed, the inventory shows none of its VMs and nothing is running on it. Guest bootstrap
  records stay, with any credential left in them wiped. The hash-chained audit log keeps every earlier event and records
  `deployment.forgotten`. The Deployments page offers **Remove** on destroyed rows (`ics/tests/test_deploy_forget.py`,
  `ics/e2e/specs/08h-deployments-forget.spec.ts`).

## [0.13.59] - 2026-12-10

### Added
- **Voice and video calls from chat go through the organisation's own Meetings** (roadmap P6.2; owner report: "if I click audio or
  video call, it says I can't call myself. It should give the ability to call or video someone else"). Element's own calling only
  calls people already in the same room, needs a TURN server, and sends group calls to Element's public Jitsi server. It is now
  switched off and the room header gets **Voice call** and **Video call** buttons (`templates/chat/calls.js`) that open a new
  meeting through the portal (signed in, no second login) and post a **Join the call** link into the conversation through Element's
  own client, so the invitation is end-to-end encrypted like any other message. A voice call joins with the camera off (portal
  0.5.23, `/meet/<room>?audio=1`). In a conversation with nobody else, the button explains how to start a chat with someone.
- **Everyone in the organisation can be found in chat** (Synapse user directory searches all local users; federation stays off).
- **Chat accounts are made in advance**: adding a person also creates their chat account (node agent 0.10.28, runbook
  `cfg.chat_users`, the chat sign-in service's own admin API on the chat VM's loopback), so coworkers can message and call someone
  who has never opened chat. The new action `directory.chat.sync` does the same for everyone already in a deployment. The person's
  first sign-in attaches to that account (MAS `on_conflict: set`: only an account not linked yet).
- **Copy-paste installer** (roadmap P2.14): `curl -fsSL https://raw.githubusercontent.com/agit8or1/office-unbound/main/install.sh | sudo bash`
  picks the newest release, asks for (or with `--yes` accepts) the console address, network, name and admin, then runs the bootstrap;
  on an installed console it backs up and upgrades in place. Unit-tested in dry-run mode; not yet run on a fresh machine.

### Changed
- Element's built-in outside services are overridden: no integration manager (`scalar.vector.im` by default), no widgets, Jitsi
  pointed at the organisation's own meeting host. Chat configuration revision 10.

### Fixed
- **Destroying a deployment removes clones whose tagging never ran** (roadmap P2.2). A create that failed before the ownership tags
  were applied left VMs that destroy reported as already gone (beta-rc2: four stopped VMs stayed on pve06 from 2026-12-01; found in
  the owner's cleanup on 2026-12-10 and removed with `guest.remove`). Destroy now removes such a clone when the recorded VM id, the
  name and the deployment's own recorded clone all match; any other guest is still never touched.

## [0.13.58] - 2026-12-10

### Fixed
- **Bounces come from the mail domain's postmaster** (roadmap P4.2). In a live full-mailbox test on the demo the "Delivery failure,
  user's mailbox is full" message came from `postmaster@northstar-demo-mail`, the mail server's own name, which is not a domain;
  other mail servers refuse or junk mail from such an address. Node agent 0.10.27 sets gromox's `bounce_postmaster` to
  `postmaster@<mail domain>` (groupware configuration revision 6, applied to running deployments by a rollout).

### Verified
- **Mailbox size limits work live** (demo, 2026-12-10): with a 2 MB limit, the third 685 KB message was refused over IMAP and mail
  delivered to the full mailbox was refused at delivery ("user's mailbox has reached quota limit"), with a bounce to the sender;
  after deleting messages, delivery resumed; with the limit removed, 3.4 MB were stored. Mail apps see gromox's own wording for a full
  mailbox over IMAP ("server internal error, Unknown IMAPCODE 2029"), not a clear "mailbox full".

## [0.13.57] - 2026-12-10

### Fixed
- **Kernel updates finish on VMs with a FAT boot partition** (roadmap P5.4). With 0.13.56 the kernel's module step works; the next
  step then failed: "Failed to create symlink to vmlinuz-6.8.0-151-generic: Operation not permitted". Office Unbound images keep /boot
  on a FAT partition, which cannot hold symlinks, and Ubuntu's kernel setup creates /boot/vmlinuz links by default. The boot loader
  configuration (ou-bootcfg) names the newest kernel directly, so the links are not needed: node agent 0.10.26 sets Ubuntu's
  `do_symlinks = no` on such VMs when it is installed, and new images carry the same setting.

## [0.13.56] - 2026-12-09

### Fixed
- **Kernel updates on deployment VMs can be set up again** (roadmap P5.4). Node agent 0.10.24's fuller error showed the cause: "depmod:
  could not open directory /lib/modules/6.8.0-155-generic". The agent's package runbook ran with systemd's ProtectKernelModules, which
  hides the kernel module directory, so a kernel package set up through it could never finish, and every later package install on the
  VM failed (the demo's VMs, 2026-12-09, including chat's configuration update). Node agent 0.10.25 no longer hides that directory;
  loading kernel modules stays impossible for the runbook (the capability is removed). The agent package now also reloads systemd when
  it is updated, so changed unit files take effect without a reboot. The next package install on an affected VM finishes the kernel.

## [0.13.55] - 2026-12-09

### Added
- **The Windows app opens every service inside the app** (roadmap P11.12). Office Unbound for Windows 0.1.0-alpha.4: Mail, Calendar,
  Files, Chat and Meetings each open in their own app window with the account the app is signed in with; only other sites open in the
  browser. The Files page shows the synced folder and its status. The portal's download page (portal 0.5.22) now offers alpha.4
  ([pre-release](https://github.com/agit8or1/office-unbound/releases/tag/desktop-v0.1.0-alpha.4): installer smoke test 53 of 53 passed;
  the supply-chain check flagged only serde 1.0.229, later withdrawn from crates.io, updated to 1.0.230 for the next build).

### Fixed
- **Configuration updates no longer fail on a VM where an unrelated package is stuck** (roadmap P5.4). On 2026-12-09 an automatic
  kernel update on the demo's VMs could not finish setting up (linux-image-6.8.0-155-generic), and from then on every package install
  on those VMs failed, including chat's configuration update, which only asks for chat's packages again. Node agent 0.10.24 skips the
  package manager when every requested package is already installed at its pinned version, keeps the failing install script's own
  output in the error (the reason, not only the package), and lets diagnostics read the package manager's logs (apt-term, apt-history,
  dpkg). The kernel package itself is still unfinished on those VMs.

## [0.13.54] - 2026-12-09

### Fixed
- **A failed node agent update now says which package failed and why** (roadmap P5.4). Rolling out node agent 0.10.22 stopped on the
  demo's files VM with only "dpkg returned an error code (1)", twice, although the agent itself had been updated: another package on
  the VM could not be set up, and the message did not say which. Node agent 0.10.23 adds the package manager's own error lines (the
  package name and the step that failed) to the error. The rollout stopped at the demo as designed; officeunbound8 was not touched.
- **Chat in Edge still showed "Office Unbound Chat does not support this browser"** (owner, officeunbound8; roadmap P1.18). The browser
  check added in 0.13.28 never ran in the owner's Edge: chat's start page is rewritten on its way out to load the check, but the web
  server answered a browser's "has it changed?" question from the original file, which had not changed. A browser that had saved the
  page before 0.13.28 was told "not modified" every time and kept starting chat without the check. Chat's start page now always comes
  fresh (chat configuration revision 9), and it keeps the security headers it lost on one of its two addresses. Checked against the
  web server configuration itself: the old configuration answered the saved page's tag with "not modified", the new one sends the
  current page with the check.

## [0.13.53] - 2026-12-09

### Fixed
- **"Send as" a shared mailbox did not work from mail apps** (roadmap P4.2, found live on the demo). A person given the right to send as
  a shared mailbox could use it in webmail, but a mail app sending through port 587 or 465 (Outlook with IMAP, Thunderbird, phone mail
  apps) was refused with "553 Sender address rejected: not owned by user": the mail server's check of who may use a sender address knew
  only each mailbox's own sign-in. Node agent 0.10.22 keeps a table of the people who may send as each shared mailbox, rebuilt from the
  mail server after every send-as change and after a shared mailbox is deleted, and ports 587 and 465 look it up first. Tests check the
  table, both ports, the reload, and that the right goes again when it is removed or the mailbox deleted.

### Verified
- From the demo's portal, signed in as an organisation admin: adding a person with a typed first password (the person signed in with
  it), switching their access off (web and mail sign-in refused) and back on (both work again), and deleting them (waits for the service
  provider). Deleting a member of a group with a mail address sends the group's list to the mail server again without them.
- A unit test runs the mail server setup step and checks that it puts the group senders check back on ports 587 and 465.

## [0.13.52] - 2026-12-08

### Fixed
- **The first change from a deployment's own portal stalled the whole console** (roadmap P4.2, found live on the demo). The first change
  an organisation admin submits creates the deployment's portal principal, which writes an audit event and holds the audit lock until
  the request finishes; the change's precheck then asks the deployment's agents, whose own audit events waited for that lock forever.
  Every later console request that writes to the audit queued behind it until the stuck database session was ended by hand (about
  five minutes on the demo; the portal request was rolled back, nothing was changed). The principal is now saved at once, before any agent
  is asked. A test checks, from a separate database session, that the audit lock is free whenever an agent is called during the first
  portal change.

### Verified
- An organisation admin signed in to the demo's portal (temporary test admin, removed afterwards): all eleven admin pages (overview,
  people, add someone, one person, addresses, shared mailboxes, storage, groups and apps, look and feel, activity, domains) answer
  with no error, and none scrolls sideways at 390 px.

## [0.13.51] - 2026-12-08

### Fixed
- **Members-only group addresses also apply to people signed in on 587/465** (roadmap P4.2). Testing 0.13.50 live on the demo found
  that a signed-in person who is not a member could still write to a members-only address: the submission services (587 and 465) set
  their own recipient checks (`permit_sasl_authenticated,reject`), so the group check in postfix's main list never ran there. Port 25
  enforced it, so outside mail was refused as before; the gap only affected people in the organisation who are not in the group. Node
  agent 0.10.21 (ou40) defines the group check as a restriction class (`ou_group_senders`) and puts it first in the 587 and 465
  service settings, and puts it back whenever the mail server set-up rewrites those services. The console and the portal now ask for
  agent 0.10.21 before offering "Members of the group only". Needs an agent rollout (in place); no ICS or portal behaviour change.
  Covered by the agent unit tests; the re-apply step after a mail server set-up rewrite has no unit test yet.

## [0.13.50] - 2026-12-08

### Added
- **Group addresses for the group's own members** (roadmap P4.2): a group's email address can now take mail only from the group's
  members, besides "people in the organisation" (the default) and "anyone". In the console's Groups panel and the organisation's own
  portal the choice is "Members of the group only". Node agent 0.10.20 (ou39) adds `cfg.gw_group_senders`: for such an address postfix
  first requires the envelope sender to be one of the group's members, then still requires that sender to come from the mail server
  itself or from a person signed in on submission, where postfix refuses a sender address the login does not own (checked live on the
  demo: `553 5.7.1 ... not owned by user`, [host-changes.md](docs/status/host-changes.md) 2026-12-08). A non-member of the organisation
  and a member's address claimed from outside are both refused at RCPT. Older agents cannot keep an address to its members; the
  console and the portal say so, and such an address is never sent to them as a wider one. Needs an agent rollout (in place) and
  portal 0.5.21.

### Verified
- Organisation-only group addresses from the member's side (not seen live before): on the demo, a signed-in member's message to an
  organisation-only address was delivered, and an unauthenticated client using that member's address was refused (554).
- The simpler Downloads page live on the demo portal (0.5.20) as a signed-in person: main-menu entry, five device buttons, numbered steps,
  no sideways scroll at phone width.

## [0.13.49] - 2026-12-08

### Added
- **The organisation's own groups in its portal** (roadmap P4.2): for a deployment the console created, the portal's Groups and apps
  page lists the organisation's own groups and creates new ones; each group has a page to add and remove people, set or remove its
  email address and who may write to it, rename it or change its description, and delete it. Every change is the same approval-gated
  `directory.group.*` action as in the console: routine changes are approved by the organisation, deleting a group waits for the
  service provider. Groups that give app access or administrator rights are not shown and cannot be changed there, and the built-in
  administrator account is never offered. The apps of such an organisation are listed, not switched, on that page (the service
  provider chooses them). Portal 0.5.20 (needs a portal upgrade of each deployment: an in-place rollout).
- **A simpler Downloads page, on the main menu** (owner request 2026-12-08: "simplify the downloads page (its too long, too messy, too
  confusing), also put it on the main menu link"): the portal's Downloads page (/devices) now shows one device at a time, picked from a row
  of buttons (Windows, Mac, iPhone and iPad, Android, Linux; your own device first), with two or three numbered steps and one main button
  each. Checksums, the installer for administrators, the standard Files desktop app and the manual server settings are folded away
  under "more". The office apps comparison moved to its own page (/devices/office; old links still work). Downloads has its own entry
  in the side menu (under More on phones).

### Changed
- **Destroying a deployment switches off its portal's service accounts** (roadmap P4.2): the two console accounts a deployment's portal
  uses to request and approve changes (never able to sign in) are disabled when the deployment is destroyed, and the destroy audit entry
  names them. They are kept, not deleted, because the audit chain refers to them.

## [0.13.48] - 2026-12-07

### Added
- **Colour and logo from the organisation's own portal** (roadmap P4.2): for a deployment the console created, the portal's Look and
  feel page now changes the accent colour and the logo. Each change is a request the organisation approves itself (like the other
  routine changes) and appears under Requests; the same `directory.branding.set` action as the console runs it. The organisation name
  shown is the mail domain and stays with the service provider. Logos are PNG, JPEG or WebP under 200 KB; SVG is refused. A colour
  change keeps the logo and a logo change keeps the colour as they are when the change runs, so saving both at once never undoes one.
  Portal 0.5.19 (needs a portal upgrade of each deployment: an in-place rollout).

## [0.13.47] - 2026-12-07

### Added
- **Mail settings in the organisation's own portal** (roadmap P4.2): for a deployment the console created, an organisation administrator
  can now manage other email addresses, shared mailboxes with their rights, and mailbox and file storage sizes from the portal's admin
  area (Addresses, Shared mailboxes, Storage). The pages read the mail server live and make the same approval-gated changes as the
  console. Routine changes are approved by the organisation itself; deleting a shared mailbox and any change to an administrator's
  addresses, sizes or shared-mailbox rights wait for the service provider in the console. No portal change was needed: the tenant API
  now answers these pages for deployments instead of "your service provider does this".

## [0.13.46] - 2026-12-07

### Added
- **Who can write to a group address** (roadmap P4.2): a group's mail address now takes mail only from people of the organisation by
  default, like a Microsoft 365 distribution group (webmail, Outlook, phones and mail apps signed in to the deployment). Mail from outside
  to such an address is refused when it arrives (554). The group's Mail form has a "Who can write to it" choice to open the address to
  anyone, also from outside. `directory.group.set_mail` takes `senders: organisation | anyone`; addresses set before this release stay
  open to anyone until they are saved again.
- Node agent 0.10.19 (runbook `cfg.gw_group_mail`: the group table plus a postfix sender rule for the organisation-only addresses).
  Deployments on an older agent can still set open addresses; the console says which agent the organisation-only setting needs.

## [0.13.45] - 2026-12-07

### Fixed
- **Changing the members of a group that has a mail address stalled the console's job worker** (found live on the demo, roadmap P4.2).
  The job wrote its audit event before sending the updated group list to the mail server; that agent call writes its own audit event
  and waited for the job, which waited for it. Every later approved change queued behind it until the stuck database session was ended.
  The same order affected renaming or deleting a group with an address and deleting a person in a deployment with group addresses. The
  mail server is now updated before the audit event, as every other executor does; a test checks the order for each of these actions.

## [0.13.44] - 2026-12-07

### Added
- **Mail to a group** (roadmap P4.2): a group of a console-created deployment can get its own mail address (deployment > People >
  Groups > Mail). Mail sent to it reaches every member who has a mailbox. The address must be free (not a person, shared mailbox, other
  email address, kept mailbox or another group) and is always in the deployment's own domain; a group address never forwards outside.
  Member changes, renames, deleting the group and deleting a person update the mail server automatically. Typed action
  `directory.group.set_mail`, approval-gated, admin-only, scoped to the deployment's tenant.
- Node agent 0.10.18 (runbook `cfg.gw_lists`: the complete set of group addresses as one postfix lookup table). Deployments need it,
  through a rollout, before group addresses work on them; until then the console names the agent that is needed.

### Known limits
- Anyone who can send mail to the deployment can write to a group address (like a public distribution list); there is no
  "members only" setting yet. Members without a mailbox are skipped.

## [0.13.43] - 2026-12-06

### Added
- **Tenant settings for deployments the console created** (roadmap P4.2). Everything is a typed, approval-gated action, checked live
  against the deployment when the plan is made and again when it runs, scoped to the deployment's tenant, and admin-only:
  - **Mail and storage** (deployment > People): other email addresses per person (only the deployment's domain; an address already used
    by a person, shared mailbox, alias or kept mailbox is refused), **shared mailboxes** with full access, send as and send on behalf
    (deleting one keeps its data, like retiring a kept mailbox), mailbox size and file storage size per person.
  - **Groups** (deployment > People): create, rename, describe, delete and change members. Built-in and reserved groups cannot be
    touched. Sending mail to a group is not available yet.
  - **Colour and logo** per deployment (deployment > Overview): an accent colour with enough contrast for white text and a PNG, JPEG or
    WebP logo up to 200 KB (SVG refused), shown in that deployment's portal.
  - **People in the deployment's own portal**: an organisation administrator can add, lock, unlock and delete people from the portal's
    admin area. Normal changes are approved by the organisation; deleting someone or changing an administrator waits for the MSP.
- Node agent 0.10.17 (runbooks for the above; mail steps run as the gromox user, not root) and portal 0.5.18. Deployments need both,
  through a rollout, before the new settings work on them; until then the console says which agent is needed.

### Not verified yet
- Unit, integration and browser tests only; not yet exercised on a live deployment (alias delivery, shared mailbox access in webmail
  and phones, quota enforcement, file storage size on the deployed file server, portal people management).

## [0.13.42] - 2026-12-04

### Changed
- **A simpler console** (roadmap P3.1). The sidebar has six entries - Overview, Tenants, Deploy, Approvals, Infrastructure, Settings -
  instead of about thirty; every other page is a tab at the top of its group (for example Settings > Rollouts, Overview > Capacity). No
  page moved: every address still works. The greyed "planned" entries are on the Upcoming features page only.
- **Network isolation setup in three steps** (roadmap P2.10): **Connect** (the cluster is only asked for when there are several, the
  network settings only when missing; login and host key on one screen), **Review** (the node check and the dry run start by
  themselves) and **Apply**. The safeguards are unchanged. Fixes: after a successful dry run the old wizard never showed its Apply button.
  [docs/admin/proxmox-sdn-isolation.md](docs/admin/proxmox-sdn-isolation.md)
- Read-only wizard steps (node check, dry run, isolation verify) also run on a quick job lane, so a person waiting on screen no longer
  queues behind a deployment change or rollout.

## [0.13.41] - 2026-12-04

### Fixed
- **The network-isolation dry run no longer times out** (roadmap P2.10). Its check for guests with their own firewall turned on asked the
  Proxmox API once per VM, about a second each, and ran past the console's 3-minute limit on pve06; nothing was changed. It now reads the
  cluster's firewall files (`/etc/pve/firewall/<vmid>.fw`) in one pass and stops, as before, when any guest has its firewall enabled; the
  limit is 5 minutes. A script that runs too long is no longer reported as "the cluster could not be reached".
  [docs/admin/proxmox-sdn-isolation.md](docs/admin/proxmox-sdn-isolation.md)
- **Retiring a kept mailbox works** (roadmap P1.8; node agent **0.10.16**, `ou35`). The mail server's index service greets every connection
  with `OK`, and agent 0.10.15 took that greeting for its answer, so every retire was refused after the address had been marked deleted
  (nothing was moved; running it again completes it). [docs/admin/users-and-access.md](docs/admin/users-and-access.md)

## [0.13.40] - 2026-12-04

### Added
- **A deleted person's user name can be given to someone new** (roadmap P1.8; node agent **0.10.15**, `ou34`). Deleting a person keeps
  their mailbox, and that mailbox kept the address, so the user name could never be used again. **People > Kept mailboxes of deleted
  people** now lists those mailboxes, and **Retire** (`directory.mailbox.retire`, high risk, administrators only) moves one aside on the
  mail server: nothing is erased, the content is kept under `/var/lib/gromox/retired/`, no app can open it any more, and the address is
  free; a new person with that name gets an empty mailbox. It is refused while a person has the address (checked when the plan is made,
  when it runs, and on the mail server against the directory). The "choose another username" error now points to it.
  [docs/admin/users-and-access.md](docs/admin/users-and-access.md)

### Security
- Dependabot #6 (`glib` 0.18.5, desktop app Linux build) recorded as an accepted risk: Tauri 2 pins gtk-rs 0.18, the app does not call glib
  itself, and the Windows and macOS builds do not link it ([SECURITY-REMEDIATION.md](docs/status/SECURITY-REMEDIATION.md) DEP-M1).

## [0.13.39] - 2026-12-04

### Fixed
- **A new account whose mailbox could not be created no longer blocks every later account** (roadmap P1.8, found by a live
  deprovisioning run on the demo). Office Unbound keeps a deleted person's mailbox. Creating an account with that username again was
  refused at the mailbox step, but the new sign-in entry stayed behind, and every later account's mailbox then failed on it. Now the new
  entry is removed again, nothing is left half-created, and the error says to choose another username.
- **Locking or deleting a person no longer fails when Keycloak drops that person meanwhile** (node agent **0.10.14**, `ou33`). Keycloak
  removes its copy of a person whose directory entry was deleted and created again, and then answered "not found" for their sessions; the
  agent now looks the person up again (gone means no sessions; a new id is logged out as usual).

## [0.13.38] - 2026-12-04

### Added
- **Per-tenant network isolation from the console** (roadmap P2.10). Infrastructure > Customer networks now offers each tenant's next
  step as a button (administrators): **Create VNet** for tenants that have deployments on a configured cluster but no VNet yet (listed
  in a new "Tenants without a VNet" table), **Repair VNet** when drift was found, **Verify isolation**, and **Move** for each deployment
  still on the shared bridge. Move first shows its preview (order, new addresses, interruption per VM, rollback, the host entries to
  update by hand) and is submitted bound to that preview. Each is the existing typed plan, reviewed under Approvals.

## [0.13.37] - 2026-12-04

### Added
- **Network isolation setup from the console** (roadmap P2.10). Infrastructure > Customer networks > **Set up network isolation**: you
  no longer copy a script to the Proxmox node and run it as root. You log in to the node once in the wizard. Office Unbound runs its node
  script as a dry run and shows you every change, then, after approval, runs exactly that, checks the result through the Proxmox API,
  and destroys your login. It uses its own records for every setting (node, address pool, the provision token). New typed actions
  `provider.ssh.sdn_preview` (low risk) and `provider.ssh.sdn_prepare` (high risk). Office Unbound's own SSH access to the node stays
  read-only.

### Fixed
- Wizard steps that can't be opened yet, and Back on the first step, now say why they are disabled.

## [0.13.36] - 2026-12-03

### Security
- **Security review 9** of 0.13.33-0.13.35 ([register](docs/status/SECURITY-REMEDIATION.md), review 9): 0 Critical, 0 High, 3 Medium,
  5 Low, 2 Info, all fixed.
  - **R9-M1:** customer VMs could reach the Proxmox node's management over IPv6 link-local on their network. The owner's node script now
    installs a guard on the node that drops IPv4 and IPv6 input from every customer network by interface, not by address. The ICS
    refuses to create customer networks, or move a VM onto one, until the guard's proof is present.
  - **R9-M2:** the console's high-risk rule for person changes (granting admin, an admin's password, an unreadable directory) and its
    read-only rule for monitoring-only tenants can no longer be bypassed through the plans API. Both now live in the action itself, and
    the job re-checks them when it runs.
  - **R9-M3:** customer VMs reaching the ICS were source-NATed to the node's address, so all customers shared one rate limit and one
    source. Traffic to the ICS is now exempted from SNAT, so the ICS sees each VM's own address. Console ports can never be published to
    customer networks.
  - Low/Info:
    - rollout approvers are counted only within their tenant scope;
    - resuming a rollout needs the rollout's own risk level;
    - a reboot during a network move's confirm window now reverts the address (node agent 0.10.13);
    - network details are hidden from tenant-scoped users;
    - capacity history is cached;
    - rollout targets are tracked by id;
    - live directory reads in the tenant view are audited.
  - Network isolation is still not applied on the cluster.

### Fixed
- **Rollback refused a deployment when some VMs only got a node agent update** (seen live on northstar-demo after 0.13.35;
  roadmap P5.1). An agent-only update takes no pre-change snapshot, and that blocked the whole rollback. Those VMs are now listed as
  not rolled back (their newer agent works with the older revision), and the VMs that did change are restored.

## [0.13.35] - 2026-12-03

### Fixed
- **Chat still showed Element's "does not support this browser" page in Edge** (owner, 2026-12-03; roadmap P1.18). Our browser check
  found nothing missing, so the page came from Element's own CSS and layout tests. One of them is false whenever the chat frame is not
  laid out at that moment. When every feature chat needs to keep messages and keys safe is present, the check now records the same
  acceptance Element's "Continue anyway" stores, so those tests can no longer block chat. A browser that really lacks a needed feature
  (WebAssembly, for example) still gets the explanation, and the CSS results are reported to the gateway log (chat configuration
  revision 8). Checked in headless Chromium against the demo's chat; not yet confirmed in the owner's Edge.

### Added
- **"Forgot password?" by e-mail** (roadmap P3.5; [user guide](docs/user/README.md)). The sign-in page offers it when the deployment has
  mail: the sign-in service sends a one-time reset link to the person's own mailbox on the deployment, with the same answer whether the
  account exists or not. Without mail, the administrator's one-time link stays the way to reset (identity configuration revision 4).
- **Signing out elsewhere now ends portal sessions at once** (roadmap P3.5, portal 0.5.17): the portal accepts OpenID Connect
  back-channel logout from the sign-in service. The signed logout token is checked (signature, issuer, audience, event, age, single use)
  before matching portal sessions end.
- **Locking or deleting a person ends their sessions everywhere** (roadmap P1.8;
  [users and access](docs/admin/users-and-access.md)). Besides the directory lock: their sign-in sessions and refresh tokens are revoked
  (portal, Files web, desktop and mobile, webmail, chat), their open IMAP and ActiveSync connections are ended, and Files app tokens are
  revoked where that service is enabled. A failed step is reported after the lock, never instead of it. A separate, approval-gated
  remote wipe of named phones stays experimental and off unless the host owner enables it.
- Node agent 0.10.12: the runbooks for the two items above.

## [0.13.34] - 2026-12-03

### Added
- **Roll a deployment back to its previous revision** (roadmap P5.1; [upgrades guide, section 5](docs/admin/upgrades.md)). A new
  typed action, `deployment.rollback` (admin only, always high risk), restores the pre-change VM snapshots that the last applied change
  took, one revision back. Each VM first gets a safety snapshot (`ou-pre-rollback-<time>`, the way back), then is rolled back,
  started again if it was running, and must answer through its node agent and pass the target revision's health checks. The first
  failure stops the job. The deployment's Activity tab shows "Roll back to revision N" with the plan per VM and a data-loss warning.
  Refused for the first revision, network moves, VMs created or removed by the change, missing or pruned snapshots, a busy
  deployment or one in a rollout. Tested against the Proxmox simulator; not yet run on the cluster.
- **Browser test for the tenant context** (roadmap P4.2): picker, banner, Exit tenant, every section from 320 to 2560 px, and the
  switch audit events.

### Changed
- **Capacity forecasts are live** (roadmap P5.2; [results](docs/status/capacity-forecast-results.md)): a forecast check on the
  production ICS opened its first warning incident.

## [0.13.33] - 2026-12-03

### Added
- **MSP control center: switch to a tenant** (roadmap P4.2, [ADR-0021](docs/adr/0021-platform-admins-and-tenants.md) steps 2-3). The Tenants page is now
  a multi-tenant overview, worst first: deployment health, open alerts, approvals waiting, failed jobs in the last 24 h, versions behind
  the catalogue and people counts. "Switch to tenant" opens the tenant's own sections (Overview, Users, Apps, Domains, Requests) in the
  console with a banner and **Exit tenant**. Switching in and out is audited (`tenant.switch_in` / `tenant.switch_out`), and nothing is
  created in the tenant's Keycloak or LDAP. A platform admin's change to a tenant's people goes through normal ICS approval (never the
  tenant's self-service auto-approval) and is shown in that tenant's portal under Requests as "(your service provider)". Granting the
  admin role or setting an admin's password is high risk. Tested with the full backend suite; not yet tried on a live tenant.
- **Patch rings and staged rollouts** (roadmap P5.1). Each deployment has a ring (canary, early, broad). Operations > Rollouts previews a
  change for every deployment, and one approval, bound to each deployment's exact change, starts a rollout ring by ring. After each
  change all of that deployment's checks must report ok, and every ring soaks before the next one starts. A failed job, a rejected
  plan, a critical check or a health timeout halts the rollout. Pause, resume (approved) and abort are typed actions. A change that
  differs from the one approved, or that the tenant's policy needs its own approval for, waits in Approvals. No real rollout has run yet.
- **Capacity trends and forecasts** (roadmap P5.2). Monitoring > Capacity shows a trend line and a forecast (days to the threshold and
  to full, with confidence) for storage, node memory, CPU and disk, and guest disks. It uses only the metrics the ICS already collects,
  needs at least a day of history, and never predicts a date for a flat or shrinking trend. A new check rule, `capacity_forecast`, raises
  an alert through the existing incident path.
- **Per-customer network isolation, code** (roadmap P2.10; [admin guide](docs/admin/proxmox-sdn-isolation.md),
  [test plan](docs/status/network-isolation-test-plan.md)). Each customer gets its own Proxmox SDN VNet and /24 in 10.64.0.0/16, with a
  VNet firewall that drops forwarded traffic by default and allows only the flows a deployment needs. New typed actions:
  `network.endpoint.configure`, `network.vnet.ensure`, `network.isolation.verify` and `deployment.network.move`. A move snapshots each
  VM, re-addresses it through the node agent with an automatic revert, and switches the bridge (gateway last). The one-time node
  prerequisites are an owner-run script, `ics/deploy/pve-sdn-prereq.sh` (dry run by default). Node agent 0.10.11 adds the
  `net.readdress` runbooks. **Not yet applied on the cluster**: both deployments stay on the shared network until the owner runs the
  prerequisites and each move is done and verified.

## [0.13.32] - 2026-12-02

### Added
- **Office Unbound Desktop for Mac, developer preview** (owner: "also macos"; roadmap P11.13). The Windows app's sign-in, file sync and
  chat, built for macOS 13.3 and later on Apple silicon and Intel: sign-in kept in the login keychain, app data in
  `~/Library/Application Support/OfficeUnbound`, the window closes to the menu bar. File sync uses the official OpenCloud Desktop 4.0.0
  app embedded unchanged (checksum-pinned, its notarization intact). Built, tested and smoke-tested on GitHub's macOS runners
  ([results](docs/status/desktop-macos-results.md)) and published as the pre-release `desktop-v0.1.0-alpha.3-macos`. Unsigned and not
  notarized; not yet tried on a real Mac against a deployment.
- **The dashboard and the Mac guide link the Office Unbound app for Mac** (portal 0.5.16; roadmap P3.3): "Apps for your computer" now
  offers the Office Unbound app for Mac (Apple silicon and Intel) instead of only the file sync app, and the Devices page's Mac guide
  has the downloads with their SHA-256 and how to open an app that is not notarized. The OpenCloud sync app stays on the Devices page.

## [0.13.31] - 2026-12-02

### Fixed
- **Chat's "Confirm your digital identity" was cut off in the portal's chat bubble** (roadmap P6.4; owner decision 2026-12-01: keep
  end-to-end encryption, make the confirm step as smooth as possible). Element Web 1.12.35 gives that screen a fixed 600 px width and the
  recovery key box 448 px, with no narrow-screen rule, so in the 400 px bubble the right side of the screen and its buttons were hidden.
  The chat front now serves `/ou/narrow.css` and links it into Element's page; below 640 px those two boxes take the frame's width. Layout
  only: nothing is hidden and nothing about encryption changes (chat configuration revision 7). Checked in headless Chromium against
  Element's own stylesheet at 400 px: the confirm body 600 → 400 px, the key box 448 → 400 px, no sideways scrolling.
- **Development statistics check** (CI `dev-status`) had been failing since 2026-12-01: a test still expected production readiness 0 % after
  16 features verified on real deployments became alpha (25 % production credit each by the documented method). The test now checks that
  only deployment-verified features carry that credit.

## [0.13.30] - 2026-12-02

### Fixed
- **Organization Admin said "The administration service is not available"** (owner, officeunbound8; also the demo; roadmap P4.2). The
  portal calls the console by its public name, and 0.13.27 pins that name to the console's own address on the deployment's machines. On
  the gateway machine that list is written by the gateway's step, and the updates re-ran only the portal, so the pin never arrived and the
  portal's calls never reached the console. The portal now writes the same list itself (portal configuration revision 3).

### Added
- **Apps for your computer on the dashboard** (owner; portal 0.5.15; roadmap P3.3): always shown, also when Get started is hidden. Windows:
  the Office Unbound app preview (installer and .msi). Mac: the file sync app (OpenCloud Desktop, Apple silicon and Intel), named as
  such; the Office Unbound app for Mac is not built yet (new roadmap item P11.13).

## [0.13.29] - 2026-12-01

### Fixed
- **Chat sign-in refused with "redirect_uri is not allowed for this client"** after 0.13.28 (demo, in the chat bubble and the chat
  window; roadmap P6.4). Element Web returns to `https://chat.<domain>/?no_universal_links=true`, and the static web client registered in
  0.13.28 listed only `https://chat.<domain>/`; the sign-in service compares exactly. The client now lists both. 0.13.28 was not rolled
  out to officeunbound8.

## [0.13.28] - 2026-12-01

### Fixed
- **The chat bubble said "does not support this browser"** (owner, Edge; roadmap P1.18). Cause, from the owner's Edge console: the
  bubble loads chat while it is closed, browsers do not lay out a closed panel, and Element's layout test failed. Chat now waits until the
  bubble is opened, then starts. No browser setting is needed.
- **Chat in the bubble could not sign in on its own** (roadmap P6.4). Chat goes straight to the suite's sign-in, which signs it in with the
  existing session, but the portal's frame policy allowed only chat itself, so the sign-in step was blocked inside the bubble. It now also
  allows exactly chat's two first-party sign-in steps (`mas.<domain>` and the portal's own sign-in service).
- **Chat said only "does not support this browser"** (owner, Edge, in the chat bubble and the chat window; roadmap P1.18). A browser
  check now runs before Element with Element's own feature list. When a feature is missing it says which one and what to do (for Edge's
  enhanced security: the exception steps and the policy for administrators), offers "Open chat anyway", and reports only the missing
  feature names to the gateway log so support can see the cause. It does not make chat run where the browser refuses a required feature.
  Correction to 0.13.26: Microsoft documents WebAssembly in Edge's enhanced security mode on x64 Windows, so the earlier "no WebAssembly"
  explanation is not proven for every Edge; the report now shows the real cause.
- **Chat asked again after signing in** (owner report; reproduced on northstar-demo): opening Chat from the portal stopped on "Continue to
  Office Unbound Chat?". Element now uses a fixed client of the chat sign-in service whose only return address is the deployment's own chat,
  and the chat sign-in image (MAS 1.29.0-ou2, one layer on the vetted image, scanned and signed) skips that screen for exactly this client;
  every other client, the Windows app included, still asks. Applied with the next in-place change (roadmap P6.4). The "Confirm your
  digital identity" step of end-to-end encryption (once per new device or browser) stays: chat stays end-to-end encrypted (owner decision).
- **"Sign out everywhere else" left the portal signed in elsewhere** (portal 0.5.14): the sign-in service ended the other sessions at
  once, but another browser's portal session stayed usable for 274 s on northstar-demo, until its access token expired. The portal now
  ends the same person's other portal sessions when the sign-in service accepts the request
  ([results](docs/status/self-service-account-results.md); roadmap P3.5).

### Verified
- **Self-service account, live on northstar-demo** (roadmap P3.5 now alpha): profile save, password change from the portal (IMAP accepts
  the new password and refuses the old one, then changed back), two-step setup, sign-in with a code and self-service removal
  ([results](docs/status/self-service-account-results.md)).
- **First e-mail alert channel on the production ICS**: a test alert reached a demo mailbox over verified STARTTLS in 3 s
  ([results](docs/status/ics-monitoring-results.md)).

### Changed
- The 0.13.27 note on Organization Admin: the failing request never reached the ICS (no log entry at any layer); which step failed on the
  VM (name lookup, connection or the router's loop-back) was not observable. The fix uses the address and port the VMs already reach for
  the agent callback, so it does not depend on that cause; it is confirmed only after it is applied to a deployment.

## [0.13.27] - 2026-12-01

### Fixed
- **Organization Admin in the portal could not reach the ICS** (northstar-demo, live check as an org admin: every `/admin` page
  answered 503 "The administration service is not available"; the request never reached the ICS). The portal calls the console's public
  name, which the VMs resolved to the public address, so it depended on the router looping the connection back. The deployment's VMs now
  resolve the console name to the ICS address they already use for the guest callback; applied with the next in-place change (roadmap P4.2).

### Added
- **Restart a deployed service from the ICS.** Nodes of ICS-built deployments had no restart for their container services, so the restart
  runbook and auto-remediation could not act there (`runbook.execute` answered 422 on northstar-demo). Node agent 0.10.10
  (`ou-node-agent 0.10.10-ou29`) adds `podman.restart_unit`: it restarts only a container unit the agent deployed itself (its deployment
  manifest must exist) and is implied wherever `podman.deploy_unit` is allowlisted, so running deployments get it with the agent update.
  The ICS plans it like `service.restart` (same risk class, same per-unit restart budget in auto-remediation) (roadmap P1.2).

### Changed
- **Office Unbound for Windows: source merged to main** (`desktop/`, ADR-0022). It is still the unsigned preview published as GitHub
  pre-release `desktop-v0.1.0-alpha.3`; the owner's PC test is outstanding (roadmap P11.10, P11.12).

### Found
- Chat in Edge with "Enhance your security on the web" shows "does not support this browser" (no WebAssembly); workaround in the
  known limitations (P1.18). rspamd's upstream defaults send fuzzy hashes and blocklist lookups to outside services; owner decision
  pending (P1.19).

## [0.13.26] - 2026-12-01

### Fixed
- **A fresh deployment failed when one `apt update` stalled on a slow mirror** (clean-room run beta-rc2, 2026-12-01, and real VM
  e2e-fo2, 2026-11-19: `apt update timed out after 300 s`). Node agent 0.10.9 (`ou-node-agent 0.10.9-ou28`) asks apt to retry each file
  (`Acquire::Retries=3`) and runs up to three passes, each reusing what the previous one fetched; the error names every pass.

### Changed
- **Mail delivery logs its retry queue**: gromox delivery runs at log level info (`lda_log_level=6`), so a message the mail store could
  not take at once and parked for a retry (every 180 s) shows in the console's diagnostics instead of nothing
  ([clean-room results](docs/status/clean-room-beta-candidate-results.md), roadmap P1.17).

## [0.13.25] - 2026-12-01

### Fixed
- **Portal with video meetings refused** (demo: `cfg.portal refused: meet.secret has the wrong form`): the ICS stored the meeting
  token secret as base64url while the node agent accepted only hex, so the portal step failed after meetings had been set up with it.
  New deployments get a hex secret; node agent 0.10.8 (`ou-node-agent 0.10.8-ou27`) accepts both forms (32 random bytes either way), so
  an existing meeting service keeps its secret. The test fixture now makes secrets the way production does (its hex default hid this).

## [0.13.24] - 2026-12-01

### Fixed
- **The phone app did not start** on a real deployment (demo: health check HTTP 502): it mounts its page at start-up from
  `/opt/ou-phone/static`, the spike's layout, while the PBX image keeps it in `/opt/ou-pbx/static`, so it stopped with "Directory does
  not exist". The catalog's phone unit now sets `STATIC_DIR` to the image's directory (no image rebuild). Regression test
  `test_the_phone_app_is_told_where_the_image_keeps_its_page`.

### Added
- **Diagnostics for chat, meetings and telephony**: the console's read-only log viewer can now read their containers (Synapse, MAS,
  Element Web, Prosody, Jicofo, videobridge, Jitsi web, Asterisk, the PBX helper, the phone app and its web front). Before, a failing
  container of these services could not be diagnosed at all (demo: the phone app's health check failed with no readable log). Needs
  node agent 0.10.7 (`ou-node-agent 0.10.7-ou26`); a test now fails if a catalog container has no diagnostics unit.

## [0.13.23] - 2026-12-01

### Added
- **Obsolete image cleanup** for the artifact registry: `ou-artifact-publish oci-prune` removes every image tag that is neither
  pinned by the catalog (`python -m ics.artifacts oci-keep`) nor named as a rollback version, together with its signature, then
  garbage-collects offline. It only lists without `--apply`, refuses an empty keep list or a kept image missing from the registry,
  and never runs during a publication (tests in `ics/tests/test_artifacts.py`).

### Fixed
- **Meetings and telephony on a new VM**: their nginx package was installed after the configuration that needs it, so
  `cfg.nginx_site` failed with FileNotFoundError (demo, adding the meetings VM). Every package of a component is now installed before its
  configuration, as its images are pulled. Regression test `test_packages_listed_after_the_images_are_installed_before_the_configuration`.

## [0.13.22] - 2026-12-01

### Fixed
- **Adding a VM after a failed attempt**: when a change reused a VM cloned by an earlier, failed change (a different plan), its
  ownership-tag step failed with "the clone task was not recorded" (seen on the demo, adding the meetings and phone VMs). The clone
  step now finds the clone task this deployment recorded for that exact VM id; the provider still verifies it before tagging.
  Regression test `test_a_reused_clone_from_an_earlier_plan_is_still_tagged`.

### Changed
- **Development status: three separate indicators** instead of one "complete" number (owner methodology 2026-11-30,
  [docs/dev-status.md](docs/dev-status.md)): development completion (implementation credit from the code: complete 100, substantial 75,
  partial 50, early 25), testing & validation (from evidence-backed statuses) and production readiness, over the current release's
  features; future, deferred and proposed work is listed but not counted. Every feature now records its implementation level with code
  evidence and gaps (`docs/progress.json`); the reassessment of 2026-11-30 moved the headline from 3.3% "complete" to development 90%,
  testing 40%, production 0%. The guard also refuses testing or implementation credit without existing evidence and moving unfinished
  work out of the release; the feed schema is now `office-unbound-dev-status/2` (website widget updated).
- Roadmap: the Windows app is its own item (P11.12); P7.2 cites its lab evidence.

### Added
- **Office Unbound for Windows 0.1.0-alpha.3** (developer preview, unsigned): file sync in the background app with the bundled
  OpenCloud sync engine 4.0.0 (GPL; source attached to the release). The CI installer smoke test on Windows passed 53 checks, including
  "the sync engine starts" and "the agent finds it"; syncing files on Windows is not tested yet
  ([release](https://github.com/agit8or1/office-unbound/releases/tag/desktop-v0.1.0-alpha.3)).

### Changed
- Portal 0.5.13: the Windows app download points at 0.1.0-alpha.3 with its checksums, and the text says file sync is new.

## [0.13.21] - 2026-11-30

### Added
- **Business telephony deployed by the ICS** (optional component, off by default; no longer experimental): one signed PBX image
  (Asterisk 22.12 built for Ubuntu 24.04, a directory helper, the browser phone at `phone.<domain>` and its web front). Every person of
  the organisation gets an extension; signing in to the phone uses the organisation's sign-in; locked or departed people lose their
  extension, registrations and live calls within 30 seconds. Browser phone only, no outside line (no emergency calls), no relay server
  ([rehearsal results](docs/status/telephony-deploy-results.md)).
- Portal (0.5.10): a **Phone** entry in the side bar when the deployment's phone answers.
- Portal (0.5.12): a download of the **Office Unbound app for Windows** (preview 0.1.0-alpha.2) on the home page's Get started list
  (a Windows browser gets the installer itself, other computers the Windows guide), in the Help menu and on Set up devices, with the
  installers' SHA-256 checksums and plain notes: not code-signed, file sync not active yet.
- Portal (0.5.11): **Chat** in the side bar and on the home page opens in its own tab or window (reused, the same one as the chat
  bubble's "Open in a window"), so the portal stays open beside it; the chat bubble stays on every portal page.
- [User guide](docs/user/README.md) for the beta: sign-in, mail and devices, files, chat, meetings and the phone, with what is not tested.

### Fixed
- Adding a VM to an existing deployment: the other VMs' name resolution and the edge, sign-in and portal reconfiguration now wait until the
  new VM is enrolled and healthy. Before, the change failed with "the address of … is unknown (not enrolled)" (found adding a meetings VM
  to the demo).

## [0.13.20] - 2026-11-30

### Added
- Portal (0.5.9): the unread mail count from the person's inbox on the Mail icon of the side bar and in the line under the greeting
  ("· 12 unread emails"); shown only when the mailbox could be read.
- **Mail filtering** (agent 0.10.6, groupware configuration 4): rspamd checks every incoming message and ClamAV its attachments; certain
  spam and viruses are refused, likely spam goes to the Junk folder. Existing deployments get it with their next change
  ([results](docs/status/mail-filter-results.md)).
- Portal (0.5.9): a **Get started** checklist on the home page (roadmap P3.3): two-step sign-in (ticked when it is set up), mail on the
  phone, files on the computer and Chat, each with its guide; hidden with one click, back with Settings > Reset dashboard.
- **Development status dashboard** ([method](docs/dev-status.md)): a segmented progress bar at the top of the README (light and dark),
  `docs/dev-status.json` for officeunbound.com, both computed from `docs/progress.json`: completion = verified complete items ÷ all
  tracked items, counts per status, 13 product areas, and alpha / beta / production readiness shown separately. Research, architecture
  documents and mockups never count as working functionality. `.github/workflows/dev-status.yml` recalculates on every push and
  publishes from main; feature commits must reconcile the roadmap (`Roadmap:` trailer or a `progress.json` update).
- Meetings (Jitsi) deployed by the ICS, with join tokens from the portal (**Meet** in the side bar); no longer experimental.

### Changed
- Console: on very wide screens (2200 px and more) the content uses up to 1920 px instead of 1480 px.

### Security
- The five open High findings re-checked against main ([tracker](docs/status/SECURITY-REMEDIATION.md)). R7-H5 is fixed (the
  witness lease with its lab partition proof); R4-H2, R5-H2, R6-H1 and R7-H3 are fixed in code and stay Partial only until the privilege
  separation (OA-1) is applied on the ICS host.

## [0.13.19] - 2026-11-30

### Added
- **Join buttons on the portal's meetings** (webmail 5.2-ou10): the calendar reader passes the meeting link from the event's location or
  description when it points to a known meeting service (Teams, Zoom, Google Meet, Webex, Jitsi, Whereby, GoTo, Chime, BlueJeans) or to
  the organisation's own domain; other links never become a Join button ([ADR-0023](docs/adr/0023-portal-calendar-reader.md)).

### Changed
- Console: a node's, VM's or storage pool's Details list uses plain names ("Managed by Office Unbound: Yes", "Memory used", "Running for")
  instead of field names, and leaves out figures the cards above already show. Wide tables show a soft edge where more columns are
  hidden.
- Console Overview: "certificate does not cover ..." under Needs attention when a published deployment serves names its public
  certificate lacks (an app added in place, e.g. chat), linking to Network and domains where it is issued again.
- Portal (0.5.8): an open menu closes when you click anywhere outside it, and only one menu is open at a time (still no script).

## [0.13.18] - 2026-11-30

### Fixed
- **The portal's Today and Upcoming meetings cards show the person's calendar** ([ADR-0023](docs/adr/0023-portal-calendar-reader.md)):
  a read-only reader in the webmail package (5.2-ou9, `/web/ou-summary.php`) reads the person's own calendar and the mail needing their
  attention with their own token; the portal (0.5.7) obtains that token by Keycloak token exchange through the optional scope
  `ou-mail-reader`, so its login token never opens a mailbox. Agent 0.10.5 creates the scope on existing deployments (identity
  configuration revision 3).

## [0.13.17] - 2026-11-29

### Changed
- **Console navigation, overview and jobs redesigned** ([ADR-0022](docs/adr/0022-console-navigation-and-overview.md),
  [docs/design/ics-ux-redesign.md](docs/design/ics-ux-redesign.md)): six folding sections instead of an always-open list of 30
  entries, an icon-only sidebar (stored), planned features on an Upcoming features page instead of greyed menu entries, clearer names
  ("Connections" for the provider connections next to the "Clusters" inventory, "Platform administrators", "System settings", plain
  action names such as "Update deployment" instead of `deployment.change`). The overview has four summary cards, one "Needs attention"
  list (most urgent first; "Unknown" instead of "Healthy" when health data cannot be read; a success clears a failed job only for the
  same action on the same target), a compact deployment list that scales to many deployments, recent activity and quick actions; charts
  and the health matrix load only when "Infrastructure details" is opened, and the page polls less. Jobs gained status views, search,
  filters kept in the URL, sorting, paging and a details drawer with timeline, approval and copyable identifiers.

### Added
- **Command palette** (header search, Ctrl+K / Cmd+K): pages, actions, recently visited pages and records (deployments, tenants,
  connections, clusters, nodes, VMs, containers, jobs, incidents, approvals) from the same role- and tenant-scoped reads the pages make.
- Theme menu with Match system, Light and Dark, and a display density (Comfortable, Compact); audit log search; `last_check_at` in `GET /api/v1/dashboard/apps`.

### Fixed
- **Chat follows the browser's light or dark setting** (chat configuration revision 4): config.json no longer sets `default_theme`,
  which Element treated as an explicit choice over `use_system_theme`, so Chat stayed light in a dark browser
  ([demo screenshots](docs/screenshots/demo-0.13.16/README.md)).
- Console accessibility: in the icon-only sidebar and on phones every control's accessible name contains its visible text.
- Demo tool `chat-post.cjs` counts a message as posted only once the server has it.

## [0.13.16] - 2026-11-29

### Changed
- **Chat follows the browser's light/dark** like the rest of the suite (chat configuration revision 3): Element 1.12.35 does this only
  with its own light and dark themes, so the Office Unbound themes stay the fallback and a choice under Settings, Appearance.
- **Demo seed** ([docs/admin/demo-organization.md](docs/admin/demo-organization.md)): chat rooms are end-to-end encrypted, their messages
  posted from each demo person's own Chat session (`ics/e2e/demo/chat-post.cjs`, `--chat-plan`); each attendee gets their own copy of a
  meeting (accepted or tentative), so calendars are no longer nearly empty; personal contacts at fictional clients and suppliers
  (CardDAV, new phase `contacts`).

### Fixed
- **Webmail's first-run dialog preselected Appearance "Light"** instead of following the browser (it loads no plugins, so the suite's
  "system" default never reached it): package 5.2-ou8, patch 0004.
- **Portal 0.5.6**: "Someone shared a folder with you" now names the person: OpenCloud 4 gives the sharer in the permission's
  invitation, not in `shared.sharedBy`.
- **Demo team calendar shown as "ou-demo-team"**: grommunio-dav ignores the name sent with `MKCALENDAR`; the seed now renames it
  (`PROPPATCH`), and finds it under either URL (the rename moves it).

## [0.13.15] - 2026-11-27

### Changed
- **Portal 0.5.5** (pin 0.5.5-ou1): the app shell (48 px bar, app rail) and the concept dashboard from 0.13.14's source now ship as a
  package; calendar and mail widgets stay honestly empty until a per-user groupware reader exists.
- **Mail and calendar (grommunio-web) after the concepts**: a neutral calendar grid with today and the current time in the accent,
  events as a colour bar and tint with dark text, dark mode from the tokens (upstream's invert filter dropped); "New message / New
  event / ..." at the top of the side column (oudashboard plugin, package 5.2-ou7).
- **Files and Chat after the concepts**: Files with the 48 px Office Unbound bar, centred search, copper New, list view by default
  (files configuration revision 3); Chat with an Office Unbound home page, the mark on the consent page and all rooms in one list (chat
  configuration revision 2). Encryption and recovery unchanged.

### Fixed
- **Demo seed on a real deployment** (first run on northstar-demo 2026-11-27): group rooms are created without invites (Synapse refuses
  large invite lists); calendar objects are recognised by UID read from the server and tasks by title (grommunio-dav stores objects
  under UID-derived names, replaces task UIDs and has no UID search), and deleted under the singly encoded name (it answers 204 to its
  own doubly encoded name without deleting). A re-run now keeps all 26 calendar objects and re-sends no invitation.

## [0.13.14] - 2026-11-27

### Added
- **Demonstration organization** (owner brief 2026-11-26, section 18; [docs/admin/demo-organization.md](docs/admin/demo-organization.md)):
  `ics.cli demo-seed` fills an isolated demo deployment with the fictional "Northstar Advisory Group" (20 people, mail, calendars,
  tasks, files, chat) through the applications' own APIs as each user. It refuses any deployment without the new typed, audited
  `demo.deployment.mark` (admin, high risk, bound to the deployment's id and domain), a demo label in slug and domain and an exact
  confirmation argument; it never sends mail outside the deployment and stores generated passwords only in the vault. 44 unit tests
  against fakes; not yet run against a real deployment.
- **Portal app shell and dashboard** (source, portal 0.5.x; reaches deployments only with the next portal package): the shared bar and
  app rail of [docs/design/app-shell.md](docs/design/app-shell.md), a dashboard after the Home concept (agenda, needs your attention,
  upcoming meetings, recent files, notifications) with per-user layout and density; calendar and mail widgets stay honestly empty until
  a per-user groupware reader exists.
- UI concept-alignment audit [docs/design/CONCEPT-ALIGNMENT.md](docs/design/CONCEPT-ALIGNMENT.md) and the owner brief
  [docs/requirements/ui-concept-alignment-brief.md](docs/requirements/ui-concept-alignment-brief.md).

### Changed
- **Tenant page layout** (owner 2026-11-26: "clean up the tenants page too"): the tenant's name in the breadcrumb, a summary row
  (deployments, VMs, health checks, domains), VM rows with short names, size and health on one line and the agent version, Users
  without a card in a card, nothing scrolls sideways from 320 px.

### Fixed
- **health.verify passed a probe that had just failed**: verification used the damped recorded state, which stays "ok" through one
  failed probe (officeunbound8 wopi-discovery recorded ConnectionRefusedError and the step passed). It now also needs the probe it ran
  to pass (`ics/tests/test_deploy_exec.py`).
- Security workflow on main: gitleaks flagged the fake JWT fixture of the desktop redaction unit test; allowlisted for that one line
  and file only (`.gitleaks.toml`), gitleaks 8.30.1: no leaks in 638 commits.

## [0.13.13] - 2026-11-26

### Added
- **DNS records on the deployment page** (owner 2026-11-26: "dns records should be under the deployment"): a DNS records card on
  Deployments → a deployment runs the same checker as the tenant page (`GET /api/v1/deployments/{slug}/dns`, viewer, scope-checked,
  read-only), including the deployment's DKIM record with its Copy button.

### Changed
- **Deployment page layout** (owner 2026-11-26: "cleanup the pages/cards layout. needs to look better"): a summary row (VMs, services,
  health checks, last change; each opens its tab) and tabs (Overview, People, DNS records, Activity, Resources, Diagnostics, Sizing) instead
  of one 4,300-pixel column; Resources are grouped by kind with a filter and aligned columns, including each check's detail; the guest
  start-up card shows one line per enrolled VM; the mail-app settings and the tab bar fit a phone screen.
- **Overview layout**: two columns that fill independently (utilization and the health matrix left; distribution and deployment
  activity right), so no card is stretched half-empty; distribution as compact bars instead of two large rings; the health matrix lists
  nodes without our guests on one line and groups health checks by deployment or cluster with full names and a passing count; a failed
  job stays under "Failed" only until the same action succeeds again.
- Portal configuration revision 2: running deployments get the tenant admin area (Domains with the DKIM record, People, ...) with their
  next change once Settings → Network & domains has the console's public name.

### Fixed
- `test_tenants_api`: the tenant fixture's fake resolver works on a copy of the shared zone, so one test's added records no longer leak
  into later tests.

## [0.13.12] - 2026-11-26

### Added
- **DKIM signing** of outgoing mail (owner 2026-11-26: the DNS checker must give the DKIM record): each deployment gets its own RSA 2048
  signing key, made by the ICS and kept vault-encrypted; only the mail VM receives it (redacted in the audit log). The mail server runs
  OpenDKIM (Ubuntu `opendkim` 2.11.0~beta2-9build4) as Postfix's milter and signs mail handed over on the server (webmail, ActiveSync,
  Outlook) and authenticated submission; mail arriving from the internet is not signed. Selector `ou1`.
- Both DNS checkers (console tenant page and the tenant portal's Domains page) show the exact record to publish,
  `ou1._domainkey.<domain> TXT "v=DKIM1; k=rsa; p=…"`, and compare the published key with the deployment's key, also when a DNS
  provider splits the value into several strings (`ics/tests/test_dkim.py`, `ics/tests/test_tenants_api.py`).
- Node agent **0.10.4** (feature `dkim`); groupware configuration revision 3, so running deployments get signing with their next change.

### Changed
- The catalog accepts Debian versions with `~` (a pre-release, as in `2.11.0~beta2`); `~>`-style ranges are still refused.

### Fixed
- `test_release_signer`: the check that the caller's Valid-Until is dropped no longer fails when a random file hash contains "2100".

### Note
- Internet mail out stays disabled on deployments (PA-40/OA-6: outbound TCP 25, PTR, an external test mailbox): signing is in place so
  the DNS record can be published before outgoing internet mail is turned on.

## [0.13.11] - 2026-11-26

### Fixed
- A deployment change that configures the mail server with the desktop discovery document no longer fails after the agent has applied it:
  the audit redaction took the document's `files` address for a list of files and crashed (`AttributeError`) while recording the step,
  so the step was marked failed and the change's revision was not recorded. The address is now kept as it is, and a list of files is
  still logged by path, mode and size only (`ics/tests/test_desktop_server.py`). Seen on officeunbound8 on 2026-11-26; the configuration
  itself had been applied.

## [0.13.10] - 2026-11-26

### Fixed
- The Office Unbound Desktop sign-in client (`ou-desktop`) and the discovery document of 0.13.9 now reach running deployments: the identity
  and groupware components have configuration revision 2, so the next in-place change re-runs the realm reconcile and the mail server's
  configuration. 0.13.9 left the revision unchanged, so its change on officeunbound8 had no step for either (`ics/tests/test_desktop_server.py`).

## [0.13.9] - 2026-11-25

### Changed
- Office Unbound Docs image **26.04.6-ou6**: the editor's script and style links carry the image version, so a browser fetches a new
  image's code at once instead of keeping a cached copy for up to 128 days. Browsers had kept ou4's code after ou5 shipped, so the
  "Welcome to Office Unbound Docs" tour still opened on every new document (owner report 2026-11-25). Same coolwsd build; image layer only;
  dev-signed, scan pass (25 vulnerability ids, max CVSS 8.5, 3036 SBOM components) (`blueprints/build/collabora/oci/Containerfile`).
- Node agent **0.10.3**: the mail server can serve Office Unbound Desktop's discovery document (below). The ICS sends it only to agents
  that report the `client_document` feature.

### Added
- Office Unbound Desktop sign-in client **`ou-desktop`** in the deployment's realm: a public client (no secret) for the authorization code
  flow with PKCE S256, loopback redirects only (RFC 8252); every other grant is off. New deployments import it with the realm, existing
  ones get it through the in-place realm reconcile, which never touches other clients (ADR-0022, on branch `desktop-windows` until the desktop app merges).
- Desktop discovery document `https://autodiscover.<domain>/.well-known/office-unbound/client.json`: the issuer, the `ou-desktop` client
  and the deployment's service addresses, built from the plan only (no request data), so a user types only their email address. No new
  DNS record is needed (`ics/tests/test_desktop_server.py`).

## [0.13.8] - 2026-11-25

### Added
- Administration > **Tenants** (ADR-0021 step 1, [ADR-0021](docs/adr/0021-platform-admins-and-tenants.md)): the organisations the installation serves,
  each with a page (Overview, Domains, Users, Policy). Overview lists every deployment with its VMs: what each runs, where it runs (Proxmox
  endpoint, node, VM id, storage), its size, its node agent and the state of its health checks, and the DNS records the deployment needs.
  A single-tenant installation opens its one tenant directly. Scope-checked: an operator scoped to other tenants gets 404
  (`ics/tests/test_tenants_api.py`, `ics/e2e/specs/08c-tenants.spec.ts`).
- Tenant **DNS checker**: web names, MX, SPF, DMARC, autodiscover, the client-setup SRV records (`_autodiscover`, `_imaps`, `_submission`,
  `_caldavs`, `_carddavs`, optional), CAA (must allow Let's Encrypt) and reverse DNS, for names from the deployment's plan only. It asks the
  domain's own authoritative name servers (found from its NS records; reverse DNS stays on the host's resolver), so a change shows at once;
  results are kept 24 h. Authorised in [authorized-endpoints.md](docs/status/authorized-endpoints.md) (owner, 2026-11-25).
- `deployment.snapshots.prune`: deletes a deployment's own `ou-pre-change-<time>` snapshots taken before a cutoff (at least an hour ago),
  through approval, a job and the audit log; any other snapshot name is refused by the provider (`ics/tests/test_snapshot_prune.py`).

### Changed
- "Users & roles" is now **Platform admins**: the people who run this console. A tenant's own people are under Tenants.
- Tenant portal (0.5.4) Domains page: the five client-setup SRV records are checked and shown as optional; for a deployment the ICS created,
  DKIM reads "Not available yet" instead of a red "Missing" with advice to ask for a key that does not exist (deployments do not sign mail
  yet) (`ics/tests/test_tenant_admin.py`, `ics/tests/test_portal_admin_wiring.py`, `portal/tests/test_admin.py`).

## [0.13.7] - 2026-11-25

### Fixed
- The calendar opened from the dashboard showed only the hour labels: no dates, day columns or grid. The portal's Calendar tile opens
  webmail's `?action=context&view=calendar`, and Office Unbound's deep-link patch switched to the calendar without its folder, so no
  appointments were requested and upstream draws the day columns only once they load. Webmail 5.2-ou6 opens the calendar with its folder,
  as a click on the Calendar tab does (`ics/tests/test_uiaudit_groupware.py`; checked in the live app, [design-system.md](docs/design/design-system.md)).
- Portal: blank app names on the admin person, invite and groups pages (a template variable shadowed them); the file search box showed the
  storage page's data; unknown session times shown as "1 Jan 1970" now say "Unknown" (`portal/tests/test_ui_audit.py`).
- Console: the off-canvas navigation on phones kept keyboard focus in hidden links and ignored Escape; the menu button showed on desktop;
  an installation without nodes said "0 / 0 All online" (`ics/frontend/src/uiaudit.test.ts`, `ics/e2e/specs/08b-console-widths.spec.ts`).

### Changed
- UI audit across the suite (owner brief 2026-11-25), through each app's supported theming only:
  - Portal and organization admin: tables become record cards and the admin tabs a section menu on phones; no sideways scrolling from
    320 to 2560 px; a balanced dashboard grid.
  - Console: neutral KPIs with colour only for real problems; incidents as neutral rows with a severity bar; release badges and hashes
    readable; sentence-case labels.
  - Files: readable top-bar search on phones, one logo, compact empty states.
  - Webmail: calendar today and selection in the action teal, dark surfaces on the suite's tokens, 20 px toolbar icons.
  - Sign-in: teal primary buttons, one focus ring, and a content-versioned stylesheet, so a browser or Keycloak cache cannot serve an old skin.
  - Chat: a navy sign-in backdrop, the Office Unbound mark and a link back to the portal.
  - Evidence: `docs/screenshots/uiaudit-*`. Shared tokens: focus, link, hover, info and scrim roles, plus type, spacing and radius scales.
- Experimental features are off unless the host owner lists them in `ICS_EXPERIMENTAL`: meetings and telephony (lab prototypes), the
  multi-tenant mode, and ActiveSync remote wipe. Asking for one is refused with the reason when the plan is made
  ([installing-the-ics.md](docs/admin/installing-the-ics.md), `ics/tests/test_experimental.py`).
- New documents in Files are Word, Excel and PowerPoint files (.docx, .xlsx, .pptx); the Files "New" menu offered only OpenDocument
  formats. OpenDocument files still open and save in their own format. The portal's "Start a document" already used the Office formats
  (`ics/tests/test_config_restart.py`).
- A configuration change now reaches services that read their configuration only at start: a unit that mounts configured files carries
  a digest of them, so a changed configuration restarts it and an unchanged one does not. This covers OpenCloud's file types and
  Keycloak's sign-in theme, which used to keep the old settings until a restart. The first change after this release restarts each such
  unit once.
- Devices page: MailCraft is in the apps comparison as its own project (mail, calendar and contacts; not tested by the project).
- Portal 0.5.3.

### Security
- Full-history secret scan clean: one gitleaks false positive (PEM header literals in the Office image's proof-key check) allowed with
  its reason. The CI `security` workflow had failed on it since 0.9.1.

## [0.13.6] - 2026-11-24

### Fixed
- Chat's health checks are probes the node agent can run. On officeunbound8 (job 8b19638e) chat installed, then its health check failed:
  the TLS check had no certificate name (it was taken from the VM's own DNS names; chat's names point at the gateway), so the agent
  refused it, and the two Matrix checks spoke plain HTTP to the HTTPS port, answered 400 by nginx. Catalog http checks on a TLS port now
  say `tls: true` and are probed as https, with the certificate verified for the check's host name; a TLS check without a name is refused
  when it is registered, not when it runs. Re-running a deployment corrects the checks it registered earlier (they used to be kept as
  they were). Tests run every check of a chat deployment through the agent's own probe validator (`ics/tests/test_deploy_chat.py`).

## [0.13.5] - 2026-11-24

### Fixed
- Chat could not be installed on any real VM: the node agent has always refused container mounts under `/etc`, and chat mounted
  `/etc/ou-chat` (Synapse) and `/etc/ou-element` (Element). They are now `/ou-chat` and `/ou-element`; the Element image is rebuilt as
  1.12.35-ou2 because its start command named the old path (dev-signed, runner scan pass). officeunbound8, job 61b91492: "mount path is
  not allowed". A new test runs the install steps of every catalog component through the agent's own checks
  (`ics/tests/test_deploy_catalog_install.py`); it also shows that meetings and telephony (not deployed by the ICS) publish port 443,
  which the agent refuses: listed there as known.

### Changed
- Webmail 5.2-ou5: until a user picks Light or Dark, webmail follows the browser's light/dark like the portal and Files (Office Unbound
  plugin sysadmin default `dark_mode = system`; upstream's default is light). Files was checked live: it already follows the browser.

## [0.13.4] - 2026-11-24

### Fixed
- Installing a component with several images no longer fails at its configuration: every image is pulled and verified before the
  first configuration runbook (chat names its element-web image, its last artifact; the agent refused the volume: officeunbound8,
  job 1a635703, "the image was not pulled and verified on this node"). The test expands every catalog component with a configuration
  naming each of its images (`ics/tests/test_deploy_catalog_install.py`).

## [0.13.3] - 2026-11-24

### Fixed
- Node agent 0.10.2 (`0.10.2-ou21`): the root helper now applies the runbooks implied by a VM's role, as the agent itself does, so
  `cfg.agent_allow` and `cfg.keycloak_realm` run on VMs created before agent 0.10.1 (officeunbound8, job 7c750171: "action not allowed
  for this helper"). The test runs the real helper against the list the agent advertises (`ics/tests/test_first_real_deployment.py`).
- Chat (Element) dark theme: white text on the accent was 2.3:1; the accent is now the lightest shade of the action teal with white
  at 3:1, still 4.5:1 as text on the timeline and room list (`brand.fill_shade`, `ics/tests/test_brand.py`).
- Text field borders were the separator colour (2.1:1 light, 1.7:1 dark): a new `--ou-field` token at 3:1 or more on every surface
  (WCAG 1.4.11), used by the portal, the sign-in page, Files and the webmail search.

### Changed
- Files (OpenCloud): stage 2 of the redesign through its supported stylesheet: the selected place with the teal bar, teal tab line,
  field borders and teal focus ring (was lilac), selected rows marked. Colours, borders and shadows only.
- Webmail: the list search is a visible field.
- Portal 0.5.2: field borders at 3:1, fields focus in the action teal like the other apps.

Evidence: `docs/screenshots/files-v5/`, `docs/screenshots/apps-v5/`, `docs/screenshots/portal-v5/`, `docs/design/design-system.md`.

## [0.13.2] - 2026-11-24

### Fixed
- In-place agent update (officeunbound8, job 66c48b4a): the step now records the running agent's runbooks before it sends
  `cfg.agent_allow`; the controller checks every call against that record, which still held the agent's enrollment list
  ("node does not offer this runbook"). The test agent now refuses what the record lacks, as the real call path does
  (`ics/tests/test_deploy_inplace.py`).

## [0.13.1] - 2026-11-24

### Added
- Portal 0.5.1: a notifications bell in the top bar with the Files notifications (shares, space membership; read at most once a minute
  per session, shown escaped); a live Favourites widget (Files' own `is:favorite` search); Recent files beside Favourites and Shared with
  me, an even first row.
- Chat: Element custom themes "Office Unbound" (default) and "Office Unbound Dark" generated from the shared tokens.
- Sign-in page: fields on the suite's surfaces with the teal focus line (PatternFly's own form-control properties).
- A brand change (palette, skins, chat themes) now reconfigures identity, files, groupware and chat of a running deployment in place:
  the plan records a brand digest on those components (`ics/tests/test_deploy_inplace.py`). The first change after this upgrade rolls
  the current brand out once.

### Fixed
- In-place agent update (officeunbound8, job eda57650): the controller refused to send `cfg.agent_allow` and `cfg.keycloak_realm`
  ("not a guest runbook"); its runbook list is now tested to equal the agent's (`ics/tests/test_first_real_deployment.py`).
- Portal: the devices page scrolled sideways on a phone.

Evidence: `docs/screenshots/portal-v5/`, `docs/screenshots/signin-v5/`, `docs/design/design-system.md`.

## [0.13.0] - 2026-11-23

**Meridian** brings the suite under one design: a new portal shell and dashboard, light and dark themes chosen by the user, and Mail,
Calendar and Contacts restyled into the same system through their supported theming hook (owner brief 2026-11-23). Alpha.

### Added
- Portal 0.5.0: one top bar for every app (Dashboard, Mail, Calendar, Contacts, Files, Chat; an Apps menu on phones), file search,
  a New menu (document, spreadsheet, presentation, email, event, upload or folder) and an account menu with Appearance (System, Light,
  Dark) and, for tenant admins only, Organisation admin. No JavaScript (the portal's policy allows none).
- Dashboard widgets: Inbox, This week, Quick create, Recent files and Shared with me (live, from Files), each can be hidden; a hidden
  widget is not loaded. Inbox and agenda previews say plainly that they are not available yet instead of showing sample data.
- Design system document with tokens, layering, upstream limits and evidence: `docs/design/design-system.md`.
- ADR-0020 (proposed): updates from GitHub to the controller and from the controller to deployments (roadmap P2.13).

### Changed
- Shared tokens: a separate dark palette with distinct bar, canvas, side, surface and raised layers; muted teal for actions and
  selection; per-app icon colours; AA contrast checked in both themes (`ics/tests/test_brand.py`). The console uses the same dark values.
- Mail, Calendar and Contacts (grommunio-web skin): side-layer folder pane, teal selection and unread markers, sentence-case menu,
  quiet secondary buttons, calendar today marker; colours, borders, type and shadows only (a test refuses layout rules).
- Catalog pins `ou-portal` 0.5.0-ou1.

### Fixed
- In-place agent update (officeunbound8, job 7d53239d): the controller kept only the helper's part of `guest.facts` and dropped what the
  running agent adds (its capabilities, its own version, its start time), so the update step saw the version on disk and refused with
  "cannot extend its allowlists", and the restart wait could never complete. The agent itself was fine (`ics/tests/test_first_real_deployment.py`).

Evidence: `docs/screenshots/portal-v5/`, `docs/screenshots/apps-v5/`, portal tests (`portal/tests/test_portal.py`).

## [0.12.1] - 2026-11-23

### Fixed
- In-place changes (first real run on officeunbound8): the node agent update waited for the version the helper process read from disk
  while the old agent server still answered; it now waits for the restarted server. Every pre-change snapshot gets its own timestamped
  name (a fixed name failed on a VM's second change). The Proxmox provider never re-creates a disk slot that is already attached.
- Docs: the intro tour no longer opens on every document; it stays under Help (office image 26.04.6-ou5).

## [0.12.0] - 2026-11-23

**Lantern** makes upgrades in place: a running deployment gets new app, node agent and configuration versions through an approved
`deployment.change`, on the VMs it already has. No new VM, no new golden image, no lost users, mail or settings (owner 2026-11-23). Alpha.

### Added
- `agent.update:<vm>` change step: the node agent upgrades its own pinned package (the package restarts the agent after apt finished),
  grows its package and signed-image allowlists when the VM gets a component it never had (`cfg.agent_allow`, additive; registry,
  signing key and apt sources unchanged), and the ICS records the new agent's capabilities from `guest.facts`.
- Components added to an existing VM are installed in place (install, checks, health), after that VM's agent update and a snapshot of a
  stateful VM; the other VMs refresh name resolution and VM-to-VM firewall (`@node`).
- Catalog `config_revision` (per component) and `config_scope: deployment` (identity, edge, portal): a configuration change without a new
  artifact, or a component added anywhere, reconfigures exactly those components; a configuration-only pass is not disruptive.
- `cfg.keycloak_realm` (identity VM): an existing sign-in realm is brought to the ICS's current definition through Keycloak's admin API
  on 127.0.0.1 (settings, clients, directory connection and mappers, declared user profile, required actions); additive only.
- Node agent **0.10.1**: the runbooks above, enabled by the role a VM already has (no rewrite of the allowlist written at creation).

### Fixed
- Change steps for a VM created by an earlier revision found no enrolled agent (the enrollment result is keyed by the create plan):
  the node recorded on the VM resource is used.
- A component upgrade of the node agent produced an empty runbook list; two components sharing an artifact name on one VM (nginx) were
  seen as a changed resource.

Evidence: `ics/tests/test_deploy_inplace.py` (fakes). First real in-place change (officeunbound8 to 0.11.0 + chat) pending.

## [0.11.0] - 2026-11-23

**Kestrel** opens the Teams-style line: team chat is part of a deployment, the account page becomes a full editable profile, and the portal
shows which office applications people can use with their files (alpha; not for production data).

### Added
- **Team chat in deployments** (catalog `chat`, `deploy/configure.py` `chat_runbooks`, templates `blueprints/catalog/templates/chat/`): Synapse,
  the Matrix Authentication Service and Element Web on the files VM behind its TLS proxy, at `chat.`, `matrix.` and `mas.` under the
  deployment domain. People sign in only through the deployment's Keycloak (no chat passwords, no registration, no telemetry, federation off);
  Keycloak logs chat sessions out over the back channel. Every secret (databases, server signing key, MAS keys) is made by the ICS and kept in
  its vault. Tests: `ics/tests/test_deploy_chat.py`.
- **Chat bubble in the user portal** (portal 0.4.0): on every page, bottom right, when the deployment has chat; chat loads with the page and
  keeps running while the panel is closed, "Open in a window" pops it out. No script is added to the portal. Chat and its sign-in pages may be
  framed by the chat and portal names only (CSP `frame-ancestors`).
- **Editable profile** on the portal's account page (portal 0.4.0): first and last name, display name, phone and mobile, saved through the
  sign-in service's account API into the directory, so mail, files and chat show the same name. User name and e-mail address (the mailbox)
  stay administrator-only. What may be edited is declared once in the realm's user profile (`deploy/configure.py` `SELF_PROFILE`); the
  portal only offers what the sign-in service marks editable. Tests: `portal/tests/test_portal.py`, `ics/tests/test_deploy_chat.py`.
- **Change password and set up two-step verification without leaving the portal**: both run on the sign-in service's own pages (it checks
  the current password; the directory hashes the new one and applies its password policy) and return to the account page.
- **Directory writer account** (node agent 0.10.0, `cfg.ldap_init` feature `writer`): the sign-in service writes as its own account
  `svc-idp`, which may set passwords (never read them) and the six self-service attributes of people only. The read account shared by files,
  mail and sign-in stays read-only. Deployments built before this agent keep a read-only directory; their account page shows the profile
  without a form and points to the administrator for password changes.
- **Chat opens signed in** when you are signed in to the portal: Element goes straight to sign-in (`sso_redirect_options.immediate`), the
  chat sign-in service forwards to the portal's Keycloak session, and the first visit no longer asks to confirm a new chat account
  (`claims_imports.skip_confirmation`).
- **Choose how you work** (portal *Set up devices* page, linked from *Start something new*): the built-in editor first, then LibreOffice,
  ONLYOFFICE Desktop Editors, Collabora Office and the experimental ArtCraft apps, with a comparison table (words, no ticks), filters by
  system and type (plain form, no script), official links marked as external, licences, maturity and limitations
  ([docs/user/office-applications.md](docs/user/office-applications.md), `portal/app/office_apps.py`). Website copy for the owner:
  [website-office-apps-proposal.md](docs/roadmap/website-office-apps-proposal.md).
- **Planned:** Office Unbound Desktop Connector, HTTPS mapped drives and sync ([desktop-connector.md](docs/requirements/desktop-connector.md),
  roadmap P11.8), and office-application tenant policies (P11.9). Planning only.

### Fixed
- The account page's "Change your password" link opened a page that could not save a password (the directory was read-only to the sign-in
  service).
- Deployment sizing: two VMs could get the same name when two components of one consolidation group cannot share a VM (chat and files);
  `deploy/sizer.py` `_free_name`.

### Known limitations
- Chat media and configuration are podman volumes on the VM's root disk and are **not backed up** yet; the chat database is.
- Matrix ids are `@user:matrix.<domain>` (no delegation on the customer's apex, which is often their website).

## [0.10.0] - 2026-11-23

**Alpha.** Office Unbound moves from pre-alpha to alpha ("Juniper", [ADR-0011](docs/adr/0011-versioning-and-releases.md) amendment
2026-11-23): installable from this tag with the [alpha install guide](docs/admin/alpha-install.md), full stack deployed onto a real Proxmox
node and reachable from the internet with a trusted certificate, proven on one reference installation. Not for production data: read the
[known limitations](docs/admin/known-limitations.md).

### Added
- **Alpha install guide** (`docs/admin/alpha-install.md`): empty host to people signing in, every step naming where it was run, including the
  step that is not packaged yet (signed artifacts).

### Changed
- **Known limitations rewritten** for the alpha (`docs/admin/known-limitations.md`): what was proven on the reference installation and what was
  not (no in-place upgrade of deployments, public name map edited by hand, artifacts not downloadable, internet mail not verified, ...).
- README, SECURITY.md, the administrator guide, STATUS and the release notes state the alpha stage; ADR-0011 defines the stages.

### Fixed
- **Webmail in IBM Plex**: grommunio-web's own `html *` Roboto rule and its widget fonts overrode the brand font on every element (seen live on
  officeunbound7); the skin now sets the font on every element (code stays monospace). The upstream logo watermark (welcome header, main
  toolbar) is removed and the welcome avatar of a new account shows the mark instead of an empty ring.
- **Sign-in page header** (Keycloak): the mark and the organisation name sat 24 px too high and were cut off at the top of the navy bar
  (PatternFly gives `.pf-v5-c-brand` a 48 px bottom margin); now centred. Seen live on officeunbound7 after 0.9.4.
- **Console sign-in headline** wraps as "Run your infrastructure / with confidence." instead of four lines with "with" alone.

## [0.9.4] - 2026-11-22

### Added
- **A rebuilt deployment keeps its public certificate** (GitHub #24, ADR-0018 section 12). After a production issuance the gateway exports the
  certificate lineage it serves (ACME account, certificate, key) and the ICS stores it vault-encrypted by name set (`public_certificates`,
  migration `0021c`); a rebuilt gateway for the same names gets it restored before certbot runs (when valid for more than 30 days), so no new
  certificate is ordered and rebuilds no longer count against Let's Encrypt's 5-per-week limit. `force_new` skips the restore. Needs the agent
  feature `cfg.acme` `reuse` (next agent build); older agents get the old request. The key travels only through the hardened secret directory on
  the gateway and never appears in job results, audit records or logs; the agent accepts data only and writes certbot's renewal configuration
  itself (no hook can come from the ICS).
- **Webmail in IBM Plex** (held back from 0.9.3): the agent accepts the `cfg.gromox` feature `brand_fonts` (`brand.fonts_css`, @font-face rules
  with embedded woff2 only, written to `/brand/ou-fonts.css`).

### Changed
- **The console, portal and app skins follow the officeunbound.com concepts more closely.** Corners are 4/3 px (the site's 3 px) instead of 7/5 px,
  the site's hairlines (`#ddd8cd`, `#b9b2a4`) and teal selection (`#dce8e6`); the console navigation is paper instead of tinted, its figures are one
  joined strip with hairline dividers (coloured top edge only for warnings and critical), quieter labels and a compact page title, and the brand
  block no longer cuts off "Infrastructure". Headlines on the console sign-in and the portal use the site's display face, Source Serif 4
  (self-hosted, SIL OFL, same files as officeunbound.com), with the site's mono eyebrow on the sign-in. Portal 0.3.2.
- **Agent 0.9.4-ou18 and golden image version 14** carry certificate reuse and the webmail fonts.

## [0.9.3] - 2026-11-22

### Changed
- **Every app now has the look of the officeunbound.com interface concepts.** One design system
  (`blueprints/catalog/templates/brand/ou-brand.css`): paper surfaces, white cards, navy top bar, copper primary buttons, outlined secondary
  buttons, 7/5 px radii, IBM Plex Sans/Mono, light and dark. The logo is now the website's three-square mark (`ou-mark.svg`, portal favicon).
  `ics/ics/deploy/brand.py` still renders each app's skin from it: Keycloak sign-in (navy bar with the mark and the organisation name) and
  account console (navy masthead, paper navigation), OpenCloud Web (navy top bar, copper primary, Plex; Collabora takes its colours from the
  theme as before), webmail `brand.css` (navy main menu), the OpenCloud notification mails. The portal (all pages) and the ICS console
  ("Infrastructure Control" concept: graphite bar with a teal edge, light navigation with teal selection) carry the same values;
  `ics/tests/test_brand.py` keeps the copies equal and checks text contrast (≥ 4.5:1) in light and dark. An organisation accent set in the
  portal still replaces the copper accent everywhere.
- **IBM Plex is self-hosted** (SIL OFL 1.1, licence text shipped next to every copy): woff2 files in the portal (`static/fonts`) and the
  console bundle; embedded in `ou-fonts.css` for the Keycloak theme, the OpenCloud theme and the webmail. No font CDN. The console's CSP
  allows `font-src 'self'`; OpenCloud's CSP adds `data:` to `font-src`.
- The webmail keeps the system fonts in 0.9.3: embedding IBM Plex there needs an agent that accepts `brand.fonts_css` (feature `brand_fonts`
  of `cfg.gromox`), which ships with the next agent build (0.9.4). The ICS already sends the field only to agents that report the feature.
  Portal 0.3.1 (`ou-portal 0.3.1-ou1`). Evidence: [`docs/screenshots/look-0.9.3/`](docs/screenshots/look-0.9.3/README.md).

## [0.9.2] - 2026-11-22

- **Fixed: before public certificates, `mail.` and `autodiscover.` failed certificate checks through the gateway.** The gateway's deployment certificate listed only the names whose DNS records point at the gateway, but since 0.7.2 it also serves mail and autodiscover (and each tenant's sign-in name on a shared gateway). It now lists every name it serves (`configure.edge_served_names`), the same list the public certificate request uses.
- **Fixed: before public certificates, documents could not load.** With `ssl.enable=false` Collabora's file client reads its CA only from `storage.ssl.ca_file_path`, else OpenSSL's default trust, so our trust file was ignored and the deployment-CA certificate was refused ("unable to get local issuer certificate"). The office unit now sets `SSL_CERT_FILE=/opt/ou-tls/trust.crt` (deployment CA + Let's Encrypt roots); verification stays on; no image rebuild.
- Both apply to deployments configured from this release on.

### Fixed
- **mail/autodiscover showed a certificate error (ERR_CERT_COMMON_NAME_INVALID) until a public certificate existed, and always on LAN-only deployments.** Since 0.7.2 the gateway serves `mail.` and `autodiscover.` (proxied to the groupware VM), but its deployment-CA certificate listed only the names whose A record points at the gateway (`configure._tls` / `names_by_vm`), so the groupware's names were missing. The gateway's certificate of each scope (deployment and every tenant on a shared gateway) now covers every name it serves (`configure.edge_served_names`, also the source of `gateway.web_names`); on a shared multi-tenant gateway this also adds each tenant's `auth.` name, which was missing the same way. The groupware VM's own certificate is unchanged ([test_gateway_certs.py](ics/tests/test_gateway_certs.py)).
- **Documents stayed blank while the gateway served its deployment-CA certificate ("unable to get local issuer certificate", CheckFileInfo failed).** coolwsd's outbound WOPI client reads `ssl.ca_file_path` only when `ssl.enable=true` (Collabora Online cp-26.04.6-1 `wsd/wopi/StorageConnectionManager.cpp`; with `ssl.enable=false` only `storage.ssl.ca_file_path`), otherwise it trusts OpenSSL's default paths, which `net/Ssl.cpp` takes from `SSL_CERT_FILE` when set. The office unit now sets `SSL_CERT_FILE=/opt/ou-tls/trust.crt` (deployment CA + Let's Encrypt roots); verification stays on, no image rebuild ([test_deploy_configure_office_trust.py](ics/tests/test_deploy_configure_office_trust.py)).

Existing deployments need recreating (or the gateway's and the office VM's configuration re-run); no new agent or image.

## [0.9.1] - 2026-11-21

Both remaining user-facing failures, root-caused with the new Diagnostics logs on a live deployment:

- **Fixed: documents opened blank ("Unauthorized WOPI host").** Our Collabora build had no WOPI proof key (`Could not open proof RSA key ... /etc/coolwsd/proof_key`), so it signed no request, and OpenCloud's collaboration service refused every one ("ProofKeys verification failed: Invalid timestamp", CheckFileInfo 500). Each deployment now gets its own proof key (deployment secret `office-proof-key`, delivered read-only into the office trust volume), and the Office image **26.04.6-ou4** reads it from there. Neither the certificate trust changes of 0.8.1/0.8.2 nor disabling proof checks was the fix; both checks stay on.
- **Fixed: webmail answered HTTP 500 after sign-in.** The mailbox store (gromox exmdb) listened on `[::1]:5000` only, while webmail's backend dials `localhost`, which our Ubuntu image resolves to `127.0.0.1` only (`exmdb_client: HX_inet_connect to [localhost]:5000: Connection refused`, then `MAPIException` in grommunio-web). `cfg.gromox` now makes the store listen on both loopback addresses and allows both (agent **0.9.1-ou17**, golden image **version 13**).
- **Signing new images works again.** Since the artifact service became the signed identity, a new image could not be signed (the signer read only published images, and only signed images are published). The signer can read the bytes from the builder registry (`trust/source-registry`), still re-hashing them against the digest; the signed identity is unchanged.
- The functional audit uses OpenCloud Web 8's "New, Files Upload" path and does not wait for its notification stream.

New deployments get both fixes. Existing deployments need recreating (new agent, new Office image, new proof key).

- **Fixed: webmail answered HTTP 500 right after sign-in, for every user, on deployments from the Ubuntu golden image** (seen on officeunbound5, release 0.9.0). The mail store service (gromox exmdb, inside gromox-http) listened only on its default `[::1]:5000`. Webmail's backend (zcore) reaches it under the name `localhost` (gromox 3.13 `lib/exmdb_client2.cpp`: homeserver 0 becomes "localhost", port 5000 fixed) and resolves that through libHX as IPv6 with IPv4 mapping. The golden image's `/etc/hosts` lists `localhost` only as `127.0.0.1` (`blueprints/build/guest-image/customize.sh`), so the name became `::ffff:127.0.0.1`. Nothing listened there, so every mailbox open failed (`exmdb_client: HX_inet_connect to [localhost]:5000: Connection refused`, then `MAPIException` in `class.mapisession.php`). The lab VMs (Debian) map `localhost` to `::1` too, which is why the lab worked. `cfg.gromox` now sets `exmdb_listen=[::1]:5000 127.0.0.1:5000` in `gromox.cfg` and writes `exmdb_provider.cfg` with `exmdb_hosts_allow=::1 ::ffff:127.0.0.1`, so the store answers however `localhost` resolves and still accepts loopback only. Existing deployments need the new agent and a re-run of `cfg.gromox` ([test_guest_groupware.py](ics/tests/test_guest_groupware.py)).

### Fixed
- **Documents opened blank ("Unauthorized WOPI host").** Our source-built Collabora image had no WOPI proof key (`/etc/coolwsd/proof_key`; the distro package makes it in postinst), so coolwsd sent no `X-WOPI-Proof`/`X-WOPI-TimeStamp` headers and OpenCloud's collaboration service refused every WOPI call ("ProofKeys verification failed: Invalid timestamp"). The ICS now makes one RSA-2048 proof key per deployment (per tenant; deployment secret `office-proof-key`, vault-encrypted, wiped with the deployment) and writes it as `proof_key` (0600, owner 10001) into the office `tls` volume before the unit's first start; the audit records only its size. Office image **26.04.6-ou4**: `/etc/coolwsd/proof_key` is a symlink to `/opt/ou-tls/proof_key` (the rootfs is read-only; no key is baked into the image); the entrypoint refuses a file that is not a PEM RSA private key and warns when none is present. Proof verification in OpenCloud stays on. Needs the ou4 image built, dev-signed, published and pinned in `blueprints/catalog/components/office.yaml`; existing deployments need recreating.

## [0.9.0] - 2026-11-21

First release of the 0.9 "Ironwood" line: **one product instead of five.** Every app carries the Office Unbound name and look, each has a way back to the portal, administration happens only in the Office Unbound console and portal, and administrators can read a service's logs from the console (read-only, redacted).

Components: node agent **0.9.0-ou16**, portal **0.3.0-ou2**, webmail **ou-grommunio-web 5.2-ou4**, golden image **version 12** (first-boot attested and signed). Deployments created by this release use image version 12; existing deployments need recreating to get the new agent and the closed admin pages.

- **Also:** Collabora's file-conversion endpoint (`/cool/convert-to`) is closed on the public name (it made the server a free converter for anyone). MailCraft is linked on the portal's device page. The browser-based functional audit of a deployed stack (`blueprints/lab/tests/stack-functional/`) always verifies TLS.
- **Boot-test machine:** the independent first-boot test runs the real ICS callback code. Its copy dated from 2026-11-15 and refused the agent's new optional `features` field (HTTP 422), so image version 12 failed three times until the copy and its venv were refreshed (recorded in host changes).

- **New: the portal's admin area on deployments the ICS creates** (wiring; reads only for now). An administrator added under People (realm role `org-admin`) who signs in to the deployment's portal gets the admin area: overview, people, apps, groups and domain, read live from the deployment's directory.
  - **Settings → Network & domains → "Console public name"** (e.g. `console.example.com`; typed action `settings.network.update`). Deployed portals reach the ICS under `https://<that name>`. It must be a DNS name, never an address. Empty means deployed portals get no admin area.
  - **`cfg.portal` takes an optional `admin` object** `{ics_url, ics_key}` (closed schema). The key is written to `/etc/ou-portal/ics-tenant-key` (0640), never to the environment file, and is removed when the admin area is switched off. The ICS sends `admin` only when the portal VM's agent reports the `admin` feature in its capabilities, so VMs from older images keep configuring.
  - **The ICS trusts the deployment from its own data, with no manual setup.** The portal key is `tdk_<deployment id>.<secret>`, a per-deployment secret (vault-encrypted, wiped with the deployment). Tokens are checked against the realm signing key the ICS generated, pinned to RS256 with no JWKS fetch. The issuer comes from the applied plan's sign-in name, and the token must have azp `ou-portal` and the realm role `org-admin`. A destroyed deployment's key is refused.
  - **Changes through the portal are refused with 409** ("made by your service provider in the console for now"). People are still changed in the console (People panel, `directory.account.*`). Only the deployment's own scope is wired; multi-tenant scopes are not ([test_portal_admin_wiring.py](ics/tests/test_portal_admin_wiring.py)).

- **Every app says Office Unbound, not the upstream product.** Users see "Office Unbound" (and the organisation's name from the portal branding where it has one) in page titles, headers, tab icons, menus and e-mails. Upstream names remain only where a licence or attribution needs them (About/licence pages, copyright lines, plugin authors) and as the store name of third-party apps users install. Generated in [ics/ics/deploy/brand.py](ics/ics/deploy/brand.py) (`PRODUCT`, `EDITOR_APP`).
  - **Sign-in and account pages** (`auth.<domain>`): the title was "Sign in to ou" (the realm's technical name). It is now "Sign in - Office Unbound", fixed in the `ou` theme's messages, so realms that already exist get it too. The header shows the organisation's name when the portal has one (new `--ou-org-name` in the portal's `/brand/org.css`; a deployment's bare mail domain does not count), otherwise "Office Unbound". The tab icon is the Office Unbound mark on both pages. The account page title is "Your account - Office Unbound" instead of "Account Management". The new e-mail theme `ou` names Office Unbound instead of the realm in password-reset, verification and update-account mails and in the test mail (was "[KEYCLOAK]"). New realms get display name "Office Unbound" (was "Office Unbound Lab") and `emailTheme` `ou`; existing realms keep their stored display name and e-mail theme because Keycloak imports a realm only once. No SMTP is configured for the realm, so Keycloak sends no mail today.
  - **Files** (`cloud.<domain>`): the office app is named **Documents** ("Open in Documents", tab "… - Documents - Office Unbound Files"; was "CollaboraOnline"), with the Office Unbound mark as its icon. The editor route changes with the name, from `/external-collaboraonline/` to `/external-documents/`. Removed: the "Share improvement ideas" link (an opencloud.eu survey; it was OpenCloud's, not Collabora's), the "Support OpenCloud" card, the update check against update.opencloud.eu, and the extension "App Store" from the app switcher. The skin hides the "OpenCloud 9.1.0" version line in the sidebar and the "Read more" links to the upstream manual (no option exists for either). Notification e-mails use an Office Unbound layout (`NOTIFICATIONS_EMAIL_TEMPLATE_PATH`; OpenCloud's own templates carried its logo and "OpenCloud - a safe home for all your data"). OpenCloud has no SMTP configured either.
  - **Portal**: "New document" asks OpenCloud's app registry (`/app/list`) which app opens the file type and uses that app's route, so it is right before and after the rename. When the registry cannot be read it falls back to the setting, whose default is now `external-documents`. The device instructions call the apps the Files app. The App Store, Google Play and the desktop download name "OpenCloud" only as the name the app is published under.
  - **Calendar and contacts** (DAV): the password prompt is "Office Unbound" (was "grommunio dav"). `cfg.gromox` rewrites `SABRE_AUTH_REALM` in grommunio-dav's config.php.
  - **Webmail**: `ou-grommunio-web` is now **5.2-ou4** (it supersedes ou3, which no catalog pins yet: build ou4 instead of ou3). It adds: "Office Unbound Sync" and "Office Unbound Files" in place of the grommunio-sync/-files names in the mobile-devices and files settings, in every locale; "Use Office Unbound credentials"; the fallback login and welcome pages (description, author, logo label); and the iconset description. The Help button, which opens the upstream manual (docs.grommunio.com), is off by default. The About dialog keeps grommunio's AGPL notice. Generated by [regen-patches.py](blueprints/build/grommunio-web/patches/regen-patches.py) from the pinned tag; the catalog still pins 5.2-ou2.
  - **Documents** (Collabora, `office.<domain>`): checked, no change. Our build has no feedback or welcome URL, so neither popup can appear, and the update popup is off. No image rebuild is needed for this change. Help texts and translated catalogues inside the image still name Collabora ([docengine-ou2-results.md](docs/status/docengine-ou2-results.md) section 3).
  - **Needs:** an agent build (`cfg.gromox` DAV realm) and `ou-grommunio-web` 5.2-ou4. Everything else is applied when a deployment is next configured. Not rebranded by supported means: the ActiveSync password realm "GSync" (hard-coded in grommunio-sync; needs a package patch). Lab tests take the app name from `OU_EDITOR_APP` (default `Documents`; the nspawn spike stack still registers `CollaboraOnline`).
  - Tests: [test_brand.py](ics/tests/test_brand.py) checks that no upstream name appears in a user-visible generated field and that the editor route is the same in OpenCloud, the ICS and the portal. [portal test_portal.py](portal/tests/test_portal.py) and [test_admin.py](portal/tests/test_admin.py) cover the route discovery and the escaping of `--ou-org-name`. Not yet checked on a real VM.

- **One look across every app, and a way back to the dashboard from each.** The sign-in and account pages, Files, documents and webmail now use the portal's design: the same colours, font, rounded cards, header bar and mark. Each app gets a **Dashboard** pill that returns to the portal.
  - The design system lives in one place, [blueprints/catalog/templates/brand](blueprints/catalog/templates/brand) (`ou-brand.css` and `ou-mark.svg`, taken from `portal.css`). [ics/ics/deploy/brand.py](ics/ics/deploy/brand.py) renders each app's skin from it, using that app's own theming hook:
    - Keycloak themes `ou` (login on `keycloak.v2`, account on `keycloak.v3`) in a new read-only identity volume `themes`; the realm uses them through `loginTheme` and `accountTheme`. The account console logo links to the portal.
    - An OpenCloud theme (`WEB_ASSET_THEMES_PATH`, `WEB_UI_THEME_PATH`). `web.yaml` adds the skin's stylesheet and the Dashboard link in the top bar.
    - Collabora follows the OpenCloud theme: OpenCloud passes it to the editor as `css_variables`.
    - grommunio-web reads its own `/brand/brand.css` hook. The groupware nginx now serves that file; before, the request failed with 404.
  - **Organisation branding is live.** The accent colour and logo set in the portal admin reach every app through the portal's new public `/brand/org.css` and `/brand/logo`. Without them, the deployment's own look applies.
  - **Needs new builds before it is live:** an agent build (`cfg.gromox` takes a new `brand` setting) and `ou-grommunio-web` 5.2-ou3, now 5.2-ou4 (new `oudashboard` plugin for the webmail Dashboard button; the catalog still pins ou2). No new container image is needed.
  - Realms that already exist keep their theme: Keycloak imports the realm only on first start.
  - Tests: [test_brand.py](ics/tests/test_brand.py) and [portal test_admin.py](portal/tests/test_admin.py). Not yet checked on a real VM.

- **The apps no longer offer their own admin pages; administration happens in the Office Unbound console and portal.** Each app's site on the gateway refuses that app's own administration paths before proxying. The ICS names a fixed profile (`lockdown`, closed choice); the agent holds the nginx rules ([cfghelper.py](ics/agent/ou_agent/cfghelper.py) `LOCKDOWN`, [test_guest_configure.py](ics/tests/test_guest_configure.py), [test_deploy_names.py](ics/tests/test_deploy_names.py)).
  - Sign-in (`auth.<domain>`, Keycloak): the admin console and admin API (`/admin`) and the master realm (`/realms/master`, the `kcadmin` login) answer 404. `kcadmin` stays for setup and recovery from the identity VM itself (`kcadm.sh --server http://127.0.0.1:8080`). "Open your apps" no longer links the console.
  - Files (`cloud.<domain>`, OpenCloud): the admin-settings app answers 404. Changes to users, groups, role assignments and education through Graph answer 403, as do the settings service's role-assignment and bundle writes. Reads (the share dialog's search), `/graph/v1.0/me`, and drives (space quotas the ICS sets) are unchanged.
  - Documents (`office.<domain>`, Collabora): the admin console pages, its websocket (`/cool/adminws`) and `/cool/getMetrics` answer 404. The image already starts with `admin_console.enable=false`.
  - Mail (`mail.` and `autodiscover.<domain>`): `/api/v1/` and `/admin` (grommunio admin API and UI, which are not installed) answer 404.
  - Needs the next agent build: an older agent refuses the new `lockdown` parameter, so deploy this release's agent before reconfiguring a deployment. Sites change when a deployment is next configured.

- **New: read-only Diagnostics on the deployment page** (administrators), to find out why a service fails (for example webmail answering 500 after sign-in). Pick a VM and a service or log file and see its last lines.
  - The node agent has a new runbook, `guest.journal`. It reads only from fixed lists: service journals (nginx, php8.3-fpm, the gromox services, postfix, mariadb, slapd, postgresql, ou-portal, certbot, the agent, and the Keycloak, OpenCloud and Collabora containers) and log files (nginx, PHP-FPM, grommunio-sync/-dav, Let's Encrypt). At most 300 lines, optionally the last 1 to 1440 minutes, optionally filtered by a fixed keyword set. No free paths, regular expressions or commands. Log files are opened without following links.
  - Lines are redacted on the VM before they leave it: bearer tokens, JWTs, Authorization and Cookie headers, `password=`/`secret=`/`token=` values and long token-like strings become `***`. The output is capped at 32 KiB.
  - The helper runs as the fixed template unit `ou-rb-diag@` with one capability (read files), no network and a read-only file system. Its result is readable by the agent only.
  - ICS: `GET`/`POST /api/v1/deployments/{slug}/diagnostics[/logs]`. Administrators only, scoped to their customers. The VM must belong to the deployment. Every read is audited (`deployment.diagnostics_logs_read`) without the log content. Not a plan: it changes nothing ([test_deploy_diagnostics.py](ics/tests/test_deploy_diagnostics.py), [test_agent_diagnostics.py](ics/tests/test_agent_diagnostics.py)).
  - Enabled on every VM. A golden image reports the runbooks it knows when it first boots, and older images do not get this one, so they keep booting.
  - **Takes effect only with a new node agent package and golden image** (agent 0.8.1). VMs enrolled from older images show "not available" in the card.

## [0.8.2] - 2026-11-21

- **Fixed: documents still opened blank on a deployment with public certificates.** The 0.8.1 fix covered Collabora; the remaining cause was OpenCloud.
  - OpenCloud and its collaboration (WOPI) service trusted only the deployment CA (`SSL_CERT_FILE`). The collaboration service reaches the Office server at `office.<domain>` through the gateway, which serves the Let's Encrypt certificate after `gateway.certificates.issue`, so it answered 500. Collabora then reported "unauthorized" and the editor stayed blank. Found live: the editor's WebSocket upgraded (101) and returned `kind=unauthorized`, and WOPI CheckFileInfo answered 500.
  - The same trust gap would have broken Files sign-in after any OpenCloud restart (its OIDC key fetch from `auth.<domain>`).
  - OpenCloud (`SSL_CERT_FILE`) and Keycloak (`KC_TRUSTSTORE_PATHS`) now use `trust.crt`: the deployment CA plus ISRG Root X1/X2, like Collabora since 0.8.1. The LDAP connection stays on the deployment CA alone ([test_deploy_configure_office_trust.py](ics/tests/test_deploy_configure_office_trust.py)).
  - Applies to deployments configured from this release on.

## [0.8.1] - 2026-11-21

- **Fixed: the Deployments page now shows your live deployments.** It listed every deployment alphabetically, so old destroyed test environments filled the page and the live stack was easy to miss. Live deployments now come first, most recently changed first. Destroyed ones are hidden behind "Show N destroyed" ([deployments.test.ts](ics/frontend/src/deployments.test.ts)).
- **"Open your apps" uses your published names.** Once the deployment has public certificates (Settings, Network & domains), the card says the names use your DNS records and a Let's Encrypt certificate, and drops the hosts-file and certificate-import steps. The hosts lines stay available under a fold, for networks whose router can't reach its own public address. The access API has a new `public` field ([test_deploy_appaccess.py](ics/tests/test_deploy_appaccess.py)).
- **Simpler sign-in section.** One line: everyone signs in at the portal with the account created in People. The built-in administrator accounts (`ou-admin`, `kcadmin`) and their password reveal, which still needs an authenticator code and is audited, are folded under "Built-in administrator accounts (setup and recovery)".
- **Fixed: new documents opened blank once a deployment had public certificates.** Collabora fetches each file from `cloud.<domain>` through the gateway. After `gateway.certificates.issue` that name serves the Let's Encrypt certificate, but Collabora trusted only the deployment CA, so it could not fetch the file and the editor's connection closed.
  - The office VM now gets `trust.crt` (the deployment CA plus Let's Encrypt's ISRG Root X1 and X2), and the office unit uses it (`OU_CA_FILE`). Changing the unit also restarts Collabora ([test_deploy_configure_office_trust.py](ics/tests/test_deploy_configure_office_trust.py)).
  - Applies to deployments configured from this release on.
- **No administration inside OpenCloud.** People administrators are normal OpenCloud users; they administer through the Office Unbound console and portal. Saving a person removes the OpenCloud admin group.
  - The OpenCloud "Admin settings" app is removed from the web UI for everyone (`WEB_UI_CORE_APPS`, OpenCloud 9.1 default list without `admin-settings`).
  - The built-in `ou-admin` keeps OpenCloud's admin role for recovery through its API only.
- **Mail apps: link to MailCraft**, a free open-source Outlook-like desktop client (Apache-2.0), in "Open your apps".
- Known issue, under investigation: Webmail answers 500 right after sign-in on deployed stacks. Diagnosing it needs a read-only log runbook in the agent (next agent build).
- **Easier to find People.** Each live deployment in the list and each deployment card on the dashboard has a **People** link that opens the deployment page at its People card. People now comes before "Open your apps" on that page.

## [0.8.0] - 2026-11-20

First release of the 0.8 "Harbor" line: **people and administrators of a deployment are managed from the console, and the installation has a tenancy mode.**

- **New: People on every deployment page** (administrators). The list is read live from the deployment's directory: user, name, email, role (Administrator or User), Active or Locked. The deployment's own administrator (`ou-admin`) is marked.
  - **Add a person** with a role and a password (8 characters or more). An administrator gets administrator rights in files and the portal's organisation admin role, plus a mailbox. A user gets mail, files and documents.
  - **Change** a person's password, name or role. Changing the role removes the groups of the other role.
  - **Lock / Unlock**: the directory's password-policy lock. The password is kept; new sign-ins are refused while locked.
  - **Delete**: memberships are removed first. The deployment administrator and the last organisation administrator can't be deleted.
  - Every change is a typed action (`directory.account.set`, `.lock`, `.delete`) with approval and audit. Delete is high risk. Passwords exist only in the plan's encrypted secret and the signed agent request.
  - The directory is changed only through new agent runbooks on that deployment's identity VM (`cfg.ldap_list`, `cfg.ldap_groups`, `cfg.ldap_lock`, `cfg.ldap_delete`; closed schemas, no free-form LDAP). They are enabled only on identity VMs, so VMs from older images keep booting ([test_deploy_accounts.py](ics/tests/test_deploy_accounts.py), [test_agent_ldap_accounts.py](ics/tests/test_agent_ldap_accounts.py)).
- **New: installation tenancy mode** (System → "Tenancy mode"): single tenant (one organisation; the deploy wizard offers no multi-customer layout) or multi tenant (MSP: customers, each with a separate stack). It can be changed only while no deployment exists. Converting live deployments needs a migration plan that does not exist yet, so it is refused rather than half-done (typed action `settings.tenancy.set`, issue #32).
- **Node agent 0.8.0-ou14 and golden image version 11** carry the directory runbooks. Deployments created before 0.8.0 need recreating, or their identity VM's agent configuration updating, before People works on them.
- **One sign-in entry point.** The dashboard's app tiles all open the portal (`https://app.<domain>/`), which opens files, documents and mail without a second sign-in; the apps' own addresses are listed only under "Direct addresses" on the deployment page.
- **Sign-in service administration.** The deployment page links the sign-in service's admin console (`https://auth.<domain>/admin/`) and can show its administrator password (`kcadmin`) after a fresh authenticator code (audited, like the `ou-admin` password). People are still added under People, which also creates their mailbox.
- **Users & roles: adding console accounts is visible.** The Directory tab has "Add an administrator or approver" and "Add a viewer or operator". In a single-administrator installation the privileged-account flow now says plainly that you approve it yourself (it claimed two other approvers were needed).
- Fixed: "Job director ... path.job_id: Input should be a valid UUID" (and the same on Incidents). Router links change the address without a `hashchange` event, so pages that read the old hash parser kept the previous page's argument (`directory` from Users & roles). The parser now follows every navigation ([routesync.test.ts](ics/frontend/src/routesync.test.ts)).
- Fixed: the People card on a deployment whose directory can't be read shows the reason instead of an HTTP error; the grey "idle" badge colour now meets the 4.5:1 contrast minimum in the light theme.
- **New: enrollment tokens in the console** (owner decision, [ADR-0017 amendment](docs/adr/0017-single-admin-approval-mode.md)). Users & roles → Invitations → "Issue token": after a fresh authenticator code the one-time token is shown once, with the enrollment link, and recorded in the audit log. Only for invited accounts that never enrolled; resetting an enrolled account stays a host-CLI recovery step ([test_invitation_token.py](ics/tests/test_invitation_token.py)).
- **Portal 0.2.1: the portal address goes straight to sign-in.** Signed-out visitors to `https://app.<domain>/` are sent directly to the sign-in service (no intermediate landing page) and come back to the portal signed in.
- **Hardened before release (independent security review).**
  - Console sign-up tokens are refused for any account that ever enrolled, including one reset on the host for recovery; for administrators scoped to particular customers; and, in two-person approval mode, for approver and admin invitations (those stay on the host). The authenticator code is used up even when the request is refused, and a shown token hides itself after 2 minutes.
  - People can't change or lock `ou-admin`, the deployment's own administrator. Its password stays the one shown under "Open your apps", and an organisation administrator therefore always remains.
  - Names are checked by the same rule as the directory agent when the change is requested, not after approval.
  - The matching agent-side checks ship with the next agent build. Known limit: changing an existing person's name is not applied yet (the password and role are).
- Known limit: locking stops new sign-ins; existing Keycloak, mail and files sessions end only when they expire (session revocation is planned). The portal's own admin area for tenant administrators comes next.

## [0.7.2] - 2026-11-20

- **Fix: webmail (`mail.<domain>`) showed a certificate error.** The groupware runs on its own VM with the deployment's own certificate. The gateway now serves `mail.` and `autodiscover.` too, with its certificate (the public one once issued, which now covers these two names as well), and proxies webmail, ActiveSync, EWS, MAPI, DAV and Autodiscover to the mail VM over HTTPS verified against the deployment CA. IMAP and SMTP are unchanged (direct to the mail VM; needed for external mail later). The temporary host bridge used on 2026-11-20 is removed with this release.
- **Fix: issuing public certificates turned the gateway's health check critical** ("TLS certificate not valid ... unable to get local issuer certificate"). That check runs on the gateway VM and trusts only the deployment CA, by design. Issuing public certificates now converts it in place into the ICS's own TLS check of the public name, pinned to Let's Encrypt's two root certificates. The check id stays the same, so an open incident recovers by itself. It also warns 21 days before expiry and goes critical at 7, which monitors the automatic renewal.
- **New: clear names for VMs and templates** (owner: "name the vm's something clear"). New deployments name VMs by what they do: `<deployment>-gateway` (sign-in, portal, web entry), `-mail`, `-files`, `-identity`, `-meet`, `-chat`, `-phone`, with the customer for MSP tenants (`<deployment>-t01-mail`). Each VM's Proxmox notes say what it runs ("Office Unbound · ou-test3 · gateway VM: sign-in and directory, web entry (gateway), user portal"). Deployments made before keep their names (a rename would look like a replacement); the plan field `vm_names: "role"` selects the new scheme and the deploy wizard always sets it. Imported golden images are named with their signed version (`ou-tpl-ubuntu-2404-v10`); deployments still find them by the catalog name.

## [0.7.1] - 2026-11-20

- **Security: dnspython 2.7.0 -> 2.9.2** (two high-severity advisories: excessive CPU and memory use when parsing crafted DNS messages; Dependabot alerts 4 and 5). It is used only for the read-only DNS checks in Settings → Network & domains, against public resolvers. 2.7.0 should not have been chosen when it was added in 0.6.1: the fixed release already existed.
- **New: Management access setting for the console's public name** (Settings → Network & domains → "Management access (this console)"). Three modes: Public (anyone can reach the sign-in page; signing in still needs the password and the authenticator code), LAN/VPN only (192.168.22.0/24 and 10.0.0.0/8 unless other ranges are listed) and Allow list (only the listed IPv4/IPv6 ranges, at most 32; `0.0.0.0/0` and `::/0` are refused). The page warns when the chosen list does not contain the address the console sees for you. Typed action `settings.management.update` (needs approval, admin only, audited with the old and new mode and lists). The console (which itself can never become root: its service sandbox forbids it) hands the rendered rules to a new root helper through a local socket, `ou-console-access.socket` (owned by root, only the console's service group may connect, one request at a time, installed and enabled by `install.sh`). The helper accepts only comment, `allow <range>;`, `allow all;` and `deny all;` lines, replaces `/etc/nginx/ou-console-access.conf` atomically, runs `nginx -t`, restores the previous file when nginx refuses it, reloads nginx only on success and answers one line. The setting is stored only after the helper succeeded. The bare-IP console (LAN/VPN only) is not changed ([test_console_access.py](ics/tests/test_console_access.py), [public-entry README](ics/deploy/public-entry/README.md)).

## [0.7.0] - 2026-11-20

First release of the 0.7 "Granite" line: **real HTTPS certificates, issued and renewed by the gateway itself.**

- **New: public certificates from Let's Encrypt** (Settings → Network & domains, per deployment). "Test (staging)" proves that the deployment's web names (portal, sign-in, files, documents) validate from the internet without counting against Let's Encrypt's limits. "Get certificates" then obtains the real certificate and switches the gateway's sites to it. The gateway VM requests the certificate itself (certbot from Ubuntu, HTTP validation on port 80, no e-mail registered) and renews it with certbot's own timer, so **renewal continues while the ICS is offline** (ADR-0018 section 11). The ICS stores only which deployment serves which names, never a private key. The hops from the gateway to the other VMs stay verified by the deployment's own CA. Typed action `gateway.certificates.issue` (staging: low risk; production: needs approval), audited ([test_gateway_certs.py](ics/tests/test_gateway_certs.py)).
- **Fix: opening the sign-in address (`auth.<domain>`) directly led to Keycloak's "not found" admin redirect.** It now sends people to their portal.
- **Fix: Settings → Network & domains showed one set of router forwards per deployment** (two deployments both "needed" 80/443 and the mail ports, to different machines) and ignored that the router forwards to the ICS host. One public address means **one forward per port**: the page now has a single forward table for the installation. It has a "Router forwards 80/443 to" setting ("Use this server" when this host routes by name; every deployment's web names are then tested through it). Ports two deployments both need are marked as a conflict with the reason. Deployments on reserved test domains (`.example`, `.test`, `.internal`, ...) are listed as not published. The public address found in DNS is offered with one click. Machines are named by role ("gateway VM of ou-test1"), not by internal ID.
- **New: set a sign-in account on a deployment** (deployment page → "Open your apps" → "Set a sign-in account"). Enter a user name and password: the person is created or updated in the deployment's directory (portal, sign-in, files, documents; administrator groups) and gets a mailbox. Typed action `directory.account.set` (needs approval). The password exists only in the plan's encrypted secret and the signed agent request; it is never stored, logged or shown ([test_deploy_accounts.py](ics/tests/test_deploy_accounts.py)).
- **Change: a person's password needs at least 8 characters** (letters, digits, `-`, `_`), down from 16. Owner decision for testing. Passwords the ICS generates for services (databases, directory binds, clients) stay 43 random characters, and their 16-character floor is unchanged.
- **Node agent 0.7.0-ou13 and golden image v11:** new runbook `cfg.acme`; `cfg.nginx_site` serves ACME challenges on port 80, can verify upstreams with a different CA than the certificate it serves, and can redirect the front page. Existing deployments get public certificates and the 8-character rule after they are recreated from image v11 (their gateway's agent predates `cfg.acme`).

## [0.6.2] - 2026-11-20

- **New: the dashboard shows where people sign in and how every app is doing.** For each deployment, the Overview has an apps card: the portal address users open, a clickable tile per app (Portal, Files, Webmail, Account) with its live status from that deployment's own health checks (Healthy / Degraded / Down / No data yet), and every service (sign-in and directory, gateway, portal, files, documents, mail) with the checks that fail. Visible to every console role; no secret ([test_deploy_appaccess.py](ics/tests/test_deploy_appaccess.py)).
- **Fix: an incident link that does not name an incident showed a raw validation error** ("path.incident_id: Input should be a valid UUID"). The Incidents page now checks the link and shows "Incident not found" without calling the API.
- **Single public IP on the ICS host (in place since 2026-11-20 16:46, recorded here):** the owner's router forwards 80/443 to the ICS host, so the host routes by name without decrypting: the deployment's service names pass through to their gateway/mail VM; the console stays reachable from LAN/VPN only, everything else is closed (proven: an internet client got the portal, the bare IP timed out). Configuration and how it works: [ics/deploy/public-entry/](ics/deploy/public-entry/README.md).

## [0.6.1] - 2026-11-20

- **New: Settings → Network & domains** (administrators). It lists, for every deployment, the DNS records to create at your DNS provider and the port forwards your router needs, each with the internal machine and port to forward to. External-mail records and ports are marked "later". You enter the installation's public IPv4 address there; it is saved through an audited change. **Run checks** tests everything read-only. For DNS, it compares what public DNS answers with what is needed. For ports, it connects to the public address and proves *which* machine answered: this deployment's certificate for the name on 443/465/993, the redirect to the name on 80, the mail server's banner on 25/587. Results say what they prove: a test from inside needs the router to reach its own public address (hairpin), UDP is not testable by connecting, and every result is labelled "tested from inside" ([test_netsettings.py](ics/tests/test_netsettings.py)).
- **Fix: multi-tenant deployments could not store their tenant secrets.** 0.6.0 named them `t01.<name>`, which the database refuses (names allow letters, digits and `-`). They are now `t01-<name>`, tested against the real database. No multi-tenant deployment had been run.
- New dependency: dnspython 2.7.0 (ISC licence, hash-pinned) for the DNS checks and, later, ACME DNS-01.

## [0.6.0] - 2026-11-20

First release of the 0.6 "Foundry" line: **one sign-in for everything, and service addresses you choose.**

- **New: the user portal is part of every deployment.** Employees open `portal.<domain>`, sign in once (Keycloak) and reach mail, calendar, contacts, files and new documents from there. Organisation administrators (directory group `org-admin`; the deployment's `ou-admin` is a member) see the admin area. The portal runs next to the scope's identity, one per tenant. It is shipped as the signed package `ou-portal` and configured by the new agent runbook `cfg.portal`. The client secret goes to a file, never into the environment ([portal-results.md](docs/status/portal-results.md), [test_deploy_names.py](ics/tests/test_deploy_names.py)).
- **New: webmail signs in through Keycloak (SSO).** The ICS now generates the realm's signing key itself, so the mail server is given the matching public key at deployment time, with no key-sync step. Each deployment gets its own Keycloak clients for the portal and webmail. Lab: webmail's login page redirects to Keycloak with the deployment's client and callback ([webmail-sso-results.md](docs/status/webmail-sso-results.md)).
- **New: service addresses and customer domains are settings.** The deploy wizard has an optional "Service addresses" section: rename any service (`files` instead of `cloud`) or give it a full name on another domain. MSP deployments take a domain per customer. The plan, DNS records, certificates, edge routes, Keycloak and the apps panel all follow these settings. Two services on one name, unknown services and unknown customers are refused.
- **New: a bare IP address or an unknown name no longer reaches a backend.** Single tenant: it is sent to the portal. Multi-tenant: it is refused, so no customer's name or application leaks.
- **Security: multi-tenant deployments are configured per tenant.** Each customer has its own certificate authority (limited to its own domains), directory, Keycloak and mail secrets, administrator password, portal and edge certificate. Before this, a multi-tenant plan's tenants would have shared the deployment's secrets and CA, and the shared edge did not route tenant sites. Audit redaction now also covers nested settings (the webmail client secret).
- **Console: every dashboard tile opens the page behind it** (Overview and cluster page), guarded by a test.
- **Node agent 0.6.0-ou11 and golden image v9** carry `cfg.portal`, `cfg.nginx_default`, webmail SSO in `cfg.gromox` and per-scope CA files in `cfg.tls`.
- **Design: one public IP** (gateway routing, ACME certificates with automatic renewal, DNS automation, port allocation, Gateway & Certificates UI): [ADR-0018](docs/adr/0018-gateway-certificates-dns.md), milestone "Gateway & certificates" (issues #23-#29).

## [0.5.1] - 2026-11-20

- **New: "Open your apps" on the deployment page** (administrators). Shows everything needed to use a deployed stack from your own computer: links to Files, Webmail and the sign-in account page, the hosts-file lines for the deployment's names (until public DNS exists), the deployment's certificate authority to download and trust, the settings for mail apps (IMAP, SMTP, ActiveSync, CalDAV/CardDAV) and the administrator's sign-in. The administrator password is shown only after a fresh code from your authenticator app. That code is single use and rate-limited like sign-in, and every reveal or failed attempt is recorded in the audit log. The password is never cached and is hidden again after two minutes ([test_deploy_appaccess.py](ics/tests/test_deploy_appaccess.py)).
- **Change: every VM gets at least 8 vCPU, 8 GB RAM and a 40 GB system disk.** The owner set this minimum because VMs were sized too small. It is a catalog setting (`vm_minimum` in `blueprints/catalog/catalog.yaml`), applied after the components are added up. Larger sizings are unchanged, and an operator override below it is refused. Existing deployments are not resized automatically. A change plan shows the new sizes ([test_deploy_vm_minimum.py](ics/tests/test_deploy_vm_minimum.py)).

## [0.5.0] - 2026-11-19

First release of the 0.5 "Ember" line: **mail, calendar and contacts are part of the deployed stack.**

- **New: the ICS deploys and configures the groupware.** A deployment that includes the `groupware` component now gets a working mail server: gromox (mail store, IMAP, EWS, MAPI/HTTP), Postfix, MariaDB and the web apps (webmail, ActiveSync, CalDAV/CardDAV) behind nginx. Users sign in with their directory password (LDAP, read-only bind); the administrator's mailbox is created from the directory. Mail for the domain is accepted on port 25 and delivered to the mailbox. Clients send through submission on 587/465 with their own address only. Relaying to other domains is refused. Outbound internet mail is deliberately not enabled yet; it needs a public IP, DNS and SPF/DKIM (next stage). Configured by the new typed agent runbook `cfg.gromox` (no shell, closed schema, secrets never on a command line), enabled only on VMs that host the groupware. Proven on Ubuntu 24.04 with the noble packages: 13/13 functional checks, again after a reboot, idempotent re-run ([groupware-deploy-results.md](docs/status/groupware-deploy-results.md)).
- **Node agent 0.5.0-ou10 and golden image v8** carry the new runbook. A VM without groupware keeps working with the previous image.
- **Fix: a newer golden image could lose to an older one.** Two images imported on the same day share the release-date tag, and the tie was broken by the higher VM ID. Proxmox reuses freed IDs, so image v8 got VMID 131 while v7 was 148, and deployments would have kept cloning v7. Imports now tag the template with its signed manifest version (`ou-ver-<N>`), which decides before the VM ID.
- **Catalog:** the groupware lists every package its configuration needs (Postfix MySQL maps, SASL, nginx, ldap-utils), opens 443 and 465 for mail clients and checks the submission port too.

## [0.4.10] - 2026-11-19

- **Fix: every deployment raised "2 new infrastructure resource(s) discovered (not authorized)" for its own VMs.** The inventory ledger reported every guest it had not seen before, including the ones Office Unbound had just created. Guests Office Unbound created itself are now recorded as already reviewed. That means the VMs a live deployment records and the templates a successful image import created (matching template name and type). This is decided from its own records, never from Proxmox tags, which anyone with configuration rights can set. A VM seen before the deployment recorded its ID becomes known on the next sync. A guest under the ID of a destroyed deployment, and anything else created outside Office Unbound, is still reported. The note now reads "created outside Office Unbound" instead of the misleading "(not authorized)" ([test_inventory_ledger.py](ics/tests/test_inventory_ledger.py)).

## [0.4.9] - 2026-11-19

- **New: a "Clean up leftovers" button.** The cleanup was only reachable at the bottom of Manage access, inside a collapsed section, after signing in. The Proxmox clusters list now has **Manage access** and **Clean up leftovers** on each cluster card, and the cluster page has **Clean up leftovers** next to Manage access. It opens the Proxmox sign-in (administrator, second factor as in the setup wizard) and then shows the cleanup directly, with the removable items pre-ticked. The sign-in is still used for that one approved job and never stored.
- **Fix: a reused VM ID was reported as "renamed, moved or re-created".** Proxmox reuses the ID of a deleted guest. When test VM 148 was destroyed and the next golden-image template got ID 148, the cluster page warned that an authorized resource was renamed. A guest that went missing after a complete sync and comes back under the same ID with another name or type is now recorded as a new guest, never as a rename of the old one ([test_inventory_ledger.py](ics/tests/test_inventory_ledger.py)).

## [0.4.8] - 2026-11-19

- **Fix: "System" appeared twice in the menu.** A merge had added a second System menu item and a second `/system` route without the administrator restriction (the later route won, so non-administrators could open a page whose API answers them 403). The duplicates are removed; System stays administrator-only, matching `GET /api/v1/system`. A new console test fails on any repeated menu target/label or route name/path ([nav.test.ts](ics/frontend/src/nav.test.ts)).

## [0.4.7] - 2026-11-19

- **Fix: Office (Collabora) never answered on a real VM.** The unit started, but `/hosting/discovery` timed out for the whole verification window (e2e-fo6, the first run where every other component passed). coolwsd takes its port before it starts and serves HTTP only once its first document process exists; every document process died at `chroot(...) failed (EPERM)`, because the unit runs with `DropCapability=ALL` and an empty capability bounding set survives the user namespace coolwsd's forkit enters, so its jail chroot is refused. Reproduced in the lab with the signed image and the unit's flags (discovery timeout, the same EPERM); `--cap-add=SYS_CHROOT` alone (no-new-privileges and every other drop kept) answered HTTP 200 with document processes ready. The unit schema now takes `capabilities`, closed to `SYS_CHROOT`, and only the Office unit sets it. Node agent **0.5.0-ou9**, golden image version 7. Evidence: `test_guest_bootstrap.py::test_only_sys_chroot_can_be_given_back_and_only_explicitly`, `test_deploy_catalog_install.py::test_only_the_document_engine_gets_sys_chroot_and_the_plan_carries_it`, `docs/status/host-changes.md` (2026-11-19 12:00).
- **Fix: destroyed deployments kept raising incidents.** Destroy only disabled the checks listed in the deployment's applied revision. A deployment whose create failed (every test deployment of 2026-11-19) has no applied revision, so its registered checks were not even disabled: they kept running against deleted VMs, critical with open incidents. The destroy plan now lists every check that carries the deployment's id (shown to the approvers, bound into the plan hash), and destroy deletes them (results, incidents and history cascade, as with `check.delete`; checks of anything else are untouched) and the `deployment.destroyed` audit event lists them. Evidence: `test_deploy_exec.py::test_destroy_removes_only_owned_guests`, `test_deploy_exec.py::test_health_verification_failure_is_explained` (both fail on the old code).
- **Fix: checks left behind by an already destroyed deployment could not be removed.** `check.delete` refused every check that names a deployment ("destroy the deployment instead"), and a destroyed deployment cannot be destroyed again. It now accepts a check whose deployment is destroyed; a live deployment's checks stay refused. Evidence: `test_removals.py::test_check_delete_refuses_a_live_deployments_check_but_clears_one_a_destroyed_deployment_left` (fails on the old guard).
- **New: Office Unbound can clean up after itself.** The `guest.remove` action (high risk, admin only, approval + job + audit) deletes a guest or template that Office Unbound provably left behind: a golden-image template a newer import superseded (deployments never clone it again), or a stopped `ou-managed` guest whose deployment is destroyed (also a clone that never received its deployment tag, named like a VM of a destroyed deployment). It is decided from the inventory at plan time and again from the live Proxmox view at execution, and the provider refuses on its own anything outside the endpoint's pools/nodes, the ICS itself, protected guests, guests without `ou-managed` and running guests. `GET /infra/leftovers` lists every guest/template with its verdict and reason. Evidence: `test_guest_remove.py` (7 tests, simulator + real DB).
- **New: clean up a cluster with temporary administrator credentials.** Manage access > Connection maintenance > *Clean up leftovers*: sign in to Proxmox as in the setup wizard (e.g. root@pam with its second factor), tick the leftovers Office Unbound found (each with its reason), optionally include the uploaded golden-image files, type the cluster name, and request approval. The `provider.cleanup` action (high risk, admin only) uses the sign-in for that one job and never stores it (plan secret, wiped when the job ends; the sign-in session is destroyed after use). Everything is re-checked against the live cluster before deletion; it never touches the ICS VM, protected guests, guests without `ou-managed`, running guests, anything outside the endpoint's pools/nodes/storages, or files other than `import/ou-golden-*.qcow2` (and none while an image import runs). Evidence: `test_provisioning.py::test_cleanup_with_temporary_root_credentials_removes_only_leftovers_and_stores_nothing` (also asserts the root password is in no plan, job or audit row), `::test_cleanup_rechecks_live_and_skips_what_is_no_longer_a_leftover`.

## [0.4.6] - 2026-11-19

- **Fix: Office (Collabora) could not start on a real VM.** It was the only unit on a private podman network; on Ubuntu 24.04's podman 4.9.3 its start failed with "failed to mount runtime directory for rootless netns: no such file or directory" (e2e-fo5; Files had just passed its health check). It now uses host networking like the Identity and Files units: the Files VM's nginx terminates TLS for `office.<domain>` and proxies to 127.0.0.1:9980, the guest firewall drops every port the engine did not open, and Collabora sees the VM's `/etc/hosts` with the deployment's names. The rootless-netns cause is not yet determined (STATUS.md KI-4). Evidence: `test_deploy_catalog_install.py::test_every_catalog_unit_uses_host_networking`, `test_deploy_plan.py`, `test_deploy_exec.py`.

## [0.4.5] - 2026-11-19

- **Fix: a Files deployment could never pass health verification.** The `opencloud-status` check looked for `"installed":true` in `/status.php`, but OpenCloud 9.1.0 pretty-prints its answer (`"installed": true`), so a healthy OpenCloud failed with "HTTP 200 (expected text missing)" (real VM e2e-fo4, the first deployment to get that far; the simulator answered compact JSON). The check now matches the real response, recorded from the lab OpenCloud 9.1.0 as a test fixture. Evidence: `test_deploy_catalog_install.py::test_the_opencloud_health_check_matches_the_real_status_response` (fails on the old catalog).

## [0.4.4] - 2026-11-19

- **Fix: a deployment broke whenever Ubuntu published a security update** for a package the catalog names. On e2e-fo3 the Files VM's `pkg.install_pinned nginx=1.24.0-2ubuntu7.19` failed with "Unable to correct problems, you have held broken packages": that morning's security update 7.20 made `nginx-common` 7.20 the candidate while nginx 7.19 needs exactly 7.19, and the archive keeps only the newest build per pocket, so 7.19 disappears altogether once 7.20 reaches `-updates`. For packages from a distribution archive (`ubuntu-noble`, `debian-bookworm`) the catalog version is now a **floor**: the agent installs the archive's current candidate, refuses it if it is older than the floor or is served only by our own repository, and reports the version it installed. Our own repository's packages stay pinned exactly. Node agent **0.5.0-ou8**, catalog pin raised. Evidence: `test_guest_bootstrap.py::test_floor_installs_the_archives_current_security_update`, `::test_floor_refuses_older_absent_or_own_repository_versions`, `test_deploy_plan.py` (floor for distribution packages, exact for ours, every package step accepted by the agent validator).
- **An apt timeout now says where apt stalled**: `pkg.install_pinned` returns the tail of apt's own progress output instead of the bare exception name (e2e-fo2: "pkg.install_pinned failed: TimeoutExpired"). Evidence: `test_guest_bootstrap.py::test_an_apt_timeout_reports_apts_own_output`.

## [0.4.3] - 2026-11-19

- **Fix: no container unit could start on a real VM** (Keycloak on e2e-id5: `mkdir /sys/fs/cgroup/user.slice/.../ou-identity-keycloak.service/runtime: read-only file system`, visible thanks to the 0.4.2 unit log). The first podman command of the service user creates its long-lived rootless `pause` process, and every later podman command, the Quadlet units under the user manager included, joins that process's mount namespace. It was created inside a runbook unit with `ProtectControlGroups=true` (and, for the configuration helper, `PrivateTmp`/`ProtectKernel*`), which froze a read-only `/sys/fs/cgroup` into every container start. The two units that run podman (`ou-rb-podman@`, `ou-rb-cfg@`) now carry no mount-namespace option. Node agent **0.5.0-ou7**, catalog pin raised. Evidence: `test_first_real_deployment.py::test_units_that_run_podman_create_no_mount_namespace`; real-VM evidence in docs/status/host-changes.md.
- **Fix: the Files VM was refused `cfg.volume_files` (`bad_params`)** on e2e-fo1: the marker file `.ou-volume` the engine writes into the Files and Office data volumes starts with a dot, which the agent's path rule refuses. Renamed `ou-volume`. The engine test now passes every configuration runbook it produces through the node agent's own validator. Evidence: `test_deploy_exec.py::test_files_and_office_are_configured_and_the_edge_reaches_them_over_verified_https`.
- **An agent refusal now carries its reason**: a request the agent refuses before running it (status `rejected`) returns the reason in `result.message`, which the step error dropped ("cfg.volume_files refused: bad_params: "). Evidence: `test_first_real_deployment.py::test_run_runbook_turns_agent_refusals_and_failed_verification_into_step_failures`.

## [0.4.2] - 2026-11-19

- **Files and Office are configured by the engine** like Identity and Edge: OpenCloud (plus its collaboration unit, same image, `command: [collaboration, server]`) and Collabora get their TLS, environment and CSP files; on their own VM a same-VM TLS proxy serves them, and the edge reaches it over HTTPS verified against the deployment CA (`upstream_name`), with a matching per-peer firewall rule. A catalog unit may now set a `command`; a port may be `shared_with` another component on the same VM (the edge and a hosted service both on 443). Evidence: `test_deploy_exec.py` (files/office), `test_deploy_plan.py` (unit order, shared 443, firewall).
- **Fix: writing files into a component volume failed on a real VM** (`cfg.volume_files`, e2e-id2 on pve06: crun "create directory …/libpod-….scope/container: No such file or directory"). The configuration helper is a system unit; podman's default systemd cgroup manager asked the service user's systemd for a scope it cannot move a system-unit process into. The one-shot copy container now runs with `--cgroup-manager=cgroupfs --cgroups=disabled` (it stays in the helper's cgroup); the services' own units are unchanged. Node agent package **0.5.0-ou5**. Evidence: `test_guest_configure.py::test_volume_files_need_a_verified_image_and_carry_exact_modes`; real-VM evidence in docs/status/host-changes.md.
- **A unit that fails to start now says why.** `podman.deploy_unit` returns the unit's last journal lines (printable ASCII, long token-like strings replaced by `***`) and the step error carries them; before, a failed Keycloak start on the first real VM (e2e-id3) read only "control process exited with error code". Step and event messages keep up to 2000 characters. Node agent package **0.5.0-ou6**, catalog pin raised. Evidence: `test_guest_bootstrap.py::test_a_failed_start_reports_the_units_redacted_log`.

## [0.4.1] - 2026-11-19

- **Fix: a fresh deployment refused its own VM** ("VM … is not a guest of this deployment (tags/name do not match)", real pve06, deployment e2e-id1). Right after the ownership tags were set, Proxmox's `/cluster/resources` cache still listed the template's tags; the ownership checks read that cache. They now read name and tags from the guest's live configuration (`guest_owned`, provider `_guest`), which is authoritative in both directions. The simulator models the cache lag. Evidence: `test_first_real_deployment.py::test_ownership_is_read_from_the_live_config_not_the_lagging_resources_cache` (fails without the fix with the real error).
- **A deployed VM no longer carries the golden-image markers** (`ou-image`, `ou-rel-…`) it inherited from its template. Evidence: `test_a_clone_does_not_keep_the_golden_image_markers_of_its_template`.

## [0.4.0] - 2026-11-19

Release line **Daybreak**: the deployment engine now creates the node-local state a component needs before its service starts (open item 5 of docs/status/artifacts-core-results.md), for **identity** (OpenLDAP + Keycloak + PostgreSQL) and the **edge** (nginx). Files, documents and groupware still carry their catalog notices.

- **Guest configuration runbooks `cfg.*`** in the node agent 0.5.0 (`ics/agent/ou_agent/cfgspec.py`, `cfghelper.py`): name resolution for the deployment's names, deployment TLS material, OpenLDAP first configuration (overlays, ACLs, base tree, bind user, role groups), an initial administrator, a PostgreSQL role/database, podman secrets, files inside a component's named volume, nginx sites, and exact VM-to-VM firewall allowances. Fixed code in a root helper started only as `ou-rb-cfg@`; closed schemas; secrets reach programs on stdin only; errors scrubbed; the request is spooled 0600. Remote upstreams are HTTPS verified against the deployment CA (plain HTTP only to loopback).
- **Per-deployment secrets and CA** (`ics/ics/deploy/configure.py`, migration `0019c`): random passwords vault-encrypted in `deployment_secrets`, a deployment CA whose NameConstraints permit only the deployment's own domain, leaf certificates for exactly the names on each VM. Built at execution time: the hashed plan never holds a secret; the audit log records cfg runbooks without values; everything is wiped when the deployment is destroyed.
- **Health of deployed services** through the node agent (`guest.probe`, check kind `agent_probe`): service ports are loopback-only or open to the deployment's own VMs, so the agent probes them on loopback and verifies TLS against the deployment CA. Replaces the unimplemented TLS trust discovery every http/tcp_tls check of a deployed component would have hit.
- **Golden image ubuntu-24.04 version 2** (`ou-golden-ubuntu-24.04-20261118.qcow2`, sha256 18fe77f5…): agent 0.5.0-ou4; first-boot firewall with an empty peer-allowance set; independent boot test 97/97.
- Engine: every component install waits for all VMs of the deployment to enroll; when several templates carry the catalog name, the newest imported golden image wins.
- Catalog: `ldap-utils` for identity, exact nginx pin `1.24.0-2ubuntu7.19` (the upstream-only `1.24.0` could not install), node-agent pin `0.5.0-ou4`, production realm template without the lab test client.
- Evidence: `test_guest_configure.py` (agent schemas, root helper against recording stand-ins, probes against real loopback servers), `test_deploy_exec.py` (order, no secret in steps/audit, wipe on destroy, agent_probe registration, template choice); real-program verification in the lab machine `ou-cfg1` (docs/status/host-changes.md 2026-11-18 23:00).

## [0.3.7] - 2026-11-18

- **Fix: every production deployment stopped at agent enrollment** with "the reporting address could not be tied to the VM's network card (no neighbour entry)". The guest had booted and called back correctly; the ICS service's systemd sandbox (`ProcSubset=pid`) hid the host neighbour table `/proc/net/arp`, so the MAC binding check (review 5 M2) never saw any entry. `ics.service` no longer sets `ProcSubset=pid` (the rest of the /proc hardening stays), and an unreadable table is now reported as such instead of blaming the network. The binding check itself is unchanged and still fails closed. Evidence: `test_review5_bootstrap.py` (unit-file check, unreadable-table case; fail without the fix).
- **Fix: storage growth trend lost precision.** The days-to-full regression used raw Unix timestamps (~1.8e9 s with microseconds) as x, so the growth rate came out a byte off in about 6% of cases (seen as an intermittent gate failure). Time is now measured relative to now; 0 of 2000 sub-second offsets wrong (124 of 2000 before). Evidence: `test_infra_ha_backups.py::test_projection_needs_history_and_never_invents_a_date`.

## [0.3.6] - 2026-11-18

- **Fix: image import failed at template creation** with "403 Permission check failed (/vms/136, VM.Config.Options)". Proxmox checks tag rights on the new VM without its pool while creating it, and Office Unbound's rights come through the pool. Tags are now set right after creation, once the VM is in the pool (as clones already did). The simulator now models this check. Evidence: `test_image_import.py`, `test_import_storage.py` (fail without the fix with the same error as the real cluster).
- **Failed-backup alert: only the latest result per guest counts.** A later successful backup of the same guest clears an earlier failure (VM 113 on pve06 failed three times on PBS1, then backed up OK). Evidence: `test_infra_ha_backups.py::test_a_later_successful_backup_clears_an_earlier_failure_of_the_same_guest`.

## [0.3.5] - 2026-11-18

- **Fix: image import failed with "malformed task reference"** on the real cluster although the upload succeeded. The cluster's public address forwards to another node; Proxmox runs the upload task on the node that received the request, verifies the checksum there and copies the file to the target node. That task's ID names a node outside Office Unbound's scope, so the job gave up. The import now waits for the file on the target node's import storage (exact size, two consecutive reads) and never queries the out-of-scope node. Evidence: `test_image_import.py::test_upload_received_by_another_node_is_followed_on_the_target_storage`.
- **Standard alerts: no false warnings for what Office Unbound is not allowed to see, and no missed backup failures.** Node CPU/memory rules evaluate only the nodes Office Unbound monitors (others were reported STALE); the HA rule reports "not monitored" when HA status is outside the read access (it warned "no data" with a wrong hint about backup storage). The failed-backup rule also reads each monitored node's own task list: a node-scoped token gets an empty cluster task list, so real failed backups on pve06 were reported as "no backup task". Evidence: `test_infra_ha_backups.py::test_selected_nodes_only_reports_no_data_not_no_backup`.
- A file left on the import storage by an earlier attempt is never reused (the token cannot delete it and Proxmox did not checksum it for this job): the image is uploaded again under a fresh name. Evidence: `test_image_import.py::test_a_file_left_by_an_earlier_attempt_is_never_reused`.

## [0.3.4] - 2026-11-18

- **Fix: Manage access Apply was refused with "the cluster or the managed guests changed since the scope change was previewed"** although nothing had changed (real cluster, apply 6 s after Calculate). Proxmox lists a storage's content types in a random order on each read; that order went into the plan, so the same change hashed differently at preview and at apply. Content types and storage node lists are now sorted when read. Evidence: `test_import_storage.py::test_scope_hash_ignores_the_order_proxmox_lists_content_types_in` (fails without the fix).
- If Proxmox really did change between Calculate and Apply, the access wizard now recalculates automatically and asks you to check and apply again (never re-applied silently).

## [0.3.3] - 2026-11-18

- **Fix: `local` was not offered as the image import storage** on the real cluster: it is a directory storage that also holds VM disks on every node, and the node rule for disk storages was applied to it. An import storage only receives `Datastore.AllocateTemplate` + `Datastore.Audit` (never `Datastore.AllocateSpace`), so Proxmox refuses a VM disk on it on every node. It is now offered and preselected (also in Manage access); as a deployment disk storage it stays blocked. Evidence: `test_import_storage.py::test_import_storage_that_can_hold_disks_on_other_nodes_is_allowed_upload_only`.

## [0.3.2] - 2026-11-18

- **New deployment wizard and sizing engine** (owner spec "Redesign Deployment Wizard and Sizing Engine"). Five steps: deployment type → workload and services → infrastructure and placement → backup and options → generated plan, with a live resource summary. Sizing comes from each component's catalog data (minimum/recommended, fixed overhead, per-user / per-concurrent-user / per-GB factors, consolidation and isolation rules, HA capability). Every number is marked measured (with its lab evidence) or estimate (with a safety margin). The recommended VM count comes from the engine and the generated plan, not from a profile. The plan is checked against the real approved Proxmox capacity: headroom, overcommit, failure domains, growth. HA is offered only when both the components and the infrastructure qualify (with the stock catalog no component has application replication yet, so HA is not offered). `POST /api/v1/deployments/size` is a dry run; provisioning still goes through `/deployments/plan`, the plan fingerprint and approval. "Re-run sizing" on a deployment (`/deployments/{id}/resize-plan`) proposes an approval-gated change and flags downtime and data migration. The contradictory profile VM counts were fixed at the source. Legacy profiles keep working. Evidence: `ics/tests/test_deploy_sizing.py` (21), `wizards/deploy/sizing.test.ts` (21), API in `docs/status/sizing-api.md`.

## [0.3.1] - 2026-11-18

- **Image import from the UI.** Manage access → Deployment targets has an "Image import storage" choice (`local` preselected). If the storage lacks the `import` content type, the dry run includes a disclosed step that adds it with the administrator's sign-in (existing content kept exactly; restored if a later step fails). The write token gets only `Datastore.AllocateTemplate` + `Datastore.Audit` there, never disk placement. Evidence: `ics/tests/test_import_storage.py` (simulator).
- **Ubuntu 24.04 golden image** (owner decision: all service VMs run Ubuntu 24.04): release `ubuntu-24.04-20261116` v1, two byte-identical builds, first-boot enrollment proof + hardening suite 97/97, signed with the production golden-image key.
- **Artifact service on the ICS** (`https://192.168.22.167:8446`, LAN only): all 13 service images and the Office Unbound packages, dev-signed (owner decision for the beta); guests verify every image and package. Catalog pins now match the built artifacts (`ou-node-agent` 0.4.0-ou1, `ou-gromox` 3.13-ou3+noble1, grommunio web/dav/sync). Groupware rebuilt for Ubuntu 24.04.
- Catalog: Debian 12 points at the golden template `ou-tpl-debian-12`.
- Conflict choices (0.2.0-dev.7) also work through the SSH onboarding path (read-only pool member query allowed).

## [0.3.0] - 2026-11-18

**Office Unbound 0.3.0 "Compass"** (owner decision 2026-11-18: the 0.2 "Beacon" development line, builds 0.2.0-dev.1 to dev.8, is released as 0.3.0). Pre-alpha; deployed to the owner's ICS. Highlights: Proxmox connection wizard with sign-in, dry-run Calculate and separate Apply, conflict choices and cleanup, Validate step, read-only whole-cluster monitoring, permissions screen with enforcement labels, infrastructure health page with HA/backup alerts and capacity outlook, single-admin approvals (ADR-0017), first production golden-image release path, neutral console palette.

### 0.2.0-dev.8 (2026-11-18)
- **Fix: oversized info icon on the dashboard** (the guest-visibility note). Icons now default to 1em, so an icon without explicit sizing can no longer fill the page.
- **CI: roadmap workflow** accepted only `X.Y.Z-dev`; numbered builds (`-dev.N`) made it fail on every push. Fixed in `scripts/release_notes.py`.

### 0.2.0-dev.7 (2026-11-17)
- **Conflict choices in the dry run.** When Calculate finds an existing role, service account or token, it offers four choices: use it as is (only if it grants nothing beyond what is needed), overwrite it, remove and recreate it, or create a new one alongside (the default). Built-in roles, roles used by other users' permissions and anything a connected integration owns are never overwritten or removed. Overwriting a role other users rely on lists them and needs an explicit acknowledgement (high risk). The choices are part of the plan fingerprint; Apply is offered only for the plan on screen.
- **Cleanup of failed earlier attempts.** Office Unbound leftovers that no connected integration owns can be removed as part of the same plan: marked users, tokens, empty pools, unused `OfficeUnbound…` roles and stale permissions. Anything it cannot remove is listed with the reason. Evidence: `ics/tests/test_conflict_choices.py` (simulator).
- **Next steps after connecting**: a checklist (import the golden image → standard alerts → first deployment) on the wizard's last step and on the cluster page, from real state, with one button to the next step. The dashboard explains that only Office Unbound's guests are visible without whole-cluster read-only monitoring.
- **Quieter discovery**: nodes outside the selection and the cluster summary (needs Sys.Audit on `/`) are no longer warnings when the administrator chose "selected nodes". The cluster is recorded with quorum "unknown" instead of missing.
- **Storage picker**: aligned rows, usable storage first.
- **Dependencies / CI**: paramiko 5.0.0 (PYSEC-2026-2858), PyNaCl 1.6.2 (PYSEC-2026-3002), invoke 3.0.3. Backend workflow YAML fixed.

### 0.2.0-dev.6 (2026-11-17)
- **Fix: the wizard pre-selected shared storage** (owner report: `ha-zfs`, also present on pve04, pve05, pve2, pve3). The read-only calculation correctly refused it. Storage that also exists on nodes outside the selection is now never suggested and cannot be ticked. The picker says which other nodes it is on, and says so when no storage is confined to the selected node(s). The server-side refusal and its explicit high-risk override are unchanged.
- **Neutral console palette**: cool greys, one steel-blue accent, system fonts, no gradients (replaces the copper / cream scheme). Wizard components use the shared colour tokens, so dark mode is consistent.

### 0.2.0-dev.5 (2026-11-17)
- **Infrastructure health page** (*Monitoring › Infrastructure health*, `GET /api/v1/infra/overview`): every connected cluster on one page with quorum, nodes, guests, HA, backup coverage, storage with a capacity outlook, data age and the alert rules configured. The outlook is a least-squares trend of recorded storage usage, only with at least 24 h of samples; otherwise it says "insufficient history". Nothing is estimated.
- **HA and backup monitoring** (migration 0018h): read-only collection of HA service / LRM state, newest backup per guest on readable backup storage and recent vzdump results. New alert rules `cluster_quorum`, `ha_state`, `backup_age`, `backup_failed`; without visibility they report "no data", never "no backup". Evidence: `ics/tests/test_infra_ha_backups.py`.
- **Add standard alerts**: one click per cluster creates a disclosed set of seven read-only alert rules, each as a normal approved `check.create` plan.
- **Connection wizard Validate step**: after Apply, shows what Proxmox reports each new token can do (verbs, missing and unexpected rights). ADR-0016 amended.

### 0.2.0-dev.4 (2026-11-17)
- **Infrastructure alert rules** (check kind `infra`, migration 0017i): node offline, guest stopped, node CPU / memory and storage-used thresholds (an inactive storage is critical), per node / VMID / storage or `*`. Evaluated from what the inventory and metrics collectors already recorded: no extra Proxmox polling, no agent, nothing installed or executed in guests. Data older than `stale_after_seconds` is reported as STALE, never as a reading; nothing is estimated. Feeds the existing check state machine (flap damping, incidents, escalation, maintenance windows, email / webhook). Evidence: `ics/tests/test_infra_checks.py`.

### 0.2.0-dev.3 (2026-11-16)
- **Read-only cluster monitoring** (`monitor_cluster`): a separate choice ("only the selected nodes" / "the whole cluster, read-only"). It grants an audit-only role (Sys.Audit, VM.Audit, Datastore.Audit, Pool.Audit) at `/` to the READ token only; the write token stays confined to its pool, storage and network; monitoring alone never creates a write token; post-setup verification accepts exactly those read-only rights and still refuses anything more; node metrics then cover every online node. Can be switched on later through Manage access without touching deployment rights.
- **Permissions screen**: "Can observe / Can modify / Never allowed", each line labelled with who enforces it (Proxmox RBAC, Office Unbound, or both) and the real node, pool, storage and network names; levels renamed "Monitoring (read-only)" and "Deployment + Monitoring"; the Review step shows the cluster, address, signed-in user and a compact summary, and states that Calculate is a dry run.
- **Fix: "Calculate the exact Proxmox changes" appeared to do nothing.** The server rejected the dry-run plan (422) and the wizard only rendered progress once a plan existed, so the reason was never shown. Submission errors of the calculation, of Apply and of the maintenance actions are now shown; every rejected plan is logged by the ICS (action, user, field names and messages only, never values). Regression test: public-CA sign-in -> dry run through the HTTP API.

### 0.2.0-dev.2 (2026-11-16)
- Connection wizard: the four protections (never delete VMs/disks it did not create, never change storage/network/cluster configuration, never change Proxmox users or permissions beyond its own service account, never open consoles or run commands in guests) are shown ticked and locked ("always on") instead of as greyed-out empty boxes.
- **First production golden image** (owner-authorized): `ou-golden-debian-12-20261116` release version 1 with node agent 0.4.0 (published to the signed `dev` repo after an independent install test), reproducible (two builds byte-identical), independent boot test = enrollment proof + hardening suite 97/97, signed by the new `ou-image-sign sign-manifest` with a dedicated release key; the ICS trusts only that key's pin and the independent test runner. [host-changes](docs/status/host-changes.md)

### 0.2.0-dev.1 (2026-11-16)
First numbered development build (ADR-0011 amendment: every production deploy gets its own `-dev.N`; earlier deploys of the 0.2 line all reported `0.2.0-dev`).
- **Proxmox connection wizard (ADR-0016)**: sign in once with user name, password and TOTP (never stored; 30-minute Proxmox session), pick the hypervisor nodes only (existing VMs and containers are never selectable or shared), Office Unbound picks its own new pool, the roomiest disk storage and the shared bridge, then creates its own restricted service account, tokens, roles and ACLs as one approved plan; Manage access (add/remove nodes, repair, rotate, disconnect); every "add a cluster" entry point and `/setup` open it. Migration `0016p`. [ADR-0016](docs/adr/0016-proxmox-connection-wizard.md)
- **Single-admin approvals (ADR-0017)**: `ICS_APPROVAL_MODE=single_admin`: an admin approves their own plans, one approval per plan; plan, digest check and audit unchanged. [ADR-0017](docs/adr/0017-single-admin-approval-mode.md)
- Test isolation: agent-epoch tests no longer fence the shared test database.

Merged on integration branches `integration-6`, `integration-7` and `integration-8` (not yet released). Production schema head is `0009b`; this batch adds `0009a` (controller epoch), `0010` (customer scoping), `0011` (one policy per repository URL) and `0012a`-`0012d` (Organization Admin, MSP API, collaboration check kinds, mailbox administration). Node agent 0.2.0 (controller epoch in signed requests; an agent without epoch support keeps working with an ICS at epoch 1, see [ICS recovery and standby](docs/admin/ics-recovery-and-standby.md)).

### Added
- **Warm-standby ICS (ADR-0012, agent AW)**: physical streaming replication, key bundle, `ICS_ROLE=standby`, fenced promotion CLI (`python -m ics.cli promote`), controller epoch in signed agent requests (optional field; agents refuse a lower epoch than they have seen), migration `0009a`. ICS falls back to the pre-epoch request format for agents deployed before this release (tested with an old-agent fake), so lab agents keep working until upgraded. [ics-standby-results](docs/status/ics-standby-results.md)
- **Golden guest image recipe (agent AT)**: Debian image from the signed archive via mmdebstrap + systemd-repart, pinned Ubuntu key, `ou-image-sign` signer, TCG boot proof. [golden-image-results](docs/status/golden-image-results.md)
- **Clean-room installer re-runs (agent AO)**: 12 installer fixes in the lab blueprints, parametrised lab domain/realm. [clean-room-results](docs/status/clean-room-results.md)
- **Document engine ou2 (agent AZ)**: `ou-docs` 26.04.6-ou2 (product name Office Unbound Docs) with a new signed OCI image digest in the `office` catalog component. [docengine-ou2-results](docs/status/docengine-ou2-results.md)
- **Organization Admin** (tenant admin API `/api/v1/tenant/*`, portal area, welcome page, per-customer branding): a customer's own administrators manage people, groups/apps, domains and branding through ordinary `idm.*` plans under the customer's approval policy. Portal 0.2.0. [org-admin-results](docs/status/org-admin-results.md)
- **Mailbox administration**: aliases, shared mailboxes with grants, mail and file-storage quotas (typed `idm.user.set_aliases`, `idm.shared_mailbox.*`, `idm.user.set_*_quota`, fixed gromox runbooks, tenant API and portal pages). [mailbox-admin-results](docs/status/mailbox-admin-results.md)
- **MSP provisioning API v1** (`/api/msp/v1`, interface `msp_api: v1`, ADR-0013): HMAC-signed, idempotent, customer-scoped; signed webhooks, metering, OpenAPI spec and a reference Python client. [msp-api-results](docs/status/msp-api-results.md)
- **Collaboration catalog components**: chat, meetings and telephony (source-built images, unsigned/unpinned artifact refusal, new check kinds). [catalog-collab-components](docs/status/catalog-collab-components.md)
- Database migrations `0012a` (tenant admin, `idm_stacks.customer_id`), `0012b` (MSP API), `0012c` (check kinds), `0012d` (mailbox admin), chained after `0011`, then `0013h` (rate limits), `0012r7` (fence guard) and `0013r7` (image floor): one linear chain, head `0013r7`.
- **Console v3** ([console-v3-results](docs/status/console-v3-results.md)): Releases page, controller banner, scope approvers and a guest start-up panel with read-only APIs.
- **Hardening** ([hardening-results](docs/status/hardening-results.md)): dedicated `ics-bootstrap` callback listener, PostgreSQL shared rate limiter, two workers with advisory-lock worker election, PVE cluster-log exposure detection; migration `0013h` (`rate_limits`).
- **Per-customer VNet network model** (`ics/ics/deploy/netmodel.py` with plan errors), bill of materials, [SDN isolation owner doc](docs/admin/proxmox-sdn-isolation.md) and [network isolation test plan](docs/status/network-isolation-test-plan.md) ([fullstack-readiness](docs/status/fullstack-readiness.md)).
- **Node agent 0.4.0**: gromox alias/shared-mailbox/quota runbooks (additive; older ICS builds simply never request them); epoch mark kept in two copies, an unreadable mark refuses everything until re-seeded; `pkg.install_pinned` checks the fetched `InRelease` Suite/Codename of the Office Unbound repository line only (distro keyrings and sources untouched).
- **Privilege separation (owner-applied)**: `ics/deploy/privsep/` replaces the operator NOPASSWD ALL by exact signer rules and argument-validated lab shims, adds polkit/ssh/unit hardening, apply/revert scripts and a key-separation test; audit in [docs/status/privilege-audit.md](docs/status/privilege-audit.md). Not yet applied to the host.
- **Python 3.11 gate**: `ics/ics/actions.py` used a Python-3.12-only nested same-quote f-string, so the ICS did not start on Debian 12 (3.11); fixed, and `scripts/check_py311.sh` (3.11 byte-compile, or a static 3.12-syntax check where 3.11 is not installed) plus a 3.11/3.12 matrix in `backend.yml` keep it that way.
- **ICS as a signed package (`ou-ics`)**: recipe through the ADR-0008 pipeline (annotated tag -> deterministic archive, hash-locked cp311/cp312 wheels vendored, installed offline with `--require-hashes`, SBOM/licence/OSV), `ics.cli upgrade-preflight`, backup-gated upgrade (`preinst`/`postinst` refuse to migrate without a verified backup), rollback = previous version + `ou-ics-rollback <backup>`, `bootstrap.sh --from-repo <channel>` with a pinned repository key. Proven on Ubuntu 24.04 and Debian 12 (install, upgrade with migration, rollback). [ics-package-results](docs/status/ics-package-results.md), [runbook](docs/runbooks/ics-upgrade-rollback.md)

### Security
- **Security review 5 fixes** ([report and remediation table](docs/status/security-review-5-2026-11-15.md)): H1 `ou-release-sign` validates every index named in `Release`; H2 typed `release.promote` action (ICS-approved manifest, hardened signer, `ou-test-attest` for test evidence); H3 PBX helper secret directory handling; M1/M2 guest bootstrap rate limits per IP and VM and binding of the callback to the VM's MAC; M3 scope-change risk counts templates and ACL widening; M4 `decide_plan` scoped to the plan's customer; M5 `customer_id` on nodes, checks, alert channels, maintenance windows and backup policies (migration `0010`, all list/detail endpoints scoped); M6 identity stacks and SIP credentials refuse foreign-customer nodes; M7 `image.import` verifies the signed manifest itself and refuses older releases; L1-L7 (secret sweeps, callback body cap, constant-work unknown ids, dedicated callback listener, major-only version for anonymous callers, Mode B live inputs, dated upstream pins with anti-rollback).
- **Per-customer backup isolation (agent AU)**: customer policies get their own runner profile, repository namespace, vault binding and plan binding; one policy per repository URL (migration `0011`).
- **Security review 6 (tenant/MSP findings)**: administrator/privileged-account credential resets, re-enables and disables are high risk and never shown to the requester (H2); API-key holders cannot approve plans submitted through their client (M1); webhook SSRF guard with pinned connections and no redirects (M2); no implicit deployment-to-customer slug binding (M3); throttled, unaudited unauthenticated tenant failures (M4); one `idm_stacks.customer_id` definition (M5); SVG allow-list, `realm_access`-only roles, mTLS proxy secret and other Lows. [report and remediation](docs/status/security-review-6-2026-11-15.md)
- **Release signer**: strict deb822 parsing, every index stanza bound to the ledger (control fields, size, hashes), one signing key per channel, Suite/Codename checks on first contact; `ou-test-attest` runs the install smoke test itself in a throw-away container. [security-review-7](docs/status/security-review-7-2026-11-16.md)
- **Fencing**: a fenced, standby or superseded controller stops all side effects (job claim, worker loops, provider/agent/notification egress, enrollment, API mutations); migration `0012r7`; with a witness configured a lease (`ics.witness`) fences an isolated old primary and promotion waits for it to expire.
- **Tenancy**: plan customer derived server-side from every referenced resource; scoped admins cannot invite wider accounts; image import trust and downgrade floor are server state (migration `0013r7`).
- Agent epoch mark fails closed and is stored twice; standby key-bundle passphrase never stored beside the bundle.

## [0.1.0] - 2026-11-16

Release name: **Anchor**. This is the build deployed to the lab ICS (commit 416aafe).

### Added
- **Golden images, production pieces** (branch `golden-prod`): Ubuntu 24.04 image from the signed archive (pinned 2018 archive key, 3 sources), byte-reproducible Debian 12 and Ubuntu 24.04 builds (package lock, pinned filesystem/time inputs; two builds identical per OS), independent boot-and-hardening test suite (97 checks, 6 stages, both images pass), signed manifest v2 with attestation, package-list/SBOM/provenance hashes, and a rollback floor in the ICS database (migration `0012`). Lab evidence only; not run on Proxmox. [golden-image-prod-results](docs/status/golden-image-prod-results.md)
- **Artifact distribution (ADR-0015, agent CC)**: read-only signed apt repository + OCI registry for guests (nginx TLS front end, Distribution registry reader, unix-socket push instance, verifying publisher `ou-artifact-publish`, nftables allow-list), `OU_ARTIFACT_*` configuration replacing the `registry.ou.invalid` placeholder in plans, per-channel apt keys and a scoped CA in the guest bootstrap metadata, health in `/api/v1/system`, backup coverage. [artifact-dist-results](docs/status/artifact-dist-results.md)
- **Provider scope modes**: `single_node` / `whole_cluster` permission plans and the `provider.scope.change` flow (Mode A/B), console UI. [provider-scope-modes](docs/status/provider-scope-modes.md)
- **Telephony productization**: Asterisk 22 built from signed source (`ou-asterisk` recipe) and ICS telephony downstream: `idm.user.set_extension`, `idm.user.issue_sip_credential` (one-time SIP credentials, encrypted at rest until revealed), `pbx.*` agent runbooks, migration `0009`. [telephony-productization](docs/status/telephony-productization.md)
- **Guest bootstrap v2**: no-SSH golden-image path with HMAC callback `POST /api/v1/guest-bootstrap/report`, `guest.await_callback` step, `image.import` verb, migration `0009b`; the SSH path is lab-only behind `ICS_LAB_SSH_BOOTSTRAP` (default off). [bootstrap-v2](docs/status/bootstrap-v2.md), [SSH bootstrap review](docs/status/review-ssh-bootstrap-2026-11-15.md)
- **Quick-start fixes**: `bootstrap.sh` supports Debian 12, `--check-os`, waits for the apt lock; documentation corrections from a dry run.
- **Version information in System**: `/api/v1/system` (admin) now also reports build commit, schema heads, component versions and a read-only pending-updates comparison.

### Security
- **Tenant isolation (agent AS, T20 suite 153/155)**: two scoping holes fixed. Customer-scoped operators could list and read all deployments (deployment list/detail, plan, change/destroy preview and job steps are now filtered by the owning customer's endpoint); identity stacks had no customer binding (stacks carry a `customer_id`, the identity stack/user/reconcile lists and identity actions are scoped to it). [tenant-isolation-results](docs/status/tenant-isolation-results.md)
- Security review 4 fixes (AL) and lifecycle gaps (AC) from main remain; telephony runbook user names are validated with a full-match regex.
- The SSH guest bootstrap path no longer runs by default (fail-open finding in the SSH bootstrap review).
- Security review 4 findings still open on the release-engineering branch (M4-M6, M10, M11 partly, L-series): see [security review 4](docs/status/security-review-4-2026-11-15.md).

### Fixed
- ICS failed to start on Debian 12 / Python 3.11 (`ics/actions.py` used a Python 3.12-only nested-quote f-string). [ics-package-results](docs/status/ics-package-results.md) finding 1.
- Production monitor loop (`_next_vault`): failure-based worker health and thread joins on stop.

### Known issues
- Lab pre-alpha, not production supported. The packages and images built for this release are signed with lab keys only.
- Security reviews 5–7 have open High findings in release signing, test attestation, cross-tenant plan scoping, controller fencing and org-admin account recovery. They are being fixed for 0.2.0. Details: [security review 7](docs/status/security-review-7-2026-11-16.md), [execution queue](docs/status/ALPHA-EXECUTION-QUEUE.md).


First tagged state of the project: a lab-integrated pre-alpha. Installable ICS, console, groupware, identity, files, document
editing, chat/meetings, telephony prototype, migration tooling and package pipeline, all verified only in an isolated lab.

### Added
- **Versioning and releases** (this release): `VERSION`, `VERSIONS.json`, build info written at install time, `GET /api/v1/version`, `GET /api/v1/system`, console footer and Administration → System page, portal `/about`, changelog and release tooling. [ADR-0011](docs/adr/0011-versioning-and-releases.md)
- **Architecture and decisions**: ADR set 0000-0009 including the zero-cost / no-artificial-limits requirement (ADR-0007), own source builds where vendor packages are restricted (ADR-0008) and the infrastructure orchestration contract (ADR-0009). [ARCHITECTURE](docs/ARCHITECTURE.md), [docs/adr/](docs/adr/)
- **Infrastructure Control Server (ICS) foundation**: operator authentication with TOTP, encrypted vault, hash-chained audit log, typed actions with approvals and durable jobs, read-only Proxmox client, plan preview. [security review 1](docs/status/security-review-ics-2026-11-15.md)
- **ICS operator console** (Vue 3) served under a strict CSP, later redesigned with an app shell, design system, dashboard, infrastructure views and integrations. [ui-verification-main](docs/status/ui-verification-main.md)
- **Groupware** built from public source in an isolated lab: MAPI/HTTP, EWS, ActiveSync, Autodiscover, IMAP/SMTP, CalDAV/CardDAV, shared mailboxes, restart persistence, backup/restore (57 checks). Single user store through OpenLDAP. [groupware-lab-results](docs/status/groupware-lab-results.md), [groupware-ldap-results](docs/status/groupware-ldap-results.md)
- **Identity, files and documents lab**: OpenLDAP, Keycloak, OpenCloud, OIDC, WebDAV, browser document edit/save with versions, and the desktop sync engine (upload, download, offline, conflict, delete). [identity-files-lab-results](docs/status/identity-files-lab-results.md)
- **Restore drills**: identity tier, files tier, groupware tier (23 mailboxes restored to a clean-room rebuild) and the ICS controller itself (passive restore to a fresh machine). [restore-drill-results](docs/status/restore-drill-results.md), [ICS recovery runbook](docs/runbooks/ics-recovery.md)
- **Monitoring, alerting and remediation**: health checks, incidents, maintenance windows, signed node agent, approved auto-restart with verified recovery (failure detected in 21 s in the lab). [ics-monitoring-results](docs/status/ics-monitoring-results.md)
- **Identity lifecycle across OpenLDAP, Keycloak, Gromox and OpenCloud**: create, update groups, disable with verification, enable, delete, reconcile; later Matrix. [user-lifecycle-results](docs/status/user-lifecycle-results.md)
- **Operator user management**: directory, invitations, access policy view and a guided privileged-access workflow; audited break-glass `disable-user` CLI. [users-and-access](docs/admin/users-and-access.md)
- **Proxmox provider and real-cluster integration**: provider interface, simulator, inventory and metrics, endpoint settings, node allowlist, VM lifecycle verified on a live cluster. [provider-proxmox-real](docs/status/provider-proxmox-real.md), [provider-proxmox](docs/status/provider-proxmox.md)
- **Deployment engine**: component and profile catalog, plan generation, drift/diff, step executor, `deployment.*` actions. [deployment-engine](docs/status/deployment-engine.md), [catalog schema](blueprints/catalog/README.md)
- **Guest bootstrap**: cloud-init renderer, typed rootless Podman/Quadlet and package runbooks, pinned image-signature policy, proven on a lab guest. [guest-bootstrap-results](docs/status/guest-bootstrap-results.md)
- **Wizards**: first-run setup, connection edit, new deployment and change wizards as the default path. [provider-stack-integration](docs/status/provider-stack-integration.md)
- **Provisioning modes A/B, credential vault, customers and approval links**: permission model, drift detection, customer policy and scoping, external customer approval, master-key re-wrap. [provider-provisioning](docs/status/provider-provisioning.md), [credential-vault](docs/status/credential-vault.md)
- **Providers UI**: Proxmox connection wizard, cluster dashboard, permissions, credentials, customers, read-only discovery. [providers-ui](docs/status/providers-ui.md)
- **Office Unbound Docs**: own source build of Collabora Online (`cp-26.04.6-1`, revision `ou1`), rebranded, unlimited connections and documents, with recipe, patches, tests and SBOM; convert 9/9 and WOPI edit/save verified. [docengine-build-results](docs/status/docengine-build-results.md), [recipe](blueprints/build/collabora)
- **User portal**: Keycloak OIDC backend-for-frontend, launcher, recent files, account, device onboarding (Apple profile, Thunderbird autoconfig); lab end-to-end 39/0. [portal-results](docs/status/portal-results.md)
- **Single sign-on**: webmail SSO into the groupware web client through Keycloak, calendar/contacts deep links, Gromox bearer-claim validation patch, key follower with rotation. [webmail-sso-results](docs/status/webmail-sso-results.md), [sso-rollout-results](docs/status/sso-rollout-results.md)
- **Chat and meetings lab**: Synapse with MAS and Keycloak, Element Web, Jitsi with an Office Unbound JWT. [collaboration-lab-results](docs/status/collaboration-lab-results.md)
- **Telephony lab prototype**: Asterisk PJSIP over WSS and TLS/SRTP, LDAP-provisioned extensions, browser softphone behind Keycloak, voicemail to email (65/0). No outside line and no emergency calling. [telephony-lab-results](docs/status/telephony-lab-results.md)
- **Migration tooling**: read-only Microsoft 365 / Google Workspace readiness assessment (52 fixture-based tests) and an IMAP-to-Gromox mail mover (read-only source, incremental, resumable, verified). [migration-assessment](docs/status/migration-assessment.md), [migration-engine-results](docs/status/migration-engine-results.md)
- **ICS installer**: single-command idempotent `bootstrap.sh` for a fresh Ubuntu 24.04 host (install, upgrade, uninstall), proven on two fresh machines. [ics-installer-results](docs/status/ics-installer-results.md), [installing-the-ics](docs/admin/installing-the-ics.md)
- **Administrator guide** built from executed procedures. [docs/admin](docs/admin/index.md)
- **Public roadmap feed** `docs/progress.json` with generated `ROADMAP.md` and a CI freshness check. [progress-schema](docs/progress-schema.md)
- **CI**: backend, frontend, security and lint workflows with actions pinned by commit SHA, checksum-verified tools and a license allowlist. [.github/workflows](.github/workflows)
- **Playwright UI verification harness** and baseline of UI defects. [ui-verification-baseline](docs/status/ui-verification-baseline.md)
- **Third-party inventory and license review** for every shipped component. [third-party-inventory](docs/status/third-party-inventory.md)

### Changed
- Console login lands on the dashboard; the setup wizard is offered there instead of opening automatically (owner decision). [ui-verification-main](docs/status/ui-verification-main.md)
- Production ICS demo data purged at the owner's request. [host-changes](docs/status/host-changes.md)
- Groupware authenticates from OpenLDAP (single user store) with measured deprovisioning. [groupware-ldap-results](docs/status/groupware-ldap-results.md)
- ICS console is reachable over TLS (nginx, private name-constrained CA, LAN and VPN only) with a loopback-only trusted proxy for real client IPs. [host-changes](docs/status/host-changes.md)
- Migrations linearized (monitoring hardening before the deployment engine, then node scope, security-review-3 fixes, provisioning, vault and provider stack). [ics/migrations](ics/migrations/versions)
- Test databases are per agent (`ics_test_<slot>`) so development can run in parallel. [ics/README](ics/README.md)

### Fixed
- Proxmox: gzip-encoded responses from the real API; clone UPID handling and missing node allowlist found in a real-cluster mutation test; destroy precondition uses live status (cluster resources lag after stop on PVE 9.2). [provider-proxmox-real](docs/status/provider-proxmox-real.md)
- Restore drills found and fixed gaps: plaintext-LDAP regression, UID shift, missing inotify tools, CA trust, split-brain-safe cut-over. [restore-drill-results](docs/status/restore-drill-results.md)
- Document open failure in the ~5 s window after an OpenCloud restart diagnosed; tests wait for editor re-registration (KI-1). [identity-files-lab-results](docs/status/identity-files-lab-results.md)
- Installer: accepts a passive (restored) controller as ready, tolerates `--skip-tls` hosts during backup. [ics-installer-results](docs/status/ics-installer-results.md)
- Production `/catalog` returned 500 because the catalog was not installed to `/opt`; `install.sh` now ships it and ICS backup includes it. Retention no longer fails to run for ten minutes after host boot (monotonic-clock sentinel; found by CI).
- Demo approver credentials moved out of `/tmp`. [security review 1](docs/status/security-review-ics-2026-11-15.md)
- gitleaks allowlist narrowed to test fixtures; E2E harness adapted to the redesigned console.

### Security
- **Review 1** (3 High, 8 Medium) remediated: dedicated `ics` service user, split migration credentials, invite-based accounts, plan-hash-bound approvals, audit HMAC; agent TLS handshake with deadline and connection cap (H1). [report](docs/status/security-review-ics-2026-11-15.md)
- **Review 2** (monitoring and agent) remediated: restart budget, check deadlines, stale plans, silencing approval, approval mode never auto-executes, agent hardening. [report](docs/status/security-review-ics-monitoring-2026-11-15.md)
- **Review 3** (1 High, 5 Medium, 8 Low) remediated, including node-scope fencing and removal actions. [report](docs/status/security-review-3-2026-11-15.md)
- **Review 4** (2 High, 11 Medium, 9 Low; gromox patches, lifecycle, SSO, telephony, migration engine, package pipeline, Collabora) reported. Findings are **open** on `main`; see Unreleased. [report](docs/status/security-review-4-2026-11-15.md)
- `SECURITY.md` (private reporting) and `CONTRIBUTING.md` (DCO sign-off) added; AGPL-3.0 license. [SECURITY](SECURITY.md)

[Unreleased]: https://github.com/agit8or1/office-unbound/compare/v0.4.7...HEAD
[0.14.19]: https://github.com/agit8or1/office-unbound/compare/v0.14.18...HEAD
[0.14.18]: https://github.com/agit8or1/office-unbound/compare/v0.14.17...v0.14.18
[0.14.17]: https://github.com/agit8or1/office-unbound/compare/v0.14.16...v0.14.17
[0.14.16]: https://github.com/agit8or1/office-unbound/compare/v0.14.15...v0.14.16
[0.14.15]: https://github.com/agit8or1/office-unbound/compare/v0.14.14...v0.14.15
[0.14.14]: https://github.com/agit8or1/office-unbound/compare/v0.14.13...v0.14.14
[0.14.13]: https://github.com/agit8or1/office-unbound/compare/v0.14.12...v0.14.13
[0.14.12]: https://github.com/agit8or1/office-unbound/compare/v0.14.11...v0.14.12
[0.14.11]: https://github.com/agit8or1/office-unbound/compare/v0.14.10...v0.14.11
[0.14.10]: https://github.com/agit8or1/office-unbound/compare/v0.14.5...v0.14.10
[0.14.9]: https://github.com/agit8or1/office-unbound/compare/v0.14.8...v0.14.9
[0.14.8]: https://github.com/agit8or1/office-unbound/compare/v0.14.7...v0.14.8
[0.14.7]: https://github.com/agit8or1/office-unbound/compare/v0.14.6...v0.14.7
[0.14.6]: https://github.com/agit8or1/office-unbound/compare/v0.14.5...v0.14.6
[0.14.5]: https://github.com/agit8or1/office-unbound/compare/v0.14.4...v0.14.5
[0.14.4]: https://github.com/agit8or1/office-unbound/compare/v0.14.3...v0.14.4
[0.14.3]: https://github.com/agit8or1/office-unbound/compare/v0.14.2...v0.14.3
[0.14.2]: https://github.com/agit8or1/office-unbound/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/agit8or1/office-unbound/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/agit8or1/office-unbound/compare/v0.13.83...v0.14.0
[0.13.83]: https://github.com/agit8or1/office-unbound/compare/v0.13.82...v0.13.83
[0.13.82]: https://github.com/agit8or1/office-unbound/compare/v0.13.81...v0.13.82
[0.13.81]: https://github.com/agit8or1/office-unbound/compare/v0.13.80...v0.13.81
[0.13.80]: https://github.com/agit8or1/office-unbound/compare/v0.13.79...v0.13.80
[0.13.79]: https://github.com/agit8or1/office-unbound/compare/v0.13.78...v0.13.79
[0.13.78]: https://github.com/agit8or1/office-unbound/compare/v0.13.77...v0.13.78
[0.13.77]: https://github.com/agit8or1/office-unbound/compare/v0.13.76...v0.13.77
[0.13.76]: https://github.com/agit8or1/office-unbound/compare/v0.13.75...v0.13.76
[0.13.75]: https://github.com/agit8or1/office-unbound/compare/v0.13.74...v0.13.75
[0.13.74]: https://github.com/agit8or1/office-unbound/compare/v0.13.73...v0.13.74
[0.13.73]: https://github.com/agit8or1/office-unbound/compare/v0.13.72...v0.13.73
[0.13.72]: https://github.com/agit8or1/office-unbound/compare/v0.13.71...v0.13.72
[0.13.71]: https://github.com/agit8or1/office-unbound/compare/v0.13.70...v0.13.71
[0.13.70]: https://github.com/agit8or1/office-unbound/compare/v0.13.69...v0.13.70
[0.13.69]: https://github.com/agit8or1/office-unbound/compare/v0.13.68...v0.13.69
[0.13.68]: https://github.com/agit8or1/office-unbound/compare/v0.13.67...v0.13.68
[0.13.67]: https://github.com/agit8or1/office-unbound/compare/v0.13.66...v0.13.67
[0.13.66]: https://github.com/agit8or1/office-unbound/compare/v0.13.65...v0.13.66
[0.13.65]: https://github.com/agit8or1/office-unbound/compare/v0.13.64...v0.13.65
[0.13.64]: https://github.com/agit8or1/office-unbound/compare/v0.13.63...v0.13.64
[0.13.63]: https://github.com/agit8or1/office-unbound/compare/v0.13.62...v0.13.63
[0.13.62]: https://github.com/agit8or1/office-unbound/compare/v0.13.61...v0.13.62
[0.13.61]: https://github.com/agit8or1/office-unbound/compare/v0.13.60...v0.13.61
[0.13.60]: https://github.com/agit8or1/office-unbound/compare/v0.13.59...v0.13.60
[0.13.59]: https://github.com/agit8or1/office-unbound/compare/v0.13.58...v0.13.59
[0.13.58]: https://github.com/agit8or1/office-unbound/compare/v0.13.57...v0.13.58
[0.13.57]: https://github.com/agit8or1/office-unbound/compare/v0.13.56...v0.13.57
[0.13.56]: https://github.com/agit8or1/office-unbound/compare/v0.13.55...v0.13.56
[0.13.55]: https://github.com/agit8or1/office-unbound/compare/v0.13.54...v0.13.55
[0.13.54]: https://github.com/agit8or1/office-unbound/compare/v0.13.53...v0.13.54
[0.13.53]: https://github.com/agit8or1/office-unbound/compare/v0.13.52...v0.13.53
[0.13.52]: https://github.com/agit8or1/office-unbound/compare/v0.13.51...v0.13.52
[0.13.51]: https://github.com/agit8or1/office-unbound/compare/v0.13.50...v0.13.51
[0.13.50]: https://github.com/agit8or1/office-unbound/compare/v0.13.49...v0.13.50
[0.13.49]: https://github.com/agit8or1/office-unbound/compare/v0.13.48...v0.13.49
[0.13.48]: https://github.com/agit8or1/office-unbound/compare/v0.13.47...v0.13.48
[0.13.47]: https://github.com/agit8or1/office-unbound/compare/v0.13.46...v0.13.47
[0.13.46]: https://github.com/agit8or1/office-unbound/compare/v0.13.45...v0.13.46
[0.13.45]: https://github.com/agit8or1/office-unbound/compare/v0.13.44...v0.13.45
[0.13.44]: https://github.com/agit8or1/office-unbound/compare/v0.13.43...v0.13.44
[0.13.43]: https://github.com/agit8or1/office-unbound/compare/v0.13.42...v0.13.43
[0.13.42]: https://github.com/agit8or1/office-unbound/compare/v0.13.41...v0.13.42
[0.13.41]: https://github.com/agit8or1/office-unbound/compare/v0.13.40...v0.13.41
[0.13.40]: https://github.com/agit8or1/office-unbound/compare/v0.13.39...v0.13.40
[0.13.39]: https://github.com/agit8or1/office-unbound/compare/v0.13.38...v0.13.39
[0.13.38]: https://github.com/agit8or1/office-unbound/compare/v0.13.37...v0.13.38
[0.13.37]: https://github.com/agit8or1/office-unbound/compare/v0.13.36...v0.13.37
[0.13.36]: https://github.com/agit8or1/office-unbound/compare/v0.13.35...v0.13.36
[0.13.35]: https://github.com/agit8or1/office-unbound/compare/v0.13.34...v0.13.35
[0.13.34]: https://github.com/agit8or1/office-unbound/compare/v0.13.33...v0.13.34
[0.13.33]: https://github.com/agit8or1/office-unbound/compare/v0.13.32...v0.13.33
[0.13.32]: https://github.com/agit8or1/office-unbound/compare/v0.13.31...v0.13.32
[0.13.31]: https://github.com/agit8or1/office-unbound/compare/v0.13.30...v0.13.31
[0.13.30]: https://github.com/agit8or1/office-unbound/compare/v0.13.29...v0.13.30
[0.13.29]: https://github.com/agit8or1/office-unbound/compare/v0.13.28...v0.13.29
[0.13.28]: https://github.com/agit8or1/office-unbound/compare/v0.13.27...v0.13.28
[0.13.27]: https://github.com/agit8or1/office-unbound/compare/v0.13.26...v0.13.27
[0.13.26]: https://github.com/agit8or1/office-unbound/compare/v0.13.25...v0.13.26
[0.13.25]: https://github.com/agit8or1/office-unbound/compare/v0.13.24...v0.13.25
[0.13.24]: https://github.com/agit8or1/office-unbound/compare/v0.13.23...v0.13.24
[0.13.23]: https://github.com/agit8or1/office-unbound/compare/v0.13.22...v0.13.23
[0.13.22]: https://github.com/agit8or1/office-unbound/compare/v0.13.21...v0.13.22
[0.13.21]: https://github.com/agit8or1/office-unbound/compare/v0.13.20...v0.13.21
[0.13.20]: https://github.com/agit8or1/office-unbound/compare/v0.13.19...v0.13.20
[0.13.19]: https://github.com/agit8or1/office-unbound/compare/v0.13.18...v0.13.19
[0.13.18]: https://github.com/agit8or1/office-unbound/compare/v0.13.17...v0.13.18
[0.13.17]: https://github.com/agit8or1/office-unbound/compare/v0.13.16...v0.13.17
[0.13.16]: https://github.com/agit8or1/office-unbound/compare/v0.13.15...v0.13.16
[0.13.15]: https://github.com/agit8or1/office-unbound/compare/v0.13.14...v0.13.15
[0.13.14]: https://github.com/agit8or1/office-unbound/compare/v0.13.13...v0.13.14
[0.13.13]: https://github.com/agit8or1/office-unbound/compare/v0.13.12...v0.13.13
[0.13.12]: https://github.com/agit8or1/office-unbound/compare/v0.13.11...v0.13.12
[0.13.11]: https://github.com/agit8or1/office-unbound/compare/v0.13.10...v0.13.11
[0.13.10]: https://github.com/agit8or1/office-unbound/compare/v0.13.9...v0.13.10
[0.13.9]: https://github.com/agit8or1/office-unbound/compare/v0.13.8...v0.13.9
[0.13.8]: https://github.com/agit8or1/office-unbound/compare/v0.13.7...v0.13.8
[0.13.7]: https://github.com/agit8or1/office-unbound/compare/v0.13.6...v0.13.7
[0.13.6]: https://github.com/agit8or1/office-unbound/compare/v0.13.5...v0.13.6
[0.13.5]: https://github.com/agit8or1/office-unbound/compare/v0.13.4...v0.13.5
[0.13.4]: https://github.com/agit8or1/office-unbound/compare/v0.13.3...v0.13.4
[0.13.3]: https://github.com/agit8or1/office-unbound/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/agit8or1/office-unbound/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/agit8or1/office-unbound/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/agit8or1/office-unbound/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/agit8or1/office-unbound/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/agit8or1/office-unbound/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/agit8or1/office-unbound/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/agit8or1/office-unbound/compare/v0.9.4...v0.10.0
[0.9.4]: https://github.com/agit8or1/office-unbound/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/agit8or1/office-unbound/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/agit8or1/office-unbound/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/agit8or1/office-unbound/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/agit8or1/office-unbound/compare/v0.8.2...v0.9.0
[0.8.2]: https://github.com/agit8or1/office-unbound/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/agit8or1/office-unbound/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/agit8or1/office-unbound/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/agit8or1/office-unbound/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/agit8or1/office-unbound/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/agit8or1/office-unbound/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/agit8or1/office-unbound/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/agit8or1/office-unbound/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/agit8or1/office-unbound/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/agit8or1/office-unbound/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/agit8or1/office-unbound/compare/v0.4.10...v0.5.0
[0.4.10]: https://github.com/agit8or1/office-unbound/compare/v0.4.9...v0.4.10
[0.4.9]: https://github.com/agit8or1/office-unbound/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/agit8or1/office-unbound/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/agit8or1/office-unbound/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/agit8or1/office-unbound/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/agit8or1/office-unbound/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/agit8or1/office-unbound/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/agit8or1/office-unbound/releases/tag/v0.4.3
[0.4.2]: https://github.com/agit8or1/office-unbound/releases/tag/v0.4.2
[0.4.1]: https://github.com/agit8or1/office-unbound/releases/tag/v0.4.1
[0.4.0]: https://github.com/agit8or1/office-unbound/releases/tag/v0.4.0
[0.3.7]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.7
[0.3.6]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.6
[0.3.5]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.5
[0.3.4]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.4
[0.3.3]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.3
[0.3.2]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.2
[0.3.1]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.1
[0.3.0]: https://github.com/agit8or1/office-unbound/releases/tag/v0.3.0
[0.1.0]: https://github.com/agit8or1/office-unbound/releases/tag/v0.1.0
