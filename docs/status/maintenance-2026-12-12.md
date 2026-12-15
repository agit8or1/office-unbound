# Maintenance review 2026-12-12 (released in 0.14.3)

Requested by the owner, from the Dec 12 audit. Scope: dependency hygiene, async blocking, code quality, secret-pattern review and
test performance. No deployment or live infrastructure change is part of this work.

## Progress and before/after

| Phase | Done | Result |
|---|---|---|
| 1 Rust glib advisory | 100% | `cargo update`: glib 0.18.5 → 0.22.11, tauri 2.12.7 → 2.13.1. The Linux crate tests (119) pass and the Windows GNU cross-build compiles; it caught one rename, fixed. |
| 2 Unmaintained crates + scheduled checks | 100% | 6 → 5 unmaintained crates. The rest have no maintained replacement; each is documented. Weekly `rust-audit` CI job and doc sync check. |
| 3 Python locks | 100% | Test tools out of the runtime lock; hash-locked dev lock; lab lock; `check_python_locks.py` in CI (8 locks, 226 pins, 0 findings); pip-audit: 0 known vulnerabilities in every lock |
| 4 Async blocking in the phone app | 100% | Both copies: async discovery/JWKS with timeouts and a bounded key cache; revocation in worker threads. 13 tests; the old code fails 6 of the image copy's 7. |
| 5 Code quality | 100% | Annotation resolves; duplicate set entry removed; runtime pyflakes 82 → 0; PERF102 5 → 0; N+1 in the tenant VM view → 1 query; HTTPX/Starlette deprecations: none raised (suite run with `-W error` for both); TestClient on httpx2 |
| 6 Secret patterns | 100% | 0 with the repo config; 27 default-rule lines classified, 0 credentials (table below) |
| 7 Test performance | 100% | Profiled; sharded runner; faster fake node tools; skipped tests documented (below) |
| 8 Verification and docs | 100% | Full suite in 4 shards (counts below), CHANGELOG, VERSION 0.14.3, roadmap P2.17 / P11.14, this file |

| Metric | Before | After |
|---|---|---|
| `cargo audit` (desktop): vulnerabilities / unsound / unmaintained | 0 / 1 / 6 | 0 / 0 / 5 (documented, enforced weekly) |
| Dependabot alerts on main | 1 (glib, moderate) | closed by this lock file once it is on main |
| Hash-pinned Python lock files checked by CI | 1 (pip-audit on the runtime lock) | 8 (consistency) + all (pip-audit) |
| Test packages in the runtime lock | 5 (pytest, iniconfig, packaging, pluggy, pygments) | 0 |
| Blocking network calls inside async phone handlers | 3 per copy (discovery, JWKS, revocation) | 0 |
| Runtime pyflakes findings (`ics/ics`, `ics/agent`, `portal/app`, `migration`) | 82 | 0 |
| Queries for the tenant VM view (deployment with *n* VMs) | 3 + *n* | 4 |
| Backend suite wall-clock | 91 min serial (gate 0243: 2706 passed) | 25.2 min in 4 shards (2719 tests incl. the 13 new) |
| One onboarding test (`test_end_to_end_onboarding`) | 63.5 s | 48.9 s |
| The three SSH test files | 40.4 min | 34.0 min (machine load varied; about 15%) |

**Verification.**
- Full backend suite in 4 shards on the hash-locked dev environment (`-W error` for httpx/starlette deprecations): shards 1–3 passed
  (2651 tests).
- Shard 0 is `test_ssh_onboard.py` alone. Its 1 failure and 2 errors were duplicate-user rows from a profiling run started by mistake
  on the same test database slot. The file passed on its own slot afterwards: the three SSH files, 87 passed.
- The 5 failures of the first sharded run were `AF_UNIX path too long`. The runner had put basetemp under a long report path, so
  basetemp is now short. Fixed; the files pass (122 tests).
- Desktop: 119 tests passed; the Windows build compiles.

**Slowest tests** (measured, `ics/tests/durations.json`). `test_ssh_onboard.py` is 30% of all test time: about 140 node commands per
test over a real sshd, each one a fake tool process. Next are `test_ssh_sdnprep.py` and `test_ssh_trust.py`; the top 12 files are 63%.
The floor per command (sshd session plus process start) stays; batching commands would change what the tests exercise.

## Phase 6: secret-pattern candidates

**Method.** gitleaks 8.30.1, the same pinned and checksum-verified build CI uses, was run over the full git history twice:
- with the repo's `.gitleaks.toml`;
- with the default rules only, which shows every candidate the repo allowlists hide.

Values were never displayed. Reports were written with `--redact=100`. The one unredacted report needed for classification was 0600,
read only by a classifier script and then shredded.

| Run | Candidates |
|---|---|
| History, repo config (what CI enforces) | **0** |
| History, default rules (allowlists off) | 31 matches, 27 distinct lines |
| Working tree | 2, both in untracked build output (a Rust `.rmeta` and a `__pycache__` `.pyc` copy of a test fixture); neither is committed |

Classification of the 27 distinct lines (default rules):

| Class | Lines | Why it is not a credential |
|---|---|---|
| OpenPGP fingerprints (40 hex) | 8 | public key identities for upstream apt repos, NodeSource, Jitsi, and our repo-signing key in package logs |
| SHA-256 pins | 2 | the OCI cosign key pin and an agent certificate fingerprint, both published on purpose |
| JWT test vector | 1 | `desktop/crates/ou-core/src/redact.rs` unit test; unsigned payload `{"sub": …}`, used to test log redaction |
| PEM marker in a format check | 1 | `collabora/oci/entrypoint.sh` compares the first line with `-----BEGIN … PRIVATE KEY-----`; no key material |
| Prose | 1 | `guest-bootstrap-results.md` sentence (already allowlisted with an exact-line rule) |
| Unit-test fakes | 14 | in-process mocks and test databases (`pve_sim.py`, `test_inventory.py`, `*.test.ts`, the shell comment in `webmail_sso_keyrotation.sh`) |

**Result.** No real credential in the tree or in history, so there is nothing to rotate. The allowlists are narrow:
- test paths and `generic-api-key` only;
- exact-line rules for the prose and comment cases;
- fingerprints by shape.

They stay as they are, and nothing was loosened.

## Phase 7: skipped tests

Every skip in `ics/tests` is an environment condition, never a known failure:

| Condition | Tests |
|---|---|
| A tool missing on the runner | `restic`, `gpg`, `openssl`, `dpkg-deb`, `apt-ftparchive`, `visudo`, `cloud-init`, `sh`, `patch` |
| Upstream source clone missing | the grommunio 5.2 `reference/` checks in `test_concept_groupware.py` and `test_uiaudit_groupware.py` |
| Host-specific | `test_security_review.py` "not the deployed host"; `lab_guest_flow.py` (lab only) |
| No passwordless sudo (the ICS host since OA-1, 2026-12-13) | `test_guest_bootstrap.py::test_firewall_ruleset_passes_the_kernels_syntax_check` (`nft -c` needs root for its netlink cache; the ruleset content test runs everywhere) |

On the ICS gate every tool and the lab environment are present:
- gate 0241 had 2706 passed and 0 skipped;
- a run without the env file skips the database tests by design, and exits 0. See the verification note in STATUS.

Nothing is skipped to hide a failure.
