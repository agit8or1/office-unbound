# Release checklist (quality and security)

The release procedure (version bump, changelog, tag, GitHub Release, signed bundle, deployment) is in [RELEASING.md](RELEASING.md). This
list is what must be true **before** step 7 (tag) there. Targets and reasons: [ENGINEERING-STANDARDS.md](ENGINEERING-STANDARDS.md),
part P5. Tick each item with evidence (a run link or a gate result file), never from memory.

Compute the machine-readable decision for the exact commit before tagging: `python3 scripts/release_decision.py --version X.Y.Z
--commit <sha> --out decision.json` (exit 0 allow, 1 block, 2 cannot decide). It checks the items below that have machine evidence;
the full local gate and install/upgrade items stay `not_verified` (blocking) until evidence bound to that commit is supplied. The full
local gate writes that evidence: `python3 scripts/release_gate.py --commit <sha> --out-dir <new dir> --ics-python <venv python>
--ics-test-env <test database env file>`, then pass `--evidence <dir>/gate-<sha12>.json` to the decision. Keep the log where the
record says: the decision re-hashes it.

## Security
- [ ] No unresolved Critical vulnerability; every High has a fix or an approved, dated exception
      ([SECURITY-REMEDIATION.md](status/SECURITY-REMEDIATION.md), `scripts/security_remediation_check.py` clean).
- [ ] No confirmed exposed credential (Gitleaks green on the release commit; GitHub secret scanning has no open alert).
- [ ] CodeQL: no open alert on the release commit that is not triaged.
- [ ] Dependency audits green: pip-audit, npm audit, cargo-audit (`security.yml`); last `quality-weekly.yml` run has no FAIL
      or NOT RUN, or each is explained in the release notes.

## Tests
- [ ] CI green on the release commit: `backend` (ICS 3.11 + 3.12, portal, migration), `frontend`, `lint`, `security`, `codeql`,
      `roadmap`, `dev-status`.
- [ ] Full local gate on a clean checkout (`scripts/release_gate.py`, result `pass`): pytest, portal, migration, vitest, typecheck,
      ESLint, build with no static drift, Playwright e2e, roadmap, documentation links, remediation register.
- [ ] No unexpected failures or skips; any skip has its reason in the gate output.
- [ ] No unexplained drop in coverage (backend run summary) and no growth of the quality ratchet.
- [ ] No new compiler, lint or runtime warnings, or each is explained.

## Install, upgrade, migration
- [ ] Fresh install of the release bundle tested (installer test) where the installer or bundle changed.
- [ ] Upgrade from the previous release tested (ICS package and Alembic migrations; node-agent compatibility in both directions).
- [ ] Database migrations reversible or with a documented restore path; backup taken before deployment.
- [ ] Mail/collaboration protocol compatibility unaffected, or re-tested where an upstream component changed.

## Supply chain and records
- [ ] Release bundle signed; SBOM included; manifest verified against the committed public key.
- [ ] CHANGELOG, `docs/progress.json` and ROADMAP regenerated; version and release name bumped.
- [ ] Release notes state limitations and anything not verified.
