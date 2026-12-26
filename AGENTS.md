# Office Unbound — instructions for coding agents (same rules as CLAUDE.md; keep both in sync)

Open-source, self-hosted M365/Workspace alternative for MSPs. This host (192.168.22.167, Ubuntu 24.04) is the **ICS** (Infrastructure Control Server).

- Read `docs/status/STATUS.md` first (milestone, next tasks), then the relevant `docs/adr/`.
- Only contact infrastructure listed in `docs/status/authorized-endpoints.md`. No network scanning.
- Record every host-level change in `docs/status/host-changes.md`.
- ICS code: `ics/` (Python 3.12, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 16). Tests: `cd ics && .venv/bin/pytest`.
- Never print secrets. Never disable TLS verification. No arbitrary command/shell APIs; mutations are typed actions → approval → durable job → hash-chained audit.
- A test/feature is "passing"/"working" only with executed evidence. Use status values from ADR-0000.
- `reference/` holds read-only shallow clones of agit8or1 repos (gitignored). Don't modify them.
- Follow `docs/ENGINEERING-STANDARDS.md` (security, dependencies, code quality, testing, reporting; owner 2026-12-16). Check coverage, triage and retained exceptions: `docs/status/engineering-standards-baseline.md`. Never report a scan or test that did not run.
- Every change follows the "Security & Code Quality program" part of that file (P1–P9: requirements, product rules, release targets, reporting states). Run the checks in `docs/TESTING.md`; the quality ratchet `scripts/quality_metrics.py` must not grow; releases use `docs/RELEASE_CHECKLIST.md`. Public security wording (README, About page) lists only practices that run; ExploitHound is not configured, so never mention it as active.

## Roadmap and development statistics (permanent rule, owner 2026-11-30)

Applies to every session and every change: features, bug fixes, security fixes, releases. **No task is complete until the roadmap and
the development statistics are reconciled and the CI checks below pass.**
- Before every push, reconcile all changes against the authoritative roadmap `docs/progress.json`: add newly found features,
  deficiencies and outstanding work as items; update an item whenever its implementation or verification status changes; or name the
  item in a `Roadmap: <id>` trailer (`Roadmap: none - <reason>` only for changes with no roadmap meaning).
- Regenerate before committing: `python3 scripts/render_roadmap.py && python3 scripts/dev_status.py` (ROADMAP.md, README block,
  `docs/dev-status.json`, both SVGs). Commit the generated files **in the same commit** as the change that caused them.
- Check before pushing: `scripts/roadmap_check.sh` (enable the hook once per clone: `git config core.hooksPath .githooks`).
- CI (`.github/workflows/dev-status.yml`, `roadmap.yml`) recalculates everything independently on every push and **fails** on stale or
  inconsistent roadmap data or indicators, unreconciled feature commits (`--reconcile`) and guard violations (`--guard`).
- Three separate indicators, never one combined number (owner methodology 2026-11-30, `docs/dev-status.md`): **development
  completion** (per feature `implementation`: complete 100 / substantial 75 / partial 50 / early 25 / not started 0; built but untested
  is complete), **testing & validation** (from the evidence-backed ADR-0000 `status`) and **production readiness**. Set `implementation`
  from the actual code with `implementation_evidence` paths and `implementation_gaps`; stubs, mocks and placeholders are not
  implementation. Future-release, deferred and proposed items are `release: future` and not counted; started work always counts.
- Never inflate: no testing or completion credit without existing evidence files; never delete roadmap items or releases (postpone
  with status `deferred`); a current item leaves the release only by owner deferral; keep completed items as history.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.
