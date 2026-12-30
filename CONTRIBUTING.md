# Contributing

Thanks for your interest. Office Unbound is in beta; the architecture and component choices are recorded in `docs/adr/` and `docs/ARCHITECTURE.md`. Please open an issue to discuss larger changes first.

## Ground rules
- **Zero-cost, unrestricted** (ADR-0007): do not add dependencies that require paid licenses, subscriptions, external paid APIs or impose user/connection limits. Every new third-party component needs an entry in `docs/status/third-party-inventory.md` with its actual source license.
- **Evidence over claims**: a feature or test is "working" only with executed evidence. Do not mark tests as passing that were skipped.
- **Security**: no arbitrary command/shell execution paths, no disabled TLS verification, no secrets in code, logs or tests. Report vulnerabilities privately (see `SECURITY.md`).
  Enforced by tests, not by memory: every process launch is reviewed (`ics/tests/test_execution_contract.py`), every route refuses
  anonymous callers unless listed as public with a reason (`ics/tests/test_route_access.py`), the console and shipped browser scripts
  have no raw-HTML or eval sinks (`npm run lint`, `npm run lint:shipped`). Every new feature fills in the security contract in the pull
  request template (authorization, input contract, side effects, failure behaviour, secrets, tests). Details and the control-to-test
  matrix: [docs/status/secure-development-directive.md](docs/status/secure-development-directive.md).
- **Engineering standards** (people and AI agents alike): [docs/ENGINEERING-STANDARDS.md](docs/ENGINEERING-STANDARDS.md). A change is
  complete only with tests for what it changes, no new warnings, and the quality ratchet (`scripts/quality_metrics.py`) not growing.
- Tests and checks, and how to run them locally: [docs/TESTING.md](docs/TESTING.md). Quick start: `cd ics && .venv/bin/pytest`;
  frontend: `cd ics/frontend && npm test && npm run typecheck`. Releases: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md).
- Pull requests run the full CI (tests, lint, CodeQL, secret scan, dependency audits and dependency review); none of them use secrets.
- **Roadmap reconciliation** (enforced by `.github/workflows/dev-status.yml`): a commit that changes product code (`ics/`, `portal/`,
  `blueprints/`, `clients/`, `migration/`; tests and Markdown excluded) must either update `docs/progress.json` (status, evidence, note)
  or name the roadmap item(s) it advances in a trailer, `Roadmap: P6.2` (comma-separated ids), or say why none applies,
  `Roadmap: none - <reason>`. The development status dashboard is computed from that file; see [`docs/dev-status.md`](docs/dev-status.md).

### Before updating a stacked branch

Fetch full history and run `python3 scripts/check_branch_sync.py origin/main HEAD` from the branch being
updated. For a dependent branch use its actual parent in place of `origin/main`. The check reports both
the commits the branch would import and the commits it would contribute. Investigate either failure before
synchronizing. Repeat the check on the updated refs. This preflight never changes history or replaces CI.

### Before a merge commit

Check out the reviewed PR head, fetch the target branch, then run
`python3 scripts/dev_status.py --reconcile origin/main HEAD` (replace `origin/main` with the current target
for stacked PRs). Check the entire range again if either commit changes. A passing branch push may cover only
the latest update. The main check examines every incoming non-merge commit, including older Dependabot changes
to manifests and lockfiles. A trailer on the merge commit cannot cover a missing trailer on an earlier commit.
Resolve any missing records before merging. For a standalone change that allows squash, use the squash check
below with the actual proposed message. Preserve branch ancestry for stacked work.

### Before a squash merge

Save the proposed title and body, including the final roadmap trailer, in a text file. On the reviewed PR branch,
run `python3 scripts/check_squash.py origin/main < proposed-message.txt` with an up-to-date base. Use that exact
message when merging. The check uses the same roadmap rules as CI. Passing checks on individual commits cannot
guarantee that the squash message retains their trailers. This includes dependency manifests and lockfiles.

## Developer Certificate of Origin (DCO)
By contributing you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the contribution or otherwise have the right to submit it under the project's license. Sign off every commit:

```
git commit -s -m "Your message"
```
which adds `Signed-off-by: Your Name <you@example.com>`.

## License
Contributions are accepted under the project license, **GNU AGPL-3.0** (`LICENSE`). No CLA is required.
