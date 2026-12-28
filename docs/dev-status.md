# Development status dashboard

The dashboard at the top of the [README](../README.md) and on officeunbound.com shows how far Office Unbound is from a
production-ready, self-hosted Microsoft 365 / Google Workspace alternative. It is **computed**, never typed in.

- **Source (authoritative):** [`docs/progress.json`](progress.json), the machine-readable feature inventory that also produces
  [`ROADMAP.md`](../ROADMAP.md). Every item has a verification `status` (ADR-0000 values), one or more `areas`, a `release`
  (`current` or `future`) and optionally a `kind`; every feature also has its `implementation` level and evidence
  ([schema](progress-schema.md)).
- **Generator:** [`scripts/dev_status.py`](../scripts/dev_status.py) (Python standard library only) writes
  [`docs/dev-status.json`](dev-status.json), [`docs/dev-status.svg`](dev-status.svg) (light),
  [`docs/dev-status-dark.svg`](dev-status-dark.svg) (dark) and the README block between the `dev-status` markers.
  Same input, byte-identical output: no clock, no commit id.
- **Automation:** [`.github/workflows/dev-status.yml`](../.github/workflows/dev-status.yml) recalculates and tests on every push to
  any branch and on manual runs, and **fails** when the committed roadmap or any generated file is stale or inconsistent, when a
  feature commit did not reconcile the roadmap (`--reconcile`), or when a push removed roadmap items or releases, counted an item
  complete or gave implementation or testing credit without existing evidence, or moved unfinished work out of the current release
  without an owner deferral (`--guard`). The recalculated files are kept as the run's `dev-status-recalculated` artifact. CI never commits generated files: they belong in the commit that caused them
  (owner rule 2026-11-30, [CLAUDE.md](../CLAUDE.md)). Locally: `scripts/roadmap_check.sh`, or the `.githooks/pre-push` hook.

## Methodology (owner, 2026-11-30)

Three **separate** indicators. They are never combined into one completion number, because building a feature, testing it and
running it in production are different achievements.

| Indicator | What it measures | Per-feature credit |
|---|---|---|
| **Development completion** | How much of the current release's functionality is built | Fully implemented 100 (tested or not, minor bugs or cosmetic issues included) · substantially implemented 75 · partially implemented 50 · early implementation 25 · not started 0 |
| **Testing & validation** | How much of it is proven by recorded tests | Verified on a real deployment (status `alpha`, `beta`, `production`) 100 · tests pass in the lab (`tested`) 75 · integrated in the lab with tests remaining (`integrated_lab`) 50 · automated tests or partial evidence only (`implementing` with evidence) 25 · none 0 |
| **Production readiness** | How much of it is production-verified | `production` 100 · `beta` 50 · `alpha` 25 · otherwise 0 |

Each indicator is the mean credit over the **current release's product features**. Per area, the same means over that area's features.

- **Implementation is not verification.** A feature is never counted as unbuilt because it lacks tests, QA, security review,
  documentation review or acceptance; that shows up in *Testing & validation* and *Production readiness* instead. A feature with
  fundamentally missing functionality or major functional defects gets partial credit and names its gaps (`implementation_gaps`).
- **Evidence, not assumptions.** Implementation credit above "not started" needs `implementation_evidence`: code paths that exist
  in the repository (or this project's own GitHub release/tree for code on a not-yet-merged branch). Placeholders, mock
  implementations, empty interfaces and stubs are not implementation evidence. Testing credit comes only from the ADR-0000
  verification status, which moves only with recorded evidence; lab or deployment credit additionally needs cited `evidence` files.
  Automation never invents a test result.
- **Release scope.** Every item has `release`: `current` (the next release, now the beta) or `future`. Future releases, owner-deferred
  work, proposed-but-unauthorized programmes, optional enhancements and long-term items are listed on the roadmap but excluded from
  the three indicators, so adding future ideas never lowers the current numbers. Only not-started work (`planned`, `researching`,
  `deferred`, implementation `not_started` or `early`) may be `future`; started work always counts; a current item leaves the
  release only when the owner defers it.
- **No double counting.** One feature is one item; an item can serve several areas, so area totals add up to more than the item count.
  Research, architecture documents and mockups (`kind` other than `feature`) are never functionality.
- **Release milestones** stay separate: alpha acceptance tests and the weighted beta scorecard (`beta.readiness_percent`).

The verification status bar of all items (ADR-0000 classes below) is still published in the feed (`classes`, `maturity`).

| Roadmap status (ADR-0000) | Class | Testing level |
|---|---|---|
| `production` | Complete | Verified on a real deployment |
| `alpha`, `beta` | Operational | Verified on a real deployment |
| `tested` | Awaiting verification | Tests pass in the lab |
| `integrated_lab` | Partial | Integrated in the lab, tests remain |
| `implementing` | In progress | Automated tests or partial evidence (with evidence), else none |
| `researching`, `planned` | Planned | None |
| `deferred` | Deferred | None |
| `blocked` | Blocked | None |

### Reassessment of 2026-11-30

Before this method the dashboard showed one number, "3.3% complete": items verified **in production** divided by **all 90 items**,
including 28 deferred and 12 proposed items. Nothing is in production yet, so everything built and tested in the lab and on the internal
deployments counted as zero. The reassessment checked each feature against the code (every level cites the paths it rests on), added
`implementation`, `implementation_evidence`, `implementation_gaps` and `release` to every item, added the missing Windows app item
(P11.12) and the missing evidence of P7.2. Verification statuses were not raised: that needs recorded evidence per ADR-0000, and items
running on the internal deployments are review candidates for `alpha`.

## Public data only

`dev-status.json` carries ids, titles, areas, kinds, statuses and counts: no notes, no evidence paths. The generator refuses to
publish text that looks like an IP address, internal host or node name, e-mail address, credential or VM number, so fix the
roadmap wording instead of the filter.

## Keeping it true: roadmap reconciliation

Every commit that changes product code must update `docs/progress.json` or carry a `Roadmap: <item ids>` trailer
(`Roadmap: none - <reason>` when nothing on the roadmap moves). The workflow checks every pushed commit made after this rule
existed; see [CONTRIBUTING](../CONTRIBUTING.md). A status only moves forward with evidence (ADR-0000).

### Reconciliation for the December 26, 2026 dependency update

[PR #52](https://github.com/agit8or1/office-unbound/pull/52) updated the npm manifests and lockfiles in
`ics/e2e` and `ics/frontend`. The squash commit `9c8db38ce4` omitted the roadmap trailer. The update changes
no roadmap item, verification grade or readiness claim. The applicable record is
`Roadmap: none - frontend and browser-test dependency maintenance only`. The original failed run stays in
the history. See [the squash preflight](../CONTRIBUTING.md#before-a-squash-merge) for future updates.

### Reconciliation for the frontend compiler update in #42

[PR #42](https://github.com/agit8or1/office-unbound/pull/42) kept TypeScript 6 for Vue and added a separately
pinned TypeScript 7 CLI check. Dependabot commit `e4e16d284b` lacked a roadmap trailer. The branch's last push
passed, but [the main check](https://github.com/agit8or1/office-unbound/actions/runs/52228431834) also examined
that earlier commit. This records the change under `Roadmap: P2.6` (continuous integration). The compiler checks
do not change any product feature, grade or readiness claim. The original run remains failed.
The same commit appeared in the incoming history when updating [#38](https://github.com/agit8or1/office-unbound/actions/runs/52238755036)
and its dependent [#54](https://github.com/agit8or1/office-unbound/pull/54). Those failures remain recorded.
The [branch update preflight](../CONTRIBUTING.md#before-updating-a-stacked-branch) checks both directions
independently and reports missing entries even when only the incoming history is affected.

The [pilot sync check](https://github.com/agit8or1/office-unbound/actions/runs/52332198389) on 2026-12-28
also reported `e4e16d284b` when the branch imported main. The compiler record above under P2.6 applies
to this same commit. The four pilot commits each cite P1.20. The historical failure remains recorded.
To reproduce the imported range after the merge, run
`python3 scripts/check_branch_sync.py 9a149e76 642d63b6 b9665373` with full history. The third range
reports the missing trailer even when the two current branch comparisons are clean.

See [the merge preflight](../CONTRIBUTING.md#before-a-merge-commit).

## Website integration (officeunbound.com)

The website's progress page already reads `docs/progress.json` from GitHub on its server. It reads the dashboard the same way:

- Feed: `https://raw.githubusercontent.com/agit8or1/office-unbound/main/docs/dev-status.json` (schema `office-unbound-dev-status/1`;
  a breaking change bumps the schema name).
- Renderer: [`docs/dev-status-widget.js`](dev-status-widget.js), an ES module without dependencies. `validate(feed)` checks the
  feed (schema, counts that add up, percentages that match their counts); `toHTML(feed)` renders it (all text escaped, light
  and dark styles in `STYLE`); `mount(element, url)` fetches and renders in the browser and shows a plain "unavailable" note
  instead of numbers when the feed is missing or invalid. No percentage is written into the page.
- Tests: `node scripts/tests/dev_status_widget.test.mjs` (also run from `scripts/tests/test_dev_status.py`).

## Running it

```bash
python3 scripts/dev_status.py            # regenerate
python3 scripts/dev_status.py --check    # exit 1 if a generated file is stale
python3 scripts/dev_status.py --reconcile origin/main HEAD
python3 scripts/dev_status.py --guard origin/main HEAD   # no removed items/releases, completion only with existing evidence
scripts/roadmap_check.sh                 # everything CI checks, for the commits not yet pushed
python3 -m pytest scripts/tests          # needs pytest (scripts/tests/requirements-test.lock)
```
