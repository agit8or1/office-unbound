# Development status dashboard

The dashboard at the top of the [README](../README.md) and on officeunbound.com shows how far Office Unbound is from a
production-ready, self-hosted Microsoft 365 / Google Workspace alternative. It is **computed**, never typed in.

- **Source (authoritative):** [`docs/progress.json`](progress.json), the same roadmap feed that produces [`ROADMAP.md`](../ROADMAP.md).
  Every roadmap item has a `status` (ADR-0000 values), one or more `areas` and optionally a `kind`.
- **Generator:** [`scripts/dev_status.py`](../scripts/dev_status.py) (Python standard library only) writes
  [`docs/dev-status.json`](dev-status.json), [`docs/dev-status.svg`](dev-status.svg) (light),
  [`docs/dev-status-dark.svg`](dev-status-dark.svg) (dark) and the README block between the `dev-status` markers.
  Same input, byte-identical output: no clock, no commit id.
- **Automation:** [`.github/workflows/dev-status.yml`](../.github/workflows/dev-status.yml) recalculates and tests on every push to
  any branch and on manual runs, and **fails** when the committed roadmap or any generated file is stale or inconsistent, when a
  feature commit did not reconcile the roadmap (`--reconcile`), or when a push removed roadmap items or releases or counted an item
  complete without existing evidence (`--guard`). CI never commits generated files: they belong in the commit that caused them
  (owner rule 2026-11-30, [CLAUDE.md](../CLAUDE.md)). Locally: `scripts/roadmap_check.sh`, or the `.githooks/pre-push` hook.

## How an item is classified

| Roadmap status (ADR-0000) | Dashboard class (product features) | Maturity |
|---|---|---|
| `production` | **Complete** | Production verified |
| `alpha`, `beta` | **Operational**: running on a real deployment, not production-verified | Integration testing |
| `tested` | **Awaiting verification**: tests pass in the lab | Integration testing |
| `integrated_lab` | **Partial**: integrated and working in the lab, gaps or tests remain | Integration testing |
| `implementing` | **In progress** | Implemented (in development) |
| `researching`, `planned` | **Planned** | Architecture (researching) / not started |
| `deferred` | **Deferred** (owner-postponed) | Not started |
| `blocked` | **Blocked** | Not started |

Items with `kind` `research`, `documentation` (architecture and planning documents) or `design` (mockups, interface concepts)
are **never** counted as working functionality: their maturity is at most *Architecture* or *Mockups*, they are left out of the
per-area metrics, and they are reported separately from features. Such an item is *Complete* once its deliverable is finished with
evidence (status `tested` or later), and that is all it means.

## How the numbers are calculated

- **Completion** = verified complete roadmap items ÷ all tracked items (deferred items included in the denominator). A product
  feature is complete only at `production`. The feed also reports how many of the product features are production-verified.
- **Per area** (13 areas: email; calendar and contacts; files; office documents; messaging; voice and video; identity and SSO;
  organization administration; MSP Control Center; Infrastructure Control Server; Migration Center; Windows/macOS/mobile apps;
  security, deployment and recovery) = complete features ÷ features in that area. An item can serve several areas
  (the user portal serves mail, calendar, files, documents and sign-in), so area totals add up to more than the item count.
- **Release readiness** is shown separately from completion, because a stage is a promise about a release, not a share of the roadmap:
  - *Alpha*: the first-demo acceptance tests demonstrated (`acceptance[]` in the feed) and whether the project has reached the stage.
  - *Beta*: the weighted, evidence-based beta scorecard (`beta.readiness_percent`, with its date and method) toward the target date.
  - *Production*: core product features (phases P0–P8, not deferred) verified in production.

## Public data only

`dev-status.json` carries ids, titles, areas, kinds, statuses and counts: no notes, no evidence paths. The generator refuses to
publish text that looks like an IP address, internal host or node name, e-mail address, credential or VM number, so fix the
roadmap wording instead of the filter.

## Keeping it true: roadmap reconciliation

Every commit that changes product code must update `docs/progress.json` or carry a `Roadmap: <item ids>` trailer
(`Roadmap: none - <reason>` when nothing on the roadmap moves). The workflow checks every pushed commit made after this rule
existed; see [CONTRIBUTING](../CONTRIBUTING.md). A status only moves forward with evidence (ADR-0000).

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
