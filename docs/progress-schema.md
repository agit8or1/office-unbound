# `docs/progress.json` — public roadmap & progress feed

Stable URL for the website: `https://raw.githubusercontent.com/agit8or1/office-unbound/main/docs/progress.json`
Human view: [`ROADMAP.md`](../ROADMAP.md) (generated — run `python3 scripts/render_roadmap.py`; CI fails if it is stale).

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | `office-unbound-progress/1` — bump on breaking changes |
| `updated` | ISO date | last edit of the feed |
| `stage` | string | overall project stage |
| `current_version` | string | product version (SemVer); must equal the repo-root `VERSION` file (validated in CI) |
| `releases[]` | object | newest first: `version` (SemVer, unique), `date`, `status` (`prepared` \| `released` \| `yanked`), `highlights[]`, `notes_url` (https), optional `channel`, `changelog`. Bundled into `BUILD_INFO.json` at install time so ICS can show "pending updates" offline (ADR-0011) |
| `summary` | string | one-paragraph public summary |
| `status_values` | object | machine status key → display label (ADR-0000 values + `blocked` + `deferred` — owner-deferred work that must not start before its stated condition) |
| `principles` | string[] | product principles |
| `beta` | object | optional: `target_date`, `kind`, `readiness_percent` (evidence-based, weighted), `as_of`, `stage`, `scorecard` (repo path), `method` |
| `phases[]` | object | `id`, `name`, `status`, `items[]` |
| `areas` | object | product area key → label (the 13 dashboard areas); every item names one or more |
| `item_kinds` | object | item kind → meaning: `feature` (default), `research`, `documentation`, `design`. Only features count as functionality |
| `phases[].items[]` | object | `id` (unique), `title`, `status`, `areas[]` (keys of `areas`, first is primary), optional `kind` (default `feature`), `evidence[]` (repo paths, validated to exist), optional `note` |
| `phases[].items[].release` | string | `current` (counted in the indicators) or `future` (listed, not counted). Only not-started work may be `future`; `deferred` is always `future` ([method](dev-status.md#methodology-owner-2026-11-30)) |
| `phases[].items[].implementation` | string | features only: `complete`, `substantial`, `partial`, `early`, `not_started`: how much is built, independent of testing |
| `phases[].items[].implementation_evidence[]` | string[] | features above `not_started`: code paths in the repository (validated to exist) or this project's GitHub release/tree URLs |
| `phases[].items[].implementation_gaps` | string | optional: what is missing or defective (required in practice below `complete`) |
| `acceptance[]` | object | first-demo acceptance tests: `id`, `title`, `status`, optional `note`, optional `evidence[]` |
| `known_limitations` | string[] | limitations we state publicly |

Rules: a status may only move forward with evidence in the repo (ADR-0000); `status` is the **verification** status, `implementation` the build status. `integrated_lab` = demonstrated in the isolated lab; nothing is `alpha` or later until there is a release.

Derived feed: [`docs/dev-status.json`](dev-status.json) (schema `office-unbound-dev-status/1`), the development status dashboard,
is generated from this file by `scripts/dev_status.py`; method and website integration in [`dev-status.md`](dev-status.md).
Item titles are public: keep addresses, host names and other infrastructure details out of them (the generator refuses them).
