# Screenshots for the README and the product pages (2026-12-10)

Every image here is a real, unretouched capture. Nothing was mocked, injected or drawn. Two sources, nothing else:

## `demo/`: the demo deployment `northstar-demo`

- **What:** the ICS-deployed demo deployment under `demo.officeunbound.com` (internal names, not published), portal 0.5.22, filled with
  the fictional organisation **Northstar Advisory Group** ([demo organisation](../../admin/demo-organization.md)). Every person, company
  and message is invented; no customer data and no real person appears.
- **How:** Chromium headless, en-US, Europe/Berlin; signed in through Keycloak as demo person Marcus Oyelaran (user pages) or Owen
  Fairbrook (an organisation admin of the demo; admin pages). The passwords came from the ICS vault into a 0600 scratch file through
  `ics.cli demo-seed --export-passwords` (never printed, deleted after the capture). TLS was verified against the demo deployment's own
  CA in a throwaway browser certificate store; requests to any other host were refused by the capture script.
- **Read-only:** pages were opened and photographed. Nothing was created, changed, approved or deleted. The document was opened in the
  editor and closed without typing.
- **Sizes:** desktop 1440x900, phone 390x844. Light and dark come from the same session with the browser colour-scheme switched; the
  editor (Collabora) has one light capture only.
- **What shows honestly:** the organisation admin overview lists earlier QA test changes (`qa.person`, `qa.admin2`) that were made on the
  demo during testing.

## `console/`: the ICS console against the e2e lab backend

- **What:** the operator console at the current `main` (six sidebar entries), served by the e2e harness: a real ICS backend on
  127.0.0.1:8108 against the test database `ics_test_h`, seeded through the real API (`ics/e2e/harness/launcher.py`). The data is lab
  test data (`e2e-boot`, `e2e-listener-down`, pending `e2e-pending-*` plans, `e2e-*` users), not a live deployment. The footer shows
  `v0.0.0+unknown` because the harness builds from a working copy without release metadata.
- **How:** `README_SHOT_DIR=<dir> ics/e2e/run.sh <checkout> --project=desktop specs/08g-readme-shots.spec.ts`
  ([the spec](../../../ics/e2e/specs/08g-readme-shots.spec.ts)). Read-only: it opens pages, a pending plan's review page, a job's details
  drawer and the command palette; it never approves or rejects.
- **Sizes:** desktop 1440x900, phone 390x844, light and dark.

## Older captures

The earlier sets stay where they are, with their own capture notes: [demo 0.13.15](../../screenshots/demo-0.13.15/README.md),
[demo 0.13.16](../../screenshots/demo-0.13.16/README.md), [demo 0.13.18](../../screenshots/demo-0.13.18/README.md),
[console redesign before and after](../../screenshots/ics-ux-redesign/README.md) and the rest of [docs/screenshots](../../screenshots/).
