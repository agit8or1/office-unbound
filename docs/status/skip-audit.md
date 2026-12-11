# Skip audit (PA-70)

Every automated suite of the release gate, counted from the logs of **gate 0225** (release 0.13.66, commit 29d77cda, 2026-12-11) with the
full lab environment (`/etc/office-unbound/ics-test-lead.env`). "Skipped" counts what the runner reported, not what the source could skip.

| Suite | Passed | Skipped | Failed | Notes |
|---|---|---|---|---|
| ICS backend (pytest) | 2600 | **0** | 0 | 16 skip markers exist in the source; each needs a lab service or variable that the gate provides, so none fired |
| Console unit tests (vitest) | 319 | 0 | 0 | no skip markers |
| Console end to end (Playwright) | 586 + 27 | **148** | 0 | all intentional, see below |
| Portal (pytest) | 127 | 0 | 0 | |
| Type check, build, static drift, roadmap, doc links, remediation table, Python 3.11 | rc 0 | - | - | |

## The 148 end-to-end skips

The end-to-end suite runs each spec in three browser projects (desktop, tablet, mobile). Flows and screenshots run once, on desktop;
tablet and mobile run the layout specs. Each skip names its reason in the spec (`test.skip(..., '<reason>')`):

| Spec | Tablet | Mobile | Desktop | Reason in the spec |
|---|---|---|---|---|
| 04-actions | 33 | 33 | 0 | desktop only (plans, approvals, jobs) |
| 03-no-fake-data | 8 | 8 | 0 | desktop only |
| 08d-shell | 8 | 8 | 0 | desktop only (the narrow layouts have their own specs) |
| 08c-tenants | 7 | 7 | 0 | runs once; widths are set per step |
| 08-ia | 5 | 5 | 0 | desktop only |
| 08b-console-widths | 3 | 3 | 0 | widths are set per step |
| 08-console-shots | 2 | 2 | 0 | desktop only |
| 08g-readme-shots | 2 | 2 | **2** | README screenshots: only when `README_SHOT_DIR` is set (a documentation run, not a test) |
| 08j-network-isolate-wizard | 2 | 0 | 0 | desktop and phone are enough |
| 08h-deployments-forget, 08e-tenant-context, 08f-tenant-nav-widths, 07-themes-screens | 1 each | 1 each | 0 | runs once |
| **Total** | 74 | 72 | 2 | |

Conditional skips that would hide a missing feature did **not** fire: `08-ia` "setup wizard not merged yet", `08e`/`08f` "only on
multi-tenant installations" and `08d` "no jobs in this lab run" all ran on desktop. No suite has a skipped test without a stated reason.
