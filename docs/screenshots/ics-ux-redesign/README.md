# ICS console redesign (ADR-0022): before and after

**Lab data, not a live deployment.** Both sets are real captures of the console running against the e2e lab backend (database
`ics_test_h`, seeded e2e test data: `e2e-boot`, `e2e-listener-down`, the pending approvals). No image is mocked or retouched.

- **before/**: release 0.13.16 (dfc1364), captured by the e2e suite (gate 0151).
- **after/**: branch `ics-ux-redesign` at d83ada8, captured by the e2e suite during gate 0153 (all checks green).
- Viewports: desktop 1440x900, tablet 1024x768 (icon-only rail), mobile 400x860 (navigation drawer). After only: `overview-1280x720`,
  `overview-2560x1440`, `nav-expanded`, `nav-collapsed`, `command-palette`, `jobs`, `job-details`.

| Screen | Before | After |
|---|---|---|
| Overview | 8 tiles, incident card, three-step setup card, apps cards per deployment | 4 cards, one Needs attention list, compact deployment list, quick actions, recent activity |
| Navigation | 30 entries always open, planned items greyed in the menu | 6 sections that fold, icon-only rail, planned items on Upcoming features |
| Approvals (`plans`) | raw action identifiers | plain action names, identifier in details |
| Jobs | raw table | views, filters, sort, paging, details drawer (no before image: the 0.13.16 suite did not capture Jobs) |
| Platform administrators (`users`), Nodes | unchanged content | new shell, names and type scale |
