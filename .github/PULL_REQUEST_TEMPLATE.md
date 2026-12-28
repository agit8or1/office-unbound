## What and why

## Evidence
<!-- Executed tests or lab results (a change is "working" only with executed evidence; skipped tests are not passing). -->

## Checklist
- [ ] Verified the full incoming commit range or the exact squash message using the [merge checks](https://github.com/agit8or1/office-unbound/blob/main/CONTRIBUTING.md#before-a-merge-commit)
- [ ] `Roadmap: <id>` trailer on each commit (or `Roadmap: none - <reason>`); `python3 scripts/render_roadmap.py && python3 scripts/dev_status.py` run
- [ ] No secrets in code, logs or tests; no disabled TLS verification; no new shell/command execution paths
- [ ] New third-party components listed in `docs/status/third-party-inventory.md` with their licence (ADR-0007: no paid licences or limits)
- [ ] Frontend changed: `cd ics/frontend && npm run build` and the rebuilt `ics/ics/static` committed
- [ ] Signed off (DCO): `git commit -s`
