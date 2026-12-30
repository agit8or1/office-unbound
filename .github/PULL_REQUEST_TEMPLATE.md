## What and why

## Security contract (new or changed behaviour; write "n/a" with the reason where it does not apply)
<!-- docs/status/secure-development-directive.md "Feature contract". AI-generated changes are untrusted until reviewed and tested. -->
- Authorization: who may do this (role, customer/tenant scope); what an anonymous or out-of-scope caller gets
- Input contract: server-side schema, bounds and canonical forms; what is rejected
- Side effects: typed action / approval / job / audit event; what a refused request leaves unchanged
- Failure behaviour: error returned, partial state, retry and rollback
- Secrets: where they are stored and how they stay out of logs, URLs, the browser and evidence
- Tests: positive, negative and boundary cases (name the test files)

## Evidence
<!-- Executed tests or lab results (a change is "working" only with executed evidence; skipped tests are not passing). -->

## Checklist
- [ ] Verified the full incoming commit range or the exact squash message using the [merge checks](https://github.com/agit8or1/office-unbound/blob/main/CONTRIBUTING.md#before-a-merge-commit)
- [ ] `Roadmap: <id>` trailer on each commit (or `Roadmap: none - <reason>`); `python3 scripts/render_roadmap.py && python3 scripts/dev_status.py` run
- [ ] No secrets in code, logs or tests; no disabled TLS verification; no new shell/command execution paths (`ics/tests/test_execution_contract.py`), no new public route (`ics/tests/test_route_access.py`)
- [ ] New third-party components listed in `docs/status/third-party-inventory.md` with their licence (ADR-0007: no paid licences or limits)
- [ ] Frontend changed: `cd ics/frontend && npm run build` and the rebuilt `ics/ics/static` committed
- [ ] Signed off (DCO): `git commit -s`
