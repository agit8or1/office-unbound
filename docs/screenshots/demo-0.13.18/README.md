# Demo data: the portal dashboard with the calendar cards, 0.13.18 (2026-11-30)

**Every image here shows demo data.** The people, the company "Northstar Advisory Group" and all content are fictional
(`ics/ics/demo/org.py`). Real captures of the isolated demo deployment `northstar-demo` (demo.officeunbound.com, release 0.13.18,
deployment revision 5), not of `officeunbound8` or any customer deployment.

Captured as in [demo-0.13.16](../demo-0.13.16/README.md): Chromium headless at 1600x900, signed in through Keycloak as Marcus Oyelaran,
TLS verified against the demo deployment's CA, nothing injected, light and dark in one browser session.

| File | What it shows |
|---|---|
| `portal-home-*` | Today (next meeting, today's timeline) and Upcoming meetings read from his calendar by the groupware reader ([ADR-0023](../../adr/0023-portal-calendar-reader.md)); meeting invitations under Needs your attention |
