# Security policy

Office Unbound is **beta software**. Only the latest release receives security fixes; there are no long-term supported releases yet. Open findings and their state are in [docs/status/SECURITY-REMEDIATION.md](docs/status/SECURITY-REMEDIATION.md).

## Supported versions
| Version | Security fixes |
|---|---|
| latest 0.x beta release | yes |
| older releases | no: upgrade to the latest release |

## Reporting a vulnerability
Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository (https://github.com/agit8or1/office-unbound/security/advisories/new).

Do not open public issues for security problems. Include affected component/commit, reproduction steps and impact. We aim to acknowledge reports within 5 business days.

## Scope
- Office Unbound's own code: `ics/` (control server, console, node agent), `blueprints/` (deployment, backup/restore, build recipes).
- Vulnerabilities in upstream components (gromox/grommunio, Collabora Online, OpenCloud, Keycloak, OpenLDAP, …) should go to their upstream projects; tell us too if Office Unbound's integration makes them exploitable.

## Our own reviews
Independent security reviews and their remediation status are published in `docs/status/security-review-*.md`. Open findings are listed there — we do not hide them.

## How reports are handled
We acknowledge a report, reproduce it, rate its severity (exposure, affected versions, impact) and agree a disclosure date with the
reporter. Fixes ship in a release; the advisory is published once the fix is available. Fix details are not published before then.

## Security & Code Quality
How the project finds and prevents vulnerabilities (automated analysis, dependency and CVE monitoring, secret scanning, regression
tests, reviews): [README: Security & Code Quality](README.md#security--code-quality), [docs/TESTING.md](docs/TESTING.md) and
[docs/ENGINEERING-STANDARDS.md](docs/ENGINEERING-STANDARDS.md). No independent certification or penetration test is claimed.
