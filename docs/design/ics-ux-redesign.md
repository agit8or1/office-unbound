# ICS console UX redesign (2026-11-29): audit, navigation mapping, design system, status

Owner brief 2026-11-29 "Major UI/UX simplification and modernization". Decisions: [ADR-0022](../adr/0022-console-navigation-and-overview.md).
Branch `ics-ux-redesign`. Screenshots: `docs/screenshots/ics-ux-redesign/` (real lab console, e2e test data, before = release 0.13.16).

## 1. Audit of the console before the change (release 0.13.16)

### Problems found
| Area | Problem |
|---|---|
| Sidebar | 30 entries always expanded (6 group titles, 24 links, 4 greyed "Planned" items); at 900 px height Monitoring and Administration sat below the fold and the sidebar scrolled. |
| Names | "Proxmox clusters" (connections and access) next to "Clusters" (inventory); "History" without context; "System", "Platform admins", "Network & domains". Jobs, approvals and activity showed raw identifiers (`deployment.change`). |
| Overview | 8 stat tiles, an incident card, a three-step getting-started card repeating the empty state, one "Apps" card per deployment with four app tiles each (does not scale past a handful of deployments), utilization charts, health matrix, a guest distribution card and a "Deployment activity" card with five sub-lists. Eight reads polled every 15 s. "Active deployments" meant "in progress". A success of an action cleared failures of the same action on any other target. |
| Jobs | A raw table: short UUID first, raw action identifier, created and finished timestamps, no filters, sort, search or paging; details in a side card with JSON only. |
| Search | None. The change wizard (`/changes/new`) was reachable only by typing its URL. |
| Theme | One toggle between light and dark; once used, "follow the system" was lost. |
| Audit log | No search. |

### Every screen, route and minimum role
Viewer unless stated. "Nav" = where it is reached after the change.

| Route | Page | Min role | Nav after the change |
|---|---|---|---|
| `/overview` | Overview | viewer | Overview |
| `/infrastructure/providers` (+ `/:id`, `/:id/access`, `/:id/permissions`, `/:id/credentials`, `/proxmox/connect`, `/proxmox/connect-token`, `/proxmox/connect-ssh`) | Infrastructure connections and their sub-pages | viewer (connect/access: admin; SSH: operator) | Infrastructure > Connections |
| `/infrastructure/clusters`, `/nodes`, `/vms`, `/containers`, `/storage`, `/networks` (+ `/:id`) | Inventory lists and details | viewer | Infrastructure > … |
| `/deployments`, `/deployments/:id` | Deployments, deployment details | viewer | Deployments > All deployments |
| `/deployments/new` | New deployment wizard | operator | Deployments > New deployment |
| `/deployments/history` | Deployment history | viewer | Deployments > Deployment history |
| `/changes/new` | Change an environment wizard | operator | Command palette "Update a deployment" (was unreachable) |
| `/jobs/:id?` | Jobs | viewer | Operations > Jobs |
| `/plans/:id?` (`/approvals` redirects) | Approvals | viewer | Operations > Approvals |
| `/maintenance` | Maintenance | viewer | Operations > Maintenance |
| `/releases` | Releases | viewer | Operations > Releases |
| `/monitoring/infrastructure` | Infrastructure health | viewer | Monitoring > Infrastructure health |
| `/checks/:id?` | Health checks | viewer | Monitoring > Health checks |
| `/utilization` | Utilization | viewer | Monitoring > Utilization |
| `/incidents/:id?` | Incidents | viewer | Monitoring > Incidents |
| `/tenants`, `/tenants/:id/:tab?` | Tenants | viewer | Administration > Tenants |
| `/administration/customers` | Customers and policies | admin | Administration > Tenants (active), palette |
| `/users/…` | Platform administrators (invitations, privileged access, roles, policies) | viewer route, admin menu | Administration > Platform administrators |
| `/endpoints` | Integrations | viewer | Administration > Integrations |
| `/images` | Images | admin menu | Administration > Images |
| `/settings/network` | Network and domains | admin | Administration > Network and domains |
| `/audit` | Audit log | approver | Administration > Audit log |
| `/system` | System settings | admin | Administration > System settings |
| `/inventory/:id?` | Inventory snapshots | viewer | Command palette |
| `/preview` | Plan preview | operator | Command palette |
| `/upcoming` | Upcoming features (new) | viewer | Sidebar foot, palette |
| `/setup`, `/setup/connection` | Redirect to the connect wizard / Manage access | admin | (redirects, unchanged) |
| `/login`, `/enroll` | Sign in, enrollment | none | (no shell) |

### Old to new navigation
| Before (always visible) | After |
|---|---|
| Overview | Overview |
| Infrastructure: Proxmox clusters, Clusters, Nodes, Virtual machines, Containers, Storage, Networks | Infrastructure (folds): **Connections**, Clusters, Nodes, Virtual machines, Containers, Storage, Networks |
| Deployments: Catalog (Planned), New deployment, All deployments, History | Deployments (folds): All deployments, New deployment, **Deployment history**; Catalog → Upcoming features |
| Operations: Jobs, Approvals, Maintenance, Changes (Planned), Releases | Operations (folds): Jobs, Approvals, Maintenance, Releases; Changes → Upcoming features |
| Monitoring: Infrastructure health, Health checks, Utilization, Incidents | Monitoring (folds): unchanged |
| Administration: Tenants, Platform admins, Integrations, Images, Audit log, Network & domains, System, Access policies (Planned), Configuration (Planned) | Administration (folds): Tenants, **Platform administrators**, Integrations, Images, **Network and domains**, Audit log, **System settings**; Access policies, Configuration → Upcoming features |
| (none) | Header: search (Ctrl/Cmd+K), theme menu (Match system, Light, Dark) |
| Footer "Signed in as …" | Removed (the header shows the user and role); footer: Upcoming features, Collapse sidebar, build |

## 2. Workflows reviewed
| Workflow | Path after the change | Interactions from anywhere |
|---|---|---|
| Connect a Proxmox cluster | Overview quick action / palette "Connect infrastructure" / Infrastructure > Connections > Connect | 1 (quick action) |
| Deploy Office Unbound | Overview quick action / Deployments > New deployment | 1 |
| Update a deployment | Deployment details, palette "Update a deployment" | 2 |
| Create or modify users of an organization | Overview deployment row > Manage users / Deployment details > People | 2 |
| Review infrastructure health | Overview "Infrastructure" card / Monitoring > Infrastructure health | 1 |
| Identify failed services | Overview "Needs attention" lists them by deployment | 0 |
| Approve a change | Overview attention item / Operations > Approvals (badge) | 1 |
| Review failed jobs | Overview "Failed jobs" link / Jobs > Failed | 1 |
| Configure domains and networks | Administration > Network and domains | 2 |
| Manage infrastructure access | Connections > Manage access | 2 |
| Review audit history | Administration > Audit log (now searchable) | 2 |
| Organization administration | Overview deployment row > Organization administration (portal `/admin`, its own sign-in) | 2 |
Approval, confirmation and plan-hash requirements are unchanged in every workflow.

## 3. Design system (console)
Tokens on `:root` in `ics/frontend/src/style.css`; colours shared with `blueprints/catalog/templates/brand/ou-brand.css`
(`tests/test_brand.py` keeps them equal and checks WCAG AA contrast in both themes).

| Token group | Values |
|---|---|
| Spacing | `--sp-1..6` = 4, 8, 12, 16, 24, 32 px |
| Type | page title 24 px, section title 17 px, body 14 px, table 13.5 px, secondary 12.5 px; Plex Sans, Plex Mono only for identifiers, logs and code |
| Radius | `--radius` 6 px, `--radius-sm` 4 px |
| Shell | `--side-w` 256 px (232 px below 1280), `--side-mini` 64 px, bar 56 px |
| Status | green ok, amber warning, red failed/critical/destructive, blue info/in progress, grey idle/unknown; every badge carries a word, never colour alone |
Components: `ui/` (Button, Card, DataTable, Drawer, EmptyState, Field, PageHeader, Segmented, Skeleton, StatCard, StatusBadge, Tabs,
TechText, Toggle) plus the new `CommandPalette`, `DeploymentList` and the shell in `App.vue`.

## 4. Status
| Phase | Status |
|---|---|
| 1 Audit and design | Done (this document, ADR-0022) |
| 2 Application shell | Implemented & tested (vitest `nav`, `prefs`, `search`; e2e `08d-shell`, `06`, `08`, `08c`) |
| 3 Overview and operations | Overview and Jobs implemented & tested (vitest `overview`, `jobs`; e2e `03`, `08`, `08d`); Approvals and Monitoring pages keep their existing layout with the new type scale and names |
| 4 Remaining administrative screens | Partly: names and type scale everywhere, audit search; a per-page layout pass is not done |
| 5 Search and usability | Command palette, recent pages, theme menu (Match system, Light, Dark), density (Comfortable, Compact), stored preferences: implemented & tested |
| 6 Ecosystem consistency | Not started: the portal already shares the tokens (ADR concept alignment); MSP Control Center, Organization Admin and Migration Center untouched |
| 7 Validation | e2e at desktop, tablet and mobile with axe (existing specs), plus 1280x720, 1366x768, 1920x1080 and 2560x1440 in `08d-shell` |
