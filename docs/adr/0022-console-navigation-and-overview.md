# ADR-0022: Console navigation, command palette and overview: six sections, progressive disclosure

Status: **Accepted: IMPLEMENTED (branch `ics-ux-redesign`), awaiting owner review before merge**. Owner brief 2026-11-29 "Major UI/UX
simplification and modernization" (the console is too busy, too technical and hard to navigate). Revises ADR-0009 section 6 (console
information architecture and dashboard). Builds on ADR-0002 (security model: the server decides every permission), ADR-0021 (platform
administrators and tenants). Status words: ADR-0000.

## Decision

### Navigation (`ics/frontend/src/nav.ts`, `App.vue`)
- **Six primary destinations**, always visible: Overview, Infrastructure, Deployments, Operations, Monitoring, Administration. Two
  levels at most (section > page). Overview is a link; every other section is a button that folds its pages away.
- The current page's section opens by itself. One other section the administrator opens stays open, stored with the preferences;
  opening a different one closes it. So the sidebar never shows every submenu at once, and every page is at most **two interactions**
  from anywhere (open the section, pick the page). The e2e spec `08d-shell` walks all of them.
- **Icon-only mode** (Collapse sidebar, stored): 64 px rail, every icon named by `title` and `aria-label`; a section's pages open as a
  flyout beside the rail. Between 861 and 1100 px wide the rail is icon-only automatically; below 861 px the navigation is the
  existing off-canvas drawer.
- **Planned features leave the navigation.** ADR-0009 asked for planned items as greyed "Planned" entries; they crowded the menu and
  read as broken links. They are now listed once, labelled Planned, on **Upcoming features** (`/upcoming`, linked from the sidebar
  foot). ADR-0009's intent is kept: nothing planned is presented as working, and no link leads to an error.
- Role filtering is unchanged (`min` per item, the route's own `min`, and the server's checks). Frontend visibility is a convenience,
  never the security boundary.

### Terminology
| Before | After | Why |
|---|---|---|
| Proxmox clusters (`/infrastructure/providers`) | **Connections** (page "Infrastructure connections") | It manages the provider connections and their access; "Clusters" next to it is the discovered inventory. Distinct functions, kept apart. |
| Infrastructure health | Infrastructure health (unchanged; ADR brief proposed "Health") | Kept the page's own title so menu and page match. |
| History | Deployment history | Self-explanatory out of context (search, breadcrumbs). |
| Platform admins | Platform administrators | No abbreviations in navigation. |
| Network & domains | Network and domains | |
| System | System settings | |
| `deployment.change`, `directory.account.set`, … | Update deployment, Update user account, … (`actions.ts`) | Jobs, approvals, activity and search show what happened; the identifier stays in technical details, the audit log and tooltips. |

### Command palette (`components/CommandPalette.vue`, `search.ts`)
Header search button, Ctrl+K, Cmd+K. Searches pages and settings (role-filtered), actions (role- and build-filtered), recently
visited pages (stored per browser), and records: deployments, tenants, infrastructure connections, clusters, nodes, virtual machines,
containers, recent jobs, active incidents and pending approvals. Records come only from the **same scoped API reads the pages make**,
loaded when the palette opens and cached for a minute; a read the role may not make contributes nothing. No search index, no new
dependency, no new endpoint.

### Overview (`views/Overview.vue`, `overview.ts`)
- **Four summary cards**: Overall health, Infrastructure (nodes online, clusters, guests), Deployments (total; in progress and failed
  counted separately, never "active"), Needs attention. Other counts, utilization charts and the health matrix sit behind
  "Infrastructure details", which loads them only when opened (ADR-0009's charts and matrix are kept, not removed).
- **Needs attention** merges: console not ready, failed reads, active incidents, offline nodes, failed deployments, deployments with
  services down, unresolved failed jobs, checks that stopped reporting, pending approvals (one summarised line), active and upcoming
  maintenance. Sorted critical > warning > to review, newest first. Empty = one "All clear" line.
- Failed jobs: a later success clears a failure **only for the same action on the same target** (target from the plan parameters;
  unknown target = never merged). Failures stay in Jobs and the audit log.
- **Overall health is "Unknown", never "Healthy", when the health reads failed.**
- **Deployments** become a compact list (worst health first, eight shown, filter and "show all" beyond), each row with health, service
  summary, last check time (new `last_check_at` in `GET /dashboard/apps`; older than 15 minutes is marked stale), Portal and Manage;
  a row expands into apps, services and links (manage users, service health, recent activity, organization administration). The
  per-deployment app cards are gone from the default view.
- **Recent activity** (jobs and approval decisions in plain language) and **Quick actions** (role-filtered) sit beside them.
- Polling: health reads every 30 s, inventory and deployments every 60 s (was eight reads every 15 s).

### Jobs (`views/Jobs.vue`, `jobs.ts`)
Status views with counts (All, Running, Queued, Failed, Completed), search, action, target and time-range filters kept in the URL,
sortable columns, 25 per page, whole-row click, and a details drawer (`/jobs/<id>`, keeps the filters) with timeline (requested,
approved, queued, started, finished), plain-language error with the raw text behind "Technical details", result, action identifier,
copyable job ID, plan link and an audit search link (the audit log gained a search over its loaded window, `?q=`). No retry button: a
failed job is never re-run from here (a new plan is the only way, with its approval).

### Visual system (`style.css`)
Tokens for spacing, type sizes, sidebar widths; page titles 24 px, section titles 17 px, body 14 px, tables 13.5 px; radius 6/4 px.
Shared colour tokens stay those of `ou-brand.css` (`tests/test_brand.py`); the console's own tokens carry the shell.

## Consequences
- Bookmarks keep working: no route was removed or renamed (`/approvals`, `/setup`, `/setup/connection` redirects stay).
- The e2e IA spec checks built items in the navigation and planned items on the Upcoming page; specs that relied on every link being
  visible open the section first.
- A density preference (Comfortable, Compact) sits in the theme menu; it changes spacing only, never what a role may see or do.
- Not done in this change (tracked in `docs/design/ics-ux-redesign.md`): per-page layout pass over every remaining screen, MSP Control
  Center / Organization Admin / Migration Center alignment.
