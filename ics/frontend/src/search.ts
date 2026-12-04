// Command palette (Ctrl+K / Cmd+K): pages, actions and records the signed-in user can already open. Records come only from the same
// role- and tenant-scoped API reads the pages use, so the palette can never show something the server would not show on the page itself.
import type { Role } from './api'
import type { IconName } from './ui/icons'
import { visibleNav } from './nav'
import type { Recent } from './prefs'

/** Areas whose landing tab has a generic name ("Summary"): the palette shows the area name instead. */
const NAV_ROOT = new Set(['overview'])

export type Kind = 'page' | 'action' | 'recent' | 'deployment' | 'tenant' | 'connection' | 'cluster' | 'node' | 'vm' | 'container' | 'job' | 'incident' | 'approval'
export interface Hit { kind: Kind; title: string; sub?: string; to: string; icon: IconName; words?: string }

export const KIND_LABEL: Record<Kind, string> = {
  recent: 'Recently visited', action: 'Actions', page: 'Pages', deployment: 'Deployments', tenant: 'Tenants', connection: 'Infrastructure connections',
  cluster: 'Clusters', node: 'Nodes', vm: 'Virtual machines', container: 'Containers', job: 'Jobs', incident: 'Incidents', approval: 'Approvals',
}
const ORDER: Kind[] = ['recent', 'action', 'page', 'deployment', 'tenant', 'connection', 'cluster', 'node', 'vm', 'container', 'incident', 'approval', 'job']

/** Pages that are reachable but not in the navigation (they hang under another page). */
const EXTRA_PAGES: { title: string; to: string; icon: IconName; min?: Role; words?: string }[] = [
  { title: 'Inventory snapshots', to: '/inventory', icon: 'list', words: 'discovery raw inventory' },
  { title: 'Plan preview', to: '/preview', icon: 'file', min: 'operator', words: 'dry run' },
  { title: 'Customers and policies', to: '/administration/customers', icon: 'users', min: 'admin', words: 'tenants scopes' },
  { title: 'Upcoming features', to: '/upcoming', icon: 'sparkle', words: 'planned roadmap' },
]

const ACTIONS: { title: string; to: string; icon: IconName; min?: Role; ifPath?: string; words?: string }[] = [
  { title: 'New deployment', to: '/deployments/new', icon: 'plus', min: 'operator', ifPath: '/deployments/new', words: 'deploy create' },
  { title: 'Update a deployment', to: '/changes/new', icon: 'refresh', min: 'operator', ifPath: '/changes/new', words: 'change resize add components environment' },
  { title: 'Connect infrastructure', to: '/infrastructure/providers/proxmox/connect', icon: 'plug', min: 'admin', words: 'proxmox cluster add' },
  { title: 'Review approvals', to: '/plans', icon: 'shield', words: 'approve plans' },
  { title: 'View incidents', to: '/incidents', icon: 'bell', words: 'alerts' },
  { title: 'Manage tenants', to: '/tenants', icon: 'users', words: 'customers' },
  { title: 'Invite a platform administrator', to: '/users/invitations', icon: 'users', min: 'admin', words: 'user add' },
]

export function staticHits(can: (r: Role) => boolean, has: (p: string) => boolean): Hit[] {
  const pages: Hit[] = visibleNav(can, has).flatMap((s) =>
    !s.items.length ? [{ kind: 'page' as const, title: s.label, to: s.to!, icon: s.icon, words: s.keywords }]
      // a tabbed area: every tab is a page; the area's own landing tab (e.g. Overview > Summary) is titled after the area
      : s.items.map((i) => ({ kind: 'page' as const, title: i.to === s.to && NAV_ROOT.has(s.id) ? s.label : i.label, sub: s.label, to: i.to!, icon: i.icon, words: i.keywords })))
  const extra: Hit[] = EXTRA_PAGES.filter((p) => !p.min || can(p.min)).map((p) => ({ kind: 'page', title: p.title, to: p.to, icon: p.icon, words: p.words }))
  const acts: Hit[] = ACTIONS.filter((a) => (!a.min || can(a.min)) && (!a.ifPath || has(a.ifPath))).map((a) => ({ kind: 'action', title: a.title, to: a.to, icon: a.icon, words: a.words }))
  return [...acts, ...pages, ...extra]
}

export function recentHits(recent: Recent[], current: string): Hit[] {
  return recent.filter((r) => r.path !== current).slice(0, 5).map((r) => ({ kind: 'recent', title: r.title, sub: r.path, to: r.path, icon: 'clock' }))
}

/** Score: 0 = no match. Prefix of the title beats a word start beats anywhere; every query word must match somewhere. */
export function score(h: Hit, q: string): number {
  const query = q.trim().toLowerCase()
  if (!query) return 1
  const title = h.title.toLowerCase(), hay = `${title} ${(h.sub ?? '').toLowerCase()} ${(h.words ?? '').toLowerCase()} ${KIND_LABEL[h.kind].toLowerCase()}`
  let s = 0
  for (const w of query.split(/\s+/)) {
    if (title.startsWith(w)) s += 30
    else if (new RegExp(`\\b${w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`).test(title)) s += 20
    else if (title.includes(w)) s += 12
    else if (hay.includes(w)) s += 5
    else return 0
  }
  return s
}

/** Ranked hits, grouped in a fixed kind order, at most `per` per kind (records) and 8 pages/actions. Recent entries only without a query. */
export function rank(hits: Hit[], q: string, per = 5): Hit[] {
  const query = q.trim()
  const scored = hits.filter((h) => (query ? h.kind !== 'recent' : true)).map((h) => ({ h, s: score(h, query) })).filter((x) => x.s > 0)
  const out: Hit[] = []
  for (const k of ORDER) {
    const group = scored.filter((x) => x.h.kind === k).sort((a, b) => b.s - a.s || a.h.title.localeCompare(b.h.title))
    if (!query && !['recent', 'action', 'page'].includes(k)) continue   // records only once the user types
    if (!query && k === 'page') continue                              // without a query: recent + actions only
    out.push(...group.slice(0, k === 'page' || k === 'action' ? 8 : per).map((x) => x.h))
  }
  return out
}
