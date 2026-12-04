import type { Role } from './api'
import type { IconName } from './ui/icons'

/** One page of a section: shown as a tab in the section's tab strip (never as a sidebar sub-item). */
export interface NavItem {
  label: string; to?: string; icon: IconName; min?: Role; planned?: boolean; badge?: 'incidents' | 'approvals'; match?: string[]; ifPath?: string
  /** paths under `match`/`to` that belong to another tab or section */
  except?: string[]
  /** extra words the command palette matches (never shown) */
  keywords?: string
  /** one line for the Upcoming features page (planned items only) */
  note?: string
}
/**
 * A sidebar entry. With `items` it is a tabbed area: the sidebar links to its first visible tab and every page of the area shows the
 * tab strip. Without `items` it is a single page (`to`, plus `match` for its sub-pages).
 */
export interface NavSection {
  id: string; label: string; icon: IconName; to?: string; items: NavItem[]
  min?: Role; ifPath?: string; match?: string[]; except?: string[]; badge?: 'incidents' | 'approvals'; keywords?: string
}
/** @deprecated kept for callers that still say "group"; a section is the same shape plus id/label/icon. */
export type NavGroup = NavSection

// Owner 2026-12-04: "console menu is way too big ... THIS NEEDS TO BE SIMPLE". Six sidebar entries and no sub-items in the sidebar; the
// pages of an area are tabs at the top of each page of that area. Every route is unchanged; only the navigation around it moved.
export const NAV: NavSection[] = [
  { id: 'overview', label: 'Overview', icon: 'dashboard', to: '/overview', badge: 'incidents', items: [
    { label: 'Summary', to: '/overview', icon: 'dashboard', keywords: 'overview dashboard home what needs you' },
    { label: 'Incidents', to: '/incidents', icon: 'bell', badge: 'incidents', keywords: 'alerts problems' },
    { label: 'Health checks', to: '/checks', icon: 'check', keywords: 'probes monitors monitoring' },
    { label: 'Utilization', to: '/utilization', icon: 'activity', keywords: 'cpu memory metrics charts monitoring' },
    { label: 'Capacity', to: '/capacity', icon: 'database', keywords: 'forecast trend growth scaling storage full' },
    { label: 'Infrastructure health', to: '/monitoring/infrastructure', icon: 'server', keywords: 'health ha backups capacity monitoring' },
  ] },
  { id: 'tenants', label: 'Tenants', icon: 'users', to: '/tenants', items: [
    { label: 'Tenants', to: '/tenants', icon: 'users', match: ['/tenants', '/tenant-view', '/administration/customers'], keywords: 'customers organizations msp people' },
    { label: 'All deployments', to: '/deployments', icon: 'rocket', match: ['/deployments', '/changes'], except: ['/deployments/new', '/deployments/history'],
      keywords: 'deployments environments organizations' },
    { label: 'Deployment history', to: '/deployments/history', icon: 'clock', keywords: 'removed destroyed past' },
  ] },
  { id: 'deploy', label: 'Deploy', icon: 'plus', to: '/deployments/new', min: 'operator', ifPath: '/deployments/new', items: [], keywords: 'new deployment deploy create wizard' },
  { id: 'approvals', label: 'Approvals', icon: 'shield', to: '/plans', match: ['/plans', '/approvals', '/preview'], badge: 'approvals', items: [],
    keywords: 'plans review approve reject' },
  { id: 'infrastructure', label: 'Infrastructure', icon: 'server', items: [
    { label: 'Connections', to: '/infrastructure/providers', icon: 'plug', keywords: 'proxmox clusters providers connect access' },
    { label: 'Clusters', to: '/infrastructure/clusters', icon: 'cluster' },
    { label: 'Nodes', to: '/infrastructure/nodes', icon: 'server', keywords: 'hosts' },
    { label: 'Virtual machines', to: '/infrastructure/vms', icon: 'vm', keywords: 'vms guests qemu' },
    { label: 'Containers', to: '/infrastructure/containers', icon: 'box', keywords: 'lxc guests' },
    { label: 'Storage', to: '/infrastructure/storage', icon: 'database', keywords: 'disks datastores' },
    { label: 'Networks', to: '/infrastructure/networks', icon: 'network', keywords: 'bridges vlans' },
    { label: 'Customer networks', to: '/infrastructure/customer-networks', icon: 'shield', keywords: 'isolation sdn vnet tenant firewall drift' },
    { label: 'Images', to: '/images', icon: 'book', min: 'admin', keywords: 'templates cloud images' },
    { label: 'Integrations', to: '/endpoints', icon: 'plug', match: ['/endpoints', '/inventory'], keywords: 'endpoints api proxmox servers inventory' },
  ] },
  { id: 'settings', label: 'Settings', icon: 'gear', items: [
    { label: 'Platform administrators', to: '/users', icon: 'shield', min: 'admin', keywords: 'users roles invitations accounts admins' },
    { label: 'Network and domains', to: '/settings/network', icon: 'network', min: 'admin', keywords: 'dns certificates gateway' },
    { label: 'Releases', to: '/releases', icon: 'refresh', min: 'viewer', keywords: 'updates upgrade versions' },
    { label: 'Rollouts', to: '/rollouts', icon: 'rocket', keywords: 'patch rings canary staged update upgrade' },
    { label: 'Maintenance', to: '/maintenance', icon: 'calendar', keywords: 'windows silence' },
    { label: 'Jobs', to: '/jobs', icon: 'list', keywords: 'activity runs tasks operations' },
    { label: 'Audit log', to: '/audit', icon: 'file', min: 'approver', keywords: 'history events who' },
    { label: 'System settings', to: '/system', icon: 'gear', min: 'admin', keywords: 'version backups database services administration' },
  ] },
]

/** Planned features: listed once on the Upcoming features page, never in the navigation. `section` is where each will appear. */
export const PLANNED: { section: string; item: NavItem }[] = [
  { section: 'Deploy', item: { label: 'Catalog', icon: 'book', planned: true, note: 'Browse the components and sizes a deployment can include before starting the wizard.' } },
  { section: 'Tenants', item: { label: 'Changes', icon: 'activity', planned: true, note: 'One timeline of every change made to a deployment, with its plan, approval and result.' } },
  { section: 'Settings', item: { label: 'Access policies', icon: 'shield', planned: true, min: 'admin', note: 'Rules for who may approve which changes, per tenant and per resource.' } },
  { section: 'Settings', item: { label: 'Configuration', icon: 'gear', planned: true, min: 'admin', note: 'Console settings that are edited today through the server configuration file.' } },
]

const under = (path: string, bases: string[]) => bases.some((b) => path === b || path.startsWith(b + '/'))

/** Whether a tab (or a single-page section) is the current page: its own path or one of its `match` prefixes, minus `except`. */
export function isActive(item: { to?: string; match?: string[]; except?: string[] }, path: string): boolean {
  if (!item.to) return false
  if (item.except && under(path, item.except)) return false
  return under(path, item.match ?? [item.to])
}

/** Fallback for pages no tab claims (wizards, sub-pages): the route's breadcrumb section mapped to a sidebar entry. */
const META_SECTION: Record<string, string> = {
  Overview: 'overview', Monitoring: 'overview', Infrastructure: 'infrastructure', Deployments: 'tenants', Tenants: 'tenants',
  Operations: 'settings', Administration: 'settings', Settings: 'settings', Approvals: 'approvals', Deploy: 'deploy',
}

/** The sidebar entry a path belongs to: a single-page section or a tab first, then the route's breadcrumb section. */
export function sectionFor(path: string, routeSection?: string): string | undefined {
  for (const s of NAV) {
    if (!s.items.length && isActive(s, path)) return s.id
    if (s.items.some((i) => isActive(i, path))) return s.id
  }
  return routeSection ? META_SECTION[routeSection] : undefined
}

/** Navigation as the signed-in role sees it: tabs role- and build-filtered; a tabbed section with no visible tab is left out, and its
 *  sidebar link goes to its first visible tab. */
export function visibleNav(can: (r: Role) => boolean, has: (p: string) => boolean = () => true): NavSection[] {
  const ok = (x: { min?: Role; ifPath?: string; planned?: boolean }) => !x.planned && (!x.min || can(x.min)) && (!x.ifPath || has(x.ifPath))
  return NAV.filter(ok).map((s) => {
    const items = s.items.filter(ok)
    return { ...s, items, to: s.items.length ? (s.to && items.some((i) => i.to === s.to) ? s.to : items[0]?.to) : s.to }
  }).filter((s) => !!s.to)
}

/** The tab strip for a path: the visible tabs of its section (empty for single-page sections). */
export function tabsFor(path: string, can: (r: Role) => boolean, has: (p: string) => boolean = () => true, routeSection?: string): { section?: NavSection; tabs: NavItem[] } {
  const id = sectionFor(path, routeSection)
  const section = visibleNav(can, has).find((s) => s.id === id)
  return { section, tabs: section?.items ?? [] }
}

/** Planned items with their section, for the Upcoming features page (role-filtered like the navigation). */
export function plannedItems(can: (r: Role) => boolean): { section: string; item: NavItem }[] {
  return PLANNED.filter((p) => !p.item.min || can(p.item.min))
}
