import type { Role } from './api'
import type { IconName } from './ui/icons'

export interface NavItem {
  label: string; to?: string; icon: IconName; min?: Role; planned?: boolean; badge?: 'incidents' | 'approvals'; match?: string[]; ifPath?: string
  /** extra words the command palette matches (never shown) */
  keywords?: string
  /** one line for the Upcoming features page (planned items only) */
  note?: string
}
export interface NavSection { id: string; label: string; icon: IconName; to?: string; items: NavItem[] }
/** @deprecated kept for callers that still say "group"; a section is the same shape plus id/label/icon. */
export type NavGroup = NavSection

// Information architecture: ADR-0009 section 6 as revised by ADR-0022 (six primary destinations, two levels at most, planned items on the
// Upcoming features page instead of greyed-out entries in the navigation). Overview is the only section without children.
export const NAV: NavSection[] = [
  { id: 'overview', label: 'Overview', icon: 'dashboard', to: '/overview', items: [] },
  { id: 'infrastructure', label: 'Infrastructure', icon: 'server', items: [
    { label: 'Connections', to: '/infrastructure/providers', icon: 'plug', match: ['/infrastructure/providers'], keywords: 'proxmox clusters providers connect access' },
    { label: 'Clusters', to: '/infrastructure/clusters', icon: 'cluster' },
    { label: 'Nodes', to: '/infrastructure/nodes', icon: 'server', keywords: 'hosts' },
    { label: 'Virtual machines', to: '/infrastructure/vms', icon: 'vm', keywords: 'vms guests qemu' },
    { label: 'Containers', to: '/infrastructure/containers', icon: 'box', keywords: 'lxc guests' },
    { label: 'Storage', to: '/infrastructure/storage', icon: 'database', keywords: 'disks datastores' },
    { label: 'Networks', to: '/infrastructure/networks', icon: 'network', keywords: 'bridges vlans' },
    { label: 'Customer networks', to: '/infrastructure/customer-networks', icon: 'shield', keywords: 'isolation sdn vnet tenant firewall drift' },
  ] },
  { id: 'deployments', label: 'Deployments', icon: 'rocket', items: [
    { label: 'All deployments', to: '/deployments', icon: 'rocket', match: ['/deployments'], keywords: 'environments organizations' },
    { label: 'New deployment', to: '/deployments/new', icon: 'plus', min: 'operator', ifPath: '/deployments/new', keywords: 'deploy create wizard' },
    { label: 'Deployment history', to: '/deployments/history', icon: 'clock', keywords: 'removed destroyed past' },
    { label: 'Catalog', icon: 'book', planned: true, note: 'Browse the components and sizes a deployment can include before starting the wizard.' },
  ] },
  { id: 'operations', label: 'Operations', icon: 'flow', items: [
    { label: 'Jobs', to: '/jobs', icon: 'list', keywords: 'activity runs tasks' },
    { label: 'Approvals', to: '/plans', icon: 'shield', badge: 'approvals', keywords: 'plans review approve reject' },
    { label: 'Maintenance', to: '/maintenance', icon: 'calendar', keywords: 'windows silence' },
    { label: 'Releases', to: '/releases', icon: 'refresh', min: 'viewer', keywords: 'updates upgrade versions' },
    { label: 'Rollouts', to: '/rollouts', icon: 'rocket', keywords: 'patch rings canary staged update upgrade' },
    { label: 'Changes', icon: 'activity', planned: true, note: 'One timeline of every change made to a deployment, with its plan, approval and result.' },
  ] },
  { id: 'monitoring', label: 'Monitoring', icon: 'activity', items: [
    { label: 'Infrastructure health', to: '/monitoring/infrastructure', icon: 'server', keywords: 'health ha backups capacity' },
    { label: 'Health checks', to: '/checks', icon: 'check', keywords: 'probes monitors' },
    { label: 'Utilization', to: '/utilization', icon: 'activity', keywords: 'cpu memory metrics charts' },
    { label: 'Capacity', to: '/capacity', icon: 'database', keywords: 'forecast trend growth scaling storage full' },
    { label: 'Incidents', to: '/incidents', icon: 'bell', badge: 'incidents', keywords: 'alerts problems' },
  ] },
  { id: 'administration', label: 'Administration', icon: 'sliders', items: [
    { label: 'Tenants', to: '/tenants', icon: 'users', match: ['/tenants', '/administration/customers'], keywords: 'customers organizations msp' },
    { label: 'Platform administrators', to: '/users', icon: 'shield', min: 'admin', keywords: 'users roles invitations accounts admins' },
    { label: 'Integrations', to: '/endpoints', icon: 'plug', keywords: 'endpoints api proxmox servers' },
    { label: 'Images', to: '/images', icon: 'book', min: 'admin', keywords: 'templates cloud images' },
    { label: 'Network and domains', to: '/settings/network', icon: 'network', min: 'admin', keywords: 'dns certificates gateway' },
    { label: 'Audit log', to: '/audit', icon: 'file', min: 'approver', keywords: 'history events who' },
    { label: 'System settings', to: '/system', icon: 'gear', min: 'admin', keywords: 'version backups database services' },
    { label: 'Access policies', icon: 'shield', planned: true, min: 'admin', note: 'Rules for who may approve which changes, per tenant and per resource.' },
    { label: 'Configuration', icon: 'gear', planned: true, min: 'admin', note: 'Console settings that are edited today through the server configuration file.' },
  ] },
]

export function isActive(item: NavItem, path: string): boolean {
  if (!item.to) return false
  const bases = item.match ?? [item.to]
  if (item.to === '/deployments' && (path === '/deployments/new' || path === '/deployments/history')) return false
  return bases.some((b) => path === b || path.startsWith(b + '/'))
}

/** The section a path belongs to: its own item first, then the route's breadcrumb section (detail pages, wizards). */
export function sectionFor(path: string, routeSection?: string): string | undefined {
  for (const s of NAV) {
    if (s.to && (path === s.to || path.startsWith(s.to + '/'))) return s.id
    if (s.items.some((i) => isActive(i, path))) return s.id
  }
  return NAV.find((s) => s.label === routeSection)?.id
}

/** Navigation as the signed-in role sees it: role- and build-filtered, planned items left out (they live on the Upcoming page). */
export function visibleNav(can: (r: Role) => boolean, has: (p: string) => boolean = () => true): NavSection[] {
  return NAV.map((s) => ({ ...s, items: s.items.filter((i) => !i.planned && (!i.min || can(i.min)) && (!i.ifPath || has(i.ifPath))) }))
    .filter((s) => s.to || s.items.length)
}

/** Planned items with their section, for the Upcoming features page (role-filtered like the navigation). */
export function plannedItems(can: (r: Role) => boolean): { section: string; item: NavItem }[] {
  return NAV.flatMap((s) => s.items.filter((i) => i.planned && (!i.min || can(i.min))).map((item) => ({ section: s.label, item })))
}
