import { describe, expect, it } from 'vitest'
import { NAV } from './nav'
import { routes } from './routes'

// Owner report 2026-11-19: "'system' appears twice in the menu" (a merge had added a second, ungated System entry and route).
describe('navigation has no duplicates', () => {
  it('each menu target and label appears once', () => {
    const items = NAV.flatMap((g) => g.items)
    const targets = items.filter((i) => i.to).map((i) => i.to)
    expect(targets.filter((t, i) => targets.indexOf(t) !== i)).toEqual([])
    const labels = items.map((i) => i.label)
    expect(labels.filter((l, i) => labels.indexOf(l) !== i)).toEqual([])
  })
  it('each route name and path is defined once', () => {
    const names = routes.map((r) => r.name).filter(Boolean)
    expect(names.filter((n, i) => names.indexOf(n) !== i)).toEqual([])
    const paths = routes.map((r) => r.path)
    expect(paths.filter((p, i) => paths.indexOf(p) !== i)).toEqual([])
  })
  it('System is admin-only in the menu and the route (the API requires admin)', () => {
    expect(NAV.flatMap((g) => g.items).find((i) => i.to === '/system')?.min).toBe('admin')
    expect(routes.find((r) => r.path === '/system')?.meta?.min).toBe('admin')
  })
})

import { isActive, plannedItems, sectionFor, tabsFor, visibleNav } from './nav'
import { rank, staticHits } from './search'
import type { Role } from './api'

const RANK: Role[] = ['viewer', 'operator', 'approver', 'admin']
const as = (role: Role) => (r: Role) => RANK.indexOf(role) >= RANK.indexOf(r)
/** sidebar entries that claim a path directly (a single-page entry or one of an area's tabs) */
const claims = (p: string) => NAV.filter((s) => (s.items.length ? s.items.some((i) => isActive(i, p)) : isActive(s, p))).map((s) => s.id)

// Every page the sidebar linked to before the simplification (0.13.40): each must stay reachable through exactly one sidebar entry.
const PREVIOUS = ['/audit', '/capacity', '/checks', '/deployments', '/deployments/history', '/deployments/new', '/endpoints', '/images', '/incidents',
  '/infrastructure/clusters', '/infrastructure/containers', '/infrastructure/customer-networks', '/infrastructure/networks', '/infrastructure/nodes',
  '/infrastructure/providers', '/infrastructure/storage', '/infrastructure/vms', '/jobs', '/maintenance', '/monitoring/infrastructure', '/overview', '/plans',
  '/releases', '/rollouts', '/settings/network', '/system', '/tenants', '/users', '/utilization']

// Owner 2026-12-04: "console menu is way too big ... THIS NEEDS TO BE SIMPLE": six sidebar entries, no sub-items, the rest are tabs.
describe('simple navigation (six sidebar entries)', () => {
  it('has exactly the six sidebar entries, in order', () => {
    expect(NAV.map((s) => s.label)).toEqual(['Overview', 'Tenants', 'Deploy', 'Approvals', 'Infrastructure', 'Settings'])
    expect(visibleNav(as('admin')).map((s) => s.label)).toEqual(['Overview', 'Tenants', 'Deploy', 'Approvals', 'Infrastructure', 'Settings'])
  })
  it('never nests deeper than entry > tab, and every tab is a real page', () => {
    for (const s of NAV) for (const i of s.items) { expect(Object.keys(i)).not.toContain('items'); expect(i.to).toBeTruthy(); expect(i.planned).toBeFalsy() }
  })
  it('groups the pages as agreed', () => {
    const tabs = (id: string) => NAV.find((s) => s.id === id)!.items.map((i) => i.label)
    expect(tabs('overview')).toEqual(['Summary', 'Incidents', 'Health checks', 'Utilization', 'Capacity', 'Infrastructure health'])
    expect(tabs('tenants')).toEqual(['Tenants', 'All deployments', 'Deployment history'])
    expect(tabs('deploy')).toEqual([])
    expect(tabs('approvals')).toEqual([])
    expect(tabs('infrastructure')).toEqual(['Connections', 'Clusters', 'Nodes', 'Virtual machines', 'Containers', 'Storage', 'Networks', 'Customer networks', 'Images', 'Integrations'])
    expect(tabs('settings')).toEqual(['Platform administrators', 'Network and domains', 'Releases', 'Rollouts', 'Maintenance', 'Jobs', 'Audit log', 'System settings'])
  })
  it('maps every previous sidebar page to exactly one sidebar entry', () => {
    for (const p of PREVIOUS) expect([p, claims(p).length]).toEqual([p, 1])
    expect(claims('/deployments/new')).toEqual(['deploy'])
    expect(claims('/incidents')).toEqual(['overview'])
    expect(claims('/rollouts')).toEqual(['settings'])
  })
  it('places every console route (detail pages and wizards included) under one sidebar entry', () => {
    const concrete = (p: string) => p.replace(/\/:[^/]+\(\.\*\)\*$/, '').replace(/\/:[^/]+\?/g, '').replace(/:[^/]+/g, 'x')
    const pages = routes.filter((r) => !('redirect' in r && r.redirect) && !r.meta?.bare && r.meta?.title !== 'Not found' && r.path !== '/upcoming')
    const lost = pages.map((r) => [r.path, sectionFor(concrete(r.path), r.meta?.section)]).filter(([, id]) => !id)
    expect(lost).toEqual([])
    for (const r of pages) expect([r.path, claims(concrete(r.path)).length <= 1]).toEqual([r.path, true])
  })
  it('keeps planned items out of the navigation and lists them for the Upcoming page', () => {
    for (const s of visibleNav(as('admin'))) expect(s.items.some((i) => i.planned)).toBe(false)
    expect(plannedItems(as('admin')).map((p) => p.item.label).sort()).toEqual(['Access policies', 'Catalog', 'Changes', 'Configuration'])
    expect(plannedItems(as('viewer')).map((p) => p.item.label).sort()).toEqual(['Catalog', 'Changes'])
  })
  it('names provider connections and inventory clusters differently', () => {
    const infra = NAV.find((s) => s.id === 'infrastructure')!.items
    expect(infra.find((i) => i.to === '/infrastructure/providers')?.label).toBe('Connections')
    expect(infra.find((i) => i.to === '/infrastructure/clusters')?.label).toBe('Clusters')
  })
  it('hides tabs and entries from roles that cannot open them (the server enforces the same)', () => {
    const labels = (r: Role) => visibleNav(as(r)).flatMap((s) => s.items.map((i) => i.label))
    const entries = (r: Role) => visibleNav(as(r)).map((s) => s.label)
    expect(labels('viewer')).not.toContain('Platform administrators')
    expect(labels('viewer')).not.toContain('Audit log')
    expect(labels('viewer')).not.toContain('System settings')
    expect(labels('viewer')).not.toContain('Images')
    expect(entries('viewer')).not.toContain('Deploy')
    expect(entries('operator')).toContain('Deploy')
    expect(labels('approver')).toContain('Audit log')
    expect(labels('admin')).toEqual(expect.arrayContaining(['Platform administrators', 'Audit log', 'System settings', 'Images', 'Network and domains']))
    expect(tabsFor('/releases', as('viewer')).tabs.map((t) => t.label)).toEqual(['Releases', 'Rollouts', 'Maintenance', 'Jobs'])
    expect(tabsFor('/releases', as('admin')).tabs).toHaveLength(8)
  })
  it('links a tabbed entry to its first tab the role can see, and drops an entry whose tabs are all hidden', () => {
    expect(visibleNav(as('viewer')).find((s) => s.id === 'settings')?.to).toBe('/releases')
    expect(visibleNav(as('admin')).find((s) => s.id === 'settings')?.to).toBe('/users')
    expect(visibleNav(as('admin')).find((s) => s.id === 'infrastructure')?.to).toBe('/infrastructure/providers')
    expect(visibleNav(as('admin')).find((s) => s.id === 'overview')?.to).toBe('/overview')
    expect(visibleNav(as('admin'), (p) => p !== '/deployments/new').map((s) => s.id)).not.toContain('deploy')
    // a role that may open nothing role-gated: Settings keeps its ungated tabs; an entry left with no tab disappears
    const none = () => false
    expect(visibleNav(none).find((s) => s.id === 'settings')?.items.map((i) => i.label)).toEqual(['Rollouts', 'Maintenance', 'Jobs'])
    expect(visibleNav(none).map((s) => s.id)).not.toContain('deploy')
  })
  it('highlights the right entry for detail pages and wizards', () => {
    expect(sectionFor('/overview')).toBe('overview')
    expect(sectionFor('/incidents/5')).toBe('overview')
    expect(sectionFor('/monitoring/infrastructure')).toBe('overview')
    expect(sectionFor('/infrastructure/vms/abc')).toBe('infrastructure')
    expect(sectionFor('/infrastructure/providers/x/access')).toBe('infrastructure')
    expect(sectionFor('/images')).toBe('infrastructure')
    expect(sectionFor('/inventory/7')).toBe('infrastructure')
    expect(sectionFor('/deployments/history')).toBe('tenants')
    expect(sectionFor('/deployments/acme')).toBe('tenants')
    expect(sectionFor('/changes/new', 'Deployments')).toBe('tenants')
    expect(sectionFor('/tenants/t1/users')).toBe('tenants')
    expect(sectionFor('/administration/customers')).toBe('tenants')
    expect(sectionFor('/deployments/new')).toBe('deploy')
    expect(sectionFor('/plans/9')).toBe('approvals')
    expect(sectionFor('/approvals')).toBe('approvals')
    expect(sectionFor('/jobs/123')).toBe('settings')
    expect(sectionFor('/users/invitations')).toBe('settings')
    expect(sectionFor('/upcoming')).toBeUndefined()
  })
  it('marks exactly one tab active for the deployment pages', () => {
    const dep = NAV.find((s) => s.id === 'tenants')!.items
    for (const p of ['/deployments', '/deployments/history', '/deployments/acme']) expect(dep.filter((i) => isActive(i, p)).length).toBe(1)
    expect(dep.filter((i) => isActive(i, '/deployments/new')).length).toBe(0)
  })
  it('keeps every page reachable: each list route is in the navigation or the command palette', () => {
    const reach = new Set(staticHits(() => true, () => true).map((h) => h.to))
    const lists = routes.filter((r) => !('redirect' in r && r.redirect) && !r.meta?.bare && !r.path.includes(':') && r.path !== '/' && r.meta?.title !== 'Not found')
      .filter((r) => !r.meta?.parent)              // wizards and sub-pages are reached from their list page
    const missing = lists.map((r) => r.path).filter((p) => !reach.has(p) && !/^\/(setup|deployments\/[a-z-]+\/)/.test(p))
    expect(missing).toEqual([])
  })
  it('the command palette still finds every page by name or keyword', () => {
    const hits = staticHits(as('admin'), () => true)
    for (const [q, to] of [['rollouts', '/rollouts'], ['audit', '/audit'], ['capacity', '/capacity'], ['overview', '/overview'], ['approvals', '/plans'],
      ['deploy', '/deployments/new'], ['incidents', '/incidents'], ['monitoring', '/checks'], ['jobs', '/jobs'], ['customer networks', '/infrastructure/customer-networks']] as const)
      expect([q, rank(hits, q).some((h) => h.to === to)]).toEqual([q, true])
    for (const p of PREVIOUS) expect([p, hits.some((h) => h.to === p)]).toEqual([p, true])
  })
})
