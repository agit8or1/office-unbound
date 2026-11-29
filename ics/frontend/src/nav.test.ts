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

import { isActive, plannedItems, sectionFor, visibleNav } from './nav'
import { routes as allRoutes } from './routes'
import { staticHits } from './search'
import type { Role } from './api'

const RANK: Role[] = ['viewer', 'operator', 'approver', 'admin']
const as = (role: Role) => (r: Role) => RANK.indexOf(role) >= RANK.indexOf(r)

// ADR-0022: six primary destinations, two levels at most, planned items off the navigation, every page still reachable.
describe('ADR-0022 navigation', () => {
  it('has exactly the six primary destinations, in order', () => {
    expect(NAV.map((s) => s.label)).toEqual(['Overview', 'Infrastructure', 'Deployments', 'Operations', 'Monitoring', 'Administration'])
  })
  it('never nests deeper than section > page', () => {
    for (const s of NAV) for (const i of s.items) expect(Object.keys(i)).not.toContain('items')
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
  it('hides role-gated pages from roles that cannot open them (the server enforces the same)', () => {
    const labels = (r: Role) => visibleNav(as(r)).flatMap((s) => s.items.map((i) => i.label))
    expect(labels('viewer')).not.toContain('Platform administrators')
    expect(labels('viewer')).not.toContain('Audit log')
    expect(labels('viewer')).not.toContain('System settings')
    expect(labels('viewer')).not.toContain('New deployment')
    expect(labels('approver')).toContain('Audit log')
    expect(labels('admin')).toEqual(expect.arrayContaining(['Platform administrators', 'Audit log', 'System settings', 'Images', 'Network and domains']))
  })
  it('opens the section of the current page, including detail pages and wizards', () => {
    expect(sectionFor('/overview')).toBe('overview')
    expect(sectionFor('/infrastructure/vms/abc')).toBe('infrastructure')
    expect(sectionFor('/infrastructure/providers/x/access')).toBe('infrastructure')
    expect(sectionFor('/deployments/history')).toBe('deployments')
    expect(sectionFor('/jobs/123')).toBe('operations')
    expect(sectionFor('/administration/customers')).toBe('administration')
    expect(sectionFor('/deployments/acme/change', 'Deployments')).toBe('deployments')
    expect(sectionFor('/upcoming')).toBeUndefined()
  })
  it('marks exactly one item active for the deployment pages', () => {
    const dep = NAV.find((s) => s.id === 'deployments')!.items.filter((i) => i.to)
    for (const p of ['/deployments', '/deployments/new', '/deployments/history', '/deployments/acme']) expect(dep.filter((i) => isActive(i, p)).length).toBe(1)
  })
  it('keeps every page reachable: each list route is in the navigation or the command palette', () => {
    const reach = new Set(staticHits(() => true, () => true).map((h) => h.to))
    const lists = allRoutes.filter((r) => !('redirect' in r && r.redirect) && !r.meta?.bare && !r.path.includes(':') && r.path !== '/' && r.meta?.title !== 'Not found')
      .filter((r) => !r.meta?.parent)              // wizards and sub-pages are reached from their list page
    const missing = lists.map((r) => r.path).filter((p) => !reach.has(p) && !/^\/(setup|deployments\/[a-z-]+\/)/.test(p))
    expect(missing).toEqual([])
  })
})
