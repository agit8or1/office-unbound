import { describe, expect, it } from 'vitest'
import { rank, recentHits, score, staticHits, type Hit } from './search'
import type { Role } from './api'

const RANK: Role[] = ['viewer', 'operator', 'approver', 'admin']
const as = (role: Role) => (r: Role) => RANK.indexOf(role) >= RANK.indexOf(r)
const titles = (h: Hit[]) => h.map((x) => x.title)

describe('command palette', () => {
  it('offers only pages and actions the role can open', () => {
    const viewer = titles(staticHits(as('viewer'), () => true))
    expect(viewer).not.toContain('Platform administrators')
    expect(viewer).not.toContain('Connect infrastructure')
    expect(viewer).not.toContain('New deployment')
    expect(viewer).not.toContain('Audit log')
    expect(viewer).toContain('Jobs')
    const admin = titles(staticHits(as('admin'), () => true))
    expect(admin).toEqual(expect.arrayContaining(['Platform administrators', 'Connect infrastructure', 'New deployment', 'Audit log', 'System settings']))
  })
  it('leaves out pages this build does not ship', () => {
    expect(titles(staticHits(as('admin'), (p) => p !== '/deployments/new'))).not.toContain('New deployment')
  })
  it('matches titles first, then keywords, and needs every word', () => {
    const vm: Hit = { kind: 'vm', title: 'mail-01', sub: 'running', to: '/infrastructure/vms/1', icon: 'vm' }
    const page: Hit = { kind: 'page', title: 'Virtual machines', to: '/infrastructure/vms', icon: 'vm', words: 'vms guests qemu' }
    expect(score(page, 'virt')).toBeGreaterThan(score(page, 'qemu'))
    expect(score(page, 'qemu')).toBeGreaterThan(0)
    expect(score(vm, 'mail running')).toBeGreaterThan(0)
    expect(score(vm, 'mail stopped')).toBe(0)
  })
  it('shows recent pages and actions without a query, records only once the user types', () => {
    const recs: Hit[] = [{ kind: 'deployment', title: 'acme', to: '/deployments/acme', icon: 'rocket' }]
    const all = [...recentHits([{ path: '/jobs', title: 'Jobs', at: 1 }, { path: '/overview', title: 'Overview', at: 0 }], '/overview'), ...staticHits(as('admin'), () => true), ...recs]
    const empty = rank(all, '')
    expect(empty[0]).toMatchObject({ kind: 'recent', title: 'Jobs' })
    expect(empty.some((h) => h.kind === 'deployment' || h.kind === 'page')).toBe(false)
    expect(rank(all, 'acme').map((h) => h.kind)).toEqual(['deployment'])
    expect(rank(all, 'jobs').every((h) => h.kind !== 'recent')).toBe(true)
  })
})
