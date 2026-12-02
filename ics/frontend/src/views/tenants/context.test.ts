// ADR-0021 §3 / P4.2: the tenant context (banner, picker, tenant view, People panel in context) and the control center.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, defineComponent, h, nextTick, type App, type Component } from 'vue'
import { createMemoryHistory, createRouter, RouterView } from 'vue-router'
import { session } from '../../store'
import { setCsrf } from '../../api'
import { attention, byAttention, clearTenantContext, CTX_ACTION_PATH, tenantCtx, tenantSubmitter, usersText, type CcTenant } from './context'
import TenantBanner from '../../components/TenantBanner.vue'
import TenantPicker from '../../components/TenantPicker.vue'
import TenantsPage from './TenantsPage.vue'
import TenantContextPage from './TenantContextPage.vue'

const A = '11111111-1111-1111-1111-111111111111'
const B = '22222222-2222-2222-2222-222222222222'
const cc = (o: Partial<CcTenant> = {}): CcTenant => ({
  id: A, slug: 'acme', name: 'Acme', provisioning_mode: 'auto', disabled: false, msp_owned: false, domains: ['acme.example'],
  deployments: { total: 1, active: 1, failed: 0, in_progress: 0 }, health: { status: 'ok', checks: 4, failing: 0, last_check_at: null },
  alerts: { open: 0, critical: 0 }, pending_approvals: 0, failed_jobs_24h: 0,
  versions: [{ deployment: 'acme1', status: 'active', catalog: '1.2', portal: '0.5.15', update_available: false }], update_available: false,
  users: { active: 3, locked: 1, known: true, complete: true, as_of: '2026-12-01T10:00:00Z' }, ...o,
})
const SUMMARY = (o: Record<string, unknown> = {}) => ({
  tenant: { id: A, name: 'Acme', slug: 'acme', provisioning_mode: 'auto', disabled: false }, acting_as: { username: 'alice', role: 'admin' },
  read_only: false, read_only_reason: null, can_change: true, can_read_people: true, customer_approval: false,
  deployments: [{ slug: 'acme1', status: 'active', domain: 'acme.example', apps: { mail: true, files: true } }], domains: ['acme.example'],
  pending_requests: 1, sections: ['overview', 'users', 'apps', 'domains', 'requests'], ...o,
})
const PEOPLE = { directories: [{ deployment: 'acme1', available: true, reason: null, domain: 'acme.example', truncated: false,
  people: [{ username: 'boss', email: 'boss@acme.example', name: 'Boss', role: 'admin', locked: false, system: false }] }], can_change: true, read_only_reason: null }
const REQS = [{ id: 'p1', kind: 'user.set', target_uid: 'eve', summary: 'Add eve (user)', state: 'waiting_msp', state_label: 'Waiting for approval', approval_mode: 'msp',
  requested_by: 'platform:alice', platform: true, deployment: 'acme1', created_at: '2026-12-01T10:00:00Z', risk: 'normal', error: null }]

let calls: { url: string; method: string; body: unknown }[] = []
let summary = SUMMARY()
let tenants = { mode: 'multi', tenants: [{ id: A, name: 'Acme', slug: 'acme' }, { id: B, name: 'Beta', slug: 'beta' }] }
function mockApi() {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined })
    let data: unknown = {}
    if (url.includes('/control-center')) data = { mode: 'multi', catalog_version: '1.2', checked_at: '2026-12-01T10:00:00Z', tenants: [cc(), cc({ id: B, slug: 'beta', name: 'Beta', alerts: { open: 2, critical: 1 } })],
      totals: { tenants: 2, deployments: 2, unhealthy: 1, alerts: 2, pending_approvals: 0, updates: 0, users: 6 } }
    else if (url.endsWith('/switch')) data = summary
    else if (url.endsWith('/switch/exit')) data = { ok: true }
    else if (url.endsWith('/admin/users') && init?.method === 'POST') data = { plan_id: 'abcdef12-0000', status: 'pending_approval', risk: 'high', job_id: null, params_hash: 'h', approvals_required: 1 }
    else if (url.endsWith('/admin/users')) data = PEOPLE
    else if (url.endsWith('/admin/requests')) data = REQS
    else if (url.endsWith('/admin')) data = summary
    else if (url.endsWith('/tenants')) data = tenants
    else if (url.includes('/plans/')) data = { id: 'abcdef12-0000', status: 'pending_approval' }
    return { ok: true, status: 200, statusText: 'OK', headers: new Headers(), text: async () => JSON.stringify(data) } as unknown as Response
  }))
}

let app: App | null = null
let host: HTMLElement
async function flush() { for (let i = 0; i < 10; i++) { await Promise.resolve(); await nextTick() } await new Promise((r) => setTimeout(r, 0)); await nextTick() }
async function mount(c: Component, path = '/') {
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/', component: c }, { path: '/tenants', component: TenantsPage }, { path: '/tenants/:id', component: { render: () => h('p', 'tenant page') } },
    { path: '/tenant-view/:id/:tab?', component: TenantContextPage, props: true }] })
  await router.push(path)
  host = document.createElement('div'); document.body.appendChild(host)
  app = createApp(defineComponent({ render: () => h('div', [h(TenantBanner), h(TenantPicker), h(RouterView)]) }))
  app.use(router); app.mount(host)
  await router.isReady(); await flush()
  return router
}
beforeEach(() => {
  mockApi(); summary = SUMMARY(); clearTenantContext()
  session.user = { username: 'alice', role: 'admin', csrf_token: 't' }; setCsrf('t')
  tenants = { mode: 'multi', tenants: [{ id: A, name: 'Acme', slug: 'acme' }, { id: B, name: 'Beta', slug: 'beta' }] }
})
afterEach(() => { app?.unmount(); host?.remove(); app = null; vi.unstubAllGlobals(); clearTenantContext() })

describe('control center helpers', () => {
  it('lists what needs attention, worst first, and sorts tenants by it', () => {
    expect(attention(cc())).toEqual([])
    const bad = cc({ name: 'Zeta', alerts: { open: 3, critical: 1 }, pending_approvals: 2, update_available: true })
    expect(attention(bad).map((a) => a.text)).toEqual(['1 critical alert', '2 warnings', '2 waiting for approval', 'Update available'])
    expect([cc({ name: 'Alpha' }), bad].sort(byAttention).map((t) => t.name)).toEqual(['Zeta', 'Alpha'])
  })
  it('never shows an unknown people count as zero', () => {
    expect(usersText(cc().users, 1)).toBe('3 active, 1 locked')
    expect(usersText({ active: 0, locked: 0, known: false, complete: false, as_of: null }, 1)).toBe('Not counted yet')
    expect(usersText({ active: 0, locked: 0, known: false, complete: true, as_of: null }, 0)).toBe('No directory')
  })
  it('submits people changes through the tenant context routes only', async () => {
    const submit = tenantSubmitter(A)
    await submit('directory.account.lock', { deployment: 'acme1', username: 'boss', locked: true })
    expect(calls.at(-1)).toMatchObject({ url: `/api/v1/tenants/${A}/admin/users/lock`, method: 'POST' })
    await expect(submit('deployment.destroy', {})).rejects.toThrow(/not available in a tenant context/)
    expect(Object.keys(CTX_ACTION_PATH)).toEqual(['directory.account.set', 'directory.account.lock', 'directory.account.delete'])
  })
})

describe('switch to tenant', () => {
  it('the tenants page is the control center and switching enters the context with an audited call', async () => {
    const router = await mount(TenantsPage)
    expect(host.textContent).toContain('Needs attention')
    expect(host.querySelector('[data-testid="cc-beta"]')?.textContent).toContain('1 critical alert')
    expect(host.querySelector('[data-testid="cc-acme"]')?.textContent).toContain('3 active, 1 locked')
    // worst first
    expect([...host.querySelectorAll('tbody tr')].map((r) => r.getAttribute('data-testid'))).toEqual(['cc-beta', 'cc-acme'])
    ;(host.querySelector('[data-testid="switch-acme"]') as HTMLButtonElement).click(); await flush()
    expect(calls.some((c) => c.url === `/api/v1/tenants/${A}/switch` && c.method === 'POST')).toBe(true)
    expect(tenantCtx.active).toEqual({ id: A, name: 'Acme', readOnly: false })
    expect(router.currentRoute.value.path).toBe(`/tenant-view/${A}/overview`)
    expect(host.querySelector('[data-testid="tenant-banner"]')?.textContent).toContain('You are acting in Acme as a platform administrator')
  })

  it('Exit tenant leaves the context (audited) and returns to the tenant page', async () => {
    const router = await mount(TenantsPage)
    ;(host.querySelector('[data-testid="switch-acme"]') as HTMLButtonElement).click(); await flush()
    ;(host.querySelector('[data-testid="exit-tenant"]') as HTMLButtonElement).click(); await flush()
    expect(calls.some((c) => c.url === `/api/v1/tenants/${A}/switch/exit` && c.method === 'POST')).toBe(true)
    expect(tenantCtx.active).toBeNull()
    expect(host.querySelector('[data-testid="tenant-banner"]')).toBeNull()
    expect(router.currentRoute.value.path).toBe(`/tenants/${A}`)
  })

  it('the picker lists the tenants in scope and is hidden in single-tenant mode', async () => {
    await mount(TenantsPage)
    const opts = [...host.querySelectorAll('[data-testid="tenant-picker"] option')].map((o) => o.textContent)
    expect(opts).toEqual(['All tenants', 'Acme', 'Beta'])
    app?.unmount(); host.remove()
    tenants = { mode: 'single', tenants: [{ id: A, name: 'Acme', slug: 'acme' }] }
    await mount(TenantsPage)
    expect(host.querySelector('[data-testid="tenant-picker"]')).toBeNull()
  })
})

describe('tenant view', () => {
  it('shows the portal organisation admin sections and requests attributed to the platform admin', async () => {
    await mount(TenantContextPage, `/tenant-view/${A}/requests`)
    expect([...host.querySelectorAll('[role="tab"]')].map((t) => t.textContent)).toEqual(['Overview', 'Users', 'Apps', 'Domains', 'Requests'])
    expect(host.textContent).toContain('alice (platform administrator)')
    expect(host.textContent).toContain('Waiting for approval')
    // opened directly (a link or reload): the context is entered, audited
    expect(calls.some((c) => c.url.endsWith(`/tenants/${A}/switch`))).toBe(true)
  })

  it('people are read and changed through the tenant context', async () => {
    await mount(TenantContextPage, `/tenant-view/${A}/users`)
    expect(calls.some((c) => c.url === `/api/v1/tenants/${A}/admin/users` && c.method === 'GET')).toBe(true)
    expect(calls.some((c) => c.url.includes('/deployments/acme1/people'))).toBe(false)
    expect(host.textContent).toContain('boss@acme.example')
    const inputs = host.querySelectorAll('form.pp-form input')
    const set = (el: Element, v: string) => { (el as HTMLInputElement).value = v; el.dispatchEvent(new Event('input')) }
    set(inputs[0], 'eve'); set(inputs[1], 'Eve Example'); set(inputs[2], 'correct-horse-1'); await flush()
    ;(host.querySelector('form.pp-form') as HTMLFormElement).dispatchEvent(new Event('submit')); await flush()
    const post = calls.find((c) => c.method === 'POST' && c.url === `/api/v1/tenants/${A}/admin/users`)
    expect(post?.body).toMatchObject({ deployment: 'acme1', username: 'eve', role: 'admin', display_name: 'Eve Example' })
    expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/plans')).toBe(false)
  })

  it('a monitoring-only tenant is read only: the reason is shown and no change form', async () => {
    summary = SUMMARY({ read_only: true, can_change: false, read_only_reason: 'This tenant is monitoring only: changes are turned off by its approval policy.' })
    await mount(TenantContextPage, `/tenant-view/${A}/users`)
    expect(host.querySelector('[data-testid="ctx-readonly"]')?.textContent).toContain('monitoring only')
    expect(host.querySelector('form.pp-form')).toBeNull()
    expect(host.querySelector('[data-testid="people-readonly"]')).not.toBeNull()
    expect(tenantCtx.active?.readOnly).toBe(true)
    expect(host.querySelector('[data-testid="tenant-banner"]')?.textContent).toContain('(read only)')
  })
})
