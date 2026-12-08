// Roadmap P4.2: groups and branding of a deployment (GroupsPanel, BrandingPanel, the shared checks, the tenant-context submitter).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, nextTick, type App, type Component } from 'vue'
import { session } from '../store'
import { setCsrf } from '../api'
import GroupsPanel from './GroupsPanel.vue'
import BrandingPanel from './BrandingPanel.vue'
import { contrastWithWhite, defaultSenders, localProblem, nameProblem, sniffLogo, toBase64 } from './groups'
import { tenantSubmitter } from '../views/tenants/context'
import { actionName } from '../actions'

const GROUPS = {
  available: true, reason: null, deployment: 'acme1', domain: 'acme.example', truncated: false, can_manage: true, manage_unavailable_reason: null,
  mail_distribution: false,
  groups: [{ name: 'Sales', description: 'Sales team', members: ['jane'], system: false }, { name: 'mail-users', description: '', members: ['bob', 'jane'], system: true }],
  people: [{ username: 'bob', name: 'Bob' }, { username: 'jane', name: 'Jane Doe' }],
}
const BRAND = { deployment: 'acme1', accent: null, has_logo: false, logo_type: null, logo_sha256: null, logo_bytes: null }
let calls: { url: string; method: string; body: unknown }[] = []
let groups: Record<string, unknown> = GROUPS
function mockApi() {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined })
    let data: unknown = {}
    if (url.endsWith('/groups')) data = groups
    else if (url.endsWith('/branding')) data = BRAND
    else if (init?.method === 'POST') data = { plan_id: 'abcdef12-0000', status: 'pending_approval', risk: 'normal', job_id: null, params_hash: 'h', approvals_required: 1 }
    else if (url.includes('/plans/')) data = { id: 'abcdef12-0000', status: 'pending_approval' }
    return { ok: true, status: 200, statusText: 'OK', headers: new Headers(), text: async () => JSON.stringify(data) } as unknown as Response
  }))
}
let app: App | null = null
let host: HTMLElement
async function flush() { for (let i = 0; i < 10; i++) { await Promise.resolve(); await nextTick() } await new Promise((r) => setTimeout(r, 0)); await nextTick() }
async function mount(c: Component, props: Record<string, unknown>) {
  host = document.createElement('div'); document.body.appendChild(host)
  app = createApp(c, props); app.mount(host); await flush()
}
beforeEach(() => { mockApi(); groups = GROUPS; session.user = { username: 'alice', role: 'admin', csrf_token: 't' }; setCsrf('t') })
afterEach(() => { app?.unmount(); host?.remove(); app = null; vi.unstubAllGlobals(); vi.restoreAllMocks() })

describe('checks shared with the server', () => {
  it('refuses system and malformed group names', () => {
    expect(nameProblem('Sales')).toBeNull()
    expect(nameProblem('team-a')).toBeNull()
    for (const n of ['opencloudUser', 'mail-users', 'org-admin', 'Admins', 'ou-x']) expect(nameProblem(n)).toMatch(/reserved/)
    for (const n of ['Sa les', '1abc', 'a', 'x,ou=people']) expect(nameProblem(n)).toMatch(/letters/)
  })
  it('accepts PNG, JPEG and WebP signatures only', () => {
    expect(sniffLogo(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0]))).toBe('image/png')
    expect(sniffLogo(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe('image/jpeg')
    expect(sniffLogo(new TextEncoder().encode('RIFF\x10\x00\x00\x00WEBPVP8 '))).toBe('image/webp')
    expect(sniffLogo(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"/>'))).toBeNull()
    expect(toBase64(new Uint8Array([1, 2, 3]))).toBe('AQID')
  })
  it('needs readable white text on the accent', () => {
    expect(contrastWithWhite('#1f6feb')).toBeGreaterThan(4.5)
    expect(contrastWithWhite('#ffff00')).toBeLessThan(4.5)
  })
  it('names the new actions in plain language', () => {
    expect(actionName('directory.group.set_members')).toBe('Change group members')
    expect(actionName('directory.branding.set')).toBe('Change colour and logo')
  })
})

describe('tenant context', () => {
  it('submits groups and branding through the one tenant directory route', async () => {
    const submit = tenantSubmitter('t1')
    await submit('directory.group.create', { deployment: 'acme1', name: 'Sales' })
    expect(calls.at(-1)).toMatchObject({ url: '/api/v1/tenants/t1/admin/directory', method: 'POST',
      body: { action: 'directory.group.create', params: { deployment: 'acme1', name: 'Sales' } } })
    await submit('directory.branding.set', { deployment: 'acme1', accent: '#1f6feb' })
    expect(calls.at(-1)?.url).toBe('/api/v1/tenants/t1/admin/directory')
  })
})

describe('GroupsPanel', () => {
  it('lists own groups, keeps built-in groups read-only and says mail to groups is not available', async () => {
    await mount(GroupsPanel, { slug: 'acme1' })
    const t = host.textContent ?? ''
    expect(t).toContain('Sales team')
    expect(t).toContain('Jane Doe (jane)')
    expect(host.querySelector('[data-testid="groups-builtin"]')?.textContent).toContain('mail-users')
    expect(host.querySelectorAll('tbody tr').length).toBe(1)     // mail-users is not a row with buttons
    expect(t).toContain('Group mail addresses: not available yet')
    expect(host.querySelector('[data-testid="groups-mail-edit"]')).toBeNull()
  })
  it('sends only the membership difference', async () => {
    await mount(GroupsPanel, { slug: 'acme1' })
    ;(host.querySelector('[data-testid="groups-members"]') as HTMLButtonElement).click(); await flush()
    const boxes = [...host.querySelectorAll<HTMLInputElement>('[data-testid="groups-member-list"] input[type=checkbox]')]
    boxes.find((b) => b.value === 'bob')!.click(); await flush()
    boxes.find((b) => b.value === 'jane')!.click()
    await flush()
    ;(host.querySelector('[data-testid="groups-save-members"]') as HTMLButtonElement).click(); await flush()
    const post = calls.find((c) => c.method === 'POST')
    expect(post?.url).toBe('/api/v1/plans')
    expect(post?.body).toEqual({ action: 'directory.group.set_members', params: { deployment: 'acme1', name: 'Sales', add: ['bob'], remove: ['jane'] } })
  })
  it('sets and removes a group mail address with the part before @ only', async () => {
    groups = { ...GROUPS, mail_distribution: true, groups: [{ ...GROUPS.groups[0], mail: null }, GROUPS.groups[1]] }
    await mount(GroupsPanel, { slug: 'acme1' })
    expect(host.textContent).toContain('mail sent to it reaches everyone in the group')
    ;(host.querySelector('[data-testid="groups-mail-edit"]') as HTMLButtonElement).click(); await flush()
    const inp = host.querySelector('[data-testid="groups-mail-local"]') as HTMLInputElement
    expect(inp.value).toBe('sales')
    expect(host.querySelector('[data-testid="groups-mail-remove"]')).toBeNull()
    inp.value = 'postmaster'; inp.dispatchEvent(new Event('input')); await flush()
    expect((host.querySelector('[data-testid="groups-mail-save"]') as HTMLButtonElement).disabled).toBe(true)
    inp.value = 'team.sales'; inp.dispatchEvent(new Event('input')); await flush()
    ;(host.querySelector('[data-testid="groups-mail-save"]') as HTMLButtonElement).click(); await flush()
    // an agent before 0.10.19: only an open address can be kept, and the console says why
    expect((host.querySelector('[data-testid="groups-mail-org"]') as HTMLInputElement).disabled).toBe(true)
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action: 'directory.group.set_mail', params: { deployment: 'acme1', name: 'Sales', address: 'team.sales', senders: 'anyone' } })
  })
  it('keeps a new group address to the organisation by default and can open it', async () => {
    groups = { ...GROUPS, mail_distribution: true, mail_senders_available: true,
               groups: [{ ...GROUPS.groups[0], mail: 'sales@acme.example', mail_senders: 'organisation' }, GROUPS.groups[1]] }
    await mount(GroupsPanel, { slug: 'acme1' })
    expect(host.querySelector('[data-testid="groups-mail-senders"]')?.textContent).toBe('Organisation')
    ;(host.querySelector('[data-testid="groups-mail-edit"]') as HTMLButtonElement).click(); await flush()
    const org = host.querySelector('[data-testid="groups-mail-org"]') as HTMLInputElement
    expect(org.disabled).toBe(false); expect(org.checked).toBe(true)
    const any = host.querySelector('[data-testid="groups-mail-anyone"]') as HTMLInputElement
    any.checked = true; any.dispatchEvent(new Event('change')); await flush()
    ;(host.querySelector('[data-testid="groups-mail-save"]') as HTMLButtonElement).click(); await flush()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action: 'directory.group.set_mail', params: { deployment: 'acme1', name: 'Sales', address: 'sales', senders: 'anyone' } })
  })
  it('keeps an address to the group members where the agent can, and says why not elsewhere', async () => {
    groups = { ...GROUPS, mail_distribution: true, mail_senders_available: true, mail_members_available: true,
               groups: [{ ...GROUPS.groups[0], mail: 'sales@acme.example', mail_senders: 'members' }, GROUPS.groups[1]] }
    await mount(GroupsPanel, { slug: 'acme1' })
    expect(host.querySelector('[data-testid="groups-mail-senders"]')?.textContent).toBe('Members')
    ;(host.querySelector('[data-testid="groups-mail-edit"]') as HTMLButtonElement).click(); await flush()
    expect((host.querySelector('[data-testid="groups-mail-members"]') as HTMLInputElement).checked).toBe(true)
    const any = host.querySelector('[data-testid="groups-mail-anyone"]') as HTMLInputElement
    any.checked = true; any.dispatchEvent(new Event('change')); await flush()
    const mem = host.querySelector('[data-testid="groups-mail-members"]') as HTMLInputElement
    mem.checked = true; mem.dispatchEvent(new Event('change')); await flush()
    ;(host.querySelector('[data-testid="groups-mail-local"]') as HTMLInputElement).value = 'team'
    host.querySelector('[data-testid="groups-mail-local"]')!.dispatchEvent(new Event('input')); await flush()
    ;(host.querySelector('[data-testid="groups-mail-save"]') as HTMLButtonElement).click(); await flush()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action: 'directory.group.set_mail', params: { deployment: 'acme1', name: 'Sales', address: 'team', senders: 'members' } })
  })
  it('offers members-only only with the newest agent', async () => {
    groups = { ...GROUPS, mail_distribution: true, mail_senders_available: true, mail_members_available: false,
               mail_members_unavailable_reason: 'keeping a group address to its members needs node agent 0.10.20',
               groups: [{ ...GROUPS.groups[0], mail: 'sales@acme.example', mail_senders: 'organisation' }, GROUPS.groups[1]] }
    await mount(GroupsPanel, { slug: 'acme1' })
    ;(host.querySelector('[data-testid="groups-mail-edit"]') as HTMLButtonElement).click(); await flush()
    expect((host.querySelector('[data-testid="groups-mail-members"]') as HTMLInputElement).disabled).toBe(true)
    expect(host.textContent).toContain('0.10.20')
  })
  it('defaults to the organisation where the agent can keep it so', () => {
    const g = { name: 'S', description: '', members: [], system: false }
    expect(defaultSenders(g, true)).toBe('organisation'); expect(defaultSenders(g, false)).toBe('anyone')
    expect(defaultSenders({ ...g, mail: 'x@y.z', mail_senders: 'anyone' }, true)).toBe('anyone')
  })
  it('checks group mail addresses like the server', () => {
    expect(localProblem('sales')).toBeNull()
    for (const v of ['Sales', 'a', 'x@y', '1sales']) expect(localProblem(v)).toMatch(/lowercase/)
    for (const v of ['postmaster', 'abuse', 'admin']) expect(localProblem(v)).toMatch(/reserved/)
    expect(actionName('directory.group.set_mail')).toBe('Change group mail address')
  })
  it('blocks a reserved name before submitting', async () => {
    await mount(GroupsPanel, { slug: 'acme1' })
    const inp = host.querySelector('[data-testid="groups-name"]') as HTMLInputElement
    inp.value = 'org-admin'; inp.dispatchEvent(new Event('input')); await flush()
    expect(host.textContent).toContain('reserved for the system')
    expect((host.querySelector('form button[type=submit]') as HTMLButtonElement).disabled).toBe(true)
  })
  it('offers only member changes when the agent cannot manage groups yet', async () => {
    groups = { ...GROUPS, can_manage: false, manage_unavailable_reason: 'creating, renaming and deleting groups needs node agent X' }
    await mount(GroupsPanel, { slug: 'acme1' })
    expect(host.querySelector('[data-testid="groups-manage-unavailable"]')?.textContent).toContain('node agent X')
    expect(host.querySelector('[data-testid="groups-delete"]')).toBeNull()
    expect(host.querySelector('form')).toBeNull()
    expect(host.querySelector('[data-testid="groups-members"]')).not.toBeNull()
  })
})

describe('BrandingPanel', () => {
  it('sets an accent colour through the typed action and refuses a light one', async () => {
    await mount(BrandingPanel, { slug: 'acme1' })
    expect(host.textContent).toContain('Standard colour')
    ;(host.querySelector('[data-testid="branding-use-colour"]') as HTMLInputElement).click(); await flush()
    const inp = host.querySelector('[data-testid="branding-colour"]') as HTMLInputElement
    inp.value = '#ffff00'; inp.dispatchEvent(new Event('input')); await flush()
    expect(host.textContent).toContain('too light')
    inp.value = '#0B5394'; inp.dispatchEvent(new Event('input')); await flush()
    ;(host.querySelector('[data-testid="branding-save"]') as HTMLButtonElement).click(); await flush()
    const post = calls.find((c) => c.method === 'POST')
    expect(post?.body).toEqual({ action: 'directory.branding.set', params: { deployment: 'acme1', accent: '#0b5394' } })
  })
})
