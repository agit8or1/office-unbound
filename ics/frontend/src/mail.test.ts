// P4.2: the deployment's mail settings (MailPanel.vue, mail.ts): plain-language sizes, address parsing, and the typed actions it submits.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick } from 'vue'
import { setCsrf } from './api'
import { actionName } from './actions'
import { fmtSize, gbToMb, mbToGb, parseAddresses, rightLabel, sameList, usageText } from './mail'
import MailPanel from './components/MailPanel.vue'

describe('mail helpers', () => {
  it('show sizes the way mail and file apps do', () => {
    expect(fmtSize(null)).toBe('-')
    expect(fmtSize(512)).toBe('512 bytes')
    expect(fmtSize(1536)).toBe('1.5 KB')
    expect(fmtSize(2 * 1024 ** 3)).toBe('2 GB')
    expect(usageText(120 * 1024 ** 2, 2 * 1024 ** 3)).toBe('120 MB of 2 GB')
    expect(usageText(1000, null)).toBe('1000 bytes, no limit')
    expect(usageText(null, null)).toBe('No limit')
  })
  it('turn a GB box into MB for the action; empty means no limit, nonsense is refused', () => {
    expect(gbToMb('', 100)).toBeNull()
    expect(gbToMb('2', 1_900_000)).toBe(2048)
    expect(gbToMb('0,5', 1_900_000)).toBe(512)
    expect(gbToMb('-1', 1_900_000)).toBeUndefined()
    expect(gbToMb('abc', 1_900_000)).toBeUndefined()
    expect(gbToMb('0', 1_900_000)).toBeUndefined()
    expect(gbToMb('5000', 1_900_000)).toBeUndefined()
    expect(mbToGb(2048)).toBe('2')
    expect(mbToGb(null)).toBe('')
  })
  it('read other addresses one per line, add the domain to bare names and refuse foreign domains', () => {
    expect(parseAddresses('info\nSales@acme.example, info', 'acme.example')).toEqual({ list: ['info@acme.example', 'sales@acme.example'], bad: [] })
    expect(parseAddresses('x@other.example a+b bad@@acme.example', 'acme.example').bad).toEqual(['x@other.example', 'a+b', 'bad@@acme.example'])
    expect(sameList(['b', 'a'], ['a', 'b'])).toBe(true)
    expect(rightLabel('full_access')).toBe('Open and manage')
  })
  it('names the new actions in plain language', () => {
    expect(actionName('directory.account.set_aliases')).toBe('Set other email addresses')
    expect(actionName('directory.shared_mailbox.grant')).toBe('Give access to shared mailbox')
    expect(actionName('directory.account.set_storage_quota')).toBe('Set file storage size')
  })
})

const MAIL = { available: true, reason: null, deployment: 'prod', domain: 'acme.example', complete: true,
  people: [{ username: 'jane', email: 'jane@acme.example', name: 'Jane', system: false, mailbox: true, aliases: ['j.doe@acme.example'], mail_quota: { limit_kb: 2097152, used_bytes: 1048576 } },
    { username: 'ou-admin', email: 'ou-admin@acme.example', name: 'Admin', system: true, mailbox: true, aliases: [], mail_quota: null }],
  shared: [{ name: 'support', mail: 'support@acme.example', display_name: 'Support desk', members_readable: true, used_bytes: 0,
    members: { full_access: ['jane'], send_as: [], send_on_behalf: [] } }] }
const STORAGE = { available: true, reason: null, drives: [{ username: 'jane', limit_bytes: null, used_bytes: 3 * 1024 ** 2 }] }
let posts: { url: string; body: Record<string, unknown> }[] = []

function mockApi() {
  posts = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    let data: unknown = {}
    if (init?.method === 'POST') {
      posts.push({ url, body: JSON.parse(String(init.body)) })
      data = { plan_id: 'p1', status: 'pending_approval', risk: 'normal', job_id: null, params_hash: 'h', approvals_required: 1 }
    } else if (url.endsWith('/mail')) data = MAIL
    else if (url.endsWith('/storage')) data = STORAGE
    else if (url.endsWith('/plans')) data = [{ id: 'p1', status: 'rejected', action: 'x' }]
    else if (url.endsWith('/jobs')) data = []
    return new Response(JSON.stringify(data), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
}
const flush = async () => { for (let i = 0; i < 8; i++) { await Promise.resolve(); await nextTick() } }

describe('MailPanel', () => {
  afterEach(() => { vi.unstubAllGlobals() })
  it('lists people (not the built-in administrator), their addresses and sizes, and the shared mailboxes with who may use them', async () => {
    mockApi(); setCsrf('t')
    const el = document.createElement('div')
    createApp({ render: () => h(MailPanel, { slug: 'prod' }) }).mount(el)
    await flush()
    const text = el.textContent ?? ''
    expect(text).toContain('j.doe@acme.example')
    expect(text).toContain('1 MB of 2 GB')
    expect(text).toContain('3 MB, no limit')
    expect(el.querySelector('[data-testid="mail-edit-ou-admin"]')).toBeNull()
    expect(text).toContain('Support desk')
    expect(text).toContain('jane: Open and manage')
    // change jane's other addresses: one typed action with the full list after the change
    ;(el.querySelector('[data-testid="mail-edit-jane"]') as HTMLButtonElement).click()
    await flush()
    const ta = el.querySelector('[data-testid="mail-editor"] textarea') as HTMLTextAreaElement
    expect(ta.value).toBe('j.doe')
    ta.value = 'j.doe\ninfo'; ta.dispatchEvent(new Event('input'))
    await flush()
    const save = [...el.querySelectorAll('[data-testid="mail-editor"] button')].find((b) => b.textContent?.includes('Save addresses')) as HTMLButtonElement
    expect(save.disabled).toBe(false)
    save.click()
    await flush()
    expect(posts[0]?.url).toContain('/plans')
    expect(posts[0]?.body).toEqual({ action: 'directory.account.set_aliases', params: { deployment: 'prod', username: 'jane', aliases: ['info@acme.example', 'j.doe@acme.example'] } })
  })
  it('says why when the mail server cannot be read', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(JSON.stringify(url.endsWith('/mail')
      ? { available: false, reason: 'The mailboxes could not be read: needs node agent X', people: [], shared: [], domain: null, complete: false }
      : { available: false, reason: 'no', drives: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } })))
    const el = document.createElement('div')
    createApp({ render: () => h(MailPanel, { slug: 'prod' }) }).mount(el)
    await flush()
    expect(el.querySelector('[data-testid="mail-unavailable"]')?.textContent).toContain('needs node agent X.')
  })
})
