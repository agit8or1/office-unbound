import { afterEach, describe, expect, it } from 'vitest'
import { createApp, nextTick } from 'vue'
import App from './App.vue'
import type { AccountStatus, Backend, Request, Response, Service } from './api'

const dep = {
  domain: 'company.com', name: 'Company', issuer: 'https://auth.company.com/realms/ou', client_id: 'OpenCloudDesktop',
  files_url: 'https://cloud.company.com/', portal_url: 'https://app.company.com/', matrix_url: 'https://matrix.company.com/',
  chat_web_url: 'https://chat.company.com/', mail_web_url: 'https://mail.company.com/', source: 'web_finger' as const,
  login_hint: 'doc@company.com', foreign_hosts: [] as string[],
}
const acct = (state: AccountStatus['state']): AccountStatus => ({
  id: 'aa11', label: 'doc@company.com', deployment: 'Company', domain: 'company.com', state, detail: null,
  services: ['portal', 'files', 'chat', 'mail', 'calendar', 'contacts', 'meetings'], files_url: dep.files_url,
})

function fake() {
  const sent: Request[] = []
  const windows: [string, Service][] = []
  let accounts: AccountStatus[] = []
  let foreign: string[] = []
  const api: Backend = {
    async openWindow(id: string, service: Service) { windows.push([id, service]) },
    async agent(req: Request): Promise<Response> {
      sent.push(req)
      switch (req.type) {
        case 'status': return { type: 'status', accounts, paused: false, agent: '0.1.0-alpha.1' }
        case 'discover': return req.input.includes('@') ? { type: 'discovered', discovery_id: 'd1', deployment: { ...dep, foreign_hosts: foreign } }
          : { type: 'error', message: 'no Office Unbound deployment was found for nowhere.example' }
        case 'sign_in': accounts = [{ ...acct('signing_in'), id: '' }]; return { type: 'sign_in_started' }
        case 'remove_account': accounts = []; return { type: 'ok' }
        default: return { type: 'ok' }
      }
    },
    appInfo: async () => ({ version: '0.1.0-alpha.1', data_dir: 'C:\\Users\\u\\AppData\\Local\\OfficeUnbound', log_file: 'x', autostart: false }),
    setAutostart: async (e) => e,
  }
  return { api, sent, windows, setAccounts: (a: AccountStatus[]) => { accounts = a }, setForeign: (f: string[]) => { foreign = f } }
}

async function flush() { for (let i = 0; i < 6; i++) { await Promise.resolve(); await nextTick() } }

// every mounted app is unmounted after its test: a still-mounted App keeps its poll interval, which can fire after the DOM
// environment is torn down ("document is not defined" on the slower macOS runner, 2026-12-17)
const mounted: { unmount(): void }[] = []
afterEach(() => { while (mounted.length) { try { mounted.pop()!.unmount() } catch { /* already unmounted by the test */ } } })

function mount(api: Backend, pollMs = 1_000_000) {
  const el = document.createElement('div')
  document.body.innerHTML = ''
  document.body.appendChild(el)
  const app = createApp(App, { api, pollMs })
  app.mount(el)
  mounted.push(app)
  return { el, app }
}

function type(el: HTMLElement, value: string) {
  const i = el.querySelector('input#addr') as HTMLInputElement
  i.value = value
  i.dispatchEvent(new Event('input'))
}
function click(el: HTMLElement, text: string) {
  const b = [...el.querySelectorAll('button')].find((b) => b.textContent?.trim().startsWith(text))
  if (!b) throw new Error(`no button ${text}: ${el.innerHTML}`)
  b.click()
}

describe('first run', () => {
  it('goes from e-mail to confirmation to waiting to signed in', async () => {
    const f = fake()
    const { el } = mount(f.api, 40)
    await flush()
    expect(el.textContent).toContain('Sign in to Office Unbound')
    type(el, 'doc@company.com')
    await flush()
    ;(el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'))
    await flush()
    expect(el.textContent).toContain('Sign in to Company?')
    expect(el.textContent).toContain('auth.company.com')
    expect(el.textContent).toContain('never in this app')
    expect(el.querySelector('[role=alert]')).toBeNull()
    click(el, 'Open sign-in page')
    await flush()
    expect(el.textContent).toContain('Finish signing in in the sign-in window')
    expect(f.sent).toContainEqual({ type: 'sign_in', discovery_id: 'd1' })
    f.setAccounts([acct('signed_in')])
    await new Promise((r) => setTimeout(r, 120))
    await flush()
    expect(el.querySelector('h1')?.textContent).toBe('Home')
    expect(el.textContent).toContain('doc@company.com')
  })

  it('reports discovery errors and warns about foreign hosts', async () => {
    const f = fake()
    const { el } = mount(f.api)
    await flush()
    type(el, 'nowhere.example')
    await flush()
    ;(el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'))
    await flush()
    expect(el.querySelector('[role=alert]')?.textContent).toContain('no Office Unbound deployment')
    f.setForeign(['matrix.elsewhere.example'])
    type(el, 'doc@company.com')
    await flush()
    ;(el.querySelector('form') as HTMLFormElement).dispatchEvent(new Event('submit'))
    await flush()
    expect(el.querySelector('[role=alert]')?.textContent).toContain('matrix.elsewhere.example')
  })
})

describe('signed-in shell', () => {
  it('shows the account, opens services in app windows and needs confirmation to remove', async () => {
    const f = fake()
    f.setAccounts([acct('signed_in')])
    const { el } = mount(f.api)
    await flush()
    expect(el.querySelector('[role=status]')?.textContent).toContain('Connected')
    expect(el.textContent).toContain('doc@company.com')
    click(el, 'Files')  // nav button
    await flush()
    click(el, 'Home')
    await flush()
    const filesQuick = [...el.querySelectorAll('.quick button')].find((b) => b.textContent?.includes('Files')) as HTMLButtonElement
    filesQuick.click()
    await flush()
    expect(f.windows).toContainEqual(['aa11', 'files'])
    expect(f.sent.some((r) => r.type === 'open_service'), 'primary action is in-app, not the browser').toBe(false)
    expect(el.querySelector('.quick')?.textContent).not.toContain('browser')
    const meet = [...el.querySelectorAll('.quick button')].find((b) => b.textContent?.includes('Meetings')) as HTMLButtonElement
    meet.click()
    await flush()
    expect(f.windows).toContainEqual(['aa11', 'meetings'])
    click(el, 'Settings')
    await flush()
    expect(el.textContent).toContain('alpha, not code-signed')
    click(el, 'Remove')
    await flush()
    expect(f.sent.some((r) => r.type === 'remove_account')).toBe(false)
    click(el, 'Confirm remove')
    await flush()
    expect(f.sent).toContainEqual({ type: 'remove_account', account_id: 'aa11' })
  })

  it('shows sync status and asks before applying a held plan', async () => {
    const f = fake()
    f.setAccounts([{ ...acct('signed_in'), sync: { state: 'held', folder: 'C:\\Users\\u\\Office Unbound - company.com', last_synced: 1764500000,
      detail: '60 of 100 synced files would be deleted' },
      held: { plan_id: 'p1', reason: '60 of 100 synced files would be deleted', deletes: 60, overwrites: 0, sample: [] } }])
    const { el } = mount(f.api)
    await flush()
    const card = el.querySelector('[data-test=sync]') as HTMLElement
    expect(card.textContent).toContain('Waiting for you')
    expect(card.textContent).toContain('Office Unbound - company.com')
    expect(card.textContent).toContain('60 to delete')
    click(card, 'Keep my files as they are')
    await flush()
    expect(f.sent).toContainEqual({ type: 'reject_plan', account_id: 'aa11', plan_id: 'p1' })
    click(card, 'Apply these changes')
    await flush()
    expect(f.sent).toContainEqual({ type: 'approve_plan', account_id: 'aa11', plan_id: 'p1' })
  })

  it('shows an up-to-date sync without any question', async () => {
    const f = fake()
    f.setAccounts([{ ...acct('signed_in'), sync: { state: 'idle', folder: '/home/u/Office Unbound - company.com', last_synced: 1764500000, detail: null } }])
    const { el } = mount(f.api)
    await flush()
    const card = el.querySelector('[data-test=sync]') as HTMLElement
    expect(card.textContent).toContain('Up to date')
    expect(card.querySelector('[role=alert]')).toBeNull()
  })

  it('signed-out account disables its actions and shows action needed', async () => {
    const f = fake()
    f.setAccounts([acct('signed_out')])
    const { el } = mount(f.api)
    await flush()
    expect(el.querySelector('[role=status]')?.textContent).toContain('Action needed')
    const btns = [...el.querySelectorAll('.quick button')] as HTMLButtonElement[]
    expect(btns.length).toBeGreaterThan(0)
    expect(btns.every((b) => b.disabled)).toBe(true)
  })

  it('service pages open an app window first and the browser only as a secondary action', async () => {
    const f = fake()
    f.setAccounts([acct('signed_in')])
    const { el } = mount(f.api)
    await flush()
    for (const [page, service] of [['Meetings', 'meetings'], ['Mail', 'mail'], ['Calendar', 'calendar'], ['Contacts', 'contacts']] as const) {
      click(el, page)
      await flush()
      expect(el.textContent).not.toContain('Not available for your accounts')
      click(el, `Open ${page}`)
      await flush()
      expect(f.windows).toContainEqual(['aa11', service])
    }
    click(el, 'Open in browser')
    await flush()
    expect(f.sent).toContainEqual({ type: 'open_service', account_id: 'aa11', service: 'contacts' })
  })

  it('meetings page says so when no account has a portal', async () => {
    const f = fake()
    f.setAccounts([{ ...acct('signed_in'), services: ['files'] }])
    const { el } = mount(f.api)
    await flush()
    click(el, 'Meetings')
    await flush()
    expect(el.textContent).toContain('None of your accounts has meetings')
  })

  it('files page shows sync per account, opens the sync folder and Files, and is honest about on-demand', async () => {
    const f = fake()
    f.setAccounts([{ ...acct('signed_in'), sync: { state: 'idle', folder: 'C:\\Users\\u\\Office Unbound - company.com', last_synced: 1764500000, detail: null } }])
    const { el } = mount(f.api)
    await flush()
    click(el, 'Files')
    await flush()
    const page = el.querySelector('main') as HTMLElement
    expect(page.textContent).toContain('Up to date')
    expect(page.textContent).toContain('Office Unbound - company.com')
    expect(page.textContent).toContain('Files On-Demand and a drive letter are not available yet')
    expect(page.textContent).not.toMatch(/sync[^.]*not available/i)
    expect(page.textContent).not.toContain('Your files are in the browser')
    click(page, 'Open sync folder')
    await flush()
    expect(f.sent).toContainEqual({ type: 'open_sync_folder', account_id: 'aa11' })
    click(page, 'Open Files')
    await flush()
    expect(f.windows).toContainEqual(['aa11', 'files'])
  })

  it('files page offers the held plan decision too', async () => {
    const f = fake()
    f.setAccounts([{ ...acct('signed_in'), sync: { state: 'held', folder: '/x', last_synced: null, detail: null },
      held: { plan_id: 'p9', reason: 'many deletions', deletes: 70, overwrites: 1, sample: [] } }])
    const { el } = mount(f.api)
    await flush()
    click(el, 'Files')
    await flush()
    click(el.querySelector('[data-test=files-account]') as HTMLElement, 'Keep my files as they are')
    await flush()
    expect(f.sent).toContainEqual({ type: 'reject_plan', account_id: 'aa11', plan_id: 'p9' })
  })

  it('signed-out account offers sign in again (in the app)', async () => {
    const f = fake()
    f.setAccounts([acct('signed_out')])
    const { el } = mount(f.api)
    await flush()
    click(el, 'Sign in again')
    await flush()
    expect(f.sent).toContainEqual({ type: 'sign_in_again', account_id: 'aa11' })
    expect(el.textContent).toContain('sign-in window')
  })

  it('shows an error when an app window cannot open', async () => {
    const f = fake()
    f.api.openWindow = async () => { throw 'this service is not available' }
    f.setAccounts([acct('signed_in')])
    const { el } = mount(f.api)
    await flush()
    ;([...el.querySelectorAll('.quick button')].find((b) => b.textContent?.includes('Mail')) as HTMLButtonElement).click()
    await flush()
    expect(el.querySelector('[role=alert]')?.textContent).toContain('this service is not available')
  })
})

describe('chat', () => {
  function chatFake(chat: AccountStatus['chat']) {
    const sent: Request[] = []
    const windows: [string, Service][] = []
    const api: Backend = {
      async openWindow(id: string, service: Service) { windows.push([id, service]) },
      async agent(req: Request): Promise<Response> {
        sent.push(req)
        switch (req.type) {
          case 'status': return { type: 'status', accounts: [{ ...acct('signed_in'), chat }], paused: false, agent: 'x' }
          case 'chat_rooms': return { type: 'chat_rooms', badge: 2, rooms: [{ room_id: '!r1:m.example', name: 'Team', is_direct: false,
            encrypted: true, favourite: false, low_priority: false, notifications: 2, highlights: 0, unread_messages: 2, invited: false }] }
          case 'chat_history': return { type: 'chat_history', messages: [
            { event_id: '$e1', sender: '@ann:m.example', ts_ms: 1, encrypted: true, body: { kind: 'text', body: 'hello' } },
            { event_id: '$e2', sender: '@bob:m.example', ts_ms: 2, encrypted: true, body: { kind: 'undecryptable' } }] }
          case 'chat_send': return { type: 'chat_sent', event_id: '$e3' }
          case 'poll_events': await new Promise((r) => setTimeout(r, 50)); return { type: 'events', next: 0, events: [] }
          default: return { type: 'ok' }
        }
      },
      appInfo: async () => ({ version: 'x', data_dir: 'x', log_file: 'x', autostart: false }),
      setAutostart: async (e) => e,
    }
    return { api, sent, windows }
  }

  it('lists rooms, opens history, marks read and sends', async () => {
    const f = chatFake('signed_in')
    const { el, app } = mount(f.api)
    await flush()
    click(el, 'Chat')
    await flush()
    expect(el.textContent).toContain('Team')
    click(el, 'Team')
    await flush()
    expect(el.textContent).toContain('hello')
    expect(el.textContent).toContain('could not be decrypted')
    expect(f.sent).toContainEqual({ type: 'chat_mark_read', account_id: 'aa11', room_id: '!r1:m.example', event_id: '$e2' })
    const i = el.querySelector('input#msg') as HTMLInputElement
    i.value = 'hi all'
    i.dispatchEvent(new Event('input'))
    await flush()
    ;(i.form as HTMLFormElement).dispatchEvent(new Event('submit'))
    await flush()
    expect(f.sent).toContainEqual({ type: 'chat_send', account_id: 'aa11', room_id: '!r1:m.example', body: 'hi all' })
    app.unmount()
  })

  it('offers chat sign-in when signed out', async () => {
    const f = chatFake('signed_out')
    const { el, app } = mount(f.api)
    await flush()
    click(el, 'Chat')
    await flush()
    click(el, 'Sign in to chat')
    await flush()
    expect(f.sent).toContainEqual({ type: 'chat_sign_in', account_id: 'aa11' })
    click(el, 'Open chat')
    await flush()
    expect(f.windows).toContainEqual(['aa11', 'chat'])
    expect(el.textContent).not.toContain('in the browser')
    app.unmount()
  })
})
