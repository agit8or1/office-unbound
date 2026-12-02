import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, nextTick, type App } from 'vue'
import { route, session } from './store'
import { setCsrf } from './api'
import { byRing, changesText, controls, createParams, formProblem, ringLabel, stateLine, targetText, type RolloutPreview } from './rollouts'
import { NAV } from './nav'
import { router } from './router'
import { actionName } from './actions'
import Rollouts from './views/Rollouts.vue'

const PV: RolloutPreview = {
  targets: [
    { deployment_id: 'lab', ring: 0, ring_name: 'canary', diff_hash: 'a'.repeat(64), plan_hash: 'p', risk: 'normal', risk_reasons: [], disruptive_steps: [],
      needs_maintenance: false, downtime_seconds: 0, steps: 4, summary: { added: 0, changed: 2, removed: 0 }, step_keys: [] },
    { deployment_id: 'acme', ring: 2, ring_name: 'broad', diff_hash: 'b'.repeat(64), plan_hash: 'q', risk: 'normal', risk_reasons: [], disruptive_steps: [],
      needs_maintenance: false, downtime_seconds: 60, steps: 5, summary: { added: 0, changed: 3, removed: 0 }, step_keys: [] },
  ],
  unchanged: [{ deployment_id: 'done', ring: 1 }], blocked: [], risk: 'normal', rings: [0, 2], needs_maintenance_override: false, disruptive_deployments: [],
  params: { changes: {}, maintenance: null, targets: [{ deployment_id: 'lab', ring: 0, diff_hash: 'a'.repeat(64) }, { deployment_id: 'acme', ring: 2, diff_hash: 'b'.repeat(64) }] },
}
const FORM = { name: 'December update', soakMinutes: 60, healthMinutes: 30, maxParallel: 1, override: false }

describe('rollout helpers', () => {
  it('submits exactly the previewed targets and hashes plus the pacing', () => {
    expect(createParams(PV, FORM)).toEqual({ name: 'December update', changes: {}, targets: PV.params.targets, soak_minutes: 60, health_timeout_minutes: 30, max_parallel: 1 })
    expect(createParams(PV, { ...FORM, override: true }).maintenance).toBe('override')
  })
  it('says why a rollout cannot be proposed yet', () => {
    expect(formProblem(null, FORM)).toMatch(/Preview/)
    expect(formProblem({ ...PV, targets: [] }, FORM)).toMatch(/nothing to roll out/)
    expect(formProblem(PV, { ...FORM, name: '' })).toMatch(/name/)
    expect(formProblem({ ...PV, disruptive_deployments: ['lab'] }, FORM)).toMatch(/Disruptive steps on lab/)
    expect(formProblem({ ...PV, disruptive_deployments: ['lab'] }, { ...FORM, override: true })).toBeNull()
    expect(formProblem(PV, { ...FORM, maxParallel: 0 })).toMatch(/Parallel/)
    expect(formProblem(PV, FORM)).toBeNull()
  })
  it('groups by ring, lowest first, and names rings', () => {
    expect(byRing(PV.targets).map((g) => [g.ring, g.label, g.rows.length])).toEqual([[0, 'Canary', 1], [2, 'Broad', 1]])
    expect([ringLabel(0), ringLabel(1), ringLabel(2), ringLabel(7)]).toEqual(['Canary', 'Early', 'Broad', 'Ring 7'])
  })
  it('offers only the controls the state allows and explains the state', () => {
    expect(controls('running')).toEqual(['pause', 'abort'])
    expect(controls('halted')).toEqual(['resume', 'abort'])
    expect(controls('completed')).toEqual([])
    const base = { status: 'running', current_ring: 0, ring_soak_until: null, halt_reason: null, done: 1, total: 3 }
    expect(stateLine(base)).toBe('Updating the canary ring: 1 of 3 deployments done.')
    expect(stateLine({ ...base, ring_soak_until: new Date(Date.now() + 10 * 60000).toISOString() })).toMatch(/soaking for (10|11) more min/)
    expect(stateLine({ ...base, status: 'halted', halt_reason: 'lab: health checks critical' })).toMatch(/^Halted: lab: health checks critical/)
    expect(stateLine({ ...base, status: 'completed', done: 3 })).toBe('Completed: 3 of 3 deployments done.')
    expect(targetText('awaiting_approval')).toBe('Waiting for approval')
    expect(changesText({})).toMatch(/current release/)
    expect(changesText({ optional: { office: true } })).toBe('optional: {"office":true}')
  })
  it('is reachable: route, navigation and plain-language action names', () => {
    expect(router.resolve('/rollouts').name).toBe('rollouts')
    expect(router.resolve('/rollouts/abc').name).toBe('rollouts')
    expect(NAV.flatMap((s) => s.items).some((i) => i.to === '/rollouts')).toBe(true)
    expect(actionName('rollout.create')).toBe('Start staged rollout')
    expect(actionName('patch_ring.set')).toBe('Move deployment to a patch ring')
  })
})

const DETAIL = {
  id: 'r1', name: 'December update', status: 'halted', risk: 'normal', current_ring: 0, ring_soak_until: null, halt_reason: 'lab: health checks critical after the change: web',
  created_at: '2026-12-01T10:00:00Z', finished_at: null, created_by_name: 'alice', total: 2, done: 0, failed: 1, plan_id: 'p1', plan_status: 'approved',
  soak_seconds: 3600, health_timeout_seconds: 1800, max_parallel: 1, maintenance: null, changes: {},
  targets: [{ id: 1, slug: 'lab', ring: 0, ring_name: 'canary', status: 'failed', plan_id: 'p2', job_id: 'j2', revision: 5, attempts: 1, message: 'health checks critical after the change: web',
    started_at: null, finished_at: null, verified_at: null, plan_status: 'approved' },
  { id: 2, slug: 'acme', ring: 2, ring_name: 'broad', status: 'pending', plan_id: null, job_id: null, revision: null, attempts: 0, message: null, started_at: null,
    finished_at: null, verified_at: null, plan_status: null }],
  rings: [{ ring: 0, ring_name: 'canary', total: 1, done: 0, failed: 1 }, { ring: 2, ring_name: 'broad', total: 1, done: 0, failed: 0 }],
}
let calls: { url: string; method: string; body: unknown }[] = []
let app: App | null = null
let host: HTMLElement
beforeEach(() => {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined })
    let data: unknown = []
    if (url.endsWith('/patch-rings')) data = { rings: {}, deployments: [{ slug: 'lab', status: 'active', patch_ring: 0, ring_name: 'canary', current_revision: 4, updated_at: '' }] }
    else if (url.endsWith('/rollouts')) data = [{ ...DETAIL }]
    else if (url.endsWith('/rollouts/r1')) data = DETAIL
    else if (url.endsWith('/rollouts/preview')) data = PV
    else if (url.endsWith('/plans') && init?.method === 'POST') data = { plan_id: 'p9', status: 'pending_approval', risk: 'normal', job_id: null, params_hash: 'h', approvals_required: 1, self_approval: true }
    return { ok: true, status: 200, statusText: 'OK', headers: new Headers(), text: async () => JSON.stringify(data) } as unknown as Response
  }))
})
afterEach(() => { app?.unmount(); host?.remove(); app = null; vi.unstubAllGlobals() })
async function settle() { for (let i = 0; i < 8; i++) { await Promise.resolve(); await nextTick() } await new Promise((r) => setTimeout(r, 0)); await nextTick() }
async function mount(arg = '') {
  route.value = { page: 'rollouts', arg }
  host = document.createElement('div'); document.body.appendChild(host)
  app = createApp(Rollouts); app.mount(host)
  await settle()
}
const as = (role: string) => { session.user = { username: 'alice', role: role as never, csrf_token: 't' }; setCsrf('t') }
const btn = (t: string) => [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === t) as HTMLButtonElement | undefined

describe('Rollouts view', () => {
  it('shows a halted rollout with its reason, targets and only resume/abort for an admin', async () => {
    as('admin'); await mount('r1')
    const d = host.querySelector('[data-testid=rollout-detail]')!
    expect(d.textContent).toMatch(/Halted: lab: health checks critical/)
    expect(d.textContent).toMatch(/Failed/)
    expect(host.querySelector('[data-testid=ctl-resume]')).not.toBeNull()
    expect(host.querySelector('[data-testid=ctl-pause]')).toBeNull()
    ;(host.querySelector('[data-testid=ctl-resume]') as HTMLButtonElement).click(); await settle()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action: 'rollout.resume', params: { rollout_id: 'r1' } })
  })
  it('a viewer sees no controls, no ring selector and no New rollout', async () => {
    as('viewer'); await mount('r1')
    expect(host.querySelector('[data-testid=ctl-abort]')).toBeNull()
    expect(host.querySelector('[data-testid=new-rollout]')).toBeNull()
    expect(host.querySelector('[data-testid=rings] select')).toBeNull()
  })
  it('previews, then proposes the rollout with the previewed hashes', async () => {
    as('admin'); await mount()
    ;(host.querySelector('[data-testid=new-rollout]') as HTMLButtonElement).click(); await settle()
    const name = document.getElementById('ro-name') as HTMLInputElement
    name.value = 'December update'; name.dispatchEvent(new Event('input')); await nextTick()
    ;(document.querySelector('[data-testid=ro-preview]') as HTMLButtonElement).click(); await settle()
    expect(document.body.textContent).toMatch(/Canary ring/)
    ;(document.querySelector('[data-testid=ro-submit]') as HTMLButtonElement).click(); await settle()
    const post = calls.filter((c) => c.method === 'POST' && c.url.endsWith('/plans'))[0]
    expect(post.body).toEqual({ action: 'rollout.create', params: { name: 'December update', changes: {}, targets: PV.params.targets, soak_minutes: 60, health_timeout_minutes: 30, max_parallel: 1 } })
    expect(btn('Approve and start')).toBeDefined()
  })
  it('moving a deployment to another ring is a patch_ring.set plan', async () => {
    as('operator'); await mount()
    const sel = host.querySelector('[data-testid=rings] select') as HTMLSelectElement
    sel.value = '1'; sel.dispatchEvent(new Event('change')); await settle()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action: 'patch_ring.set', params: { deployment_id: 'lab', ring: 1 } })
  })
})
