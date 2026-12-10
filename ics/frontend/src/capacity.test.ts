import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, nextTick, type App } from 'vue'
import { session } from './store'
import { setCsrf } from './api'
import { alertPlan, amount, chartSeries, forecastText, growthText, statusText, type Forecast } from './capacity'
import { NAV } from './nav'
import { hasPath } from './router'
import { STANDARD_RULES } from './views/infra/standardAlerts'
import Capacity from './views/Capacity.vue'

const GiB = 1024 ** 3
const F: Forecast = {
  endpoint_id: 'e1', endpoint: 'pve', resource: 'storage', scope: 'storage', scope_id: 's1', name: 'local-lvm', node: 'pve01', vmid: null, deployment: null,
  current: 47 * GiB, capacity: 100 * GiB, unit: 'bytes', threshold_pct: 90, samples: 48, history_hours: 47, r2: 1, confidence: 'high', status: 'critical',
  days_to_threshold: 1.8, days_to_full: 2.2, pct: 47, growth_per_day: 24 * GiB, threshold_date: '2026-12-04',
  recommendation: 'Storage local-lvm reaches 90 % within 2 days: grow the storage.',
}

describe('capacity helpers', () => {
  it('explains a forecast in plain words', () => {
    expect(forecastText(F)).toBe('Reaches 90 % in 2 days (2026-12-04)')
    expect(forecastText({ ...F, days_to_threshold: 0.4, threshold_date: undefined })).toBe('Reaches 90 % in less than a day')
    expect(forecastText({ ...F, days_to_threshold: 0 })).toBe('Already at or above 90 %')
    expect(forecastText({ ...F, days_to_threshold: null, status: 'not_growing' })).toBe('Not growing')
    expect(forecastText({ ...F, status: 'insufficient' })).toMatch(/24 hours/)
    expect(forecastText({ ...F, status: 'insufficient', trend_since: '2026-12-10T23:00:00Z' })).toMatch(/^Changed recently/)
    expect(statusText('warning')).toBe('Within the horizon')
  })
  it('formats amounts and trends in the resource unit', () => {
    expect(amount(47 * GiB, 'bytes')).toBe('47.0 GiB')
    expect(amount(21.33, 'pct')).toBe('21.3%')
    expect(growthText(F)).toBe('+24.0 GiB/day')
    expect(growthText({ ...F, growth_per_day: null })).toBe('-')
  })
  it('charts history and the past part of the trend line', () => {
    const now = Date.now()
    const s = chartSeries({ points: [{ ts: new Date(now - 3600e3).toISOString(), avg: 1, max: 1 }], forecast: F,
      trend: [{ ts: new Date(now - 7200e3).toISOString(), value: 0 }, { ts: new Date(now - 1).toISOString(), value: 2 }, { ts: new Date(now + 86400e3).toISOString(), value: 9 }] })
    expect(s.map((x) => [x.name, x.points.length])).toEqual([['Recorded', 1], ['Trend', 2]])
  })
  it('builds a read-only forecast alert plan, also offered among the standard alerts', () => {
    expect(alertPlan('e1', 'My PVE!')).toEqual({ action: 'check.create', params: { name: 'my-pve-capacity-forecast', kind: 'infra', interval_seconds: 3600, fail_threshold: 1,
      config: { endpoint_id: 'e1', rule: 'capacity_forecast', threshold_pct: 90, warn_days: 30, crit_days: 7 } } })
    expect(alertPlan('e1', 'x'.repeat(80)).params.name.length).toBeLessThanOrEqual(63)
    expect(STANDARD_RULES.some((r) => r.rule === 'capacity_forecast')).toBe(true)
    expect(hasPath('/capacity')).toBe(true)
    expect(NAV.flatMap((s) => s.items).some((i) => i.to === '/capacity')).toBe(true)
  })
})

let calls: { url: string; method: string; body: unknown }[] = []
let app: App | null = null
let host: HTMLElement
beforeEach(() => {
  calls = []
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) : undefined })
    let data: unknown = {}
    if (url.includes('/capacity/forecast')) data = { generated_at: '', items: [F, { ...F, scope_id: 'n1', resource: 'node_memory', name: 'pve02', status: 'insufficient', days_to_threshold: null, pct: null, recommendation: null }],
      summary: { critical: 1, warning: 0, ok: 0, not_growing: 0, unknown: 0, insufficient: 1 }, params: { window_days: 30, threshold_pct: 90, warn_days: 30, crit_days: 7 } }
    else if (url.includes('/capacity/series')) data = { points: [{ ts: new Date().toISOString(), avg: 47 * GiB, max: 47 * GiB }], trend: [], forecast: F }
    else if (url.endsWith('/plans') && init?.method === 'POST') data = { plan_id: 'p1', status: 'approved', risk: 'low', job_id: 'j1', params_hash: 'h', approvals_required: 1 }
    return { ok: true, status: 200, statusText: 'OK', headers: new Headers(), text: async () => JSON.stringify(data) } as unknown as Response
  }))
})
afterEach(() => { app?.unmount(); host?.remove(); app = null; vi.unstubAllGlobals() })
async function settle() { for (let i = 0; i < 8; i++) { await Promise.resolve(); await nextTick() } await new Promise((r) => setTimeout(r, 0)); await nextTick() }
async function mount(role: string) {
  session.user = { username: 'vera', role: role as never, csrf_token: 't' }; setCsrf('t')
  host = document.createElement('div'); document.body.appendChild(host)
  app = createApp(Capacity); app.mount(host)
  await settle()
}

describe('Capacity view', () => {
  it('lists forecasts soonest first and opens the series with its recommendation', async () => {
    await mount('viewer')
    expect(calls[0].url).toContain('/capacity/forecast?window_days=30&warn_days=30&crit_days=7')
    const rows = [...host.querySelectorAll('tbody tr')].map((r) => r.textContent ?? '')
    expect(rows[0]).toMatch(/local-lvm/)
    expect(rows[0]).toMatch(/Reaches 90 % in 2 days/)
    expect(rows[1]).toMatch(/Too little history/)
    expect(host.textContent).not.toMatch(/Add forecast alert/)                 // viewers cannot propose alert rules
    ;(host.querySelector('tbody button') as HTMLButtonElement).click(); await settle()
    expect(calls.some((c) => c.url.includes('/capacity/series?resource=storage&id=s1'))).toBe(true)
    expect(host.querySelector('[data-testid=cap-detail]')?.textContent).toMatch(/grow the storage/)
  })
  it('an operator proposes a forecast alert as a check.create plan', async () => {
    await mount('operator')
    ;([...host.querySelectorAll('button')].find((b) => b.textContent?.trim() === 'Add forecast alert') as HTMLButtonElement).click(); await settle()
    const p = calls.find((c) => c.method === 'POST')!
    expect((p.body as { action: string; params: { config: { rule: string } } }).params.config.rule).toBe('capacity_forecast')
    expect(host.textContent).toMatch(/Forecast alert created/)
  })
})
