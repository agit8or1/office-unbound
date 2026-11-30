import { describe, expect, it } from 'vitest'
import type { Check, Incident, Job, Plan } from './api'
import { attention, overall, staleChecks, unresolvedFailures, type AttnInput } from './overview'

const NOW = Date.parse('2026-11-29T12:00:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * 60000).toISOString()
const job = (id: string, plan: string, action: string, status: Job['status'], minAgo: number): Job =>
  ({ id, plan_id: plan, action, status, created_at: at(minAgo), started_at: null, finished_at: null, result: null, error: null })
const plan = (id: string, action: string, params: Record<string, unknown>, status: Plan['status'] = 'approved'): Plan =>
  ({ id, action, params, risk: 'low', status, requested_by: 'u', decided_by: null, decided_at: null, created_at: at(100) })
const base: AttnInput = { now: NOW, incidents: [], checks: [], jobs: [], plans: [], deployments: [], apps: [], nodes: [], windows: [], notReady: [], loadErrors: [] }

describe('failed jobs on the overview', () => {
  it('a later success clears a failure only for the same action on the same target', () => {
    const plans = new Map([plan('pa', 'deployment.change', { deployment_id: 'acme' }), plan('pb', 'deployment.change', { deployment_id: 'globex' }),
      plan('pc', 'deployment.change', { deployment_id: 'acme' })].map((p) => [p.id, p]))
    const jobs = [job('j1', 'pa', 'deployment.change', 'failed', 30), job('j2', 'pb', 'deployment.change', 'succeeded', 10)]
    expect(unresolvedFailures(jobs, plans, NOW).map((j) => j.id)).toEqual(['j1'])           // globex's success says nothing about acme
    expect(unresolvedFailures([...jobs, job('j3', 'pc', 'deployment.change', 'succeeded', 5)], plans, NOW)).toEqual([])
  })
  it('never merges failures whose target is unknown', () => {
    const plans = new Map([plan('p1', 'inventory.refresh', {}), plan('p2', 'inventory.refresh', {})].map((p) => [p.id, p]))
    const jobs = [job('a', 'p1', 'inventory.refresh', 'failed', 30), job('b', 'p2', 'inventory.refresh', 'succeeded', 10)]
    expect(unresolvedFailures(jobs, plans, NOW).map((j) => j.id)).toEqual(['a'])
  })
  it('forgets failures older than a week (they stay in Jobs and the audit log)', () => {
    expect(unresolvedFailures([job('old', 'x', 'backup.run', 'failed', 8 * 1440)], new Map(), NOW)).toEqual([])
  })
})

describe('attention and overall health', () => {
  it('is healthy only when everything loaded and nothing needs attention', () => {
    expect(overall(attention(base), true)).toMatchObject({ tone: 'ok', text: 'Healthy' })
  })
  it('is unknown, never healthy, when the health reads failed', () => {
    const items = attention({ ...base, checks: null, incidents: null, loadErrors: ['health checks', 'incidents'] })
    expect(items.map((i) => i.kind)).toEqual(['data', 'data'])
    expect(overall(items, false)).toMatchObject({ tone: 'idle', text: 'Unknown' })
    expect(overall([], false)).toMatchObject({ tone: 'idle', text: 'Unknown' })
  })
  it('sorts critical before warnings before information', () => {
    const inc = (sev: string, min: number): Incident => ({ id: sev + min, check_id: 'c', check_name: 'chk', severity: sev, status: 'open', title: `${sev} ${min}`, message: null,
      opened_at: at(min), acked_at: null, acked_by_username: null, recovered_at: null, escalated_at: null, notify_count: 0 })
    const items = attention({ ...base, incidents: [inc('warning', 5), inc('critical', 50)], plans: [plan('p', 'deployment.change', {}, 'pending_approval')],
      deployments: [{ id: 'acme', name: 'acme', status: 'failed' }] })
    expect(items.map((i) => i.sev)).toEqual(['critical', 'critical', 'warning', 'info'])
    expect(items[items.length - 1].title).toBe('1 change waiting for approval')
    expect(overall(items, true)).toMatchObject({ tone: 'bad', text: 'Critical' })
  })
  it('reports checks that stopped reporting as stale', () => {
    const chk = (name: string, lastMin: number | null, enabled = true): Check => ({ id: name, name, kind: 'http', config: {}, has_secret: false, interval_seconds: 60, fail_threshold: 1,
      recover_threshold: 1, enabled, state: 'ok', consecutive_bad: 0, last_run_at: lastMin === null ? null : at(lastMin), next_run_at: at(60), last_state_change_at: null,
      last_message: null, last_latency_ms: null, remediation: null, active_incident_id: null })
    expect(staleChecks([chk('fresh', 1), chk('old', 30), chk('off', 30, false), chk('never', null)], NOW).map((c) => c.name)).toEqual(['old', 'never'])
  })
})

describe('certificate coverage', () => {
  it('warns when the public certificate does not cover a served name, and links to Network and domains', () => {
    const apps = [{ deployment: 'acme', status: 'ready', health: 'ok', services: [], certificate_uncovered: ['chat.acme.example', 'matrix.acme.example'] },
                  { deployment: 'other', status: 'ready', health: 'ok', services: [], certificate_uncovered: [] }]
    const items = attention({ ...base, apps })
    const c = items.filter((i) => i.kind === 'certificate')
    expect(c).toHaveLength(1)
    expect(c[0]).toMatchObject({ sev: 'warning', title: 'acme: certificate does not cover 2 names', to: '/settings/network' })
    expect(c[0].detail).toContain('chat.acme.example, matrix.acme.example')
  })
})
