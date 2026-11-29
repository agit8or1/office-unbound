import { describe, expect, it } from 'vitest'
import type { Job, Plan } from './api'
import { DEFAULT_FILTERS, apply, counts, durationMs, fmtDuration, fromQuery, toQuery, toRows } from './jobs'

const NOW = Date.parse('2026-11-29T12:00:00Z')
const t = (minAgo: number) => new Date(NOW - minAgo * 60000).toISOString()
const job = (id: string, plan: string, action: string, status: Job['status'], minAgo: number, runMin: number | null = 1): Job => ({
  id, plan_id: plan, action, status, created_at: t(minAgo), started_at: runMin === null ? null : t(minAgo - 0.1),
  finished_at: runMin === null || status === 'running' || status === 'queued' ? null : t(minAgo - 0.1 - runMin), result: null, error: null })
const plan = (id: string, params: Record<string, unknown>): Plan => ({ id, action: 'x', params, risk: 'low', status: 'approved', requested_by: 'u', decided_by: null, decided_at: null, created_at: t(999) })
const plans = new Map([plan('pa', { deployment_id: 'acme' }), plan('pb', { deployment_id: 'globex' })].map((p) => [p.id, p]))
const jobs = [job('1', 'pa', 'deployment.change', 'failed', 10, 2), job('2', 'pb', 'deployment.change', 'succeeded', 60, 5), job('3', 'pz', 'backup.run', 'running', 3),
  job('4', 'pa', 'backup.run', 'queued', 2, null), job('5', 'pb', 'inventory.refresh', 'succeeded', 3 * 1440, 0.2)]
const rows = toRows(jobs, plans, NOW)

describe('jobs activity center', () => {
  it('names actions in plain language and takes targets from the plan only', () => {
    expect(rows[0]).toMatchObject({ name: 'Update deployment', target: 'acme' })
    expect(rows[2].target).toBeNull()                       // plan not loaded: unknown, not guessed
  })
  it('counts the status views', () => {
    expect(counts(rows)).toEqual({ all: 5, running: 1, queued: 1, failed: 1, succeeded: 2 })
  })
  it('filters by view, action, target, time range and free text', () => {
    const ids = (f: Partial<typeof DEFAULT_FILTERS>) => apply(rows, { ...DEFAULT_FILTERS, ...f }, NOW).map((r) => r.job.id)
    expect(ids({ view: 'failed' })).toEqual(['1'])
    expect(ids({ action: 'backup.run' })).toEqual(['4', '3'])
    expect(ids({ target: 'globex' })).toEqual(['2', '5'])
    expect(ids({ range: '24h' })).toEqual(['4', '3', '1', '2'])
    expect(ids({ q: 'update acme' })).toEqual([])            // one phrase, not separate words
    expect(ids({ q: 'acme' })).toEqual(['4', '1'])
    expect(ids({ q: 'Refresh inventory' })).toEqual(['5'])
  })
  it('sorts by duration and keeps unknown durations last when descending', () => {
    expect(apply(rows, { ...DEFAULT_FILTERS, sort: 'duration' }, NOW).map((r) => r.job.id)).toEqual(['2', '3', '1', '5', '4'])
  })
  it('measures durations from real timestamps only', () => {
    expect(durationMs(jobs[3], NOW)).toBeNull()               // queued, never started
    expect(fmtDuration(durationMs(jobs[0], NOW))).toBe('2 min 0 s')
    expect(fmtDuration(null)).toBe('-')
  })
  it('round-trips filters through the URL, leaving defaults out', () => {
    expect(toQuery(DEFAULT_FILTERS)).toEqual({})
    const f = { ...DEFAULT_FILTERS, view: 'failed' as const, q: 'acme', range: '7d' as const, sort: 'duration' as const, dir: 'asc' as const }
    expect(fromQuery(toQuery(f))).toEqual(f)
    expect(fromQuery({ status: 'bogus', range: 'forever' })).toEqual(DEFAULT_FILTERS)
  })
})
