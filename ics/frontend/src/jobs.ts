// Jobs activity center (ADR-0022): filtering, sorting and paging of the jobs list, free of Vue so it is unit-tested.
// Targets come from the job's plan parameters only; when they do not name one, the target is unknown and shown as such.
import type { Job, Plan } from './api'
import { actionName, targetOf } from './actions'

export type View = 'all' | 'running' | 'queued' | 'failed' | 'succeeded'
export type Range = 'all' | '24h' | '7d' | '30d'
export type SortKey = 'created' | 'duration' | 'action' | 'status'
export interface Filters { view: View; q: string; action: string; target: string; range: Range; sort: SortKey; dir: 'asc' | 'desc' }
export const DEFAULT_FILTERS: Filters = { view: 'all', q: '', action: '', target: '', range: 'all', sort: 'created', dir: 'desc' }
export interface Row { job: Job; name: string; target: string | null; durationMs: number | null }

const RANGE_MS: Record<Range, number> = { all: Infinity, '24h': 864e5, '7d': 7 * 864e5, '30d': 30 * 864e5 }

export function durationMs(j: Job, now: number): number | null {
  if (!j.started_at) return null
  const end = j.finished_at ? +new Date(j.finished_at) : j.status === 'running' ? now : null
  return end === null ? null : Math.max(0, end - +new Date(j.started_at))
}
export function fmtDuration(ms: number | null): string {
  if (ms === null) return '-'
  const s = Math.round(ms / 1000)
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  return m < 60 ? `${m} min ${s % 60} s` : `${Math.floor(m / 60)} h ${m % 60} min`
}

export function toRows(jobs: Job[], plans: Map<string, Plan>, now: number): Row[] {
  return jobs.map((job) => ({ job, name: actionName(job.action), target: plans.has(job.plan_id) ? targetOf(plans.get(job.plan_id)!.params) : null, durationMs: durationMs(job, now) }))
}

export function counts(rows: Row[]): Record<View, number> {
  const c: Record<View, number> = { all: rows.length, running: 0, queued: 0, failed: 0, succeeded: 0 }
  for (const r of rows) c[r.job.status as View]++
  return c
}

export function apply(rows: Row[], f: Filters, now: number): Row[] {
  const q = f.q.trim().toLowerCase()
  const out = rows.filter((r) => (f.view === 'all' || r.job.status === f.view)
    && (!f.action || r.job.action === f.action)
    && (!f.target || r.target === f.target)
    && now - +new Date(r.job.created_at) <= RANGE_MS[f.range]
    && (!q || `${r.name} ${r.job.action} ${r.target ?? ''} ${r.job.id} ${r.job.plan_id}`.toLowerCase().includes(q)))
  const sign = f.dir === 'asc' ? 1 : -1
  const key = (r: Row): number | string => f.sort === 'duration' ? r.durationMs ?? -1 : f.sort === 'action' ? r.name : f.sort === 'status' ? r.job.status : +new Date(r.job.created_at)
  return out.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : 0) * sign || +new Date(b.job.created_at) - +new Date(a.job.created_at) })
}

/** Filters <-> URL query, so a filtered view can be bookmarked and survives back/forward. Defaults are left out of the URL. */
export function fromQuery(q: Record<string, unknown>): Filters {
  const s = (k: string) => (typeof q[k] === 'string' ? (q[k] as string) : '')
  const pick = <T extends string>(v: string, ok: readonly T[], d: T): T => (ok as readonly string[]).includes(v) ? (v as T) : d
  return {
    view: pick(s('status'), ['all', 'running', 'queued', 'failed', 'succeeded'] as const, 'all'), q: s('q'), action: s('action'), target: s('target'),
    range: pick(s('range'), ['all', '24h', '7d', '30d'] as const, 'all'), sort: pick(s('sort'), ['created', 'duration', 'action', 'status'] as const, 'created'),
    dir: s('dir') === 'asc' ? 'asc' : 'desc',
  }
}
export function toQuery(f: Filters): Record<string, string> {
  const out: Record<string, string> = {}
  if (f.view !== 'all') out.status = f.view
  for (const k of ['q', 'action', 'target'] as const) if (f[k]) out[k] = f[k]
  if (f.range !== 'all') out.range = f.range
  if (f.sort !== 'created') out.sort = f.sort
  if (f.dir !== 'desc') out.dir = f.dir
  return out
}
