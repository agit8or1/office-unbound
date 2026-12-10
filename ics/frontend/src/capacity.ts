// Capacity analytics and forecasts (ics/ics/inventory/capacity.py, roadmap P5.2). Pure helpers for views/Capacity.vue.
import { fmtBytes } from './store'
import type { Pt } from './charts/geometry'

export type Resource = 'storage' | 'node_memory' | 'node_cpu' | 'node_disk' | 'guest_disk'
export interface Forecast {
  endpoint_id: string; endpoint: string; resource: Resource; scope: string; scope_id: string; name: string; node: string; vmid: number | null
  deployment: string | null; current: number; capacity: number | null; unit: 'bytes' | 'pct'; threshold_pct: number; samples: number
  history_hours: number; trend_since?: string | null; r2: number | null; confidence: string; status: 'critical' | 'warning' | 'ok' | 'not_growing' | 'unknown' | 'insufficient'
  days_to_threshold: number | null; days_to_full: number | null; pct: number | null; growth_per_day: number | null; threshold_date?: string
  recommendation: string | null; note?: string
}
export interface ForecastResponse {
  generated_at: string; items: Forecast[]; summary: Record<Forecast['status'], number>
  params: { window_days: number; threshold_pct: number; warn_days: number; crit_days: number }
}
export interface SeriesResponse { points: { ts: string; avg: number; max: number }[]; trend: { ts: string; value: number }[]; forecast: Forecast | null }

export const RESOURCE_LABELS: Record<Resource, string> = {
  storage: 'Storage', node_memory: 'Node memory', node_cpu: 'Node CPU', node_disk: 'Node root disk', guest_disk: 'VM / container disk',
}

const STATUS_TEXT: Record<Forecast['status'], string> = {
  critical: 'Soon', warning: 'Within the horizon', ok: 'Fine', not_growing: 'Not growing', unknown: 'Unknown size', insufficient: 'Too little history',
}
export const statusText = (s: Forecast['status']) => STATUS_TEXT[s] ?? s

export function amount(v: number | null | undefined, unit: Forecast['unit']): string {
  if (v === null || v === undefined) return '-'
  return unit === 'pct' ? `${Math.round(v * 10) / 10}%` : fmtBytes(v)
}

/** "reaches 90 % in 12 days (2026-12-14)", "already above 90 %", "not growing", or why there is no date. */
export function forecastText(f: Forecast): string {
  if (f.status === 'insufficient') return f.trend_since ? 'Changed recently (VMs added or removed): a new trend needs 24 hours' : 'Needs at least 24 hours of history'
  if (f.status === 'unknown') return 'Capacity not reported'
  if (f.days_to_threshold === 0) return `Already at or above ${f.threshold_pct} %`
  if (f.days_to_threshold === null) return 'Not growing'
  const d = f.days_to_threshold < 1 ? 'less than a day' : `${Math.round(f.days_to_threshold)} day${Math.round(f.days_to_threshold) === 1 ? '' : 's'}`
  return `Reaches ${f.threshold_pct} % in ${d}` + (f.threshold_date ? ` (${f.threshold_date})` : '')
}

export function growthText(f: Forecast): string {
  if (f.growth_per_day === null || f.growth_per_day === undefined) return '-'
  const sign = f.growth_per_day > 0 ? '+' : f.growth_per_day < 0 ? '-' : ''
  return `${sign}${amount(Math.abs(f.growth_per_day), f.unit)}/day`
}

/** History points and the fitted trend line for LineChart (values in the resource's unit). */
export function chartSeries(s: SeriesResponse): { name: string; points: Pt[] }[] {
  const now = Date.now()
  const hist = s.points.map((p) => ({ t: new Date(p.ts).getTime(), v: p.avg }))
  const trend = s.trend.map((p) => ({ t: new Date(p.ts).getTime(), v: p.value })).filter((p) => p.t <= now)
  return [{ name: 'Recorded', points: hist }, ...(trend.length ? [{ name: 'Trend', points: trend }] : [])]
}

/** The check.create plan for a forecast alert on one cluster (kind infra, rule capacity_forecast). */
export function alertPlan(endpointId: string, endpointName: string, warnDays = 30, critDays = 7, thresholdPct = 90) {
  const base = endpointName.toLowerCase().replace(/[^a-z0-9_.-]+/g, '-').replace(/^[^a-z0-9]+/, '').replace(/[^a-z0-9]+$/, '') || 'cluster'
  const suffix = '-capacity-forecast'
  return { action: 'check.create', params: { name: base.slice(0, 63 - suffix.length) + suffix, kind: 'infra', interval_seconds: 3600, fail_threshold: 1,
    config: { endpoint_id: endpointId, rule: 'capacity_forecast', threshold_pct: thresholdPct, warn_days: warnDays, crit_days: critDays } } }
}
