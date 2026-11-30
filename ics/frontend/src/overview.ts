// Overview dashboard logic (ADR-0022), kept free of Vue so it is unit-tested: what needs attention, the overall health, and which
// failed jobs still matter. Rules: a failed or missing read is never reported as healthy; a success clears a failure only for the same
// action on the same target; nothing is estimated.
import type { Check, Incident, Job, Plan } from './api'
import { actionName, targetOf } from './actions'
import type { Health } from './infra'

export type Sev = 'critical' | 'warning' | 'info'
export interface Attn { sev: Sev; title: string; detail?: string; to: string; at?: string; kind: string }
const SEV_RANK: Record<Sev, number> = { critical: 0, warning: 1, info: 2 }

/** Identity of what a job worked on: action + target from its plan, or the plan itself when the target is unknown (never merged). */
export function jobKey(j: Job, plans: Map<string, Plan>): string {
  const p = plans.get(j.plan_id)
  const t = p ? targetOf(p.params) : null
  return `${j.action}|${t ?? 'plan:' + j.plan_id}`
}

/** Failed jobs of the last `days` days that no later success of the same action on the same target has superseded. Newest first. */
export function unresolvedFailures(jobs: Job[], plans: Map<string, Plan>, now: number, days = 7): Job[] {
  const lastOk = new Map<string, number>()
  for (const j of jobs) if (j.status === 'succeeded') { const k = jobKey(j, plans); lastOk.set(k, Math.max(lastOk.get(k) ?? 0, +new Date(j.created_at))) }
  return jobs.filter((j) => j.status === 'failed' && now - +new Date(j.created_at) < days * 86400e3 && +new Date(j.created_at) > (lastOk.get(jobKey(j, plans)) ?? 0))
    .sort((a, b) => +new Date(b.created_at) - +new Date(a.created_at))
}

/** Enabled checks that have not reported for three intervals (at least five minutes): their state is old news, not current health. */
export function staleChecks(checks: Check[], now: number): Check[] {
  return checks.filter((c) => {
    if (!c.enabled) return false
    const limit = Math.max(3 * (c.interval_seconds || 60), 300) * 1000
    if (c.last_run_at) return now - +new Date(c.last_run_at) > limit
    return !!c.next_run_at && now - +new Date(c.next_run_at) > limit     // never ran although it was due long ago
  })
}

export interface DeploymentHealth { deployment: string; status: string; health: string; services: { title: string; status: string }[]; last_check_at?: string | null; certificate_uncovered?: string[] }
export interface AttnInput {
  now: number
  incidents: Incident[] | null; checks: Check[] | null; jobs: Job[] | null; plans: Plan[] | null
  deployments: { id: string; name: string; status: string }[] | null
  apps: DeploymentHealth[] | null
  nodes: { id: string; name: string; status: string }[]
  windows: { id: string; name: string; starts_at: string; ends_at: string; active: boolean }[] | null
  notReady: string[]
  loadErrors: string[]              // names of reads that failed ("health checks", "incidents", ...)
}

export const dur = (ms: number) => {
  const m = Math.max(0, Math.round(ms / 60000))
  return m < 60 ? `${m} min` : m < 2880 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} days`
}
const ago = (now: number, at: string) => dur(now - +new Date(at))

/** "Create user (3), Update deployment": each name once with its count, at most three names. */
export function summarise(names: string[]): string {
  const c = new Map<string, number>()
  for (const n of names) c.set(n, (c.get(n) ?? 0) + 1)
  const parts = [...c].map(([n, k]) => (k > 1 ? `${n} (${k})` : n))
  return parts.slice(0, 3).join(', ') + (parts.length > 3 ? `, ${parts.length - 3} more` : '')
}

export function attention(x: AttnInput): Attn[] {
  const out: Attn[] = []
  if (x.notReady.length) out.push({ sev: 'critical', kind: 'console', title: 'Console service not ready', detail: x.notReady.join(', ').replace(/_/g, ' ') + '. Operations may be delayed.', to: '/system' })
  for (const e of x.loadErrors) out.push({ sev: 'warning', kind: 'data', title: `Could not load ${e}`, detail: 'Status shown here may be incomplete until this loads again.', to: e === 'incidents' ? '/incidents' : e === 'jobs' ? '/jobs' : '/checks' })
  for (const i of x.incidents ?? []) out.push({ sev: i.severity === 'critical' ? 'critical' : 'warning', kind: 'incident', title: i.title, detail: `${i.check_name} · open for ${ago(x.now, i.opened_at)}${i.acked_at ? ' · acknowledged' : ''}`, to: `/incidents/${i.id}`, at: i.opened_at })
  for (const n of x.nodes.filter((n) => ['offline', 'down', 'unreachable', 'unknown'].includes(n.status))) out.push({ sev: 'critical', kind: 'node', title: `Node ${n.name} is ${n.status}`, to: `/infrastructure/nodes/${encodeURIComponent(n.id)}` })
  for (const d of (x.deployments ?? []).filter((d) => d.status === 'failed')) out.push({ sev: 'critical', kind: 'deployment', title: `Deployment ${d.name} failed`, detail: 'Open it to see the failed step and retry or remove it.', to: `/deployments/${encodeURIComponent(d.id)}` })
  for (const a of (x.apps ?? []).filter((a) => a.health === 'critical')) {
    const down = a.services.filter((s) => s.status === 'critical').map((s) => s.title)
    out.push({ sev: 'critical', kind: 'service', title: `${a.deployment}: ${down.length ? down.join(', ') + (down.length > 1 ? ' are' : ' is') + ' down' : 'services down'}`, to: `/deployments/${encodeURIComponent(a.deployment)}` })
  }
  // the public certificate no longer covers every served name (an app was added in place): browsers warn there until it is issued again
  for (const a of (x.apps ?? []).filter((a) => a.certificate_uncovered?.length)) {
    const n = a.certificate_uncovered!
    out.push({ sev: 'warning', kind: 'certificate', title: `${a.deployment}: certificate does not cover ${n.length === 1 ? n[0] : `${n.length} names`}`,
      detail: `${n.slice(0, 3).join(', ')}${n.length > 3 ? '…' : ''}. Browsers warn there until you issue the certificate again (Network and domains).`, to: '/settings/network' })
  }
  const plans = new Map((x.plans ?? []).map((p) => [p.id, p]))
  for (const j of unresolvedFailures(x.jobs ?? [], plans, x.now).slice(0, 5)) {
    const t = plans.get(j.plan_id) ? targetOf(plans.get(j.plan_id)!.params) : null
    out.push({ sev: 'warning', kind: 'job', title: `${actionName(j.action)} failed${t ? ` (${t})` : ''}`, detail: `${ago(x.now, j.created_at)} ago`, to: `/jobs/${j.id}`, at: j.created_at })
  }
  const stale = staleChecks(x.checks ?? [], x.now)
  if (stale.length) out.push({ sev: 'warning', kind: 'stale', title: `${stale.length} health check${stale.length > 1 ? 's have' : ' has'} not reported recently`, detail: stale.slice(0, 3).map((c) => c.name).join(', ') + (stale.length > 3 ? '…' : ''), to: '/checks' })
  const pending = (x.plans ?? []).filter((p) => p.status === 'pending_approval')
  if (pending.length) out.push({ sev: 'info', kind: 'approval', title: `${pending.length} change${pending.length > 1 ? 's' : ''} waiting for approval`, detail: summarise(pending.map((p) => actionName(p.action))), to: pending.length === 1 ? `/plans/${pending[0].id}` : '/plans' })
  for (const w of (x.windows ?? []).filter((w) => w.active)) out.push({ sev: 'info', kind: 'maintenance', title: `Maintenance in progress: ${w.name}`, detail: `until ${new Date(w.ends_at).toLocaleString()}`, to: '/maintenance' })
  for (const w of (x.windows ?? []).filter((w) => !w.active && +new Date(w.starts_at) > x.now && +new Date(w.starts_at) - x.now < 86400e3)) out.push({ sev: 'info', kind: 'maintenance', title: `Maintenance starts in ${dur(+new Date(w.starts_at) - x.now)}: ${w.name}`, to: '/maintenance' })
  return out.sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev] || +new Date(b.at ?? 0) - +new Date(a.at ?? 0))
}

/** Overall health from the attention list. Unknown whenever the health reads failed: an empty answer is not a healthy answer. */
export function overall(items: Attn[], healthLoaded: boolean): { tone: Health; text: string; sub: string } {
  const crit = items.filter((i) => i.sev === 'critical').length, warn = items.filter((i) => i.sev === 'warning').length
  if (crit) return { tone: 'bad', text: 'Critical', sub: `${crit} critical${warn ? `, ${warn} warning${warn > 1 ? 's' : ''}` : ''}` }
  if (!healthLoaded) return { tone: 'idle', text: 'Unknown', sub: 'Health data could not be loaded' }
  if (warn) return { tone: 'warn', text: 'Needs attention', sub: `${warn} warning${warn > 1 ? 's' : ''}` }
  return { tone: 'ok', text: 'Healthy', sub: 'All monitored services are passing' }
}
