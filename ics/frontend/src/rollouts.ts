// Patch rings and staged rollouts (ics/ics/rollouts.py, roadmap P5.1). Pure helpers for views/Rollouts.vue; the server decides everything.

export const RING_LABELS: Record<number, string> = { 0: 'Canary', 1: 'Early', 2: 'Broad' }
export const RING_HELP: Record<number, string> = {
  0: 'Updated first. Use for an internal or test deployment you watch closely.',
  1: 'Updated after the canary ring was healthy for its soak time.',
  2: 'Everything else (the default for new deployments).',
}
export const ringLabel = (r: number) => RING_LABELS[r] ?? `Ring ${r}`

export interface RingDeployment { slug: string; status: string; patch_ring: number; ring_name: string; current_revision: number; updated_at: string }
export interface PreviewTarget {
  deployment_id: string; ring: number; ring_name: string; diff_hash: string; plan_hash: string; risk: string; risk_reasons: string[]
  disruptive_steps: string[]; needs_maintenance: boolean; downtime_seconds: number; steps: number
  summary: { added: number; changed: number; removed: number }; step_keys: string[]
}
export interface RolloutPreview {
  targets: PreviewTarget[]; unchanged: { deployment_id: string; ring: number }[]; blocked: { deployment_id: string; ring: number; reason: string }[]
  risk: string; rings: number[]; needs_maintenance_override: boolean; disruptive_deployments: string[]
  params: { changes: Record<string, unknown>; maintenance: string | null; targets: { deployment_id: string; ring: number; diff_hash: string }[] }
}
export interface RolloutTargetRow {
  id: number; slug: string; ring: number; ring_name: string; status: string; plan_id: string | null; job_id: string | null; revision: number | null
  attempts: number; message: string | null; started_at: string | null; finished_at: string | null; verified_at: string | null; plan_status: string | null
}
export interface RolloutSummary {
  id: string; name: string; status: string; risk: string; current_ring: number; ring_soak_until: string | null; halt_reason: string | null
  created_at: string; finished_at: string | null; created_by_name: string | null; total: number; done: number; failed: number
}
export interface RolloutDetail extends RolloutSummary {
  plan_id: string | null; plan_status: string | null; soak_seconds: number; health_timeout_seconds: number; max_parallel: number
  maintenance: string | null; changes: Record<string, unknown>; targets: RolloutTargetRow[]
  rings: { ring: number; ring_name: string; total: number; done: number; failed: number }[]
}
export interface RolloutForm { name: string; soakMinutes: number; healthMinutes: number; maxParallel: number; override: boolean }

/** The rollout.create parameters: exactly what the preview returned (deployments, rings, diff hashes) plus the operator's pacing. */
export function createParams(pv: RolloutPreview, f: RolloutForm): Record<string, unknown> {
  const p: Record<string, unknown> = { name: f.name.trim(), changes: pv.params.changes, targets: pv.params.targets, soak_minutes: f.soakMinutes,
    health_timeout_minutes: f.healthMinutes, max_parallel: f.maxParallel }
  if (f.override) p.maintenance = 'override'
  return p
}

/** Why the form cannot be submitted yet, or null. */
export function formProblem(pv: RolloutPreview | null, f: RolloutForm): string | null {
  if (!pv) return 'Preview the rollout first.'
  if (!pv.targets.length) return 'No deployment would change: nothing to roll out.'
  if (!/^[A-Za-z0-9][A-Za-z0-9 _.,:()+-]{0,79}$/.test(f.name.trim())) return 'Give the rollout a short name (letters, digits, spaces and . , : ( ) + - _).'
  if (pv.disruptive_deployments.length && !f.override) return `Disruptive steps on ${pv.disruptive_deployments.join(', ')}: allow them (maintenance override, high risk) or leave those deployments out.`
  if (!(f.soakMinutes >= 0 && f.soakMinutes <= 10080)) return 'Soak time must be between 0 and 10080 minutes.'
  if (!(f.healthMinutes >= 1 && f.healthMinutes <= 1440)) return 'Health timeout must be between 1 and 1440 minutes.'
  if (!(f.maxParallel >= 1 && f.maxParallel <= 20)) return 'Parallel changes must be between 1 and 20.'
  return null
}

/** Preview targets grouped by ring, lowest (first updated) ring first. */
export function byRing<T extends { ring: number }>(rows: T[]): { ring: number; label: string; rows: T[] }[] {
  const rings = [...new Set(rows.map((r) => r.ring))].sort((a, b) => a - b)
  return rings.map((ring) => ({ ring, label: ringLabel(ring), rows: rows.filter((r) => r.ring === ring) }))
}

/** Which control actions a rollout in this status offers (the server re-checks). */
export function controls(status: string): ('pause' | 'resume' | 'abort')[] {
  if (status === 'running') return ['pause', 'abort']
  if (status === 'paused' || status === 'halted') return ['resume', 'abort']
  return []
}

const TARGET_TEXT: Record<string, string> = {
  pending: 'Waiting for its ring', awaiting_approval: 'Waiting for approval', queued: 'Queued', running: 'Changing', verifying: 'Checking health',
  succeeded: 'Updated and healthy', skipped: 'Nothing to change', failed: 'Failed', cancelled: 'Cancelled',
}
export const targetText = (s: string) => TARGET_TEXT[s] ?? s

/** One line that says where a rollout stands. */
export function stateLine(r: Pick<RolloutSummary, 'status' | 'current_ring' | 'ring_soak_until' | 'halt_reason' | 'done' | 'total'>, now = Date.now()): string {
  const prog = `${r.done} of ${r.total} deployments done`
  if (r.status === 'completed') return `Completed: ${prog}.`
  if (r.status === 'aborted') return `Aborted: ${prog}.` + (r.halt_reason ? ` ${r.halt_reason}` : '')
  if (r.status === 'halted') return `Halted: ${r.halt_reason ?? 'a change or health check failed'}. Nothing new starts until it is resumed.`
  if (r.status === 'paused') return `Paused in the ${ringLabel(r.current_ring).toLowerCase()} ring: ${prog}.`
  if (r.ring_soak_until) {
    const ms = new Date(r.ring_soak_until).getTime() - now
    if (ms > 0) return `${ringLabel(r.current_ring)} ring is healthy and soaking for ${Math.ceil(ms / 60000)} more min: ${prog}.`
  }
  return `Updating the ${ringLabel(r.current_ring).toLowerCase()} ring: ${prog}.`
}

/** Short text for a change set; `{}` means "the current reviewed catalog" (new app versions, configuration revisions, agents). */
export function changesText(c: Record<string, unknown>): string {
  const keys = Object.keys(c ?? {})
  if (!keys.length) return 'Update to the current release (app versions, configuration, node agents)'
  return keys.map((k) => `${k}: ${JSON.stringify(c[k])}`).join('; ')
}
