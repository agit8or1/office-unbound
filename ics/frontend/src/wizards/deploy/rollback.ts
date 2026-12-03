// "Roll back to revision N" (deployment.rollback, roadmap P5.1). GET /deployments/{slug}/rollback/preview is read-only; the rollback itself
// is submitted only through POST /plans and the normal approval flow (single-admin mode: the admin approves their own plan).
import { get } from '../../api'

export interface RollbackVm {
  name: string; vmid: number; node: string | null; restore_snapshot: string; snapshot_taken_at: string; safety_snapshot: string
  health_checks: string[]; downtime_seconds: number
}
export interface RollbackPreview {
  deployment_id: string; current_revision: number; eligible: boolean; reason: string | null
  target_revision?: number; plan_hash?: string; vms?: RollbackVm[]; order?: string[]; downtime_seconds?: number; data_loss?: string; kept_agent_only?: string[]
}

export const rollbackApi = {
  preview: (slug: string) => get<RollbackPreview>(`deployments/${encodeURIComponent(slug)}/rollback/preview`),
}

/** The button is offered only for a revision the server says is eligible now. */
export function canRollBack(p: RollbackPreview | null): boolean {
  return !!p && p.eligible && typeof p.target_revision === 'number' && /^[0-9a-f]{64}$/.test(p.plan_hash ?? '') && (p.vms?.length ?? 0) > 0
}

export function rollbackParams(p: RollbackPreview): { deployment_id: string; target_revision: number; plan_hash: string } {
  if (!canRollBack(p)) throw new Error('this deployment cannot be rolled back now')
  return { deployment_id: p.deployment_id, target_revision: p.target_revision as number, plan_hash: p.plan_hash as string }
}

export function buttonLabel(p: RollbackPreview | null): string {
  return p && typeof p.target_revision === 'number' ? `Roll back to revision ${p.target_revision}` : 'Roll back'
}

/** One line per VM, in the order the job restores them. */
export function vmRows(p: RollbackPreview | null): { name: string; snapshot: string; taken: string; downtime: number; checks: string }[] {
  return (p?.vms ?? []).map((v) => ({ name: v.name, snapshot: v.restore_snapshot, taken: v.snapshot_taken_at, downtime: v.downtime_seconds,
    checks: v.health_checks.length ? v.health_checks.join(', ') : 'none' }))
}
