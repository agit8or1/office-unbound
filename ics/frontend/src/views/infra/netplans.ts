// Per-tenant network isolation plans (P2.10) offered on Customer networks: network.vnet.ensure, network.isolation.verify and
// deployment.network.move (bound to the plan_hash of its preview). Each is a typed plan reviewed under Approvals.

export interface Candidate { customer: string; customer_name: string; endpoint: string; deployments: string[] }
export interface MovePreview {
  deployment_id: string; from_revision: number; vnet: string; subnet: string; order: string[]; addresses: Record<string, string>
  downtime: { per_vm: Record<string, { order: number; estimated_seconds: number; worst_case_seconds: number; gateway: boolean }>
              service_interruption_estimated_seconds: number; note: string }
  rollback: string[]; host_updates: string[]; steps: string[]; revert_seconds: number; plan_hash: string
}

export const ensurePlan = (endpoint: string, customer: string) => ({ action: 'network.vnet.ensure', params: { endpoint_name: endpoint, customer } })
export const verifyPlan = (endpoint: string, customer: string) => ({ action: 'network.isolation.verify', params: { endpoint_name: endpoint, customer } })
export const movePlan = (pv: MovePreview) =>
  ({ action: 'deployment.network.move', params: { deployment_id: pv.deployment_id, plan_hash: pv.plan_hash, revert_seconds: pv.revert_seconds } })

/** What a tenant's next isolation step is, from its assignment state (null: nothing to do from this page). */
export function nextStep(a: { state: string; in_sync: boolean | null; last_verified_at: string | null; deployments: { on_vnet: boolean }[] }):
  'ensure' | 'verify' | 'move' | null {
  if (a.state !== 'ready') return 'ensure'
  if (a.in_sync !== true || !a.last_verified_at) return 'verify'
  return a.deployments.some((d) => !d.on_vnet) ? 'move' : null
}

/** Expected service interruption of a move in whole minutes (at least 1), for the confirmation text. */
export const downtimeMinutes = (pv: MovePreview): number => Math.max(1, Math.ceil(pv.downtime.service_interruption_estimated_seconds / 60))
