import { describe, expect, it } from 'vitest'
import { downtimeMinutes, ensurePlan, movePlan, nextStep, verifyPlan, type MovePreview } from './netplans'

const pv = { deployment_id: 'demo', plan_hash: 'b'.repeat(64), revert_seconds: 180,
             downtime: { per_vm: {}, service_interruption_estimated_seconds: 610, note: '' } } as unknown as MovePreview

describe('tenant network plans', () => {
  it('builds the typed plans', () => {
    expect(ensurePlan('agit8or1', 'acme')).toEqual({ action: 'network.vnet.ensure', params: { endpoint_name: 'agit8or1', customer: 'acme' } })
    expect(verifyPlan('agit8or1', 'acme').action).toBe('network.isolation.verify')
    expect(movePlan(pv)).toEqual({ action: 'deployment.network.move', params: { deployment_id: 'demo', plan_hash: 'b'.repeat(64), revert_seconds: 180 } })
  })
  it('offers ensure, then verify, then move', () => {
    const base = { state: 'ready', in_sync: true, last_verified_at: '2026-12-04T00:00:00Z', deployments: [{ on_vnet: false }] }
    expect(nextStep({ ...base, state: 'failed' })).toBe('ensure')
    expect(nextStep({ ...base, in_sync: null })).toBe('verify')
    expect(nextStep({ ...base, last_verified_at: null })).toBe('verify')
    expect(nextStep(base)).toBe('move')
    expect(nextStep({ ...base, deployments: [{ on_vnet: true }] })).toBeNull()
  })
  it('rounds the interruption up to minutes', () => {
    expect(downtimeMinutes(pv)).toBe(11)
  })
})
