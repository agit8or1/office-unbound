import { afterEach, describe, expect, it, vi } from 'vitest'
import { buttonLabel, canRollBack, rollbackApi, rollbackParams, vmRows, type RollbackPreview } from './rollback'

const H = 'a'.repeat(64)
const eligible: RollbackPreview = {
  deployment_id: 'prod', current_revision: 2, eligible: true, reason: null, target_revision: 1, plan_hash: H, downtime_seconds: 360,
  data_loss: 'lost', order: ['acme-prod-files', 'acme-prod-id'],
  vms: [
    { name: 'acme-prod-files', vmid: 101, node: 'pve1', restore_snapshot: 'ou-pre-change-20261203T101500', snapshot_taken_at: '2026-12-03T10:15:00+00:00',
      safety_snapshot: 'ou-pre-rollback-<time of the run>', health_checks: ['files'], downtime_seconds: 180 },
    { name: 'acme-prod-id', vmid: 102, node: 'pve2', restore_snapshot: 'ou-pre-change-20261203T101501', snapshot_taken_at: '2026-12-03T10:15:01+00:00',
      safety_snapshot: 'ou-pre-rollback-<time of the run>', health_checks: [], downtime_seconds: 180 },
  ],
}

describe('deployment rollback', () => {
  afterEach(() => vi.restoreAllMocks())
  it('offers the button only for an eligible preview with a plan hash and VMs', () => {
    expect(canRollBack(eligible)).toBe(true)
    expect(canRollBack(null)).toBe(false)
    expect(canRollBack({ ...eligible, eligible: false, reason: 'another job is running' })).toBe(false)
    expect(canRollBack({ deployment_id: 'prod', current_revision: 1, eligible: false, reason: 'first revision' })).toBe(false)
    expect(canRollBack({ ...eligible, plan_hash: 'x' })).toBe(false)
    expect(canRollBack({ ...eligible, vms: [] })).toBe(false)
    expect(buttonLabel(eligible)).toBe('Roll back to revision 1')
  })
  it('submits exactly the typed parameters bound to the preview', () => {
    expect(rollbackParams(eligible)).toEqual({ deployment_id: 'prod', target_revision: 1, plan_hash: H })
    expect(() => rollbackParams({ ...eligible, eligible: false })).toThrow()
  })
  it('lists the VMs in restore order with their snapshot and checks', () => {
    expect(vmRows(eligible).map((r) => [r.name, r.snapshot, r.checks])).toEqual([
      ['acme-prod-files', 'ou-pre-change-20261203T101500', 'files'], ['acme-prod-id', 'ou-pre-change-20261203T101501', 'none']])
    expect(vmRows(null)).toEqual([])
  })
  it('reads the preview from the read-only endpoint', async () => {
    const f = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(eligible), { status: 200, headers: { 'content-type': 'application/json' } }))
    expect((await rollbackApi.preview('prod')).target_revision).toBe(1)
    expect(String(f.mock.calls[0][0])).toContain('/api/v1/deployments/prod/rollback/preview')
    expect((f.mock.calls[0][1] as RequestInit | undefined)?.method ?? 'GET').toBe('GET')
  })
})
