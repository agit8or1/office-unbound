import { describe, expect, it } from 'vitest'
import { actions, applyParams, secBadge, secLabel, type SecRemediation, type SecResult } from './security'

const res = (issues: SecResult['issues']): SecResult => ({ status: 'red', os: 'ubuntu 24.04', branch: '8.3', installed: 'a', required: 'b', available: null,
  advisories: [], cves: [], pending_restart: false, issues, packages: [], mapi: null })

describe('PHP security helpers', () => {
  it('labels every status with its colour word, never colour alone', () => {
    expect(secLabel('green')).toBe('GREEN · Patched')
    expect(secLabel('red')).toBe('RED · Vulnerable')
    expect(secLabel('gray')).toBe('GRAY · Cannot verify')
    expect(secLabel('na')).toBe('N/A · Not applicable')
    expect(secLabel(null)).toBe('GRAY · Cannot verify')
    expect([secBadge('green'), secBadge('yellow'), secBadge('red'), secBadge('gray'), secBadge('na')]).toEqual(['ok', 'warning', 'critical', 'unknown', 'disabled'])
  })
  it('lists recommended actions worst first, once', () => {
    const r = res([{ severity: 'yellow', category: 'x', message: 'm', action: 'Schedule.' }, { severity: 'red', category: 'x', message: 'm', action: 'Apply.' },
      { severity: 'red', category: 'x', message: 'n', action: 'Apply.' }, { severity: 'green', category: 'x', message: 'o' }])
    expect(actions(r)).toEqual(['Apply.', 'Schedule.'])
    expect(actions(null)).toEqual([])
  })
  it('submits exactly the previewed change, and a disruptive one only with the explicit override', () => {
    const r: SecRemediation = { deployment: 'p', executable: true, reason: null, steps: [], nodes: [], requires_maintenance: true,
      submit_as: { action: 'deployment.change', params: { deployment_id: 'p', changes: {}, plan_hash: 'h'.repeat(64) } } }
    expect(applyParams(r, false)).toBeNull()
    expect(applyParams(r, true)).toEqual({ deployment_id: 'p', changes: {}, plan_hash: 'h'.repeat(64), maintenance: 'override' })
    expect(applyParams({ ...r, requires_maintenance: false }, false)).toEqual({ deployment_id: 'p', changes: {}, plan_hash: 'h'.repeat(64) })
    expect(applyParams({ ...r, executable: false }, true)).toBeNull()
  })
})
