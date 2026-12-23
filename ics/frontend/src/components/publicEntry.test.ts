import { describe, expect, it } from 'vitest'
import { grantHint, publicEntrySummary, publishParams, type PublicEntryStatus } from './publicEntry'

const base: PublicEntryStatus = { deployment_id: 'acme', gateway: 'acme-edge', address: '10.0.0.5', names: ['mail.acme.test'], last: null, can_publish: true, reason: '' }

describe('public entry', () => {
  it('says why a publish failed and offers to publish again', () => {
    const s = { ...base, last: { at: '2026-12-23T00:00:00Z', ok: false, message: 'no grant for acme' } }
    expect(publicEntrySummary(s)).toEqual({ badge: 'critical', label: 'Not published', text: 'The last publish failed: no grant for acme' })
    expect(publishParams(s)).toEqual({ deployment_id: 'acme' })
  })
  it('reports published, never tried and no public names', () => {
    expect(publicEntrySummary({ ...base, last: { at: 'x', ok: true, message: 'applied' } }).label).toBe('Published')
    expect(publicEntrySummary(base).label).toBe('Not published yet')
    expect(publicEntrySummary({ ...base, gateway: null, names: [] }).badge).toBe('disabled')
    expect(publicEntrySummary(null).badge).toBe('unknown')
  })
  it('offers nothing when the deployment cannot be published now', () => {
    expect(publishParams({ ...base, can_publish: false, reason: 'busy' })).toBeNull()
    expect(publishParams(null)).toBeNull()
  })
  it('shows the grant command until the names are published', () => {
    const g = { ...base, grant_command: 'sudo ou-public-route grant acme --gateway 10.0.0.5/32 --name mail.acme.test' }
    expect(grantHint({ ...g, last: { at: 'x', ok: false, message: 'refused' } })).toBe(g.grant_command)
    expect(grantHint(g)).toBe(g.grant_command)
    expect(grantHint({ ...g, last: { at: 'x', ok: true, message: 'applied' } })).toBeNull()
    expect(grantHint(base)).toBeNull()
  })
})
