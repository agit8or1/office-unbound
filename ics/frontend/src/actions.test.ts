import { describe, expect, it } from 'vitest'
import { actionName, targetOf } from './actions'

describe('action names', () => {
  it('uses plain language for the typed actions, readable words for unknown ones', () => {
    expect(actionName('deployment.change')).toBe('Update deployment')
    expect(actionName('directory.account.set')).toBe('Update user account')
    expect(actionName('directory.account.wipe_devices')).toBe('Remote wipe of mobile devices')
    expect(actionName('directory.mailbox.retire')).toBe('Retire kept mailbox')
    expect(actionName('endpoint.register')).toBe('Connect infrastructure')
    expect(actionName('future.thing_done')).toBe('Future thing done')
    expect(actionName(null)).toBe('-')
  })
  it('reads the target from the plan parameters and never guesses', () => {
    expect(targetOf({ deployment_id: 'acme-prod', changes: {} })).toBe('acme-prod')
    expect(targetOf({ username: 'carla' })).toBe('carla')
    expect(targetOf({ changes: { users: 5 } })).toBeNull()
    expect(targetOf(null)).toBeNull()
  })
})
