import { describe, expect, it } from 'vitest'
import { nameProblem, normaliseUsername, passwordProblem, problems, usernameProblem } from './peopleForm'

describe('Add a person form (owner bug 2026-12-12: greyed-out button without a reason)', () => {
  it('accepts a valid person', () => {
    expect(problems({ username: 'jane.doe', name: 'Jane Doe', password: 'Spring-2026_ok' })).toEqual([])
  })
  it('says why each field blocks the button', () => {
    expect(problems({ username: '', name: '', password: '' })).toEqual(['User name: Enter a user name.', 'Password: Enter a password.'])
    expect(passwordProblem('short')).toBe('At least 8 characters (5 so far).')
    expect(passwordProblem('Summer2026!')).toBeNull()                       // symbols (0.13.80)
    expect(passwordProblem('correct horse battery staple')).toBeNull()      // passphrases
    expect(passwordProblem('Pässwörd€42')).toBeNull()
    expect(passwordProblem(' leading-space')).toBe('No space at the start or end.')
    expect(passwordProblem('trailing-space ')).toBe('No space at the start or end.')
    expect(passwordProblem('tab\there-ok?')).toMatch(/no tabs or line breaks/)
    expect(usernameProblem('jane@acme.com')).toMatch(/before @/)
    expect(usernameProblem('j')).toBe('At least 2 characters.')
    expect(usernameProblem('1jane')).toBe('Start with a letter.')
    expect(usernameProblem('jane-')).toBe('End with a letter or digit.')
    expect(usernameProblem('jane_doe')).toBe('Only lower-case letters, digits, . and -.')
    expect(nameProblem('Jane 2')).toMatch(/Letters, spaces/)
    expect(nameProblem('')).toBeNull()
  })
  it('lower-cases the user name instead of refusing it', () => {
    expect(normaliseUsername('  Jane.Doe ')).toBe('jane.doe')
    expect(usernameProblem(normaliseUsername('Jane'))).toBeNull()
  })
})
