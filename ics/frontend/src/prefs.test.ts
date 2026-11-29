import { describe, expect, it } from 'vitest'
import { parsePrefs, pushRecent } from './prefs'

describe('console preferences', () => {
  it('falls back to defaults on missing or broken storage, and takes over the old theme key', () => {
    expect(parsePrefs(null)).toEqual({ collapsed: false, open: [], theme: 'system', recent: [], dense: false })
    expect(parsePrefs('{not json')).toMatchObject({ theme: 'system' })
    expect(parsePrefs(null, 'dark').theme).toBe('dark')
    expect(parsePrefs('{"theme":"light"}', 'dark').theme).toBe('light')
    expect(parsePrefs('{"theme":"purple","collapsed":"yes","open":[1,"ops"]}')).toMatchObject({ theme: 'system', collapsed: false, open: ['ops'] })
  })
  it('keeps recent pages unique, newest first, at most eight, without query strings or sign-in pages', () => {
    let r = pushRecent([], '/jobs?status=failed', 'Jobs', 1)
    r = pushRecent(r, '/plans', 'Approvals', 2)
    r = pushRecent(r, '/jobs', 'Jobs', 3)
    expect(r.map((x) => x.path)).toEqual(['/jobs', '/plans'])
    expect(pushRecent(r, '/login', 'Sign in')).toBe(r)
    for (let i = 0; i < 12; i++) r = pushRecent(r, `/p${i}`, `P${i}`)
    expect(r).toHaveLength(8)
  })
})
