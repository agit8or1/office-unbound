// Per-browser console preferences: sidebar mode, which navigation sections are open, theme, recently visited pages and the display
// density. Conveniences only: nothing here grants or hides anything the server decides, and the console works when storage is blocked.
import { reactive, watch } from 'vue'

export type ThemePref = 'system' | 'light' | 'dark'
export interface Recent { path: string; title: string; at: number }
export interface Prefs { collapsed: boolean; open: string[]; theme: ThemePref; recent: Recent[]; dense: boolean }

const KEY = 'ics-prefs'
const LEGACY_THEME = 'ics-theme'
export const DEFAULTS: Prefs = { collapsed: false, open: [], theme: 'system', recent: [], dense: false }

export function parsePrefs(raw: string | null, legacyTheme: string | null = null): Prefs {
  let v: Partial<Prefs> = {}
  try { v = raw ? (JSON.parse(raw) as Partial<Prefs>) : {} } catch { v = {} }
  const theme: ThemePref = v.theme === 'light' || v.theme === 'dark' || v.theme === 'system' ? v.theme
    : legacyTheme === 'light' || legacyTheme === 'dark' ? legacyTheme : 'system'
  return {
    collapsed: v.collapsed === true,
    open: Array.isArray(v.open) ? v.open.filter((x): x is string => typeof x === 'string').slice(0, 10) : [],
    theme,
    recent: Array.isArray(v.recent) ? v.recent.filter((r) => r && typeof r.path === 'string' && typeof r.title === 'string').slice(0, 8) : [],
    dense: v.dense === true,
  }
}

function read(): Prefs {
  try { return parsePrefs(localStorage.getItem(KEY), localStorage.getItem(LEGACY_THEME)) } catch { return { ...DEFAULTS } }
}
export const prefs = reactive<Prefs>(read())
watch(prefs, (p) => { try { localStorage.setItem(KEY, JSON.stringify(p)) } catch { /* storage may be blocked */ } }, { deep: true })

/** Most recent first, one entry per path, at most 8; query strings are dropped so filters never leak into the list. */
export function pushRecent(list: Recent[], path: string, title: string, at = Date.now()): Recent[] {
  const p = path.split('?')[0]
  if (!title || p === '/login' || p === '/enroll') return list
  return [{ path: p, title, at }, ...list.filter((r) => r.path !== p)].slice(0, 8)
}

export function applyTheme(t: ThemePref) {
  if (t === 'system') document.documentElement.removeAttribute('data-theme')
  else document.documentElement.setAttribute('data-theme', t)
}
export const isDark = (t: ThemePref) => t === 'dark' || (t === 'system' && typeof window !== 'undefined' && !!window.matchMedia?.('(prefers-color-scheme: dark)').matches)
