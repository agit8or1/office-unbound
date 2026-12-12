// Validation of the console's "Add a person" form (PeoplePanel.vue), the same rules the ICS enforces (ics/deploy/accounts.py AccountSet).
// Owner 2026-12-12 bug: "add person button is greyed out and doesnt work": the button was disabled with no hint which field was wrong.
// Each field now says what it needs, and the user name is lower-cased as it is typed (the directory only takes lower-case names).
export interface PersonForm { username: string; name: string; password: string }

export const USERNAME_RE = /^[a-z][a-z0-9.-]{0,30}[a-z0-9]$/
export const PASSWORD_RE = /^[A-Za-z0-9_-]{8,128}$/
const NAME_PART = /^[A-Za-z][A-Za-z .'-]{0,62}$/

export function normaliseUsername(v: string): string {
  return v.trim().toLowerCase()
}

export function usernameProblem(v: string): string | null {
  if (!v) return 'Enter a user name.'
  if (v.includes('@')) return 'Only the part before @: the domain is added for you.'
  if (v.length < 2) return 'At least 2 characters.'
  if (v.length > 32) return 'At most 32 characters.'
  if (!/^[a-z]/.test(v)) return 'Start with a letter.'
  if (!/[a-z0-9]$/.test(v)) return 'End with a letter or digit.'
  if (!USERNAME_RE.test(v)) return 'Only lower-case letters, digits, . and -.'
  return null
}

export function nameProblem(v: string): string | null {
  if (!v) return null   // optional
  if (v.length > 61) return 'At most 61 characters.'
  const parts = v.split(/\s+(.*)/s).filter(Boolean)
  if (!parts.every((x) => NAME_PART.test(x))) return "Letters, spaces, . ' and - only; first and last name each start with a letter."
  return null
}

export function passwordProblem(v: string, editing = false): string | null {
  if (!v) return editing ? 'Enter the new password.' : 'Enter a password.'
  if (v.length < 8) return `At least 8 characters (${v.length} so far).`
  if (v.length > 128) return 'At most 128 characters.'
  if (!PASSWORD_RE.test(v)) return 'Letters, digits, - and _ only for now: symbols such as ! @ # are not accepted yet.'
  return null
}

/** The problems that keep the submit button disabled, in field order (empty: the form can be sent). */
export function problems(f: PersonForm, editing = false): string[] {
  const out: string[] = []
  const u = usernameProblem(f.username); if (u) out.push('User name: ' + u)
  const n = nameProblem(f.name); if (n) out.push('Full name: ' + n)
  const p = passwordProblem(f.password, editing); if (p) out.push('Password: ' + p)
  return out
}
