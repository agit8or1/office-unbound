// Plain-language helpers of the deployment's mail settings (MailPanel.vue; ICS deploy/mailadmin.py, roadmap P4.2).
export type Right = 'full_access' | 'send_as' | 'send_on_behalf'
export const RIGHTS: { value: Right; label: string; help: string }[] = [
  { value: 'full_access', label: 'Open and manage', help: 'sees the mailbox in their mail app and can read, file and delete its mail' },
  { value: 'send_as', label: 'Send as', help: 'can send mail that shows only the shared address as sender' },
  { value: 'send_on_behalf', label: 'Send on behalf', help: 'can send mail "on behalf of" the shared address' },
]
export const rightLabel = (r: string) => RIGHTS.find((x) => x.value === r)?.label ?? r

/** 1536 -> "1.5 KB"; null/undefined -> "-". Binary units, as mail and file apps show them. */
export function fmtSize(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return '-'
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB']
  let v = bytes, i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return i === 0 ? `${v} bytes` : `${v >= 10 || Number.isInteger(v) ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

/** "120 MB of 2 GB" / "120 MB, no limit"; the limit in bytes (null = unlimited). */
export function usageText(used: number | null | undefined, limitBytes: number | null | undefined): string {
  const u = used == null ? null : fmtSize(used)
  if (!limitBytes) return u ? `${u}, no limit` : 'No limit'
  return u ? `${u} of ${fmtSize(limitBytes)}` : `Limit ${fmtSize(limitBytes)}`
}

/** A size typed in GB ("", "2", "0.5") -> MB for the action; '' = no limit (null); anything else invalid (undefined). */
export function gbToMb(text: string, maxMb: number): number | null | undefined {
  const t = text.trim().replace(',', '.')
  if (!t) return null
  if (!/^\d+(\.\d+)?$/.test(t)) return undefined
  const mb = Math.round(Number(t) * 1024)
  return mb >= 1 && mb <= maxMb ? mb : undefined
}

/** MB -> the GB text shown in the size box ("" = no limit). */
export const mbToGb = (mb: number | null | undefined) => (mb ? String(Math.round((mb / 1024) * 100) / 100) : '')

const LOCAL = /^[a-z0-9][a-z0-9._-]{0,63}$/
/** Addresses typed one per line or separated by commas; a bare name gets the deployment's domain. `bad` lists what cannot be used. */
export function parseAddresses(text: string, domain: string): { list: string[]; bad: string[] } {
  const list = new Set<string>(), bad: string[] = []
  for (const raw of text.split(/[\s,;]+/)) {
    const a = raw.trim().toLowerCase()
    if (!a) continue
    const [local, dom, extra] = a.includes('@') ? a.split('@') : [a, domain, undefined]
    if (extra !== undefined || !local || !LOCAL.test(local) || dom !== domain) bad.push(raw.trim())
    else list.add(`${local}@${dom}`)
  }
  return { list: [...list].sort(), bad }
}

export const sameList = (a: string[], b: string[]) => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i])
