// Groups and branding of a deployment (roadmap P4.2): shapes of the read endpoints and the client-side checks, which repeat the server's and
// the node agent's rules (ics/ics/deploy/groups.py, branding.py, agent cfgspec) so a mistake is shown before anything is submitted.
export interface Group { name: string; description: string; members: string[]; system: boolean; mail?: string | null
  mail_senders?: Senders | null }
export type Senders = 'organisation' | 'members' | 'anyone'
export interface Groups {
  available: boolean; reason: string | null; deployment: string; domain: string | null; groups: Group[]; people: { username: string; name: string }[]
  truncated: boolean; can_manage: boolean; manage_unavailable_reason: string | null; mail_distribution: boolean
  mail_unavailable_reason?: string | null; mail_senders_available?: boolean; mail_senders_unavailable_reason?: string | null
  mail_members_available?: boolean; mail_members_unavailable_reason?: string | null
}

// who may write to a group address (directory.group.set_mail senders); an agent before 0.10.19 can only keep addresses open, one before
// 0.10.20 cannot keep them to the group's members
export const SENDERS_LABEL: Record<Senders, string> = { organisation: 'Organisation', members: 'Members', anyone: 'Anyone' }
export function defaultSenders(g: Group, available: boolean): Senders {
  return g.mail_senders ?? (available ? 'organisation' : 'anyone')
}

// letters, digits and -; no system names
const NAME = /^[A-Za-z][A-Za-z0-9-]{0,30}[A-Za-z0-9]$/
const RESERVED = ['opencloud', 'org-', 'mail-', 'ou-', 'default-roles', 'offline', 'uma', 'admin', 'realm', 'svc-']
export const DESC = /^([A-Za-z0-9][A-Za-z0-9 .,&()'/+-]{0,99})?$/
export function nameProblem(n: string): string | null {
  if (!n) return null
  if (!NAME.test(n)) return 'Use 2 to 32 letters, digits or -, starting with a letter.'
  if (RESERVED.some((r) => n.toLowerCase().startsWith(r))) return 'This name is reserved for the system. Pick another one.'
  return null
}

// a group mail address: the part before @ (the domain is always the deployment's own); = groups.LOCAL_PART / RESERVED_LOCAL
const LOCAL = /^[a-z][a-z0-9.-]{0,30}[a-z0-9]$/
const RESERVED_LOCAL = ['postmaster', 'abuse', 'hostmaster', 'webmaster', 'mailer-daemon', 'root', 'noreply', 'no-reply', 'admin', 'administrator', 'security']
export function localProblem(v: string): string | null {
  if (!v) return null
  if (!LOCAL.test(v)) return 'Use 2 to 32 lowercase letters, digits, . or -, starting with a letter.'
  if (RESERVED_LOCAL.includes(v)) return 'This address is reserved for the mail server. Pick another one.'
  return null
}

export interface Branding { deployment: string; accent: string | null; has_logo: boolean; logo_type: string | null; logo_sha256: string | null; logo_bytes: number | null }
export const MAX_LOGO = 200_000
export const HEX = /^#[0-9a-fA-F]{6}$/

/** WCAG contrast of white text on the colour (the portal and the server refuse below 4.5). */
export function contrastWithWhite(hex: string): number {
  const ch = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  const l = 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
  return 1.05 / (l + 0.05)
}

/** The image type from the file's first bytes (PNG, JPEG, WebP), or null: the same signatures the server checks. SVG is never accepted. */
export function sniffLogo(b: Uint8Array): 'image/png' | 'image/jpeg' | 'image/webp' | null {
  const at = (i: number, xs: number[]) => xs.every((x, k) => b[i + k] === x)
  if (at(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'image/png'
  if (at(0, [0xff, 0xd8, 0xff])) return 'image/jpeg'
  if (b.length >= 12 && at(0, [0x52, 0x49, 0x46, 0x46]) && at(8, [0x57, 0x45, 0x42, 0x50])) return 'image/webp'
  return null
}

export function toBase64(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s)
}
