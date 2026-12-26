// PHP security compliance of a deployment (GET deployments/{slug}/security, roadmap P2.21). Pure helpers for the Security panel.
export type SecStatus = 'green' | 'yellow' | 'red' | 'gray' | 'na'
export interface SecIssue { severity: SecStatus; category: string; message: string; action?: string }
export interface SecResult {
  status: SecStatus; os: string | null; branch: string | null; installed: string | null; required: string | null; available: string | null
  advisories: { id: string; title: string; url: string; date: string }[]; cves: string[]; pending_restart: boolean; issues: SecIssue[]
  packages: { name: string; installed: string | null; candidate: string | null; below_floor?: boolean }[]
  mapi: { installed: string | null; requires: string | null; compatible: boolean } | null
}
export interface SecNode {
  vm: string; components: string[]; applies: boolean; agent_version: string | null; capable: boolean; status: SecStatus; check: string | null
  last_checked: string | null; result: SecResult | null; history: { at: string; status: SecStatus; message: string }[]
  last_remediation: { status: string; at: string | null; job_id: string | null; error?: string | null } | null
}
export interface SecStatusResponse { deployment: string; status: SecStatus; patch_ring: number | null; nodes: SecNode[]
  baseline: { reviewed: string; sha256: string; advisories: { id: string; title: string; url: string; date: string }[] } }
export interface SecRemediation { deployment: string; executable: boolean; reason: string | null; steps: { key: string; disruptive: boolean }[]
  downtime_seconds?: number; requires_maintenance?: boolean; snapshot_vms?: string[]; risk?: string
  nodes: { vm: string; packages: string[]; installed: string | null; required: string | null; available: string | null; status: SecStatus }[]
  submit_as?: { action: string; params: Record<string, unknown> } }

const LABEL: Record<SecStatus, string> = { green: 'Patched', yellow: 'Attention', red: 'Vulnerable', gray: 'Cannot verify', na: 'Not applicable' }
const BADGE: Record<SecStatus, string> = { green: 'ok', yellow: 'warning', red: 'critical', gray: 'unknown', na: 'disabled' }

/** Text for the status badge: the colour word first (owner brief: GREEN / YELLOW / RED / GRAY / N/A), never colour alone. */
export function secLabel(s: SecStatus | null | undefined): string {
  const k = (s ?? 'gray') as SecStatus
  return `${k === 'na' ? 'N/A' : k.toUpperCase()} · ${LABEL[k] ?? k}`
}
/** The StatusBadge status that gives the matching tone. */
export const secBadge = (s: SecStatus | null | undefined): string => BADGE[(s ?? 'gray') as SecStatus] ?? 'unknown'

/** Recommended actions of a result, worst first, without repeats. */
export function actions(r: SecResult | null): string[] {
  if (!r) return []
  const rank: Record<string, number> = { red: 0, gray: 1, yellow: 2, green: 3, na: 4 }
  return [...new Set([...r.issues].sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9)).map((i) => i.action).filter((a): a is string => !!a))]
}

/** The change the console submits to apply the update (deployment.change to the current catalog); a disruptive one needs the override
 * or a maintenance window, exactly like every other change. */
export function applyParams(r: SecRemediation, override: boolean): Record<string, unknown> | null {
  if (!r.executable || !r.submit_as) return null
  const p: Record<string, unknown> = { ...r.submit_as.params }
  if (r.requires_maintenance) { if (!override) return null; p.maintenance = 'override' }
  return p
}
