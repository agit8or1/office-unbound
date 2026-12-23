// Public entry (P2.20, owner 2026-12-17 "simplify ALL processes"): what GET /deployments/{slug}/public-entry returns and how the console
// words it. The retry is the typed action deployment.public.publish (ics/ics/deploy/publicentry.py), approved and run like any change.
export interface PublicEntryLast { at: string; ok: boolean; message: string }
export interface PublicEntryStatus {
  deployment_id: string; gateway: string | null; address: string | null; names: string[]
  last: PublicEntryLast | null; can_publish: boolean; reason: string; grant_command?: string | null
}
export type Badge = 'ok' | 'warning' | 'critical' | 'unknown' | 'disabled'

/** Badge and one-line summary: published, not published (with the helper's reason), never tried, or no public names at all. */
export function publicEntrySummary(s: PublicEntryStatus | null): { badge: Badge; label: string; text: string } {
  if (!s) return { badge: 'unknown', label: 'Unknown', text: 'Not loaded yet.' }
  if (!s.gateway || !s.names.length) return { badge: 'disabled', label: 'N/A', text: 'This deployment has no public names of its own.' }
  if (!s.last) return { badge: 'unknown', label: 'Not published yet', text: 'No publish has run for this deployment yet.' }
  if (s.last.ok) return { badge: 'ok', label: 'Published', text: `Routed to ${s.gateway}${s.address ? ` (${s.address})` : ''}.` }
  return { badge: 'critical', label: 'Not published', text: `The last publish failed: ${s.last.message}` }
}

/** Publish again is offered when it can run and the names are not known to be routed (it stays available as "Publish again" either way). */
export function publishParams(s: PublicEntryStatus | null): { deployment_id: string } | null {
  return s && s.can_publish ? { deployment_id: s.deployment_id } : null
}

/** The root grant command is shown when the names are not (known to be) published: the usual cause of a refusal is a missing grant. */
export function grantHint(s: PublicEntryStatus | null): string | null {
  if (!s || !s.grant_command || (s.last && s.last.ok)) return null
  return s.grant_command
}
