// ADR-0021: tenants (customers) as the console shows them. Read side only; changes stay typed actions.
import { get } from '../../api'

export interface TenantVm {
  name: string; role: string | null; components: string[]; cores: number | null; memory_mb: number | null; disk_gb: number; storage: string[]
  endpoint: string | null; node: string | null; vmid: number | null; state: string
  agent: { status: string; version: string | null; address: string; last_seen_at: string | null } | null
  health: { status: string; checks: number; failing: string[] }
}
export interface TenantDeployment { slug: string; status: string; domain: string | null; components: string[]; vms?: TenantVm[] }
export interface Tenant {
  id: string; slug: string; name: string; provisioning_mode: 'auto' | 'customer_approval' | 'monitoring_only'; msp_owned: boolean; disabled: boolean
  deployments: TenantDeployment[]; domains: string[]
  contact_name?: string | null; contact_email?: string | null; created_at?: string
}
export interface DnsRow {
  group: string; name: string; type: string; expected: string; status: 'ok' | 'missing' | 'differs' | 'unknown' | 'not_available'
  found: string[]; why: string; how: string; required: boolean
}
export interface DnsResult {
  deployment: string; domain: string | null; available: boolean; reason?: string; rows: DnsRow[]; checked_at: string | null
  cached?: boolean; public_ipv4?: string | null; summary?: Record<string, number>; note?: string
}

export const tenantsApi = {
  list: () => get<{ mode: 'single' | 'multi' | null; tenants: Tenant[] }>('tenants'),
  one: (id: string) => get<Tenant>(`tenants/${encodeURIComponent(id)}`),
  deploymentDns: (deployment: string, refresh = false) =>
    get<DnsResult>(`deployments/${encodeURIComponent(deployment)}/dns${refresh ? '?refresh=true' : ''}`),
  dns: (id: string, deployment: string, refresh = false) =>
    get<DnsResult>(`tenants/${encodeURIComponent(id)}/dns?deployment=${encodeURIComponent(deployment)}${refresh ? '&refresh=true' : ''}`),
}

export const MODE_LABEL: Record<Tenant['provisioning_mode'], string> = {
  auto: 'Changes run after your own approval', customer_approval: 'The tenant approves changes too', monitoring_only: 'Monitoring only',
}

/** Display of one DNS row: a missing optional record is a suggestion, not a failure. */
export function dnsTone(r: DnsRow): { s: string; text: string } {
  if (r.status === 'ok') return { s: 'ok', text: 'OK' }
  if (r.status === 'not_available') return { s: 'disabled', text: 'Not available' }
  if (r.status === 'unknown') return { s: 'unknown', text: 'Could not check' }
  const word = r.status === 'missing' ? 'Missing' : 'Different'
  return r.required ? { s: 'failed', text: word } : { s: 'pending', text: word + ' (optional)' }
}

// DNS values can be very long (a DKIM key is ~400 characters with no spaces): the table shows the start and keeps the whole value one click
// away (Copy copies all of it). Owner 2026-12-10: the DKIM key squeezed the Mail table and pushed Found and Status off the page.
export const DNS_CLIP = 48
export const dnsLong = (v: string) => v.length > DNS_CLIP
export const dnsClip = (v: string) => (dnsLong(v) ? v.slice(0, DNS_CLIP - 1) + '…' : v)

export const DNS_GROUPS = ['Web names', 'Mail', 'Client setup', 'Certificates']

/** One block for the DNS provider (P2.20: paste once instead of copying row by row): the records that are missing or differ, in
 * zone-file form (`name TTL IN TYPE value`), required ones first. TXT values are quoted and split into 255-character strings. */
export function dnsZoneText(rows: DnsRow[], ttl = 3600): string {
  const todo = rows.filter((r) => (r.status === 'missing' || r.status === 'differs') && r.expected && r.expected !== '-')
  todo.sort((a, b) => Number(b.required) - Number(a.required))
  const val = (r: DnsRow) => {
    if (r.type !== 'TXT') return r.expected
    const parts = r.expected.replace(/^"|"$/g, '').match(/.{1,255}/g) ?? ['']
    return parts.map((p) => `"${p.replace(/(["\\])/g, '\\$1')}"`).join(' ')
  }
  const fqdn = (n: string) => (n.endsWith('.') ? n : n + '.')
  return todo.map((r) => `${fqdn(r.name)} ${ttl} IN ${r.type} ${val(r)}${r.required ? '' : ' ; optional'}`).join('\n')
}
