// ADR-0021 §3 "Switch to tenant": the console in a tenant context, and the multi-tenant control center (roadmap P4.2).
// The context kept here is PRESENTATION ONLY: every request names the tenant in its path and the server re-checks the session, the
// operator's tenant scope (404 outside it) and the role. Switching in and out is audited server-side (tenant.switch_in / _out); it never
// creates an account or token in the tenant. Stored per browser tab (sessionStorage), and the console works when storage is blocked.
import { reactive } from 'vue'
import { get, post, type PlanCreated } from '../../api'

export interface TenantSummary {
  tenant: { id: string; name: string; slug: string; provisioning_mode: string; disabled: boolean }
  acting_as: { username: string; role: string }
  read_only: boolean; read_only_reason: string | null; can_change: boolean; can_read_people: boolean; customer_approval: boolean
  deployments: { slug: string; status: string; domain: string | null; apps: Record<string, boolean> }[]
  domains: string[]; pending_requests: number; sections: string[]
}
export interface CtxPerson { username: string; email: string; name: string; role: 'admin' | 'user' | 'none'; locked: boolean; system: boolean; groups?: string[] }
export interface CtxDirectory { deployment: string; available: boolean; reason: string | null; domain: string | null; people: CtxPerson[]; truncated: boolean }
export interface CtxRequest {
  id: string; kind: string; target_uid: string | null; summary: string; state: string; state_label: string; approval_mode: string
  requested_by: string; platform: boolean; deployment: string | null; created_at: string; risk: string; error: string | null
}
export interface CcTenant {
  id: string; slug: string; name: string; provisioning_mode: string; disabled: boolean; msp_owned: boolean; domains: string[]
  deployments: { total: number; active: number; failed: number; in_progress: number }
  health: { status: string; checks: number; failing: number; last_check_at: string | null }
  alerts: { open: number; critical: number }; pending_approvals: number; failed_jobs_24h: number
  versions: { deployment: string; status: string; catalog: string | null; portal: string | null; update_available: boolean }[]
  update_available: boolean
  users: { active: number; locked: number; known: boolean; complete: boolean; as_of: string | null }
}
export interface ControlCenter {
  mode: 'single' | 'multi' | null; catalog_version: string | null; checked_at: string; tenants: CcTenant[]
  totals: { tenants: number; deployments: number; unhealthy: number; alerts: number; pending_approvals: number; updates: number; users: number }
}

const enc = encodeURIComponent
export const ctxApi = {
  controlCenter: (users = false) => get<ControlCenter>(`control-center${users ? '?users=true' : ''}`),
  summary: (id: string) => get<TenantSummary>(`tenants/${enc(id)}/admin`),
  users: (id: string) => get<{ directories: CtxDirectory[]; can_change: boolean; read_only_reason: string | null }>(`tenants/${enc(id)}/admin/users`),
  requests: (id: string) => get<CtxRequest[]>(`tenants/${enc(id)}/admin/requests`),
  switchIn: (id: string) => post<TenantSummary>(`tenants/${enc(id)}/switch`),
  switchOut: (id: string) => post<{ ok: boolean }>(`tenants/${enc(id)}/switch/exit`),
}

/** The tenant-context routes behind the people actions. The same typed actions as the deployment page's People panel, submitted
 *  through the tenant context so the request is attributed "platform admin X acting in tenant Y" (and never auto-approved by the tenant). */
export const CTX_ACTION_PATH: Record<string, string> = {
  'directory.account.set': 'admin/users', 'directory.account.lock': 'admin/users/lock', 'directory.account.delete': 'admin/users/delete',
}
/** Groups and branding of a tenant's deployment (roadmap P4.2): one route, the action named in the body (the server allows only these). */
export const CTX_DIRECTORY_ACTIONS = ['directory.group.create', 'directory.group.update', 'directory.group.delete', 'directory.group.set_members',
  'directory.group.set_mail', 'directory.branding.set']
export function tenantSubmitter(tenantId: string) {
  return (action: string, params: Record<string, unknown>) => {
    if (CTX_DIRECTORY_ACTIONS.includes(action)) return post<PlanCreated & { customer_approval_id?: string }>(`tenants/${enc(tenantId)}/admin/directory`, { action, params })
    const p = CTX_ACTION_PATH[action]
    if (!p) return Promise.reject(new Error(`${action} is not available in a tenant context`))
    return post<PlanCreated & { customer_approval_id?: string }>(`tenants/${enc(tenantId)}/${p}`, params)
  }
}

// ---- the context itself (presentation state) ---------------------------------------------------------------------------------
export interface ActiveTenant { id: string; name: string; readOnly: boolean }
const KEY = 'ics-tenant-context'
function load(): ActiveTenant | null {
  try {
    const v = JSON.parse(sessionStorage.getItem(KEY) ?? 'null') as ActiveTenant | null
    return v && typeof v.id === 'string' && typeof v.name === 'string' ? { id: v.id, name: v.name, readOnly: !!v.readOnly } : null
  } catch { return null }
}
function save(v: ActiveTenant | null) {
  try { if (v) sessionStorage.setItem(KEY, JSON.stringify(v)); else sessionStorage.removeItem(KEY) } catch { /* storage blocked: context lasts for this page */ }
}
export const tenantCtx = reactive<{ active: ActiveTenant | null }>({ active: load() })

/** Enter a tenant: the server checks scope and writes tenant.switch_in; resolves with the tenant's summary. */
export async function enterTenant(id: string): Promise<TenantSummary> {
  const s = await ctxApi.switchIn(id)
  tenantCtx.active = { id: s.tenant.id, name: s.tenant.name, readOnly: s.read_only }
  save(tenantCtx.active)
  return s
}
/** Leave the tenant (tenant.switch_out). The local context is cleared even when the server cannot be reached. */
export async function exitTenant(): Promise<string | null> {
  const a = tenantCtx.active
  tenantCtx.active = null
  save(null)
  if (a) { try { await ctxApi.switchOut(a.id) } catch { /* the next audit event still shows the context ended */ } }
  return a?.id ?? null
}
export function clearTenantContext() { tenantCtx.active = null; save(null) }

// ---- display helpers ----------------------------------------------------------------------------------------------------------
/** Same sections, same order, same words as the tenant's portal organisation admin. */
export const SECTION_LABEL: Record<string, string> = { overview: 'Overview', users: 'Users', apps: 'Apps', domains: 'Domains', requests: 'Requests' }
export const contextPath = (id: string, tab = 'overview') => `/tenant-view/${enc(id)}/${tab}`

export function usersText(u: CcTenant['users'], deployments: number): string {
  if (!u.known) return deployments ? 'Not counted yet' : 'No directory'
  return `${u.active} active${u.locked ? `, ${u.locked} locked` : ''}${u.complete ? '' : ' (some directories not counted)'}`
}

/** One line per tenant for "Needs attention", worst first. Empty = nothing to do. */
export function attention(t: CcTenant): { tone: 'bad' | 'warn' | 'info'; text: string }[] {
  const out: { tone: 'bad' | 'warn' | 'info'; text: string }[] = []
  if (t.alerts.critical) out.push({ tone: 'bad', text: `${t.alerts.critical} critical alert${t.alerts.critical > 1 ? 's' : ''}` })
  if (t.deployments.failed) out.push({ tone: 'bad', text: `${t.deployments.failed} failed deployment${t.deployments.failed > 1 ? 's' : ''}` })
  const warn = t.alerts.open - t.alerts.critical
  if (warn > 0) out.push({ tone: 'warn', text: `${warn} warning${warn > 1 ? 's' : ''}` })
  if (t.health.failing && !t.alerts.open) out.push({ tone: 'warn', text: `${t.health.failing} failing check${t.health.failing > 1 ? 's' : ''}` })
  if (t.failed_jobs_24h) out.push({ tone: 'warn', text: `${t.failed_jobs_24h} failed job${t.failed_jobs_24h > 1 ? 's' : ''} today` })
  if (t.pending_approvals) out.push({ tone: 'info', text: `${t.pending_approvals} waiting for approval` })
  if (t.update_available) out.push({ tone: 'info', text: 'Update available' })
  return out
}

/** Sort for the control center: tenants needing attention first (critical > warning > to review), then by name. */
export function byAttention(a: CcTenant, b: CcTenant): number {
  const rank = (t: CcTenant) => { const x = attention(t); return x.some((i) => i.tone === 'bad') ? 0 : x.some((i) => i.tone === 'warn') ? 1 : x.length ? 2 : 3 }
  return rank(a) - rank(b) || a.name.localeCompare(b.name)
}

export const REQUEST_TONE: Record<string, string> = { done: 'ok', failed: 'failed', working: 'running', rejected: 'rejected', waiting_admin: 'pending', waiting_msp: 'pending' }
