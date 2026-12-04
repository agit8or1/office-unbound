// Network isolation setup (P2.10), pure model for NetworkSetup.vue: the cluster's network settings (network.endpoint.configure) and the node
// preparation run by Office Unbound over an administrator's SSH session (provider.ssh.sdn_preview / provider.ssh.sdn_prepare).

export interface Flows {
  icsIp: string; callbackPorts: string; dns: string; ntp: string; publishedTcp: string; publishedUdp: string; routeVia: string
}
export interface NetSettings { zone: string; supernet: string; bootstrapBridge: string; flows: Flows }

/** This site's values from docs/admin/proxmox-sdn-isolation.md part B (UDP 10000: meetings media). */
export const newSettings = (): NetSettings => ({
  zone: 'oucust', supernet: '10.64.0.0/16', bootstrapBridge: 'vmbr0',
  flows: { icsIp: '192.168.22.167', callbackPorts: '8444, 8446', dns: '192.168.22.1', ntp: '192.168.22.1', publishedTcp: '25, 465, 587, 993',
           publishedUdp: '10000', routeVia: '192.168.22.17' },
})

export const CONSOLE_PORTS = [443, 4443, 8088]
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const list = (s: string): string[] => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const ports = (s: string): number[] => list(s).map((x) => Number(x))

export function validateSettings(s: NetSettings): Record<string, string> {
  const e: Record<string, string> = {}
  if (!/^[a-z][a-z0-9]{1,7}$/.test(s.zone)) e.zone = '2-8 lowercase letters or digits, starting with a letter.'
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(s.supernet.trim())
  if (!m || !IPV4.test(m[1]) || Number(m[2]) > 22 || Number(m[2]) < 8) e.supernet = 'A private IPv4 range of /22 or larger, for example 10.64.0.0/16.'
  if (!/^[A-Za-z0-9_.-]{1,10}$/.test(s.bootstrapBridge)) e.bootstrapBridge = 'A bridge name, for example vmbr0.'
  const f = s.flows
  if (!IPV4.test(f.icsIp.trim())) e.icsIp = 'This server\'s IPv4 address as the cluster sees it.'
  const cb = ports(f.callbackPorts)
  if (!cb.length || cb.some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) e.callbackPorts = 'One or more ports, for example 8444, 8446.'
  else if (cb.some((p) => CONSOLE_PORTS.includes(p))) e.callbackPorts = `Never a console port (${CONSOLE_PORTS.join(', ')}): customer VMs would reach the console.`
  if (!list(f.dns).length || list(f.dns).some((x) => !IPV4.test(x))) e.dns = 'One to four resolver IPv4 addresses.'
  if (list(f.ntp).some((x) => !IPV4.test(x))) e.ntp = 'IPv4 addresses.'
  for (const k of ['publishedTcp', 'publishedUdp'] as const) if (ports(f[k]).some((p) => !Number.isInteger(p) || p < 1 || p > 65535)) e[k] = 'Ports 1-65535.'
  if (f.routeVia.trim() && !IPV4.test(f.routeVia.trim())) e.routeVia = 'The Proxmox node\'s IPv4 address.'
  return e
}

export function configureParams(endpointName: string, s: NetSettings) {
  const f = s.flows
  return {
    endpoint_name: endpointName, zone: s.zone, supernet: s.supernet.trim(), bootstrap_bridge: s.bootstrapBridge, enforce: false,
    flows: {
      ics_ip: f.icsIp.trim(), agent_port: 8443, callback_ports: ports(f.callbackPorts), dns: list(f.dns), ntp: list(f.ntp), repo: [], backup: [],
      edge_sources: [], published_tcp: ports(f.publishedTcp), published_udp: ports(f.publishedUdp), ...(f.routeVia.trim() ? { route_via: f.routeVia.trim() } : {}),
    },
  }
}

export interface DryRun { rc: number; output: string; output_sha256: string; stopped: boolean }
export interface SdnPreviewOut {
  preview_id: string; bind_hash: string; node: string; mode: 'apply' | 'undo'; settings: Record<string, string>; script_sha256: string
  dry_run: DryRun; ready: boolean; next: string
}
export interface SdnPrepareOut {
  node: string; mode: string; rc: number; output: string; output_sha256: string; admin_ssh_credential: string
  verification: { ok: boolean; privileges: { ok: boolean }; node_guard: { ok: boolean; problems?: string[] } } | null
}
export const previewParams = (sessionId: string, endpointId: string, mode: 'apply' | 'undo' = 'apply') =>
  ({ ssh_session_id: sessionId, endpoint_id: endpointId, mode })
export const prepareParams = (sessionId: string, endpointId: string, pv: SdnPreviewOut) =>
  ({ ssh_session_id: sessionId, endpoint_id: endpointId, preview_id: pv.preview_id, bind_hash: pv.bind_hash })

/** The lines of the dry run that change something ([dry-run] ...) and the STOP reason, for the summary above the full output. */
export function summarize(out: string): { changes: string[]; stop: string | null; nothing: boolean } {
  const lines = out.split('\n')
  return {
    changes: lines.filter((l) => l.startsWith('[dry-run]')).map((l) => l.replace(/^\[dry-run\]\s*/, '')),
    stop: lines.find((l) => l.startsWith('STOP:'))?.replace(/^STOP:\s*/, '') ?? null,
    nothing: lines.some((l) => l.includes('nothing to change: already in the required state')),
  }
}

/** What still blocks the Connect step (the 3-step wizard, 2026-12-04): '' when the cluster is chosen, its settings saved, the login stored
 * and the host key pinned. One message at a time, in the order the screen asks for them. */
export function connectBlocker(o: { cluster: boolean; configured: boolean; session: null | { state: string } }): string {
  if (!o.cluster) return 'Choose the cluster.'
  if (!o.configured) return 'Save the network settings first.'
  if (!o.session) return 'Log in to the node first.'
  if (o.session.state !== 'pinned') return 'Confirm the host key first.'
  return ''
}
