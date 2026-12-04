import { describe, expect, it } from 'vitest'
import { configureParams, connectBlocker, newSettings, prepareParams, summarize, validateSettings } from './netsetup'

describe('network setup model', () => {
  it('the defaults are valid and build the documented configure params', () => {
    const s = newSettings()
    expect(validateSettings(s)).toEqual({})
    const p = configureParams('agit8or1', s)
    expect(p).toMatchObject({ endpoint_name: 'agit8or1', zone: 'oucust', supernet: '10.64.0.0/16', bootstrap_bridge: 'vmbr0', enforce: false })
    expect(p.flows).toMatchObject({ ics_ip: '192.168.22.167', callback_ports: [8444, 8446], dns: ['192.168.22.1'], published_tcp: [25, 465, 587, 993],
                                    published_udp: [10000], route_via: '192.168.22.17' })
  })
  it('refuses a console port as a callback port, bad addresses and a small pool', () => {
    const s = newSettings()
    s.flows.callbackPorts = '8444, 443'
    s.flows.icsIp = '192.168.22.300'
    s.supernet = '10.64.0.0/24'
    const e = validateSettings(s)
    expect(e.callbackPorts).toMatch(/console port/)
    expect(e.icsIp).toBeTruthy()
    expect(e.supernet).toBeTruthy()
  })
  it('summarizes a dry run', () => {
    const out = '== 1. SDN zone oucust\n[dry-run] pvesh create /cluster/sdn/zones --zone oucust\n== 3. datacenter firewall\nSTOP: rules above would become active\n'
    expect(summarize(out)).toEqual({ changes: ['pvesh create /cluster/sdn/zones --zone oucust'], stop: 'rules above would become active', nothing: false })
    expect(summarize('== nothing to change: already in the required state').nothing).toBe(true)
  })
  it('binds the apply to the preview', () => {
    const pv = { preview_id: 'p', bind_hash: 'a'.repeat(64) } as never
    expect(prepareParams('s', 'e', pv)).toEqual({ ssh_session_id: 's', endpoint_id: 'e', preview_id: 'p', bind_hash: 'a'.repeat(64) })
  })
})

describe('connectBlocker (3-step wizard)', () => {
  it('asks for one thing at a time, in screen order, and clears when connected', () => {
    expect(connectBlocker({ cluster: false, configured: false, session: null })).toMatch(/cluster/)
    expect(connectBlocker({ cluster: true, configured: false, session: null })).toMatch(/network settings/)
    expect(connectBlocker({ cluster: true, configured: true, session: null })).toMatch(/Log in/)
    expect(connectBlocker({ cluster: true, configured: true, session: { state: 'fetched' } })).toMatch(/host key/)
    expect(connectBlocker({ cluster: true, configured: true, session: { state: 'pinned' } })).toBe('')
  })
})
