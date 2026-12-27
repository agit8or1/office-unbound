import { describe, expect, it } from 'vitest'
import { NAV } from '../../nav'
import { dnsTone, dnsZoneText, type DnsRow } from './tenants'

const row = (o: Partial<DnsRow>): DnsRow => ({ group: 'Mail', name: 'x', type: 'TXT', expected: 'v', status: 'ok', found: [], why: '', how: '', required: true, ...o })

describe('tenant DNS checker display', () => {
  it('fails a missing required record but only suggests an optional one', () => {
    expect(dnsTone(row({ status: 'ok' })).s).toBe('ok')
    expect(dnsTone(row({ status: 'missing' }))).toEqual({ s: 'failed', text: 'Missing' })
    expect(dnsTone(row({ status: 'differs', required: false }))).toEqual({ s: 'pending', text: 'Different (optional)' })
    expect(dnsTone(row({ status: 'not_available' })).text).toBe('Not available')
    expect(dnsTone(row({ status: 'unknown' })).text).toBe('Could not check')
  })
})

describe('ADR-0021 navigation', () => {
  it('has Tenants and Platform administrators (ADR-0022 wording), and no longer Users & roles or Customers', () => {
    const labels = NAV.flatMap((g) => g.items.map((i) => i.label))
    expect(labels).toContain('Tenants')
    expect(labels).toContain('Platform administrators')
    expect(labels).not.toContain('Users & roles')
    expect(labels).not.toContain('Customers')
  })
})

describe('dnsZoneText', () => {
  const r = (o: Partial<import('./tenants').DnsRow>) => ({ group: 'Mail', name: 'a.example.com', type: 'A', expected: '203.0.113.5', status: 'missing',
    found: [], why: '', how: '', required: true, ...o }) as import('./tenants').DnsRow
  it('lists only records that need work, required first, TXT quoted and split', () => {
    const long = 'v=DKIM1; k=rsa; p=' + 'A'.repeat(300)
    const t = dnsZoneText([r({ status: 'ok' }), r({ name: '_dmarc.example.com', type: 'TXT', expected: 'v=DMARC1; p=none', required: false }),
      r({ name: 'mail.example.com', status: 'differs' }), r({ name: 'k._domainkey.example.com', type: 'TXT', expected: long })])
    const lines = t.split('\n')
    expect(lines[0]).toBe('mail.example.com. 3600 IN A 203.0.113.5')
    expect(lines[1]).toMatch(/^k\._domainkey\.example\.com\. 3600 IN TXT "v=DKIM1; k=rsa; p=A{237}" "A{63}"$/)
    expect(lines[2]).toBe('_dmarc.example.com. 3600 IN TXT "v=DMARC1; p=none" ; optional')
    expect(dnsZoneText([r({ status: 'ok' })])).toBe('')
  })
})
