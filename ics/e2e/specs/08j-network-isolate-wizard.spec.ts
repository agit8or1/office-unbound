import { test, expect } from '@playwright/test'
import { gotoRoute, watch } from '../lib/helpers'
import { authFile } from '../lib/state'

// Owner 2026-12-11: "we should have a simple wizard to do that". Isolate a tenant: Node > Tenant > Network > Move > Done. The network state and
// the plan request are answered in the browser (page.route): this test must never create a plan or touch a cluster.
test.use({ storageState: authFile('admin') })
test.beforeEach(({}, info) => { test.skip(info.project.name === 'tablet', 'desktop and phone are enough') })

const ep = (prepared: boolean) => ({ endpoint_id: '00000000-0000-0000-0000-0000000000e1', endpoint: 'lab', zone: 'oucust', enforce: false,
  supernet: '10.64.0.0/16', flows: { route_via: '192.168.22.17', ics_ip: '192.168.22.167' }, privileges: prepared ? { ok: true, missing: [] } : null,
  host_route: { ok: true, route: { dest: '10.64.0.0/16', via: '192.168.22.17' }, needed: null } })
const nets = (prepared: boolean) => ({ endpoints: [ep(prepared)], assignments: [],
  candidates: [{ customer: 'c-1', customer_name: 'Acme', endpoint: 'lab', deployments: ['acme'] }] })

test('an unprepared node sends you to the prepare wizard first', async ({ page }) => {
  const issues = watch(page, [/readyz/, /status of 503/])
  await page.route((u) => u.pathname === '/api/v1/networks', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(nets(false)) }))
  await gotoRoute(page, 'infrastructure/customer-networks/isolate')
  const node = page.getByTestId('iso-node')
  await expect(node).toContainText('no VLANs, nothing to change on your switch or router')
  await expect(node.locator('li[data-ok="true"]')).toContainText('This console can reach the tenant networks')
  await expect(node.locator('li[data-ok="false"]')).toContainText('The node is prepared')
  await expect(page.getByTestId('iso-prepare')).toHaveAttribute('href', /customer-networks\/setup/)
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(node).toContainText('Prepare the node first')                       // cannot skip ahead
  expect(issues).toEqual([])
})

test('a prepared node walks to the tenant and its network, and creating it is a plan', async ({ page }) => {
  const issues = watch(page, [/readyz/, /status of 503/, /409/])
  await page.route((u) => u.pathname === '/api/v1/networks', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(nets(true)) }))
  const posted: unknown[] = []
  await page.route((u) => u.pathname === '/api/v1/plans', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    posted.push(r.request().postDataJSON())
    return r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ detail: 'refused in this test' }) })
  })
  await gotoRoute(page, 'infrastructure/customer-networks/isolate')
  await expect(page.getByTestId('iso-node')).toContainText('Ready. Press Next.')
  await page.getByRole('button', { name: 'Next' }).click()
  const t = page.getByTestId('iso-tenant')
  await expect(t.getByRole('radio', { name: /Acme/ })).toBeChecked()               // the only tenant is chosen for you
  await page.getByRole('button', { name: 'Next' }).click()
  const n = page.getByTestId('iso-network')
  await expect(n).toContainText('Give Acme its own network')
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(n).toContainText('Create and check the network first')
  expect(posted).toEqual([])
  await page.getByTestId('iso-make-network').click()
  await expect.poll(() => posted.length).toBe(1)
  expect(posted[0]).toEqual({ action: 'network.vnet.ensure', params: { endpoint_name: 'lab', customer: 'c-1' } })
  await expect(n).toContainText('refused in this test')
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1)
  expect(issues).toEqual([])
})
