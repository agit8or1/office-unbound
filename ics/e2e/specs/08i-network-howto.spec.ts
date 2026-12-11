import { test, expect } from '@playwright/test'
import { gotoRoute, watch } from '../lib/helpers'
import { authFile } from '../lib/state'

// Owner 2026-12-10: "for network isolation, it should explain in SIMPLE terms HOW to do. Will it be vlan tagged/etc". The Customer networks
// page explains it in plain words (no VLANs, nothing on the switch or router) with a live checklist. The network state is answered in the
// browser (page.route): a cluster with its route present but the node not prepared yet, one tenant without a network.
test.use({ storageState: authFile('admin') })

const NETWORKS = {
  endpoints: [{ endpoint_id: '00000000-0000-0000-0000-0000000000e1', endpoint: 'lab', zone: 'oucust', enforce: false, supernet: '10.64.0.0/16',
    bootstrap_bridge: 'vmbr0', flows: { route_via: '192.168.22.17', ics_ip: '192.168.22.167' }, privileges: null, privileges_checked_at: null,
    host_route: { ok: true, route: { dest: '10.64.0.0/16', via: '192.168.22.17' }, needed: null } }],
  assignments: [],
  candidates: [{ customer: 'c-1', customer_name: 'Acme', endpoint: 'lab', deployments: ['acme'] }],
}

test('Customer networks explains isolation in plain words, with a checklist that follows the real state', async ({ page }, info) => {
  const issues = watch(page, [/readyz/, /status of 503/])   // the e2e server is not "ready" (no worker lease); unrelated to this page
  await page.route((u) => u.pathname === '/api/v1/networks', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(NETWORKS) }))
  await gotoRoute(page, 'infrastructure/customer-networks')
  const h = page.getByTestId('net-howto')
  await expect(h).toContainText('No VLANs, nothing to configure on your switch or router')
  await expect(page.getByTestId('iso-start')).toHaveAttribute('href', /customer-networks\/isolate/)
  await expect(h).toContainText('inside the Proxmox node (192.168.22.17)')
  await expect(h).toContainText('from 10.64.0.0/16')
  await expect(page.getByTestId('net-howto-route').locator('.mark')).toHaveAttribute('data-state', 'done')
  await expect(page.getByTestId('net-howto-route')).not.toContainText('ip route add')
  await expect(page.getByTestId('net-howto-route')).toContainText('Done: This console can reach the new networks')
  await expect(page.getByTestId('net-howto-prepare').locator('.mark')).toHaveAttribute('data-state', 'todo')
  await expect(page.getByTestId('net-howto-network').locator('.mark')).toHaveAttribute('data-state', 'todo')
  const box = await h.boundingBox()
  expect(box!.width).toBeLessThanOrEqual(page.viewportSize()!.width)
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1)
  if (process.env.DNS_SHOT_DIR) await page.screenshot({ path: `${process.env.DNS_SHOT_DIR}/net-howto-${info.project.name}.png`, fullPage: true })
  expect(issues).toEqual([])
})
