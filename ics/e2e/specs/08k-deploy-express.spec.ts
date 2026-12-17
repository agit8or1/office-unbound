import { test, expect } from '@playwright/test'
import { gotoRoute, watch } from '../lib/helpers'
import { authFile } from '../lib/state'

// Owner 2026-12-17 "make the deployments much easier": the deployment wizard's express path. Domain -> customer and environment names
// fill in, and "Skip to plan review" goes from step 1 straight to the review with the recommended values of steps 2-4. The cluster list
// and the dry-run sizing are answered in the browser (page.route); this test never creates a plan.
test.use({ storageState: authFile('admin') })
test.beforeEach(({}, info) => { test.skip(info.project.name !== 'desktop', 'runs once') })

const endpoint = {
  id: '00000000-0000-0000-0000-00000000e001', name: 'pve-lab', type: 'proxmox', base_url: 'https://pve.example.test:8006', trust: 'fingerprint',
  credentials: { inventory: { present: true, token_id: 'ou@pve!inv' }, provision: { present: true, token_id: 'ou@pve!prov' } },
  scope: { allowed_pools: ['ou'], allowed_nodes: ['pve1'], allowed_storage: ['local-lvm'], allowed_networks: ['vmbr0'] },
  enabled: true, fingerprint_sha256: null, created_at: '2026-12-01T10:00:00Z',
}

test('express path: names follow the domain and step 1 goes straight to the plan review', async ({ page }) => {
  const issues = watch(page, [/sizing unavailable in this test/, /503/])
  await page.route((u) => u.pathname === '/api/v1/endpoints', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([endpoint]) }))
  await page.route((u) => u.pathname === '/api/v1/deployments/size', (r) =>
    r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ detail: 'sizing unavailable in this test' }) }))
  const plans: unknown[] = []
  await page.route((u) => u.pathname === '/api/v1/plans', (r) => { if (r.request().method() === 'POST') plans.push(1); return r.fallback() })

  await gotoRoute(page, 'deployments/new')
  await page.getByRole('button', { name: /Production/ }).first().click()
  await page.getByLabel('Customer domain').fill('acme-corp.com')
  await expect(page.getByLabel('Customer', { exact: true })).toHaveValue('acme-corp')
  await expect(page.getByLabel('Environment name')).toHaveValue('acme-corp')
  await page.getByLabel('Number of users').fill('40')

  await page.getByTestId('dw-express').click()
  await expect(page.locator('[aria-current="step"]')).toContainText('Plan review')
  await page.locator('.wz-steps').getByRole('button', { name: /Workload and capacity/ }).click()   // skipped steps stay open for changes
  await expect(page.getByLabel('Total users')).toHaveValue('40')
  expect(plans, 'no plan is created by the express path').toHaveLength(0)
  expect(issues).toEqual([])
})

test('opened from a customer page: customer, environment and domain are filled in, production preselected', async ({ page }) => {
  await page.route((u) => u.pathname === '/api/v1/endpoints', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([endpoint]) }))
  await page.route((u) => u.pathname === '/api/v1/deployments/size', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: '{}' }))
  await gotoRoute(page, 'deployments/new?customer=northstar&domain=northstar.example')
  await expect(page.getByLabel('Customer', { exact: true })).toHaveValue('northstar')
  await expect(page.getByLabel('Environment name')).toHaveValue('northstar')
  await expect(page.getByLabel('Customer domain')).toHaveValue('northstar.example')
  await expect(page.getByRole('button', { name: /Production/ }).first()).toHaveAttribute('aria-pressed', 'true')
})
