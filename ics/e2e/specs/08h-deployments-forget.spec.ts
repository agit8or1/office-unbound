import { test, expect } from '@playwright/test'
import { gotoRoute, watch } from '../lib/helpers'
import { authFile } from '../lib/state'

// Owner 2026-12-10 "remove old deployments": a destroyed deployment offers Remove (deployment.forget) on the Deployments page. The list and the
// plan request are answered in the browser (page.route): the seed has no destroyed deployment, and this test must never create a plan.
test.use({ storageState: authFile('admin') })
test.beforeEach(({}, info) => { test.skip(info.project.name !== 'desktop', 'runs once') })

const dep = (slug: string, status: string) => ({ id: `00000000-0000-0000-0000-0000000000${slug.length}${status.length}`, slug, status, profile: 'small',
  customer_id: 'c-000000000000', created_at: '2026-11-20T10:00:00Z', updated_at: '2026-11-21T10:00:00Z' })

test('a destroyed deployment can be removed from the list through an approved plan (browser-side answers, no plan created)', async ({ page }) => {
  const issues = watch(page, [/409/])
  await page.route((u) => u.pathname === '/api/v1/deployments', (r) => r.request().method() === 'GET'
    ? r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([dep('live-one', 'active'), dep('old-one', 'destroyed'), dep('old-two', 'destroyed')]) })
    : r.fallback())
  const posted: unknown[] = []
  await page.route((u) => u.pathname === '/api/v1/plans', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    posted.push(r.request().postDataJSON())
    return r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ detail: 'refused in this test' }) })
  })
  await gotoRoute(page, 'deployments')
  await expect(page.getByTestId('dep-show-gone')).toHaveText('Show 2 destroyed')
  await expect(page.locator('[data-testid^="dep-forget-"]')).toHaveCount(0)            // history stays out of sight until asked for
  await page.getByTestId('dep-show-gone').click()
  await expect(page.getByTestId('dep-forget-old-one')).toBeVisible()
  await expect(page.getByTestId('dep-forget-old-two')).toBeVisible()
  await expect(page.getByTestId('dep-forget-live-one')).toHaveCount(0)                 // never offered for a live deployment
  await page.getByTestId('dep-forget-old-one').click()
  const panel = page.getByTestId('dep-forget-panel')
  await expect(panel).toContainText('Remove old-one from the console?')
  await expect(panel).toContainText('The audit log keeps every event')
  await expect(page).toHaveURL(/#\/deployments$/)                                      // the click did not open the deployment
  expect(posted).toEqual([])
  await page.getByTestId('dep-forget-go').click()
  await expect.poll(() => posted.length).toBe(1)
  expect(posted[0]).toEqual({ action: 'deployment.forget', params: { deployment_id: 'old-one', confirm: 'old-one' } })
  await expect(panel).toContainText('refused in this test')
  expect(issues).toEqual([])
})
