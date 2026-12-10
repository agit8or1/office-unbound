import { test, expect, type Page } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { gotoRoute, setTheme, type Theme } from '../lib/helpers'
import { authFile, state } from '../lib/state'

// README / product-page screenshots of the console (docs/product, docs/assets/screenshots). Read-only: it only opens pages, including a
// pending plan's change preview; it never approves, rejects or creates anything. Runs only when README_SHOT_DIR is set, e.g.
//   README_SHOT_DIR=$PWD/docs/assets/screenshots/console ics/e2e/run.sh . --project=desktop specs/08g-readme-shots.spec.ts
// Desktop 1440x900 and phone 390x844, light and dark. Lab data from the e2e seed (database ics_test_h), never a live deployment.
test.use({ storageState: authFile('admin') })
const dir = process.env.README_SHOT_DIR ?? ''
test.beforeEach(({}, info) => {
  test.skip(!dir, 'README_SHOT_DIR not set')
  test.skip(info.project.name !== 'desktop', 'desktop project only (the phone size is set per shot)')
})

const DESKTOP = { width: 1440, height: 900 }
const PHONE = { width: 390, height: 844 }

async function shot(page: Page, name: string, theme: Theme) {
  fs.mkdirSync(dir, { recursive: true })
  await page.waitForTimeout(400) // let charts and transitions settle
  await page.screenshot({ path: path.join(dir, `${name}-${theme}.png`) })
}

for (const theme of ['light', 'dark'] as Theme[]) {
  test(`console pages ${theme}`, async ({ page }) => {
    await setTheme(page, theme)
    await page.setViewportSize(DESKTOP)
    const pages: [string, string][] = [
      ['overview', 'overview'], ['tenants', 'tenants'], ['deployments', 'deployments'], ['deployments/new', 'deploy'],
      ['plans', 'approvals'], ['jobs', 'jobs'], ['audit', 'audit'], ['checks', 'checks'], ['incidents', 'incidents'],
      ['rollouts', 'rollouts'], ['releases', 'releases'], ['infrastructure/customer-networks', 'customer-networks'],
    ]
    for (const [route, name] of pages) { await gotoRoute(page, route); await shot(page, `desktop-${name}`, theme) }
    const id = state().pending_plan_ids[0]
    expect(id, 'seed has a pending plan').toBeTruthy()
    await gotoRoute(page, `plans/${id}`); await shot(page, 'desktop-plan-preview', theme)
    await gotoRoute(page, 'jobs'); await page.locator('main table tbody tr').first().click(); await shot(page, 'desktop-job-details', theme)
    await gotoRoute(page, 'overview'); await page.keyboard.press('Control+k'); await page.keyboard.type('dep'); await shot(page, 'desktop-command-palette', theme)
    await page.keyboard.press('Escape')
    await page.setViewportSize(PHONE)
    for (const [route, name] of [['overview', 'overview'], ['plans', 'approvals']]) { await gotoRoute(page, route); await shot(page, `phone-${name}`, theme) }
  })
}
