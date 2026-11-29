import { test, expect } from '@playwright/test'
import { IA_GROUPS, PLANNED } from '../lib/routes'
import { finding, gotoRoute } from '../lib/helpers'
import { authFile } from '../lib/state'

// ADR-0009 section 6: the navigation must expose the target IA. Items not built yet must be visible and labelled "Planned".
test.use({ storageState: authFile('admin') })
test.beforeEach(({ browserName }, info) => { test.skip(info.project.name !== 'desktop', 'desktop only') })

// ADR label -> accepted labels in the console
const ALIASES: Record<string, string[]> = {
  Alerts: ['Incidents', 'Alerts'], Users: ['Platform administrators', 'Users & roles', 'Users'], Audit: ['Audit log', 'Audit'], System: ['System settings', 'System'],
}

// ADR-0022: built items are links in the navigation (folded sections included); planned items are not in the navigation at all and are
// listed, labelled Planned, on the Upcoming features page.
test('navigation sections from ADR-0009/ADR-0022 exist; planned items are on the Upcoming page, not in the navigation', async ({ page }, info) => {
  await gotoRoute(page, 'overview')
  const nav = page.locator('nav[aria-label="Main"]')
  const navText = ((await nav.textContent()) ?? '').replace(/\s+/g, ' ').toLowerCase()
  await page.goto('/ui/#/upcoming')
  await expect(page.locator('main h1')).toHaveText('Upcoming features')
  const upcoming = (await page.locator('main').innerText()).replace(/\s+/g, ' ').toLowerCase()
  const missing: string[] = []
  for (const [group, children] of Object.entries(IA_GROUPS)) {
    if (!navText.includes(group.toLowerCase())) { missing.push(`group ${group}`); continue }
    for (const c of children) {
      const names = (ALIASES[c] ?? [c]).map((n) => n.toLowerCase())
      const where = PLANNED.includes(c) ? upcoming : navText
      if (!names.some((n) => where.includes(n))) missing.push(`${group} > ${c}${PLANNED.includes(c) ? ' (Upcoming page)' : ''}`)
    }
  }
  for (const m of missing) finding('IA gap', 'navigation', `IA item missing: ${m}`, info)
  expect.soft(missing, 'IA items missing').toEqual([])
  for (const p of PLANNED) expect.soft(navText, `${p} is planned and must not be in the navigation`).not.toContain(p.toLowerCase())
  expect.soft((upcoming.match(/planned/g) ?? []).length, 'each upcoming item is labelled Planned').toBeGreaterThanOrEqual(PLANNED.length)
})

test('every linked nav item opens a real page', async ({ page }, info) => {
  await gotoRoute(page, 'overview')
  const items = await page.locator('nav[aria-label="Main"] a').evaluateAll((as) => as.map((a) => ({ t: a.textContent!.trim(), h: a.getAttribute('href') })))
  for (const it of items) {
    await page.goto(`/ui/${it.h}`)
    const h1 = await page.locator('main h1').first().waitFor({ timeout: 8000 }).then(() => true, () => false)
    const txt = await page.locator('main').innerText().catch(() => '')
    const bad = !h1 || /^\s*$/.test(txt) || /not found|unknown page/i.test(txt)
    if (bad) finding('IA gap', it.t, 'nav item opens an empty/not-found page', info)
    expect.soft(bad, `${it.t} opens a real page`).toBe(false)
  }
})

// ADR-0009 section 6 "Audit is never on the dashboard"; ADR-0022: four summary cards, the rest behind them.
test('dashboard: no audit log, the four ADR-0022 summary cards', async ({ page }, info) => {
  await gotoRoute(page, 'overview')
  const main = (await page.locator('main').innerText()).replace(/\s+/g, ' ')
  const audit = /latest audit|audit entries/i.test(main)
  if (audit) finding('IA gap', 'overview', 'audit entries are shown on the dashboard (ADR-0009 section 6: never on the dashboard)', info)
  expect.soft(audit, 'audit on dashboard').toBe(false)
  const cards = page.locator('section[aria-label="Status summary"] .stat')
  await expect(cards).toHaveCount(4)
  const labels = (await cards.locator('.lbl').allInnerTexts()).map((t) => t.trim())
  expect.soft(labels).toEqual(['Overall health', 'Infrastructure', 'Deployments', 'Needs attention'])
})

test('first-run setup wizard route (when merged) renders', async ({ page }) => {
  await page.goto('/ui/#/setup')
  await page.waitForTimeout(1000)
  const t = (await page.locator('body').innerText()).replace(/\s+/g, ' ')
  test.skip(/not found/i.test(t), 'setup wizard not merged yet')
  expect(t.length).toBeGreaterThan(50)
})

// Owner decision: login lands on the dashboard; the setup wizard is only offered there, never opened automatically.
test('no endpoint: dashboard stays open and offers the guided setup as one primary button', async ({ page }) => {
  await page.goto('/ui/#/overview')
  await expect(page.getByRole('heading', { name: 'Connect your first Proxmox cluster' })).toBeVisible()
  await expect(page).toHaveURL(/#\/overview/)
  await expect(page.getByRole('link', { name: 'Start guided setup' })).toHaveCount(1)
})
