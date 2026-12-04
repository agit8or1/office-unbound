import { test, expect, type Page } from '@playwright/test'
import { finding, gotoRoute, layoutProblems, shotPath } from '../lib/helpers'
import { authFile } from '../lib/state'

// ADR-0022 application shell: sections, icon-only rail, command palette, theme menu, deep links. Screenshots go next to 07's.
test.use({ storageState: authFile('admin') })
const nav = (page: Page) => page.locator('nav[aria-label="Main"]')
const entry = (page: Page, name: string) => nav(page).getByRole('link', { name: new RegExp(`^${name}`) })
const tabStrip = (page: Page) => page.locator('nav[data-testid="nav-tabs"]')
const desktopOnly = (name: string) => test.skip(name !== 'desktop', 'desktop only')

// Owner 2026-12-04 ("THIS NEEDS TO BE SIMPLE"): six sidebar entries, no sub-items; an entry's pages are tabs at the top of its pages.
test('six sidebar entries, no sub-items; every page is two interactions from the Overview (entry, then tab)', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await gotoRoute(page, 'overview')
  await expect(nav(page).locator('a')).toHaveCount(6)
  await expect(nav(page).locator('button')).toHaveCount(0)
  await expect(entry(page, 'Overview')).toHaveAttribute('aria-current', 'page')
  await page.screenshot({ path: shotPath(info.project.name, 'light', 'nav-expanded') })
  const entries = await nav(page).locator('a .lbl').allInnerTexts()   // label without its badge
  const slow: string[] = []
  for (const e of entries) {
    await gotoRoute(page, 'overview')
    await entry(page, e).click()                                                 // interaction 1
    await expect(entry(page, e)).toHaveAttribute('aria-current', 'page')
    const tabs = await tabStrip(page).locator('a').evaluateAll((as) => as.map((a) => a.getAttribute('href')!))
    for (const h of tabs) {
      await gotoRoute(page, 'overview')
      await entry(page, e).click()
      await tabStrip(page).locator(`a[href="${h}"]`).click()                    // interaction 2
      const ok = await page.locator('main h1').first().waitFor({ timeout: 8000 }).then(() => true, () => false)
      if (!ok) slow.push(`${e} > ${h}`)
      await expect(tabStrip(page).locator(`a[href="${h}"]`)).toHaveAttribute('aria-current', 'page')
      await expect(entry(page, e)).toHaveAttribute('aria-current', 'page')   // the page's own entry stays highlighted
    }
  }
  for (const x of slow) finding('navigation', 'two interactions', `${x} did not open a page`, info)
  expect(slow).toEqual([])
})

test('icon-only sidebar: named icons, tabs on the page, kept after a reload', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await gotoRoute(page, 'overview')
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  const side = page.locator('aside.side')
  await expect(side).toHaveClass(/mini/)
  expect((await side.boundingBox())!.width).toBeLessThanOrEqual(72)
  for (const b of await nav(page).locator('a.navitem.navtop').all()) expect(await b.getAttribute('title')).toBeTruthy()   // tooltip names each icon
  await page.reload()
  await expect(page.locator('aside.side')).toHaveClass(/mini/)
  await entry(page, 'Settings').click()
  await expect(tabStrip(page).getByRole('link', { name: 'Jobs', exact: true })).toBeVisible()
  await page.screenshot({ path: shotPath(info.project.name, 'light', 'nav-collapsed') })
  await tabStrip(page).getByRole('link', { name: 'Jobs', exact: true }).click()
  await expect(page.locator('main h1')).toHaveText('Jobs')
  await page.getByRole('button', { name: 'Expand sidebar' }).click()
  await expect(page.locator('aside.side')).not.toHaveClass(/mini/)
})

test('the six primary destinations fit without scrolling at common desktop sizes', async ({ page }, info) => {
  desktopOnly(info.project.name)
  for (const [w, h] of [[1280, 720], [1366, 768], [1920, 1080], [2560, 1440]]) {
    await page.setViewportSize({ width: w, height: h })
    await gotoRoute(page, 'overview')
    const off = await nav(page).locator('a.navitem.navtop').evaluateAll((els, vh) => els.filter((e) => e.getBoundingClientRect().bottom > vh).map((e) => e.textContent!.trim()), h)
    expect.soft(off, `${w}x${h}: primary destinations below the fold`).toEqual([])
    const p = await layoutProblems(page)
    for (const x of p) finding('layout', `overview@${w}x${h}`, x, info)
    expect.soft(p).toEqual([])
    if (w === 1280) await page.screenshot({ path: shotPath(info.project.name, 'light', 'overview-1280x720') })
    if (w === 2560) await page.screenshot({ path: shotPath(info.project.name, 'light', 'overview-2560x1440') })
  }
})

test('command palette: Ctrl+K, arrows, Enter opens, Escape closes', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await gotoRoute(page, 'overview')
  await page.keyboard.press('Control+k')
  const dlg = page.getByRole('dialog', { name: 'Search and go to' })
  await expect(dlg).toBeVisible()
  await expect(dlg.getByRole('combobox', { name: 'Search' })).toBeFocused()
  await page.keyboard.type('audit')
  await expect(dlg.getByRole('option', { name: /Audit log/ })).toBeVisible()
  await page.screenshot({ path: shotPath(info.project.name, 'light', 'command-palette') })
  await page.keyboard.press('Enter')
  await expect(page.locator('main h1')).toHaveText('Audit log')
  await page.getByRole('button', { name: /^Search/ }).click()
  await expect(dlg).toBeVisible()
  await page.keyboard.type('virtual')
  await page.keyboard.press('ArrowDown'); await page.keyboard.press('ArrowUp')
  await expect(dlg.getByRole('option', { selected: true })).toContainText('Virtual machines')
  await page.keyboard.press('Escape')
  await expect(dlg).toBeHidden()
})

test('theme menu: system, light and dark, kept after a reload', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await gotoRoute(page, 'overview')
  await page.getByRole('button', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Dark' }).click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.getByRole('button', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Match system' }).click()
  await expect(page.locator('html')).not.toHaveAttribute('data-theme', /.+/)
  // density is a display preference: kept after a reload, nothing else changes
  const before = await nav(page).locator('a').count()
  await page.getByRole('button', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Compact' }).click()
  await expect(page.locator('main#main')).toHaveClass(/dense/)
  await page.reload()
  await expect(page.locator('main#main')).toHaveClass(/dense/)
  expect(await nav(page).locator('a').count()).toBe(before)
  await page.getByRole('button', { name: 'Theme' }).click()
  await page.getByRole('menuitemradio', { name: 'Comfortable' }).click()
  await expect(page.locator('main#main')).not.toHaveClass(/dense/)
})

test('deep links, old bookmarks, back and forward', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await page.goto('/ui/#/jobs?status=failed')
  await expect(page.getByRole('tab', { name: /Failed/ })).toHaveAttribute('aria-selected', 'true')
  await page.goto('/ui/#/infrastructure/providers')
  await expect(page.locator('main h1').first()).toHaveText('Infrastructure connections')
  await expect(entry(page, 'Infrastructure')).toHaveAttribute('aria-current', 'page')
  await expect(tabStrip(page).getByRole('link', { name: 'Connections' })).toHaveAttribute('aria-current', 'page')
  await page.goBack()
  await expect(page).toHaveURL(/#\/jobs\?status=failed/)
  await page.goForward()
  await expect(page).toHaveURL(/#\/infrastructure\/providers/)
  await page.goto('/ui/#/approvals')                       // bookmark from before the rename
  await expect(page).toHaveURL(/#\/plans/)
  await expect(page.locator('main h1').first()).toHaveText('Approvals')
})

test('jobs: filters live in the URL; a row opens the details drawer with the technical identifiers', async ({ page }, info) => {
  desktopOnly(info.project.name)
  await gotoRoute(page, 'jobs')
  await page.getByRole('tab', { name: /Completed/ }).click()
  await expect(page).toHaveURL(/status=succeeded/)
  await page.getByRole('tab', { name: /All jobs/ }).click()
  const rows = page.locator('table.jobs tbody tr')
  await page.screenshot({ path: shotPath(info.project.name, 'light', 'jobs') })
  test.skip(!(await rows.count()), 'no jobs in this lab run')
  await rows.first().click()
  const drawer = page.getByRole('dialog')
  await expect(drawer.getByRole('heading', { name: 'Timeline' })).toBeVisible()
  await drawer.getByText('Technical details', { exact: true }).click()
  await expect(drawer.getByText('Action identifier')).toBeVisible()
  await expect(drawer.getByRole('button', { name: 'Copy job ID' })).toBeVisible()
  await page.screenshot({ path: shotPath(info.project.name, 'light', 'job-details') })
  await page.keyboard.press('Escape')
  await expect(page).toHaveURL(/#\/jobs(\?|$)/)
})

test.describe('as a viewer', () => {
  test.use({ storageState: authFile('viewer') })
  test('search and navigation never offer what the role cannot open', async ({ page }, info) => {
    desktopOnly(info.project.name)
    await gotoRoute(page, 'overview')
    const text = ((await nav(page).textContent()) ?? '').toLowerCase()
    for (const t of ['platform administrators', 'audit log', 'system settings', 'images', 'network and domains']) expect.soft(text, t).not.toContain(t)
    // the hidden pages are tabs now: the Settings and Infrastructure tab strips leave them out for a viewer
    for (const [e, hidden] of [['Settings', ['platform administrators', 'audit log', 'system settings', 'network and domains']], ['Infrastructure', ['images']]] as const) {
      await entry(page, e).click()
      const tabs = ((await tabStrip(page).textContent()) ?? '').toLowerCase()
      for (const t of hidden) expect.soft(tabs, `${e} tabs: ${t}`).not.toContain(t)
    }
    await gotoRoute(page, 'overview')
    await page.keyboard.press('Control+k')
    const dlg = page.getByRole('dialog', { name: 'Search and go to' })
    for (const t of ['Audit log', 'Platform administrators', 'Connect infrastructure', 'System settings', 'New deployment', 'Invite a platform administrator']) {
      await dlg.getByRole('combobox').fill(t)
      await page.waitForTimeout(300)
      const titles = await dlg.locator('.cp-t').allInnerTexts()
      expect.soft(titles, `viewer palette for "${t}"`).not.toContain(t)
    }
  })
})
