import { test, expect, type Page } from '@playwright/test'
import { api, finding, gotoRoute, layoutProblems } from '../lib/helpers'
import { authFile } from '../lib/state'

// Roadmap P4.2 gap "the e2e navigation/banner spec (320-2560 px)": the tenant view (TenantBanner.vue, TenantPicker.vue,
// views/tenants/*) at 320, 768, 1280 and 2560 px. At each width: the banner is on screen and readable (whole text visible, legible size,
// contrast >= 4.5:1, Exit button fully inside the viewport), the page never scrolls sideways, the tenant navigation (five sections plus
// "Back to platform pages" = six entries) works as a sidebar on wide screens and as the off-canvas drawer below 861 px, and leaving the
// tenant view (banner "Exit tenant" and the navigation's "Back to platform pages", alternating) restores the platform's six-entry navigation.
// Runs once (desktop project); the width is set per step.
test.use({ storageState: authFile('admin') })
test.beforeEach(({}, info) => { test.skip(info.project.name !== 'desktop', 'runs once; widths are set per step') })

const WIDTHS = [320, 768, 1280, 2560]
const OFF_CANVAS = 860            // App.vue: the navigation is off-canvas at or below this width
const SECTIONS = ['Overview', 'Users', 'Apps', 'Domains', 'Requests']

const tenantNav = (page: Page) => page.getByTestId('tenant-nav')
const mainNav = (page: Page) => page.locator('nav[aria-label="Main"]')
const menuBtn = (page: Page) => page.getByRole('button', { name: 'Open navigation' })

/** Runs in the page: what makes the banner hard to read at this width. */
async function bannerProblems(page: Page): Promise<string[]> {
  return page.getByTestId('tenant-banner').evaluate((b) => {
    const out: string[] = []
    const lum = (c: string) => {
      const m = c.match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?/)
      if (!m) return null
      const [r, g, bl] = [m[1], m[2], m[3]].map((x) => { const v = Number(x) / 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4 })
      return { l: 0.2126 * r + 0.7152 * g + 0.0722 * bl, a: m[4] === undefined ? 1 : Number(m[4]) }
    }
    const bgOf = (e: Element | null): string => {
      for (let p = e; p; p = p.parentElement) {
        const c = getComputedStyle(p).backgroundColor
        const x = lum(c)
        if (x && x.a > 0.5) return c
      }
      return 'rgb(255, 255, 255)'
    }
    const r = b.getBoundingClientRect()
    if (r.left < -1 || r.right > innerWidth + 1) out.push(`banner outside the viewport (${Math.round(r.left)}..${Math.round(r.right)} of ${innerWidth})`)
    if (r.top < -1 || r.top > 200) out.push(`banner not at the top of the page (top ${Math.round(r.top)}px)`)
    const p = b.querySelector('p')!
    const ps = getComputedStyle(p)
    if (p.scrollWidth > p.clientWidth + 1 || p.scrollHeight > p.clientHeight + 1) out.push(`banner text clipped (${p.scrollWidth}x${p.scrollHeight} in ${p.clientWidth}x${p.clientHeight})`)
    if (parseFloat(ps.fontSize) < 12) out.push(`banner text too small (${ps.fontSize})`)
    const fg = lum(ps.color), bg = lum(bgOf(p))
    if (fg && bg) {
      const ratio = (Math.max(fg.l, bg.l) + 0.05) / (Math.min(fg.l, bg.l) + 0.05)
      if (ratio < 4.5) out.push(`banner text contrast ${ratio.toFixed(2)}:1 < 4.5:1`)
    }
    const btn = b.querySelector('[data-testid="exit-tenant"]')!.getBoundingClientRect()
    if (btn.left < -1 || btn.right > innerWidth + 1) out.push(`Exit tenant outside the viewport (right ${Math.round(btn.right)} of ${innerWidth})`)
    if (btn.height < 24 || btn.width < 24) out.push(`Exit tenant target too small (${Math.round(btn.width)}x${Math.round(btn.height)})`)
    const pr = p.getBoundingClientRect()
    if (pr.right > btn.left + 1 && pr.bottom > btn.top + 1 && pr.top < btn.bottom - 1 && pr.left < btn.right - 1) out.push('banner text and Exit tenant overlap')
    return out
  })
}

async function noSideScroll(page: Page, where: string, info: Parameters<typeof finding>[3]) {
  const p = (await layoutProblems(page)).filter((x) => /scrolls horizontally|outside viewport/.test(x))
  for (const x of p) finding('layout', where, x, info)
  expect.soft(p, where).toEqual([])
}

/** The navigation on screen: the sidebar on wide screens, the drawer (opened with the menu button) on narrow ones. */
async function showNav(page: Page, w: number) {
  if (w <= OFF_CANVAS) {
    await expect(menuBtn(page), `${w}px: menu button`).toBeVisible()
    await menuBtn(page).click()
    await expect(menuBtn(page)).toHaveAttribute('aria-expanded', 'true')
  } else {
    await expect(menuBtn(page), `${w}px: no menu button beside a sidebar`).toBeHidden()
  }
}

async function entriesInView(page: Page, nav: ReturnType<typeof tenantNav>) {
  const read = () => nav.locator('.navitem.navtop').evaluateAll((els) => els.map((e) => {
    const r = e.getBoundingClientRect()
    return { t: (e.querySelector('.lbl')?.textContent || e.textContent || '').trim(), ok: r.width > 1 && r.height > 1 && r.left >= -1 && r.right <= innerWidth + 1 }
  }))
  // the drawer slides in (0.2 s): wait until it has arrived, then report what is still off screen
  await expect.poll(async () => (await read()).every((e) => e.ok), { timeout: 3000 }).toBe(true).catch(() => undefined)
  return read()
}

test('tenant banner and navigation at 320, 768, 1280 and 2560 px: readable, no side scroll, six entries, leaving works', async ({ page }, info) => {
  const r = await api<{ mode: string | null; tenants: { id: string; name: string }[] }>(page, 'tenants')
  test.skip(r.mode === 'single' || r.tenants.length === 0, 'the tenant view exists only on multi-tenant installations')
  const t = r.tenants[0]

  for (const [i, w] of WIDTHS.entries()) {
    const where = `tenant-view@${w}`
    // enter through the top-bar picker (shown at desktop width), then work at the width under test
    await page.setViewportSize({ width: 1280, height: 900 })
    await gotoRoute(page, 'overview')
    await page.getByLabel('Switch to tenant').selectOption(t.id)
    await expect(page).toHaveURL(new RegExp(`#/tenant-view/${t.id}/overview`))
    await page.setViewportSize({ width: w, height: w < 600 ? 844 : 900 })
    await gotoRoute(page, `tenant-view/${t.id}/overview`)
    await page.waitForTimeout(400)   // a closed drawer finishes its slide-out

    // banner: visible, says who acts where, readable at this width
    const banner = page.getByTestId('tenant-banner')
    await expect(banner).toBeVisible()
    await expect(banner).toContainText(`You are acting in ${t.name} as a platform administrator`)
    await expect(banner.getByTestId('exit-tenant')).toBeVisible()
    const bp = await bannerProblems(page)
    for (const x of bp) finding('tenant banner', where, x, info)
    expect.soft(bp, where).toEqual([])
    await noSideScroll(page, where, info)

    // navigation: the tenant's six entries replace the platform's, as a sidebar or as the off-canvas drawer
    await expect(tenantNav(page).locator('.navitem.navtop')).toHaveCount(6)
    await expect(mainNav(page)).toHaveCount(0)
    await showNav(page, w)
    const ents = await entriesInView(page, tenantNav(page))
    expect.soft(ents.map((e) => e.t), `${where}: entries`).toEqual([...SECTIONS, 'Back to platform pages'])
    expect.soft(ents.filter((e) => !e.ok).map((e) => e.t), `${where}: entries off screen`).toEqual([])
    await noSideScroll(page, `${where} (navigation open)`, info)
    await tenantNav(page).getByRole('link', { name: 'Users' }).click()
    await expect(page).toHaveURL(new RegExp(`#/tenant-view/${t.id}/users`))
    await expect(tenantNav(page).getByRole('link', { name: 'Users' })).toHaveAttribute('aria-current', 'page')
    await expect(page.getByRole('tab', { name: 'Users' })).toHaveAttribute('aria-selected', 'true')
    if (w <= OFF_CANVAS) await expect(menuBtn(page), `${where}: the drawer closes after choosing`).toHaveAttribute('aria-expanded', 'false')
    await expect(banner).toBeVisible()
    await noSideScroll(page, `${where} users`, info)

    // leave: alternately through the banner and through the navigation
    if (i % 2 === 0) {
      await banner.getByTestId('exit-tenant').click()
    } else {
      await page.waitForTimeout(400)
      await showNav(page, w)
      await page.getByTestId('back-to-platform').click()
    }
    await expect(page).toHaveURL(new RegExp(`#/tenants(/${t.id})?`))
    await expect(page.getByTestId('tenant-banner')).toHaveCount(0)
    await expect(tenantNav(page)).toHaveCount(0)
    await expect(mainNav(page).locator('a')).toHaveCount(6)
    if (w <= OFF_CANVAS) {
      await page.waitForTimeout(400)
      await showNav(page, w)
    }
    const back = await entriesInView(page, mainNav(page))
    expect.soft(back.filter((e) => !e.ok).map((e) => e.t), `${where}: platform entries off screen after leaving`).toEqual([])
    await noSideScroll(page, `${where} after leaving`, info)
  }
})
