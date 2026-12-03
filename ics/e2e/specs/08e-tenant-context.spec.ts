import { test, expect } from '@playwright/test'
import { api, bodyText, FORBIDDEN, finding, gotoRoute, watch } from '../lib/helpers'
import { authFile } from '../lib/state'

// ADR-0021 steps 2-3: the top-bar tenant picker, the tenant context (/tenant-view/<id>/<section>), its banner with "Exit tenant", and
// the audit events tenant.switch_in / tenant.switch_out. Seed: one tenant (the default "MSP (internal)" customer) and no tenancy mode,
// so the picker is shown. Runs once (desktop project); widths are set per step.
test.use({ storageState: authFile('admin') })
test.beforeEach(({}, info) => { test.skip(info.project.name !== 'desktop', 'runs once; widths are set per step') })

const WIDTHS = [320, 768, 1366, 2560]
const SECTIONS = ['overview', 'users', 'apps', 'domains', 'requests']
const LABEL: Record<string, string> = { overview: 'Overview', users: 'Users', apps: 'Apps', domains: 'Domains', requests: 'Requests' }

type Ev = { seq: number; action: string; resource_id: string | null }
const switches = async (page: Parameters<typeof api>[0], id: string, after: number) =>
  ((await api<Ev[]>(page, 'audit?limit=200')) as Ev[]).filter((e) => e.seq > after && e.resource_id === id && e.action.startsWith('tenant.switch_'))
    .map((e) => e.action).reverse()

test('picker -> tenant context -> banner -> exit, audited, every section clean at 320-2560 px', async ({ page }, info) => {
  const issues = watch(page)
  const r = await api<{ mode: string | null; tenants: { id: string; name: string }[] }>(page, 'tenants')
  test.skip(r.mode === 'single' || r.tenants.length === 0, 'the picker exists only on multi-tenant installations')
  const t = r.tenants[0]
  const before = ((await api<Ev[]>(page, 'audit?limit=1')) as Ev[])[0]?.seq ?? 0

  await page.setViewportSize({ width: 1366, height: 900 })
  await gotoRoute(page, 'overview')
  const picker = page.getByLabel('Switch to tenant')
  await expect(picker).toBeVisible()
  await picker.selectOption(t.id)
  await expect(page).toHaveURL(new RegExp(`#/tenant-view/${t.id}/overview`))
  const banner = page.getByTestId('tenant-banner')
  await expect(banner).toContainText(`You are acting in ${t.name} as a platform administrator`)

  for (const s of SECTIONS) {
    await page.setViewportSize({ width: 1366, height: 900 })
    await gotoRoute(page, `tenant-view/${t.id}/${s}`)
    await expect(page.getByRole('tab', { name: LABEL[s] })).toHaveAttribute('aria-selected', 'true')
    await expect(banner).toBeVisible()
    const text = await bodyText(page)
    for (const f of FORBIDDEN) {
      const m = text.match(f.re)
      if (m) finding('user-facing copy', `tenant-view/${s}`, `${f.name}: "${m[0]}"`, info)
      expect.soft(m, `${f.name} on tenant-view/${s}`).toBeNull()
    }
    for (const w of WIDTHS) {
      await page.setViewportSize({ width: w, height: w < 600 ? 844 : 900 })
      await page.waitForTimeout(150)
      const sw = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: innerWidth }))
      if (sw.sw > sw.iw) finding('layout', `tenant-view/${s}@${w}`, `page scrolls horizontally (${sw.sw} > ${sw.iw})`, info)
      expect.soft(sw.sw, `${s} at ${w}px`).toBeLessThanOrEqual(sw.iw)
      await expect(page.getByTestId('exit-tenant')).toBeVisible()
    }
  }

  await page.setViewportSize({ width: 1366, height: 900 })
  await page.getByTestId('exit-tenant').click()
  await expect(page).toHaveURL(new RegExp(`#/tenants(/${t.id})?`))
  await expect(page.getByTestId('tenant-banner')).toHaveCount(0)
  await expect(page.getByLabel('Switch to tenant')).toHaveValue('')

  const ev = await switches(page, t.id, before)
  expect(ev[0], 'entering is audited').toBe('tenant.switch_in')
  expect(ev[ev.length - 1], 'leaving is audited').toBe('tenant.switch_out')
  expect(issues).toEqual([])
})
