'use strict';
// Read-only captures of the demo deployment northstar-demo (fictional data) for docs/assets/screenshots/demo. Never prints a password;
// every request to a host outside the demo domain is aborted. Apart from the Keycloak sign-in, steps only open pages and follow links; nothing is typed into an app.
//   PW=<demo-seed --export-passwords file> OUT=<dir> NSS_HOME=<dir whose .pki/nssdb trusts only the demo CA> \
//   node readme-shots.cjs <uid> home | "url:|<name>|<url>" | "click:|<name>|<url>|<link text>|light" | links
// TLS is verified: Chromium is started with HOME=NSS_HOME so it uses that certificate store (no certificate override).
const fs = require('fs'); const path = require('path');
const { chromium } = require('playwright');
const D = 'demo.officeunbound.com';
const PW = Object.fromEntries(fs.readFileSync(process.env.PW, 'utf8').split('\n').filter(Boolean).map(l => l.split('\t')).map(([e, p]) => [e.split('@')[0], p]));
const OUT = process.env.OUT; fs.mkdirSync(OUT, { recursive: true });
const uid = process.argv[2]; const steps = process.argv.slice(3);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const DESK = { width: 1440, height: 900 }, PHONE = { width: 390, height: 844 };

(async () => {
  const b = await chromium.launch({ headless: true, env: { ...process.env, HOME: process.env.NSS_HOME } });
  const ctx = await b.newContext({ viewport: DESK, locale: 'en-US', timezoneId: 'Europe/Berlin', colorScheme: 'light' });
  await ctx.route('**/*', r => { const u = r.request().url(); const h = u.startsWith('data:') || u.startsWith('blob:') ? D : new URL(u).hostname;
    return (h === D || h.endsWith('.' + D)) ? r.continue() : r.abort(); });
  const p = await ctx.newPage();
  const settle = async (ms = 2500) => { await p.waitForLoadState('networkidle', { timeout: 30000 }).catch(() => {}); await sleep(ms); };
  async function login(url) {
    await p.goto(url); await settle();
    for (let i = 0; i < 6; i++) {
      if (await p.locator('#username').isVisible().catch(() => false)) {
        await p.fill('#username', uid);
        if (!await p.locator('#password').isVisible().catch(() => false)) { await p.click('#kc-login'); await p.waitForSelector('#password'); }
        await p.fill('#password', PW[uid]); await p.click('#kc-login'); await settle(); continue;
      }
      break;
    }
  }
  const shot = async (name) => { await p.screenshot({ path: path.join(OUT, name + '.png') }); console.log('shot', name, p.url().replace(/[?#].*/, '')); };
  const both = async (name, url, extra) => {
    for (const cs of ['light', 'dark']) { await p.emulateMedia({ colorScheme: cs }); await p.goto(url); await settle(); if (extra) await extra(); await shot(`${name}-${cs}`); }
    await p.emulateMedia({ colorScheme: 'light' });
  };
  await login(`https://app.${D}/`);
  for (const s of steps) {
    if (s === 'home') { await both('portal-home-1440', `https://app.${D}/`); await p.setViewportSize(PHONE); await both('portal-home-390', `https://app.${D}/`); await p.setViewportSize(DESK); }
    else if (s === 'links') { console.log((await p.locator('a[href]').evaluateAll(as => as.map(a => a.textContent.trim().slice(0, 40) + ' -> ' + a.getAttribute('href').replace(/[?#].*/, '')))).join('\n')); }
    else if (s.startsWith('url:')) { const [, name, u] = s.split('|'); await both(name, u); }
    else if (s.startsWith('click:')) { const [, name, u, text, cs] = s.split('|'); await p.emulateMedia({ colorScheme: cs || 'light' }); await p.goto(u); await settle();
      const [np] = await Promise.all([ctx.waitForEvent('page', { timeout: 8000 }).catch(() => null), p.getByText(text, { exact: true }).first().click()]);
      const q = np || p; await q.waitForLoadState('networkidle', { timeout: 40000 }).catch(() => {}); await sleep(15000);
      await q.screenshot({ path: path.join(OUT, name + '.png') }); console.log('shot', name, q.url().replace(/[?#].*/, '')); if (np) await np.close(); }
    else if (s.startsWith('one:')) { const [, name, u] = s.split('|'); await p.goto(u); await settle(4000); await shot(name); }
  }
  await b.close();
})().catch(e => { console.error('error:', String(e.message).slice(0, 300)); process.exit(1); });
