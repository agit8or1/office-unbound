'use strict';
// Renders the README wordmark (light/dark, transparent) and the 1280x640 social preview from repository assets and real screenshots.
// Local files only: every non-file request is aborted.
//   PLAYWRIGHT_BROWSERS_PATH=... node ics/e2e/scripts/readme-brand.cjs <checkout>   (run from ics/e2e so playwright resolves)
const fs = require('fs'); const os = require('os'); const path = require('path');
const { chromium } = require('playwright');
const W = path.resolve(process.argv[2]);
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'ou-brand-'));
const font = (f) => 'file://' + path.join(W, 'portal/app/static/fonts', f);
const mark = fs.readFileSync(path.join(W, 'blueprints/catalog/templates/brand/ou-mark.svg'), 'utf8');
const css = `
@font-face{font-family:Plex;src:url(${font('ibm-plex-sans-latin-400-normal.woff2')});font-weight:400}
@font-face{font-family:Plex;src:url(${font('ibm-plex-sans-latin-500-normal.woff2')});font-weight:500}
@font-face{font-family:Plex;src:url(${font('ibm-plex-sans-latin-600-normal.woff2')});font-weight:600}
*{margin:0;box-sizing:border-box} body{background:transparent;font-family:Plex,sans-serif}`;
// The mark's own tile is navy; on dark backgrounds it gets a hairline so it does not disappear.
const wordmark = (ink, ring) => `<html><head><style>${css}
.w{display:inline-flex;align-items:center;gap:30px;padding:8px 6px}
.m{width:116px;height:116px;border-radius:26px;${ring ? 'box-shadow:0 0 0 2px #33475f;' : ''}}
.m svg{width:116px;height:116px;display:block}
.t{font-weight:600;font-size:96px;letter-spacing:-1.5px;color:${ink};line-height:1}
</style></head><body><div class="w"><div class="m">${mark}</div><div class="t">Office Unbound</div></div></body></html>`;

const shot = (p) => 'file://' + path.join(W, p);
const social = `<html><head><style>${css}
body{width:1280px;height:640px;background:#14243a;color:#f3f0e9;overflow:hidden;position:relative}
.l{position:absolute;left:72px;top:96px;width:520px}
.brand{display:flex;align-items:center;gap:18px;margin-bottom:44px}
.brand svg{width:64px;height:64px;display:block;border-radius:14px;box-shadow:0 0 0 1px #33475f}
.brand span{font-weight:600;font-size:34px;letter-spacing:-.3px}
h1{font-weight:600;font-size:46px;line-height:1.12;letter-spacing:-.8px;margin-bottom:26px}
p{font-size:22px;line-height:1.45;color:#c9d3df}
.tags{margin-top:34px;font-weight:600;font-size:16px;letter-spacing:1.6px;color:#ec9a70}
.foot{position:absolute;left:72px;bottom:44px;font-size:17px;color:#9daabb}
.s{position:absolute;border-radius:10px;overflow:hidden;box-shadow:0 18px 50px rgba(0,0,0,.45);border:1px solid #33475f}
.s img{display:block;width:100%}
.a{left:650px;top:70px;width:700px}
.b{left:760px;top:330px;width:600px}
.cap{position:absolute;font-size:13px;color:#9daabb;letter-spacing:.4px}
</style></head><body>
<div class="l"><div class="brand">${mark}<span>Office Unbound</span></div>
<h1>Your office. Your servers.<br>Your independence.</h1>
<p>Open-source, self-hosted mail, calendar, files, documents and chat, deployed and run from one control server.</p>
<div class="tags">OPEN SOURCE · SELF-HOSTED · ALPHA</div></div>
<div class="foot">github.com/agit8or1/office-unbound · fictional demo and lab data shown</div>
<div class="s a"><img src="${shot('docs/assets/screenshots/demo/portal-home-1440-light.png')}"></div>
<div class="s b"><img src="${shot('docs/assets/screenshots/console/desktop-overview-dark.png')}"></div>
</body></html>`;

(async () => {
  const b = await chromium.launch({ headless: true });
  const ctx = await b.newContext({ deviceScaleFactor: 1 });
  await ctx.route('**/*', r => r.request().url().startsWith('file://') || r.request().url().startsWith('data:') ? r.continue() : r.abort());
  const p = await ctx.newPage();
  const out = path.join(W, 'docs/assets');
  for (const [name, ink, ring] of [['wordmark-light', '#14243a', false], ['wordmark-dark', '#f3f0e9', true]]) {
    const tmp = path.join(TMP, name + '.html'); fs.writeFileSync(tmp, wordmark(ink, ring));
    await p.setViewportSize({ width: 1000, height: 200 }); await p.goto('file://' + tmp); await p.evaluate(() => document.fonts.ready);
    await p.locator('.w').screenshot({ path: path.join(out, 'brand', name + '.png'), omitBackground: true });
  }
  const tmp = path.join(TMP, 'social.html'); fs.writeFileSync(tmp, social);
  await p.setViewportSize({ width: 1280, height: 640 }); await p.goto('file://' + tmp); await p.evaluate(() => document.fonts.ready); await p.waitForTimeout(300);
  await p.screenshot({ path: path.join(out, 'social-preview.png') });
  await b.close();
})().catch(e => { console.error(e); process.exit(1); });
