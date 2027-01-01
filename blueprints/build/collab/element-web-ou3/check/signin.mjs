// Sign in to a locally served Element against the fake homeserver (mockhs.py) and report the view Element lands on after sign-in:
// KEY-PROMPT (its set-up-keys / confirm-identity screens), CHAT (the room list) or OTHER. Used by run.sh.
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const [url, label, out] = process.argv.slice(2);
const browser = await chromium.launch();
const page = await browser.newPage();
const errors = [];
page.on('pageerror', e => errors.push(e.message));
await page.goto(url + '/#/login');
await page.getByRole('textbox', { name: /username/i }).fill('alice', { timeout: 30000 });
await page.getByLabel(/password/i).fill('pw');
await page.getByRole('button', { name: /^sign in$/i }).click();
await page.waitForTimeout(15000);
const text = (await page.innerText('body')).replace(/\s+/g, ' ');
const view = /Setting up keys|Set up encryption|Confirm your identity|Verify this device|Secure your account/i.test(text) ? 'KEY-PROMPT'
  : (/Plain room/.test(text) ? 'CHAT' : 'OTHER');
console.log(JSON.stringify({ label, view, pageerrors: errors }));
if (out) await page.screenshot({ path: `${out}/${label}.png` });
await browser.close();
