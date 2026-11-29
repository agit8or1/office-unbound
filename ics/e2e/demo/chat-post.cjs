'use strict';
// Demo deployment only (docs/admin/demo-organization.md): posts the demo chat messages into the seed's END-TO-END ENCRYPTED rooms
// from each fictional person's OWN Chat (Element) session, so every member's device can read them. The seed (ics.cli demo-seed)
// creates the rooms and memberships but cannot write into encrypted rooms.
//
//   PLAN=<chat plan from demo-seed --chat-plan> PW=<demo-seed --export-passwords file> PROFILES=<dir> node chat-post.cjs devices|post
//
//   devices  signs every person in (each gets a Chat device and, on first use, an encryption identity) in a browser profile of their
//            own under PROFILES/<uid>, kept between runs: all devices must exist before anything is posted
//   post     posts every message of the plan from its author's profile, in order; PROFILES/<uid>/ou-demo-posted.json remembers what
//            was posted (a re-run posts nothing twice)
//
// Safety: refuses any host outside the plan's demo domain; TLS is verified (trust the deployment CA in the browser's NSS store, e.g. a
// HOME with ~/.pki/nssdb); never prints a password. A person whose identity already exists elsewhere is asked by Element to confirm
// it: the script stops there unless the person is listed in RESET_IDENTITY=uid,uid (then it resets that DEMO person's encryption
// identity, approving the reset on the account page as that person). ONLY=uid,uid limits the people; HEADED=1 shows the browser.
const fs = require('fs');
const path = require('path');
const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');

const plan = JSON.parse(fs.readFileSync(process.env.PLAN, 'utf8'));
const D = plan.domain;
if (!/(^|[.-])demo([.-]|$)/.test(D)) throw new Error(`refusing: ${D} has no demo label`);
const PW = Object.fromEntries(fs.readFileSync(process.env.PW, 'utf8').split('\n').filter(Boolean).map(l => l.split('\t')).map(([e, p]) => [e.split('@')[0], p]));
const PROFILES = process.env.PROFILES;
const ONLY = (process.env.ONLY || '').split(',').filter(Boolean);
const RESET = new Set((process.env.RESET_IDENTITY || '').split(',').filter(Boolean));
const CHAT = `https://chat.${D}/`;
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const people = [...new Set(plan.rooms.flatMap(r => r.members))].filter(u => !ONLY.length || ONLY.includes(u));

const PROMPTS = ['button:has-text("Yes, dismiss")', '[role=button]:has-text("Yes, dismiss")', 'button:has-text("Not now")', 'div[role=button]:has-text("Not now")', 'button:has-text("Dismiss")', 'div[role=button]:has-text("Dismiss")',
  'button:text-is("Ok")', 'div[role=button]:text-is("Ok")', 'button:text-is("OK")', 'button:has-text("Later")', 'div[role=button]:has-text("Later")'];

async function clickIf(p, sels, t = 1500) {
  for (const s of sels) { const l = p.locator(s).first(); if (await l.isVisible({ timeout: t }).catch(() => false)) { await l.click({ timeout: 5000 }); return s; } }
  return null;
}
async function settle(p, ms = 2000) { await p.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => {}); await sleep(ms); }

async function open(uid) {
  const dir = path.join(PROFILES, uid);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const ctx = await chromium.launchPersistentContext(dir, { headless: !process.env.HEADED, viewport: { width: 1400, height: 900 }, locale: 'en-US' });
  await ctx.route('**/*', r => {     // the demo deployment only: anything else is refused before a connection is made
    const h = new URL(r.request().url()).hostname;
    return (h === D || h.endsWith('.' + D) || r.request().url().startsWith('data:')) ? r.continue() : r.abort();
  });
  const p = ctx.pages()[0] || await ctx.newPage();
  lastPage = p;
  return { ctx, p };
}

// Element -> MAS -> Keycloak (the person's own sign-in) -> MAS consent -> Element. Returns when Element shows its room list.
async function signIn(p, uid) {
  await p.goto(CHAT); await settle(p, 3000);
  for (let i = 0; i < 12; i++) {
    const h = new URL(p.url()).hostname;
    if (h.startsWith('auth.') && await p.locator('#username').isVisible().catch(() => false)) {
      await p.fill('#username', uid);
      if (!await p.locator('#password').isVisible().catch(() => false)) { await p.click('#kc-login'); await p.waitForSelector('#password'); }
      await p.fill('#password', PW[uid]); await p.click('#kc-login'); await settle(p); continue;
    }
    if (h.startsWith('mas.') || h.startsWith('auth.')) {
      const c = await clickIf(p, ['button:has-text("Continue")', 'input[type=submit]', 'button[type=submit]'], 2000);
      if (c) { await settle(p); continue; }
    }
    if (h.startsWith('chat.')) {
      if (await takeOver(p)) continue;
      if (await p.locator('.mx_LeftPanel').first().isVisible({ timeout: 3000 }).catch(() => false)) break;
      const c = await clickIf(p, ['a:has-text("Sign in")', 'button:has-text("Sign in")'], 2000);
      if (c) { await settle(p); continue; }
    }
    await sleep(3000);
  }
  await sleep(3000);
  await identityPrompt(p);
  for (let i = 0; i < 4; i++) { if (!await clickIf(p, PROMPTS)) break; await sleep(800); }
  if (!await p.locator('.mx_LeftPanel').first().isVisible({ timeout: 15000 }).catch(() => false)) {
    await p.screenshot({ path: path.join(PROFILES, `${uid}-stopped.png`) }).catch(() => {});
    throw new Error(`${uid}: Chat did not open (stopped at ${new URL(p.url()).hostname}${new URL(p.url()).pathname}; screenshot ${uid}-stopped.png)`);
  }
}

// Element's lock when a previous run's window did not release the session: take it over
async function takeOver(p) {
  if (!await p.locator('text=/open in another window/').isVisible({ timeout: 500 }).catch(() => false)) return false;
  await p.locator('button:has-text("Continue"), [role=button]:has-text("Continue")').first().click(); await settle(p, 4000);
  return true;
}

// The person has an identity from another device: the "Verify this device" toast or the "Confirm your digital identity" dialog.
// Reset only when allowed for this DEMO person: Can't confirm? -> Continue -> the account page (MAS, new tab) -> Finish reset -> Retry.
async function identityPrompt(p) {
  const toast = p.locator('.mx_Toast_toast', { hasText: 'Verify this device' });
  const dialog = p.locator('text=Confirm your digital identity');
  if (!await toast.isVisible({ timeout: 1000 }).catch(() => false) && !await dialog.isVisible({ timeout: 500 }).catch(() => false)) return false;
  const uid = current;
  if (!RESET.has(uid)) throw new Error(`${uid}: Chat asks to confirm an existing identity; not resetting it (RESET_IDENTITY=${uid} to allow, demo only)`);
  log(uid, 'resetting the demo encryption identity (RESET_IDENTITY)');
  if (await toast.isVisible().catch(() => false)) { await toast.locator('text=Continue').first().click(); await sleep(1500); }
  await p.locator('text=/Can.t confirm/').first().click({ timeout: 8000 }); await sleep(1000);
  await p.locator('[role=dialog] button:has-text("Continue"), [role=dialog] [role=button]:has-text("Continue")').first().click({ timeout: 8000 }); await sleep(1500);
  const [mas] = await Promise.all([p.context().waitForEvent('page', { timeout: 15000 }), p.locator('text=Continue to account').first().click()]);
  await settle(mas, 2000);
  if (!new URL(mas.url()).hostname.startsWith('mas.')) throw new Error(`${uid}: the reset opened ${new URL(mas.url()).hostname}, not the account page`);
  await mas.locator('button:has-text("Finish reset")').first().click({ timeout: 10000 }); await sleep(3000);
  if (!mas.isClosed()) await mas.close();
  await clickIf(p, ['[role=dialog] :text("Retry")'], 5000); await settle(p, 6000);    // the dialog may close by itself once the reset is done
  if (await toast.isVisible({ timeout: 1000 }).catch(() => false)) throw new Error(`${uid}: the identity reset did not finish`);
  log(uid, 'identity reset');
  return true;
}

// the device's own state, read from Element's client (no secrets): its id and whether the person's identity signed it
async function deviceStatus(p) {
  return p.evaluate(async () => {
    const c = window.mxMatrixClientPeg.get(); const cr = c.getCrypto();
    const v = await cr.getDeviceVerificationStatus(c.getUserId(), c.getDeviceId());
    return { device: c.getDeviceId(), crossSigned: !!(v && v.crossSigningVerified), crossSigningReady: await cr.isCrossSigningReady() };
  });
}

async function post(p, room, text) {
  // resolve the alias on the server: a persistent profile can hold a cached, removed room under the same alias after a reseed
  const id = room.startsWith('#') ? await p.evaluate(async (a) => (await window.mxMatrixClientPeg.get().getRoomIdForAlias(a)).room_id, room) : room;
  await p.goto(`${CHAT}#/room/${encodeURIComponent(id)}`); await settle(p, 2500);
  for (let i = 0; i < 3; i++) { if (!await clickIf(p, PROMPTS, 800)) break; }
  const box = p.locator('.mx_MessageComposer [role=textbox][contenteditable=true]').first();
  await box.waitFor({ timeout: 20000 });
  // sent = the server has one more message event in the room (an encrypted send can take seconds: device keys are claimed and the
  // room key shared first). Closing the browser before that drops the message, so nothing is counted until the server has it.
  const count = () => p.evaluate(async (rid) => {
    const c = window.mxMatrixClientPeg.get();
    const m = await c.createMessagesRequest(rid, null, 100, 'b');
    return m.chunk.filter((e) => e.type === 'm.room.encrypted' || e.type === 'm.room.message').length;
  }, id);
  const before = await count();
  await box.click(); await box.type(text, { delay: 5 }); await p.keyboard.press('Enter');
  for (let i = 0; i < 90 && await count() <= before; i++) await sleep(1000);
  if (await count() <= before) throw new Error(`the server did not receive the message in ${room}`);
}

let current = null, lastPage = null;
(async () => {
  const mode = process.argv[2];
  if (!['devices', 'post'].includes(mode)) throw new Error('usage: chat-post.cjs devices|post');
  if (mode === 'devices') {
    for (const uid of people) {
      current = uid;
      const { ctx, p } = await open(uid);
      try {
        await signIn(p, uid); await sleep(5000);
        const st = await deviceStatus(p);
        if (!st.crossSigned) throw new Error(`${uid}: this Chat device is not verified by its owner's identity (${JSON.stringify(st)})`);
        log(uid, 'Chat device ready, verified by the identity', st.device);
      } catch (e) {
        await p.screenshot({ path: path.join(PROFILES, `${uid}-error.png`) }).catch(() => {});
        throw e;
      } finally { await ctx.close(); }
    }
    return;
  }
  let posted = 0;
  for (const m of plan.messages) {       // in plan order, so each room reads like a conversation
    if (ONLY.length && !ONLY.includes(m.sender)) continue;
    const f = path.join(PROFILES, m.sender, 'ou-demo-posted.json');
    const done = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : [];
    if (done.includes(m.id)) continue;
    current = m.sender;
    const { ctx, p } = await open(m.sender);
    try {
      await signIn(p, m.sender);
      await post(p, m.room, m.text);
      fs.writeFileSync(f, JSON.stringify([...done, m.id]));
      posted++; log(m.sender, 'posted', m.id);
    } catch (e) {
      await p.screenshot({ path: path.join(PROFILES, `${m.sender}-error.png`) }).catch(() => {});
      throw e;
    } finally { await ctx.close(); }
  }
  log('posted', posted, 'of', plan.messages.length);
})().catch(async e => {
  console.log('ERR', current || '', String(e.message).split('\n')[0].slice(0, 300));
  if (lastPage && !lastPage.isClosed()) await lastPage.screenshot({ path: path.join(PROFILES, `${current}-error.png`) }).catch(() => {});
  process.exit(1);
});
