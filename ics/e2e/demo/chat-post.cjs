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

const PROMPTS = ['button:has-text("Not now")', 'div[role=button]:has-text("Not now")', 'button:has-text("Dismiss")', 'div[role=button]:has-text("Dismiss")',
  'button:text-is("Ok")', 'div[role=button]:text-is("Ok")', 'button:text-is("OK")', 'button:has-text("Later")', 'div[role=button]:has-text("Later")'];

async function clickIf(p, sels, t = 1500) {
  for (const s of sels) { const l = p.locator(s).first(); if (await l.isVisible({ timeout: t }).catch(() => false)) { await l.click(); return s; } }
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
      if (await p.locator('.mx_RoomList, [aria-label="Room list"], nav.mx_LeftPanel').first().isVisible({ timeout: 3000 }).catch(() => false)) break;
      if (await identityPrompt(p)) continue;
      const c = await clickIf(p, ['a:has-text("Sign in")', 'button:has-text("Sign in")', 'div[role=button]:has-text("Continue")'], 2000);
      if (c) { await settle(p); continue; }
    }
    await sleep(3000);
  }
  for (let i = 0; i < 4; i++) { if (!await clickIf(p, PROMPTS)) break; await sleep(800); }
  if (await p.locator('text=Confirm your digital identity').isVisible({ timeout: 1000 }).catch(() => false)) await identityPrompt(p);
  if (!await p.locator('.mx_RoomList, nav.mx_LeftPanel').first().isVisible({ timeout: 15000 }).catch(() => false)) throw new Error(`${uid}: Chat did not open`);
}

// "Confirm your digital identity": this person has an identity from another device. Reset only when allowed for this DEMO person.
async function identityPrompt(p) {
  if (!await p.locator('text=Confirm your digital identity').isVisible({ timeout: 1000 }).catch(() => false)) return false;
  const uid = current;
  if (!RESET.has(uid)) throw new Error(`${uid}: Chat asks to confirm an existing identity; not resetting it (RESET_IDENTITY=${uid} to allow, demo only)`);
  log(uid, 'resetting the demo encryption identity (RESET_IDENTITY)');
  await clickIf(p, ['div[role=button]:has-text("Can\'t confirm")', 'button:has-text("Can\'t confirm")'], 3000);
  await sleep(1000);
  await clickIf(p, ['div[role=button]:has-text("Reset")', 'button:has-text("Reset")', 'button:has-text("Continue")'], 3000);
  await sleep(2000);
  // MAS asks the person to approve the reset on their account page (opened by Element in a new tab)
  const pages = p.context().pages();
  const mas = pages.find(x => new URL(x.url()).hostname.startsWith('mas.')) || p;
  if (mas !== p || new URL(p.url()).hostname.startsWith('mas.')) {
    await settle(mas);
    await clickIf(mas, ['button:has-text("Reset identity")', 'button:has-text("Allow")', 'button:has-text("Continue")'], 5000);
    await settle(mas);
    if (mas !== p) await mas.close();
  }
  await clickIf(p, ['div[role=button]:has-text("Retry")', 'button:has-text("Retry")', 'div[role=button]:has-text("Continue")', 'button:has-text("Continue")'], 5000);
  await settle(p, 4000);
  return true;
}

async function post(p, room, text) {
  await p.goto(`${CHAT}#/room/${encodeURIComponent(room)}`); await settle(p, 2500);
  for (let i = 0; i < 3; i++) { if (!await clickIf(p, PROMPTS, 800)) break; }
  const box = p.locator('.mx_MessageComposer [role=textbox][contenteditable=true]').first();
  await box.waitFor({ timeout: 20000 });
  await box.click(); await box.type(text, { delay: 5 }); await p.keyboard.press('Enter');
  // sent = the last tile has the text and no pending/not-sent marker
  await p.locator('.mx_EventTile_last', { hasText: text }).first().waitFor({ timeout: 20000 });
  for (let i = 0; i < 20 && await p.locator('.mx_EventTile_sending, .mx_EventTile_notSent').count(); i++) await sleep(500);
  if (await p.locator('.mx_EventTile_notSent').count()) throw new Error(`not sent in ${room}`);
}

let current = null;
(async () => {
  const mode = process.argv[2];
  if (!['devices', 'post'].includes(mode)) throw new Error('usage: chat-post.cjs devices|post');
  if (mode === 'devices') {
    for (const uid of people) {
      current = uid;
      const { ctx, p } = await open(uid);
      try { await signIn(p, uid); await sleep(5000); log(uid, 'Chat device ready'); } finally { await ctx.close(); }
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
    } finally { await ctx.close(); }
  }
  log('posted', posted, 'of', plan.messages.length);
})().catch(e => { console.log('ERR', String(e.message).split('\n')[0].slice(0, 300)); process.exit(1); });
