// Website data handling for docs/dev-status-widget.js: run with `node scripts/tests/dev_status_widget.test.mjs`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validate, toHTML, mount, SCHEMA } from "../../docs/dev-status-widget.js";

const feed = JSON.parse(readFileSync(new URL("../../docs/dev-status.json", import.meta.url)));
const clone = () => JSON.parse(JSON.stringify(feed));
let n = 0; const t = (name, fn) => Promise.resolve().then(fn).then(() => { n++; }, (e) => { console.error(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; });

await t("the committed feed validates", () => assert.deepEqual(validate(feed), []));
await t("three separate indicators, numbers from the feed", () => {
  const h = toHTML(feed);
  for (const k of ["Development completion", "Testing &amp; validation", "Production readiness"]) assert.ok(h.includes(k), k);
  const fmt = (p) => (p >= 10 || p === 0 ? `${Math.round(p)}%` : `${p.toFixed(1)}%`);
  for (const k of ["development", "testing", "production_readiness"]) assert.ok(h.includes(`ouds-pct">${fmt(feed[k].percent)}<`), k);
  assert.ok(h.includes(`${feed.readiness.alpha.done}/${feed.readiness.alpha.total} acceptance tests`));
  assert.ok(h.includes(`${feed.scope.future_features} future`));
});
await t("a moved level count is re-derived, not trusted", () => {
  const d = clone(); const l = d.development.levels; l[0].count -= 1; l[l.length - 1].count += 1;   // same total, lower credit
  assert.match(validate(d).join(), /development percent disagrees/);
});
await t("wrong schema is refused", () => { const d = clone(); d.schema = "office-unbound-dev-status/1"; assert.ok(validate(d).length); assert.throws(() => toHTML(d)); });
await t("level counts that do not add up are refused", () => { const d = clone(); d.testing.levels[0].count += 1; assert.match(validate(d).join(), /add up/); });
await t("class counts that do not add up are refused", () => { const d = clone(); d.classes[3].count += 1; assert.match(validate(d).join(), /add up/); });
await t("percent out of range is refused", () => { const d = clone(); d.development.percent = 140; assert.ok(validate(d).length); });
await t("a percent that disagrees with the counts is refused", () => { const d = clone(); d.testing.percent = 99; assert.match(validate(d).join(), /disagrees/); });
await t("reordered classes are refused", () => { const d = clone(); d.classes.reverse(); assert.ok(validate(d).length); });
await t("text is escaped", () => {
  const d = clone(); d.areas[0].label = '<img src=x onerror="alert(1)">'; d.version = '"><script>';
  const h = toHTML(d); assert.ok(!h.includes("<img src=x") && !h.includes("<script>")); assert.ok(h.includes("&lt;img src=x"));
});
await t("schema constant matches the generator", () => assert.equal(SCHEMA, feed.schema));
const el = () => ({ innerHTML: "", textContent: "", ownerDocument: null });
await t("mount renders a good feed", async () => {
  const e = el(); const ok = await mount(e, "u", { fetchImpl: async () => ({ ok: true, json: async () => clone() }) });
  assert.equal(ok, true); assert.match(e.innerHTML, /Release milestones/);
});
await t("mount shows a note, not numbers, on HTTP errors", async () => {
  const e = el(); assert.equal(await mount(e, "u", { fetchImpl: async () => ({ ok: false, status: 404 }) }), false);
  assert.equal(e.innerHTML, ""); assert.match(e.textContent, /unavailable/);
});
await t("mount shows a note on a bad feed or a network failure", async () => {
  const e = el(); assert.equal(await mount(e, "u", { fetchImpl: async () => ({ ok: true, json: async () => ({ schema: SCHEMA }) }) }), false);
  const f = el(); assert.equal(await mount(f, "u", { fetchImpl: async () => { throw new Error("offline"); } }), false);
  assert.match(f.textContent, /unavailable/);
});
console.log(`${n} widget tests passed`);
