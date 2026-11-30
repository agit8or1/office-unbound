// Website data handling for docs/dev-status-widget.js: run with `node scripts/tests/dev_status_widget.test.mjs`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validate, toHTML, mount, SCHEMA } from "../../docs/dev-status-widget.js";

const feed = JSON.parse(readFileSync(new URL("../../docs/dev-status.json", import.meta.url)));
const clone = () => JSON.parse(JSON.stringify(feed));
let n = 0; const t = (name, fn) => Promise.resolve().then(fn).then(() => { n++; }, (e) => { console.error(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; });

await t("the committed feed validates", () => assert.deepEqual(validate(feed), []));
await t("numbers come from the feed, not the page", () => {
  const d = clone(); d.completion.complete = 7; d.completion.percent = 7.8; d.classes[6].count -= 7 - d.classes[0].count; d.classes[0].count = 7;
  const h = toHTML(d);
  assert.match(h, /ouds-pct">7.8%</); assert.match(h, /7 of 90 tracked/);
  assert.ok(h.includes(`${feed.readiness.alpha.done}/${feed.readiness.alpha.total} acceptance tests`));
  for (const a of feed.areas) assert.ok(h.includes(`<b>${a.complete}</b> / ${a.total}`));
});
await t("wrong schema is refused", () => { const d = clone(); d.schema = "x/2"; assert.ok(validate(d).length); assert.throws(() => toHTML(d)); });
await t("counts that do not add up are refused", () => { const d = clone(); d.classes[3].count += 1; assert.match(validate(d).join(), /add up/); });
await t("complete cannot exceed total", () => { const d = clone(); d.completion.complete = d.completion.total + 1; assert.ok(validate(d).length); });
await t("percent out of range is refused", () => { const d = clone(); d.completion.percent = 140; assert.ok(validate(d).length); });
await t("a percent that disagrees with the counts is refused", () => { const d = clone(); d.completion.percent = 50; assert.match(validate(d).join(), /disagrees/); });
await t("reordered classes are refused", () => { const d = clone(); d.classes.reverse(); assert.ok(validate(d).length); });
await t("text is escaped", () => {
  const d = clone(); d.areas[0].label = '<img src=x onerror="alert(1)">'; d.version = '"><script>';
  const h = toHTML(d); assert.ok(!h.includes("<img src=x") && !h.includes("<script>")); assert.ok(h.includes("&lt;img src=x"));
});
await t("schema constant matches the generator", () => assert.equal(SCHEMA, feed.schema));
const el = () => ({ innerHTML: "", textContent: "", ownerDocument: null });
await t("mount renders a good feed", async () => {
  const e = el(); const ok = await mount(e, "u", { fetchImpl: async () => ({ ok: true, json: async () => clone() }) });
  assert.equal(ok, true); assert.match(e.innerHTML, /Release readiness/);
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
