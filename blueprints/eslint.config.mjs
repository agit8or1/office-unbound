// ESLint for first-party browser scripts shipped from blueprints/ (secure development directive 2026-12-30, sections 18 and 22): the chat
// and meeting add-ons, the brand script for the files app, the webmail dashboard plugin and the phone page. Plain browser scripts, no
// build step. Run from ics/frontend: `npm run lint:shipped` (ESLint and its rule set are the console's locked dev dependencies).
// Vendored bundles (jssip) and lab/e2e scripts are not linted; they are classified in docs/status/secure-development-directive.md.
import { createRequire } from "node:module";

const js = createRequire(new URL("../ics/frontend/package.json", import.meta.url))("@eslint/js");

const BROWSER = ["window", "document", "navigator", "location", "history", "screen", "fetch", "console", "setTimeout", "clearTimeout",
  "setInterval", "clearInterval", "requestAnimationFrame", "getComputedStyle", "URL", "URLSearchParams", "MutationObserver", "Node", "Element",
  "HTMLElement", "Event", "CustomEvent", "Image", "Audio", "CSS", "localStorage", "sessionStorage", "crypto", "TextEncoder", "AbortController",
  "WebSocket", "MediaStream", "RTCPeerConnection", "alert", "confirm"];

export const SHIPPED = [
  "catalog/templates/chat/calls.js", "catalog/templates/chat/precheck.js", "catalog/templates/meetings/config.js",
  "catalog/templates/brand/opencloud-home.js", "build/grommunio-web/debian/ou-plugins/oudashboard/js/oudashboard.js",
  "build/oci/pbx/app/static/phone.js", "build/collab/element-web-ou3/check/signin.mjs",
];

export default [
  { ignores: ["**/*.min.js", "lab/**"] },
  {
    files: SHIPPED,
    languageOptions: { sourceType: "script", ecmaVersion: 2022, globals: Object.fromEntries(BROWSER.map((g) => [g, "readonly"])) },
    rules: {
      ...js.configs.recommended.rules, "no-eval": "error", "no-implied-eval": "error", "no-new-func": "error",
      // ES5-style scripts for old browsers: `catch (e)` needs its binding, and top-level `var` is how the host reads its config.
      "no-unused-vars": ["error", { caughtErrors: "none", vars: "local" }],
      // A safe default before a try block (`var ok = false; try { ok = ... }`) is intended in these scripts.
      "no-useless-assignment": "off",
    },
  },
  { files: ["catalog/templates/chat/precheck.js"], languageOptions: { globals: { WebAssembly: "readonly", Intl: "readonly" } } },
  { files: ["build/oci/pbx/app/static/phone.js"], languageOptions: { globals: { JsSIP: "readonly" } } },     // vendored jssip bundle, loaded first
  // The ou3 patch's browser check: a Node ES module run by the build's check/run.sh on a developer machine (never installed), linted anyway.
  { files: ["build/collab/element-web-ou3/check/signin.mjs"], languageOptions: { sourceType: "module", globals: { process: "readonly", console: "readonly" } } },
  {
    // grommunio-web plugin API (ExtJS + the webmail's own globals), provided by the host page.
    files: ["build/grommunio-web/debian/ou-plugins/oudashboard/js/oudashboard.js"],
    languageOptions: { globals: { Ext: "readonly", Grommunio: "readonly", _: "readonly", container: "readonly" } },
  },
];
