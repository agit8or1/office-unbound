// ESLint for the ICS console (engineering-standards gap G4). Flat config; recommended rule sets for JavaScript, TypeScript and Vue 3.
// Type checking stays with vue-tsc and TypeScript 7 (`npm run typecheck`); ESLint adds the bug-pattern and Vue template rules.
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import vue from "eslint-plugin-vue";
import vueParser from "vue-eslint-parser";

export default tseslint.config(
  { ignores: ["node_modules/**", "dist/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...vue.configs["flat/essential"],
  {
    files: ["**/*.vue"],
    languageOptions: { parser: vueParser, parserOptions: { parser: tseslint.parser, extraFileExtensions: [".vue"], sourceType: "module" } },
  },
  {
    files: ["**/*.ts", "**/*.vue"],
    rules: {
      // TypeScript already resolves every name (typescript-eslint's own advice); ESLint's list knows no DOM types.
      "no-undef": "off",
    },
  },
  {
    files: ["tools/**/*.mjs"],
    languageOptions: { globals: { URL: "readonly", process: "readonly", console: "readonly" } },
  },
  {
    rules: {
      // The wizards share one reactive model object between their step components on purpose (`m`, `s`); member updates on it
      // are the design. Reassigning a prop itself is still an error.
      "vue/no-mutating-props": ["error", { shallowOnly: true }],
      // Route pages are single words (Jobs.vue, Overview.vue) and are never used as HTML elements.
      "vue/multi-word-component-names": "off",
      // A leading underscore marks a parameter kept for a fixed signature (test doubles, interface implementations).
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_" }],
      // Safe rendering (secure development directive 2026-12-30, section 18): Vue text interpolation only; no raw HTML sinks.
      "vue/no-v-html": "error",
      "no-restricted-properties": ["error",
        { property: "innerHTML", message: "Render with Vue templates; raw HTML is not allowed in the console." },
        { property: "outerHTML", message: "Render with Vue templates; raw HTML is not allowed in the console." },
        { property: "insertAdjacentHTML", message: "Render with Vue templates; raw HTML is not allowed in the console." },
        { object: "document", property: "write", message: "Not allowed in the console." }],
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    // Tests build fixture DOM with innerHTML and run the chat-call add-on source the way Element Web loads it (new Function); shipped
    // code keeps the safe-rendering rules.
    files: ["src/**/*.test.ts"],
    rules: { "no-restricted-properties": "off", "no-new-func": "off" },
  },
  {
    // Tests install fakes on `window` (the Element Web hooks the chat-call add-on reads); production code keeps the rule.
    files: ["src/**/*.test.ts"],
    rules: { "@typescript-eslint/no-explicit-any": "off" },
  },
);
