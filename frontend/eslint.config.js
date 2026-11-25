// @ts-check
import js from '@eslint/js';
import { defineConfig, globalIgnores } from 'eslint/config';
import jsxA11y from 'eslint-plugin-jsx-a11y';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

/**
 * Security rules that encode the console's threat model. Each one closes a concrete injection or
 * data-exposure path, so they are errors everywhere (tests and mocks included) unless an override
 * below names the single module that legitimately needs the API.
 */
const XSS_SINKS = [
  {
    selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
    message: 'Never render server or user strings as HTML (XSS). Render text nodes instead.',
  },
  {
    selector: "Property[key.name='__html']",
    message: 'HTML-injection objects are forbidden (XSS).',
  },
  {
    selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
    message: 'innerHTML/outerHTML are XSS sinks. Use React text nodes or textContent.',
  },
  {
    selector: "CallExpression[callee.property.name=/^(insertAdjacentHTML|createContextualFragment|write|writeln)$/]",
    message: 'HTML-parsing DOM APIs are XSS sinks.',
  },
  {
    selector: "JSXAttribute[name.name='style']",
    message: "CSP (style-src 'self') forbids inline style attributes. Use a CSS class or SVG geometry attributes.",
  },
  {
    selector: "JSXAttribute[name.name='target'][value.value='_blank']",
    message: 'Open external links through <ExternalLink>, which always sets rel="noopener noreferrer".',
  },
  {
    selector: "JSXAttribute[name.name='href'][value.value=/^\\s*javascript:/i]",
    message: 'URLs using the javascript scheme are forbidden.',
  },
];

const STORAGE_GLOBALS = ['localStorage', 'sessionStorage', 'indexedDB', 'caches'].map((name) => ({
  name,
  message: 'Tokens, bank details and personal data must never be persisted in the browser. ' +
    'Only src/lib/preferences.ts may store (non-sensitive, schema-checked) UI preferences.',
}));

const STORAGE_PROPERTIES = ['localStorage', 'sessionStorage', 'indexedDB', 'caches'].flatMap((property) => [
  { object: 'window', property, message: 'Browser storage is forbidden outside src/lib/preferences.ts.' },
  { object: 'globalThis', property, message: 'Browser storage is forbidden outside src/lib/preferences.ts.' },
  { object: 'self', property, message: 'Browser storage is forbidden outside src/lib/preferences.ts.' },
]).concat([
  { object: 'document', property: 'cookie', message: 'The session cookie is HttpOnly; never read or write cookies from script.' },
]);

export default defineConfig([
  globalIgnores(['dist/**', 'node_modules/**', 'coverage/**', 'playwright-report/**']),

  js.configs.recommended,
  tseslint.configs.strictTypeChecked,
  tseslint.configs.stylisticTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },

  {
    files: ['src/**/*.{ts,tsx}'],
    ...jsxA11y.flatConfigs.strict,
  },
  {
    files: ['src/**/*.{ts,tsx}'],
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'error',
    },
  },

  {
    rules: {
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-script-url': 'error',
      'no-restricted-syntax': ['error', ...XSS_SINKS],
      'no-restricted-globals': ['error', ...STORAGE_GLOBALS],
      'no-restricted-properties': ['error', ...STORAGE_PROPERTIES],
      eqeqeq: ['error', 'always'],
      'no-console': ['error', { allow: ['error'] }],
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-non-null-assertion': 'error',
      '@typescript-eslint/restrict-template-expressions': ['error', { allowNumber: true }],
      '@typescript-eslint/switch-exhaustiveness-check': 'error',
    },
  },

  // The one module allowed to touch web storage: it persists only enumerated UI preferences.
  {
    files: ['src/lib/preferences.ts'],
    rules: { 'no-restricted-globals': 'off', 'no-restricted-properties': 'off' },
  },
  // The one component allowed to open a new browsing context; it forces rel="noopener noreferrer".
  {
    files: ['src/components/ExternalLink.tsx'],
    rules: { 'no-restricted-syntax': ['error', ...XSS_SINKS.filter((s) => !s.selector.includes("'_blank'"))] },
  },
  // Storage assertions in tests read web storage to prove nothing sensitive was written; the a11y
  // suite reports non-blocking axe findings on the console.
  {
    files: ['src/**/*.test.{ts,tsx}', 'src/test/**'],
    rules: {
      'no-restricted-globals': 'off',
      'no-restricted-properties': 'off',
      '@typescript-eslint/no-non-null-assertion': 'off',
      'no-console': 'off',
    },
  },
  // Node-side tooling.
  {
    files: ['*.config.{js,ts}', 'eslint.config.js', 'tests/**/*.ts'],
    rules: { 'no-console': 'off' },
  },
  {
    files: ['eslint.config.js'],
    ...tseslint.configs.disableTypeChecked,
  },
]);
