// The i18n module touches document/localStorage when the language changes – a minimal stand-in for node. Defined
// outright: reading node's own experimental localStorage first would print a warning on every run.
const store = { getItem: () => null, setItem: () => undefined, removeItem: () => undefined }
Object.defineProperty(globalThis, "localStorage", { value: store, configurable: true, writable: true })
Object.defineProperty(globalThis, "document", { value: { documentElement: {}, cookie: "" }, configurable: true, writable: true })
// the language before anybody chose one follows the browser (lib/start-language.ts) – the tests read German texts
if (typeof navigator !== "undefined") {
  Object.defineProperty(navigator, "language", { value: "de-DE", configurable: true })
  Object.defineProperty(navigator, "languages", { value: ["de-DE"], configurable: true })
}
