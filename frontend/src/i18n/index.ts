import i18n, { type BackendModule } from "i18next"
import { initReactI18next } from "react-i18next"
import { startLanguage } from "@/lib/start-language"

const stored = (() => {
  try {
    return localStorage.getItem("cobe-news.lang")
  } catch {
    return null
  }
})()

const browserLanguages = () => (typeof navigator === "undefined" ? undefined : navigator.languages?.length ? navigator.languages : [navigator.language])

// Each language is its own chunk: only the one in use is loaded (the other when somebody switches – i18next waits for it).
const bundles: Record<string, () => Promise<{ default: Record<string, string> }>> = { de: () => import("./de"), en: () => import("./en") }
const lazyBundles: BackendModule = {
  type: "backend",
  init: () => undefined,
  read: (lng, _ns, done) => {
    const load = bundles[lng]
    if (!load) return done(null, {})
    load().then(
      (m) => done(null, m.default),
      (e: Error) => done(e, null),
    )
  },
}

export const i18nReady = i18n
  .use(lazyBundles)
  .use(initReactI18next)
  .init({
    lng: startLanguage(stored, browserLanguages()),
    supportedLngs: ["de", "en"],
    fallbackLng: false,
    load: "languageOnly",
    interpolation: { escapeValue: false },
    keySeparator: false,
    nsSeparator: false,
    react: { useSuspense: false },
  })

if (typeof document !== "undefined") document.documentElement.lang = i18n.language
i18n.on("languageChanged", (lng) => {
  if (typeof document !== "undefined") document.documentElement.lang = lng
})

/** A language chosen in the account menu: used at once and remembered in this browser. Only a choice is stored – the
 *  language taken from the browser at the start is not (it follows the browser until somebody picks one). */
export function setLanguage(lng: "de" | "en") {
  try {
    localStorage.setItem("cobe-news.lang", lng)
  } catch {
    /* private mode */
  }
  return i18n.changeLanguage(lng)
}

export default i18n
