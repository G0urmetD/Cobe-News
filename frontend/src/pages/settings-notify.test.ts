import { createElement } from "react"
import { renderToStaticMarkup } from "react-dom/server"
import { MemoryRouter } from "react-router"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import i18n from "i18next"
import { I18nextProvider, initReactI18next } from "react-i18next"
import { describe, expect, it, vi } from "vitest"
import { TooltipProvider } from "@/components/ui/tooltip"
import de from "@/i18n/de"
import { NotifySettings } from "./settings-notify"

// sonner (pulled in by the shared helpers) injects its CSS on import – not in node
vi.mock("sonner", () => ({ toast: Object.assign(() => undefined, { error: () => undefined, success: () => undefined }) }))

const t = i18n.createInstance()
void t.use(initReactI18next).init({ lng: "de", resources: { de: { translation: de } }, keySeparator: false, nsSeparator: false, interpolation: { escapeValue: false } })

const rule = { id: "r1", name: "Kritisch an SOC", enabled: true, channels: ["c1"], severities: [], sources: [], lang: "de", kinds: ["news"], teams: [], version: 3 }
const channel = { id: "c1", name: "SOC Slack", type: "slack", recipients: [], rules: [] }

/** The page as the mail's "Regel bearbeiten" opens it, with what has loaded so far. */
function open(loaded: Record<string, unknown>): string {
  const client = new QueryClient()
  const keys: Record<string, string[]> = { rules: ["admin", "rules"], channels: ["admin", "channels"], news: ["admin-news"] }
  for (const [k, v] of Object.entries(loaded)) client.setQueryData(keys[k], v)
  return renderToStaticMarkup(
    createElement(
      I18nextProvider,
      { i18n: t },
      createElement(
        QueryClientProvider,
        { client },
        createElement(MemoryRouter, { initialEntries: ["/settings/channels?tab=rules&rule=r1"] }, createElement(TooltipProvider, null, createElement(NotifySettings))),
      ),
    ),
  )
}

describe("a link to a rule", () => {
  const news = { settings: {}, sources: [{ id: "s1", name: "heise", enabled: true }] }
  it("waits for the channels and sources – the form is built from them once", () => {
    for (const loaded of [{ rules: [rule] }, { rules: [rule], news }, { rules: [rule], channels: [channel] }]) expect(open(loaded)).not.toContain("Kritisch an SOC")
    const html = open({ rules: [rule], channels: [channel], news })
    expect(html).toContain("Kritisch an SOC")
    expect(html).toContain("SOC Slack") // its channel is still chosen
  })
  it("offers the older exploited stories as a switch, on unless switched off – only with news", () => {
    expect(open({ rules: [rule], channels: [channel], news })).toContain(de["notify.olderExploited"])
    expect(open({ rules: [{ ...rule, kinds: ["source_health"] }], channels: [channel], news })).not.toContain(de["notify.olderExploited"])
    expect(open({ rules: [{ ...rule, older_exploited: false }], channels: [channel], news })).toContain(de["notify.onlyNew"])
  })
})
