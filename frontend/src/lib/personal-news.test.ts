import { describe, expect, it } from "vitest"
import de from "@/i18n/de"
import en from "@/i18n/en"
import { type PersonalNews, personalNewsBody, personalNewsFormKey } from "@/lib/personal-news"

const choice = { severities: ["critical" as const], sources: [], topics: [], systems: [{ vendor: "Palo Alto Networks" }], keywords: ["Bleed"], exclude: ["Webinar"] }

describe("security stories by e-mail or Teams", () => {
  it("sends the choice and the ways, a Teams URL only when one was typed", () => {
    const b = personalNewsBody({ ...choice, email_on: true, teams_on: false }, "de-CH", "  ")
    expect(b).toEqual({
      email_on: true,
      teams_on: false,
      threema_on: false,
      severities: ["critical"],
      sources: [],
      topics: [],
      systems: [{ vendor: "Palo Alto Networks" }],
      keywords: ["Bleed"],
      exclude: ["Webinar"],
      lang: "de",
    })
    expect(personalNewsBody({ ...choice, email_on: false, teams_on: true }, "en", " https://x.logic.azure.com/w ")).toMatchObject({
      teams_url: "https://x.logic.azure.com/w",
      lang: "en",
    })
  })
  it("keeps the form while only a delivery is noted", () => {
    const none = { last_ok_at: null, last_error: null, last_error_at: null, next_try_at: null, failures: 0 }
    const d = {
      available: true,
      reason: null,
      allowed: { email: true, teams: true },
      lang: "de",
      ...choice,
      email: { on: true, address: "a@b.example", address_ok: true, state: none },
      teams: { on: false, url_set: false, url_hint: null, state: none },
    } as PersonalNews
    expect(personalNewsFormKey({ ...d, email: { ...d.email, state: { ...none, last_ok_at: "2026-12-18T10:00:00+00:00" } } })).toBe(personalNewsFormKey(d))
    expect(personalNewsFormKey({ ...d, keywords: ["Citrix"] })).not.toBe(personalNewsFormKey(d))
  })
  it("has its texts and the admin switch in both languages", () => {
    const keys = Object.keys(de).filter((k) => k.startsWith("personalNews.") || k.startsWith("teams.personal.news"))
    expect(keys.length).toBe(14)
    for (const k of keys) expect(en, k).toHaveProperty([k])
  })
})
