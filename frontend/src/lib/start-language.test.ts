import { describe, expect, it } from "vitest"
import { startLanguage } from "@/lib/start-language"

describe("the language before sign-in", () => {
  it("a stored choice wins", () => {
    expect(startLanguage("en", ["de-DE"])).toBe("en")
    expect(startLanguage("de", ["en-US"])).toBe("de")
  })
  it("otherwise the browser decides: English for en…, German for everything else", () => {
    expect(startLanguage(null, ["en-GB", "de"])).toBe("en")
    expect(startLanguage(null, ["EN"])).toBe("en")
    expect(startLanguage(null, ["de-CH", "en"])).toBe("de")
    expect(startLanguage(null, ["fr-FR"])).toBe("de")
    expect(startLanguage("xx", ["en-US"])).toBe("en")
    expect(startLanguage(null, undefined)).toBe("de")
    expect(startLanguage(null, [])).toBe("de")
  })
})
