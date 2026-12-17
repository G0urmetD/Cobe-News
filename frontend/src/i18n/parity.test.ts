import { describe, expect, it } from "vitest"
import de from "@/i18n/de"
import en from "@/i18n/en"

describe("German and English texts", () => {
  it("have the same keys – every visible text exists in both languages", () => {
    expect(Object.keys(de).filter((k) => !(k in en))).toEqual([])
    expect(Object.keys(en).filter((k) => !(k in de))).toEqual([])
  })
  it("no text is empty", () => {
    expect(Object.entries(de).filter(([, v]) => !v.trim())).toEqual([])
    expect(Object.entries(en).filter(([, v]) => !v.trim())).toEqual([])
  })
})
