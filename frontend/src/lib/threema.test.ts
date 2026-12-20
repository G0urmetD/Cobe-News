import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import de from "@/i18n/de"
import en from "@/i18n/en"
import threemaDe from "@/i18n/threema.de"
import threemaEn from "@/i18n/threema.en"
import { CHANNEL_TYPES } from "@/lib/admin-api"
import { channelProblems, initialForm, toChannelIn } from "@/lib/channels"
import {
  broadcastKeyOk,
  broadcastUidOk,
  codeDigits,
  creditsTone,
  gatewayIdOk,
  gatewaySecretOk,
  gatewayState,
  keyGroups,
  keyInUse,
  keyVerdict,
  normalizeId,
  personIdOk,
  privateKeyOk,
  recipientPill,
  threemaIdOk,
  threemaSummary,
} from "@/lib/threema"

const t = (key: string, opts?: Record<string, unknown>) => `${key}${opts ? JSON.stringify(opts) : ""}`

describe("Threema IDs and secrets", () => {
  it("takes the asterisk only as the first character of a Gateway ID", () => {
    expect(threemaIdOk("*COBENWS")).toBe(true)
    for (const bad of ["ECHO*CHO", "ABCDEFG*", "**ABCDEF", "ECHO-CHO", "ECHO123"]) expect(threemaIdOk(bad), bad).toBe(false)
    expect(personIdOk("*COBENWS")).toBe(false)
    expect(gatewayIdOk("**ABCDEF")).toBe(false)
  })
  it("takes IDs of 8 characters, upper-cased", () => {
    expect(normalizeId(" echo1234 ")).toBe("ECHO1234")
    expect(threemaIdOk("echo1234")).toBe(true)
    expect(threemaIdOk("ECHO123")).toBe(false)
    expect(threemaIdOk("ECHO12345")).toBe(false)
    expect(threemaIdOk("ECHO-123")).toBe(false)
    expect(personIdOk("ABCD1234")).toBe(true)
    expect(personIdOk("*COBENWS")).toBe(false) // a Gateway ID is no person's app
    expect(gatewayIdOk("*cobenws")).toBe(true)
    expect(gatewayIdOk("COBENWS1")).toBe(false)
    expect(gatewayIdOk("**OBENWS")).toBe(false)
  })
  it("checks the secret and the private key as the server does", () => {
    expect(gatewaySecretOk("abcdEFGH")).toBe(true)
    expect(gatewaySecretOk("short")).toBe(false)
    expect(gatewaySecretOk("with blank")).toBe(false)
    const hex = "ab".repeat(32)
    expect(privateKeyOk(hex)).toBe(true)
    expect(privateKeyOk(`private:${hex.toUpperCase()}`)).toBe(true)
    expect(privateKeyOk(`${hex.slice(0, 32)} ${hex.slice(32)}`)).toBe(true) // pasted with a blank
    expect(privateKeyOk("0".repeat(64))).toBe(false)
    expect(privateKeyOk(hex.slice(2))).toBe(false)
    expect(privateKeyOk("zz".repeat(32))).toBe(false)
  })
  it("checks a Broadcast key and uid", () => {
    expect(broadcastKeyOk("k".repeat(16))).toBe(true)
    expect(broadcastKeyOk("k".repeat(15))).toBe(false)
    expect(broadcastKeyOk("key with blanks 123")).toBe(false)
    expect(broadcastUidOk("a1B2")).toBe(true)
    expect(broadcastUidOk("a-b2")).toBe(false)
  })
  it("reads a code however it is typed, shows a key in groups", () => {
    expect(codeDigits("1234 5678")).toBe("12345678")
    expect(codeDigits(" 123-456 ")).toBe("123456")
    expect(keyGroups("a".repeat(64))).toBe(["a".repeat(16), "a".repeat(16), "a".repeat(16), "a".repeat(16)].join(" "))
  })
})

describe("Threema states", () => {
  it("says what the credits are", () => {
    expect(creditsTone({ credits: null, credits_low: false })).toBe("unknown")
    expect(creditsTone({ credits: 12, credits_low: true })).toBe("low")
    expect(creditsTone({ credits: 900, credits_low: false })).toBe("ok")
  })
  it("says why a Gateway that is set up and on holds its messages", () => {
    const g = { enabled: true, ready: false, complete: true, key_replaced: false }
    expect(gatewayState({ ...g, ready: true })).toEqual({ key: "threema.gateway.on", tone: "ok" })
    expect(gatewayState({ ...g, key_mismatch: true, key_replaced: true })).toEqual({ key: "threema.gateway.mismatch", tone: "warn" })
    expect(gatewayState({ ...g, unreadable: true, key_mismatch: true })).toEqual({ key: "threema.gateway.unreadable", tone: "warn" })
    expect(gatewayState({ ...g, key_replaced: true })).toEqual({ key: "threema.gateway.held", tone: "warn" })
    expect(gatewayState({ ...g, enabled: false, key_mismatch: true })).toEqual({ key: "threema.gateway.off", tone: "off" })
    expect(gatewayState({ ...g, complete: false })).toEqual({ key: "threema.gateway.notSetUp", tone: "off" })
  })
  it("tells a key proven wrong from one Threema says nothing about", () => {
    const ok = { ok: true as const, credits: 5, sent: null }
    expect(keyVerdict({ ok: false, error: "key_mismatch", key_match: false })?.tone).toBe("bad")
    expect(keyVerdict({ ...ok, key_match: null })?.tone).toBe("unknown")
    expect(keyVerdict({ ...ok, key_match: true })?.tone).toBe("ok")
    expect(keyVerdict({ ok: false, error: "auth" })).toBeNull() // nothing learned about the key
    expect(threemaDe["threema.test.keyMismatch"]).not.toBe(threemaDe["threema.test.keyUnknown"])
  })
  it("lets an unreadable key be entered again although it is the confirmed one in use", () => {
    expect(keyInUse({ enabled: true, key_confirmed: true })).toBe(true)
    expect(keyInUse({ enabled: true, key_confirmed: true, unreadable: true })).toBe(false)
  })
  it("names a recipient's status, a pause by its reason", () => {
    expect(recipientPill({ status: "paused", pause_reason: "failing" })).toEqual({ key: "threema.rcpt.paused.failing", color: "--warning" })
    expect(recipientPill({ status: "verified", pause_reason: null }).key).toBe("threema.rcpt.status.verified")
    expect(recipientPill({ status: "paused", pause_reason: "gateway_changed" })).toEqual({ key: "threema.rcpt.paused.gateway_changed", color: "--warning" })
    expect(recipientPill({ status: "code_sent", pause_reason: null }).key).toBe("threema.rcpt.status.code_sent")
    expect(recipientPill({ status: "new", pause_reason: null }).key).toBe("threema.rcpt.status.new")
  })
  it("sums a channel up in one line", () => {
    expect(threemaSummary(t, { type: "threema", threema: { total: 0, verified: 0, paused: 0 } })).toBe("threema.summary.none")
    expect(threemaSummary(t, { type: "threema", threema: { total: 3, verified: 2, paused: 1 } })).toBe(
      'threema.summary.verified{"verified":2,"total":3} · threema.summary.paused{"count":1}',
    )
    expect(threemaSummary(t, { type: "threema_bc", bc_kind: "group", bc_target: "g1234", bc_target_name: "SOC" })).toBe("threema.bc.kind.group: SOC")
    expect(threemaSummary(t, { type: "threema_bc", bc_target: "" })).toBe("–")
  })
})

describe("Threema channels in the editor", () => {
  it("a Threema channel needs only its name (the recipients have their own endpoint)", () => {
    expect(channelProblems("threema", { ...initialForm(null, "threema"), name: "Threema SOC" })).toEqual({})
    const body = toChannelIn("threema", { ...initialForm(null, "threema"), name: "Threema SOC", api_key: "x".repeat(20), bc_identity: "abcd" })
    expect(body).toMatchObject({ type: "threema", api_key: "", bc_identity: "", use_proxy: false })
  })
  it("a Broadcast channel needs its key, its ID and its target – a stored key is kept", () => {
    const f = { ...initialForm(null, "threema_bc"), name: "SOC" }
    expect(f.use_proxy).toBe(true) // as the Gateway: through the proxy where there is one
    expect(channelProblems("threema_bc", f)).toEqual({ api_key: "errors.api_key_missing", bc_identity: "threema.bc.check.identity", bc_target: "threema.bc.check.target" })
    const done = { ...f, api_key: "k".repeat(24), bc_identity: "id01", bc_kind: "list" as const, bc_target: "list01", bc_target_name: "SOC" }
    expect(channelProblems("threema_bc", done)).toEqual({})
    expect(toChannelIn("threema_bc", done)).toMatchObject({
      api_key: "k".repeat(24),
      bc_identity: "id01",
      bc_kind: "list",
      bc_target: "list01",
      bc_target_name: "SOC",
      use_proxy: true,
    })
    expect(channelProblems("threema_bc", { ...done, api_key: "" }, { api_key_set: true } as never)).toEqual({})
    expect(channelProblems("threema_bc", { ...done, api_key: "short" })).toEqual({ api_key: "errors.api_key_invalid" })
  })
})

describe("Threema texts", () => {
  it("has the same keys in German and English, merged into both", () => {
    expect(Object.keys(threemaDe).sort()).toEqual(Object.keys(threemaEn).sort())
    for (const k of Object.keys(threemaDe)) {
      expect(de[k], k).toBe(threemaDe[k])
      expect(en[k], k).toBe(threemaEn[k])
    }
  })
  it("never overrides a text of the other channels (merged last into de.ts / en.ts)", () => {
    for (const [lang, own] of [
      ["de", threemaDe],
      ["en", threemaEn],
    ] as const) {
      const base = readFileSync(join(import.meta.dirname, `../i18n/${lang}.ts`), "utf8")
      for (const k of Object.keys(own)) expect(base.includes(`"${k}":`), k).toBe(false)
    }
  })
  it("names every channel type and the new error categories in both languages", () => {
    for (const lang of [de, en]) {
      for (const c of CHANNEL_TYPES) expect(lang[`notify.channel.${c}`], c).toBeTruthy()
      for (const e of ["no_credits", "key_changed", "unknown_id", "no_recipients", "no_threema"]) expect(lang[`notify.err.${e}`], e).toBeTruthy()
      for (const r of ["key_changed", "unknown_id", "gateway_changed"]) expect(lang[`threema.link.ended.${r}`], r).toBeTruthy()
      expect(lang["personal.threema.title"]).toBeTruthy()
    }
  })
  it("never names another product than Cobe News", () => {
    for (const text of [...Object.values(threemaDe), ...Object.values(threemaEn)]) expect(text.replace(/Cobe News/g, "")).not.toMatch(/Cobe/)
  })
})

describe("the Gateway's key (review 0.1.61)", () => {
  it("is in use only while the Gateway is on and Threema confirmed it", () => {
    expect(keyInUse({ enabled: true, key_confirmed: true })).toBe(true)
    expect(keyInUse({ enabled: false, key_confirmed: true })).toBe(false)
    expect(keyInUse({ enabled: true, key_confirmed: false })).toBe(false)
  })
  it("has every new text in both languages, and the one-time dialog warns about losing the ID", () => {
    for (const k of [
      "threema.key.inUse",
      "threema.key.held",
      "threema.key.onceTitle",
      "threema.key.onceWarn",
      "threema.key.onceKept",
      "threema.gateway.held",
      "threema.err.refused",
      "errors.threema_refused",
      "errors.threema_key_in_use",
    ]) {
      expect(threemaDe, k).toHaveProperty([k])
      expect(threemaEn, k).toHaveProperty([k])
    }
    expect(threemaDe["threema.key.onceWarn"]).toMatch(/Gateway-ID/)
    expect(threemaEn["threema.key.generateReplaceText"]).toMatch(/new Gateway ID/)
  })
})
