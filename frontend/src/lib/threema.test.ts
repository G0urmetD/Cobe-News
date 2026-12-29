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
  parseRecipientList,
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
    expect(keyVerdict({ ...ok, mode: "basic", key_match: null })).toBeNull() // no key to compare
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

describe("a pasted list of recipients", () => {
  const read = (s: string) => parseRecipientList(s).items.map((x) => `${x.threema_id}|${x.label}`)
  it("reads an ID per line with its label, whatever separates them", () => {
    expect(read("ABCD1234\n\n efgh5678 \r\nIJKL9012 Anna Muster\nMNOP3456; Bereitschaft\nQRST7890,Ben\nUVWX1234 - Team B\nYZAB5678\tTab")).toEqual([
      "ABCD1234|",
      "EFGH5678|",
      "IJKL9012|Anna Muster",
      "MNOP3456|Bereitschaft",
      "QRST7890|Ben",
      "UVWX1234|Team B",
      "YZAB5678|Tab",
    ])
  })
  it("reads the list of a script, the names from its comments", () => {
    const script = 'THREEMA_RECIPIENTS = [\n# Mia\n    "KLMN2345",\n \n# Ben\n    "PQRS6789"\n]'
    expect(parseRecipientList(script)).toEqual({
      items: [
        { threema_id: "KLMN2345", label: "Mia" },
        { threema_id: "PQRS6789", label: "Ben" },
      ],
      bad: [],
      twice: [],
    })
    expect(read("'ABCD1234',  # Anna\n\"EFGH5678\", // Ben O'Neill")).toEqual(["ABCD1234|Anna", "EFGH5678|Ben O'Neill"])
    expect(read('["ABCD1234", "EFGH5678"]')).toEqual(["ABCD1234|", "EFGH5678|"])
    expect(parseRecipientList("# ABCD1234 left the team\nEFGH5678")).toEqual({ items: [{ threema_id: "EFGH5678", label: "" }], bad: [], twice: [] })
  })
  it("takes several IDs in one line", () => {
    expect(read("ABCD1234, EFGH5678;IJKL9012")).toEqual(["ABCD1234|", "EFGH5678|", "IJKL9012|"])
  })
  it("never takes a name of eight letters for an ID – a code would go to a stranger", () => {
    expect(read("ABCD1234 Bernhard\nEFGH5678, Bernhard\nIJKL9012 BERNHARD\nBernhard: MNOP3456\nBERNHARD: UVWX1234\nBernhard QRST7890")).toEqual([
      "ABCD1234|Bernhard",
      "EFGH5678|Bernhard",
      "IJKL9012|BERNHARD",
      "MNOP3456|Bernhard",
      "UVWX1234|BERNHARD",
      "QRST7890|Bernhard",
    ])
    expect(parseRecipientList("Security Team:\nStefanie Huber\nPersonen\nanna1234@corp.example\ncontacts: [")).toEqual({ items: [], bad: [1, 2, 3, 4], twice: [] })
  })
  it("asks about an ID without a digit", () => {
    expect(parseRecipientList("KXQWRTZP Anna\nABCD1234, BERNHARD").items).toEqual([
      { threema_id: "KXQWRTZP", label: "Anna", check: true },
      { threema_id: "ABCD1234", label: "" },
      { threema_id: "BERNHARD", label: "", check: true },
    ])
  })
  it("loses no ID of a line with several", () => {
    expect(read('RECIPIENTS = ["ABCD1234", "EFGH5678"]')).toEqual(["ABCD1234|", "EFGH5678|"])
    expect(read('"ABCD1234", "EFGH5678",  # Team A')).toEqual(["ABCD1234|Team A", "EFGH5678|Team A"])
    expect(read("ABCD1234 EFGH5678")).toEqual(["ABCD1234|", "EFGH5678|"])
    expect(read("abcd1234, efgh5678")).toEqual(["ABCD1234|", "EFGH5678|"])
    expect(read("Anna, ABCD1234, Ben, EFGH5678")).toEqual(["ABCD1234|Anna", "EFGH5678|Ben"])
    expect(read("ABCD1234, Anna, EFGH5678, Ben")).toEqual(["ABCD1234|Anna", "EFGH5678|Ben"])
    expect(read("ABCD1234 Anna, EFGH5678 Ben")).toEqual(["ABCD1234|Anna", "EFGH5678|Ben"])
    expect(read('{"ABCD1234": "Anna", "EFGH5678": "Ben"}')).toEqual(["ABCD1234|Anna", "EFGH5678|Ben"])
    // not clear whose name it is: named, not guessed
    expect(parseRecipientList("ABCD1234, Anna, Team, EFGH5678, Ben")).toEqual({ items: [], bad: [1], twice: [] })
  })
  it("names a line whose second ID is not sure, and takes no date or number for one", () => {
    expect(read("ABCD1234 20240115\nEFGH5678, 20240115")).toEqual(["ABCD1234|20240115", "EFGH5678|20240115"])
    const lines = ["Tel 12345678", "ABCD1234, efgh5678", "abcd1234, kxqwrtzp", "ABCD1234 Anna, KXQWRTZP Ben", "ABCD1234, KXQWRTZP, Anna"]
    expect(parseRecipientList(lines.join("\n"))).toEqual({ items: [], bad: [1, 2, 3, 4, 5], twice: [] })
    expect(parseRecipientList('ABCD1234 = (BERNHARD)\nEFGH5678: {"name": "Ben"},').items.map((x) => x.threema_id)).toEqual(["ABCD1234", "EFGH5678"])
  })
  it("keeps labels tidy", () => {
    expect(read('{"id": "ABCD1234", "name": "Anna"}\nBen <EFGH5678>\nCarl (IJKL9012)\n1. MNOP3456 Dora\n"QRST7890", /* Emil */\n# Frida\n\u200bUVWX1234')).toEqual([
      "ABCD1234|Anna",
      "EFGH5678|Ben",
      "IJKL9012|Carl",
      "MNOP3456|Dora",
      "QRST7890|Emil",
      "UVWX1234|Frida",
    ])
  })
  it("gives a name in a comment to the right ID", () => {
    expect(read('# Anna\n# "ABCD1234",\n"EFGH5678",')).toEqual(["EFGH5678|"])
    expect(read("# BERNHARD\nABCD1234")).toEqual(["ABCD1234|BERNHARD"])
    expect(read('("ABCD1234", "Anna"),\nEFGH5678 Ben (SOC)\nIJKL9012 Team #1')).toEqual(["ABCD1234|Anna", "EFGH5678|Ben (SOC)", "IJKL9012|Team #1"])
  })
  it("says which lines have no ID and which ID is there twice (the first one counts)", () => {
    expect(parseRecipientList("ABCD1234 Anna\nABC\n*COBENWS\nABCD12345\nabcd1234 noch einmal")).toEqual({
      items: [{ threema_id: "ABCD1234", label: "Anna" }],
      bad: [2, 3, 4],
      twice: ["ABCD1234"],
    })
    expect(parseRecipientList("")).toEqual({ items: [], bad: [], twice: [] })
  })
  it("keeps a label the server takes: at most 80 whole characters", () => {
    expect(parseRecipientList(`ABCD1234 ${"x".repeat(200)}`).items[0].label).toHaveLength(80)
    const emoji = parseRecipientList(`ABCD1234 ${"x".repeat(79)}😀y`).items[0].label
    expect(emoji).toBe("x".repeat(79) + "😀")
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
      for (const r of ["key_changed", "unknown_id", "gateway_changed", "mode_changed"]) expect(lang[`threema.link.ended.${r}`], r).toBeTruthy()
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
