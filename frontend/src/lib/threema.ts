import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"

// ---------------------------------------------------------------- Threema (backend: app/threema*.py, 0.1.61)
// The Gateway (admin), the recipients of a "threema" channel, the picker of a "threema_bc" channel and a person's own
// link. The checks here only spare a round trip – the server checks everything again.

/** How Threema set up the Gateway ID: Cobe News encrypts ("e2e") – or Threema does, only ID and secret are needed ("basic"). */
export type GatewayMode = "e2e" | "basic"

/** The Threema Gateway as the server shows it – the secret and the private key never, only whether they are stored. */
export interface ThreemaGateway {
  enabled: boolean
  /** set up and on: messages can go out */
  ready: boolean
  mode: GatewayMode
  /** secret or private key stored, but not readable with the server's key (a restore): both are entered again */
  unreadable?: boolean
  /** Gateway ID and secret stored – end-to-end also the private key */
  complete: boolean
  gateway_id: string
  secret_set: boolean
  private_key_set: boolean
  /** no secret: what the admin registers for the Gateway ID at Threema (64 hex characters) */
  public_key: string
  /** "Check" saw the stored key match the key registered at Threema – while on, it cannot be replaced */
  key_confirmed: boolean
  /** a replaced key not checked yet: nothing is sent until "Check" ran */
  key_replaced: boolean
  /** "Check" saw another key registered at Threema: nothing is sent, nobody could read it */
  key_mismatch?: boolean
  use_proxy: boolean
  /** HTTPS_PROXY is set on the server */
  proxy_available: boolean
  credit_warn: number
  credits: number | null
  credits_at: string | null
  credits_low: boolean
  /** people who linked their own Threema ID */
  personal_links: number
  rev: number
}

export interface GatewayIn {
  enabled: boolean
  mode: GatewayMode
  gateway_id: string
  /** "" keeps the stored one */
  secret: string
  /** "" keeps the stored one */
  private_key: string
  replace_key: boolean
  use_proxy: boolean
  credit_warn: number
  rev?: number
}

export type GatewayTest =
  | { ok: true; mode?: GatewayMode; credits: number; key_match: boolean | null; sent: boolean | null; key_replaced?: boolean }
  | { ok: false; mode?: GatewayMode; error: string; detail?: string; credits?: number; key_match?: boolean | null }

/** The answer to "Generate key pair": the only time the private key leaves the server. */
export type GeneratedKeypair = ThreemaGateway & { private_key: string }

/** The key of a switched-on Gateway that "Check" confirmed: Threema cannot take a new key for that ID. One the server can
 * no longer read is entered again all the same (the server takes only that key). */
export const keyInUse = (g: Pick<ThreemaGateway, "enabled" | "key_confirmed" | "unreadable">) => g.enabled && g.key_confirmed && !g.unreadable

/** The Gateway's state in one word: its i18n key (threema.gateway.<…>) and whether it needs somebody's attention. */
export function gatewayState(g: Pick<ThreemaGateway, "enabled" | "ready" | "complete" | "key_replaced" | "key_mismatch" | "unreadable">): {
  key: string
  tone: "ok" | "warn" | "off"
} {
  if (g.ready) return { key: "threema.gateway.on", tone: "ok" }
  if (!g.complete) return { key: "threema.gateway.notSetUp", tone: "off" }
  if (!g.enabled) return { key: "threema.gateway.off", tone: "off" }
  if (g.unreadable) return { key: "threema.gateway.unreadable", tone: "warn" }
  if (g.key_mismatch) return { key: "threema.gateway.mismatch", tone: "warn" }
  return { key: "threema.gateway.held", tone: "warn" }
}

/** What "Check" found about the key: proven wrong (nothing is sent), not told by Threema (nothing held back), or right. */
export function keyVerdict(r: GatewayTest): { key: string; tone: "bad" | "unknown" | "ok" } | null {
  if (r.key_match === false) return { key: "threema.test.keyMismatch", tone: "bad" }
  if (!r.ok || r.mode === "basic") return null // basic mode has no key to compare
  return r.key_match === null ? { key: "threema.test.keyUnknown", tone: "unknown" } : { key: "threema.test.keyMatch", tone: "ok" }
}

export const GATEWAY_KEY = ["admin", "threema"] as const
export const useThreemaGateway = (enabled = true) => useQuery({ queryKey: GATEWAY_KEY, queryFn: () => api.get<ThreemaGateway>("/api/admin/notify/threema"), enabled })

/** "verified" may receive; "paused": the key or the Gateway ID changed – verified again by a new code –, or the sending
 * kept failing for this recipient alone ("failing") – resumed without one. */
export type RecipientStatus = "new" | "code_sent" | "verified" | "paused"

export interface ThreemaRecipient {
  id: string
  threema_id: string
  label: string
  status: RecipientStatus
  pause_reason: "key_changed" | "gateway_changed" | "mode_changed" | "unknown_id" | "failing" | null
  code_expires_at: string | null
  verified_at: string | null
  last_ok_at: string | null
  last_error: string | null
  last_error_at: string | null
}

export interface RecipientList {
  gateway_ready: boolean
  max: number
  items: ThreemaRecipient[]
}

/** The answer to a pasted list: the recipients now, how many are new, which were there already. */
export type RecipientsAdded = RecipientList & { added: number; skipped: string[] }

export const recipientsKey = (channelId: string) => ["admin", "threema", "recipients", channelId] as const
export const useThreemaRecipients = (channelId: string) =>
  useQuery({ queryKey: recipientsKey(channelId), queryFn: () => api.get<RecipientList>(`/api/admin/notify/channels/${channelId}/threema`) })

/** The answer of the Broadcast picker: the Broadcast IDs of a key – or one ID's distribution lists and groups. */
export type BroadcastLookup =
  | { ok: true; identities?: { id: string; threema_id: string; name: string }[]; lists?: { id: string; name: string }[]; groups?: { id: string; name: string }[] }
  | { ok: false; error: string; detail?: string }

/** A person's own link (GET /api/me/threema). */
export interface ThreemaLink {
  available: boolean
  reason: "teams_off" | "way_off" | "not_set_up" | null
  /** the Gateway ID the messages come from – to be saved as a contact when the app blocks unknown senders */
  sender: string | null
  /** Cobe News encrypts itself – false: the Gateway runs in basic mode, Threema encrypts and can read the text */
  e2e?: boolean
  state: "none" | "waiting" | "expired" | "active" | "ended"
  threema_id: string | null
  code_expires_at: string | null
  linked_at: string | null
  ended_reason: "key_changed" | "unknown_id" | "gateway_changed" | "mode_changed" | null
}

export const LINK_KEY = ["me", "threema"] as const
export const useThreemaLink = (enabled = true) => useQuery({ queryKey: LINK_KEY, queryFn: () => api.get<ThreemaLink>("/api/me/threema"), enabled, staleTime: 30_000 })

// ---------------------------------------------------------------- checks

/** "echo123 " → "ECHO123" – Threema IDs are upper case. */
export const normalizeId = (s: string) => s.trim().toUpperCase()
/** A Threema ID: 8 characters, A–Z, 0–9 (a Gateway ID: "*" and 7 of them – "*" nowhere else). */
export const threemaIdOk = (s: string) => /^(?:\*[A-Z0-9]{7}|[A-Z0-9]{8})$/.test(normalizeId(s))
/** The ID of a person's app – not a Gateway ID. */
export const personIdOk = (s: string) => threemaIdOk(s) && !normalizeId(s).startsWith("*")
/** A Gateway ID: "*" and 7 characters. */
export const gatewayIdOk = (s: string) => /^\*[A-Z0-9]{7}$/.test(normalizeId(s))
/** The Gateway's API secret: printable, no blank, 8–64 characters. */
export const gatewaySecretOk = (s: string) => /^[\x21-\x7e]{8,64}$/.test(s.trim())

/** The private key: 64 hex characters, or "private:<hex>" as Threema's Gateway tools write it. */
export function privateKeyOk(s: string): boolean {
  let k = s.replace(/\s+/g, "").toLowerCase()
  if (k.startsWith("private:")) k = k.slice("private:".length)
  return /^[0-9a-f]{64}$/.test(k) && !/^0+$/.test(k)
}

export interface PastedRecipient {
  threema_id: string
  label: string
  /** looks like an ID but may be a word (no digit in it) – shown with a note */
  check?: boolean
}
export interface PastedRecipients {
  items: PastedRecipient[]
  /** line numbers (from 1) with text but no Threema ID, or with more than one reading – shown, not added */
  bad: number[]
  /** IDs named more than once: the first one counts */
  twice: string[]
}

const LABEL_MAX = 80
const QUOTES = /["“”„`]|(?<![\p{L}\p{N}])'|'(?![\p{L}\p{N}])/gu
function cleanLabel(s: string): string {
  let x = s
    .replace(QUOTES, " ")
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, (c) => (c === "\u200d" ? c : " ")) // the joiner inside an emoji stays
    .replace(/\/\*|\*\//g, " ")
    .replace(/(?<![\p{L}\p{N}_])(?:threema[ _-]?id|id|name|label)\s*[:=]/giu, " ") // keys of a JSON list
    .replace(/<\s*>|\(\s*\)|\[\s*\]/g, " ")
    .replace(/^\s*\d{1,3}[.)]\s+/, "")
    .replace(/^[\s,;:=–—#/[({|-]+|[\s,;:=–—[\]{}|-]+$/gu, "")
  if (!x.includes("(")) x = x.replace(/[\s,;)]+$/, "")
  // whole characters, not halves of one (an emoji at the limit)
  return Array.from(x.replace(/\s+/g, " ")).slice(0, LABEL_MAX).join("").trim()
}

const WORD = /(?<![\p{L}\p{N}_@*.])[A-Za-z0-9]{8}(?![\p{L}\p{N}_@])/gu
const UPPER = /^(?!\d+$)[A-Z0-9]{8}$/
/** The words of a text that are Threema IDs, the surest kind there is: in capitals with a digit, in small letters with a
 *  digit, mixed with a digit – and, as about one ID in fourteen has no digit, at last capitals without one. */
function idsIn(s: string): { words: string[]; check: boolean } {
  const all = s.match(WORD) ?? []
  const digit = all.filter((w) => /\d/.test(w) && /[A-Za-z]/.test(w)) // only digits: a date or a phone number
  const upper = digit.filter((w) => UPPER.test(w))
  if (upper.length) return { words: upper, check: false }
  const lower = digit.filter((w) => w === w.toLowerCase())
  if (lower.length) return { words: lower, check: false }
  if (digit.length) return { words: digit, check: true }
  return { words: all.filter((w) => UPPER.test(w)), check: true }
}
const without = (s: string, words: string[]) => words.reduce((x, w) => x.replace(new RegExp(`(?<![\\p{L}\\p{N}_@*.])${w}(?![\\p{L}\\p{N}_@])`, "u"), " "), s)

/** One line's recipients – null: no ID in it, or not clear which word belongs to which ID. */
function readLine(line: string): PastedRecipient[] | null {
  const at = line.search(/\s(?:#|\/\/)|[,;](?:#|\/\/)/)
  const code = at < 0 ? line : line.slice(0, at)
  const { words, check } = idsIn(code)
  if (!words.length) return null
  const note = cleanLabel(at < 0 ? "" : line.slice(at))
  const parts = code
    .split(/[,;|\t]/)
    .map((x) => cleanLabel(x))
    .filter(Boolean)
  // another field that looks like an ID as well, less surely: not guessed
  const lower = words.every((w) => w === w.toLowerCase())
  const unsure = (x: string) =>
    words.every((w) => without(x, [w]) === x) &&
    ((/^[A-Za-z0-9]{8}$/.test(x) && /[A-Za-z]/.test(x) && (/\d/.test(x) || UPPER.test(x) || (lower && x === x.toLowerCase()))) ||
      /^[A-Z]{8}(?![\p{L}\p{N}_])|(?<![\p{L}\p{N}_])[A-Z]{8}$/u.test(x))
  // a plain list of IDs – among them may be one without a digit
  if (parts.length > 1 && parts.every((x) => UPPER.test(x))) return parts.map((x) => ({ threema_id: x, label: note, ...(/\d/.test(x) ? {} : { check: true }) }))
  if (parts.length > 1 && parts.some(unsure)) return null
  const item = (w: string, label: string): PastedRecipient => ({ threema_id: normalizeId(w), label, ...(check ? { check: true } : {}) })
  const rest = cleanLabel(without(code, words))
  if (words.length === 1) {
    if (check) {
      // a word without a digit is an ID only at the start or the end of the line
      const text = cleanLabel(code)
      if (!text.startsWith(words[0]) && !text.endsWith(words[0])) return null
    }
    return [item(words[0], rest ? cleanLabel(without(line, words)) : note)]
  }
  if (!rest) return words.map((w) => item(w, note))
  // several with names: "ID Anna, ID Ben" – or ID and name in turn
  const per = parts.map((x) => words.filter((w) => without(x, [w]) !== x))
  if (per.every((w) => w.length === 1)) return parts.map((x, i) => item(per[i][0], cleanLabel(without(x, per[i]))))
  const isId = parts.map((x) => words.includes(x))
  if (parts.length === 2 * words.length && isId.every((x, i) => x === (i % 2 === 0 ? isId[0] : !isId[0]))) return words.map((w, i) => item(w, parts[2 * i + (isId[0] ? 1 : 0)]))
  return null
}

/**
 * A pasted list of recipients: one per line – "ABCD1234", "ABCD1234 Anna", "ABCD1234; Anna", "Anna: ABCD1234" –, several
 * in one line ("ABCD1234, EFGH5678"), or a list out of a script (in quotes, with the name as a comment behind the ID or
 * in the line above: "# Anna"). What is not clear is named in `bad`, never guessed: a code would go to a stranger.
 */
export function parseRecipientList(text: string): PastedRecipients {
  const found: PastedRecipient[] = []
  const bad: number[] = []
  let above = ""
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    // the start of a list: "RECIPIENTS = [", also with its first entries behind it
    const line = raw
      .replace(QUOTES, " ")
      .trim()
      .replace(/^[\p{L}\p{N}_.\s]+[:=]\s*[[({]+/u, (x) => (idsIn(x).words.some((w) => /\d/.test(w)) ? x : ""))
      .trim()
    if (!/[\p{L}\p{N}*]/u.test(line)) return // empty, or only brackets
    const comment = /^(?:#|\/\/)\s*(.*)$/.exec(line)
    if (comment) {
      const ids = idsIn(comment[1])
      above = ids.words.length && !ids.check ? "" : cleanLabel(comment[1]) // an ID switched off takes its name along
      return
    }
    const got = readLine(line)
    if (!got) bad.push(i + 1)
    else if (got.length === 1) found.push({ ...got[0], label: got[0].label || above })
    else found.push(...got)
    above = ""
  })
  const items: PastedRecipient[] = []
  const twice = new Set<string>()
  for (const x of found) {
    if (items.some((y) => y.threema_id === x.threema_id)) twice.add(x.threema_id)
    else items.push(x)
  }
  return { items, bad, twice: [...twice] }
}

/** A Broadcast API key (an HTTP header value) and a Broadcast uid (an ID, list or group). */
export const broadcastKeyOk = (s: string) => /^[\x21-\x7e]{16,256}$/.test(s.trim())
export const broadcastUidOk = (s: string) => /^[A-Za-z0-9]{4,32}$/.test(s.trim())

/** "1234 5678" / "123-456" → the digits only. */
export const codeDigits = (s: string) => s.replace(/\D+/g, "")

/** The public key in four groups of 16 – easier to compare with what Threema shows. */
export const keyGroups = (hex: string) => hex.match(/.{1,16}/g)?.join(" ") ?? ""

/** The credits line: none asked yet, low (below the admin's threshold), or fine. */
export function creditsTone(g: Pick<ThreemaGateway, "credits" | "credits_low">): "unknown" | "low" | "ok" {
  if (g.credits === null) return "unknown"
  return g.credits_low ? "low" : "ok"
}

/** A recipient's status as a pill: its i18n key and colour. */
export function recipientPill(r: Pick<ThreemaRecipient, "status" | "pause_reason">): { key: string; color: string } {
  switch (r.status) {
    case "verified":
      return { key: "threema.rcpt.status.verified", color: "--success" }
    case "paused":
      return { key: `threema.rcpt.paused.${r.pause_reason ?? "key_changed"}`, color: "--warning" }
    case "code_sent":
      return { key: "threema.rcpt.status.code_sent", color: "--primary" }
    default:
      return { key: "threema.rcpt.status.new", color: "--muted-foreground" }
  }
}

/** The channel list's one line: "3 von 4 bestätigt" – or the Broadcast target. */
export function threemaSummary(
  t: (key: string, opts?: Record<string, unknown>) => string,
  c: { type: string; threema?: { total: number; verified: number; paused: number } | null; bc_kind?: string; bc_target?: string; bc_target_name?: string },
): string {
  if (c.type === "threema") {
    const n = c.threema ?? { total: 0, verified: 0, paused: 0 }
    if (!n.total) return t("threema.summary.none")
    return t("threema.summary.verified", { verified: n.verified, total: n.total }) + (n.paused ? ` · ${t("threema.summary.paused", { count: n.paused })}` : "")
  }
  if (!c.bc_target) return "–"
  const what = t(`threema.bc.kind.${c.bc_kind === "group" ? "group" : "list"}`)
  return `${what}: ${c.bc_target_name || c.bc_target}`
}
