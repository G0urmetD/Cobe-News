import { useState } from "react"
import { useTranslation } from "react-i18next"
import { useQueryClient } from "@tanstack/react-query"
import { ArrowClockwise16Regular } from "@fluentui/react-icons/headless/svg/arrow-clockwise"
import { ArrowSync16Regular } from "@fluentui/react-icons/headless/svg/arrow-sync"
import { Beaker16Regular } from "@fluentui/react-icons/headless/svg/beaker"
import { CheckmarkStarburst16Regular } from "@fluentui/react-icons/headless/svg/checkmark-starburst"
import { CoinMultiple16Regular } from "@fluentui/react-icons/headless/svg/coin-multiple"
import { Copy16Regular } from "@fluentui/react-icons/headless/svg/copy"
import { Delete16Regular } from "@fluentui/react-icons/headless/svg/delete"
import { Edit16Regular } from "@fluentui/react-icons/headless/svg/edit"
import { Key16Regular } from "@fluentui/react-icons/headless/svg/key"
import { Link16Regular } from "@fluentui/react-icons/headless/svg/link"
import { LinkDismiss16Regular } from "@fluentui/react-icons/headless/svg/link-dismiss"
import { LockClosedKey16Regular } from "@fluentui/react-icons/headless/svg/lock-closed-key"
import { PeopleAdd16Regular } from "@fluentui/react-icons/headless/svg/people-add"
import { PersonAdd16Regular } from "@fluentui/react-icons/headless/svg/person-add"
import { Send16Regular } from "@fluentui/react-icons/headless/svg/send"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { Tone } from "@/components/cobe/badges"
import { confirmAction } from "@/components/cobe/confirm"
import { Explained } from "@/components/cobe/explained"
import { EnableCard, Field, ToggleRow } from "@/components/cobe/form"
import { Ts } from "@/components/cobe/time"
import { MessageBar, Note } from "@/components/cobe/common"
import { ApiError, api } from "@/lib/api"
import type { NotifyChannel } from "@/lib/admin-api"
import { type ChannelForm, errorCategoryText, uiLang } from "@/lib/channels"
import { copyWithToast } from "@/lib/clipboard"
import { errorText, isStale } from "@/lib/errors"
import {
  type BroadcastLookup,
  GATEWAY_KEY,
  type GatewayIn,
  type GatewayMode,
  type GatewayTest,
  type GeneratedKeypair,
  LINK_KEY,
  type RecipientList,
  type RecipientsAdded,
  type ThreemaGateway,
  type ThreemaLink,
  broadcastKeyOk,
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
  recipientsKey,
  useThreemaGateway,
  useThreemaLink,
  useThreemaRecipients,
} from "@/lib/threema"
import { iso } from "@/lib/bidi"
import { SaveBar, SheetActions, SheetBody, SheetLoading, StaleNotice } from "@/pages/settings-shared"

// Threema (0.1.61): the Gateway (admin, a drawer of Einstellungen › Kanäle & Regeln), the recipients of a "threema"
// channel, the target of a "threema_bc" channel and a person's own link (Einstellungen › Benachrichtigungen).

/** A Gateway error as text: an API error code (`threema_…`, `secret_required` …) or a category of a send. */
function gwError(t: (k: string, o?: Record<string, unknown>) => string, code: string, detail?: string) {
  const base = t(`threema.err.${code}`, { defaultValue: t(`notify.err.${code}`, { defaultValue: code }) })
  return detail ? `${base} (${detail})` : base
}

// ---------------------------------------------------------------- the Gateway line above the channels

/** "Threema Gateway: *ABCDEFG · eingerichtet · 1 234 Credits [Bearbeiten]" – one line, the form in a drawer. */
export function ThreemaGatewayLine({ needed, onEdit }: { needed: boolean; onEdit: () => void }) {
  const { t } = useTranslation()
  const q = useThreemaGateway()
  const g = q.data
  if (!g)
    return q.error ? (
      <p className="border-b px-5 py-3 text-xs text-destructive">
        {t("threema.gateway.title")}: {errorText(t, q.error)}
      </p>
    ) : null
  const tone = creditsTone(g)
  const st = gatewayState(g)
  return (
    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-2 border-b px-5 py-3">
      <LockClosedKey16Regular className="size-4 shrink-0 text-muted-foreground" />
      <span className="text-sm font-medium">{t("threema.gateway.title")}</span>
      {g.gateway_id && <span className="font-mono text-xs text-muted-foreground">{g.gateway_id}</span>}
      {g.gateway_id && g.mode === "basic" && <span className="text-xs text-muted-foreground">{t("threema.mode.basic")}</span>}
      <Tone color={st.tone === "ok" ? "--success" : needed || st.tone === "warn" ? "--warning" : "--muted-foreground"} dot>
        {t(st.key)}
      </Tone>
      {g.ready && tone !== "unknown" && (
        <Tone color={tone === "low" ? "--warning" : "--muted-foreground"} title={tone === "low" ? t("threema.credits.lowHint", { warn: g.credit_warn }) : undefined}>
          <CoinMultiple16Regular className="size-3" /> {t("threema.credits.count", { count: g.credits ?? 0 })}
        </Tone>
      )}
      <Button variant="outline" size="sm" className="ml-auto" onClick={onEdit}>
        <Edit16Regular /> {g.complete ? t("common.edit") : t("settings.int.configure")}
      </Button>
    </div>
  )
}

// ---------------------------------------------------------------- the Gateway's drawer

export function ThreemaGatewayPane() {
  const q = useThreemaGateway()
  const [reloads, setReloads] = useState(0)
  // a key pair generated just now: its private key, shown once – kept here, not in the form (the form starts over with
  // the new public key) and only in memory, gone with the closed dialog
  const [oneTime, setOneTime] = useState<string | null>(null)
  if (!q.data) return <SheetLoading error={q.error} onRetry={() => void q.refetch()} />
  const reload = () => void q.refetch().then(() => setReloads((n) => n + 1))
  return (
    <>
      <GatewayForm key={`${reloads}:${q.data.rev}:${q.data.public_key}`} initial={q.data} onReload={reload} onGenerated={setOneTime} />
      {oneTime && <PrivateKeyOnce privateKey={oneTime} onClose={() => setOneTime(null)} />}
    </>
  )
}

type GwForm = { enabled: boolean; mode: GatewayMode; gateway_id: string; secret: string; private_key: string; use_proxy: boolean; credit_warn: string }

function GatewayForm({ initial, onReload, onGenerated }: { initial: ThreemaGateway; onReload: () => void; onGenerated: (privateKey: string) => void }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const first: GwForm = {
    enabled: initial.enabled,
    mode: initial.mode,
    gateway_id: initial.gateway_id,
    secret: "",
    private_key: "",
    use_proxy: initial.use_proxy,
    credit_warn: String(initial.credit_warn),
  }
  const [v, setV] = useState<GwForm>(first)
  const [busy, setBusy] = useState<"save" | "test" | "key" | null>(null)
  const [stale, setStale] = useState(false)
  const [to, setTo] = useState("")
  const [checked, setChecked] = useState<GatewayTest | null>(null)
  const inUse = keyInUse(initial)
  const set = (patch: Partial<GwForm>) => setV((x) => ({ ...x, ...patch }))
  const dirty = JSON.stringify(v) !== JSON.stringify(first)
  const id = normalizeId(v.gateway_id)
  const idChanged = !!initial.gateway_id && id !== initial.gateway_id
  const basic = v.mode === "basic"
  const warn = Number(v.credit_warn)
  const problems = {
    gateway_id: id && !gatewayIdOk(id) ? "threema.check.gatewayId" : undefined,
    secret: v.secret.trim() ? (gatewaySecretOk(v.secret) ? undefined : "threema.check.secret") : id && idChanged && initial.secret_set ? "threema.check.secretAgain" : undefined,
    private_key: !basic && v.private_key.trim() && !privateKeyOk(v.private_key) ? "threema.check.privateKey" : undefined,
    credit_warn: !/^\d{1,8}$/.test(v.credit_warn.trim()) ? "threema.check.creditWarn" : undefined,
  }
  const complete = !!id && (initial.secret_set || !!v.secret.trim()) && (basic || initial.private_key_set || !!v.private_key.trim())
  const incomplete = t(basic ? "threema.gateway.enableIncompleteBasic" : "threema.gateway.enableIncomplete")
  const valid = Object.values(problems).every((x) => !x) && (!v.enabled || complete)
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: GATEWAY_KEY })
    void qc.invalidateQueries({ queryKey: ["admin", "channels"] })
    void qc.invalidateQueries({ queryKey: ["admin", "teams", "settings"] })
  }
  const save = async () => {
    let replace = false
    // an unreadable key is repaired, not replaced: the server asks (threema_key_exists) only when it is another one
    if (!basic && v.private_key.trim() && initial.private_key_set && !initial.unreadable) {
      if (!(await confirmAction({ title: t("threema.key.replaceTitle"), text: t("threema.key.replaceText"), confirm: t("threema.key.replace") }))) return
      replace = true
    }
    if (
      idChanged &&
      !(await confirmAction({ title: t("threema.gateway.idChangeTitle"), text: t("threema.gateway.idChangeText", { old: initial.gateway_id, id }), confirm: t("common.save") }))
    )
      return
    // confirmed without a key: they need a new code once Cobe News encrypts itself
    if (
      initial.gateway_id &&
      !idChanged &&
      initial.mode === "basic" &&
      !basic &&
      !(await confirmAction({ title: t("threema.mode.toE2eTitle"), text: t("threema.mode.toE2eText"), confirm: t("common.save") }))
    )
      return
    setBusy("save")
    try {
      const body: GatewayIn = {
        enabled: v.enabled,
        mode: v.mode,
        gateway_id: id,
        secret: v.secret.trim(),
        private_key: basic ? "" : v.private_key.trim(),
        replace_key: replace,
        use_proxy: v.use_proxy,
        credit_warn: warn,
        rev: initial.rev,
      }
      try {
        await api.put<ThreemaGateway>("/api/admin/notify/threema", body)
      } catch (e) {
        if (!(initial.unreadable && e instanceof ApiError && e.code === "threema_key_exists")) throw e
        if (!(await confirmAction({ title: t("threema.key.replaceTitle"), text: t("threema.key.replaceText"), confirm: t("threema.key.replace") }))) return
        await api.put<ThreemaGateway>("/api/admin/notify/threema", { ...body, replace_key: true })
      }
      toast.success(t("common.saved"))
      invalidate()
    } catch (e) {
      toast.error(
        e instanceof ApiError && e.code === "secret_required"
          ? t("threema.check.secretAgain")
          : e instanceof ApiError && e.code === "threema_key_in_use"
            ? t("threema.key.inUse")
            : errorText(t, e),
      )
      if (isStale(e)) setStale(true)
    } finally {
      setBusy(null)
    }
  }
  const generate = async () => {
    if (initial.private_key_set && !(await confirmAction({ title: t("threema.key.replaceTitle"), text: t("threema.key.generateReplaceText"), confirm: t("threema.key.generate") })))
      return
    setBusy("key")
    try {
      const r = await api.post<GeneratedKeypair>("/api/admin/notify/threema/keypair", { replace: initial.private_key_set, rev: initial.rev })
      onGenerated(r.private_key)
      toast.success(t("threema.key.generated"))
      invalidate()
    } catch (e) {
      toast.error(e instanceof ApiError && e.code === "threema_key_in_use" ? t("threema.key.inUse") : errorText(t, e))
      if (isStale(e)) setStale(true)
    } finally {
      setBusy(null)
    }
  }
  const test = async () => {
    setBusy("test")
    setChecked(null)
    try {
      const r = await api.post<GatewayTest>("/api/admin/notify/threema/test", { to: normalizeId(to), lang: uiLang(i18n.language) })
      setChecked(r)
      // a key Threema does not name is no "all fine": the line below says what is known and how to find out
      if (r.ok)
        toast.success(
          r.sent
            ? t("threema.test.sent", { id: normalizeId(to) })
            : t(r.mode === "basic" ? "threema.test.okBasic" : r.key_match === null ? "threema.test.okKeyUnknown" : "threema.test.ok"),
        )
      else toast.error(gwError(t, r.error, r.detail))
      void qc.invalidateQueries({ queryKey: GATEWAY_KEY })
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(null)
    }
  }
  const err = (k: keyof typeof problems) => (problems[k] ? <span className="text-destructive">{t(problems[k])}</span> : undefined)
  const tone = creditsTone(initial)
  const verdict = checked && keyVerdict(checked)
  return (
    <>
      <SheetBody>
        {stale && <StaleNotice onReload={onReload} />}
        {initial.unreadable && (
          <MessageBar title={t("threema.gateway.unreadableTitle")}>
            {t(initial.mode === "basic" ? "threema.gateway.unreadableHintBasic" : "threema.gateway.unreadableHint")}
          </MessageBar>
        )}
        <Field label={<Explained label={t("threema.mode.label")} text={t("threema.mode.explain")} />} hint={t(basic ? "threema.mode.basicHint" : "threema.mode.e2eHint")}>
          <Select value={v.mode} onValueChange={(x) => set({ mode: x as GatewayMode })}>
            <SelectTrigger className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent position="popper">
              <SelectItem value="e2e">{t("threema.mode.e2e")}</SelectItem>
              <SelectItem value="basic">{t("threema.mode.basic")}</SelectItem>
            </SelectContent>
          </Select>
        </Field>
        <section className="space-y-1 text-xs">
          <p className="text-sm font-semibold">{t("channels.setupTitle")}</p>
          <p className="leading-relaxed whitespace-pre-line text-muted-foreground [overflow-wrap:anywhere]">{t(basic ? "threema.gateway.setupBasic" : "threema.gateway.setup")}</p>
        </section>
        <EnableCard
          label={t("threema.gateway.enable")}
          description={complete ? t("threema.gateway.enableHint") : incomplete}
          checked={v.enabled}
          onCheckedChange={(x) => set({ enabled: x })}
          lockHint={false}
        />
        {v.enabled && !complete && <MessageBar>{incomplete}</MessageBar>}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={<Explained label={t("threema.gateway.id")} text={t("threema.gateway.idHint")} />} hint={err("gateway_id") ?? t("threema.gateway.idFormat")}>
            <Input
              value={v.gateway_id}
              onChange={(e) => set({ gateway_id: e.target.value.toUpperCase().trim() })}
              placeholder="*ABCDEFG"
              maxLength={8}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={!!problems.gateway_id}
              className="font-mono text-xs"
            />
          </Field>
          <Field label={t("threema.gateway.secret")} hint={err("secret") ?? (initial.secret_set ? t("common.secretKept") : t("threema.gateway.secretHint"))}>
            <Input
              type="password"
              autoComplete="new-password"
              value={v.secret}
              onChange={(e) => set({ secret: e.target.value })}
              placeholder={initial.secret_set ? t("channels.keepPlaceholder") : ""}
              aria-invalid={!!problems.secret}
              className="font-mono text-xs"
            />
          </Field>
        </div>
        {idChanged && <MessageBar>{t("threema.gateway.idChangeHint")}</MessageBar>}

        {basic && initial.private_key_set && <Note>{t("threema.mode.keyKept")}</Note>}
        {!basic && (
          <section aria-labelledby="threema-key" className="space-y-3 border-t pt-4">
            <p id="threema-key" className="text-sm font-semibold">
              <Explained label={t("threema.key.title")} text={t("threema.key.explain")} />
            </p>
            {initial.public_key ? (
              <div className="space-y-1.5">
                <p className="text-xs text-muted-foreground">{t("threema.key.public")}</p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 rounded-md border bg-surface-2 p-2 font-mono text-[11px] leading-relaxed [overflow-wrap:anywhere]">
                    {keyGroups(initial.public_key)}
                  </code>
                  <Button variant="outline" size="icon-sm" aria-label={t("common.copy")} title={t("common.copy")} onClick={() => void copyWithToast(initial.public_key)}>
                    <Copy16Regular />
                  </Button>
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">{t("threema.key.publicHint")}</p>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">{t("threema.key.none")}</p>
            )}
            {inUse && <Note>{t("threema.key.inUse")}</Note>}
            {initial.key_mismatch ? <MessageBar>{t("threema.key.mismatch")}</MessageBar> : initial.key_replaced && <MessageBar>{t("threema.key.held")}</MessageBar>}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={busy !== null || dirty || inUse}
                title={dirty ? t("threema.saveFirst") : inUse ? t("threema.key.inUse") : undefined}
                onClick={() => void generate()}
              >
                {busy === "key" ? <SpinnerIos16Regular className="animate-spin" /> : <Key16Regular />}{" "}
                {initial.private_key_set ? t("threema.key.generateNew") : t("threema.key.generate")}
              </Button>
              <span className="text-xs text-muted-foreground">{t("threema.key.or")}</span>
            </div>
            <Field label={t("threema.key.private")} hint={err("private_key") ?? (initial.private_key_set ? t("threema.key.privateKept") : t("threema.key.privateHint"))}>
              <Input
                type="password"
                autoComplete="off"
                value={v.private_key}
                onChange={(e) => set({ private_key: e.target.value })}
                placeholder={initial.private_key_set ? t("channels.keepPlaceholder") : "private:…"}
                aria-invalid={!!problems.private_key}
                disabled={inUse}
                className="font-mono text-xs"
              />
            </Field>
            {v.private_key.trim() && initial.private_key_set && !initial.unreadable && <MessageBar>{t("threema.key.replaceWarn")}</MessageBar>}
          </section>
        )}

        <ToggleRow
          label={<Explained label={t("channels.useProxy")} text={t("threema.proxyExplained")} />}
          description={initial.proxy_available ? t("threema.proxyHint") : t("threema.proxyNone")}
          checked={v.use_proxy}
          onCheckedChange={(x) => set({ use_proxy: x })}
          className="py-0"
        />
        <section aria-labelledby="threema-credits" className="space-y-3 border-t pt-4">
          <p id="threema-credits" className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            <CoinMultiple16Regular className="size-4 text-muted-foreground" /> {t("threema.credits.title")}
            {tone !== "unknown" && <Tone color={tone === "low" ? "--warning" : "--success"}>{t("threema.credits.count", { count: initial.credits ?? 0 })}</Tone>}
          </p>
          <p className="text-xs text-muted-foreground">
            {initial.credits_at ? (
              <>
                {t("threema.credits.asked")} <Ts at={initial.credits_at} rel />
              </>
            ) : (
              t("threema.credits.never")
            )}
          </p>
          {tone === "low" && <MessageBar>{t("threema.credits.lowHint", { warn: initial.credit_warn })}</MessageBar>}
          <Field label={t("threema.credits.warn")} hint={err("credit_warn") ?? t("threema.credits.warnHint")}>
            <Input
              type="number"
              min={0}
              inputMode="numeric"
              value={v.credit_warn}
              onChange={(e) => set({ credit_warn: e.target.value })}
              aria-invalid={!!problems.credit_warn}
              className="tabular w-32"
            />
          </Field>
        </section>

        <div className="space-y-2 border-t pt-4">
          <Field
            label={t("threema.test.to")}
            hint={to && !personIdOk(to) ? <span className="text-destructive">{t("threema.check.id")}</span> : t(basic ? "threema.test.toHintBasic" : "threema.test.toHint")}
          >
            <Input value={to} onChange={(e) => setTo(e.target.value.toUpperCase().trim())} placeholder="ECHOECHO" maxLength={8} autoComplete="off" className="font-mono text-xs" />
          </Field>
          {verdict && (
            <p className={`text-xs leading-relaxed ${verdict.tone === "bad" ? "text-destructive" : verdict.tone === "ok" ? "text-success" : "text-muted-foreground"}`}>
              {t(verdict.key)}
            </p>
          )}
        </div>
      </SheetBody>
      <SheetActions>
        <Button
          variant="outline"
          disabled={busy !== null || dirty || !initial.complete || (!!to && !personIdOk(to))}
          title={dirty ? t("threema.saveFirst") : !initial.complete ? incomplete : undefined}
          onClick={() => void test()}
        >
          {busy === "test" ? <SpinnerIos16Regular className="animate-spin" /> : <Beaker16Regular />} {to ? t("threema.test.send") : t("threema.test.check")}
        </Button>
        <SaveBar busy={busy === "save"} dirty={dirty} disabled={!valid || stale} onSave={() => void save()} />
      </SheetActions>
    </>
  )
}

/** The private key of a key pair generated just now – shown this once: Threema keeps the ID's key for good, so a lost
 * private key (a lost database, a lost backup) loses the Gateway ID. */
function PrivateKeyOnce({ privateKey, onClose }: { privateKey: string; onClose: () => void }) {
  const { t } = useTranslation()
  const [kept, setKept] = useState(false)
  return (
    <Dialog open onOpenChange={(o) => !o && kept && onClose()}>
      <DialogContent className="sm:max-w-lg" showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>{t("threema.key.onceTitle")}</DialogTitle>
          <DialogDescription>{t("threema.key.onceText")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <div className="flex items-start gap-2">
            <code className="min-w-0 flex-1 rounded-md border bg-surface-2 p-2 font-mono text-[11px] leading-relaxed [overflow-wrap:anywhere]" translate="no">
              {privateKey}
            </code>
            <Button variant="outline" size="icon-sm" aria-label={t("threema.key.copyPrivate")} title={t("threema.key.copyPrivate")} onClick={() => void copyWithToast(privateKey)}>
              <Copy16Regular />
            </Button>
          </div>
          <MessageBar>{t("threema.key.onceWarn")}</MessageBar>
          <ToggleRow label={t("threema.key.onceKept")} checked={kept} onCheckedChange={setKept} className="py-0" />
        </div>
        <DialogFooter>
          <Button disabled={!kept} onClick={onClose}>
            {t("common.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ---------------------------------------------------------------- the recipients of a "threema" channel

/** In the drawer of a "threema" channel: its Threema IDs – added, verified by a one-time code, removed. */
export function ThreemaChannelFields({ channel, onGateway }: { channel: NotifyChannel | null; onGateway: () => void }) {
  const { t } = useTranslation()
  const g = useThreemaGateway().data
  return (
    <>
      {g && !g.ready && (
        <MessageBar
          title={t("threema.gateway.missing")}
          actions={
            <Button variant="outline" size="sm" onClick={onGateway}>
              <LockClosedKey16Regular /> {t("threema.gateway.toGateway")}
            </Button>
          }
        >
          <p>{t("threema.gateway.missingHint")}</p>
        </MessageBar>
      )}
      {channel ? <Recipients channel={channel} /> : <Note>{t("threema.rcpt.saveFirst")}</Note>}
    </>
  )
}

function Recipients({ channel }: { channel: NotifyChannel }) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const q = useThreemaRecipients(channel.id)
  const [id, setId] = useState("")
  const [label, setLabel] = useState("")
  const [pasted, setPasted] = useState<string | null>(null) // a list is being pasted: its text – null: one at a time
  const [codes, setCodes] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState<string | null>(null)
  const base = `/api/admin/notify/channels/${channel.id}/threema`
  const run = async (key: string, call: () => Promise<RecipientList>, ok?: string) => {
    setBusy(key)
    try {
      const list = await call()
      qc.setQueryData(recipientsKey(channel.id), list)
      if (ok) toast.success(ok)
      void qc.invalidateQueries({ queryKey: ["admin", "channels"] }) // the counts in the list
      return true
    } catch (e) {
      toast.error(e instanceof ApiError && e.code.startsWith("threema_") ? gwError(t, e.code.slice("threema_".length)) : errorText(t, e))
      void qc.invalidateQueries({ queryKey: recipientsKey(channel.id) }) // a wrong try counts
      return false
    } finally {
      setBusy(null)
    }
  }
  if (!q.data) return <SheetLoading error={q.error} onRetry={() => void q.refetch()} />
  const list = q.data
  const full = list.items.length >= list.max
  const idTyped = normalizeId(id)
  const add = async () => {
    if (await run("add", () => api.post<RecipientList>(base, { threema_id: idTyped, label: label.trim() }))) {
      setId("")
      setLabel("")
    }
  }
  const addList = async (items: { threema_id: string; label: string }[]) => {
    let got: RecipientsAdded | undefined
    if (!(await run("add", async () => (got = await api.post<RecipientsAdded>(`${base}/bulk`, { items })))) || !got) return
    setPasted(null)
    toast.success(t("threema.rcpt.addedMany", { count: got.added }), got.skipped.length ? { description: t("threema.rcpt.skipped", { ids: got.skipped.join(", ") }) } : undefined)
  }
  const remove = async (rid: string, tid: string) => {
    if (!(await confirmAction({ title: t("threema.rcpt.removeTitle"), text: t("threema.rcpt.removeText", { id: tid }), confirm: t("common.remove") }))) return
    await run(rid, () => api.del<RecipientList>(`${base}/${rid}`))
  }
  const sendCode = (rid: string, tid: string) =>
    run(rid, () => api.post<RecipientList>(`${base}/${rid}/code`, { lang: uiLang(i18n.language) }), t("threema.rcpt.codeSent", { id: tid }))
  const resume = (rid: string) => run(rid, () => api.post<RecipientList>(`${base}/${rid}/resume`), t("threema.rcpt.resumed"))
  const verify = async (rid: string) => {
    if (await run(rid, () => api.post<RecipientList>(`${base}/${rid}/verify`, { code: codeDigits(codes[rid] ?? "") }), t("threema.rcpt.verified")))
      setCodes((c) => ({ ...c, [rid]: "" }))
  }
  return (
    <section aria-labelledby="threema-rcpt" className="space-y-3 border-t pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p id="threema-rcpt" className="text-sm font-semibold">
          <Explained label={t("threema.rcpt.title")} text={t("threema.rcpt.explain")} />
        </p>
        <span className="text-xs text-muted-foreground tabular">{t("threema.rcpt.count", { n: list.items.length, max: list.max })}</span>
      </div>
      {list.items.length === 0 ? (
        <p className="text-xs text-muted-foreground">{t("threema.rcpt.empty")}</p>
      ) : (
        <ul className="divide-y border-y">
          {list.items.map((r) => {
            const pill = recipientPill(r)
            const code = codes[r.id] ?? ""
            const rowBusy = busy === r.id
            return (
              <li key={r.id} className="space-y-2 py-2.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="font-mono text-sm">{r.threema_id}</span>
                  {r.label && <bdi className="min-w-0 text-xs [overflow-wrap:anywhere] text-muted-foreground">{r.label}</bdi>}
                  <Tone color={pill.color} dot>
                    {t(pill.key)}
                  </Tone>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    className="ml-auto"
                    disabled={busy !== null}
                    aria-label={t("common.remove")}
                    title={t("common.remove")}
                    onClick={() => void remove(r.id, r.threema_id)}
                  >
                    <Delete16Regular />
                  </Button>
                </div>
                {r.status === "verified" && r.last_ok_at && (
                  <p className="text-xs text-muted-foreground">
                    {t("notify.lastSent")} <Ts at={r.last_ok_at} rel />
                  </p>
                )}
                {r.last_error && (
                  <p className="text-xs text-warning">
                    {gwError(t, r.last_error)}
                    {r.last_error_at && (
                      <>
                        {" "}
                        <Ts at={r.last_error_at} rel className="text-muted-foreground" />
                      </>
                    )}
                  </p>
                )}
                {r.status === "paused" && (
                  <p className="text-xs leading-relaxed text-muted-foreground">{t(r.pause_reason === "failing" ? "threema.rcpt.failingHint" : "threema.rcpt.pausedHint")}</p>
                )}
                {r.status !== "verified" && (
                  <div className="flex flex-wrap items-end gap-2">
                    {r.status === "paused" && r.pause_reason === "failing" && (
                      <Button size="sm" disabled={busy !== null} onClick={() => void resume(r.id)}>
                        {rowBusy ? <SpinnerIos16Regular className="animate-spin" /> : <ArrowClockwise16Regular />} {t("threema.rcpt.resume")}
                      </Button>
                    )}
                    {r.code_expires_at && (
                      <>
                        <Field label={t("threema.rcpt.code")} hint={t("threema.rcpt.codeHint")} className="min-w-0 flex-1 basis-40">
                          <Input
                            value={code}
                            onChange={(e) => setCodes((c) => ({ ...c, [r.id]: e.target.value }))}
                            placeholder="123456"
                            inputMode="numeric"
                            autoComplete="one-time-code"
                            maxLength={12}
                            className="font-mono text-xs tabular"
                          />
                        </Field>
                        <Button size="sm" disabled={busy !== null || codeDigits(code).length !== 6} onClick={() => void verify(r.id)}>
                          {rowBusy ? <SpinnerIos16Regular className="animate-spin" /> : <CheckmarkStarburst16Regular />} {t("threema.rcpt.confirm")}
                        </Button>
                      </>
                    )}
                    <Button size="sm" variant="outline" disabled={busy !== null || !list.gateway_ready} onClick={() => void sendCode(r.id, r.threema_id)}>
                      {rowBusy && !r.code_expires_at ? <SpinnerIos16Regular className="animate-spin" /> : <Send16Regular />}{" "}
                      {r.code_expires_at ? t("threema.rcpt.codeAgain") : t("threema.rcpt.sendCode")}
                    </Button>
                  </div>
                )}
                {r.code_expires_at && (
                  <p className="text-xs text-muted-foreground">
                    {t("threema.rcpt.codeValid")} <Ts at={r.code_expires_at} rel />
                  </p>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {pasted !== null && !full ? (
        <PasteRecipients
          text={pasted}
          onText={setPasted}
          have={list.items.map((r) => r.threema_id)}
          free={list.max - list.items.length}
          busy={busy === "add"}
          onCancel={() => setPasted(null)}
          onAdd={(items) => void addList(items)}
        />
      ) : !full ? (
        <div className="space-y-2">
          <div className="grid gap-2 sm:grid-cols-[1fr_1.4fr_auto] sm:items-end">
            <Field label={t("threema.rcpt.id")} hint={id && !personIdOk(id) ? <span className="text-destructive">{t("threema.check.id")}</span> : undefined}>
              <Input
                value={id}
                onChange={(e) => setId(e.target.value.toUpperCase().trim())}
                placeholder="ABCD1234"
                maxLength={8}
                autoComplete="off"
                spellCheck={false}
                aria-invalid={!!id && !personIdOk(id)}
                className="font-mono text-xs"
              />
            </Field>
            <Field label={t("threema.rcpt.label")}>
              <Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t("threema.rcpt.labelPlaceholder")} maxLength={80} autoComplete="off" />
            </Field>
            <Button variant="outline" disabled={busy !== null || !personIdOk(id)} onClick={() => void add()}>
              {busy === "add" ? <SpinnerIos16Regular className="animate-spin" /> : <PersonAdd16Regular />} {t("threema.rcpt.add")}
            </Button>
          </div>
          <Button variant="ghost" size="sm" disabled={busy !== null} onClick={() => setPasted("")}>
            <PeopleAdd16Regular /> {t("threema.rcpt.paste")}
          </Button>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{t("threema.rcpt.full", { max: list.max })}</p>
      )}
    </section>
  )
}

/** Several recipients at once: a pasted list, read line by line – what will be added is shown before it is. */
function PasteRecipients({
  text,
  onText,
  have,
  free,
  busy,
  onCancel,
  onAdd,
}: {
  text: string
  onText: (s: string) => void
  have: string[]
  free: number
  busy: boolean
  onCancel: () => void
  onAdd: (items: { threema_id: string; label: string }[]) => void
}) {
  const { t } = useTranslation()
  const { items, bad, twice } = parseRecipientList(text)
  const fresh = items.filter((x) => !have.includes(x.threema_id))
  const known = items.length - fresh.length
  const tooMany = fresh.length > free
  return (
    <div className="space-y-3">
      <Field label={t("threema.rcpt.pasteLabel")} hint={t("threema.rcpt.pasteHint")}>
        <Textarea
          value={text}
          onChange={(e) => onText(e.target.value)}
          placeholder={"ABCD1234 Anna\nEFGH5678 Bereitschaft"}
          rows={4}
          spellCheck={false}
          autoComplete="off"
          autoFocus
          className="font-mono text-xs"
        />
      </Field>
      {items.length > 0 && (
        <div className="space-y-1.5" aria-live="polite">
          <p className="text-xs text-muted-foreground">{t("threema.rcpt.pasteFound", { count: fresh.length })}</p>
          <ul className="max-h-48 divide-y overflow-y-auto border-y">
            {fresh.map((x) => (
              <li key={x.threema_id} className="flex flex-wrap items-baseline gap-x-3 py-1.5">
                <span className="font-mono text-xs">{x.threema_id}</span>
                {x.label && <bdi className="min-w-0 text-xs [overflow-wrap:anywhere] text-muted-foreground">{x.label}</bdi>}
                {x.check && <span className="text-xs text-warning">{t("threema.rcpt.pasteCheck")}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {twice.length > 0 && <p className="text-xs text-muted-foreground">{t("threema.rcpt.pasteTwice", { ids: twice.join(", ") })}</p>}
      {known > 0 && <p className="text-xs text-muted-foreground">{t("threema.rcpt.pasteKnown", { count: known })}</p>}
      {bad.length > 0 && (
        <p className="text-xs text-warning">{t("threema.rcpt.pasteBad", { count: bad.length, lines: bad.slice(0, 10).join(", ") + (bad.length > 10 ? " …" : "") })}</p>
      )}
      {tooMany && <p className="text-xs text-destructive">{t("threema.rcpt.pasteTooMany", { count: free })}</p>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
          {t("common.cancel")}
        </Button>
        <Button size="sm" disabled={busy || fresh.length === 0 || tooMany} onClick={() => onAdd(fresh.map(({ threema_id, label }) => ({ threema_id, label })))}>
          {busy ? <SpinnerIos16Regular className="animate-spin" /> : <PeopleAdd16Regular />} {t("threema.rcpt.pasteAdd", { count: fresh.length })}
        </Button>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------- the target of a "threema_bc" channel

type Part = { f: ChannelForm; set: (patch: Partial<ChannelForm>) => void }
type Shown = (field: "api_key" | "bc_identity" | "bc_target", typed: string) => React.ReactNode | undefined

/** Threema Broadcast: the API key (a secret), the Broadcast ID and its distribution list or group – picked from what the
 * key may use (GET requests at Threema only, nothing is sent). */
export function BroadcastFields({ f, set, channel, shown }: Part & { channel: NotifyChannel | null; shown: Shown }) {
  const { t } = useTranslation()
  const [ids, setIds] = useState<{ id: string; threema_id: string; name: string }[] | null>(null)
  const [targets, setTargets] = useState<{ lists: { id: string; name: string }[]; groups: { id: string; name: string }[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const keyError = shown("api_key", f.api_key)
  const canAsk = f.api_key.trim() ? broadcastKeyOk(f.api_key) : !!channel?.api_key_set
  const lookup = async (identity = "") => {
    setBusy(true)
    try {
      const r = await api.post<BroadcastLookup>("/api/admin/notify/threema-broadcast/lookup", {
        api_key: f.api_key.trim(),
        channel_id: f.api_key.trim() ? null : (channel?.id ?? null),
        identity,
        use_proxy: f.use_proxy,
      })
      if (!r.ok) {
        toast.error(gwError(t, r.error, r.detail))
        return
      }
      if (identity) setTargets({ lists: r.lists ?? [], groups: r.groups ?? [] })
      else {
        setIds(r.identities ?? [])
        if (!r.identities?.length) toast.error(t("threema.bc.noIdentities"))
      }
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(false)
    }
  }
  const pickIdentity = (x: string) => {
    set({ bc_identity: x, bc_kind: "", bc_target: "", bc_target_name: "" })
    setTargets(null)
    void lookup(x)
  }
  const pickTarget = (x: string) => {
    const [kind, uid] = x.split(":") as ["list" | "group", string]
    const name = (kind === "list" ? targets?.lists : targets?.groups)?.find((y) => y.id === uid)?.name ?? ""
    set({ bc_kind: kind, bc_target: uid, bc_target_name: name })
  }
  // what is stored (or picked) stays in the dropdowns before they are loaded
  const idItems = ids ?? (f.bc_identity ? [{ id: f.bc_identity, threema_id: "", name: "" }] : [])
  if (f.bc_identity && !idItems.some((x) => x.id === f.bc_identity)) idItems.unshift({ id: f.bc_identity, threema_id: "", name: "" })
  const lists = targets?.lists ?? (f.bc_kind === "list" && f.bc_target ? [{ id: f.bc_target, name: f.bc_target_name }] : [])
  const groups = targets?.groups ?? (f.bc_kind === "group" && f.bc_target ? [{ id: f.bc_target, name: f.bc_target_name }] : [])
  const targetValue = f.bc_kind && f.bc_target ? `${f.bc_kind}:${f.bc_target}` : ""
  return (
    <>
      <Field
        label={<Explained label={t("threema.bc.apiKey")} text={t("threema.bc.apiKeyHint")} />}
        hint={keyError ?? (channel?.api_key_set ? t("common.secretKept") : t("channels.tokenSecret"))}
      >
        <div className="flex gap-2">
          <Input
            type="password"
            autoComplete="off"
            value={f.api_key}
            onChange={(e) => set({ api_key: e.target.value })}
            placeholder={channel?.api_key_set ? t("channels.keepPlaceholder") : ""}
            aria-invalid={!!keyError}
            className="min-w-0 flex-1 font-mono text-xs"
          />
          <Button variant="outline" disabled={busy || !canAsk} onClick={() => void lookup()}>
            {busy ? <SpinnerIos16Regular className="animate-spin" /> : <ArrowSync16Regular />} {t("threema.bc.load")}
          </Button>
        </div>
      </Field>
      <ToggleRow
        label={<Explained label={t("channels.useProxy")} text={t("threema.proxyExplained")} />}
        description={t("threema.bc.proxyHint")}
        checked={f.use_proxy}
        onCheckedChange={(x) => set({ use_proxy: x })}
        className="py-0"
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t("threema.bc.identity")} hint={ids === null && !f.bc_identity ? t("threema.bc.loadFirst") : undefined}>
          <Select value={f.bc_identity} onValueChange={pickIdentity} disabled={busy || idItems.length === 0}>
            <SelectTrigger className="w-full">
              <SelectValue placeholder={t("threema.bc.pickIdentity")} />
            </SelectTrigger>
            <SelectContent position="popper">
              {idItems.map((x) => (
                <SelectItem key={x.id} value={x.id}>
                  {x.name || x.threema_id ? `${x.name || x.threema_id}${x.name && x.threema_id ? ` (${x.threema_id})` : ""}` : x.id}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field label={t("threema.bc.target")} hint={targets && !targets.lists.length && !targets.groups.length ? t("threema.bc.noTargets") : t("threema.bc.targetHint")}>
          <Select value={targetValue} onValueChange={pickTarget} disabled={busy || (!lists.length && !groups.length)}>
            <SelectTrigger className="w-full">
              <SelectValue placeholder={t("threema.bc.pickTarget")} />
            </SelectTrigger>
            <SelectContent position="popper">
              {lists.length > 0 && (
                <SelectGroup>
                  <SelectLabel>{t("threema.bc.lists")}</SelectLabel>
                  {lists.map((x) => (
                    <SelectItem key={`list:${x.id}`} value={`list:${x.id}`}>
                      {x.name || x.id}
                    </SelectItem>
                  ))}
                </SelectGroup>
              )}
              {groups.length > 0 && (
                <SelectGroup>
                  <SelectLabel>{t("threema.bc.groups")}</SelectLabel>
                  {groups.map((x) => (
                    <SelectItem key={`group:${x.id}`} value={`group:${x.id}`}>
                      {x.name || x.id}
                    </SelectItem>
                  ))}
                </SelectGroup>
              )}
            </SelectContent>
          </Select>
        </Field>
      </div>
      <Note>{t("threema.bc.about")}</Note>
    </>
  )
}

// ---------------------------------------------------------------- a person's own link (Einstellungen › Benachrichtigungen)

/** Link the own Threema ID by a one-time code, test it, unlink it. Shared by "Hersteller-News meiner Produkte" and
 * "Security-Meldungen" – one link for both. */
export function ThreemaLinkPanel() {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const q = useThreemaLink()
  const [id, setId] = useState("")
  const [code, setCode] = useState("")
  const [busy, setBusy] = useState<"link" | "confirm" | "test" | "unlink" | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: LINK_KEY })
    void qc.invalidateQueries({ queryKey: ["me", "vendor-notify"] })
    void qc.invalidateQueries({ queryKey: ["me", "news-notify"] })
  }
  const call = async (what: NonNullable<typeof busy>, fn: () => Promise<unknown>, ok?: string) => {
    setBusy(what)
    try {
      await fn()
      if (ok) toast.success(ok)
      return true
    } catch (e) {
      toast.error(errorText(t, e))
      return false
    } finally {
      setBusy(null)
      refresh()
    }
  }
  const d: ThreemaLink | undefined = q.data
  if (!d) return <SheetLoading error={q.error} onRetry={() => void q.refetch()} />
  const lang = uiLang(i18n.language)
  const start = async () => {
    if (await call("link", () => api.post("/api/me/threema/link", { threema_id: normalizeId(id), lang }), t("threema.link.codeSent", { id: normalizeId(id) }))) setId("")
  }
  const confirm = async () => {
    if (await call("confirm", () => api.post("/api/me/threema/confirm", { code: codeDigits(code) }), t("threema.link.linked"))) setCode("")
  }
  const unlink = async () => {
    if (
      d.state === "active" &&
      !(await confirmAction({ title: t("threema.link.unlinkTitle"), text: t("threema.link.unlinkText", { id: d.threema_id ?? "" }), confirm: t("threema.link.unlink") }))
    )
      return
    await call("unlink", () => api.del("/api/me/threema"))
  }
  const test = async () => {
    setBusy("test")
    try {
      const r = await api.post<{ ok: boolean; error?: string; detail?: string; status?: number | null }>("/api/me/threema/test", { lang })
      if (r.ok) toast.success(t("threema.link.testSent"))
      else toast.error(t("threema.link.testFailed"), { description: r.status === 400 ? t("threema.err.refused") : errorCategoryText(t, r.error ?? "") })
    } catch (e) {
      toast.error(t("threema.link.testFailed"), { description: errorText(t, e) })
    } finally {
      setBusy(null)
      refresh()
    }
  }
  if (d.state === "active")
    return (
      <div className="flex flex-wrap items-center gap-2 pb-3.5">
        <Tone color="--success" dot>
          <Link16Regular className="size-3" /> {t("threema.link.activeAs", { id: d.threema_id })}
        </Tone>
        <Button size="sm" variant="outline" disabled={busy !== null || !d.available} onClick={() => void test()}>
          {busy === "test" ? <SpinnerIos16Regular className="animate-spin" /> : <Send16Regular />} {t("threema.link.test")}
        </Button>
        <Button size="sm" variant="ghost" className="text-destructive" disabled={busy !== null} onClick={() => void unlink()}>
          <LinkDismiss16Regular /> {t("threema.link.unlink")}
        </Button>
      </div>
    )
  if (d.state === "waiting")
    return (
      <div className="space-y-2 pb-3.5">
        <p className="text-xs leading-relaxed">
          {t("threema.link.waiting", { id: d.threema_id })}
          {d.code_expires_at && (
            <span className="text-muted-foreground">
              {" "}
              · {t("threema.rcpt.codeValid")} <Ts at={d.code_expires_at} rel />
            </span>
          )}
        </p>
        {d.sender && <p className="text-xs leading-relaxed text-muted-foreground">{t("threema.link.blockUnknown", { sender: iso(d.sender) })}</p>}
        <div className="flex flex-wrap items-end gap-2">
          <Field label={t("threema.link.code")} className="min-w-0 flex-1 basis-40">
            <Input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="1234 5678"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={12}
              className="font-mono text-xs tabular"
            />
          </Field>
          <Button size="sm" disabled={busy !== null || codeDigits(code).length !== 8} onClick={() => void confirm()}>
            {busy === "confirm" ? <SpinnerIos16Regular className="animate-spin" /> : <CheckmarkStarburst16Regular />} {t("threema.link.confirm")}
          </Button>
          <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => void unlink()}>
            {t("common.cancel")}
          </Button>
        </div>
      </div>
    )
  return (
    <div className="space-y-2 pb-3.5">
      {d.state === "ended" && d.ended_reason && <MessageBar>{t(`threema.link.ended.${d.ended_reason}`, { id: iso(d.threema_id ?? "") })}</MessageBar>}
      {d.state === "expired" && <p className="text-xs text-muted-foreground">{t("threema.link.expired")}</p>}
      <div className="flex flex-wrap items-end gap-2">
        <Field
          label={t("threema.link.id")}
          hint={id && !personIdOk(id) ? <span className="text-destructive">{t("threema.check.id")}</span> : t("threema.link.idHint")}
          className="min-w-0 flex-1 basis-40"
        >
          <Input
            value={id}
            onChange={(e) => setId(e.target.value.toUpperCase().trim())}
            placeholder="ABCD1234"
            maxLength={8}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={!!id && !personIdOk(id)}
            className="font-mono text-xs"
          />
        </Field>
        <Button size="sm" variant="outline" disabled={busy !== null || !personIdOk(id) || !d.available} onClick={() => void start()}>
          {busy === "link" ? <SpinnerIos16Regular className="animate-spin" /> : <Send16Regular />} {t("threema.link.sendCode")}
        </Button>
      </div>
    </div>
  )
}
