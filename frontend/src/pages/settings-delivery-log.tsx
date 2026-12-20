import { useState } from "react"
import { useTranslation } from "react-i18next"
import { useQueryClient } from "@tanstack/react-query"
import { ArrowCounterclockwise16Regular } from "@fluentui/react-icons/headless/svg/arrow-counterclockwise"
import { CheckmarkCircle16Filled } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ChevronDown16Regular } from "@fluentui/react-icons/headless/svg/chevron-down"
import { ErrorCircle16Filled } from "@fluentui/react-icons/headless/svg/error-circle"
import { DocumentBulletList20Regular } from "@fluentui/react-icons/headless/svg/document-bullet-list"
import { History16Regular } from "@fluentui/react-icons/headless/svg/history"
import { Person16Regular } from "@fluentui/react-icons/headless/svg/person"
import { Warning16Regular } from "@fluentui/react-icons/headless/svg/warning"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tone } from "@/components/cobe/badges"
import { EmptyState, Section } from "@/components/cobe/common"
import { HelpLink } from "@/components/cobe/doc-markdown"
import { Explained } from "@/components/cobe/explained"
import { Ts } from "@/components/cobe/time"
import { api } from "@/lib/api"
import { type NotifyChannel, type SendResult, useChannels } from "@/lib/admin-api"
import { refusedText, sendError } from "@/lib/channels"
import {
  DELIVERY_KINDS,
  type Delivery,
  type DeliveryAttempt,
  type DeliveryKind,
  type LogFilter,
  type LogWindow,
  OUTCOME_FILTERS,
  type OutcomeFilter,
  WINDOWS,
  channelHealth,
  itemsText,
  outcomeText,
  scopeKey,
  useDeliveryLog,
  whereText,
} from "@/lib/delivery-log"
import { errorText } from "@/lib/errors"
import { cn } from "@/lib/utils"
import { Loading } from "@/pages/settings-shared"
import { iso, isoList } from "@/lib/bidi"

const TONE: Record<string, string> = { ok: "--success", warn: "--warning", bad: "--destructive", none: "--muted-foreground" }

/** The badge of a channel in the list: "Letzte Zustellung ok vor 3 Std." / "3 Fehler in 24 Std." */
export function HealthBadge({ c }: { c: NotifyChannel }) {
  const { t } = useTranslation()
  const h = channelHealth(c.delivery)
  if (h.tone === "none") return null
  return (
    <Tone color={TONE[h.tone]} dot title={t("dlog.health.title")}>
      {h.at ? (
        <>
          {t(h.key)} <Ts at={h.at} rel />
        </>
      ) : (
        t(h.key, { count: h.n })
      )}
    </Tone>
  )
}

// ---------------------------------------------------------------- the list

/** The colour of an outcome: not reaching everybody is a warning, not a failure. */
const outcomeTone = (a: DeliveryAttempt) => (!a.ok ? "text-destructive" : a.outcome === "partial" ? "text-warning" : "text-success")

/** Who the mail server did not take, with its answer. */
function Refused({ a }: { a: DeliveryAttempt }) {
  const { t } = useTranslation()
  if (!a.refused?.length) return null
  return <p className="text-xs [overflow-wrap:anywhere] text-warning">{t("channels.refused", { names: a.refused.map((x) => refusedText(t, x)).join(", ") })}</p>
}

function Attempt({ a }: { a: DeliveryAttempt }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
      <span className="tabular text-muted-foreground">{t("dlog.attemptN", { n: a.attempt })}</span>
      <Ts at={a.at} className="tabular" />
      <span className={outcomeTone(a)}>{outcomeText(t, a)}</span>
      {a.manual && <Tone color="--primary">{t("dlog.manual")}</Tone>}
      {a.error && !a.ok && <span className="text-muted-foreground">{t(`notify.err.${a.error}`, { defaultValue: a.error })}</span>}
      {a.detail && <span className="font-mono [overflow-wrap:anywhere] text-muted-foreground">{a.detail}</span>}
      {a.duration_ms !== null && <span className="tabular text-muted-foreground">{t("dlog.ms", { n: a.duration_ms })}</span>}
      {scopeKey(a) && <span className="basis-full text-muted-foreground">{t(scopeKey(a)!)}</span>}
    </li>
  )
}

function DeliveryRow({ d, showChannel }: { d: Delivery; showChannel: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const resend = async () => {
    if (busy) return // a double click sends once (the server refuses a second one as well)
    setBusy(true)
    try {
      const r = await api.post<SendResult>(`/api/admin/notify/log/${d.id}/resend`, {})
      if (r.ok) toast.success(t("dlog.resent", { name: iso(d.channel_name) }))
      else toast.error(sendError(t, r))
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(false)
      void qc.invalidateQueries({ queryKey: ["admin", "delivery-log"] })
      void qc.invalidateQueries({ queryKey: ["admin", "channels"] })
    }
  }
  const Icon = !d.ok ? ErrorCircle16Filled : d.outcome === "partial" ? Warning16Regular : CheckmarkCircle16Filled
  return (
    <li className="px-5 py-3">
      <div className="flex items-start gap-3">
        <Icon className={cn("mt-0.5 size-4 shrink-0", outcomeTone(d))} aria-label={d.ok ? outcomeText(t, d) : t("dlog.failed")} />
        <div className="min-w-0 flex-1 space-y-1">
          <p className="text-sm [overflow-wrap:anywhere]">{itemsText(t, d)}</p>
          <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
            <Tone color="--muted-foreground">{t(`dlog.kind.${d.kind}`)}</Tone>
            {showChannel && <bdi className="font-medium text-foreground">{whereText(t, d)}</bdi>}
            <Ts at={d.at} rel />
            <span className={outcomeTone(d)}>{outcomeText(t, d)}</span>
            {d.attempts.length > 1 && <span>{t("dlog.attempts", { count: d.attempts.length })}</span>}
            {d.rules.length > 0 && <span>{t("dlog.byRules", { names: isoList(d.rules.map((r) => r.name)) })}</span>}
            {d.kind === "forward" && d.team_name && <span>{t("dlog.toTeam", { team: iso(d.team_name) })}</span>}
            {d.person && (
              <span className="inline-flex items-center gap-1">
                <Person16Regular className="size-3" />
                {d.person}
              </span>
            )}
          </p>
          <Refused a={d} />
          {d.gave_up && !d.ok && <p className="text-xs text-muted-foreground">{t("dlog.gaveUp")}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {d.can_resend && (
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void resend()} title={t("dlog.resendHint")}>
              {busy ? <SpinnerIos16Regular className="animate-spin" /> : <ArrowCounterclockwise16Regular />} <span className="max-sm:sr-only">{t("dlog.resend")}</span>
            </Button>
          )}
          <Button variant="ghost" size="icon-sm" aria-expanded={open} aria-label={t("dlog.details")} title={t("dlog.details")} onClick={() => setOpen(!open)}>
            <ChevronDown16Regular className={open ? "rotate-180 transition-transform" : "transition-transform"} />
          </Button>
        </div>
      </div>
      {open && (
        <div className="mt-2 ml-7 space-y-2 border-l pl-3">
          {d.items.length > 0 && (
            <ul className="space-y-0.5 text-xs">
              {d.items.map((x) => (
                <li key={`${x.kind}:${x.id}`} className="[overflow-wrap:anywhere]">
                  {x.severity && <span className="text-muted-foreground">[{t(`news.sev.${x.severity}`, { defaultValue: x.severity })}] </span>}
                  {x.title}
                  {!!x.topics?.length && <span className="text-muted-foreground"> · {x.topics.map((k) => t(`news.topic.${k}`, { defaultValue: k })).join(", ")}</span>}
                </li>
              ))}
              {d.total > d.items.length && <li className="text-muted-foreground">{t("dlog.moreItems", { count: d.total - d.items.length })}</li>}
            </ul>
          )}
          <ul className="space-y-1 border-t pt-2">
            {d.attempts.map((a) => (
              <Attempt key={a.id} a={a} />
            ))}
          </ul>
        </div>
      )}
    </li>
  )
}

function DeliveryList({ filter, showChannel }: { filter: LogFilter; showChannel: boolean }) {
  const { t } = useTranslation()
  const q = useDeliveryLog(filter)
  if (!q.data) return <Loading error={q.error} onRetry={() => void q.refetch()} />
  const rows = q.data.pages.flatMap((p) => p.deliveries)
  const personal = q.data.pages[0]?.personal
  return (
    <>
      {rows.length === 0 ? (
        <div className="p-5">
          <EmptyState icon={DocumentBulletList20Regular} title={t("dlog.emptyTitle")} text={t("dlog.emptyText", { days: q.data.pages[0]?.retention_days ?? 30 })} />
        </div>
      ) : (
        <ul className={cn("divide-y", q.isPlaceholderData && "opacity-60")}>
          {rows.map((d) => (
            <DeliveryRow key={d.id} d={d} showChannel={showChannel} />
          ))}
        </ul>
      )}
      {q.hasNextPage && (
        <div className="border-t px-5 py-3">
          <Button variant="outline" size="sm" disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
            {q.isFetchingNextPage ? <SpinnerIos16Regular className="animate-spin" /> : <History16Regular />} {t("dlog.older")}
          </Button>
        </div>
      )}
      {personal && (
        <p className="border-t px-5 py-3 text-xs text-muted-foreground">
          <Explained label={t("dlog.personal", personal)} text={t("dlog.personalHint")} />
        </p>
      )}
    </>
  )
}

function FilterSelect<V extends string>({ value, onChange, options, label }: { value: V; onChange: (v: V) => void; options: { value: V; label: string }[]; label: string }) {
  return (
    <Select value={value} onValueChange={(x) => onChange(x as V)}>
      <SelectTrigger className="w-full" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent position="popper">
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

function Filters({ f, set, channels }: { f: LogFilter; set: (f: LogFilter) => void; channels?: NotifyChannel[] }) {
  const { t } = useTranslation()
  return (
    <div className={cn("grid grid-cols-2 gap-2 border-b px-5 py-3", channels ? "sm:grid-cols-4" : "sm:grid-cols-3")}>
      {channels && (
        <FilterSelect
          label={t("dlog.filter.channel")}
          value={f.channel ?? "all"}
          onChange={(v) => set({ ...f, channel: v === "all" ? undefined : v })}
          options={[{ value: "all", label: t("dlog.filter.allChannels") }, ...channels.map((c) => ({ value: c.id, label: c.name }))]}
        />
      )}
      <FilterSelect<OutcomeFilter>
        label={t("dlog.filter.outcome")}
        value={f.outcome}
        onChange={(v) => set({ ...f, outcome: v })}
        options={OUTCOME_FILTERS.map((o) => ({ value: o, label: t(`dlog.filter.o.${o}`) }))}
      />
      <FilterSelect<DeliveryKind | "all">
        label={t("dlog.filter.kind")}
        value={f.kind}
        onChange={(v) => set({ ...f, kind: v })}
        options={[{ value: "all" as const, label: t("dlog.filter.allKinds") }, ...DELIVERY_KINDS.map((k) => ({ value: k, label: t(`dlog.kind.${k}`) }))]}
      />
      <FilterSelect<string>
        label={t("dlog.filter.window")}
        value={String(f.hours)}
        onChange={(v) => set({ ...f, hours: Number(v) as LogWindow })}
        options={WINDOWS.map((h) => ({ value: String(h), label: t(`dlog.filter.w.${h}`) }))}
      />
    </div>
  )
}

/** Settings → Kanäle & Regeln → Zustellprotokoll: the deliveries of every channel, filtered. */
export function DeliveryLogPane() {
  const { t } = useTranslation()
  const channels = useChannels().data
  const [f, setF] = useState<LogFilter>({ outcome: "all", kind: "all", hours: 168 })
  return (
    <Section title={t("dlog.title")} description={t("dlog.hint")} actions={<HelpLink chapter="benachrichtigungen" section="zustellprotokoll" topic={t("dlog.title")} />}>
      <Filters f={f} set={setF} channels={channels ?? []} />
      <DeliveryList filter={f} showChannel />
    </Section>
  )
}

/** The log of one channel – the "Protokoll" tab of its drawer. */
export function ChannelLog({ channel }: { channel: NotifyChannel }) {
  const [f, setF] = useState<LogFilter>({ channel: channel.id, outcome: "all", kind: "all", hours: 168 })
  return (
    <div className="overflow-hidden rounded-lg border">
      <Filters f={f} set={setF} />
      <DeliveryList filter={f} showChannel={false} />
    </div>
  )
}
