import { useState } from "react"
import { useTranslation } from "react-i18next"
import { useQueryClient } from "@tanstack/react-query"
import { Add16Regular } from "@fluentui/react-icons/headless/svg/add"
import { ArrowSync16Regular } from "@fluentui/react-icons/headless/svg/arrow-sync"
import { CheckmarkCircle16Regular } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ChevronRight16Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { Delete16Regular } from "@fluentui/react-icons/headless/svg/delete"
import { DismissCircle16Regular } from "@fluentui/react-icons/headless/svg/dismiss-circle"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { News20Regular } from "@fluentui/react-icons/headless/svg/news"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Input } from "@/components/ui/input"
import { Sheet } from "@/components/ui/sheet"
import { Switch } from "@/components/ui/switch"
import { EnableCard, Field, LockedFields, ToggleRow } from "@/components/cobe/form"
import { Term, type TermKey } from "@/components/cobe/glossary"
import { Ts } from "@/components/cobe/time"
import { confirmAction } from "@/components/cobe/confirm"
import { api } from "@/lib/api"
import { errorText } from "@/lib/errors"
import { useMinute } from "@/lib/format"
import { confirmDiscard } from "@/lib/unsaved"
import { type AdminNewsSource, NEWS_CATEGORIES, type NewsCategory, type NewsSettings, useAdminNews } from "@/lib/news-api"
import { cn } from "@/lib/utils"
import { useSection } from "@/lib/settings-api"
import { refreshHealth } from "@/lib/source-health"
import { StatusText, Tag } from "@/components/cobe/badges"
import { CARD } from "@/components/cobe/common"
import { SourceLogo } from "@/pages/news"
import { ConfigureLabel, IntegrationSheetContent, NumberField, SaveBar, SheetActions, SheetBody, SheetLoading } from "@/pages/settings-shared"

/** The tile under Settings → Integrations: news on or off, how many sources, and the sheet to set them up. */
export function NewsCard() {
  const { t } = useTranslation()
  // opened right away when the news page sent an admin here
  const [open, setOpen] = useState(() => typeof window !== "undefined" && window.location.hash === "#news")
  const { data } = useAdminNews()
  const on = data?.sources.filter((s) => s.enabled) ?? []
  const broken = on.filter((s) => s.error).length
  return (
    <>
      <IntegrationTile id="news" icon={News20Regular} title={t("nav.news")} text={t("settings.news.desc")}>
        <div className="mt-auto flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            <StatusText state={data?.settings.enabled ? "ok" : "off"}>{data?.settings.enabled ? t("settings.news.on") : t("settings.news.off")}</StatusText>
            {data?.settings.enabled && <span className="text-[13px] text-muted-foreground">{t("settings.news.sourcesOn", { count: on.length })}</span>}
            {data?.settings.enabled && broken > 0 && <StatusText state="warn">{t("settings.news.broken", { count: broken })}</StatusText>}
          </div>
          <Button variant="outline" size="sm" className="ml-auto" onClick={() => setOpen(true)}>
            <ConfigureLabel />
          </Button>
        </div>
      </IntegrationTile>
      {/* mounted while it slides out; focus goes back to "Einrichten" (Radix: the element focused before) */}
      <NewsSheet open={open} onClose={() => setOpen(false)} />
    </>
  )
}

/** An integration tile (news, Vendor News): a neutral card – the icon and the name, the description below, then
 *  `children` (the state and "Einrichten") at the bottom. */
export function IntegrationTile({ id, icon: Icon, title, text, children }: { id: string; icon: React.ElementType; title: string; text: string; children: React.ReactNode }) {
  return (
    <article id={id} className={cn(CARD, "flex scroll-mt-24 flex-col gap-4 p-4")}>
      <div className="flex items-start gap-3">
        <Icon aria-hidden className="mt-px size-5 shrink-0 text-muted-foreground" />
        <div className="min-w-0 flex-1 space-y-0.5">
          <h2 className="text-sm leading-5 font-semibold">{title}</h2>
          <p className="text-[13px] text-muted-foreground">{text}</p>
        </div>
      </div>
      {children}
    </article>
  )
}

/** A note at the end of a drawer (what the integration does, how to fix …): an (i) and muted text – no tinted box. */
export function NoteLine({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-2 text-xs text-muted-foreground">
      <Info16Regular aria-hidden className="mt-px size-4 shrink-0" />
      <span className="min-w-0">{children}</span>
    </p>
  )
}

function NewsSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data, save, error, refetch } = useSection<NewsSettings>("news")
  return (
    // closing with changes not saved asks first (the form would be gone)
    <Sheet open={open} onOpenChange={(o) => !o && void confirmDiscard().then((ok) => ok && onClose())}>
      <IntegrationSheetContent icon={News20Regular} title={t("nav.news")} description={t("settings.news.desc")} help={{ chapter: "integrationen", section: "news" }}>
        {!data ? (
          <SheetLoading error={error} onRetry={refetch} />
        ) : (
          <NewsForm
            key={JSON.stringify(data)}
            initial={data}
            busy={save.isPending}
            onSave={(v) =>
              save.mutate(v, {
                onSuccess: () => {
                  void qc.invalidateQueries({ queryKey: ["admin-news"] })
                  void qc.invalidateQueries({ queryKey: ["news"] })
                  refreshHealth(qc)
                },
              })
            }
          />
        )}
      </IntegrationSheetContent>
    </Sheet>
  )
}

function NewsForm({ initial, busy, onSave }: { initial: NewsSettings; busy: boolean; onSave: (v: NewsSettings) => void }) {
  const { t, i18n } = useTranslation()
  const [v, setV] = useState(initial)
  const changed = JSON.stringify(v) !== JSON.stringify(initial)
  const valid = v.every_min >= 15 && v.every_min <= 1440 && v.keep_days >= 7 && v.keep_days <= 365
  const [asking, setAsking] = useState(false)
  // a shorter retention deletes stories with the next hourly cleanup – for good (they are never fetched again): the
  // number that would go is asked first, and the save waits for a yes
  const submit = async () => {
    if (v.keep_days < initial.keep_days) {
      setAsking(true)
      try {
        const { count } = await api.get<{ count: number }>(`/api/admin/settings/news/prune-preview?keep_days=${v.keep_days}`)
        if (
          count > 0 &&
          !(await confirmAction({
            title: t("settings.news.keepTitle"),
            text: t("settings.news.keepText", { count, n: count.toLocaleString(i18n.language), days: v.keep_days }),
            confirm: t("settings.news.keepConfirm"),
          }))
        )
          return
      } catch (e) {
        toast.error(errorText(t, e))
        return
      } finally {
        setAsking(false)
      }
    }
    onSave(v)
  }
  return (
    <>
      <SheetBody>
        <EnableCard label={t("settings.news.enabled")} description={t("settings.news.enabledHint")} checked={v.enabled} onCheckedChange={(x) => setV({ ...v, enabled: x })} />
        <LockedFields locked={!v.enabled} className="space-y-4">
          <NumberField
            label={t("settings.news.every")}
            hint={t("settings.news.everyHint")}
            value={v.every_min}
            unit={t("settings.news.minutes")}
            min={15}
            max={1440}
            onChange={(x) => setV({ ...v, every_min: x })}
          />
          <NumberField
            label={t("settings.news.keep")}
            hint={t("settings.news.keepHint")}
            value={v.keep_days}
            unit={t("settings.news.days")}
            min={7}
            max={365}
            onChange={(x) => setV({ ...v, keep_days: x })}
          />
          <ToggleRow
            label={t("settings.news.details")}
            description={t("settings.news.detailsHint")}
            checked={v.details ?? true}
            onCheckedChange={(x) => setV({ ...v, details: x })}
          />
        </LockedFields>
        <Sources enabled={initial.enabled} />
        <NoteLine>{t("settings.news.about")}</NoteLine>
      </SheetBody>
      <SheetActions>
        <FetchNow enabled={initial.enabled} />
        <SaveBar busy={busy || asking} dirty={changed} disabled={!valid} onSave={() => void submit()} />
      </SheetActions>
    </>
  )
}

function FetchNow({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  if (!enabled) return <span />
  return (
    <Button
      variant="outline"
      disabled={busy}
      onClick={async () => {
        setBusy(true)
        try {
          await api.post("/api/admin/news/fetch")
          toast.success(t("settings.news.fetching"))
          setTimeout(() => {
            void qc.invalidateQueries({ queryKey: ["admin-news"] })
            refreshHealth(qc)
          }, 15_000)
        } catch (e) {
          toast.error(errorText(t, e))
        } finally {
          setBusy(false)
        }
      }}
    >
      {busy ? <SpinnerIos16Regular className="animate-spin" /> : <ArrowSync16Regular />} {t("settings.news.fetchNow")}
    </Button>
  )
}

function Sources({ enabled }: { enabled: boolean }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data } = useAdminNews()
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["admin-news"] })
    void qc.invalidateQueries({ queryKey: ["news"] })
    refreshHealth(qc)
  }
  const patch = async (s: AdminNewsSource, enabled: boolean) => {
    try {
      await api.patch(`/api/admin/news/sources/${s.id}`, { enabled })
      refresh()
    } catch (e) {
      toast.error(errorText(t, e))
    }
  }
  const remove = async (s: AdminNewsSource) => {
    if (!(await confirmAction({ title: t("settings.news.removeTitle"), text: t("settings.news.removeText", { name: s.name, count: s.items }), confirm: t("common.remove") })))
      return
    try {
      await api.del(`/api/admin/news/sources/${s.id}`)
      refresh()
    } catch (e) {
      toast.error(errorText(t, e))
    }
  }
  if (!data) return null
  // about 35 sources: in groups, each folded away unless one of its sources is switched on
  const groups = NEWS_CATEGORIES.map((c) => ({ c, sources: data.sources.filter((s) => s.category === c) })).filter((g) => g.sources.length > 0)
  return (
    <section className="space-y-3">
      <h3 className="text-sm font-semibold">{t("settings.news.sourcesTitle")}</h3>
      {groups.map(({ c, sources }) => (
        <SourceGroup key={c} category={c} sources={sources}>
          {sources.map((s) => (
            <li key={s.id} className="flex items-start gap-3 px-3 py-2.5">
              <SourceLogo s={s} className="mt-0.5" />
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  <SourceName s={s} />
                  {s.lang && <Tag title={t(`settings.news.lang.${s.lang}`)}>{s.lang.toUpperCase()}</Tag>}
                  {!s.builtin && <Tag>{t("settings.news.own")}</Tag>}
                </p>
                <p className="truncate font-mono text-xs text-muted-foreground" title={s.url}>
                  {s.url}
                </p>
                {enabled && s.enabled && <SourceState s={s} />}
              </div>
              <Switch checked={s.enabled} onCheckedChange={(x) => void patch(s, x)} aria-label={t("settings.news.toggle", { name: s.name })} />
              {!s.builtin && (
                <Button variant="ghost" size="icon-sm" onClick={() => void remove(s)} aria-label={t("common.remove")}>
                  <Delete16Regular />
                </Button>
              )}
            </li>
          ))}
        </SourceGroup>
      ))}
      <AddSource onAdded={refresh} />
    </section>
  )
}

/** The jargon in a source's name explained on hover (KEV, EUVD, PSIRT). */
const NAME_TERMS: [RegExp, TermKey][] = [
  [/\bKEV\b/, "kev"],
  [/\bEUVD\b/, "euvd"],
  [/\bPSIRT\b/, "psirt"],
]

function SourceName({ s }: { s: AdminNewsSource }) {
  const hit = s.builtin ? NAME_TERMS.map(([rx, k]) => ({ m: rx.exec(s.name), k })).find((x) => x.m) : undefined
  if (!hit?.m) return <>{s.name}</>
  const at = hit.m.index
  return (
    <span>
      {s.name.slice(0, at)}
      <Term k={hit.k}>{hit.m[0]}</Term>
      {s.name.slice(at + hit.m[0].length)}
    </span>
  )
}

/** One group of sources (authorities, catalogs, vendors …): folded away unless one of its sources is switched on. */
function SourceGroup({ category, sources, children }: { category: NewsCategory; sources: AdminNewsSource[]; children: React.ReactNode }) {
  const { t } = useTranslation()
  const on = sources.filter((s) => s.enabled).length
  const [open, setOpen] = useState(on > 0 || category === "custom")
  const hint = category === "catalog" || category === "vendor" ? t(`settings.news.catHint.${category}`) : null
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-md border">
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className="flex min-h-10 w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm font-semibold outline-none hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-solid focus-visible:outline-ring"
        >
          <ChevronRight16Regular className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
          <span className="flex-1">{t(`settings.news.cat.${category}`)}</span>
          <span className="text-xs font-normal text-muted-foreground">{t("settings.news.groupOn", { on, total: sources.length })}</span>
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent>
        {hint && (
          <p className="border-t px-3 py-2 text-xs text-muted-foreground">
            {category === "vendor" && (
              <>
                <Term k="psirt">PSIRT</Term> ·{" "}
              </>
            )}
            {hint}
          </p>
        )}
        <ul className="divide-y border-t">{children}</ul>
      </CollapsibleContent>
    </Collapsible>
  )
}

function SourceState({ s }: { s: AdminNewsSource }) {
  const { t } = useTranslation()
  const minute = useMinute() // the page's one clock: a retry time that passes disappears by itself
  if (s.error)
    return (
      // one flowing text: a long reason (403) wraps under itself, the next try follows it instead of a squeezed column
      <p className="mt-0.5 flex items-start gap-1 text-xs text-warning">
        <DismissCircle16Regular className="mt-px size-3.5 shrink-0" />
        <span>
          {t(`settings.news.err.${s.error.split(":")[0]}`, { defaultValue: s.error })}
          {/* a retry time already past (the round has not come yet) is no information – only one still ahead is shown */}
          {s.next_fetch_at && new Date(s.next_fetch_at).getTime() > minute * 60_000 && (
            <span className="text-muted-foreground">
              {" "}
              · {t("settings.news.nextTry")} <Ts at={s.next_fetch_at} rel />
            </span>
          )}
        </span>
      </p>
    )
  if (!s.last_ok_at) return <p className="mt-0.5 text-xs text-muted-foreground">{t("settings.news.never")}</p>
  return (
    <p className="mt-0.5 flex items-center gap-1 text-xs text-muted-foreground">
      <CheckmarkCircle16Regular className="size-3.5 text-success" /> {t("settings.news.ok", { count: s.items })} · <Ts at={s.last_ok_at} rel />
    </p>
  )
}

function AddSource({ onAdded }: { onAdded: () => void }) {
  const { t } = useTranslation()
  const [name, setName] = useState("")
  const [url, setUrl] = useState("")
  const [busy, setBusy] = useState<"test" | "add" | null>(null)
  const [result, setResult] = useState<{ ok: boolean; entries?: number; newest?: string | null; error?: string | null; detail?: string } | null>(null)
  const urlOk = /^https:\/\/[^\s]+$/.test(url.trim())
  const test = async () => {
    setBusy("test")
    try {
      setResult(await api.post("/api/admin/news/test", { url: url.trim() }))
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(null)
    }
  }
  const add = async () => {
    setBusy("add")
    try {
      await api.post("/api/admin/news/sources", { name: name.trim(), url: url.trim() })
      toast.success(t("settings.news.added"))
      setName("")
      setUrl("")
      setResult(null)
      onAdded()
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(null)
    }
  }
  return (
    <div className="space-y-3 border-t pt-4">
      <h3 className="text-sm font-semibold">{t("settings.news.addTitle")}</h3>
      <div className="grid gap-3 sm:grid-cols-[1fr_2fr]">
        <Field label={t("settings.news.name")}>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="CERT Blog" maxLength={100} />
        </Field>
        <Field label={t("settings.news.url")} hint={t("settings.news.urlHint")}>
          <Input
            value={url}
            onChange={(e) => {
              setUrl(e.target.value)
              setResult(null)
            }}
            placeholder="https://example.org/feed.xml"
            aria-invalid={!!url && !urlOk}
          />
        </Field>
      </div>
      {result && (
        <p role="status" className="flex items-start gap-1.5 text-xs">
          {result.ok ? (
            <CheckmarkCircle16Regular aria-hidden className="mt-px size-4 shrink-0 text-success" />
          ) : (
            <DismissCircle16Regular aria-hidden className="mt-px size-4 shrink-0 text-destructive" />
          )}
          <span className="min-w-0 break-words">
            {result.ok
              ? t("settings.news.testOk", { count: result.entries, newest: result.newest })
              : t(`settings.news.err.${result.error}`, { defaultValue: `${result.error}${result.detail ? `: ${result.detail}` : ""}` })}
          </span>
        </p>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" size="sm" disabled={!urlOk || busy !== null} onClick={() => void test()}>
          {busy === "test" && <SpinnerIos16Regular className="animate-spin" />} {t("settings.news.test")}
        </Button>
        <Button size="sm" disabled={!urlOk || name.trim().length < 2 || busy !== null} onClick={() => void add()}>
          {busy === "add" ? <SpinnerIos16Regular className="animate-spin" /> : <Add16Regular />} {t("settings.news.add")}
        </Button>
      </div>
    </div>
  )
}
