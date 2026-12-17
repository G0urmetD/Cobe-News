import { useState } from "react"
import { useTranslation } from "react-i18next"
import { useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import type { FluentIcon } from "@fluentui/react-icons/headless"
import { ArrowTrending20Regular } from "@fluentui/react-icons/headless/svg/arrow-trending"
import { ChevronRight16Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { DocumentQuestionMark20Regular } from "@fluentui/react-icons/headless/svg/document-question-mark"
import { Server20Regular } from "@fluentui/react-icons/headless/svg/server"
import { ShieldCheckmark20Regular } from "@fluentui/react-icons/headless/svg/shield-checkmark"
import { Sparkle20Regular } from "@fluentui/react-icons/headless/svg/sparkle"
import { SubtractCircle20Regular } from "@fluentui/react-icons/headless/svg/subtract-circle"
import { Wrench20Regular } from "@fluentui/react-icons/headless/svg/wrench"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { CARD, EmptyState, LogoMark, PageHeader, Section } from "@/components/cobe/common"
import { Tag } from "@/components/cobe/badges"
import { Explained } from "@/components/cobe/explained"
import { Pending } from "@/components/cobe/query-state"
import { ToggleRow } from "@/components/cobe/form"
import { Ts } from "@/components/cobe/time"
import { useAuth } from "@/lib/auth"
import { errorText } from "@/lib/errors"
import { UPDATE_KEY, releaseLink, saveUpdateCheck, useUpdateStatus } from "@/lib/update-api"
import { type ChangeKind, type ChangelogEntry, entryGroups, inlineTokens, kindCounts, splitChangelog, useChangelog } from "@/lib/changelog"
import { cn } from "@/lib/utils"

/** "Version & Changelog": the running version, its notes open at the top, the earlier versions folded below. */
export function AboutPage() {
  const { t, i18n } = useTranslation()
  const q = useChangelog()
  if (!q.data) return <Pending error={q.error} onRetry={() => void q.refetch()} />
  const { version, entries } = q.data
  const { current, older } = splitChangelog(q.data)
  return (
    <div className="mx-auto w-full max-w-3xl">
      <PageHeader title={t("about.title")} description={t("about.description")} />

      {/* the product and the build: the version is what support asks for first */}
      <div className={cn(CARD, "mb-6 flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:gap-5")}>
        <div className="flex min-w-0 flex-1 items-center gap-4">
          <LogoMark className="size-14" />
          <div className="min-w-0">
            <p className="text-lg font-semibold">Cobe News</p>
            <p className="text-sm text-muted-foreground">{t("about.product")}</p>
          </div>
        </div>
        <div className="border-t pt-4 sm:border-t-0 sm:border-l sm:pt-0 sm:pl-5 sm:text-right">
          <p className="text-xs text-muted-foreground">
            <Explained label={t("about.version")} text={t("about.versionHint")} />
          </p>
          <p className="font-mono text-[28px] leading-9 font-semibold tabular" data-testid="about-version">
            {version}
          </p>
          {q.data.catalog_version && (
            <p className="mt-1 text-xs text-muted-foreground">
              <Explained label={t("about.catalogVersion")} text={t("about.catalogVersionHint")} />{" "}
              <span className="font-mono text-foreground tabular-nums" data-testid="about-catalog-version">
                {q.data.catalog_version}
              </span>
            </p>
          )}
        </div>
      </div>

      <UpdateCheck />

      {i18n.language === "en" && entries.length > 0 && <p className="mb-3 text-xs text-muted-foreground">{t("about.notesLanguage")}</p>}

      {current ? (
        <Section
          className="mb-8"
          title={
            <span className="flex flex-wrap items-center gap-2">
              {t("about.current", { version })}
              <Tag className="font-normal">{t("about.running")}</Tag>
            </span>
          }
          description={current.title || undefined}
        >
          <Groups entry={current} className="px-4 py-4" />
        </Section>
      ) : (
        <div className="mb-8">
          <EmptyState
            icon={DocumentQuestionMark20Regular}
            title={entries.length ? t("about.noNotes", { version }) : t("about.noChangelog")}
            text={entries.length ? t("about.noNotesText") : t("about.noChangelogText")}
          />
        </div>
      )}

      {older.length > 0 && (
        <section aria-labelledby="about-older" className={cn(CARD, "overflow-hidden")}>
          <h2 id="about-older" className="flex min-h-11 items-center gap-1 border-b py-2 pr-3 pl-4 text-sm font-semibold">
            <Explained label={t("about.older")} text={t("about.changelogHint")} />
          </h2>
          <div className="divide-y">
            {older.map((e) => (
              <OlderVersion key={e.version} entry={e} />
            ))}
          </div>
        </section>
      )}
    </div>
  )
}

/** Admins only: the switch of the update notice (app/update_check.py) and what the last check found. */
function UpdateCheck() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  const qc = useQueryClient()
  const q = useUpdateStatus(isAdmin)
  const [busy, setBusy] = useState(false)
  if (!isAdmin || !q.data) return null
  const s = q.data
  const toggle = async (check: boolean) => {
    setBusy(true)
    try {
      qc.setQueryData(UPDATE_KEY, await saveUpdateCheck(check, s.rev))
      toast.success(t("common.saved"))
    } catch (e) {
      toast.error(errorText(t, e))
      void qc.invalidateQueries({ queryKey: UPDATE_KEY })
    } finally {
      setBusy(false)
    }
  }
  const link = releaseLink(s) // an https address only, as the shell's notice
  return (
    <div className={cn(CARD, "mb-6 px-4 py-0.5")}>
      <ToggleRow label={t("update.check")} description={t("update.checkHint")} checked={s.enabled} disabled={busy} onCheckedChange={(v) => void toggle(v)}>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
          <dt className="text-muted-foreground">{t("update.latest")}</dt>
          <dd className="min-w-0">
            {s.latest ? (
              <span className="font-mono tabular-nums">
                {s.latest}{" "}
                {s.available && link ? (
                  <a href={link} target="_blank" rel="noopener noreferrer" className="font-sans text-primary hover:underline">
                    {t("update.available", { version: s.latest })}
                  </a>
                ) : (
                  <span className="font-sans text-muted-foreground">· {t(s.ahead ? "update.ahead" : "update.upToDate", { version: s.current })}</span>
                )}
              </span>
            ) : (
              <span className="text-muted-foreground">{t("update.none")}</span>
            )}
          </dd>
          <dt className="text-muted-foreground">{t("update.checked")}</dt>
          <dd className="min-w-0">{s.checked_at ? <Ts at={s.checked_at} rel /> : <span className="text-muted-foreground">–</span>}</dd>
          {s.error && <dd className="col-span-2 text-warning [overflow-wrap:anywhere]">{t("update.error", { error: s.error })}</dd>}
        </dl>
      </ToggleRow>
    </div>
  )
}

/** One earlier version, folded: number, title and how many changes of each kind – the notes on click. */
function OlderVersion({ entry }: { entry: ChangelogEntry }) {
  const [open, setOpen] = useState(false)
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className="flex w-full items-start gap-2 px-4 py-2.5 text-left text-sm hover:bg-row-hover focus-visible:-outline-offset-2 outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
        >
          <ChevronRight16Regular className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
          <span className="shrink-0 font-mono font-semibold tabular">{entry.version}</span>
          <span className="min-w-0 flex-1">
            <span className="block truncate">{entry.title}</span>
            <KindSummary entry={entry} />
          </span>
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent>
        <Groups entry={entry} className="border-t px-4 py-3 pl-10" />
      </CollapsibleContent>
    </Collapsible>
  )
}

/** Symbol and colour of each kind of change – a class of the theme, so light and dark both work (docs/UX.md); blue
 * stays for links, so "neu" and "entfernt" are neutral. */
const KIND_STYLE: Record<ChangeKind, { tone: string; icon: FluentIcon }> = {
  neu: { tone: "text-foreground", icon: Sparkle20Regular },
  verbessert: { tone: "text-success", icon: ArrowTrending20Regular },
  fixes: { tone: "text-warning", icon: Wrench20Regular },
  sicherheit: { tone: "text-destructive", icon: ShieldCheckmark20Regular },
  entfernt: { tone: "text-muted-foreground", icon: SubtractCircle20Regular },
  betrieb: { tone: "text-muted-foreground", icon: Server20Regular },
}

/** The heading of a kind: its symbol in its colour and the word – plain, 13 px semibold. */
function KindHeading({ kind }: { kind: ChangeKind }) {
  const { t } = useTranslation()
  const { tone, icon: Icon } = KIND_STYLE[kind]
  return (
    <h3 className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold">
      <Icon aria-hidden className={cn("size-4 shrink-0", tone)} />
      <span>{t(`about.kind.${kind}`)}</span>
    </h3>
  )
}

/** "3 neu · 5 Fixes" – the words alone (no coloured dots); only headings the changelog does not define: "N Änderungen". */
function KindSummary({ entry }: { entry: ChangelogEntry }) {
  const { t } = useTranslation()
  const counts = kindCounts(entry)
  if (counts.length === 0) return null
  if (counts.length === 1 && counts[0].kind === "other") {
    return <span className="mt-0.5 block text-xs text-muted-foreground">{t("about.items", { count: counts[0].count })}</span>
  }
  return (
    <span className="mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground" data-testid="about-kind-summary">
      {counts.map(({ kind, count }, i) => (
        <span key={kind} className="inline-flex items-center gap-1.5 whitespace-nowrap">
          {i > 0 && (
            <span aria-hidden className="text-muted-foreground">
              ·
            </span>
          )}
          {t(`about.count.${kind}`, { count })}
        </span>
      ))}
    </span>
  )
}

/** A version's notes under their headings (Neu, Verbessert, Fixes …) – a heading the changelog does not define shows its
 * own text, items before the first heading none. */
function Groups({ entry, className }: { entry: ChangelogEntry; className?: string }) {
  return (
    <div className={cn("space-y-4", className)}>
      {entryGroups(entry).map((g, i) => (
        <div key={i}>
          {g.kind !== "other" ? <KindHeading kind={g.kind} /> : g.heading && <h3 className="mb-1.5 text-[13px] font-semibold">{g.heading}</h3>}
          <Items items={g.items} />
        </div>
      ))}
    </div>
  )
}

function Items({ items }: { items: string[] }) {
  return (
    <ul className="list-disc space-y-2 pl-5 text-sm leading-relaxed marker:text-muted-foreground">
      {items.map((item, i) => (
        <li key={i} className="pl-1 break-words">
          <Inline text={item} />
        </li>
      ))}
    </ul>
  )
}

/** **bold**, *italic* and `code` of a changelog line – as React elements; everything else is text, never markup. */
function Inline({ text }: { text: string }) {
  return (
    <>
      {inlineTokens(text).map((tok, i) => {
        const code = tok.kind === "code" ? <code className="rounded-[3px] bg-(--code-bg) px-1 py-0.5 font-mono text-[12.5px] break-all">{tok.text}</code> : tok.text
        const inner = tok.italic ? <em>{code}</em> : code
        return tok.bold ? (
          <strong key={i} className="font-semibold">
            {inner}
          </strong>
        ) : (
          <span key={i}>{inner}</span>
        )
      })}
    </>
  )
}
