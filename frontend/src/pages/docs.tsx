import { useEffect, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"
import { Link, Navigate, useLocation, useNavigate, useParams } from "react-router"
import { BookOpen20Regular } from "@fluentui/react-icons/headless/svg/book-open"
import { ChevronLeft20Regular } from "@fluentui/react-icons/headless/svg/chevron-left"
import { ChevronRight20Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { Dismiss16Regular } from "@fluentui/react-icons/headless/svg/dismiss"
import { DocumentQuestionMark20Regular } from "@fluentui/react-icons/headless/svg/document-question-mark"
import { Search16Regular } from "@fluentui/react-icons/headless/svg/search"
import { SearchInfo20Regular } from "@fluentui/react-icons/headless/svg/search-info"
import { ShieldCheckmark16Regular } from "@fluentui/react-icons/headless/svg/shield-checkmark"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { CARD, EmptyState, PageHeader } from "@/components/cobe/common"
import { AdminPill, DocBlocks } from "@/components/cobe/doc-markdown"
import { Pending } from "@/components/cobe/query-state"
import { type Block, type SearchHit, highlightParts, parseMarkdown, searchSections, sectionTexts } from "@/lib/docs-markdown"
import { type DocChapter, docPath, docsLang, sectionDomId, useDocs } from "@/lib/docs"
import { cn } from "@/lib/utils"

/** "Dokumentation": the handbook – chapters in a sidebar (a select on small screens), search across all of them, deep
 * links /docs/<chapter>#<section>. What a reader may not see never reaches the browser (backend/app/docs.py). */
export function DocsPage() {
  const { t, i18n } = useTranslation()
  const { chapter: chapterId } = useParams()
  const { hash } = useLocation()
  const q = useDocs(docsLang(i18n.language))
  const [query, setQuery] = useState("")

  const parsed = useMemo(() => {
    const live = q.data?.live ?? {}
    return (q.data?.chapters ?? []).map((c) => {
      const blocks = parseMarkdown(c.markdown)
      return { chapter: c, blocks, texts: sectionTexts(blocks, live) }
    })
  }, [q.data])
  const hits = useMemo(
    () =>
      query.trim().length >= 2
        ? searchSections(
            parsed.map((p) => ({ id: p.chapter.id, title: p.chapter.title, sections: p.texts })),
            query,
          )
        : [],
    [parsed, query],
  )
  const index = parsed.findIndex((p) => p.chapter.id === chapterId)

  // a deep link (#section) or a click in the sidebar: to that heading once the chapter is drawn; a new chapter: to the top
  useEffect(() => {
    if (index < 0 || query.trim()) return
    const id = setTimeout(() => {
      const el = hash ? document.getElementById(sectionDomId(decodeURIComponent(hash.slice(1)))) : null
      if (el) el.scrollIntoView({ block: "start" })
      else if (!hash) window.scrollTo({ top: 0 })
    }, 0)
    return () => clearTimeout(id)
  }, [hash, index, query])

  if (!q.data) return <Pending error={q.error} onRetry={() => void q.refetch()} />
  if (parsed.length === 0) return <EmptyState icon={BookOpen20Regular} title={t("docs.empty")} text={t("docs.emptyText")} />
  if (!chapterId) return <Navigate to={`${docPath(parsed[0].chapter.id)}${hash}`} replace />
  const current = index >= 0 ? parsed[index] : null

  return (
    <div className="mx-auto w-full max-w-6xl">
      <PageHeader title={t("docs.title")} description={t("docs.description")}>
        <SearchBox value={query} onChange={setQuery} />
      </PageHeader>
      <div className="grid gap-8 lg:grid-cols-[240px_minmax(0,1fr)]">
        <ChapterNav chapters={parsed.map((p) => p.chapter)} active={current?.chapter.id} hash={hash} />
        <div className="min-w-0">
          {query.trim() ? (
            <Results hits={hits} query={query} chapters={parsed.map((p) => p.chapter)} onOpen={() => setQuery("")} />
          ) : current ? (
            <>
              <MobileNav chapters={parsed.map((p) => p.chapter)} current={current.chapter} />
              <Chapter
                chapter={current.chapter}
                blocks={current.blocks}
                number={index + 1}
                live={q.data.live}
                prev={parsed[index - 1]?.chapter}
                next={parsed[index + 1]?.chapter}
                fallback={docsLang(i18n.language) !== current.chapter.lang}
              />
            </>
          ) : (
            <EmptyState
              icon={DocumentQuestionMark20Regular}
              title={t("docs.notFound")}
              text={t("docs.notFoundText")}
              action={
                <Link to={docPath(parsed[0].chapter.id)} className="text-sm font-medium text-primary hover:underline">
                  {t("docs.toOverview")}
                </Link>
              }
            />
          )}
        </div>
      </div>
    </div>
  )
}

function SearchBox({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation()
  return (
    <div className="relative w-full max-w-md">
      <Search16Regular className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
      <Input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => e.key === "Escape" && value && (e.preventDefault(), onChange(""))}
        maxLength={100}
        placeholder={t("docs.searchPlaceholder")}
        aria-label={t("docs.search")}
        className="h-8 pr-9 pl-8 [&::-webkit-search-cancel-button]:hidden"
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange("")}
          aria-label={t("docs.clearSearch")}
          title={t("docs.clearSearch")}
          className="absolute top-1/2 right-1.5 -translate-y-1/2 rounded p-1 text-muted-foreground hover:bg-hover hover:text-foreground outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
        >
          <Dismiss16Regular className="size-3.5" />
        </button>
      )}
    </div>
  )
}

/** The chapters (lg and up): the open one lists its sections. */
function ChapterNav({ chapters, active, hash }: { chapters: DocChapter[]; active?: string; hash: string }) {
  const { t } = useTranslation()
  return (
    <nav aria-label={t("docs.chapters")} className="hidden lg:sticky lg:top-20 lg:block lg:max-h-[calc(100svh-6rem)] lg:self-start lg:overflow-y-auto lg:pr-1">
      <p className="flex h-8 items-center px-2 text-xs font-semibold text-muted-foreground">{t("docs.chapters")}</p>
      <ol className="space-y-0.5">
        {chapters.map((c, i) => {
          const open = c.id === active
          return (
            <li key={c.id}>
              <Link
                to={docPath(c.id)}
                aria-current={open && !hash ? "page" : undefined}
                className={cn(
                  "relative flex min-h-9 items-center gap-2 rounded-md px-2 py-1.5 text-sm text-foreground hover:bg-hover focus-visible:-outline-offset-2 active:bg-pressed outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring",
                  // the open chapter: a blue bar on the left, as in the settings list
                  "before:absolute before:inset-y-[9px] before:left-0 before:w-[3px] before:rounded-full",
                  open && "bg-selected font-semibold before:bg-primary",
                )}
              >
                <span className="w-4 shrink-0 text-right text-xs font-normal text-muted-foreground tabular-nums">{i + 1}</span>
                <span className="min-w-0 flex-1">{c.title}</span>
                {c.audience === "admin" && <AdminMark />}
              </Link>
              {open && (
                <ul className="my-1 ml-[1.15rem] space-y-0.5 border-l pl-2">
                  {c.sections
                    .filter((s) => s.level === 2)
                    .map((s) => (
                      <li key={s.id}>
                        <Link
                          to={docPath(c.id, s.id)}
                          aria-current={hash === `#${s.id}` ? "location" : undefined}
                          className={cn(
                            "flex items-center gap-1.5 rounded-md px-2 py-1 text-[13px] hover:bg-hover hover:text-foreground focus-visible:-outline-offset-2 outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring",
                            hash === `#${s.id}` ? "font-semibold text-foreground" : "text-muted-foreground",
                          )}
                        >
                          <span className="min-w-0 flex-1">{s.title}</span>
                          {s.admin && <AdminMark />}
                        </Link>
                      </li>
                    ))}
                </ul>
              )}
            </li>
          )
        })}
      </ol>
    </nav>
  )
}

/** A small shield: only admins get this chapter/section (shown to admins – readers never receive it). */
function AdminMark() {
  const { t } = useTranslation()
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <ShieldCheckmark16Regular className="size-3.5 shrink-0 text-muted-foreground" aria-label={t("docs.adminOnly")} />
      </TooltipTrigger>
      <TooltipContent>{t("docs.adminOnly")}</TooltipContent>
    </Tooltip>
  )
}

/** Below lg: the chapter and the section as two selects (popper – they open below, docs/UX.md). */
function MobileNav({ chapters, current }: { chapters: DocChapter[]; current: DocChapter }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { hash } = useLocation()
  const START = "__start"
  return (
    <div className="mb-4 grid gap-2 sm:grid-cols-2 lg:hidden">
      <Select value={current.id} onValueChange={(v) => navigate(docPath(v))}>
        <SelectTrigger className="w-full" aria-label={t("docs.chapter")}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper">
          {chapters.map((c, i) => (
            <SelectItem key={c.id} value={c.id}>
              {i + 1}. {c.title}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {current.sections.length > 0 && (
        <Select value={hash ? hash.slice(1) : START} onValueChange={(v) => navigate(v === START ? docPath(current.id) : docPath(current.id, v))}>
          <SelectTrigger className="w-full" aria-label={t("docs.jumpTo")}>
            <SelectValue placeholder={t("docs.jumpTo")} />
          </SelectTrigger>
          <SelectContent position="popper" className="max-h-80">
            <SelectItem value={START}>{t("docs.chapterStart")}</SelectItem>
            {current.sections.map((s) => (
              <SelectItem key={s.id} value={s.id} className={s.level === 3 ? "pl-6 text-muted-foreground" : undefined}>
                {s.title}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
    </div>
  )
}

function Chapter({
  chapter,
  blocks,
  number,
  live,
  prev,
  next,
  fallback,
}: {
  chapter: DocChapter
  blocks: Block[]
  number: number
  live: Record<string, string>
  prev?: DocChapter
  next?: DocChapter
  fallback: boolean
}) {
  const { t } = useTranslation()
  return (
    <article aria-labelledby="doc-chapter-title" className={cn(CARD, "min-w-0 px-4 py-5 sm:px-8 sm:py-7")} data-testid="doc-chapter">
      <header className="mb-6 space-y-1.5 border-b pb-5">
        <p className="text-[13px] text-muted-foreground">
          {t("docs.chapter")} {number}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <h2 id="doc-chapter-title" className="text-xl leading-7 font-semibold">
            {chapter.title}
          </h2>
          {chapter.audience === "admin" && <AdminPill />}
        </div>
        {chapter.summary && <p className="text-sm text-muted-foreground">{chapter.summary}</p>}
        {fallback && <p className="text-xs text-muted-foreground">{t("docs.fallback")}</p>}
      </header>
      <DocBlocks blocks={blocks} chapter={chapter.id} live={live} />
      <nav aria-label={t("docs.chapters")} className="mt-8 grid gap-3 border-t pt-5 sm:grid-cols-2">
        {prev ? <PrevNext chapter={prev} dir="prev" /> : <span />}
        {next && <PrevNext chapter={next} dir="next" />}
      </nav>
    </article>
  )
}

function PrevNext({ chapter, dir }: { chapter: DocChapter; dir: "prev" | "next" }) {
  const { t } = useTranslation()
  const Icon = dir === "prev" ? ChevronLeft20Regular : ChevronRight20Regular
  return (
    <Link
      to={docPath(chapter.id)}
      className={cn(
        "flex items-center gap-2 rounded-md border p-3 text-sm hover:bg-hover active:bg-pressed outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring",
        dir === "next" && "justify-end text-right sm:col-start-2",
      )}
    >
      {dir === "prev" && <Icon className="size-4 shrink-0 text-muted-foreground" />}
      <span className="min-w-0">
        <span className="block text-xs text-muted-foreground">{t(dir === "prev" ? "docs.prev" : "docs.next")}</span>
        <span className="block font-semibold text-primary">{chapter.title}</span>
      </span>
      {dir === "next" && <Icon className="size-4 shrink-0 text-muted-foreground" />}
    </Link>
  )
}

function Results({ hits, query, chapters, onOpen }: { hits: SearchHit[]; query: string; chapters: DocChapter[]; onOpen: () => void }) {
  const { t } = useTranslation()
  if (query.trim().length < 2) return <p className="text-sm text-muted-foreground">{t("docs.searchShort")}</p>
  if (hits.length === 0) return <EmptyState icon={SearchInfo20Regular} title={t("docs.noResults")} text={t("docs.noResultsText")} />
  const titleOf = (id: string) => chapters.find((c) => c.id === id)?.title ?? id
  return (
    <section aria-label={t("docs.search")}>
      <p className="mb-2 text-[13px] text-muted-foreground" role="status">
        {t("docs.results", { count: hits.length })}
      </p>
      <ul className={cn(CARD, "divide-y overflow-hidden")} data-testid="doc-results">
        {hits.map((h) => (
          <li key={`${h.chapter}#${h.section}`}>
            <Link
              to={docPath(h.chapter, h.section || undefined)}
              onClick={onOpen}
              className="block px-4 py-3 hover:bg-row-hover focus-visible:-outline-offset-2 outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
            >
              <span className="block text-xs text-muted-foreground">{titleOf(h.chapter)}</span>
              <span className="block text-sm font-semibold text-primary">
                <Marked text={h.title} query={query} />
              </span>
              {h.snippet && (
                <span className="mt-1 block text-xs leading-relaxed break-words text-muted-foreground">
                  <Marked text={h.snippet} query={query} />
                </span>
              )}
            </Link>
          </li>
        ))}
      </ul>
    </section>
  )
}

/** The search words highlighted – as React text in <mark>, never as markup. */
function Marked({ text, query }: { text: string; query: string }) {
  return (
    <>
      {highlightParts(text, query).map((p, i) =>
        p.hit ? (
          <mark key={i} className="bg-transparent font-semibold text-inherit underline decoration-1 underline-offset-2">
            {p.text}
          </mark>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </>
  )
}
