import { useState } from "react"
import { useTranslation } from "react-i18next"
import { useSearchParams } from "react-router"
import { useQueryClient } from "@tanstack/react-query"
import { Add16Regular } from "@fluentui/react-icons/headless/svg/add"
import { ArrowDownload16Regular } from "@fluentui/react-icons/headless/svg/arrow-download"
import { BookInformation20Regular } from "@fluentui/react-icons/headless/svg/book-information"
import { ChevronRight16Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { Copy16Regular } from "@fluentui/react-icons/headless/svg/copy"
import { Delete16Regular } from "@fluentui/react-icons/headless/svg/delete"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { Key16Regular, Key20Regular } from "@fluentui/react-icons/headless/svg/key"
import { LockClosed16Regular } from "@fluentui/react-icons/headless/svg/lock-closed"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet } from "@/components/ui/sheet"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Tag, Tone } from "@/components/cobe/badges"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { EmptyState } from "@/components/cobe/common"
import { Explained } from "@/components/cobe/explained"
import { confirmAction } from "@/components/cobe/confirm"
import { CodeBlock, HelpLink } from "@/components/cobe/doc-markdown"
import { Field, ToggleRow } from "@/components/cobe/form"
import { Term } from "@/components/cobe/glossary"
import { SubTabs } from "@/components/cobe/sub-tabs"
import { Ts } from "@/components/cobe/time"
import { api, saveBlob } from "@/lib/api"
import {
  type ApiOperation,
  type ApiToken,
  type OpenApiDoc,
  type SchemaField,
  type TokenList,
  type TokenMade,
  type TokenScope,
  codeSpans,
  curlExample,
  DEFAULT_EXPIRY,
  describeType,
  expiryChoices,
  fmtDefault,
  groupOperations,
  isEnded,
  isLive,
  mainResponse,
  OPENAPI_FILE,
  otherResponses,
  powershellExample,
  prometheusExample,
  PROMETHEUS_TOKEN_FILE,
  schemaFields,
  sortTokens,
  TOKEN_STATE_COLOR,
  TOKENS_KEY,
  useApiTokens,
  useOpenApi,
  validName,
} from "@/lib/api-tokens"
import { copyWithToast } from "@/lib/clipboard"
import { errorText } from "@/lib/errors"
import { withReauth } from "@/lib/reauth"
import { cn } from "@/lib/utils"
import { IntegrationSheetContent, Notice, SettingsCard, SheetActions, SheetBody, SheetLoading } from "@/pages/settings-shared"

type ApiTab = "tokens" | "reference"

/** Settings → API & Metriken (admins): read-only API tokens for scripts, a SIEM or Prometheus (app/api_tokens.py) | the
 *  reference of what a token reaches – the curated OpenAPI of /api/v1 and /metrics, drawn here as text (sub-tabs, `?tab=`). */
export function ApiSettings() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const tab: ApiTab = params.get("tab") === "reference" ? "reference" : "tokens"
  const parts = [
    { key: "tokens" as const, icon: Key20Regular, label: t("apiTokens.tab.tokens") },
    { key: "reference" as const, icon: BookInformation20Regular, label: t("apiTokens.tab.reference") },
  ]
  return (
    <>
      <SubTabs parts={parts} active={tab} to={(k) => (k === "tokens" ? "?" : `?tab=${k}`)} label={t("settings.nav.api")} />
      {tab === "reference" ? <ReferenceCard /> : <TokensCard />}
    </>
  )
}

// ---------------------------------------------------------------- tokens

/** A part with a tooltip: focusable, a visible outline on keyboard focus. */
const FOCUS_TIP = "inline-flex cursor-help rounded-sm outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-solid focus-visible:outline-ring"

/** A scope as a tag with its meaning on hover or focus. */
function ScopePill({ scope, plain = false }: { scope: string; plain?: boolean }) {
  const { t } = useTranslation()
  // inside a button (the folded operation): the meaning as a title, no second focus stop
  if (plain) return <Tag title={t(`apiTokens.scope.${scope}Hint`, { defaultValue: scope })}>{t(`apiTokens.scope.${scope}`, { defaultValue: scope })}</Tag>
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span tabIndex={0} className={FOCUS_TIP}>
          <Tag>{t(`apiTokens.scope.${scope}`, { defaultValue: scope })}</Tag>
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs leading-relaxed">{t(`apiTokens.scope.${scope}Hint`, { defaultValue: scope })}</TooltipContent>
    </Tooltip>
  )
}

function StatePill({ token }: { token: ApiToken }) {
  const { t } = useTranslation()
  const pill = (
    <Tone color={TOKEN_STATE_COLOR[token.state]} dot>
      {t(`apiTokens.state.${token.state}`)}
    </Tone>
  )
  if (token.state !== "orphaned") return pill
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span tabIndex={0} className={FOCUS_TIP}>
          {pill}
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs leading-relaxed">{t("apiTokens.state.orphanedHint")}</TooltipContent>
    </Tooltip>
  )
}

function TokensCard() {
  const { t } = useTranslation()
  const q = useApiTokens()
  const [open, setOpen] = useState(false)
  // every opening a fresh form: a token shown once is gone with the closed drawer
  const [session, setSession] = useState(0)
  return (
    <>
      <SettingsCard title={t("apiTokens.title")} description={t("apiTokens.desc")} actions={<HelpLink chapter="api" section="tokens" topic={t("apiTokens.title")} />}>
        {!q.data ? (
          <SheetLoading error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <TokensBody
            data={q.data}
            onCreate={() => {
              setSession((n) => n + 1)
              setOpen(true)
            }}
          />
        )}
      </SettingsCard>
      {q.data && (
        <Sheet open={open} onOpenChange={(o) => !o && setOpen(false)}>
          <IntegrationSheetContent icon={Key20Regular} title={t("apiTokens.create")} description={t("apiTokens.createDesc")} help={{ chapter: "api", section: "tokens" }}>
            <CreateTokenForm key={session} data={q.data} onClose={() => setOpen(false)} />
          </IntegrationSheetContent>
        </Sheet>
      )}
    </>
  )
}

function TokensBody({ data, onCreate }: { data: TokenList; onCreate: () => void }) {
  const { t } = useTranslation()
  const live = data.items.filter(isLive).length
  const full = live >= data.max_active
  return (
    <>
      <SheetBody>
        <section aria-labelledby="api-what" className="space-y-1.5 text-xs leading-relaxed text-muted-foreground">
          <h3 id="api-what" className="flex items-center gap-2 text-[13px] font-semibold text-foreground">
            <Info16Regular aria-hidden className="size-4 shrink-0 text-muted-foreground" /> {t("apiTokens.what")}
          </h3>
          <ul className="list-disc space-y-0.5 pl-10">
            <li>
              {t("apiTokens.what.use")} <Term k="prometheus">Prometheus</Term>.
            </li>
            <li>{t("apiTokens.what.readOnly")}</li>
            <li>
              {t("apiTokens.what.howBefore")} <Term k="bearer">{t("apiTokens.what.bearer")}</Term> {t("apiTokens.what.howAfter")}
            </li>
            <li>{t("apiTokens.what.once")}</li>
            <li>{t("apiTokens.what.owner")}</li>
          </ul>
        </section>
        {data.items.length === 0 ? (
          <EmptyState icon={Key20Regular} title={t("apiTokens.empty")} text={t("apiTokens.emptyText")} />
        ) : (
          <ul className="-mx-4 -mb-4 divide-y border-t">
            {sortTokens(data.items).map((tok) => (
              <TokenRow key={tok.id} token={tok} />
            ))}
          </ul>
        )}
      </SheetBody>
      <SheetActions>
        <span className="text-xs text-muted-foreground tabular">
          {full ? t("apiTokens.full", { max: data.max_active }) : t("apiTokens.count", { count: live, max: data.max_active })}
        </span>
        <Button onClick={onCreate} disabled={full}>
          <Add16Regular /> {t("apiTokens.create")}
        </Button>
      </SheetActions>
    </>
  )
}

function TokenRow({ token }: { token: ApiToken }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  const ended = isEnded(token)
  const revoke = async () => {
    const ok = await confirmAction({
      title: t("apiTokens.revokeAsk", { name: token.name }),
      text: t("apiTokens.revokeText", { prefix: token.prefix }),
      confirm: t("apiTokens.revoke"),
    })
    if (!ok) return
    setBusy(true)
    try {
      const r = await withReauth(() => api.post<TokenList>(`/api/admin/api-tokens/${encodeURIComponent(token.id)}/revoke`))
      qc.setQueryData(TOKENS_KEY, r)
      toast.success(t("apiTokens.revoked", { name: token.name }))
    } catch (e) {
      toast.error(errorText(t, e))
      void qc.invalidateQueries({ queryKey: TOKENS_KEY })
    } finally {
      setBusy(false)
    }
  }
  const by = token.created_by ? token.created_by.display_name || token.created_by.username : null
  return (
    <li className={cn("flex flex-wrap items-start gap-x-3 gap-y-1.5 py-2.5 pr-3 pl-4", ended && "opacity-60")}>
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium [overflow-wrap:anywhere]">{token.name}</span>
          <span className="font-mono text-xs text-muted-foreground" title={t("apiTokens.prefixHint")}>
            {token.prefix}…
          </span>
          {token.scopes.map((s) => (
            <ScopePill key={s} scope={s} />
          ))}
          <StatePill token={token} />
        </div>
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t("apiTokens.created")} <Ts at={token.created_at} />
          {by && <> {t("apiTokens.by", { name: by })}</>}
          {" · "}
          {token.revoked_at ? (
            <>
              {t("apiTokens.revokedAt")} <Ts at={token.revoked_at} />
            </>
          ) : token.expires_at ? (
            <>
              {token.state === "expired" ? t("apiTokens.expiredAt") : t("apiTokens.expires")} <Ts at={token.expires_at} />
            </>
          ) : (
            t("apiTokens.expiresNever")
          )}
          {token.expiry_added && !ended && (
            <>
              {" · "}
              <Explained label={t("apiTokens.expiryAdded")} text={t("apiTokens.expiryAddedHint")} />
            </>
          )}
          {" · "}
          {token.last_used_at ? (
            <>
              {t("apiTokens.lastUsed")} <Ts at={token.last_used_at} rel />
            </>
          ) : (
            t("apiTokens.neverUsed")
          )}
        </p>
      </div>
      {!ended && (
        <Button variant="ghost" size="sm" className="text-destructive" disabled={busy} onClick={() => void revoke()} aria-label={t("apiTokens.revokeName", { name: token.name })}>
          {busy ? <SpinnerIos16Regular className="animate-spin" /> : <Delete16Regular />} {t("apiTokens.revoke")}
        </Button>
      )}
    </li>
  )
}

function CreateTokenForm({ data, onClose }: { data: TokenList; onClose: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [scopes, setScopes] = useState<TokenScope[]>(["read"])
  const choices = expiryChoices(data.max_days)
  const [expiry, setExpiry] = useState(String(choices.includes(DEFAULT_EXPIRY) ? DEFAULT_EXPIRY : (choices.at(-1) ?? data.max_days)))
  const [busy, setBusy] = useState(false)
  // the new token: in this component's state only – gone once the drawer is closed
  const [made, setMade] = useState<TokenMade | null>(null)
  const nameOk = validName(name)
  const valid = nameOk && scopes.length > 0

  const toggle = (s: TokenScope, on: boolean) => setScopes((cur) => (on ? data.scopes.filter((x) => x === s || cur.includes(x)) : cur.filter((x) => x !== s)))

  const create = async () => {
    if (!valid) return
    setBusy(true)
    try {
      const body = { name: name.trim(), scopes, expires_days: Number(expiry) }
      const r = await withReauth(() => api.post<TokenMade>("/api/admin/api-tokens", body))
      setMade(r)
      toast.success(t("apiTokens.made", { name: r.item.name }))
      void qc.invalidateQueries({ queryKey: TOKENS_KEY })
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(false)
    }
  }

  if (made) return <MadeToken made={made} onClose={onClose} />

  return (
    <>
      <SheetBody>
        <form
          id="api-token-form"
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void create()
          }}
        >
          <Field label={t("apiTokens.name")} hint={t("apiTokens.nameHint")}>
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              autoFocus
              autoComplete="off"
              placeholder={t("apiTokens.namePlaceholder")}
              aria-invalid={name !== "" && !nameOk ? true : undefined}
              disabled={busy}
            />
          </Field>
          <div>
            <p className="text-[13px] font-medium">
              {t("apiTokens.scopes")} (<Term k="scope">Scopes</Term>)
            </p>
            <div className="divide-y">
              {data.scopes.map((s) => (
                <ToggleRow
                  key={s}
                  label={t(`apiTokens.scope.${s}`, { defaultValue: s })}
                  description={t(`apiTokens.scope.${s}Hint`, { defaultValue: s })}
                  checked={scopes.includes(s)}
                  onCheckedChange={(on) => toggle(s, on)}
                  disabled={busy}
                />
              ))}
            </div>
            {scopes.length === 0 ? (
              <p className="text-xs text-destructive" role="alert">
                {t("apiTokens.scopesNone")}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">{t("apiTokens.scopesHint")}</p>
            )}
          </div>
          <Field label={t("apiTokens.expiry")} hint={t("apiTokens.expiryHint")}>
            <Select value={expiry} onValueChange={setExpiry} disabled={busy}>
              <SelectTrigger className="w-full sm:max-w-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent position="popper">
                {choices.map((d) => (
                  <SelectItem key={d} value={String(d)}>
                    {t("apiTokens.expiry.days", { count: d })}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
        </form>
      </SheetBody>
      <SheetActions>
        <Button variant="outline" onClick={onClose} disabled={busy}>
          {t("common.cancel")}
        </Button>
        <Button type="submit" form="api-token-form" disabled={!valid || busy}>
          {busy ? <SpinnerIos16Regular className="animate-spin" /> : <Key16Regular />} {t("apiTokens.createButton")}
        </Button>
      </SheetActions>
    </>
  )
}

function MadeToken({ made, onClose }: { made: TokenMade; onClose: () => void }) {
  const { t } = useTranslation()
  const origin = window.location.origin
  const { token, item } = made
  return (
    <>
      <SheetBody>
        <div className="space-y-3" role="status">
          <Notice tone="warn">
            <span className="font-semibold">{t("apiTokens.onceTitle")}</span>
          </Notice>
          <Field label={t("apiTokens.token", { name: item.name })} hint={t("apiTokens.onceHint")}>
            <div className="flex gap-2">
              <Input value={token} readOnly onFocus={(e) => e.currentTarget.select()} className="font-mono text-xs" spellCheck={false} />
              <Button variant="outline" size="icon" onClick={() => void copyWithToast(token)} aria-label={t("apiTokens.copyToken")} title={t("apiTokens.copyToken")}>
                <Copy16Regular />
              </Button>
            </div>
          </Field>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          {item.scopes.map((s) => (
            <ScopePill key={s} scope={s} />
          ))}
          <span>·</span>
          {item.expires_at ? (
            <span>
              {t("apiTokens.expires")} <Ts at={item.expires_at} />
            </span>
          ) : (
            <span>{t("apiTokens.expiresNever")}</span>
          )}
        </div>
        {item.scopes.includes("read") && (
          <section aria-labelledby="api-try" className="space-y-2">
            <h3 id="api-try" className="text-sm font-semibold">
              {t("apiTokens.try")}
            </h3>
            <CodeBlock lang="bash" text={curlExample(origin, token)} />
            <CodeBlock lang="powershell" text={powershellExample(origin, token)} />
          </section>
        )}
        {item.scopes.includes("metrics") && (
          <section aria-labelledby="api-prom" className="space-y-2">
            <h3 id="api-prom" className="text-sm font-semibold">
              <Term k="prometheus">Prometheus</Term> (prometheus.yml)
            </h3>
            <p className="text-xs leading-relaxed text-muted-foreground">{t("apiTokens.promHint", { file: PROMETHEUS_TOKEN_FILE })}</p>
            <CodeBlock lang="yaml" text={prometheusExample(origin)} />
          </section>
        )}
      </SheetBody>
      <SheetActions>
        <span className="text-xs text-muted-foreground">{t("apiTokens.closeHint")}</span>
        <Button onClick={onClose}>{t("apiTokens.done")}</Button>
      </SheetActions>
    </>
  )
}

// ---------------------------------------------------------------- reference

function ReferenceCard() {
  const { t } = useTranslation()
  const q = useOpenApi()
  return (
    <SettingsCard title={t("apiRef.title")} description={t("apiRef.desc")} actions={<HelpLink chapter="api" section="endpunkte" topic={t("apiRef.title")} />}>
      {!q.data ? <SheetLoading error={q.error} onRetry={() => void q.refetch()} /> : <ReferenceBody doc={q.data} />}
    </SettingsCard>
  )
}

/** Text of the spec – `code` as code, everything else as text (never HTML). */
function SpecText({ text, className }: { text: string; className?: string }) {
  return (
    <span className={className}>
      {codeSpans(text).map((p, i) =>
        p.code ? (
          <code key={i} className="rounded-[3px] border bg-(--code-bg) px-1 font-mono text-[0.92em]">
            {p.text}
          </code>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </span>
  )
}

function ReferenceBody({ doc }: { doc: OpenApiDoc }) {
  const { t } = useTranslation()
  const groups = groupOperations(doc)
  const origin = window.location.origin
  const download = () => {
    saveBlob(new Blob([JSON.stringify(doc, null, 2)], { type: "application/json" }), OPENAPI_FILE)
    toast.success(t("apiRef.downloaded", { name: OPENAPI_FILE }))
  }
  return (
    <>
      <SheetBody>
        <div className="space-y-1.5 border-b pb-4 text-xs leading-relaxed text-muted-foreground">
          <h3 className="flex items-center gap-2 text-[13px] font-semibold text-foreground">
            <LockClosed16Regular aria-hidden className="size-4 shrink-0 text-muted-foreground" /> {t("apiRef.auth")}
          </h3>
          <p>
            <code className="rounded-[3px] border bg-(--code-bg) px-1.5 py-0.5 font-mono text-xs text-foreground">Authorization: Bearer cnt_…</code>
          </p>
          <p>
            {t("apiRef.authRules")} <Term k="openapi">{t("apiRef.openapiFile")}</Term> {t("apiRef.authFile")}
          </p>
          <p>
            {t("apiRef.base")} <code className="font-mono text-xs text-foreground">{origin}</code>
          </p>
        </div>
        {groups.map((g) => (
          <section key={g.tag} aria-labelledby={`api-tag-${g.tag}`} className="space-y-2">
            <h3 id={`api-tag-${g.tag}`} className="text-sm font-semibold">
              {g.tag}
            </h3>
            <div className="divide-y rounded-md border">
              {g.ops.map((o) => (
                <OperationItem key={`${o.method} ${o.path}`} doc={doc} o={o} />
              ))}
            </div>
          </section>
        ))}
      </SheetBody>
      <SheetActions>
        <span className="text-xs text-muted-foreground">{t("apiRef.version", { openapi: doc.openapi, version: doc.info?.version ?? "" })}</span>
        <Button variant="outline" onClick={download}>
          <ArrowDownload16Regular /> {t("apiRef.download")}
        </Button>
      </SheetActions>
    </>
  )
}

function OperationItem({ doc, o }: { doc: OpenApiDoc; o: ApiOperation }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const main = mainResponse(o.op)
  const others = otherResponses(o.op, main?.status)
  const body = main?.schema ? schemaFields(doc, main.schema) : null
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger asChild>
        <button
          type="button"
          className="flex w-full flex-wrap items-center gap-x-2.5 gap-y-1 px-3 py-2.5 text-left text-sm outline-none hover:bg-hover focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring"
        >
          <ChevronRight16Regular className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
          <Tag mono className="font-semibold">
            {o.method}
          </Tag>
          <span className="min-w-0 font-mono text-[12.5px] break-all">{o.path}</span>
          {/* a phone: the summary on a line of its own under the path, not squeezed beside it */}
          <span className="min-w-0 basis-full pl-6 text-xs text-muted-foreground sm:flex-1 sm:basis-0 sm:pl-0">{o.summary}</span>
          {o.scope && <ScopePill scope={o.scope} plain />}
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent>
        <div className="space-y-4 border-t px-3 py-3 text-xs">
          {o.description && (
            <p className="leading-relaxed whitespace-pre-line text-muted-foreground">
              <SpecText text={o.description} />
            </p>
          )}
          {o.scope && (
            <p className="text-muted-foreground">
              {t("apiRef.needs")} <ScopePill scope={o.scope} />
            </p>
          )}
          <div className="space-y-1.5">
            <h4 className="font-semibold">{t("apiRef.params")}</h4>
            {o.parameters.length === 0 ? <p className="text-muted-foreground">{t("apiRef.noParams")}</p> : <ParamTable o={o} />}
          </div>
          {main && (
            <div className="space-y-1.5">
              <h4 className="font-semibold">
                {t("apiRef.response", { status: main.status })}
                {main.mediaType && <span className="ml-1.5 font-mono font-normal text-muted-foreground">{main.mediaType}</span>}
                {body && <span className="ml-1.5 font-mono font-normal text-muted-foreground">{body.type}</span>}
              </h4>
              {main.description && main.description !== "Successful Response" && <p className="text-muted-foreground">{main.description}</p>}
              {body && body.fields.length > 0 && <FieldList fields={body.fields} />}
            </div>
          )}
          {others.length > 0 && (
            <div className="space-y-1">
              <h4 className="font-semibold">{t("apiRef.otherResponses")}</h4>
              <ul className="space-y-0.5 text-muted-foreground">
                {others.map((r) => (
                  <li key={r.code}>
                    <span className="font-mono text-foreground">{r.code}</span> {r.description && <>– {r.description}</>}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </CollapsibleContent>
    </Collapsible>
  )
}

function ParamTable({ o }: { o: ApiOperation }) {
  const { t } = useTranslation()
  return (
    <div className="rounded-md border">
      <Table className="min-w-[36rem] text-xs">
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="h-8 text-xs">{t("apiRef.col.name")}</TableHead>
            <TableHead className="h-8 text-xs">{t("apiRef.col.in")}</TableHead>
            <TableHead className="h-8 text-xs">{t("apiRef.col.type")}</TableHead>
            <TableHead className="h-8 text-xs">{t("apiRef.col.required")}</TableHead>
            <TableHead className="h-8 text-xs">{t("apiRef.col.description")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {o.parameters.map((p) => {
            const def = fmtDefault(p.schema?.default)
            const text = p.description ?? p.schema?.description ?? ""
            return (
              <TableRow key={`${p.in}:${p.name}`} className="align-top">
                <TableCell className="align-top font-mono">{p.name}</TableCell>
                <TableCell className="align-top">{t(`apiRef.in.${p.in}`, { defaultValue: p.in })}</TableCell>
                <TableCell className="align-top font-mono whitespace-normal [overflow-wrap:anywhere] text-muted-foreground">{describeType(p.schema)}</TableCell>
                <TableCell className="align-top">{p.required ? t("apiRef.yes") : "–"}</TableCell>
                <TableCell className="min-w-56 align-top whitespace-normal text-muted-foreground">
                  {text && <SpecText text={text} />}
                  {def && (
                    <span className="block">
                      {t("apiRef.default")} <code className="font-mono text-foreground">{def}</code>
                    </span>
                  )}
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </div>
  )
}

function FieldList({ fields, nested = false }: { fields: SchemaField[]; nested?: boolean }) {
  const { t } = useTranslation()
  return (
    <ul className={cn("space-y-1", nested ? "mt-1 border-l pl-3" : "rounded-md border p-2")}>
      {fields.map((f) => (
        <li key={f.name}>
          <span className="font-mono text-foreground">{f.name}</span>
          <span className="ml-1.5 font-mono [overflow-wrap:anywhere] text-muted-foreground">{f.type}</span>
          {f.required && <span className="ml-1.5 text-muted-foreground">· {t("apiRef.required")}</span>}
          {f.description && (
            <span className="block text-muted-foreground">
              <SpecText text={f.description} />
            </span>
          )}
          {f.children && f.children.length > 0 && <FieldList fields={f.children} nested />}
        </li>
      ))}
    </ul>
  )
}
