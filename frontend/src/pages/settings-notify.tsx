import { useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"
import { useSearchParams } from "react-router"
import { type QueryClient, useQueryClient } from "@tanstack/react-query"
import { Add16Regular } from "@fluentui/react-icons/headless/svg/add"
import { AlertOn16Regular, AlertOn20Regular } from "@fluentui/react-icons/headless/svg/alert-on"
import { Delete16Regular } from "@fluentui/react-icons/headless/svg/delete"
import { Edit16Regular } from "@fluentui/react-icons/headless/svg/edit"
import { Live16Regular, Live20Regular } from "@fluentui/react-icons/headless/svg/live"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { Warning16Regular } from "@fluentui/react-icons/headless/svg/warning"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Tone } from "@/components/cobe/badges"
import { confirmAction } from "@/components/cobe/confirm"
import { EmptyState, Group, MessageBar, Note, Section } from "@/components/cobe/common"
import { HelpLink } from "@/components/cobe/doc-markdown"
import { Explained } from "@/components/cobe/explained"
import { EnableCard, Field, LockedFields, ToggleRow } from "@/components/cobe/form"
import { ChipInput } from "@/components/cobe/chip-input"
import { MultiSelect } from "@/components/cobe/multi-select"
import { api } from "@/lib/api"
import { type NotifyChannel, type NotifyRule, RULE_KINDS, type RuleIn, type RuleKind, useChannels, useRules, useSmtp } from "@/lib/admin-api"
import { channelProblem, errorCategoryText, mailServerMissing, uiLang } from "@/lib/channels"
import { type ShowOutcome, TRACK_MS, currentSystem, desktopSecure, desktopSupported, showStory, useLastRound, useNotificationPermission, waitForShown } from "@/lib/desktop"
import { type PushBlock, type PushInfo, disablePush, enablePush, pushActiveHere, pushAvailability, pushHere, pushHost, testPush } from "@/lib/push"
import { useAuth } from "@/lib/auth"
import { useTeams, useTeamsSettings } from "@/lib/teams-api"
import { errorText, isStale } from "@/lib/errors"
import { cn } from "@/lib/utils"
import { confirmDiscard } from "@/lib/unsaved"
import { NEWS_SEVERITIES, NEWS_TOPICS, type DesktopPrefs, type NewsSeverity, type NewsTopic, useAdminNews, useDesktopPrefs, useNewsSources } from "@/lib/news-api"
import { ChannelIcon, ChannelsPane } from "@/pages/settings-channels"
import { DeliveryLogPane } from "@/pages/settings-delivery-log"
import { DryRunPanel } from "@/pages/settings-dry-run"
import { Loading, SaveBar, SettingsCard, SheetActions, SheetBody, SheetLoading, StaleNotice } from "@/pages/settings-shared"
import { type RuleSystem, SEVERITY_KINDS, SYSTEM_KINDS, applicable, offSources, ruleSummary, useCatalogVendors } from "@/lib/rule-filters"
import { SystemsPicker } from "@/components/cobe/systems-picker"

function SeverityPicker({ value, onChange }: { value: NewsSeverity[]; onChange: (v: NewsSeverity[]) => void }) {
  const { t } = useTranslation()
  return (
    <MultiSelect
      variant="field"
      label={t("notify.allSeverities")}
      options={NEWS_SEVERITIES.map((x) => ({ value: x, label: t(`news.sev.${x}`) }))}
      value={value}
      onChange={(v) => onChange(NEWS_SEVERITIES.filter((x) => v.includes(x)))}
      searchable={false}
    />
  )
}

/** Topics of a story (OR) – none chosen: every story, whatever its topics. Each with its explanation. */
function TopicPicker({ value, onChange }: { value: NewsTopic[]; onChange: (v: NewsTopic[]) => void }) {
  const { t } = useTranslation()
  return (
    <MultiSelect
      variant="field"
      label={t("notify.allTopics")}
      options={NEWS_TOPICS.map((x) => ({ value: x, label: t(`news.topic.${x}`), description: t(`news.topicHint.${x}`) }))}
      value={value}
      onChange={(v) => onChange(NEWS_TOPICS.filter((x) => v.includes(x)))}
      searchable={false}
      contentClassName="w-80"
    />
  )
}

/** Sources to choose – a switched-off one marked "(aus)": it brings nothing while it is off. */
function SourcePicker({ value, onChange, options }: { value: string[]; onChange: (v: string[]) => void; options: { id: string; name: string; enabled?: boolean }[] }) {
  const { t } = useTranslation()
  return (
    <MultiSelect
      variant="field"
      label={t("notify.allSources")}
      options={options.map((s) => ({ value: s.id, label: s.enabled === false ? t("notify.sourceOff", { name: s.name }) : s.name }))}
      value={value.filter((id) => options.some((s) => s.id === id))}
      onChange={onChange}
    />
  )
}

// ---------------------------------------------------------------- channels | rules

/** Settings → Channels & rules: where to (channels) and what (rules) – sub-tabs, `?tab=rules`. */
export function NotifySettings() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const asked = params.get("tab")
  const tab = asked === "rules" || asked === "log" ? asked : "channels"
  const switchTab = async (v: string) => {
    if (await confirmDiscard()) setParams(v === "channels" ? {} : { tab: v }, { replace: true })
  }
  return (
    <Tabs value={tab} onValueChange={(v) => void switchTab(v)} className="gap-6">
      <TabsList>
        <TabsTrigger value="channels">{t("settings.tab.channels")}</TabsTrigger>
        <TabsTrigger value="rules">{t("settings.tab.rules")}</TabsTrigger>
        <TabsTrigger value="log">{t("dlog.title")}</TabsTrigger>
      </TabsList>
      <TabsContent value="channels">
        <ChannelsPane />
      </TabsContent>
      <TabsContent value="rules">
        <RulesPane onChannels={() => void switchTab("channels")} />
      </TabsContent>
      <TabsContent value="log">
        <DeliveryLogPane />
      </TabsContent>
    </Tabs>
  )
}

// ---------------------------------------------------------------- rules

const toBody = (r: NotifyRule, patch: Partial<RuleIn> = {}): RuleIn => ({
  name: r.name,
  enabled: r.enabled,
  channels: r.channels,
  severities: r.severities,
  sources: r.sources,
  topics: r.topics ?? [],
  lang: r.lang,
  kinds: r.kinds,
  teams: r.teams ?? [],
  systems: r.systems ?? [],
  keywords: r.keywords ?? [],
  exclude: r.exclude ?? [],
  older_exploited: r.older_exploited !== false,
  ...patch,
})

const refreshNotify = (qc: QueryClient) => {
  void qc.invalidateQueries({ queryKey: ["admin", "rules"] })
  void qc.invalidateQueries({ queryKey: ["admin", "channels"] })
}

/** The rules: the list, or one rule in the editor (list ↔ editor in the same tab). `?tab=rules&rule=<id>` (the
 *  notification mail's "Regel bearbeiten") opens that rule in the editor. */
function RulesPane({ onChannels }: { onChannels: () => void }) {
  const qc = useQueryClient()
  const rules = useRules().data
  // the editor's form is built once, from the rule and the channels that exist: opened by a link, it waits for them –
  // else the rule would show none of its channels, and saving would be refused or take them away
  const channels = useChannels()
  const sources = useAdminNews()
  const [params, setParams] = useSearchParams()
  // the rule being edited by id (its stored state from the list); `key`: a fresh form after "load the current state"
  const [editing, setEditing] = useState<{ id: string | "new"; key: number } | null>(() => {
    // a link opens a stored rule only – never a blank editor ("rule=new")
    const asked = params.get("rule")
    return asked && asked !== "new" ? { id: asked, key: 0 } : null
  })
  const done = () => setEditing(null)
  // back at the list (closed, or the link named an unknown rule): the link's id leaves the address – in an effect, the
  // router's state is not set while rendering
  useEffect(() => {
    if (!editing && params.has("rule")) setParams({ tab: "rules" }, { replace: true })
  }, [editing, params, setParams])
  const rule = editing && editing.id !== "new" ? (rules?.find((r) => r.id === editing.id) ?? null) : null
  // removed by another admin meanwhile, or a link to an unknown rule: back to the list (and the link's id out of the address)
  if (editing && editing.id !== "new" && rules && !rule) done()
  if (editing) {
    if (editing.id !== "new" && !rule) return <Loading />
    if (!channels.data || !sources.data) return <Loading error={channels.error ?? sources.error} onRetry={() => void (channels.refetch(), sources.refetch())} />
    return (
      <RuleEditor
        key={editing.key}
        rule={rule}
        onDone={done}
        onChannels={onChannels}
        onStale={() => refreshNotify(qc)}
        onReload={() =>
          // the form is rebuilt from the list: first the list as it is stored now (not the cached state that was refused)
          void qc.refetchQueries({ queryKey: ["admin", "rules"] }).then(() => setEditing((e) => e && { ...e, key: e.key + 1 }))
        }
      />
    )
  }
  return <RuleList onEdit={(r) => setEditing({ id: r === "new" ? "new" : r.id, key: 0 })} onChannels={onChannels} />
}

/** A channel of a rule: icon and name – in warning colour while it cannot send (no mail server) or its last send failed. */
function ChannelChip({ c }: { c: NotifyChannel }) {
  const { t } = useTranslation()
  const noServer = mailServerMissing(c, useSmtp().data)
  const problem = noServer ? t("channels.mailMissing") : channelProblem(t, c)
  return (
    <Tone color={problem ? "--warning" : "--muted-foreground"} title={problem ?? t(`notify.channel.${c.type}`)}>
      <ChannelIcon type={c.type} /> <bdi>{c.name}</bdi>
    </Tone>
  )
}

function RuleList({ onEdit, onChannels }: { onEdit: (r: NotifyRule | "new") => void; onChannels: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const q = useRules()
  const ch = useChannels()
  const sources = useAdminNews().data?.sources ?? []
  const teamList = useTeams().data ?? []
  const ruleTeams = (r: NotifyRule) => (r.teams ?? []).map((id) => teamList.find((x) => x.id === id)?.name ?? "?")
  const vendors = useCatalogVendors()
  // a switch being saved stays disabled until the list holds the rule's new version – a second click before that
  // would be sent with the old version and refused as "changed by someone else"
  const [pending, setPending] = useState<ReadonlySet<string>>(new Set())
  const toggle = async (r: NotifyRule, enabled: boolean) => {
    setPending((p) => new Set(p).add(r.id))
    try {
      await api.put(`/api/admin/notify/rules/${r.id}`, { ...toBody(r, { enabled }), version: r.version })
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      // the list as it is now (also after a refusal: another admin changed the rule meanwhile)
      await Promise.all([qc.refetchQueries({ queryKey: ["admin", "rules"] }), qc.invalidateQueries({ queryKey: ["admin", "channels"] })])
      setPending((p) => {
        const n = new Set(p)
        n.delete(r.id)
        return n
      })
    }
  }
  const remove = async (r: NotifyRule) => {
    if (!(await confirmAction({ title: t("notify.removeTitle"), text: t("notify.removeText", { name: r.name }), confirm: t("common.remove") }))) return
    try {
      await api.del(`/api/admin/notify/rules/${r.id}`)
      refreshNotify(qc)
    } catch (e) {
      toast.error(errorText(t, e))
    }
  }
  if (!q.data || !ch.data) return <Loading error={q.error ?? ch.error} onRetry={() => void (q.refetch(), ch.refetch())} />
  const channels = ch.data
  const none = channels.length === 0
  return (
    <Section
      title={t("settings.tab.rules")}
      description={t("notify.rulesHint")}
      actions={
        <>
          <HelpLink chapter="benachrichtigungen" section="regeln" topic={t("settings.tab.rules")} />
          <Button size="sm" disabled={none} title={none ? t("notify.channelFirstTitle") : undefined} onClick={() => onEdit("new")}>
            <Add16Regular /> {t("notify.newRule")}
          </Button>
        </>
      }
    >
      {none && (
        <div className="p-5">
          <EmptyState
            icon={Live20Regular}
            title={t("notify.channelFirstTitle")}
            text={t("notify.channelFirstText")}
            action={
              <Button size="sm" variant="outline" onClick={onChannels}>
                <Live16Regular /> {t("notify.toChannels")}
              </Button>
            }
          />
        </div>
      )}
      {q.data.length === 0 && !none ? (
        <div className="p-5">
          <EmptyState icon={AlertOn20Regular} title={t("notify.emptyTitle")} text={t("notify.emptyText")} />
        </div>
      ) : (
        q.data.length > 0 && (
          <ul className={none ? "divide-y border-t" : "divide-y"}>
            {q.data.map((r) => {
              const used = r.channels.map((id) => channels.find((c) => c.id === id)).filter((c): c is NotifyChannel => !!c)
              return (
                <li key={r.id} className="flex items-start gap-3 px-5 py-3">
                  <AlertOn20Regular className="mt-px size-5 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <p className="text-sm font-medium">
                      <bdi>{r.name}</bdi>
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {ruleSummary(t, r, { sourceName: (id) => sources.find((s) => s.id === id)?.name, teamNames: ruleTeams(r), vendors })}
                    </p>
                    <div className="flex flex-wrap gap-1">
                      {used.length ? used.map((c) => <ChannelChip key={c.id} c={c} />) : <Tone color="--warning">{t("notify.noChannel")}</Tone>}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button variant="ghost" size="icon-sm" aria-label={t("common.edit")} title={t("common.edit")} onClick={() => onEdit(r)}>
                      <Edit16Regular />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={t("common.remove")} title={t("common.remove")} onClick={() => void remove(r)}>
                      <Delete16Regular />
                    </Button>
                    <Switch
                      checked={r.enabled}
                      disabled={pending.has(r.id)}
                      onCheckedChange={(x) => void toggle(r, x)}
                      aria-label={t("notify.toggle", { name: r.name })}
                      className="ml-1"
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )
      )}
    </Section>
  )
}

function RuleEditor({
  rule,
  onDone,
  onChannels,
  onStale,
  onReload,
}: {
  rule: NotifyRule | null
  onDone: () => void
  onChannels: () => void
  /** the save was refused as stale: the list loads the current state */
  onStale: () => void
  /** a fresh form on the rule as it is stored now */
  onReload: () => void
}) {
  const { t, i18n } = useTranslation()
  const qc = useQueryClient()
  const sources = useAdminNews().data?.sources ?? []
  const channels = useChannels().data ?? []
  // a channel deleted in the meantime is no longer offered (nor kept)
  const [initial] = useState<RuleIn>(() =>
    rule
      ? toBody(rule, { channels: rule.channels.filter((id) => channels.some((c) => c.id === id)) })
      : {
          name: "",
          enabled: true,
          channels: channels.length === 1 ? [channels[0].id] : [],
          severities: ["critical", "high"],
          sources: [],
          topics: [],
          lang: uiLang(i18n.language),
          kinds: ["news"],
          teams: [],
          systems: [],
          keywords: [],
          exclude: [],
          older_exploited: true,
        },
  )
  const [v, setV] = useState<RuleIn>(initial)
  // the stored state this edit is made on – another admin's save in between makes the server refuse it (409 stale)
  const [version] = useState(rule?.version)
  const [stale, setStale] = useState(false)
  const [busy, setBusy] = useState(false)
  const teamsOn = !!useTeamsSettings().data?.enabled
  const teamList = useTeams().data ?? []
  const vendorKinds = v.kinds.some((k) => k === "vendor_vuln" || k === "vendor_version" || k === "vendor_change")
  const news = v.kinds.includes("news")
  const vendors = useCatalogVendors()
  const offChosen = offSources(v.sources, sources)
  const valid = v.name.trim().length >= 2 && v.channels.length > 0 && v.kinds.length > 0
  const kind = (k: RuleKind, on: boolean) => setV({ ...v, kinds: on ? RULE_KINDS.filter((x) => x === k || v.kinds.includes(x)) : v.kinds.filter((x) => x !== k) })
  const body = { ...v, name: v.name.trim() }
  const dirty = JSON.stringify(body) !== JSON.stringify(initial)
  const save = async () => {
    setBusy(true)
    // only what applies to the chosen kinds – what the form shows and the dry run tries; the form keeps the rest while
    // it is open (a kind switched off and on again brings its fields back as they were)
    const sent = applicable(body)
    try {
      if (rule) await api.put(`/api/admin/notify/rules/${rule.id}`, { ...sent, version })
      else await api.post("/api/admin/notify/rules", sent)
      toast.success(t("common.saved"))
      refreshNotify(qc)
      onDone()
    } catch (e) {
      toast.error(errorText(t, e))
      if (isStale(e)) {
        setStale(true)
        onStale()
      }
    } finally {
      setBusy(false)
    }
  }
  return (
    <SettingsCard title={rule ? t("notify.editTitle") : t("notify.newRule")} description={t("notify.rulesHint")}>
      <SheetBody>
        {stale && <StaleNotice onReload={onReload} />}
        <ToggleRow label={t("notify.enabled")} description={t("notify.enabledHint")} checked={v.enabled} onCheckedChange={(x) => setV({ ...v, enabled: x })} className="py-0" />
        <div className="grid gap-4 sm:grid-cols-[2fr_1fr]">
          <Field label={t("notify.name")}>
            <Input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder={t("notify.namePlaceholder")} maxLength={100} />
          </Field>
          <Field label={t("notify.lang")}>
            <Select value={v.lang} onValueChange={(x) => setV({ ...v, lang: x as "de" | "en" })}>
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent position="popper">
                <SelectItem value="de">Deutsch</SelectItem>
                <SelectItem value="en">English</SelectItem>
              </SelectContent>
            </Select>
          </Field>
        </div>
        <Field label={t("notify.channels")} hint={t("notify.channelsHint")}>
          <MultiSelect
            variant="field"
            label={t("notify.channelsPick")}
            options={channels.map((c) => ({ value: c.id, label: c.name, hint: t(`notify.channel.${c.type}`), icon: <ChannelIcon type={c.type} className="size-4" /> }))}
            value={v.channels}
            onChange={(x) => setV({ ...v, channels: x })}
            searchable={channels.length > 6}
          />
        </Field>
        <div className="-mt-2">
          <Button variant="link" size="xs" className="h-auto px-0" onClick={onChannels}>
            <Add16Regular /> {t("notify.newChannel")}
          </Button>
        </div>
        <Group title={t("notify.kinds")} rows={false}>
          <div className="divide-y border-y">
            {RULE_KINDS.map((k) => (
              <ToggleRow key={k} label={t(`notify.kind.${k}`)} description={t(`notify.kind.${k}Hint`)} checked={v.kinds.includes(k)} onCheckedChange={(x) => kind(k, x)} />
            ))}
          </div>
          {v.kinds.length === 0 && <p className="pt-1 text-xs text-destructive">{t("notify.kindsMissing")}</p>}
        </Group>
        <div className="grid gap-4 sm:grid-cols-2">
          {/* severities: for news, vulnerabilities and revised advisories – versions, EOL and source health have their own */}
          {v.kinds.some((k) => SEVERITY_KINDS.includes(k)) && (
            <Field
              label={t("notify.severities")}
              hint={t(v.kinds.includes("vendor_vuln") || v.kinds.includes("vendor_change") ? "notify.severitiesHintVendor" : "notify.severitiesHint")}
            >
              <SeverityPicker value={v.severities} onChange={(x) => setV({ ...v, severities: x })} />
            </Field>
          )}
          {news && (
            <Field label={t("notify.sources")} hint={t("notify.sourcesHint")}>
              <SourcePicker value={v.sources} onChange={(x) => setV({ ...v, sources: x })} options={sources} />
              {offChosen.off.length > 0 && (
                <p role={offChosen.onlyOff ? "alert" : undefined} className={cn("flex items-start gap-1.5 text-xs", offChosen.onlyOff ? "text-destructive" : "text-warning")}>
                  <Warning16Regular className="mt-0.5 size-3.5 shrink-0" />
                  {t(offChosen.onlyOff ? "notify.sourcesOnlyOff" : "notify.sourcesSomeOff", { count: offChosen.off.length })}
                </p>
              )}
            </Field>
          )}
          {news && (
            <Field label={<Explained label={t("notify.topics")} text={t("notify.topicsExplain")} />} hint={t("notify.topicsHint")} className="sm:col-span-2">
              <TopicPicker value={v.topics} onChange={(x) => setV({ ...v, topics: x })} />
            </Field>
          )}
          {v.kinds.some((k) => SYSTEM_KINDS.includes(k)) && (
            <Field
              label={<Explained label={t("notify.systems")} text={t("notify.systemsExplain")} />}
              hint={t(news ? "notify.systemsHint" : "notify.systemsHintVendor")}
              className="sm:col-span-2"
            >
              <SystemsPicker value={v.systems} onChange={(x) => setV({ ...v, systems: x })} vendors={vendors} />
            </Field>
          )}
          {news && (
            <Field label={t("notify.keywords")} hint={t("notify.keywordsHint")}>
              <ChipInput value={v.keywords} onChange={(x) => setV({ ...v, keywords: x })} placeholder={t("notify.keywordsPlaceholder")} />
            </Field>
          )}
          {news && (
            <Field label={t("notify.exclude")} hint={t("notify.excludeHint")}>
              <ChipInput value={v.exclude} onChange={(x) => setV({ ...v, exclude: x })} placeholder={t("notify.excludePlaceholder")} />
            </Field>
          )}
        </div>
        {news && (
          <ToggleRow
            label={t("notify.olderExploited")}
            description={t("notify.olderExploitedHint")}
            checked={v.older_exploited}
            onCheckedChange={(x) => setV({ ...v, older_exploited: x })}
            className="border-y"
          />
        )}
        {(teamsOn || v.teams.length > 0) && (
          <Field label={<Explained label={t("notify.teams")} text={t("notify.teamsExplain")} />} hint={t(vendorKinds ? "notify.teamsHint" : "notify.teamsHintNoVendor")}>
            <MultiSelect
              variant="field"
              label={t("notify.allTeams")}
              options={teamList.map((x) => ({ value: x.id, label: x.name }))}
              value={v.teams.filter((id) => teamList.some((x) => x.id === id))}
              onChange={(x) => setV({ ...v, teams: x })}
              searchable={teamList.length > 6}
            />
          </Field>
        )}
        <div className="space-y-1.5">
          <Note>{t(news && v.older_exploited ? "notify.onlyNewExploited" : "notify.onlyNew")}</Note>
          {vendorKinds && <Note>{t("notify.vendorOnce")}</Note>}
          {v.kinds.includes("vendor_change") && <Note>{t("notify.vendorChangeOnly")}</Note>}
          <Note>{t("notify.batching")}</Note>
        </div>
        <DryRunPanel rule={v} />
      </SheetBody>
      <SheetActions>
        <Button variant="ghost" onClick={() => void confirmDiscard().then((ok) => ok && onDone())}>
          {t("common.cancel")}
        </Button>
        <SaveBar busy={busy} dirty={dirty} disabled={!valid || stale} onSave={() => void save()} />
      </SheetActions>
    </SettingsCard>
  )
}

// ---------------------------------------------------------------- desktop (per person)

/** Desktop notifications of the signed-in person – in the admin settings and under "Mein Konto". */
export function DesktopPane() {
  const q = useDesktopPrefs()
  if (!q.data) return <SheetLoading error={q.error} onRetry={q.refetch} />
  return <DesktopForm key={JSON.stringify(q.data)} initial={q.data} />
}

/** A person's own choice of security stories – as a channel rule's: severities, sources, topics, systems or words (one
 *  is enough) and the words that keep a story away (app/concerns.py). The desktop notifications and "Security-Meldungen
 *  per E-Mail/Teams" (two columns of a grid). */
export interface NewsChoice {
  severities: NewsSeverity[]
  sources: string[]
  topics?: NewsTopic[]
  systems?: RuleSystem[]
  keywords?: string[]
  exclude?: string[]
}

export function NewsChoiceFields({
  value: v,
  onChange,
  laterHint = "desktop",
}: {
  value: NewsChoice
  onChange: (v: Partial<NewsChoice>) => void
  laterHint?: "desktop" | "personalNews"
}) {
  const { t } = useTranslation()
  const sources = useNewsSources().data ?? []
  const vendors = useCatalogVendors()
  return (
    <>
      <Field label={t("notify.severities")} hint={t("notify.severitiesHint")}>
        <SeverityPicker value={v.severities} onChange={(x) => onChange({ severities: x })} />
      </Field>
      <Field label={t("notify.sources")} hint={t("notify.sourcesHint")}>
        <SourcePicker value={v.sources} onChange={(x) => onChange({ sources: x })} options={sources} />
      </Field>
      <Field label={<Explained label={t("notify.topics")} text={t(`${laterHint}.topicsExplain`)} />} hint={t("desktop.topicsHint")} className="sm:col-span-2">
        <TopicPicker value={v.topics ?? []} onChange={(x) => onChange({ topics: x })} />
      </Field>
      {/* as a channel rule's (app/concerns.py): systems or words – one is enough – and the words that keep a story away */}
      <Field label={<Explained label={t("notify.systems")} text={t(`${laterHint}.systemsExplain`)} />} hint={t("desktop.systemsHint")} className="sm:col-span-2">
        <SystemsPicker value={v.systems ?? []} onChange={(x) => onChange({ systems: x })} vendors={vendors} />
      </Field>
      <Field label={t("notify.keywords")} hint={t("notify.keywordsHint")}>
        <ChipInput value={v.keywords ?? []} onChange={(x) => onChange({ keywords: x })} placeholder={t("notify.keywordsPlaceholder")} />
      </Field>
      <Field label={t("desktop.exclude")} hint={t(`${laterHint}.excludeHint`)}>
        <ChipInput value={v.exclude ?? []} onChange={(x) => onChange({ exclude: x })} placeholder={t("notify.excludePlaceholder")} />
      </Field>
    </>
  )
}

function DesktopForm({ initial }: { initial: DesktopPrefs }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [v, setV] = useState(initial)
  const perm = useNotificationPermission()
  const [busy, setBusy] = useState(false)
  const dirty = JSON.stringify(v) !== JSON.stringify(initial)
  const supported = desktopSupported() && desktopSecure()
  const [test, setTest] = useState<TestState | null>(null)
  const save = async (next = v) => {
    setBusy(true)
    try {
      await api.put("/api/me/desktop", next)
      toast.success(t("common.saved"))
      void qc.invalidateQueries({ queryKey: ["me", "desktop"] })
    } catch (e) {
      toast.error(errorText(t, e))
    } finally {
      setBusy(false)
    }
  }
  const enable = async (on: boolean) => {
    if (on && supported && Notification.permission === "default") await Notification.requestPermission()
    setV({ ...v, enabled: on })
  }
  return (
    <>
      <SheetBody>
        <EnableCard label={t("desktop.enabled")} description={t("desktop.enabledHint")} checked={v.enabled} onCheckedChange={(x) => void enable(x)} />
        {!supported && <MessageBar>{desktopSupported() ? t("desktop.insecure") : t("desktop.unsupported")}</MessageBar>}
        {supported && <DesktopStatus perm={perm} saved={initial.enabled} wanted={v.enabled} />}
        {test && <TestOutcome test={test} />}
        <LockedFields locked={!v.enabled} className="grid gap-4 sm:grid-cols-2">
          <NewsChoiceFields value={v} onChange={(x) => setV({ ...v, ...x })} />
        </LockedFields>
        <Note>{t("desktop.about")}</Note>
      </SheetBody>
      <SheetActions>
        <TestButton disabled={!supported || perm !== "granted"} onState={setTest} />
        <SaveBar busy={busy} dirty={dirty} onSave={() => void save()} />
      </SheetActions>
    </>
  )
}

const TEST_DELAY_S = 5

/** Seconds left, every quarter second – the button counts down. */
function countdown(seconds: number, onLeft: (s: number) => void) {
  const started = Date.now()
  return setInterval(() => onLeft(Math.max(0, seconds - Math.floor((Date.now() - started) / 1000))), 250)
}

/** The test's way and what came of it: waiting for the browser, shown, refused (with the reason) or no answer. */
type TestState = { via: "push" | "tab"; host?: string; outcome: ShowOutcome | "waiting" }

/**
 * A test notification after 5 s – time to switch to another tab or app and see it arrive in the background. It takes
 * the way the real ones take in this browser: push when push works here, else the tab. Then it says what became of it:
 * the service worker (push) or the notification itself (tab) reports shown or refused; nothing within 20 s is said too.
 */
function TestButton({ disabled, onState }: { disabled: boolean; onState: (s: TestState | null) => void }) {
  const { t } = useTranslation()
  const { user } = useAuth()
  const [left, setLeft] = useState(0)
  const stopRef = useRef<(() => void) | null>(null)
  useEffect(() => () => stopRef.current?.(), [])
  const start = () => {
    const viaPush = !!user && pushActiveHere(user.id)
    toast.info(t("desktop.testSoon", { s: TEST_DELAY_S }), { description: t(viaPush ? "desktop.testViaPush" : "desktop.testViaTab") })
    onState(null)
    setLeft(TEST_DELAY_S)
    const id = countdown(TEST_DELAY_S, setLeft)
    setTimeout(() => {
      clearInterval(id)
      setLeft(0)
      if (viaPush) void runPush()
      else {
        onState({ via: "tab", outcome: "waiting" })
        void showStory(
          { id: `test-${Date.now()}`, title: t("desktop.testTitle"), severity: "high", source: { id: "", key: "", name: "Cobe News", logo: false } },
          () => undefined,
          true,
        ).then((outcome) => onState({ via: "tab", outcome }))
      }
    }, TEST_DELAY_S * 1000)
  }
  const runPush = async () => {
    // listening before the server sends: the worker can answer within milliseconds; the 20 s count from the moment the
    // server handed the test to the push service (the request itself may take a while)
    const wait = waitForShown("test", 3 * TRACK_MS)
    stopRef.current = wait.stop
    let host: string | undefined
    try {
      host = await testPush()
    } catch (e) {
      wait.stop()
      onState(null)
      toast.error(t("desktop.testPushFailed"), { description: errorText(t, e) })
      return
    }
    onState({ via: "push", host, outcome: "waiting" })
    const timer = setTimeout(wait.stop, TRACK_MS)
    const outcome = await wait.done
    clearTimeout(timer)
    onState({ via: "push", host, outcome })
  }
  return (
    <Button variant="outline" disabled={disabled || left > 0} onClick={start}>
      <AlertOn16Regular /> {left > 0 ? t("desktop.testIn", { s: left }) : t("desktop.test")}
    </Button>
  )
}

/** What the test came to – with where to look when the browser handed it over but nothing appeared. */
function TestOutcome({ test }: { test: TestState }) {
  const { t } = useTranslation()
  const sys = currentSystem()
  const browser = sys.browser || t("desktop.result.theBrowser")
  const o = test.outcome
  // waiting: the spinner on the card's ground; shown: the green check; refused or no answer: a warning bar
  const kind = o === "waiting" ? "info" : o.ok === true ? "success" : "warning"
  return (
    <MessageBar role="status" kind={kind} icon={o === "waiting" ? <SpinnerIos16Regular aria-hidden className="mt-px size-4 shrink-0 animate-spin text-primary" /> : undefined}>
      {o === "waiting" ? (
        <p>{t(test.via === "push" ? "desktop.result.waitingPush" : "desktop.result.waitingTab")}</p>
      ) : o.ok === true ? (
        <>
          <p className="font-semibold">{t("desktop.result.shown", { browser })}</p>
          <p className="text-muted-foreground">
            {t("desktop.result.nothing")} {t(`desktop.result.hint.${sys.os}`, { browser })}
          </p>
        </>
      ) : o.ok === false ? (
        <>
          <p className="font-semibold">{t("desktop.result.refused", { error: o.error === "error" ? t("desktop.result.noReason") : o.error })}</p>
          <p className="text-muted-foreground">
            {t("desktop.denied")} {t(`desktop.result.hint.${sys.os}`, { browser })}
          </p>
        </>
      ) : test.via === "push" ? (
        <p>{t("desktop.result.timeoutPush", { s: TRACK_MS / 1000, host: test.host || t("desktop.result.pushService") })}</p>
      ) : (
        <p>{t("desktop.result.timeoutTab", { s: TRACK_MS / 1000 })}</p>
      )}
    </MessageBar>
  )
}

function StatusRow({ label, help, children }: { label: string; help: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1.5 py-2.5">
      <span className="text-sm font-medium">
        <Explained label={label} text={help} />
      </span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right">{children}</div>
    </div>
  )
}

/** What works in this browser right now: permission, the background tab, push with the tab closed. */
function DesktopStatus({ perm, saved, wanted }: { perm: NotificationPermission | "unsupported"; saved: boolean; wanted: boolean }) {
  const { t, i18n } = useTranslation()
  const { user } = useAuth()
  const last = useLastRound(user?.id)
  const [now, setNow] = useState(() => Date.now())
  const [push, setPush] = useState<{ loading: boolean; on: boolean; block?: PushBlock; detail?: string; error?: string | null; host?: string | null }>({
    loading: true,
    on: false,
  })
  const [pushBusy, setPushBusy] = useState(false)
  const uid = user?.id

  const refreshPush = useCallback(async () => {
    const av = await pushAvailability()
    if (!av.ok) return setPush({ loading: false, on: false, block: av.why, detail: av.detail })
    try {
      const info = await api.get<PushInfo>("/api/me/push")
      if (!info.enabled) return setPush({ loading: false, on: false, block: "server_off" })
      const { sub, state } = await pushHere()
      const on = !!sub && state.registered && !!uid && pushActiveHere(uid)
      // the stored error is "<category>[: detail]": shown as the category's text, never the raw code
      setPush({
        loading: false,
        on,
        error: on && state.ok === false && state.last_error ? errorCategoryText(t, state.last_error) : null,
        host: sub ? pushHost(sub.endpoint) : null,
      })
    } catch (e) {
      setPush({ loading: false, on: false, error: errorText(t, e) })
    }
  }, [t, uid])

  useEffect(() => {
    void Promise.resolve().then(refreshPush) // registers the service worker: asynchronous anyway
    const id = setInterval(() => setNow(Date.now()), 5_000) // "checked 20 s ago" stays current
    return () => clearInterval(id)
  }, [refreshPush])

  const togglePush = async (on: boolean) => {
    if (!uid) return
    setPushBusy(true)
    try {
      if (on) {
        const r = await enablePush(uid, i18n.language)
        if (!r.ok) toast.error(t(`desktop.pushBlock.${r.why}`, { detail: r.detail ?? "" }))
        else toast.success(t("desktop.pushOn"))
      } else {
        await disablePush(uid)
        toast.success(t("desktop.pushOff"))
      }
    } catch (e) {
      toast.error(t("desktop.pushFailed"), { description: errorText(t, e) })
    } finally {
      setPushBusy(false)
      await refreshPush()
    }
  }

  const ago = last ? Math.max(0, Math.round((Math.max(now, last.at) - last.at) / 1000)) : null
  const permPill =
    perm === "granted" ? (
      <Tone color="--success" dot>
        {t("desktop.perm.granted")}
      </Tone>
    ) : perm === "denied" ? (
      <Tone color="--warning" dot>
        {t("desktop.perm.denied")}
      </Tone>
    ) : (
      <Tone color="--muted-foreground" dot>
        {t("desktop.perm.default")}
      </Tone>
    )
  const tab = !saved ? (
    <Tone color="--muted-foreground" dot>
      {wanted ? t("desktop.tab.unsaved") : t("desktop.tab.off")}
    </Tone>
  ) : perm !== "granted" ? (
    <Tone color="--warning" dot>
      {t("desktop.tab.waiting")}
    </Tone>
  ) : last && !last.ok ? (
    <Tone color="--warning" dot>
      {t("desktop.tab.error")}
    </Tone>
  ) : (
    <Tone color="--success" dot>
      {t("desktop.tab.active")}
    </Tone>
  )
  return (
    <Group title={t("desktop.stateTitle")} rows={false}>
      <div className="divide-y border-y">
        <StatusRow label={t("desktop.perm.label")} help={t("desktop.perm.help")}>
          {permPill}
          {perm === "denied" && <span className="max-w-xs text-xs text-muted-foreground">{t("desktop.denied")}</span>}
          {perm === "default" && (
            <Button size="sm" variant="outline" onClick={() => void Notification.requestPermission()}>
              <AlertOn16Regular /> {t("desktop.askPermission")}
            </Button>
          )}
        </StatusRow>
        <StatusRow label={t("desktop.tab.label")} help={t("desktop.tab.help")}>
          {tab}
          {saved && perm === "granted" && ago !== null && <span className="text-xs text-muted-foreground">{t("desktop.tab.checked", { s: ago })}</span>}
        </StatusRow>
        <StatusRow label={t("desktop.push.label")} help={t("desktop.push.help")}>
          <div className="flex items-center gap-2">
            {push.loading ? (
              <SpinnerIos16Regular className="size-4 animate-spin text-muted-foreground" />
            ) : push.block ? (
              <Tone color="--muted-foreground" dot>
                {t("desktop.push.unavailable")}
              </Tone>
            ) : push.error ? (
              <Tone color="--warning" dot>
                {t("desktop.push.failing")}
              </Tone>
            ) : (
              <Tone color={push.on ? "--success" : "--muted-foreground"} dot>
                {push.on ? t("desktop.push.active") : t("desktop.push.off")}
              </Tone>
            )}
            <Switch
              aria-label={t("desktop.push.label")}
              checked={push.on}
              disabled={push.loading || pushBusy || !!push.block || !saved || perm === "denied"}
              onCheckedChange={(x) => void togglePush(x)}
            />
          </div>
          {push.block && (
            <span className="max-w-sm text-xs text-muted-foreground">
              {t(`desktop.pushBlock.${push.block}`, { detail: push.detail ?? "" })} {t("desktop.push.tabStillWorks")}
            </span>
          )}
          {!push.block && !push.loading && (
            <span className="max-w-sm text-xs text-muted-foreground">{push.host ? t("desktop.push.sub", { host: push.host }) : t("desktop.push.noSub")}</span>
          )}
          {!push.block && push.error && <span className="max-w-sm text-xs text-muted-foreground">{t("desktop.push.lastError", { error: push.error })}</span>}
          {!push.block && !saved && <span className="max-w-sm text-xs text-muted-foreground">{t("desktop.push.saveFirst")}</span>}
        </StatusRow>
      </div>
    </Group>
  )
}
