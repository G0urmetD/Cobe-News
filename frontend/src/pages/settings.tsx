import { useEffect } from "react"
import { useTranslation } from "react-i18next"
import { Link, Navigate, useLocation, useNavigate, useParams, useSearchParams } from "react-router"
import { Alert20Regular } from "@fluentui/react-icons/headless/svg/alert"
import { AlertOff20Regular } from "@fluentui/react-icons/headless/svg/alert-off"
import { AlertOn20Regular } from "@fluentui/react-icons/headless/svg/alert-on"
import { AppsAddIn20Regular } from "@fluentui/react-icons/headless/svg/apps-add-in"
import { BoxMultiple20Regular } from "@fluentui/react-icons/headless/svg/box-multiple"
import { CalendarLtr20Regular } from "@fluentui/react-icons/headless/svg/calendar-ltr"
import { DatabaseArrowDown20Regular } from "@fluentui/react-icons/headless/svg/database-arrow-down"
import { DocumentBulletList20Regular } from "@fluentui/react-icons/headless/svg/document-bullet-list"
import { Key20Regular } from "@fluentui/react-icons/headless/svg/key"
import { LockClosed20Regular } from "@fluentui/react-icons/headless/svg/lock-closed"
import { News20Regular } from "@fluentui/react-icons/headless/svg/news"
import { People20Regular } from "@fluentui/react-icons/headless/svg/people"
import { Person20Regular } from "@fluentui/react-icons/headless/svg/person"
import { PhoneDesktop20Regular } from "@fluentui/react-icons/headless/svg/phone-desktop"
import { PlugConnected20Regular } from "@fluentui/react-icons/headless/svg/plug-connected"
import { Select, SelectContent, SelectGroup, SelectItem, SelectLabel, SelectSeparator, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Pill } from "@/components/cobe/badges"
import { PageHeader } from "@/components/cobe/common"
import { SubTabs } from "@/components/cobe/sub-tabs"
import { HelpLink } from "@/components/cobe/doc-markdown"
import { pendingTotal, usePendingCounts } from "@/lib/admin-api"
import { useAuth } from "@/lib/auth"
import { deadCount, useSourceHealth } from "@/lib/source-health"
import { usePersonalNotify } from "@/lib/teams-api"
import { confirmDiscard } from "@/lib/unsaved"
import { cn } from "@/lib/utils"
import { ProfileSettings } from "@/pages/account"
import { ApiSettings } from "@/pages/settings-api"
import { AuditSettings } from "@/pages/settings-audit"
import { BackupSettings } from "@/pages/settings-backup"
import { IntegrationsSettings } from "@/pages/settings-health"
import { DesktopPane, NotifySettings } from "@/pages/settings-notify"
import { PersonalVendorCard } from "@/pages/settings-personal"
import { PersonalNewsCard } from "@/pages/settings-personal-news"
import { usePersonalNews } from "@/lib/personal-news"
import { CalendarCard } from "@/pages/settings-watch"
import { MutesCard } from "@/pages/settings-mutes"
import { SettingsCard } from "@/pages/settings-shared"
import { ApprovalPane, EntraPane, LdapPane, MappingsPane, PasskeysPane, SecondFactorPane, SessionsPane } from "@/pages/settings-signin"
import { TeamsSettingsPage } from "@/pages/settings-teams"
import { TlsPane } from "@/pages/settings-tls"
import { UsersPane } from "@/pages/settings-users"

type NavEntry = { key: string; icon: React.ElementType; admin?: boolean }

// The settings page: personal pages for everybody, the system ones grouped by what an admin is looking for
const PERSONAL: NavEntry[] = [
  { key: "profile", icon: Person20Regular },
  { key: "notifications", icon: Alert20Regular },
]
const GROUPS: { label: string; items: NavEntry[] }[] = [
  {
    label: "settings.group.organisation",
    items: [
      { key: "users", icon: People20Regular, admin: true },
      { key: "teams", icon: People20Regular, admin: true },
    ],
  },
  {
    label: "settings.group.access",
    items: [
      { key: "auth", icon: Key20Regular, admin: true },
      { key: "https", icon: LockClosed20Regular, admin: true },
      { key: "audit", icon: DocumentBulletList20Regular, admin: true },
    ],
  },
  {
    label: "settings.group.connections",
    items: [
      { key: "integrations", icon: AppsAddIn20Regular, admin: true },
      { key: "rules", icon: AlertOn20Regular, admin: true },
    ],
  },
  {
    label: "settings.group.operations",
    items: [
      { key: "backup", icon: DatabaseArrowDown20Regular, admin: true },
      { key: "api", icon: PlugConnected20Regular, admin: true },
    ],
  },
]
const SYSTEM = GROUPS.flatMap((g) => g.items)
const MAIL_SERVER_PAGES = ["mail", "smtp"]

export function SettingsPage() {
  const { t } = useTranslation()
  const { section } = useParams()
  const { hash } = useLocation()
  const { isAdmin } = useAuth()
  // dead sources: a number on "Integrationen" (the health page's own query – one request for both)
  const dead = deadCount(useSourceHealth(isAdmin).data)
  // accounts and raises to admin waiting for approval: a number on "Benutzer"
  const waiting = pendingTotal(usePendingCounts(isAdmin).data)
  // a part of a page (#news): scrolled to once it is drawn
  useEffect(() => {
    if (!hash) return
    const id = setTimeout(() => document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" }), 0)
    return () => clearTimeout(id)
  }, [hash, section])
  const allowed = (e: NavEntry) => !e.admin || isAdmin
  // "E-Mail-Versand" is part of Kanäle now (the status line above the channels): old links and bookmarks open its drawer
  if (section && MAIL_SERVER_PAGES.includes(section)) return <Navigate to={isAdmin ? "/settings/rules?smtp=1" : "/settings/profile"} replace />
  const active = section ?? (isAdmin ? SYSTEM[0].key : "profile")
  const entry = [...PERSONAL, ...SYSTEM].find((e) => e.key === active)
  if (!entry || !allowed(entry)) return <Navigate to="/settings/profile" replace />
  if (!section) return <Navigate to={`/settings/${active}`} replace />

  const content: Record<string, React.ReactNode> = {
    profile: <ProfileSettings />,
    notifications: <NotificationsPage />,
    users: <UsersSettings />,
    teams: <TeamsSettingsPage />,
    auth: (
      <>
        <SettingsCard
          title={t("settings.approval.title")}
          description={t("settings.approval.desc")}
          actions={<HelpLink chapter="anmeldung" section="freigabe" topic={t("settings.approval.title")} />}
        >
          <ApprovalPane />
        </SettingsCard>
        <SettingsCard
          title={t("settings.ldap.title")}
          description={t("settings.ldap.desc")}
          actions={<HelpLink chapter="anmeldung" section="ad-ldap" topic={t("settings.ldap.title")} />}
        >
          <LdapPane />
        </SettingsCard>
        <SettingsCard
          title={t("settings.entra.title")}
          description={t("settings.entra.desc")}
          actions={<HelpLink chapter="anmeldung" section="entra-app-registrierung" topic={t("settings.entra.title")} />}
        >
          <EntraPane />
        </SettingsCard>
        <SettingsCard
          title={t("settings.mfa.title")}
          description={t("settings.mfa.desc")}
          actions={<HelpLink chapter="anmeldung" section="zweiter-faktor-alle" topic={t("settings.mfa.title")} />}
        >
          <SecondFactorPane />
        </SettingsCard>
        <SettingsCard title={t("passkey.title")} description={t("signin.passkeys.desc")} actions={<HelpLink chapter="anmeldung" section="passkeys" topic={t("passkey.title")} />}>
          <PasskeysPane />
        </SettingsCard>
        <SettingsCard
          title={t("settings.tab.sessions")}
          description={t("settings.sessions.desc")}
          actions={<HelpLink chapter="anmeldung" section="sitzungen" topic={t("settings.tab.sessions")} />}
        >
          <SessionsPane />
        </SettingsCard>
      </>
    ),
    https: <TlsPane />,
    audit: <AuditSettings />,
    // the tiles of news and Vendor News | the sources' health (sub-tabs)
    integrations: <IntegrationsSettings />,
    rules: <NotifySettings />,
    backup: <BackupSettings />,
    api: <ApiSettings />,
  }

  const groups = [{ label: "settings.personal", items: PERSONAL }, ...GROUPS.map((g) => ({ label: g.label, items: g.items.filter(allowed) })).filter((g) => g.items.length > 0)]
  const badges = { integrations: dead, users: waiting }
  return (
    <>
      <PageHeader
        title={t("nav.settings")}
        description={t("settings.description")}
        crumbs={[{ label: "Cobe News", to: "/" }, { label: t("nav.settings"), to: "/settings" }, { label: t(`settings.nav.${active}`) }]}
      />
      <div className="grid gap-6 xl:grid-cols-[232px_minmax(0,1fr)]">
        {/* the sub-navigation: a list with a selection bar beside the pages (xl+: with the app navigation beside it, a
            narrower screen left the forms too little room), sticky and scrolling on its own when the screen is too short;
            below xl a dropdown of the sections by group that always shows the current one */}
        <nav
          className="max-xl:hidden xl:sticky xl:top-20 xl:-mr-2 xl:max-h-[calc(100svh-6rem)] xl:space-y-4 xl:self-start xl:overflow-y-auto xl:pr-2"
          aria-label={t("nav.settings")}
        >
          {groups.map((g) => (
            <NavGroup key={g.label} label={t(g.label)} items={g.items} active={active} badges={badges} badgeTitles={BADGE_TITLES} />
          ))}
        </nav>
        <SectionPicker groups={groups} active={active} badges={badges} />
        <div key={active} className={cn("min-w-0 animate-in space-y-6 duration-200 fade-in-0", active === "integrations" ? "max-w-[100rem]" : "max-w-5xl")}>
          {content[active]}
        </div>
      </div>
    </>
  )
}

/** the i18n key of each section badge's text (with {{count}}) */
const BADGE_TITLES: Record<string, string> = { integrations: "health.navBadge", users: "users.pendingBadge" }

/** Below xl: the settings sections as a dropdown, grouped like the list – the current one is always in view. */
function SectionPicker({ groups, active, badges }: { groups: { label: string; items: NavEntry[] }[]; active: string; badges: Record<string, number | null> }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <nav aria-label={t("nav.settings")} className="xl:hidden">
      <Select value={active} onValueChange={(key) => navigate(`/settings/${key}`)}>
        <SelectTrigger className="w-full sm:w-80" aria-label={t("settings.section")}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent position="popper" className="max-h-[min(70svh,var(--radix-select-content-available-height))]">
          {groups.map((g, i) => (
            <SelectGroup key={g.label}>
              {i > 0 && <SelectSeparator />}
              <SelectLabel className="font-semibold">{t(g.label)}</SelectLabel>
              {g.items.map(({ key, icon: Icon }) => (
                <SelectItem key={key} value={key}>
                  <Icon className="size-4 text-muted-foreground" />
                  {t(`settings.nav.${key}`)}
                  {!!badges[key] && (
                    <span className={cn("text-xs font-semibold tabular-nums", key === "users" ? "text-warning" : "text-sev-critical")}>
                      · {t(BADGE_TITLES[key] ?? "health.navBadge", { count: badges[key]! })}
                    </span>
                  )}
                </SelectItem>
              ))}
            </SelectGroup>
          ))}
        </SelectContent>
      </Select>
    </nav>
  )
}

function NavGroup({
  label,
  items,
  active,
  badges,
  badgeTitles,
}: {
  label: string
  items: NavEntry[]
  active: string
  badges?: Record<string, number | null>
  /** the i18n key of each badge's text (with {{count}}) */
  badgeTitles?: Record<string, string>
}) {
  const { t } = useTranslation()
  return (
    <div className="space-y-0.5">
      <p className="flex h-8 items-center px-2 text-xs font-semibold text-muted-foreground">{label}</p>
      {items.map(({ key, icon: Icon }) => (
        <Link
          key={key}
          to={`/settings/${key}`}
          aria-current={active === key ? "page" : undefined}
          className={cn(
            "relative flex h-9 shrink-0 items-center gap-2.5 rounded-md px-2 text-sm whitespace-nowrap text-foreground outline-none hover:bg-hover focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring active:bg-pressed",
            "[&>svg]:size-5 [&>svg]:shrink-0 [&>svg]:text-muted-foreground",
            // the selection: a blue bar on the left
            "before:absolute before:inset-y-[9px] before:left-0 before:w-[3px] before:rounded-full",
            active === key && "bg-selected font-semibold before:bg-primary [&>svg]:text-foreground",
          )}
        >
          <Icon />
          {t(`settings.nav.${key}`)}
          {!!badges?.[key] && (
            <Pill color={key === "users" ? "--warning" : "--sev-critical"} className="ml-auto px-1.5" title={t(badgeTitles?.[key] ?? "health.navBadge", { count: badges[key]! })}>
              <span className="tabular-nums" aria-hidden>
                {badges[key]}
              </span>
              <span className="sr-only">{t(badgeTitles?.[key] ?? "health.navBadge", { count: badges[key]! })}</span>
            </Pill>
          )}
        </Link>
      ))}
    </div>
  )
}

/** Users | role mapping – sub-tabs instead of two growing lists on top of each other. */
function UsersSettings() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const tab = params.get("tab") === "mapping" ? "mapping" : "users"
  const switchTab = async (v: string) => {
    if (await confirmDiscard()) setParams(v === "users" ? {} : { tab: v }, { replace: true })
  }
  return (
    <Tabs value={tab} onValueChange={(v) => void switchTab(v)} className="gap-6">
      <TabsList>
        <TabsTrigger value="users">{t("settings.tab.users")}</TabsTrigger>
        <TabsTrigger value="mapping">{t("settings.tab.mappings")}</TabsTrigger>
      </TabsList>
      <TabsContent value="users">
        <UsersPane />
      </TabsContent>
      <TabsContent value="mapping">
        <SettingsCard
          title={t("settings.tab.mappings")}
          description={t("signin.map.hint")}
          actions={<HelpLink chapter="anmeldung" section="gruppen-rollen" topic={t("settings.tab.mappings")} />}
        >
          <MappingsPane />
        </SettingsCard>
      </TabsContent>
    </Tabs>
  )
}

type NotifyTab = "desktop" | "news" | "vendor" | "calendar" | "mutes"

/** Settings → Benachrichtigungen (everybody): desktop notifications of this browser | the Vendor News of the own
 * products (only while Teams is on and the person is in a team or watches a CVE) | the calendar
 * address (sub-tabs, `?tab=`). */
function NotificationsPage() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const personal = usePersonalNotify().data
  // "Security-Meldungen" by e-mail / Teams: only while an admin allows it (app/personal_news.py)
  const personalNews = usePersonalNews().data
  // also while an admin has it off, as long as a way of the person's is still on – so it can be switched off
  const newsTab = !!personalNews && (personalNews.available || personalNews.email.on || personalNews.teams.on || !!personalNews.threema?.on)
  const asked = params.get("tab")
  const tab: NotifyTab = asked === "vendor" && personal?.available ? "vendor" : asked === "news" && newsTab ? "news" : asked === "calendar" || asked === "mutes" ? asked : "desktop"
  const parts = [
    { key: "desktop" as const, icon: PhoneDesktop20Regular, label: t("personal.tab.desktop") },
    ...(newsTab ? [{ key: "news" as const, icon: News20Regular, label: t("personalNews.tab") }] : []),
    ...(personal?.available ? [{ key: "vendor" as const, icon: BoxMultiple20Regular, label: t("personal.title") }] : []),
    { key: "calendar" as const, icon: CalendarLtr20Regular, label: t("cal.title") },
    { key: "mutes" as const, icon: AlertOff20Regular, label: t("reader.mutes.tab") },
  ]
  // the watched CVEs have their own page now – an older link (also in sent messages) goes there
  if (asked === "watch") return <Navigate to={`/watch${params.get("cve") ? `?cve=${encodeURIComponent(params.get("cve") ?? "")}` : ""}`} replace />
  return (
    <>
      <SubTabs parts={parts} active={tab} to={(k) => (k === "desktop" ? "?" : `?tab=${k}`)} label={t("settings.nav.notifications")} />
      {tab === "vendor" ? (
        <PersonalVendorCard />
      ) : tab === "news" ? (
        <PersonalNewsCard />
      ) : tab === "mutes" ? (
        <MutesCard />
      ) : tab === "calendar" ? (
        <CalendarCard />
      ) : (
        <SettingsCard
          title={t("settings.desktop.title")}
          description={t("settings.desktop.desc")}
          actions={<HelpLink chapter="benachrichtigungen" section="desktop" topic={t("settings.desktop.title")} />}
        >
          <DesktopPane />
        </SettingsCard>
      )}
    </>
  )
}
