import { useEffect } from "react"
import { Link, useLocation, useMatch, useNavigate } from "react-router"
import { useTranslation } from "react-i18next"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import type { FluentIcon } from "@fluentui/react-icons/headless"
import { ArrowCircleUp16Regular } from "@fluentui/react-icons/headless/svg/arrow-circle-up"
import { BookOpen16Regular } from "@fluentui/react-icons/headless/svg/book-open"
import { Desktop16Regular } from "@fluentui/react-icons/headless/svg/desktop"
import { Dismiss16Regular } from "@fluentui/react-icons/headless/svg/dismiss"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { LocalLanguage16Regular } from "@fluentui/react-icons/headless/svg/local-language"
import { Navigation20Regular } from "@fluentui/react-icons/headless/svg/navigation"
import { News20Regular } from "@fluentui/react-icons/headless/svg/news"
import { Open12Regular } from "@fluentui/react-icons/headless/svg/open"
import { Person16Regular } from "@fluentui/react-icons/headless/svg/person"
import { Settings16Regular, Settings20Regular } from "@fluentui/react-icons/headless/svg/settings"
import { ShieldError20Regular } from "@fluentui/react-icons/headless/svg/shield-error"
import { SignOut20Regular } from "@fluentui/react-icons/headless/svg/sign-out"
import { Star20Regular } from "@fluentui/react-icons/headless/svg/star"
import { WeatherMoon16Regular } from "@fluentui/react-icons/headless/svg/weather-moon"
import { WeatherSunny16Regular } from "@fluentui/react-icons/headless/svg/weather-sunny"
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Button } from "@/components/ui/button"
import { ActivityBell } from "@/components/cobe/activity-box"
import { Logo, PersonAvatar } from "@/components/cobe/common"
import { PageErrorBoundary } from "@/components/cobe/query-state"
import { useMaxWidth } from "@/hooks/use-mobile"
import { setLanguage } from "@/i18n"
import { api } from "@/lib/api"
import { polled } from "@/lib/poll"
import { useAuth } from "@/lib/auth"
import { badgeText, useReaderCounts } from "@/lib/reader-api"
import { readScope } from "@/lib/teams-api"
import { useTheme } from "@/lib/theme"
import { UnsavedGuard, clearDirty } from "@/lib/unsaved"
import { UPDATE_KEY, dismissUpdate, showUpdateNotice, useUpdateStatus } from "@/lib/update-api"

/**
 * The account menu at the right end of the header: profile, language, appearance (only here – the sign-in page has no
 * switches), the handbook, the running version (→ changelog), sign-out. On a phone the header keeps only the bell and
 * this menu: the settings move in here, and language and appearance are listed in place (no room for a submenu).
 */
function UserMenu() {
  const { t, i18n } = useTranslation()
  const { theme, setTheme } = useTheme()
  const navigate = useNavigate()
  const { user, logout, isAdmin } = useAuth()
  const narrow = useMaxWidth(639)
  const name = user?.display_name ?? ""
  const version = useQuery({ queryKey: ["version"], queryFn: () => api.get<{ version: string }>("/api/health"), staleTime: Infinity }).data?.version
  const languages = (
    <DropdownMenuRadioGroup value={i18n.language === "en" ? "en" : "de"} onValueChange={(v) => void setLanguage(v === "en" ? "en" : "de")}>
      <DropdownMenuRadioItem value="de">Deutsch</DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="en">English</DropdownMenuRadioItem>
    </DropdownMenuRadioGroup>
  )
  const themes = (
    <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
      <DropdownMenuRadioItem value="light">{t("shell.themeLight")}</DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="dark">{t("shell.themeDark")}</DropdownMenuRadioItem>
      <DropdownMenuRadioItem value="system">{t("shell.themeSystem")}</DropdownMenuRadioItem>
    </DropdownMenuRadioGroup>
  )
  const themeIcon = theme === "dark" ? <WeatherMoon16Regular /> : theme === "light" ? <WeatherSunny16Regular /> : <Desktop16Regular />
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          data-slot="account-menu"
          aria-label={t("shell.account", { name })}
          title={t("shell.account", { name })}
          className="flex h-12 w-12 shrink-0 items-center justify-center outline-none hover:bg-hover focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring data-[state=open]:bg-pressed"
        >
          <PersonAvatar tooltip={false} size="lg" user={user} />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent side="bottom" align="end" className="w-72">
        <DropdownMenuLabel className="flex items-center gap-3 py-2 font-normal">
          <PersonAvatar tooltip={false} size="lg" user={user} />
          <span className="grid min-w-0 leading-tight">
            <span className="truncate text-sm font-semibold text-foreground">{name}</span>
            <span className="truncate text-xs text-muted-foreground">{user?.email || user?.username}</span>
            <span className="truncate text-xs text-muted-foreground">{t(`role.${user?.role ?? "reader"}`)}</span>
          </span>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => navigate("/settings/profile")}>
          <Person16Regular /> {t("shell.profile")}
        </DropdownMenuItem>
        {/* a phone: the settings have no icon in the header there */}
        {isAdmin && (
          <DropdownMenuItem className="sm:hidden" onSelect={() => navigate("/settings")}>
            <Settings16Regular /> {t("nav.settings")}
          </DropdownMenuItem>
        )}
        {narrow ? (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="flex items-center gap-2 text-xs font-semibold text-muted-foreground">
              <LocalLanguage16Regular className="size-4" /> {t("shell.language")}
            </DropdownMenuLabel>
            {languages}
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="flex items-center gap-2 text-xs font-semibold text-muted-foreground [&_svg]:size-4">
              {themeIcon} {t("shell.theme")}
            </DropdownMenuLabel>
            {themes}
            <DropdownMenuSeparator />
          </>
        ) : (
          <>
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>
                <LocalLanguage16Regular /> {t("shell.language")}
              </DropdownMenuSubTrigger>
              <DropdownMenuSubContent>{languages}</DropdownMenuSubContent>
            </DropdownMenuSub>
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>
                {themeIcon} {t("shell.theme")}
              </DropdownMenuSubTrigger>
              <DropdownMenuSubContent>{themes}</DropdownMenuSubContent>
            </DropdownMenuSub>
          </>
        )}
        {/* the handbook: how to set things up and use them (chapters for the role, /docs) */}
        <DropdownMenuItem onSelect={() => navigate("/docs")}>
          <BookOpen16Regular /> {t("docs.menu")}
        </DropdownMenuItem>
        {/* which build is running – asked for first when something behaves differently after an update – and what
            changed with it */}
        <DropdownMenuItem onSelect={() => navigate("/about")}>
          <Info16Regular /> {t("about.menu")}
          {version && <span className="ml-auto pl-2 text-xs text-muted-foreground tabular">{version}</span>}
        </DropdownMenuItem>
        <UpdateMenuItem />
        <DropdownMenuSeparator />
        <DropdownMenuItem
          onSelect={() => {
            clearDirty() // signing out: open forms are gone either way – no question on the way to the sign-in page
            void logout().then((ok) => ok && navigate("/", { replace: true }))
          }}
        >
          <SignOut20Regular /> {t("shell.logout")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** Admins only: a newer Cobe News release is out ("Version 0.1.48 verfügbar – Changelog", app/update_check.py) – closed
 *  per admin and release; a newer release shows it again. Readers never ask for it. A plain line in the header – the
 *  icon in the action blue, no tinted box. */
function UpdateNotice() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  const qc = useQueryClient()
  const s = useUpdateStatus(isAdmin).data
  if (!isAdmin || !showUpdateNotice(s)) return null
  const close = () => {
    qc.setQueryData(UPDATE_KEY, { ...s, dismissed: true })
    void dismissUpdate(s.latest).then(
      (next) => qc.setQueryData(UPDATE_KEY, next),
      () => void qc.invalidateQueries({ queryKey: UPDATE_KEY }),
    )
  }
  return (
    // a phone: no room between the logo and the icons – there the notice is an entry of the account menu
    <div role="status" className="hidden h-8 min-w-0 items-center gap-1.5 text-[13px] sm:flex">
      <ArrowCircleUp16Regular className="size-4 shrink-0 text-primary" aria-hidden />
      <span className="truncate">{t("update.notice", { version: s.latest })}</span>
      <span aria-hidden className="text-muted-foreground">
        –
      </span>
      <a href={s.url} target="_blank" rel="noopener noreferrer" className="inline-flex shrink-0 items-center gap-0.5 text-primary underline-offset-2 hover:underline">
        {t("update.changelog")} <Open12Regular className="size-3" aria-hidden />
      </a>
      <button
        type="button"
        onClick={close}
        aria-label={t("update.dismiss", { version: s.latest })}
        title={t("update.dismiss", { version: s.latest })}
        className="inline-flex size-7 shrink-0 items-center justify-center rounded-md text-muted-foreground outline-none hover:bg-hover hover:text-foreground focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
      >
        <Dismiss16Regular className="size-4" />
      </button>
    </div>
  )
}

/** The update notice on a phone: an entry of the account menu that opens the changelog (closing it: on a wider screen). */
function UpdateMenuItem() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  const s = useUpdateStatus(isAdmin).data
  if (!isAdmin || !showUpdateNotice(s)) return null
  return (
    <DropdownMenuItem asChild className="sm:hidden">
      <a href={s.url} target="_blank" rel="noopener noreferrer">
        <ArrowCircleUp16Regular className="text-primary" /> {t("update.notice", { version: s.latest })}
        <Open12Regular className="ml-auto size-3" aria-hidden />
      </a>
    </DropdownMenuItem>
  )
}

/** A number on a navigation entry: `tone` a colour variable – blue for "unread", amber or red when a followed product
 *  is affected (red: an exploited vulnerability). */
type NavBadge = { value: number | string; tone: string; title: string }

/** On a phone the sidebar is a sheet over the page: a new page closes it (an entry, the user menu, a link elsewhere). */
function CloseOnNavigate() {
  const { pathname } = useLocation()
  const { setOpenMobile } = useSidebar()
  useEffect(() => setOpenMobile(false), [pathname, setOpenMobile])
  return null
}

function NavItem({ to, end = false, icon: Icon, label, badge }: { to: string; end?: boolean; icon: FluentIcon; label: string; badge?: NavBadge }) {
  const active = useMatch({ path: to, end })
  const { setOpenMobile } = useSidebar()
  return (
    <SidebarMenuItem>
      <SidebarMenuButton asChild isActive={!!active} tooltip={label}>
        {/* the page shown already: the path does not change – the tap still closes the phone's menu */}
        <Link to={to} onClick={() => setOpenMobile(false)}>
          <Icon />
          <span>{label}</span>
        </Link>
      </SidebarMenuButton>
      {badge && (
        <SidebarMenuBadge
          className="gap-0.5 rounded-full px-1.5 text-[11px] font-semibold tabular"
          style={{ color: `color-mix(in oklab, var(${badge.tone}) 75%, var(--foreground))`, backgroundColor: `color-mix(in oklab, var(${badge.tone}) 12%, transparent)` }}
          title={badge.title}
          aria-label={badge.title}
        >
          {badge.value}
        </SidebarMenuBadge>
      )}
    </SidebarMenuItem>
  )
}

/** Collapses the navigation to its icons (and opens it again) – at the top of the navigation, like in the portals. */
function NavToggle() {
  const { t } = useTranslation()
  const { toggleSidebar, state, isMobile } = useSidebar()
  if (isMobile) return null
  const label = state === "collapsed" ? t("shell.navExpand") : t("shell.navCollapse")
  return (
    <button
      type="button"
      onClick={toggleSidebar}
      aria-label={label}
      title={label}
      aria-expanded={state !== "collapsed"}
      className="mx-1 flex h-9 w-10 items-center justify-center rounded-md text-sidebar-foreground outline-none hover:bg-hover focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring active:bg-pressed"
    >
      <Navigation20Regular className="size-5" />
    </button>
  )
}

/**
 * The frame of the signed-in app (the Microsoft admin portals): a 48 px header over the full width – logo, the update
 * notice, the admins' bell and settings, the account menu – and below it the navigation with a selection bar, which
 * collapses to its icons (a sheet on a phone).
 */
export function AppShell({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const { isAdmin, user } = useAuth()
  // not read by this person yet – the numbers on "News" and "Vendor News" (app/reader.py: muted things left out). One
  // small request for both, polled every minute and again when the window comes back; Vendor News in the scope the
  // person chose there ("Mein Team / Alle", remembered in this browser)
  const scope = readScope(user?.id)
  const counts = useReaderCounts(scope).data
  const n = counts?.news_enabled ? counts.news : 0
  const nv = counts?.vendor_enabled === false ? 0 : (counts?.vendor ?? 0)
  // followed products a vulnerability affects – the tone of the "Vendor News" badge (and its number when nothing is
  // unread): red only when an exploited vulnerability affects a version – not for a "possibly" one (as the cards)
  const vendor = useQuery({
    queryKey: ["vendor", "badge", scope],
    queryFn: polled<{ affected: number; exploited: boolean; enabled?: boolean }>((o) => api.get(`/api/vendor/badge?scope=${scope}`, o)),
    refetchInterval: 5 * 60_000,
    staleTime: 60_000,
  }).data
  // Vendor News switched off: no number (the server answers zero then, too)
  const vendorOn = vendor?.enabled !== false && counts?.vendor_enabled !== false
  const hit = vendorOn ? (vendor?.affected ?? 0) : 0
  const exploited = vendorOn && (vendor?.exploited ?? false)
  const vendorTone = exploited ? "--sev-critical" : hit ? "--warning" : "--primary"
  const vendorBadge: NavBadge | undefined = nv
    ? {
        value: badgeText(nv) ?? "",
        tone: vendorTone,
        title: [t("nav.badge.vendorUnread", { count: nv }), hit ? t("nav.badge.vendor", { count: hit }) : ""].filter(Boolean).join(" · "),
      }
    : hit
      ? // nothing unread: the number of followed products a vulnerability affects – a count in the same pill, no dot
        { value: badgeText(hit) ?? "", tone: vendorTone, title: t("nav.badge.vendor", { count: hit }) }
      : undefined
  const settingsHere = pathname.startsWith("/settings") && !pathname.startsWith("/settings/profile")
  return (
    <SidebarProvider>
      <CloseOnNavigate />
      {/* the header over the full width: logo, the update notice, the icons and the account on the right; the navigation
          starts below it. The outer columns never get narrower than what they hold – the middle gives way.
          width-before-scroll-bar: an open menu or dialog takes the page's scrollbar away (react-remove-scroll) – the library
          keeps its width free beside an element with this class, else the header grows by it and its icons move */}
      <header className="width-before-scroll-bar fixed inset-x-0 top-0 z-30 grid h-12 grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-2 border-b bg-header">
        <div className="flex h-12 min-w-0 items-center">
          <SidebarTrigger className="ml-1 size-10 md:hidden [&_svg]:size-5" />
          <Link
            to="/"
            aria-label="Cobe News"
            className="flex h-12 items-center px-2 outline-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring md:pl-3.5"
          >
            <Logo />
          </Link>
        </div>
        <div className="flex min-w-0 items-center justify-end md:justify-center">
          <UpdateNotice />
        </div>
        <div className="flex h-12 min-w-0 items-center justify-end [&_[data-button]]:size-12 [&_[data-button]]:shrink-0 [&_[data-button]]:rounded-none [&_[data-button]]:border-0 [&_[data-button]]:focus-visible:-outline-offset-2 [&_[data-button]_svg]:size-5!">
          {/* the app's newest notices (admins): sign-ins, follows, approvals */}
          <ActivityBell />
          {isAdmin && (
            <Button asChild variant="ghost" size="icon" className="hidden sm:inline-flex">
              {/* the way to the settings on a wider screen (a phone: the account menu) – marked while there */}
              <Link
                to="/settings"
                aria-label={t("nav.settings")}
                title={t("nav.settings")}
                aria-current={settingsHere ? "page" : undefined}
                className="aria-[current=page]:bg-pressed"
              >
                <Settings20Regular />
              </Link>
            </Button>
          )}
          <UserMenu />
        </div>
      </header>
      <Sidebar collapsible="icon">
        <SidebarHeader className="p-0 pt-1">
          <NavToggle />
        </SidebarHeader>
        <SidebarContent className="pb-2">
          <SidebarGroup>
            <SidebarGroupLabel>{t("nav.intel")}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                <NavItem
                  to="/"
                  end
                  icon={News20Regular}
                  label={t("nav.news")}
                  badge={n ? { value: badgeText(n) ?? "", tone: "--primary", title: t("nav.badge.news", { count: n }) } : undefined}
                />
                <NavItem to="/vendor" icon={ShieldError20Regular} label={t("nav.vendor")} badge={vendorBadge} />
                <NavItem to="/watch" icon={Star20Regular} label={t("watch.title")} />
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        </SidebarContent>
        <SidebarRail />
      </Sidebar>
      <SidebarInset className="min-w-0 pt-12">
        <main className="mx-auto w-full max-w-[1920px] flex-1 px-4 pt-3 pb-12 md:px-6">
          {/* a page that crashes shows a notice here – navigation and the other pages keep working */}
          <PageErrorBoundary resetKey={pathname}>{children}</PageErrorBoundary>
          <UnsavedGuard />
        </main>
      </SidebarInset>
    </SidebarProvider>
  )
}
