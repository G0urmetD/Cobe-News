import { useId, useState } from "react"
import { useTranslation } from "react-i18next"
import { Link } from "react-router"
import { Checkmark16Regular } from "@fluentui/react-icons/headless/svg/checkmark"
import { CheckmarkCircle16Filled } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ChevronRight12Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { Copy16Regular } from "@fluentui/react-icons/headless/svg/copy"
import { ErrorCircle16Filled } from "@fluentui/react-icons/headless/svg/error-circle"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { MoreHorizontal16Regular } from "@fluentui/react-icons/headless/svg/more-horizontal"
import { Warning16Filled } from "@fluentui/react-icons/headless/svg/warning"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { initials } from "@/lib/format"
import { copyWithToast } from "@/lib/clipboard"
import { cn } from "@/lib/utils"

/*
 * The shared building blocks of a page (Fluent 2, the look of the Microsoft admin portals):
 * - PageHeader: breadcrumb, title with its help as an (i), the page's commands top right (primary last);
 * - CARD / CARD_HEAD / Section: a neutral card (8 px corners, 1 px stroke, no tint, no shadow) and its title row;
 * - FACT_LABEL: a muted 12 px label above a value;
 * - InfoTip: help next to a title instead of a sentence under it;
 * - CommandBar / MoreMenu: a row of commands, more of them behind "…";
 * - EmptyState: an empty list – an icon, one line, at most one action;
 * - Note / MessageBar / Group: the notes of a page –
 *   - Note: a plain note, the icon in the colour of its kind and the text (info muted; success, warning, error);
 *   - MessageBar: what needs attention or acting on – the only tinted box, with a title, actions and a role;
 *   - Group: a titled part of a card's body, a heading and hairlines instead of a card inside the card.
 */

/** A card (Fluent): 8 px corners (`rounded-xl` in this theme), a 1 px stroke, the card surface, no tint, no shadow. */
export const CARD = "rounded-xl border bg-card"

/** The header row of a card: title left, small commands right, a hairline below. */
export const CARD_HEAD = "flex min-h-11 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-b py-2 pr-3 pl-4"

/** A label above a value (a fact list, a label in a read view): 12 px, muted, normal case. */
export const FACT_LABEL = "text-xs text-muted-foreground"

/** A value in monospace with copy on hover (CVE ids in the drawer). */
export function Mono({ value, className }: { value: string; className?: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const onCopy = (e: React.MouseEvent) => {
    e.stopPropagation()
    void copyWithToast(value).then((ok) => {
      if (!ok) return
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    })
  }
  return (
    <span className={cn("group/mono inline-flex min-w-0 items-center gap-1 font-mono text-[12.5px]", className)}>
      <span className="truncate" title={value}>
        {value}
      </span>
      <button
        type="button"
        onClick={onCopy}
        aria-label={t("common.copy")}
        title={t("common.copy")}
        className="shrink-0 rounded p-0.5 text-muted-foreground opacity-40 transition-opacity group-hover/mono:opacity-100 hover:bg-muted hover:text-foreground focus-visible:opacity-100"
      >
        {copied ? <Checkmark16Regular className="size-3.5" /> : <Copy16Regular className="size-3.5" />}
      </button>
    </span>
  )
}

export type Crumb = { label: React.ReactNode; to?: string }

/** Where the page sits: "Startseite › Findings › PT-2026-0001" (13 px, the last part is the page itself). */
export function Breadcrumbs({ items }: { items: Crumb[] }) {
  const { t } = useTranslation()
  return (
    <nav aria-label={t("shell.breadcrumb")} className="flex h-7 min-w-0 items-center text-[13px] text-muted-foreground">
      <ol className="flex min-w-0 items-center gap-1">
        {items.map((c, i) => (
          <li key={i} className="flex min-w-0 items-center gap-1">
            {i > 0 && <ChevronRight12Regular aria-hidden className="size-3 shrink-0" />}
            {c.to && i < items.length - 1 ? (
              <Link to={c.to} className="truncate rounded-sm hover:text-foreground hover:underline">
                {c.label}
              </Link>
            ) : (
              <span className={cn("truncate", i === items.length - 1 && "text-foreground")} aria-current={i === items.length - 1 ? "page" : undefined}>
                {c.label}
              </span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  )
}

/** A small (i) next to a title: the help that used to stand under it, on hover or focus. */
export function InfoTip({ children, label }: { children: React.ReactNode; label?: string }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  // hovering with a mouse shows it like a tooltip; a click, a tap or Enter/Space pins it until Esc or a click beside it
  const [pinned, setPinned] = useState(false)
  const hover = (on: boolean) => (e: React.PointerEvent) => {
    if (e.pointerType === "mouse" && !pinned) setOpen(on)
  }
  return (
    <Popover
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (!o) setPinned(false)
      }}
    >
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={label ?? t("common.pageInfo")}
          onPointerEnter={hover(true)}
          onPointerLeave={hover(false)}
          onClick={(e) => {
            e.preventDefault() // the toggle is ours: a hover-opened tip is pinned by the click, not closed
            const close = open && pinned
            setOpen(!close)
            setPinned(!close)
          }}
          className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted-foreground outline-none hover:bg-hover hover:text-foreground focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
        >
          <Info16Regular className="size-4" />
        </button>
      </PopoverTrigger>
      <PopoverContent
        side="bottom"
        align="start"
        collisionPadding={16}
        className="w-auto max-w-[min(24rem,calc(100vw-2rem))] p-3 text-[13px] leading-5"
        onOpenAutoFocus={(e) => e.preventDefault()}
      >
        {children}
      </PopoverContent>
    </Popover>
  )
}

/**
 * The command bar of a page (Fluent): icon-and-text buttons in a row. Outline and secondary buttons drop their frame
 * here and read as commands; the primary button stays blue. `<CommandBar.Separator />` and a spacer (`ml-auto`)
 * structure it. `end`: the bar sits on the right (the title row of a page) – it lines up there and the primary button,
 * the last one, gets its gap on the left.
 */
export function CommandBar({ children, className, end = false }: { children: React.ReactNode; className?: string; end?: boolean }) {
  return (
    <div
      role="toolbar"
      className={cn(
        "flex min-h-10 min-w-0 flex-wrap items-center gap-0.5",
        "[&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:border-transparent [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:bg-transparent [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:px-2 [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:font-normal [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:hover:bg-hover [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])]:active:bg-pressed [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])[aria-expanded=true]]:bg-pressed",
        "[&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost])_svg]:text-muted-foreground [&_[data-button]:is([data-variant=outline],[data-variant=secondary],[data-variant=ghost]):hover_svg]:text-foreground [&_[data-button]_svg]:size-5!",
        end ? "justify-end [&_[data-button][data-variant=default]]:ml-1.5" : "[&_[data-button][data-variant=default]]:mr-1.5",
        className,
      )}
    >
      {children}
    </div>
  )
}

function CommandBarSeparator() {
  return <span aria-hidden className="mx-1.5 h-5 w-px bg-border" />
}
CommandBar.Separator = CommandBarSeparator

/**
 * The head of a page: breadcrumb, then one row with the title (20 px semibold, its help as an (i)) on the left and the
 * commands of the page on the right – the primary one last, rightmost. On a narrow screen the commands wrap below
 * the title, still on the right. `crumbs` replaces the default trail (Cobe News › title); `crumbs={false}` leaves it
 * out. `children`: what belongs to the head but is no command (pivots, a filter row) – below the title row.
 */
export function PageHeader({
  title,
  description,
  actions,
  crumbs,
  meta,
  children,
  className,
}: {
  title: React.ReactNode
  /** help for the page – shown as an (i) next to the title */
  description?: React.ReactNode
  /** the commands of the page, the primary one last */
  actions?: React.ReactNode
  crumbs?: Crumb[] | false
  /** a line under the title (state, counts, dates …) */
  meta?: React.ReactNode
  children?: React.ReactNode
  className?: string
}) {
  const trail = crumbs === false ? null : (crumbs ?? [{ label: "Cobe News", to: "/" }, { label: title }])
  return (
    <div className={cn("flex flex-col pb-4", className)}>
      {trail && <Breadcrumbs items={trail} />}
      <div className="mt-1 flex min-w-0 flex-wrap items-center justify-between gap-x-6 gap-y-1">
        <div className="flex min-h-10 min-w-0 items-center gap-1.5">
          <h1 className="min-w-0 text-xl leading-7 font-semibold [overflow-wrap:anywhere]">{title}</h1>
          {description && <InfoTip>{description}</InfoTip>}
        </div>
        {actions && (
          <CommandBar end className="ml-auto">
            {actions}
          </CommandBar>
        )}
      </div>
      {meta && <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted-foreground">{meta}</div>}
      {children && <div className="mt-3 flex flex-col gap-4">{children}</div>}
    </div>
  )
}

export function EmptyState({ icon: Icon, title, text, action }: { icon: React.ElementType; title: string; text?: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-8 text-center">
      <Icon className="size-6 text-muted-foreground" />
      <div className="space-y-0.5">
        <p className="text-sm font-semibold">{title}</p>
        {text && (
          <p className="max-w-sm text-sm text-muted-foreground">
            <MoreText>{text}</MoreText>
          </p>
        )}
      </div>
      {action}
    </div>
  )
}

const NOTE_KIND = {
  info: { icon: Info16Regular, tone: "" },
  success: { icon: CheckmarkCircle16Filled, tone: "text-success" },
  warning: { icon: Warning16Filled, tone: "text-warning" },
  error: { icon: ErrorCircle16Filled, tone: "text-destructive" },
} as const

export type NoteKind = keyof typeof NOTE_KIND

/**
 * A plain note (a remark under a form, a passed or failed check, a warning in a line): the icon in the colour of its
 * kind and the text – no box (Fluent: the state is the icon). `info` is muted help that stays visible; the other kinds
 * keep the text in the foreground colour. `icon` replaces the kind's icon (a calendar, a product …). `role`: "status"
 * for a live outcome, "alert" for what just went wrong.
 */
export function Note({
  kind = "info",
  icon: Icon = NOTE_KIND[kind].icon,
  role,
  className,
  children,
}: {
  kind?: NoteKind
  icon?: React.ElementType
  role?: "alert" | "status"
  className?: string
  children: React.ReactNode
}) {
  return (
    <div role={role} className={cn("flex items-start gap-2 text-xs leading-relaxed", kind === "info" ? "text-muted-foreground" : "text-foreground", className)}>
      <Icon aria-hidden className={cn("mt-px size-4 shrink-0", NOTE_KIND[kind].tone)} />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">{children}</div>
    </div>
  )
}

const BAR = {
  warning: { box: "border-warning/40 bg-warning/10", tone: "text-warning" },
  error: { box: "border-destructive/40 bg-destructive/10", tone: "text-destructive" },
  success: { box: "bg-card", tone: "text-success" },
  info: { box: "bg-card", tone: "text-primary" },
} as const

/**
 * A message bar (Fluent) for what needs attention or acting on: the icon in the colour of its kind, an optional title,
 * the text and its actions below – a warning or an error tinted (the only tinted box), an info or a success on the
 * card's ground. `icon` replaces the kind's icon (a spinner while waiting …). `role`: "alert" for what just went wrong,
 * "status" for a live outcome (polite).
 */
export function MessageBar({
  kind = "warning",
  title,
  children,
  actions,
  icon,
  className,
  role,
}: {
  kind?: NoteKind
  title?: React.ReactNode
  children?: React.ReactNode
  actions?: React.ReactNode
  icon?: React.ReactNode
  className?: string
  role?: "alert" | "status"
}) {
  const b = BAR[kind]
  const Icon = NOTE_KIND[kind].icon
  return (
    <div
      role={role}
      aria-live={role === "status" ? "polite" : undefined}
      className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-xs leading-relaxed", b.box, className)}
    >
      {icon ?? <Icon aria-hidden className={cn("mt-px size-4 shrink-0", b.tone)} />}
      <div className="min-w-0 flex-1 space-y-1 [overflow-wrap:anywhere]">
        {title && <p className="font-semibold">{title}</p>}
        {children}
        {actions && <div className="flex flex-wrap items-center gap-2 pt-1">{actions}</div>}
      </div>
    </div>
  )
}

/**
 * A titled part of a card's body (the ways, what comes, the state in this browser): the heading (14 px semibold, its
 * help as an (i), small actions on the right) and the rows between hairlines (`rows`) – no frame of its own, so no
 * card inside the card.
 */
export function Group({
  title,
  info,
  actions,
  rows = true,
  className,
  children,
}: {
  title: React.ReactNode
  info?: React.ReactNode
  actions?: React.ReactNode
  /** the children are rows: a hairline above, below and between them */
  rows?: boolean
  className?: string
  children: React.ReactNode
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <section aria-labelledby={id} className={cn("min-w-0 space-y-1", className)}>
      <div className="flex min-h-7 flex-wrap items-center gap-x-1 gap-y-1">
        <h3 id={id} className="text-sm leading-5 font-semibold">
          {title}
        </h3>
        {info && <InfoTip label={typeof title === "string" ? t("common.infoAbout", { title }) : undefined}>{info}</InfoTip>}
        {actions && <div className="ml-auto flex items-center gap-2">{actions}</div>}
      </div>
      {rows ? <div className="divide-y border-y">{children}</div> : children}
    </section>
  )
}

/** The Cobe News mark: a tile with a quarter-circle cut out at the top right and a dot in that corner – one colour,
 * `--logo` (light/dark in index.css; public/favicon.svg draws the same shape). Decorative: the name goes beside it. */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="4 4 24 24" aria-hidden focusable="false" className={cn("size-[22px] shrink-0 fill-logo", className)}>
      <path d="M8 4H18A10 10 0 0 0 28 14V24A4 4 0 0 1 24 28H8A4 4 0 0 1 4 24V8A4 4 0 0 1 8 4Z" />
      <circle cx="25.5" cy="6.5" r="2.5" />
    </svg>
  )
}

/** The Cobe News logo for the 48 px header (app, sign-in, setup): the mark at 22 px and the name, one image for
 * screen readers ("Cobe News"). */
export function Logo({ className, withText = true }: { className?: string; withText?: boolean }) {
  return (
    <span role="img" aria-label="Cobe News" className={cn("inline-flex min-w-0 items-center gap-2", className)}>
      <LogoMark />
      {withText && (
        <span aria-hidden className="truncate text-[15px] leading-none font-semibold whitespace-nowrap text-foreground">
          Cobe News
        </span>
      )}
    </span>
  )
}

const LONG = 220
const ABBREV = /(\b(z|B|d|h|u|a|o|i|v|bzw|ggf|ca|evtl|inkl|usw|vgl|Nr|Abs|Art|e\.g|i\.e|etc|vs)\.)$/

/**
 * A long explanation shows its first sentence and "more" – under stress the important part is read, the details stay
 * one click away. Short texts and non-text (links, formatting) are shown as they are.
 */
export function MoreText({ children, className }: { children: React.ReactNode; className?: string }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  if (typeof children !== "string" || children.length <= LONG) return <>{children}</>
  // the first sentence – a full stop that ends one: not after an abbreviation ("z. B.", "bzw.", "e.g."), not before a
  // lowercase word; otherwise the first ~160 characters at a word boundary
  const ends = [...children.matchAll(/[.!?](?=\s+\S)/g)].map((x) => x.index! + 1)
  const cut = ends.find((i) => i >= 40 && i <= 220 && !ABBREV.test(children.slice(Math.max(0, i - 6), i)) && !/^\s+[a-zäöü]/.test(children.slice(i)))
  const head = cut ? children.slice(0, cut) : `${children.slice(0, 160).replace(/\s+\S*$/, "")} …`
  if (head.length >= children.length - 20) return <>{children}</>
  return (
    <span className={className}>
      {open ? children : head}{" "}
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="font-medium whitespace-nowrap text-primary hover:underline">
        {open ? t("common.less") : t("common.moreInfo")}
      </button>
    </span>
  )
}

/**
 * A panel (Fluent card): 8 px corners, a 1 px stroke, no shadow; the header carries the title, optional actions and an
 * optional "…" menu (`menu`: the menu's entries).
 */
export function Section({
  title,
  description,
  actions,
  menu,
  children,
  className,
}: {
  title: React.ReactNode
  /** help for the panel – shown as an (i) next to the title */
  description?: React.ReactNode
  actions?: React.ReactNode
  /** entries of the "…" menu in the header (DropdownMenuItem …) */
  menu?: React.ReactNode
  children: React.ReactNode
  className?: string
}) {
  const { t } = useTranslation()
  return (
    <section className={cn(CARD, "flex min-w-0 flex-col", className)}>
      <header className={CARD_HEAD}>
        {/* the help of a panel sits in an (i) next to its title, not as a sentence under it */}
        <div className="flex min-w-0 items-center gap-1">
          <h2 className="text-sm leading-5 font-semibold">{title}</h2>
          {description && <InfoTip label={typeof title === "string" ? t("common.infoAbout", { title }) : undefined}>{description}</InfoTip>}
        </div>
        {(actions || menu) && (
          <div className="flex items-center gap-2">
            {actions}
            {menu && <MoreMenu>{menu}</MoreMenu>}
          </div>
        )}
      </header>
      <div className="min-h-0">{children}</div>
    </section>
  )
}

/** The "…" of a panel or a command bar: more actions in a menu. */
export function MoreMenu({ children, label, align = "end" }: { children: React.ReactNode; label?: string; align?: "start" | "end" }) {
  const { t } = useTranslation()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={label ?? t("common.more")} title={label ?? t("common.more")}>
          <MoreHorizontal16Regular className="size-5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align={align} className="w-60">
        {children}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="pointer-events-none inline-flex h-5 items-center gap-0.5 rounded-[3px] border border-input px-1.5 font-sans text-xs leading-[18px] text-muted-foreground select-none">
      {children}
    </kbd>
  )
}

// Fluent's avatar colours (light and dark in index.css): a person keeps theirs, derived from the account id
const AVATAR_COLORS = ["teal", "steel", "forest", "brown", "pumpkin", "gold", "lavender", "cranberry"]

function colorFor(id: string) {
  let h = 0
  for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return AVATAR_COLORS[h % AVATAR_COLORS.length]
}

/** Avatar for a real user reference from the API. */
export function PersonAvatar({
  user,
  size = "md",
  className,
  tooltip = true,
}: {
  user: { id: string | null; display_name: string; department?: string | null } | null | undefined
  size?: "sm" | "md" | "lg"
  className?: string
  /** the name as a tooltip – not where the avatar sits in a button that is labelled already */
  tooltip?: boolean
}) {
  const name = user?.display_name ?? "?"
  const color = user?.id ? colorFor(user.id) : null // no id: the account was deleted, only its name is left
  const sz = { sm: "size-6 text-[10px]", md: "size-7 text-[11px]", lg: "size-8 text-xs" }[size]
  const avatar = (
    <span
      className={cn("inline-flex shrink-0 items-center justify-center rounded-full font-semibold select-none", sz, className)}
      style={{ backgroundColor: color ? `var(--av-${color}-bg)` : "var(--surface-2)", color: color ? `var(--av-${color}-fg)` : "var(--muted-foreground)" }}
    >
      {initials(name)}
    </span>
  )
  if (!tooltip) return avatar
  return (
    <Tooltip>
      <TooltipTrigger asChild>{avatar}</TooltipTrigger>
      <TooltipContent>
        {name}
        {user?.department ? ` · ${user.department}` : ""}
      </TooltipContent>
    </Tooltip>
  )
}
