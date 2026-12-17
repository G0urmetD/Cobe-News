import { Children, cloneElement, isValidElement } from "react"
import { Link } from "react-router"
import { Circle16Regular } from "@fluentui/react-icons/headless/svg/circle"
import { CheckmarkCircle16Filled } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ErrorCircle16Filled } from "@fluentui/react-icons/headless/svg/error-circle"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { Warning16Filled } from "@fluentui/react-icons/headless/svg/warning"
import { Term } from "@/components/cobe/glossary"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

// The badges (Fluent 2 / Defender) – no tinted pills:
// - LevelText: a level (severity, score band) as a small coloured square and the word;
// - StatusText: a state (open, done, failed, on/off …) as an icon in its colour and the word;
// - Tag: a neutral label (a keyword, a kind, a version) with a hairline;
// - Flag: a Tag with a coloured marker (square or icon), optionally with a tip or a link;
// - Tone: picks one of the three from a colour variable – for places that only know a colour.
// Pill (the former tinted pill) now draws a Tone – new code uses Tone, Tag, LevelText or StatusText directly.

/** A neutral tag (a keyword, a tactic, a field name, a kind): 2 px corners, a hairline, no colour. */
export function Tag({ children, className, title, mono = false }: { children: React.ReactNode; className?: string; title?: string; mono?: boolean }) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-5 max-w-full shrink-0 items-center gap-1 rounded-sm border px-1.5 text-xs whitespace-nowrap text-foreground [&>svg]:size-3 [&>svg]:shrink-0 [&>svg]:text-muted-foreground",
        mono && "font-mono",
        className,
      )}
    >
      {children}
    </span>
  )
}

/** A level as a coloured square and the word (severity, phase, risk, score band, actor) – for any colour variable. */
export function LevelText({ color, children, className, title }: { color: string; children: React.ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cn("inline-flex h-5 min-w-0 shrink-0 items-center gap-2 text-[13px] whitespace-nowrap text-foreground [&>svg]:size-3.5", className)}>
      <span aria-hidden className="size-2.5 shrink-0 rounded-[2px]" style={{ backgroundColor: `var(${color})` }} />
      {children}
    </span>
  )
}

const TONE: Record<"success" | "warning" | "danger" | "muted" | "brand", string> = {
  success: "text-success",
  warning: "text-warning",
  danger: "text-destructive",
  muted: "text-muted-foreground",
  brand: "text-primary",
}
type StatusTone = keyof typeof TONE

/** The plain states and their Fluent icons: on (green check), problem (amber), error (red), off (empty circle) and
 * busy (a turning spinner in the action blue – still for reduced motion). */
const STATE = {
  ok: { icon: CheckmarkCircle16Filled, tone: "success" },
  warn: { icon: Warning16Filled, tone: "warning" },
  bad: { icon: ErrorCircle16Filled, tone: "danger" },
  off: { icon: Circle16Regular, tone: "muted" },
  busy: { icon: SpinnerIos16Regular, tone: "brand" },
} as const satisfies Record<string, { icon: React.ElementType; tone: StatusTone }>
export type State = keyof typeof STATE

const SPIN = "animate-spin motion-reduce:animate-none"

/** A Fluent icon element (`<Prohibited16Regular />` …) – recognised by the display name the icon factory gives it. */
function isIconElement(node: React.ReactNode): node is React.ReactElement<{ className?: string }> {
  if (!isValidElement(node) || typeof node.type === "string") return false
  const name = (node.type as { displayName?: string }).displayName
  return typeof name === "string" && /(Regular|Filled|Color)$/.test(name)
}

/**
 * A state as in the Defender lists: a small icon in the colour of the state and the word in the normal text colour – no
 * pill, no tint. The colour comes from `tone` (a name) or `color` (a CSS variable such as "--success"); `state` picks
 * the icon and the colour of the plain states. Without either the icon is muted. An icon passed as the first child
 * (`<Prohibited16Regular /> Blocked`) takes the place of the generic one, in the colour of the state.
 */
export function StatusText({
  icon,
  state,
  tone,
  color,
  children,
  className,
  title,
}: {
  icon?: React.ElementType
  state?: State
  tone?: StatusTone
  /** a CSS variable such as "--success" */
  color?: string
  children?: React.ReactNode
  className?: string
  title?: string
}) {
  const named = tone ?? (state ? STATE[state].tone : color ? undefined : "muted")
  const iconClass = cn("size-4 shrink-0", named && TONE[named])
  const iconStyle = !named && color ? { color: `var(${color})` } : undefined
  // an explicit icon child wins over the generic one
  const kids = Children.toArray(children)
  const lead = icon ? undefined : kids.find((k) => !(typeof k === "string" && !k.trim()))
  const own = isIconElement(lead) ? lead : undefined
  const rest = own ? kids.filter((k) => k !== own) : kids
  // trim the space that separated the icon from the word
  if (own && typeof rest[0] === "string") rest[0] = rest[0].replace(/^\s+/, "")
  const Icon = icon ?? (state ? STATE[state].icon : Circle16Regular)
  const spin = state === "busy" || (own && /\banimate-spin\b/.test(own.props.className ?? ""))
  const text = rest.length === 1 && (typeof rest[0] === "string" || typeof rest[0] === "number") ? rest[0] : rest.length ? rest : null
  return (
    <span title={title} className={cn("inline-flex min-w-0 items-center gap-1.5 text-[13px] whitespace-nowrap text-foreground", className)}>
      {own ? (
        cloneElement(own, { "aria-hidden": true, className: cn(own.props.className, iconClass, spin && SPIN), style: iconStyle } as Record<string, unknown>)
      ) : (
        <Icon aria-hidden className={cn(iconClass, spin && SPIN)} style={iconStyle} />
      )}
      {/* plain text truncates; mixed content (a word and a figure …) keeps its parts apart */}
      {typeof text === "string" || typeof text === "number" ? (
        <span className="min-w-0 truncate">{text}</span>
      ) : (
        text != null && <span className="inline-flex min-w-0 items-center gap-1">{text}</span>
      )}
    </span>
  )
}

type Kind = State | "square" | "tag"

function kindOf(color: string, dot: boolean): Kind {
  // the severity scale is always the square, whatever it marks – a state in red is "--destructive"
  if (color.startsWith("--sev-")) return "square"
  if (color === "--success") return "ok"
  if (color === "--warning") return "warn"
  if (color === "--destructive") return "bad"
  // a muted dot meant "off / not set up": an empty circle; a muted label is a neutral tag
  if (color === "--muted-foreground" || color === "--text-3") return dot ? "off" : "tag"
  // blue is for actions and links only – a "primary" label is a neutral tag
  if (color === "--primary" || color === "--ring") return "tag"
  // phase and every other meaning colour: the coloured square with text, as in the findings list
  return "square"
}

/**
 * A state or a label from a colour variable alone (the former tinted Pill): success / warning / "--destructive" as a
 * status icon with text, a muted `dot` as the empty "off" circle, `busy` as the spinner, the severity scale (`--sev-*`)
 * and other meaning colours as the square, anything neutral as a Tag. `severity`: always the square. An icon passed as
 * the first child replaces the generic status icon (and stands next to the square or inside the Tag).
 */
export function Tone({
  color,
  children,
  className,
  dot = false,
  busy = false,
  severity = false,
  title,
}: {
  color: string
  children: React.ReactNode
  className?: string
  dot?: boolean
  /** in progress: the spinner instead of the colour's icon */
  busy?: boolean
  severity?: boolean
  title?: string
}) {
  const kind = busy ? "busy" : severity ? "square" : kindOf(color, dot)
  if (kind === "tag")
    return (
      <Tag title={title} className={className}>
        {children}
      </Tag>
    )
  if (kind === "square")
    return (
      <LevelText color={color} title={title} className={className}>
        {children}
      </LevelText>
    )
  return (
    <StatusText state={kind} title={title} className={cn("h-5 shrink-0", className)}>
      {children}
    </StatusText>
  )
}

/** A finding about a value (a reputation hit, a trait, a flag in a header): a Tag with its weight as a small square in
 * the colour (or `icon` in the colour) – grey ones without a marker; `tip` explains it on hover, `to` makes it a link. */
export function Flag({
  color,
  icon: Icon,
  tip,
  to,
  title,
  className,
  children,
}: {
  color?: string
  icon?: React.ElementType
  tip?: React.ReactNode
  to?: string
  title?: string
  className?: string
  children: React.ReactNode
}) {
  const marked = color && color !== "--muted-foreground" && color !== "--primary"
  const tag = (
    <Tag title={title} className={cn(to && "hover:bg-hover", className)}>
      {Icon ? (
        <Icon aria-hidden className="size-3.5! shrink-0" style={marked ? { color: `var(${color})` } : undefined} />
      ) : (
        marked && <span aria-hidden className="size-2 shrink-0 rounded-[2px]" style={{ backgroundColor: `var(${color})` }} />
      )}
      {children}
    </Tag>
  )
  if (!to && !tip) return tag
  const inner = to ? (
    <Link to={to} className="rounded-sm focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring">
      {tag}
    </Link>
  ) : (
    <span tabIndex={0} className="rounded-sm focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring">
      {tag}
    </span>
  )
  if (!tip) return inner
  return (
    <Tooltip>
      <TooltipTrigger asChild>{inner}</TooltipTrigger>
      <TooltipContent className="max-w-xs text-xs leading-relaxed">{tip}</TooltipContent>
    </Tooltip>
  )
}

/** The former tinted pill – drawn as a Tone now (same props; `fg` is no longer needed). Use Tone in new code. */
export function Pill({ fg: _fg, ...props }: React.ComponentProps<typeof Tone> & { fg?: string }) {
  return <Tone {...props} />
}

/** A finding from a CSAF provider's TLP:GREEN document (an admin allowed it): share within the organisation /
 *  community only – the label in the TLP colours (FIRST: green on black), the glossary's tooltip explains it (hover,
 *  focus – a tap focuses it on touch). One component for the finding and the overview's line (`compact`, beside the
 *  line's button, never inside it). */
export function TlpPill({ compact = false }: { compact?: boolean }) {
  return (
    <Term k="tlp" className="shrink-0 no-underline">
      <span
        className={cn(
          "inline-flex items-center rounded-sm border border-black/20 bg-black font-mono font-semibold text-[#33ff00] dark:border-white/15",
          compact ? "h-4 px-1 text-[10px]" : "h-5 px-1.5 text-[11px]",
        )}
      >
        TLP:GREEN
      </span>
    </Term>
  )
}
