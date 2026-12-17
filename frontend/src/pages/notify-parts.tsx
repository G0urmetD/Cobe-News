import { useId } from "react"
import { useTranslation } from "react-i18next"
import { CheckmarkCircle16Filled } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ErrorCircle16Filled } from "@fluentui/react-icons/headless/svg/error-circle"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { Warning16Filled } from "@fluentui/react-icons/headless/svg/warning"
import { InfoTip } from "@/components/cobe/common"
import { cn } from "@/lib/utils"

/*
 * The small parts of the notification and delivery pages (channels, rules, Threema, delivery, the personal ways, teams,
 * watched CVEs) in the look of the admin portals:
 * - Note: a remark under a form – the (i) and one muted line, no tinted box;
 * - MessageBar: what needs attention (a warning, an error, a hint to act on) – a bar with its icon, the only tinted box;
 * - Group: a titled part of a card's body (the ways, what comes, the state in this browser) – a heading and hairlines
 *   instead of a card inside the card.
 */

/** A remark under a form (what is sent, what is kept): the (i) and a muted line – no box. */
export function Note({ children, className, icon: Icon = Info16Regular }: { children: React.ReactNode; className?: string; icon?: React.ElementType }) {
  return (
    <p className={cn("flex items-start gap-2 text-xs leading-relaxed text-muted-foreground", className)}>
      <Icon aria-hidden className="mt-px size-4 shrink-0" />
      <span className="min-w-0 [overflow-wrap:anywhere]">{children}</span>
    </p>
  )
}

const BAR = {
  warning: { icon: Warning16Filled, box: "border-warning/40 bg-warning/10", tone: "text-warning" },
  error: { icon: ErrorCircle16Filled, box: "border-destructive/40 bg-destructive/10", tone: "text-destructive" },
  success: { icon: CheckmarkCircle16Filled, box: "bg-card", tone: "text-success" },
  info: { icon: Info16Regular, box: "bg-card", tone: "text-primary" },
} as const

/** A message bar (Fluent): an icon in the colour of its kind, the text, actions below it – a warning or an error tinted,
 *  an info or a success on the card's ground. `role`: "alert" for what just went wrong, "status" for a live outcome. */
export function MessageBar({
  kind = "warning",
  title,
  children,
  actions,
  icon,
  className,
  role,
}: {
  kind?: keyof typeof BAR
  title?: React.ReactNode
  children?: React.ReactNode
  actions?: React.ReactNode
  /** another icon than the kind's (a spinner while waiting …) */
  icon?: React.ReactNode
  className?: string
  role?: "alert" | "status"
}) {
  const b = BAR[kind]
  return (
    <div
      role={role}
      aria-live={role === "status" ? "polite" : undefined}
      className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-xs leading-relaxed", b.box, className)}
    >
      {icon ?? <b.icon aria-hidden className={cn("mt-px size-4 shrink-0", b.tone)} />}
      <div className="min-w-0 flex-1 space-y-1 [overflow-wrap:anywhere]">
        {title && <p className="font-semibold">{title}</p>}
        {children}
        {actions && <div className="flex flex-wrap items-center gap-2 pt-1">{actions}</div>}
      </div>
    </div>
  )
}

/** A titled part of a card's body: the heading (14 px semibold, its help as an (i), small actions on the right) and
 *  the rows between hairlines (`rows`) – no frame of its own, so no card inside the card. */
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
