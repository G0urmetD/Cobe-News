import { Link } from "react-router"
import { Warning12Filled } from "@fluentui/react-icons/headless/svg/warning"
import { cn } from "@/lib/utils"

export type SubTab<K extends string> = {
  key: K
  icon: React.ElementType
  label: string
  count?: number
  /** needs attention – a small warning sign */
  alert?: boolean
}

/** A Fluent pivot item: text, the selected one semibold with the brand-blue bar under it (the hovered one a grey bar). */
export const pivotClass = (active: boolean) =>
  cn(
    "relative inline-flex h-9 shrink-0 items-center gap-1.5 rounded-md px-3 text-sm whitespace-nowrap transition-colors outline-none after:absolute after:inset-x-3 after:bottom-0.5 after:h-[3px] after:rounded-full hover:bg-hover hover:text-foreground focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50",
    active ? "font-semibold text-foreground after:bg-primary" : "text-muted-foreground hover:after:bg-input",
  )

/** The count of a pivot item: plain muted figures, no pill. */
export function PivotCount({ n, className }: { n: number | undefined; className?: string }) {
  if (n === undefined) return null
  return <span className={cn("font-normal text-muted-foreground tabular", className)}>{n}</span>
}

/**
 * Pivots with an address of their own per part (a path or `?view=`): each part gets the full width instead of long
 * lists stacked on top of each other. `to` builds the address of a part.
 */
export function SubTabs<K extends string>({ parts, active, to, label }: { parts: SubTab<K>[]; active: K; to: (key: K) => string; label: string }) {
  return (
    <nav className="inline-flex max-w-full flex-wrap gap-1" aria-label={label}>
      {parts.map((p) => (
        <Link key={p.key} to={to(p.key)} aria-current={active === p.key ? "page" : undefined} className={pivotClass(active === p.key)}>
          <p.icon className="size-4" /> {p.label}
          {!!p.count && <PivotCount n={p.count} />}
          {p.alert && <Warning12Filled className="size-3 text-warning" aria-hidden />}
        </Link>
      ))}
    </nav>
  )
}

/**
 * A pivot that switches a view or a filter of the page in place (no address of its own per item): buttons that say
 * whether they are on (`aria-pressed`). Replaces the segmented "open | all" switches above lists.
 */
export function PivotButtons<K extends string>({
  items,
  value,
  onChange,
  label,
  className,
  itemClassName,
}: {
  items: { key: K; label: React.ReactNode; count?: number; icon?: React.ElementType; disabled?: boolean }[]
  value: K
  onChange: (key: K) => void
  label?: string
  className?: string
  itemClassName?: string
}) {
  return (
    <div role="group" aria-label={label} className={cn("flex max-w-full gap-1 overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden", className)}>
      {items.map((it) => (
        <button
          key={it.key}
          type="button"
          aria-pressed={value === it.key}
          disabled={it.disabled}
          onClick={() => onChange(it.key)}
          className={cn(pivotClass(value === it.key), "[&_svg]:size-4 [&_svg]:shrink-0", itemClassName)}
        >
          {it.icon && <it.icon className="size-4" />}
          {it.label}
          <PivotCount n={it.count} />
        </button>
      ))}
    </div>
  )
}

/**
 * A ToggleGroup that switches views, drawn as pivot items (the look of `pivotClass`) – for view switches with radio
 * semantics rather than tabs. Pass to <ToggleGroup className> / <ToggleGroupItem className>.
 */
export const PIVOT_GROUP = "gap-1"
export const PIVOT_ITEM =
  "relative h-9 gap-1.5 rounded-md border-0 bg-transparent px-3 text-sm font-normal text-muted-foreground after:absolute after:inset-x-3 after:bottom-0.5 after:h-[3px] after:rounded-full hover:bg-hover hover:text-foreground hover:after:bg-input data-[state=on]:bg-transparent data-[state=on]:font-semibold data-[state=on]:text-foreground data-[state=on]:after:bg-primary [&_svg]:size-4"

/** A small pivot inside a card or a command row (all | unread …): text items that say whether
 * they are on (`aria-pressed`), the chosen one underlined – a filter, not tabs (there are no tab panels). */
export function MiniPivot<K extends string>({ value, onChange, items, label }: { value: K; onChange: (v: K) => void; items: [K, React.ReactNode][]; label?: string }) {
  return (
    <PivotButtons
      label={label}
      value={value}
      onChange={onChange}
      items={items.map(([key, l]) => ({ key, label: l }))}
      className="gap-0"
      itemClassName="h-7 px-2 text-[13px] after:inset-x-2 after:bottom-0 after:h-0.5"
    />
  )
}
