import { useTranslation } from "react-i18next"
import { InfoTip } from "@/components/cobe/common"
import { cn } from "@/lib/utils"

/**
 * A card of a board (an overview of cards): 8 px corners, a 1 px stroke, the title (16 px) with an optional (i) and
 * commands on the right of the head, an optional footer. An empty card says so in one muted line – it stays short.
 */
export function DashCard({
  title,
  info,
  actions,
  footer,
  className,
  children,
}: {
  title: string
  info?: React.ReactNode
  /** small controls in the head, on the right (a period selector …) */
  actions?: React.ReactNode
  footer?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  const { t } = useTranslation()
  return (
    <section className={cn("flex min-w-0 flex-col rounded-xl border bg-card px-4 pt-3.5 pb-4", className)} aria-label={title}>
      <div className="mb-3 flex min-h-7 flex-wrap items-center gap-x-1 gap-y-2">
        <h2 className="text-base leading-[22px] font-semibold">{title}</h2>
        {info && <InfoTip label={t("common.infoAbout", { title })}>{info}</InfoTip>}
        {actions && <div className="ml-auto flex items-center">{actions}</div>}
      </div>
      <div className="min-w-0 flex-1">{children}</div>
      {footer && <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[13px]">{footer}</div>}
    </section>
  )
}
