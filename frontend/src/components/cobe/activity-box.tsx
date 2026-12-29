import { useState } from "react"
import { Link } from "react-router"
import { useTranslation } from "react-i18next"
import type { FluentIcon } from "@fluentui/react-icons/headless"
import { Alert20Regular } from "@fluentui/react-icons/headless/svg/alert"
import { AlertBadge20Regular } from "@fluentui/react-icons/headless/svg/alert-badge"
import { ArchiveArrowBack20Regular } from "@fluentui/react-icons/headless/svg/archive-arrow-back"
import { ArrowEnter20Regular } from "@fluentui/react-icons/headless/svg/arrow-enter"
import { BoxCheckmark20Regular } from "@fluentui/react-icons/headless/svg/box-checkmark"
import { BoxMultipleArrowLeft20Regular } from "@fluentui/react-icons/headless/svg/box-multiple-arrow-left"
import { ChevronRight16Regular } from "@fluentui/react-icons/headless/svg/chevron-right"
import { DocumentBulletList20Regular } from "@fluentui/react-icons/headless/svg/document-bullet-list"
import { Hourglass20Regular } from "@fluentui/react-icons/headless/svg/hourglass"
import { PersonAdd20Regular } from "@fluentui/react-icons/headless/svg/person-add"
import { PersonAvailable20Regular } from "@fluentui/react-icons/headless/svg/person-available"
import { PersonDelete20Regular } from "@fluentui/react-icons/headless/svg/person-delete"
import { PersonSubtract20Regular } from "@fluentui/react-icons/headless/svg/person-subtract"
import { ShieldPerson20Regular } from "@fluentui/react-icons/headless/svg/shield-person"
import { Button } from "@/components/ui/button"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Ts } from "@/components/cobe/time"
import { useAuth } from "@/lib/auth"
import { activityView, anyWaiting, useActivity, type ActivityIcon, type ActivityItem } from "@/lib/activity"
import { cn } from "@/lib/utils"

const ICONS: Record<ActivityIcon, FluentIcon> = {
  signin: ArrowEnter20Regular,
  pending: Hourglass20Regular,
  approved: PersonAvailable20Regular,
  declined: PersonDelete20Regular,
  role: ShieldPerson20Regular,
  created: PersonAdd20Regular,
  deactivated: PersonSubtract20Regular,
  followed: BoxCheckmark20Regular,
  product: BoxMultipleArrowLeft20Regular,
  restored: ArchiveArrowBack20Regular,
  other: DocumentBulletList20Regular,
}

/** The lines and the way to the whole Protokoll – in the header bell's flyout. */
function ActivityList({ items, onPick }: { items: ActivityItem[]; onPick?: () => void }) {
  const { t } = useTranslation()
  return (
    <>
      {items.length === 0 ? (
        <p className="px-2 py-1.5 text-[13px] text-muted-foreground">{t("activity.empty")}</p>
      ) : (
        <ul role="list" className="flex flex-col">
          {items.map((item) => {
            const v = activityView(t, item)
            const Icon = ICONS[v.icon]
            return (
              <li key={item.id}>
                <Link
                  to={v.to}
                  onClick={onPick}
                  title={v.title ? `${v.text}: ${v.title}` : v.text}
                  className="flex min-w-0 items-start gap-2.5 rounded-md px-2 py-2 text-[13px] text-foreground outline-none hover:bg-hover focus-visible:outline-2 focus-visible:outline-solid focus-visible:-outline-offset-2 focus-visible:outline-ring"
                >
                  <Icon className={cn("mt-px size-4 shrink-0", v.urgent ? "text-warning" : "text-muted-foreground")} aria-hidden />
                  <span className="grid min-w-0 flex-1 gap-0.5">
                    <span className={cn("line-clamp-2 leading-snug break-words", v.urgent && "font-semibold")}>
                      {v.text}
                      {v.urgent && <span className="sr-only"> – {t("activity.pending")}</span>}
                    </span>
                    {v.urgent && (
                      <span aria-hidden className="text-xs text-warning">
                        {t("activity.pending")}
                      </span>
                    )}
                    <Ts at={item.at} rel className="text-xs leading-none text-muted-foreground" />
                  </span>
                </Link>
              </li>
            )
          })}
        </ul>
      )}
      <div className="mt-1 border-t px-2 pt-2">
        <Link to="/settings/audit" onClick={onPick} className="inline-flex items-center gap-0.5 text-[13px] text-primary hover:underline">
          {t("activity.all")} <ChevronRight16Regular className="size-3.5" aria-hidden />
        </Link>
      </div>
    </>
  )
}

/**
 * Admins only: the newest three things that happened in the app (not news) – who signed in, who follows a product now,
 * who waits for approval … (backend app/activity_api.py). A bell in the header – with a badge while an approval waits –
 * that opens the list.
 */
export function ActivityBell() {
  const { t } = useTranslation()
  const { isAdmin } = useAuth()
  const q = useActivity(isAdmin)
  const [open, setOpen] = useState(false)
  const items = q.data?.items
  if (!isAdmin || !q.data || !items) return null // loading or failed: nothing rather than a bell that jumps in
  // the badge: something waits now – also when its line is no longer among the newest three
  const urgent = anyWaiting(q.data)
  const label = urgent ? t("activity.openPending") : t("activity.open")
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={label} title={label} className="data-[state=open]:bg-pressed">
          {urgent ? <AlertBadge20Regular className="text-warning" /> : <Alert20Regular />}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 max-w-[calc(100vw-1rem)] gap-0 p-1.5">
        <section aria-labelledby="activity-title" className="flex flex-col">
          <h2 id="activity-title" className="px-2 pt-1 pb-1.5 text-sm font-semibold">
            {t("activity.title")}
          </h2>
          <ActivityList items={items} onPick={() => setOpen(false)} />
        </section>
      </PopoverContent>
    </Popover>
  )
}
