import { useTranslation } from "react-i18next"
import { Link } from "react-router"
import { AlertOff20Regular } from "@fluentui/react-icons/headless/svg/alert-off"
import { AlertOn16Regular } from "@fluentui/react-icons/headless/svg/alert-on"
import { BoxMultiple20Regular } from "@fluentui/react-icons/headless/svg/box-multiple"
import { ShieldError20Regular } from "@fluentui/react-icons/headless/svg/shield-error"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { Button } from "@/components/ui/button"
import { EmptyState, Mono } from "@/components/cobe/common"
import { HelpLink } from "@/components/cobe/doc-markdown"
import { QueryError } from "@/components/cobe/query-state"
import { useMuteActions } from "@/components/cobe/mute-menu"
import { fmtDateTime } from "@/lib/format"
import { remaining, useMutes } from "@/lib/reader-api"
import { SettingsCard } from "@/pages/settings-shared"
import { Note } from "@/pages/notify-parts"

/** Settings → Benachrichtigungen → Stummschaltungen: the person's running mutes, what is left of each, "Aufheben". */
export function MutesCard() {
  const { t } = useTranslation()
  const q = useMutes()
  const { unmute, busy } = useMuteActions()
  const items = q.data?.items ?? []
  return (
    <SettingsCard
      title={t("reader.mutes.title")}
      description={t("reader.mutes.desc")}
      actions={<HelpLink chapter="benachrichtigungen" section="stummschalten" topic={t("reader.mutes.title")} />}
    >
      {q.isError ? (
        <div className="p-5">
          <QueryError error={q.error} onRetry={() => void q.refetch()} />
        </div>
      ) : q.isLoading ? (
        <p className="flex items-center gap-2 px-5 py-4 text-sm text-muted-foreground">
          <SpinnerIos16Regular className="size-4 animate-spin" /> {t("reader.loading")}
        </p>
      ) : items.length === 0 ? (
        <div className="p-5">
          <EmptyState icon={AlertOff20Regular} title={t("reader.mutes.none")} text={t("reader.mutes.noneText")} />
        </div>
      ) : (
        <ul className="divide-y" aria-label={t("reader.mutes.title")}>
          {items.map((m) => {
            const left = remaining(m.until)
            return (
              <li key={m.id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-5 py-3 text-sm">
                {m.kind === "product" ? (
                  <BoxMultiple20Regular className="size-5 shrink-0 text-muted-foreground" />
                ) : (
                  <ShieldError20Regular className="size-5 shrink-0 text-muted-foreground" />
                )}
                <span className="min-w-0 flex-1">
                  {m.kind === "product" ? (
                    <Link to={`/vendor?product=${encodeURIComponent(m.key)}`} className="font-medium hover:underline">
                      {m.label}
                    </Link>
                  ) : (
                    <Mono value={m.key} className="font-medium" />
                  )}
                  <span className="block text-xs text-muted-foreground">{t(`reader.mutes.kind.${m.kind}`)}</span>
                </span>
                <span className="text-xs text-muted-foreground tabular-nums" title={fmtDateTime(m.until)}>
                  {t(`reader.mutes.left.${left.unit}`, { count: left.count })}
                </span>
                <Button variant="outline" size="sm" disabled={busy} onClick={() => unmute(m)}>
                  <AlertOn16Regular /> {t("reader.mutes.lift")}
                </Button>
              </li>
            )
          })}
        </ul>
      )}
      <Note className="border-t px-5 py-3">{t("reader.mute.onlyYou")}</Note>
    </SettingsCard>
  )
}
