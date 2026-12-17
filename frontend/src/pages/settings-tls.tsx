import { useTranslation } from "react-i18next"
import { ArrowDownload16Regular } from "@fluentui/react-icons/headless/svg/arrow-download"
import { Copy16Regular } from "@fluentui/react-icons/headless/svg/copy"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { StatusText, Tag, Tone } from "@/components/cobe/badges"
import { Explained } from "@/components/cobe/explained"
import { Ts } from "@/components/cobe/time"
import { copyWithToast } from "@/lib/clipboard"
import { api, saveBlob } from "@/lib/api"
import { useTls } from "@/lib/admin-api"
import { errorText } from "@/lib/errors"
import { FACT_LABEL, Section } from "@/components/cobe/common"
import { HelpLink } from "@/components/cobe/doc-markdown"
import { Loading, Notice } from "@/pages/settings-shared"

const SERIOUS = new Set(["missing", "expired", "name_mismatch"])

/** HTTPS of the bundled nginx: which certificate is served, until when, and
 *  what needs a look. The mode is set in .env (TLS_MODE) – here it is only shown, with the certificate to hand out. */
export function TlsPane() {
  const { t } = useTranslation()
  const q = useTls()
  const s = q.data
  if (!s) return <Loading error={q.error} onRetry={q.refetch} />
  const hasCert = !!s.not_after
  const pill =
    s.mode === "external"
      ? { color: "--muted-foreground", text: t("tls.mode.external") }
      : s.problems.some((p) => SERIOUS.has(p))
        ? { color: "--destructive", text: t("tls.state.broken") }
        : s.ours
          ? { color: "--success", text: t("tls.mode.selfsigned") }
          : { color: "--success", text: t("tls.mode.own") }
  const download = async () => {
    try {
      const { blob, filename } = await api.getFile("/api/admin/tls/cobe.crt")
      saveBlob(blob, filename)
    } catch (e) {
      toast.error(errorText(t, e))
    }
  }
  return (
    <Section
      title={t("tls.title")}
      description={t("tls.hint")}
      actions={
        // wraps on a phone: the state, the help and the download do not fit one line at 320 px
        <div className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1.5">
          <Tone color={pill.color} dot>
            {pill.text}
          </Tone>
          <HelpLink chapter="betrieb" section="https" topic={t("tls.title")} />
          {s.mode !== "external" && hasCert && (
            <Button variant="outline" size="sm" onClick={() => void download()}>
              <ArrowDownload16Regular /> {t("tls.download")}
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4 p-4 text-sm">
        {(s.system ?? []).length > 0 && (
          <ul className="space-y-1.5">
            {(s.system ?? []).map((w) => (
              <li key={w.code}>
                <Notice tone="warn">
                  {w.code === "secret_key_short" ? (
                    t(`system.warning.secretKeyShort.${w.source}`, { min: w.min })
                  ) : (
                    <>
                      {t("system.warning.emergencyFailures", { count: w.failures })} <Ts at={w.at} rel />
                    </>
                  )}
                </Notice>
              </li>
            ))}
          </ul>
        )}
        {s.problems.length > 0 && (
          <ul className="space-y-1.5">
            {s.problems.map((p) => (
              <li key={p}>
                <Notice tone={SERIOUS.has(p) ? "bad" : "warn"}>{t(`tls.problem.${p}`, { host: s.hostname, defaultValue: p })}</Notice>
              </li>
            ))}
          </ul>
        )}
        {s.mode === "external" ? (
          <p className="text-muted-foreground">{t("tls.externalText")}</p>
        ) : (
          hasCert && (
            <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
              <div>
                <dt className={FACT_LABEL}>{t("tls.modeLabel")}</dt>
                <dd>
                  <code className="font-mono text-xs">TLS_MODE={s.mode}</code>
                </dd>
              </div>
              <div>
                <dt className={FACT_LABEL}>{t("tls.validUntil")}</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <Ts at={s.not_after!} />
                  {(s.days_left ?? 0) <= 30 ? (
                    <StatusText state="warn">{t("tls.daysLeft", { count: s.days_left ?? 0 })}</StatusText>
                  ) : (
                    <span className="text-[13px] text-muted-foreground">{t("tls.daysLeft", { count: s.days_left ?? 0 })}</span>
                  )}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={FACT_LABEL}>{t("tls.renewal")}</dt>
                <dd>
                  {s.renews_at ? (
                    <span>
                      {t("tls.renewsAuto")} <Ts at={s.renews_at} />
                    </span>
                  ) : (
                    <span>{t("tls.renewsOwn")}</span>
                  )}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={FACT_LABEL}>
                  <Explained label={t("tls.names")} text={t("tls.namesHint")} />
                </dt>
                <dd className="mt-1 flex flex-wrap gap-1.5">
                  {(s.names ?? []).map((n) => (
                    <Tag key={n} mono className="max-w-full truncate">
                      {n}
                    </Tag>
                  ))}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={FACT_LABEL}>{t("tls.issuer")}</dt>
                <dd className="font-mono text-xs break-all">{s.self_signed ? t("tls.issuerSelf") : s.issuer}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={FACT_LABEL}>
                  <Explained label={t("tls.fingerprint")} text={t("tls.fingerprintHint")} />
                </dt>
                <dd className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 font-mono text-xs break-all">{s.fingerprint}</code>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t("common.copy")}
                    onClick={() => {
                      void copyWithToast(s.fingerprint ?? "")
                    }}
                  >
                    <Copy16Regular />
                  </Button>
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className={FACT_LABEL}>
                  <Explained label="HSTS" text={t("tls.hstsHint")} />
                </dt>
                <dd className="text-xs">{s.hsts ? t("tls.hstsOn") : t("tls.hstsOff")}</dd>
              </div>
            </dl>
          )
        )}
        {s.mode !== "external" && <Notice className="border-t pt-4">{s.ours ? t("tls.selfsignedText") : t("tls.ownText")}</Notice>}
      </div>
    </Section>
  )
}
