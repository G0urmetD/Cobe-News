import { useState } from "react"
import { useTranslation } from "react-i18next"
import { ArrowLeft16Regular } from "@fluentui/react-icons/headless/svg/arrow-left"
import { ArrowRight16Regular } from "@fluentui/react-icons/headless/svg/arrow-right"
import { Checkmark16Regular } from "@fluentui/react-icons/headless/svg/checkmark"
import { News16Regular } from "@fluentui/react-icons/headless/svg/news"
import { CheckmarkCircle24Regular } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { ErrorCircle16Regular } from "@fluentui/react-icons/headless/svg/error-circle"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { WindowConsole20Regular } from "@fluentui/react-icons/headless/svg/window-console"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Note } from "@/components/cobe/common"
import { Field } from "@/components/cobe/form"
import { NewPasswordFields, TotpEnroll } from "@/components/cobe/mfa"
import { AuthLayout } from "@/pages/auth-layout"
import { ApiError, api } from "@/lib/api"
import { useAuth } from "@/lib/auth"
import { errorText } from "@/lib/errors"
import { cn } from "@/lib/utils"

const STEPS = ["token", "account", "mfa", "done"] as const
type Step = (typeof STEPS)[number]
const VISIBLE = STEPS.filter((s) => s !== "done")

/**
 * First start, as a wizard: the one-time token from the container log, then the first local admin (the emergency
 * account), then its TOTP – mandatory for admins. The token is checked when the admin is created (one request).
 */
export function SetupPage() {
  const { t } = useTranslation()
  const auth = useAuth()
  const [step, setStep] = useState<Step>("token")
  const [token, setToken] = useState("")
  const [username, setUsername] = useState("")
  const [displayName, setDisplayName] = useState("")
  const [password, setPassword] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const idx = STEPS.indexOf(step)
  const nameOk = /^[A-Za-z0-9._-]{3,64}$/.test(username)

  const create = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.post("/api/setup", { token, username, display_name: displayName, password })
      setStep("mfa") // the session is now in the "enroll" stage – the TOTP set-up follows right here
    } catch (e) {
      setError(errorText(t, e))
      if (e instanceof ApiError && e.code === "invalid_token") setStep("token")
    } finally {
      setBusy(false)
    }
  }
  const canNext = { token: token.replace(/\W/g, "").length >= 8, account: nameOk && !!password, mfa: false, done: true }[step]

  return (
    <AuthLayout wide>
      <div className="space-y-8">
        <div className="space-y-4">
          <p className="text-[13px] text-muted-foreground">{t("setup.eyebrow")}</p>
          <ol className="flex items-center gap-2">
            {VISIBLE.map((s, i) => (
              <li key={s} className="flex min-w-0 flex-1 items-center gap-2" aria-current={i === idx ? "step" : undefined}>
                <span
                  className={cn(
                    "flex size-6 shrink-0 items-center justify-center rounded-full border text-xs font-semibold transition-colors",
                    i < idx && "border-brand-bg bg-brand-bg text-on-brand",
                    i === idx && "border-2 border-primary text-primary",
                    i > idx && "border-input text-muted-foreground",
                  )}
                >
                  {i < idx ? <Checkmark16Regular className="size-3.5" /> : i + 1}
                </span>
                {/* the names from lg; below only the numbers – screen readers still hear each step's name */}
                <span className={cn("sr-only min-w-0 truncate text-[13px] lg:not-sr-only", i === idx ? "font-semibold text-foreground" : "text-muted-foreground")}>
                  {t(`setup.step.${s}`)}
                </span>
                {i < VISIBLE.length - 1 && <span className={cn("h-px min-w-3 flex-1", i < idx ? "bg-primary" : "bg-border")} />}
              </li>
            ))}
          </ol>
        </div>

        <div className="border-t pt-6">
          {step === "token" && (
            <div className="space-y-6">
              <Header title={t("setup.tokenTitle")} text={t("setup.tokenText")} />
              <div className="space-y-1.5">
                <p className="flex items-center gap-1.5 text-[13px] font-medium">
                  <WindowConsole20Regular aria-hidden className="size-4 shrink-0 text-muted-foreground" /> {t("setup.tokenWhere")}
                </p>
                <pre className="rounded-md border bg-(--code-bg) px-3 py-2.5 font-mono text-xs leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                  {'docker compose logs app | grep -A1 "Setup token"'}
                </pre>
              </div>
              <Field label={t("setup.token")} htmlFor="setup-token" hint={t("setup.tokenHint")}>
                <Input
                  id="setup-token"
                  value={token}
                  onChange={(e) => setToken(e.target.value.toUpperCase())}
                  placeholder="XXXX-XXXX-XXXX-XXXX"
                  className="h-11 font-mono tracking-widest"
                  autoFocus
                />
              </Field>
            </div>
          )}

          {step === "account" && (
            <div className="space-y-6">
              <Header title={t("setup.accountTitle")} text={t("setup.text")} />
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t("setup.username")} htmlFor="setup-user" hint={t("setup.usernameHint")}>
                  <Input
                    id="setup-user"
                    autoComplete="username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="h-10 font-mono"
                    aria-invalid={!!username && !nameOk}
                    autoFocus
                  />
                </Field>
                <Field label={t("setup.displayName")} htmlFor="setup-name">
                  <Input id="setup-name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} className="h-10" />
                </Field>
              </div>
              <NewPasswordFields onValid={setPassword} autoFocus={false} />
              <Note kind="warning" className="text-muted-foreground">
                {t("setup.emergencyHint")}
              </Note>
            </div>
          )}

          {step === "mfa" && (
            <div className="space-y-6">
              <Header title={t("setup.mfaTitle")} text={t("setup.mfaText")} />
              <TotpEnroll startUrl="/api/auth/enroll/start" confirmUrl="/api/auth/enroll/confirm" onDone={() => setStep("done")} />
            </div>
          )}

          {step === "done" && (
            <div className="flex flex-col items-center gap-4 py-6 text-center">
              <CheckmarkCircle24Regular className="size-8 text-success" aria-hidden />
              <h1 className="text-xl font-semibold">{t("setup.doneTitle")}</h1>
              <p className="max-w-md text-sm text-muted-foreground">{t("setup.doneText")}</p>
              <Button size="lg" className="mt-2" onClick={() => void auth.refresh()}>
                <News16Regular /> {t("setup.toNews")}
              </Button>
            </div>
          )}

          {error && (
            <p role="alert" className="mt-6 flex items-start gap-2 text-sm text-destructive">
              <ErrorCircle16Regular className="mt-0.5 size-4 shrink-0" aria-hidden /> {error}
            </p>
          )}

          {(step === "token" || step === "account") && (
            <div className="mt-8 flex items-center justify-between border-t pt-6">
              <Button variant="outline" onClick={() => (setStep("token"), setError(null))} disabled={step === "token"}>
                <ArrowLeft16Regular /> {t("common.back")}
              </Button>
              <Button onClick={() => (step === "token" ? (setStep("account"), setError(null)) : void create())} disabled={!canNext || busy}>
                {busy && <SpinnerIos16Regular className="animate-spin" />}
                {step === "account" ? t("setup.create") : t("common.next")} <ArrowRight16Regular />
              </Button>
            </div>
          )}
        </div>
      </div>
    </AuthLayout>
  )
}

function Header({ title, text }: { title: string; text: string }) {
  return (
    <div className="space-y-1.5">
      <h1 className="text-xl leading-7 font-semibold">{title}</h1>
      <p className="text-sm leading-relaxed text-muted-foreground">{text}</p>
    </div>
  )
}
