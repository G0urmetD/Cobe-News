import { useId, useState } from "react"
import { useTranslation } from "react-i18next"
import { Dismiss16Regular } from "@fluentui/react-icons/headless/svg/dismiss"
import { useFieldId } from "@/components/ui/field-context"
import { normalizeWord, splitWords, wordProblem } from "@/lib/rule-filters"
import { cn } from "@/lib/utils"

/**
 * Words as chips (a rule's "Schlagwörter", "Nicht senden, wenn enthalten"): Enter or a comma adds what was typed,
 * Backspace in the empty field takes the last one back, × removes one. A word the server would refuse (length, signs,
 * twice, too many) is not added – the reason shows under the field, tied to it (aria-describedby) and read out.
 */
export function ChipInput({ value, onChange, placeholder, className }: { value: string[]; onChange: (v: string[]) => void; placeholder: string; className?: string }) {
  const { t } = useTranslation()
  const fieldId = useFieldId()
  const problemId = useId()
  const [text, setText] = useState("")
  const [problem, setProblem] = useState<string | null>(null)
  const add = (raw: string) => {
    let next = value
    for (const w of splitWords(raw)) {
      const why = wordProblem(w, next)
      if (why) {
        setProblem(t(why, { word: w }))
        return false
      }
      next = [...next, normalizeWord(w)]
    }
    setProblem(null)
    if (next !== value) onChange(next)
    return true
  }
  const keys = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault()
      if (text.trim() && add(text)) setText("")
    } else if (e.key === "Backspace" && !text && value.length) {
      onChange(value.slice(0, -1))
    }
  }
  return (
    <div className="space-y-1">
      <div
        className={cn(
          // the Fluent field of components/ui/input.tsx: a neutral stroke with a darker bottom edge, the brand-blue bottom line on focus
          "flex min-h-8 w-full flex-wrap items-center gap-1 rounded-md border border-input border-b-stroke-acc bg-card px-2 py-1 text-sm transition-colors hover:border-stroke-acc focus-within:border-b-primary focus-within:shadow-[inset_0_-1px_0_0_var(--primary)]",
          problem && "border-destructive border-b-destructive focus-within:border-b-destructive focus-within:shadow-[inset_0_-1px_0_0_var(--destructive)]",
          className,
        )}
      >
        {value.map((w) => (
          <span key={w} className="inline-flex items-center gap-1 rounded-sm border bg-surface-2 px-1.5 py-0.5 text-xs">
            <bdi>{w}</bdi>
            <button
              type="button"
              aria-label={t("notify.wordRemove", { word: w })}
              onClick={() => onChange(value.filter((x) => x !== w))}
              className="rounded-sm text-muted-foreground outline-none hover:text-foreground focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-ring"
            >
              <Dismiss16Regular className="size-3" />
            </button>
          </span>
        ))}
        <input
          id={fieldId}
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setProblem(null)
          }}
          onKeyDown={keys}
          onBlur={() => text.trim() && add(text) && setText("")}
          aria-invalid={problem ? true : undefined}
          aria-describedby={problem ? problemId : undefined}
          placeholder={value.length ? "" : placeholder}
          maxLength={200}
          className="min-w-24 flex-1 bg-transparent px-1 py-0.5 outline-none placeholder:text-muted-foreground"
        />
      </div>
      {problem && (
        <p id={problemId} role="alert" className="text-xs text-destructive">
          {problem}
        </p>
      )}
    </div>
  )
}
