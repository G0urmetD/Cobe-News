import { useTranslation } from "react-i18next"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { Tone } from "@/components/cobe/badges"
import { offKeys } from "@/lib/admin-api"

/** "Deaktiviert" and why – the Teams reasons ("Kein Team mehr", "Teams ausgeschaltet") explain themselves on hover. */
export function OffPill({ reason }: { reason: string | null }) {
  const { t } = useTranslation()
  const [label, hint] = offKeys(reason)
  // "off": the empty circle and the word (no tinted pill)
  const pill = (
    <Tone color="--muted-foreground" dot>
      {t(label)}
    </Tone>
  )
  if (!hint) return pill
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span tabIndex={0} className="inline-flex">
          {pill}
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-xs">{t(hint)}</TooltipContent>
    </Tooltip>
  )
}
