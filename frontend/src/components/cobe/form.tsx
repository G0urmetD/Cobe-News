import { useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"
import { LockClosed16Regular } from "@fluentui/react-icons/headless/svg/lock-closed"
import { MoreText } from "@/components/cobe/common"
import { Switch } from "@/components/ui/switch"
import { Label } from "@/components/ui/label"
import { FieldIdContext, FieldLabelIdContext, FieldLabelTextContext } from "@/components/ui/field-context"
import { cn } from "@/lib/utils"

/** A labelled toggle row – the standard replacement for checkboxes throughout the app. */
export function ToggleRow({
  label,
  description,
  defaultChecked = false,
  checked,
  onCheckedChange,
  disabled,
  className,
  children,
}: {
  label: React.ReactNode
  description?: React.ReactNode
  defaultChecked?: boolean
  checked?: boolean
  onCheckedChange?: (v: boolean) => void
  disabled?: boolean
  className?: string
  children?: React.ReactNode
}) {
  const id = useId()
  const [inner, setInner] = useState(defaultChecked)
  const value = checked ?? inner
  return (
    <div className={cn("flex flex-col gap-3 py-3.5", className)}>
      <div className="flex items-start justify-between gap-6">
        <div className="min-w-0 space-y-0.5">
          <Label htmlFor={id} className="text-sm font-medium">
            {label}
          </Label>
          {description && <div className="text-xs leading-relaxed text-muted-foreground">{description}</div>}
        </div>
        <Switch
          id={id}
          checked={value}
          disabled={disabled}
          onCheckedChange={(v) => {
            setInner(v)
            onCheckedChange?.(v)
          }}
          className="mt-0.5"
        />
      </div>
      {children && value && <div className="flex flex-col gap-3 border-l pl-4">{children}</div>}
    </div>
  )
}

export function Field({
  label,
  hint,
  children,
  className,
  htmlFor,
}: {
  label: React.ReactNode
  hint?: React.ReactNode
  children: React.ReactNode
  className?: string
  htmlFor?: string
}) {
  // the label points at the control: its own id (htmlFor) or one given to the first Input/Select/Textarea inside
  const auto = useId()
  const id = htmlFor ?? auto
  // what names a control that is no input (MultiSelect: aria-labelledby): the label – or only its text, when an
  // <Explained/> in it carries the text's id (its info button is no part of the name)
  const labelId = `${auto}-label`
  const [ownText, setOwnText] = useState(false)
  const labelText = useMemo(() => ({ id: `${auto}-text`, use: setOwnText }), [auto])
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <Label htmlFor={id} id={labelId} className="text-[13px] font-medium">
        <FieldLabelTextContext.Provider value={labelText}>{label}</FieldLabelTextContext.Provider>
      </Label>
      <FieldIdContext.Provider value={htmlFor ? undefined : auto}>
        <FieldLabelIdContext.Provider value={ownText ? labelText.id : labelId}>{children}</FieldLabelIdContext.Provider>
      </FieldIdContext.Provider>
      {hint && (
        // [overflow-wrap:anywhere]: a long path or URL in a hint breaks instead of widening the form
        <p className="text-xs [overflow-wrap:anywhere] text-muted-foreground">
          <MoreText>{hint}</MoreText>
        </p>
      )}
    </div>
  )
}

/**
 * The main on/off switch of an integration: a neutral card with the switch on the right. Everything below it stays
 * locked (<LockedFields/>) until it is switched on, which the muted lock line says.
 */
export function EnableCard({
  label,
  description,
  checked,
  onCheckedChange,
  lockHint = true,
}: {
  label: React.ReactNode
  description?: React.ReactNode
  checked: boolean
  onCheckedChange: (v: boolean) => void
  /** false where the fields below stay editable while it is off (set up and check first, switch on last) */
  lockHint?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <div className="flex items-start justify-between gap-6 rounded-md border bg-card p-3.5">
      <div className="min-w-0 space-y-1">
        <Label htmlFor={id} className="text-sm font-semibold">
          {label}
        </Label>
        {description && <div className="text-xs leading-relaxed text-muted-foreground">{description}</div>}
        {!checked && lockHint && (
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <LockClosed16Regular className="size-3.5" /> {t("form.enableFirst")}
          </p>
        )}
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onCheckedChange} className="mt-0.5" />
    </div>
  )
}

/** Disables every input, select, toggle and button inside while `locked` (native <fieldset disabled>). */
export function LockedFields({ locked, className, children }: { locked: boolean; className?: string; children: React.ReactNode }) {
  return (
    <fieldset disabled={locked} className={cn("min-w-0 transition-opacity", locked && "[&_label]:opacity-60 [&_p]:opacity-60", className)}>
      {children}
    </fieldset>
  )
}
