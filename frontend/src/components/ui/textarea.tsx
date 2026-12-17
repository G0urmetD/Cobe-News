import * as React from "react"
import { cn } from "cn"
import { useFieldId } from "@/components/ui/field-context"

// text areas grow with their content instead of having a drag handle. Browsers with CSS `field-sizing`
// do it natively; for the others (older Safari/Firefox) the height is adjusted on every change.
const nativeAutosize = typeof CSS !== "undefined" && CSS.supports?.("field-sizing", "content")

function Textarea({ className, ref, onInput, id, ...props }: React.ComponentProps<"textarea">) {
  const fieldId = useFieldId()
  const inner = React.useRef<HTMLTextAreaElement | null>(null)
  const fit = React.useCallback(() => {
    const el = inner.current
    if (nativeAutosize || !el) return
    el.style.height = "auto"
    el.style.height = `${el.scrollHeight + (el.offsetHeight - el.clientHeight)}px`
  }, [])
  React.useLayoutEffect(fit, [fit, props.value])
  return (
    <textarea
      ref={(el) => {
        inner.current = el
        if (typeof ref === "function") ref(el)
        else if (ref) ref.current = el
      }}
      data-slot="textarea"
      id={id ?? fieldId}
      onInput={(e) => {
        fit()
        onInput?.(e)
      }}
      className={cn(
        "flex field-sizing-content max-h-[60vh] min-h-16 w-full resize-none overflow-y-auto rounded-md border border-input border-b-stroke-acc bg-card px-2.5 py-2 text-base transition-colors outline-none placeholder:text-muted-foreground hover:border-stroke-acc focus-visible:border-b-primary focus-visible:shadow-[inset_0_-1px_0_0_var(--primary)] disabled:cursor-not-allowed disabled:border-border disabled:bg-surface-2 disabled:opacity-60 aria-invalid:border-destructive aria-invalid:border-b-destructive aria-invalid:shadow-[inset_0_-1px_0_0_var(--destructive)] md:text-sm",
        className,
      )}
      {...props}
    />
  )
}

export { Textarea }
