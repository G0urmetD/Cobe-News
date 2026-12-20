import * as React from "react"
import { cn } from "cn"
import { useFieldId } from "@/components/ui/field-context"

function Input({ className, type, id, ...props }: React.ComponentProps<"input">) {
  const fieldId = useFieldId()
  return (
    <input
      type={type}
      id={id ?? fieldId}
      data-slot="input"
      className={cn(
        // Fluent 2 field – neutral stroke with a darker bottom edge, on focus a brand-blue bottom line
        "h-8 w-full min-w-0 rounded-md border border-input border-b-stroke-acc bg-card px-2.5 py-1 text-base transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground hover:border-stroke-acc focus-visible:border-b-primary focus-visible:shadow-[inset_0_-1px_0_0_var(--primary)] disabled:pointer-events-none disabled:cursor-not-allowed disabled:border-border disabled:bg-surface-2 disabled:opacity-60 aria-invalid:border-destructive aria-invalid:border-b-destructive aria-invalid:shadow-[inset_0_-1px_0_0_var(--destructive)] md:text-sm",
        className,
      )}
      {...props}
    />
  )
}

export { Input }
