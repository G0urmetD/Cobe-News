import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"
import { Slot } from "radix-ui"

const buttonVariants = cva(
  // Fluent 2 buttons – 4 px corners, semibold, no shadow and no press offset; focus is a 2 px outline in the brand blue
  "group/button inline-flex shrink-0 items-center justify-center rounded-md border border-transparent bg-clip-padding text-sm font-semibold whitespace-nowrap transition-colors outline-none select-none focus-visible:outline-2 focus-visible:outline-solid focus-visible:outline-offset-1 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        // primary: the one blue fill of a view
        default: "bg-brand-bg text-on-brand hover:bg-brand-bg-hover active:bg-brand-bg-pressed",
        // Fluent "secondary": a neutral stroke on the surface
        outline: "border-input bg-card text-foreground hover:border-stroke-acc hover:bg-hover active:bg-pressed aria-expanded:border-stroke-acc aria-expanded:bg-hover",
        secondary: "border-input bg-card text-foreground hover:border-stroke-acc hover:bg-hover active:bg-pressed aria-expanded:border-stroke-acc aria-expanded:bg-hover",
        // Fluent "subtle": no frame until hovered – command bars, toolbars, icon buttons
        ghost: "font-normal text-foreground hover:bg-hover active:bg-pressed aria-expanded:bg-hover",
        destructive: "border-input bg-card text-destructive hover:border-destructive/60 hover:bg-destructive/10 active:bg-destructive/15",
        link: "font-normal text-primary underline-offset-2 hover:underline",
      },
      size: {
        default: "h-8 gap-1.5 px-3 has-data-[icon=inline-end]:pr-2.5 has-data-[icon=inline-start]:pl-2.5",
        xs: "h-6 gap-1 px-2 text-xs has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-3",
        sm: "h-7 gap-1 px-2.5 text-[13px] has-data-[icon=inline-end]:pr-1.5 has-data-[icon=inline-start]:pl-1.5 [&_svg:not([class*='size-'])]:size-4",
        lg: "h-9 gap-1.5 px-4 has-data-[icon=inline-end]:pr-3 has-data-[icon=inline-start]:pl-3",
        icon: "size-8",
        "icon-xs": "size-6 [&_svg:not([class*='size-'])]:size-3.5",
        "icon-sm": "size-7",
        "icon-lg": "size-9 [&_svg:not([class*='size-'])]:size-5",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
)

function Button({
  className,
  variant = "default",
  size = "default",
  asChild = false,
  disabled,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
  }) {
  const Comp = asChild ? Slot.Root : "button"
  const off = disabled
  // Local change: a disabled button gets no pointer events – its title ("why not") would never show. With a title it stays
  // the same element (no remount, focus stays) and is only marked disabled: hover shows the reason, clicks do nothing.
  if (off && props.title && !asChild) {
    const { onClick: _onClick, ...rest } = props
    return (
      <Comp
        data-slot="button"
        data-variant={variant}
        data-size={size}
        className={cn(buttonVariants({ variant, size, className }), "cursor-not-allowed opacity-50")}
        aria-disabled
        {...rest}
        data-button=""
        type={props.type === "submit" ? "button" : props.type}
        onClick={(e: React.MouseEvent) => e.preventDefault()}
      />
    )
  }
  // `data-button`, set last: a menu or popover trigger around the button replaces its data-slot – what styles the buttons of
  // a bar (the header, CommandBar) asks for this one, or it misses exactly those
  return <Comp data-slot="button" data-variant={variant} data-size={size} className={cn(buttonVariants({ variant, size, className }))} disabled={off} {...props} data-button="" />
}

export { Button, buttonVariants }
