import { useTheme } from "@/lib/theme"
import { Toaster as Sonner, type ToasterProps } from "sonner"
// the toasts' CSS as a file of this origin – the build keeps sonner from injecting it as a <style> (src/lib/no-inline-styles.ts)
import "sonner/dist/styles.css"
import { CheckmarkCircle16Regular } from "@fluentui/react-icons/headless/svg/checkmark-circle"
import { DismissCircle16Regular } from "@fluentui/react-icons/headless/svg/dismiss-circle"
import { Info16Regular } from "@fluentui/react-icons/headless/svg/info"
import { SpinnerIos16Regular } from "@fluentui/react-icons/headless/svg/spinner-ios"
import { Warning16Regular } from "@fluentui/react-icons/headless/svg/warning"

const Toaster = ({ ...props }: ToasterProps) => {
  const { theme = "system" } = useTheme()

  return (
    <Sonner
      theme={theme as ToasterProps["theme"]}
      // pointer-events-auto: a modal drawer or dialog sets pointer-events: none on <body> – the toasts' buttons
      // ("Rückgängig", "Zur Liste") must stay clickable while one is open; width-before-scroll-bar: and stay in place
      // while the page's scrollbar is hidden
      className="toaster group width-before-scroll-bar pointer-events-auto"
      icons={{
        // Fluent: a neutral toast, the meaning in the icon's colour (no tinted toast)
        success: <CheckmarkCircle16Regular className="size-4 text-success" />,
        info: <Info16Regular className="size-4 text-primary" />,
        warning: <Warning16Regular className="size-4 text-warning" />,
        error: <DismissCircle16Regular className="size-4 text-destructive" />,
        loading: <SpinnerIos16Regular className="size-4 animate-spin text-primary" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "transparent",
          "--border-radius": "8px",
        } as React.CSSProperties
      }
      toastOptions={{
        classNames: {
          toast: "cn-toast shadow-menu! dark:border-border!",
        },
      }}
      {...props}
    />
  )
}

export { Toaster }
