import { Logo } from "@/components/cobe/common"
import { cn } from "@/lib/utils"

/**
 * Sign-in frame in the look of the app: the same 48 px header (the logo) on the neutral page colour, and one panel in
 * the middle with the form. Buttons keep the app's blue. No language or theme switch here: before signing in a stored
 * choice of this browser decides, otherwise the browser (its language, the system's light or dark); afterwards the
 * account menu.
 */
export function AuthLayout({ children, wide = false }: { children: React.ReactNode; wide?: boolean }) {
  return (
    <div className="flex min-h-svh flex-col bg-background">
      <header className="flex h-12 shrink-0 items-center border-b bg-header px-4">
        <Logo />
      </header>
      <main className="flex flex-1 items-start justify-center px-4 py-10 sm:items-center sm:pb-24">
        <div className={cn("w-full min-w-0 rounded-lg border bg-card p-4 text-card-foreground shadow-card sm:p-10", wide ? "max-w-2xl" : "max-w-[440px]")}>{children}</div>
      </main>
    </div>
  )
}
