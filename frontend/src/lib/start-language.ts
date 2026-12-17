/** The language before anybody chose one (the sign-in and setup pages have no switch – it is in the account menu after
 *  signing in): a stored choice, otherwise the browser's language – English for "en…", German for everything else. */
export function startLanguage(saved: string | null, browser: readonly string[] | undefined): "de" | "en" {
  if (saved === "en" || saved === "de") return saved
  const first = browser?.find((l) => !!l)?.toLowerCase() ?? ""
  return first.startsWith("en") ? "en" : "de"
}
