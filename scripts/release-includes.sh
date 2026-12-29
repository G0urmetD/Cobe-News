#!/bin/sh
# The line of the release notes that names the versions a release brings along: those with a section in CHANGELOG.md
# that were never released on their own (used by .github/workflows/release.yml; prints nothing when there are none).
#
#   scripts/release-includes.sh 0.1.62 CHANGELOG.md released.txt     (released.txt: one published tag per line)
set -eu
[ $# -eq 3 ] || { echo "usage: $0 <version> <CHANGELOG.md> <released tags>" >&2; exit 2; }
awk -v v="$1" '
  function num(s,  p) { split(s, p, "."); return p[1] * 1e12 + p[2] * 1e6 + p[3] }
  NR == FNR { if ($0 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) { n = num(substr($0, 2)); if (n < num(v) && n > last) last = n }; next }
  /^## [0-9]+\.[0-9]+\.[0-9]+ / { n = num($2); if (last && n > last && n < num(v)) list[++c] = $2 }
  END {
    if (!c) exit
    for (i = c; i >= 1; i--) out = out (i == c ? "" : i == 1 ? " und " : ", ") list[i]
    printf "**Enthält auch %s %s** – nicht einzeln veröffentlicht; was sie bringen, steht in der CHANGELOG.md.\n", (c == 1 ? "Version" : "die Versionen"), out
  }
' "$3" "$2"
