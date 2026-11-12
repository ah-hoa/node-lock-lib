#!/usr/bin/env bash
# Debug helper: print full vector blocks for MC/DC decisions with uncovered
# condition pairs.  usage: full-gaps.sh <mcdc.txt> <file-name-substring>
F="${1:?}"
PAT="${2:?}"
awk -v pat="$PAT" '
/^[^ ].*\.c:$/ { inTarget = ($0 ~ pat) }
inTarget && /MC\/DC Decision Region/ { reg=$0; block=""; nmiss=0; showing=1 }
inTarget && showing && /------/ {
    if (nmiss > 0) { print reg; print block; print "====" }
    showing=0; nmiss=0; block=""
}
inTarget && showing { block = block $0 "\n"; if ($0 ~ /Pair: not covered/) nmiss++ }
' "$F"
