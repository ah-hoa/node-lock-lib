#!/usr/bin/env bash
# Debug helper: list MC/DC decisions with uncovered condition pairs.
# usage: debug-mcdc.sh <mcdc.txt> <file-name-substring> [source-prefix-lines-to-show]
F="${1:?}"
PAT="${2:?}"
awk -v pat="$PAT" '
/^[^ ].*\.c:$/ { inTarget = ($0 ~ pat) }
inTarget && /MC\/DC Decision Region/ { reg=$0; pairs=""; nmiss=0; showing=1 }
inTarget && showing && /Pair:/ {
    pairs = pairs " | " $0
    if ($0 ~ /not covered/) nmiss++
}
inTarget && showing && /Number of Conditions/ { cond=$0 }
inTarget && showing && /------/ {
    if (nmiss > 0) {
        print reg "   [" cond "] uncovered=" nmiss
        print "    " pairs
    }
    showing=0; nmiss=0
}
' "$F"
