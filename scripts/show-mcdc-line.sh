#!/usr/bin/env bash
# Show the full MC/DC decision block for a given source file+line.
# usage: show-mcdc-line.sh <mcdc.txt> <file-substring> <line>
F="$1"; PAT="$2"; LINE="$3"
awk -v pat="$PAT" -v line="$LINE" '
/^[^ ].*\.c:$/ { inTarget = ($0 ~ pat) }
inTarget && /MC\/DC Decision Region/ {
    block = $0; grab = 0
    if (match($0, /\(([0-9]+):[0-9]+\)/)) {
        l = substr($0, RSTART+1, RINDEX)
    }
    block = $0 "\n"
    grab = ($0 ~ "\\(" line ":[0-9]+\\)")
}
inTarget && grab { block = block $0 "\n" }
inTarget && grab && /------/ { printf "%s", block; grab = 0 }
' "$F"
