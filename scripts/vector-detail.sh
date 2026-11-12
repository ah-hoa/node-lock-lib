#!/usr/bin/env bash
# Extract full vector blocks for selected decisions.
# usage: vector-detail.sh <mcdc.txt> "<file-substring>" <line> [...]
F="${1:?}"
PAT="${2:?}"
shift 2
awk -v pat="$PAT" -v lines="$*" '
BEGIN { n = split(lines, want, " "); for (i = 1; i <= n; ++i) w[want[i]] = 1 }
/^[^ ].*\.c:$/ { inT = ($0 ~ pat); get = 0 }
inT && get && /------/ { print "===="; get = 0 }
inT && get { print }
inT && /MC\/DC Decision Region/ && match($0, /\(([0-9]+):/) {
    ln = substr($0, RSTART + 1, RLENGTH - 2)
    if (ln in w) { get = 1; print "REGION line " ln }
}
' "$F"
