#!/usr/bin/env bash
# Print numbered source lines: lines.sh <file> <start> <end>
awk 'NR>='"$2"' && NR<='"$3"' {printf "%d: %s\n", NR, $0}' "$1"
