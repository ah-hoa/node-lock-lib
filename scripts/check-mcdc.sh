#!/usr/bin/env bash
#
# NodeLock - enforce a minimum MC/DC percentage from an llvm-cov report.
#
# Usage:
#   scripts/check-mcdc.sh <llvm-cov-report.txt> [minimum-percent]
#
# The report must be produced with `llvm-cov report -show-mcdc-summary`.
# The last percentage on the TOTAL row is the MC/DC coverage; the earlier
# columns are region, function, line and branch coverage.
#
# The threshold defaults to MCDC_MIN (or 90 when neither is set).
#
# SPDX-License-Identifier: MIT
set -euo pipefail

REPORT="${1:-}"
MIN="${2:-${MCDC_MIN:-90}}"

if [ -z "$REPORT" ] || [ ! -f "$REPORT" ]; then
    echo "usage: $0 <llvm-cov-report.txt> [minimum-percent]" >&2
    exit 2
fi

awk -v min="$MIN" '
    $1 == "TOTAL" {
        for (i = 1; i <= NF; ++i) {
            if ($i ~ /^[0-9]+(\.[0-9]+)?%$/) {
                pct = $i
            }
        }
    }
    END {
        if (pct == "") {
            print "check-mcdc: no TOTAL row with an MC/DC percentage" > "/dev/stderr"
            exit 2
        }
        value = pct
        sub(/%$/, "", value)
        printf "MC/DC total: %s%% (minimum %s%%)\n", value, min
        if (value + 0 < min + 0) {
            print "check-mcdc: MC/DC coverage is below the required threshold" > "/dev/stderr"
            exit 1
        }
    }
' "$REPORT"
