#!/usr/bin/env bash
# List uncovered MC/DC decision lines per file.
F="${1:?}"
cd "$(dirname "$0")/.." || exit 1
for p in "core/license" "core/store" "core/sign" "core/util" "core/fingerprint" \
         "core/key" "core/node" "core/crl" "core/base64" "platform/fault_inject" \
         "platform/platform_linux"; do
    echo "== $p =="
    bash scripts/full-gaps.sh "$F" "$p" | grep 'Decision Region' |
        sed 's/.*Region (//;s/).*//' | sort -u | tr '\n' ' '
    echo
done
