#!/usr/bin/env bash
#
# NodeLock - Clang source-based coverage with MC/DC.
#
# Configures a dedicated build directory with Clang, runs the test suite with
# LLVM profile output, merges the profiles, and prints the MC/DC summary for
# src/ (tests and third_party are excluded).
#
# Requirements: Clang 18+ (for -fcoverage-mcdc), llvm-profdata, llvm-cov,
# Ninja, and a Linux host.  Override the tools with environment variables:
#
#   CLANG=/usr/lib/llvm-20/bin/clang \
#   LLVM_COV=/usr/lib/llvm-20/bin/llvm-cov \
#   LLVM_PROFDATA=/usr/lib/llvm-20/bin/llvm-profdata \
#   ./scripts/coverage-clang.sh
#
# SPDX-License-Identifier: MIT
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build-cov}"
PROF_DIR="${PROF_DIR:-$BUILD_DIR/profdata}"
CLANG="${CLANG:-clang}"
CXX="${CXX:-clang++}"
LLVM_COV="${LLVM_COV:-llvm-cov}"
LLVM_PROFDATA="${LLVM_PROFDATA:-llvm-profdata}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
IGNORE='(tests/|third_party/)'
# NODELOCK_TPM defaults to ON, so the coverage build requires tpm2-tss and a
# running TPM.  Point it at a software TPM (swtpm) with NODELOCK_TPM_TCTI, e.g.
#   NODELOCK_TPM_TCTI='swtpm:host=127.0.0.1,port=2321' ./scripts/coverage-clang.sh
NODELOCK_TPM="${NODELOCK_TPM:-ON}"
NODELOCK_TPM_TCTI="${NODELOCK_TPM_TCTI:-}"

rm -rf "$PROF_DIR"
mkdir -p "$PROF_DIR"

cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER="$CLANG" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    -DNODELOCK_CRYPTO=monocypher \
    -DNODELOCK_COVERAGE=ON \
    -DNODELOCK_FAULT_INJECTION=ON \
    -DNODELOCK_TPM="$NODELOCK_TPM" \
    -DNODELOCK_TPM_TCTI="$NODELOCK_TPM_TCTI"

cmake --build "$BUILD_DIR" -j "$JOBS"

LLVM_PROFILE_FILE="$PROF_DIR/%p.profraw" \
    ctest --test-dir "$BUILD_DIR" --output-on-failure

"$LLVM_PROFDATA" merge -sparse "$PROF_DIR"/*.profraw \
    -o "$PROF_DIR/merged.profdata"

echo
echo "== MC/DC summary (src/ only) =="
REPORT="$PROF_DIR/mcdc-summary.txt"
"$LLVM_COV" report "$BUILD_DIR/nodelock-tests" \
    -instr-profile="$PROF_DIR/merged.profdata" \
    -show-mcdc-summary \
    -ignore-filename-regex="$IGNORE" | tee "$REPORT"

DETAIL="$PROF_DIR/mcdc.txt"
"$LLVM_COV" show "$BUILD_DIR/nodelock-tests" \
    -instr-profile="$PROF_DIR/merged.profdata" \
    -show-mcdc \
    -ignore-filename-regex="$IGNORE" > "$DETAIL"

if [ -n "${MCDC_MIN:-}" ]; then
    bash "$ROOT/scripts/check-mcdc.sh" "$REPORT" "$MCDC_MIN"
fi

echo
echo "Per-decision detail written to $DETAIL"
echo "Look for decisions below 100%; tests/MCDC.md explains the known gaps."
