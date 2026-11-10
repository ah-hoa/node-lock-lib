# MC/DC coverage

This document records how NodeLock measures Modified Condition/Decision
Coverage (MC/DC) for the library sources and what the remaining gaps are.

MC/DC is measured with Clang's source-based instrumentation
(`-fcoverage-mcdc`), which reports the independent effect of every condition
inside a boolean decision. Only `src/` is measured; `tests/` and
`third_party/` are excluded.

## Toolchain

- Clang 18 or newer (the first release with `-fcoverage-mcdc`)
- `llvm-profdata` and `llvm-cov` from the same LLVM release
- Ninja and a CTest-capable CMake 3.16+
- A Linux host (the coverage build selects the Monocypher backend)

On Ubuntu the tools are usually under `/usr/lib/llvm-18/bin/`.

## Quick run

The repeatable helper configures, builds, tests, merges profiles, and prints
the summary. It enables the test-only fault-injection layer so the platform
error paths are exercised:

```sh
CLANG=/usr/lib/llvm-18/bin/clang \
LLVM_COV=/usr/lib/llvm-18/bin/llvm-cov \
LLVM_PROFDATA=/usr/lib/llvm-18/bin/llvm-profdata \
MCDC_MIN=80 \
./scripts/coverage-clang.sh
```

`MCDC_MIN` is optional; when set, `scripts/check-mcdc.sh` fails the run if the
total MC/DC percentage drops below the threshold.

## Manual run

```sh
cmake -S . -B build-cov -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=/usr/lib/llvm-18/bin/clang \
    -DCMAKE_CXX_COMPILER=/usr/lib/llvm-18/bin/clang++ \
    -DNODELOCK_CRYPTO=monocypher \
    -DNODELOCK_COVERAGE=ON \
    -DNODELOCK_FAULT_INJECTION=ON

cmake --build build-cov -j

rm -rf /tmp/nl-prof && mkdir -p /tmp/nl-prof
LLVM_PROFILE_FILE=/tmp/nl-prof/%p.profraw ctest --test-dir build-cov

/usr/lib/llvm-18/bin/llvm-profdata merge -sparse /tmp/nl-prof/*.profraw \
    -o /tmp/nl-prof/merged.profdata
```

Summary with MC/DC percentages:

```sh
/usr/lib/llvm-18/bin/llvm-cov report ./build-cov/nodelock-tests \
    -instr-profile=/tmp/nl-prof/merged.profdata \
    -show-mcdc-summary \
    -ignore-filename-regex='(tests/|third_party/)'
```

Per-decision test vectors:

```sh
/usr/lib/llvm-18/bin/llvm-cov show ./build-cov/nodelock-tests \
    -instr-profile=/tmp/nl-prof/merged.profdata \
    -show-mcdc \
    -ignore-filename-regex='(tests/|third_party/)' > /tmp/mcdc.txt
```

Each decision block lists its conditions and the observed `(condition
values) => result` vectors. A decision at 100% has an independent pair for
every condition; a lower percentage identifies the condition that was never
shown to change the outcome on its own.

## Current results

Measured with Clang 18.1.3 on Ubuntu 24.04 (GCC 13.3 system toolchain,
Monocypher backend), NodeLock 1.1.0:

| File | MC/DC conditions | Missed | MC/DC | Lines | Branches |
| --- | ---: | ---: | ---: | ---: | ---: |
| `src/core/base64.c` | 22 | 1 | 95.45% | 100.00% | 100.00% |
| `src/core/crl.c` | 40 | 3 | 92.50% | 89.42% | 88.61% |
| `src/core/fingerprint.c` | 36 | 5 | 86.11% | 93.44% | 92.47% |
| `src/core/key.c` | 24 | 3 | 87.50% | 87.76% | 88.00% |
| `src/core/license.c` | 102 | 19 | 81.37% | 89.49% | 86.95% |
| `src/core/node.c` | 68 | 3 | 95.59% | 91.74% | 92.28% |
| `src/core/sign.c` | 67 | 6 | 91.04% | 87.09% | 87.25% |
| `src/core/store.c` | 57 | 19 | 66.67% | 86.40% | 79.41% |
| `src/core/tlv.c` | 6 | 0 | 100.00% | 100.00% | 100.00% |
| `src/core/util.c` | 58 | 4 | 93.10% | 94.90% | 93.89% |
| `src/crypto/crypto_monocypher.c` | 5 | 0 | 100.00% | 93.48% | 86.36% |
| `src/platform/fault_inject.c` | 37 | 11 | 70.27% | 94.38% | 82.61% |
| `src/platform/platform_linux.c` | 108 | 35 | 67.59% | 87.90% | 81.75% |
| `src/platform/tpm_linux.c` | 2 | 1 | 50.00% | 100.00% | 92.86% |
| **TOTAL** | **632** | **110** | **82.59%** | **90.38%** | **87.63%** |

Notes:

- The coverage build enables `NODELOCK_FAULT_INJECTION=ON`, so the
  `src/platform/fault_inject.c` helper is measured and the fault tests drive
  the file, directory, random, clock and fake-TPM error paths in
  `platform_linux.c`.
- The coverage build runs on Linux, so `platform_windows.c` and
  `tpm_windows.c` do not appear. They are compiled and exercised by the MSVC
  test run but are not MC/DC-instrumented there.
- The Monocypher backend is used for coverage; the libsodium backend is built
  and tested separately (`build-linux`) to keep both implementations in sync.
- The Linux TPM path requires `tpm2-tss` and `/dev/tpmrm0`, so it is compiled
  out of the coverage build. `tpm_linux.c` therefore contributes only its
  stubs; the fake TPM backend covers the caller-side TPM logic.
- Fault injection is test-only and off by default. Production builds do not
  contain any of these hooks.

## Remaining gaps

The ~60 decisions below 100% (110 missed condition pairs) fall into five
groups. None of the unreachable ones is reachable from the public API on the
coverage host without additional environment simulation or a real TPM.

### 1. Static internal helpers with NULL/empty guards

These helpers are only called from one place with already-validated
arguments, so their defensive branches cannot be reached through the public
API.

| Location | Decision |
| --- | --- |
| `src/core/license.c:46` | `nl_license_text_split` argument guard |
| `src/core/license.c:80` | `nl_license_payload_split` argument guard |
| `src/core/crl.c:155` | `nl_crl_text_split` argument guard |
| `src/core/fingerprint.c:18` | `nl_machine_add_part` name/value guard |
| `src/core/store.c:33` | `nl_join_path` argument guard |
| `src/core/store.c:42` | `nl_join_path` trailing-separator check (callers always pass a clean directory) |
| `src/core/store.c:133` | `nl_clock_encode` argument guard |
| `src/core/store.c:158` | `nl_clock_decode` argument guard (partial) |
| `src/core/store.c:172` | `nl_clock_decode` expected-id guard (partial) |
| `src/core/store.c:372` | `nl_crl_pin_decode` argument guard |
| `src/core/sign.c:340` | `nl_validate_terms` argument guard |
| `src/platform/platform_linux.c:227` | `nl_linux_mkdir_p` empty-path guard (paths are always non-empty) |
| `src/platform/platform_linux.c:263` | `nl_platform_app_dir` snprintf negative-return guard |
| `src/platform/platform_linux.c:490` | `nl_linux_anchor_path` snprintf negative-return guard |
| `src/platform/platform_linux.c:494` | `nl_linux_anchor_path` non-positive-length guard |
| `src/platform/platform_linux.c:596` | `nl_platform_anchor_write` no-separator guard (paths always contain `/`) |
| `src/platform/platform_linux.c:605` | `nl_linux_add_part` value guard |
| `src/platform/tpm_linux.c:407` | TPM stub output guard |
| `src/platform/fault_inject.c:39` | `fi_copy` argument guard |
| `src/platform/fault_inject.c:82` | `nl_fi_clear_files` bounds |
| `src/platform/fault_inject.c:94` | `nl_fi_reset` bounds |
| `src/platform/fault_inject.c:121` | `nl_fi_path_filter` length guard |
| `src/platform/fault_inject.c:139` | `nl_fi_should_fail` bounds |
| `src/platform/fault_inject.c:147` | `nl_fi_should_fail` path filter |
| `src/platform/fault_inject.c:240` | fake-TPM seal size guard |
| `src/platform/fault_inject.c:271` | fake-TPM unseal size guard |
| `src/platform/fault_inject.c:300` | fake-TPM unseal allocation guard |

### 2. Post-validation `snprintf` truncation checks

Every one of these follows an explicit capacity check that already guarantees
the formatted text fits. The truncation branch is defensive and cannot be
falsified by any input.

| Location | Decision |
| --- | --- |
| `src/core/key.c:40` | public-key text length check |
| `src/core/license.c:723` | license text length check |
| `src/core/license.c:821` | `nl_license_to_text` write length check |
| `src/core/node.c:447` | node request text length check |
| `src/core/sign.c:644` | CRL text length check |
| `src/core/util.c:258` | `nl_format_date_utc` length check |
| `src/platform/platform_linux.c:357` | write-file path length check |
| `src/platform/platform_linux.c:596` | anchor app-dir length check |
| `src/platform/platform_linux.c:637` | anchor replace-line length check |
| `src/platform/platform_linux.c:650` | anchor copy-line length check |
| `src/platform/platform_linux.c:670` | anchor write length check |

### 3. Logically impossible condition legs

- `src/core/fingerprint.c:251` — `matched == part_count && matched > 0`:
  `part_count` is validated as non-zero, so `matched > 0` is implied when the
  equality holds.
- `src/core/fingerprint.c:70` — the endorsement-key hash success and hex
  encode success legs cannot both be falsified independently with the fake
  backend.
- `src/core/key.c:69` — a 64-character hex string always decodes to 32 bytes,
  so `n == NL_PUBLIC_KEY_BYTES` cannot be false after a successful decode.
- `src/core/license.c:446` — the trailing-whitespace loop's `len > 0` false leg
  requires an all-whitespace file that still starts with `NLL1.`, which is
  contradictory.
- `src/core/license.c:547` — the clock rollback handling only runs when
  `opts != NULL`, so the `opts == NULL` leg inside it is always false.
- `src/core/license.c:668` — `st == NL_OK || st == NL_E_NOT_FOUND` for the
  CRL pin read: the two statuses are mutually exclusive results of a single
  call, so one leg exists only when the other cannot.
- `src/core/license.c:688` — the tamper/rollback escalation runs only when a
  clock block was read, so its `opts == NULL` and no-flags legs cannot be
  exercised together with the corruption that triggers the branch.
- `src/core/license.c:710` — the CRL freshness block requires
  `opts != NULL` (and non-NULL CRL data plus a usable store), leaving the
  individual NULL legs of that conjunction without independent pairs.
- `src/core/node.c:247` — `count < NL_MAX_MACHINE_PARTS` cannot fail because
  `part_count` is capped at the same limit and `count` increments at most once
  per part.
- `src/core/util.c:164` — `nl_days_in_month` is only called with months 1–12.
- `src/core/base64.c:80` — the remaining leg is a guard combination that no
  valid decode call produces.

### 4. Clang 18 MC/DC limitation: loop-embedded first conditions

A minimal reproduction (`build-cov` experiments with Clang 18.1.3) shows that
for the first condition of an `&&` chain inside a loop body, the
`{F, -}` short-circuit vector is recorded by `llvm-profdata` but never paired
by `llvm-cov`, even though the corresponding line executes. In straight-line
code the same two-condition pattern pairs normally. Affected decisions:

- `src/platform/platform_linux.c:331, 367, 729` — write/read loop completion
  conditions and the real-file whitespace-trim loop.
- `src/platform/platform_linux.c:559, 633` — the anchor parse loops' record
  match condition (`space != NULL && ...`): the no-space line executes and
  produces `{F, -, -}`, but C1 never pairs.
- `src/platform/platform_linux.c:799` — VM needle loop
  (`contains(vendor, ...) || contains(product, ...)`): the vendor hit pairs
  but the product-only hit does not.
- `src/core/store.c` and `src/core/license.c` — record scan loops with the
  same shape.

A sanitizer-level or LLVM upgrade may recover these pairs; they are
structurally not coverable on the pinned Clang 18 toolchain.

### 5. Platform I/O failures, environment fallbacks and TPM paths

- `src/platform/platform_linux.c:196` — the `/dev/urandom` fallback and its
  fault-injection hook never execute because the `getrandom` syscall
  succeeds on the coverage host.
- `src/platform/platform_linux.c:315` — the `st_size < 0` leg after a
  successful `fstat` cannot occur.
- `src/platform/platform_linux.c:690` — the CPUID hypervisor-bit detection
  depends on the host CPU; the decision legs are exercised only when the
  compiler realizes the `cpuid` path, and the coverage host reaches a single
  outcome.
- `src/platform/platform_linux.c:729` — the whitespace-trim arms for real
  files (`\r`, space, tab tails) are only reachable when fault injection is
  disabled and real DMI/sysfs files are redirected; the virtual-file fault
  path (line 710) covers the equivalent legs.
- Environment fallbacks (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `HOME` legs in
  `nl_linux_anchor_path` and `nl_platform_app_dir`), fresh-directory
  creation, `mkdir` failures, and the CPU-info parse arms are covered by
  `tests/test_platform.c` and `tests/test_fault.c`.
- `src/platform/tpm_linux.c` — the whole module is compiled as stubs without
  `NODELOCK_HAVE_TSS2` and a usable `/dev/tpmrm0`. The fake TPM backend covers
  the caller-side success and failure paths.
- `src/core/sign.c:87` — the random-salt failure path needs an RNG fault. The
  Monocypher backend is covered; the libsodium backend uses its own generator,
  so the same injection point is not available.

## Improving coverage

If you add tests, target the fourth group first; groups 1–3 are defensive or
logically impossible and are intentionally left uncovered. The test runner
accepts a substring filter, which is handy while iterating:

```sh
./build-cov/nodelock-tests mcdc_round2
```

The MC/DC-oriented tests live in `tests/test_mcdc.c` and
`tests/test_mcdc_more.c`; the latter contains `test_mcdc_round2`, which covers
TLV overflow guards, truncated sub-containers, keypair parser gaps, and issue
term validation. The environment-driven anchor and app-directory legs
(`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `HOME`) live in `tests/test_platform.c`;
fault-injection tests live in `tests/test_fault.c` and only run when
`NODELOCK_FAULT_INJECTION=ON`; they are a no-op in normal builds.

GitHub Actions runs the coverage job with `MCDC_MIN=80`, so a regression below
the documented total fails CI.
