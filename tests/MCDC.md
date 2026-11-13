# MC/DC coverage

This document records how NodeLock measures Modified Condition/Decision
Coverage (MC/DC) for the library sources and what the remaining gaps are.

MC/DC is measured with Clang's source-based instrumentation
(`-fcoverage-mcdc`), which reports the independent effect of every condition
inside a boolean decision. Only `src/` is measured; `tests/` and
`third_party/` are excluded.

## Toolchain

- Clang 20 or newer (measured with 20.1.2; `-fcoverage-mcdc` needs 18+)
- `llvm-profdata` and `llvm-cov` from the same LLVM release
- Ninja and a CTest-capable CMake 3.16+
- A Linux host (the coverage build selects the Monocypher backend)

On Windows the same instrumentation runs through the GNU-style `clang.exe`
driver and lld; see [Windows coverage](#windows-coverage).

On Ubuntu 24.04 the tools are under `/usr/lib/llvm-20/bin/`.

## Quick run

The repeatable helper configures, builds, tests, merges profiles, and prints
the summary. It enables the test-only fault-injection layer so the platform
error paths are exercised:

```sh
CLANG=/usr/lib/llvm-20/bin/clang \
LLVM_COV=/usr/lib/llvm-20/bin/llvm-cov \
LLVM_PROFDATA=/usr/lib/llvm-20/bin/llvm-profdata \
MCDC_MIN=90 \
./scripts/coverage-clang.sh
```

`MCDC_MIN` is optional; when set, `scripts/check-mcdc.sh` fails the run if the
total MC/DC percentage drops below the threshold.

## Manual run

```sh
cmake -S . -B build-cov -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=/usr/lib/llvm-20/bin/clang \
    -DCMAKE_CXX_COMPILER=/usr/lib/llvm-20/bin/clang++ \
    -DNODELOCK_CRYPTO=monocypher \
    -DNODELOCK_COVERAGE=ON \
    -DNODELOCK_FAULT_INJECTION=ON

cmake --build build-cov -j

rm -rf /tmp/nl-prof && mkdir -p /tmp/nl-prof
LLVM_PROFILE_FILE=/tmp/nl-prof/%p.profraw ctest --test-dir build-cov

/usr/lib/llvm-20/bin/llvm-profdata merge -sparse /tmp/nl-prof/*.profraw \
    -o /tmp/nl-prof/merged.profdata
```

Summary with MC/DC percentages:

```sh
/usr/lib/llvm-20/bin/llvm-cov report ./build-cov/nodelock-tests \
    -instr-profile=/tmp/nl-prof/merged.profdata \
    -show-mcdc-summary \
    -ignore-filename-regex='(tests/|third_party/)'
```

Per-decision test vectors:

```sh
/usr/lib/llvm-20/bin/llvm-cov show ./build-cov/nodelock-tests \
    -instr-profile=/tmp/nl-prof/merged.profdata \
    -show-mcdc \
    -ignore-filename-regex='(tests/|third_party/)' > /tmp/mcdc.txt
```

Each decision block lists its conditions and the observed `(condition
values) => result` vectors. A decision at 100% has an independent pair for
every condition; a lower percentage identifies the condition that was never
shown to change the outcome on its own.

## Current results

Measured with Clang 20.1.2 on Ubuntu 24.04 (GCC 13.3 system toolchain,
Monocypher backend), NodeLock 1.1.0:

| File | MC/DC conditions | Missed | MC/DC | Lines | Branches |
| --- | ---: | ---: | ---: | ---: | ---: |
| `src/core/base64.c` | 22 | 0 | 100.00% | 100.00% | 100.00% |
| `src/core/crl.c` | 40 | 3 | 92.50% | 89.42% | 88.61% |
| `src/core/fingerprint.c` | 36 | 5 | 86.11% | 93.44% | 92.47% |
| `src/core/key.c` | 24 | 1 | 95.83% | 88.78% | 90.00% |
| `src/core/license.c` | 109 | 15 | 86.24% | 90.63% | 89.60% |
| `src/core/node.c` | 68 | 0 | 100.00% | 92.16% | 93.38% |
| `src/core/sign.c` | 67 | 2 | 97.01% | 87.75% | 88.59% |
| `src/core/store.c` | 57 | 13 | 77.19% | 87.37% | 82.35% |
| `src/core/tlv.c` | 6 | 0 | 100.00% | 100.00% | 100.00% |
| `src/core/util.c` | 79 | 4 | 94.94% | 95.54% | 95.80% |
| `src/crypto/crypto_monocypher.c` | 5 | 0 | 100.00% | 93.48% | 86.36% |
| `src/platform/fault_inject.c` | 40 | 0 | 100.00% | 96.43% | 92.00% |
| `src/platform/platform_linux.c` | 108 | 14 | 87.04% | 94.10% | 90.47% |
| `src/platform/tpm_linux.c` | 2 | 0 | 100.00% | 100.00% | 100.00% |
| **TOTAL** | **663** | **57** | **91.40%** | **92.04%** | **90.82%** |

The MC/DC gate is 90% (`MCDC_MIN=90` in CI); the measured total is 91.40%
with 57 missed conditions out of 663, i.e. a margin of roughly nine
condition pairs.

Notes:

- The coverage build enables `NODELOCK_FAULT_INJECTION=ON`, so the
  `src/platform/fault_inject.c` helper is measured and the fault tests drive
  the file, directory, random, clock and fake-TPM error paths in
  `platform_linux.c`.
- The Linux gate covers `platform_linux.c` and `tpm_linux.c` only. The
  Windows-only `platform_windows.c` and `tpm_windows.c` are measured by the
  separate Windows Clang job described below; that job is report-only.
- The Monocypher backend is used for coverage; the libsodium backend is built
  and tested separately (`build-linux`) to keep both implementations in sync.
- The Linux TPM path requires `tpm2-tss`, so it is compiled out of the
  coverage build. `tpm_linux.c` therefore contributes only its stubs; the fake
  TPM backend covers the caller-side TPM logic. The real backend is exercised
  separately by the `linux-tpm` CI job, which runs `tpm_real` against `swtpm`
  with fault injection both on and off.
- Fault injection is test-only and off by default. Production builds do not
  contain any of these hooks.

## Windows coverage

Visual Studio 2022 ships Clang 19 and the matching `llvm-profdata`/`llvm-cov`
tools, so the same MC/DC instrumentation can run on Windows:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File ./scripts/coverage-clang.ps1
```

The script locates Visual Studio with `vswhere`, imports the x64 environment,
finds Clang under `VC\Tools\Llvm`, configures a Ninja build with the
GNU-style `clang.exe` driver, runs CTest, merges the profiles, and writes
`build-win-cov/profdata/mcdc-summary.txt` plus the per-decision
`mcdc.txt`. Pass `-MinMcdc 90` to enforce a threshold.

Two Windows-specific toolchain details matter:

- Use `clang.exe`/`clang++.exe`, not `clang-cl`. CMake rejects clang-cl when
  `NODELOCK_COVERAGE=ON` on Windows.
- Link with lld (`-fuse-ld=lld`, added by `nl_apply_coverage` on Windows).
  MSVC's `link.exe` produces profraw files whose symbol-name section is
  empty, and `llvm-profdata merge` fails with
  `malformed instrumentation profile data: symbol name is empty`.
  The GNU-style Clang driver with lld produces mergeable profiles.

Measured on a Windows 11 host with a real TPM (Clang 19.1.5, Debug,
fault injection on):

| Scope | MC/DC conditions | Missed | MC/DC |
| --- | ---: | ---: | ---: |
| `src/platform/platform_windows.c` | 79 | 43 | 45.57% |
| `src/platform/tpm_windows.c` | 39 | 25 | 35.90% |
| All `src/` | 671 | 132 | 80.33% |
| `src/` without the two Windows-only files | 553 | 64 | 88.43% |

The exact `tpm_windows.c` count moves by a condition or two between runs:
when a corrupted ciphertext happens to unpad to a nonzero length, unseal takes
the header-check branch, otherwise it takes the short-plaintext branch. Both
fail closed; the variation is a property of the real device, not test
flakiness.

The Windows-only platform files are the gap: `platform_windows.c` carries
many DPAPI, registry, machine-collection and anchor branches that the current
tests do not drive, and `tpm_windows.c` has provider-failure and legacy-layout
paths. The real-TPM test exercises the positive seal/unseal and tamper paths,
but GitHub's `windows-2022` runners have no TPM, so the CI run only reaches
the negative argument checks and its numbers will be lower than the table
above. The Windows job therefore publishes the report without a gate; raising
those two files to the 90% bar needs additional platform fault-injection
tests first.

## Remaining gaps

The 57 missed conditions (per `scripts/gap-lines.sh` over the per-decision
report) fall into the groups below. None of them is reachable from the
public API on the coverage host; they are defensive guards for inputs that
internal callers can never produce, or host-gated conditions.

### 1. Static internal helpers with NULL/empty guards

These helpers are only called from one place with already-validated
arguments, so their defensive branches cannot be reached through the public
API.

| Location | Decision |
| --- | --- |
| `src/core/license.c:47` | `nl_binary_split` argument guard (4 legs) |
| `src/core/license.c:81` | `nl_text_split` argument guard (3 legs) |
| `src/core/license.c:669` | `nl_check` `opts == NULL` leg (`nl_license_check_text` always validates `opts` first) |
| `src/core/sign.c:341` | `nl_validate_terms` argument guard (callers validate both arguments) |
| `src/core/store.c:33` | `nl_join_path` argument guard (3 legs) |
| `src/core/store.c:42` | `nl_join_path` trailing-separator check (callers always pass a clean directory) |
| `src/core/store.c:133` | `nl_clock_encode` argument guard (3 legs) |
| `src/core/store.c:158` | `nl_clock_decode` argument guard (`buf`/`len` legs) |
| `src/core/store.c:172` | `nl_clock_decode` `expected_id == NULL` leg |
| `src/core/store.c:372` | `nl_crl_pin_decode` `buf == NULL` leg (`len != 8` is covered) |
| `src/core/crl.c:155` | `nl_crl_text_split` argument guard (3 legs) |
| `src/core/fingerprint.c:18` | `nl_machine_add_part` name/value guard (static helper; `nl_fp_match` rejects `part_count == 0` up front) |
| `src/platform/platform_linux.c:247` | DMI path trim `len == 0` leg (`len >= sizeof(tmp)` is covered) |
| `src/platform/platform_linux.c:616` | anchor-write `strrchr`/bounds guard (the path is built by `nl_linux_anchor_path` and always contains `/` within bounds) |
| `src/platform/platform_linux.c:710` | `nl_linux_read_small` argument guard (3 legs; all callers pass literals and fixed buffers) |
| `src/platform/platform_linux.c:873` | `nl_linux_add_part` `value == NULL` leg (the `value[0] == '\0'` leg is covered) |

### 2. Defensively unreachable legs after earlier validation

- `src/core/license.c:484` — the trailing-whitespace loop's `len > 0` false
  leg requires an all-whitespace file that still starts with `NLL1.`, which
  is contradictory.
- `src/core/license.c:548` — `opts->crl_len != 0` is implied by
  `opts->crl_data != NULL`: `nl_opts_check` rejects the pairings
  `(crl_data == NULL) != (crl_len == 0)`, so a non-NULL pointer always comes
  with a non-zero length.
- `src/core/license.c:689` — the `opts == NULL` leg inside the rollback
  escalation cannot be reached: the whole escalation runs only when a store
  was opened, which requires `opts != NULL`.
- `src/core/license.c:711` — C1 (`opts == NULL`) and C3 (`crl_len != 0`)
  are blocked by the same validation as 548; the CRL freshness block also
  requires `store != NULL`, which implies `opts != NULL`.
- `src/core/license.c:724` — `st` is the single result of one
  `nl_store_crl_pin_read` call, so `st == NL_OK` and `st == NL_E_NOT_FOUND`
  cannot vary independently to form the missing pairs.
- `src/core/util.c:167` — `nl_days_in_month` is only called with months
  1–12 (the caller's own validation runs first), so `month < 1` and
  `month > 12` never fire.
- `src/core/util.c:231` — the `year > 9999` leg of the date parser is
  unreachable: `%4d` caps the parsed year at four digits.
- `src/core/util.c:261` — `written < 0` never occurs: the truncation leg
  (`written >= cap`) is covered through the `year ≈ -1040` test, which
  formats as 11 characters, but glibc's `%04d` cannot fail.
- `src/core/key.c:70` — a 64-character hex string always decodes to 32
  bytes, so `n == NL_PUBLIC_KEY_BYTES` cannot be false after a successful
  decode.
- `src/core/fingerprint.c:70` — the endorsement-key hash and hex-encode
  success legs of the fake-backend path cannot be falsified independently.
- `src/core/fingerprint.c:273` — `matched > 0` is implied by
  `matched == part_count`: `nl_fp_match` rejects `part_count == 0` before
  the policy switch runs.
- `src/platform/platform_linux.c:335` — the `st_size < 0` leg after a
  successful `fstat` cannot occur.
- `src/platform/platform_linux.c:690` — the append snprintf guard's
  truncation leg is bounded by the remaining capacity computation; the
  fault-injection truncation hook covers the replace/copy arms (see
  `test_mcdc_r3_snprintf`), but this occurrence ordering needs an existing
  unmatched line immediately before the append call, which no test
  sequence reaches.
- `src/platform/platform_linux.c:749` — the real-file whitespace-trim arms
  (`\r`, space, tab) need files planted in the real sysfs/DMI trees, which
  requires root; the virtual-file fault path covers the `\n` arm and the
  first-condition pair.
- `src/platform/platform_linux.c:777` — the CPU-info parse loop's
  `o != 0` leg: the `!space` hit already ends the scan, so the two legs of
  the conjunction never vary independently.

### 3. The `NL_SNPRINTF` fault-injection hook

Earlier measurements left every pre-sized `snprintf` guard uncovered
because the C library never fails on the library's fixed format strings.
The `NL_SNPRINTF` wrapper (`src/platform/fault_inject.h`) now lets tests
inject the two outcomes the library cannot produce on its own — an
encoding error (`-1`, via `NL_FI_SNPRINTF`) and a truncation report (via
`NL_FI_SNPRINTF_TRUNC`), both counted per call-site occurrence. This
covers the guards in `nl_key_to_text`, `nl_license_to_text`,
`nl_crl_issue`, `nl_node_request_to_text`, and the anchor
replace/copy/append arms (see `tests/test_mcdc_round3.c`,
`test_mcdc_r3_snprintf`). Production builds compile `NL_SNPRINTF` down to
plain `snprintf`. The remaining conditions listed in groups 1–2 are those
the hook cannot reach (or, as for `nl_format_date_utc`, conditions that
were recovered through other means).

## Improving coverage

If you add tests, target group 2 first: some of those legs may become
reachable as the surrounding code evolves (for example, a new caller that
can pass a NULL argument turns a group-1 guard into testable territory).
Groups 1 and 2 are otherwise defensive and intentionally left uncovered.
The test runner accepts a substring filter, which is handy while iterating:

```sh
./build-cov/nodelock-tests mcdc_round3
```

The MC/DC-oriented tests live in `tests/test_mcdc.c`,
`tests/test_mcdc_more.c`, and `tests/test_mcdc_round3.c`. The round-3 file
adds the fault-injection-driven recovery cases: the `NL_SNPRINTF` /
`NL_FI_SNPRINTF_TRUNC` hook cases for the text encoders and the anchor
writer, the base64 `out == NULL, cap == 0` capacity leg, the machine with
an overstated `part_count`, and the environment-driven long-path cases.
`scripts/gap-lines.sh` and `scripts/vector-detail.sh` (one source file per
invocation) list and inspect the decisions that remain below 100%.

The environment-driven anchor and app-directory legs (`XDG_CONFIG_HOME`,
`XDG_DATA_HOME`, `HOME`) live in `tests/test_platform.c`;
fault-injection tests live in `tests/test_fault.c` and only run when
`NODELOCK_FAULT_INJECTION=ON`; they are a no-op in normal builds.

GitHub Actions runs the coverage job with `MCDC_MIN=90`, so a regression
below the documented total fails CI.
