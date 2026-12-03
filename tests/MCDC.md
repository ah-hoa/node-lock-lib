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
- `libtss2-dev` and `swtpm` (the default `NODELOCK_TPM=ON` coverage build
  requires tpm2-tss at configure time and a TPM at runtime)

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
NODELOCK_TPM=ON \
NODELOCK_TPM_TCTI='swtpm:host=127.0.0.1,port=2321' \
MCDC_MIN=90 \
./scripts/coverage-clang.sh
```

`MCDC_MIN` is optional; when set, `scripts/check-mcdc.sh` fails the run if the
total MC/DC percentage drops below the threshold.

`NODELOCK_TPM=ON` includes the real `src/platform/tpm_linux.c` and fails at
configure time if `tpm2-tss` is missing. With `NODELOCK_TPM_TCTI` pointing at a
running `swtpm` instance, the coverage run exercises the real TPM backend. CI
does this so the measured total reflects the code that ships.

## Manual run

```sh
cmake -S . -B build-cov -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=/usr/lib/llvm-20/bin/clang \
    -DCMAKE_CXX_COMPILER=/usr/lib/llvm-20/bin/clang++ \
    -DNODELOCK_CRYPTO=monocypher \
    -DNODELOCK_COVERAGE=ON \
    -DNODELOCK_FAULT_INJECTION=ON \
    -DNODELOCK_TPM=ON \
    -DNODELOCK_TPM_TCTI='swtpm:host=127.0.0.1,port=2321'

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

Measured with Clang 20.1.2 on Ubuntu 24.04 (Monocypher backend), NodeLock
1.1.0, with `tpm2-tss` linked and the real backend pointed at `swtpm`:

| File | MC/DC conditions | Missed | MC/DC | Lines | Branches |
| --- | ---: | ---: | ---: | ---: | ---: |
| `src/core/base64.c` | 22 | 0 | 100.00% | 100.00% | 100.00% |
| `src/core/crl.c` | 40 | 3 | 92.50% | 89.42% | 88.61% |
| `src/core/fingerprint.c` | 36 | 5 | 86.11% | 93.60% | 92.00% |
| `src/core/key.c` | 22 | 1 | 95.45% | 89.42% | 90.57% |
| `src/core/license.c` | 105 | 15 | 85.71% | 91.02% | 90.17% |
| `src/core/node.c` | 68 | 0 | 100.00% | 92.16% | 93.38% |
| `src/core/sign.c` | 67 | 2 | 97.01% | 88.25% | 89.26% |
| `src/core/store.c` | 81 | 18 | 77.78% | 88.66% | 84.81% |
| `src/core/tlv.c` | 6 | 0 | 100.00% | 100.00% | 100.00% |
| `src/core/util.c` | 60 | 3 | 95.00% | 95.30% | 95.56% |
| `src/crypto/crypto_monocypher.c` | 5 | 0 | 100.00% | 95.62% | 93.48% |
| `src/platform/fault_inject.c` | 52 | 1 | 98.08% | 95.04% | 90.59% |
| `src/platform/nv_anchor.c` | 14 | 0 | 100.00% | 96.97% | 96.77% |
| `src/platform/platform_linux.c` | 110 | 7 | 93.64% | 94.46% | 92.17% |
| `src/platform/tpm_linux.c` | 39 | 12 | 69.23% | 86.40% | 70.59% |
| `src/tools/password.c` | 9 | 0 | 100.00% | 100.00% | 100.00% |
| **TOTAL** | **736** | **67** | **90.90%** | **91.77%** | **90.03%** |

The MC/DC gate is 90% (`MCDC_MIN=90` in CI); the measured total is 90.90%
with 67 missed conditions out of 736, i.e. a margin of six conditions.

Notes:

- The coverage build enables `NODELOCK_FAULT_INJECTION=ON`, so the
  `src/platform/fault_inject.c` helper is measured and the fault tests drive
  the file, directory, random, clock and fake-TPM error paths in
  `platform_linux.c`.
- The Linux gate covers `platform_linux.c` and the real `tpm_linux.c`. The
  Windows-only `platform_windows.c` and `tpm_windows.c` are measured by the
  separate Windows Clang job described below, which is gated at the same 90%
  bar.
- The Monocypher backend is used for coverage; the libsodium backend is built
  and tested separately (`build-linux`) to keep both implementations in sync.
- `tpm_linux.c` is compiled against `tpm2-tss` and talks to `swtpm`, so the
  seal/unseal, capability and endorsement-key paths run for real. The
  remaining gaps are the device-only access guard (constant-folded when the
  TCTI is not `device:`) and defensive error legs a healthy software TPM
  cannot produce; see [Remaining gaps](#remaining-gaps).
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

Measured on a Windows 11 host (Clang 19.1.5, Debug, fault injection on,
`NODELOCK_TPM=ON` with the fake TPM defaulting to available):

| Scope | MC/DC conditions | Missed | MC/DC |
| --- | ---: | ---: | ---: |
| `src/platform/platform_windows.c` | 81 | 7 | 91.36% |
| `src/platform/tpm_windows.c` | 77 | 3 | 96.10% |
| All `src/` | 802 | 67 | 91.65% |

The Windows-only platform sources are driven deterministically by the
fault-injection seams (`nl_fi_set_tpm_available`, `NL_FI_TPM_EK`, the
registry/SMBIOS overrides, the TBS raw-command mock and the CNG mocks), so the
numbers do not depend on whether the host or the GitHub runner has a TPM.
`scripts/coverage-clang.ps1 -MinMcdc 90` gates the job at the same 90% bar as
Linux; the CI job runs with that flag. `platform_windows.c` retains seven
defensive conditions in the DPAPI, registry and anchor guards (the DPAPI path
is not reachable in a mandatory-TPM build); `tpm_windows.c` has three
defensive TBS response-envelope legs. The rest of the Windows-only code is
covered.

## Remaining gaps

The 67 missed conditions (per `scripts/gap-lines.sh` over the per-decision
report) fall into the groups below. None of them is reachable from the
public API on the coverage host; they are defensive guards for inputs that
internal callers can never produce, host-gated conditions, or TPM error legs a
healthy software TPM cannot emit.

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
| `src/core/store.c:34` | `nl_join_path` argument guard (3 legs) |
| `src/core/store.c:43` | `nl_join_path` trailing-separator check (callers always pass a clean directory) |
| `src/core/store.c:160` | `nl_clock_encode` argument guard (3 legs) |
| `src/core/store.c:185` | `nl_clock_decode` argument guard (`buf`/`len` legs) |
| `src/core/store.c:199` | `nl_clock_decode` `expected_id == NULL` leg |
| `src/core/store.c:461` | `nl_crl_pin_decode` `buf == NULL` leg (`len != 8` is covered) |
| `src/core/crl.c:155` | `nl_crl_text_split` argument guard (3 legs) |
| `src/core/fingerprint.c:18` | `nl_machine_add_part` name/value guard (static helper; `nl_fp_match` rejects `part_count == 0` up front) |
| `src/platform/platform_linux.c:255` | DMI path trim `len == 0` leg (`len >= sizeof(tmp)` is covered) |
| `src/platform/platform_linux.c:654` | anchor-write `strrchr`/bounds guard (the path is built by `nl_linux_anchor_path` and always contains `/` within bounds) |
| `src/platform/platform_linux.c:920` | `nl_linux_add_part` `value == NULL` leg (the `value[0] == '\0'` leg is covered) |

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
- `src/core/fingerprint.c:76` — the hex-encode leg cannot fail: the caller
  sizes the output buffer for exactly `NL_HASH_BYTES * 2 + 1` characters, so
  `nl_hex_encode` always succeeds once the EK hash does. (The failing-EK leg
  is covered by `test_mcdc_r3_shared_fi`.)
- `src/core/fingerprint.c:279` — `matched > 0` is implied by
  `matched == part_count`: `nl_fp_match` rejects `part_count == 0` before
  the policy switch runs.
- `src/platform/platform_linux.c:343` — the `st_size < 0` leg after a
  successful `fstat` cannot occur.
- `src/platform/platform_linux.c:787` — the trim loop's `n > 0` false leg is
  unreachable: the reader returns early when the read yields zero bytes, so
  the loop only runs with `n > 0`. The `\n`, `\r`, space and tab arms are
  covered directly by `test_mcdc_r3_machine_id_nul` through the FI-only
  `nl_fi_linux_read_small` wrapper.
- `src/platform/platform_linux.c:824` — the CPU-info parse loop's
  `o != 0` leg: the `!space` hit already ends the scan, so the two legs of
  the conjunction never vary independently.
- `src/platform/tpm_linux.c:50` — the device-node access guard is
  constant-folded away whenever the build selects a non-device TCTI (as
  `swtpm` does), so its false leg cannot execute.
- `src/platform/tpm_linux.c:170` — the `kind()` capability check: `swtpm`
  returns one property, so the `count > 1` leg is never true, and the
  `property == TPM2_PT_FIRMWARE_VERSION_1` leg is never true because the
  second requested property is the vendor string.
- `src/platform/tpm_linux.c:208` — `nl_tpm_create_primary` either fails or
  returns a non-NULL public area, so the two legs cannot vary independently.
- `src/platform/tpm_linux.c:219` — marshalling a valid public area always
  succeeds with a non-zero offset.
- `src/platform/tpm_linux.c:392` — the `unsealed != NULL` leg cannot be false
  when `rc == TSS2_RC_SUCCESS`: ESYS returns a non-NULL buffer on success, so
  the two conditions never vary independently.
- `src/platform/tpm_linux.c:265` — the seal input-length guard's `len == 0`
  leg is not paired: the public tests exercise the oversized `len` leg and the
  NULL-pointer guard, but no caller asks to seal an empty payload.
- `src/core/store.c:339` and `src/core/store.c:520` — the anchor-status guards
  test `st != NL_OK && st != NL_E_NOT_FOUND`, but `nl_platform_anchor_read`
  reports a missing anchor as `NL_OK` with `*found == 0`, so the
  `NL_E_NOT_FOUND` leg is defensive and never varies. The guard still fails
  closed for a real backend error.
- `src/core/store.c:362` — the five-condition tamper check
  (`have_primary && ((have_anchor && anchor > primary) || (have_nv && nv > primary))`)
  is missing one independent pair: the test vectors that would isolate
  `have_primary` are contradictory with a damaged primary already rejected
  before the check.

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
an overstated `part_count`, the environment-driven long-path cases, the
cross-platform `test_mcdc_r3_shared_fi` formatter/key-save cases, and the
direct small-file-reader trimming cases. `scripts/gap-lines.sh` and
`scripts/vector-detail.sh` (one source file per invocation) list and inspect
the decisions that remain below 100%.

The environment-driven anchor and app-directory legs (`XDG_CONFIG_HOME`,
`XDG_DATA_HOME`, `HOME`) live in `tests/test_platform.c`;
fault-injection tests live in `tests/test_fault.c` and only run when
`NODELOCK_FAULT_INJECTION=ON`; they are a no-op in normal builds.

The Windows-only platform and TPM paths are exercised by
`tests/test_windows_fi.c`, which drives the registry, SMBIOS, CNG and TPM
seams without a real device. Where a pure helper is static, the file exposes
an FI-only wrapper (for example `nl_fi_linux_read_small` or
`nl_fi_tpm_test_header_ok`) so the decision can be measured without
restructuring production logic.

Both CI coverage jobs gate at 90%: `MCDC_MIN=90` for Linux and
`-MinMcdc 90` for Windows, so a regression below the documented totals fails
CI.
