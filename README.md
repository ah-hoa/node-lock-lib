# NodeLock

Offline, node-locked licensing for C and C++ applications on Windows and
Linux.

NodeLock lets a vendor issue a signed license that is bound to a specific
machine. Verification happens entirely on the customer machine: no network
call, no license server, and no vendor secret ever ships to the client. The
library is small, dependency-free by default (bundled Monocypher), and exposes
both a C API and a header-only C++17 RAII wrapper.

- **Offline** — licenses are self-contained and verified locally.
- **Node-locked** — a fuzzy 2-of-3 hardware fingerprint tolerates small
  hardware changes while still pinning the license to one machine.
- **Signed** — Ed25519 signatures; the private key lives only in vendor tools.
- **Key and product pinning** — verification can pin the BLAKE2b-256
  fingerprint of the trusted public key and the exact product id, so a
  substituted key or a licence for another product fails closed.
  `NL_VERIFY_FLAG_REQUIRE_KEY_PIN` makes the pin mandatory, and degenerate
  Ed25519 keys (the identity point and the other small-order points) are
  rejected before verification.
- **Feature and version aware** — per-feature entitlements, expiry, grace
  periods, and maximum program version.
- **Two delivery formats** — a copy-pasteable text key (`NLL1....`) or a
  compact binary file.
- **Revocable offline** — signed certificate revocation lists (CRLs), with a
  freshness pin so a replayed or rolled-back CRL is rejected. An expired CRL
  fails closed instead of silently disabling revocation.
- **Clock-tamper resistant by default** — a machine-bound high-water-mark
  store and monotonic anchors detect wall-clock rollback; rollback is fatal
  unless explicitly tolerated, and caller-supplied evaluation times are
  validated against the platform clock.
- **VM-direction aware** — a licence issued on physical hardware fails inside
  a VM (and vice versa) unless the vendor opts in.
- **TPM aware** — TPM endorsement keys can join the fingerprint and TPM
  sealing protects the clock record. When built with `NODELOCK_TPM=ON` (the
  default) a TPM is required at runtime; `-DNODELOCK_TPM=OFF` removes the
  dependency.

## Contents

- [Requirements](#requirements)
- [Building](#building)
- [Quick start](#quick-start)
- [Command line tools](#command-line-tools)
- [Client integration](#client-integration)
- [Fingerprint policy](#fingerprint-policy)
- [License terms](#license-terms)
- [Clock rollback protection](#clock-rollback-protection)
- [TPM behaviour](#tpm-behaviour)
- [Wire formats](#wire-formats)
- [Testing and coverage](#testing-and-coverage)
- [Documentation](#documentation)
- [Security notes](#security-notes)
- [Repository layout](#repository-layout)
- [Licences](#licences)

## Requirements

| Component | Requirement |
| --- | --- |
| Compiler | MSVC 2019+ (Windows), GCC 9+ or Clang 10+ (Linux) |
| Language | C11 for the library, C++17 for the wrapper |
| Build system | CMake 3.16+ |
| Crypto | Bundled Monocypher 4.0.2 (default) or libsodium |
| TPM (default build, Linux) | `tpm2-tss` (`tss2-esys`, `tss2-tctildr`, `tss2-mu`) and a TPM at runtime |

`NODELOCK_TPM` defaults to `ON`, so a default build requires a working TPM when
the application runs. Configure with `-DNODELOCK_TPM=OFF` to build without TPM
support (no tpm2-tss dependency, DPAPI/plaintext clock records, no `tpm_ek`
fingerprint part). On Linux a `NODELOCK_TPM=ON` configure step fails if
`tpm2-tss` is missing.

Only Windows and Linux are supported; the build stops with an error on other
platforms.

## Building

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

On Windows with Visual Studio generators:

```powershell
cmake -S . -B build-msvc -G "Visual Studio 17 2022" -A x64
cmake --build build-msvc --config Release
ctest --test-dir build-msvc -C Release --output-on-failure
```

The default build requires a TPM at runtime (`NODELOCK_TPM=ON`). Add
`-DNODELOCK_TPM=OFF` to build for machines without one.

### CMake options

| Option | Default | Meaning |
| --- | --- | --- |
| `NODELOCK_BUILD_TOOLS` | `ON` | Build `nodelock-nodekey`, `nodelock-issue`, `nodelock-inspect`. |
| `NODELOCK_BUILD_TESTS` | `ON` | Build the unit suite and the CLI end-to-end test. |
| `NODELOCK_BUILD_SHARED` | `OFF` | Reserved for a shared `nodelock` build. |
| `NODELOCK_TPM` | `ON` | Require a TPM at runtime. `ON` compiles the TPM backend (Linux needs tpm2-tss at configure time); `OFF` builds without TPM support. |
| `NODELOCK_TPM_TCTI` | *(empty)* | Linux tpm2-tss TCTI name, compiled in. Empty uses `device:/dev/tpmrm0`; CI uses `swtpm:host=127.0.0.1,port=2321`. There is no runtime override. |
| `NODELOCK_COVERAGE` | `OFF` | Instrument for coverage (Clang MC/DC or GCC gcov). |
| `NODELOCK_FAULT_INJECTION` | `OFF` | Enable test-only fault injection and the virtual file system. |
| `NODELOCK_BUILD_DOCS` | `OFF` | Generate HTML API documentation with Doxygen. |
| `NODELOCK_CRYPTO` | `auto` | `auto`, `monocypher`, or `sodium`. |

### Crypto backends

`NODELOCK_CRYPTO=auto` (the default) prefers libsodium when it can be found and
otherwise falls back to the bundled Monocypher. Pin a backend explicitly when
you need reproducible builds:

```sh
# Bundled Monocypher, no external dependency
cmake -S . -B build -DNODELOCK_CRYPTO=monocypher

# System libsodium (must be discoverable)
cmake -S . -B build -DNODELOCK_CRYPTO=sodium
```

Both backends implement the same internal interface (Ed25519, BLAKE2b-256,
XChaCha20-Poly1305, Argon2id, constant-time compare, secure wipe), so license
and key files are interchangeable between builds.

### Installing

```sh
cmake --install build --prefix /usr/local
```

This installs the static `nodelock` and `nodelock_sign` libraries, the public
headers under `include/nodelock`, the three tools under `bin`, and the README,
user manual, and licence files under `share/doc/nodelock`.

> `nodelock_sign` contains private-key operations. It is for vendor-side tools
> only and **must not** be linked into, or shipped with, customer software.

## Quick start

The normal flow has three parties: the customer machine, the vendor key
material, and the issued license.

```sh
# 1. Customer: collect a fingerprint and write a node request.
nodelock-nodekey --product demo-app --out request.txt

# 2. Vendor: create a signing keypair (once).
nodelock-issue keygen --keypair vendor.key --public vendor.pub --kid 7 \
    --password "correct horse battery staple"

# 3. Vendor: issue a license bound to the request.
nodelock-issue issue --keypair vendor.key --password "correct horse battery staple" \
    --request request.txt --license-id LIC-0001 \
    --issued-at 2024-01-01 --expires 2035-01-01 \
    --features "pro,enterprise" --max-version 5 \
    --out license.txt

# 4. Customer: verify against the local machine.
nodelock-inspect --key vendor.pub --check license.txt
```

Ship `vendor.pub` (public key only) inside the application, along with the
issued license. Never ship `vendor.key`.

## Command line tools

Every tool supports `-v`/`--verbose` (diagnostics on **stderr**, so stdout stays
machine-readable), `-q`/`--quiet`, `--version`, and `-h`/`--help`.

### `nodelock-nodekey` — collect a node request

Runs on the customer machine and prints an `NLR1....` request. A request is not
trusted by the vendor; it only carries fingerprint components and a random
salt.

| Option | Meaning |
| --- | --- |
| `--product <id>` | Product id embedded in the request. |
| `--out <path>` | Write the request to a file instead of stdout. |
| `--salt <hex>` | Fixed 16-byte salt (32 hex chars); useful for reproducible tests. |
| `--no-tpm` | Do not include the TPM endorsement key (does not waive the runtime TPM requirement). |
| `--skip-weak` | Omit weak components (e.g. `cpu_id`). |

`-v` lists every collected component with its salted hash, the chosen policy,
and the request id.

### `nodelock-issue` — vendor key and license generation

Three subcommands: `keygen`, `issue`, and `crl`. All are vendor-side and need a
private key file.

```sh
nodelock-issue keygen --keypair <path> [--public <path>] [--kid <n>] [--password <text> | --password-stdin]
nodelock-issue issue  --keypair <path> (--request <path> | --request-text <text>) [options]
nodelock-issue crl    --keypair <path> --license-id <id> [--license-id <id> ...] [options]
```

Common `issue` options:

| Option | Meaning |
| --- | --- |
| `--product <id>` | Override the product id from the request. |
| `--license-id <id>` | Explicit license id (generated when omitted). |
| `--issued-at <date>` | Issue date `YYYY-MM-DD` (default: today). |
| `--not-before <date>` | Start date (default: `--issued-at`). |
| `--expires <date>` | Expiry date `YYYY-MM-DD`. |
| `--expires-at <unix>` | Expiry as Unix seconds. |
| `--expires-in-days <n>` | Expiry relative to `--issued-at`. |
| `--perpetual` | No expiry (the default when no expiry is given). |
| `--grace-days <n>` | Grace period after expiry. |
| `--max-version <n>` | Highest allowed program version (`0` = unlimited). |
| `--serial <n>` | Customer serial number. |
| `--feature <name>` | Add a licensed feature (repeatable). |
| `--features <a,b,c>` | Comma-separated feature list. |
| `--policy <p>` | `strict`, `any`, or `n-of-m` (default). |
| `--required <n>` | Parts required for `n-of-m` (default 2). |
| `--strong-required` | Additionally require one *strong* component to match. |
| `--binary` | Write the binary `NLLIC` file instead of text. |
| `--out <path>` | Output path (default: stdout). |

`keygen` writes `<keypair>.pub` when `--public` is omitted and prints the public
key text in verbose mode. `crl` writes an `NLCRL1....` revocation list and
accepts `--issued-at` and `--crl-expires`.

### `nodelock-inspect` — parse, verify, and check

Runs on the customer machine (or anywhere) to decode a license. Signature
verification requires at least one `--key` unless `--no-signature` is given.

| Option | Meaning |
| --- | --- |
| `--key <file\|text>` | Vendor public key; repeatable (up to 16). |
| `--no-signature` | Parse without checking the signature (debug only). |
| `--check` | Also match the license against this machine. |
| `--now <date\|unix>` | Evaluation time (default: now). |
| `--crl <file>` | Enforce a signed revocation list. |
| `--allow-vm-change` | Accept a machine whose VM state differs from the license. |
| `--product <id>` | Require this exact product id. |
| `--pin <hash>` | Pinned public-key fingerprint (64 hex chars); licenses signed by any other key are rejected. Computed with `--pin-gen`. |
| `--pin-gen` | Print the fingerprint (`nl_key_fingerprint()`) of each `--key` and exit. |

Exit code `0` means success, `1` means a usage error, and `2` means a
verification or I/O failure.

## Client integration

### C

```c
#include "nodelock/nodelock.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

int main(void) {
    nl_key key;
    nl_verify_options opts;
    nl_license_info info;
    nl_status st;

    if (nl_init() != NL_OK) {
        return 1;
    }
    if (nl_public_key_load(&key, "vendor.pub") != NL_OK) {
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.keys = &key;
    opts.key_count = 1;
    opts.clock_skew_seconds = 300;
    opts.clock_rollback_tolerance = 300;
    opts.expected_product_id = "demo-app";

    /* Pin the public key fingerprint so a substituted key cannot be
     * injected (compute once with nodelock-inspect --pin-gen).  Keep the
     * REQUIRE flag in production so a missing pin fails closed. */
    /* opts.expected_key_hash = pinned_fingerprint; */
    /* opts.flags |= NL_VERIFY_FLAG_REQUIRE_KEY_PIN; */

    /* Accepts either an "NLL1...." text key or a file path. */
    st = nl_check("license.txt", &opts, (int64_t)time(NULL), &info);
    if (st != NL_OK) {
        fprintf(stderr, "license check failed: %s\n", nl_status_string(st));
        return 1;
    }
    if (!nl_feature_enabled(&info, "pro")) {
        fprintf(stderr, "the 'pro' feature is not licensed\n");
        return 1;
    }
    if (!nl_version_allowed(&info, 5)) {
        fprintf(stderr, "this version is not allowed\n");
        return 1;
    }
    return 0;
}
```

`nl_check` is the recommended entry point: it loads the text key or file,
verifies the signature, applies the fingerprint policy, checks the clock,
enforces the CRL, and updates the rollback store.

Lower-level calls are also available:

- `nl_license_parse` / `nl_license_load_file` — parse and verify only.
- `nl_license_check` / `nl_license_check_text` — check an already-parsed
  license against a machine, clock, and CRL.
- `nl_machine_collect` — collect fingerprint components yourself.
- `nl_key_fingerprint` — compute the BLAKE2b-256 fingerprint used for key
  pinning (`expected_key_hash` / `--pin`).
- `nl_store_*` — manage the local license file and clock record directly.

`nl_platform_time_unix()` is an internal helper; applications normally pass
their own current Unix time. `nl_init()` is idempotent and the library also
initialises lazily.

### C++17

```cpp
#include "nodelock/nodelock.hpp"

using namespace nodelock;

int main() {
    Key key = Key::from_text(read_file("vendor.pub"));
    License lic = License::load_file("license.txt", {key},
                                     300 /* skew */, 300 /* rollback */, 0,
                                     "demo-app");
    LicenseInfo info;
    /* Pass current signed CRL text here when CRL enforcement is enabled. */
    nl_status st = lic.check(&info, read_file("revocations.crl"));
    if (st != NL_OK) {
        throw Error(st, "license check");
    }
    if (!info.has_feature("pro")) {
        return 1;
    }
    return 0;
}
```

The common `License::check(info, crl_text)` path collects the machine and
applies clock rollback protection, updates the local store, and enforces the
supplied CRL. Omit `crl_text` when the product does not use CRLs. The lower-level
`License::check(machine, now, info, ...)` overload remains available for
integrations that deliberately manage time and machine collection themselves.
Pass a build-time `expected_key_hash` to `load_file()` in production to pin the
vendor key.

## Fingerprint policy

Fingerprint components are hashed with a keyed BLAKE2b using the request salt,
then combined into one composite fingerprint. Matching re-collects the local
components and compares them per part, so unrelated hardware changes do not
break the license.

| Platform | Component | Strength | Source |
| --- | --- | --- | --- |
| Windows | `machine_guid` | strong | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| Windows | `system_uuid` | strong | SMBIOS system UUID |
| Windows | `cpu_id` | weak | Processor identity |
| Linux | `machine_id` | strong | `/etc/machine-id` |
| Linux | `system_uuid` | strong | `/sys/class/dmi/id/product_uuid` |
| Linux | `cpu_id` | weak | `/proc/cpuinfo` |
| Both | `tpm_ek` | strong | TPM endorsement key hash (`NODELOCK_TPM=ON`) |

Policies:

- **`n-of-m`** (default) — at least `required_parts` components must match.
  `nl_node_request_create` sets `required_parts = 2` when at least two
  components exist, otherwise `1`.
- **`any`** — at least one component must match.
- **`strict`** — every component recorded in the license must match.

A license issued on physical hardware is rejected when checked inside a virtual
machine — and the other way around. `NL_VERIFY_FLAG_ALLOW_VM_CHANGE` (or
`--allow-vm-change`) accepts a machine whose VM state differs from the state
the vendor observed at issuance.

## License terms

Each license carries:

- `license_id`, `product_id`, `key_id`, and `format_version`
- `issued_at`, `not_before`, `expires_at` (`0` = perpetual), `grace_days`
- `max_version` (`0` = unlimited) and an optional `serial`
- a list of feature names (up to `NL_MAX_FEATURES`, 64)
- `strong_required` — demands that one strong (stable) fingerprint component
  matches, so weak components alone cannot satisfy verification
- the salt, composite fingerprint, policy, and per-part hashes

Verification returns `NL_E_NOT_YET_VALID` before `not_before` and
`NL_E_EXPIRED` after `expires_at + grace_days + clock_skew`. The feature and
version helpers (`nl_feature_enabled`, `nl_version_allowed`) return `1` for
allowed and `0` for not allowed; they do not return status codes.

## Clock rollback protection

To make expiry meaningful offline, NodeLock stores the highest wall-clock value
it has seen for a license id in a machine-bound record:

- **`NODELOCK_TPM=ON` (default)** — the record must be TPM-sealed. If no TPM
  is available, or sealing/unsealing fails, the operation returns `NL_E_TPM`
  instead of falling back. Legacy plaintext/DPAPI records are rejected.
- **`NODELOCK_TPM=OFF`** — Windows uses DPAPI machine scope; Linux uses a plain
  copy with `0600` permissions.

Besides the clock record, two monotonic anchors persist **outside** the store
so that deleting or rolling back the store directory cannot reset expiry
protection:

- a **clock anchor** recording the newest high-water mark per license id, kept
  in a protected location (`HKCU\Software\NodeLock\Anchor\<app>` on Windows,
  `$XDG_CONFIG_HOME/nodelock/<app>/anchor` on Linux);
- a **CRL freshness pin** recording the newest CRL `issued_at` that any check
  has accepted. A replayed or older CRL is rejected with
  `NL_E_CRL_ROLLBACK` even if the anchor store was wiped. Once a CRL has been
  accepted, omitting it returns `NL_E_CRL_REQUIRED` instead of silently
  disabling revocation. An expired CRL returns `NL_E_CRL_EXPIRED` rather than
  being ignored, so a revoked license cannot outlive its revocation list;
- a **TPM NV anchor** (when a TPM is available and the build has
  `NODELOCK_TPM=ON`) mirroring both high-water marks into a single app-scoped
  NV index. It lives in TPM non-volatile memory, so it survives deletion of the
  store directory *and* the registry/config-file anchor.

The NV index holds a small table of `SHA-256(record name) -> int64` entries
(clock records by license id, plus `_crl`). Writes are monotonic: an existing
entry can only be raised, never lowered. Reads take the maximum of the
protected record, the OS anchor, and the NV anchor, so a rolled-back local
store cannot lower the mark. Creating or writing the index requires TPM owner
authorization; if that is unavailable the NV path is treated as unsupported
rather than fatal, so machines without owner auth still run.

An anchor newer than the clock record wins (and marks the clock store
tampered); if every source is missing the check proceeds normally. When no NV
anchor is available (no TPM, `NODELOCK_TPM=OFF`, or the index cannot be
created), deleting **both** the clock record and its OS anchor still resets the
first-run state, so an attacker with full control of such a machine can start
from a lower time.

The NV index is a rollback anchor, not a hardware monotonic counter: an
administrator with TPM owner authorization can undefine the index or run
`tpm2_clear`, and firmware/TPM resets can remove it. It raises the cost of a
reset attack (local file deletion is no longer enough) but is not a defence
against a privileged attacker with owner auth.

On each check the stored high-water mark is compared with the current time. A
backwards jump larger than `clock_rollback_tolerance` sets
`info.clock_rollback_detected` and is fatal (`NL_E_CLOCK_ROLLBACK`, or
`NL_E_TAMPERED` when the record disagrees with the anchor) unless
`NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` is set. Strict clock handling is the
**default** since 1.1.0; the old `NL_VERIFY_FLAG_STRICT_CLOCK` flag is
deprecated and accepted as a no-op for source compatibility. When a rollback
is detected the effective time is clamped to the stored high-water mark, so an
expired license cannot be revived by moving the clock backwards.

The store lives under:

- Windows: `%ProgramData%\NodeLock\<app>` (falling back to
  `%LOCALAPPDATA%\NodeLock\<app>`).
- Linux: `$XDG_DATA_HOME/nodelock/<app>` or
  `~/.local/share/nodelock/<app>`.

The app name must be a safe directory name (letters, digits, `.`, `_`, `-`,
1–63 characters, and not `.` or `..`). `nl_check` derives the store key from
`product_id`: safe ids are used verbatim, while any other id is mapped to a
stable `p-<base64url(BLAKE2b-256(product_id))>` key. A product id can therefore
never traverse the filesystem or silently disable the store. If the store
cannot be opened, `nl_check` fails closed rather than skipping clock and CRL
protection.

## TPM behaviour

TPM support is **mandatory when compiled in**. `NODELOCK_TPM` defaults to `ON`,
and such a build requires a working TPM at runtime:

- `nl_init()` returns `NL_E_TPM` when no TPM is available.
- `nl_check()`, fingerprint collection (unless `NL_MACHINE_FLAG_SKIP_TPM` /
  `--no-tpm`), and clock protect/unprotect also fail with `NL_E_TPM` rather
  than silently downgrading, so a lazy caller cannot bypass the requirement.
- TPM seal/unseal failures fail closed; legacy records written with a
  non-TPM method are rejected.

Build with `-DNODELOCK_TPM=OFF` for machines without a TPM. That build has no
TPM backend: `nl_init()` succeeds, the fingerprint omits `tpm_ek`, and clock
records use the software protection described above.

- **Fingerprint** — the endorsement key hash is added as a strong `tpm_ek`
  component. `--no-tpm` / `NL_MACHINE_FLAG_SKIP_TPM` deliberately omits it.
- **Clock sealing** — the clock record is sealed to the TPM. Unsealing is
  machine-bound and fails closed if the blob is moved.
- **Rollback anchor** — clock and CRL high-water marks are mirrored into a TPM
  NV index (raw TPM 2.0 NV commands over TBS on Windows, tpm2-tss NV on Linux).
  The NV index is created on first use and only ever raised. It requires owner
  authorization; when that is unavailable the anchor is skipped rather than
  failing the check.

Platform details:

- **Windows** uses the CNG Platform Crypto Provider (`MS_PLATFORM_CRYPTO_PROVIDER`)
  with a persisted RSA seal key and RSAES-PKCS1-v1_5; sealed blobs carry a
  magic/hash header so corruption fails closed.
- **Linux** uses tpm2-tss ESYS and a deterministic owner-hierarchy primary key.
  It is compiled only when `NODELOCK_TPM=ON`; a missing `tpm2-tss` is a
  configure-time error. The TCTI is chosen at configure time with
  `NODELOCK_TPM_TCTI` (default `device:/dev/tpmrm0`) and baked into the binary,
  so production has no environment-variable backdoor; a simulator build can
  select `swtpm:host=127.0.0.1,port=2321` instead. Sealed payloads are limited
  to the TPM2 sensitive-data maximum (256 bytes).

## Wire formats

All binary containers use a canonical little-endian TLV encoding (u16 tag,
u16 length, value) with fields written in non-decreasing tag order.

### License

Text key:

```
NLL1.<base64url(payload)>.<base64url(signature)>
```

Binary file:

```
"NLLIC\0\0\1" | u32 payload length | payload | 64-byte Ed25519 signature
```

The signature covers `"NLLIC-v1"` (including its NUL) followed by the payload.
Text keys may carry trailing whitespace; binary files are length-exact and are
never trimmed.

### Node request

```
NLR1.<base64url(TLV)>
```

A request carries a version, optional request id and product id, and the node
binding (salt, composite fingerprint, policy, required parts, per-part hashes,
VM flag). It is unsigned by design.

### Public key and keypair

```
NLPUB1.<base64url(TLV)>          # public key only; safe to ship
NLKEY1.<base64url(TLV)>          # keypair; vendor only
```

A keypair may be encrypted with Argon2id (password) and
XChaCha20-Poly1305. Unencrypted key files are written as-is; protect them with
filesystem permissions.

### Revocation list

```
NLCRL1.<base64url(payload)>.<base64url(signature)>
```

The CRL payload holds a key id, issue/expiry times, and revoked license ids.
The signature covers `"NLCRL-v1"` and the payload. Pass a CRL through
`nl_verify_options.crl_data` / `crl_len` (or `--crl` in the tools).

## Testing and coverage

The test suite covers the encodings, parsers, key handling, fingerprints,
license/CRL verification, the store, and platform helpers. It also drives the
three CLI tools end to end through `tests/cli_e2e.cmake`.

```sh
ctest --test-dir build --output-on-failure
```

The default `NODELOCK_TPM=ON` build needs a TPM to run the suite; on a machine
without one, configure with `-DNODELOCK_TPM=OFF` or run against `swtpm` as the
coverage jobs do.

The runner also accepts a substring filter:

```sh
./build/nodelock-tests mcdc_round2
```

### Fault injection

Platform I/O error paths, the clock store, and the TPM call sites are exercised
through a test-only fault-injection layer. It is compiled into `nodelock` only
when the build is configured with `-DNODELOCK_FAULT_INJECTION=ON`; production
builds contain none of these hooks.

The layer can force syscalls (`open`, `read`, `write`, `fstat`, `fsync`,
`rename`, `unlink`, `mkdir`, `fopen`) to fail or return `EINTR`, override the
wall clock, replace TPM operations with a deterministic fake backend, and back
selected paths with in-memory files. The tests live in `tests/test_fault.c`:

```sh
cmake -S . -B build-fi -DNODELOCK_FAULT_INJECTION=ON -DNODELOCK_TPM=OFF
cmake --build build-fi --config Release
./build-fi/nodelock-tests fault
```

Without the option the fault tests compile to no-ops, so the same test binary
still builds and passes in a normal configuration. The FI build in this example
disables the TPM requirement so it runs on hosts without one; with
`NODELOCK_TPM=ON` the fake TPM is used where the tests need it.

### MC/DC coverage

MC/DC is measured with Clang's source-based instrumentation for `src/` only
(`tests/` and `third_party/` are excluded). The repeatable helper configures a
dedicated build, runs the suite with fault injection enabled, merges profiles,
and prints the summary:

```sh
CLANG=/usr/lib/llvm-20/bin/clang \
LLVM_COV=/usr/lib/llvm-20/bin/llvm-cov \
LLVM_PROFDATA=/usr/lib/llvm-20/bin/llvm-profdata \
NODELOCK_TPM=ON \
NODELOCK_TPM_TCTI='swtpm:host=127.0.0.1,port=2321' \
MCDC_MIN=90 \
./scripts/coverage-clang.sh
```

When `tpm2-tss` is installed the coverage build includes the real
`src/platform/tpm_linux.c`; point `NODELOCK_TPM_TCTI` at a running software TPM
(`swtpm`) so the hardware path is exercised as well as the fake backend. The
Windows helper enables `NODELOCK_TPM=ON` and defaults the fault-injection fake
TPM to available, since the hosted runners have no TPM.

`MCDC_MIN` is optional. When set, `scripts/check-mcdc.sh` fails the run if the
total MC/DC percentage drops below the threshold. On Windows the equivalent
helper is `scripts/coverage-clang.ps1`, which uses the GNU-style `clang.exe`
driver and lld; see [`tests/MCDC.md`](tests/MCDC.md) for the toolchain details.
The current results, the per-file breakdown, and the rationale for every
remaining gap are documented in [`tests/MCDC.md`](tests/MCDC.md).

### Continuous integration

`.github/workflows/ci.yml` runs:

- **Linux GCC / Monocypher** and **Linux Clang / libsodium** — build, test,
  and verify `cmake --install` output. These runners have no TPM, so both
  configure with `-DNODELOCK_TPM=OFF`.
- **Linux TPM / swtpm (FI ON and FI OFF)** — installs `libtss2-dev`, `swtpm`,
  and the swtpm TCTI, starts a simulator, configures with
  `NODELOCK_TPM=ON` and
  `NODELOCK_TPM_TCTI=swtpm:host=127.0.0.1,port=2321`, asserts the tpm2-tss
  path was enabled, and runs the full suite plus `tpm_real`. The positive
  assertions therefore exercise the real tpm2-tss backend in both builds.
- **Windows MSVC (FI ON and FI OFF)** — builds with the Visual Studio
  generator and runs the tests twice, once with fault injection and once
  without. The hosted runners have no TPM, so these jobs configure with
  `-DNODELOCK_TPM=OFF`; the TPM path is covered by the Windows coverage job
  below and by `tpm_real`, which skips positive assertions when the runner has
  no TPM.
- **Clang MC/DC coverage** — installs `libtss2-dev` and `swtpm`, starts a
  simulator, then runs `scripts/coverage-clang.sh` with `MCDC_MIN=90` and
  `NODELOCK_TPM_TCTI=swtpm:host=127.0.0.1,port=2321`, so the real Linux TPM
  backend is part of the measured total. Uploads the summary and per-decision
  reports.
- **Windows Clang MC/DC (>= 90%)** — runs `scripts/coverage-clang.ps1
  -MinMcdc 90` with `NODELOCK_TPM=ON`; the fault-injection layer defaults the
  fake TPM to available so the mandatory-TPM paths are driven deterministically
  on a runner without a TPM. The job gates at the same 90% bar as Linux.

The Linux jobs and the Windows FI-on job enable `NODELOCK_FAULT_INJECTION=ON`
so the error paths are covered in CI as well; the Windows FI-off job exercises
the production build.

## Documentation

The complete user manual is [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md). It
covers the licensing model, multi-executable usage patterns, every
command-line option, the C and C++ integration workflows, wire formats,
storage and TPM behaviour, status codes, security guidance, and
troubleshooting.

The same material can be browsed as HTML alongside the API reference. With
Doxygen installed:

```sh
cmake -S . -B build -DNODELOCK_BUILD_DOCS=ON
cmake --build build --target nodelock-docs
```

The generated site is written to `build/docs/html/index.html`. Doxygen uses
`README.md` as the main page and includes `docs/USER_MANUAL.md`,
`tests/MCDC.md`, and the public headers under `include/nodelock`.

## Security notes

- Keep `vendor.key` offline and out of source control. Prefer an encrypted
  keypair. When using the CLI, prefer `--password-stdin`; a literal
  `--password <text>` can be visible in process listings, shell history, and
  CI logs. Source stdin from a protected secret prompt or secret manager;
  typing directly into a terminal with `--password-stdin` still echoes input.
- Ship only `vendor.pub` and `nodelock` (never `nodelock_sign`).
- Pin what you verify: record the output of `nodelock-inspect --pin-gen` at
  build time and pass it via `expected_key_hash`, and set
  `expected_product_id` (or `--product`) so a license for a different product
  is not silently accepted. Add `NL_VERIFY_FLAG_REQUIRE_KEY_PIN` so an
  accidentally omitted pin is a hard failure instead of trusting whatever key
  file happens to be on disk.
- Public keys are validated before use: non-canonical encodings and the eight
  small-order Ed25519 points (including the identity) are rejected with
  `NL_E_MALFORMED`. Without that check an identity key would verify a
  signature that anyone can construct.
- `NL_VERIFY_FLAG_NO_SIGNATURE` and `NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK`
  are for inspection and debugging. Never enable them in an enforcement path.
- Pass `now_unix = 0` to `nl_check` in production. A non-zero value is accepted
  only when it is within 300 seconds of the platform clock and is then replaced
  by platform time, so callers cannot bypass expiry with an old timestamp.
- Supply the current CRL on every check after the first accepted one; omitting
  it returns `NL_E_CRL_REQUIRED` and an expired list returns
  `NL_E_CRL_EXPIRED`. Also pin `expected_key_hash` and
  `expected_product_id` so a swapped key or another product's license is
  rejected.
- A fingerprint is a convenience binding, not a cryptographic identity. Use
  `strict` where the hardware is stable, and `n-of-m` where it is not; add
  `--strong-required` when weak `cpu_id` evidence alone should never suffice.
- The clock store and its anchors raise the cost of clock tampering and store
  rollback; they are not a substitute for a trusted time source when one is
  available.

## Repository layout

```
include/nodelock/     Public C API, node API, signing API, C++ wrapper
src/core/             TLV, base64, util, keys, fingerprint, license, CRL, store
src/crypto/           Backend interface plus Monocypher and libsodium backends
src/platform/         Windows/Linux platform layers and TPM implementations
src/tools/            nodekey, issue, inspect, and shared CLI helpers
tests/                Unit suite, MC/DC-focused tests, CLI end-to-end test
docs/                 User manual and Doxygen configuration
third_party/          Bundled Monocypher
scripts/              Developer helpers (coverage)
```

## Licences

NodeLock itself is released under the MIT licence (see `LICENSE` and the SPDX
headers in each source file). The bundled Monocypher is dual-licensed under
2-clause BSD and CC-0; see `third_party/monocypher/LICENCE.md`. libsodium, when
used, is ISC-licensed.
