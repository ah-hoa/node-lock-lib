# NodeLock User Manual

NodeLock is an offline, node-locked licensing library for C and C++
applications on Windows and Linux. This manual explains the licensing model,
the recommended integration patterns, every command-line option, and the
public C and C++ APIs.

- **Library version:** 1.1.0
- **Formats:** text key (`NLL1....`) or binary license file
- **Crypto:** Ed25519 signatures, BLAKE2b-256, XChaCha20-Poly1305, Argon2id
- **Platforms:** Windows 10/11 and Linux (x86-64 and ARM64 where the platform
  services are available)

---

## Contents

1. [Who this manual is for](#1-who-this-manual-is-for)
2. [The model in one page](#2-the-model-in-one-page)
3. [What "node-locked" means](#3-what-node-locked-means)
4. [Requirements and building](#4-requirements-and-building)
5. [Quick start](#5-quick-start)
6. [Usage patterns](#6-usage-patterns)
7. [Command-line reference](#7-command-line-reference)
8. [Library integration](#8-library-integration)
9. [Status codes](#9-status-codes)
10. [License content and wire formats](#10-license-content-and-wire-formats)
11. [Storage, clock rollback, and TPM](#11-storage-clock-rollback-and-tpm)
12. [Security guidance](#12-security-guidance)
13. [Troubleshooting and FAQ](#13-troubleshooting-and-faq)
14. [API quick reference](#14-api-quick-reference)
15. [Building this documentation](#15-building-this-documentation)
16. [Licence](#16-licence)

---

## 1. Who this manual is for

There are three audiences:

- **Vendors** who create signing keys, issue licenses, and revoke them.
- **Application developers** who integrate the client library and enforce
  product, feature, version, and expiry rules.
- **Support engineers** who inspect a license and diagnose why a customer
  machine is or is not accepted.

The examples use the command-line tools for the vendor side and the C API for
the client side. The C++ wrapper is covered in
[section 8.13](#813-c17-wrapper).

---

## 2. The model in one page

NodeLock uses three artifacts:

| Artifact | Produced by | Contains | Secret? |
| --- | --- | --- | --- |
| Node request (`NLR1....`) | Customer machine | Salted hashes of hardware components, product id, policy | No |
| Public key (`NLPUB1....`) | Vendor | Ed25519 public key and key id | No |
| License (`NLL1....` or `NLLIC` binary) | Vendor | Signed terms and the node binding | No |

The normal flow is:

```text
Customer machine                         Vendor
----------------                         ------
nodelock-nodekey
    |
    |  request.txt (NLR1....)
    +---------------------------------->  nodelock-issue keygen
                                           |
                                           |  vendor.key (never shipped)
                                           |  vendor.pub
                                           v
                                         nodelock-issue issue
                                           |
    +--------------------------------------+
    |  license.txt or license.bin
    v
Application + vendor.pub
    |
    |  nl_check()
    v
  allow / deny
```

Important properties:

- The node request is **not signed**. It is a claim about a machine, not proof.
  The vendor may validate it for internal consistency, but should not treat it
  as authenticated. Deliver it over a channel you trust, or confirm the request
  id out of band.
- The license **is signed**. The client verifies the Ed25519 signature with a
  public key before trusting any field.
- The private key exists only in `vendor.key` and in the vendor-side
  `nodelock_sign` library. It must never be linked into, or shipped with,
  customer software.

---

## 3. What "node-locked" means

A NodeLock license is bound to:

1. the **product id** recorded in the license, and
2. the **hardware fingerprint** of the machine that produced the node request.

It is **not** bound to an executable name, path, process id, or file name. That
is deliberate: one license can cover several executables in a suite, and the
same executable can be licensed under different product ids.

Two consequences matter in practice:

- `nl_check` verifies the signature, machine, time, and optional CRL. It does
  **not** know which product id your application expected. Your application
  must compare `info.product_id` with its own constant. See
  [section 8.6](#86-the-recommended-check-nl_check).
- The local clock store is keyed by `product_id`. Safe ids are used verbatim;
  other ids are mapped to a stable hashed key, so a product id never selects a
  path such as `.` or `..`. Applications with different product ids get
  independent stores; applications that share a product id share one store and
  one clock record at a time.

The rest of this manual shows both common arrangements in
[section 6](#6-usage-patterns).

---

## 4. Requirements and building

### 4.1 Requirements

| Component | Requirement |
| --- | --- |
| Compiler | MSVC 2019+ (Windows), GCC 9+ or Clang 10+ (Linux) |
| Language | C11 for the library, C++17 for the header-only wrapper |
| Build system | CMake 3.16+ |
| Crypto | Bundled Monocypher 4.0.2 (default) or system libsodium |
| TPM (default build, Linux) | `tpm2-tss` (`tss2-esys`, `tss2-tctildr`, `tss2-mu`) and a TPM at runtime |
| TPM (default build, Windows) | CNG Platform Crypto Provider (built into Windows) and a TPM at runtime |
| Documentation (optional) | Doxygen 1.9+ |

`NODELOCK_TPM` defaults to `ON`, so a default build requires a working TPM when
the application runs. Configure with `-DNODELOCK_TPM=OFF` to build without TPM
support. On Linux a `NODELOCK_TPM=ON` configure step fails if `tpm2-tss` is
missing.

Only Windows and Linux are supported. Configuration stops with an error on
other platforms.

### 4.2 Standard build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Windows with Visual Studio:

```powershell
cmake -S . -B build-msvc -G "Visual Studio 17 2022" -A x64
cmake --build build-msvc --config Release
ctest --test-dir build-msvc -C Release --output-on-failure
```

### 4.3 CMake options

| Option | Default | Meaning |
| --- | --- | --- |
| `NODELOCK_BUILD_TOOLS` | `ON` | Build `nodelock-nodekey`, `nodelock-issue`, `nodelock-inspect`. |
| `NODELOCK_BUILD_TESTS` | `ON` | Build the unit suite and CLI end-to-end test. |
| `NODELOCK_BUILD_SHARED` | `OFF` | Reserved for a shared `nodelock` build. |
| `NODELOCK_BUILD_DOCS` | `OFF` | Generate HTML documentation with Doxygen. |
| `NODELOCK_TPM` | `ON` | Require a TPM at runtime. `ON` compiles the TPM backend (Linux needs tpm2-tss at configure time); `OFF` builds without TPM support. |
| `NODELOCK_TPM_TCTI` | *(empty)* | Linux tpm2-tss TCTI name, compiled in. Empty uses `device:/dev/tpmrm0`; CI uses `swtpm:host=127.0.0.1,port=2321`. No runtime override exists. |
| `NODELOCK_COVERAGE` | `OFF` | Instrument for coverage. |
| `NODELOCK_FAULT_INJECTION` | `OFF` | Test-only fault injection and virtual file system. |
| `NODELOCK_CRYPTO` | `auto` | `auto`, `monocypher`, or `sodium`. |

`NODELOCK_TPM=ON` is the default: the resulting binary fails at runtime with
`NL_E_TPM` when no TPM is available. Use `-DNODELOCK_TPM=OFF` for TPM-less
machines; on Linux the `ON` configure step also requires `tpm2-tss`.

### 4.4 Crypto backends

`auto` prefers libsodium when it is found and otherwise uses the bundled
Monocypher. Pin a backend for reproducible builds:

```sh
# Bundled Monocypher, no external dependency
cmake -S . -B build -DNODELOCK_CRYPTO=monocypher

# System libsodium (must be discoverable)
cmake -S . -B build -DNODELOCK_CRYPTO=sodium
```

Both backends implement the same internal interface, so licenses and key files
are interchangeable between builds.

### 4.5 Installing

```sh
cmake --install build --prefix /usr/local
```

The install tree contains:

```text
bin/                         nodelock-nodekey, nodelock-issue, nodelock-inspect
lib/                         libnodelock, libnodelock_sign
include/nodelock/            nodelock.h, nodelock_node.h, nodelock_sign.h,
                             nodelock.hpp
share/doc/nodelock/          README.md, USER_MANUAL.md, licences
```

> `nodelock_sign` contains private-key operations. It is for vendor-side tools
> only. Do not link it into, or ship it with, customer software.

### 4.6 Linking your application

With the source tree:

```cmake
add_subdirectory(path/to/node-lock-lib)
target_link_libraries(myapp PRIVATE nodelock)
```

With an installed library:

```cmake
target_include_directories(myapp PRIVATE /usr/local/include)
target_link_libraries(myapp PRIVATE /usr/local/lib/libnodelock.a)
```

On Windows, link the installed `nodelock.lib` (and the system libraries the
library uses: `bcrypt`, `crypt32`, `iphlpapi`, `ncrypt`, `advapi32`). The CMake
target handles those details automatically when you use `add_subdirectory` or
the exported target.

The C++ wrapper is header-only: include `nodelock/nodelock.hpp` and compile
with C++17.

---

## 5. Quick start

This is the shortest complete flow. Paths are illustrative.

### Step 1 — Customer: create a node request

```sh
nodelock-nodekey --product demo-app --out request.txt
```

`request.txt` contains one `NLR1....` line. Send it to the vendor.

### Step 2 — Vendor: create a signing keypair (once)

```sh
nodelock-issue keygen \
    --keypair vendor.key \
    --public vendor.pub \
    --kid 7 \
    --password "correct horse battery staple"
```

Keep `vendor.key` offline. Ship only `vendor.pub`.

### Step 3 — Vendor: issue a license

```sh
nodelock-issue issue \
    --keypair vendor.key \
    --password "correct horse battery staple" \
    --request request.txt \
    --license-id LIC-0001 \
    --issued-at 2024-01-01 \
    --expires 2035-01-01 \
    --features "pro,enterprise" \
    --max-version 5 \
    --out license.txt
```

Use `--binary --out license.bin` instead of `--out license.txt` if you want the
compact binary form.

### Step 4 — Customer: verify

```sh
nodelock-inspect --key vendor.pub --check license.txt
```

A successful check prints `check: ok (...)` and exits `0`. The application uses
the same license and public key through the library.

---

## 6. Usage patterns

### 6.1 One application, one license

Issue one license per machine and per product. The application calls
`nl_check`, verifies `info.product_id`, and optionally checks features and
version.

```sh
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --product acme-editor \
    --license-id LIC-EDITOR-0001 \
    --expires 2035-01-01 \
    --feature editor \
    --max-version 5 \
    --out acme-editor.lic
```

Application constant:

```c
#define ACME_PRODUCT_ID "acme-editor"
```

### 6.2 Several executables, one shared license

Use this when a suite is sold as one unit. The license is bound to the suite
product id, and each executable is gated by a feature.

```sh
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --product acme-suite \
    --license-id LIC-SUITE-0001 \
    --expires 2035-01-01 \
    --features "editor,reports,batch,api" \
    --max-version 5 \
    --out acme-suite.lic
```

Every executable performs the same `nl_check` and then checks its own feature:

```c
if (strcmp(info.product_id, "acme-suite") != 0 ||
    !nl_feature_enabled(&info, "editor")) {
    /* not licensed for this executable */
}
```

Advantages:

- One file to deliver, install, and renew.
- One expiry and one version limit for the suite.
- Feature names can be added without changing the node request.

Trade-offs:

- Revoking the license revokes the whole suite.
- All executables share the same clock record (same product id and license id).
- A customer who is licensed for one executable can see the feature list of the
  others. Feature lists are not secret; they are entitlements.

### 6.3 Several executables, one license each

Use this when each executable is sold, expires, or is revoked independently.
Give each executable its own product id and issue a separate license from the
same node request:

```sh
for app in editor reports batch; do
    nodelock-issue issue \
        --keypair vendor.key --request request.txt \
        --product "acme-$app" \
        --license-id "LIC-$app-0001" \
        --expires 2035-01-01 \
        --feature "$app" \
        --out "acme-$app.lic"
done
```

Each executable checks its own expected product id:

```c
if (strcmp(info.product_id, "acme-reports") != 0) {
    /* this is the editor license, not the reports license */
}
```

Advantages:

- Independent terms, expiry, version limits, and revocation.
- Separate files can be installed only for the modules a customer bought.
- Separate clock stores (one directory per product id).

Trade-offs:

- More files and more support cases.
- Renewals must be issued per product.
- The same hardware request can be reused; there is no need to ask the
  customer for a new request for each executable on the same machine.

### 6.4 Hybrid: suite licence plus add-ons

A common commercial arrangement is:

- One **suite** license for the base product (`product_id = acme-suite`,
  features `editor`, `reports`).
- Separate **add-on** licenses for optional modules
  (`product_id = acme-analytics`, `acme-connector`).

The add-on executable checks both its own license and the suite license if it
needs a base entitlement. Keep each check independent so an expired add-on does
not disable the base product.

### 6.5 Version limits

`--max-version <n>` stores the highest integer version the license allows.
`0` means unlimited. The library compares with `<=`:

```c
#define ACME_VERSION 5
if (!nl_version_allowed(&info, ACME_VERSION)) {
    /* ask the customer to upgrade the license */
}
```

Version numbers are application-defined integers. They do not have to be
semantic versions; for example, you can use `major * 10000 + minor`.

### 6.6 Time-limited licenses, trials, and grace periods

```sh
# Expires on a date
nodelock-issue issue ... --expires 2026-12-31 --out trial.lic

# Expires 30 days after the issue date
nodelock-issue issue ... --issued-at 2026-01-01 --expires-in-days 30 --out trial.lic

# Start later
nodelock-issue issue ... --issued-at 2026-01-01 --not-before 2026-02-01 --out preorder.lic

# Seven days of grace after expiry
nodelock-issue issue ... --expires 2026-12-31 --grace-days 7 --out annual.lic

# No expiry (also the default when no expiry option is given)
nodelock-issue issue ... --perpetual --out perpetual.lic
```

The check succeeds while:

```text
now + clock_skew >= not_before
and
now <= expires_at + grace_days * 86400 + clock_skew
```

`not_before == 0` means no start restriction. `expires_at == 0` means
perpetual. `--perpetual` conflicts with any expiry option.

### 6.7 Revocation

A certificate revocation list (CRL) is a signed list of license ids. Ship the
CRL with the application or download it through your own updater; NodeLock
itself never goes online.

```sh
nodelock-issue crl \
    --keypair vendor.key \
    --license-id LIC-SUITE-0001 \
    --license-id LIC-EDITOR-0007 \
    --issued-at 2026-01-01 \
    --crl-expires 2027-01-01 \
    --out revoked.crl
```

Enforce it in the application:

```c
/* Read revoked.crl into memory. */
opts.crl_data = crl_data;
opts.crl_len = crl_len;
```

`nl_check` parses and verifies the CRL with the keys in `opts.keys`. A CRL whose
`expires_at` is in the past is no longer trusted: the check fails with
`NL_E_CRL_EXPIRED` instead of silently disabling revocation. Reissue the CRL
before it expires if you rely on revocation. Once a check has accepted a CRL,
the freshness pin remembers it: a later check that omits `crl_data` fails with
`NL_E_CRL_REQUIRED` rather than silently skipping revocation.

### 6.8 Virtual machines and CI

Since 1.1.0 the VM check compares the state recorded at issuance with the
state of the checking machine in **both** directions: a license issued on
physical hardware fails inside a VM, and a license issued inside a VM fails
on physical hardware. Both fail with `NL_E_NODE_MISMATCH` unless
`NL_VERIFY_FLAG_ALLOW_VM_CHANGE` is set (or `--allow-vm-change` is passed to
`nodelock-inspect`), which opts in to accepting a machine whose VM state
differs from the license.

For CI, issue a dedicated license from a request generated in the CI image and
set `--allow-vm-change` only if the image may move between virtual and physical
hosts. Do not ship that flag in a production enforcement path unless your
commercial model permits it.

### 6.9 Key rotation and multiple keys

The license records a key id (`--kid`). The verifier selects the public key with
the matching id from `opts.keys` (or repeated `--key` arguments to
`nodelock-inspect`).

To rotate:

1. Generate a new keypair with a new `--kid`.
2. Issue new licenses with the new key.
3. Ship both public keys during the transition.
4. Remove the old key once all old licenses have expired or been replaced.

```c
nl_key keys[2];
nl_public_key_load(&keys[0], "vendor-2024.pub");
nl_public_key_load(&keys[1], "vendor-2026.pub");
opts.keys = keys;
opts.key_count = 2;
```

Note that `expected_key_hash` pins the *signing key's* fingerprint. During a
rotation window either omit the pin, or issue a single pin for the key that
signed each license and update it when the old key is retired.

### 6.10 Air-gapped and offline delivery

The flow needs no network at any point. Copy `request.txt` to the vendor, issue
the license, and copy the license back. The only network-like concern is
delivering updated CRLs if you use them.

---

## 7. Command-line reference

Three tools are installed:

| Tool | Runs on | Purpose |
| --- | --- | --- |
| `nodelock-nodekey` | Customer machine | Collect hardware and emit `NLR1....` |
| `nodelock-issue` | Vendor machine | Create keys, licenses, and CRLs |
| `nodelock-inspect` | Any machine | Parse, verify, check, and explain a license |

### 7.1 Conventions shared by all tools

**Option syntax.** Options take a value either as `--name value` or
`--name=value`. Boolean options are flags. Options that can be repeated are
marked "repeatable".

**Streams.** Data goes to **stdout** (a request, a license, a CRL, or the
inspection report). Diagnostics, warnings, and errors go to **stderr**. This
keeps stdout safe to redirect:

```sh
nodelock-nodekey --out request.txt
nodelock-issue issue ... --out license.txt
nodelock-inspect --key vendor.pub license.txt > report.txt
```

**Verbose and quiet.**

- `-v` / `--verbose` prints `[verbose] ...` diagnostics on stderr. It never
  changes stdout.
- `-q` / `--quiet` suppresses warnings and verbose output. For
  `nodelock-inspect`, it also suppresses the normal report, so only errors are
  printed.
- If both are given, quiet wins.

**Help and version.** Every tool accepts `-h` / `--help` and `--version`.
`--version` prints `nodelock 1.0.0`.

**Dates and times.** Date options accept either:

- `YYYY-MM-DD` (UTC midnight), or
- `YYYY-MM-DDTHH:MM:SSZ` (UTC).

Numeric options accept Unix seconds. `nodelock-issue` decides by looking for a
`-` in the value; `nodelock-inspect --now` does the same.

**Exit codes.**

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Usage error: unknown option, missing value, invalid argument, or a required option was not supplied. |
| `2` | Operational failure: parse, signature, machine, time, CRL, TPM, crypto, or I/O error. |

The exact status is printed on stderr, for example:

```text
parse license: bad signature (4)
check license: license expired (8)
```

**No environment variables are required.** The tools use the current working
directory only for relative paths.

### 7.2 `nodelock-nodekey` — collect a node request

**Synopsis**

```text
nodelock-nodekey [options]
```

**Description**

Collects the platform hardware components, salts and hashes them, and prints a
node request (`NLR1....`). The request is unsigned and intended for the vendor's
`nodelock-issue` tool.

**Options**

| Option | Meaning |
| --- | --- |
| `--product <id>` | Product id to embed in the request. Optional; may be empty. |
| `--out <path>` | Write the request to a file instead of stdout. `--file` is an alias. |
| `--salt <hex>` | Exactly 32 hex characters (16 bytes). Reproducible output for tests. If omitted, a random salt is generated. |
| `--no-tpm` | Do not include the TPM endorsement key even if a TPM is available. |
| `--skip-weak` | Omit weak components (for example `cpu_id`). |
| `-v`, `--verbose` | Explain each component, its salted hash, the policy, and the request id on stderr. |
| `-q`, `--quiet` | Suppress warnings and verbose output. |
| `--version` | Print the version. |
| `-h`, `--help` | Print help. |

**Output**

A single line:

```text
NLR1.<base64url(TLV)>
```

The request carries a random 16-byte salt, a generated request id, the product
id, the chosen policy, the required part count, the composite fingerprint, and
one salted hash per hardware component. It does **not** carry raw hardware
values.

**Default policy**

The request uses `n-of-m` with `required = 2` when at least two components are
present, otherwise `required = 1`. The vendor may override the policy when
issuing.

**Examples**

```sh
# Normal collection to a file
nodelock-nodekey --product acme-editor --out request.txt

# Explain what was collected (stderr), request still goes to stdout
nodelock-nodekey --product acme-editor -v > request.txt

# Reproducible request for a test
nodelock-nodekey --salt 000102030405060708090a0b0c0d0e0f --no-tpm > request.txt

# Strong components only
nodelock-nodekey --skip-weak --no-tpm --out request.txt
```

**Exit codes**

- `0` success.
- `1` unknown option, missing value, or invalid `--salt`.
- `2` machine collection, random generation, encoding, or file-write failure.

**Notes**

- The salt is not a secret. It prevents precomputed fingerprint tables and
  makes each request's hashes different.
- The TPM component is added when a TPM is present and `--no-tpm` is not
  given. In a `NODELOCK_TPM=ON` build a missing TPM is an error
  (`TPM error (19)`) instead of silently omitting the part. `--skip-weak` does
  not remove `tpm_ek`; it is a strong component.
- If no usable hardware component is found, the tool fails with
  `create request: node fingerprint mismatch (6)`.

### 7.3 `nodelock-issue` — vendor keys, licenses, and CRLs

**Synopsis**

```text
nodelock-issue keygen [options]
nodelock-issue issue  [options]
nodelock-issue crl    [options]
```

All subcommands are vendor-side and require a private key file. The top-level
tool also accepts `-h` / `--help` and `--version`; those options must appear
before the subcommand.

#### 7.3.1 `keygen`

Creates an Ed25519 keypair.

| Option | Meaning |
| --- | --- |
| `--keypair <path>` | **Required.** Private key file to write. |
| `--public <path>` | Public key file. Default: `<keypair>.pub`. |
| `--kid <n>` | Key id, `0`–`65535`. Default `0`. |
| `--password <text>` | Encrypt the private key with Argon2id. Omit or use an empty string for an unencrypted key. The value may be exposed in process listings, shell history, or logs. |
| `--password-stdin` | Read one password line from stdin; cannot be combined with `--password`. |

**Examples**

```sh
# Encrypted keypair (recommended)
nodelock-issue keygen --keypair vendor.key --kid 7 \
    --password "correct horse battery staple"

# Unencrypted keypair with the default public path (vendor.key.pub)
nodelock-issue keygen --keypair vendor.key

# Explicit public path
nodelock-issue keygen --keypair vendor.key --public vendor.pub --kid 7
```

**Output files**

- `vendor.key` — `NLKEY1....` text. If `--password` was given, the secret key is
  encrypted with Argon2id (64 MiB, 3 passes) and XChaCha20-Poly1305.
- `vendor.pub` — `NLPUB1....` text. Safe to ship.

**Exit codes**

- `0` success.
- `1` usage error or invalid `--kid`.
- `2` key generation, save, or public-key write failure.

**Notes**

- `--keypair` is required; there is no default private-key path.
- Without `--password`, the tool prints an "unencrypted" note only in verbose
  mode. Protect the file with filesystem permissions and keep it offline.
- The key id is recorded in every license and CRL signed with this key. The
  verifier needs the matching public key.

#### 7.3.2 `issue`

Creates a license from a node request.

| Option | Meaning |
| --- | --- |
| `--keypair <path>` | **Required.** Private key file. |
| `--password <text>` | Password for an encrypted keypair; may be exposed in process listings, history, or logs. |
| `--password-stdin` | Read one password line from stdin; cannot be combined with `--password`. |
| `--request <path>` | Node request file (`NLR1....`). |
| `--request-text <text>` | Node request text instead of a file. |
| `--product <id>` | Override the product id from the request. |
| `--license-id <id>` | Explicit license id. Generated when omitted. |
| `--issued-at <date\|unix>` | Issue time. Default: now. |
| `--not-before <date\|unix>` | Start time. Default: `--issued-at`. |
| `--expires <date\|unix>` | Expiry time. |
| `--expires-at <date\|unix>` | Expiry time (alternative spelling). |
| `--expires-in-days <n>` | Expiry relative to `--issued-at`. |
| `--perpetual` | No expiry. Conflicts with every expiry option. |
| `--grace-days <n>` | Grace period after expiry. Default `0`. |
| `--max-version <n>` | Highest allowed version. `0` = unlimited. Default `0`. |
| `--serial <n>` | Customer serial number. Default `0`. |
| `--feature <name>` | Add a feature. Repeatable. |
| `--features <a,b,c>` | Comma-separated feature list. Repeatable and combinable with `--feature`. |
| `--policy <p>` | `strict`, `any`, or `n-of-m` (also `nom`, `n_of_m`). Default `n-of-m`. |
| `--required <n>` | Parts required for `n-of-m`. Default `2` when the request has at least two parts, otherwise `1`. |
| `--strong-required` | Additionally require one *strong* component to match at verification time; a request without strong components cannot be issued with this option. |
| `--binary` | Write the binary `NLLIC` file instead of text. |
| `--out <path>` | Output path. Default: stdout. |

You must supply exactly one of `--request` or `--request-text`.

**Product id resolution.** The product id is, in order:

1. `--product`, if non-empty;
2. the product id embedded in the request, if non-empty;
3. otherwise the command fails with `issue: invalid argument (1)`.

A request may legitimately have an empty product id; in that case you must pass
`--product`.

**Expiry rules.**

- If no expiry option is given, the license is perpetual and a warning is
  printed (suppressed by `-q`).
- `--perpetual` cannot be combined with `--expires`, `--expires-at`, or a
  non-zero `--expires-in-days`.
- `--expires` and `--expires-at` are mutually exclusive.
- Neither may be combined with `--expires-in-days`.
- `--expires-in-days 0` is treated as not supplied.
- `--issued-at` defaults to the current time. `--not-before` defaults to
  `--issued-at`.
- `--expires-in-days` is calculated from `--issued-at`, not from "now".

**Feature rules.**

- Features are trimmed of surrounding spaces and tabs.
- Empty entries are skipped.
- At most 64 features; each name must be shorter than 64 characters.
- Matching in the library is exact and case-sensitive.

**Policy rules.**

- `strict` — every component in the license must match.
- `any` — at least one component must match.
- `n-of-m` — at least `--required` components must match. `--required` must not
  exceed the number of parts in the request.
- `--strong-required` adds an independent requirement: at least one strong
  part (machine id, system UUID, or TPM key) must match, so weak `cpu_id`
  evidence alone can never satisfy the license.
- The request itself always uses `n-of-m`; `--policy` overrides it for the
  license.

**Output.**

- Text mode (default): one `NLL1....` line, with a trailing newline.
- `--binary`: the raw `NLLIC` blob with no trailing newline.
- `--out`: writes to the path instead of stdout.

**Examples**

```sh
# Time-limited text license
nodelock-issue issue \
    --keypair vendor.key --password "..." \
    --request request.txt \
    --license-id LIC-0001 \
    --issued-at 2026-01-01 \
    --expires 2026-12-31 \
    --grace-days 7 \
    --features "pro,enterprise" \
    --max-version 5 \
    --serial 4242 \
    --out license.txt

# Perpetual binary license
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --product acme-suite --license-id LIC-SUITE-0001 \
    --perpetual --binary --out acme-suite.bin

# Trial: 30 days from a fixed issue date
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --license-id LIC-TRIAL-0001 \
    --issued-at 2026-01-01 --expires-in-days 30 \
    --out trial.lic

# Strict hardware matching
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --policy strict --out strict.lic

# Any one component matches
nodelock-issue issue \
    --keypair vendor.key --request request.txt \
    --policy any --out any.lic
```

**Exit codes**

- `0` success.
- `1` usage error, invalid date/number/policy, conflicting expiry options,
  missing required options, or a request/date validation error.
- `2` key load, request parse, signing, or output write failure.

**Notes**

- The license id is generated as 32 lowercase hex characters when omitted.
- The product id and license id are stored in the license and are visible to
  the customer.
- The binary form is length-exact. Do not add a newline to a binary license
  file; it will fail to parse. Text licenses tolerate trailing whitespace.
- The private key is decrypted only in memory. Wrong password or a tampered key
  file returns `load keypair: tampered record (15)`.

#### 7.3.3 `crl`

Creates a signed revocation list.

| Option | Meaning |
| --- | --- |
| `--keypair <path>` | **Required.** Private key file. |
| `--password <text>` | Password for an encrypted keypair; may be exposed in process listings, history, or logs. |
| `--password-stdin` | Read one password line from stdin; cannot be combined with `--password`. |
| `--license-id <id>` | Revoked license id. Repeatable; at least one is required; up to 256. |
| `--issued-at <date\|unix>` | Issue time. Default: now. |
| `--crl-expires <date\|unix>` | Optional CRL expiry. |
| `--out <path>` | Output path. Default: stdout. |

**Examples**

```sh
nodelock-issue crl \
    --keypair vendor.key --password "..." \
    --license-id LIC-0001 \
    --license-id LIC-0007 \
    --issued-at 2026-01-01 \
    --crl-expires 2027-01-01 \
    --out revoked.crl
```

**Output**

```text
NLCRL1.<base64url(payload)>.<base64url(signature)>
```

**Exit codes**

- `0` success.
- `1` usage error, invalid date, or no `--license-id`.
- `2` key load, signing, or output write failure.

**Notes**

- A CRL with `expires_at = 0` never expires.
- `--crl-expires` must not be earlier than `--issued-at`.
- License ids are matched exactly and case-sensitively.
- The CRL is signed with the same key id as the licenses it revokes. The
  verifier must have that public key.

### 7.4 `nodelock-inspect` — parse, verify, and check

**Synopsis**

```text
nodelock-inspect [options] <license | file>
```

**Description**

Parses a text key (`NLL1....`) or a binary `NLLIC` file and prints a report. If
at least one `--key` is supplied, the signature is verified. If `--check` is
supplied, the license is also matched against the current machine and clock.

**Input rules**

- If the argument starts with `NLL1.`, it is treated as license text.
- Otherwise it is treated as a file path.
- The file may contain either a text key or a binary `NLLIC` blob.

**Options**

| Option | Meaning |
| --- | --- |
| `--key <file\|text>` | Vendor public key. Repeatable, up to 16. Accepts a file path, an `NLPUB1....` string, or a 64-character hex public key. |
| `--pin <hash>` | Pinned public-key fingerprint (64 hex characters, print it with `--pin-gen`). Any license signed by a different key fails with `NL_E_KEY_MISMATCH`. |
| `--pin-gen` | Print the fingerprint (`nl_key_fingerprint()`) of each `--key` and exit. Record the value at build time and embed it in the application. |
| `--require-pin` | Fail unless `--pin` is also supplied. Use in scripts that must not silently trust an unpinned key. |
| `--product <id>` | Require this exact product id; a license naming another product fails with `NL_E_PRODUCT_MISMATCH`. |
| `--no-signature` | Parse without checking the signature. Debug only. |
| `--check` | Also match against this machine, clock, and optional CRL. |
| `--now <date\|unix>` | Evaluation time. Default: current time. |
| `--crl <file>` | Enforce a signed revocation list. |
| `--allow-vm-change` | Accept a machine whose VM state differs from the license. |
| `--flags <n>` | Advanced: replace the verification flag bits with the integer `n`. |
| `-v`, `--verbose` | Dump the fingerprint parts, salt, and virtual node flag. |
| `-q`, `--quiet` | Suppress the normal report; only errors are printed. |
| `--version` | Print the version. |
| `-h`, `--help` | Print help. |

Unless `--no-signature` is given, at least one `--key` is required.

**Report fields**

```text
format:        v1
key id:        7
license id:    LIC-0001
product:       acme-editor
issued:        2026-01-01
not before:    2026-01-01
expires:       2026-12-31
grace days:    7
max version:   5
serial:        4242
signature:     verified
fingerprint:   <hex>
policy:        n-of-m
required:      2
features (2):
  - pro
  - enterprise
```

With `--check`, a successful check adds:

```text
check:         ok (matched 2 of 2 required parts)
```

With `-v`, the report also includes the per-part hashes, the salt, and whether
the license was issued on a virtual machine.

**Examples**

```sh
# Parse and verify with a public key file
nodelock-inspect --key vendor.pub license.txt

# Verify a binary license
nodelock-inspect --key vendor.pub license.bin

# Check against this machine at the current time
nodelock-inspect --key vendor.pub --check license.txt

# Check at a specific date (useful for expiry testing)
nodelock-inspect --key vendor.pub --check --now 2026-06-01 license.txt

# Check at a specific Unix time
nodelock-inspect --key vendor.pub --check --now 1767225600 license.txt

# Enforce a CRL
nodelock-inspect --key vendor.pub --crl revoked.crl --check license.txt

# Parse without a signature (debug only)
nodelock-inspect --no-signature license.txt

# Explain the fingerprint
nodelock-inspect -v --key vendor.pub license.txt

# Compute the fingerprint to embed in your application
nodelock-inspect --key vendor.pub --pin-gen

# Enforce the pinned key fingerprint and product id
nodelock-inspect --key vendor.pub --pin <64-hex-fingerprint> \
    --product acme-editor --check license.txt
```

**Exit codes**

- `0` success (including a successful `--check`).
- `1` usage error: missing input, missing key without `--no-signature`, invalid
  `--now`, invalid `--flags`, too many keys, or unknown option.
- `2` parse, signature, machine collection, time, CRL, or I/O failure.

**Notes**

- `--now` is ignored unless `--check` is given.
- `--flags` replaces the flag bits; `--allow-vm-change` sets the VM bit before
  `--flags` is applied, so a later `--flags` can clear it. Use `--flags` only for
  diagnostics or tests.
- `--no-signature` is for inspecting a license when the key is unavailable. It
  must never be used to make an enforcement decision.
- The report is human-oriented. For automation, use the library and read
  `nl_license_info`.

### 7.5 End-to-end scripts

**POSIX shell**

```sh
set -eu

WORK=build/demo
mkdir -p "$WORK"

nodelock-nodekey --product acme-suite --out "$WORK/request.txt"

nodelock-issue keygen \
    --keypair "$WORK/vendor.key" \
    --public "$WORK/vendor.pub" \
    --kid 7 \
    --password "demo-password"

nodelock-issue issue \
    --keypair "$WORK/vendor.key" \
    --password "demo-password" \
    --request "$WORK/request.txt" \
    --license-id LIC-DEMO-1 \
    --issued-at 2026-01-01 \
    --expires 2035-01-01 \
    --features "editor,reports" \
    --max-version 5 \
    --out "$WORK/license.txt"

nodelock-inspect --key "$WORK/vendor.pub" --check "$WORK/license.txt"
```

**PowerShell**

```powershell
$work = "build\demo"
New-Item -ItemType Directory -Force -Path $work | Out-Null

.\nodelock-nodekey.exe --product acme-suite --out "$work\request.txt"

.\nodelock-issue.exe keygen `
    --keypair "$work\vendor.key" `
    --public "$work\vendor.pub" `
    --kid 7 `
    --password "demo-password"

.\nodelock-issue.exe issue `
    --keypair "$work\vendor.key" `
    --password "demo-password" `
    --request "$work\request.txt" `
    --license-id LIC-DEMO-1 `
    --issued-at 2026-01-01 `
    --expires 2035-01-01 `
    --features "editor,reports" `
    --max-version 5 `
    --out "$work\license.txt"

.\nodelock-inspect.exe --key "$work\vendor.pub" --check "$work\license.txt"
```

### 7.6 Automation

Do not parse the human-readable report or the verbose output. The stable
interface is the C API:

- `nl_license_load_file` or `nl_license_parse` to parse and verify.
- `nl_license_info_copy` to read the fields.
- `nl_license_check` or `nl_check` to enforce.

The tools are intended for people, scripts that only need the exit code, and
support diagnostics.

---

## 8. Library integration

### 8.1 Headers

| Header | Contents |
| --- | --- |
| `nodelock/nodelock.h` | Client API: keys, machine, license, CRL, store, utilities. |
| `nodelock/nodelock_node.h` | Node request creation and parsing (vendor and customer). |
| `nodelock/nodelock_sign.h` | Private-key signing API. **Vendor only.** |
| `nodelock/nodelock.hpp` | Header-only C++17 RAII wrapper. |

A client application normally includes only `nodelock/nodelock.h` (and
optionally `nodelock.hpp`). Do not ship `nodelock_sign.h` or link
`nodelock_sign` into the client.

### 8.2 Initialization and error handling

```c
#include "nodelock/nodelock.h"

nl_status st = nl_init();
if (st != NL_OK) {
    fprintf(stderr, "init failed: %s\n", nl_status_string(st));
    return 1;
}
```

`nl_init()` is idempotent and the library also initializes lazily. Call it once
during single-threaded startup so crypto and platform initialization cannot
race with other threads.

Every function returns an `nl_status`. `NL_OK` is zero, but always compare
against `NL_OK` rather than testing truthiness. `nl_status_string()` returns a
human-readable description, and the numeric value is stable for logging:

```c
fprintf(stderr, "%s (%d)\n", nl_status_string(st), (int)st);
```

### 8.3 Loading keys

```c
nl_key key;
nl_status st = nl_public_key_load(&key, "vendor.pub");
if (st != NL_OK) {
    /* missing, unreadable, or malformed public key */
}
```

`nl_key_from_text` accepts either an `NLPUB1....` string or a 64-character hex
public key. `nl_key_to_text` produces the `NLPUB1....` form.
`nl_public_key_save` writes the text without a trailing newline.

The public key file generated by `nodelock-issue keygen` is exact: do not add a
newline or comments to it. If you manage key text yourself, pass the trimmed
string to `nl_key_from_text`.

For multiple keys (rotation), fill an array and set `opts.keys` /
`opts.key_count`. The library selects the key whose `kid` matches the license.

### 8.4 Collecting the machine

```c
nl_machine machine;
nl_status st = nl_machine_collect(&machine, 0);
if (st != NL_OK) {
    return st;
}
/* ... use machine ... */
nl_machine_release(&machine);
```

Flags:

| Flag | Effect |
| --- | --- |
| `NL_MACHINE_FLAG_SKIP_TPM` | Do not add the TPM endorsement key. |
| `NL_MACHINE_FLAG_SKIP_WEAK` | Remove weak components such as `cpu_id`. |

`nl_machine_collect` fills `parts[]`, `part_count`, `is_virtual_machine`,
`tpm_available`, and `tpm_kind`. Raw part values may contain sensitive data
(disk or board identifiers); treat the `nl_machine` structure as sensitive and
wipe it with `nl_machine_release` when finished.

To hash a single component with the license salt:

```c
uint8_t hash[NL_HASH_BYTES];
nl_machine_part_hash(&machine, 0, salt, hash);
```

To compute the composite fingerprint:

```c
uint8_t fingerprint[NL_HASH_BYTES];
nl_machine_fingerprint(&machine, salt, fingerprint);
```

`nl_node_request_create` is the usual way to collect a request; it handles the
salt, hashing, policy, and encoding.

### 8.5 Parsing and verifying a license

Fill a `nl_verify_options` structure:

```c
nl_verify_options opts;
memset(&opts, 0, sizeof(opts));
opts.struct_size = sizeof(opts);
opts.keys = &key;              /* array of nl_key */
opts.key_count = 1;
opts.clock_skew_seconds = 300;
opts.clock_rollback_tolerance = 300;
/* Strict clock handling is the default since 1.1.0; no flag needed. */
```

Then parse:

```c
nl_license *license = NULL;

/* Text or binary data already in memory. */
st = nl_license_parse(data, len, &opts, &license);

/* Or a file path. */
st = nl_license_load_file("license.bin", &opts, &license);

nl_license_info info;
st = nl_license_info_copy(license, &info);
nl_license_free(license);
```

`nl_license_parse` and `nl_license_load_file` verify the signature before
returning. If `opts->flags` contains `NL_VERIFY_FLAG_NO_SIGNATURE`, the signature
is not checked and `info.signature_verified` is `0`.

Verification flags:

| Flag | Meaning |
| --- | --- |
| `NL_VERIFY_FLAG_NO_SIGNATURE` | Skip signature verification. Debug only. |
| `NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` | Do not fail on a detected rollback. Debug/compatibility only. |
| `NL_VERIFY_FLAG_ALLOW_VM_CHANGE` | Allow the machine's VM state to differ from the license. |
| `NL_VERIFY_FLAG_STRICT_CLOCK` | Deprecated since 1.1.0: strict clock handling is the default and this flag is ignored. |
| `NL_VERIFY_FLAG_REQUIRE_KEY_PIN` | Fail with `NL_E_KEY_MISMATCH` unless `expected_key_hash` is set. Combine with the pin in production so an omitted pin cannot trust a substituted key. Cannot be combined with `NL_VERIFY_FLAG_NO_SIGNATURE`. |

Since 1.1.0 the options structure also carries two optional pins:

| Field | Meaning |
| --- | --- |
| `expected_product_id` | When non-NULL, the license must carry exactly this product id (`NL_E_PRODUCT_MISMATCH` otherwise). |
| `expected_key_hash` | When non-NULL, the BLAKE2b-256 fingerprint (`nl_key_fingerprint()`) of the signing key must match this 32-byte value (`NL_E_KEY_MISMATCH` otherwise). Compute it once with `nodelock-inspect --pin-gen` and embed it in the application. |

`nl_license_load_file` trims trailing whitespace from text keys. Binary files
are length-exact and are never trimmed.

### 8.6 The recommended check: `nl_check`

`nl_check` is the entry point most applications should use. It:

1. accepts either license text (`NLL1....`) or a file path;
2. parses and verifies the signature (and checks `expected_key_hash` when set);
3. collects the local machine;
4. opens the local store using a safe key derived from the license's
   `product_id` (and `expected_product_id` when set); a store-open failure is
   fatal;
5. reads the clock high-water mark and applies rollback policy (anchors win
   when they are newer, see section 11.3);
6. checks time, CRL (including the freshness pin), fingerprint, strong-part
   requirement, and VM policy;
7. writes the new high-water mark on success;
8. fills `nl_license_info`.

```c
#include "nodelock/nodelock.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static int verify(const char *license_path, const char *public_key_path,
                  const char *expected_product, unsigned app_version) {
    nl_key key;
    nl_verify_options opts;
    nl_license_info info;
    nl_status st;

    st = nl_init();
    if (st != NL_OK) {
        return 1;
    }
    st = nl_public_key_load(&key, public_key_path);
    if (st != NL_OK) {
        fprintf(stderr, "public key: %s\n", nl_status_string(st));
        return 1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.keys = &key;
    opts.key_count = 1;
    opts.clock_skew_seconds = 300;
    opts.clock_rollback_tolerance = 300;
    opts.expected_product_id = expected_product;
    /* opts.expected_key_hash = pinned_key_fingerprint; (32 bytes) */

    /* Pass 0 in production. Non-zero values are accepted only when close to
     * the platform clock, and the check then uses platform time. */
    st = nl_check(license_path, &opts, 0, &info);
    if (st != NL_OK) {
        fprintf(stderr, "license: %s\n", nl_status_string(st));
        return 1;
    }
    if (!nl_feature_enabled(&info, "pro")) {
        fprintf(stderr, "feature 'pro' is not licensed\n");
        return 1;
    }
    if (!nl_version_allowed(&info, app_version)) {
        fprintf(stderr, "version %u is not allowed\n", app_version);
        return 1;
    }

    printf("licensed to product %s, license %s\n",
           info.product_id, info.license_id);
    return 0;
}
```

Useful `nl_license_info` fields:

| Field | Meaning |
| --- | --- |
| `license_id`, `product_id` | Identity strings. |
| `key_id` | Key id used to verify the signature. |
| `issued_at`, `not_before`, `expires_at` | Unix seconds; `expires_at == 0` means perpetual. |
| `perpetual` | Non-zero when `expires_at == 0`. |
| `grace_days` | Grace period after expiry. |
| `max_version` | `0` = unlimited. |
| `serial` | Customer serial. |
| `feature_count`, `features[]` | Licensed features. |
| `matched_parts`, `required_parts` | Fingerprint match result. |
| `fingerprint_policy` | `strict`, `any`, or `n-of-m`. |
| `node_matched` | Non-zero after a successful machine check. |
| `signature_verified` | Non-zero when the signature was checked and valid. |
| `clock_rollback_detected` | Non-zero when the stored high-water mark is ahead of the clock. |
| `store_available` | Non-zero when the local store was opened. A successful `nl_check` always has a store; failures are returned instead of degrading. |

### 8.7 Lower-level checks

Use `nl_license_check` when you already have a parsed license and a collected
machine, or when you do not want the local store:

```c
nl_license *license = NULL;
nl_machine machine;
nl_license_info info;

nl_license_load_file("license.txt", &opts, &license);
nl_machine_collect(&machine, 0);

st = nl_license_check(license, &machine, (int64_t)time(NULL), &opts, &info);

nl_machine_release(&machine);
nl_license_free(license);
```

`nl_license_check_text` parses license text and checks it in one call.

Differences from `nl_check`:

- No local store is opened, read, or written.
- `now_unix == 0` is **not** converted to the current time; pass an explicit
  time. (`nl_check` converts `0`, and validates any non-zero value against the
  platform clock.)
- No CRL freshness pin is consulted, so a caller that uses this API must supply
  and enforce the CRL itself.
- The caller is responsible for collecting the machine and freeing objects.

`nl_license_check` order of evaluation:

1. `not_before` (with clock skew),
2. expiry + grace + skew,
3. CRL (if supplied),
4. fingerprint policy,
5. VM direction.

It does not enforce feature names or version numbers; use the helpers.

### 8.8 Features and versions

```c
if (nl_feature_enabled(&info, "enterprise")) {
    enable_enterprise_ui();
}

if (nl_version_allowed(&info, 7)) {
    run_current_version();
}
```

Both helpers return `1` for allowed and `0` for not allowed. They return `0` for
a `NULL` info or feature name. Feature matching is exact and case-sensitive.
`nl_version_allowed` returns `1` when `max_version == 0`, and otherwise
`version <= max_version`.

The `NL_E_FEATURE_DISABLED` and `NL_E_VERSION_NOT_ALLOWED` status values are
available if your application wants to map these failures into the same error
channel. The library helpers themselves do not return them.

### 8.9 CRLs

Read the CRL file as bytes (do not trim it; the parser tolerates trailing
whitespace anyway) and attach it to the options:

```c
uint8_t *crl_data = NULL;
size_t crl_len = 0;
/* read the file into crl_data/crl_len */

opts.crl_data = crl_data;
opts.crl_len = crl_len;
st = nl_check("license.txt", &opts, 0, &info);
```

Or parse and query it directly:

```c
nl_crl *crl = NULL;
int revoked = 0;

st = nl_crl_parse(crl_data, crl_len, &opts, &crl);
if (st == NL_OK) {
    st = nl_crl_is_revoked(crl, info.license_id, (int64_t)time(NULL), &revoked);
}
nl_crl_free(crl);
```

`nl_crl_parse` verifies the CRL signature with `opts.keys` unless
`NL_VERIFY_FLAG_NO_SIGNATURE` is set. An expired CRL (`now > crl->expires_at`)
makes `nl_crl_is_revoked` return `NL_E_CRL_EXPIRED`, so callers fail closed
instead of treating the license as unrevoked.

### 8.10 The local store and clock record

The store is optional. `nl_check` uses it automatically. If you need direct
control:

```c
nl_store *store = NULL;
if (nl_store_open(&store, "acme-suite") == NL_OK) {
    const char *license_path = nl_store_path(store);

    uint8_t *data = NULL;
    size_t len = 0;
    nl_store_license_read(store, &data, &len);
    /* ... */
    nl_free(data);

    int64_t last_seen = 0;
    nl_store_clock_read(store, "LIC-SUITE-0001", &last_seen);
    nl_store_clock_write(store, "LIC-SUITE-0001", (int64_t)time(NULL));

    nl_store_close(store);
}
```

Store API:

| Function | Purpose |
| --- | --- |
| `nl_store_open(&store, app_name)` | Open/create the store directory. |
| `nl_store_close(store)` | Release the store handle. |
| `nl_store_path(store)` | Path of `license.bin` in the store. |
| `nl_store_license_read/write/clear` | Manage the stored license blob. |
| `nl_store_clock_read/write/clear` | Manage the clock high-water record. |

The store holds **one** clock record. Reading it for a different license id
returns `NL_E_NOT_FOUND`, so `nl_check` simply starts a fresh record for that
license and writes it after a successful check. If you use several licenses
with the same `product_id` alternately, each check updates the single record;
rollback detection is still per license id because a record for a different id
is not compared.

The app name must be a safe directory name: 1–63 characters from
`A-Z a-z 0-9 . _ -`, and not `.` or `..`. `nl_check` derives the store key from
`info.product_id`; safe ids are used verbatim, while other ids become
`p-<base64url(BLAKE2b-256(product_id))>`. This keeps arbitrary product ids in
the store instead of disabling it, and prevents path traversal. `nl_check`
fails closed if the store cannot be opened, because skipping it would also skip
clock and CRL protection. Direct `nl_store_open` callers must still pass a safe
app name.

### 8.11 Node request API (vendor and customer)

```c
nl_machine machine;
nl_node_request request;
uint8_t salt[NL_SALT_BYTES];

nl_machine_collect(&machine, 0);
nl_crypto_random(salt, sizeof(salt));   /* or NULL to let the API generate it */
st = nl_node_request_create(&machine, salt, "acme-suite", &request);
```

- `nl_node_request_create` uses every present, non-empty machine part, computes
  salted hashes, sets policy `n-of-m`, and sets `required_parts` to `2` when at
  least two parts exist (otherwise `1`).
- `salt == NULL` generates a random salt.
- `product_id` may be `NULL` or empty.
- If no usable part exists, it returns `NL_E_NODE_MISMATCH`.

Other functions:

| Function | Purpose |
| --- | --- |
| `nl_node_request_validate` | Recompute the composite fingerprint and validate counts, policy, and unique part names. |
| `nl_node_request_to_text` | Encode to `NLR1....`. |
| `nl_node_request_from_text` | Parse `NLR1....`. |
| `nl_node_request_from_file` | Read and parse a request file (trims trailing whitespace). |

The request is not signed. Validate it for consistency, but do not treat it as
proof of machine identity.

### 8.12 Signing API (vendor only)

`nodelock/nodelock_sign.h` exposes private-key operations. Link
`nodelock_sign` only into vendor tools.

```c
nl_keypair keypair;
nl_key public_key;

st = nl_keypair_generate(&keypair, 7);
st = nl_keypair_save(&keypair, "vendor.key", "password");
st = nl_keypair_public(&keypair, &public_key);
nl_keypair_free(&keypair);
```

| Function | Purpose |
| --- | --- |
| `nl_keypair_generate(&kp, kid)` | Generate an Ed25519 keypair. |
| `nl_keypair_save(&kp, path, password)` | Save `NLKEY1....`; `NULL`/empty password means unencrypted. |
| `nl_keypair_load(&kp, path, password)` | Load and validate a keypair. |
| `nl_keypair_public(&kp, &key)` | Extract the public key. |
| `nl_keypair_free(&kp)` | Wipe the keypair. |

Issuing:

```c
nl_issue_terms terms;
memset(&terms, 0, sizeof(terms));
terms.product_id = "acme-suite";
terms.license_id = "LIC-SUITE-0001";
terms.issued_at = 1767225600;      /* 2026-01-01 */
terms.expires_at = 0;              /* perpetual */
terms.grace_days = 7;
terms.max_version = 5;
terms.policy = NL_FP_POLICY_N_OF_M;
terms.required_parts = 2;
terms.features = feature_names;
terms.feature_count = feature_count;

uint8_t *blob = NULL;
size_t blob_len = 0;
st = nl_issue(&keypair, &request, &terms, &blob, &blob_len);
/* blob is the binary NLLIC form */
nl_free(blob);
```

`nl_issue_to_text` writes the `NLL1....` form instead.

Terms defaults:

- `license_id == NULL` or empty: generated 32-hex id.
- `issued_at == 0`: current time.
- `not_before == 0`: `issued_at`.
- `expires_at == 0`: perpetual.
- `policy`: set it explicitly; zero-initialized memory means `strict`.
- `required_parts == 0` with `n-of-m`: `2` when the request has at least two
  parts, otherwise `1`.
- `max_version == 0`: unlimited.

`nl_crl_issue` returns the `NLCRL1....` text:

```c
const char *revoked[] = {"LIC-SUITE-0001", "LIC-EDITOR-0007"};
char text[NL_MAX_TEXT_BYTES];
size_t text_len = 0;

st = nl_crl_issue(&keypair, revoked, 2, 1767225600, 0,
                  text, sizeof(text), &text_len);
```

### 8.13 C++17 wrapper

The wrapper is header-only and RAII-based. It does not expose signing. The
common `License::check(info, crl_text)` method uses `nl_check()` to collect the
machine, enforce clock rollback protection, update the local store, and
optionally enforce a signed CRL.

```cpp
#include "nodelock/nodelock.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

static std::string read_file(const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

int main() {
    using namespace nodelock;

    try {
        Key key = Key::from_text(read_file("vendor.pub"));

        License license = License::load_file(
            "license.bin", {key},
            300,  /* clock skew */
            300,  /* rollback tolerance */
            0 /* strict clock is the default since 1.1.0 */);

        LicenseInfo info;
        nl_status st = license.check(&info, read_file("revocations.crl"));

        if (st != NL_OK) {
            std::cerr << nl_status_string(st) << "\n";
            return 1;
        }
        if (info.raw.product_id != std::string("acme-suite") ||
            !info.has_feature("editor") ||
            !info.version_allowed(5)) {
            return 1;
        }
        return 0;
    } catch (const Error &e) {
        std::cerr << e.what() << " (" << static_cast<int>(e.status()) << ")\n";
        return 1;
    }
}
```

Types:

| Type | Purpose |
| --- | --- |
| `Key` | `from_text`, `to_text`, `kid`, `bytes`. |
| `Machine` | Move-only RAII machine collection; `raw()`, `part_count()`, `is_virtual_machine()`, `tpm_available()`, `fingerprint(salt)`. |
| `License` | Move-only RAII license; `parse`, `load_file`, full and low-level `check` overloads, `raw()`, `operator bool`. |
| `LicenseInfo` | `raw` (`nl_license_info`), `has_feature`, `version_allowed`, `perpetual`. |
| `Error` | Exception with `status()` and a message. |

Important caveats:

- `License::parse` and `License::load_file` verify the signature. To parse
  without a signature, pass `NL_VERIFY_FLAG_NO_SIGNATURE` in `flags` and an
  empty key list.
- `License::check(&info, crl_text)` calls `nl_check()`. It repeats verification
  from the source retained by `parse()` or `load_file()`, collects the machine,
  enforces the clock store, and updates the high-water mark. Pass the current
  CRL text on every check after a CRL has been accepted; omitting it then
  returns `NL_E_CRL_REQUIRED`.
- The overload `License::check(machine, now, &info, ...)` remains a lower-level
  deterministic check. It wraps `nl_license_check()` and does not use the local
  rollback store or enforce CRLs.
- The full check retains the source path/text and verification options. A
  `load_file()` check re-reads the file on each call.
- `Key` has no file-loading helper; read the file and call `Key::from_text`.

### 8.14 Lifetime, ownership, and threading

- Objects returned through pointers (`nl_license`, `nl_crl`, `nl_store`, the
  blob from `nl_issue`) are owned by the caller and must be released with the
  matching function (`nl_license_free`, `nl_crl_free`, `nl_store_close`,
  `nl_free`).
- `nl_machine` and `nl_keypair` are caller-owned structures. Wipe them with
  `nl_machine_release` and `nl_keypair_free` when finished.
- The library keeps no global license state. Each license, CRL, and store
  object is independent.
- Call `nl_init()` once during single-threaded startup. Do not share a mutable
  object between threads without external synchronization.
- The C++ `License` and `Machine` types are move-only and release their C
  resources in their destructors.

### 8.15 Converting between text and binary

```c
/* Binary NLLIC -> text NLL1 */
char text[NL_MAX_TEXT_BYTES];
size_t text_len = 0;
st = nl_license_encode_text(blob, blob_len, text, sizeof(text), &text_len);

/* Text NLL1 -> binary NLLIC */
uint8_t binary[NL_MAX_LICENSE_BYTES + 128];
size_t binary_len = 0;
st = nl_license_decode_text(text, binary, sizeof(binary), &binary_len);
```

`nl_license_encode_text` also accepts text and copies it through, provided the
output buffer has room for the NUL terminator.

---

## 9. Status codes

| Value | Name | Meaning |
| --- | --- | --- |
| `0` | `NL_OK` | Success. |
| `1` | `NL_E_INVALID_ARGUMENT` | A required pointer, option, or value was invalid. |
| `2` | `NL_E_BUFFER_TOO_SMALL` | Output buffer is too small. |
| `3` | `NL_E_MALFORMED` | Input is not a valid license, request, key, or CRL. |
| `4` | `NL_E_BAD_SIGNATURE` | Signature verification failed. |
| `5` | `NL_E_UNKNOWN_KID` | No supplied key has the license's key id. |
| `6` | `NL_E_NODE_MISMATCH` | Fingerprint policy or VM policy failed. |
| `7` | `NL_E_NOT_YET_VALID` | Current time is before `not_before` (plus skew). |
| `8` | `NL_E_EXPIRED` | Current time is after expiry plus grace plus skew. |
| `9` | `NL_E_CLOCK_ROLLBACK` | Strict clock mode detected a backwards jump. |
| `10` | `NL_E_REVOKED` | License id is in an unexpired CRL. |
| `11` | `NL_E_NOT_FOUND` | A requested file or record does not exist. |
| `12` | `NL_E_IO` | File or platform I/O failed. |
| `13` | `NL_E_CRYPTO` | Randomness, key generation, or a crypto primitive failed. |
| `14` | `NL_E_UNSUPPORTED` | The operation is not supported on this platform/build. |
| `15` | `NL_E_TAMPERED` | A protected record failed authentication (for example a wrong key password). |
| `16` | `NL_E_NO_MEMORY` | Allocation failed. |
| `17` | `NL_E_FEATURE_DISABLED` | Reserved for application-level feature denial. |
| `18` | `NL_E_VERSION_NOT_ALLOWED` | Reserved for application-level version denial. |
| `19` | `NL_E_TPM` | A TPM operation failed. |
| `20` | `NL_E_PRODUCT_MISMATCH` | The license's product id differs from `expected_product_id` in the verify options. |
| `21` | `NL_E_KEY_MISMATCH` | The signing key differs from the pinned fingerprint in `expected_key_hash`. |
| `22` | `NL_E_CRL_ROLLBACK` | The supplied CRL is older than the freshness pin recorded by a previous check. |
| `23` | `NL_E_CRL_REQUIRED` | A previous check accepted a CRL, but this check supplied none. |
| `24` | `NL_E_CRL_EXPIRED` | The supplied CRL is past its `expires_at`; revocation cannot be trusted. |

Since 1.1.0 the verification options carry two new optional pins (see
section 8.6): `expected_product_id` and `expected_key_hash`.

`nl_feature_enabled` and `nl_version_allowed` return `1`/`0`, not status codes.
Map those failures to your own error channel, optionally using values 17 and 18.

---

## 10. License content and wire formats

### 10.1 License fields

| Field | Limit / encoding |
| --- | --- |
| `format_version` | `1`. |
| `key_id` | `uint16`. |
| `license_id` | 1–39 characters. |
| `product_id` | 1–63 characters. |
| `issued_at`, `not_before`, `expires_at` | Non-negative Unix seconds; `expires_at == 0` is perpetual. |
| `grace_days` | `uint32`. |
| `max_version` | `uint32`; `0` = unlimited. |
| `serial` | `uint32`. |
| `features` | Up to 64 names, each 1–63 characters. |
| `strong_required` | Set by the vendor at issue time (`--strong-required`). |
| Node binding | Salt (16 bytes), composite fingerprint (32 bytes), policy, required parts, up to 8 named part hashes (`strong`/`weak` per part), VM flag, strong-required flag. |

Additional validation:

- `product_id` and `license_id` must be non-empty.
- `expires_at`, when non-zero, must not be earlier than `not_before`.
- `n-of-m` requires `1 <= required_parts <= part_count`.
- Part names must be non-empty and unique.
- The composite fingerprint must match the per-part hashes and salt.

### 10.2 Text license

```text
NLL1.<base64url(payload)>.<base64url(signature)>
```

- Base64url alphabet is `A-Z a-z 0-9 - _`, without padding.
- The payload is the TLV encoding described below.
- The signature is a 64-byte Ed25519 signature over
  `"NLLIC-v1"` (including the terminating NUL) followed by the payload.
- Text keys may have trailing whitespace when loaded from a file.

### 10.3 Binary license

```text
offset  size  content
0       8     "NLLIC\0\0\1"
8       4     payload length, little-endian uint32
12      N     payload
12+N    64    Ed25519 signature
```

The file is length-exact: `file_size == 12 + payload_length + 64`. Do not add a
newline or padding.

### 10.4 TLV encoding

All binary containers use a canonical little-endian TLV:

```text
u16 tag | u16 length | length bytes of value
```

Fields are written in non-decreasing tag order. License top-level tags are:

| Tag | Field |
| --- | --- |
| `0x0001` | format version |
| `0x0002` | key id |
| `0x0003` | license id |
| `0x0004` | product id |
| `0x0005` | issued at |
| `0x0006` | not before |
| `0x0007` | expires at |
| `0x0008` | grace days |
| `0x0009` | node binding (nested TLV) |
| `0x000A` | feature (repeatable) |
| `0x000B` | max version |
| `0x000C` | serial |

The node binding contains the salt, composite fingerprint, policy, required
parts, nested part records, and the VM flag. Part records contain a name, a
32-byte salted hash, and a strength flag.

Unknown top-level tags are ignored; duplicate known tags are rejected. Parsers
enforce size limits and exact field widths.

### 10.5 Node request

```text
NLR1.<base64url(TLV)>
```

The payload contains a version, request id, product id, and the node binding
(salt, composite fingerprint, policy, required parts, per-part hashes, VM flag).
It is unsigned.

### 10.6 Public key and keypair

```text
NLPUB1.<base64url(TLV)>     # public key only; safe to ship
NLKEY1.<base64url(TLV)>     # keypair; vendor only
```

The public-key TLV contains a version, key id, and 32-byte public key. The
keypair TLV contains the same plus either a 64-byte secret key (unencrypted) or
Argon2id/XChaCha20-Poly1305 encryption fields.

A raw 64-character hex public key is also accepted by `nl_key_from_text` and
`nodelock-inspect --key`.

### 10.7 Revocation list

```text
NLCRL1.<base64url(payload)>.<base64url(signature)>
```

The payload contains a version, key id, issue time, optional expiry, and one or
more license ids. The signature covers `"NLCRL-v1"` (including the NUL) and the
payload.

### 10.8 Clock record

The clock file is an internal implementation detail. In a `NODELOCK_TPM=ON`
build it is sealed to the TPM; with `NODELOCK_TPM=OFF` it uses DPAPI machine
scope on Windows or a `0600` file on Linux. Do not edit it; a malformed record
is ignored by `nl_check` and replaced on the next successful check.

---

## 11. Storage, clock rollback, and TPM

### 11.1 Store locations

| Platform | Directory |
| --- | --- |
| Windows | `%ProgramData%\NodeLock\<app>` (falls back to `%LOCALAPPDATA%\NodeLock\<app>`) |
| Linux | `$XDG_DATA_HOME/nodelock/<app>` (or `~/.local/share/nodelock/<app>`) |

Files:

- `license.bin` — optional license blob managed through the store API.
- `clock.bin` — protected high-water clock record.
- `crl.bin` — protected CRL freshness pin (the newest `issued_at` any check
  has accepted).

`<app>` is the app name passed to `nl_store_open`, or the safe key derived from
the license's `product_id` when `nl_check` opens the store. Direct app names
must be 1–63 characters from `A-Z a-z 0-9 . _ -`, and not `.` or `..`.
`nl_check` maps any other product id to
`p-<base64url(BLAKE2b-256(product_id))>` instead of disabling the store.

### 11.2 Clock rollback behaviour

On each `nl_check`:

0. Validate `now_unix`: `0` means platform time; any non-zero value must be
   within 300 seconds of the platform clock and is then replaced by platform
   time, so a caller cannot bypass expiry with an old timestamp.
1. Read the stored `last_seen` for the license id.
2. If `last_seen > now`, set the effective time to `last_seen`.
3. If `last_seen - now > clock_rollback_tolerance`, set
   `clock_rollback_detected`.
4. Unless `NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` is set, return
   `NL_E_CLOCK_ROLLBACK` on rollback or `NL_E_TAMPERED` when the clock record
   and the anchor disagree. Strict clock handling is the default since
   1.1.0; `NL_VERIFY_FLAG_STRICT_CLOCK` is deprecated (accepted, no-op).
5. Otherwise check the license at the effective time. This prevents a backwards
   clock jump from reviving an expired license.
6. On success, write the effective time as the new high-water mark and refresh
   the anchor.

Related options:

- `clock_skew_seconds` — tolerance for normal clock drift around `not_before`
  and expiry. Only positive values are used.
- `clock_rollback_tolerance` — how far the clock may move backwards before a
  rollback is reported.
- `NL_VERIFY_FLAG_STRICT_CLOCK` — deprecated no-op; strict behaviour is
  built in since 1.1.0.
- `NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` — report but do not fail.

A missing clock record does not block a valid license; it simply means no
rollback comparison is possible until the next successful write. A malformed or
unreadable record is treated as tampering (`NL_E_TAMPERED`) when an anchor can
still bound the clock. If the store cannot be opened at all, the check fails
closed.

### 11.3 Anchors and the CRL freshness pin

Deleting or rolling back the clock store must not reset expiry protection, so
`nl_check` maintains monotonic anchors **outside** the store, per license id:

- Windows: the `HKCU\Software\NodeLock\Anchor\<app>` registry key, one
  binary record per anchor.
- Linux: `$XDG_CONFIG_HOME/nodelock/<app>/anchor` (falling back to
  `~/.config/nodelock/<app>/anchor`), with one `<record> <value>` line per
  anchor.
- TPM NV (when a TPM is available in a `NODELOCK_TPM=ON` build): a single
  app-scoped NV index holding a table of `SHA-256(record) -> int64` entries.
  This survives deletion of the store directory and the registry/config-file
  anchor.

The clock anchor records the newest `last_seen` any verified check wrote,
keyed by license id; the single `_crl` record holds the newest CRL
`issued_at` any accepted CRL was seen with. `nl_key_fingerprint()` (see
section 8.6) is the function behind `nodelock-inspect --pin-gen`.
Behaviour worth knowing:

- Reads take the maximum of the protected record, the OS anchor, and the NV
  anchor. NV writes are monotonic: an existing entry can only be raised.
- If the clock record is missing but a newer anchor exists, the anchor value
  is used and the store is treated as tampered.
- A CRL older than the pinned `issued_at` is rejected with
  `NL_E_CRL_ROLLBACK`, even if the CRL itself is validly signed and not yet
  expired. Passing a genuinely newer CRL updates the pin.
- Once a pin exists, a check without a CRL fails with `NL_E_CRL_REQUIRED`, and
  an expired CRL fails with `NL_E_CRL_EXPIRED` rather than being ignored.
- Creating or writing the NV index needs TPM owner authorization. If it is
  unavailable the NV anchor is skipped (treated as unsupported), so the check
  still runs; the OS anchor and protected record still apply.
- Deleting the clock record *and* the OS anchor is no longer enough when an NV
  anchor exists. Without a usable NV anchor it still resets first-run state, so
  a determined local administrator can start from a lower clock. The NV index
  is a rollback anchor, not a hardware monotonic counter: an administrator
  with owner authorization can undefine it or run `tpm2_clear`.

### 11.4 Protection methods

| Platform | `NODELOCK_TPM=ON` (default) | `NODELOCK_TPM=OFF` |
| --- | --- | --- |
| Windows | TPM seal; `NL_E_TPM` when no TPM or sealing fails. | DPAPI machine scope (`CryptProtectData`). |
| Linux | TPM seal; `NL_E_TPM` when no TPM or sealing fails. | Plain copy with `0600` permissions. |

In a mandatory-TPM build the library fails closed: it does not downgrade to
DPAPI or a plaintext record, and records written by a non-TPM build are
rejected. On Windows, the DPAPI blob is machine-bound. On Linux without a TPM,
the record is only as protected as the filesystem permissions; an attacker with
root can edit it. The clock store, its anchors, and the CRL pin raise the cost
of casual tampering; they are not a substitute for a trusted time source.

### 11.5 TPM behaviour

TPM support is mandatory when compiled in. `NODELOCK_TPM` defaults to `ON`, and
such a build requires a working TPM at runtime:

- `nl_init()` returns `NL_E_TPM` when no TPM is available.
- `nl_check()`, fingerprint collection (unless `--no-tpm` /
  `NL_MACHINE_FLAG_SKIP_TPM`), and clock protect/unprotect also return
  `NL_E_TPM` instead of falling back.
- TPM seal/unseal failures fail closed.

Build with `-DNODELOCK_TPM=OFF` for machines without a TPM. That build has no
TPM backend: `nl_init()` succeeds, the fingerprint omits `tpm_ek`, and clock
records use the software protection above.

- **Fingerprint:** the endorsement key hash is added as a strong `tpm_ek`
  component. Use `--no-tpm` or `NL_MACHINE_FLAG_SKIP_TPM` to omit it
  deliberately.
- **Clock sealing:** the clock record is sealed to the TPM. Unsealing is
  machine-bound and fails closed if the blob is moved.
- **Rollback anchor:** clock and CRL high-water marks are mirrored into a TPM
  NV index using raw TPM 2.0 NV commands (TBS on Windows, tpm2-tss NV on
  Linux). The index is created on first use and only ever raised.

Platform details:

- **Windows** uses the CNG Platform Crypto Provider
  (`MS_PLATFORM_CRYPTO_PROVIDER`) with a persisted RSA seal key and
  RSAES-PKCS1-v1_5; sealed blobs carry a magic/hash header so corruption
  fails closed.
- **Linux** uses tpm2-tss ESYS and a deterministic owner-hierarchy primary key.
  It is compiled when `NODELOCK_TPM=ON`; a missing `tpm2-tss` is a
  configure-time error. The TCTI is selected at configure time with
  `NODELOCK_TPM_TCTI` and compiled into the library; the default is
  `device:/dev/tpmrm0`. This lets a CI or simulator build target a software TPM
  such as `swtpm:host=127.0.0.1,port=2321` without adding any runtime
  environment-variable override to production binaries. Sealed payloads are
  limited to the TPM2 sensitive-data maximum of 256 bytes.

---

## 12. Security guidance

### 12.1 Protect the private key

- Keep `vendor.key` offline and out of source control, build artifacts, and
  customer images.
- Prefer an encrypted key file and use `--password-stdin` to avoid placing the
  password in process arguments. Feed it from a protected prompt or a secret
  manager; avoid putting the secret itself in a shell command or CI log.
  Typing directly into a terminal still echoes input, so use a hidden prompt
  or protected pipe.
- Back up the key securely. Losing it means you cannot issue or renew licenses
  under that key id.
- Use a new key id for rotation; do not reuse an id for different key material.

### 12.2 Ship only what the client needs

Ship:

- `nodelock` (client library),
- `vendor.pub`,
- the issued license,
- optional CRL.

Never ship:

- `nodelock_sign`,
- `nodelock_sign.h` in a customer SDK,
- `vendor.key`,
- the `nodelock-issue` tool unless your commercial model intends it.

### 12.3 Enforce the product id and pin the key

Since 1.1.0 the verifier itself can enforce both bindings:

- Pass `expected_product_id` in `nl_verify_options` (or `--product` to
  `nodelock-inspect`). A license naming another product fails with
  `NL_E_PRODUCT_MISMATCH`.
- Record `nodelock-inspect --pin-gen --key vendor.pub` output at build time
  and pass the 32-byte fingerprint as `expected_key_hash` (or `--pin`). A
  license signed by any other key fails with `NL_E_KEY_MISMATCH`, even if
  that key carries a valid key id you also ship.
- Add `NL_VERIFY_FLAG_REQUIRE_KEY_PIN` so a build that forgets to set the pin
  fails with `NL_E_KEY_MISMATCH` instead of trusting the key file that happens
  to be on disk. The flag cannot be combined with `NO_SIGNATURE`.

Public-key text and files are also validated: non-canonical encodings and the
eight small-order Ed25519 points (including the identity) are rejected as
malformed. An identity key would otherwise make every message verify under a
signature that requires no private key.

Older code compared `info.product_id` manually; that check alone no longer
protects against a substituted public key, so prefer the verifier-side pins.

### 12.4 Do not use debug flags in production

- `NL_VERIFY_FLAG_NO_SIGNATURE` accepts unsigned/tampered licenses.
- `NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` weakens expiry enforcement.

Use them only in diagnostics, tests, or explicitly unsupported builds.

### 12.5 Fingerprints are a binding, not an identity

A hardware fingerprint is a convenience binding. It is not a cryptographic
identity and can be spoofed by a determined attacker with control of the
machine. Use `strict` where hardware is stable, `n-of-m` where it is not, and
`any` only for low-value or highly variable environments.

### 12.6 Requests are unauthenticated

The node request has no signature. An attacker can generate a request for any
machine they control, but that does not let them forge a license: the vendor
still decides what to sign. If you need to bind a request to a customer or
order, carry the request id through your order system and confirm it out of
band.

### 12.7 Clock protection limits

The high-water mark detects casual rollback, and since 1.1.0 its anchors
survive deletion of the store directory. On Linux without a TPM, root can
still edit the record and its anchors. On Windows, DPAPI protects against
other users but not against an administrator with full control of the
machine. Deleting **both** the clock record and its anchor resets first-run
state; only a TPM NV monotonic counter would close that gap. Treat offline
expiry as a commercial control, not a high-security guarantee.

### 12.8 Revocation limits

Revocation only works if the client receives the CRL. If the application is
fully offline and never updates its CRL, a revoked license continues to work.
Since 1.1.0 a replayed *older* CRL is rejected via the freshness pin, an
omitted CRL after a pin exists returns `NL_E_CRL_REQUIRED`, and an expired CRL
returns `NL_E_CRL_EXPIRED`. The pin still cannot force a client to download a
new list. Design your update channel accordingly, and use short CRL expiry
windows if you need revocation to be meaningful.

### 12.9 Anti-tampering

NodeLock verifies signatures and protected records, but it cannot stop a
determined attacker from patching the application binary or the library. If
your threat model includes binary patching, combine NodeLock with code signing,
obfuscation, integrity checks, and server-side features where appropriate.

---

## 13. Troubleshooting and FAQ

### "no --key supplied; use --no-signature to skip"

`nodelock-inspect` needs a public key to verify a signature. Pass
`--key vendor.pub`. Use `--no-signature` only for debugging.

### "unknown key id (5)"

The license was signed with a key id that is not in the supplied key list. Add
the matching public key, or check that you are using the public key from the
same keypair as the license.

### "bad signature (4)"

The license was modified, truncated, or signed by a different key. Re-download
it from the vendor. For binary licenses, verify that the file is length-exact
and was not opened in a text editor that changed line endings.

### "node fingerprint mismatch (6)"

The machine does not satisfy the license's policy:

- Not enough recorded components match.
- The license is `strict` and one component changed.
- The license requires one strong part (`strong_required`) and only weak
  parts (such as `cpu_id`) matched.
- The license was issued on physical hardware and is now running in a VM, or
  the other way around.
- The request and license were generated on different machines.

Use `nodelock-inspect -v` to see the recorded parts, and reissue from a fresh
request if the hardware change is legitimate. `--allow-vm-change` handles a
VM-state change in either direction.

### "license not yet valid (7)"

The current time is before `not_before` (minus clock skew). Check the system
clock and the license's `not before` field. `nodelock-inspect --check --now`
can test a future date.

### "license expired (8)"

The current time is after `expires_at + grace_days + clock_skew`. Check the
`expires` and `grace days` fields. If the clock was moved backwards, the store
may clamp the effective time and keep the license expired.

### "clock rollback detected (9)"

The stored high-water mark is ahead of the current clock by more than
`clock_rollback_tolerance`. Strict clock handling is the default since 1.1.0,
so no flag is needed for this failure — and there is no strict-clock flag to
disable any more. Fix the system clock. Do not set
`NL_VERIFY_FLAG_IGNORE_CLOCK_ROLLBACK` in production just to bypass this.

### "product mismatch (20)"

The license's product id differs from `expected_product_id` (or `--product`).
Pass the correct license for this product, or correct the id.

### "key mismatch (21)"

The signing key's fingerprint differs from the pinned `expected_key_hash`
(or `--pin`). Either the license was re-signed with a different key (re-pin or
update the shipped pin after a rotation) or the public key shipped with the
application was replaced — treat that as tampering.

### "crl rollback (22)"

The supplied CRL is older than the freshness pin recorded by an earlier
accepted CRL. Ship a newer CRL; never hand the client a stale revocation list.

### "license revoked (10)"

The license id is in the supplied CRL. If the CRL has expired, the check stops
with `NL_E_CRL_EXPIRED` before this test; if it is current, the license is
revoked. Issue a new license with a new id if the customer should continue.

### "store_available" is 0

The store could not be opened. Common causes:

- The product id is not a safe directory name (only `A-Z a-z 0-9 . _ -`,
  1–63 characters).
- The process cannot create or write the data directory.
- `%ProgramData%` and `%LOCALAPPDATA%` are unavailable on Windows.
- `HOME`/`XDG_DATA_HOME` is unavailable on Linux.

The license check itself can still succeed without a store; only rollback
protection is lost.

### "feature not licensed"

The feature name is not in the license. Feature matching is exact and
case-sensitive. Check the issuance `--feature`/`--features` values and the
application's constant. This is an application-level check, not an
`nl_check` failure.

### "version not allowed"

`max_version` is non-zero and lower than the version the application passed to
`nl_version_allowed`. Issue a license with a higher `--max-version`, or use `0`
for unlimited.

### "could not write ..."

The output path is not writable, a directory is missing, or the path is
invalid. Create the directory first or choose another path.

### "invalid --now"

`--now` accepts `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, or a non-negative Unix
timestamp. Check the format.

### "--perpetual conflicts with an expiry option"

Remove `--perpetual` or remove `--expires`, `--expires-at`, and
`--expires-in-days`.

### "issue requires --request or --request-text"

Supply the node request file or its text. The request must start with `NLR1.`.

### "issue: invalid argument (1)" with no product

The request had an empty product id and `--product` was not supplied. Pass
`--product <id>`.

### "load keypair: tampered record (15)"

The password is wrong, or the encrypted key file was modified. Check the
password and restore the key from a backup. The same message can appear for a
corrupted key file.

### "could not load public key"

The file is missing, unreadable, or contains trailing characters. Use the file
written by `nodelock-issue keygen`, or pass the exact `NLPUB1....` text to
`nl_key_from_text` (or a 64-character hex key).

### "TPM error (19)" / "TPM absent"

A `NODELOCK_TPM=ON` build requires a TPM at runtime. `nl_init()`, `nl_check()`,
fingerprint collection, and clock protect/unprotect return `NL_E_TPM` when the
TPM is missing or an operation fails. Check that the machine exposes a TPM and,
on Linux, that the compiled-in `NODELOCK_TPM_TCTI` endpoint is reachable
(`device:/dev/tpmrm0` by default; a simulator build may use
`swtpm:host=127.0.0.1,port=2321`). For machines without a TPM, rebuild with
`-DNODELOCK_TPM=OFF`; that build uses the software fingerprint and clock
protection instead.

### "I copied the license to another machine and it fails"

That is the point. The fingerprint is bound to the machine that produced the
request. Generate a new request on the new machine and issue a new license.

### "Can one license cover several .exe files?"

Yes. See [section 6.2](#62-several-executables-one-shared-license). The license
is bound to the product id and machine, not to an executable. Use features to
gate each executable, or issue separate product ids per executable if you need
independent terms.

### "Can I use the same node request for several licenses?"

Yes. The request describes the machine. Issue as many licenses as you need from
it, with different `--product`, `--license-id`, features, and terms.

### "How do I test expiry without waiting?"

```sh
nodelock-inspect --key vendor.pub --check --now 2039-01-01 license.txt
```

Or in code, pass the desired Unix time to `nl_license_check` (not `nl_check`,
which converts `0` to the current time).

### "How do I revoke a license offline?"

Issue a CRL and deliver it through your normal update channel. The client must
be configured to load and enforce it. A fully offline client that never receives
the CRL cannot learn about revocation.

### "How do I rotate the signing key?"

Generate a new keypair with a new `--kid`, issue new licenses, ship both public
keys during the transition, and retire the old key when old licenses are no
longer valid. See [section 6.9](#69-key-rotation-and-multiple-keys).

### "Does NodeLock phone home?"

No. There is no network code in the library or tools. Everything is local and
offline.

### "What happens if the clock file is deleted?"

`nl_check` sees no record, performs the normal time check, and writes a fresh
record on success. Deleting the record does not extend an already expired
license if the current clock is correct; it only removes rollback history.

---

## 14. API quick reference

### Client API — `nodelock/nodelock.h`

| Function | Purpose |
| --- | --- |
| `nl_init` | Initialize crypto/platform (optional, idempotent). |
| `nl_status_string`, `nl_version_string` | Human-readable status and version. |
| `nl_key_from_text`, `nl_key_to_text` | Parse/format a public key. |
| `nl_public_key_save`, `nl_public_key_load` | Public key file I/O. |
| `nl_machine_collect` | Collect hardware components. |
| `nl_machine_fingerprint` | Composite salted fingerprint. |
| `nl_machine_part_hash` | Salted hash of one component. |
| `nl_machine_release` | Wipe a machine structure. |
| `nl_license_parse`, `nl_license_load_file` | Parse and verify a license. |
| `nl_license_info_copy` | Copy license fields. |
| `nl_license_check`, `nl_license_check_text` | Check against machine/time/CRL. |
| `nl_check` | Recommended full check with store. |
| `nl_license_free` | Free a parsed license. |
| `nl_license_encode_text`, `nl_license_decode_text` | Text/binary conversion. |
| `nl_feature_enabled`, `nl_version_allowed` | Entitlement helpers. |
| `nl_crl_parse`, `nl_crl_is_revoked`, `nl_crl_free` | CRL handling. |
| `nl_store_open`, `nl_store_close`, `nl_store_path` | Store lifecycle. |
| `nl_store_license_read/write/clear` | Stored license blob. |
| `nl_store_clock_read/write/clear` | Clock record. |
| `nl_free`, `nl_secure_zero` | Memory helpers. |

### Node request API — `nodelock/nodelock_node.h`

| Function | Purpose |
| --- | --- |
| `nl_node_request_create` | Build a request from a machine. |
| `nl_node_request_validate` | Validate a request. |
| `nl_node_request_to_text` | Encode `NLR1....`. |
| `nl_node_request_from_text` | Parse `NLR1....`. |
| `nl_node_request_from_file` | Parse a request file. |

### Signing API — `nodelock/nodelock_sign.h` (vendor only)

| Function | Purpose |
| --- | --- |
| `nl_keypair_generate` | Generate an Ed25519 keypair. |
| `nl_keypair_save`, `nl_keypair_load` | Keypair file I/O. |
| `nl_keypair_public` | Extract the public key. |
| `nl_keypair_free` | Wipe a keypair. |
| `nl_issue`, `nl_issue_to_text` | Issue a binary or text license. |
| `nl_crl_issue` | Issue a signed CRL. |

### C++ wrapper — `nodelock/nodelock.hpp`

| Type / method | Purpose |
| --- | --- |
| `Error` | Exception with `status()`. |
| `Key::from_text`, `Key::to_text` | Public key conversion. |
| `Machine` | RAII machine collection. |
| `License::parse`, `License::load_file` | Parse and verify. |
| `License::check` | Check (no store; wraps `nl_license_check`). |
| `LicenseInfo` | `has_feature`, `version_allowed`, `perpetual`, `raw`. |

---

## 15. Building this documentation

The manual is a Markdown file. Doxygen can combine it with the public headers
and the README into a browsable HTML site.

```sh
cmake -S . -B build -DNODELOCK_BUILD_DOCS=ON
cmake --build build --target nodelock-docs
```

The output is:

```text
build/docs/html/index.html
```

The Doxygen configuration uses:

- `README.md` as the main page,
- `docs/USER_MANUAL.md` as a related page,
- `tests/MCDC.md` as the coverage report page,
- `include/nodelock/*.h` and `*.hpp` for the API reference.

The public headers carry Doxygen comments, so the generated site includes a
full API reference with parameter and return-value documentation.

If Doxygen is not installed, configure with `NODELOCK_BUILD_DOCS=OFF` (the
default). The manual is also installed to
`share/doc/nodelock/USER_MANUAL.md` by `cmake --install`.

The README links to this manual and to the Doxygen build instructions.

---

## 16. Licence

NodeLock is released under the MIT licence. See `LICENSE` and the SPDX headers
in each source file.

The bundled Monocypher is dual-licensed under 2-clause BSD and CC-0; see
`third_party/monocypher/LICENCE.md`. libsodium, when used, is ISC-licensed.
