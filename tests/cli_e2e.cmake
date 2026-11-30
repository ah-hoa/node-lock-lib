# NodeLock - end-to-end command line test.
#
# Exercises the three tools the way a vendor and a customer use them:
#   nodelock-nodekey   collect a fingerprint and emit an NLR1 request
#   nodelock-issue     keygen / issue / crl
#   nodelock-inspect   parse, verify, check, revoke
#
# Run as:  cmake -DNODELOCK_NODEKEY=... -DNODELOCK_ISSUE=... \
#                -DNODELOCK_INSPECT=... -DWORKDIR=... -P cli_e2e.cmake
#
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.16)

foreach(required NODELOCK_NODEKEY NODELOCK_ISSUE NODELOCK_INSPECT WORKDIR)
    if(NOT DEFINED ${required})
        message(FATAL_ERROR "cli_e2e: ${required} is not defined")
    endif()
endforeach()

file(MAKE_DIRECTORY "${WORKDIR}")

set(REQ        "${WORKDIR}/request.txt")
set(KEY        "${WORKDIR}/vendor.key")
set(PUB        "${WORKDIR}/vendor.pub")
set(LIC        "${WORKDIR}/license.txt")
set(LIC2       "${WORKDIR}/license-request-text.txt")
set(LICBIN     "${WORKDIR}/license.bin")
set(LICDAYS    "${WORKDIR}/license-days.txt")
set(LICNOW     "${WORKDIR}/license-now.txt")
set(CRL        "${WORKDIR}/revoked.crl")
set(CRL_OTHER  "${WORKDIR}/other.crl")
set(KEYENC     "${WORKDIR}/encrypted.key")
set(PUBENC     "${WORKDIR}/encrypted.pub")
set(KEYSTDIN   "${WORKDIR}/stdin-encrypted.key")
set(PUBSTDIN   "${WORKDIR}/stdin-encrypted.pub")
set(PWSTDIN    "${WORKDIR}/password.stdin")
set(PWEMPTY    "${WORKDIR}/password-empty.stdin")
set(PWLONG     "${WORKDIR}/password-long.stdin")
set(PWBOUND    "${WORKDIR}/password-boundary.stdin")
set(KEYBOUND   "${WORKDIR}/boundary-encrypted.key")
set(PUBBOUND   "${WORKDIR}/boundary-encrypted.pub")
set(PWCRLF     "${WORKDIR}/password-crlf.stdin")
set(PWNONL     "${WORKDIR}/password-no-newline.stdin")
set(PWCRONLY   "${WORKDIR}/password-cr-only.stdin")
set(PWRONG     "${WORKDIR}/password-wrong.stdin")
set(KEYEDGE    "${WORKDIR}/edge-encrypted.key")
set(PUBEDGE    "${WORKDIR}/edge-encrypted.pub")
set(TAMPERED   "${WORKDIR}/tampered.txt")
set(SALT       "000102030405060708090a0b0c0d0e0f")
set(NOW_IN     "1735689600")   # 2025-01-01, inside the issued window
set(NOW_OUT    "2200000000")   # 2039-09-08, after expiry

# ---------------------------------------------------------------------------
# Helpers.  Each invocation leaves rc/out/err set for the expect_* macros.
# ---------------------------------------------------------------------------

macro(run_tool)
    execute_process(
        COMMAND ${ARGN}
        RESULT_VARIABLE rc
        OUTPUT_VARIABLE out
        ERROR_VARIABLE err)
endmacro()

macro(expect_ok label)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR
            "${label}: expected success but exit code was ${rc}\n"
            "--- stdout ---\n${out}\n--- stderr ---\n${err}")
    endif()
endmacro()

macro(expect_fail label)
    if(rc EQUAL 0)
        message(FATAL_ERROR
            "${label}: expected failure but exit code was 0\n"
            "--- stdout ---\n${out}\n--- stderr ---\n${err}")
    endif()
endmacro()

macro(expect_stdout label needle)
    string(FIND "${out}" "${needle}" _pos)
    if(_pos EQUAL -1)
        message(FATAL_ERROR
            "${label}: stdout does not contain '${needle}'\n"
            "--- stdout ---\n${out}\n--- stderr ---\n${err}")
    endif()
endmacro()

macro(expect_stderr label needle)
    string(FIND "${err}" "${needle}" _pos)
    if(_pos EQUAL -1)
        message(FATAL_ERROR
            "${label}: stderr does not contain '${needle}'\n"
            "--- stdout ---\n${out}\n--- stderr ---\n${err}")
    endif()
endmacro()

macro(require_file label path)
    if(NOT EXISTS "${path}")
        message(FATAL_ERROR "${label}: expected file ${path} to exist")
    endif()
endmacro()

function(read_text path out_var)
    file(READ "${path}" _raw)
    string(STRIP "${_raw}" _stripped)
    set(${out_var} "${_stripped}" PARENT_SCOPE)
endfunction()

# ---------------------------------------------------------------------------
# Help and version output for every tool.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_NODEKEY}" --version)
expect_ok("nodekey --version")
expect_stdout("nodekey --version" "nodelock ")

run_tool("${NODELOCK_ISSUE}" --version)
expect_ok("issue --version")
expect_stdout("issue --version" "nodelock ")

run_tool("${NODELOCK_INSPECT}" --version)
expect_ok("inspect --version")
expect_stdout("inspect --version" "nodelock ")

run_tool("${NODELOCK_NODEKEY}" --help)
expect_ok("nodekey --help")
expect_stdout("nodekey --help" "Usage: nodelock-nodekey")

run_tool("${NODELOCK_ISSUE}" -h)
expect_ok("issue -h")
expect_stdout("issue -h" "nodelock-issue keygen")

run_tool("${NODELOCK_INSPECT}" --help)
expect_ok("inspect --help")
expect_stdout("inspect --help" "Usage: nodelock-inspect")

# ---------------------------------------------------------------------------
# Step 1: the customer generates a node request.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_NODEKEY}"
         --product demo-app
         --salt "${SALT}"
         --no-tpm
         --out "${REQ}")
expect_ok("nodekey collect")
require_file("nodekey collect" "${REQ}")

read_text("${REQ}" REQ_TEXT)
if(NOT REQ_TEXT MATCHES "^NLR1\\.")
    message(FATAL_ERROR "nodekey: request does not start with NLR1: ${REQ_TEXT}")
endif()

# Verbose collection explains the components on stderr.
run_tool("${NODELOCK_NODEKEY}"
         --product demo-app
         --salt "${SALT}"
         --no-tpm
         -v)
expect_ok("nodekey verbose")
expect_stderr("nodekey verbose" "[verbose] salt:")
expect_stderr("nodekey verbose" "[verbose] policy=")

# Quiet mode suppresses the diagnostics but still writes the request.
run_tool("${NODELOCK_NODEKEY}"
         --product demo-app
         --salt "${SALT}"
         --no-tpm
         -v -q)
expect_ok("nodekey quiet")
if(NOT err STREQUAL "")
    message(FATAL_ERROR "nodekey quiet: stderr was not empty:\n${err}")
endif()
expect_stdout("nodekey quiet" "NLR1.")

# Invalid salt is rejected before encoding.
run_tool("${NODELOCK_NODEKEY}" --salt "abcd")
expect_fail("nodekey short salt")
expect_stderr("nodekey short salt" "32 hex")

run_tool("${NODELOCK_NODEKEY}" --bogus)
expect_fail("nodekey unknown option")
expect_stderr("nodekey unknown option" "unknown option")

# ---------------------------------------------------------------------------
# Step 2: the vendor generates a keypair.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_ISSUE}" keygen
         --keypair "${KEY}"
         --public "${PUB}"
         --kid 7)
expect_ok("keygen")
require_file("keygen" "${KEY}")
require_file("keygen" "${PUB}")

read_text("${PUB}" PUB_TEXT)
if(NOT PUB_TEXT MATCHES "^NLPUB1\\.")
    message(FATAL_ERROR "keygen: public key does not start with NLPUB1: ${PUB_TEXT}")
endif()

# The public key text itself is accepted by inspect as a --key argument.
run_tool("${NODELOCK_ISSUE}" keygen
         --keypair "${KEY}" --public "${PUB}" --kid 70000)
expect_fail("keygen bad kid")
expect_stderr("keygen bad kid" "0..65535")

run_tool("${NODELOCK_ISSUE}" keygen --public "${PUB}")
expect_fail("keygen missing --keypair")
expect_stderr("keygen missing --keypair" "requires --keypair")

run_tool("${NODELOCK_ISSUE}" keygen --keypair "${KEY}" --public "${PUB}" --bogus)
expect_fail("keygen unknown option")
expect_stderr("keygen unknown option" "unknown option")

# ---------------------------------------------------------------------------
# Step 3: issue a text license with the full set of terms.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --product demo-app
         --license-id LIC-E2E-1
         --issued-at 2024-01-01
         --not-before 2024-01-01
         --expires 2035-01-01
         --grace-days 3
         --max-version 5
         --serial 4242
         --features "pro,enterprise"
         --policy n-of-m
         --required 2
         --out "${LIC}")
expect_ok("issue text")
require_file("issue text" "${LIC}")

read_text("${LIC}" LIC_TEXT)
if(NOT LIC_TEXT MATCHES "^NLL1\\.")
    message(FATAL_ERROR "issue: license does not start with NLL1: ${LIC_TEXT}")
endif()

# The same issuance, verbose, explaining every term.
run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --license-id LIC-VERBOSE
         --issued-at 2024-01-01
         --expires 2035-01-01
         --feature pro
         --perpetual
         -v)
expect_fail("issue perpetual conflict")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --license-id LIC-VERBOSE
         --issued-at 2024-01-01
         --not-before 2024-01-01
         --expires 2035-01-01
         --feature pro
         -v)
expect_ok("issue verbose")
expect_stdout("issue verbose" "NLL1.")
expect_stderr("issue verbose" "product=demo-app")
expect_stderr("issue verbose" "policy=n-of-m")
expect_stderr("issue verbose" "feature: pro")

# Issue to stdout rather than a file.
run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request-text "${REQ_TEXT}"
         --license-id LIC-E2E-2
         --issued-at 2024-01-01
         --not-before 2024-01-01
         --expires 2035-01-01
         --out "${LIC2}")
expect_ok("issue --request-text")
read_text("${LIC2}" LIC2_TEXT)
if(NOT LIC2_TEXT MATCHES "^NLL1\\.")
    message(FATAL_ERROR "issue --request-text: bad output")
endif()

# --expires-in-days relative to issued-at.
run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --license-id LIC-DAYS
         --issued-at 1704067200
         --not-before 1704067200
         --expires-in-days 30
         --out "${LICDAYS}")
expect_ok("issue --expires-in-days")
read_text("${LICDAYS}" LICDAYS_TEXT)
if(NOT LICDAYS_TEXT MATCHES "^NLL1\\.")
    message(FATAL_ERROR "issue --expires-in-days: bad output")
endif()

# A perpetual license issued in the past.  Used below to prove that --check
# without --now evaluates at the current time instead of Unix epoch zero.
run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --license-id LIC-NOW
         --issued-at 2024-01-01
         --perpetual
         --out "${LICNOW}")
expect_ok("issue perpetual")
require_file("issue perpetual" "${LICNOW}")

# --product=value equals form and a binary license.
run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}"
         --request "${REQ}"
         --product=demo-app
         --license-id LIC-BINARY
         --issued-at 2024-01-01
         --not-before 2024-01-01
         --expires 2035-01-01
         --binary
         --out "${LICBIN}")
expect_ok("issue binary")
require_file("issue binary" "${LICBIN}")
file(SIZE "${LICBIN}" BIN_SIZE)
if(BIN_SIZE LESS 80)
    message(FATAL_ERROR "issue binary: file is too small (${BIN_SIZE} bytes)")
endif()

# ---------------------------------------------------------------------------
# Step 4: inspect and verify.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" "${LIC}")
expect_ok("inspect text")
expect_stdout("inspect text" "license id:    LIC-E2E-1")
expect_stdout("inspect text" "product:       demo-app")
expect_stdout("inspect text" "signature:     verified")
expect_stdout("inspect text" "max version:   5")
expect_stdout("inspect text" "serial:        4242")
expect_stdout("inspect text" "grace days:    3")
expect_stdout("inspect text" "  - pro")
expect_stdout("inspect text" "  - enterprise")
expect_stdout("inspect text" "policy:        n-of-m")
expect_stdout("inspect text" "required:      2")

# A raw public key text (no file) also works.
run_tool("${NODELOCK_INSPECT}" --key "${PUB_TEXT}" "${LIC}")
expect_ok("inspect inline key")

# --require-pin fails closed when no fingerprint is embedded.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --require-pin "${LIC}")
expect_fail("inspect require pin without pin")
expect_stderr("inspect require pin without pin" "does not match the pinned key")

# Verbose adds the hardware parts and salt.
run_tool("${NODELOCK_INSPECT}" -v --key "${PUB}" "${LIC}")
expect_ok("inspect verbose")
expect_stdout("inspect verbose" "parts (")
expect_stdout("inspect verbose" "salt:")

# Quiet prints only errors.
run_tool("${NODELOCK_INSPECT}" -q --key "${PUB}" "${LIC}")
expect_ok("inspect quiet")
if(NOT out STREQUAL "")
    message(FATAL_ERROR "inspect quiet: stdout was not empty:\n${out}")
endif()

# Check against this machine inside the validity window.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --check --now "${NOW_IN}" "${LIC}")
expect_ok("inspect check")
expect_stdout("inspect check" "check:         ok (matched")

# Binary license verification.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" "${LICBIN}")
expect_ok("inspect binary")
expect_stdout("inspect binary" "license id:    LIC-BINARY")
expect_stdout("inspect binary" "signature:     verified")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --check --now "${NOW_IN}" "${LICBIN}")
expect_ok("inspect binary check")

# A date after expiry fails the check.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --check --now "${NOW_OUT}" "${LIC}")
expect_fail("inspect expired")
expect_stderr("inspect expired" "license expired")

# --now also accepts a date.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --check --now 2025-06-01 "${LIC}")
expect_ok("inspect date now")

# --check without --now must use the current time.  With an epoch-zero default
# this perpetual license would be "not yet valid" and the check would fail.
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --check "${LICNOW}")
expect_ok("inspect default now")
expect_stdout("inspect default now" "check:         ok (matched")

# ---------------------------------------------------------------------------
# Step 5: revocation.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_ISSUE}" crl
         --keypair "${KEY}"
         --license-id LIC-E2E-1
         --issued-at 2024-01-01
         --out "${CRL}")
expect_ok("issue crl")
read_text("${CRL}" CRL_TEXT)
if(NOT CRL_TEXT MATCHES "^NLCRL1\\.")
    message(FATAL_ERROR "issue crl: bad output")
endif()

run_tool("${NODELOCK_ISSUE}" crl
         --keypair "${KEY}"
         --license-id LIC-OTHER
         --issued-at 2024-01-01
         --out "${CRL_OTHER}")
expect_ok("issue other crl")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --crl "${CRL}" --check --now "${NOW_IN}" "${LIC}")
expect_fail("inspect revoked")
expect_stderr("inspect revoked" "license revoked")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --crl "${CRL_OTHER}" --check --now "${NOW_IN}" "${LIC}")
expect_ok("inspect not revoked")

run_tool("${NODELOCK_INSPECT}" -v --key "${PUB}" --crl "${CRL}" --check --now "${NOW_IN}" "${LIC}")
expect_fail("inspect revoked verbose")
expect_stderr("inspect revoked verbose" "loaded CRL")

run_tool("${NODELOCK_ISSUE}" crl --keypair "${KEY}" --out "${CRL}")
expect_fail("crl missing ids")
expect_stderr("crl missing ids" "at least one --license-id")

# ---------------------------------------------------------------------------
# Step 6: encrypted key files.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_ISSUE}" keygen
         --keypair "${KEYENC}"
         --public "${PUBENC}"
         --kid 9
         --password "correct horse")
expect_ok("keygen encrypted")
require_file("keygen encrypted" "${KEYENC}")
require_file("keygen encrypted" "${PUBENC}")
if(EXISTS "${KEYENC}.pub")
    message(FATAL_ERROR "keygen encrypted: explicit --public still wrote .pub")
endif()

# Password input over stdin avoids exposing it in the child process arguments.
file(WRITE "${PWSTDIN}" "stdin secret\n")
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYSTDIN}" --public "${PUBSTDIN}"
            --password-stdin
    INPUT_FILE "${PWSTDIN}"
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
expect_ok("keygen password stdin")
require_file("keygen password stdin" "${KEYSTDIN}")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYSTDIN}" --password-stdin
            --request "${REQ}" --license-id LIC-STDIN
            --out "${WORKDIR}/license-stdin.txt"
    INPUT_FILE "${PWSTDIN}"
    RESULT_VARIABLE rc
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err)
expect_ok("issue password stdin")
require_file("issue password stdin" "${WORKDIR}/license-stdin.txt")

# --- password stdin error and edge cases -----------------------------------
file(REMOVE "${KEYEDGE}" "${PUBEDGE}")
file(WRITE "${PWEMPTY}" "")
string(REPEAT "a" 4096 _long_password)
file(WRITE "${PWLONG}" "${_long_password}\n")
string(REPEAT "b" 4095 _bound_password)
file(WRITE "${PWBOUND}" "${_bound_password}\n")
file(WRITE "${PWCRLF}" "edge secret\r\n")
file(WRITE "${PWNONL}" "edge secret")
file(WRITE "${PWCRONLY}" "\r\n")
file(WRITE "${PWRONG}" "not the password\n")

# Empty stdin is rejected before any key material is written.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYEDGE}" --password-stdin
    INPUT_FILE "${PWEMPTY}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("keygen empty stdin password")
expect_stderr("keygen empty stdin password" "must not be empty")
if(EXISTS "${KEYEDGE}")
    message(FATAL_ERROR "keygen empty stdin password: wrote a key file")
endif()

# A CR-only line is empty once the trailing CR is stripped.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYEDGE}" --password-stdin
    INPUT_FILE "${PWCRONLY}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("keygen CR-only stdin password")
expect_stderr("keygen CR-only stdin password" "must not be empty")
if(EXISTS "${KEYEDGE}")
    message(FATAL_ERROR "keygen CR-only stdin password: wrote a key file")
endif()

# Input longer than the 4095-byte limit is rejected, never truncated.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYEDGE}" --password-stdin
    INPUT_FILE "${PWLONG}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("keygen long stdin password")
expect_stderr("keygen long stdin password" "maximum 4095 bytes")
if(EXISTS "${KEYEDGE}")
    message(FATAL_ERROR "keygen long stdin password: wrote a key file")
endif()

# The 4095-byte limit is inclusive: a password of exactly that length works.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYBOUND}" --public "${PUBBOUND}" --password-stdin
    INPUT_FILE "${PWBOUND}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("keygen boundary stdin password")
require_file("keygen boundary stdin password" "${KEYBOUND}")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYBOUND}" --password-stdin
            --request "${REQ}" --license-id LIC-BOUND
            --out "${WORKDIR}/license-bound.txt"
    INPUT_FILE "${PWBOUND}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("issue boundary stdin password")
require_file("issue boundary stdin password" "${WORKDIR}/license-bound.txt")

# --password and --password-stdin are mutually exclusive for every command.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYEDGE}" --password "explicit" --password-stdin
    INPUT_FILE "${PWSTDIN}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("keygen conflicting password options")
expect_stderr("keygen conflicting password options" "only one of")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYSTDIN}" --password "explicit" --password-stdin
            --request "${REQ}" --license-id LIC-CONFLICT
            --out "${WORKDIR}/license-conflict.txt"
    INPUT_FILE "${PWSTDIN}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("issue conflicting password options")
expect_stderr("issue conflicting password options" "only one of")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" crl
            --keypair "${KEYSTDIN}" --password "explicit" --password-stdin
            --license-id LIC-CONFLICT
            --out "${WORKDIR}/crl-conflict.crl"
    INPUT_FILE "${PWSTDIN}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("crl conflicting password options")
expect_stderr("crl conflicting password options" "only one of")

# Empty and over-long stdin fail for issue and crl as well.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYSTDIN}" --password-stdin
            --request "${REQ}" --license-id LIC-EMPTY
            --out "${WORKDIR}/license-empty.txt"
    INPUT_FILE "${PWEMPTY}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("issue empty stdin password")
expect_stderr("issue empty stdin password" "must not be empty")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" crl
            --keypair "${KEYSTDIN}" --password-stdin
            --license-id LIC-EMPTY --out "${WORKDIR}/crl-empty.crl"
    INPUT_FILE "${PWEMPTY}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("crl empty stdin password")
expect_stderr("crl empty stdin password" "must not be empty")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYSTDIN}" --password-stdin
            --request "${REQ}" --license-id LIC-LONG
            --out "${WORKDIR}/license-long.txt"
    INPUT_FILE "${PWLONG}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("issue long stdin password")
expect_stderr("issue long stdin password" "maximum 4095 bytes")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" crl
            --keypair "${KEYSTDIN}" --password-stdin
            --license-id LIC-LONG --out "${WORKDIR}/crl-long.crl"
    INPUT_FILE "${PWLONG}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("crl long stdin password")
expect_stderr("crl long stdin password" "maximum 4095 bytes")

# A wrong password read from stdin reaches the key loader and fails there.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYSTDIN}" --password-stdin
            --request "${REQ}" --license-id LIC-WRONG
            --out "${WORKDIR}/license-wrong-stdin.txt"
    INPUT_FILE "${PWRONG}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("issue wrong stdin password")
expect_stderr("issue wrong stdin password" "load keypair")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" crl
            --keypair "${KEYSTDIN}" --password-stdin
            --license-id LIC-WRONG --out "${WORKDIR}/crl-wrong-stdin.crl"
    INPUT_FILE "${PWRONG}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_fail("crl wrong stdin password")
expect_stderr("crl wrong stdin password" "load keypair")

# CRLF input is accepted and the trailing CR is stripped: the key created
# from the CRLF file also opens with the same password without a newline.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${KEYEDGE}" --public "${PUBEDGE}" --password-stdin
    INPUT_FILE "${PWCRLF}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("keygen CRLF stdin password")
require_file("keygen CRLF stdin password" "${KEYEDGE}")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" issue
            --keypair "${KEYEDGE}" --password-stdin
            --request "${REQ}" --license-id LIC-CRLF
            --out "${WORKDIR}/license-crlf.txt"
    INPUT_FILE "${PWNONL}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("issue EOF-terminated stdin password")
require_file("issue EOF-terminated stdin password"
             "${WORKDIR}/license-crlf.txt")

execute_process(
    COMMAND "${NODELOCK_ISSUE}" crl
            --keypair "${KEYEDGE}" --password-stdin
            --license-id LIC-CRLF --out "${WORKDIR}/crl-crlf.crl"
    INPUT_FILE "${PWCRLF}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("crl CRLF stdin password")
require_file("crl CRLF stdin password" "${WORKDIR}/crl-crlf.crl")

# EOF without a trailing newline is a valid password line for keygen too.
execute_process(
    COMMAND "${NODELOCK_ISSUE}" keygen
            --keypair "${WORKDIR}/nonl.key" --public "${WORKDIR}/nonl.pub"
            --password-stdin
    INPUT_FILE "${PWNONL}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
expect_ok("keygen EOF-terminated stdin password")
require_file("keygen EOF-terminated stdin password" "${WORKDIR}/nonl.key")

run_tool("${NODELOCK_ISSUE}" keygen
         --keypair "${WORKDIR}/default-pub.key"
         --kid 10
         --password "pw")
expect_ok("keygen default public path")
require_file("keygen default public path" "${WORKDIR}/default-pub.key.pub")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEYENC}"
         --password "correct horse"
         --request "${REQ}"
         --product demo-app
         --license-id LIC-ENC
         --issued-at 2024-01-01
         --not-before 2024-01-01
         --expires 2035-01-01
         --out "${WORKDIR}/license-enc.txt")
expect_ok("issue encrypted key")

run_tool("${NODELOCK_INSPECT}" --key "${PUBENC}" "${WORKDIR}/license-enc.txt")
expect_ok("inspect encrypted key license")
expect_stdout("inspect encrypted key license" "signature:     verified")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEYENC}"
         --password "wrong"
         --request "${REQ}"
         --license-id LIC-ENC
         --out "${WORKDIR}/license-bad.txt")
expect_fail("issue wrong password")
expect_stderr("issue wrong password" "load keypair")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEYENC}"
         --request "${REQ}"
         --license-id LIC-ENC
         --out "${WORKDIR}/license-bad.txt")
expect_fail("issue missing password")
expect_stderr("issue missing password" "load keypair")

# ---------------------------------------------------------------------------
# Step 7: rejected licenses and bad invocations.
# ---------------------------------------------------------------------------

run_tool("${NODELOCK_ISSUE}")
expect_fail("issue no arguments")
expect_stdout("issue no arguments" "Usage:")

run_tool("${NODELOCK_ISSUE}" nonsense)
expect_fail("issue unknown command")
expect_stderr("issue unknown command" "unknown command")

run_tool("${NODELOCK_ISSUE}" issue --keypair "${KEY}")
expect_fail("issue missing request")
expect_stderr("issue missing request" "requires --request")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}" --request "${REQ}" --policy nope)
expect_fail("issue bad policy")
expect_stderr("issue bad policy" "strict, any or n-of-m")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}" --request "${REQ}" --expires not-a-date)
expect_fail("issue bad date")
expect_stderr("issue bad date" "invalid --expires")

run_tool("${NODELOCK_ISSUE}" issue --keypair "${KEY}" --request "${REQ}" --expires 2030-01-01 --expires-at 1900000000)
expect_fail("issue two expiry forms")
expect_stderr("issue two expiry forms" "only one of")

run_tool("${NODELOCK_ISSUE}" issue
         --keypair "${KEY}" --request "${WORKDIR}/missing-request.txt")
expect_fail("issue missing request file")
expect_stderr("issue missing request file" "parse node request")

run_tool("${NODELOCK_INSPECT}" "${LIC}")
expect_fail("inspect without key")
expect_stderr("inspect without key" "no --key supplied")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" "${WORKDIR}/missing-license.txt")
expect_fail("inspect missing file")
expect_stderr("inspect missing file" "parse license")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --no-signature "${LIC}")
expect_ok("inspect no signature")

run_tool("${NODELOCK_INSPECT}" --key "${PUBENC}" "${LIC}")
expect_fail("inspect wrong key")

# Change one base64 character of the signature while keeping its decoded
# length at 64 bytes, so the parser succeeds and verification reports a
# bad signature.
string(FIND "${LIC_TEXT}" "." _dot1)
math(EXPR _sig "${_dot1}+1")
string(FIND "${LIC_TEXT}" "." _dot2 REVERSE)
if(_dot1 EQUAL -1 OR _dot2 EQUAL -1 OR _dot2 EQUAL _dot1)
    message(FATAL_ERROR "could not locate the license signature: ${LIC_TEXT}")
endif()
math(EXPR _pos "${_dot2}+5")
string(SUBSTRING "${LIC_TEXT}" ${_pos} 1 _orig)
if(_orig STREQUAL "A")
    set(_replacement "B")
else()
    set(_replacement "A")
endif()
string(SUBSTRING "${LIC_TEXT}" 0 ${_pos} _head)
math(EXPR _after "${_pos}+1")
string(LENGTH "${LIC_TEXT}" _lic_len)
math(EXPR _tail_len "${_lic_len}-${_after}")
string(SUBSTRING "${LIC_TEXT}" ${_after} ${_tail_len} _tail)
set(TAMPERED_TEXT "${_head}${_replacement}${_tail}")
file(WRITE "${TAMPERED}" "${TAMPERED_TEXT}\n")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" "${TAMPERED}")
expect_fail("inspect tampered signature")
expect_stderr("inspect tampered signature" "bad signature")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --no-signature "${TAMPERED}")
expect_ok("inspect tampered no-signature")

file(WRITE "${WORKDIR}/not-a-license.bin" "NLLIC-bogus-binary-input")
run_tool("${NODELOCK_INSPECT}" --key "${PUB}" "${WORKDIR}/not-a-license.bin")
expect_fail("inspect bogus binary")

run_tool("${NODELOCK_INSPECT}" --bogus "${LIC}")
expect_fail("inspect unknown option")
expect_stderr("inspect unknown option" "unknown option")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --now garbage "${LIC}")
expect_fail("inspect bad now")
expect_stderr("inspect bad now" "invalid --now")

run_tool("${NODELOCK_INSPECT}" --key "${PUB}" --crl "${WORKDIR}/nope.crl" "${LIC}")
expect_fail("inspect missing crl")
expect_stderr("inspect missing crl" "could not read")

message(STATUS "cli_e2e: all command line scenarios passed")
