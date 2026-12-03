cmake_minimum_required(VERSION 3.16)

project(nodelock
    VERSION 1.0.0
    DESCRIPTION "Offline node-locked licensing for C and C++"
    LANGUAGES C CXX)

option(NODELOCK_BUILD_TOOLS "Build the vendor and client command line tools" ON)
option(NODELOCK_BUILD_TESTS "Build the test suite" ON)
option(NODELOCK_BUILD_SHARED "Also build a shared nodelock library" OFF)
option(NODELOCK_TPM "Require a TPM at runtime (build fails on Linux without tpm2-tss)" ON)
option(NODELOCK_COVERAGE "Instrument for coverage (clang MC/DC or gcc gcov)" OFF)
option(NODELOCK_FAULT_INJECTION "Enable test-only fault injection hooks" OFF)
option(NODELOCK_BUILD_DOCS "Generate HTML documentation with Doxygen" OFF)

set(NODELOCK_TPM_TCTI "" CACHE STRING
    "tpm2-tss TCTI name (empty: device:/dev/tpmrm0; e.g. swtpm:host=127.0.0.1,port=2321 for CI)")

set(NODELOCK_CRYPTO "auto" CACHE STRING
    "Crypto backend: auto, monocypher or sodium")
set_property(CACHE NODELOCK_CRYPTO PROPERTY STRINGS auto monocypher sodium)

if(MSVC OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

# Coverage instrumentation differs per compiler:
#   * MSVC: /Z7 debug info only (use Visual Studio or OpenCppCoverage).
#   * Clang: native source-based MC/DC coverage.  On Windows the GNU-style
#     clang driver must link with lld-link; MSVC's link.exe emits profile data
#     with an empty symbol-name section that llvm-profdata cannot merge.
#   * GCC: gcov branch coverage; MC/DC is approximated by condition coverage.
function(nl_apply_coverage target)
    if(NOT NODELOCK_COVERAGE)
        return()
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        if(WIN32 AND CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
            message(FATAL_ERROR
                "NODELOCK_COVERAGE on Windows requires the GNU-style clang "
                "driver and lld. Configure with -DCMAKE_C_COMPILER=clang.exe "
                "and -DCMAKE_CXX_COMPILER=clang++.exe, not clang-cl.")
        endif()
        target_compile_options(${target} PRIVATE
            -fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc
            -O0 -g)
        if(WIN32)
            target_link_options(${target} PRIVATE
                -fprofile-instr-generate -fuse-ld=lld)
        else()
            target_link_options(${target} PRIVATE -fprofile-instr-generate)
        endif()
    elseif(MSVC OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
        target_compile_options(${target} PRIVATE /Z7)
    else()
        target_compile_options(${target} PRIVATE --coverage -O0 -g)
        target_link_options(${target} PRIVATE --coverage)
    endif()
endfunction()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---------------------------------------------------------------------------
# Crypto backend selection
# ---------------------------------------------------------------------------
set(NL_CRYPTO_SOURCES "")
set(NL_CRYPTO_INCLUDES "")
set(NL_CRYPTO_LIBS "")

if(NODELOCK_CRYPTO STREQUAL "sodium")
    set(NL_NEED_SODIUM TRUE)
elseif(NODELOCK_CRYPTO STREQUAL "auto")
    find_path(SODIUM_INCLUDE_DIR sodium.h)
    find_library(SODIUM_LIBRARY NAMES sodium libsodium)
    if(SODIUM_INCLUDE_DIR AND SODIUM_LIBRARY)
        set(NL_NEED_SODIUM TRUE)
    else()
        set(NL_NEED_SODIUM FALSE)
    endif()
else()
    set(NL_NEED_SODIUM FALSE)
endif()

if(NL_NEED_SODIUM)
    if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
        find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
        find_library(SODIUM_LIBRARY NAMES sodium libsodium REQUIRED)
    endif()
    set(NL_CRYPTO_SOURCES src/crypto/crypto_sodium.c)
    set(NL_CRYPTO_INCLUDES ${SODIUM_INCLUDE_DIR})
    set(NL_CRYPTO_LIBS ${SODIUM_LIBRARY})
    message(STATUS "NodeLock crypto backend: libsodium (${SODIUM_LIBRARY})")
else()
    set(NL_CRYPTO_SOURCES
        src/crypto/crypto_monocypher.c
        third_party/monocypher/monocypher.c)
    set(NL_CRYPTO_INCLUDES third_party/monocypher)
    message(STATUS "NodeLock crypto backend: bundled Monocypher")
endif()

# ---------------------------------------------------------------------------
# Client library (no private-key code)
# ---------------------------------------------------------------------------
add_library(nodelock STATIC
    src/core/base64.c
    src/core/tlv.c
    src/core/util.c
    src/core/key.c
    src/core/fingerprint.c
    src/core/node.c
    src/core/license.c
    src/core/crl.c
    src/core/store.c
    ${NL_CRYPTO_SOURCES})

target_include_directories(nodelock
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${NL_CRYPTO_INCLUDES})

target_link_libraries(nodelock PRIVATE ${NL_CRYPTO_LIBS})

if(WIN32)
    target_sources(nodelock PRIVATE src/platform/platform_windows.c)
    if(NODELOCK_TPM)
        target_sources(nodelock PRIVATE
            src/platform/tpm_windows.c
            src/platform/nv_anchor.c)
    endif()
    target_link_libraries(nodelock PRIVATE
        bcrypt crypt32 iphlpapi ncrypt advapi32 tbs)
elseif(UNIX AND NOT APPLE)
    target_sources(nodelock PRIVATE
        src/platform/platform_linux.c
        src/platform/tpm_linux.c)
    if(NODELOCK_TPM)
        target_sources(nodelock PRIVATE src/platform/nv_anchor.c)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(TSS2 QUIET tss2-esys tss2-tctildr tss2-mu)
        endif()
        if(TSS2_FOUND)
            target_compile_definitions(nodelock PRIVATE NODELOCK_HAVE_TSS2)
            target_include_directories(nodelock PRIVATE ${TSS2_INCLUDE_DIRS})
            # PUBLIC: nodelock is static, so consumers do the final link and
            # need the -L paths when tpm2-tss lives outside the default dirs.
            target_link_directories(nodelock PUBLIC ${TSS2_LIBRARY_DIRS})
            target_link_libraries(nodelock PRIVATE ${TSS2_LIBRARIES})
            if(NODELOCK_TPM_TCTI)
                target_compile_definitions(nodelock PRIVATE
                    "NL_TPM2_TCTI=\"${NODELOCK_TPM_TCTI}\"")
            endif()
            message(STATUS "NodeLock TPM: tpm2-tss enabled (TPM required at runtime)")
        else()
            message(FATAL_ERROR
                "NODELOCK_TPM=ON requires tpm2-tss (tss2-esys, tss2-tctildr, "
                "tss2-mu). Install the development package or configure with "
                "-DNODELOCK_TPM=OFF.")
        endif()
    endif()
else()
    message(FATAL_ERROR "NodeLock supports Windows and Linux")
endif()

if(NODELOCK_TPM)
    # PUBLIC so the test suite can guard TPM-specific expectations with the
    # same macro.  It is not part of the installed interface.
    target_compile_definitions(nodelock PUBLIC NODELOCK_TPM=1)
endif()

if(NODELOCK_FAULT_INJECTION)
    target_sources(nodelock PRIVATE src/platform/fault_inject.c)
    target_compile_definitions(nodelock PUBLIC NODELOCK_FAULT_INJECTION=1)
    message(STATUS "NodeLock fault injection: enabled (test builds only)")
endif()

nl_apply_coverage(nodelock)

# ---------------------------------------------------------------------------
# Vendor signing library (private keys; never ship to customers)
# ---------------------------------------------------------------------------
add_library(nodelock_sign STATIC src/core/sign.c)
target_include_directories(nodelock_sign
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${NL_CRYPTO_INCLUDES})
target_link_libraries(nodelock_sign PUBLIC nodelock)

nl_apply_coverage(nodelock_sign)

# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
if(NODELOCK_BUILD_TOOLS)
    add_executable(nodelock-nodekey
        src/tools/nodelock-nodekey.c
        src/tools/cli.c)
    target_link_libraries(nodelock-nodekey PRIVATE nodelock)
    target_include_directories(nodelock-nodekey PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

    add_executable(nodelock-inspect
        src/tools/nodelock-inspect.c
        src/tools/cli.c)
    target_link_libraries(nodelock-inspect PRIVATE nodelock)
    target_include_directories(nodelock-inspect PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

    add_executable(nodelock-issue
        src/tools/nodelock-issue.c
        src/tools/cli.c
        src/tools/password.c)
    target_link_libraries(nodelock-issue PRIVATE nodelock_sign nodelock)
    target_include_directories(nodelock-issue PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

    foreach(tool nodelock-nodekey nodelock-inspect nodelock-issue)
        nl_apply_coverage(${tool})
    endforeach()

    install(TARGETS nodelock-nodekey nodelock-inspect nodelock-issue
            RUNTIME DESTINATION bin)
endif()

# ---------------------------------------------------------------------------
# Documentation
# ---------------------------------------------------------------------------
if(NODELOCK_BUILD_DOCS)
    find_package(Doxygen REQUIRED)
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/docs/Doxyfile.in
        ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile
        @ONLY)
    add_custom_target(nodelock-docs
        COMMAND ${DOXYGEN_EXECUTABLE} ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
        COMMENT "Generating NodeLock HTML documentation"
        VERBATIM)
    message(STATUS "NodeLock documentation: ${CMAKE_CURRENT_BINARY_DIR}/docs/html/index.html")
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(NODELOCK_BUILD_TESTS)
    enable_testing()
    add_executable(nodelock-tests
        tests/test_runner.c
        tests/test_util.c
        tests/test_password.c
        tests/test_key.c
        tests/test_node.c
        tests/test_license.c
        tests/test_security.c
        tests/test_crl.c
        tests/test_sign.c
        tests/test_store.c
        tests/test_platform.c
        tests/test_windows_fi.c
        tests/test_mcdc.c
        tests/test_mcdc_more.c
        tests/test_mcdc_round3.c
        tests/test_tpm.c
        tests/test_fault.c
        src/tools/password.c)
    target_link_libraries(nodelock-tests PRIVATE nodelock_sign nodelock)
    if(TSS2_FOUND)
        # test_tpm.c needs to know whether the real Linux backend exists.
        target_compile_definitions(nodelock-tests PRIVATE NODELOCK_HAVE_TSS2)
    endif()
    target_include_directories(nodelock-tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    nl_apply_coverage(nodelock-tests)
    add_test(NAME unit COMMAND nodelock-tests)

    # Compile and run the header-only C++ wrapper so CI catches header or API
    # regressions that the C-only test binary cannot see.
    add_executable(nodelock-cpp-tests tests/test_cpp_wrapper.cpp)
    target_link_libraries(nodelock-cpp-tests PRIVATE nodelock)
    nl_apply_coverage(nodelock-cpp-tests)
    add_test(NAME cpp_wrapper COMMAND nodelock-cpp-tests)

    if(NODELOCK_BUILD_TOOLS)
        add_test(NAME cli_e2e
            COMMAND ${CMAKE_COMMAND}
                -DNODELOCK_NODEKEY=$<TARGET_FILE:nodelock-nodekey>
                -DNODELOCK_ISSUE=$<TARGET_FILE:nodelock-issue>
                -DNODELOCK_INSPECT=$<TARGET_FILE:nodelock-inspect>
                -DWORKDIR=${CMAKE_CURRENT_BINARY_DIR}/cli_e2e
                -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_e2e.cmake)
    endif()
endif()

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
install(TARGETS nodelock nodelock_sign
        ARCHIVE DESTINATION lib
        LIBRARY DESTINATION lib
        RUNTIME DESTINATION bin)
install(DIRECTORY include/nodelock DESTINATION include)
install(FILES LICENSE README.md docs/USER_MANUAL.md
        DESTINATION share/doc/nodelock)
install(FILES third_party/monocypher/LICENCE.md
        DESTINATION share/doc/nodelock RENAME monocypher-LICENCE.md)
