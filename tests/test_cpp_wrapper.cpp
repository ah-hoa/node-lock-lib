/*
 * Compile-and-run smoke test for the header-only C++ wrapper.
 *
 * The main test suite is C-only, so this target keeps nodelock.hpp compiling
 * and linked against the public C API in CI.
 *
 * SPDX-License-Identifier: MIT
 */
#include "nodelock/nodelock.hpp"

#include <cstdio>
#include <string_view>
#include <utility>
#include <vector>

int main() {
    int failures = 0;

    nodelock::LicenseInfo info;
    nodelock::Key key;
    std::vector<nodelock::Key> keys{key};

    /* A default-constructed license is empty and check() rejects it. */
    nodelock::License empty;
    if (empty) {
        std::fprintf(stderr, "default License must be empty\n");
        ++failures;
    }
    if (empty.check(&info) != NL_E_INVALID_ARGUMENT) {
        std::fprintf(stderr, "empty License::check must be rejected\n");
        ++failures;
    }
    if (empty.check(&info, std::string_view()) != NL_E_INVALID_ARGUMENT) {
        std::fprintf(stderr, "empty License::check(crl) must be rejected\n");
        ++failures;
    }

    /* Invalid input must surface as nodelock::Error, not crash. */
    bool parse_threw = false;
    try {
        auto lic = nodelock::License::parse(std::string_view("not-a-license"),
                                            keys);
        (void)lic;
    } catch (const nodelock::Error &e) {
        parse_threw = e.status() != NL_OK;
    }
    if (!parse_threw) {
        std::fprintf(stderr, "License::parse must reject invalid input\n");
        ++failures;
    }

    bool load_threw = false;
    try {
        auto lic = nodelock::License::load_file("does-not-exist.lic", keys);
        (void)lic;
    } catch (const nodelock::Error &e) {
        load_threw = e.status() != NL_OK;
    }
    if (!load_threw) {
        std::fprintf(stderr, "License::load_file must reject a missing file\n");
        ++failures;
    }

    /* Move construction and assignment must stay usable on empty licenses. */
    nodelock::License moved = std::move(empty);
    nodelock::License assigned;
    assigned = std::move(moved);
    if (moved || assigned || empty) {
        std::fprintf(stderr, "move must transfer and clear the license\n");
        ++failures;
    }

    if (failures != 0) {
        return 1;
    }
    std::printf("cpp_wrapper: ok\n");
    return 0;
}
