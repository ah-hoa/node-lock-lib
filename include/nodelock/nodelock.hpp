/**
 * @file nodelock.hpp
 * @brief Header-only C++17 RAII wrapper around the NodeLock client API.
 *
 * This wrapper is a convenience layer over `nodelock.h`. It does not expose
 * signing. License::check() provides the full local verification flow through
 * nl_check(), including machine collection, clock-rollback protection, and
 * optional CRL enforcement.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_NODELOCK_HPP
#define NODELOCK_NODELOCK_HPP

#include "nodelock.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

/** @brief C++ RAII helpers for NodeLock. */
namespace nodelock {

/** @brief Exception carrying an nl_status code. */
class Error : public std::runtime_error {
public:
    Error(nl_status status, const std::string &what)
        : std::runtime_error(what), status_(status) {}
    /** @brief Return the NodeLock status code. */
    nl_status status() const noexcept { return status_; }

private:
    nl_status status_;
};

/** @brief Throw Error when @p status is not NL_OK. */
inline void throw_if(nl_status status, const char *what) {
    if (status != NL_OK) {
        throw Error(status, std::string(what) + ": " + nl_status_string(status));
    }
}

/** @brief A vendor public key and its key id. */
struct Key {
    std::uint16_t kid = 0;                              /**< Key id. */
    std::array<std::uint8_t, NL_PUBLIC_KEY_BYTES> bytes{}; /**< Public key. */

    /** @brief Parse @c NLPUB1.... text or 64 hex characters. */
    static Key from_text(std::string_view text) {
        std::string s(text);
        nl_key raw{};
        throw_if(nl_key_from_text(&raw, s.c_str()), "nl_key_from_text");
        Key k;
        k.kid = raw.kid;
        std::memcpy(k.bytes.data(), raw.public_key, k.bytes.size());
        return k;
    }

    /** @brief Encode the key as @c NLPUB1.... text. */
    std::string to_text() const {
        std::string out(NL_MAX_TEXT_BYTES, '\0');
        std::size_t len = 0;
        nl_key k{};
        k.kid = kid;
        std::memcpy(k.public_key, bytes.data(), bytes.size());
        throw_if(nl_key_to_text(&k, out.data(), out.size(), &len), "nl_key_to_text");
        out.resize(len);
        return out;
    }
};

/** @brief Move-only RAII machine fingerprint collection. */
class Machine {
public:
    /** @brief Collect this machine.
     * @param flags Zero, or NL_MACHINE_FLAG_SKIP_TPM / NL_MACHINE_FLAG_SKIP_WEAK. */
    explicit Machine(std::uint32_t flags = 0) {
        throw_if(nl_machine_collect(&machine_, flags), "nl_machine_collect");
    }
    ~Machine() { nl_machine_release(&machine_); }

    Machine(const Machine &) = delete;
    Machine &operator=(const Machine &) = delete;
    Machine(Machine &&other) noexcept : machine_(other.machine_) {
        std::memset(&other.machine_, 0, sizeof(other.machine_));
    }
    Machine &operator=(Machine &&other) noexcept {
        if (this != &other) {
            nl_machine_release(&machine_);
            machine_ = other.machine_;
            std::memset(&other.machine_, 0, sizeof(other.machine_));
        }
        return *this;
    }

    /** @brief Access the underlying C structure. */
    const nl_machine &raw() const noexcept { return machine_; }
    /** @brief Number of collected components. */
    std::size_t part_count() const noexcept { return machine_.part_count; }
    /** @brief Whether a virtual machine was detected. */
    bool is_virtual_machine() const noexcept { return machine_.is_virtual_machine != 0; }
    /** @brief Whether a TPM was detected. */
    bool tpm_available() const noexcept { return machine_.tpm_available != 0; }

    /** @brief Compute the composite salted fingerprint. */
    std::array<std::uint8_t, NL_HASH_BYTES>
    fingerprint(const std::array<std::uint8_t, NL_SALT_BYTES> &salt) const {
        std::array<std::uint8_t, NL_HASH_BYTES> out{};
        throw_if(nl_machine_fingerprint(&machine_, salt.data(), out.data()),
                 "nl_machine_fingerprint");
        return out;
    }

private:
    nl_machine machine_{};
};

/** @brief Decoded license fields plus convenience helpers. */
struct LicenseInfo {
    nl_license_info raw{}; /**< Underlying C result. */

    /** @brief Return true when @p feature is licensed. Exact, case-sensitive. */
    bool has_feature(std::string_view feature) const {
        std::string s(feature);
        return nl_feature_enabled(&raw, s.c_str()) != 0;
    }
    /** @brief Return true when @p version is allowed. */
    bool version_allowed(std::uint32_t version) const {
        return nl_version_allowed(&raw, version) != 0;
    }
    /** @brief Return true when the license never expires. */
    bool perpetual() const noexcept { return raw.perpetual != 0; }
};

/** @brief Move-only RAII parsed license and local license checker. */
class License {
public:
    License() = default;
    ~License() { nl_license_free(license_); }
    License(const License &) = delete;
    License &operator=(const License &) = delete;
    License(License &&other) noexcept
        : license_(other.license_), check_input_(std::move(other.check_input_)),
          keys_(std::move(other.keys_)),
          expected_product_id_(std::move(other.expected_product_id_)),
          has_expected_product_id_(other.has_expected_product_id_),
          expected_key_hash_(other.expected_key_hash_),
          has_expected_key_hash_(other.has_expected_key_hash_),
          skew_seconds_(other.skew_seconds_),
          rollback_tolerance_(other.rollback_tolerance_), flags_(other.flags_) {
        other.license_ = nullptr;
        other.has_expected_product_id_ = false;
        other.has_expected_key_hash_ = false;
    }
    License &operator=(License &&other) noexcept {
        if (this != &other) {
            nl_license_free(license_);
            license_ = other.license_;
            check_input_ = std::move(other.check_input_);
            keys_ = std::move(other.keys_);
            expected_product_id_ = std::move(other.expected_product_id_);
            has_expected_product_id_ = other.has_expected_product_id_;
            expected_key_hash_ = other.expected_key_hash_;
            has_expected_key_hash_ = other.has_expected_key_hash_;
            skew_seconds_ = other.skew_seconds_;
            rollback_tolerance_ = other.rollback_tolerance_;
            flags_ = other.flags_;
            other.license_ = nullptr;
            other.has_expected_product_id_ = false;
            other.has_expected_key_hash_ = false;
        }
        return *this;
    }

    /** @brief Parse and verify @c NLL1.... or @c NLLIC data.
     *
     * @param text License text or binary data.
     * @param keys Trusted public keys. May be empty with
     *             NL_VERIFY_FLAG_NO_SIGNATURE.
     * @param skew_seconds Clock skew tolerance.
     * @param rollback_tolerance Clock rollback tolerance.
     * @param flags NL_VERIFY_FLAG_* bits.
     * @param expected_product_id Optional: required product id.
     * @param expected_key_hash Optional: pinned key fingerprint
     *                          (see nl_key_fingerprint()); licenses signed
     *                          by any other key are rejected.
     */
    static License parse(std::string_view text,
                         const std::vector<Key> &keys,
                         std::int64_t skew_seconds = 300,
                         std::int64_t rollback_tolerance = 300,
                         std::uint32_t flags = 0,
                         const char *expected_product_id = nullptr,
                         const std::uint8_t *expected_key_hash = nullptr) {
        std::vector<nl_key> raw_keys = make_raw_keys(keys);
        nl_verify_options opts = make_opts(raw_keys, skew_seconds,
                                           rollback_tolerance, flags,
                                           expected_product_id,
                                           expected_key_hash);
        License lic;
        throw_if(nl_license_parse(text.data(), text.size(), &opts, &lic.license_),
                 "nl_license_parse");
        lic.check_input_ = make_check_input(text);
        lic.remember_options(keys, skew_seconds, rollback_tolerance, flags,
                             expected_product_id, expected_key_hash);
        return lic;
    }

    /** @brief Load, parse, and verify a license file.
     *
     * Parameters are the same as parse(). */
    static License load_file(const std::string &path,
                             const std::vector<Key> &keys,
                             std::int64_t skew_seconds = 300,
                             std::int64_t rollback_tolerance = 300,
                             std::uint32_t flags = 0,
                             const char *expected_product_id = nullptr,
                             const std::uint8_t *expected_key_hash = nullptr) {
        std::vector<nl_key> raw_keys = make_raw_keys(keys);
        nl_verify_options opts = make_opts(raw_keys, skew_seconds,
                                           rollback_tolerance, flags,
                                           expected_product_id,
                                           expected_key_hash);
        License lic;
        throw_if(nl_license_load_file(path.c_str(), &opts, &lic.license_),
                 "nl_license_load_file");
        lic.check_input_ = path;
        lic.remember_options(keys, skew_seconds, rollback_tolerance, flags,
                             expected_product_id, expected_key_hash);
        return lic;
    }

    /** @brief Perform the full local check using stored verification settings.
     *
     * Calls @c nl_check(), which collects the machine, checks product and key
     * pins, enforces the local clock high-water mark, and updates the store.
     * Pass the current signed CRL when one is required by the local store.
     * The original license source (text or file path) is retained by parse()
     * and load_file().
     * @param info Optional result. May be NULL.
     * @param crl_text Optional signed CRL text to enforce on this check.
     * @return NL_OK or another nl_status value.
     */
    nl_status check(LicenseInfo *info,
                    std::string_view crl_text = {}) const {
        if (license_ == nullptr || check_input_.empty()) {
            return NL_E_INVALID_ARGUMENT;
        }
        std::vector<nl_key> raw_keys = make_raw_keys(keys_);
        nl_verify_options opts = make_opts(
            raw_keys, skew_seconds_, rollback_tolerance_, flags_,
            has_expected_product_id_ ? expected_product_id_.c_str() : nullptr,
            has_expected_key_hash_ ? expected_key_hash_.data() : nullptr);
        if (!crl_text.empty()) {
            opts.crl_data = reinterpret_cast<const std::uint8_t *>(crl_text.data());
            opts.crl_len = crl_text.size();
        }
        nl_license_info raw_info{};
        const nl_status st = nl_check(check_input_.c_str(), &opts, 0, &raw_info);
        if (info != nullptr) {
            info->raw = raw_info;
        }
        return st;
    }

    /** @brief Check a parsed license against a caller-supplied machine/time.
     *
     * Low-level path wrapping @c nl_license_check(). It does not use the local
     * clock store. Use the @c check(info, crl_text) overload for full checks.
     * @param machine Collected machine.
     * @param now_unix Evaluation time in Unix seconds.
     * @param info Optional result.
     * @param keys Optional keys for CRL verification.
     * @param skew_seconds Clock skew tolerance.
     * @param rollback_tolerance Clock rollback tolerance.
     * @param flags NL_VERIFY_FLAG_* bits.
     * @param expected_product_id Optional: required product id.
     * @param expected_key_hash Optional: pinned key fingerprint.
     * @return NL_OK or another nl_status value.
     */
    nl_status check(const Machine &machine, std::int64_t now_unix,
                    LicenseInfo *info,
                    const std::vector<Key> &keys = {},
                    std::int64_t skew_seconds = 300,
                    std::int64_t rollback_tolerance = 300,
                    std::uint32_t flags = 0,
                    const char *expected_product_id = nullptr,
                    const std::uint8_t *expected_key_hash = nullptr) const {
        std::vector<nl_key> raw_keys = make_raw_keys(keys);
        nl_verify_options opts = make_opts(raw_keys, skew_seconds,
                                           rollback_tolerance, flags,
                                           expected_product_id,
                                           expected_key_hash);
        nl_license_info raw_info{};
        const nl_status st = nl_license_check(license_, &machine.raw(), now_unix,
                                              &opts, &raw_info);
        if (info != nullptr) {
            info->raw = raw_info;
        }
        return st;
    }

    /** @brief Access the underlying C license. */
    const nl_license *raw() const noexcept { return license_; }
    /** @brief Return true when a license is held. */
    explicit operator bool() const noexcept { return license_ != nullptr; }

private:
    nl_license *license_ = nullptr;
    std::string check_input_;
    std::vector<Key> keys_;
    std::string expected_product_id_;
    bool has_expected_product_id_ = false;
    std::array<std::uint8_t, NL_HASH_BYTES> expected_key_hash_{};
    bool has_expected_key_hash_ = false;
    std::int64_t skew_seconds_ = 300;
    std::int64_t rollback_tolerance_ = 300;
    std::uint32_t flags_ = 0;

    static std::vector<nl_key> make_raw_keys(const std::vector<Key> &keys) {
        std::vector<nl_key> raw_keys;
        raw_keys.reserve(keys.size());
        for (const auto &k : keys) {
            nl_key rk{};
            rk.kid = k.kid;
            std::memcpy(rk.public_key, k.bytes.data(), k.bytes.size());
            raw_keys.push_back(rk);
        }
        return raw_keys;
    }

    /** @brief Build a checkable text source from text or binary license data. */
    static std::string make_check_input(std::string_view input) {
        std::string out(NL_MAX_TEXT_BYTES, '\0');
        std::size_t len = 0;
        throw_if(nl_license_encode_text(
                     reinterpret_cast<const std::uint8_t *>(input.data()),
                     input.size(), out.data(), out.size(), &len),
                 "nl_license_encode_text");
        out.resize(len);
        return out;
    }

    void remember_options(const std::vector<Key> &keys,
                          std::int64_t skew_seconds,
                          std::int64_t rollback_tolerance,
                          std::uint32_t flags,
                          const char *expected_product_id,
                          const std::uint8_t *expected_key_hash) {
        keys_ = keys;
        has_expected_product_id_ = expected_product_id != nullptr;
        expected_product_id_ = expected_product_id != nullptr
                                   ? expected_product_id
                                   : "";
        has_expected_key_hash_ = expected_key_hash != nullptr;
        if (expected_key_hash != nullptr) {
            std::memcpy(expected_key_hash_.data(), expected_key_hash,
                        expected_key_hash_.size());
        }
        skew_seconds_ = skew_seconds;
        rollback_tolerance_ = rollback_tolerance;
        flags_ = flags;
    }

    /** @brief Build a version-checked nl_verify_options for the C API. */
    static nl_verify_options make_opts(const std::vector<nl_key> &raw_keys,
                                       std::int64_t skew_seconds,
                                       std::int64_t rollback_tolerance,
                                       std::uint32_t flags,
                                       const char *expected_product_id,
                                       const std::uint8_t *expected_key_hash) {
        nl_verify_options opts{};
        opts.struct_size = sizeof(opts);
        opts.keys = raw_keys.empty() ? nullptr : raw_keys.data();
        opts.key_count = raw_keys.size();
        opts.clock_skew_seconds = skew_seconds;
        opts.clock_rollback_tolerance = rollback_tolerance;
        opts.flags = flags;
        opts.expected_product_id = expected_product_id;
        opts.expected_key_hash = expected_key_hash;
        return opts;
    }
};

} // namespace nodelock

#endif /* NODELOCK_NODELOCK_HPP */
