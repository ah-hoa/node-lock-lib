/*
 * NodeLock - small utilities and public entry points.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *nl_version_string(void) { return NL_VERSION_STRING; }

const char *nl_status_string(nl_status status) {
    switch (status) {
    case NL_OK: return "ok";
    case NL_E_INVALID_ARGUMENT: return "invalid argument";
    case NL_E_BUFFER_TOO_SMALL: return "buffer too small";
    case NL_E_MALFORMED: return "malformed input";
    case NL_E_BAD_SIGNATURE: return "bad signature";
    case NL_E_UNKNOWN_KID: return "unknown key id";
    case NL_E_NODE_MISMATCH: return "node fingerprint mismatch";
    case NL_E_NOT_YET_VALID: return "license not yet valid";
    case NL_E_EXPIRED: return "license expired";
    case NL_E_CLOCK_ROLLBACK: return "clock rollback detected";
    case NL_E_REVOKED: return "license revoked";
    case NL_E_NOT_FOUND: return "not found";
    case NL_E_IO: return "I/O error";
    case NL_E_CRYPTO: return "cryptographic error";
    case NL_E_UNSUPPORTED: return "unsupported";
    case NL_E_TAMPERED: return "tampered record";
    case NL_E_NO_MEMORY: return "out of memory";
    case NL_E_FEATURE_DISABLED: return "feature not licensed";
    case NL_E_VERSION_NOT_ALLOWED: return "version not allowed";
    case NL_E_TPM: return "TPM error";
    case NL_E_PRODUCT_MISMATCH: return "product mismatch";
    case NL_E_KEY_MISMATCH: return "signing key does not match the pinned key";
    case NL_E_CRL_ROLLBACK: return "older CRL than the recorded one";
    case NL_E_CRL_REQUIRED: return "a CRL is required by the stored pin";
    case NL_E_CRL_EXPIRED: return "the CRL has expired";
    default: return "unknown error";
    }
}

nl_status nl_init(void) {
    nl_status st = NL_OK;
    if (nl_crypto_init() != 0) {
        return NL_E_CRYPTO;
    }
    st = nl_platform_init();
    return st;
}

void nl_free(void *p) { free(p); }

void nl_secure_zero(void *p, size_t n) {
    if (p != NULL && n != 0) {
        nl_crypto_zero(p, n);
    }
}

nl_status nl_str_copy(char *dst, size_t cap, const char *src) {
    size_t len;
    if (dst == NULL || cap == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return NL_OK;
    }
    len = strlen(src);
    if (len >= cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(dst, src, len + 1u);
    return NL_OK;
}

nl_status nl_tlv_copy_str(char *dst, size_t cap,
                          const uint8_t *src, size_t len) {
    if (dst == NULL || cap == 0 || (src == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (len >= cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (len != 0) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return NL_OK;
}

int nl_is_valid_app_name(const char *name) {
    size_t i;
    size_t len;
    if (name == NULL) {
        return 0;
    }
    len = strlen(name);
    if (len == 0 || len > 63) {
        return 0;
    }
    /* "." and ".." are syntactically valid here but name directories when
     * used as a path component, so they must never select a store. */
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        char c = name[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

nl_status nl_generate_id(char *out, size_t cap) {
    uint8_t raw[16];
    if (out == NULL || cap < 33u) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (nl_crypto_random(raw, sizeof(raw)) != 0) {
        return NL_E_CRYPTO;
    }
    if (nl_hex_encode(raw, sizeof(raw), out, cap, NULL) != NL_OK) {
        return NL_E_CRYPTO;
    }
    return NL_OK;
}

nl_status nl_parse_i64(const char *s, int64_t *out) {
    char *end = NULL;
    long long v;
    if (s == NULL || out == NULL || s[0] == '\0') {
        return NL_E_INVALID_ARGUMENT;
    }
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = (int64_t)v;
    return NL_OK;
}

nl_status nl_parse_u32(const char *s, uint32_t *out) {
    char *end = NULL;
    unsigned long v;
    if (s == NULL || out == NULL || s[0] == '\0' || s[0] == '-') {
        return NL_E_INVALID_ARGUMENT;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > 0xFFFFFFFFul) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = (uint32_t)v;
    return NL_OK;
}

static int nl_is_leap(int year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

static int nl_days_in_month(int year, unsigned month) {
    static const unsigned days[] = {31, 28, 31, 30, 31, 30,
                                    31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && nl_is_leap(year)) {
        return 29;
    }
    return (int)days[month - 1u];
}

static int64_t nl_days_from_civil(int y, unsigned m, unsigned d) {
    int64_t era;
    unsigned yoe;
    unsigned doy;
    unsigned doe;
    unsigned mp;
    y -= (m <= 2u);
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    mp = (m > 2u) ? m - 3u : m + 9u;
    doy = (153u * mp + 2u) / 5u + d - 1u;
    doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void nl_civil_from_days(int64_t z, int *y, unsigned *m, unsigned *d) {
    int64_t era;
    unsigned doe;
    unsigned yoe;
    int64_t yy;
    unsigned doy;
    unsigned mp;
    z += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (unsigned)(z - era * 146097);
    yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    yy = (int64_t)yoe + era * 400;
    doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    mp = (5u * doy + 2u) / 153u;
    *d = doy - (153u * mp + 2u) / 5u + 1u;
    *m = (mp < 10u) ? mp + 3u : mp - 9u;
    *y = (int)(yy + (*m <= 2u));
}

nl_status nl_parse_date_utc(const char *s, int64_t *out) {
    int year;
    int month;
    int day;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int n;
    int64_t days;

    if (s == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    n = sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2dZ", &year, &month, &day,
               &hour, &minute, &second);
    if (n != 6) {
        n = sscanf(s, "%4d-%2d-%2d", &year, &month, &day);
        if (n != 3) {
            return NL_E_INVALID_ARGUMENT;
        }
    }
    if (year < 1970 || year > 9999 || month < 1 || month > 12 ||
        day < 1 || day > nl_days_in_month(year, (unsigned)month) ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 ||
        second < 0 || second > 59) {
        return NL_E_INVALID_ARGUMENT;
    }
    days = nl_days_from_civil(year, (unsigned)month, (unsigned)day);
    *out = days * 86400 + hour * 3600 + minute * 60 + second;
    return NL_OK;
}

nl_status nl_format_date_utc(int64_t unix_time, char *out, size_t cap) {
    int64_t days;
    int64_t rem;
    int y;
    unsigned m;
    unsigned d;
    int written;

    if (out == NULL || cap < 11u) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    days = unix_time / 86400;
    rem = unix_time % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }
    nl_civil_from_days(days, &y, &m, &d);
    written = snprintf(out, cap, "%04d-%02u-%02u", y, m, d);
    if (written < 0 || (size_t)written >= cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    return NL_OK;
}

nl_status nl_hex_encode(const uint8_t *data, size_t len,
                        char *out, size_t cap, size_t *out_len) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    if (out == NULL || (data == NULL && len != 0) || cap < len * 2u + 1u) {
        return cap < len * 2u + 1u ? NL_E_BUFFER_TOO_SMALL
                                   : NL_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < len; ++i) {
        out[i * 2u] = hex[data[i] >> 4];
        out[i * 2u + 1u] = hex[data[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
    if (out_len != NULL) {
        *out_len = len * 2u;
    }
    return NL_OK;
}

static int nl_hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

nl_status nl_hex_decode(const char *hex, uint8_t *out, size_t cap,
                        size_t *out_len) {
    size_t len;
    size_t i;
    if (hex == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    len = strlen(hex);
    if ((len & 1u) != 0u || cap < len / 2u) {
        return (len & 1u) != 0u ? NL_E_MALFORMED : NL_E_BUFFER_TOO_SMALL;
    }
    for (i = 0; i < len / 2u; ++i) {
        int hi = nl_hex_value(hex[i * 2u]);
        int lo = nl_hex_value(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return NL_E_MALFORMED;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = len / 2u;
    return NL_OK;
}

nl_status nl_find_key(const nl_verify_options *opts, uint16_t kid,
                      const nl_key **out) {
    size_t i;
    if (opts == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < opts->key_count; ++i) {
        if (opts->keys[i].kid == kid) {
            *out = &opts->keys[i];
            return NL_OK;
        }
    }
    return NL_E_UNKNOWN_KID;
}

void nl_clock_apply(int64_t now, int64_t last_seen, int64_t tolerance,
                    nl_clock_result *out) {
    if (out == NULL) {
        return;
    }
    out->rolled_back = 0;
    out->effective_now = now;
    if (last_seen > now) {
        out->effective_now = last_seen;
        if (tolerance < 0) {
            tolerance = 0;
        }
        if (last_seen - now > tolerance) {
            out->rolled_back = 1;
        }
    }
}

nl_status nl_read_all_file(const char *path, uint8_t **data, size_t *len) {
    return nl_platform_read_file(path, data, len);
}
