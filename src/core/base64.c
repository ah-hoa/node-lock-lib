/*
 * NodeLock - URL-safe base64 without padding.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <stdint.h>
#include <string.h>

static const char nl_b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int nl_b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (int)(c - 'A');
    }
    if (c >= 'a' && c <= 'z') {
        return (int)(c - 'a') + 26;
    }
    if (c >= '0' && c <= '9') {
        return (int)(c - '0') + 52;
    }
    if (c == '-') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

nl_status nl_b64url_encode(const uint8_t *data, size_t len,
                           char *out, size_t out_cap, size_t *out_len) {
    size_t full;
    size_t rem;
    size_t need;
    size_t i;
    size_t o = 0;

    if (out_len == NULL || (data == NULL && len != 0) || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    full = len / 3u;
    rem = len % 3u;
    need = full * 4u + (rem == 0u ? 0u : rem + 1u);
    if (out_cap < need + 1u) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    for (i = 0; i < full; ++i) {
        const uint8_t *p = data + i * 3u;
        uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        out[o++] = nl_b64_table[(v >> 18) & 0x3Fu];
        out[o++] = nl_b64_table[(v >> 12) & 0x3Fu];
        out[o++] = nl_b64_table[(v >> 6) & 0x3Fu];
        out[o++] = nl_b64_table[v & 0x3Fu];
    }
    if (rem == 1u) {
        uint32_t v = (uint32_t)data[len - 1u] << 16;
        out[o++] = nl_b64_table[(v >> 18) & 0x3Fu];
        out[o++] = nl_b64_table[(v >> 12) & 0x3Fu];
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)data[len - 2u] << 16) |
                     ((uint32_t)data[len - 1u] << 8);
        out[o++] = nl_b64_table[(v >> 18) & 0x3Fu];
        out[o++] = nl_b64_table[(v >> 12) & 0x3Fu];
        out[o++] = nl_b64_table[(v >> 6) & 0x3Fu];
    }
    out[o] = '\0';
    *out_len = o;
    return NL_OK;
}

nl_status nl_b64url_decode(const char *text, size_t text_len,
                           uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t out_need;
    size_t i;
    size_t o = 0;

    if (out_len == NULL || (text == NULL && text_len != 0) ||
        (out == NULL && out_cap != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (text_len % 4u == 1u) {
        return NL_E_MALFORMED;
    }
    out_need = (text_len / 4u) * 3u;
    if (text_len % 4u == 2u) {
        out_need += 1u;
    } else if (text_len % 4u == 3u) {
        out_need += 2u;
    }
    if (out_cap < out_need) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    i = 0;
    while (i + 4u <= text_len) {
        int a = nl_b64_value((unsigned char)text[i + 0u]);
        int b = nl_b64_value((unsigned char)text[i + 1u]);
        int c = nl_b64_value((unsigned char)text[i + 2u]);
        int d = nl_b64_value((unsigned char)text[i + 3u]);
        uint32_t v;
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            return NL_E_MALFORMED;
        }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c << 6) | (uint32_t)d;
        out[o++] = (uint8_t)(v >> 16);
        out[o++] = (uint8_t)(v >> 8);
        out[o++] = (uint8_t)v;
        i += 4u;
    }
    if (i < text_len) {
        size_t rest = text_len - i;
        int a = nl_b64_value((unsigned char)text[i + 0u]);
        int b = nl_b64_value((unsigned char)text[i + 1u]);
        int c = rest == 3u ? nl_b64_value((unsigned char)text[i + 2u]) : 0;
        uint32_t v;
        if (a < 0 || b < 0 || c < 0) {
            return NL_E_MALFORMED;
        }
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);
        if (rest == 2u) {
            if ((v & 0xF000u) != 0u) {
                return NL_E_MALFORMED; /* non-canonical trailing bits */
            }
            out[o++] = (uint8_t)(v >> 16);
        } else {
            if ((v & 0xC0u) != 0u) {
                return NL_E_MALFORMED;
            }
            out[o++] = (uint8_t)(v >> 16);
            out[o++] = (uint8_t)(v >> 8);
        }
    }
    *out_len = o;
    return NL_OK;
}
