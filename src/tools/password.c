/*
 * NodeLock - read a secret line from a stream.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tools/password.h"
#include "core/nodelock_internal.h"

#include <stdio.h>

nl_password_result nl_password_read_line(FILE *stream, char *out, size_t cap) {
    size_t len = 0;
    int ch;
    int too_long = 0;

    if (stream == NULL || out == NULL || cap < 2u) {
        return NL_PASSWORD_INVALID_ARGUMENT;
    }
    while ((ch = fgetc(stream)) != EOF && ch != '\n') {
        if (len + 1u < cap) {
            out[len++] = (char)ch;
        } else {
            too_long = 1;
        }
    }
    if (ferror(stream) || too_long) {
        nl_secure_zero(out, cap);
        return too_long ? NL_PASSWORD_TOO_LONG : NL_PASSWORD_IO_ERROR;
    }
    if (len > 0 && out[len - 1u] == '\r') {
        --len;
    }
    if (len == 0) {
        return NL_PASSWORD_EMPTY;
    }
    out[len] = '\0';
    return NL_PASSWORD_OK;
}
