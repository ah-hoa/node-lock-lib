/*
 * NodeLock - read a secret line from a stream.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_PASSWORD_H
#define NODELOCK_PASSWORD_H

#include <stddef.h>
#include <stdio.h>

typedef enum nl_password_result {
    NL_PASSWORD_OK = 0,
    NL_PASSWORD_EMPTY,
    NL_PASSWORD_TOO_LONG,
    NL_PASSWORD_IO_ERROR,
    NL_PASSWORD_INVALID_ARGUMENT
} nl_password_result;

/* Read one line from @p stream into @p out, stripping a trailing newline and
 * an optional carriage return.  At most cap - 1 bytes are stored plus the
 * terminator, so @p cap must be at least 2.  A line that does not fit is
 * reported as NL_PASSWORD_TOO_LONG rather than truncated, and the buffer is
 * wiped on every error after reading starts. */
nl_password_result nl_password_read_line(FILE *stream, char *out, size_t cap);

#endif /* NODELOCK_PASSWORD_H */
