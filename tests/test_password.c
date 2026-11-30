/*
 * NodeLock - password line reader.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"
#include "tools/password.h"

#include <stdio.h>
#include <string.h>

static FILE *open_bytes(const char *name, const char *data, size_t len) {
    char *path = nl_test_temp_path(name);
    FILE *f = fopen(path, "wb");

    if (f == NULL) {
        return NULL;
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return NULL;
    }
    fclose(f);
    return fopen(path, "rb");
}

static int buffer_is_zero(const char *buf, size_t cap) {
    size_t i;

    for (i = 0; i < cap; ++i) {
        if (buf[i] != '\0') {
            return 0;
        }
    }
    return 1;
}

static void remove_temp(const char *name) {
    nl_test_remove(nl_test_temp_path(name));
}

void test_password_read_line(void) {
    char buf[16];
    char small[8];
    FILE *f;

    /* Invalid arguments are rejected before anything is read. */
    CHECK_INT(nl_password_read_line(NULL, buf, sizeof(buf)),
              NL_PASSWORD_INVALID_ARGUMENT);
    CHECK_INT(nl_password_read_line(stdin, NULL, sizeof(buf)),
              NL_PASSWORD_INVALID_ARGUMENT);

    f = open_bytes("password-args.txt", "x\n", 2);
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK_INT(nl_password_read_line(f, buf, 0),
                  NL_PASSWORD_INVALID_ARGUMENT);
        CHECK_INT(nl_password_read_line(f, buf, 1),
                  NL_PASSWORD_INVALID_ARGUMENT);
        fclose(f);
    }

    /* A newline-terminated line is returned without the newline. */
    f = open_bytes("password-line.txt", "secret\n", 7);
    CHECK(f != NULL);
    if (f != NULL) {
        memset(buf, 'x', sizeof(buf));
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)), NL_PASSWORD_OK);
        CHECK(strcmp(buf, "secret") == 0);
        fclose(f);
    }

    /* EOF also terminates a line. */
    f = open_bytes("password-no-newline.txt", "secret", 6);
    CHECK(f != NULL);
    if (f != NULL) {
        memset(buf, 'x', sizeof(buf));
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)), NL_PASSWORD_OK);
        CHECK(strcmp(buf, "secret") == 0);
        fclose(f);
    }

    /* CRLF input keeps the password but drops the carriage return. */
    f = open_bytes("password-crlf.txt", "secret\r\n", 8);
    CHECK(f != NULL);
    if (f != NULL) {
        memset(buf, 'x', sizeof(buf));
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)), NL_PASSWORD_OK);
        CHECK(strcmp(buf, "secret") == 0);
        fclose(f);
    }

    /* A CR-only line becomes empty once the carriage return is stripped. */
    f = open_bytes("password-cr-only.txt", "\r\n", 2);
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)),
                  NL_PASSWORD_EMPTY);
        fclose(f);
    }

    /* Empty input, an immediate EOF, and a bare newline are all empty. */
    f = open_bytes("password-empty.txt", "", 0);
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)),
                  NL_PASSWORD_EMPTY);
        fclose(f);
    }

    f = open_bytes("password-newline.txt", "\n", 1);
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)),
                  NL_PASSWORD_EMPTY);
        fclose(f);
    }

    /* The cap includes the terminator: cap 8 holds at most 7 bytes. */
    f = open_bytes("password-boundary.txt", "1234567\n", 8);
    CHECK(f != NULL);
    if (f != NULL) {
        memset(small, 'x', sizeof(small));
        CHECK_INT(nl_password_read_line(f, small, sizeof(small)),
                  NL_PASSWORD_OK);
        CHECK(strcmp(small, "1234567") == 0);
        fclose(f);
    }

    /* One byte past the limit is an error, not a truncation, and the buffer
     * is wiped. */
    f = open_bytes("password-long.txt", "12345678\n", 9);
    CHECK(f != NULL);
    if (f != NULL) {
        memset(small, 'x', sizeof(small));
        CHECK_INT(nl_password_read_line(f, small, sizeof(small)),
                  NL_PASSWORD_TOO_LONG);
        CHECK(buffer_is_zero(small, sizeof(small)));
        fclose(f);
    }

    /* A stream whose error indicator is set reports an I/O error and is
     * wiped too.  Opening write-only makes the first fgetc fail. */
    {
        char *path = nl_test_temp_path("password-write-only.txt");
        f = fopen(path, "wb");
        CHECK(f != NULL);
        if (f != NULL) {
            memset(buf, 'x', sizeof(buf));
            CHECK_INT(nl_password_read_line(f, buf, sizeof(buf)),
                      NL_PASSWORD_IO_ERROR);
            CHECK(buffer_is_zero(buf, sizeof(buf)));
            fclose(f);
            nl_test_remove(path);
        }
    }

    remove_temp("password-args.txt");
    remove_temp("password-line.txt");
    remove_temp("password-no-newline.txt");
    remove_temp("password-crlf.txt");
    remove_temp("password-cr-only.txt");
    remove_temp("password-empty.txt");
    remove_temp("password-newline.txt");
    remove_temp("password-boundary.txt");
    remove_temp("password-long.txt");
}
