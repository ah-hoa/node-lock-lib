/*
 * NodeLock - shared command line helpers.
 *
 * SPDX-License-Identifier: MIT
 */
#include "tools/cli.h"
#include "core/nodelock_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void nl_cli_info(const nl_cli *cli, const char *fmt, ...) {
    va_list ap;
    if (cli == NULL || !cli->verbose || cli->quiet) {
        return;
    }
    va_start(ap, fmt);
    fputs("[verbose] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void nl_cli_warn(const nl_cli *cli, const char *fmt, ...) {
    va_list ap;
    if (cli != NULL && cli->quiet) {
        return;
    }
    va_start(ap, fmt);
    fputs("warning: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void nl_cli_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("error: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

int nl_cli_is(const char *arg, const char *name) {
    size_t len;
    if (arg == NULL || name == NULL) {
        return 0;
    }
    if (strcmp(arg, name) == 0) {
        return 1;
    }
    len = strlen(name);
    return strncmp(arg, name, len) == 0 && arg[len] == '=';
}

const char *nl_cli_value(int argc, char **argv, int *index, const char *name) {
    const char *arg;
    const char *eq;
    if (index == NULL || argv == NULL) {
        return NULL;
    }
    arg = argv[*index];
    eq = strchr(arg, '=');
    if (eq != NULL) {
        return eq + 1;
    }
    if (*index + 1 >= argc) {
        nl_cli_error("option %s requires a value", name);
        return NULL;
    }
    *index += 1;
    return argv[*index];
}

int nl_cli_parse_int64(const char *text, int64_t *out) {
    return nl_parse_i64(text, out) == NL_OK;
}

int nl_cli_parse_u32(const char *text, uint32_t *out) {
    return nl_parse_u32(text, out) == NL_OK;
}

void nl_cli_print_status(const char *action, nl_status status) {
    fprintf(stderr, "%s: %s (%d)\n", action, nl_status_string(status),
            (int)status);
}

void nl_cli_print_date(int64_t value) {
    char buf[32];
    if (value == 0) {
        fputs("never", stdout);
        return;
    }
    if (nl_format_date_utc(value, buf, sizeof(buf)) == NL_OK) {
        fputs(buf, stdout);
    } else {
        printf("%lld", (long long)value);
    }
}

void nl_cli_print_usage_version(const char *tool) {
    (void)tool;
    printf("nodelock %s\n", nl_version_string());
}
