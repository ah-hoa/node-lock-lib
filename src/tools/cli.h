/*
 * NodeLock - shared command line helpers.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_CLI_H
#define NODELOCK_CLI_H

#include "nodelock/nodelock.h"

typedef struct nl_cli {
    int verbose;
    int quiet;
} nl_cli;

/* Verbose diagnostics go to stderr so stdout stays machine-readable. */
void nl_cli_info(const nl_cli *cli, const char *fmt, ...);
void nl_cli_warn(const nl_cli *cli, const char *fmt, ...);
void nl_cli_error(const char *fmt, ...);

/* Match "--name" or "--name=value".  Returns 1 when arg names the option. */
int nl_cli_is(const char *arg, const char *name);

/* Consume the value for an option.  Handles --name=value and --name value.
 * Returns NULL and prints an error when the value is missing. */
const char *nl_cli_value(int argc, char **argv, int *index, const char *name);

/* Returns 1 when the string is a plain decimal/hex integer the tool accepts. */
int nl_cli_parse_int64(const char *text, int64_t *out);
int nl_cli_parse_u32(const char *text, uint32_t *out);

void nl_cli_print_status(const char *action, nl_status status);
void nl_cli_print_date(int64_t value);
void nl_cli_print_usage_version(const char *tool);

#endif /* NODELOCK_CLI_H */
