/*
 * nodelock-nodekey - collect this machine's hardware fingerprint and emit a
 * node request (NLR1...) for the vendor.
 *
 * SPDX-License-Identifier: MIT
 */
#include "nodelock/nodelock.h"
#include "nodelock/nodelock_node.h"
#include "core/nodelock_internal.h"
#include "tools/cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(void) {
    printf(
        "Usage: nodelock-nodekey [options]\n"
        "\n"
        "Collects hardware components and prints a signed-request-free node\n"
        "request (NLR1....) that the vendor feeds to nodelock-issue.\n"
        "\n"
        "Options:\n"
        "  --product <id>    product id to embed in the request\n"
        "  --out <path>      write the request to a file instead of stdout\n"
        "  --salt <hex>      16-byte hex salt (reproducible output; testing)\n"
        "  --no-tpm          do not include the TPM endorsement key\n"
        "  --skip-weak       omit weak components\n"
        "  -v, --verbose     explain each component as it is collected\n"
        "  -q, --quiet       suppress warnings\n"
        "  --version         print version\n"
        "  -h, --help        show this help\n");
}

static int write_text(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return 0;
    }
    if (fwrite(text, 1, strlen(text), f) != strlen(text)) {
        fclose(f);
        return 0;
    }
    if (fwrite("\n", 1, 1, f) != 1) {
        fclose(f);
        return 0;
    }
    return fclose(f) == 0;
}

int main(int argc, char **argv) {
    nl_cli cli = {0, 0};
    const char *product = "";
    const char *out_path = NULL;
    const char *salt_hex = NULL;
    uint32_t flags = 0;
    uint8_t salt[NL_SALT_BYTES];
    nl_machine machine;
    nl_node_request request;
    char text[16384];
    size_t text_len = 0;
    nl_status st;
    int i;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage();
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            nl_cli_print_usage_version("nodekey");
            return 0;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cli.verbose = 1;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cli.quiet = 1;
        } else if (strcmp(arg, "--no-tpm") == 0) {
            flags |= NL_MACHINE_FLAG_SKIP_TPM;
        } else if (strcmp(arg, "--skip-weak") == 0) {
            flags |= NL_MACHINE_FLAG_SKIP_WEAK;
        } else if (nl_cli_is(arg, "--product")) {
            product = nl_cli_value(argc, argv, &i, "--product");
            if (product == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--out") || nl_cli_is(arg, "--file")) {
            out_path = nl_cli_value(argc, argv, &i, arg);
            if (out_path == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--salt")) {
            salt_hex = nl_cli_value(argc, argv, &i, "--salt");
            if (salt_hex == NULL) {
                return 1;
            }
        } else {
            nl_cli_error("unknown option: %s", arg);
            usage();
            return 1;
        }
    }

    st = nl_init();
    if (st != NL_OK) {
        nl_cli_print_status("nl_init", st);
        return 2;
    }
    nl_cli_info(&cli, "NodeLock %s, flags=0x%04x", nl_version_string(), flags);

    st = nl_machine_collect(&machine, flags);
    if (st != NL_OK) {
        nl_cli_print_status("collect machine", st);
        return 2;
    }
    nl_cli_info(&cli, "collected %u hardware component(s)",
                (unsigned)machine.part_count);
    nl_cli_info(&cli, "virtual machine: %s",
                machine.is_virtual_machine ? "yes" : "no");
    nl_cli_info(&cli, "TPM: %s%s%s", machine.tpm_available ? "present" : "absent",
                machine.tpm_available && machine.tpm_kind[0] != '\0' ? ", " : "",
                machine.tpm_kind);

    if (salt_hex != NULL) {
        size_t n = 0;
        if (nl_hex_decode(salt_hex, salt, sizeof(salt), &n) != NL_OK ||
            n != NL_SALT_BYTES) {
            nl_cli_error("--salt must be exactly 32 hex characters");
            nl_machine_release(&machine);
            return 1;
        }
    } else {
        if (nl_platform_random(salt, sizeof(salt)) != NL_OK) {
            nl_cli_error("could not generate a random salt");
            nl_machine_release(&machine);
            return 2;
        }
    }

    st = nl_node_request_create(&machine, salt, product, &request);
    if (st != NL_OK) {
        nl_cli_print_status("create request", st);
        nl_machine_release(&machine);
        return 2;
    }

    if (cli.verbose && !cli.quiet) {
        size_t p;
        fprintf(stderr, "[verbose] salt: ");
        for (p = 0; p < sizeof(salt); ++p) {
            fprintf(stderr, "%02x", salt[p]);
        }
        fputc('\n', stderr);
        for (p = 0; p < machine.part_count; ++p) {
            uint8_t hash[NL_HASH_BYTES];
            char hex[NL_HASH_BYTES * 2u + 1u];
            if (nl_machine_part_hash(&machine, p, salt, hash) == NL_OK &&
                nl_hex_encode(hash, sizeof(hash), hex, sizeof(hex), NULL) ==
                    NL_OK) {
                fprintf(stderr, "[verbose] part %-14s %-6s %s\n",
                        machine.parts[p].name,
                        machine.parts[p].strong ? "strong" : "weak",
                        hex);
            }
        }
        fprintf(stderr,
                "[verbose] policy=%s required=%u parts=%u request_id=%s\n",
                request.policy == NL_FP_POLICY_N_OF_M ? "n-of-m"
                : request.policy == NL_FP_POLICY_ANY  ? "any"
                                                     : "strict",
                (unsigned)request.required_parts,
                (unsigned)request.part_count, request.request_id);
        if (out_path == NULL) {
            fprintf(stderr,
                    "[verbose] request text goes to stdout; redirect as needed\n");
        }
    }

    st = nl_node_request_to_text(&request, text, sizeof(text), &text_len);
    if (st != NL_OK) {
        nl_cli_print_status("encode request", st);
        nl_machine_release(&machine);
        return 2;
    }
    nl_cli_info(&cli, "request text is %u bytes", (unsigned)text_len);

    if (out_path != NULL) {
        if (!write_text(out_path, text)) {
            nl_cli_error("could not write %s", out_path);
            nl_machine_release(&machine);
            return 2;
        }
        nl_cli_info(&cli, "wrote %s", out_path);
    } else {
        printf("%s\n", text);
    }

    nl_machine_release(&machine);
    return 0;
}
