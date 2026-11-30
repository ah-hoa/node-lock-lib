/*
 * nodelock-inspect - parse, verify and inspect a NodeLock license.
 *
 * SPDX-License-Identifier: MIT
 */
#include "nodelock/nodelock.h"
#include "core/nodelock_internal.h"
#include "tools/cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_KEYS 16

static void usage(void) {
    printf(
        "Usage: nodelock-inspect [options] <license | file>\n"
        "\n"
        "Parses a text key (NLL1...) or binary NLLIC file.  Verification is\n"
        "performed when at least one --key is supplied.\n"
        "\n"
        "Options:\n"
        "  --key <file|text>      vendor public key (repeatable)\n"
        "  --pin <hash>           pinned public key fingerprint (64 hex,\n"
        "                         computed with --pin-gen); rejects licenses\n"
        "                         signed by any other key\n"
        "  --pin-gen              print the pinned fingerprint of each --key\n"
        "                         and exit\n"
        "  --product <id>         require this exact product id\n"
        "  --no-signature         parse without checking the signature\n"
        "  --check                also match against this machine\n"
        "  --now <date|unix>      evaluation time (default: now)\n"
        "  --crl <file>           signed revocation list to enforce\n"
        "  --allow-vm-change      accept a VM where the license was issued\n"
        "  --require-pin          fail unless --pin is also supplied\n"
        "  --flags <n>            advanced: replace verification flag bits\n"
        "  -v, --verbose          dump fingerprint parts and timing details\n"
        "  -q, --quiet            only print errors\n"
        "  --version              print version\n"
        "  -h, --help             show this help\n");
}

static int load_key_arg(const char *arg, nl_key *out) {
    if (arg == NULL) {
        return 0;
    }
    if (strncmp(arg, "NLPUB1.", 7) == 0 || strlen(arg) == 64) {
        return nl_key_from_text(out, arg) == NL_OK;
    }
    return nl_public_key_load(out, arg) == NL_OK;
}

static int read_file_text(const char *path, uint8_t **data, size_t *len) {
    return nl_platform_read_file(path, data, len) == NL_OK;
}

static void print_hex(const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; ++i) {
        printf("%02x", data[i]);
    }
}

static void print_info(const nl_license_info *info, const nl_license *license,
                       int verbose) {
    uint32_t i;

    printf("format:        v%u\n", (unsigned)info->format_version);
    printf("key id:        %u\n", (unsigned)info->key_id);
    printf("license id:    %s\n", info->license_id);
    printf("product:       %s\n", info->product_id);
    printf("issued:        ");
    nl_cli_print_date(info->issued_at);
    printf("\nnot before:    ");
    nl_cli_print_date(info->not_before);
    printf("\nexpires:       ");
    if (info->perpetual) {
        printf("perpetual");
    } else {
        nl_cli_print_date(info->expires_at);
    }
    printf("\ngrace days:    %u\n", (unsigned)info->grace_days);
    printf("max version:   %u%s\n", (unsigned)info->max_version,
           info->max_version == 0 ? " (unlimited)" : "");
    printf("serial:        %u\n", (unsigned)info->serial);
    printf("signature:     %s\n",
           info->signature_verified ? "verified" : "NOT verified");
    printf("fingerprint:   ");
    print_hex(info->fingerprint, NL_HASH_BYTES);
    printf("\npolicy:        %s\n",
           info->fingerprint_policy == NL_FP_POLICY_STRICT
               ? "strict"
               : info->fingerprint_policy == NL_FP_POLICY_ANY ? "any"
                                                              : "n-of-m");
    printf("required:      %u\n", (unsigned)info->required_parts);
    printf("features (%u):", (unsigned)info->feature_count);
    if (info->feature_count == 0) {
        printf(" (none)");
    }
    printf("\n");
    for (i = 0; i < info->feature_count; ++i) {
        printf("  - %s\n", info->features[i]);
    }

    if (verbose && license != NULL) {
        size_t p;
        printf("parts (%u):\n", (unsigned)license->node.part_count);
        for (p = 0; p < license->node.part_count; ++p) {
            printf("  %-14s %-6s ", license->node.parts[p].name,
                   license->node.parts[p].strong ? "strong" : "weak");
            print_hex(license->node.parts[p].hash, NL_HASH_BYTES);
            printf("\n");
        }
        printf("salt:          ");
        print_hex(license->node.salt, NL_SALT_BYTES);
        printf("\nvirtual node:  %s\n",
               license->node.is_virtual_machine ? "yes" : "no");
    }
}

int main(int argc, char **argv) {
    nl_cli cli = {0, 0};
    nl_key keys[MAX_KEYS];
    size_t key_count = 0;
    const char *input = NULL;
    const char *crl_path = NULL;
    const char *now_text = NULL;
    const char *product = NULL;
    int no_signature = 0;
    int do_check = 0;
    int pin_gen = 0;
    int pin_buffer_used = 0;
    uint8_t pin_hash_bytes[NL_HASH_BYTES];
    const uint8_t *pin_hash = NULL;
    uint32_t flags = 0;
    int64_t now = 0;
    uint8_t *crl_data = NULL;
    size_t crl_len = 0;
    nl_verify_options opts;
    nl_license *license = NULL;
    nl_license_info info;
    nl_status st;
    int i;

    memset(pin_hash_bytes, 0, sizeof(pin_hash_bytes));

    memset(keys, 0, sizeof(keys));
    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage();
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            nl_cli_print_usage_version("inspect");
            return 0;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cli.verbose = 1;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cli.quiet = 1;
        } else if (strcmp(arg, "--no-signature") == 0) {
            no_signature = 1;
        } else if (strcmp(arg, "--check") == 0) {
            do_check = 1;
        } else if (strcmp(arg, "--allow-vm-change") == 0) {
            flags |= NL_VERIFY_FLAG_ALLOW_VM_CHANGE;
        } else if (strcmp(arg, "--require-pin") == 0) {
            flags |= NL_VERIFY_FLAG_REQUIRE_KEY_PIN;
        } else if (nl_cli_is(arg, "--key")) {
            const char *v = nl_cli_value(argc, argv, &i, "--key");
            if (v == NULL) {
                return 1;
            }
            if (key_count >= MAX_KEYS) {
                nl_cli_error("too many --key options");
                return 1;
            }
            if (!load_key_arg(v, &keys[key_count])) {
                nl_cli_error("could not load public key from %s", v);
                return 1;
            }
            key_count++;
        } else if (nl_cli_is(arg, "--pin")) {
            size_t n = 0;
            const char *v = nl_cli_value(argc, argv, &i, "--pin");
            if (v == NULL) {
                return 1;
            }
            if (pin_hash != NULL) {
                nl_cli_error("--pin may only be given once");
                return 1;
            }
            pin_buffer_used = 1;
            if (nl_hex_decode(v, pin_hash_bytes, NL_HASH_BYTES, &n) != NL_OK ||
                n != NL_HASH_BYTES) {
                nl_cli_error("--pin must be 64 hex characters");
                return 1;
            }
            pin_hash = pin_hash_bytes;
        } else if (strcmp(arg, "--pin-gen") == 0) {
            pin_gen = 1;
        } else if (nl_cli_is(arg, "--product")) {
            product = nl_cli_value(argc, argv, &i, "--product");
            if (product == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--crl")) {
            crl_path = nl_cli_value(argc, argv, &i, "--crl");
            if (crl_path == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--now")) {
            now_text = nl_cli_value(argc, argv, &i, "--now");
            if (now_text == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--flags")) {
            uint32_t n = 0;
            const char *v = nl_cli_value(argc, argv, &i, "--flags");
            if (v == NULL || !nl_cli_parse_u32(v, &n)) {
                nl_cli_error("--flags must be an unsigned integer");
                return 1;
            }
            flags = n;
        } else if (arg[0] == '-') {
            nl_cli_error("unknown option: %s", arg);
            return 1;
        } else if (input == NULL) {
            input = arg;
        } else {
            nl_cli_error("unexpected extra argument: %s", arg);
            return 1;
        }
    }
    if (input == NULL && !pin_gen) {
        nl_cli_error("missing license text or file path");
        usage();
        return 1;
    }
    if (pin_gen) {
        size_t k;
        char hex[NL_HASH_BYTES * 2u + 1u];
        size_t hex_len = 0;
        if (key_count == 0) {
            nl_cli_error("--pin-gen requires --key");
            return 1;
        }
        for (k = 0; k < key_count; ++k) {
            uint8_t fp[NL_HASH_BYTES];
            st = nl_key_fingerprint(keys[k].public_key, fp);
            if (st != NL_OK) {
                nl_cli_print_status("key fingerprint", st);
                return 2;
            }
            if (nl_hex_encode(fp, NL_HASH_BYTES, hex, sizeof(hex),
                              &hex_len) != NL_OK) {
                nl_cli_error("could not encode the key fingerprint");
                return 2;
            }
            printf("kid %u pin %s\n", (unsigned)keys[k].kid, hex);
        }
        return 0;
    }
    if (!no_signature && key_count == 0) {
        nl_cli_error("no --key supplied; use --no-signature to skip");
        return 1;
    }

    st = nl_init();
    if (st != NL_OK) {
        nl_cli_print_status("nl_init", st);
        return 2;
    }
    if (now_text != NULL) {
        if (strchr(now_text, '-') != NULL) {
            if (nl_parse_date_utc(now_text, &now) != NL_OK) {
                nl_cli_error("invalid --now date");
                return 1;
            }
        } else if (!nl_cli_parse_int64(now_text, &now) || now < 0) {
            nl_cli_error("invalid --now value");
            return 1;
        }
    } else if (do_check) {
        now = nl_platform_time_unix();
        if (now <= 0) {
            nl_cli_error("could not read the current time");
            return 2;
        }
    }
    if (crl_path != NULL) {
        if (!read_file_text(crl_path, &crl_data, &crl_len)) {
            nl_cli_error("could not read %s", crl_path);
            return 2;
        }
        nl_cli_info(&cli, "loaded CRL %s (%u bytes)", crl_path,
                    (unsigned)crl_len);
    }

    memset(&opts, 0, sizeof(opts));
    opts.struct_size = sizeof(opts);
    opts.keys = key_count != 0 ? keys : NULL;
    opts.key_count = key_count;
    opts.clock_skew_seconds = 300;
    opts.clock_rollback_tolerance = 300;
    opts.crl_data = crl_data;
    opts.crl_len = crl_len;
    opts.flags = flags;
    opts.expected_product_id = product;
    opts.expected_key_hash = pin_hash;
    if (no_signature) {
        opts.flags |= NL_VERIFY_FLAG_NO_SIGNATURE;
    }

    if (strncmp(input, "NLL1.", 5) == 0) {
        st = nl_license_parse(input, strlen(input), &opts, &license);
        nl_cli_info(&cli, "parsed license from argument text");
    } else {
        st = nl_license_load_file(input, &opts, &license);
        nl_cli_info(&cli, "parsed license from file %s", input);
    }
    if (st != NL_OK) {
        nl_cli_print_status("parse license", st);
        nl_free(crl_data);
        return 2;
    }
    st = nl_license_info_copy(license, &info);
    if (st != NL_OK) {
        nl_cli_print_status("license info", st);
        nl_license_free(license);
        nl_free(crl_data);
        return 2;
    }
    if (!cli.quiet) {
        print_info(&info, license, cli.verbose);
    }

    if (do_check) {
        nl_machine machine;
        nl_license_info checked;
        st = nl_machine_collect(&machine, 0);
        if (st != NL_OK) {
            nl_cli_print_status("collect machine", st);
            nl_license_free(license);
            nl_free(crl_data);
            return 2;
        }
        nl_cli_info(&cli, "machine has %u parts, vm=%s, tpm=%s",
                    (unsigned)machine.part_count,
                    machine.is_virtual_machine ? "yes" : "no",
                    machine.tpm_available ? "yes" : "no");
        st = nl_license_check(license, &machine, now, &opts, &checked);
        nl_machine_release(&machine);
        if (st != NL_OK) {
            nl_cli_print_status("check license", st);
            nl_license_free(license);
            nl_free(crl_data);
            return 2;
        }
        if (!cli.quiet) {
            printf("check:         ok (matched %u of %u required parts)\n",
                   (unsigned)checked.matched_parts,
                   (unsigned)checked.required_parts);
        }
    }

    nl_license_free(license);
    nl_free(crl_data);
    return 0;
}
