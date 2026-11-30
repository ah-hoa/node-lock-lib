/*
 * nodelock-issue - vendor-side key and license generation.
 *
 * SPDX-License-Identifier: MIT
 */
#include "nodelock/nodelock.h"
#include "nodelock/nodelock_node.h"
#include "nodelock/nodelock_sign.h"
#include "core/nodelock_internal.h"
#include "tools/cli.h"
#include "tools/password.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NL_CLI_PASSWORD_CAP 4096u

/* Read one secret line without placing the password in argv.  The caller
 * wipes the buffer as soon as the key operation has consumed it. */
static int read_password_stdin(char *out, size_t cap) {
    switch (nl_password_read_line(stdin, out, cap)) {
    case NL_PASSWORD_OK:
        return 1;
    case NL_PASSWORD_EMPTY:
        nl_cli_error("password from stdin must not be empty");
        return 0;
    case NL_PASSWORD_TOO_LONG:
    case NL_PASSWORD_IO_ERROR:
        nl_cli_error("could not read password from stdin (maximum %u bytes)",
                     (unsigned)(cap - 1u));
        return 0;
    case NL_PASSWORD_INVALID_ARGUMENT:
    default:
        return 0;
    }
}

typedef struct feature_list {
    char storage[NL_MAX_FEATURES][NL_MAX_FEATURE];
    const char *names[NL_MAX_FEATURES];
    size_t count;
} feature_list;

static void usage(void) {
    printf(
        "Usage:\n"
        "  nodelock-issue keygen [options]\n"
        "  nodelock-issue issue  [options]\n"
        "  nodelock-issue crl    [options]\n"
        "\n"
        "keygen options:\n"
        "  --keypair <path>     private key file to write (required)\n"
        "  --public <path>      public key file (default: <keypair>.pub)\n"
        "  --kid <n>            key id (default 0)\n"
        "  --password <text>    encrypt the private key with Argon2id\n"
        "  --password-stdin     read the encryption password from stdin\n"
        "\n"
        "issue options:\n"
        "  --keypair <path>     private key file (required)\n"
        "  --password <text>    key password, if encrypted\n"
        "  --password-stdin     read the key password from stdin\n"
        "  --request <path>     node request file (NLR1...)\n"
        "  --request-text <t>   node request text instead of a file\n"
        "  --product <id>       override product id (default: request)\n"
        "  --license-id <id>    explicit license id (default: generated)\n"
        "  --issued-at <date>   issue date YYYY-MM-DD (default: today)\n"
        "  --not-before <date>  start date (default: issued-at)\n"
        "  --expires <date>     expiry date YYYY-MM-DD\n"
        "  --expires-at <unix>  expiry as unix seconds\n"
        "  --expires-in-days <n>\n"
        "  --perpetual          no expiry (default)\n"
        "  --grace-days <n>     grace period after expiry\n"
        "  --max-version <n>    highest allowed program version (0: any)\n"
        "  --serial <n>         customer serial number\n"
        "  --feature <name>     add a licensed feature (repeatable)\n"
        "  --features <a,b,c>   comma-separated feature list\n"
        "  --policy <p>         strict | any | n-of-m (default n-of-m)\n"
        "  --required <n>       matched parts for n-of-m (default 2)\n"
        "  --strong-required    require one strong component to match\n"
        "  --binary             write the binary NLLIC file instead of text\n"
        "  --out <path>         output path (default: stdout)\n"
        "\n"
        "crl options:\n"
        "  --keypair <path>     private key file (required)\n"
        "  --password <text>    key password, if encrypted\n"
        "  --password-stdin     read the key password from stdin\n"
        "  --license-id <id>    revoked license id (repeatable)\n"
        "  --issued-at <date>   issue date (default: today)\n"
        "  --crl-expires <date> optional CRL expiry\n"
        "  --out <path>         output path (default: stdout)\n"
        "\n"
        "Common: -v/--verbose, -q/--quiet, --version, -h/--help\n");
}

static int write_bytes(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return 0;
    }
    if (len != 0 && fwrite(data, 1, len, f) != len) {
        fclose(f);
        return 0;
    }
    return fclose(f) == 0;
}

static int write_text(const char *path, const char *text) {
    return write_bytes(path, (const uint8_t *)text, strlen(text));
}

static nl_status parse_when(const char *text, int64_t *out) {
    if (text == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (strchr(text, '-') != NULL) {
        return nl_parse_date_utc(text, out);
    }
    return nl_parse_i64(text, out);
}

static int add_features(feature_list *list, const char *text) {
    const char *p = text;
    while (p != NULL && *p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = comma == NULL ? strlen(p) : (size_t)(comma - p);
        while (len > 0 && (p[0] == ' ' || p[0] == '\t')) {
            ++p;
            --len;
        }
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) {
            --len;
        }
        if (len != 0) {
            if (list->count >= NL_MAX_FEATURES || len >= NL_MAX_FEATURE) {
                return 0;
            }
            memcpy(list->storage[list->count], p, len);
            list->storage[list->count][len] = '\0';
            list->names[list->count] = list->storage[list->count];
            list->count++;
        }
        p = comma == NULL ? NULL : comma + 1;
    }
    return 1;
}

static int cmd_keygen(int argc, char **argv, nl_cli *cli) {
    const char *keypair_path = NULL;
    const char *public_path = NULL;
    char public_path_buf[1024];
    const char *password = NULL;
    char password_buf[NL_CLI_PASSWORD_CAP] = {0};
    int password_stdin = 0;
    int password_used = 0;
    uint16_t kid = 0;
    nl_keypair keypair;
    nl_key key;
    char public_text[NL_MAX_TEXT_BYTES];
    size_t public_len = 0;
    nl_status st;
    int i;

    for (i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cli->verbose = 1;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cli->quiet = 1;
        } else if (nl_cli_is(arg, "--keypair")) {
            keypair_path = nl_cli_value(argc, argv, &i, "--keypair");
            if (keypair_path == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--public")) {
            public_path = nl_cli_value(argc, argv, &i, "--public");
            if (public_path == NULL) {
                return 1;
            }
        } else if (nl_cli_is(arg, "--password")) {
            password = nl_cli_value(argc, argv, &i, "--password");
            if (password == NULL) {
                return 1;
            }
        } else if (strcmp(arg, "--password-stdin") == 0) {
            password_stdin = 1;
        } else if (nl_cli_is(arg, "--kid")) {
            const char *v = nl_cli_value(argc, argv, &i, "--kid");
            uint32_t n = 0;
            if (v == NULL || !nl_cli_parse_u32(v, &n) || n > 0xFFFFu) {
                nl_cli_error("--kid must be 0..65535");
                return 1;
            }
            kid = (uint16_t)n;
        } else {
            nl_cli_error("unknown option: %s", arg);
            return 1;
        }
    }
    if (keypair_path == NULL) {
        nl_cli_error("keygen requires --keypair");
        return 1;
    }
    if (password_stdin && password != NULL) {
        nl_cli_error("use only one of --password and --password-stdin");
        return 1;
    }

    st = nl_init();
    if (st != NL_OK) {
        nl_cli_print_status("nl_init", st);
        return 2;
    }
    nl_cli_info(cli, "generating Ed25519 keypair with kid=%u", (unsigned)kid);
    st = nl_keypair_generate(&keypair, kid);
    if (st != NL_OK) {
        nl_cli_print_status("generate keypair", st);
        return 2;
    }
    if (password_stdin && !read_password_stdin(password_buf,
                                               sizeof(password_buf))) {
        nl_keypair_free(&keypair);
        return 1;
    }
    password_used = password_stdin ? password_buf[0] != '\0'
                                   : password != NULL && password[0] != '\0';
    st = nl_keypair_save(&keypair, keypair_path,
                         password_stdin
                             ? (password_buf[0] != '\0' ? password_buf : NULL)
                             : (password != NULL && password[0] != '\0'
                                    ? password
                                    : NULL));
    nl_secure_zero(password_buf, sizeof(password_buf));
    if (st != NL_OK) {
        nl_cli_print_status("save keypair", st);
        nl_keypair_free(&keypair);
        return 2;
    }
    nl_cli_info(cli, "wrote private key %s%s", keypair_path,
                password_used ? " (Argon2id encrypted)" : " (unencrypted!)");

    if (public_path == NULL) {
        snprintf(public_path_buf, sizeof(public_path_buf), "%s.pub",
                 keypair_path);
        public_path = public_path_buf;
    }
    st = nl_keypair_public(&keypair, &key);
    if (st == NL_OK) {
        st = nl_key_to_text(&key, public_text, sizeof(public_text),
                            &public_len);
    }
    if (st == NL_OK) {
        st = nl_public_key_save(&key, public_path);
    }
    if (st != NL_OK) {
        nl_cli_print_status("save public key", st);
        nl_keypair_free(&keypair);
        return 2;
    }
    nl_cli_info(cli, "wrote public key %s", public_path);
    if (cli->verbose && !cli->quiet) {
        fprintf(stderr, "[verbose] public key (%u bytes):\n%s\n",
                (unsigned)public_len, public_text);
    }
    nl_keypair_free(&keypair);
    return 0;
}

static int parse_policy(const char *text, nl_fp_policy *out) {
    if (strcmp(text, "strict") == 0) {
        *out = NL_FP_POLICY_STRICT;
    } else if (strcmp(text, "any") == 0) {
        *out = NL_FP_POLICY_ANY;
    } else if (strcmp(text, "n-of-m") == 0 || strcmp(text, "nom") == 0 ||
               strcmp(text, "n_of_m") == 0) {
        *out = NL_FP_POLICY_N_OF_M;
    } else {
        return 0;
    }
    return 1;
}

static void print_terms(const nl_issue_terms *terms) {
    size_t i;
    fprintf(stderr, "[verbose] product=%s license_id=%s\n", terms->product_id,
            terms->license_id == NULL ? "(generated)"
                                      : terms->license_id);
    fprintf(stderr, "[verbose] issued_at=%lld not_before=%lld ",
            (long long)terms->issued_at, (long long)terms->not_before);
    if (terms->expires_at == 0) {
        fprintf(stderr, "expires=perpetual\n");
    } else {
        fprintf(stderr, "expires_at=%lld\n", (long long)terms->expires_at);
    }
    fprintf(stderr,
            "[verbose] policy=%s required=%u max_version=%u serial=%u "
            "grace_days=%u features=%u strong_required=%s\n",
            terms->policy == NL_FP_POLICY_N_OF_M ? "n-of-m"
            : terms->policy == NL_FP_POLICY_ANY  ? "any"
                                                 : "strict",
            (unsigned)terms->required_parts, (unsigned)terms->max_version,
            (unsigned)terms->serial, (unsigned)terms->grace_days,
            (unsigned)terms->feature_count,
            terms->strong_required ? "yes" : "no");
    for (i = 0; i < terms->feature_count; ++i) {
        fprintf(stderr, "[verbose] feature: %s\n", terms->features[i]);
    }
}

static int cmd_issue(int argc, char **argv, nl_cli *cli) {
    const char *keypair_path = NULL;
    const char *password = NULL;
    char password_buf[NL_CLI_PASSWORD_CAP] = {0};
    int password_stdin = 0;
    const char *request_path = NULL;
    const char *request_text = NULL;
    const char *product = NULL;
    const char *license_id = NULL;
    const char *issued_at_text = NULL;
    const char *not_before_text = NULL;
    const char *expires_text = NULL;
    const char *expires_at_text = NULL;
    const char *out_path = NULL;
    int64_t issued_at = 0;
    int64_t not_before = 0;
    int64_t expires_at = 0;
    int64_t expires_in_days = 0;
    int perpetual = 0;
    int binary = 0;
    uint32_t grace_days = 0;
    uint32_t max_version = 0;
    uint32_t serial = 0;
    uint32_t required = 0;
    int strong_required = 0;
    nl_fp_policy policy = NL_FP_POLICY_N_OF_M;
    feature_list features;
    nl_keypair keypair;
    nl_node_request request;
    nl_issue_terms terms;
    char text[262144];
    size_t text_len = 0;
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    nl_status st;
    int i;

    memset(&features, 0, sizeof(features));
    memset(&keypair, 0, sizeof(keypair));
    memset(&request, 0, sizeof(request));
    memset(&terms, 0, sizeof(terms));

    for (i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cli->verbose = 1;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cli->quiet = 1;
        } else if (strcmp(arg, "--perpetual") == 0) {
            perpetual = 1;
        } else if (strcmp(arg, "--binary") == 0) {
            binary = 1;
        } else if (nl_cli_is(arg, "--keypair")) {
            keypair_path = nl_cli_value(argc, argv, &i, "--keypair");
        } else if (nl_cli_is(arg, "--password")) {
            password = nl_cli_value(argc, argv, &i, "--password");
        } else if (strcmp(arg, "--password-stdin") == 0) {
            password_stdin = 1;
        } else if (nl_cli_is(arg, "--request")) {
            request_path = nl_cli_value(argc, argv, &i, "--request");
        } else if (nl_cli_is(arg, "--request-text")) {
            request_text = nl_cli_value(argc, argv, &i, "--request-text");
        } else if (nl_cli_is(arg, "--product")) {
            product = nl_cli_value(argc, argv, &i, "--product");
        } else if (nl_cli_is(arg, "--license-id")) {
            license_id = nl_cli_value(argc, argv, &i, "--license-id");
        } else if (nl_cli_is(arg, "--issued-at")) {
            issued_at_text = nl_cli_value(argc, argv, &i, "--issued-at");
        } else if (nl_cli_is(arg, "--not-before")) {
            not_before_text = nl_cli_value(argc, argv, &i, "--not-before");
        } else if (nl_cli_is(arg, "--expires")) {
            expires_text = nl_cli_value(argc, argv, &i, "--expires");
        } else if (nl_cli_is(arg, "--expires-at")) {
            expires_at_text = nl_cli_value(argc, argv, &i, "--expires-at");
        } else if (nl_cli_is(arg, "--expires-in-days")) {
            int64_t v = 0;
            const char *s = nl_cli_value(argc, argv, &i, "--expires-in-days");
            if (s == NULL || !nl_cli_parse_int64(s, &v) || v < 0) {
                nl_cli_error("--expires-in-days must be a non-negative integer");
                return 1;
            }
            expires_in_days = v;
        } else if (nl_cli_is(arg, "--grace-days")) {
            const char *s = nl_cli_value(argc, argv, &i, "--grace-days");
            if (s == NULL || !nl_cli_parse_u32(s, &grace_days)) {
                nl_cli_error("--grace-days must be a non-negative integer");
                return 1;
            }
        } else if (nl_cli_is(arg, "--max-version")) {
            const char *s = nl_cli_value(argc, argv, &i, "--max-version");
            if (s == NULL || !nl_cli_parse_u32(s, &max_version)) {
                nl_cli_error("--max-version must be a non-negative integer");
                return 1;
            }
        } else if (nl_cli_is(arg, "--serial")) {
            const char *s = nl_cli_value(argc, argv, &i, "--serial");
            if (s == NULL || !nl_cli_parse_u32(s, &serial)) {
                nl_cli_error("--serial must be a non-negative integer");
                return 1;
            }
        } else if (nl_cli_is(arg, "--feature")) {
            const char *s = nl_cli_value(argc, argv, &i, "--feature");
            if (s == NULL || !add_features(&features, s)) {
                nl_cli_error("too many or invalid features");
                return 1;
            }
        } else if (nl_cli_is(arg, "--features")) {
            const char *s = nl_cli_value(argc, argv, &i, "--features");
            if (s == NULL || !add_features(&features, s)) {
                nl_cli_error("too many or invalid features");
                return 1;
            }
        } else if (nl_cli_is(arg, "--policy")) {
            const char *s = nl_cli_value(argc, argv, &i, "--policy");
            if (s == NULL || !parse_policy(s, &policy)) {
                nl_cli_error("--policy must be strict, any or n-of-m");
                return 1;
            }
        } else if (nl_cli_is(arg, "--required")) {
            const char *s = nl_cli_value(argc, argv, &i, "--required");
            if (s == NULL || !nl_cli_parse_u32(s, &required)) {
                nl_cli_error("--required must be a non-negative integer");
                return 1;
            }
        } else if (strcmp(arg, "--strong-required") == 0) {
            strong_required = 1;
        } else if (nl_cli_is(arg, "--out")) {
            out_path = nl_cli_value(argc, argv, &i, "--out");
        } else {
            nl_cli_error("unknown option: %s", arg);
            return 1;
        }
    }
    if (keypair_path == NULL) {
        nl_cli_error("issue requires --keypair");
        return 1;
    }
    if (request_path == NULL && request_text == NULL) {
        nl_cli_error("issue requires --request or --request-text");
        return 1;
    }
    if (password_stdin && password != NULL) {
        nl_cli_error("use only one of --password and --password-stdin");
        return 1;
    }
    if (perpetual && (expires_text != NULL || expires_at_text != NULL ||
                      expires_in_days != 0)) {
        nl_cli_error("--perpetual conflicts with an expiry option");
        return 1;
    }
    if (expires_text != NULL && expires_at_text != NULL) {
        nl_cli_error("use only one of --expires and --expires-at");
        return 1;
    }
    if ((expires_text != NULL || expires_at_text != NULL) &&
        expires_in_days != 0) {
        nl_cli_error("use only one expiry form");
        return 1;
    }

    st = nl_init();
    if (st != NL_OK) {
        nl_cli_print_status("nl_init", st);
        return 2;
    }
    if (password_stdin && !read_password_stdin(password_buf,
                                               sizeof(password_buf))) {
        return 1;
    }
    st = nl_keypair_load(&keypair, keypair_path,
                         password_stdin
                             ? (password_buf[0] != '\0' ? password_buf : NULL)
                             : (password != NULL && password[0] != '\0'
                                    ? password
                                    : NULL));
    nl_secure_zero(password_buf, sizeof(password_buf));
    if (st != NL_OK) {
        nl_cli_print_status("load keypair", st);
        return 2;
    }
    nl_cli_info(cli, "loaded keypair kid=%u from %s", (unsigned)keypair.kid,
                keypair_path);

    if (request_path != NULL) {
        st = nl_node_request_from_file(request_path, &request);
        nl_cli_info(cli, "read node request from %s", request_path);
    } else {
        st = nl_node_request_from_text(request_text, &request);
    }
    if (st != NL_OK) {
        nl_cli_print_status("parse node request", st);
        nl_keypair_free(&keypair);
        return 2;
    }
    nl_cli_info(cli, "request %s: product=%s parts=%u vm=%s", request.request_id,
                request.product_id[0] != '\0' ? request.product_id
                                              : "(none)",
                (unsigned)request.part_count,
                request.is_virtual_machine ? "yes" : "no");

    if (issued_at_text != NULL) {
        if (parse_when(issued_at_text, &issued_at) != NL_OK) {
            nl_cli_error("invalid --issued-at");
            nl_keypair_free(&keypair);
            return 1;
        }
    } else {
        issued_at = nl_platform_time_unix();
    }
    if (not_before_text != NULL) {
        if (parse_when(not_before_text, &not_before) != NL_OK) {
            nl_cli_error("invalid --not-before");
            nl_keypair_free(&keypair);
            return 1;
        }
    }
    if (expires_text != NULL) {
        if (parse_when(expires_text, &expires_at) != NL_OK) {
            nl_cli_error("invalid --expires");
            nl_keypair_free(&keypair);
            return 1;
        }
    } else if (expires_at_text != NULL) {
        if (parse_when(expires_at_text, &expires_at) != NL_OK) {
            nl_cli_error("invalid --expires-at");
            nl_keypair_free(&keypair);
            return 1;
        }
    } else if (expires_in_days > 0) {
        expires_at = issued_at + expires_in_days * 86400;
    }
    if (!perpetual && expires_at == 0 && expires_in_days == 0) {
        nl_cli_warn(cli, "no expiry given; issuing a perpetual license");
    }

    terms.license_id = license_id;
    terms.product_id =
        product != NULL && product[0] != '\0'
            ? product
            : (request.product_id[0] != '\0' ? request.product_id : NULL);
    terms.issued_at = issued_at;
    terms.not_before = not_before;
    terms.expires_at = perpetual ? 0 : expires_at;
    terms.grace_days = grace_days;
    terms.max_version = max_version;
    terms.serial = serial;
    terms.features = features.count != 0 ? features.names : NULL;
    terms.feature_count = features.count;
    terms.policy = policy;
    terms.required_parts = required;
    terms.strong_required = strong_required;

    /* "any" matches when a single component matches, and the weak cpu_id is
     * easy to clone. Require an explicit acknowledgement from the operator. */
    if (policy == NL_FP_POLICY_ANY && !strong_required && !cli->quiet) {
        fprintf(stderr,
                "warning: --policy any without --strong-required accepts a "
                "license on one weak component\n");
    }

    if (cli->verbose && !cli->quiet) {
        nl_issue_terms show = terms;
        show.product_id = terms.product_id == NULL ? "(none)" : terms.product_id;
        print_terms(&show);
    }

    if (binary) {
        st = nl_issue(&keypair, &request, &terms, &blob, &blob_len);
        if (st == NL_OK) {
            if (out_path != NULL) {
                if (!write_bytes(out_path, blob, blob_len)) {
                    nl_cli_error("could not write %s", out_path);
                    st = NL_E_IO;
                }
            } else if (blob_len != 0 &&
                       fwrite(blob, 1, blob_len, stdout) != blob_len) {
                st = NL_E_IO;
            }
            nl_secure_zero(blob, blob_len);
            nl_free(blob);
        }
    } else {
        st = nl_issue_to_text(&keypair, &request, &terms, text, sizeof(text),
                              &text_len);
        if (st == NL_OK) {
            if (out_path != NULL) {
                if (!write_text(out_path, text)) {
                    nl_cli_error("could not write %s", out_path);
                    st = NL_E_IO;
                }
            } else {
                printf("%s\n", text);
            }
            nl_cli_info(cli, "license text is %u bytes", (unsigned)text_len);
        }
    }
    if (st != NL_OK) {
        nl_cli_print_status("issue", st);
        nl_keypair_free(&keypair);
        return 2;
    }
    if (out_path != NULL) {
        nl_cli_info(cli, "wrote %s (%s)", out_path,
                    binary ? "binary" : "text");
    }
    nl_keypair_free(&keypair);
    return 0;
}

static int cmd_crl(int argc, char **argv, nl_cli *cli) {
    const char *keypair_path = NULL;
    const char *password = NULL;
    char password_buf[NL_CLI_PASSWORD_CAP] = {0};
    int password_stdin = 0;
    const char *out_path = NULL;
    const char *issued_at_text = NULL;
    const char *expires_text = NULL;
    const char *ids[256];
    size_t id_count = 0;
    int64_t issued_at = 0;
    int64_t expires_at = 0;
    nl_keypair keypair;
    char text[262144];
    size_t text_len = 0;
    nl_status st;
    int i;

    memset(&keypair, 0, sizeof(keypair));
    for (i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cli->verbose = 1;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cli->quiet = 1;
        } else if (nl_cli_is(arg, "--keypair")) {
            keypair_path = nl_cli_value(argc, argv, &i, "--keypair");
        } else if (nl_cli_is(arg, "--password")) {
            password = nl_cli_value(argc, argv, &i, "--password");
        } else if (strcmp(arg, "--password-stdin") == 0) {
            password_stdin = 1;
        } else if (nl_cli_is(arg, "--license-id")) {
            if (id_count >= sizeof(ids) / sizeof(ids[0])) {
                nl_cli_error("too many --license-id values");
                return 1;
            }
            ids[id_count] = nl_cli_value(argc, argv, &i, "--license-id");
            if (ids[id_count] == NULL) {
                return 1;
            }
            id_count++;
        } else if (nl_cli_is(arg, "--issued-at")) {
            issued_at_text = nl_cli_value(argc, argv, &i, "--issued-at");
        } else if (nl_cli_is(arg, "--crl-expires")) {
            expires_text = nl_cli_value(argc, argv, &i, "--crl-expires");
        } else if (nl_cli_is(arg, "--out")) {
            out_path = nl_cli_value(argc, argv, &i, "--out");
        } else {
            nl_cli_error("unknown option: %s", arg);
            return 1;
        }
    }
    if (keypair_path == NULL) {
        nl_cli_error("crl requires --keypair");
        return 1;
    }
    if (id_count == 0) {
        nl_cli_error("crl requires at least one --license-id");
        return 1;
    }
    if (password_stdin && password != NULL) {
        nl_cli_error("use only one of --password and --password-stdin");
        return 1;
    }
    if (issued_at_text != NULL &&
        parse_when(issued_at_text, &issued_at) != NL_OK) {
        nl_cli_error("invalid --issued-at");
        return 1;
    }
    if (expires_text != NULL && parse_when(expires_text, &expires_at) != NL_OK) {
        nl_cli_error("invalid --crl-expires");
        return 1;
    }

    st = nl_init();
    if (st != NL_OK) {
        nl_cli_print_status("nl_init", st);
        return 2;
    }
    if (password_stdin && !read_password_stdin(password_buf,
                                               sizeof(password_buf))) {
        return 1;
    }
    st = nl_keypair_load(&keypair, keypair_path,
                         password_stdin
                             ? (password_buf[0] != '\0' ? password_buf : NULL)
                             : (password != NULL && password[0] != '\0'
                                    ? password
                                    : NULL));
    nl_secure_zero(password_buf, sizeof(password_buf));
    if (st != NL_OK) {
        nl_cli_print_status("load keypair", st);
        return 2;
    }
    nl_cli_info(cli, "loaded keypair kid=%u", (unsigned)keypair.kid);
    {
        size_t k;
        for (k = 0; k < id_count; ++k) {
            nl_cli_info(cli, "revoking %s", ids[k]);
        }
    }
    st = nl_crl_issue(&keypair, ids, id_count, issued_at, expires_at, text,
                      sizeof(text), &text_len);
    nl_keypair_free(&keypair);
    if (st != NL_OK) {
        nl_cli_print_status("issue CRL", st);
        return 2;
    }
    if (out_path != NULL) {
        if (!write_text(out_path, text)) {
            nl_cli_error("could not write %s", out_path);
            return 2;
        }
        nl_cli_info(cli, "wrote %s (%u bytes, %u entries)", out_path,
                    (unsigned)text_len, (unsigned)id_count);
    } else {
        printf("%s\n", text);
    }
    return 0;
}

int main(int argc, char **argv) {
    nl_cli cli = {0, 0};

    if (argc < 2) {
        usage();
        return 1;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        usage();
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0) {
        nl_cli_print_usage_version("issue");
        return 0;
    }
    if (strcmp(argv[1], "keygen") == 0) {
        return cmd_keygen(argc, argv, &cli);
    }
    if (strcmp(argv[1], "issue") == 0) {
        return cmd_issue(argc, argv, &cli);
    }
    if (strcmp(argv[1], "crl") == 0) {
        return cmd_crl(argc, argv, &cli);
    }
    nl_cli_error("unknown command: %s", argv[1]);
    usage();
    return 1;
}
