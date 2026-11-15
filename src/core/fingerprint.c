/*
 * NodeLock - machine fingerprint and matching.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <stdio.h>
#include <string.h>

static nl_status nl_machine_add_part(nl_machine *machine, const char *name,
                                     const char *value, int strong) {
    nl_machine_part *part;
    size_t len;
    if (machine->part_count >= NL_MAX_MACHINE_PARTS) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (name == NULL || value == NULL || value[0] == '\0') {
        return NL_E_INVALID_ARGUMENT;
    }
    len = strlen(value);
    if (len >= NL_MAX_PART_VALUE) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    part = &machine->parts[machine->part_count];
    memset(part, 0, sizeof(*part));
    nl_str_copy(part->name, sizeof(part->name), name);
    memcpy(part->value, value, len + 1u);
    part->present = 1;
    part->strong = strong;
    machine->part_count++;
    return NL_OK;
}

nl_status nl_machine_collect(nl_machine *out, uint32_t flags) {
    nl_status st;
    int tpm_on;

    if (out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (nl_crypto_init() != 0) {
        return NL_E_CRYPTO;
    }
    if ((flags & NL_MACHINE_FLAG_SKIP_TPM) == 0u) {
        st = nl_platform_tpm_require();
        if (st != NL_OK) {
            return st;
        }
    }
    st = nl_platform_collect_parts(out, flags);
    if (st != NL_OK) {
        return st;
    }

    /* Drop weak components when the caller asked for a strong-only
     * fingerprint.  Compacting in place keeps the remaining order stable. */
    if ((flags & NL_MACHINE_FLAG_SKIP_WEAK) != 0u) {
        size_t src;
        size_t dst = 0;
        for (src = 0; src < out->part_count; ++src) {
            if (out->parts[src].strong) {
                out->parts[dst++] = out->parts[src];
            }
        }
        out->part_count = dst;
    }

    tpm_on = (flags & NL_MACHINE_FLAG_SKIP_TPM) == 0u;
    if (tpm_on) {
        out->tpm_available = nl_platform_tpm_available();
        if (out->tpm_available) {
            uint8_t ek[NL_HASH_BYTES];
            char hex[NL_HASH_BYTES * 2u + 1u];
            if (nl_platform_tpm_ek_hash(ek) == NL_OK &&
                nl_hex_encode(ek, sizeof(ek), hex, sizeof(hex), NULL) ==
                    NL_OK) {
                (void)nl_machine_add_part(out, "tpm_ek", hex, 1);
                (void)nl_platform_tpm_kind(out->tpm_kind,
                                           sizeof(out->tpm_kind));
            }
        }
    }
    return NL_OK;
}

nl_status nl_machine_part_hash(const nl_machine *machine, size_t part_index,
                               const uint8_t salt[NL_SALT_BYTES],
                               uint8_t out[NL_HASH_BYTES]) {
    uint8_t buf[NL_MAX_NAME + 1u + NL_MAX_PART_VALUE];
    const nl_machine_part *part;
    size_t name_len;
    size_t value_len;

    if (machine == NULL || salt == NULL || out == NULL ||
        part_index >= machine->part_count) {
        return NL_E_INVALID_ARGUMENT;
    }
    part = &machine->parts[part_index];
    if (!part->present || part->name[0] == '\0' || part->value[0] == '\0') {
        return NL_E_NOT_FOUND;
    }
    name_len = strlen(part->name);
    value_len = strlen(part->value);
    if (name_len + 1u + value_len > sizeof(buf)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    memcpy(buf, part->name, name_len);
    buf[name_len] = 0u;
    memcpy(buf + name_len + 1u, part->value, value_len);
    nl_crypto_hash_keyed(out, salt, NL_SALT_BYTES, buf,
                         name_len + 1u + value_len);
    nl_crypto_zero(buf, sizeof(buf));
    return NL_OK;
}

nl_status nl_fingerprint_from_hashes(const uint8_t salt[NL_SALT_BYTES],
                                     const char *const *names,
                                     const uint8_t *const *hashes,
                                     size_t count,
                                     uint8_t out[NL_HASH_BYTES]) {
    uint8_t buf[NL_MAX_MACHINE_PARTS * (NL_MAX_NAME + NL_HASH_BYTES + 1u) +
                16u];
    size_t order[NL_MAX_MACHINE_PARTS];
    size_t i;
    size_t j;
    size_t pos = 0;
    static const char domain[] = "NL-FP-v1";

    if (salt == NULL || names == NULL || hashes == NULL || out == NULL ||
        count > NL_MAX_MACHINE_PARTS) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (count == 0) {
        return NL_E_NODE_MISMATCH;
    }
    for (i = 0; i < count; ++i) {
        order[i] = i;
    }
    for (i = 1; i < count; ++i) {
        size_t v = order[i];
        j = i;
        while (j > 0 && strcmp(names[order[j - 1]], names[v]) > 0) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = v;
    }
    memcpy(buf + pos, domain, sizeof(domain));
    pos += sizeof(domain);
    for (i = 0; i < count; ++i) {
        size_t name_len = strlen(names[order[i]]);
        size_t need = name_len + 1u + NL_HASH_BYTES;
        if (pos + need > sizeof(buf)) {
            nl_crypto_zero(buf, sizeof(buf));
            return NL_E_BUFFER_TOO_SMALL;
        }
        memcpy(buf + pos, names[order[i]], name_len);
        pos += name_len;
        buf[pos++] = 0u;
        memcpy(buf + pos, hashes[order[i]], NL_HASH_BYTES);
        pos += NL_HASH_BYTES;
    }
    nl_crypto_hash_keyed(out, salt, NL_SALT_BYTES, buf, pos);
    nl_crypto_zero(buf, sizeof(buf));
    return NL_OK;
}

nl_status nl_machine_fingerprint(const nl_machine *machine,
                                 const uint8_t salt[NL_SALT_BYTES],
                                 uint8_t out[NL_HASH_BYTES]) {
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    uint8_t storage[NL_MAX_MACHINE_PARTS][NL_HASH_BYTES];
    size_t count = 0;
    size_t i;

    if (machine == NULL || salt == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    for (i = 0; i < machine->part_count; ++i) {
        if (!machine->parts[i].present || machine->parts[i].value[0] == '\0') {
            continue;
        }
        if (nl_machine_part_hash(machine, i, salt, storage[count]) != NL_OK) {
            continue;
        }
        names[count] = machine->parts[i].name;
        hashes[count] = storage[count];
        count++;
    }
    if (count == 0) {
        return NL_E_NODE_MISMATCH;
    }
    return nl_fingerprint_from_hashes(salt, names, hashes, count, out);
}

void nl_machine_release(nl_machine *machine) {
    if (machine != NULL) {
        nl_crypto_zero(machine, sizeof(*machine));
    }
}

int nl_fp_match(const nl_license *license, const nl_machine *machine,
                uint32_t *matched_out, int *composite_out,
                uint32_t *matched_strong_out) {
    uint8_t composite[NL_HASH_BYTES];
    uint32_t matched = 0;
    uint32_t matched_strong = 0;
    size_t i;
    int composite_match = 0;

    if (matched_out != NULL) {
        *matched_out = 0;
    }
    if (composite_out != NULL) {
        *composite_out = 0;
    }
    if (matched_strong_out != NULL) {
        *matched_strong_out = 0;
    }
    if (license == NULL || machine == NULL || license->node.part_count == 0 ||
        machine->part_count == 0) {
        return 0;
    }

    if (nl_machine_fingerprint(machine, license->node.salt, composite) == NL_OK &&
        nl_crypto_equal(composite, license->node.fingerprint, NL_HASH_BYTES)) {
        composite_match = 1;
        matched = (uint32_t)license->node.part_count;
        for (i = 0; i < license->node.part_count; ++i) {
            if (license->node.parts[i].strong) {
                matched_strong++;
            }
        }
    } else {
        for (i = 0; i < license->node.part_count; ++i) {
            size_t j;
            for (j = 0; j < machine->part_count; ++j) {
                uint8_t h[NL_HASH_BYTES];
                if (strcmp(machine->parts[j].name, license->node.parts[i].name) !=
                    0) {
                    continue;
                }
                if (nl_machine_part_hash(machine, j, license->node.salt, h) ==
                        NL_OK &&
                    nl_crypto_equal(h, license->node.parts[i].hash,
                                    NL_HASH_BYTES)) {
                    matched++;
                    if (license->node.parts[i].strong) {
                        matched_strong++;
                    }
                }
                nl_crypto_zero(h, sizeof(h));
                break;
            }
        }
    }

    if (matched_out != NULL) {
        *matched_out = matched;
    }
    if (composite_out != NULL) {
        *composite_out = composite_match;
    }
    if (matched_strong_out != NULL) {
        *matched_strong_out = matched_strong;
    }

    /* A license flagged strong_required never passes on weak components
     * (for example a re-licensed cpu_id) alone. */
    if (license->node.strong_required && matched_strong == 0u) {
        return 0;
    }

    switch (license->node.policy) {
    case NL_FP_POLICY_STRICT:
        return matched == (uint32_t)license->node.part_count && matched > 0u;
    case NL_FP_POLICY_ANY:
        return matched >= 1u;
    case NL_FP_POLICY_N_OF_M: {
        uint32_t required = license->node.required_parts;
        if (required == 0u) {
            required = 1u;
        }
        return matched >= required;
    }
    default:
        return 0;
    }
}
