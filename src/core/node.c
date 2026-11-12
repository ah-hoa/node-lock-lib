/*
 * NodeLock - node request creation and parsing.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"
#include "platform/fault_inject.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void nl_binding_from_request(nl_node_binding *b,
                                    const nl_node_request *req) {
    memset(b, 0, sizeof(*b));
    memcpy(b->salt, req->salt, NL_SALT_BYTES);
    memcpy(b->fingerprint, req->fingerprint, NL_HASH_BYTES);
    b->policy = req->policy;
    b->required_parts = req->required_parts;
    b->is_virtual_machine = req->is_virtual_machine;
    b->part_count = req->part_count;
    memcpy(b->parts, req->parts,
           req->part_count * sizeof(req->parts[0]));
}

static void nl_request_from_binding(nl_node_request *req,
                                    const nl_node_binding *b) {
    memcpy(req->salt, b->salt, NL_SALT_BYTES);
    memcpy(req->fingerprint, b->fingerprint, NL_HASH_BYTES);
    req->policy = b->policy;
    req->required_parts = b->required_parts;
    req->is_virtual_machine = b->is_virtual_machine;
    req->part_count = b->part_count;
    memcpy(req->parts, b->parts, b->part_count * sizeof(b->parts[0]));
}

nl_status nl_node_binding_encode(const nl_node_binding *binding,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len) {
    nl_tlv_writer w;
    size_t i;

    if (binding == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (binding->part_count == 0 ||
        binding->part_count > NL_MAX_MACHINE_PARTS) {
        return NL_E_INVALID_ARGUMENT;
    }
    nl_tlv_writer_init(&w, out, out_cap);
    nl_tlv_writer_bytes(&w, NL_TAG_NODE_SALT, binding->salt, NL_SALT_BYTES);
    nl_tlv_writer_bytes(&w, NL_TAG_NODE_FP, binding->fingerprint,
                        NL_HASH_BYTES);
    nl_tlv_writer_u8(&w, NL_TAG_NODE_POLICY, (uint8_t)binding->policy);
    nl_tlv_writer_u32(&w, NL_TAG_NODE_REQUIRED, binding->required_parts);
    for (i = 0; i < binding->part_count; ++i) {
        uint8_t sub[256];
        nl_tlv_writer sw;
        nl_tlv_writer_init(&sw, sub, sizeof(sub));
        nl_tlv_writer_str(&sw, NL_TAG_PART_NAME, binding->parts[i].name);
        nl_tlv_writer_bytes(&sw, NL_TAG_PART_HASH, binding->parts[i].hash,
                            NL_HASH_BYTES);
        nl_tlv_writer_u8(&sw, NL_TAG_PART_STRONG,
                         (uint8_t)(binding->parts[i].strong != 0));
        if (sw.err) {
            return NL_E_MALFORMED;
        }
        nl_tlv_writer_bytes(&w, NL_TAG_NODE_PART, sub, sw.len);
    }
    nl_tlv_writer_u8(&w, NL_TAG_NODE_IS_VM,
                     (uint8_t)(binding->is_virtual_machine != 0));
    nl_tlv_writer_u8(&w, NL_TAG_NODE_STRONG_REQ,
                     (uint8_t)(binding->strong_required != 0));
    if (w.err) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    *out_len = w.len;
    return NL_OK;
}

static nl_status nl_node_part_decode(nl_license_part *part,
                                     const uint8_t *data, size_t len) {
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    int have_name = 0;
    int have_hash = 0;
    int have_strong = 0;

    memset(part, 0, sizeof(*part));
    nl_tlv_reader_init(&r, data, len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        switch (tag) {
        case NL_TAG_PART_NAME:
            if (vlen == 0 || vlen >= NL_MAX_NAME) {
                return NL_E_MALFORMED;
            }
            if (nl_tlv_copy_str(part->name, sizeof(part->name), val,
                                vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            have_name = 1;
            break;
        case NL_TAG_PART_HASH:
            if (vlen != NL_HASH_BYTES) {
                return NL_E_MALFORMED;
            }
            memcpy(part->hash, val, NL_HASH_BYTES);
            have_hash = 1;
            break;
        case NL_TAG_PART_STRONG:
            if (vlen != 1u) {
                return NL_E_MALFORMED;
            }
            part->strong = val[0] != 0;
            have_strong = 1;
            break;
        default:
            break;
        }
    }
    if (r.err || !have_name || !have_hash || !have_strong) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_node_binding_decode(nl_node_binding *binding,
                                 const uint8_t *data, size_t len) {
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    int have_salt = 0;
    int have_fp = 0;
    int have_policy = 0;
    int have_required = 0;
    int have_vm = 0;
    size_t i;

    if (binding == NULL || (data == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(binding, 0, sizeof(*binding));
    binding->policy = NL_FP_POLICY_N_OF_M;
    nl_tlv_reader_init(&r, data, len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        switch (tag) {
        case NL_TAG_NODE_SALT:
            if (vlen != NL_SALT_BYTES) {
                return NL_E_MALFORMED;
            }
            memcpy(binding->salt, val, NL_SALT_BYTES);
            have_salt = 1;
            break;
        case NL_TAG_NODE_FP:
            if (vlen != NL_HASH_BYTES) {
                return NL_E_MALFORMED;
            }
            memcpy(binding->fingerprint, val, NL_HASH_BYTES);
            have_fp = 1;
            break;
        case NL_TAG_NODE_POLICY:
            if (vlen != 1u || val[0] > (uint8_t)NL_FP_POLICY_N_OF_M) {
                return NL_E_MALFORMED;
            }
            binding->policy = (nl_fp_policy)val[0];
            have_policy = 1;
            break;
        case NL_TAG_NODE_REQUIRED:
            if (vlen != 4u) {
                return NL_E_MALFORMED;
            }
            binding->required_parts = nl_read_u32le(val);
            have_required = 1;
            break;
        case NL_TAG_NODE_PART:
            if (binding->part_count >= NL_MAX_MACHINE_PARTS) {
                return NL_E_MALFORMED;
            }
            if (nl_node_part_decode(&binding->parts[binding->part_count],
                                    val, vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            for (i = 0; i < binding->part_count; ++i) {
                if (strcmp(binding->parts[i].name,
                           binding->parts[binding->part_count].name) == 0) {
                    return NL_E_MALFORMED;
                }
            }
            binding->part_count++;
            break;
        case NL_TAG_NODE_IS_VM:
            if (vlen != 1u) {
                return NL_E_MALFORMED;
            }
            binding->is_virtual_machine = val[0] != 0;
            have_vm = 1;
            break;
        case NL_TAG_NODE_STRONG_REQ:
            if (vlen != 1u) {
                return NL_E_MALFORMED;
            }
            binding->strong_required = val[0] != 0;
            break;
        default:
            break;
        }
    }
    if (r.err || !have_salt || !have_fp || !have_policy ||
        !have_required || !have_vm) {
        return NL_E_MALFORMED;
    }
    if (binding->part_count == 0) {
        return NL_E_MALFORMED;
    }
    if (binding->policy == NL_FP_POLICY_N_OF_M) {
        if (binding->required_parts == 0 ||
            binding->required_parts > binding->part_count) {
            return NL_E_MALFORMED;
        }
    }
    return NL_OK;
}

nl_status nl_node_request_create(const nl_machine *machine,
                                 const uint8_t *salt,
                                 const char *product_id,
                                 nl_node_request *out) {
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    size_t count = 0;
    size_t i;
    nl_status st;

    if (machine == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->format_version = 1;
    st = nl_str_copy(out->product_id, sizeof(out->product_id),
                     product_id == NULL ? "" : product_id);
    if (st != NL_OK) {
        return st;
    }
    if (salt != NULL) {
        memcpy(out->salt, salt, NL_SALT_BYTES);
    } else if (nl_crypto_random(out->salt, NL_SALT_BYTES) != 0) {
        return NL_E_CRYPTO;
    }
    if (nl_generate_id(out->request_id, sizeof(out->request_id)) != NL_OK) {
        return NL_E_CRYPTO;
    }

    for (i = 0; i < machine->part_count && count < NL_MAX_MACHINE_PARTS;
         ++i) {
        if (!machine->parts[i].present || machine->parts[i].value[0] == '\0') {
            continue;
        }
        if (nl_machine_part_hash(machine, i, out->salt,
                                 out->parts[count].hash) != NL_OK) {
            continue;
        }
        st = nl_str_copy(out->parts[count].name,
                         sizeof(out->parts[count].name),
                         machine->parts[i].name);
        if (st != NL_OK) {
            continue;
        }
        out->parts[count].strong = machine->parts[i].strong;
        names[count] = out->parts[count].name;
        hashes[count] = out->parts[count].hash;
        count++;
    }
    out->part_count = count;
    if (count == 0) {
        return NL_E_NODE_MISMATCH;
    }
    out->is_virtual_machine = machine->is_virtual_machine;
    out->policy = NL_FP_POLICY_N_OF_M;
    out->required_parts = count >= 2u ? 2u : 1u;
    st = nl_fingerprint_from_hashes(out->salt, names, hashes, count,
                                    out->fingerprint);
    if (st != NL_OK) {
        return st;
    }
    return nl_node_request_validate(out);
}

nl_status nl_node_request_validate(const nl_node_request *req) {
    const char *names[NL_MAX_MACHINE_PARTS];
    const uint8_t *hashes[NL_MAX_MACHINE_PARTS];
    uint8_t fp[NL_HASH_BYTES];
    size_t i;
    size_t j;

    if (req == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (req->format_version != 1u || req->request_id[0] == '\0' ||
        req->part_count == 0 || req->part_count > NL_MAX_MACHINE_PARTS) {
        return NL_E_MALFORMED;
    }
    if (req->policy != NL_FP_POLICY_STRICT &&
        req->policy != NL_FP_POLICY_ANY &&
        req->policy != NL_FP_POLICY_N_OF_M) {
        return NL_E_MALFORMED;
    }
    if (req->policy == NL_FP_POLICY_N_OF_M &&
        (req->required_parts == 0 ||
         req->required_parts > req->part_count)) {
        return NL_E_MALFORMED;
    }
    for (i = 0; i < req->part_count; ++i) {
        if (req->parts[i].name[0] == '\0') {
            return NL_E_MALFORMED;
        }
        for (j = 0; j < i; ++j) {
            if (strcmp(req->parts[i].name, req->parts[j].name) == 0) {
                return NL_E_MALFORMED;
            }
        }
        names[i] = req->parts[i].name;
        hashes[i] = req->parts[i].hash;
    }
    if (nl_fingerprint_from_hashes(req->salt, names, hashes, req->part_count,
                                   fp) != NL_OK) {
        return NL_E_MALFORMED;
    }
    if (!nl_crypto_equal(fp, req->fingerprint, NL_HASH_BYTES)) {
        return NL_E_MALFORMED;
    }
    return NL_OK;
}

nl_status nl_node_request_encode(const nl_node_request *req,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len) {
    uint8_t node_buf[1024];
    size_t node_len = 0;
    nl_tlv_writer w;
    nl_node_binding binding;
    nl_status st;

    if (req == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_node_request_validate(req);
    if (st != NL_OK) {
        return st;
    }
    nl_binding_from_request(&binding, req);
    st = nl_node_binding_encode(&binding, node_buf, sizeof(node_buf),
                                &node_len);
    if (st != NL_OK) {
        return st;
    }
    nl_tlv_writer_init(&w, out, out_cap);
    nl_tlv_writer_u8(&w, NL_TAG_NODE_REQ_VERSION, req->format_version);
    nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_ID, req->request_id);
    nl_tlv_writer_str(&w, NL_TAG_NODE_REQ_PRODUCT, req->product_id);
    nl_tlv_writer_bytes(&w, NL_TAG_NODE_REQ_NODE, node_buf, node_len);
    if (w.err) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    *out_len = w.len;
    return NL_OK;
}

nl_status nl_node_request_parse_payload(nl_node_request *req,
                                        const uint8_t *payload, size_t len) {
    nl_tlv_reader r;
    uint16_t tag;
    const uint8_t *val;
    size_t vlen;
    nl_node_binding binding;
    int have_version = 0;
    int have_id = 0;
    int have_node = 0;
    nl_status st;

    if (req == NULL || (payload == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    memset(req, 0, sizeof(*req));
    nl_tlv_reader_init(&r, payload, len);
    while (nl_tlv_reader_next(&r, &tag, &val, &vlen) == 1) {
        switch (tag) {
        case NL_TAG_NODE_REQ_VERSION:
            if (vlen != 1u || val[0] != 1u) {
                return NL_E_MALFORMED;
            }
            req->format_version = val[0];
            have_version = 1;
            break;
        case NL_TAG_NODE_REQ_ID:
            if (vlen == 0 || nl_tlv_copy_str(req->request_id,
                                            sizeof(req->request_id), val,
                                            vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            have_id = 1;
            break;
        case NL_TAG_NODE_REQ_PRODUCT:
            if (nl_tlv_copy_str(req->product_id, sizeof(req->product_id),
                                val, vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            break;
        case NL_TAG_NODE_REQ_NODE:
            if (nl_node_binding_decode(&binding, val, vlen) != NL_OK) {
                return NL_E_MALFORMED;
            }
            have_node = 1;
            break;
        default:
            break;
        }
    }
    if (r.err || !have_version || !have_id || !have_node) {
        return NL_E_MALFORMED;
    }
    nl_request_from_binding(req, &binding);
    st = nl_node_request_validate(req);
    return st;
}

nl_status nl_node_request_to_text(const nl_node_request *req,
                                  char *out, size_t out_cap,
                                  size_t *out_len) {
    uint8_t payload[2048];
    size_t payload_len = 0;
    char b64[4096];
    size_t b64_len = 0;
    size_t text_len;
    int written;
    nl_status st;

    if (req == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_node_request_encode(req, payload, sizeof(payload), &payload_len);
    if (st != NL_OK) {
        return st;
    }
    st = nl_b64url_encode(payload, payload_len, b64, sizeof(b64), &b64_len);
    if (st != NL_OK) {
        return st;
    }
    text_len = strlen(NL_PREFIX_NODE) + 1u + b64_len;
    if (out_cap <= text_len) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    written = NL_SNPRINTF(out, out_cap, "%s.%s", NL_PREFIX_NODE, b64);
    if (written < 0 || (size_t)written >= out_cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    *out_len = (size_t)written;
    return NL_OK;
}

nl_status nl_node_request_from_text(const char *text, nl_node_request *out) {
    const char *dot;
    uint8_t payload[4096];
    size_t payload_len = 0;
    nl_status st;

    if (text == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (strncmp(text, NL_PREFIX_NODE ".",
                strlen(NL_PREFIX_NODE) + 1u) != 0) {
        return NL_E_MALFORMED;
    }
    dot = strchr(text, '.');
    if (dot == NULL) {
        return NL_E_MALFORMED;
    }
    st = nl_b64url_decode(dot + 1, strlen(dot + 1), payload, sizeof(payload),
                          &payload_len);
    if (st != NL_OK) {
        return st;
    }
    return nl_node_request_parse_payload(out, payload, payload_len);
}

nl_status nl_node_request_from_file(const char *path, nl_node_request *out) {
    uint8_t *data = NULL;
    size_t len = 0;
    nl_status st;
    char *text;

    if (path == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    st = nl_platform_read_file(path, &data, &len);
    if (st != NL_OK) {
        return st;
    }
    if (len >= NL_MAX_TEXT_BYTES) {
        nl_free(data);
        return NL_E_MALFORMED;
    }
    text = (char *)malloc(len + 1u);
    if (text == NULL) {
        nl_free(data);
        return NL_E_NO_MEMORY;
    }
    memcpy(text, data, len);
    text[len] = '\0';
    /* Trim trailing whitespace so files written with CRLF work. */
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == ' ' || text[len - 1] == '\t')) {
        text[--len] = '\0';
    }
    st = nl_node_request_from_text(text, out);
    nl_free(text);
    nl_free(data);
    return st;
}
