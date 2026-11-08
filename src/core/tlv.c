/*
 * NodeLock - canonical TLV encoding.
 *
 * Wire format: little-endian u16 tag, little-endian u16 length, value.
 * Fields are written in non-decreasing tag order.  Scalars are unique;
 * repeated tags are used for features, node parts and CRL entries.
 *
 * SPDX-License-Identifier: MIT
 */
#include "core/nodelock_internal.h"

#include <string.h>

uint16_t nl_read_u16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t nl_read_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

int64_t nl_read_i64le(const uint8_t *p) {
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return (int64_t)v;
}

void nl_write_u16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

void nl_write_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

void nl_write_i64le(uint8_t *p, int64_t v) {
    uint64_t u = (uint64_t)v;
    int i;
    for (i = 0; i < 8; ++i) {
        p[i] = (uint8_t)((u >> (8 * i)) & 0xFFu);
    }
}

void nl_tlv_writer_init(nl_tlv_writer *w, uint8_t *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->err = 0;
}

static void nl_tlv_writer_header(nl_tlv_writer *w, uint16_t tag, size_t len) {
    if (w->err) {
        return;
    }
    if (len > 0xFFFFu || w->len > w->cap || w->cap - w->len < 4u ||
        len > w->cap - w->len - 4u) {
        w->err = 1;
        return;
    }
    nl_write_u16le(w->buf + w->len, tag);
    nl_write_u16le(w->buf + w->len + 2u, (uint16_t)len);
    w->len += 4u;
}

void nl_tlv_writer_bytes(nl_tlv_writer *w, uint16_t tag,
                         const void *data, size_t len) {
    nl_tlv_writer_header(w, tag, len);
    if (w->err) {
        return;
    }
    if (len != 0) {
        memcpy(w->buf + w->len, data, len);
        w->len += len;
    }
}

void nl_tlv_writer_u8(nl_tlv_writer *w, uint16_t tag, uint8_t value) {
    nl_tlv_writer_bytes(w, tag, &value, 1u);
}

void nl_tlv_writer_u16(nl_tlv_writer *w, uint16_t tag, uint16_t value) {
    uint8_t tmp[2];
    nl_write_u16le(tmp, value);
    nl_tlv_writer_bytes(w, tag, tmp, sizeof(tmp));
}

void nl_tlv_writer_u32(nl_tlv_writer *w, uint16_t tag, uint32_t value) {
    uint8_t tmp[4];
    nl_write_u32le(tmp, value);
    nl_tlv_writer_bytes(w, tag, tmp, sizeof(tmp));
}

void nl_tlv_writer_i64(nl_tlv_writer *w, uint16_t tag, int64_t value) {
    uint8_t tmp[8];
    nl_write_i64le(tmp, value);
    nl_tlv_writer_bytes(w, tag, tmp, sizeof(tmp));
}

void nl_tlv_writer_str(nl_tlv_writer *w, uint16_t tag, const char *value) {
    nl_tlv_writer_bytes(w, tag, value, value == NULL ? 0u : strlen(value));
}

void nl_tlv_reader_init(nl_tlv_reader *r, const uint8_t *buf, size_t len) {
    r->buf = buf;
    r->len = len;
    r->off = 0;
    r->last_tag = 0;
    r->have_last = 0;
    r->err = 0;
}

int nl_tlv_reader_next(nl_tlv_reader *r, uint16_t *tag,
                       const uint8_t **value, size_t *value_len) {
    uint16_t t;
    uint16_t l;

    if (r->err) {
        return -1;
    }
    if (r->off == r->len) {
        return 0;
    }
    if (r->len - r->off < 4u) {
        r->err = 1;
        return -1;
    }
    t = nl_read_u16le(r->buf + r->off);
    l = nl_read_u16le(r->buf + r->off + 2u);
    if ((size_t)l > r->len - r->off - 4u) {
        r->err = 1;
        return -1;
    }
    if (r->have_last && t < r->last_tag) {
        r->err = 1;
        return -1;
    }
    r->last_tag = t;
    r->have_last = 1;
    if (tag != NULL) {
        *tag = t;
    }
    if (value != NULL) {
        *value = r->buf + r->off + 4u;
    }
    if (value_len != NULL) {
        *value_len = (size_t)l;
    }
    r->off += 4u + (size_t)l;
    return 1;
}
