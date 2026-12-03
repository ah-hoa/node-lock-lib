/*
 * NodeLock - local store and clock cache tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
static void store_env_begin(void) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    _putenv_s("ProgramData", base);
}
#else
static void store_env_begin(void) {
    const char *base = getenv("TMPDIR");
    if (base == NULL || base[0] == '\0') {
        base = "/tmp";
    }
    setenv("XDG_DATA_HOME", base, 1);
}
#endif

static void derive_clock_path(const char *license_path, char *out,
                              size_t out_cap) {
    const char *slash_fwd = strrchr(license_path, '/');
    const char *slash_back = strrchr(license_path, '\\');
    const char *slash = slash_fwd;
    size_t prefix;
    if (slash_back != NULL && (slash == NULL || slash_back > slash)) {
        slash = slash_back;
    }
    prefix = slash == NULL ? 0u : (size_t)(slash - license_path) + 1u;
    snprintf(out, out_cap, "%.*sclock.bin", (int)prefix, license_path);
}

void test_store_license(void) {
    nl_store *store = NULL;
    uint8_t *data = NULL;
    size_t len = 0;
    const uint8_t payload[] = "license-payload";
    const uint8_t other[] = "replacement";

    store_env_begin();
    CHECK_STATUS(nl_store_open(&store, "nl-store-lic-test"), NL_OK);
    CHECK(store != NULL);
    CHECK(nl_store_path(store) != NULL);
    CHECK(strstr(nl_store_path(store), "nl-store-lic-test") != NULL);
    CHECK(nl_store_path(NULL) == NULL);

    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_E_NOT_FOUND);
    CHECK(data == NULL);
    CHECK_INT(len, 0);

    CHECK_STATUS(nl_store_license_write(store, payload, sizeof(payload)), NL_OK);
    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(payload));
    CHECK(data != NULL && memcmp(data, payload, sizeof(payload)) == 0);
    nl_free(data);
    data = NULL;

    /* Rewriting replaces the contents atomically. */
    CHECK_STATUS(nl_store_license_write(store, other, sizeof(other)), NL_OK);
    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(other));
    CHECK(data != NULL && memcmp(data, other, sizeof(other)) == 0);
    nl_free(data);
    data = NULL;

    /* Empty files are legal. */
    CHECK_STATUS(nl_store_license_write(store, NULL, 0), NL_OK);
    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_OK);
    CHECK_INT(len, 0);
    nl_free(data);
    data = NULL;

    CHECK_STATUS(nl_store_license_clear(store), NL_OK);
    CHECK_STATUS(nl_store_license_read(store, &data, &len), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_store_license_clear(store), NL_OK);

    nl_store_close(store);
}

void test_store_clock(void) {
    nl_store *store = NULL;
    int64_t seen = -1;
    char clock_path[1200];
    uint8_t bad[16];

    store_env_begin();
    nl_test_anchor_clear("nl-store-clock-test");
    CHECK_STATUS(nl_store_open(&store, "nl-store-clock-test"), NL_OK);
    CHECK(store != NULL);

    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_NOT_FOUND);
    CHECK_INT(seen, 0);

    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 12345), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_OK);
    CHECK_INT(seen, 12345);

    /* Only the highest value is retained by the caller; the store simply
     * persists what it is given. */
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", 99999), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_OK);
    CHECK_INT(seen, 99999);

    /* A record for another license is not returned. */
    CHECK_STATUS(nl_store_clock_read(store, "lic-b", &seen), NL_E_NOT_FOUND);
    CHECK_INT(seen, 0);

    /* Invalid values and ids. */
    CHECK_STATUS(nl_store_clock_write(store, "lic-a", -1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_write(store, "", 1), NL_E_INVALID_ARGUMENT);
    {
        char id[NL_MAX_ID + 1];
        memset(id, 'x', sizeof(id) - 1u);
        id[sizeof(id) - 1u] = '\0';
        CHECK_STATUS(nl_store_clock_write(store, id, 1), NL_E_INVALID_ARGUMENT);
    }

    /* Corrupt clock files are reported as malformed rather than ignored.
     * The anchor from the writes above is removed first: a surviving anchor
     * would legitimately override the damaged primary record. */
    derive_clock_path(nl_store_path(store), clock_path, sizeof(clock_path));
    nl_test_anchor_clear("nl-store-clock-test");
    CHECK_STATUS(nl_platform_write_file(clock_path, (const uint8_t *)"junk", 4),
                 NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_MALFORMED);

    memcpy(bad, "NLP1", 4u);
    nl_write_u32le(bad + 4u, 1000u);
    CHECK_STATUS(nl_platform_write_file(clock_path, bad, 8u), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_MALFORMED);

    /* Unknown protection method. */
    memcpy(bad, "NLP1", 4u);
    nl_write_u32le(bad + 4u, 1u);
    bad[8] = 0x7Fu;
    CHECK_STATUS(nl_platform_write_file(clock_path, bad, 9u), NL_OK);
    CHECK(nl_store_clock_read(store, "lic-a", &seen) != NL_OK);

    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "lic-a", &seen), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);

    nl_store_close(store);
}

void test_store_errors(void) {
    nl_store *store = NULL;
    uint8_t *data = NULL;
    size_t len = 0;
    int64_t seen = 0;
    char long_name[80];

    store_env_begin();

    CHECK_STATUS(nl_store_open(NULL, "app"), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_open(&store, NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_open(&store, ""), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_open(&store, "bad/name"), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_open(&store, "bad name"), NL_E_INVALID_ARGUMENT);
    memset(long_name, 'a', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    CHECK_STATUS(nl_store_open(&store, long_name), NL_E_INVALID_ARGUMENT);
    CHECK(store == NULL);

    nl_store_close(NULL);
    CHECK_STATUS(nl_store_license_read(NULL, &data, &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_license_write(NULL, (const uint8_t *)"x", 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_license_clear(NULL), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read(NULL, "id", &seen),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_write(NULL, "id", 1), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_clear(NULL), NL_E_INVALID_ARGUMENT);

    CHECK_STATUS(nl_store_open(&store, "nl-store-err-test"), NL_OK);
    CHECK(store != NULL);
    if (store == NULL) {
        return;
    }

    CHECK_STATUS(nl_store_license_read(store, NULL, &len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_license_read(store, &data, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_license_write(store, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read(store, NULL, &seen),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read(store, "id", NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_write(store, NULL, 1),
                 NL_E_INVALID_ARGUMENT);

    nl_store_close(store);
}

/* Assemble a clock record without the public API so the decoder's internal
 * guards can be exercised one at a time. */
static size_t raw_clock_record(uint8_t *out, const char *magic, uint8_t version,
                               uint32_t id_len, const char *id,
                               size_t id_bytes, int64_t last_seen) {
    memcpy(out, magic, 4u);
    out[4] = version;
    nl_write_u32le(out + 5u, id_len);
    if (id_bytes != 0) {
        memcpy(out + 9u, id, id_bytes);
    }
    nl_write_i64le(out + 9u + id_bytes, last_seen);
    return 9u + id_bytes + 8u;
}

/* Wrap arbitrary plaintext in the on-disk NLP1 envelope using the platform
 * protector so the test works with DPAPI, TPM and the Linux passthrough. */
static void write_clock_record(const char *path, const char *app,
                               const uint8_t *plain, size_t len) {
    uint8_t *prot = NULL;
    size_t prot_len = 0;
    uint8_t *file;
    size_t file_len;
    nl_status st = nl_platform_protect(app, plain, len, &prot, &prot_len);

    CHECK_STATUS(st, NL_OK);
    if (st != NL_OK) {
        return;
    }
    file_len = 8u + prot_len;
    file = (uint8_t *)malloc(file_len);
    CHECK(file != NULL);
    if (file != NULL) {
        memcpy(file, "NLP1", 4u);
        nl_write_u32le(file + 4u, (uint32_t)prot_len);
        memcpy(file + 8u, prot, prot_len);
        CHECK_STATUS(nl_platform_write_file(path, file, file_len), NL_OK);
        free(file);
    }
    nl_free(prot);
}

void test_store_clock_malformed(void) {
    nl_store *store = NULL;
    int64_t seen = 0;
    char clock_path[1200];
    char id40[41];
    uint8_t rec[128];
    uint8_t bad[16];
    size_t n;
    const char *app = "nl-store-clock-mcdc";

    store_env_begin();
    nl_test_anchor_clear("nl-store-clock-mcdc");
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    if (store == NULL) {
        return;
    }
    derive_clock_path(nl_store_path(store), clock_path, sizeof(clock_path));
    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);

    /* Too short to hold even the fixed header. */
    write_clock_record(clock_path, app, (const uint8_t *)"abc", 3);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    /* Wrong magic and wrong format version. */
    n = raw_clock_record(rec, "XXXX", 1, 3, "abc", 3, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);
    n = raw_clock_record(rec, "NLCK", 2, 3, "abc", 3, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    /* Zero id length, oversized id length and a length mismatch. */
    n = raw_clock_record(rec, "NLCK", 1, 0, "", 0, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);
    memset(id40, 'a', 40u);
    id40[40] = '\0';
    n = raw_clock_record(rec, "NLCK", 1, NL_MAX_ID, id40, NL_MAX_ID, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, id40, &seen), NL_E_MALFORMED);
    n = raw_clock_record(rec, "NLCK", 1, 3, "ab", 2, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    /* A negative stored high-water mark is corrupt. */
    n = raw_clock_record(rec, "NLCK", 1, 3, "abc", 3, -1);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    /* A well-formed record for a different id is simply not found, both when
     * the lengths differ and when they match but the bytes do not. */
    n = raw_clock_record(rec, "NLCK", 1, 3, "abc", 3, 42);
    write_clock_record(clock_path, app, rec, n);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_OK);
    CHECK_INT(seen, 42);
    CHECK_STATUS(nl_store_clock_read(store, "abcd", &seen), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_store_clock_read(store, "abd", &seen), NL_E_NOT_FOUND);

    /* Wrapper level: a long enough file with the wrong magic. */
    memcpy(bad, "XXXX", 4u);
    nl_write_u32le(bad + 4u, 0u);
    CHECK_STATUS(nl_platform_write_file(clock_path, bad, 8u), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    /* Wrapper level: declared protected length does not match the file. */
    memcpy(bad, "NLP1", 4u);
    nl_write_u32le(bad + 4u, 5u);
    bad[8] = 0u;
    CHECK_STATUS(nl_platform_write_file(clock_path, bad, 9u), NL_OK);
    CHECK_STATUS(nl_store_clock_read(store, "abc", &seen), NL_E_MALFORMED);

    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
}

void test_store_anchor(void) {
    nl_store *store = NULL;
    int64_t seen = 0;
    int tampered = -1;
    char clock_path[1200];
    const char *app = "nl-store-anchor-test";

    store_env_begin();
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    if (store == NULL) {
        return;
    }
    derive_clock_path(nl_store_path(store), clock_path, sizeof(clock_path));

    /* Nothing anywhere: not found. */
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-x", &seen, &tampered),
                 NL_E_NOT_FOUND);
    CHECK_INT(tampered, 0);

    /* A normal write is not tampered. */
    CHECK_STATUS(nl_store_clock_write(store, "lic-x", 100), NL_OK);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-x", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 100);
    CHECK_INT(tampered, 0);

    /* An anchor above the primary record means the protected store was
     * rolled back: the anchor wins and the inconsistency is reported. */
    CHECK_STATUS(nl_platform_anchor_write(app, "lic-x", 200), NL_OK);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-x", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 200);
    CHECK_INT(tampered, 1);
    CHECK_STATUS(nl_store_clock_read(store, "lic-x", &seen), NL_OK);
    CHECK_INT(seen, 200);

    /* Damage to the primary record cannot lower the effective value while
     * the anchor survives. */
    CHECK_STATUS(nl_platform_write_file(clock_path, (const uint8_t *)"junk", 4),
                 NL_OK);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-x", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 200);
    CHECK_INT(tampered, 1);

    /* With no anchor either, the damaged record is an error. */
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_clock_read(store, "lic-x", &seen), NL_E_MALFORMED);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-x", &seen, &tampered),
                 NL_E_MALFORMED);

    /* A benign deletion (fresh install) falls back to the anchor silently. */
    nl_test_remove(clock_path);
    CHECK_STATUS(nl_platform_anchor_write(app, "lic-z", 50), NL_OK);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic-z", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 50);
    CHECK_INT(tampered, 0);

    /* Guards. */
    CHECK_STATUS(nl_store_clock_read_ex(NULL, "id", &seen, &tampered),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read_ex(store, NULL, &seen, &tampered),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read_ex(store, "id", NULL, &tampered),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_clock_read_ex(store, "id", &seen, NULL),
                 NL_E_NOT_FOUND);

    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_test_anchor_clear(app);
}

void test_store_crl_pin(void) {
    nl_store *store = NULL;
    int64_t value = 0;
    int found = -1;
    char crl_file[1200];
    const char *app = "nl-store-crl-pin";

    store_env_begin();
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    if (store == NULL) {
        return;
    }
    nl_test_store_file_path(app, "crl.bin", crl_file, sizeof(crl_file));
    nl_test_remove(crl_file);

    /* Nothing recorded yet. */
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_E_NOT_FOUND);
    CHECK_INT(found, 0);

    /* Guards. */
    CHECK_STATUS(nl_store_crl_pin_read(NULL, &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_crl_pin_read(store, NULL, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_crl_pin_write(NULL, 100u),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_crl_pin_write(store, 0), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_store_crl_pin_write(store, -1), NL_E_INVALID_ARGUMENT);

    /* A fresh pin round-trips and protects itself with an anchor. */
    CHECK_STATUS(nl_store_crl_pin_write(store, 1700000000), NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000000);

    /* An eight-byte record with the wrong magic is ignored; the anchor
     * still supplies the pin. */
    {
        uint8_t wrong[8];
        memcpy(wrong, "XXXXXXXX", 8u);
        CHECK_STATUS(nl_platform_write_file(crl_file, wrong, sizeof(wrong)),
                     NL_OK);
    }
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000000);

    /* A valid protected record below the anchor never lowers the pin. */
    {
        uint8_t low[8];
        nl_write_i64le(low, 100);
        write_clock_record(crl_file, app, low, sizeof(low));
    }
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000000);

    /* Damaging the protected record cannot lower the value: a real anchor
     * record survives and keeps the freshness floor. */
    CHECK_STATUS(nl_platform_write_file(crl_file, (const uint8_t *)"junk", 4),
                 NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000000);

    /* With the anchor gone as well the pin is a clean miss. */
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_E_NOT_FOUND);
    CHECK_INT(found, 0);

    /* An anchor-only pin (fresh store, wiped directory) still holds. */
    CHECK_STATUS(nl_platform_anchor_write(app, "_crl", 1698888888), NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1698888888);

    /* A readable but non-positive anchor is rejected as unusable. */
    CHECK_STATUS(nl_platform_anchor_write(app, "_crl", 0), NL_OK);
    CHECK_STATUS(nl_platform_write_file(crl_file, (const uint8_t *)"junk", 4),
                 NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_E_NOT_FOUND);
    CHECK_INT(found, 0);

    /* Rewriting the pin moves both sources up. */
    CHECK_STATUS(nl_store_crl_pin_write(store, 1700000001), NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000001);

    CHECK_STATUS(nl_store_clock_clear(store), NL_OK);
    nl_store_close(store);
    nl_test_anchor_clear(app);
    nl_test_remove(crl_file);
}

/* The TPM NV anchor keeps the clock and CRL high-water marks outside the
 * store directory *and* outside the registry/file anchor.  Without NV support
 * the same calls must remain a clean no-op. */
void test_store_nv_anchor(void) {
    nl_store *store = NULL;
    int64_t seen = 0;
    int64_t value = 0;
    int found = 0;
    int tampered = 0;
    char clock_path[1200];
    char crl_file[1200];
    const char *app = "nl-store-nv";

    store_env_begin();
    nl_test_anchor_clear(app);
    CHECK_STATUS(nl_store_open(&store, app), NL_OK);
    if (store == NULL) {
        return;
    }
    derive_clock_path(nl_store_path(store), clock_path, sizeof(clock_path));
    nl_test_store_file_path(app, "crl.bin", crl_file, sizeof(crl_file));
    nl_test_remove(clock_path);
    nl_test_remove(crl_file);

    /* Probe by actually writing a record: on some machines TBS/tpm2-tss can
     * read the public area of the (absent) index but lacks the owner
     * authorization needed to create one, so a plain read is not enough. */
    {
        nl_status probe = NL_E_UNSUPPORTED;
        if (nl_platform_nv_anchor_write(app, "probe", 1) == NL_OK) {
            probe = nl_platform_nv_anchor_read(app, "probe", &value, &found);
        }
        if (probe != NL_OK || found != 1 || value != 1) {
            /* TPM-off / no-NV-permission machine: local anchors still work. */
            CHECK_STATUS(nl_store_clock_write(store, "lic", 100), NL_OK);
            CHECK_STATUS(nl_store_clock_read(store, "lic", &seen), NL_OK);
            CHECK_INT(seen, 100);
            nl_test_anchor_clear(app);
            nl_test_remove(clock_path);
            nl_test_remove(crl_file);
            nl_store_close(store);
            return;
        }
        CHECK_STATUS(nl_platform_nv_anchor_reset(app), NL_OK);
    }

    /* Clock values are mirrored into NV. */
    CHECK_STATUS(nl_store_clock_write(store, "lic", 100), NL_OK);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, "lic", &value, &found),
                 NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 100);

    /* Deleting both local sources (clock file and registry/file anchor) does
     * not reset the high-water mark. */
    nl_test_remove(clock_path);
    nl_test_anchor_clear_local(app);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 100);
    CHECK_INT(tampered, 0);

    /* NV writes are monotonic: a lower clock write cannot lower the mark. */
    CHECK_STATUS(nl_store_clock_write(store, "lic", 50), NL_OK);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, "lic", &value, &found),
                 NL_OK);
    CHECK_INT(value, 100);
    CHECK_STATUS(nl_store_clock_read_ex(store, "lic", &seen, &tampered),
                 NL_OK);
    CHECK_INT(seen, 100);
    CHECK_INT(tampered, 1);

    /* The CRL freshness pin gets the same treatment. */
    CHECK_STATUS(nl_store_crl_pin_write(store, 1700000000), NL_OK);
    nl_test_remove(crl_file);
    nl_test_anchor_clear_local(app);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(value, 1700000000);

    CHECK_STATUS(nl_store_crl_pin_write(store, 1600000000), NL_OK);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found), NL_OK);
    CHECK_INT(value, 1700000000);

    /* Resetting the NV index (administrative wipe) removes the anchors. */
    CHECK_STATUS(nl_platform_nv_anchor_reset(app), NL_OK);
    nl_test_anchor_clear_local(app);
    nl_test_remove(clock_path);
    nl_test_remove(crl_file);
    CHECK_STATUS(nl_store_clock_read(store, "lic", &seen), NL_E_NOT_FOUND);
    CHECK_STATUS(nl_store_crl_pin_read(store, &value, &found),
                 NL_E_NOT_FOUND);

    /* Guard rails on the public platform entry points. */
    CHECK_STATUS(nl_platform_nv_anchor_read(NULL, "rec", &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, NULL, &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, "", &value, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, "rec", NULL, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_read(app, "rec", &value, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_write(NULL, "rec", 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_write(app, NULL, 1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_write(app, "rec", -1),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_reset(NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_anchor_reset("bad/name"),
                 NL_E_INVALID_ARGUMENT);

    nl_test_anchor_clear(app);
    nl_test_remove(clock_path);
    nl_test_remove(crl_file);
    nl_store_close(store);
}
