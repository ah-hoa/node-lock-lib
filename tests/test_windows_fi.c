/*
 * NodeLock - Windows platform and CNG/TPM fault-injection tests.
 *
 * The tests in this file drive the Windows-specific seams that cannot be
 * reached deterministically on a normal build: registry values, the SMBIOS
 * firmware table, Win32 file I/O failures, and the CNG platform crypto
 * provider.  Everything is a no-op unless the library is built with
 * -DNODELOCK_FAULT_INJECTION=ON on Windows.
 *
 * SPDX-License-Identifier: MIT
 */
#include "test.h"

#include "platform/fault_inject.h"
#include "platform/platform.h"
#include "crypto/crypto.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32) && defined(NODELOCK_FAULT_INJECTION)

#include <windows.h>
#include <wchar.h>

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/* Reset the fault rules but keep the TPM probe real.  TPM-required FI
 * builds default to the fake backend so ordinary tests can run; the
 * Windows CNG tests need the real probe/NCrypt mock instead. */
static void fi_reset_real_tpm(void) {
    nl_fi_reset();
    nl_fi_set_tpm_available(-1);
}

static void fi_save_env(const char *name, char *buf, size_t cap, int *have) {
    const char *value = getenv(name);
    *have = 0;
    if (value != NULL) {
        *have = 1;
        snprintf(buf, cap, "%s", value);
    }
}

static void fi_restore_env(const char *name, const char *buf, int have) {
    if (have) {
        _putenv_s(name, buf);
    } else {
        _putenv_s(name, "");
    }
}

static void fi_make_dir_path(char *out, size_t cap, const char *tag) {
    const char *base = getenv("TEMP");
    if (base == NULL || base[0] == '\0') {
        base = ".";
    }
    snprintf(out, cap, "%s\\nodelock-fi-%s-%lu", base, tag,
             (unsigned long)GetCurrentProcessId());
}

static void tbs_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void tbs_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

/* Build a TPM response envelope: tag | size | rc | body. */
static size_t tbs_resp(uint8_t *out, uint16_t tag, uint32_t rc,
                       const uint8_t *body, size_t body_len) {
    tbs_put16(out, tag);
    tbs_put32(out + 2u, (uint32_t)(10u + body_len));
    tbs_put32(out + 6u, rc);
    if (body_len != 0) {
        memcpy(out + 10u, body, body_len);
    }
    return 10u + body_len;
}

static void fi_remove_tree(const char *path, const char *app) {
    char child[MAX_PATH];
    if (app != NULL) {
        snprintf(child, sizeof(child), "%s\\NodeLock\\%s", path, app);
        RemoveDirectoryA(child);
    }
    snprintf(child, sizeof(child), "%s\\NodeLock", path);
    RemoveDirectoryA(child);
    RemoveDirectoryA(path);
}

/* Build an "NLS1" seal record: magic | SHA-256(payload) | payload. */
static size_t fi_seal_record(uint8_t *out, const uint8_t *payload, size_t len) {
    memcpy(out, "NLS1", 4u);
    nl_crypto_hash(out + 4u, payload, len);
    if (len != 0) {
        memcpy(out + 4u + NL_CRYPTO_HASH_BYTES, payload, len);
    }
    return 4u + NL_CRYPTO_HASH_BYTES + len;
}

/* Build a minimal SMBIOS table with a single type-1 structure whose UUID is
 * @p uuid.  @p formatted is the structure's formatted length, @p trailing is
 * the number of NUL bytes after it (2 = a proper empty string set). */
static size_t fi_smbios_blob(uint8_t *buf, size_t cap, const uint8_t uuid[16],
                             uint8_t formatted, size_t trailing,
                             DWORD length_override, int use_override) {
    size_t total;
    DWORD length;
    memset(buf, 0, cap);
    memcpy(buf, "RSMB", 4u);
    total = 8u + (size_t)formatted + trailing;
    if (total > cap) {
        total = cap;
    }
    length = use_override ? length_override : (DWORD)(total - 8u);
    memcpy(buf + 4u, &length, sizeof(length));
    buf[8] = 1u; /* type: system information */
    buf[9] = formatted;
    if (formatted >= 0x19u && total >= 8u + 0x19u) {
        memcpy(buf + 8u + 8u, uuid, 16u);
    }
    return total;
}

/* ------------------------------------------------------------------ */
/* Platform layer                                                     */
/* ------------------------------------------------------------------ */

void test_windows_fi_platform(void) {
    char saved_pd[600];
    char saved_la[600];
    int have_pd = 0;
    int have_la = 0;
    char fresh_pd[MAX_PATH];
    char fresh_la[MAX_PATH];
    char out[MAX_PATH];
    char big[400];
    char big_la[400];
    int64_t value = 0;
    int found = 0;
    uint8_t payload[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    uint8_t *data = NULL;
    size_t len = 0;
    char *path;

    fi_reset_real_tpm();
    fi_save_env("ProgramData", saved_pd, sizeof(saved_pd), &have_pd);
    fi_save_env("LOCALAPPDATA", saved_la, sizeof(saved_la), &have_la);
    fi_make_dir_path(fresh_pd, sizeof(fresh_pd), "pd");
    fi_make_dir_path(fresh_la, sizeof(fresh_la), "la");
    fi_remove_tree(fresh_pd, "fi-app");
    fi_remove_tree(fresh_la, "fi-app");
    CreateDirectoryA(fresh_pd, NULL);
    CreateDirectoryA(fresh_la, NULL);

    /* --- app directory selection ------------------------------------ */
    _putenv_s("ProgramData", "");
    _putenv_s("LOCALAPPDATA", "");
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)),
                 NL_E_NOT_FOUND);

    memset(big, 'x', sizeof(big) - 1u);
    big[sizeof(big) - 1u] = '\0';
    _putenv_s("ProgramData", big);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)),
                 NL_E_NOT_FOUND);

    /* An over-long LOCALAPPDATA is rejected as well. */
    memset(big_la, 'y', sizeof(big_la) - 1u);
    big_la[sizeof(big_la) - 1u] = '\0';
    _putenv_s("LOCALAPPDATA", big_la);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)),
                 NL_E_NOT_FOUND);
    _putenv_s("LOCALAPPDATA", "");

    /* ProgramData works: the app directory is created under it. */
    _putenv_s("ProgramData", fresh_pd);
    _putenv_s("LOCALAPPDATA", fresh_la);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    CHECK(strstr(out, "NodeLock\\fi-app") != NULL);

    /* Root mkdir fails, so the LOCALAPPDATA fallback is used. */
    nl_fi_fail(NL_FI_MKDIR, 0, 1);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    /* The application-level mkdir fails, again falling back. */
    nl_fi_fail_at(NL_FI_MKDIR, 0, 2);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    /* The root path snprintf reports truncation, then the fallback works. */
    nl_fi_fail(NL_FI_SNPRINTF_TRUNC, 0, 1);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    /* The application path snprintf reports truncation. */
    nl_fi_fail_at(NL_FI_SNPRINTF_TRUNC, 0, 2);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    /* An encoding error on either path falls back to the other base. */
    nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    nl_fi_fail_at(NL_FI_SNPRINTF, 0, 2);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)), NL_OK);
    fi_reset_real_tpm();

    /* Both bases fail to build: the second failure is returned. */
    nl_fi_fail(NL_FI_SNPRINTF_TRUNC, 0, 2);
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, sizeof(out)),
                 NL_E_BUFFER_TOO_SMALL);
    fi_reset_real_tpm();

    /* A destination smaller than the path is rejected. */
    CHECK_STATUS(nl_platform_app_dir("fi-app", out, 2),
                 NL_E_BUFFER_TOO_SMALL);
    fi_remove_tree(fresh_pd, "fi-app");
    fi_remove_tree(fresh_la, "fi-app");

    /* --- file I/O faults -------------------------------------------- */
    path = nl_test_temp_path("fi-win-io.bin");
    nl_test_remove(path);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_OK);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(payload));
    CHECK(data != NULL && memcmp(data, payload, sizeof(payload)) == 0);
    nl_free(data);
    data = NULL;

    nl_fi_fail(NL_FI_FSTAT, 0, 1);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
    fi_reset_real_tpm();

    /* A file larger than the 64 MiB cap is rejected before allocation. */
    {
        char big_path[MAX_PATH];
        HANDLE hb;
        LARGE_INTEGER huge;
        snprintf(big_path, sizeof(big_path), "%s.huge", path);
        DeleteFileA(big_path);
        hb = CreateFileA(big_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hb != INVALID_HANDLE_VALUE);
        huge.QuadPart = (LONGLONG)64 * 1024 * 1024 + 1;
        CHECK(SetFilePointerEx(hb, huge, NULL, FILE_BEGIN) != 0);
        CHECK(SetEndOfFile(hb) != 0);
        CloseHandle(hb);
        CHECK_STATUS(nl_platform_read_file(big_path, &data, &len),
                     NL_E_MALFORMED);
        DeleteFileA(big_path);
    }

    nl_fi_fail(NL_FI_WIN_READFILE, 0, 1);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_WIN_READFILE_SHORT, 0, 1);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_OPEN, 2, 1);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_NOT_FOUND);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_OPEN, 5, 1);
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_WIN_WRITEFILE, 0, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_WIN_WRITEFILE_SHORT, 0, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_WIN_FLUSH, 0, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_IO);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_SNPRINTF_TRUNC, 0, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_BUFFER_TOO_SMALL);
    fi_reset_real_tpm();

    nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
    CHECK_STATUS(nl_platform_write_file(path, payload, sizeof(payload)),
                 NL_E_BUFFER_TOO_SMALL);
    fi_reset_real_tpm();

    /* The real file still exists after all the failed writes. */
    CHECK_STATUS(nl_platform_read_file(path, &data, &len), NL_OK);
    CHECK_INT(len, sizeof(payload));
    nl_free(data);
    data = NULL;
    nl_test_remove(path);

    /* --- registry anchor -------------------------------------------- */
    {
        const char *app = "nl-fi-anchor";
        char long_app[80];

        nl_test_anchor_clear(app);
        CHECK_STATUS(nl_platform_anchor_write(app, "rec", 123), NL_OK);
        CHECK_STATUS(nl_platform_anchor_read(app, "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 123);
        nl_test_anchor_clear(app);

        /* Backslashes are sanitized when the registry key is built. */
        CHECK_STATUS(nl_platform_anchor_write("nl-fi\\anchor", "rec", 5),
                     NL_OK);
        CHECK_STATUS(
            nl_platform_anchor_read("nl-fi\\anchor", "rec", &value, &found),
            NL_OK);
        CHECK_INT(found, 1);
        CHECK_INT(value, 5);
        nl_test_anchor_clear("nl-fi_anchor");

        /* Empty and over-long application names are rejected. */
        CHECK_STATUS(nl_platform_anchor_write("", "rec", 1), NL_E_IO);
        CHECK_STATUS(nl_platform_anchor_read("", "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);

        memset(long_app, 'a', sizeof(long_app) - 1u);
        long_app[sizeof(long_app) - 1u] = '\0';
        CHECK_STATUS(nl_platform_anchor_write(long_app, "rec", 1), NL_E_IO);
        CHECK_STATUS(nl_platform_anchor_read(long_app, "rec", &value, &found),
                     NL_OK);
        CHECK_INT(found, 0);

        /* An encoding failure on the name and on the path both fail closed. */
        nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_platform_anchor_write(app, "rec", 1), NL_E_IO);
        fi_reset_real_tpm();

        nl_fi_fail_at(NL_FI_SNPRINTF, 0, 2);
        CHECK_STATUS(nl_platform_anchor_write(app, "rec", 1), NL_E_IO);
        fi_reset_real_tpm();
    }

    /* --- machine collection ----------------------------------------- */
    {
        nl_machine machine;
        uint8_t uuid[16];
        uint8_t blob[64];
        size_t blob_len;
        uint8_t tiny[4] = {0, 0, 0, 0};
        size_t i;

        memset(&machine, 0, sizeof(machine));
        fi_reset_real_tpm();
        nl_fi_win_reg_set("MachineGuid", "fi-guid");
        nl_fi_win_reg_set("ProcessorNameString", "  Intel   Core\t i7  ");
        nl_fi_win_reg_set("Identifier", "x86 Family");
        nl_fi_win_reg_set("0", "disk0");
        nl_fi_win_reg_set("SystemManufacturer", "Contoso");
        nl_fi_win_reg_set("SystemProductName", "DeskBox");
        nl_fi_set_cpu_hypervisor(0);
        nl_fi_win_firmware_set(tiny, sizeof(tiny));

        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);
        CHECK_INT(machine.is_virtual_machine, 0);
        CHECK(strcmp(machine.parts[0].name, "machine_guid") == 0);
        CHECK(strcmp(machine.parts[0].value, "fi-guid") == 0);
        CHECK_INT(machine.parts[0].strong, 1);
        CHECK(strcmp(machine.parts[1].name, "cpu_id") == 0);
        CHECK(strcmp(machine.parts[1].value,
                     "Intel Core i7 |x86 Family") == 0);
        CHECK_INT(machine.parts[1].strong, 0);

        /* A well-formed SMBIOS table contributes the system UUID. */
        for (i = 0; i < sizeof(uuid); ++i) {
            uuid[i] = (uint8_t)(i + 1u);
        }
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x19u, 2u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 3);
        CHECK(strcmp(machine.parts[1].name, "system_uuid") == 0);
        CHECK(strcmp(machine.parts[1].value,
                     "04030201-0605-0807-090A-0B0C0D0E0F10") == 0);
        CHECK_INT(machine.parts[1].strong, 1);

        /* An over-long length field is clamped to the real table size. */
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x19u, 2u, 0x1000u,
                                  1);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 3);

        /* All-zero and all-ones UUIDs are placeholders and are ignored. */
        memset(uuid, 0, sizeof(uuid));
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x19u, 2u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        memset(uuid, 0xFF, sizeof(uuid));
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x19u, 2u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        /* Malformed structures and a missing string terminator stop the walk. */
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 3u, 2u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        memset(uuid, 0, sizeof(uuid));
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x19u, 0u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        /* A formatted length that runs past the table stops the walk, and a
         * type-1 structure that is too short for a UUID is skipped. */
        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 0x20u, 2u, 6u, 1);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        blob_len = fi_smbios_blob(blob, sizeof(blob), uuid, 4u, 2u, 0u, 0);
        nl_fi_win_firmware_set(blob, blob_len);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);

        /* A short injected table is ignored, as is a failed firmware query. */
        nl_fi_win_firmware_set(tiny, sizeof(tiny));
        nl_fi_win_reg_set("MachineGuid", NULL);
        nl_fi_win_reg_set("ProcessorNameString", NULL);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        nl_fi_win_firmware_clear();
        nl_fi_fail(NL_FI_WIN_FIRMWARE, 0, 1);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        fi_reset_real_tpm();

        /* Virtual-machine heuristics from the disk and BIOS registry keys. */
        nl_fi_win_reg_set("MachineGuid", NULL);
        nl_fi_win_reg_set("ProcessorNameString", NULL);
        nl_fi_win_firmware_set(tiny, sizeof(tiny));
        nl_fi_set_cpu_hypervisor(0);
        nl_fi_win_reg_set("0", "VMware Virtual Disk");
        nl_fi_win_reg_set("SystemManufacturer", "Contoso");
        nl_fi_win_reg_set("SystemProductName", "DeskBox");
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        CHECK_INT(machine.is_virtual_machine, 1);

        nl_fi_win_reg_set("0", "disk0");
        nl_fi_win_reg_set("SystemManufacturer", "innotek GmbH");
        nl_fi_win_reg_set("SystemProductName", "VirtualBox");
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        CHECK_INT(machine.is_virtual_machine, 1);

        /* The CPUID hypervisor override is honored too. */
        nl_fi_win_reg_set("SystemManufacturer", "Contoso");
        nl_fi_win_reg_set("SystemProductName", "DeskBox");
        nl_fi_set_cpu_hypervisor(1);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        CHECK_INT(machine.is_virtual_machine, 1);
        nl_fi_set_cpu_hypervisor(0);
        CHECK_INT(nl_platform_cpu_hypervisor(), 0);

        /* An encoding failure in the CPU-id formatter drops that part. */
        nl_fi_win_reg_set("MachineGuid", "fi-guid");
        nl_fi_win_reg_set("ProcessorNameString", "cpu");
        nl_fi_win_reg_set("Identifier", "id");
        nl_fi_fail(NL_FI_SNPRINTF, 0, 1);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 1);
        fi_reset_real_tpm();

        /* Carriage returns and newlines are normalized like spaces. */
        nl_fi_win_reg_set("MachineGuid", "fi-guid");
        nl_fi_win_reg_set("ProcessorNameString", "cpu\rname\n");
        nl_fi_win_reg_set("Identifier", "id");
        nl_fi_win_firmware_set(tiny, sizeof(tiny));
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);
        CHECK(strcmp(machine.parts[1].value, "cpu name |id") == 0);

        /* Trailing whitespace from the identifier is trimmed. */
        nl_fi_win_reg_set("ProcessorNameString", "cpu");
        nl_fi_win_reg_set("Identifier", "id  ");
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_OK);
        CHECK_INT(machine.part_count, 2);
        CHECK(strcmp(machine.parts[1].value, "cpu|id") == 0);

        /* An empty registry value is not a usable machine part. */
        nl_fi_win_reg_set("MachineGuid", "");
        nl_fi_win_reg_set("ProcessorNameString", NULL);
        CHECK_STATUS(nl_platform_collect_parts(&machine, 0), NL_E_NOT_FOUND);
        fi_reset_real_tpm();

        /* The Windows firmware-injection setter rejects a NULL buffer. */
        nl_fi_win_firmware_set(NULL, 1u);
        nl_fi_win_firmware_set(NULL, 0u);
        nl_fi_win_firmware_clear();
    }

#if defined(NODELOCK_TPM)
    /* --- protection integration ------------------------------------- */
    /* The CNG/TPM backend only exists when NODELOCK_TPM is enabled; the
     * NODELOCK_TPM=OFF build falls back to DPAPI and never consults the
     * NCrypt mock, so this block is TPM-only. */
    {
        const wchar_t *kind = L"TPM-Version:2.0 -Level:0";
        uint8_t record[64];
        size_t record_len;
        uint8_t *protected_data = NULL;
        size_t protected_len = 0;
        uint8_t *back = NULL;
        size_t back_len = 0;

        fi_reset_real_tpm();
        nl_fi_win_ncrypt_mock(1);
        nl_fi_win_ncrypt_property_set(kind,
                                      wcslen(kind) * sizeof(wchar_t));
        record_len = fi_seal_record(record, payload, sizeof(payload));
        nl_fi_win_ncrypt_encrypt_set(record, record_len);
        nl_fi_win_ncrypt_decrypt_set(record, record_len);

        CHECK_STATUS(nl_platform_protect("fi-tpm", payload, sizeof(payload),
                                         &protected_data, &protected_len),
                     NL_OK);
        CHECK(protected_data != NULL && protected_data[0] == 1u);
        CHECK_STATUS(nl_platform_unprotect("fi-tpm", protected_data,
                                           protected_len, &back, &back_len),
                     NL_OK);
        CHECK_INT(back_len, sizeof(payload));
        CHECK(back != NULL && memcmp(back, payload, sizeof(payload)) == 0);
        nl_free(back);
        back = NULL;
        nl_free(protected_data);
        protected_data = NULL;

        /* A sealing failure fails closed instead of downgrading to DPAPI. */
        nl_fi_win_ncrypt_encrypt_clear();
        CHECK_STATUS(nl_platform_protect("fi-tpm", payload, sizeof(payload),
                                         &protected_data, &protected_len),
                     NL_E_TPM);
        CHECK(protected_data == NULL);

        /* A TPM-method record that cannot be unsealed fails closed. */
        {
            uint8_t tpm_record[2] = {1u, 0u};
            nl_fi_win_ncrypt_decrypt_clear();
            CHECK_STATUS(nl_platform_unprotect("fi-tpm", tpm_record,
                                               sizeof(tpm_record), &back,
                                               &back_len),
                         NL_E_TPM);
        }
        fi_reset_real_tpm();
    }
#endif /* NODELOCK_TPM */

    fi_restore_env("ProgramData", saved_pd, have_pd);
    fi_restore_env("LOCALAPPDATA", saved_la, have_la);
    fi_reset_real_tpm();
}

/* ------------------------------------------------------------------ */
/* CNG / TPM layer                                                    */
/* ------------------------------------------------------------------ */

void test_windows_fi_tpm(void) {
#if defined(NODELOCK_TPM)
    char kind[32];
    uint8_t payload[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t record[128];
    size_t record_len;
    size_t payload_len = 0;
    uint8_t hash[NL_CRYPTO_HASH_BYTES];
    uint8_t expect[NL_CRYPTO_HASH_BYTES];
    uint8_t ek_blob[64];
    uint8_t *out = NULL;
    size_t out_len = 0;
    wchar_t wide[8];
    const wchar_t *kind20 = L"TPM-Version:2.0 -Level:0";
    const wchar_t *kind12 = L"TPM-Version:1.2 -Level:0";
    const wchar_t *kind_other = L"TPM-Foo";
    size_t i;

    fi_reset_real_tpm();

    /* --- pure seal-header helper ------------------------------------ */
    record_len = fi_seal_record(record, payload, sizeof(payload));
    CHECK_INT(nl_fi_tpm_test_header_ok(NULL, record_len, &payload_len), 0);
    CHECK_INT(nl_fi_tpm_test_header_ok(record, 10u, &payload_len), 0);
    record[0] = 'X';
    CHECK_INT(nl_fi_tpm_test_header_ok(record, record_len, &payload_len), 0);
    memcpy(record, "NLS1", 4u);
    CHECK_INT(nl_fi_tpm_test_header_ok(record, record_len, &payload_len), 1);
    CHECK_INT(payload_len, sizeof(payload));
    record[4] ^= 0x01u;
    CHECK_INT(nl_fi_tpm_test_header_ok(record, record_len, &payload_len), 0);
    record[4] ^= 0x01u;

    /* --- narrow/wide helper ----------------------------------------- */
    nl_fi_tpm_test_wide(NULL, wide, 8u);
    CHECK(wide[0] == L'\0');
    nl_fi_tpm_test_wide("abc", NULL, 8u);
    nl_fi_tpm_test_wide("abc", wide, 0u);
    nl_fi_tpm_test_wide("abcdef", wide, 4u);
    CHECK(wide[0] == L'a' && wide[2] == L'c' && wide[3] == L'\0');
    nl_fi_tpm_test_wide("abc", wide, 8u);
    CHECK(wcscmp(wide, L"abc") == 0);
    nl_fi_tpm_test_wide("abcdef", wide, 2u);
    CHECK(wide[0] == L'a' && wide[1] == L'\0');

    /* --- TPM-kind property parsing ---------------------------------- */
    CHECK_INT(nl_fi_tpm_test_kind(NULL, 6u, kind, sizeof(kind)), NL_E_TPM);
    CHECK_INT(nl_fi_tpm_test_kind(record, 0u, kind, sizeof(kind)), NL_E_TPM);
    CHECK_INT(nl_fi_tpm_test_kind(kind20,
                                  wcslen(kind20) * sizeof(wchar_t), kind,
                                  sizeof(kind)),
              NL_OK);
    CHECK(strcmp(kind, "tpm2.0") == 0);
    CHECK_INT(nl_fi_tpm_test_kind(kind12,
                                  wcslen(kind12) * sizeof(wchar_t), kind,
                                  sizeof(kind)),
              NL_OK);
    CHECK(strcmp(kind, "tpm1.2") == 0);
    CHECK_INT(nl_fi_tpm_test_kind(kind_other,
                                  wcslen(kind_other) * sizeof(wchar_t), kind,
                                  sizeof(kind)),
              NL_OK);
    CHECK(strcmp(kind, "tpm") == 0);

    /* Each byte of the UTF-16 "TPM" prefix is required. */
    {
        uint8_t good[6] = {'T', 0, 'P', 0, 'M', 0};
        uint8_t variant[6];
        CHECK_INT(nl_fi_tpm_test_kind(good, sizeof(good), kind, sizeof(kind)),
                  NL_OK);
        CHECK(strcmp(kind, "tpm") == 0);
        CHECK_INT(nl_fi_tpm_test_kind(good, 5u, kind, sizeof(kind)), NL_OK);
        for (i = 0; i < sizeof(good); ++i) {
            memcpy(variant, good, sizeof(good));
            variant[i] ^= 0xFFu;
            CHECK_INT(nl_fi_tpm_test_kind(variant, sizeof(variant), kind,
                                          sizeof(kind)),
                      NL_OK);
            CHECK(strcmp(kind, "tpm") == 0);
        }
    }

    /* DWORD layouts and a too-short buffer. */
    {
        DWORD type2 = 2;
        DWORD type1 = 1;
        DWORD type3 = 3;
        uint8_t two[2] = {2, 0};
        CHECK_INT(nl_fi_tpm_test_kind(&type2, sizeof(type2), kind,
                                      sizeof(kind)),
                  NL_OK);
        CHECK(strcmp(kind, "tpm2.0") == 0);
        CHECK_INT(nl_fi_tpm_test_kind(&type1, sizeof(type1), kind,
                                      sizeof(kind)),
                  NL_OK);
        CHECK(strcmp(kind, "tpm1.2") == 0);
        CHECK_INT(nl_fi_tpm_test_kind(&type3, sizeof(type3), kind,
                                      sizeof(kind)),
                  NL_OK);
        CHECK(strcmp(kind, "tpm") == 0);
        CHECK_INT(nl_fi_tpm_test_kind(two, sizeof(two), kind, sizeof(kind)),
                  NL_E_TPM);
    }

    /* --- kind through the mocked CNG provider ----------------------- */
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_property_set(kind20, wcslen(kind20) * sizeof(wchar_t));
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_OK);
    CHECK(strcmp(kind, "tpm2.0") == 0);
    CHECK_STATUS(nl_platform_tpm_kind(kind, 1), NL_E_BUFFER_TOO_SMALL);

    {
        DWORD type1 = 1;
        DWORD type3 = 3;
        uint8_t two[2] = {2, 0};
        nl_fi_win_ncrypt_property_set(&type1, sizeof(type1));
        CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_OK);
        CHECK(strcmp(kind, "tpm1.2") == 0);
        nl_fi_win_ncrypt_property_set(&type3, sizeof(type3));
        CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_OK);
        CHECK(strcmp(kind, "tpm") == 0);
        nl_fi_win_ncrypt_property_set(two, sizeof(two));
        CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_E_TPM);
    }

    /* A zero-length property, a missing property, and a failed query. */
    nl_fi_win_ncrypt_property_set(kind20, 0u);
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_E_TPM);
    nl_fi_win_ncrypt_property_clear();
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_E_TPM);
    nl_fi_fail(NL_FI_WIN_NCRYPT_PROPERTY, 0, 1);
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_fail(NL_FI_WIN_NCRYPT_OPEN, 0, 1);
    CHECK_STATUS(nl_platform_tpm_kind(kind, sizeof(kind)), NL_E_TPM);
    fi_reset_real_tpm();

    /* --- availability ----------------------------------------------- */
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_property_set(kind20, wcslen(kind20) * sizeof(wchar_t));
    CHECK_INT(nl_platform_tpm_available(), 1);
    nl_fi_win_ncrypt_property_set(kind20, 0u);
    CHECK_INT(nl_platform_tpm_available(), 0);

    /* If only the platform-type query fails, the EK properties still detect
     * the TPM; a zero-sized EK answer does not. */
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_property_set(kind20, wcslen(kind20) * sizeof(wchar_t));
    nl_fi_fail(NL_FI_WIN_NCRYPT_PROPERTY, 0, 1);
    CHECK_INT(nl_platform_tpm_available(), 1);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_property_set(kind20, 0u);
    CHECK_INT(nl_platform_tpm_available(), 0);
    nl_fi_win_ncrypt_property_clear();
    CHECK_INT(nl_platform_tpm_available(), 0);
    nl_fi_fail(NL_FI_WIN_NCRYPT_OPEN, 0, 1);
    CHECK_INT(nl_platform_tpm_available(), 0);
    fi_reset_real_tpm();
    nl_fi_set_tpm_available(1);
    CHECK_INT(nl_platform_tpm_available(), 1);
    nl_fi_set_tpm_available(0);
    CHECK_INT(nl_platform_tpm_available(), 0);
    fi_reset_real_tpm();

    /* --- endorsement-key hash --------------------------------------- */
    nl_fi_win_ncrypt_mock(1);
    for (i = 0; i < sizeof(ek_blob); ++i) {
        ek_blob[i] = (uint8_t)(0xA0u + i);
    }
    nl_crypto_hash(expect, ek_blob, sizeof(ek_blob));
    nl_fi_win_ncrypt_property_set(ek_blob, sizeof(ek_blob));
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_OK);
    CHECK(memcmp(hash, expect, sizeof(hash)) == 0);
    nl_fi_win_ncrypt_property_set(ek_blob, 4u);
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_E_TPM);
    nl_fi_win_ncrypt_property_clear();
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_E_TPM);
    nl_fi_fail(NL_FI_WIN_NCRYPT_OPEN, 0, 1);
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_fail(NL_FI_WIN_NCRYPT_PROPERTY, 0, 1);
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_E_TPM);
    fi_reset_real_tpm();
    CHECK_STATUS(nl_platform_tpm_ek_hash(NULL), NL_E_INVALID_ARGUMENT);
    nl_fi_set_tpm_available(1);
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_OK);
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_platform_tpm_ek_hash(hash), NL_E_TPM);
    fi_reset_real_tpm();

    /* --- machine fingerprint with a failing EK hash ----------------- */
    {
        nl_machine machine;
        uint8_t tiny[4] = {0, 0, 0, 0};

        fi_reset_real_tpm();
        nl_fi_win_reg_set("MachineGuid", "fi-guid");
        nl_fi_win_reg_set("ProcessorNameString", NULL);
        nl_fi_win_reg_set("Identifier", NULL);
        nl_fi_win_firmware_set(tiny, sizeof(tiny));
        nl_fi_set_tpm_available(1);
        nl_fi_fail(NL_FI_TPM_EK, 0, 1);
        memset(&machine, 0, sizeof(machine));
        CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
        CHECK_INT(machine.tpm_available, 1);
        CHECK_INT(machine.part_count, 1);
        CHECK(strcmp(machine.parts[0].name, "machine_guid") == 0);
        nl_machine_release(&machine);

        /* Without the failure the EK component is present. */
        fi_reset_real_tpm();
        nl_fi_win_reg_set("MachineGuid", "fi-guid");
        nl_fi_win_reg_set("ProcessorNameString", NULL);
        nl_fi_win_reg_set("Identifier", NULL);
        nl_fi_win_firmware_set(tiny, sizeof(tiny));
        nl_fi_set_tpm_available(1);
        memset(&machine, 0, sizeof(machine));
        CHECK_STATUS(nl_machine_collect(&machine, 0), NL_OK);
        CHECK_INT(machine.tpm_available, 1);
        CHECK_INT(machine.part_count, 2);
        CHECK(strcmp(machine.parts[1].name, "tpm_ek") == 0);
        nl_machine_release(&machine);
        fi_reset_real_tpm();
    }

    /* --- sealing ---------------------------------------------------- */
    record_len = fi_seal_record(record, payload, sizeof(payload));
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_encrypt_set(record, record_len);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_OK);
    CHECK_INT(out_len, record_len);
    CHECK(out != NULL && memcmp(out, record, record_len) == 0);
    nl_free(out);
    out = NULL;

    /* The size query succeeds but the real encryption fails. */
    nl_fi_fail_at(NL_FI_WIN_NCRYPT_ENCRYPT, 0, 2);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_encrypt_set(record, record_len);

    nl_fi_fail(NL_FI_WIN_NCRYPT_ENCRYPT, 0, 1);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);

    /* Mock without an encryption blob reports the provider failure. */
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    nl_fi_fail(NL_FI_WIN_NCRYPT_KEY, 0, 1);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_fail(NL_FI_WIN_NCRYPT_OPEN, 0, 1);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);

    CHECK_STATUS(nl_platform_tpm_seal(NULL, NULL, 1, &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, 1, NULL, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, 1, &out, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, (size_t)0xFFFFFFFFu,
                                      &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    nl_fi_set_tpm_available(1);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_OK);
    nl_free(out);
    out = NULL;
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_platform_tpm_seal("fi-app", payload, sizeof(payload),
                                      &out, &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();

    /* --- unsealing -------------------------------------------------- */
    nl_fi_win_ncrypt_mock(1);
    nl_fi_win_ncrypt_decrypt_set(record, record_len);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_OK);
    CHECK_INT(out_len, sizeof(payload));
    CHECK(out != NULL && memcmp(out, payload, sizeof(payload)) == 0);
    nl_free(out);
    out = NULL;

    /* A short plaintext and a bad header are both rejected. */
    nl_fi_win_ncrypt_decrypt_set(record, 10u);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, 10u, &out, &out_len),
                 NL_E_TPM);
    memcpy(record, "XLS1", 4u);
    nl_fi_win_ncrypt_decrypt_set(record, record_len);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    memcpy(record, "NLS1", 4u);

    /* The size query succeeds but the real decryption fails. */
    nl_fi_win_ncrypt_decrypt_set(record, record_len);
    nl_fi_fail_at(NL_FI_WIN_NCRYPT_DECRYPT, 0, 2);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);

    nl_fi_fail(NL_FI_WIN_NCRYPT_DECRYPT, 0, 1);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);

    /* Mock without a decryption blob, and the key/open failures. */
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    nl_fi_fail(NL_FI_WIN_NCRYPT_KEY, 0, 1);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);
    nl_fi_fail(NL_FI_WIN_NCRYPT_OPEN, 0, 1);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
    nl_fi_win_ncrypt_mock(1);

    CHECK_STATUS(nl_platform_tpm_unseal(NULL, NULL, 1, &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, NULL,
                                        &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, 0u, &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, (size_t)0x100000000ULL,
                                        &out, &out_len),
                 NL_E_INVALID_ARGUMENT);
    {
        uint8_t fake_record[8u + sizeof(payload)];
        uint32_t inner = (uint32_t)sizeof(payload);
        memcpy(fake_record, "NLS1", 4u);
        memcpy(fake_record + 4u, &inner, sizeof(inner));
        memcpy(fake_record + 8u, payload, sizeof(payload));
        nl_fi_set_tpm_available(1);
        CHECK_STATUS(nl_platform_tpm_unseal("fi-app", fake_record,
                                            sizeof(fake_record), &out,
                                            &out_len),
                     NL_OK);
        CHECK_INT(out_len, sizeof(payload));
        nl_free(out);
        out = NULL;
    }
    nl_fi_set_tpm_available(0);
    CHECK_STATUS(nl_platform_tpm_unseal("fi-app", record, record_len, &out,
                                        &out_len),
                 NL_E_TPM);
    fi_reset_real_tpm();
#endif /* NODELOCK_TPM */
}

/* Drive the raw TPM 2.0 NV path through the TBS mock.  This exercises the
 * command builders and response validation that a real TPM would answer,
 * without needing one: the mock emulates one NV index per app. */
void test_windows_fi_tbs_nv(void) {
#if defined(NODELOCK_TPM)
    uint8_t data[NL_PLATFORM_NV_BLOB_SIZE];
    uint8_t out[NL_PLATFORM_NV_BLOB_SIZE];
    uint8_t raw[600];
    uint8_t body[600];
    size_t len = 0;
    size_t raw_len;
    int found = 0;
    size_t i;
    const char *app = "fi-tbs-nv";

    for (i = 0; i < sizeof(data); ++i) {
        data[i] = (uint8_t)(i * 7u + 3u);
    }

    nl_fi_reset();
    nl_fi_tbs_mock(1);

    /* Argument guards on the platform entry points. */
    CHECK_STATUS(nl_platform_nv_blob_read(NULL, out, sizeof(out), &len,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, NULL, sizeof(out), &len,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out,
                                          NL_PLATFORM_NV_BLOB_SIZE - 1u,
                                          &len, &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), NULL,
                                          &found),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, NULL),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(NULL, data, sizeof(data)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(app, NULL, sizeof(data)),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data,
                                           NL_PLATFORM_NV_BLOB_SIZE - 1u),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_platform_nv_blob_reset(NULL), NL_E_INVALID_ARGUMENT);

    /* Owner authorization is fed into the password session. */
    CHECK_STATUS(nl_fi_tbs_owner_auth_set(NULL, 1), NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tbs_owner_auth_set("owner", 64u + 1u),
                 NL_E_INVALID_ARGUMENT);
    CHECK_STATUS(nl_fi_tbs_owner_auth_set("owner", 5u), NL_OK);

    /* A missing index is a clean miss. */
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 0);
    CHECK_INT(len, 0);

    /* First write defines the index, then writes the blob. */
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 1);
    CHECK_INT(len, NL_PLATFORM_NV_BLOB_SIZE);
    CHECK(memcmp(out, data, sizeof(data)) == 0);

    /* A second write reuses the existing index. */
    data[0] ^= 0xFFu;
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_OK);
    CHECK_INT(found, 1);
    CHECK(memcmp(out, data, sizeof(data)) == 0);

    /* An index created with a different size is rejected, not truncated. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed("fi-tbs-small", data, 32u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read("fi-tbs-small", out, sizeof(out),
                                          &len, &found),
                 NL_E_TPM);
    CHECK_STATUS(nl_platform_nv_blob_write("fi-tbs-small", data, sizeof(data)),
                 NL_E_TPM);
    CHECK_STATUS(nl_platform_nv_blob_reset("fi-tbs-small"), NL_OK);

    /* TBS transport failures are reported as "no NV anchor". */
    nl_fi_tbs_mock(1);
    nl_fi_tbs_fail(1);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_fail(1);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_fail(1);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_UNSUPPORTED);

    /* Read-public error mapping. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK); /* AUTH_FAIL */
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    /* Every authorization error code maps to "no NV anchor". */
    {
        static const uint32_t auth_rcs[] = {0x8Eu, 0xA2u, 0x125u, 0x149u,
                                            0x85u};
        size_t k;
        for (k = 0; k < sizeof(auth_rcs) / sizeof(auth_rcs[0]); ++k) {
            nl_fi_tbs_mock(1);
            CHECK_STATUS(nl_fi_tbs_schedule_rc(auth_rcs[k]), NL_OK);
            CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len,
                                                  &found),
                         NL_E_UNSUPPORTED);
        }
    }
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_TPM);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0); /* 10 bytes: too short */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_fail(), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_TPM);

    /* Envelope validation: bad declared size, wrong tag, and a malformed
     * error tag all collapse to NL_TBS_BAD. */
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0);
    tbs_put32(raw + 2u, 8u); /* declared < header */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0);
    tbs_put32(raw + 2u, 4096u); /* declared > actual */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8002u, 0, NULL, 0); /* success, wrong tag */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x1234u, 0x101u, NULL, 0); /* bad error tag */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    /* An error response may still carry the sessions tag. */
    raw_len = tbs_resp(raw, 0x8002u, 0x101u, NULL, 0);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_TPM);

    /* Public-area parsing failures. */
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0); /* no public area */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    memset(body, 0, sizeof(body));
    tbs_put16(body, 10u); /* public area shorter than the fixed fields */
    raw_len = tbs_resp(raw, 0x8001u, 0, body, 12u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    memset(body, 0, sizeof(body));
    tbs_put16(body, 20u); /* public area runs past the response */
    raw_len = tbs_resp(raw, 0x8001u, 0, body, 14u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    memset(body, 0, sizeof(body));
    tbs_put16(body, 14u);
    tbs_put16(body + 12u, 5u); /* authPolicy runs past the public area */
    raw_len = tbs_resp(raw, 0x8001u, 0, body, 16u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);

    /* NV_Read response validation. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    raw_len = tbs_resp(raw, 0x8002u, 0, NULL, 0); /* no TPM2B */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    memset(body, 0, sizeof(body));
    tbs_put16(body, 10u); /* well-formed but shorter than the blob */
    raw_len = tbs_resp(raw, 0x8002u, 0, body, 12u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_TPM);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    memset(body, 0, sizeof(body));
    tbs_put16(body, 10u); /* claims more data than the response carries */
    raw_len = tbs_resp(raw, 0x8002u, 0, body, 4u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    memset(body, 0, sizeof(body));
    tbs_put16(body, (uint16_t)(NL_PLATFORM_NV_BLOB_SIZE + 1u)); /* too large */
    raw_len = tbs_resp(raw, 0x8002u, 0, body, 2u + NL_PLATFORM_NV_BLOB_SIZE + 1u);
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_read(app, out, sizeof(out), &len, &found),
                 NL_E_TPM);

    /* Read-public failure during a write is mapped before any define. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)), NL_E_TPM);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0); /* 10 bytes: NL_TBS_BAD */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);

    /* Define-space error mapping during a write. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x14Bu), NL_OK); /* NV_SPACE */
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    /* TPM_E_COMMAND_BLOCKED: NV provisioning blocked by policy.  The anchor
     * is optional, so this must not fail the surrounding check. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x80280400u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    /* A TBS error that is not a known "NV unavailable" code stays fatal. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x80284001u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_TPM);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_TPM);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_fail(), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);

    /* A define race (index already exists) still writes the blob. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Bu), NL_OK); /* read-public: missing */
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x14Cu), NL_OK); /* NV_DEFINED */
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)), NL_OK);

    /* NV_Write error mapping. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_TPM);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_fail(), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_write(app, data, sizeof(data)),
                 NL_E_UNSUPPORTED);

    /* NV_UndefineSpace error mapping and the already-gone case. */
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK); /* read-public auth */
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    raw_len = tbs_resp(raw, 0x8001u, 0, NULL, 0); /* 10 bytes: NL_TBS_BAD */
    CHECK_STATUS(nl_fi_tbs_schedule_raw(raw, raw_len), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Eu), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x101u), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_TPM);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_fail(), NL_OK);
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_E_UNSUPPORTED);
    nl_fi_tbs_mock(1);
    CHECK_STATUS(nl_fi_tbs_nv_seed(app, data, sizeof(data)), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_pass(), NL_OK);
    CHECK_STATUS(nl_fi_tbs_schedule_rc(0x8Bu), NL_OK); /* already gone */
    CHECK_STATUS(nl_platform_nv_blob_reset(app), NL_OK);

    nl_fi_reset();
#endif /* NODELOCK_TPM */
}

#else
/* The Windows fault-injection seams only exist in an FI-enabled Windows
 * build; keep the test registry linkable everywhere else. */
void test_windows_fi_platform(void) {}
void test_windows_fi_tpm(void) {}
void test_windows_fi_tbs_nv(void) {}
#endif /* _WIN32 && NODELOCK_FAULT_INJECTION */
