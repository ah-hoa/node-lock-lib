/*
 * NodeLock - platform abstraction.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef NODELOCK_PLATFORM_H
#define NODELOCK_PLATFORM_H

#include "nodelock/nodelock.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

nl_status nl_platform_init(void);
nl_status nl_platform_random(void *buf, size_t len);
int64_t nl_platform_time_unix(void);

/* Directory in which license/clock files live.  Created on demand. */
nl_status nl_platform_app_dir(const char *app_name, char *out, size_t out_cap);
nl_status nl_platform_read_file(const char *path, uint8_t **data, size_t *len);
nl_status nl_platform_write_file(const char *path, const uint8_t *data,
                                 size_t len);
nl_status nl_platform_delete_file(const char *path);

/* Machine-bound protection for small records (clock cache).
 * With NODELOCK_TPM the record must be TPM-sealed; protect/unprotect return
 * NL_E_TPM instead of falling back when the TPM is unavailable.
 * Without it, Windows uses DPAPI machine scope and Linux uses a plain copy
 * with 0600 permissions. */
nl_status nl_platform_protect(const char *app_name,
                              const uint8_t *data, size_t len,
                              uint8_t **out, size_t *out_len);
nl_status nl_platform_unprotect(const char *app_name,
                                const uint8_t *data, size_t len,
                                uint8_t **out, size_t *out_len);

/* Redundant monotonic anchor record kept *outside* the app directory so that
 * deleting the store does not reset the clock/CRL high-water marks.
 * Windows: HKCU\Software\NodeLock\Anchor\<app>, value <record>.
 * Linux:   $XDG_CONFIG_HOME/nodelock/<app>/anchor (fallback ~/.config),
 *          one "<record> <value>" line per record. */
nl_status nl_platform_anchor_write(const char *app_name,
                                   const char *record_name, int64_t value);
/* Returns NL_OK with found=1 when a value exists.  A record that does not
 * exist returns NL_OK with found=0 (the anchor is populated on first write
 * only).  A record that exists but cannot be decoded returns NL_E_MALFORMED,
 * and an I/O or path-construction failure returns NL_E_IO or
 * NL_E_BUFFER_TOO_SMALL.  Callers must treat only NL_OK as a valid read;
 * found is meaningful only when NL_OK is returned. */
nl_status nl_platform_anchor_read(const char *app_name,
                                  const char *record_name, int64_t *value,
                                  int *found);

/* TPM NVRAM anchor table.
 *
 * The file/registry anchor above survives deletion of the store directory but
 * is still local state: an administrator who removes both the protected record
 * and the anchor resets the clock.  In a NODELOCK_TPM build the same
 * high-water marks are also kept in a small app-scoped TPM NV index, which
 * makes deleting local state non-resetting.
 *
 * The index holds one compact table of SHA-256(record_name) -> int64 values.
 * Writes are monotonic: an existing record is only raised, never lowered.
 *
 * Returns NL_E_UNSUPPORTED when the build/runtime cannot provide NV anchors
 * (NODELOCK_TPM=OFF, no TPM, or no permission to create/read the index).  All
 * other errors must be treated as fail-closed by callers.  Reads use the same
 * convention as nl_platform_anchor_read(): NL_OK with *found == 0 when the
 * record (or the whole index) does not exist. */
nl_status nl_platform_nv_anchor_write(const char *app_name,
                                      const char *record_name, int64_t value);
nl_status nl_platform_nv_anchor_read(const char *app_name,
                                     const char *record_name, int64_t *value,
                                     int *found);
/* Administrative reset: undefine the app's NV index (or clear the test mock).
 * NL_E_UNSUPPORTED when NV anchors are unavailable; an absent index is OK. */
nl_status nl_platform_nv_anchor_reset(const char *app_name);

/* Low-level transport implemented by the TPM backends.  The shared table
 * code in nv_anchor.c is platform independent, which keeps the wire format
 * identical on tpm2-tss and TBS. */
#define NL_PLATFORM_NV_BLOB_SIZE 512u
nl_status nl_platform_nv_blob_read(const char *app_name, uint8_t *out,
                                   size_t cap, size_t *out_len, int *found);
nl_status nl_platform_nv_blob_write(const char *app_name,
                                    const uint8_t *data, size_t len);
nl_status nl_platform_nv_blob_reset(const char *app_name);

/* Hardware (CPUID leaf 1, ECX bit 31) hypervisor-detection helper.
 * Returns 1 when the CPU advertises a hypervisor, 0 otherwise. */
int nl_platform_cpu_hypervisor(void);

/* Fills machine->parts and sets is_virtual_machine/tpm_available. */
nl_status nl_platform_collect_parts(nl_machine *machine, uint32_t flags);

int nl_platform_tpm_available(void);
/* NL_E_TPM when the build requires a TPM (NODELOCK_TPM) but none is
 * available; NL_OK otherwise. */
nl_status nl_platform_tpm_require(void);
nl_status nl_platform_tpm_kind(char *out, size_t out_cap);
nl_status nl_platform_tpm_ek_hash(uint8_t out[NL_HASH_BYTES]);
nl_status nl_platform_tpm_seal(const char *app_name,
                               const uint8_t *data, size_t len,
                               uint8_t **out, size_t *out_len);
nl_status nl_platform_tpm_unseal(const char *app_name,
                                 const uint8_t *data, size_t len,
                                 uint8_t **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* NODELOCK_PLATFORM_H */
