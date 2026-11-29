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
