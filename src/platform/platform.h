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
 * On Windows this is DPAPI machine scope (or TPM when available).
 * On Linux this is TPM sealing when available, otherwise a plain copy with
 * 0600 permissions. */
nl_status nl_platform_protect(const char *app_name,
                              const uint8_t *data, size_t len,
                              uint8_t **out, size_t *out_len);
nl_status nl_platform_unprotect(const char *app_name,
                                const uint8_t *data, size_t len,
                                uint8_t **out, size_t *out_len);

/* Fills machine->parts and sets is_virtual_machine/tpm_available. */
nl_status nl_platform_collect_parts(nl_machine *machine, uint32_t flags);

int nl_platform_tpm_available(void);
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
