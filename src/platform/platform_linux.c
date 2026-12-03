/*
 * NodeLock - Linux platform layer.
 *
 * SPDX-License-Identifier: MIT
 */
#if defined(__linux__)

#if defined(NODELOCK_FAULT_INJECTION) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1 /* fmemopen for the virtual file system */
#endif

#include "platform/platform.h"
#include "platform/fault_inject.h"
#include "core/nodelock_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if (defined(__x86_64__) || defined(__i386__)) && !defined(NODELOCK_NO_CPUID)
#define NL_LINUX_HAVE_CPUID 1
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* ------------------------------------------------------------------ */
/* Syscall wrappers with optional fault injection                     */
/* ------------------------------------------------------------------ */

static int nl_os_open(const char *path, int flags, mode_t mode) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_OPEN, path)) {
        errno = nl_fi_errno_value(NL_FI_OPEN, EIO);
        return -1;
    }
#endif
    return open(path, flags, mode);
}

static ssize_t nl_os_read(int fd, void *buf, size_t len) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_eintr(NL_FI_READ)) {
        errno = EINTR;
        return -1;
    }
    if (nl_fi_should_fail(NL_FI_READ, NULL)) {
        errno = nl_fi_errno_value(NL_FI_READ, EIO);
        return -1;
    }
    if (nl_fi_should_fail(NL_FI_READ_ZERO, NULL)) {
        /* End-of-file in the middle of a known-size file: the read loop
         * treats it as a short read. */
        return 0;
    }
#endif
    return read(fd, buf, len);
}

static ssize_t nl_os_write(int fd, const void *buf, size_t len) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_eintr(NL_FI_WRITE)) {
        errno = EINTR;
        return -1;
    }
    if (nl_fi_should_fail(NL_FI_WRITE, NULL)) {
        errno = nl_fi_errno_value(NL_FI_WRITE, EIO);
        return -1;
    }
    if (nl_fi_should_fail(NL_FI_WRITE_ZERO, NULL)) {
        /* A write call that transfers no bytes. */
        return 0;
    }
#endif
    return write(fd, buf, len);
}

static int nl_os_fstat(int fd, struct stat *st) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_FSTAT, NULL)) {
        errno = nl_fi_errno_value(NL_FI_FSTAT, EIO);
        return -1;
    }
#endif
    return fstat(fd, st);
}

static int nl_os_fsync(int fd) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_FSYNC, NULL)) {
        errno = nl_fi_errno_value(NL_FI_FSYNC, EIO);
        return -1;
    }
#endif
    return fsync(fd);
}

static int nl_os_close(int fd) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_CLOSE, NULL)) {
        errno = nl_fi_errno_value(NL_FI_CLOSE, EIO);
        return -1;
    }
#endif
    return close(fd);
}

static int nl_os_rename(const char *from, const char *to) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_RENAME, from)) {
        errno = nl_fi_errno_value(NL_FI_RENAME, EIO);
        return -1;
    }
#endif
    return rename(from, to);
}

static int nl_os_unlink(const char *path) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_UNLINK, path)) {
        errno = nl_fi_errno_value(NL_FI_UNLINK, EIO);
        return -1;
    }
#endif
    return unlink(path);
}

static int nl_os_mkdir(const char *path, mode_t mode) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_MKDIR, path)) {
        errno = nl_fi_errno_value(NL_FI_MKDIR, EIO);
        return -1;
    }
#endif
    return mkdir(path, mode);
}

static FILE *nl_os_fopen(const char *path, const char *mode) {
#ifdef NODELOCK_FAULT_INJECTION
    const uint8_t *data = NULL;
    size_t len = 0;
    int status = 0;
    if (nl_fi_file_lookup(path, &data, &len, &status)) {
        if (status != 0) {
            errno = EIO;
            return NULL;
        }
        return fmemopen((void *)data, len, mode);
    }
    if (nl_fi_should_fail(NL_FI_FOPEN, path)) {
        errno = nl_fi_errno_value(NL_FI_FOPEN, EIO);
        return NULL;
    }
#endif
    return fopen(path, mode);
}

nl_status nl_platform_tpm_require(void) {
#if defined(NODELOCK_TPM)
    return nl_platform_tpm_available() ? NL_OK : NL_E_TPM;
#else
    return NL_OK;
#endif
}

nl_status nl_platform_init(void) { return nl_platform_tpm_require(); }


nl_status nl_platform_random(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;

    if (buf == NULL && len != 0) {
        return NL_E_INVALID_ARGUMENT;
    }
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_should_fail(NL_FI_RANDOM, NULL)) {
        return NL_E_CRYPTO;
    }
#endif
#if defined(__linux__) && defined(SYS_getrandom)
    while (done < len) {
        long n;
#ifdef NODELOCK_FAULT_INJECTION
        if (nl_fi_should_fail(NL_FI_GETRANDOM, NULL)) {
            /* Simulate a failing getrandom(2) so the /dev/urandom fallback
             * path below is exercised. */
            errno = nl_fi_errno_value(NL_FI_GETRANDOM, EIO);
            n = -1;
        } else
#endif
        {
            n = syscall(SYS_getrandom, p + done, len - done, 0);
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        done += (size_t)n;
    }
    if (done == len) {
        return NL_OK;
    }
#endif
    {
        int fd = nl_os_open("/dev/urandom", O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) {
            return NL_E_CRYPTO;
        }
        while (done < len) {
            ssize_t n = nl_os_read(fd, p + done, len - done);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                nl_os_close(fd);
                return NL_E_CRYPTO;
            }
            done += (size_t)n;
        }
        nl_os_close(fd);
    }
    return NL_OK;
}

int64_t nl_platform_time_unix(void) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_time_is_set()) {
        return nl_fi_time_value();
    }
#endif
    return (int64_t)time(NULL);
}

static int nl_linux_mkdir_p(const char *path) {
    char tmp[1024];
    size_t len;
    size_t i;

    if (path == NULL) {
        return 0;
    }
    len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return 0;
    }
    memcpy(tmp, path, len + 1u);
    for (i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (nl_os_mkdir(tmp, 0700) != 0 && errno != EEXIST) {
                return 0;
            }
            tmp[i] = '/';
        }
    }
    if (nl_os_mkdir(tmp, 0700) != 0 && errno != EEXIST) {
        return 0;
    }
    return 1;
}

nl_status nl_platform_app_dir(const char *app_name, char *out, size_t out_cap) {
    const char *base = getenv("XDG_DATA_HOME");
    char root[1024];
    int n;

    if (app_name == NULL || out == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (base == NULL || base[0] == '\0') {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] == '\0') {
            return NL_E_NOT_FOUND;
        }
        n = NL_SNPRINTF(root, sizeof(root), "%s/.local/share", home);
    } else {
        n = NL_SNPRINTF(root, sizeof(root), "%s", base);
    }
    if (n < 0 || (size_t)n >= sizeof(root)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    n = NL_SNPRINTF(out, out_cap, "%s/nodelock/%s", root, app_name);
    if (n < 0 || (size_t)n >= out_cap) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (!nl_linux_mkdir_p(out)) {
        return NL_E_IO;
    }
    (void)chmod(out, 0700);
    return NL_OK;
}

nl_status nl_platform_read_file(const char *path, uint8_t **data,
                                size_t *len) {
    int fd;
    struct stat st;
    uint8_t *buf;
    size_t done = 0;

    if (path == NULL || data == NULL || len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *data = NULL;
    *len = 0;
#ifdef NODELOCK_FAULT_INJECTION
    {
        const uint8_t *vdata = NULL;
        size_t vlen = 0;
        int vstatus = 0;
        if (nl_fi_file_lookup(path, &vdata, &vlen, &vstatus)) {
            if (vstatus != 0) {
                return (nl_status)vstatus;
            }
            buf = (uint8_t *)malloc(vlen == 0 ? 1u : vlen);
            if (buf == NULL) {
                return NL_E_NO_MEMORY;
            }
            if (vlen != 0) {
                memcpy(buf, vdata, vlen);
            }
            *data = buf;
            *len = vlen;
            return NL_OK;
        }
    }
#endif
    fd = nl_os_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        return errno == ENOENT ? NL_E_NOT_FOUND : NL_E_IO;
    }
    if (nl_os_fstat(fd, &st) != 0 || st.st_size < 0) {
        nl_os_close(fd);
        return NL_E_IO;
    }
    if ((uint64_t)st.st_size > 64u * 1024u * 1024u) {
        nl_os_close(fd);
        return NL_E_MALFORMED;
    }
    buf = (uint8_t *)malloc((size_t)st.st_size == 0 ? 1u : (size_t)st.st_size);
    if (buf == NULL) {
        nl_os_close(fd);
        return NL_E_NO_MEMORY;
    }
    while (done < (size_t)st.st_size) {
        ssize_t n = nl_os_read(fd, buf + done, (size_t)st.st_size - done);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            free(buf);
            nl_os_close(fd);
            return NL_E_IO;
        }
        done += (size_t)n;
    }
    nl_os_close(fd);
    *data = buf;
    *len = done;
    return NL_OK;
}

nl_status nl_platform_write_file(const char *path, const uint8_t *data,
                                 size_t len) {
    char temp[1200];
    int fd;
    size_t done = 0;
    int n;

    if (path == NULL || (data == NULL && len != 0)) {
        return NL_E_INVALID_ARGUMENT;
    }
    n = NL_SNPRINTF(temp, sizeof(temp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(temp)) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    fd = nl_os_open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return NL_E_IO;
    }
    while (done < len) {
        ssize_t w = nl_os_write(fd, data + done, len - done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            nl_os_close(fd);
            nl_os_unlink(temp);
            return NL_E_IO;
        }
        done += (size_t)w;
    }
    if (nl_os_fsync(fd) != 0) {
        nl_os_close(fd);
        nl_os_unlink(temp);
        return NL_E_IO;
    }
    if (nl_os_close(fd) != 0) {
        nl_os_unlink(temp);
        return NL_E_IO;
    }
    if (nl_os_rename(temp, path) != 0) {
        nl_os_unlink(temp);
        return NL_E_IO;
    }
    return NL_OK;
}

nl_status nl_platform_delete_file(const char *path) {
    if (path == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (nl_os_unlink(path) == 0 || errno == ENOENT) {
        return NL_OK;
    }
    return NL_E_IO;
}

nl_status nl_platform_protect(const char *app_name, const uint8_t *data,
                              size_t len, uint8_t **out, size_t *out_len) {
    uint8_t *result;
    nl_status st;

    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#if defined(NODELOCK_TPM)
    st = nl_platform_tpm_require();
    if (st != NL_OK) {
        return st;
    }
#endif
    if (nl_platform_tpm_available()) {
        uint8_t *sealed = NULL;
        size_t sealed_len = 0;
        st = nl_platform_tpm_seal(app_name, data, len, &sealed, &sealed_len);
        if (st == NL_OK) {
            result = (uint8_t *)malloc(1u + sealed_len);
            if (result == NULL) {
                free(sealed);
                return NL_E_NO_MEMORY;
            }
            result[0] = 1u;
            memcpy(result + 1u, sealed, sealed_len);
            free(sealed);
            *out = result;
            *out_len = 1u + sealed_len;
            return NL_OK;
        }
#if defined(NODELOCK_TPM)
        /* Mandatory TPM builds fail closed instead of downgrading. */
        return st;
#endif
    }
#if defined(NODELOCK_TPM)
    return NL_E_TPM;
#else
    result = (uint8_t *)malloc(1u + len);
    if (result == NULL) {
        return NL_E_NO_MEMORY;
    }
    result[0] = 0u;
    if (len != 0) {
        memcpy(result + 1u, data, len);
    }
    *out = result;
    *out_len = 1u + len;
    return NL_OK;
#endif
}

nl_status nl_platform_unprotect(const char *app_name, const uint8_t *data,
                                size_t len, uint8_t **out, size_t *out_len) {
#if defined(NODELOCK_TPM)
    nl_status st;
#endif

    if (app_name == NULL || data == NULL || out == NULL || out_len == NULL ||
        len == 0) {
        return NL_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_len = 0;
#if defined(NODELOCK_TPM)
    st = nl_platform_tpm_require();
    if (st != NL_OK) {
        return st;
    }
#endif
    if (data[0] == 1u) {
        return nl_platform_tpm_unseal(app_name, data + 1u, len - 1u, out,
                                      out_len);
    }
    if (data[0] != 0u) {
        return NL_E_MALFORMED;
    }
#if defined(NODELOCK_TPM)
    /* Mandatory TPM builds reject legacy plaintext records. */
    return NL_E_TPM;
#else
    {
        uint8_t *result = (uint8_t *)malloc(len);
        if (result == NULL) {
            return NL_E_NO_MEMORY;
        }
        memcpy(result, data + 1u, len - 1u);
        *out = result;
        *out_len = len - 1u;
        return NL_OK;
    }
#endif
}

/* ------------------------------------------------------------------ */
/* Monotonic anchor (outside the app dir)                             */
/* ------------------------------------------------------------------ */

/* One "<record> <value>" line per record in
 * $XDG_CONFIG_HOME/nodelock/<app>/anchor (fallback ~/.config).  The file is
 * rewritten atomically on every update; values only ever increase. */
static int nl_linux_anchor_path(const char *app_name, char *out, size_t cap) {
    const char *base = getenv("XDG_CONFIG_HOME");
    char root[1024];
    int n;

    if (base == NULL || base[0] == '\0') {
        const char *home = getenv("HOME");
        if (home == NULL || home[0] == '\0') {
            return 0;
        }
        n = NL_SNPRINTF(root, sizeof(root), "%s/.config", home);
    } else {
        n = NL_SNPRINTF(root, sizeof(root), "%s", base);
    }
    if (n < 0 || (size_t)n >= sizeof(root)) {
        return 0;
    }
    n = NL_SNPRINTF(out, cap, "%s/nodelock/%s/anchor", root, app_name);
    return n > 0 && (size_t)n < cap;
}

/* Reads the whole anchor file into a heap buffer (NUL-terminated). */
static nl_status nl_linux_anchor_slurp(const char *path, char **out,
                                       size_t *out_len) {
    uint8_t *raw = NULL;
    size_t len = 0;
    char *text;
    nl_status st;

    *out = NULL;
    st = nl_platform_read_file(path, &raw, &len);
    if (st != NL_OK) {
        return st;
    }
    text = (char *)malloc(len + 1u);
    if (text == NULL) {
        nl_free(raw);
        return NL_E_NO_MEMORY;
    }
    if (len != 0) {
        memcpy(text, raw, len);
    }
    text[len] = '\0';
    nl_free(raw);
    *out = text;
    *out_len = len;
    return NL_OK;
}

nl_status nl_platform_anchor_read(const char *app_name,
                                  const char *record_name, int64_t *value,
                                  int *found) {
    char path[1100];
    char *text = NULL;
    size_t len = 0;
    nl_status st;
    char *line;

    if (app_name == NULL || record_name == NULL || value == NULL ||
        found == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    *found = 0;
    *value = 0;
    /* Invalid record owners cannot have an anchor; keep the platform API's
     * missing-record convention for these direct low-level calls. */
    if (!nl_is_valid_app_name(app_name)) {
        return NL_OK;
    }
    if (!nl_linux_anchor_path(app_name, path, sizeof(path))) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    st = nl_linux_anchor_slurp(path, &text, &len);
    if (st == NL_E_NOT_FOUND) {
        return NL_OK;
    }
    if (st != NL_OK) {
        return st;
    }
    line = text;
    while (line != NULL && *line != '\0') {
        char *end = strchr(line, '\n');
        char *space = strchr(line, ' ');
        size_t name_len;
        if (end != NULL) {
            *end = '\0';
        }
        name_len = space != NULL ? (size_t)(space - line) : strlen(line);
        if (space != NULL && name_len == strlen(record_name) &&
            memcmp(line, record_name, name_len) == 0) {
            char *value_text = space + 1;
            st = nl_parse_i64(value_text, value);
            if (st == NL_OK && *value >= 0) {
                *found = 1;
            } else {
                st = NL_E_MALFORMED;
            }
            break;
        }
        line = end != NULL ? end + 1 : NULL;
    }
    nl_secure_zero(text, len + 1u);
    nl_free(text);
    return st;
}

nl_status nl_platform_anchor_write(const char *app_name,
                                   const char *record_name, int64_t value) {
    char path[1100];
    char *text = NULL;
    size_t len = 0;
    char *out;
    size_t out_cap;
    size_t out_len = 0;
    char *line;
    int replaced = 0;
    nl_status st;

    if (app_name == NULL || record_name == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    if (!nl_linux_anchor_path(app_name, path, sizeof(path))) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    /* The path ends with ".../<app>/anchor"; create the directory if needed. */
    {
        char app_dir[1100];
        char *cut = strrchr(path, '/');
        if (cut == NULL || (size_t)(cut - path) + 1u >= sizeof(app_dir)) {
            return NL_E_BUFFER_TOO_SMALL;
        }
        memcpy(app_dir, path, (size_t)(cut - path));
        app_dir[cut - path] = '\0';
        if (!nl_linux_mkdir_p(app_dir)) {
            return NL_E_IO;
        }
    }

    st = nl_linux_anchor_slurp(path, &text, &len);
    if (st == NL_E_NOT_FOUND) {
        text = NULL;
        len = 0;
    } else if (st != NL_OK) {
        return st;
    }

    out_cap = (text != NULL ? len : 0) + strlen(record_name) + 32u;
    out = (char *)malloc(out_cap == 0 ? 1u : out_cap);
    if (out == NULL) {
        if (text != NULL) {
            nl_secure_zero(text, len + 1u);
            nl_free(text);
        }
        return NL_E_NO_MEMORY;
    }
    out[0] = '\0';
    line = text;
    while (line != NULL && *line != '\0') {
        char *end = strchr(line, '\n');
        char *space = strchr(line, ' ');
        size_t name_len;
        if (end != NULL) {
            *end = '\0';
        }
        name_len = space != NULL ? (size_t)(space - line) : strlen(line);
        if (space != NULL && name_len == strlen(record_name) &&
            memcmp(line, record_name, name_len) == 0) {
            int n = NL_SNPRINTF(out + out_len, out_cap - out_len, "%s %" PRId64 "\n",
                             record_name, value);
            if (n < 0 || (size_t)n >= out_cap - out_len) {
                nl_secure_zero(out, out_cap);
                nl_free(out);
                if (text != NULL) {
                    nl_secure_zero(text, len + 1u);
                    nl_free(text);
                }
                return NL_E_BUFFER_TOO_SMALL;
            }
            out_len += (size_t)n;
            replaced = 1;
        } else {
            int n = NL_SNPRINTF(out + out_len, out_cap - out_len, "%s\n", line);
            if (n < 0 || (size_t)n >= out_cap - out_len) {
                nl_secure_zero(out, out_cap);
                nl_free(out);
                if (text != NULL) {
                    nl_secure_zero(text, len + 1u);
                    nl_free(text);
                }
                return NL_E_BUFFER_TOO_SMALL;
            }
            out_len += (size_t)n;
        }
        line = end != NULL ? end + 1 : NULL;
    }
    if (text != NULL) {
        nl_secure_zero(text, len + 1u);
        nl_free(text);
    }
    if (!replaced) {
        int n = NL_SNPRINTF(out + out_len, out_cap - out_len, "%s %" PRId64 "\n",
                         record_name, value);
        if (n < 0 || (size_t)n >= out_cap - out_len) {
            nl_secure_zero(out, out_cap);
            nl_free(out);
            return NL_E_BUFFER_TOO_SMALL;
        }
        out_len += (size_t)n;
    }
    st = nl_platform_write_file(path, (const uint8_t *)out, out_len);
    nl_secure_zero(out, out_cap);
    nl_free(out);
    return st;
}

/* ------------------------------------------------------------------ */
/* Machine collection                                                 */
/* ------------------------------------------------------------------ */

static int nl_linux_read_small(const char *path, char *out, size_t cap) {
    int fd;
    ssize_t n;
    if (path == NULL || out == NULL || cap == 0) {
        return 0;
    }
#ifdef NODELOCK_FAULT_INJECTION
    {
        const uint8_t *vdata = NULL;
        size_t vlen = 0;
        int vstatus = 0;
        if (nl_fi_file_lookup(path, &vdata, &vlen, &vstatus)) {
            if (vstatus != 0) {
                return 0;
            }
            if (vlen > cap - 1u) {
                vlen = cap - 1u;
            }
            if (vlen != 0) {
                memcpy(out, vdata, vlen);
            }
            out[vlen] = '\0';
            while (vlen > 0 && (out[vlen - 1] == '\n' ||
                                out[vlen - 1] == '\r' ||
                                out[vlen - 1] == ' ' ||
                                out[vlen - 1] == '\t')) {
                out[--vlen] = '\0';
            }
            return vlen > 0;
        }
    }
#endif
    fd = nl_os_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        return 0;
    }
    n = nl_os_read(fd, out, cap - 1u);
    nl_os_close(fd);
    if (n <= 0) {
        return 0;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                     out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = '\0';
    }
    return n > 0;
}

#ifdef NODELOCK_FAULT_INJECTION
/* Test-only: drive the real-file trimming path of the small-file reader with
 * a caller-supplied path.  Production callers always use fixed system paths,
 * so the trailing-whitespace legs are otherwise unreachable from tests. */
int nl_fi_linux_read_small(const char *path, char *out, size_t cap) {
    return nl_linux_read_small(path, out, cap);
}
#endif

static int nl_linux_cpu_id(char *out, size_t cap) {
    FILE *f = nl_os_fopen("/proc/cpuinfo", "r");
    char line[512];
    if (f == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "model name", 10) == 0) {
            char *colon = strchr(line, ':');
            char *p;
            size_t o = 0;
            int space = 0;
            if (colon == NULL) {
                break;
            }
            p = colon + 1;
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            while (*p != '\0' && *p != '\n' && *p != '\r' && o + 1u < cap) {
                if (*p == ' ' || *p == '\t') {
                    if (!space && o != 0) {
                        out[o++] = ' ';
                    }
                    space = 1;
                } else {
                    out[o++] = *p;
                    space = 0;
                }
                ++p;
            }
            while (o > 0 && out[o - 1u] == ' ') {
                --o;
            }
            out[o] = '\0';
            fclose(f);
            return o > 0;
        }
    }
    fclose(f);
    return 0;
}

static int nl_linux_contains(const char *haystack, const char *needle) {
    return strstr(haystack, needle) != NULL;
}

static int nl_linux_vm_detected(void) {
    char vendor[256] = {0};
    char product[256] = {0};
    char line[512];
    FILE *f;
    static const char *needles[] = {"qemu",   "virtualbox", "vmware",
                                    "kvm",    "xen",        "hyper-v",
                                    "bochs",  "parallels",  "innotek"};

    (void)nl_linux_read_small("/sys/class/dmi/id/sys_vendor", vendor,
                              sizeof(vendor));
    (void)nl_linux_read_small("/sys/class/dmi/id/product_name", product,
                              sizeof(product));
    {
        size_t i;
        for (i = 0; i < sizeof(needles) / sizeof(needles[0]); ++i) {
            if (nl_linux_contains(vendor, needles[i]) ||
                nl_linux_contains(product, needles[i])) {
                return 1;
            }
        }
    }
    f = nl_os_fopen("/proc/cpuinfo", "r");
    if (f != NULL) {
        while (fgets(line, sizeof(line), f) != NULL) {
            if (strstr(line, " hypervisor") != NULL) {
                fclose(f);
                return 1;
            }
        }
        fclose(f);
    }
    return 0;
}

int nl_platform_cpu_hypervisor(void) {
#ifdef NODELOCK_FAULT_INJECTION
    if (nl_fi_cpu_override() >= 0) {
        return nl_fi_cpu_override();
    }
#endif
#ifdef NL_LINUX_HAVE_CPUID
    uint32_t a, b, c, d;
#if defined(__x86_64__)
    __asm__ __volatile__("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(1u), "c"(0u));
#else
    /* 32-bit x86: ebx is PIC-clobbered, so save/restore it around cpuid. */
    __asm__ __volatile__("pushl %%ebx\n\t"
                         "cpuid\n\t"
                         "popl %%ebx"
                         : "=a"(a), "=c"(c), "=d"(d)
                         : "a"(1u), "c"(0u)
                         : "memory");
#endif
    (void)b;
    return (int)((c >> 31) & 1u);
#else
    return 0;
#endif
}

static nl_status nl_linux_add_part(nl_machine *machine, const char *name,
                                   const char *value, int strong) {
    nl_machine_part *part;
    size_t len;
    if (machine->part_count >= NL_MAX_MACHINE_PARTS) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    if (value == NULL || value[0] == '\0') {
        return NL_E_NOT_FOUND;
    }
    len = strlen(value);
    if (len >= NL_MAX_PART_VALUE) {
        return NL_E_BUFFER_TOO_SMALL;
    }
    part = &machine->parts[machine->part_count];
    memset(part, 0, sizeof(*part));
    snprintf(part->name, sizeof(part->name), "%s", name);
    memcpy(part->value, value, len + 1u);
    part->present = 1;
    part->strong = strong;
    machine->part_count++;
    return NL_OK;
}

nl_status nl_platform_collect_parts(nl_machine *machine, uint32_t flags) {
    char buf[NL_MAX_PART_VALUE];
    int have_any = 0;

    if (machine == NULL) {
        return NL_E_INVALID_ARGUMENT;
    }
    machine->part_count = 0;
    /* DMI/cpuinfo heuristics plus the CPUID hypervisor bit (leaf 1, ECX 31):
     * deterministic hardware evidence that string spoofing cannot hide. */
    machine->is_virtual_machine =
        nl_linux_vm_detected() || nl_platform_cpu_hypervisor();

    if (nl_linux_read_small("/etc/machine-id", buf, sizeof(buf))) {
        if (nl_linux_add_part(machine, "machine_id", buf, 1) == NL_OK) {
            have_any = 1;
        }
    }
    if (nl_linux_read_small("/sys/class/dmi/id/product_uuid", buf,
                            sizeof(buf))) {
        if (nl_linux_add_part(machine, "system_uuid", buf, 1) == NL_OK) {
            have_any = 1;
        }
    }
    if (nl_linux_cpu_id(buf, sizeof(buf))) {
        if (nl_linux_add_part(machine, "cpu_id", buf, 0) == NL_OK) {
            have_any = 1;
        }
    }
    (void)flags;
    if (!have_any) {
        return NL_E_NOT_FOUND;
    }
    return NL_OK;
}

#if !defined(NODELOCK_TPM)
/* NODELOCK_TPM=OFF: NV anchors need the TPM backend. */
nl_status nl_platform_nv_anchor_write(const char *app_name,
                                      const char *record_name, int64_t value) {
    (void)app_name;
    (void)record_name;
    (void)value;
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_anchor_read(const char *app_name,
                                     const char *record_name, int64_t *value,
                                     int *found) {
    (void)app_name;
    (void)record_name;
    if (value != NULL) {
        *value = 0;
    }
    if (found != NULL) {
        *found = 0;
    }
    return NL_E_UNSUPPORTED;
}

nl_status nl_platform_nv_anchor_reset(const char *app_name) {
    (void)app_name;
    return NL_E_UNSUPPORTED;
}
#endif /* !NODELOCK_TPM */

#endif /* __linux__ */
