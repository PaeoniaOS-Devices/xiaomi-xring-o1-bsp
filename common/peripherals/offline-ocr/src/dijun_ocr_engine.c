/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_engine.c - Lazy zero-resident on-demand offline OCR engine:
 *   - Read-only ELF64/DT_NEEDED probe (fails closed on raw Android Bionic libmiocr.so)
 *   - Lazy dlopen() + SHA-256 verification + idle auto-unload (dlclose())
 *   - Killable fork()-isolated timeout circuit breaker OR cooperative thread timeout
 *   - Zero cloud/network dependencies (only local AF_UNIX for --serve-ondemand)
 *   - RFC 8259 JSON serialization
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_offline_ocr.h"

#include <ctype.h>
#include <dlfcn.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct dijun_ocr_engine {
    pthread_mutex_t mu;
    char lib_path[512];
    char expected_sha256[65];
    char model_dir[512];
    char cache_dir[512];
    uint32_t timeout_ms;
    uint32_t idle_unload_ms;
    int require_model_dir;
    int model_dir_explicit;
    int isolate_fork;

    void *dl_handle;
    const struct dijun_ocr_plugin_api_v1 *api;
    void *backend_handle;
    int lib_loaded;
    uint32_t unload_count;
    uint64_t request_count;
    uint64_t error_count;
    uint64_t timeout_count;
    uint64_t last_active_ms;
};

static uint64_t ocr_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint32_t dijun_ocr_abi_version(void)
{
    return DIJUN_OCR_ABI_VERSION;
}

const char *dijun_ocr_err_name(int32_t err)
{
    switch (err) {
        case DIJUN_OCR_OK:                         return "OK";
        case DIJUN_OCR_ERR_BAD_INPUT:              return "BAD_INPUT";
        case DIJUN_OCR_ERR_DIM_LIMIT:              return "DIM_LIMIT";
        case DIJUN_OCR_ERR_TIMEOUT:                return "TIMEOUT";
        case DIJUN_OCR_ERR_MISSING_LIB:            return "MISSING_LIB";
        case DIJUN_OCR_ERR_MISSING_MODEL:          return "MISSING_MODEL";
        case DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED: return "BIONIC_BRIDGE_REQUIRED";
        case DIJUN_OCR_ERR_SYMBOL_MISSING:         return "SYMBOL_MISSING";
        case DIJUN_OCR_ERR_LIB_CHECKSUM:           return "LIB_CHECKSUM";
        case DIJUN_OCR_ERR_UNSAFE_PATH:            return "UNSAFE_PATH";
        case DIJUN_OCR_ERR_BACKEND_ERROR:          return "BACKEND_ERROR";
        case DIJUN_OCR_ERR_NOMEM:                  return "NOMEM";
        case DIJUN_OCR_ERR_IO_ERROR:               return "IO_ERROR";
        case DIJUN_OCR_ERR_BUSY:                   return "BUSY";
        default:                                   return "UNKNOWN_ERROR";
    }
}

static bool ocr_sha256_eq(const char *a, const char *b)
{
    if (a == NULL || b == NULL) return false;
    if (strlen(a) != DIJUN_OCR_SHA256_HEX_LEN || strlen(b) != DIJUN_OCR_SHA256_HEX_LEN) {
        return false;
    }
    unsigned int diff = 0U;
    for (size_t i = 0U; i < DIJUN_OCR_SHA256_HEX_LEN; ++i) {
        diff |= (unsigned int)(tolower((unsigned char)a[i]) ^ tolower((unsigned char)b[i]));
    }
    return diff == 0U;
}

static void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (dst == NULL || cap == 0U) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int is_sidecar_only_model_path(const char *path)
{
    if (path == NULL || path[0] == '\0' || !dijun_ocr_path_is_safe(path)) {
        return 0;
    }
    return (strncmp(path, "/odm/", 5U) == 0 || strcmp(path, "/odm") == 0) ? 1 : 0;
}

static int model_dir_has_entries(const char *dir_path)
{
    if (dir_path == NULL || dir_path[0] == '\0' || !dijun_ocr_path_is_safe(dir_path)) {
        return 0;
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (lstat(dir_path, &st) != 0 || S_ISLNK(st.st_mode)) {
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        return (st.st_size > 0) ? 1 : 0;
    }
    if (!S_ISDIR(st.st_mode)) {
        return 0;
    }
    DIR *d = opendir(dir_path);
    if (d == NULL) {
        return 0;
    }
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        found = 1;
        break;
    }
    closedir(d);
    return found;
}

static pthread_mutex_t g_ocr_umask_mu = PTHREAD_MUTEX_INITIALIZER;

static int vaddr_to_file_range(const Elf64_Phdr *loads, size_t nloads,
                               uint64_t vaddr, uint64_t need_sz,
                               size_t file_len, uint64_t *out_off)
{
    for (size_t i = 0U; i < nloads; ++i) {
        uint64_t pv = loads[i].p_vaddr;
        uint64_t pf = loads[i].p_filesz;
        uint64_t po = loads[i].p_offset;
        if (po > (uint64_t)file_len || pf > (uint64_t)file_len - po) {
            continue;
        }
        if (vaddr < pv) {
            continue;
        }
        uint64_t delta = vaddr - pv;
        if (delta > pf) {
            continue;
        }
        if (need_sz > pf - delta) {
            continue;
        }
        uint64_t foff = po + delta;
        if (foff <= (uint64_t)file_len && need_sz <= (uint64_t)file_len - foff) {
            *out_off = foff;
            return 1;
        }
    }
    return 0;
}

static void scan_dynstr_and_needed(const uint8_t *buf, size_t len,
                                   uint64_t dyn_off, uint64_t dyn_sz,
                                   const char *dynstr, size_t dynstr_sz,
                                   struct dijun_ocr_elf_probe *out_probe)
{
    if (dynstr == NULL || dynstr_sz == 0U) {
        return;
    }
    if (memmem(dynstr, dynstr_sz, "DOCDET_1.0", 10U) != NULL ||
        memmem(dynstr, dynstr_sz, "nativeOCRBitmap", 15U) != NULL) {
        out_probe->has_docdet_jni = 1;
    }
    if (dyn_off > (uint64_t)len || dyn_sz > (uint64_t)len - dyn_off) {
        return;
    }
    for (uint64_t off = 0ULL; off <= dyn_sz && sizeof(Elf64_Dyn) <= dyn_sz - off;
         off += sizeof(Elf64_Dyn)) {
        Elf64_Dyn d;
        memcpy(&d, buf + dyn_off + off, sizeof(d));
        if (d.d_tag == DT_NULL) break;
        if (d.d_tag == DT_NEEDED && d.d_un.d_val < dynstr_sz) {
            out_probe->needed_count++;
            const char *nm = dynstr + d.d_un.d_val;
            size_t maxn = dynstr_sz - (size_t)d.d_un.d_val;
            if (strnlen(nm, maxn) < maxn) {
                if (strcmp(nm, "libxnn.so") == 0) out_probe->needs_libxnn = 1;
                else if (strcmp(nm, "liblog.so") == 0) out_probe->needs_liblog = 1;
                else if (strcmp(nm, "libc++_shared.so") == 0)
                    out_probe->needs_libcpp_shared = 1;
            }
        }
    }
}

int dijun_ocr_probe_elf_buf(const uint8_t *buf, size_t len, struct dijun_ocr_elf_probe *out_probe)
{
    if (buf == NULL || out_probe == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    memset(out_probe, 0, sizeof(*out_probe));
    out_probe->exists = 1;

    uint8_t dig[32];
    dijun_ocr_sha256_bytes(buf, len, dig);
    dijun_ocr_sha256_hex(dig, out_probe->sha256_hex);

    if (len < sizeof(Elf64_Ehdr)) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    Elf64_Ehdr eh;
    memcpy(&eh, buf, sizeof(eh));
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    out_probe->is_elf64 = (eh.e_ident[EI_CLASS] == ELFCLASS64) ? 1 : 0;
    out_probe->is_aarch64 = (eh.e_machine == EM_AARCH64) ? 1 : 0;
    out_probe->is_shared_obj = (eh.e_type == ET_DYN) ? 1 : 0;

    if (!out_probe->is_elf64 || eh.e_phoff == 0ULL || eh.e_phentsize != sizeof(Elf64_Phdr)) {
        return DIJUN_OCR_OK;
    }
    if (eh.e_phoff > (uint64_t)len ||
        (uint64_t)eh.e_phnum > ((uint64_t)len - eh.e_phoff) / sizeof(Elf64_Phdr)) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }

    uint64_t dyn_off = 0ULL, dyn_sz = 0ULL;
    Elf64_Phdr loads[32];
    size_t nloads = 0U;
    for (uint16_t i = 0U; i < eh.e_phnum; ++i) {
        Elf64_Phdr ph;
        uint64_t ph_pos = eh.e_phoff + (uint64_t)i * sizeof(Elf64_Phdr);
        memcpy(&ph, buf + ph_pos, sizeof(ph));
        if (ph.p_offset > (uint64_t)len || ph.p_filesz > (uint64_t)len - ph.p_offset) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        if (ph.p_type == PT_DYNAMIC && dyn_off == 0ULL) {
            dyn_off = ph.p_offset;
            dyn_sz = ph.p_filesz;
        } else if (ph.p_type == PT_LOAD && nloads < (sizeof(loads) / sizeof(loads[0]))) {
            loads[nloads++] = ph;
        }
    }

    const char *dynstr = NULL;
    size_t dynstr_sz = 0U;

    /* Path A: parse .dynstr via PT_DYNAMIC DT_STRTAB/DT_STRSZ + PT_LOAD (works even when e_shoff == 0) */
    if (dyn_off > 0ULL && dyn_off <= (uint64_t)len && dyn_sz <= (uint64_t)len - dyn_off) {
        uint64_t strtab_va = 0ULL, strsz = 0ULL;
        int has_strtab = 0, has_strsz = 0;
        for (uint64_t off = 0ULL; off <= dyn_sz && sizeof(Elf64_Dyn) <= dyn_sz - off;
             off += sizeof(Elf64_Dyn)) {
            Elf64_Dyn d;
            memcpy(&d, buf + dyn_off + off, sizeof(d));
            if (d.d_tag == DT_NULL) break;
            if (d.d_tag == DT_STRTAB) { strtab_va = d.d_un.d_ptr; has_strtab = 1; }
            else if (d.d_tag == DT_STRSZ) { strsz = d.d_un.d_val; has_strsz = 1; }
        }
        if (has_strtab && has_strsz && strsz > 0ULL && strsz <= (uint64_t)len) {
            uint64_t str_off = 0ULL;
            if (vaddr_to_file_range(loads, nloads, strtab_va, strsz, len, &str_off)) {
                dynstr = (const char *)(buf + str_off);
                dynstr_sz = (size_t)strsz;
            }
        }
    }

    /* Path B: fallback to section headers (strict overflow-safe bounds checks) */
    if (dynstr == NULL && eh.e_shoff > 0ULL && eh.e_shentsize == sizeof(Elf64_Shdr)) {
        if (eh.e_shoff > (uint64_t)len ||
            (uint64_t)eh.e_shnum > ((uint64_t)len - eh.e_shoff) / sizeof(Elf64_Shdr)) {
            return DIJUN_OCR_ERR_BAD_INPUT;
        }
        for (uint16_t i = 0U; i < eh.e_shnum; ++i) {
            Elf64_Shdr sh;
            uint64_t sh_pos = eh.e_shoff + (uint64_t)i * sizeof(Elf64_Shdr);
            memcpy(&sh, buf + sh_pos, sizeof(sh));
            if (sh.sh_type == SHT_STRTAB && i != eh.e_shstrndx &&
                sh.sh_offset <= (uint64_t)len && sh.sh_size <= (uint64_t)len - sh.sh_offset &&
                sh.sh_size > 0ULL) {
                const char *cand = (const char *)(buf + sh.sh_offset);
                if (memchr(cand, '\0', (size_t)sh.sh_size) != NULL &&
                    (memmem(cand, (size_t)sh.sh_size, "libc.so", 7U) != NULL ||
                     memmem(cand, (size_t)sh.sh_size, "nativeOCRBitmap", 15U) != NULL ||
                     memmem(cand, (size_t)sh.sh_size, "libxnn.so", 9U) != NULL)) {
                    dynstr = cand;
                    dynstr_sz = (size_t)sh.sh_size;
                    break;
                }
            }
        }
    }

    scan_dynstr_and_needed(buf, len, dyn_off, dyn_sz, dynstr, dynstr_sz, out_probe);
    if (out_probe->needs_liblog || out_probe->needs_libcpp_shared ||
        (out_probe->needs_libxnn && out_probe->has_docdet_jni)) {
        out_probe->is_android_bionic = 1;
    }
    return DIJUN_OCR_OK;
}

int dijun_ocr_probe_elf(const char *lib_path, struct dijun_ocr_elf_probe *out_probe)
{
    if (lib_path == NULL || out_probe == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    memset(out_probe, 0, sizeof(*out_probe));
    if (!dijun_ocr_path_is_safe(lib_path)) {
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }

    uint8_t *buf = NULL;
    size_t len = 0U;
    int rrc = dijun_ocr_read_file_safe(lib_path, DIJUN_OCR_MAX_IMAGE_BYTES, &buf, &len);
    if (rrc != DIJUN_OCR_OK) {
        return rrc;
    }
    int prc = dijun_ocr_probe_elf_buf(buf, len, out_probe);
    free(buf);
    return prc;
}

static void unload_locked(struct dijun_ocr_engine *eng, int count_it)
{
    int had = eng->lib_loaded;
    if (eng->backend_handle != NULL && eng->api != NULL && eng->api->release != NULL) {
        eng->api->release(eng->backend_handle);
    }
    eng->backend_handle = NULL;
    eng->api = NULL;
    if (eng->dl_handle != NULL) {
        (void)dlclose(eng->dl_handle);
        eng->dl_handle = NULL;
    }
    eng->lib_loaded = 0;
    if (count_it && had) {
        eng->unload_count++;
    }
}

static int ocr_normalize_plugin_rc(int rc)
{
    if (rc == DIJUN_OCR_OK) {
        return DIJUN_OCR_OK;
    }
    if (rc <= DIJUN_OCR_ERR_BAD_INPUT && rc >= DIJUN_OCR_ERR_BUSY) {
        return rc;
    }
    return DIJUN_OCR_ERR_BACKEND_ERROR;
}

static int ensure_loaded_locked(struct dijun_ocr_engine *eng, struct dijun_ocr_result *res)
{
    if (eng->lib_loaded && eng->api != NULL) {
        return DIJUN_OCR_OK;
    }
    if (eng->lib_path[0] == '\0') {
        copy_cstr(res->error_detail, sizeof(res->error_detail), "library path empty");
        return DIJUN_OCR_ERR_MISSING_LIB;
    }
    if (eng->require_model_dir && eng->model_dir[0] != '\0' &&
        !dijun_ocr_path_is_safe(eng->model_dir)) {
        copy_cstr(res->error_detail, sizeof(res->error_detail), "unsafe OCR model path");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (!dijun_ocr_path_is_safe(eng->lib_path)) {
        copy_cstr(res->error_detail, sizeof(res->error_detail), "unsafe OCR library path");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }

    /* Single-fd open + fstat + read + probe + SHA-256 + dlopen(/proc/self/fd/<fd>) -> zero TOCTOU */
    int lib_fd = open(eng->lib_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (lib_fd < 0) {
        int rc = (errno == ENOENT) ? DIJUN_OCR_ERR_MISSING_LIB
                 : (errno == ELOOP) ? DIJUN_OCR_ERR_UNSAFE_PATH
                                    : DIJUN_OCR_ERR_IO_ERROR;
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  (rc == DIJUN_OCR_ERR_MISSING_LIB) ? "OCR shared library not installed"
                                                    : "OCR library open rejected");
        return rc;
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(lib_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail), "OCR library is not a regular file");
        return DIJUN_OCR_ERR_UNSAFE_PATH;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)DIJUN_OCR_MAX_IMAGE_BYTES) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail), "OCR library exceeds size cap");
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1U);
    if (buf == NULL) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail), "out of memory reading OCR library");
        return DIJUN_OCR_ERR_NOMEM;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(lib_fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(lib_fd);
            copy_cstr(res->error_detail, sizeof(res->error_detail), "OCR library read error");
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got != sz) {
        free(buf);
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail), "OCR library short read");
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    struct dijun_ocr_elf_probe pr;
    int prc = dijun_ocr_probe_elf_buf(buf, sz, &pr);
    free(buf);
    if (prc != DIJUN_OCR_OK) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "OCR library failed safety/ELF probe");
        return prc;
    }
    if (eng->expected_sha256[0] != '\0' && !ocr_sha256_eq(pr.sha256_hex, eng->expected_sha256)) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "OCR library SHA-256 mismatch");
        return DIJUN_OCR_ERR_LIB_CHECKSUM;
    }
    if (pr.is_android_bionic) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "raw libmiocr.so is Android Bionic JNI (requires SEEDED OHOS C-ABI bridge)");
        return DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED;
    }
#if defined(__OHOS__)
    if (!pr.is_aarch64 || !pr.is_elf64 || !pr.is_shared_obj) {
        close(lib_fd);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "OCR library is not ELF64 AArch64 shared object");
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
#endif

    char fd_path[64];
    snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", lib_fd);
    void *h = dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
    const char *de = (h == NULL) ? dlerror() : NULL;
    close(lib_fd);
    if (h == NULL) {
        copy_cstr(res->error_detail, sizeof(res->error_detail), de ? de : "dlopen failed");
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    void *sym = dlsym(h, DIJUN_OCR_PLUGIN_SYMBOL);
    if (sym == NULL) {
        (void)dlclose(h);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "missing dijun_ocr_plugin_get_api_v1 export");
        return DIJUN_OCR_ERR_SYMBOL_MISSING;
    }
    dijun_ocr_get_api_fn get_api = NULL;
    memcpy(&get_api, &sym, sizeof(sym));
    const struct dijun_ocr_plugin_api_v1 *api = get_api();
    if (api == NULL || api->abi_version != DIJUN_OCR_ABI_VERSION ||
        api->init == NULL || api->recognize == NULL || api->release == NULL) {
        (void)dlclose(h);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "invalid OCR plugin ABI v1 descriptor");
        return DIJUN_OCR_ERR_SYMBOL_MISSING;
    }

    uint32_t plugin_caps = 0U;
    void *caps_sym = dlsym(h, DIJUN_OCR_PLUGIN_CAPS_SYMBOL);
    if (caps_sym != NULL) {
        dijun_ocr_plugin_get_caps_v1_fn caps_fn = NULL;
        memcpy(&caps_fn, &caps_sym, sizeof(caps_sym));
        plugin_caps = caps_fn();
    }

    /* P0-3 model_dir decoupling:
     *   - If plugin declares DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL (Sidecar worker validates
     *     ocr_aio authoritatively) AND caller did not specify a custom local model_dir
     *     (default / NULL), skip local host stat so absent /vendor/etc/dijun_ocr/models
     *     never triggers false -1005 (Sidecar still returns -1005 if ocr_aio is absent).
     *   - If caller explicitly specified a non-/odm/ local model_dir OR plugin is local
     *     (no CAP_REMOTE_MODEL), enforce strict host directory/file presence (-1005). */
    int delegate_model_to_remote =
        is_sidecar_only_model_path(eng->model_dir) ||
        (((plugin_caps & DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL) != 0U) && !eng->model_dir_explicit);
    if (eng->require_model_dir && !delegate_model_to_remote &&
        !model_dir_has_entries(eng->model_dir)) {
        (void)dlclose(h);
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  "SEEDED OCR model directory missing or empty");
        return DIJUN_OCR_ERR_MISSING_MODEL;
    }

    const char *init_model_arg = NULL;
    if (eng->model_dir[0] != '\0') {
        if (eng->model_dir_explicit ||
            (plugin_caps & DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL) == 0U ||
            is_sidecar_only_model_path(eng->model_dir)) {
            init_model_arg = eng->model_dir;
        }
    }

    int init_rc = 0;
    void *bh = api->init(eng->cache_dir[0] ? eng->cache_dir : NULL,
                         init_model_arg,
                         &init_rc);
    if (bh == NULL || init_rc != 0) {
        if (bh != NULL) {
            api->release(bh);
        }
        (void)dlclose(h);
        int norm_rc = (init_rc != 0) ? ocr_normalize_plugin_rc(init_rc) : DIJUN_OCR_ERR_BACKEND_ERROR;
        copy_cstr(res->error_detail, sizeof(res->error_detail),
                  (norm_rc == DIJUN_OCR_ERR_MISSING_LIB) ? "OCR backend library or worker missing"
                  : (norm_rc == DIJUN_OCR_ERR_MISSING_MODEL) ? "OCR ocr_aio model missing"
                  : (norm_rc == DIJUN_OCR_ERR_UNSAFE_PATH) ? "OCR backend rejected unsafe path"
                                                           : "OCR backend init failed");
        return norm_rc;
    }
    void *cfg_sym = dlsym(h, DIJUN_OCR_PLUGIN_CONFIG_SYMBOL);
    if (cfg_sym != NULL) {
        dijun_ocr_plugin_configure_v1_fn cfg_fn = NULL;
        memcpy(&cfg_fn, &cfg_sym, sizeof(cfg_sym));
        cfg_fn(bh, eng->timeout_ms, eng->isolate_fork);
    }

    eng->dl_handle = h;
    eng->api = api;
    eng->backend_handle = bh;
    eng->lib_loaded = 1;
    eng->last_active_ms = ocr_mono_ms();
    return DIJUN_OCR_OK;
}

struct dijun_ocr_engine *dijun_ocr_engine_create(const struct dijun_ocr_config *cfg)
{
    struct dijun_ocr_engine *eng = (struct dijun_ocr_engine *)calloc(1U, sizeof(*eng));
    if (eng == NULL) {
        return NULL;
    }
    pthread_mutex_init(&eng->mu, NULL);
    copy_cstr(eng->lib_path, sizeof(eng->lib_path),
              (cfg != NULL && cfg->lib_path != NULL) ? cfg->lib_path : DIJUN_OCR_DEFAULT_LIB_PATH);
    if (cfg != NULL && cfg->expected_sha256_hex != NULL && cfg->expected_sha256_hex[0] != '\0') {
        if (strlen(cfg->expected_sha256_hex) != DIJUN_OCR_SHA256_HEX_LEN) {
            pthread_mutex_destroy(&eng->mu);
            free(eng);
            return NULL;
        }
        copy_cstr(eng->expected_sha256, sizeof(eng->expected_sha256), cfg->expected_sha256_hex);
    }
    int has_explicit_md = (cfg != NULL && cfg->model_dir != NULL && cfg->model_dir[0] != '\0' &&
                           strcmp(cfg->model_dir, DIJUN_OCR_DEFAULT_MODEL_DIR) != 0) ? 1 : 0;
    eng->model_dir_explicit = has_explicit_md;
    copy_cstr(eng->model_dir, sizeof(eng->model_dir),
              (cfg != NULL && cfg->model_dir != NULL) ? cfg->model_dir : DIJUN_OCR_DEFAULT_MODEL_DIR);
    copy_cstr(eng->cache_dir, sizeof(eng->cache_dir),
              (cfg != NULL && cfg->cache_dir != NULL) ? cfg->cache_dir : DIJUN_OCR_DEFAULT_CACHE_DIR);
    uint32_t to = (cfg != NULL && cfg->timeout_ms > 0U) ? cfg->timeout_ms : DIJUN_OCR_DEFAULT_TIMEOUT_MS;
    if (to < DIJUN_OCR_MIN_TIMEOUT_MS) to = DIJUN_OCR_MIN_TIMEOUT_MS;
    if (to > DIJUN_OCR_MAX_TIMEOUT_MS) to = DIJUN_OCR_MAX_TIMEOUT_MS;
    eng->timeout_ms = to;
    eng->idle_unload_ms = (cfg != NULL && cfg->idle_unload_ms > 0U)
                              ? cfg->idle_unload_ms
                              : DIJUN_OCR_DEFAULT_IDLE_MS;
    eng->require_model_dir = (cfg != NULL) ? cfg->require_model_dir : 1;
    eng->isolate_fork = (cfg != NULL) ? cfg->isolate_fork : 0;
    return eng;
}

void dijun_ocr_engine_destroy(struct dijun_ocr_engine *eng)
{
    if (eng == NULL) return;
    pthread_mutex_lock(&eng->mu);
    unload_locked(eng, 0);
    pthread_mutex_unlock(&eng->mu);
    pthread_mutex_destroy(&eng->mu);
    free(eng);
}

static int convert_plugin_blocks(const struct dijun_ocr_plugin_block *src, size_t cnt,
                                 struct dijun_ocr_result *res)
{
    if (cnt == 0U) {
        res->blocks = NULL;
        res->block_count = 0U;
        return DIJUN_OCR_OK;
    }
    if (cnt > DIJUN_OCR_MAX_BLOCKS) {
        return DIJUN_OCR_ERR_DIM_LIMIT;
    }
    struct dijun_ocr_text_block *dst =
        (struct dijun_ocr_text_block *)calloc(cnt, sizeof(*dst));
    if (dst == NULL) {
        return DIJUN_OCR_ERR_NOMEM;
    }
    for (size_t i = 0U; i < cnt; ++i) {
        size_t tlen = strnlen(src[i].text, sizeof(src[i].text));
        dst[i].text = (char *)malloc(tlen + 1U);
        if (dst[i].text == NULL) {
            for (size_t k = 0U; k < i; ++k) free(dst[k].text);
            free(dst);
            return DIJUN_OCR_ERR_NOMEM;
        }
        memcpy(dst[i].text, src[i].text, tlen);
        dst[i].text[tlen] = '\0';
        dst[i].confidence = src[i].confidence;
        dst[i].x = src[i].x;
        dst[i].y = src[i].y;
        dst[i].w = src[i].w;
        dst[i].h = src[i].h;
        memcpy(dst[i].quad, src[i].quad, sizeof(dst[i].quad));
        dst[i].line_index = src[i].line_index;
        dst[i].paragraph_index = src[i].paragraph_index;
    }
    res->blocks = dst;
    res->block_count = cnt;
    return DIJUN_OCR_OK;
}

struct worker_run_ctx {
    const struct dijun_ocr_plugin_api_v1 *api;
    void *handle;
    const struct dijun_ocr_image_view *img;
    volatile int cancel_flag;
    int done;
    int rc;
    size_t count;
    struct dijun_ocr_plugin_block *blocks;
    pthread_mutex_t mu;
    pthread_cond_t cv;
};

static void *worker_run_main(void *raw)
{
    struct worker_run_ctx *w = (struct worker_run_ctx *)raw;
    size_t cnt = 0U;
    int rc = w->api->recognize(w->handle, w->img, &w->cancel_flag,
                               w->blocks, 128U, &cnt);
    pthread_mutex_lock(&w->mu);
    w->rc = rc;
    w->count = (cnt <= 128U) ? cnt : 128U;
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return NULL;
}

static int write_all_eintr(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int read_exact_deadline(int fd, void *buf, size_t len, uint64_t deadline, int *out_timeout)
{
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0U;
    *out_timeout = 0;
    while (got < len) {
        uint64_t now = ocr_mono_ms();
        if (now >= deadline) {
            *out_timeout = 1;
            return -ETIMEDOUT;
        }
        int wait_ms = (int)(deadline - now);
        if (wait_ms > 200) wait_ms = 200;
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&p, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (pr == 0) continue;
        ssize_t r = read(fd, dst + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -EIO;
        }
        if (r == 0) {
            return -EPIPE;
        }
        got += (size_t)r;
    }
    return 0;
}

static int run_isolated_fork(struct dijun_ocr_engine *eng,
                             const struct dijun_ocr_image_view *img,
                             struct dijun_ocr_plugin_block *out_blocks,
                             size_t max_blocks,
                             size_t *out_count)
{
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    pid_t parent_pid = getpid();
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent_pid) {
            _exit(127);
        }
        close(pfd[0]);
        volatile int cancel = 0;
        size_t cnt = 0U;
        int rc = eng->api->recognize(eng->backend_handle, img, &cancel,
                                     out_blocks, max_blocks, &cnt);
        if (cnt > max_blocks) cnt = max_blocks;
        int32_t hdr[2] = { (int32_t)rc, (int32_t)cnt };
        if (write_all_eintr(pfd[1], hdr, sizeof(hdr)) == 0 && rc == 0 && cnt > 0U) {
            (void)write_all_eintr(pfd[1], out_blocks,
                                  cnt * sizeof(struct dijun_ocr_plugin_block));
        }
        close(pfd[1]);
        _exit(0);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    uint64_t deadline = ocr_mono_ms() + (uint64_t)eng->timeout_ms;
    int32_t hdr[2] = { DIJUN_OCR_ERR_IO_ERROR, 0 };
    int timed_out = 0;
    int final_rc = DIJUN_OCR_ERR_BACKEND_ERROR;

    int hrc = read_exact_deadline(pfd[0], hdr, sizeof(hdr), deadline, &timed_out);
    if (timed_out) {
        final_rc = DIJUN_OCR_ERR_TIMEOUT;
    } else if (hrc != 0) {
        final_rc = DIJUN_OCR_ERR_BACKEND_ERROR;
    } else if (hdr[0] == 0 && hdr[1] >= 0 && (size_t)hdr[1] <= max_blocks) {
        size_t need = (size_t)hdr[1] * sizeof(struct dijun_ocr_plugin_block);
        int brc = (need == 0U) ? 0
                               : read_exact_deadline(pfd[0], out_blocks, need, deadline, &timed_out);
        if (timed_out) {
            final_rc = DIJUN_OCR_ERR_TIMEOUT;
        } else if (brc == 0) {
            *out_count = (size_t)hdr[1];
            final_rc = DIJUN_OCR_OK;
        } else {
            final_rc = DIJUN_OCR_ERR_BACKEND_ERROR;
        }
    } else {
        final_rc = ocr_normalize_plugin_rc((int)hdr[0]);
    }

    /* Always SIGKILL entire isolated child process group before waitpid() to prevent orphan workers */
    if (final_rc != DIJUN_OCR_OK) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
    }
    close(pfd[0]);
    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {
    }
    return final_rc;
}

int dijun_ocr_recognize_buffer(struct dijun_ocr_engine *eng,
                               const struct dijun_ocr_image_view *img,
                               struct dijun_ocr_result *out_res)
{
    if (out_res == NULL) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    memset(out_res, 0, sizeof(*out_res));
    if (eng == NULL) {
        out_res->error_code = DIJUN_OCR_ERR_BAD_INPUT;
        return out_res->error_code;
    }

    uint64_t t0 = ocr_mono_ms();
    int vrc = dijun_ocr_validate_image_view(img);
    if (vrc != DIJUN_OCR_OK) {
        out_res->error_code = vrc;
        copy_cstr(out_res->error_detail, sizeof(out_res->error_detail),
                  (vrc == DIJUN_OCR_ERR_DIM_LIMIT) ? "image dimension or byte limit exceeded"
                                                   : "invalid image buffer descriptor");
        pthread_mutex_lock(&eng->mu);
        eng->request_count++;
        eng->error_count++;
        pthread_mutex_unlock(&eng->mu);
        return vrc;
    }

    out_res->width = img->width;
    out_res->height = img->height;
    out_res->format = img->format;

    pthread_mutex_lock(&eng->mu);
    eng->request_count++;
    int lrc = ensure_loaded_locked(eng, out_res);
    if (lrc != DIJUN_OCR_OK) {
        eng->error_count++;
        out_res->error_code = lrc;
        out_res->elapsed_ms = ocr_mono_ms() - t0;
        pthread_mutex_unlock(&eng->mu);
        return lrc;
    }
    copy_cstr(out_res->backend, sizeof(out_res->backend),
              eng->api->backend_name ? eng->api->backend_name : "unknown");
    copy_cstr(out_res->version, sizeof(out_res->version),
              eng->api->get_version ? eng->api->get_version() : "unknown");
    eng->last_active_ms = ocr_mono_ms();

    struct dijun_ocr_plugin_block *pblocks =
        (struct dijun_ocr_plugin_block *)calloc(128U, sizeof(*pblocks));
    if (pblocks == NULL) {
        eng->error_count++;
        out_res->error_code = DIJUN_OCR_ERR_NOMEM;
        pthread_mutex_unlock(&eng->mu);
        return DIJUN_OCR_ERR_NOMEM;
    }

    int rc = DIJUN_OCR_OK;
    size_t out_cnt = 0U;
    if (eng->isolate_fork) {
        rc = run_isolated_fork(eng, img, pblocks, 128U, &out_cnt);
    } else {
        struct worker_run_ctx wctx;
        memset(&wctx, 0, sizeof(wctx));
        wctx.api = eng->api;
        wctx.handle = eng->backend_handle;
        wctx.img = img;
        wctx.blocks = pblocks;
        pthread_mutex_init(&wctx.mu, NULL);
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
        (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
        pthread_cond_init(&wctx.cv, &cattr);
        pthread_condattr_destroy(&cattr);

        pthread_t th;
        if (pthread_create(&th, NULL, worker_run_main, &wctx) != 0) {
            pthread_cond_destroy(&wctx.cv);
            pthread_mutex_destroy(&wctx.mu);
            free(pblocks);
            eng->error_count++;
            out_res->error_code = DIJUN_OCR_ERR_IO_ERROR;
            pthread_mutex_unlock(&eng->mu);
            return DIJUN_OCR_ERR_IO_ERROR;
        }
        struct timespec abs_to;
        clock_gettime(CLOCK_MONOTONIC, &abs_to);
        uint64_t add_ns = (uint64_t)eng->timeout_ms * 1000000ULL;
        abs_to.tv_sec += (time_t)(add_ns / 1000000000ULL);
        abs_to.tv_nsec += (long)(add_ns % 1000000000ULL);
        if (abs_to.tv_nsec >= 1000000000L) {
            abs_to.tv_sec += 1;
            abs_to.tv_nsec -= 1000000000L;
        }

        int timed_out = 0;
        pthread_mutex_lock(&wctx.mu);
        while (!wctx.done) {
            int wrc = pthread_cond_timedwait(&wctx.cv, &wctx.mu, &abs_to);
            if (wrc == ETIMEDOUT) {
                timed_out = 1;
                __atomic_store_n(&wctx.cancel_flag, 1, __ATOMIC_RELEASE);
                break;
            }
        }
        pthread_mutex_unlock(&wctx.mu);
        pthread_join(th, NULL);
        if (timed_out) {
            rc = DIJUN_OCR_ERR_TIMEOUT;
        } else {
            rc = ocr_normalize_plugin_rc(wctx.rc);
            out_cnt = wctx.count;
        }
        pthread_cond_destroy(&wctx.cv);
        pthread_mutex_destroy(&wctx.mu);
    }

    if (rc == DIJUN_OCR_OK) {
        rc = convert_plugin_blocks(pblocks, out_cnt, out_res);
    }
    free(pblocks);

    eng->last_active_ms = ocr_mono_ms();
    if (rc == DIJUN_OCR_ERR_TIMEOUT) {
        eng->timeout_count++;
        eng->error_count++;
        copy_cstr(out_res->error_detail, sizeof(out_res->error_detail), "OCR timeout exceeded");
    } else if (rc != DIJUN_OCR_OK) {
        eng->error_count++;
        copy_cstr(out_res->error_detail, sizeof(out_res->error_detail), "OCR recognize failed");
    }
    out_res->error_code = rc;
    out_res->elapsed_ms = ocr_mono_ms() - t0;
    pthread_mutex_unlock(&eng->mu);
    return rc;
}

int dijun_ocr_recognize_file(struct dijun_ocr_engine *eng,
                             const char *image_path,
                             enum dijun_ocr_pixel_format fmt_hint,
                             uint32_t raw_width,
                             uint32_t raw_height,
                             struct dijun_ocr_result *out_res)
{
    if (out_res == NULL) return DIJUN_OCR_ERR_BAD_INPUT;
    memset(out_res, 0, sizeof(*out_res));
    if (eng == NULL || image_path == NULL) {
        out_res->error_code = DIJUN_OCR_ERR_BAD_INPUT;
        return out_res->error_code;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    int rrc = dijun_ocr_read_file_safe(image_path, DIJUN_OCR_MAX_IMAGE_BYTES + 4096U,
                                       &raw, &raw_len);
    if (rrc != DIJUN_OCR_OK) {
        out_res->error_code = (rrc == DIJUN_OCR_ERR_MISSING_LIB) ? DIJUN_OCR_ERR_IO_ERROR : rrc;
        copy_cstr(out_res->error_detail, sizeof(out_res->error_detail), "image file read rejected");
        return out_res->error_code;
    }

    if (fmt_hint == DIJUN_OCR_FMT_AUTO || fmt_hint == DIJUN_OCR_FMT_PPM_P6 ||
        fmt_hint == DIJUN_OCR_FMT_PGM_P5) {
        uint8_t *pixels = NULL;
        struct dijun_ocr_image_view view;
        int drc = dijun_ocr_decode_pnm(raw, raw_len, fmt_hint, &pixels, &view);
        free(raw);
        if (drc != DIJUN_OCR_OK) {
            out_res->error_code = drc;
            copy_cstr(out_res->error_detail, sizeof(out_res->error_detail),
                      (drc == DIJUN_OCR_ERR_DIM_LIMIT) ? "PNM image exceeds limit"
                                                       : "unsupported or corrupt PNM image");
            return drc;
        }
        int rc = dijun_ocr_recognize_buffer(eng, &view, out_res);
        free(pixels);
        return rc;
    }

    struct dijun_ocr_image_view view = {
        .width = raw_width,
        .height = raw_height,
        .stride_bytes = 0U,
        .format = fmt_hint,
        .data = raw,
        .data_len = raw_len,
    };
    int rc = dijun_ocr_recognize_buffer(eng, &view, out_res);
    free(raw);
    return rc;
}

int dijun_ocr_idle_tick(struct dijun_ocr_engine *eng, uint64_t now_ms)
{
    if (eng == NULL) return DIJUN_OCR_ERR_BAD_INPUT;
    pthread_mutex_lock(&eng->mu);
    if (!eng->lib_loaded) {
        pthread_mutex_unlock(&eng->mu);
        return 0;
    }
    if (now_ms == 0ULL) now_ms = ocr_mono_ms();
    if (now_ms >= eng->last_active_ms &&
        (now_ms - eng->last_active_ms) >= (uint64_t)eng->idle_unload_ms) {
        unload_locked(eng, 1);
        pthread_mutex_unlock(&eng->mu);
        return 1;
    }
    pthread_mutex_unlock(&eng->mu);
    return 0;
}

void dijun_ocr_force_unload(struct dijun_ocr_engine *eng)
{
    if (eng == NULL) return;
    pthread_mutex_lock(&eng->mu);
    unload_locked(eng, 1);
    pthread_mutex_unlock(&eng->mu);
}

int dijun_ocr_get_status(struct dijun_ocr_engine *eng, struct dijun_ocr_status *out_st)
{
    if (eng == NULL || out_st == NULL) return DIJUN_OCR_ERR_BAD_INPUT;
    memset(out_st, 0, sizeof(*out_st));
    pthread_mutex_lock(&eng->mu);
    out_st->abi_version = DIJUN_OCR_ABI_VERSION;
    out_st->lib_loaded = (uint32_t)eng->lib_loaded;
    out_st->unload_count = eng->unload_count;
    out_st->request_count = eng->request_count;
    out_st->error_count = eng->error_count;
    out_st->timeout_count = eng->timeout_count;
    out_st->last_active_ms = eng->last_active_ms;
    out_st->idle_unload_ms = eng->idle_unload_ms;
    out_st->zero_cloud = 1U;
    out_st->seeded_only = 1U;
    pthread_mutex_unlock(&eng->mu);
    return DIJUN_OCR_OK;
}

bool dijun_ocr_peer_uid_allowed(uint32_t uid)
{
#ifdef DIJUN_HOST_TEST
    if (uid == (uint32_t)getuid()) {
        return true;
    }
#endif
    /* Empirical .130 /system/etc/passwd & service .cfg allowlist matching
     * dijun_sidecar_client_domain + camera_host + root/system/shell:
     *   0=root(cameradaemon), 1000=system, 1013=media(cam_bridge/media),
     *   1047=cameraserver(camera_service), 2000=shell, 3028=camera_host. */
    return (uid == 0U || uid == 1000U || uid == 1013U ||
            uid == 1047U || uid == 2000U || uid == 3028U);
}

int dijun_ocr_serve_ondemand(struct dijun_ocr_engine *eng, const char *sock_path,
                             volatile int *stop_flag)
{
    if (eng == NULL || !dijun_ocr_path_is_safe(sock_path)) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return DIJUN_OCR_ERR_BAD_INPUT;
    }
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        return DIJUN_OCR_ERR_IO_ERROR;
    }
    (void)unlink(sock_path);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1U);
    pthread_mutex_lock(&g_ocr_umask_mu);
    mode_t old_um = umask(0177);
    int brc = bind(lfd, (struct sockaddr *)&addr, sizeof(addr));
    (void)umask(old_um);
    pthread_mutex_unlock(&g_ocr_umask_mu);
    if (brc != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return DIJUN_OCR_ERR_IO_ERROR;
    }

    uint64_t last_req_ms = ocr_mono_ms();
    uint32_t idle_ms = eng->idle_unload_ms;
    for (;;) {
        if (stop_flag != NULL && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE) != 0) {
            break;
        }
        uint64_t now = ocr_mono_ms();
        if (now >= last_req_ms && (now - last_req_ms) >= (uint64_t)idle_ms) {
            dijun_ocr_force_unload(eng);
            break;
        }
        int rem_ms = (int)((uint64_t)idle_ms - (now - last_req_ms));
        if (rem_ms > 200) rem_ms = 200;
        if (rem_ms < 10) rem_ms = 10;

        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            continue;
        }
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            continue;
        }
        last_req_ms = ocr_mono_ms();
        struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        struct ucred cred;
        socklen_t clen = sizeof(cred);
        memset(&cred, 0, sizeof(cred));
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            cred.pid <= 0 || !dijun_ocr_peer_uid_allowed((uint32_t)cred.uid)) {
            static const char kUnauth[] =
                "{\"schema_version\":1,\"ok\":false,\"error_code\":-1009,"
                "\"error_name\":\"UNSAFE_PATH\",\"error_detail\":\"unauthorized peer uid\","
                "\"zero_cloud\":true,\"seeded_only\":true,\"blocks\":[]}";
            (void)send(cfd, kUnauth, sizeof(kUnauth) - 1U, MSG_NOSIGNAL);
            close(cfd);
            last_req_ms = ocr_mono_ms();
            continue;
        }

        char path_req[512];
        memset(path_req, 0, sizeof(path_req));
        ssize_t n = recv(cfd, path_req, sizeof(path_req) - 1U, 0);
        if (n > 0) {
            while (n > 0 && (path_req[n - 1] == '\n' || path_req[n - 1] == '\r')) {
                path_req[--n] = '\0';
            }
            struct dijun_ocr_result res;
            (void)dijun_ocr_recognize_file(eng, path_req, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res);
            char *json = dijun_ocr_result_to_json(&res);
            if (json != NULL) {
                size_t jlen = strlen(json);
                size_t off = 0U;
                while (off < jlen) {
                    ssize_t w = send(cfd, json + off, jlen - off, MSG_NOSIGNAL);
                    if (w <= 0) break;
                    off += (size_t)w;
                }
                free(json);
            }
            dijun_ocr_result_free(&res);
        }
        close(cfd);
        last_req_ms = ocr_mono_ms();
    }

    dijun_ocr_force_unload(eng);
    close(lfd);
    (void)unlink(sock_path);
    return DIJUN_OCR_OK;
}

/* ---- Growable JSON builder with RFC 8259 string escaping ---- */
struct json_buf {
    char *data;
    size_t len;
    size_t cap;
    int oom;
};

static void jb_reserve(struct json_buf *jb, size_t extra)
{
    if (jb->oom) return;
    if (jb->len + extra + 1U <= jb->cap) return;
    size_t ncap = (jb->cap == 0U) ? 512U : jb->cap;
    while (ncap < jb->len + extra + 1U) {
        if (ncap > (16U * 1024U * 1024U)) {
            jb->oom = 1;
            return;
        }
        ncap *= 2U;
    }
    char *nd = (char *)realloc(jb->data, ncap);
    if (nd == NULL) {
        jb->oom = 1;
        return;
    }
    jb->data = nd;
    jb->cap = ncap;
}

static void jb_puts(struct json_buf *jb, const char *s)
{
    if (s == NULL) return;
    size_t n = strlen(s);
    jb_reserve(jb, n);
    if (jb->oom) return;
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

static void jb_put_json_str(struct json_buf *jb, const char *s)
{
    jb_puts(jb, "\"");
    if (s != NULL) {
        static const char kHex[] = "0123456789abcdef";
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            unsigned char c = *p;
            if (c == '"') jb_puts(jb, "\\\"");
            else if (c == '\\') jb_puts(jb, "\\\\");
            else if (c == '\b') jb_puts(jb, "\\b");
            else if (c == '\f') jb_puts(jb, "\\f");
            else if (c == '\n') jb_puts(jb, "\\n");
            else if (c == '\r') jb_puts(jb, "\\r");
            else if (c == '\t') jb_puts(jb, "\\t");
            else if (c < 0x20U) {
                char esc[7] = { '\\', 'u', '0', '0', kHex[(c >> 4U) & 0x0fU], kHex[c & 0x0fU], '\0' };
                jb_puts(jb, esc);
            } else {
                jb_reserve(jb, 1U);
                if (jb->oom) return;
                jb->data[jb->len++] = (char)c;
                jb->data[jb->len] = '\0';
            }
        }
    }
    jb_puts(jb, "\"");
}

char *dijun_ocr_result_to_json(const struct dijun_ocr_result *res)
{
    if (res == NULL) return NULL;
    struct json_buf jb;
    memset(&jb, 0, sizeof(jb));
    char tmp[256];

    snprintf(tmp, sizeof(tmp),
             "{\"schema_version\":1,\"ok\":%s,\"error_code\":%d,\"error_name\":",
             (res->error_code == DIJUN_OCR_OK) ? "true" : "false",
             res->error_code);
    jb_puts(&jb, tmp);
    jb_put_json_str(&jb, dijun_ocr_err_name(res->error_code));
    jb_puts(&jb, ",\"error_detail\":");
    jb_put_json_str(&jb, res->error_detail);
    jb_puts(&jb, ",\"backend\":");
    jb_put_json_str(&jb, res->backend);
    jb_puts(&jb, ",\"version\":");
    jb_put_json_str(&jb, res->version);
    snprintf(tmp, sizeof(tmp),
             ",\"elapsed_ms\":%llu,\"image\":{\"width\":%u,\"height\":%u,\"format\":",
             (unsigned long long)res->elapsed_ms, res->width, res->height);
    jb_puts(&jb, tmp);
    jb_put_json_str(&jb, dijun_ocr_fmt_name(res->format));
    jb_puts(&jb, "},\"zero_cloud\":true,\"seeded_only\":true,\"blocks\":[");

    for (size_t i = 0U; i < res->block_count; ++i) {
        const struct dijun_ocr_text_block *b = &res->blocks[i];
        if (i > 0U) jb_puts(&jb, ",");
        jb_puts(&jb, "{\"text\":");
        jb_put_json_str(&jb, b->text);
        snprintf(tmp, sizeof(tmp),
                 ",\"confidence\":%.4f,\"bbox\":[%d,%d,%d,%d],"
                 "\"quad\":[[%d,%d],[%d,%d],[%d,%d],[%d,%d]],"
                 "\"line_index\":%d,\"paragraph_index\":%d}",
                 (double)b->confidence, b->x, b->y, b->w, b->h,
                 b->quad[0], b->quad[1], b->quad[2], b->quad[3],
                 b->quad[4], b->quad[5], b->quad[6], b->quad[7],
                 b->line_index, b->paragraph_index);
        jb_puts(&jb, tmp);
    }
    jb_puts(&jb, "]}");
    if (jb.oom) {
        free(jb.data);
        return NULL;
    }
    return jb.data;
}

void dijun_ocr_result_free(struct dijun_ocr_result *res)
{
    if (res == NULL) return;
    if (res->blocks != NULL) {
        for (size_t i = 0U; i < res->block_count; ++i) {
            free(res->blocks[i].text);
        }
        free(res->blocks);
    }
    memset(res, 0, sizeof(*res));
}
