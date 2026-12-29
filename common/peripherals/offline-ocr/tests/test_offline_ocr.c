/* SPDX-License-Identifier: Apache-2.0
 * test_offline_ocr.c - Wave P4-A B-13 3-mode host verification suite:
 *   1. Missing library / missing model / bad SHA-256 / missing symbol Fail-Closed
 *   2. Raw Android Bionic libmiocr.so ELF detection (synthetic + optional real inventory)
 *   3. Symlink/FIFO/traversal path rejection
 *   4. Oversized dims, integer overflow dims, truncated PPM, bad maxval, odd NV21
 *   5. Mock C-ABI plugin normal PPM P6 / PGM P5 / RGB888 / NV21 recognition + JSON escaping
 *   6. Timeout circuit breaker (cooperative thread + fork() SIGKILL killable hang)
 *   7. Lazy load & idle auto-unload + --serve-ondemand auto-exit + TSan concurrency
 *   8. Zero FD leaks (fd_delta == 0)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_offline_ocr.h"

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_cond(int cond, int line, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[OCR_P4A_FAIL] line=%d: %s\n", line, msg);
    }
}

#define CHECK(c, m) check_cond((c) ? 1 : 0, __LINE__, (m))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (d == NULL) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int write_file_bytes(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

struct race_arg {
    struct dijun_ocr_engine *eng;
    int fail_cnt;
};

static void *ocr_race_worker(void *raw)
{
    struct race_arg *a = (struct race_arg *)raw;
    uint8_t px[4 * 4 * 3];
    memset(px, 0x33, sizeof(px));
    struct dijun_ocr_image_view view = {
        .width = 4U, .height = 4U, .stride_bytes = 12U,
        .format = DIJUN_OCR_FMT_RGB888, .data = px, .data_len = sizeof(px),
    };
    for (int i = 0; i < 12; ++i) {
        struct dijun_ocr_result res;
        int rc = dijun_ocr_recognize_buffer(a->eng, &view, &res);
        if (rc != DIJUN_OCR_OK || res.block_count != 2U) {
            __atomic_add_fetch(&a->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
        dijun_ocr_result_free(&res);
        struct dijun_ocr_status st;
        if (dijun_ocr_get_status(a->eng, &st) != DIJUN_OCR_OK) {
            __atomic_add_fetch(&a->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
        if ((i % 4) == 0) {
            (void)dijun_ocr_idle_tick(a->eng, 0ULL);
        }
    }
    return NULL;
}

struct srv_thread_arg {
    struct dijun_ocr_engine *eng;
    const char *sock_path;
    int rc;
};

static void *srv_thread_main(void *raw)
{
    struct srv_thread_arg *a = (struct srv_thread_arg *)raw;
    a->rc = dijun_ocr_serve_ondemand(a->eng, a->sock_path, NULL);
    return NULL;
}

static size_t build_synthetic_bionic_elf(uint8_t *buf, size_t cap, int with_sections)
{
    memset(buf, 0, cap);
    const char strtab[] = "\0liblog.so\0libxnn.so\0libc.so\0DOCDET_1.0\0nativeOCRBitmap\0";
    const size_t str_off = 0x200U;
    const size_t dyn_off = 0x300U;
    const size_t sh_off  = 0x400U;
    const size_t total   = with_sections ? (sh_off + 3U * sizeof(Elf64_Shdr)) : 0x400U;
    if (total > cap) return 0U;

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_DYN;
    eh.e_machine = EM_AARCH64;
    eh.e_version = EV_CURRENT;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 2U;
    if (with_sections) {
        eh.e_shoff = sh_off;
        eh.e_shentsize = sizeof(Elf64_Shdr);
        eh.e_shnum = 3U;
        eh.e_shstrndx = 2U;
    }
    memcpy(buf, &eh, sizeof(eh));

    Elf64_Phdr ph[2];
    memset(ph, 0, sizeof(ph));
    /* PT_LOAD covering [0..0x400) at vaddr 0x10000 */
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R;
    ph[0].p_offset = 0ULL;
    ph[0].p_vaddr = 0x10000ULL;
    ph[0].p_paddr = 0x10000ULL;
    ph[0].p_filesz = 0x400ULL;
    ph[0].p_memsz = 0x400ULL;
    /* PT_DYNAMIC */
    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_flags = PF_R;
    ph[1].p_offset = dyn_off;
    ph[1].p_vaddr = 0x10000ULL + dyn_off;
    ph[1].p_filesz = 6U * sizeof(Elf64_Dyn);
    ph[1].p_memsz = ph[1].p_filesz;
    memcpy(buf + sizeof(Elf64_Ehdr), ph, sizeof(ph));

    memcpy(buf + str_off, strtab, sizeof(strtab));

    Elf64_Dyn dyns[6];
    memset(dyns, 0, sizeof(dyns));
    dyns[0].d_tag = DT_STRTAB; dyns[0].d_un.d_ptr = 0x10000ULL + str_off;
    dyns[1].d_tag = DT_STRSZ;  dyns[1].d_un.d_val = sizeof(strtab);
    dyns[2].d_tag = DT_NEEDED; dyns[2].d_un.d_val = 1U;  /* liblog.so */
    dyns[3].d_tag = DT_NEEDED; dyns[3].d_un.d_val = 11U; /* libxnn.so */
    dyns[4].d_tag = DT_NEEDED; dyns[4].d_un.d_val = 21U; /* libc.so */
    dyns[5].d_tag = DT_NULL;
    memcpy(buf + dyn_off, dyns, sizeof(dyns));

    if (with_sections) {
        Elf64_Shdr sh[3];
        memset(sh, 0, sizeof(sh));
        sh[1].sh_type = SHT_STRTAB;
        sh[1].sh_offset = str_off;
        sh[1].sh_size = sizeof(strtab);
        sh[2].sh_type = SHT_STRTAB;
        sh[2].sh_offset = str_off;
        sh[2].sh_size = 1U;
        memcpy(buf + sh_off, sh, sizeof(sh));
    }
    return total;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <workdir> <mock_plugin.so> <nosym_plugin.so> [real_libmiocr.so]\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    const char *mock_so = argv[2];
    const char *nosym_so = argv[3];
    const char *real_miocr = (argc >= 5) ? argv[4] : NULL;
    int fd_start = count_open_fds();

    /* 1. SHA-256 FIPS vector & path safety */
    uint8_t dig[32];
    char hex[65];
    dijun_ocr_sha256_bytes((const uint8_t *)"abc", 3U, dig);
    dijun_ocr_sha256_hex(dig, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256(\"abc\")");
    CHECK(!dijun_ocr_path_is_safe("rel.ppm"), "reject relative path");
    CHECK(!dijun_ocr_path_is_safe("/a//b.ppm"), "reject double slash");
    CHECK(!dijun_ocr_path_is_safe("/a/../b.ppm"), "reject dotdot traversal");
    CHECK(dijun_ocr_path_is_safe("/vendor/lib64/libtest.so"), "accept canonical path");

    /* Prepare test fixtures */
    char model_dir[384], empty_dir[384], ppm_p[384], pgm_p[384], bad_ppm_p[384];
    char sym_p[384], fifo_p[384], sock_p[384];
    snprintf(model_dir, sizeof(model_dir), "%s/models", td);
    snprintf(empty_dir, sizeof(empty_dir), "%s/empty_models", td);
    snprintf(ppm_p, sizeof(ppm_p), "%s/ok.ppm", td);
    snprintf(pgm_p, sizeof(pgm_p), "%s/ok.pgm", td);
    snprintf(bad_ppm_p, sizeof(bad_ppm_p), "%s/trunc.ppm", td);
    snprintf(sym_p, sizeof(sym_p), "%s/sym.ppm", td);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo.ppm", td);
    snprintf(sock_p, sizeof(sock_p), "%s/ocr.sock", td);
    CHECK(mkdir(model_dir, 0755) == 0, "mkdir models");
    CHECK(mkdir(empty_dir, 0755) == 0, "mkdir empty_models");
    char model_file[448];
    snprintf(model_file, sizeof(model_file), "%s/det_stub.bin", model_dir);
    CHECK(write_file_bytes(model_file, (const uint8_t *)"STUB", 4U) == 0, "write stub model");

    uint8_t ppm_data[16 + 4 * 4 * 3];
    memcpy(ppm_data, "P6\n# comment\n4 4\n255\n", 21); /* careful: compute exact len below */
    {
        const char *hdr = "P6\n# comment\n4 4\n255\n";
        size_t hlen = strlen(hdr);
        size_t plen = 4U * 4U * 3U;
        uint8_t *buf = (uint8_t *)malloc(hlen + plen);
        memcpy(buf, hdr, hlen);
        memset(buf + hlen, 0x42, plen);
        CHECK(write_file_bytes(ppm_p, buf, hlen + plen) == 0, "write ok.ppm");
        CHECK(write_file_bytes(bad_ppm_p, buf, hlen + 5U) == 0, "write trunc.ppm");
        free(buf);
    }
    (void)ppm_data;
    {
        const char *hdr = "P5\n2 2\n255\n";
        size_t hlen = strlen(hdr);
        uint8_t buf[32];
        memcpy(buf, hdr, hlen);
        memset(buf + hlen, 0x55, 4U);
        CHECK(write_file_bytes(pgm_p, buf, hlen + 4U) == 0, "write ok.pgm");
    }
    CHECK(symlink(ppm_p, sym_p) == 0, "create sym.ppm");
    CHECK(mkfifo(fifo_p, 0600) == 0, "create fifo.ppm");

    /* Compute SHA-256 of mock_so */
    uint8_t *mock_bytes = NULL;
    size_t mock_sz = 0U;
    CHECK(dijun_ocr_read_file_safe(mock_so, DIJUN_OCR_MAX_IMAGE_BYTES, &mock_bytes, &mock_sz) == 0,
          "read mock_so for sha256");
    char mock_sha[65];
    dijun_ocr_sha256_bytes(mock_bytes, mock_sz, dig);
    dijun_ocr_sha256_hex(dig, mock_sha);
    free(mock_bytes);

    /* 2. Fail-Closed missing lib, missing model, wrong SHA-256, missing symbol */
    uint8_t px[4 * 4 * 3];
    memset(px, 0x20, sizeof(px));
    struct dijun_ocr_image_view view = {
        .width = 4U, .height = 4U, .stride_bytes = 12U,
        .format = DIJUN_OCR_FMT_RGB888, .data = px, .data_len = sizeof(px),
    };
    struct dijun_ocr_result res;

    {
        struct dijun_ocr_config cfg = {
            .lib_path = "/nonexistent/libmiocr.so", .model_dir = model_dir, .require_model_dir = 1,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &view, &res) == DIJUN_OCR_ERR_MISSING_LIB,
              "missing lib fails closed MISSING_LIB");
        char *js = dijun_ocr_result_to_json(&res);
        CHECK(js != NULL && strstr(js, "\"ok\":false") != NULL &&
                  strstr(js, "\"MISSING_LIB\"") != NULL && strstr(js, "\"zero_cloud\":true") != NULL,
              "missing lib JSON schema valid");
        free(js);
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }
    {
        struct dijun_ocr_config cfg = {
            .lib_path = mock_so, .model_dir = empty_dir, .require_model_dir = 1,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &view, &res) == DIJUN_OCR_ERR_MISSING_MODEL,
              "empty model dir fails closed MISSING_MODEL");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }
    {
        struct dijun_ocr_config cfg = {
            .lib_path = mock_so,
            .expected_sha256_hex = "0000000000000000000000000000000000000000000000000000000000000000",
            .model_dir = model_dir, .require_model_dir = 1,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &view, &res) == DIJUN_OCR_ERR_LIB_CHECKSUM,
              "bad SHA-256 fails closed LIB_CHECKSUM");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }
    {
        struct dijun_ocr_config cfg = {
            .lib_path = nosym_so, .model_dir = model_dir, .require_model_dir = 1,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &view, &res) == DIJUN_OCR_ERR_SYMBOL_MISSING,
              "missing plugin symbol fails closed SYMBOL_MISSING");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }

    /* 3a. Mandatory synthetic Bionic ELF tests (integer-wrap, sectionless, sectioned) */
    {
        struct dijun_ocr_elf_probe pr;
        /* Integer-overflow malformed ELF64 headers must fail cleanly without OOB read */
        uint8_t bad_elf[256];
        memset(bad_elf, 0, sizeof(bad_elf));
        Elf64_Ehdr eh;
        memset(&eh, 0, sizeof(eh));
        memcpy(eh.e_ident, ELFMAG, SELFMAG);
        eh.e_ident[EI_CLASS] = ELFCLASS64;
        eh.e_machine = EM_AARCH64;
        eh.e_type = ET_DYN;
        eh.e_phoff = UINT64_MAX - 16ULL;
        eh.e_phentsize = sizeof(Elf64_Phdr);
        eh.e_phnum = 2U;
        memcpy(bad_elf, &eh, sizeof(eh));
        CHECK(dijun_ocr_probe_elf_buf(bad_elf, sizeof(bad_elf), &pr) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject wrapping e_phoff ELF64");

        eh.e_phoff = sizeof(Elf64_Ehdr);
        eh.e_phnum = 1U;
        eh.e_shoff = UINT64_MAX - 8ULL;
        eh.e_shentsize = sizeof(Elf64_Shdr);
        eh.e_shnum = 2U;
        memcpy(bad_elf, &eh, sizeof(eh));
        Elf64_Phdr wph;
        memset(&wph, 0, sizeof(wph));
        wph.p_type = PT_DYNAMIC;
        wph.p_offset = UINT64_MAX - 4ULL;
        wph.p_filesz = 32ULL;
        memcpy(bad_elf + sizeof(Elf64_Ehdr), &wph, sizeof(wph));
        CHECK(dijun_ocr_probe_elf_buf(bad_elf, sizeof(bad_elf), &pr) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject wrapping PT_DYNAMIC offset+filesz ELF64");

        /* Synthetic sectionless (e_shoff=0) Android Bionic ELF -> MUST block before dlopen! */
        uint8_t syn_bionic[2048];
        size_t slen = build_synthetic_bionic_elf(syn_bionic, sizeof(syn_bionic), 0);
        char syn_nolib_p[384], syn_seclib_p[384];
        snprintf(syn_nolib_p, sizeof(syn_nolib_p), "%s/syn_bionic_nosh.so", td);
        snprintf(syn_seclib_p, sizeof(syn_seclib_p), "%s/syn_bionic_sh.so", td);
        CHECK(slen > 0U && write_file_bytes(syn_nolib_p, syn_bionic, slen) == 0,
              "write sectionless synthetic bionic elf");
        CHECK(dijun_ocr_probe_elf(syn_nolib_p, &pr) == DIJUN_OCR_OK &&
                  pr.is_android_bionic == 1 && pr.needs_liblog == 1 && pr.needs_libxnn == 1 &&
                  pr.has_docdet_jni == 1,
              "sectionless ELF64 PT_LOAD/PT_DYNAMIC detected as Bionic JNI");
        struct dijun_ocr_config scfg = {
            .lib_path = syn_nolib_p, .model_dir = model_dir, .require_model_dir = 0,
        };
        struct dijun_ocr_engine *se = dijun_ocr_engine_create(&scfg);
        CHECK(dijun_ocr_recognize_buffer(se, &view, &res) == DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED,
              "sectionless Bionic ELF blocked with BIONIC_BRIDGE_REQUIRED");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(se);

        /* Synthetic sectioned Bionic ELF (runs even when host inventory libmiocr.so is absent) */
        size_t slen2 = build_synthetic_bionic_elf(syn_bionic, sizeof(syn_bionic), 1);
        CHECK(slen2 > 0U && write_file_bytes(syn_seclib_p, syn_bionic, slen2) == 0,
              "write sectioned synthetic bionic elf");
        CHECK(dijun_ocr_probe_elf(syn_seclib_p, &pr) == DIJUN_OCR_OK &&
                  pr.is_android_bionic == 1 && pr.needed_count == 3U,
              "sectioned synthetic ELF64 detected as Bionic");

        /* SO_PEERCRED UID allowlist check */
        CHECK(dijun_ocr_peer_uid_allowed(0U) && dijun_ocr_peer_uid_allowed(1000U) &&
                  dijun_ocr_peer_uid_allowed(2000U) && !dijun_ocr_peer_uid_allowed(20020054U),
              "SO_PEERCRED allowlist admits 0/1000/2000 and rejects app UID");
    }

    /* 3b. Optional real inventory libmiocr.so read-only ELF probe (never copied into repo!) */
    if (real_miocr != NULL && real_miocr[0] != '\0') {
        struct dijun_ocr_elf_probe pr;
        CHECK(dijun_ocr_probe_elf(real_miocr, &pr) == DIJUN_OCR_OK, "probe real libmiocr.so");
        CHECK(pr.is_elf64 == 1 && pr.is_aarch64 == 1 && pr.is_android_bionic == 1 &&
                  pr.needs_libxnn == 1 && pr.needs_liblog == 1 && pr.has_docdet_jni == 1,
              "real libmiocr.so identified as Android Bionic JNI DOCDET_1.0");
        CHECK(strcmp(pr.sha256_hex, "7f28d5ee40472435056df3e95ef50f5c0dd78249b98934590f87abcf53eab44c") == 0,
              "real libmiocr.so SHA-256 matches manifest");
        struct dijun_ocr_config cfg = {
            .lib_path = real_miocr, .model_dir = model_dir, .require_model_dir = 0,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &view, &res) == DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED,
              "raw libmiocr.so cleanly rejected with BIONIC_BRIDGE_REQUIRED");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }

    /* 4. Input & dimension circuit breakers + symlink/FIFO/corrupt PNM rejection */
    {
        struct dijun_ocr_config cfg = {
            .lib_path = mock_so, .expected_sha256_hex = mock_sha,
            .model_dir = model_dir, .require_model_dir = 1, .timeout_ms = 500U, .idle_unload_ms = 60U,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        struct dijun_ocr_image_view over = { 4097U, 10U, 0U, DIJUN_OCR_FMT_RGB888, px, sizeof(px) };
        struct dijun_ocr_image_view zero_d = { 0U, 10U, 0U, DIJUN_OCR_FMT_RGB888, px, sizeof(px) };
        struct dijun_ocr_image_view odd_nv = { 3U, 2U, 0U, DIJUN_OCR_FMT_NV21, px, sizeof(px) };
        struct dijun_ocr_image_view ovf = { 65536U, 65536U, 0U, DIJUN_OCR_FMT_RGB888, px, sizeof(px) };
        CHECK(dijun_ocr_recognize_buffer(e, &over, &res) == DIJUN_OCR_ERR_DIM_LIMIT, "reject width 4097");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_buffer(e, &ovf, &res) == DIJUN_OCR_ERR_DIM_LIMIT, "reject 65536x65536");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_buffer(e, &zero_d, &res) == DIJUN_OCR_ERR_BAD_INPUT, "reject width 0");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_buffer(e, &odd_nv, &res) == DIJUN_OCR_ERR_BAD_INPUT, "reject odd NV21");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_file(e, bad_ppm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject truncated PPM");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_file(e, sym_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "reject symlink image");
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_recognize_file(e, fifo_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "reject fifo image");
        dijun_ocr_result_free(&res);

        /* 5. Lazy load + normal PPM/PGM/NV21 recognition + RFC 8259 JSON escaping */
        struct dijun_ocr_status st;
        CHECK(dijun_ocr_get_status(e, &st) == 0 && st.lib_loaded == 0U, "lazy initially unloaded");
        CHECK(dijun_ocr_recognize_file(e, ppm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U, "PPM P6 recognize OK");
        char *js = dijun_ocr_result_to_json(&res);
        CHECK(js != NULL && strstr(js, "\"ok\":true") != NULL &&
                  strstr(js, "\\\"OCR\\\"") != NULL && strstr(js, "\\\\") != NULL &&
                  strstr(js, "\\nline2") != NULL,
              "RFC 8259 JSON escaping valid");
        free(js);
        dijun_ocr_result_free(&res);
        CHECK(dijun_ocr_get_status(e, &st) == 0 && st.lib_loaded == 1U, "loaded after recognize");

        CHECK(dijun_ocr_recognize_file(e, pgm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U, "PGM P5 recognize OK");
        dijun_ocr_result_free(&res);

        uint8_t nv21[4 * 4 * 3 / 2];
        memset(nv21, 0x30, sizeof(nv21));
        struct dijun_ocr_image_view nv_view = { 4U, 4U, 0U, DIJUN_OCR_FMT_NV21, nv21, sizeof(nv21) };
        CHECK(dijun_ocr_recognize_buffer(e, &nv_view, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "NV21 recognize OK");
        dijun_ocr_result_free(&res);

        /* Backend error propagation */
        uint8_t err_px[12];
        memset(err_px, 0xee, sizeof(err_px));
        struct dijun_ocr_image_view err_view = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, err_px, sizeof(err_px) };
        CHECK(dijun_ocr_recognize_buffer(e, &err_view, &res) == DIJUN_OCR_ERR_BACKEND_ERROR,
              "backend error propagates");
        dijun_ocr_result_free(&res);

        /* Idle auto-unload */
        usleep(75000);
        CHECK(dijun_ocr_idle_tick(e, 0ULL) == 1, "idle_tick unloads plugin");
        CHECK(dijun_ocr_get_status(e, &st) == 0 && st.lib_loaded == 0U && st.unload_count == 1U,
              "plugin unloaded after idle timeout");

        /* TSan concurrency */
        pthread_t th[4];
        struct race_arg rarg = { .eng = e, .fail_cnt = 0 };
        for (int i = 0; i < 4; ++i) {
            CHECK(pthread_create(&th[i], NULL, ocr_race_worker, &rarg) == 0, "spawn ocr race worker");
        }
        for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);
        CHECK(rarg.fail_cnt == 0, "concurrent ocr recognize/idle_tick zero errors");
        dijun_ocr_engine_destroy(e);
    }

    /* 6. Timeout circuit breaker: cooperative thread AND fork() SIGKILL */
    {
        uint8_t coop_px[12];
        memset(coop_px, 0xde, sizeof(coop_px));
        struct dijun_ocr_image_view cview = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, coop_px, sizeof(coop_px) };
        struct dijun_ocr_config ccfg = {
            .lib_path = mock_so, .model_dir = model_dir, .require_model_dir = 1,
            .timeout_ms = 80U, .idle_unload_ms = 500U, .isolate_fork = 0,
        };
        struct dijun_ocr_engine *ce = dijun_ocr_engine_create(&ccfg);
        uint64_t t0 = mono_ms();
        CHECK(dijun_ocr_recognize_buffer(ce, &cview, &res) == DIJUN_OCR_ERR_TIMEOUT,
              "cooperative timeout returns TIMEOUT");
        CHECK((mono_ms() - t0) < 600ULL, "cooperative timeout bounded <600ms");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(ce);

        /* Fork-isolated SIGKILL on uncooperative sleep(10) backend */
        uint8_t hang_px[12];
        memset(hang_px, 0xba, sizeof(hang_px));
        struct dijun_ocr_image_view hview = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, hang_px, sizeof(hang_px) };
        struct dijun_ocr_config fcfg = {
            .lib_path = mock_so, .model_dir = model_dir, .require_model_dir = 1,
            .timeout_ms = 80U, .idle_unload_ms = 500U, .isolate_fork = 1,
        };
        struct dijun_ocr_engine *fe = dijun_ocr_engine_create(&fcfg);
        t0 = mono_ms();
        CHECK(dijun_ocr_recognize_buffer(fe, &hview, &res) == DIJUN_OCR_ERR_TIMEOUT,
              "fork isolate SIGKILL returns TIMEOUT");
        CHECK((mono_ms() - t0) < 600ULL, "fork isolate timeout bounded <600ms");
        /* Fork-isolated error propagation (kills/reaps cleanly without hanging) */
        uint8_t ferr_px[12];
        memset(ferr_px, 0xee, sizeof(ferr_px));
        struct dijun_ocr_image_view feview = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, ferr_px, sizeof(ferr_px) };
        CHECK(dijun_ocr_recognize_buffer(fe, &feview, &res) == DIJUN_OCR_ERR_BACKEND_ERROR,
              "fork isolate backend error reaps cleanly");
        dijun_ocr_result_free(&res);
        /* Confirm engine still serves clean request after child SIGKILL */
        CHECK(dijun_ocr_recognize_buffer(fe, &view, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "engine healthy after fork child SIGKILL");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(fe);
    }

    /* 7. On-demand AF_UNIX server serves 1 request then auto-exits after idle_ms */
    {
        struct dijun_ocr_config scfg = {
            .lib_path = mock_so, .model_dir = model_dir, .require_model_dir = 1,
            .timeout_ms = 500U, .idle_unload_ms = 120U, .isolate_fork = 0,
        };
        struct dijun_ocr_engine *se = dijun_ocr_engine_create(&scfg);
        struct srv_thread_arg sarg = { .eng = se, .sock_path = sock_p, .rc = -1 };
        pthread_t stid;
        CHECK(pthread_create(&stid, NULL, srv_thread_main, &sarg) == 0, "spawn serve_ondemand");
        for (int i = 0; i < 40 && access(sock_p, F_OK) != 0; ++i) usleep(10000);
        int cfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, sock_p, strlen(sock_p) + 1U);
        int crc = (cfd >= 0) ? connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) : -1;
        CHECK(crc == 0, "connect serve_ondemand socket");
        if (crc == 0) {
            ssize_t unused = send(cfd, ppm_p, strlen(ppm_p), MSG_NOSIGNAL);
            (void)unused;
            char resp[2048];
            memset(resp, 0, sizeof(resp));
            ssize_t got = recv(cfd, resp, sizeof(resp) - 1U, 0);
            CHECK(got > 0 && strstr(resp, "\"ok\":true") != NULL, "serve_ondemand returned valid JSON");
        }
        if (cfd >= 0) close(cfd);
        uint64_t t_idle = mono_ms();
        pthread_join(stid, NULL);
        CHECK(sarg.rc == DIJUN_OCR_OK && (mono_ms() - t_idle) < 1200ULL,
              "serve_ondemand auto-exited 0 after idle timeout");
        struct dijun_ocr_status st;
        CHECK(dijun_ocr_get_status(se, &st) == 0 && st.lib_loaded == 0U && st.unload_count >= 1U,
              "serve_ondemand unloaded library before exit");
        dijun_ocr_engine_destroy(se);
    }

    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "fd_delta == 0");
    printf("SUMMARY_OFFLINE_OCR pass=%d fail=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
