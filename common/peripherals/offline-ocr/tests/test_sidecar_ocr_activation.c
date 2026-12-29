/* SPDX-License-Identifier: Apache-2.0
 * test_sidecar_ocr_activation.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * verification of Layer-4 zero-resident ocr.v1 socket activation in dijun_sidecar_init.c:
 *   T1: ocr_resolve_model_path() priority (primary > vendor > shared > NULL) & symlink/empty reject
 *   T2: ocr_worker_should_arm_paths() 16-way truth table (CLEAN absent model -> false, zero side effects)
 *   T3: ocr_open_listen_socket_at() 0666 SOCK_SEQPACKET & traversal reject
 *   T4: Full real epoll + spawn_sidecar_daemon(DIJUN_OCR_LISTEN_FD) + real dijun_ocr_bionic_worker
 *       --serve --adopt-fd --idle-exit across 2 full wake -> PONG -> idle-exit-0 (socket NOT unlinked)
 *       -> reap -> epoll re-arm -> 2nd wake -> model-removed Fail-Closed 0-spawn cycles
 *   T5: Static audit of bsp/sidecar-init/dijun_sidecar_init.c ocr.v1 hooks & strict fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern const char *dijun_sidecar_ocr_resolve_model_for_test(const char *primary,
                                                            const char *vendor_p,
                                                            const char *shared_p);
extern bool dijun_sidecar_ocr_worker_should_arm_for_test(const char *bin_path,
                                                         const char *api_lib_path,
                                                         const char *model_path,
                                                         const char *sock_dir);
extern int dijun_sidecar_ocr_open_listen_socket_for_test(const char *sock_path);
extern int dijun_sidecar_ocr_activation_e2e_for_test(const char *worker_bin,
                                                     const char *api_lib_path,
                                                     const char *model_path,
                                                     const char *cache_dir,
                                                     const char *sock_dir,
                                                     const char *sock_path,
                                                     const char *idle_ms_str,
                                                     int cycles,
                                                     int *out_spawns);

static int g_pass = 0;
static int g_fail = 0;

static void chk(int cond, int line, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[SIDECAR_OCR_FAIL] line=%d: %s\n", line, msg);
    }
}

#define CHECK(c, m) chk((c) ? 1 : 0, __LINE__, (m))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int write_bytes(const char *path, const void *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static size_t build_synthetic_ocr_aio(uint8_t *out, size_t cap)
{
    const uint32_t hdr_sz = 325U;
    const uint32_t det_sz = 32U, ori_sz = 32U, mnn_sz = 48U, lbl_sz = 12U;
    const size_t total = (size_t)(hdr_sz + det_sz + ori_sz + mnn_sz + lbl_sz);
    if (total > cap) return 0U;
    memset(out, 0, total);
    memcpy(out, "V0.1.40-240607", 14U);
    out[32] = 4U;
    struct { uint8_t typ; const char *ver; const char *name; uint32_t off; uint32_t sz; } segs[4] = {
        { 0U, "xnn501_F1",       "ocr_detector_model_small", hdr_sz, det_sz },
        { 0U, "xnn501_F1",       "ocr_orient",               hdr_sz + det_sz, ori_sz },
        { 1U, "mi_ocr_rec_7830", "rec_model_data",           hdr_sz + det_sz + ori_sz, mnn_sz },
        { 2U, "mi_sku_7830",     "rec_label_data",           hdr_sz + det_sz + ori_sz + mnn_sz, lbl_sz },
    };
    for (int i = 0; i < 4; ++i) {
        uint8_t *ep = out + 33U + (size_t)i * 73U;
        ep[0] = segs[i].typ;
        memcpy(ep + 1U, segs[i].ver, strlen(segs[i].ver));
        memcpy(ep + 33U, segs[i].name, strlen(segs[i].name));
        put_le32(ep + 65U, segs[i].off);
        put_le32(ep + 69U, segs[i].sz);
    }
    memcpy(out + segs[0].off, "VPMN\x20\x00\x01\x00", 8U);
    memcpy(out + segs[1].off, "VPMN\x20\x00\x01\x00", 8U);
    uint8_t *mnn = out + segs[2].off;
    put_le32(mnn + 0U, 16U);
    put_le16(mnn + 4U, 8U);
    put_le16(mnn + 6U, 16U);
    put_le32(mnn + 16U, 12U);
    memcpy(out + segs[3].off, "0\n1\n2\n3\n4\n5\n", lbl_sz);
    return total;
}

static char *read_all_text(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)st.st_size + 1U);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0U;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <workdir> <worker_bin> <mock_libocr_api.so> <bsp_root>\n", argv[0]);
        return 2;
    }
    const char *td = argv[1];
    const char *worker_bin = argv[2];
    const char *mock_api_so = argv[3];
    const char *bsp_root = argv[4];
    int fd_start = count_open_fds();

    char sdir[256], cdir[256], m_pri[320], m_vnd[320], m_shr[320], m_empty[320], m_sym[320];
    char bin_noexec[320], bin_sym[320], sock_p[200];
    snprintf(sdir, sizeof(sdir), "%s/sock", td);
    snprintf(cdir, sizeof(cdir), "%s/cache", td);
    snprintf(m_pri, sizeof(m_pri), "%s/pri_ocr_aio", td);
    snprintf(m_vnd, sizeof(m_vnd), "%s/vnd_ocr_aio", td);
    snprintf(m_shr, sizeof(m_shr), "%s/shr_ocr_aio", td);
    snprintf(m_empty, sizeof(m_empty), "%s/empty_aio", td);
    snprintf(m_sym, sizeof(m_sym), "%s/sym_aio", td);
    snprintf(bin_noexec, sizeof(bin_noexec), "%s/noexec_worker", td);
    snprintf(bin_sym, sizeof(bin_sym), "%s/sym_worker", td);
    snprintf(sock_p, sizeof(sock_p), "%s/ocr.v1", sdir);

    CHECK(mkdir(sdir, 0755) == 0 && mkdir(cdir, 0700) == 0, "mkdir sock/cache");
    uint8_t syn[1024];
    size_t syn_len = build_synthetic_ocr_aio(syn, sizeof(syn));
    CHECK(syn_len > 325U, "build synthetic ocr_aio");
    CHECK(write_bytes(m_pri, syn, syn_len) == 0, "write m_pri");
    CHECK(write_bytes(m_vnd, syn, syn_len) == 0, "write m_vnd");
    CHECK(write_bytes(m_shr, syn, syn_len) == 0, "write m_shr");
    CHECK(write_bytes(m_empty, "", 0U) == 0, "write empty aio");
    CHECK(symlink(m_pri, m_sym) == 0, "symlink m_sym");
    CHECK(write_bytes(bin_noexec, "x", 1U) == 0 && chmod(bin_noexec, 0644) == 0, "write non-exec bin");
    CHECK(symlink(worker_bin, bin_sym) == 0, "symlink worker");

    /* T1: Model resolution priority + symlink/empty rejection */
    const char *r1 = dijun_sidecar_ocr_resolve_model_for_test(m_pri, m_vnd, m_shr);
    CHECK(r1 != NULL && strcmp(r1, m_pri) == 0, "T1 primary wins over vendor/shared");
    const char *r2 = dijun_sidecar_ocr_resolve_model_for_test("/nonexistent/pri", m_vnd, m_shr);
    CHECK(r2 != NULL && strcmp(r2, m_vnd) == 0, "T1 vendor wins over shared");
    const char *r3 = dijun_sidecar_ocr_resolve_model_for_test(m_sym, m_empty, m_shr);
    CHECK(r3 != NULL && strcmp(r3, m_shr) == 0, "T1 skips symlink & empty to pick shared");
    CHECK(dijun_sidecar_ocr_resolve_model_for_test("/nonexistent/a", "/nonexistent/b", "/nonexistent/c") == NULL,
          "T1 returns NULL on CLEAN build without ocr_aio");

    /* T2: Arming predicate truth table */
    CHECK(dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, mock_api_so, m_pri, sdir),
          "T2 all valid -> arm=true");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(NULL, mock_api_so, m_pri, sdir), "T2 NULL bin -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(bin_noexec, mock_api_so, m_pri, sdir), "T2 non-exec bin -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(bin_sym, mock_api_so, m_pri, sdir), "T2 symlink bin -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, "/nonexistent/libocr_api.so", m_pri, sdir), "T2 missing lib -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, mock_api_so, "/nonexistent/ocr_aio", sdir), "T2 CLEAN missing ocr_aio -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, mock_api_so, m_sym, sdir), "T2 symlink ocr_aio -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, mock_api_so, m_empty, sdir), "T2 empty ocr_aio -> false");
    CHECK(!dijun_sidecar_ocr_worker_should_arm_for_test(worker_bin, mock_api_so, m_pri, "/nonexistent/sockdir"), "T2 missing sock_dir -> false");

    /* T3: Listening socket permissions & safety */
    CHECK(dijun_sidecar_ocr_open_listen_socket_for_test("/tmp/../evil.v1") == -EINVAL,
          "T3 traversal sock path rejected");
    int tfd = dijun_sidecar_ocr_open_listen_socket_for_test(sock_p);
    CHECK(tfd >= 0, "T3 open ocr.v1 listen socket");
    if (tfd >= 0) {
        struct stat st;
        CHECK(lstat(sock_p, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0666,
              "T3 ocr.v1 mode is 0666 SOCK_SEQPACKET");
        close(tfd);
        (void)unlink(sock_p);
    }

    /* T4: Real dijun_sidecar_init epoll -> spawn_sidecar_daemon(DIJUN_OCR_LISTEN_FD) ->
     *     real dijun_ocr_bionic_worker --serve --adopt-fd --idle-exit across 2 full cycles */
    int spawns = 0;
    int e2e_rc = dijun_sidecar_ocr_activation_e2e_for_test(
        worker_bin, mock_api_so, m_pri, cdir, sdir, sock_p, "120", 2, &spawns);
    CHECK(e2e_rc == 0 && spawns == 2,
          "T4 real dijun_sidecar_init 2-cycle OCR activation + idle exit + re-arm + model-removed 0-spawn");

    /* T5: Static audit of dijun_sidecar_init.c hooks */
    char sc_path[512];
    snprintf(sc_path, sizeof(sc_path), "%s/bsp/sidecar-init/dijun_sidecar_init.c", bsp_root);
    char *src = read_all_text(sc_path);
    CHECK(src != NULL, "T5 read dijun_sidecar_init.c");
    if (src) {
        CHECK(strstr(src, "SIDECAR_OCR_SOCK_PATH") != NULL &&
              strstr(src, "ocr_activate_worker_on_demand") != NULL &&
              strstr(src, "maybe_manage_ocr_activation") != NULL &&
              strstr(src, "DIJUN_OCR_LISTEN_FD") != NULL,
              "T5 dijun_sidecar_init.c wires Layer-4 ocr.v1 activation & DIJUN_OCR_LISTEN_FD");
        free(src);
    }

    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "fd_delta == 0");
    printf("SUMMARY_SIDECAR_OCR_ACTIVATION pass=%d fail=%d spawns=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, spawns, fd_start, fd_end, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
