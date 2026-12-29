/* SPDX-License-Identifier: Apache-2.0
 * test_b13_plan1_e2e.c - Wave P4-A B-13 Plan 1 full-pipeline 3-mode host suite:
 *   1. ocr_aio container parser positive + malformed/overflow/encrypted/symlink negative cases
 *      (plus optional read-only validation of real ocr_aio when explicitly passed on CLI)
 *   2. Direct worker protocol fuzz/negative tests (bad magic, truncated frame, >64MiB cap, idle exit)
 *   3. Real end-to-end chain: dijun_offline_ocr engine -> libdijun_miocr_capi_bridge.so ->
 *      dijun_ocr_bionic_worker -> dlopen(libocr_api_mock.so) across PPM/PGM/RGB/RGBA/GRAY/NV21/blank
 *   4. Fail-Closed missing ocr_aio (-1005), missing libocr_api (-1004), missing worker (-1004),
 *      bad SHA-256 (-1008), missing symbol (-1007), symlink & traversal rejection (-1009)
 *   5. Timeout SIGKILL + waitpid reaping on wedged worker (0xba sleep(10)) + zero FD leaks
 *   6. Multi-threaded TSan concurrency across Plan 1 bridge
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_ocr_aio.h"
#include "dijun_ocr_worker_proto.h"
#include "dijun_offline_ocr.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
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
        fprintf(stderr, "[OCR_PLAN1_FAIL] line=%d: %s\n", line, msg);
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

static int write_bytes(const char *path, const uint8_t *data, size_t len)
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

/* Builds a valid synthetic 4-model plaintext V0.1.40-240607 ocr_aio container */
static size_t build_synthetic_ocr_aio(uint8_t *out, size_t cap)
{
    const uint32_t hdr_sz = 33U + 4U * 73U; /* 325 == 0x145 */
    const uint32_t det_sz = 32U;
    const uint32_t ori_sz = 32U;
    const uint32_t mnn_sz = 48U;
    const uint32_t lbl_sz = 12U;
    const size_t total = (size_t)(hdr_sz + det_sz + ori_sz + mnn_sz + lbl_sz);
    if (total > cap) return 0U;

    memset(out, 0, total);
    memcpy(out, "V0.1.40-240607", 14U);
    out[32] = 4U;

    struct {
        uint8_t typ;
        const char *ver;
        const char *name;
        uint32_t off;
        uint32_t sz;
    } segs[4] = {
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

    /* Plaintext VPMN headers */
    memcpy(out + segs[0].off, "VPMN\x20\x00\x01\x00", 8U);
    memcpy(out + segs[1].off, "VPMN\x20\x00\x01\x00", 8U);
    /* Minimal valid MNN FlatBuffer: root_off=16, vtable_off=4, vtable_rel=12, vt_sz=8, obj_sz=16 */
    uint8_t *mnn = out + segs[2].off;
    put_le32(mnn + 0U, 16U);   /* root_off */
    put_le16(mnn + 4U, 8U);    /* vtable size */
    put_le16(mnn + 6U, 16U);   /* object size */
    put_le32(mnn + 16U, 12U);  /* vtable_rel = 16 - 4 = 12 */
    /* Plaintext UTF-8 label table */
    memcpy(out + segs[3].off, "0\n1\n2\n3\n4\n5\n", lbl_sz);
    return total;
}

static void clear_bridge_env(void)
{
    unsetenv("DIJUN_OCR_SIDECAR_SOCK");
    unsetenv("DIJUN_OCR_WORKER_MODE");
    unsetenv("DIJUN_OCR_WORKER_BIN");
    unsetenv("DIJUN_OCR_API_LIB");
    unsetenv("DIJUN_OCR_API_SHA256");
    unsetenv("DIJUN_OCR_AIO_MODEL");
    unsetenv("DIJUN_OCR_SIDECAR_AIO_MODEL");
    unsetenv("DIJUN_OCR_TIMEOUT_MS");
    unsetenv("DIJUN_OCR_LISTEN_FD");
}

static int run_worker_check_uid(const char *worker_bin, uint32_t uid)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDOUT_FILENO);
            (void)dup2(dn, STDERR_FILENO);
            if (dn > STDERR_FILENO) close(dn);
        }
        char ubuf[32];
        snprintf(ubuf, sizeof(ubuf), "%u", uid);
        char *wargv[] = { (char *)worker_bin, (char *)"--check-peer-uid", ubuf, NULL };
        execv(worker_bin, wargv);
        _exit(127);
    }
    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(wst) ? WEXITSTATUS(wst) : -1;
}

static int wait_pid_dead(pid_t pid, uint64_t max_ms)
{
    if (pid <= 1) return 0;
    uint64_t end = mono_ms() + max_ms;
    while (mono_ms() < end) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return 1;
        }
        usleep(10000);
    }
    return (kill(pid, 0) != 0 && errno == ESRCH) ? 1 : 0;
}

static pid_t read_pid_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1) v = -1;
    fclose(f);
    return (pid_t)v;
}

static int send_raw_frame_to_worker(const char *worker_bin, const char *api_so,
                                    const char *aio_file, const char *cache_dir,
                                    const void *bytes, size_t len,
                                    struct dijun_ocr_wire_resp_hdr *out_resp,
                                    int *out_got_resp)
{
    *out_got_resp = 0;
    int p_in[2], p_out[2];
    if (pipe2(p_in, O_CLOEXEC) != 0) return -1;
    if (pipe2(p_out, O_CLOEXEC) != 0) { close(p_in[0]); close(p_in[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(p_in[0], STDIN_FILENO);
        dup2(p_out[1], STDOUT_FILENO);
        close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
        char *argv[] = {
            (char *)worker_bin, (char *)"--oneshot",
            (char *)"--lib", (char *)api_so,
            (char *)"--model", (char *)aio_file,
            (char *)"--cache-dir", (char *)cache_dir,
            NULL
        };
        execv(worker_bin, argv);
        _exit(127);
    }
    close(p_in[0]);
    close(p_out[1]);
    if (len > 0U) {
        ssize_t w = write(p_in[1], bytes, len);
        (void)w;
    }
    close(p_in[1]);
    size_t got = 0U;
    uint8_t *dst = (uint8_t *)out_resp;
    while (got < sizeof(*out_resp)) {
        ssize_t r = read(p_out[0], dst + got, sizeof(*out_resp) - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(p_out[0]);
    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    if (got == sizeof(*out_resp)) {
        *out_got_resp = 1;
    }
    return 0;
}

struct plan1_race_arg {
    struct dijun_ocr_engine *eng;
    int fail_cnt;
};

static void *plan1_race_worker(void *raw)
{
    struct plan1_race_arg *a = (struct plan1_race_arg *)raw;
    uint8_t rgba[4 * 4 * 4];
    memset(rgba, 0x44, sizeof(rgba));
    struct dijun_ocr_image_view v = {
        .width = 4U, .height = 4U, .stride_bytes = 16U,
        .format = DIJUN_OCR_FMT_RGBA8888, .data = rgba, .data_len = sizeof(rgba),
    };
    for (int i = 0; i < 6; ++i) {
        struct dijun_ocr_result res;
        int rc = dijun_ocr_recognize_buffer(a->eng, &v, &res);
        if (rc != DIJUN_OCR_OK || res.block_count != 2U) {
            __atomic_add_fetch(&a->fail_cnt, 1, __ATOMIC_ACQ_REL);
        }
        dijun_ocr_result_free(&res);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 6) {
        fprintf(stderr,
                "Usage: %s <workdir> <bridge.so> <worker_bin> <mock_libocr_api.so> <nosym.so> [real_ocr_aio]\n",
                argv[0]);
        return 2;
    }
    const char *td = argv[1];
    const char *bridge_so = argv[2];
    const char *worker_bin = argv[3];
    const char *mock_api_so = argv[4];
    const char *nosym_so = argv[5];
    const char *real_aio = (argc >= 7 && argv[6][0] != '\0') ? argv[6] : NULL;
    int fd_start = count_open_fds();

    /* Prepare work fixtures */
    char model_dir[384], cache_dir[384], aio_p[448], ppm_p[384], pgm_p[384];
    char sym_aio[384], sym_api[384], sym_worker[384];
    snprintf(model_dir, sizeof(model_dir), "%s/models", td);
    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", td);
    snprintf(aio_p, sizeof(aio_p), "%s/ocr_aio", model_dir);
    snprintf(ppm_p, sizeof(ppm_p), "%s/sample.ppm", td);
    snprintf(pgm_p, sizeof(pgm_p), "%s/sample.pgm", td);
    snprintf(sym_aio, sizeof(sym_aio), "%s/sym_ocr_aio", td);
    snprintf(sym_api, sizeof(sym_api), "%s/sym_libocr_api.so", td);
    snprintf(sym_worker, sizeof(sym_worker), "%s/sym_worker", td);

    CHECK(mkdir(model_dir, 0755) == 0, "mkdir model_dir");
    CHECK(mkdir(cache_dir, 0700) == 0, "mkdir cache_dir");

    uint8_t syn_aio[1024];
    size_t syn_len = build_synthetic_ocr_aio(syn_aio, sizeof(syn_aio));
    CHECK(syn_len == 325U + 32U + 32U + 48U + 12U, "synthetic ocr_aio exact size");
    CHECK(write_bytes(aio_p, syn_aio, syn_len) == 0, "write synthetic ocr_aio");
    CHECK(symlink(aio_p, sym_aio) == 0, "create sym_ocr_aio");
    CHECK(symlink(mock_api_so, sym_api) == 0, "create sym_libocr_api.so");
    CHECK(symlink(worker_bin, sym_worker) == 0, "create sym_worker");

    /* 1. ocr_aio parser positive & negative tests */
    {
        struct dijun_ocr_aio_info info;
        CHECK(dijun_ocr_aio_validate_file(aio_p, &info) == DIJUN_OCR_OK &&
                  strcmp(info.file_version, "V0.1.40-240607") == 0 &&
                  info.model_num == 4U && info.header_bytes == 325U && info.required_mask == 0x0FU,
              "synthetic ocr_aio parses cleanly");

        uint8_t mut[1024];
        /* Wrong version */
        memcpy(mut, syn_aio, syn_len);
        memcpy(mut, "V9.9.99-000000", 14U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject wrong ocr_aio version");
        /* model_num = 0 and 21 */
        memcpy(mut, syn_aio, syn_len);
        mut[32] = 0U;
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject model_num=0");
        mut[32] = 21U;
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject model_num=21");
        /* Integer wrap in start_offset + model_size */
        memcpy(mut, syn_aio, syn_len);
        put_le32(mut + 33U + 65U, 0xFFFFFFF0U);
        put_le32(mut + 33U + 69U, 0x20U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject wrapping start_offset + model_size");
        /* start_offset inside header (< 325) */
        memcpy(mut, syn_aio, syn_len);
        put_le32(mut + 33U + 65U, 100U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject start_offset overlapping header");
        /* Overlapping segments */
        memcpy(mut, syn_aio, syn_len);
        put_le32(mut + 33U + 73U + 65U, 325U + 16U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject overlapping segments");
        /* Encrypted ModelHdr rejected Fail-Closed */
        memcpy(mut, syn_aio, syn_len);
        memcpy(mut + 325U, "ModelHdr", 8U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject encrypted ModelHdr segment");
        /* Bad VPMN magic */
        memcpy(mut, syn_aio, syn_len);
        memcpy(mut + 325U, "XXXX", 4U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject non-VPMN magic on type 0");
        /* Bad MNN FlatBuffer root_off */
        memcpy(mut, syn_aio, syn_len);
        put_le32(mut + 325U + 64U, 999999U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject corrupt MNN FlatBuffer root_off");
        /* Missing required model name */
        memcpy(mut, syn_aio, syn_len);
        memcpy(mut + 33U + 3U * 73U + 33U, "other_label_xx", 14U);
        CHECK(dijun_ocr_aio_validate_buf(mut, syn_len, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject missing required rec_label_data");
        /* Truncated buffer */
        CHECK(dijun_ocr_aio_validate_buf(syn_aio, syn_len - 4U, NULL) == DIJUN_OCR_ERR_BAD_INPUT,
              "reject truncated ocr_aio");
        /* Symlink & missing file */
        CHECK(dijun_ocr_aio_validate_file(sym_aio, NULL) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "reject symlink ocr_aio");
        CHECK(dijun_ocr_aio_validate_file("/nonexistent/path/ocr_aio", NULL) == DIJUN_OCR_ERR_MISSING_MODEL,
              "missing ocr_aio returns MISSING_MODEL (-1005)");
    }

    /* Optional real ocr_aio validation (when explicitly passed via CLI, never hardcoded) */
    if (real_aio != NULL) {
        struct dijun_ocr_aio_info rinfo;
        int rrc = dijun_ocr_aio_validate_file(real_aio, &rinfo);
        CHECK(rrc == DIJUN_OCR_OK, "real ocr_aio validates cleanly");
        CHECK(rinfo.model_num == 4U && rinfo.header_bytes == 325U && rinfo.file_size == 3872141ULL,
              "real ocr_aio header/size matches 325B / 3872141B");
        CHECK(strcmp(rinfo.sha256_hex,
                     "45bd9fd06a6d6d9d9096efa0482e48891cf08a2e40428e22bb3ea65855c20d70") == 0,
              "real ocr_aio SHA-256 matches stock manifest");
    }

    /* Prepare PPM & PGM samples */
    {
        const char *hdr = "P6\n4 4\n255\n";
        uint8_t buf[128];
        size_t hl = strlen(hdr);
        memcpy(buf, hdr, hl);
        memset(buf + hl, 0x33, 4U * 4U * 3U);
        CHECK(write_bytes(ppm_p, buf, hl + 4U * 4U * 3U) == 0, "write sample.ppm");
    }
    {
        const char *hdr = "P5\n4 4\n255\n";
        uint8_t buf[64];
        size_t hl = strlen(hdr);
        memcpy(buf, hdr, hl);
        memset(buf + hl, 0x55, 16U);
        CHECK(write_bytes(pgm_p, buf, hl + 16U) == 0, "write sample.pgm");
    }

    /* Compute SHA-256 of mock_api_so */
    char mock_api_sha[65];
    {
        uint8_t *b = NULL;
        size_t bl = 0U;
        CHECK(dijun_ocr_read_file_safe(mock_api_so, DIJUN_OCR_MAX_IMAGE_BYTES, &b, &bl) == 0,
              "read mock_api_so");
        uint8_t dig[32];
        dijun_ocr_sha256_bytes(b, bl, dig);
        dijun_ocr_sha256_hex(dig, mock_api_sha);
        free(b);
    }

    /* 2. Direct worker protocol negative tests: bad magic, >64MiB cap, truncated payload */
    {
        struct dijun_ocr_wire_req_hdr bad;
        struct dijun_ocr_wire_resp_hdr resp;
        int got = 0;

        memset(&bad, 0, sizeof(bad));
        bad.magic = 0xDEADBEEFU;
        bad.version = DIJUN_OCR_PROTO_VERSION;
        bad.msg_type = DIJUN_OCR_MSG_RECOGNIZE_REQ;
        CHECK(send_raw_frame_to_worker(worker_bin, mock_api_so, aio_p, cache_dir,
                                       &bad, sizeof(bad), &resp, &got) == 0 &&
                  got == 1 && resp.status_code == DIJUN_OCR_ERR_BAD_INPUT,
              "worker rejects bad protocol magic");

        memset(&bad, 0, sizeof(bad));
        bad.magic = DIJUN_OCR_PROTO_MAGIC;
        bad.version = DIJUN_OCR_PROTO_VERSION;
        bad.msg_type = DIJUN_OCR_MSG_RECOGNIZE_REQ;
        bad.payload_bytes = DIJUN_OCR_MAX_IMAGE_BYTES + 1U;
        CHECK(send_raw_frame_to_worker(worker_bin, mock_api_so, aio_p, cache_dir,
                                       &bad, sizeof(bad), &resp, &got) == 0 &&
                  got == 1 && resp.status_code == DIJUN_OCR_ERR_DIM_LIMIT,
              "worker rejects oversized payload_bytes > 64MiB before malloc");

        memset(&bad, 0, sizeof(bad));
        bad.magic = DIJUN_OCR_PROTO_MAGIC;
        bad.version = DIJUN_OCR_PROTO_VERSION;
        bad.msg_type = DIJUN_OCR_MSG_RECOGNIZE_REQ;
        bad.width = 4U; bad.height = 4U; bad.pixel_format = DIJUN_OCR_FMT_RGB888;
        bad.payload_bytes = 48U;
        uint8_t trunc[sizeof(bad) + 10U];
        memcpy(trunc, &bad, sizeof(bad));
        memset(trunc + sizeof(bad), 0x11, 10U);
        CHECK(send_raw_frame_to_worker(worker_bin, mock_api_so, aio_p, cache_dir,
                                       trunc, sizeof(trunc), &resp, &got) == 0 &&
                  got == 1 && resp.status_code == DIJUN_OCR_ERR_IO_ERROR,
              "worker rejects truncated payload cleanly");
    }

    /* 3. Worker short-idle auto-exit mode (zero resident) */
    {
        int p_in[2], p_out[2];
        CHECK(pipe2(p_in, O_CLOEXEC) == 0 && pipe2(p_out, O_CLOEXEC) == 0, "pipes for idle test");
        pid_t pid = fork();
        if (pid == 0) {
            dup2(p_in[0], STDIN_FILENO);
            dup2(p_out[1], STDOUT_FILENO);
            close(p_in[0]); close(p_in[1]); close(p_out[0]); close(p_out[1]);
            char *wargv[] = {
                (char *)worker_bin, (char *)"--idle-ms", (char *)"80",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", (char *)aio_p,
                (char *)"--cache-dir", (char *)cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        close(p_in[0]);
        close(p_out[1]);
        struct dijun_ocr_wire_req_hdr ping;
        memset(&ping, 0, sizeof(ping));
        ping.magic = DIJUN_OCR_PROTO_MAGIC;
        ping.version = DIJUN_OCR_PROTO_VERSION;
        ping.msg_type = DIJUN_OCR_MSG_PING;
        ssize_t ww = write(p_in[1], &ping, sizeof(ping));
        CHECK(ww == (ssize_t)sizeof(ping), "send PING to idle worker");
        struct dijun_ocr_wire_resp_hdr pong;
        memset(&pong, 0, sizeof(pong));
        ssize_t rr = read(p_out[0], &pong, sizeof(pong));
        CHECK(rr == (ssize_t)sizeof(pong) && pong.msg_type == DIJUN_OCR_MSG_PONG &&
                  pong.status_code == DIJUN_OCR_OK && strcmp(pong.version_str, "V0.1.40-240607") == 0,
              "idle worker returns PONG V0.1.40-240607");
        /* Keep p_in[1] open to verify worker exits purely via idle timer */
        uint64_t t0 = mono_ms();
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
        uint64_t dt = mono_ms() - t0;
        close(p_in[1]);
        close(p_out[0]);
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0 && dt >= 60ULL && dt < 1200ULL,
              "idle worker auto-exited 0 after idle_ms");
    }

    /* 4. Full End-to-End Plan 1 pipeline via libdijun_miocr_capi_bridge.so (host direct harness) */
    clear_bridge_env();
    setenv("DIJUN_OCR_WORKER_MODE", "direct", 1);
    setenv("DIJUN_OCR_WORKER_BIN", worker_bin, 1);
    setenv("DIJUN_OCR_API_LIB", mock_api_so, 1);
    setenv("DIJUN_OCR_API_SHA256", mock_api_sha, 1);
    setenv("DIJUN_OCR_AIO_MODEL", aio_p, 1);
    setenv("DIJUN_OCR_TIMEOUT_MS", "2000", 1);

    {
        struct dijun_ocr_config cfg = {
            .lib_path = bridge_so,
            .model_dir = model_dir,
            .cache_dir = cache_dir,
            .timeout_ms = 2000U,
            .idle_unload_ms = 5000U,
            .require_model_dir = 1,
            .isolate_fork = 0,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(e != NULL, "create Plan 1 engine");

        struct dijun_ocr_result res;
        CHECK(dijun_ocr_recognize_file(e, ppm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U &&
                  strcmp(res.backend, "miocr_bionic_plan1") == 0 &&
                  strstr(res.blocks[0].text, "Plan1 \"ZeroJNI\" \\ fmt=3 4x4") != NULL &&
                  strcmp(res.blocks[1].text,
                         "\xe7\xab\xaf\xe4\xbe\xa7\xe7\xa6\xbb\xe7\xba\xbf\xe8\xaf\x86\xe5\x88\xab") == 0,
              "E2E Plan 1 PPM P6 -> RGB888 (fmt=3) + long/SSO UTF-8 strings");
        char *js = dijun_ocr_result_to_json(&res);
        CHECK(js != NULL && strstr(js, "\"ok\":true") != NULL &&
                  strstr(js, "\\\"ZeroJNI\\\"") != NULL && strstr(js, "\"zero_cloud\":true") != NULL,
              "E2E Plan 1 JSON output valid");
        free(js);
        dijun_ocr_result_free(&res);

        CHECK(dijun_ocr_recognize_file(e, pgm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U &&
                  strstr(res.blocks[0].text, "fmt=3 4x4") != NULL,
              "E2E Plan 1 PGM P5 -> promoted RGB888 (fmt=3, avoids real libocr_api cv::Exception)");
        dijun_ocr_result_free(&res);

        uint8_t rgba[4 * 4 * 4];
        memset(rgba, 0x55, sizeof(rgba));
        struct dijun_ocr_image_view rv = { 4U, 4U, 16U, DIJUN_OCR_FMT_RGBA8888, rgba, sizeof(rgba) };
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U &&
                  strstr(res.blocks[0].text, "fmt=3 4x4") != NULL,
              "E2E Plan 1 RGBA8888 -> stripped RGB888 (fmt=3)");
        dijun_ocr_result_free(&res);

        uint8_t nv21[4 * 4 * 3 / 2];
        memset(nv21, 0x80, sizeof(nv21));
        struct dijun_ocr_image_view nv = { 4U, 4U, 0U, DIJUN_OCR_FMT_NV21, nv21, sizeof(nv21) };
        CHECK(dijun_ocr_recognize_buffer(e, &nv, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U &&
                  strstr(res.blocks[0].text, "fmt=3 4x4") != NULL,
              "E2E Plan 1 NV21 -> BT.601 RGB888 (fmt=3)");
        dijun_ocr_result_free(&res);

        uint8_t blank[3] = { 0x00U, 0x00U, 0x00U };
        struct dijun_ocr_image_view bv = { 1U, 1U, 3U, DIJUN_OCR_FMT_RGB888, blank, sizeof(blank) };
        CHECK(dijun_ocr_recognize_buffer(e, &bv, &res) == DIJUN_OCR_OK && res.block_count == 0U,
              "E2E Plan 1 blank 1x1 image returns OK with 0 blocks");
        dijun_ocr_result_free(&res);

        uint8_t err_px[12];
        memset(err_px, 0xEE, sizeof(err_px));
        struct dijun_ocr_image_view ev = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, err_px, sizeof(err_px) };
        CHECK(dijun_ocr_recognize_buffer(e, &ev, &res) == DIJUN_OCR_ERR_BACKEND_ERROR,
              "E2E Plan 1 backend error returns BACKEND_ERROR");
        dijun_ocr_result_free(&res);

        /* TSan 4-thread concurrent E2E test */
        pthread_t th[4];
        struct plan1_race_arg rarg = { .eng = e, .fail_cnt = 0 };
        for (int i = 0; i < 4; ++i) {
            CHECK(pthread_create(&th[i], NULL, plan1_race_worker, &rarg) == 0,
                  "spawn plan1 race worker");
        }
        for (int i = 0; i < 4; ++i) pthread_join(th[i], NULL);
        CHECK(rarg.fail_cnt == 0, "E2E Plan 1 4-thread concurrent zero errors");

        dijun_ocr_engine_destroy(e);
    }

    /* 5. Timeout SIGKILL + waitpid reaping on wedged worker (0xba sleep(10)) */
    {
        uint8_t hang_px[12];
        memset(hang_px, 0xBA, sizeof(hang_px));
        struct dijun_ocr_image_view hv = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, hang_px, sizeof(hang_px) };
        uint8_t ok_px[12];
        memset(ok_px, 0x22, sizeof(ok_px));
        struct dijun_ocr_image_view ov = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, ok_px, sizeof(ok_px) };

        setenv("DIJUN_OCR_TIMEOUT_MS", "100", 1);
        struct dijun_ocr_config cfg = {
            .lib_path = bridge_so,
            .model_dir = model_dir,
            .cache_dir = cache_dir,
            .timeout_ms = 2000U,
            .require_model_dir = 1,
            .isolate_fork = 0,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        struct dijun_ocr_result res;
        uint64_t t0 = mono_ms();
        int rc = dijun_ocr_recognize_buffer(e, &hv, &res);
        uint64_t dt = mono_ms() - t0;
        CHECK(rc == DIJUN_OCR_ERR_TIMEOUT && dt < 700ULL,
              "bridge CLOCK_MONOTONIC deadline SIGKILLs wedged worker in <700ms");
        dijun_ocr_result_free(&res);

        /* Also test engine-level cancel_flag triggering bridge SIGKILL */
        setenv("DIJUN_OCR_TIMEOUT_MS", "5000", 1);
        dijun_ocr_engine_destroy(e);
        cfg.timeout_ms = 100U;
        e = dijun_ocr_engine_create(&cfg);
        t0 = mono_ms();
        rc = dijun_ocr_recognize_buffer(e, &hv, &res);
        dt = mono_ms() - t0;
        CHECK(rc == DIJUN_OCR_ERR_TIMEOUT && dt < 700ULL,
              "engine cancel_flag triggers bridge SIGKILL + waitpid in <700ms");
        dijun_ocr_result_free(&res);

        /* Engine remains healthy immediately after SIGKILL */
        CHECK(dijun_ocr_recognize_buffer(e, &ov, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "Plan 1 engine healthy after worker SIGKILL");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }

    /* 6. Fail-Closed matrix: missing model (-1005), missing lib (-1004), missing worker (-1004),
     *    bad SHA-256 (-1008), missing symbol (-1007), symlink & traversal (-1009) */
    {
        uint8_t px[12];
        memset(px, 0x22, sizeof(px));
        struct dijun_ocr_image_view v = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, px, sizeof(px) };
        struct dijun_ocr_result res;
        struct dijun_ocr_config cfg = {
            .lib_path = bridge_so,
            .model_dir = model_dir,
            .cache_dir = cache_dir,
            .timeout_ms = 2000U,
            .require_model_dir = 0,
        };

        /* Missing ocr_aio -> -1005 */
        clear_bridge_env();
        setenv("DIJUN_OCR_WORKER_MODE", "direct", 1);
        setenv("DIJUN_OCR_WORKER_BIN", worker_bin, 1);
        setenv("DIJUN_OCR_API_LIB", mock_api_so, 1);
        setenv("DIJUN_OCR_AIO_MODEL", "/nonexistent/ocr_aio", 1);
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_MISSING_MODEL,
              "missing ocr_aio fails closed MISSING_MODEL (-1005)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Missing libocr_api.so -> -1004 */
        setenv("DIJUN_OCR_AIO_MODEL", aio_p, 1);
        setenv("DIJUN_OCR_API_LIB", "/nonexistent/libocr_api.so", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_MISSING_LIB,
              "missing libocr_api.so fails closed MISSING_LIB (-1004)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Missing worker -> -1004 */
        setenv("DIJUN_OCR_API_LIB", mock_api_so, 1);
        setenv("DIJUN_OCR_WORKER_BIN", "/nonexistent/dijun_ocr_bionic_worker", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_MISSING_LIB,
              "missing worker fails closed MISSING_LIB (-1004)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Bad SHA-256 -> -1008 */
        setenv("DIJUN_OCR_WORKER_BIN", worker_bin, 1);
        setenv("DIJUN_OCR_API_SHA256",
               "0000000000000000000000000000000000000000000000000000000000000000", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_LIB_CHECKSUM,
              "bad libocr_api.so SHA-256 fails closed LIB_CHECKSUM (-1008)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
        unsetenv("DIJUN_OCR_API_SHA256");

        /* Missing C++ symbol -> -1007 */
        setenv("DIJUN_OCR_API_LIB", nosym_so, 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_SYMBOL_MISSING,
              "missing MiOCR C++ symbol fails closed SYMBOL_MISSING (-1007)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Symlink rejections -> -1009 */
        setenv("DIJUN_OCR_API_LIB", sym_api, 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "symlink libocr_api.so rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_API_LIB", mock_api_so, 1);
        setenv("DIJUN_OCR_AIO_MODEL", sym_aio, 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "symlink ocr_aio rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_AIO_MODEL", aio_p, 1);
        setenv("DIJUN_OCR_WORKER_BIN", sym_worker, 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "symlink worker rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Traversal & /data/local/tmp env injection -> -1009 (P1-1 regression) */
        setenv("DIJUN_OCR_WORKER_BIN", "/tmp/../bin/sh", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "traversal env path rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_WORKER_BIN", "/data/local/tmp/evil_worker", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "/data/local/tmp worker path rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_WORKER_BIN", worker_bin, 1);
        setenv("DIJUN_OCR_AIO_MODEL", "/data/local/tmp/ocr_aio", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "/data/local/tmp model path rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_AIO_MODEL", aio_p, 1);
        setenv("DIJUN_OCR_SIDECAR_SOCK", "/data/local/tmp/ocr.v1", 1);
        e = dijun_ocr_engine_create(&cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &v, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "/data/local/tmp socket path rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
    }

    /* 7. P0-1 Non-direct Mode A: Canonical AF_UNIX SOCK_SEQPACKET + SO_PEERCRED + SCM_RIGHTS memfd
     *    + P0-2 Sidecar-only /odm/etc/camera decoupling + idle auto-exit */
    {
        char sp_sock[200], sym_sock[200], sp_miss_sock[200];
        snprintf(sp_sock, sizeof(sp_sock), "%s/ocr_sp.v1", td);
        snprintf(sym_sock, sizeof(sym_sock), "%s/ocr_sp_sym.v1", td);
        snprintf(sp_miss_sock, sizeof(sp_miss_sock), "%s/ocr_sp_miss.v1", td);

        pid_t srv = fork();
        if (srv == 0) {
            char *wargv[] = {
                (char *)worker_bin, (char *)"--serve-seqpacket",
                (char *)"--socket", sp_sock,
                (char *)"--idle-ms", (char *)"350",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", aio_p,
                (char *)"--cache-dir", cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        CHECK(srv > 0, "spawn SEQPACKET Sidecar worker");
        for (int i = 0; i < 60 && access(sp_sock, F_OK) != 0; ++i) usleep(10000);
        CHECK(access(sp_sock, F_OK) == 0, "SEQPACKET socket created");

        /* P0-2: engine model_dir=/odm/etc/camera (Sidecar-only) with require_model_dir=1 MUST NOT
         * falsely fail -1005 on OHOS host stat when Sidecar serves valid ocr_aio over SOCK_SEQPACKET */
        clear_bridge_env();
        setenv("DIJUN_OCR_SIDECAR_SOCK", sp_sock, 1);
        struct dijun_ocr_config sp_cfg = {
            .lib_path = bridge_so,
            .model_dir = "/odm/etc/camera",
            .cache_dir = cache_dir,
            .timeout_ms = 2000U,
            .idle_unload_ms = 5000U,
            .require_model_dir = 1,
            .isolate_fork = 0,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&sp_cfg);
        struct dijun_ocr_result res;
        CHECK(dijun_ocr_recognize_file(e, ppm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U &&
                  strstr(res.blocks[0].text, "fmt=3 4x4") != NULL,
              "SEQPACKET+memfd E2E PPM recognition with Sidecar-only /odm/etc/camera model_dir");
        dijun_ocr_result_free(&res);

        uint8_t rgba[4 * 4 * 4];
        memset(rgba, 0x66, sizeof(rgba));
        struct dijun_ocr_image_view rv = { 4U, 4U, 16U, DIJUN_OCR_FMT_RGBA8888, rgba, sizeof(rgba) };
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "SEQPACKET+memfd E2E RGBA8888 recognition");
        dijun_ocr_result_free(&res);

        uint8_t blank[3] = { 0U, 0U, 0U };
        struct dijun_ocr_image_view bv = { 1U, 1U, 3U, DIJUN_OCR_FMT_RGB888, blank, sizeof(blank) };
        CHECK(dijun_ocr_recognize_buffer(e, &bv, &res) == DIJUN_OCR_OK && res.block_count == 0U,
              "SEQPACKET+memfd blank image OK 0 blocks");
        dijun_ocr_result_free(&res);

        /* Symlink socket & missing socket Fail-Closed */
        CHECK(symlink(sp_sock, sym_sock) == 0, "create symlink socket");
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_SIDECAR_SOCK", sym_sock, 1);
        e = dijun_ocr_engine_create(&sp_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
              "symlink SEQPACKET socket rejected UNSAFE_PATH (-1009)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        setenv("DIJUN_OCR_SIDECAR_SOCK", "/nonexistent/ocr.v1", 1);
        e = dijun_ocr_engine_create(&sp_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_ERR_MISSING_LIB,
              "missing SEQPACKET socket fails closed MISSING_LIB (-1004)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* Confirm SEQPACKET worker auto-exits 0 after idle_ms (zero resident) */
        int wst = 0;
        while (waitpid(srv, &wst, 0) < 0 && errno == EINTR) {}
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "SEQPACKET worker auto-exited 0 after idle_ms");

        /* P0-2 negative: Sidecar-only /odm/etc/camera MUST still Fail-Closed -1005 when ocr_aio absent inside Sidecar */
        pid_t srv_miss = fork();
        if (srv_miss == 0) {
            char *wargv[] = {
                (char *)worker_bin, (char *)"--serve-seqpacket",
                (char *)"--socket", sp_miss_sock,
                (char *)"--idle-ms", (char *)"250",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", (char *)"/odm/etc/camera/nonexistent_ocr_aio",
                (char *)"--cache-dir", cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        for (int i = 0; i < 60 && access(sp_miss_sock, F_OK) != 0; ++i) usleep(10000);
        clear_bridge_env();
        setenv("DIJUN_OCR_SIDECAR_SOCK", sp_miss_sock, 1);
        e = dijun_ocr_engine_create(&sp_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_ERR_MISSING_MODEL,
              "Sidecar-only /odm/ missing ocr_aio still fails closed MISSING_MODEL (-1005)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
        while (waitpid(srv_miss, &wst, 0) < 0 && errno == EINTR) {}
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "missing-model SEQPACKET worker exited 0");

        /* P0-2 host-path negative: nonexistent host model_dir still fails closed -1005 */
        sp_cfg.model_dir = "/nonexistent/host/ocr_models";
        e = dijun_ocr_engine_create(&sp_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_ERR_MISSING_MODEL,
              "nonexistent host model_dir still fails closed MISSING_MODEL (-1005)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* P1-1: Real .130 business UID allowlist + live SO_PEERCRED dual-state tests */
        {
            const uint32_t allowed_uids[] = { 0U, 1000U, 1013U, 1047U, 2000U, 3028U };
            const uint32_t denied_uids[]  = { 1U, 1001U, 1046U, 2001U, 3029U, 9999U, 10000U, 65534U, 20020054U };
            for (size_t i = 0U; i < sizeof(allowed_uids) / sizeof(allowed_uids[0]); ++i) {
                CHECK(dijun_ocr_peer_uid_allowed(allowed_uids[i]) == 1,
                      "engine peer UID allowlist accepts authorized .130 business UID");
                CHECK(run_worker_check_uid(worker_bin, allowed_uids[i]) == 0,
                      "worker --check-peer-uid accepts authorized .130 business UID");
            }
            for (size_t i = 0U; i < sizeof(denied_uids) / sizeof(denied_uids[0]); ++i) {
                CHECK(dijun_ocr_peer_uid_allowed(denied_uids[i]) == 0,
                      "engine peer UID allowlist denies unauthorized UID");
                CHECK(run_worker_check_uid(worker_bin, denied_uids[i]) == 1,
                      "worker --check-peer-uid denies unauthorized UID");
            }

            /* Live SOCK_SEQPACKET SO_PEERCRED ALLOW for non-root business UIDs (1013, 1047, 3028) */
            const char *live_allow_uids[] = { "1013", "1047", "3028" };
            for (size_t i = 0U; i < sizeof(live_allow_uids) / sizeof(live_allow_uids[0]); ++i) {
                char sp_au[200];
                snprintf(sp_au, sizeof(sp_au), "%s/ocr_sp_allow_%s.v1", td, live_allow_uids[i]);
                pid_t srv_au = fork();
                if (srv_au == 0) {
                    char *wargv[] = {
                        (char *)worker_bin, (char *)"--serve",
                        (char *)"--strict-uid-only",
                        (char *)"--host-test-peer-uid", (char *)live_allow_uids[i],
                        (char *)"--socket", sp_au,
                        (char *)"--idle-ms", (char *)"120",
                        (char *)"--lib", (char *)mock_api_so,
                        (char *)"--model", aio_p,
                        (char *)"--cache-dir", cache_dir,
                        NULL
                    };
                    execv(worker_bin, wargv);
                    _exit(127);
                }
                for (int w = 0; w < 60 && access(sp_au, F_OK) != 0; ++w) usleep(10000);
                clear_bridge_env();
                setenv("DIJUN_OCR_SIDECAR_SOCK", sp_au, 1);
                sp_cfg.model_dir = NULL;
                e = dijun_ocr_engine_create(&sp_cfg);
                CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_OK && res.block_count == 2U,
                      "live SO_PEERCRED allows authorized non-root business UID");
                dijun_ocr_result_free(&res);
                dijun_ocr_engine_destroy(e);
                while (waitpid(srv_au, &wst, 0) < 0 && errno == EINTR) {}
                CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                      "authorized non-root business UID worker exited 0");
            }

            /* Live SOCK_SEQPACKET SO_PEERCRED DENY for unauthorized app UID (20020054 & 1001) */
            const char *live_deny_uids[] = { "20020054", "1001" };
            for (size_t i = 0U; i < sizeof(live_deny_uids) / sizeof(live_deny_uids[0]); ++i) {
                char sp_du[200];
                snprintf(sp_du, sizeof(sp_du), "%s/ocr_sp_deny_%s.v1", td, live_deny_uids[i]);
                pid_t srv_du = fork();
                if (srv_du == 0) {
                    char *wargv[] = {
                        (char *)worker_bin, (char *)"--serve",
                        (char *)"--strict-uid-only",
                        (char *)"--host-test-peer-uid", (char *)live_deny_uids[i],
                        (char *)"--socket", sp_du,
                        (char *)"--idle-ms", (char *)"120",
                        (char *)"--lib", (char *)mock_api_so,
                        (char *)"--model", aio_p,
                        (char *)"--cache-dir", cache_dir,
                        NULL
                    };
                    execv(worker_bin, wargv);
                    _exit(127);
                }
                for (int w = 0; w < 60 && access(sp_du, F_OK) != 0; ++w) usleep(10000);
                clear_bridge_env();
                setenv("DIJUN_OCR_SIDECAR_SOCK", sp_du, 1);
                sp_cfg.model_dir = NULL;
                e = dijun_ocr_engine_create(&sp_cfg);
                CHECK(dijun_ocr_recognize_buffer(e, &rv, &res) == DIJUN_OCR_ERR_UNSAFE_PATH,
                      "live SO_PEERCRED rejects unauthorized UID with UNSAFE_PATH (-1009)");
                dijun_ocr_result_free(&res);
                dijun_ocr_engine_destroy(e);
                while (waitpid(srv_du, &wst, 0) < 0 && errno == EINTR) {}
                CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                      "strict-uid SEQPACKET worker exited cleanly without idle extension");
            }
        }
    }

    /* 8. P0-2 Layer-4 --adopt-fd 2-cycle activation & reconnect + P0-3 default model_dir decoupling
     *    + P0-1 missing default ocr.v1 Fail-Closed (-1004) + P1-1 PGID grandchild SIGKILL */
    {
        uint8_t ok_px[12], hang_px[12];
        memset(ok_px, 0x33, sizeof(ok_px));
        memset(hang_px, 0xBA, sizeof(hang_px));
        struct dijun_ocr_image_view ov = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, ok_px, sizeof(ok_px) };
        struct dijun_ocr_image_view hv = { 2U, 2U, 6U, DIJUN_OCR_FMT_RGB888, hang_px, sizeof(hang_px) };
        struct dijun_ocr_result res;

        /* 8a. Full Layer-4 --adopt-fd 2-cycle zero-resident activation + reconnect E2E */
        char adopt_sock[200];
        snprintf(adopt_sock, sizeof(adopt_sock), "%s/ocr_adopt.v1", td);
        (void)unlink(adopt_sock);
        int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        CHECK(lfd >= 0, "create parent listening SOCK_SEQPACKET fd");
        struct sockaddr_un saddr;
        memset(&saddr, 0, sizeof(saddr));
        saddr.sun_family = AF_UNIX;
        snprintf(saddr.sun_path, sizeof(saddr.sun_path), "%s", adopt_sock);
        CHECK(bind(lfd, (struct sockaddr *)&saddr, sizeof(saddr)) == 0 && listen(lfd, 8) == 0,
              "bind+listen parent ocr_adopt.v1 socket");

        /* Cycle 1: explicit --adopt-fd <fd> + default model_dir=NULL (host has NO /vendor/etc/dijun_ocr/models!) */
        pid_t w1 = fork();
        if (w1 == 0) {
            int dup_fd = fcntl(lfd, F_DUPFD, 3);
            if (dup_fd < 0) _exit(125);
            char fdbuf[16];
            snprintf(fdbuf, sizeof(fdbuf), "%d", dup_fd);
            char *wargv[] = {
                (char *)worker_bin, (char *)"--serve",
                (char *)"--adopt-fd", fdbuf,
                (char *)"--idle-exit",
                (char *)"--idle-ms", (char *)"120",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", aio_p,
                (char *)"--cache-dir", cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        CHECK(w1 > 0, "spawn worker #1 via --adopt-fd <fd>");

        clear_bridge_env();
        setenv("DIJUN_OCR_SIDECAR_SOCK", adopt_sock, 1);
        struct dijun_ocr_config def_cfg = {
            .lib_path = bridge_so,
            .model_dir = NULL, /* defaults to /vendor/etc/dijun_ocr/models (absent on host!) */
            .cache_dir = cache_dir,
            .timeout_ms = 2000U,
            .idle_unload_ms = 5000U,
            .require_model_dir = 1,
            .isolate_fork = 0,
        };
        struct dijun_ocr_engine *e = dijun_ocr_engine_create(&def_cfg);
        CHECK(dijun_ocr_recognize_file(e, ppm_p, DIJUN_OCR_FMT_AUTO, 0U, 0U, &res) == DIJUN_OCR_OK &&
                  res.block_count == 2U,
              "Cycle 1 (--adopt-fd <fd>) + default model_dir=NULL succeeds when Sidecar has ocr_aio");
        dijun_ocr_result_free(&res);

        /* Wait for worker #1 idle exit 0 AND verify socket file STILL EXISTS (NOT unlinked!) */
        int wst = 0;
        while (waitpid(w1, &wst, 0) < 0 && errno == EINTR) {}
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "Cycle 1 worker idle-exited 0");
        struct stat sst;
        CHECK(lstat(adopt_sock, &sst) == 0 && S_ISSOCK(sst.st_mode),
              "Cycle 1 --adopt-fd exit did NOT unlink parent-owned ocr_adopt.v1 socket");

        /* Cycle 2: re-activate via DIJUN_OCR_LISTEN_FD + --adopt-fd (exact dijun_sidecar_init convention)
         * and explicit default DIJUN_OCR_DEFAULT_MODEL_DIR */
        pid_t w2 = fork();
        if (w2 == 0) {
            int dup_fd = fcntl(lfd, F_DUPFD, 3);
            if (dup_fd < 0) _exit(125);
            char fdbuf[16];
            snprintf(fdbuf, sizeof(fdbuf), "%d", dup_fd);
            setenv("DIJUN_OCR_LISTEN_FD", fdbuf, 1);
            char *wargv[] = {
                (char *)worker_bin, (char *)"--serve",
                (char *)"--adopt-fd",
                (char *)"--idle-exit",
                (char *)"--idle-ms", (char *)"120",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", aio_p,
                (char *)"--cache-dir", cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        CHECK(w2 > 0, "spawn worker #2 via DIJUN_OCR_LISTEN_FD + --adopt-fd");

        def_cfg.model_dir = DIJUN_OCR_DEFAULT_MODEL_DIR;
        dijun_ocr_engine_destroy(e);
        e = dijun_ocr_engine_create(&def_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &ov, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "Cycle 2 (re-activated via DIJUN_OCR_LISTEN_FD) reconnect recognition OK with default model_dir");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        while (waitpid(w2, &wst, 0) < 0 && errno == EINTR) {}
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
              "Cycle 2 worker idle-exited 0");
        CHECK(lstat(adopt_sock, &sst) == 0 && S_ISSOCK(sst.st_mode),
              "Cycle 2 --adopt-fd exit preserved parent-owned ocr_adopt.v1 socket");

        /* Cycle 3 (P0-3 negative): default model_dir=NULL when Sidecar worker lacks ocr_aio -> MUST return -1005 */
        pid_t w3 = fork();
        if (w3 == 0) {
            int dup_fd = fcntl(lfd, F_DUPFD, 3);
            if (dup_fd < 0) _exit(125);
            char fdbuf[16];
            snprintf(fdbuf, sizeof(fdbuf), "%d", dup_fd);
            setenv("DIJUN_OCR_LISTEN_FD", fdbuf, 1);
            char *wargv[] = {
                (char *)worker_bin, (char *)"--serve",
                (char *)"--adopt-fd",
                (char *)"--idle-exit",
                (char *)"--idle-ms", (char *)"120",
                (char *)"--lib", (char *)mock_api_so,
                (char *)"--model", (char *)"/odm/etc/camera/absent_ocr_aio",
                (char *)"--cache-dir", cache_dir,
                NULL
            };
            execv(worker_bin, wargv);
            _exit(127);
        }
        def_cfg.model_dir = NULL;
        e = dijun_ocr_engine_create(&def_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &ov, &res) == DIJUN_OCR_ERR_MISSING_MODEL,
              "default model_dir=NULL still fails closed -1005 when Sidecar lacks ocr_aio");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);
        while (waitpid(w3, &wst, 0) < 0 && errno == EINTR) {}
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0, "Cycle 3 missing-model worker exited 0");

        close(lfd);
        (void)unlink(adopt_sock);

        /* 8b. P0-1: Missing default /dev/unix/socket/dijun/ocr.v1 under seqpacket mode MUST Fail-Closed -1004 */
        clear_bridge_env();
        setenv("DIJUN_OCR_WORKER_MODE", "seqpacket", 1);
        e = dijun_ocr_engine_create(&def_cfg);
        CHECK(dijun_ocr_recognize_buffer(e, &ov, &res) == DIJUN_OCR_ERR_MISSING_LIB,
              "absent default /dev/unix/socket/dijun/ocr.v1 fails closed MISSING_LIB (-1004)");
        dijun_ocr_result_free(&res);
        dijun_ocr_engine_destroy(e);

        /* 8c. P1-1: Process-group grandchild SIGKILL reaping (both isolate_fork=0 & 1)
         *     + caller timeout_ms propagation (without DIJUN_OCR_TIMEOUT_MS env) */
        char pg_wrap_p[384], gc_pid_p[384], argv_log_p[384];
        snprintf(pg_wrap_p, sizeof(pg_wrap_p), "%s/mock_pgid_worker.sh", td);
        snprintf(gc_pid_p, sizeof(gc_pid_p), "%s/grandchild.pid", td);
        snprintf(argv_log_p, sizeof(argv_log_p), "%s/worker_argv.txt", td);

        char script_buf[1024];
        snprintf(script_buf, sizeof(script_buf),
                 "#!/bin/sh\n"
                 "set -eu\n"
                 "printf '%%s\\n' \"$*\" > \"%s\"\n"
                 "\"%s\" \"$@\" <&0 &\n"
                 "gc=$!\n"
                 "printf '%%d\\n' \"$gc\" > \"%s\"\n"
                 "wait \"$gc\"\n",
                 argv_log_p, worker_bin, gc_pid_p);
        CHECK(write_bytes(pg_wrap_p, (const uint8_t *)script_buf, strlen(script_buf)) == 0,
              "write mock_pgid_worker.sh");
        CHECK(chmod(pg_wrap_p, 0755) == 0, "chmod mock_pgid_worker.sh");

        clear_bridge_env();
        setenv("DIJUN_OCR_WORKER_MODE", "direct", 1);
        setenv("DIJUN_OCR_WORKER_BIN", pg_wrap_p, 1);
        setenv("DIJUN_OCR_API_LIB", mock_api_so, 1);
        setenv("DIJUN_OCR_AIO_MODEL", aio_p, 1);

        struct dijun_ocr_config lcfg = {
            .lib_path = bridge_so,
            .model_dir = model_dir,
            .cache_dir = cache_dir,
            .timeout_ms = 125U,
            .idle_unload_ms = 5000U,
            .require_model_dir = 1,
            .isolate_fork = 0,
        };
        e = dijun_ocr_engine_create(&lcfg);
        CHECK(dijun_ocr_recognize_buffer(e, &ov, &res) == DIJUN_OCR_OK && res.block_count == 2U,
              "direct PGID wrapper E2E OK");
        dijun_ocr_result_free(&res);
        uint8_t *alog = NULL;
        size_t alog_len = 0U;
        CHECK(dijun_ocr_read_file_safe(argv_log_p, 4096U, &alog, &alog_len) == DIJUN_OCR_OK &&
                  strstr((const char *)alog, "--timeout-ms 125") != NULL,
              "caller cfg.timeout_ms=125 propagated to bridge and worker argv");
        free(alog);

        (void)unlink(gc_pid_p);
        uint64_t t0 = mono_ms();
        int rc = dijun_ocr_recognize_buffer(e, &hv, &res);
        uint64_t dt = mono_ms() - t0;
        CHECK(rc == DIJUN_OCR_ERR_TIMEOUT && dt < 700ULL,
              "bridge respects caller timeout_ms=125 without DIJUN_OCR_TIMEOUT_MS env");
        dijun_ocr_result_free(&res);
        pid_t gc1 = read_pid_file(gc_pid_p);
        CHECK(gc1 > 1 && wait_pid_dead(gc1, 500ULL) == 1,
              "bridge process-group SIGKILL terminated grandchild worker (zero orphans)");
        dijun_ocr_engine_destroy(e);

        (void)unlink(gc_pid_p);
        lcfg.isolate_fork = 1;
        lcfg.timeout_ms = 125U;
        e = dijun_ocr_engine_create(&lcfg);
        t0 = mono_ms();
        rc = dijun_ocr_recognize_buffer(e, &hv, &res);
        dt = mono_ms() - t0;
        CHECK(rc == DIJUN_OCR_ERR_TIMEOUT && dt < 700ULL,
              "--isolate timeout bounded <700ms");
        dijun_ocr_result_free(&res);
        pid_t gc2 = read_pid_file(gc_pid_p);
        CHECK(gc2 > 1 && wait_pid_dead(gc2, 500ULL) == 1,
              "--isolate process-group SIGKILL terminated grandchild worker (zero orphans)");
        dijun_ocr_engine_destroy(e);
    }

    clear_bridge_env();
    int fd_end = count_open_fds();
    CHECK(fd_end == fd_start, "fd_delta == 0");
    printf("SUMMARY_B13_PLAN1_E2E pass=%d fail=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
