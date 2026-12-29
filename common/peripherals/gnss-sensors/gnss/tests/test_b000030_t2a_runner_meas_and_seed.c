/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t2a_runner_meas_and_seed.c - Track 2A unit & E2E suite
 *
 * Covers dijun_gnss_sidecar_runner.c:
 *   T1: Standalone SHA-256 FIPS 180-4 vectors + atomic copy_file_by_hash_atomic
 *       (first seed, overwrite, idempotent inode/mtime, mode repair 0644->0664,
 *        symlink destination rejected fail-closed, parent 02770 preserved).
 *   T2: F2 double MNL_Config.xml + default/MNL_Config.xml + mnl.prop + mpe.conf
 *       stays mpe_enable=0 (never overwritten).
 *   T3: F4 agps_supl atomic sync: old Google XML overwritten by CN XML,
 *       gnss/agps_profiles_conf2.xml fallback vs overlay, carrier/ + cacerts_supl/
 *       (incl. lab/) sync with 0664, idempotency, parent 02770 preserved.
 *   T4: F3 DIJUN_GNSS_USE_NATIVE_AGNSS env gate (unset/1/0/invalid + --no-agnss)
 *       and real forked runner_main_entry verifying fake agnss_proxy spawn gate.
 *   T5: F3 net_handle == 0ULL contract (initial state, cmd=501 wire, UPDATE_NET_STATE).
 *   T6: cmd=601 encoder (enabled=1 -> full_tracking=1, corrvec=0; disabled -> 0,0,0).
 *   T7: mnl2hal 108 (34,584B dual-band golden, 179->128 truncation, zero tail,
 *       malformed length/count rejection) & mnl2hal 106 (7,752B compat) forwarding
 *       to DIJUN_GNSS_EVT_MEASUREMENT (0x85) + rx_meas_cnt + idle poll(-1) 0Hz.
 *   T8: Full forked runner_main_entry E2E (F2/F4 seed, 0Hz idle, net_handle=0ULL,
 *       cmd=601, 108/106/malformed forwarding, log rx_meas_cnt check, SIGTERM exit).
 *   T9: 8-thread concurrent handle_mnl2hal_dgram stress (TSan race-free).
 *   T10: Strict global fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_GNSS_RUNNER_HOST_TEST 1
#include "../dijun_gnss_sidecar_runner.c"

#include <pthread.h>
#include <stdatomic.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                          \
    do {                                                                           \
        if (cond) {                                                                \
            atomic_fetch_add(&g_pass, 1);                                          \
        } else {                                                                   \
            atomic_fetch_add(&g_fail, 1);                                          \
            fprintf(stderr, "[T2A_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                          \
    } while (0)

#define TCHECK_NEAR(a, b, eps, msg) \
    TCHECK(fabs((double)(a) - (double)(b)) <= (eps), (msg))

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.' &&
                    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
                    continue;
                }
                char child[640];
                int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) {
                    remove_tree(child);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int write_text_file_mode(const char *path, const char *txt, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    size_t off = 0U;
    while (off < len) {
        ssize_t wn = write(fd, txt + off, len - off);
        if (wn <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)wn;
    }
    if (close(fd) != 0) return -1;
    if (chmod(path, mode) != 0) return -1;
    return 0;
}

static ssize_t read_all_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off + 1U < cap) {
        ssize_t rn = read(fd, buf + off, cap - off - 1U);
        if (rn < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (rn == 0) break;
        off += (size_t)rn;
    }
    buf[off] = '\0';
    close(fd);
    return (ssize_t)off;
}

static int has_tmp_leftover(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp.") != NULL) {
            found = 1;
            break;
        }
        if (de->d_name[0] != '.') {
            char sub[640];
            struct stat st;
            if (snprintf(sub, sizeof(sub), "%s/%s", dir, de->d_name) < (int)sizeof(sub) &&
                lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
                if (has_tmp_leftover(sub)) {
                    found = 1;
                    break;
                }
            }
        }
    }
    closedir(d);
    return found;
}

static void wr_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
}

static void wr_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static void wr_u64(uint8_t *p, uint64_t v)
{
    for (size_t i = 0; i < 8U; ++i) {
        p[i] = (uint8_t)((v >> (i * 8U)) & 0xffU);
    }
}

static void wr_f32(uint8_t *p, float f)
{
    uint32_t u = 0U;
    memcpy(&u, &f, sizeof(u));
    wr_u32(p, u);
}

static void wr_f64(uint8_t *p, double d)
{
    uint64_t u = 0ULL;
    memcpy(&u, &d, sizeof(u));
    wr_u64(p, u);
}

static void fill_meas_108(uint8_t *wire, size_t idx, uint32_t flags, int16_t svid,
                          uint8_t constell, double cn0, float freq_hz,
                          double agc_db, const char *code)
{
    uint8_t *m = wire + 0x08U + idx * 0xc0U;
    memset(m, 0, 0xc0U);
    wr_u32(m + 0x00U, flags);
    wr_u16(m + 0x04U, (uint16_t)svid);
    m[0x06U] = constell;
    wr_u32(m + 0x10U, 0x0001FFFFU);
    wr_u64(m + 0x18U, 123456789000ULL + (uint64_t)idx * 1000ULL);
    wr_u64(m + 0x20U, 15ULL);
    wr_f64(m + 0x28U, cn0);
    wr_f64(m + 0x30U, -120.5);
    wr_f64(m + 0x38U, 0.25);
    wr_u16(m + 0x40U, 0x0005U);
    wr_f64(m + 0x48U, 88.5);
    wr_f64(m + 0x50U, 0.02);
    wr_f32(m + 0x58U, freq_hz);
    wr_u64(m + 0x60U, 12345ULL + (uint64_t)idx);
    wr_f64(m + 0x68U, 0.375);
    wr_f64(m + 0x70U, 0.005);
    m[0x78U] = 2U;
    wr_f64(m + 0x80U, 26.0);
    wr_f64(m + 0xa8U, agc_db);
    wr_f64(m + 0xb0U, 22.0);
    if (code) {
        size_t n = strlen(code);
        if (n > 7U) n = 7U;
        memcpy(m + 0xb8U, code, n);
    }
}

static size_t build_dgram_108(uint8_t *dgram, size_t cap, const uint8_t *wire, uint32_t blen)
{
    size_t off = 0U;
    if (mtk_put_int(dgram, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(dgram, cap, &off, MTK_MNL2HAL_GNSS_MEASUREMENT) != 0 ||
        mtk_put_binary(dgram, cap, &off, wire, blen) != 0) {
        return 0U;
    }
    return off;
}

static size_t build_dgram_106(uint8_t *dgram, size_t cap, const uint8_t *wire, uint32_t blen)
{
    size_t off = 0U;
    if (mtk_put_int(dgram, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(dgram, cap, &off, MTK_MNL2HAL_GPS_MEASUREMENT) != 0 ||
        mtk_put_binary(dgram, cap, &off, wire, blen) != 0) {
        return 0U;
    }
    return off;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    uint64_t deadline = monotonic_ms() + (uint64_t)timeout_ms;
    while (off < len) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) return -1;
        int rem = (int)(deadline - now);
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem);
        if (pr <= 0) return -1;
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_hal2mnl_cmd(int fd, int32_t *out_cmd, uint8_t *out_buf, size_t cap,
                            size_t *out_len, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return -1;
    ssize_t n = recv(fd, out_buf, cap, 0);
    if (n < 8) return -1;
    size_t off = 0U;
    int32_t ver = 0, cmd = 0;
    if (mtk_get_int(out_buf, (size_t)n, &off, &ver) != 0 || ver != 1 ||
        mtk_get_int(out_buf, (size_t)n, &off, &cmd) != 0) {
        return -1;
    }
    *out_cmd = cmd;
    *out_len = (size_t)n;
    return 0;
}

static int send_gnss_frame_test(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr = {
        .magic = DIJUN_GNSS_WIRE_MAGIC,
        .version = DIJUN_GNSS_WIRE_VERSION,
        .msg_type = msg_type,
        .payload_len = plen,
        .reserved = 0U,
    };
    if (send_all_nonblock(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (plen > 0U && payload) {
        if (send_all_nonblock(fd, payload, plen) != 0) return -1;
    }
    return 0;
}

static int connect_unix_retry(const char *path, int max_tries)
{
    struct sockaddr_un addr;
    size_t plen = strlen(path);
    if (plen == 0U || plen >= sizeof(addr.sun_path)) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, plen + 1U);
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0) {
            return fd;
        }
        close(fd);
        usleep(15000);
    }
    return -1;
}

static long read_proc_voluntary_ctxt(pid_t pid)
{
    char p[64], buf[4096];
    snprintf(p, sizeof(p), "/proc/%d/status", (int)pid);
    if (read_all_file(p, buf, sizeof(buf)) <= 0) return -1;
    const char *hit = strstr(buf, "voluntary_ctxt_switches:");
    if (!hit) return -1;
    return strtol(hit + 24, NULL, 10);
}

static void test_t1_sha256_and_atomic_copy(const char *wd)
{
    static const uint8_t kEmptyExp[32] = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
    };
    static const uint8_t kAbcExp[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    uint8_t d[32];
    RunnerSha256Ctx ctx;
    sha256_init(&ctx);
    sha256_final(&ctx, d);
    TCHECK(memcmp(d, kEmptyExp, 32U) == 0, "T1: SHA-256 empty vector");
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)"abc", 3U);
    sha256_final(&ctx, d);
    TCHECK(memcmp(d, kAbcExp, 32U) == 0, "T1: SHA-256 'abc' vector");

    char dir[512], src[512], dst[512], sym_dst[512], sym_tgt[512], buf[256];
    snprintf(dir, sizeof(dir), "%s/t1", wd);
    TCHECK(mkdir_p(dir, 0770) == 0, "T1: mkdir_p");
    TCHECK(chmod(dir, 02770) == 0, "T1: set parent dir 02770");
    snprintf(src, sizeof(src), "%s/src.xml", dir);
    snprintf(dst, sizeof(dst), "%s/dst.xml", dir);
    snprintf(sym_dst, sizeof(sym_dst), "%s/sym.xml", dir);
    snprintf(sym_tgt, sizeof(sym_tgt), "%s/sym_target.xml", dir);

    TCHECK(write_text_file_mode(src, "<cfg v=\"1\"/>\n", 0644) == 0, "T1: write src v1");
    TCHECK(copy_file_by_hash_atomic(src, dst, 0664) == 1, "T1: first seed returns 1");
    struct stat st1, st2, dir_st;
    TCHECK(lstat(dst, &st1) == 0 && (st1.st_mode & 07777U) == 0664U, "T1: first seed mode 0664");
    TCHECK(read_all_file(dst, buf, sizeof(buf)) > 0 && strcmp(buf, "<cfg v=\"1\"/>\n") == 0,
           "T1: first seed content exact");
    TCHECK(lstat(dir, &dir_st) == 0 && (dir_st.st_mode & 07777U) == 02770U,
           "T1: parent dir 02770 preserved");

    /* Idempotent: same content + same mode -> return 0, inode & mtime unchanged */
    TCHECK(copy_file_by_hash_atomic(src, dst, 0664) == 0, "T1: idempotent returns 0");
    TCHECK(lstat(dst, &st2) == 0 && st2.st_ino == st1.st_ino &&
           st2.st_mtim.tv_sec == st1.st_mtim.tv_sec &&
           st2.st_mtim.tv_nsec == st1.st_mtim.tv_nsec,
           "T1: idempotent keeps inode & mtime");

    /* Same content + wrong mode 0644 -> repairs to 0664 without rewriting inode */
    TCHECK(chmod(dst, 0644) == 0, "T1: tamper mode to 0644");
    TCHECK(copy_file_by_hash_atomic(src, dst, 0664) == 0, "T1: mode repair returns 0");
    TCHECK(lstat(dst, &st2) == 0 && st2.st_ino == st1.st_ino &&
           (st2.st_mode & 07777U) == 0664U, "T1: mode repaired to 0664, same inode");

    /* Changed content -> atomic overwrite (same size!) */
    TCHECK(write_text_file_mode(src, "<cfg v=\"2\"/>\n", 0644) == 0, "T1: write src v2 same size");
    TCHECK(copy_file_by_hash_atomic(src, dst, 0664) == 1, "T1: same-size changed hash overwrites");
    TCHECK(lstat(dst, &st2) == 0 && (st2.st_mode & 07777U) == 0664U, "T1: overwritten mode 0664");
    TCHECK(read_all_file(dst, buf, sizeof(buf)) > 0 && strcmp(buf, "<cfg v=\"2\"/>\n") == 0,
           "T1: overwritten content exact");

    /* Symlink destination fail-closed */
    TCHECK(write_text_file_mode(sym_tgt, "SAFE\n", 0644) == 0, "T1: write sym target");
    TCHECK(symlink(sym_tgt, sym_dst) == 0, "T1: create symlink dst");
    TCHECK(copy_file_by_hash_atomic(src, sym_dst, 0664) == -EPERM, "T1: symlink dst returns -EPERM");
    TCHECK(read_all_file(sym_tgt, buf, sizeof(buf)) > 0 && strcmp(buf, "SAFE\n") == 0,
           "T1: symlink target untouched");
    TCHECK(!has_tmp_leftover(dir), "T1: zero .tmp leftover");
}

static void test_t2_f2_double_mnl_and_prop_seed(const char *wd)
{
    char cfg_dir[512], data_dir[512], def_dir[512];
    char s_mnl[512], s_prop[512], s_mpe[512];
    char d_mnl[512], d_def[512], d_prop[512], d_mpe[512], buf[256];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/t2_cfg", wd);
    snprintf(data_dir, sizeof(data_dir), "%s/t2_data/gnss", wd);
    snprintf(def_dir, sizeof(def_dir), "%s/default", data_dir);
    mkdir_p(cfg_dir, 0755);
    mkdir_p(data_dir, 0770);
    TCHECK(chmod(data_dir, 02770) == 0, "T2: set gnss parent 02770");

    snprintf(s_mnl, sizeof(s_mnl), "%s/MNL_Config.xml", cfg_dir);
    snprintf(s_prop, sizeof(s_prop), "%s/mnl.prop", cfg_dir);
    snprintf(s_mpe, sizeof(s_mpe), "%s/mpe.conf", cfg_dir);
    snprintf(d_mnl, sizeof(d_mnl), "%s/MNL_Config.xml", data_dir);
    snprintf(d_def, sizeof(d_def), "%s/default/MNL_Config.xml", data_dir);
    snprintf(d_prop, sizeof(d_prop), "%s/mnl.prop", data_dir);
    snprintf(d_mpe, sizeof(d_mpe), "%s/mpe.conf", data_dir);

    /* Simulate stock bug: pre-existing stale MNL_Config.xml without default/MNL_Config.xml */
    TCHECK(write_text_file_mode(d_mnl, "<MNL_Config ver=\"old\"/>\n", 0644) == 0, "T2: seed stale MNL");
    TCHECK(write_text_file_mode(s_mnl, "<MNL_Config ver=\"new\"/>\n", 0644) == 0, "T2: write src MNL");
    TCHECK(write_text_file_mode(s_prop, "debug.nmea=2\nNFW_CTRL=27\n", 0644) == 0, "T2: write src prop");

    TCHECK(sync_gnss_cfg_from_dir(cfg_dir, data_dir, 0) == 0, "T2: sync_gnss_cfg_from_dir rc==0");

    struct stat st_mnl, st_def, st_prop, st_gnss, st_def_dir;
    TCHECK(lstat(data_dir, &st_gnss) == 0 && (st_gnss.st_mode & 07777U) == 02770U,
           "T2: gnss dir 02770 preserved");
    TCHECK(lstat(def_dir, &st_def_dir) == 0 && (st_def_dir.st_mode & 07777U) == 02770U,
           "T2: default subdir mode 02770");
    TCHECK(lstat(d_mnl, &st_mnl) == 0 && (st_mnl.st_mode & 07777U) == 0664U,
           "T2: MNL_Config.xml mode 0664");
    TCHECK(lstat(d_def, &st_def) == 0 && (st_def.st_mode & 07777U) == 0664U,
           "T2: default/MNL_Config.xml created with mode 0664");
    TCHECK(lstat(d_prop, &st_prop) == 0 && (st_prop.st_mode & 07777U) == 0664U,
           "T2: mnl.prop mode 0664");
    TCHECK(read_all_file(d_mnl, buf, sizeof(buf)) > 0 && strcmp(buf, "<MNL_Config ver=\"new\"/>\n") == 0,
           "T2: stale MNL_Config.xml overwritten");
    TCHECK(read_all_file(d_def, buf, sizeof(buf)) > 0 && strcmp(buf, "<MNL_Config ver=\"new\"/>\n") == 0,
           "T2: default/MNL_Config.xml matches src");
    TCHECK(read_all_file(d_prop, buf, sizeof(buf)) > 0 && strcmp(buf, "debug.nmea=2\nNFW_CTRL=27\n") == 0,
           "T2: mnl.prop matches src");
    TCHECK(read_all_file(d_mpe, buf, sizeof(buf)) > 0 && strcmp(buf, "mpe_enable=0\n") == 0,
           "T2: mpe.conf seeded with mpe_enable=0");

    /* Idempotent re-sync + verify hostile mpe.conf=1 does NOT overwrite existing mpe_enable=0 */
    TCHECK(write_text_file_mode(s_mpe, "mpe_enable=1\n", 0644) == 0, "T2: write hostile mpe=1");
    sync_gnss_cfg_from_dir(cfg_dir, data_dir, 0);
    struct stat st_mnl2, st_def2, st_prop2;
    TCHECK(lstat(d_mnl, &st_mnl2) == 0 && st_mnl2.st_ino == st_mnl.st_ino &&
           st_mnl2.st_mtim.tv_nsec == st_mnl.st_mtim.tv_nsec, "T2: MNL_Config idempotent");
    TCHECK(lstat(d_def, &st_def2) == 0 && st_def2.st_ino == st_def.st_ino &&
           st_def2.st_mtim.tv_nsec == st_def.st_mtim.tv_nsec, "T2: default/MNL_Config idempotent");
    TCHECK(lstat(d_prop, &st_prop2) == 0 && st_prop2.st_ino == st_prop.st_ino &&
           st_prop2.st_mtim.tv_nsec == st_prop.st_mtim.tv_nsec, "T2: mnl.prop idempotent");
    TCHECK(read_all_file(d_mpe, buf, sizeof(buf)) > 0 && strcmp(buf, "mpe_enable=0\n") == 0,
           "T2: mpe_enable=0 preserved against mpe=1 overwrite");

    /* Update src MNL_Config.xml and mnl.prop -> both copies updated */
    TCHECK(write_text_file_mode(s_mnl, "<MNL_Config ver=\"v2\"/><DCB val=\"1\"/>\n", 0644) == 0,
           "T2: update src MNL v2");
    TCHECK(write_text_file_mode(s_prop, "debug.nmea=2\nNFW_CTRL=31\n", 0644) == 0,
           "T2: update src prop v2");
    sync_gnss_cfg_from_dir(cfg_dir, data_dir, 0);
    TCHECK(read_all_file(d_mnl, buf, sizeof(buf)) > 0 && strstr(buf, "DCB") != NULL,
           "T2: MNL_Config.xml updated to v2");
    TCHECK(read_all_file(d_def, buf, sizeof(buf)) > 0 && strstr(buf, "DCB") != NULL,
           "T2: default/MNL_Config.xml updated to v2");
    TCHECK(read_all_file(d_prop, buf, sizeof(buf)) > 0 && strstr(buf, "NFW_CTRL=31") != NULL,
           "T2: mnl.prop updated to v2");
    TCHECK(!has_tmp_leftover(data_dir), "T2: zero .tmp leftover");
}

static void test_t3_f4_agps_supl_sync(const char *wd)
{
    char cfg_dir[512], supl_dir[512], p[512], p2[512], buf[512];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/t3_etc", wd);
    snprintf(supl_dir, sizeof(supl_dir), "%s/t3_data/agps_supl", wd);

    char d_gnss_car[512], d_ov_car[512], d_sec_ca[512], d_sec_lab[512], d_ov_ca[512], d_orig[512];
    snprintf(d_gnss_car, sizeof(d_gnss_car), "%s/gnss/carrier", cfg_dir);
    snprintf(d_ov_car, sizeof(d_ov_car), "%s/carrier", cfg_dir);
    snprintf(d_sec_ca, sizeof(d_sec_ca), "%s/security/cacerts_supl", cfg_dir);
    snprintf(d_sec_lab, sizeof(d_sec_lab), "%s/security/cacerts_supl/lab", cfg_dir);
    snprintf(d_ov_ca, sizeof(d_ov_ca), "%s/cacerts_supl", cfg_dir);
    snprintf(d_orig, sizeof(d_orig), "%s/original", supl_dir);

    mkdir_p(d_gnss_car, 0755);
    mkdir_p(d_ov_car, 0755);
    mkdir_p(d_sec_lab, 0755);
    mkdir_p(d_ov_ca, 0755);
    mkdir_p(d_orig, 0770);
    TCHECK(chmod(supl_dir, 02770) == 0, "T3: set agps_supl parent 02770");

    /* Seed stale GOOGLE XML in destination */
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", d_orig);
    TCHECK(write_text_file_mode(p, "<cur_supl_profile addr=\"supl.google.com\" port=\"7275\"/>\n", 0644) == 0,
           "T3: seed stale GOOGLE XML");

    /* Stock gnss/agps_profiles_conf2.xml + CN overlay /etc/agps_profiles_conf2.xml */
    snprintf(p, sizeof(p), "%s/gnss/agps_profiles_conf2.xml", cfg_dir);
    TCHECK(write_text_file_mode(p, "<cur_supl_profile addr=\"supl.google.com\" port=\"7275\"/>\n", 0644) == 0,
           "T3: write stock gnss XML");
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", cfg_dir);
    TCHECK(write_text_file_mode(p,
           "<agps><cur_supl_profile addr=\"supl.bd-caict.com\" port=\"7275\" tls=\"true\"/>"
           "<cur_up_ssr_profile addr=\"ppp.bd-caict.com\" port=\"7275\"/>"
           "<up_setting aosp_profile_enable=\"true\"/></agps>\n", 0644) == 0,
           "T3: write CN overlay XML");

    /* carrier: base CMCC + CT, overlay overrides CMCC */
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2_carrier_CMCC.xml", d_gnss_car);
    TCHECK(write_text_file_mode(p, "<carrier name=\"cmcc_base\"/>\n", 0644) == 0, "T3: write cmcc base");
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2_carrier_CT.xml", d_gnss_car);
    TCHECK(write_text_file_mode(p, "<carrier name=\"ct_base\"/>\n", 0644) == 0, "T3: write ct base");
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2_carrier_CMCC.xml", d_ov_car);
    TCHECK(write_text_file_mode(p, "<carrier name=\"cmcc_overlay\"/>\n", 0644) == 0, "T3: write cmcc overlay");

    /* cacerts_supl: base root + lab, overlay cert */
    snprintf(p, sizeof(p), "%s/111e6273.0", d_sec_ca);
    TCHECK(write_text_file_mode(p, "ROOT_CERT_A\n", 0644) == 0, "T3: write base cert");
    snprintf(p, sizeof(p), "%s/1bc5ca0c.0", d_sec_lab);
    TCHECK(write_text_file_mode(p, "LAB_CERT_B\n", 0644) == 0, "T3: write lab cert");
    snprintf(p, sizeof(p), "%s/extra_ca.0", d_ov_ca);
    TCHECK(write_text_file_mode(p, "OV_CERT_C\n", 0644) == 0, "T3: write overlay cert");

    TCHECK(sync_agps_supl_from_cfg(cfg_dir, supl_dir) == 0, "T3: sync_agps_supl_from_cfg rc==0");

    struct stat st_supl, st_xml, st_xml2, st_cmcc, st_ct, st_ca1, st_lab, st_ov;
    TCHECK(lstat(supl_dir, &st_supl) == 0 && (st_supl.st_mode & 07777U) == 02770U,
           "T3: agps_supl parent 02770 preserved");
    snprintf(p2, sizeof(p2), "%s/original", supl_dir);
    TCHECK(lstat(p2, &st_ov) == 0 && (st_ov.st_mode & 07777U) == 02770U, "T3: original dir 02770");
    snprintf(p2, sizeof(p2), "%s/carrier", supl_dir);
    TCHECK(lstat(p2, &st_ov) == 0 && (st_ov.st_mode & 07777U) == 02770U, "T3: carrier dir 02770");
    snprintf(p2, sizeof(p2), "%s/cacerts_supl", supl_dir);
    TCHECK(lstat(p2, &st_ov) == 0 && (st_ov.st_mode & 07777U) == 02770U, "T3: cacerts_supl dir 02770");
    snprintf(p2, sizeof(p2), "%s/cacerts_supl/lab", supl_dir);
    TCHECK(lstat(p2, &st_ov) == 0 && (st_ov.st_mode & 07777U) == 02770U, "T3: cacerts_supl/lab dir 02770");

    snprintf(p, sizeof(p), "%s/original/agps_profiles_conf2.xml", supl_dir);
    TCHECK(lstat(p, &st_xml) == 0 && (st_xml.st_mode & 07777U) == 0664U, "T3: xml mode 0664");
    TCHECK(read_all_file(p, buf, sizeof(buf)) > 0 &&
           strstr(buf, "supl.bd-caict.com") != NULL &&
           strstr(buf, "ppp.bd-caict.com") != NULL &&
           strstr(buf, "supl.google.com") == NULL,
           "T3: stale Google XML replaced by CN default XML");

    snprintf(p2, sizeof(p2), "%s/carrier/agps_profiles_conf2_carrier_CMCC.xml", supl_dir);
    TCHECK(lstat(p2, &st_cmcc) == 0 && (st_cmcc.st_mode & 07777U) == 0664U, "T3: cmcc mode 0664");
    TCHECK(read_all_file(p2, buf, sizeof(buf)) > 0 && strstr(buf, "cmcc_overlay") != NULL,
           "T3: carrier overlay won over base");

    snprintf(p2, sizeof(p2), "%s/carrier/agps_profiles_conf2_carrier_CT.xml", supl_dir);
    TCHECK(lstat(p2, &st_ct) == 0 && (st_ct.st_mode & 07777U) == 0664U, "T3: ct mode 0664");

    snprintf(p2, sizeof(p2), "%s/cacerts_supl/111e6273.0", supl_dir);
    TCHECK(lstat(p2, &st_ca1) == 0 && (st_ca1.st_mode & 07777U) == 0664U, "T3: root cert mode 0664");
    snprintf(p2, sizeof(p2), "%s/cacerts_supl/lab/1bc5ca0c.0", supl_dir);
    TCHECK(lstat(p2, &st_lab) == 0 && (st_lab.st_mode & 07777U) == 0664U, "T3: lab cert mode 0664");
    snprintf(p2, sizeof(p2), "%s/cacerts_supl/extra_ca.0", supl_dir);
    TCHECK(lstat(p2, &st_ov) == 0 && (st_ov.st_mode & 07777U) == 0664U, "T3: overlay cert mode 0664");

    /* Idempotent re-sync */
    sync_agps_supl_from_cfg(cfg_dir, supl_dir);
    TCHECK(lstat(p, &st_xml2) == 0 && st_xml2.st_ino == st_xml.st_ino &&
           st_xml2.st_mtim.tv_nsec == st_xml.st_mtim.tv_nsec, "T3: agps XML idempotent");
    TCHECK(!has_tmp_leftover(supl_dir), "T3: zero .tmp leftover");

    /* Derive sibling helper check */
    char sib[512];
    TCHECK(derive_sibling_agps_supl_dir("/data/vendor/gnss", sib, sizeof(sib)) == 0 &&
           strcmp(sib, "/data/vendor/agps_supl") == 0, "T3: derive default sibling");
    TCHECK(derive_sibling_agps_supl_dir("/tmp/x/gnss", sib, sizeof(sib)) == 0 &&
           strcmp(sib, "/tmp/x/agps_supl") == 0, "T3: derive custom sibling");
}

static int run_spawn_gate_case(const char *wd, const char *tag, const char *env_val,
                               int *out_spawned)
{
    char dir[256], sock[108], data_dir[256], ctrl_dir[256], dev_dir[256];
    char fake_bin[256], marker[256], h2m[64], m2h[64];
    snprintf(dir, sizeof(dir), "%s/t4_%s", wd, tag);
    snprintf(sock, sizeof(sock), "%s/gnss.v1", dir);
    snprintf(data_dir, sizeof(data_dir), "%s/data", dir);
    snprintf(ctrl_dir, sizeof(ctrl_dir), "%s/ctrl", dir);
    snprintf(dev_dir, sizeof(dev_dir), "%s/dev", dir);
    snprintf(fake_bin, sizeof(fake_bin), "%s/fake_agnss.sh", dir);
    snprintf(marker, sizeof(marker), "%s/spawned", dir);
    snprintf(h2m, sizeof(h2m), "dijun_t2a_g_%s_h_%d", tag, (int)getpid());
    snprintf(m2h, sizeof(m2h), "dijun_t2a_g_%s_m_%d", tag, (int)getpid());

    mkdir_p(data_dir, 0770);
    mkdir_p(ctrl_dir, 0770);
    mkdir_p(dev_dir, 0755);

    char script[512];
    snprintf(script, sizeof(script),
             "#!/bin/sh\necho $$ > '%s'\nexec sleep 5\n", marker);
    if (write_text_file_mode(fake_bin, script, 0755) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (env_val) {
            setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", env_val, 1);
        } else {
            unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");
        }
        char *argv[] = {
            (char *)"dijun_gnss_sidecar_runner",
            (char *)"--socket", sock,
            (char *)"--data-dir", data_dir,
            (char *)"--ctrl-sock-dir", ctrl_dir,
            (char *)"--dev-dir", dev_dir,
            (char *)"--gnss-daemon", (char *)"/nonexistent/gnss_daemon",
            (char *)"--agnss-proxy", fake_bin,
            (char *)"--hal2mnl", h2m,
            (char *)"--mnl2hal", m2h,
            (char *)"--ignore-dev-gate",
            (char *)"--allow-self-uid",
            NULL
        };
        int rc = runner_main_entry((int)(sizeof(argv) / sizeof(argv[0]) - 1U), argv);
        exit(rc);
    }

    int spawned = 0;
    for (int i = 0; i < 20; ++i) {
        if (access(marker, F_OK) == 0) {
            spawned = 1;
            break;
        }
        usleep(20000);
    }
    kill(pid, SIGTERM);
    int wst = 0;
    pid_t wr = waitpid(pid, &wst, 0);
    *out_spawned = spawned;
    return (wr == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0) ? 0 : -1;
}

static void test_t4_env_gate_and_spawn(const char *wd)
{
    TCHECK(should_use_native_agnss_env(NULL) == 1, "T4: unset -> native 1");
    TCHECK(should_use_native_agnss_env("1") == 1, "T4: '1' -> native 1");
    TCHECK(should_use_native_agnss_env("0") == 0, "T4: '0' -> native 0 (Route A)");
    TCHECK(should_use_native_agnss_env("") == 1, "T4: '' -> native 1");
    TCHECK(should_use_native_agnss_env("2") == 1, "T4: '2' -> native 1");
    TCHECK(should_use_native_agnss_env("false") == 1, "T4: 'false' -> native 1");
    TCHECK(should_use_native_agnss_env(" 0") == 1, "T4: ' 0' -> native 1");
    TCHECK(should_use_native_agnss_env("00") == 1, "T4: '00' -> native 1");

    RunnerCfg cfg;
    char *argv_basic[] = { (char *)"runner", NULL };
    unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");
    TCHECK(parse_args(1, argv_basic, &cfg) == 0 && cfg.use_native_agnss == 1 && cfg.enable_agnss == 0,
           "T4: parse_args unset disables stock agnss_proxy");
    setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "0", 1);
    TCHECK(parse_args(1, argv_basic, &cfg) == 0 && cfg.use_native_agnss == 0 && cfg.enable_agnss == 1,
           "T4: parse_args '0' enables stock agnss_proxy");
    char *argv_no[] = { (char *)"runner", (char *)"--no-agnss", NULL };
    TCHECK(parse_args(2, argv_no, &cfg) == 0 && cfg.enable_agnss == 0,
           "T4: --no-agnss overrides env=0");
    unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");

    /* Live fork checks */
    int spawned = -1;
    TCHECK(run_spawn_gate_case(wd, "def", NULL, &spawned) == 0 && spawned == 0,
           "T4: unset env does NOT spawn agnss_proxy");
    TCHECK(run_spawn_gate_case(wd, "one", "1", &spawned) == 0 && spawned == 0,
           "T4: env='1' does NOT spawn agnss_proxy");
    TCHECK(run_spawn_gate_case(wd, "bad", "invalid", &spawned) == 0 && spawned == 0,
           "T4: invalid env does NOT spawn agnss_proxy");
    TCHECK(run_spawn_gate_case(wd, "zero", "0", &spawned) == 0 && spawned == 1,
           "T4: env='0' DOES spawn agnss_proxy (Route A fallback)");
}

static void test_t5_net_handle_and_t6_cmd601(void)
{
    uint8_t pkt[32];
    size_t plen = 0U;
    int32_t v0 = 0, v1 = 0, v2 = 0, v3 = 0, v4 = 0;

    TCHECK(encode_hal2mnl_set_meas(pkt, sizeof(pkt), &plen, 1) == 0 && plen == 20U,
           "T6: cmd=601 enable length == 20B");
    size_t off = 0U;
    TCHECK(mtk_get_int(pkt, plen, &off, &v0) == 0 &&
           mtk_get_int(pkt, plen, &off, &v1) == 0 &&
           mtk_get_int(pkt, plen, &off, &v2) == 0 &&
           mtk_get_int(pkt, plen, &off, &v3) == 0 &&
           mtk_get_int(pkt, plen, &off, &v4) == 0 &&
           v0 == 1 && v1 == 601 && v2 == 1 && v3 == 1 && v4 == 0,
           "T6: cmd=601 enable encodes {1,601,1,full_tracking=1,corrvec=0}");

    TCHECK(encode_hal2mnl_set_meas(pkt, sizeof(pkt), &plen, 0) == 0 && plen == 20U,
           "T6: cmd=601 disable length == 20B");
    off = 0U;
    TCHECK(mtk_get_int(pkt, plen, &off, &v0) == 0 &&
           mtk_get_int(pkt, plen, &off, &v1) == 0 &&
           mtk_get_int(pkt, plen, &off, &v2) == 0 &&
           mtk_get_int(pkt, plen, &off, &v3) == 0 &&
           mtk_get_int(pkt, plen, &off, &v4) == 0 &&
           v0 == 1 && v1 == 601 && v2 == 0 && v3 == 0 && v4 == 0,
           "T6: cmd=601 disable encodes {1,601,0,0,0}");

    /* T5: net_handle == 0ULL over mock hal2mnl abstract UDP */
    char h2m[64];
    snprintf(h2m, sizeof(h2m), "dijun_t2a_nh_%d", (int)getpid());
    int h2m_fd = bind_abstract_dgram(h2m);
    TCHECK(h2m_fd >= 0, "T5: bind mock hal2mnl");

    RunnerCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.hal2mnl_name = h2m;

    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd = -1;
    bs.net_handle = 0ULL;
    bs.net_connected = 1u;
    bs.net_available = 1u;

    TCHECK(push_network_state_to_mnl(&bs, &cfg) == 0, "T5: push_network_state_to_mnl");
    uint8_t rbuf[256];
    size_t rlen = 0U;
    int32_t cmd = 0;
    TCHECK(recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) == 0 && cmd == 501,
           "T5: received cmd=501");
    int64_t nh = -1;
    off = 8U;
    TCHECK(mtk_get_long(rbuf, rlen, &off, &nh) == 0 && nh == 0LL,
           "T5: default cmd=501 net_handle == 0ULL");
    TCHECK(recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) == 0 && cmd == 502,
           "T5: received cmd=502");

    DijunGnssWireNetState ns;
    memset(&ns, 0, sizeof(ns));
    ns.network_handle = 0ULL;
    ns.is_connected = 1u;
    ns.available = 1u;
    handle_client_cmd(&bs, &cfg, DIJUN_GNSS_CMD_UPDATE_NET_STATE,
                      (const uint8_t *)&ns, (uint32_t)sizeof(ns));
    TCHECK(bs.net_handle == 0ULL, "T5: UPDATE_NET_STATE(0) preserves 0ULL");
    TCHECK(recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) == 0 && cmd == 501,
           "T5: UPDATE_NET_STATE(0) emits 501");
    off = 8U;
    nh = -1;
    TCHECK(mtk_get_long(rbuf, rlen, &off, &nh) == 0 && nh == 0LL,
           "T5: UPDATE_NET_STATE(0) wire net_handle == 0ULL");
    TCHECK(recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) == 0 && cmd == 502,
           "T5: drained 502");

    /* Check idle poll(-1) timeout */
    ManagedChild gch, ach;
    memset(&gch, 0, sizeof(gch));
    memset(&ach, 0, sizeof(ach));
    cfg.no_spawn = 1;
    TCHECK(compute_runner_poll_timeout_ms(&cfg, &bs, &gch, &ach, 1000ULL) == -1,
           "T7: idle started==0 poll timeout == -1 (0Hz)");

    close(h2m_fd);
}

static void test_t7_mnl2hal_meas_unit(void)
{
    int sp[2] = { -1, -1 };
    TCHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0,
           "T7: socketpair");

    uint8_t *wire108 = (uint8_t *)calloc(1U, 0x8720U);
    uint8_t *wire106 = (uint8_t *)calloc(1U, 0x1e50U);
    uint8_t *dgram   = (uint8_t *)calloc(1U, MTK_MNL_MAX_DGRAM_BYTES);
    MtkGnssSvInfoWire *sv_sc = (MtkGnssSvInfoWire *)calloc(1U, sizeof(*sv_sc));
    uint8_t *sv_buf  = (uint8_t *)malloc(sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem));
    OhosGnssMeasurementInfo *meas_sc = (OhosGnssMeasurementInfo *)malloc(sizeof(*meas_sc));
    OhosGnssMeasurementInfo *rx_info = (OhosGnssMeasurementInfo *)malloc(sizeof(*rx_info));
    TCHECK(wire108 && wire106 && dgram && sv_sc && sv_buf && meas_sc && rx_info, "T7: heap alloc");

    RunnerCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.hal2mnl_name = "unused_t7";
    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd = sp[0];

    /* 1. 34,584 B full dual-band vector (count=4) with poisoned meas_sc */
    memset(meas_sc, 0xAA, sizeof(*meas_sc));
    uint32_t all_flags = MTK_GNSS_MEAS_FLAG_HAS_SNR | MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ |
                         MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES | MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE |
                         MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC | MTK_GNSS_MEAS_FLAG_HAS_AGC;
    wr_u64(wire108 + 0x00U, 4ULL);
    fill_meas_108(wire108, 0U, all_flags, 12, OHOS_GNSS_CONSTELLATION_GPS,     34.0, DIJUN_GNSS_FREQ_GPS_L1_HZ,  -3.5, "C");
    fill_meas_108(wire108, 1U, all_flags, 12, OHOS_GNSS_CONSTELLATION_GPS,     36.5, DIJUN_GNSS_FREQ_GPS_L5_HZ,  -2.0, "Q");
    fill_meas_108(wire108, 2U, all_flags, 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  38.0, DIJUN_GNSS_FREQ_BDS_B2A_HZ, -1.8, "X");
    fill_meas_108(wire108, 3U, all_flags, 24, OHOS_GNSS_CONSTELLATION_GALILEO, 33.0, DIJUN_GNSS_FREQ_GAL_E5A_HZ, -2.5, "Q");
    wr_u16(wire108 + 0x8648U, 0x00FFU);
    wr_u64(wire108 + 0x86a8U, 987654321ULL);

    size_t dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8718U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    TCHECK(bs.rx_meas_cnt == 1ULL, "T7: 108 valid increments rx_meas_cnt to 1");

    DijunGnssFrameHdr fh;
    TCHECK(recv_exact_to(sp[1], &fh, sizeof(fh), 200) == 0 &&
           fh.magic == DIJUN_GNSS_WIRE_MAGIC &&
           fh.msg_type == DIJUN_GNSS_EVT_MEASUREMENT &&
           fh.payload_len == sizeof(OhosGnssMeasurementInfo),
           "T7: received 0x85 frame hdr");
    TCHECK(recv_exact_to(sp[1], rx_info, sizeof(*rx_info), 200) == 0, "T7: received 23,680B payload");
    TCHECK(rx_info->measurementCount == 4U, "T7: count == 4");
    TCHECK(rx_info->gnssClock.fieldValidFlags == 0x007FU, "T7: clock bit 7 masked");
    TCHECK_NEAR(rx_info->measurements[0].cn0, 39.0, 1e-9, "T7: GPS L1 +5.0 dB-Hz bias");
    TCHECK_NEAR(rx_info->measurements[1].cn0, 41.5, 1e-9, "T7: GPS L5 +5.0 dB-Hz bias");
    TCHECK(rx_info->measurements[2].fieldValidflags == 0x3FU, "T7: OHOS bitmask exact 0x3F");
    TCHECK(rx_info->measurements[2].codeCategory == OHOS_GNSS_CODE_CAT_X, "T7: BDS B2a code X");
    int zero_tail = 1;
    const uint8_t *tail = (const uint8_t *)&rx_info->measurements[4];
    for (size_t i = 0; i < (OHOS_GNSS_MAX_MEASUREMENTS - 4U) * sizeof(OhosGnssMeasurement); ++i) {
        if (tail[i] != 0U) { zero_tail = 0; break; }
    }
    TCHECK(zero_tail == 1, "T7: unused slots [4..127] strictly zeroed");

    /* 2. count=179 -> 128 truncation */
    memset(wire108, 0, 0x8718U);
    wr_u64(wire108 + 0x00U, 179ULL);
    for (size_t i = 0; i < 179U; ++i) {
        float f = (i >= 159U) ? DIJUN_GNSS_FREQ_GPS_L5_HZ : DIJUN_GNSS_FREQ_GPS_L1_HZ;
        fill_meas_108(wire108, i, all_flags, (int16_t)(i + 1U), OHOS_GNSS_CONSTELLATION_GPS,
                      (i >= 159U) ? 20.0 : 10.0 + (double)(i % 30U), f, -3.0, "C");
    }
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8718U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    TCHECK(bs.rx_meas_cnt == 2ULL, "T7: 108(179) increments rx_meas_cnt to 2");
    TCHECK(recv_exact_to(sp[1], &fh, sizeof(fh), 200) == 0 && fh.msg_type == DIJUN_GNSS_EVT_MEASUREMENT,
           "T7: 108(179) frame hdr");
    TCHECK(recv_exact_to(sp[1], rx_info, sizeof(*rx_info), 200) == 0 && rx_info->measurementCount == 128U,
           "T7: 108(179) truncated to 128");

    /* 3. Malformed length / truncated / count=180 / NULL meas_scratch rejected */
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8717U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8719U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8718U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen - 1U, sv_sc, sv_buf, meas_sc);
    wr_u64(wire108 + 0x00U, 180ULL);
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8718U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    wr_u64(wire108 + 0x00U, 1ULL);
    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire108, 0x8718U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, NULL);
    TCHECK(bs.rx_meas_cnt == 2ULL, "T7: all malformed 108 rejected without incrementing cnt");

    /* 4. Legacy cmd=106 (7,752 B) valid + malformed rejected */
    memset(wire106, 0, 0x1e48U);
    wr_u64(wire106 + 0x00U, 1ULL);
    uint8_t *m0 = wire106 + 0x08U;
    wr_u32(m0 + 0x00U, all_flags);
    m0[0x04U] = 17U;
    wr_f64(m0 + 0x28U, 30.0);
    wr_f32(m0 + 0x78U, DIJUN_GNSS_FREQ_GPS_L1_HZ);
    wr_f64(m0 + 0xc0U, 25.0);
    wr_u16(wire106 + 0x1e08U, 0x00FFU);
    memset(meas_sc, 0x55, sizeof(*meas_sc));
    dlen = build_dgram_106(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire106, 0x1e48U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    TCHECK(bs.rx_meas_cnt == 3ULL, "T7: 106 valid increments rx_meas_cnt to 3");
    TCHECK(recv_exact_to(sp[1], &fh, sizeof(fh), 200) == 0 && fh.msg_type == DIJUN_GNSS_EVT_MEASUREMENT,
           "T7: 106 frame hdr");
    TCHECK(recv_exact_to(sp[1], rx_info, sizeof(*rx_info), 200) == 0 &&
           rx_info->measurementCount == 1U &&
           rx_info->measurements[0].constellationCategory == (int16_t)OHOS_GNSS_CONSTELLATION_GPS &&
           rx_info->measurements[0].satelliteId == 17 &&
           rx_info->measurements[0].fieldValidflags == 0x1FU &&
           fabs(rx_info->measurements[0].cn0 - 35.0) <= 1e-9,
           "T7: 106 decoded accurately (GPS PRN17, +5dB, flags=0x1F)");

    /* Malformed 106 */
    dlen = build_dgram_106(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire106, 0x1e47U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    wr_u64(wire106 + 0x00U, 33ULL);
    dlen = build_dgram_106(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire106, 0x1e48U);
    handle_mnl2hal_dgram(&bs, &cfg, dgram, dlen, sv_sc, sv_buf, meas_sc);
    TCHECK(bs.rx_meas_cnt == 3ULL, "T7: malformed 106 rejected");

    struct pollfd pfd = { .fd = sp[1], .events = POLLIN, .revents = 0 };
    TCHECK(poll(&pfd, 1, 20) == 0, "T7: zero stray frames from malformed inputs");

    free(wire108);
    free(wire106);
    free(dgram);
    free(sv_sc);
    free(sv_buf);
    free(meas_sc);
    free(rx_info);
    close(sp[0]);
    close(sp[1]);
}

static void test_t8_live_runner_e2e(const char *wd)
{
    char dir[256], cfg_dir[256], data_dir[256], agps_dir[256], sock[108];
    char ctrl_dir[256], dev_dir[256], h2m[64], m2h[64], p[512], log_txt[16384];
    snprintf(dir, sizeof(dir), "%s/t8", wd);
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/etc", dir);
    snprintf(data_dir, sizeof(data_dir), "%s/gnss", dir);
    snprintf(agps_dir, sizeof(agps_dir), "%s/agps_supl", dir);
    snprintf(sock, sizeof(sock), "%s/gnss.v1", dir);
    snprintf(ctrl_dir, sizeof(ctrl_dir), "%s/ctrl", dir);
    snprintf(dev_dir, sizeof(dev_dir), "%s/dev", dir);
    snprintf(h2m, sizeof(h2m), "dijun_t2a_e2e_h_%d", (int)getpid());
    snprintf(m2h, sizeof(m2h), "dijun_t2a_e2e_m_%d", (int)getpid());

    mkdir_p(cfg_dir, 0755);
    mkdir_p(data_dir, 0770);
    mkdir_p(agps_dir, 0770);
    mkdir_p(ctrl_dir, 0770);
    mkdir_p(dev_dir, 0755);
    TCHECK(chmod(data_dir, 02770) == 0 && chmod(agps_dir, 02770) == 0, "T8: dirs 02770");

    snprintf(p, sizeof(p), "%s/MNL_Config.xml", cfg_dir);
    write_text_file_mode(p, "<MNL_Config e2e=\"1\"/>\n", 0644);
    snprintf(p, sizeof(p), "%s/mnl.prop", cfg_dir);
    write_text_file_mode(p, "debug.nmea=2\n", 0644);
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", cfg_dir);
    write_text_file_mode(p, "<agps><cur_supl_profile addr=\"supl.bd-caict.com\" port=\"7275\"/></agps>\n", 0644);

    int h2m_fd = bind_abstract_dgram(h2m);
    TCHECK(h2m_fd >= 0, "T8: bind mock hal2mnl");

    pid_t pid = fork();
    TCHECK(pid >= 0, "T8: fork runner_main_entry");
    if (pid == 0) {
        unsetenv("DIJUN_GNSS_USE_NATIVE_AGNSS");
        char *argv[] = {
            (char *)"dijun_gnss_sidecar_runner",
            (char *)"--socket", sock,
            (char *)"--cfg-dir", cfg_dir,
            (char *)"--data-dir", data_dir,
            (char *)"--ctrl-sock-dir", ctrl_dir,
            (char *)"--dev-dir", dev_dir,
            (char *)"--hal2mnl", h2m,
            (char *)"--mnl2hal", m2h,
            (char *)"--no-spawn",
            (char *)"--allow-self-uid",
            NULL
        };
        int rc = runner_main_entry((int)(sizeof(argv) / sizeof(argv[0]) - 1U), argv);
        exit(rc);
    }

    int cfd = connect_unix_retry(sock, 80);
    TCHECK(cfd >= 0, "T8: connected to live runner");

    /* Verify F2 & F4 seeded files right after startup */
    snprintf(p, sizeof(p), "%s/default/MNL_Config.xml", data_dir);
    TCHECK(access(p, R_OK) == 0, "T8: default/MNL_Config.xml seeded");
    snprintf(p, sizeof(p), "%s/original/agps_profiles_conf2.xml", agps_dir);
    TCHECK(access(p, R_OK) == 0, "T8: agps_supl/original/agps_profiles_conf2.xml seeded");
    struct stat st_p;
    TCHECK(lstat(data_dir, &st_p) == 0 && (st_p.st_mode & 07777U) == 02770U, "T8: gnss 02770 intact");
    TCHECK(lstat(agps_dir, &st_p) == 0 && (st_p.st_mode & 07777U) == 02770U, "T8: agps_supl 02770 intact");

    /* Idle 0Hz wake check */
    usleep(60000);
    long vc0 = read_proc_voluntary_ctxt(pid);
    usleep(350000);
    long vc1 = read_proc_voluntary_ctxt(pid);
    TCHECK(vc0 >= 0 && vc1 >= vc0 && (vc1 - vc0) <= 1, "T8: idle 0Hz poll(-1)");

    /* ENABLE -> verify 501 has nh==0ULL */
    TCHECK(send_gnss_frame_test(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0U) == 0, "T8: send ENABLE");
    uint8_t rbuf[256];
    size_t rlen = 0U;
    int32_t cmd = 0;
    int got_501_zero = 0;
    for (int i = 0; i < 4; ++i) {
        if (recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) != 0) break;
        if (cmd == 501) {
            size_t o = 8U;
            int64_t nh = -1;
            if (mtk_get_long(rbuf, rlen, &o, &nh) == 0 && nh == 0LL) got_501_zero = 1;
        }
    }
    TCHECK(got_501_zero == 1, "T8: ENABLE cmd=501 net_handle == 0ULL");

    /* MEAS_ENABLE -> verify 601 {1,601,1,1,0} */
    TCHECK(send_gnss_frame_test(cfd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0U) == 0, "T8: send MEAS_ENABLE");
    int got_601 = 0;
    if (recv_hal2mnl_cmd(h2m_fd, &cmd, rbuf, sizeof(rbuf), &rlen, 300) == 0 && cmd == 601 && rlen == 20U) {
        size_t o = 8U;
        int32_t en = -1, ft = -1, cv = -1;
        if (mtk_get_int(rbuf, rlen, &o, &en) == 0 &&
            mtk_get_int(rbuf, rlen, &o, &ft) == 0 &&
            mtk_get_int(rbuf, rlen, &o, &cv) == 0 &&
            en == 1 && ft == 1 && cv == 0) {
            got_601 = 1;
        }
    }
    TCHECK(got_601 == 1, "T8: MEAS_ENABLE emitted cmd=601 {1,601,1,1,0}");

    /* Send 108, malformed 108, and 106 over abstract UDP mnl2hal */
    uint8_t *w108  = (uint8_t *)calloc(1U, 0x8718U);
    uint8_t *w106  = (uint8_t *)calloc(1U, 0x1e48U);
    uint8_t *dgram = (uint8_t *)calloc(1U, MTK_MNL_MAX_DGRAM_BYTES);
    OhosGnssMeasurementInfo *rx = (OhosGnssMeasurementInfo *)malloc(sizeof(*rx));
    wr_u64(w108 + 0x00U, 2ULL);
    fill_meas_108(w108, 0U, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ, 12, OHOS_GNSS_CONSTELLATION_GPS,
                  32.0, DIJUN_GNSS_FREQ_GPS_L5_HZ, -2.0, "Q");
    fill_meas_108(w108, 1U, MTK_GNSS_MEAS_FLAG_HAS_AGC, 19, OHOS_GNSS_CONSTELLATION_BEIDOU,
                  35.0, DIJUN_GNSS_FREQ_BDS_B2A_HZ, -1.5, "X");
    size_t dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, w108, 0x8718U);
    TCHECK(sendto_abstract_dgram(m2h, dgram, dlen) == 0, "T8: send mnl2hal 108");

    dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, w108, 0x8717U);
    TCHECK(sendto_abstract_dgram(m2h, dgram, dlen) == 0, "T8: send malformed 108");

    wr_u64(w106 + 0x00U, 1ULL);
    w106[0x08U + 0x04U] = 9U;
    wr_f64(w106 + 0x08U + 0x28U, 28.0);
    dlen = build_dgram_106(dgram, MTK_MNL_MAX_DGRAM_BYTES, w106, 0x1e48U);
    TCHECK(sendto_abstract_dgram(m2h, dgram, dlen) == 0, "T8: send mnl2hal 106");

    /* Read client stream expecting exactly 2 EVT_MEASUREMENT frames */
    int meas_evts = 0;
    for (int i = 0; i < 16; ++i) {
        DijunGnssFrameHdr fh;
        if (recv_exact_to(cfd, &fh, sizeof(fh), 200) != 0) break;
        if (fh.msg_type == DIJUN_GNSS_EVT_MEASUREMENT &&
            fh.payload_len == sizeof(OhosGnssMeasurementInfo)) {
            if (recv_exact_to(cfd, rx, fh.payload_len, 200) != 0) break;
            meas_evts++;
            if (meas_evts == 1) {
                TCHECK(rx->measurementCount == 2U &&
                       fabs(rx->measurements[0].cn0 - 37.0) <= 1e-9,
                       "T8: E2E EVT_MEASUREMENT #1 (cmd=108)");
            } else if (meas_evts == 2) {
                TCHECK(rx->measurementCount == 1U &&
                       rx->measurements[0].satelliteId == 9 &&
                       fabs(rx->measurements[0].cn0 - 33.0) <= 1e-9,
                       "T8: E2E EVT_MEASUREMENT #2 (cmd=106)");
            }
        } else if (fh.payload_len > 0U) {
            uint8_t skip[512];
            size_t rem = fh.payload_len;
            while (rem > 0U) {
                size_t chunk = rem < sizeof(skip) ? rem : sizeof(skip);
                if (recv_exact_to(cfd, skip, chunk, 200) != 0) break;
                rem -= chunk;
            }
        }
    }
    TCHECK(meas_evts == 2, "T8: exactly 2 EVT_MEASUREMENT frames forwarded (malformed dropped)");

    TCHECK(send_gnss_frame_test(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0U) == 0, "T8: send STOP");
    usleep(40000);
    close(cfd);

    kill(pid, SIGTERM);
    int wst = 0;
    TCHECK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
           "T8: clean SIGTERM exit 0");

    snprintf(p, sizeof(p), "%s/gnss_sidecar_runner.log", data_dir);
    TCHECK(read_all_file(p, log_txt, sizeof(log_txt)) > 0, "T8: read runner log");
    TCHECK(strstr(log_txt, "native_agnss=1 enable_agnss=0") != NULL, "T8: log shows native_agnss=1");
    TCHECK(strstr(log_txt, "nh=0 ") != NULL, "T8: log shows nh=0");
    TCHECK(strstr(log_txt, "MEAS(108)#1") != NULL, "T8: log shows MEAS(108)#1");
    TCHECK(strstr(log_txt, "MEAS(108) rejected") != NULL, "T8: log shows malformed 108 rejected");
    TCHECK(strstr(log_txt, "meas=2") != NULL, "T8: log shows meas=2");

    free(w108);
    free(w106);
    free(dgram);
    free(rx);
    close(h2m_fd);
}

typedef struct {
    const uint8_t *dgram108;
    size_t         dlen108;
    int            ok;
} ThrMeasCtx;

static void *thr_meas_worker(void *arg)
{
    ThrMeasCtx *ctx = (ThrMeasCtx *)arg;
    MtkGnssSvInfoWire *sv_sc = (MtkGnssSvInfoWire *)calloc(1U, sizeof(*sv_sc));
    uint8_t *sv_buf = (uint8_t *)malloc(sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem));
    OhosGnssMeasurementInfo *meas_sc = (OhosGnssMeasurementInfo *)malloc(sizeof(*meas_sc));
    if (!sv_sc || !sv_buf || !meas_sc) {
        free(sv_sc); free(sv_buf); free(meas_sc);
        ctx->ok = 0;
        return NULL;
    }
    RunnerCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.hal2mnl_name = "unused_t9";
    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd = -1;

    int ok = 1;
    for (int i = 0; i < 32; ++i) {
        handle_mnl2hal_dgram(&bs, &cfg, ctx->dgram108, ctx->dlen108, sv_sc, sv_buf, meas_sc);
        if (bs.rx_meas_cnt != (uint64_t)(i + 1) || meas_sc->measurementCount != 128U) {
            ok = 0;
            break;
        }
    }
    free(sv_sc);
    free(sv_buf);
    free(meas_sc);
    ctx->ok = ok;
    return NULL;
}

static void test_t9_concurrent_meas_stress(void)
{
    uint8_t *wire = (uint8_t *)calloc(1U, 0x8718U);
    uint8_t *dgram = (uint8_t *)calloc(1U, MTK_MNL_MAX_DGRAM_BYTES);
    wr_u64(wire + 0x00U, 179ULL);
    for (size_t i = 0; i < 179U; ++i) {
        float f = (i % 4U == 0U) ? DIJUN_GNSS_FREQ_GPS_L5_HZ : DIJUN_GNSS_FREQ_GPS_L1_HZ;
        fill_meas_108(wire, i, MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ | MTK_GNSS_MEAS_FLAG_HAS_AGC,
                      (int16_t)(i + 1U), OHOS_GNSS_CONSTELLATION_GPS, 25.0 + (double)(i % 15U), f, -3.0, "C");
    }
    size_t dlen = build_dgram_108(dgram, MTK_MNL_MAX_DGRAM_BYTES, wire, 0x8718U);

    /* Silence rlog mutations during multi-threaded stress; g_log_bytes stays read-only. */
    size_t saved_log_bytes = g_log_bytes;
    g_log_bytes = RUNNER_LOG_MAX_BYTES;

    pthread_t th[8];
    ThrMeasCtx ctx[8];
    for (int i = 0; i < 8; ++i) {
        ctx[i].dgram108 = dgram;
        ctx[i].dlen108 = dlen;
        ctx[i].ok = 0;
        TCHECK(pthread_create(&th[i], NULL, thr_meas_worker, &ctx[i]) == 0, "T9: create thread");
    }
    int all_ok = 1;
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
        if (!ctx[i].ok) all_ok = 0;
    }
    g_log_bytes = saved_log_bytes;
    TCHECK(all_ok == 1, "T9: 8-thread concurrent handle_mnl2hal_dgram race-free");
    free(wire);
    free(dgram);
}

static void test_t11_symlink_and_02770_perms(const char *wd)
{
    char base[512], ext_dir[512], p[512], p2[512], buf[256];
    snprintf(base, sizeof(base), "%s/t11", wd);
    snprintf(ext_dir, sizeof(ext_dir), "%s/external", base);
    TCHECK(mkdir_p(ext_dir, 0755) == 0, "T11: mkdir external");

    /* P0-2a: Symlink directory traversal rejected with -EPERM and zero external writes */
    snprintf(p, sizeof(p), "%s/ext_sym", base);
    TCHECK(symlink(ext_dir, p) == 0, "T11: symlink ext_sym -> external");
    snprintf(p2, sizeof(p2), "%s/nested", p);
    TCHECK(mkdir_p(p2, 02770) == -EPERM, "T11: mkdir_p rejects symlink intermediate component");
    snprintf(p2, sizeof(p2), "%s/nested", ext_dir);
    TCHECK(access(p2, F_OK) != 0, "T11: external nested dir NOT created");

    char cfg_a[512], gnss_a[512], supl_a[512];
    snprintf(cfg_a, sizeof(cfg_a), "%s/cfg_a", base);
    snprintf(gnss_a, sizeof(gnss_a), "%s/gnss_a", base);
    snprintf(supl_a, sizeof(supl_a), "%s/supl_a", base);
    mkdir_p(cfg_a, 0755);
    mkdir_p(gnss_a, 0770);
    mkdir_p(supl_a, 0770);

    snprintf(p, sizeof(p), "%s/MNL_Config.xml", cfg_a);
    write_text_file_mode(p, "<MNL_Config safe=\"1\"/>\n", 0644);
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", cfg_a);
    write_text_file_mode(p, "<agps safe=\"1\"/>\n", 0644);
    snprintf(p, sizeof(p), "%s/carrier", cfg_a);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/carrier/c.xml", cfg_a);
    write_text_file_mode(p, "<carrier safe=\"1\"/>\n", 0644);
    snprintf(p, sizeof(p), "%s/cacerts_supl", cfg_a);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/cacerts_supl/r.0", cfg_a);
    write_text_file_mode(p, "CERT\n", 0644);

    /* Preset destination managed subdirs as symlinks -> external */
    snprintf(p, sizeof(p), "%s/default", gnss_a);
    TCHECK(symlink(ext_dir, p) == 0, "T11: symlink gnss_a/default -> external");
    TCHECK(sync_gnss_cfg_from_dir(cfg_a, gnss_a, 0) == -EPERM,
           "T11: default symlink returns -EPERM");
    snprintf(p, sizeof(p), "%s/MNL_Config.xml", ext_dir);
    TCHECK(access(p, F_OK) != 0, "T11: zero write to external via default symlink");

    snprintf(p, sizeof(p), "%s/original", supl_a);
    TCHECK(symlink(ext_dir, p) == 0, "T11: symlink supl_a/original -> external");
    snprintf(p, sizeof(p), "%s/carrier", supl_a);
    TCHECK(symlink(ext_dir, p) == 0, "T11: symlink supl_a/carrier -> external");
    snprintf(p, sizeof(p), "%s/cacerts_supl", supl_a);
    TCHECK(symlink(ext_dir, p) == 0, "T11: symlink supl_a/cacerts_supl -> external");
    TCHECK(sync_agps_supl_from_cfg(cfg_a, supl_a) == -EPERM,
           "T11: agps_supl subdirs symlink returns -EPERM");
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", ext_dir);
    TCHECK(access(p, F_OK) != 0, "T11: zero write to external via original symlink");
    snprintf(p, sizeof(p), "%s/c.xml", ext_dir);
    TCHECK(access(p, F_OK) != 0, "T11: zero write to external via carrier symlink");
    snprintf(p, sizeof(p), "%s/r.0", ext_dir);
    TCHECK(access(p, F_OK) != 0, "T11: zero write to external via cacerts_supl symlink");

    /* Destination parent dirs themselves as symlinks */
    snprintf(p, sizeof(p), "%s/ext_sym", base);
    TCHECK(sync_gnss_cfg_from_dir(cfg_a, p, 0) == -EPERM,
           "T11: data_dir symlink returns -EPERM");
    TCHECK(sync_agps_supl_from_cfg(cfg_a, p) == -EPERM,
           "T11: agps_supl_dir symlink returns -EPERM");

    /* P0-2b: Source regular file symlink rejected and does NOT mask valid base */
    char ext_secret[512], cfg_b[512], supl_b[512];
    snprintf(ext_secret, sizeof(ext_secret), "%s/secret.xml", ext_dir);
    write_text_file_mode(ext_secret, "<evil/>", 0644);
    snprintf(p, sizeof(p), "%s/direct_dst.xml", base);
    snprintf(p2, sizeof(p2), "%s/direct_sym.xml", base);
    TCHECK(symlink(ext_secret, p2) == 0, "T11: create src symlink");
    TCHECK(copy_file_by_hash_atomic(p2, p, 0664) == -EPERM,
           "T11: copy_file_by_hash_atomic rejects source symlink with -EPERM");
    TCHECK(access(p, F_OK) != 0, "T11: dest not created from source symlink");

    snprintf(cfg_b, sizeof(cfg_b), "%s/cfg_b", base);
    snprintf(supl_b, sizeof(supl_b), "%s/supl_b", base);
    snprintf(p, sizeof(p), "%s/gnss/carrier", cfg_b);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/carrier", cfg_b);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/gnss/agps_profiles_conf2.xml", cfg_b);
    write_text_file_mode(p, "<base_xml/>\n", 0644);
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", cfg_b);
    TCHECK(symlink(ext_secret, p) == 0, "T11: symlink overlay agps XML");
    snprintf(p, sizeof(p), "%s/gnss/carrier/agps_profiles_conf2_carrier_CMCC.xml", cfg_b);
    write_text_file_mode(p, "<base_cmcc/>\n", 0644);
    snprintf(p, sizeof(p), "%s/carrier/agps_profiles_conf2_carrier_CMCC.xml", cfg_b);
    TCHECK(symlink(ext_secret, p) == 0, "T11: symlink overlay CMCC XML");

    /* Returns -EPERM due to symlink entry in carrier/, yet base XML & base CMCC are NOT masked! */
    TCHECK(sync_agps_supl_from_cfg(cfg_b, supl_b) == -EPERM,
           "T11: symlink overlay in carrier/ reported as -EPERM");
    snprintf(p, sizeof(p), "%s/original/agps_profiles_conf2.xml", supl_b);
    TCHECK(read_all_file(p, buf, sizeof(buf)) > 0 && strcmp(buf, "<base_xml/>\n") == 0,
           "T11: symlink XML overlay did NOT mask base XML");
    snprintf(p, sizeof(p), "%s/carrier/agps_profiles_conf2_carrier_CMCC.xml", supl_b);
    TCHECK(read_all_file(p, buf, sizeof(buf)) > 0 && strcmp(buf, "<base_cmcc/>\n") == 0,
           "T11: symlink carrier overlay did NOT mask or overwrite base CMCC");

    /* P0-2c: Source directory symlink loop & top-level symlink dir & max depth */
    char cfg_c[512], supl_c[512];
    snprintf(cfg_c, sizeof(cfg_c), "%s/cfg_c", base);
    snprintf(supl_c, sizeof(supl_c), "%s/supl_c", base);
    snprintf(p, sizeof(p), "%s/cacerts_supl", cfg_c);
    mkdir_p(p, 0755);
    snprintf(p2, sizeof(p2), "%s/cacerts_supl/loop", cfg_c);
    TCHECK(symlink(p, p2) == 0, "T11: create self-referential dir symlink loop");
    snprintf(p2, sizeof(p2), "%s/cacerts_supl/ok.0", cfg_c);
    write_text_file_mode(p2, "VALID_CERT\n", 0644);
    snprintf(p, sizeof(p), "%s/carrier", cfg_c);
    TCHECK(symlink(ext_dir, p) == 0, "T11: top-level carrier src is symlink dir");

    TCHECK(sync_agps_supl_from_cfg(cfg_c, supl_c) == -EPERM,
           "T11: src dir symlink loop & symlink carrier rejected with -EPERM");
    snprintf(p, sizeof(p), "%s/cacerts_supl/loop", supl_c);
    TCHECK(access(p, F_OK) != 0, "T11: symlink loop dir NOT replicated");
    snprintf(p, sizeof(p), "%s/cacerts_supl/ok.0", supl_c);
    TCHECK(access(p, R_OK) == 0, "T11: valid sibling cert still synced");

    /* Depth > 4 rejection */
    char cfg_d[512], supl_d[512];
    snprintf(cfg_d, sizeof(cfg_d), "%s/cfg_d/cacerts_supl/d1/d2/d3/d4/d5", base);
    snprintf(supl_d, sizeof(supl_d), "%s/supl_d", base);
    mkdir_p(cfg_d, 0755);
    snprintf(p, sizeof(p), "%s/cfg_d", base);
    TCHECK(sync_agps_supl_from_cfg(p, supl_d) == -ELOOP,
           "T11: real dir depth > 4 rejected with -ELOOP");

    /* P1-1: Under umask(0022), newly created managed subdirs are exact 02770,
     * pre-existing 0700 managed subdirs are repaired to 02770, and pre-existing
     * parent dir permissions (0750) are left untouched! */
    mode_t old_um = umask(0022);
    char cfg_p[512], gnss_p[512], supl_p[512];
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_p", base);
    snprintf(gnss_p, sizeof(gnss_p), "%s/gnss_p", base);
    snprintf(supl_p, sizeof(supl_p), "%s/supl_p", base);
    mkdir_p(cfg_p, 0755);
    mkdir_p(gnss_p, 0750);
    mkdir_p(supl_p, 0750);
    TCHECK(chmod(gnss_p, 0750) == 0 && chmod(supl_p, 0750) == 0, "T11: preset parent 0750");

    snprintf(p, sizeof(p), "%s/MNL_Config.xml", cfg_p);
    write_text_file_mode(p, "<MNL/>\n", 0644);
    snprintf(p, sizeof(p), "%s/agps_profiles_conf2.xml", cfg_p);
    write_text_file_mode(p, "<agps/>\n", 0644);
    snprintf(p, sizeof(p), "%s/carrier", cfg_p);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/carrier/a.xml", cfg_p);
    write_text_file_mode(p, "<a/>\n", 0644);
    snprintf(p, sizeof(p), "%s/security/cacerts_supl/lab", cfg_p);
    mkdir_p(p, 0755);
    snprintf(p, sizeof(p), "%s/security/cacerts_supl/lab/c.0", cfg_p);
    write_text_file_mode(p, "C\n", 0644);

    TCHECK(sync_gnss_cfg_from_dir(cfg_p, gnss_p, 0) == 0, "T11: F2 under umask(0022)");
    TCHECK(sync_agps_supl_from_cfg(cfg_p, supl_p) == 0, "T11: F4 under umask(0022)");

    static const char *const kManagedRel[5] = {
        "gnss_p/default",
        "supl_p/original",
        "supl_p/carrier",
        "supl_p/cacerts_supl",
        "supl_p/cacerts_supl/lab",
    };
    struct stat st;
    for (size_t i = 0; i < 5U; ++i) {
        snprintf(p, sizeof(p), "%s/%s", base, kManagedRel[i]);
        TCHECK(lstat(p, &st) == 0 && (st.st_mode & 07777U) == 02770U,
               "T11: new managed subdir exact 02770 under umask(0022)");
    }
    TCHECK(lstat(gnss_p, &st) == 0 && (st.st_mode & 07777U) == 0750U,
           "T11: existing gnss parent 0750 untouched");
    TCHECK(lstat(supl_p, &st) == 0 && (st.st_mode & 07777U) == 0750U,
           "T11: existing agps_supl parent 0750 untouched");

    /* Downgrade all managed subdirs to stale 0700 and re-sync -> auto-repaired to 02770 */
    for (size_t i = 0; i < 5U; ++i) {
        snprintf(p, sizeof(p), "%s/%s", base, kManagedRel[i]);
        TCHECK(chmod(p, 0700) == 0, "T11: downgrade managed subdir to 0700");
    }
    TCHECK(sync_gnss_cfg_from_dir(cfg_p, gnss_p, 0) == 0, "T11: F2 repair 0700->02770");
    TCHECK(sync_agps_supl_from_cfg(cfg_p, supl_p) == 0, "T11: F4 repair 0700->02770");
    for (size_t i = 0; i < 5U; ++i) {
        snprintf(p, sizeof(p), "%s/%s", base, kManagedRel[i]);
        TCHECK(lstat(p, &st) == 0 && (st.st_mode & 07777U) == 02770U,
               "T11: stale 0700 managed subdir repaired to 02770");
    }
    TCHECK(lstat(gnss_p, &st) == 0 && (st.st_mode & 07777U) == 0750U,
           "T11: existing gnss parent still 0750 after repair");
    TCHECK(lstat(supl_p, &st) == 0 && (st.st_mode & 07777U) == 0750U,
           "T11: existing agps_supl parent still 0750 after repair");

    (void)umask(old_um);
}

int main(void)
{
    int fd_start = count_open_fds();
    char wd[128];
    snprintf(wd, sizeof(wd), "${HOME}/.cache/paeonia-tmp/gnss_t2a_%d", (int)getpid());
    remove_tree(wd);
    TCHECK(mkdir_p(wd, 0700) == 0, "setup wd");
    snprintf(g_log_path, sizeof(g_log_path), "%s/unit.log", wd);

    /* All fork() and umask() tests run BEFORE creating any pthread (TSan safe). */
    test_t1_sha256_and_atomic_copy(wd);
    test_t2_f2_double_mnl_and_prop_seed(wd);
    test_t3_f4_agps_supl_sync(wd);
    test_t11_symlink_and_02770_perms(wd);
    test_t4_env_gate_and_spawn(wd);
    test_t5_net_handle_and_t6_cmd601();
    test_t7_mnl2hal_meas_unit();
    test_t8_live_runner_e2e(wd);
    test_t9_concurrent_meas_stress();

    remove_tree(wd);
    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_start;
    TCHECK(fd_delta == 0, "T10: global fd_delta == 0");

    printf("B000030_T2A_RUNNER_MEAS_AND_SEED pass=%d fail=%d fd_delta=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail), fd_delta);
    return (atomic_load(&g_fail) == 0 && fd_delta == 0) ? 0 : 1;
}
