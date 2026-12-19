/* SPDX-License-Identifier: MIT
 * test_kb5_ipc_lp_touch_host.c - Host multi-mode (Normal + ASan/UBSan/LSan) unit tests for:
 *   1) Codex P0-05: lp_parse() strict separation of geom_valid and meta_valid,
 *      primary/backup recovery, dual-corrupt rejection, short read, digest corruption,
 *      major version check, and bounds checks.
 *   2) KB5-P0-BLK1: touch_probe.inc TT_N_PLAN == 34 with peri_dvfs before perf_actuator.
 *   3) Codex P0-06: DJIPCPIN single-source-of-truth & ipc_verified_fd() positive +
 *      1-bit tamper + length mismatch + no-seal + symlink negative tests.
 */
#define _GNU_SOURCE
#define DIJUN_INIT_NO_MAIN 1
#define CLEAN_ROOT_00C 1
#define OLED_BLANK 0
#define HDC_FIRST_CONTACT_GUARD 1

/* Deterministic 8192-byte synthetic fixture pin (all bytes 0xA5):
 * SHA-256(0xA5 * 8192) verified at runtime by test_suite_ipc_pin(). */
#ifndef TEST_IPC_USE_EXTERNAL_PIN
#define DIJUN_IPC_SIZE 8192u
#define DIJUN_IPC_SHA256_BYTES \
    0x2eu, 0xf1u, 0x44u, 0x4bu, 0xc9u, 0x50u, 0x05u, 0x0cu, \
    0x92u, 0xf3u, 0x73u, 0xcdu, 0x2fu, 0x54u, 0x42u, 0x02u, \
    0x2au, 0xf9u, 0x8au, 0xa9u, 0x00u, 0xaeu, 0xfdu, 0x82u, \
    0xc7u, 0x49u, 0xcfu, 0xf9u, 0x3du, 0x4cu, 0x00u, 0x37u
#endif

#include <assert.h>
#include "../src/vb/vb_src/dijun_init.c"

static int g_kb5_passed = 0;
static int g_kb5_failed = 0;

#define KCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_kb5_failed++; \
        return; \
    } \
    g_kb5_passed++; \
} while (0)

static int count_fds_local(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v & 0xFFFFFFFFull));
    put_u32(p + 4, (uint32_t)(v >> 32));
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

struct lp_fixture {
    uint32_t max_meta;
    uint32_t slots;
    uint8_t *img;
    size_t img_len;
};

static void lp_build_geometry(uint8_t geom[4096], uint32_t max_meta, uint32_t slots)
{
    memset(geom, 0, 4096);
    put_u32(geom + 0, 0x616c4467u); /* LP_METADATA_GEOMETRY_MAGIC */
    put_u32(geom + 4, 52u);         /* struct_size */
    put_u32(geom + 40, max_meta);   /* metadata_max_size */
    put_u32(geom + 44, slots);      /* metadata_slot_count */
    put_u32(geom + 48, 4096u);      /* logical_block_size */
    uint8_t sum[32];
    sha256(geom, 52u, sum);
    memcpy(geom + 8, sum, 32u);
}

static void lp_build_slot_meta(uint8_t *meta, uint32_t max_meta, char slot_char,
                               uint16_t major_ver, uint32_t hdr_size,
                               uint32_t bt_num, uint64_t super_bytes)
{
    memset(meta, 0, max_meta);
    /* Build 4 partitions (system, vendor, sys_prod, vendor_dlkm), 4 extents, 1 block device */
    const uint32_t pt_off = 0u, pt_num = 4u, pt_es = 52u;
    const uint32_t et_off = pt_off + pt_num * pt_es;
    const uint32_t et_num = 4u, et_es = 24u;
    const uint32_t bt_off = et_off + et_num * et_es;
    const uint32_t bt_es = 64u;
    const uint32_t ts = bt_off + (bt_num > 0 ? bt_num : 1u) * bt_es;

    uint8_t *tbl = meta + hdr_size;
    static const char *const bases[4] = { "system", "vendor", "sys_prod", "vendor_dlkm" };
    for (uint32_t i = 0; i < pt_num; i++) {
        uint8_t *p = tbl + pt_off + (size_t)i * pt_es;
        char pname[36];
        memset(pname, 0, sizeof(pname));
        snprintf(pname, sizeof(pname), "%s_%c", bases[i], slot_char);
        memcpy(p, pname, 36);
        put_u32(p + 36, 1u); /* LP_PARTITION_ATTR_READONLY */
        put_u32(p + 40, i);  /* first_extent_index */
        put_u32(p + 44, 1u); /* num_extents */
        put_u32(p + 48, 0u); /* group_index */

        uint8_t *e = tbl + et_off + (size_t)i * et_es;
        put_u64(e + 0, 2048ull);                 /* num_sectors (1 MiB) */
        put_u32(e + 8, 0u);                      /* LP_TARGET_TYPE_LINEAR */
        put_u64(e + 12, 2048ull + i * 2048ull);  /* physical_sector */
        put_u32(e + 20, 0u);                     /* target_source */
    }
    for (uint32_t bi = 0; bi < (bt_num > 0 ? bt_num : 1u); bi++) {
        uint8_t *bd = tbl + bt_off + (size_t)bi * bt_es;
        put_u64(bd + 0, 2048ull);
        put_u32(bd + 8, 1048576u);
        put_u32(bd + 12, 0u);
        put_u64(bd + 16, super_bytes);
        memcpy(bd + 24, "super", 5);
    }

    put_u32(meta + 0, 0x414c5030u); /* LP_METADATA_HEADER_MAGIC */
    put_u16(meta + 4, major_ver);
    put_u16(meta + 6, 0u);
    put_u32(meta + 8, hdr_size);
    put_u32(meta + 44, ts);
    sha256(tbl, ts, meta + 48);

    /* table descriptors: partitions @80, extents @92, groups @104, block_devices @116 */
    put_u32(meta + 80, pt_off); put_u32(meta + 84, pt_num); put_u32(meta + 88, pt_es);
    put_u32(meta + 92, et_off); put_u32(meta + 96, et_num); put_u32(meta + 100, et_es);
    put_u32(meta + 116, bt_off); put_u32(meta + 120, bt_num); put_u32(meta + 124, bt_es);

    uint8_t hsum[32];
    memset(meta + 12, 0, 32);
    sha256(meta, hdr_size, hsum);
    memcpy(meta + 12, hsum, 32);
}

static struct lp_fixture lp_fixture_create(uint32_t max_meta, uint32_t slots)
{
    struct lp_fixture f;
    f.max_meta = max_meta;
    f.slots = slots;
    f.img_len = 12288u + (size_t)max_meta * (size_t)slots * 2u;
    f.img = (uint8_t *)calloc(1, f.img_len);
    assert(f.img != NULL);

    uint8_t geom[4096];
    lp_build_geometry(geom, max_meta, slots);
    memcpy(f.img + 4096, geom, 4096);
    memcpy(f.img + 8192, geom, 4096);

    for (uint32_t s = 0; s < slots; s++) {
        char sc = (s == 1u) ? 'b' : 'a';
        uint8_t *prim = f.img + 12288u + (size_t)max_meta * (size_t)s;
        uint8_t *bak  = f.img + 12288u + (size_t)max_meta * (size_t)(s + slots);
        lp_build_slot_meta(prim, max_meta, sc, 10u, 128u, 1u, 64ull << 20);
        memcpy(bak, prim, max_meta);
    }
    return f;
}

static int run_lp_on_buf(const char *path, const uint8_t *buf, size_t len, const char *suffix)
{
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -99;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) { close(fd); return -98; }
        off += (size_t)w;
    }
    g_offline = 1;
    snprintf(g_suffix, sizeof(g_suffix), "%s", suffix);
    g_slot_known = 1;
    int rc = lp_parse(fd);
    close(fd);
    return rc;
}

static void test_suite_lp_parser(const char *wd)
{
    char imgp[512];
    snprintf(imgp, sizeof(imgp), "%s/super_lp_test.img", wd);

    /* 1) Valid primary + backup on both _a (slot 0) and _b (slot 1) */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == 0, "LP valid primary+backup slot _a");
        int wi_sys = want_index("system"), wi_ven = want_index("vendor"), wi_vdl = want_index("vendor_dlkm");
        KCHECK(wi_sys >= 0 && g_sel[wi_sys].found && strcmp(g_sel[wi_sys].name, "system_a") == 0, "LP found system_a");
        KCHECK(wi_ven >= 0 && g_sel[wi_ven].found && strcmp(g_sel[wi_ven].name, "vendor_a") == 0, "LP found vendor_a");
        KCHECK(wi_vdl >= 0 && g_sel[wi_vdl].found && strcmp(g_sel[wi_vdl].name, "vendor_dlkm_a") == 0, "LP found vendor_dlkm_a");

        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_b") == 0, "LP valid primary+backup slot _b");
        KCHECK(g_sel[wi_sys].found && strcmp(g_sel[wi_sys].name, "system_b") == 0, "LP found system_b");
        free(f.img);
    }

    /* 2) Corrupt primary metadata + valid backup -> MUST succeed via backup */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        f.img[12288u + 12u] ^= 0x01u; /* flip 1 bit in slot 0 primary header digest */
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == 0, "LP bad primary + good backup succeeds");
        free(f.img);
    }

    /* 3) Valid primary metadata + corrupt backup -> MUST succeed via primary */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        f.img[12288u + 4096u * 2u + 48u] ^= 0x80u; /* flip 1 bit in slot 0 backup tables digest */
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == 0, "LP good primary + bad backup succeeds");
        free(f.img);
    }

    /* 4) CRITICAL Codex P0-05: BOTH primary & backup metadata corrupt (header digest) -> MUST REJECT (-1) */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        f.img[12288u + 12u] ^= 0x01u;
        f.img[12288u + 4096u * 2u + 12u] ^= 0x01u;
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1,
               "LP P0-05: both primary & backup header digest corrupt MUST fail closed");
        free(f.img);
    }

    /* 5) CRITICAL Codex P0-05: BOTH primary & backup metadata corrupt (tables digest) -> MUST REJECT (-1) */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        f.img[12288u + 128u] ^= 0x40u; /* tamper table byte in primary */
        f.img[12288u + 4096u * 2u + 128u] ^= 0x40u; /* tamper table byte in backup */
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1,
               "LP P0-05: both primary & backup table payload tampered MUST fail closed");
        free(f.img);
    }

    /* 6) CRITICAL Codex P0-05: BOTH primary & backup bad magic (zeroed) -> MUST REJECT (-1) */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        memset(f.img + 12288u, 0, f.img_len - 12288u);
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1,
               "LP P0-05: both metadata copies zeroed MUST fail closed");
        free(f.img);
    }

    /* 7) Short read / truncated super file (valid geometry, truncated before slot metadata finishes) -> MUST REJECT */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        KCHECK(run_lp_on_buf(imgp, f.img, 12288u + 512u, "_a") == -1,
               "LP P0-05: short read on slot metadata MUST fail closed");
        KCHECK(run_lp_on_buf(imgp, f.img, 4096u + 100u, "_a") == -1,
               "LP short read on geometry MUST fail closed");
        free(f.img);
    }

    /* 8) Corrupt primary geometry + valid backup geometry -> succeeds; both corrupt -> fails */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        f.img[4096u] ^= 0xFFu;
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == 0, "LP bad primary geom + good backup geom succeeds");
        f.img[8192u] ^= 0xFFu;
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1, "LP both geom corrupt MUST fail closed");
        free(f.img);
    }

    /* 9) Bad major version 0x010a (low byte == 10, high byte == 1 -> 266 != 10) -> MUST REJECT */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        lp_build_slot_meta(f.img + 12288u, 4096u, 'a', 0x010Au, 128u, 1u, 64ull << 20);
        memcpy(f.img + 12288u + 8192u, f.img + 12288u, 4096u);
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1,
               "LP major version 0x010a (266) MUST fail closed");
        free(f.img);
    }

    /* 10) Geometry bounds: max < 128, max > 1048576, slots == 0, slot >= slots */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 1u);
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_b") == -1, "LP slot 1 with slots=1 MUST fail closed");
        free(f.img);

        uint8_t bad_geom[12288];
        memset(bad_geom, 0, sizeof(bad_geom));
        lp_build_geometry(bad_geom + 4096, 64u, 2u);
        memcpy(bad_geom + 8192, bad_geom + 4096, 4096);
        KCHECK(run_lp_on_buf(imgp, bad_geom, sizeof(bad_geom), "_a") == -1, "LP max < 128 MUST fail closed");

        lp_build_geometry(bad_geom + 4096, 2097152u, 2u);
        memcpy(bad_geom + 8192, bad_geom + 4096, 4096);
        KCHECK(run_lp_on_buf(imgp, bad_geom, sizeof(bad_geom), "_a") == -1, "LP max > 1MiB MUST fail closed");

        lp_build_geometry(bad_geom + 4096, 4096u, 0u);
        memcpy(bad_geom + 8192, bad_geom + 4096, 4096);
        KCHECK(run_lp_on_buf(imgp, bad_geom, sizeof(bad_geom), "_a") == -1, "LP slots == 0 MUST fail closed");
    }

    /* 11) Table descriptor errors: bt.num != 1 -> MUST REJECT */
    {
        struct lp_fixture f = lp_fixture_create(4096u, 2u);
        lp_build_slot_meta(f.img + 12288u, 4096u, 'a', 10u, 128u, 2u, 64ull << 20);
        memcpy(f.img + 12288u + 8192u, f.img + 12288u, 4096u);
        KCHECK(run_lp_on_buf(imgp, f.img, f.img_len, "_a") == -1, "LP bt.num != 1 MUST fail closed");
        free(f.img);
    }

    (void)unlink(imgp);
}

static void test_suite_touch_probe_blk1(void)
{
    KCHECK(TT_N_PLAN == 34u, "TT_N_PLAN == 34u");
    KCHECK(TT_N_GOALS == 6u, "TT_N_GOALS == 6u");
    int idx_peri = -1, idx_pa = -1, idx_drm = -1;
    unsigned goals = 0;
    for (unsigned i = 0; i < TT_N_PLAN; i++) {
        for (unsigned j = i + 1; j < TT_N_PLAN; j++) {
            KCHECK(strcmp(k_tt_plan[i].name, k_tt_plan[j].name) != 0, "k_tt_plan entries unique");
        }
        if (strcmp(k_tt_plan[i].role, TT_ROLE_GOAL) == 0) goals++;
        if (strcmp(k_tt_plan[i].name, "peri_dvfs") == 0) idx_peri = (int)i;
        if (strcmp(k_tt_plan[i].name, "perf_actuator") == 0) idx_pa = (int)i;
        if (strcmp(k_tt_plan[i].name, "xring_drm") == 0) idx_drm = (int)i;
    }
    KCHECK(goals == 6u, "exact 6 TT_ROLE_GOAL entries");
    KCHECK(idx_peri >= 0 && idx_pa >= 0 && idx_peri + 1 == idx_pa,
           "peri_dvfs immediately precedes perf_actuator");
    KCHECK(strcmp(k_tt_plan[idx_peri].rel, "extra/xring-modules/drivers/clk/peri-dvfs.ko") == 0,
           "peri_dvfs exact relpath");
    KCHECK(strcmp(k_tt_plan[idx_peri].role, TT_ROLE_PRE) == 0, "peri_dvfs role == pre");
    KCHECK(idx_drm > idx_pa, "xring_drm ordered after perf_actuator");
}

static void test_suite_ipc_pin(const char *wd)
{
    char good_p[512], flip_p[512], short_p[512], long_p[512], sym_p[512];
    snprintf(good_p, sizeof(good_p), "%s/ipc_good.ko", wd);
    snprintf(flip_p, sizeof(flip_p), "%s/ipc_flip.ko", wd);
    snprintf(short_p, sizeof(short_p), "%s/ipc_short.ko", wd);
    snprintf(long_p, sizeof(long_p), "%s/ipc_long.ko", wd);
    snprintf(sym_p, sizeof(sym_p), "%s/ipc_sym.ko", wd);

    KCHECK(memcmp(k_ipc_pin.magic, "DJIPCPIN", 8) == 0 && k_ipc_pin.version == 1u,
           "DJIPCPIN magic & version == 1");
    KCHECK(k_ipc_pin.ipc_size == DIJUN_IPC_SIZE, "DJIPCPIN size matches DIJUN_IPC_SIZE");
    KCHECK(strstr(DIJUN_IPC_MOD_PARAMS, "oneway_sender_pid=1") != NULL,
           "DIJUN_IPC_MOD_PARAMS carries oneway_sender_pid=1");

    uint8_t *buf = (uint8_t *)malloc(DIJUN_IPC_SIZE + 1u);
    KCHECK(buf != NULL, "alloc ipc test buf");
    memset(buf, 0xA5, DIJUN_IPC_SIZE + 1u);

    /* Sanity check compiled digest matches our synthetic 0xA5 * 8192 buffer */
    uint8_t expect_sum[32];
    sha256(buf, DIJUN_IPC_SIZE, expect_sum);
    KCHECK(memcmp(expect_sum, k_ipc_pin.ipc_sha256, 32) == 0, "compiled pin matches fixture sha256");

    int fd = open(good_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    KCHECK(fd >= 0 && write(fd, buf, DIJUN_IPC_SIZE) == (ssize_t)DIJUN_IPC_SIZE, "write good ipc fixture");
    close(fd);

    /* 1) Valid fixture -> sealed memfd with all 4 seals */
    int seals = 0;
    char hex[65];
    g_ipc_noseal = 0;
    int mfd = ipc_verified_fd(good_p, &seals, hex);
    KCHECK(mfd >= 0, "ipc_verified_fd accepts matching fixture");
    KCHECK(seals == (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE), "sealed memfd seals intact");
    KCHECK(strcmp(hex, ipc_sha_hex()) == 0, "ipc_verified_fd hex matches ipc_sha_hex()");
    close(mfd);

    /* 2) 1-bit flip -> EBADMSG */
    buf[DIJUN_IPC_SIZE / 2u] ^= 0x01u;
    fd = open(flip_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    KCHECK(fd >= 0 && write(fd, buf, DIJUN_IPC_SIZE) == (ssize_t)DIJUN_IPC_SIZE, "write 1-bit flipped fixture");
    close(fd);
    errno = 0;
    KCHECK(ipc_verified_fd(flip_p, &seals, hex) == -1 && errno == EBADMSG,
           "ipc_verified_fd rejects 1-bit tamper with EBADMSG");
    buf[DIJUN_IPC_SIZE / 2u] ^= 0x01u;

    /* 3) 1-byte shorter & 1-byte longer -> EINVAL */
    fd = open(short_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    KCHECK(fd >= 0 && write(fd, buf, DIJUN_IPC_SIZE - 1u) == (ssize_t)(DIJUN_IPC_SIZE - 1u), "write short fixture");
    close(fd);
    errno = 0;
    KCHECK(ipc_verified_fd(short_p, &seals, hex) == -1 && errno == EINVAL,
           "ipc_verified_fd rejects size-1 with EINVAL");

    fd = open(long_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    KCHECK(fd >= 0 && write(fd, buf, DIJUN_IPC_SIZE + 1u) == (ssize_t)(DIJUN_IPC_SIZE + 1u), "write long fixture");
    close(fd);
    errno = 0;
    KCHECK(ipc_verified_fd(long_p, &seals, hex) == -1 && errno == EINVAL,
           "ipc_verified_fd rejects size+1 with EINVAL");

    /* 4) memfd seal unavailable -> EOPNOTSUPP fail-closed */
    g_ipc_noseal = 1;
    errno = 0;
    KCHECK(ipc_verified_fd(good_p, &seals, hex) == -1 && errno == EOPNOTSUPP,
           "ipc_verified_fd fails closed with EOPNOTSUPP when seal unavailable");
    g_ipc_noseal = 0;

    /* 5) Symlink to valid fixture -> ELOOP (O_NOFOLLOW) */
    (void)unlink(sym_p);
    KCHECK(symlink(good_p, sym_p) == 0, "create symlink to good fixture");
    errno = 0;
    KCHECK(ipc_verified_fd(sym_p, &seals, hex) == -1 && errno == ELOOP,
           "ipc_verified_fd rejects symlink with ELOOP");

    free(buf);
    (void)unlink(sym_p);
    (void)unlink(good_p);
    (void)unlink(flip_p);
    (void)unlink(short_p);
    (void)unlink(long_p);
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <workdir>\n", argv[0]);
        return 2;
    }
    const char *wd = argv[1];
    (void)mkdir(wd, 0755);

    int fd_before = count_fds_local();
    test_suite_lp_parser(wd);
    test_suite_touch_probe_blk1();
    test_suite_ipc_pin(wd);
    free(g_lp_meta);
    g_lp_meta = NULL;
    int fd_after = count_fds_local();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        g_kb5_failed++;
    }
    printf("TEST_KB5_IPC_LP_TOUCH: passed=%d failed=%d fd_delta=%d\n",
           g_kb5_passed, g_kb5_failed, fd_delta);
    return g_kb5_failed == 0 ? 0 : 1;
}
