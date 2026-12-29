/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_core.c - Core safety primitives, SHA-256, policy/slot parsing,
 *                          MT6639 finder HCI frame codec & beacon state machine.
 *
 * Wave H2-B B-8 (Stage 3B bsp/mitee-find Route 1 Phase-2 hardware increment).
 * Zero heap allocation in crypto/path/HCI hot paths; zero plaintext secret logging.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bt_finder_beacon.h"

#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Internal context shared between core.c and ipc.c (compiled into same .so) */
#include "dijun_bt_finder_internal.h"

/* Standard Bluetooth H4 packet indicators & HCI event codes */
#define BTF_H4_CMD               0x01U
#define BTF_H4_EVENT             0x04U
#define BTF_HCI_EVT_CMD_COMPLETE 0x0eU
#define BTF_HCI_EVT_CMD_STATUS   0x0fU

/* Protected opcodes from Bluetooth Core, Google std (0xFD53..0xFD5F), Huawei blocked (0xFD61),
 * and existing OS4 MTK native table in bsp/peripherals/bt-mt6639/dijun_bt_core.c. */
static const uint16_t kReservedMtkOpcodes[] = {
    0xfc1aU, 0xfc1bU, 0xfc22U, 0xfc2dU, 0xfc6fU, 0xfc72U, 0xfc74U, 0xfc75U,
    0xfc76U, 0xfc79U, 0xfc7aU, 0xfc7bU, 0xfc7cU, 0xfc7dU, 0xfc93U, 0xfcb0U,
    0xfcc5U, 0xfcfbU, 0xfcfcU,
};

static inline uint32_t btf_rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t btf_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static inline void btf_write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffU);
    p[1] = (uint8_t)((v >> 16) & 0xffU);
    p[2] = (uint8_t)((v >> 8)  & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static inline void btf_write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8)  & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static int btf_ct_memeq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0U;
    for (size_t i = 0U; i < n; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static int btf_is_all_byte(const uint8_t *p, size_t n, uint8_t val)
{
    uint8_t diff = 0U;
    for (size_t i = 0U; i < n; ++i) {
        diff |= (uint8_t)(p[i] ^ val);
    }
    return diff == 0U;
}

static int btf_ascii_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c + ('a' - 'A');
    }
    return c;
}

static int btf_seg_eq_ci(const char *seg, size_t slen, const char *lit)
{
    size_t i = 0U;
    while (i < slen && lit[i] != '\0') {
        if (btf_ascii_tolower((unsigned char)seg[i]) != btf_ascii_tolower((unsigned char)lit[i])) {
            return 0;
        }
        ++i;
    }
    return (i == slen && lit[i] == '\0');
}

static int btf_seg_has_prefix_ci(const char *seg, size_t slen, const char *lit)
{
    size_t i = 0U;
    while (lit[i] != '\0') {
        if (i >= slen) {
            return 0;
        }
        if (btf_ascii_tolower((unsigned char)seg[i]) != btf_ascii_tolower((unsigned char)lit[i])) {
            return 0;
        }
        ++i;
    }
    return 1;
}

static int btf_seg_contains_ci(const char *seg, size_t slen, const char *lit)
{
    size_t l = strlen(lit);
    if (l == 0U || l > slen) {
        return 0;
    }
    for (size_t i = 0U; i + l <= slen; ++i) {
        if (btf_seg_has_prefix_ci(seg + i, slen - i, lit)) {
            return 1;
        }
    }
    return 0;
}

/* ============================================================================
 * Public pure safety & crypto primitives
 * ============================================================================ */

void dijun_btf_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

void dijun_btf_zero_slot(dijun_btf_slot_t *slot)
{
    if (!slot) {
        return;
    }
    dijun_btf_secure_zero(slot, sizeof(*slot));
}

uint64_t dijun_btf_sat_add_u64(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

uint64_t dijun_btf_sat_mul_u64(uint64_t a, uint64_t b)
{
    if (a == 0U || b == 0U) {
        return 0U;
    }
    return (a > UINT64_MAX / b) ? UINT64_MAX : (a * b);
}

int dijun_btf_strnlen_checked(const char *s, size_t max_len, size_t *out_len)
{
    if (!s || max_len == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    size_t n = strnlen(s, max_len);
    if (n >= max_len) {
        return DIJUN_BTF_ERR_NAMETOOLONG;
    }
    if (out_len) {
        *out_len = n;
    }
    return DIJUN_BTF_OK;
}

/* Independent FIPS 180-4 SHA-256 */
static const uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

typedef struct {
    uint32_t h[8];
    uint8_t  blk[64];
    size_t   blk_len;
    uint64_t total_len;
} btf_sha256_ctx_t;

static void btf_sha256_compress(btf_sha256_ctx_t *ctx, const uint8_t blk[64])
{
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = btf_read_be32(blk + i * 4U);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = btf_rotr32(w[i - 15U], 7U) ^ btf_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = btf_rotr32(w[i - 2U], 17U) ^ btf_rotr32(w[i - 2U], 19U)  ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1 = btf_rotr32(e, 6U) ^ btf_rotr32(e, 11U) ^ btf_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = btf_rotr32(a, 2U) ^ btf_rotr32(a, 13U) ^ btf_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
    dijun_btf_secure_zero(w, sizeof(w));
}

void dijun_btf_sha256(const uint8_t *data, size_t len, uint8_t out[DIJUN_BTF_DIGEST_LEN])
{
    btf_sha256_ctx_t ctx;
    ctx.h[0] = 0x6a09e667U; ctx.h[1] = 0xbb67ae85U;
    ctx.h[2] = 0x3c6ef372U; ctx.h[3] = 0xa54ff53aU;
    ctx.h[4] = 0x510e527fU; ctx.h[5] = 0x9b05688cU;
    ctx.h[6] = 0x1f83d9abU; ctx.h[7] = 0x5be0cd19U;
    ctx.blk_len = 0U;
    ctx.total_len = (uint64_t)len;

    if (data && len > 0U) {
        size_t off = 0U;
        while (off + 64U <= len) {
            btf_sha256_compress(&ctx, data + off);
            off += 64U;
        }
        ctx.blk_len = len - off;
        if (ctx.blk_len > 0U) {
            memcpy(ctx.blk, data + off, ctx.blk_len);
        }
    }

    ctx.blk[ctx.blk_len++] = 0x80U;
    if (ctx.blk_len > 56U) {
        memset(ctx.blk + ctx.blk_len, 0, 64U - ctx.blk_len);
        btf_sha256_compress(&ctx, ctx.blk);
        ctx.blk_len = 0U;
    }
    memset(ctx.blk + ctx.blk_len, 0, 56U - ctx.blk_len);
    uint64_t bit_len = ctx.total_len * 8ULL;
    btf_write_be32(ctx.blk + 56U, (uint32_t)(bit_len >> 32));
    btf_write_be32(ctx.blk + 60U, (uint32_t)(bit_len & 0xffffffffULL));
    btf_sha256_compress(&ctx, ctx.blk);

    for (size_t i = 0U; i < 8U; ++i) {
        btf_write_be32(out + i * 4U, ctx.h[i]);
    }
    dijun_btf_secure_zero(&ctx, sizeof(ctx));
}

int dijun_btf_compute_slot_digest(uint32_t seq_index,
                                  uint8_t sealed,
                                  const uint8_t *payload,
                                  size_t payload_len,
                                  uint8_t digest_out[DIJUN_BTF_DIGEST_LEN])
{
    if (!payload || !digest_out ||
        payload_len < DIJUN_BTF_EID_MIN_LEN || payload_len > DIJUN_BTF_EID_MAX_LEN) {
        return DIJUN_BTF_ERR_INVAL;
    }
    /* Domain-separated slot integrity digest: "DBTF1" || seq_be32 || sealed || len || payload */
    uint8_t buf[5U + 4U + 1U + 1U + DIJUN_BTF_EID_MAX_LEN];
    buf[0] = 'D'; buf[1] = 'B'; buf[2] = 'T'; buf[3] = 'F'; buf[4] = '1';
    btf_write_be32(buf + 5U, seq_index);
    buf[9]  = sealed;
    buf[10] = (uint8_t)payload_len;
    memcpy(buf + 11U, payload, payload_len);
    dijun_btf_sha256(buf, 11U + payload_len, digest_out);
    dijun_btf_secure_zero(buf, sizeof(buf));
    return DIJUN_BTF_OK;
}

static inline void btf_close_fd(int *fdp)
{
    if (fdp && *fdp >= 0) {
        (void)close(*fdp);
        *fdp = -1;
    }
}

static int btf_seg_is_forbidden(const char *seg, size_t slen, int depth_after_proc)
{
    /* Reject any traversal segment */
    if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
        return 1;
    }
    /* Block ANY segment containing persist or frp (covers mi_persist, nvpersist, frp2, persist_a, etc.) */
    if (btf_seg_contains_ci(seg, slen, "persist") ||
        btf_seg_contains_ci(seg, slen, "frp")) {
        return 1;
    }
    /* Block /proc/<pid|self|thread-self>/{fd,root,cwd} magic symlinks */
    if (depth_after_proc == 2 &&
        (btf_seg_eq_ci(seg, slen, "fd") ||
         btf_seg_eq_ci(seg, slen, "root") ||
         btf_seg_eq_ci(seg, slen, "cwd"))) {
        return 1;
    }
    /* Reject exact protected hardware / governance / container names */
    if (btf_seg_eq_ci(seg, slen, "rpmb") ||
        btf_seg_eq_ci(seg, slen, "tee0") ||
        btf_seg_eq_ci(seg, slen, "nxp-nci") ||
        btf_seg_eq_ci(seg, slen, "session-registry.md") ||
        btf_seg_eq_ci(seg, slen, "leases.md") ||
        btf_seg_eq_ci(seg, slen, "anco") ||
        btf_seg_eq_ci(seg, slen, "isulad") ||
        btf_seg_eq_ci(seg, slen, "hmos_fusion") ||
        btf_seg_eq_ci(seg, slen, "pfusion") ||
        btf_seg_eq_ci(seg, slen, "bl2") ||
        btf_seg_eq_ci(seg, slen, "uefi")) {
        return 1;
    }
    if (btf_seg_has_prefix_ci(seg, slen, "xloader") ||
        btf_seg_has_prefix_ci(seg, slen, "bl2_") ||
        btf_seg_has_prefix_ci(seg, slen, "uefi_") ||
        btf_seg_has_prefix_ci(seg, slen, "boot_logo") ||
        btf_seg_has_prefix_ci(seg, slen, "teepriv") ||
        btf_seg_has_prefix_ci(seg, slen, "rpmb")) {
        return 1;
    }
    return 0;
}

int btf_validate_path_lexical(const char *path)
{
    size_t len = 0U;
    if (dijun_btf_strnlen_checked(path, DIJUN_BTF_MAX_PATH_BYTES, &len) != DIJUN_BTF_OK) {
        return DIJUN_BTF_ERR_PERM;
    }
    if (len == 0U || path[0] != '/') {
        return DIJUN_BTF_ERR_PERM;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7fU) {
            return DIJUN_BTF_ERR_PERM;
        }
    }
    int depth_after_proc = 0;
    size_t i = 0U;
    while (i < len) {
        while (i < len && path[i] == '/') {
            ++i;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && path[i] != '/') {
            ++i;
        }
        size_t slen = i - start;
        const char *seg = path + start;
        if (btf_seg_is_forbidden(seg, slen, depth_after_proc)) {
            return DIJUN_BTF_ERR_PERM;
        }
        if (depth_after_proc == 0 && btf_seg_eq_ci(seg, slen, "proc")) {
            depth_after_proc = 1;
        } else if (depth_after_proc == 1) {
            depth_after_proc = 2;
        } else if (depth_after_proc == 2) {
            depth_after_proc = 3;
        }
    }
    return DIJUN_BTF_OK;
}

static int btf_check_symlink_chain(const char *start_path)
{
    char cur[DIJUN_BTF_MAX_PATH_BYTES];
    size_t slen = 0U;
    if (dijun_btf_strnlen_checked(start_path, sizeof(cur), &slen) != DIJUN_BTF_OK) {
        return DIJUN_BTF_ERR_PERM;
    }
    memcpy(cur, start_path, slen + 1U);

    for (int hop = 0; hop < 8; ++hop) {
        char rp[PATH_MAX];
        if (realpath(cur, rp) != NULL) {
            if (strlen(rp) >= DIJUN_BTF_MAX_PATH_BYTES ||
                btf_validate_path_lexical(rp) != DIJUN_BTF_OK) {
                return DIJUN_BTF_ERR_PERM;
            }
            return DIJUN_BTF_OK;
        }
        char target[DIJUN_BTF_MAX_PATH_BYTES];
        ssize_t rl = readlink(cur, target, sizeof(target) - 1U);
        if (rl < 0) {
            return (errno == ENOENT || errno == EINVAL) ? DIJUN_BTF_OK : DIJUN_BTF_ERR_PERM;
        }
        target[rl] = '\0';
        if (rl == 0) {
            return DIJUN_BTF_ERR_PERM;
        }
        char next_path[DIJUN_BTF_MAX_PATH_BYTES];
        if (target[0] == '/') {
            memcpy(next_path, target, (size_t)rl + 1U);
        } else {
            const char *slash = strrchr(cur, '/');
            size_t plen = slash ? (size_t)(slash - cur + 1) : 1U;
            if (plen + (size_t)rl >= sizeof(next_path)) {
                return DIJUN_BTF_ERR_PERM;
            }
            if (slash) {
                memcpy(next_path, cur, plen);
            } else {
                next_path[0] = '/';
            }
            memcpy(next_path + plen, target, (size_t)rl + 1U);
        }
        if (btf_validate_path_lexical(next_path) != DIJUN_BTF_OK) {
            return DIJUN_BTF_ERR_PERM;
        }
        struct stat st;
        if (lstat(next_path, &st) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                return DIJUN_BTF_OK;
            }
            return DIJUN_BTF_ERR_PERM;
        }
        if (!S_ISLNK(st.st_mode)) {
            return DIJUN_BTF_OK;
        }
        memcpy(cur, next_path, strlen(next_path) + 1U);
    }
    /* Too many symlink hops / loop */
    return DIJUN_BTF_ERR_PERM;
}

/* Unlocked-BL & hardware isolation Fail-Closed path guardrail (lexical + symlink resolution) */
int dijun_btf_validate_safe_path(const char *path, int for_write)
{
    (void)for_write;
    int lrc = btf_validate_path_lexical(path);
    if (lrc != DIJUN_BTF_OK) {
        return lrc;
    }

    size_t len = strlen(path);
    char prefix[DIJUN_BTF_MAX_PATH_BYTES];
    size_t i = 0U;
    while (i < len) {
        while (i < len && path[i] == '/') {
            ++i;
        }
        if (i >= len) {
            break;
        }
        while (i < len && path[i] != '/') {
            ++i;
        }
        if (i >= sizeof(prefix)) {
            return DIJUN_BTF_ERR_PERM;
        }
        memcpy(prefix, path, i);
        prefix[i] = '\0';

        struct stat lst;
        if (lstat(prefix, &lst) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                break;
            }
            if (errno == ELOOP) {
                return DIJUN_BTF_ERR_PERM;
            }
            break;
        }
        if (S_ISLNK(lst.st_mode)) {
            int src = btf_check_symlink_chain(prefix);
            if (src != DIJUN_BTF_OK) {
                return DIJUN_BTF_ERR_PERM;
            }
        }
    }
    return DIJUN_BTF_OK;
}

int btf_split_parent_base(const char *path,
                          char *parent_out,
                          size_t parent_cap,
                          char *base_out,
                          size_t base_cap)
{
    if (!path || !parent_out || !base_out || parent_cap < 2U || base_cap < 2U) {
        return DIJUN_BTF_ERR_PERM;
    }
    int lrc = btf_validate_path_lexical(path);
    if (lrc != DIJUN_BTF_OK) {
        return lrc;
    }
    size_t len = strlen(path);
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }
    if (len == 1U) {
        return DIJUN_BTF_ERR_PERM;
    }
    const char *slash = NULL;
    for (size_t i = len; i > 0U; --i) {
        if (path[i - 1U] == '/') {
            slash = path + (i - 1U);
            break;
        }
    }
    if (!slash) {
        return DIJUN_BTF_ERR_PERM;
    }
    size_t blen = (size_t)((path + len) - (slash + 1));
    if (blen == 0U || blen >= base_cap) {
        return DIJUN_BTF_ERR_PERM;
    }
    const char *base = slash + 1;
    if ((blen == 1U && base[0] == '.') || (blen == 2U && base[0] == '.' && base[1] == '.')) {
        return DIJUN_BTF_ERR_PERM;
    }
    size_t plen = (slash == path) ? 1U : (size_t)(slash - path);
    if (plen >= parent_cap) {
        return DIJUN_BTF_ERR_PERM;
    }
    memcpy(parent_out, path, plen);
    parent_out[plen] = '\0';
    memcpy(base_out, base, blen);
    base_out[blen] = '\0';
    return DIJUN_BTF_OK;
}

/* Walks from '/' with openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) per segment. */
int btf_open_dir_nofollow(const char *dir_path, int *dirfd_out)
{
    if (!dir_path || !dirfd_out) {
        return DIJUN_BTF_ERR_INVAL;
    }
    *dirfd_out = -1;
    int lrc = btf_validate_path_lexical(dir_path);
    if (lrc != DIJUN_BTF_OK) {
        return lrc;
    }
    int cur = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cur < 0) {
        return (errno == ELOOP) ? DIJUN_BTF_ERR_PERM : -errno;
    }
    size_t len = strlen(dir_path);
    size_t i = 0U;
    while (i < len) {
        while (i < len && dir_path[i] == '/') {
            ++i;
        }
        if (i >= len) {
            break;
        }
        size_t start = i;
        while (i < len && dir_path[i] != '/') {
            ++i;
        }
        size_t slen = i - start;
        if (slen == 1U && dir_path[start] == '.') {
            continue;
        }
        char seg[DIJUN_BTF_MAX_PATH_BYTES];
        if (slen >= sizeof(seg)) {
            btf_close_fd(&cur);
            return DIJUN_BTF_ERR_PERM;
        }
        memcpy(seg, dir_path + start, slen);
        seg[slen] = '\0';

        int nxt = openat(cur, seg, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nxt < 0) {
            int e = errno;
            btf_close_fd(&cur);
            return (e == ELOOP || e == ENOTDIR) ? DIJUN_BTF_ERR_PERM : -e;
        }
        btf_close_fd(&cur);
        cur = nxt;
    }
    *dirfd_out = cur;
    return DIJUN_BTF_OK;
}

int dijun_btf_read_regular_file_strict(const char *path,
                                       size_t max_bytes,
                                       int require_owner_only,
                                       uint8_t *out_buf,
                                       size_t out_cap,
                                       size_t *out_len)
{
    if (!out_buf || !out_len || max_bytes == 0U || max_bytes > out_cap) {
        return DIJUN_BTF_ERR_INVAL;
    }
    *out_len = 0U;
    int prc = dijun_btf_validate_safe_path(path, 0);
    if (prc != DIJUN_BTF_OK) {
        return prc;
    }
    char parent[DIJUN_BTF_MAX_PATH_BYTES];
    char base[DIJUN_BTF_MAX_PATH_BYTES];
    int src = btf_split_parent_base(path, parent, sizeof(parent), base, sizeof(base));
    if (src != DIJUN_BTF_OK) {
        return src;
    }
    int dirfd = -1;
    int drc = btf_open_dir_nofollow(parent, &dirfd);
    if (drc != DIJUN_BTF_OK) {
        return drc;
    }
    int fd = openat(dirfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = errno;
    btf_close_fd(&dirfd);
    if (fd < 0) {
        if (oerr == ELOOP) {
            return DIJUN_BTF_ERR_PERM;
        }
        return -oerr;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        btf_close_fd(&fd);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        btf_close_fd(&fd);
        return DIJUN_BTF_ERR_PERM;
    }
    if (require_owner_only && (((st.st_mode & 0077U) != 0U) || (st.st_uid != geteuid()))) {
        btf_close_fd(&fd);
        return DIJUN_BTF_ERR_PERM;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        btf_close_fd(&fd);
        return DIJUN_BTF_ERR_RANGE;
    }

    size_t want = (size_t)st.st_size;
    size_t off = 0U;
    while (off < want) {
        ssize_t r = read(fd, out_buf + off, want - off);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            dijun_btf_secure_zero(out_buf, off);
            btf_close_fd(&fd);
            return -e;
        }
        if (r == 0) {
            /* Unexpected EOF / file shrunk mid-read -> fail closed */
            dijun_btf_secure_zero(out_buf, off);
            btf_close_fd(&fd);
            return DIJUN_BTF_ERR_IO;
        }
        off += (size_t)r;
    }
    /* Probe 1 extra byte to catch concurrent file growth / truncation risk */
    uint8_t extra = 0U;
    for (;;) {
        ssize_t r = read(fd, &extra, 1U);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r > 0) {
            dijun_btf_secure_zero(&extra, 1U);
            dijun_btf_secure_zero(out_buf, off);
            btf_close_fd(&fd);
            return DIJUN_BTF_ERR_RANGE;
        }
        if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            int e = errno;
            dijun_btf_secure_zero(out_buf, off);
            btf_close_fd(&fd);
            return -e;
        }
        break;
    }
    btf_close_fd(&fd);
    *out_len = off;
    return DIJUN_BTF_OK;
}

/* ============================================================================
 * HCI profile & policy validation
 * ============================================================================ */

void dijun_btf_hci_profile_init_unverified(dijun_btf_hci_profile_t *prof)
{
    if (!prof) {
        return;
    }
    memset(prof, 0, sizeof(*prof));
    snprintf(prof->provenance, sizeof(prof->provenance),
             "%s", "PENDING_DISASM_android.hardware.bluetooth.finder-service-mediatek");
}

void dijun_btf_policy_init_default(dijun_btf_policy_t *policy)
{
    if (!policy) {
        return;
    }
    memset(policy, 0, sizeof(*policy));
    policy->enabled = 0U;
    policy->forbid_anco = 1U;
    policy->forbid_persist_frp = 1U;
    policy->unlocked_bl_fail_closed = 1U;
    policy->rotation_period_sec = DIJUN_BTF_ROTATION_DEFAULT_SEC;
    policy->tx_power_dbm = DIJUN_BTF_TX_POWER_DEFAULT_DBM;
    policy->adv_interval_ms = DIJUN_BTF_ADV_INTV_DEFAULT_MS;
    policy->battery_reserve_pct = DIJUN_BTF_BATT_RES_DEFAULT_PCT;
    policy->max_armed_duration_sec = DIJUN_BTF_MAX_ARMED_DEFAULT_S;
    policy->allowed_uid_count = 2U;
    policy->allowed_uids[0] = DIJUN_BTF_UID_ROOT;
    policy->allowed_uids[1] = DIJUN_BTF_UID_SYSTEM;
    dijun_btf_hci_profile_init_unverified(&policy->hci_profile);
}

int dijun_btf_validate_hci_profile(const dijun_btf_hci_profile_t *prof)
{
    if (!prof) {
        return DIJUN_BTF_ERR_INVAL;
    }
    size_t plen = 0U;
    if (dijun_btf_strnlen_checked(prof->provenance, sizeof(prof->provenance), &plen) != DIJUN_BTF_OK) {
        return DIJUN_BTF_ERR_NAMETOOLONG;
    }
    if (prof->transport_mode != DIJUN_BTF_XPORT_LEGACY_H4 &&
        prof->transport_mode != DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (!prof->verified_from_binary) {
        /* Unverified profile MUST keep opcode 0x0000 */
        return (prof->opcode == 0x0000U) ? DIJUN_BTF_OK : DIJUN_BTF_ERR_INVAL;
    }
    if (plen == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (prof->transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL) {
        /* Dual-source verified OS4 MT6639 contract: 0x2039 + 0xFD64/{0x06,0x04,0x05,0x01}.
         * No verified clear/query sub-op exists in firmware; both MUST stay 0. */
        if (prof->opcode != DIJUN_BTF_MT6639_OPCODE ||
            prof->adv_disable_opcode != DIJUN_BTF_BLE_EXT_ADV_EN_OPCODE ||
            prof->subcmd_set_params != DIJUN_BTF_MT6639_SUB_SET_PARAM ||
            prof->subcmd_load_eid != DIJUN_BTF_MT6639_SUB_SET_EIDS ||
            prof->subcmd_set_header != DIJUN_BTF_MT6639_SUB_SET_HEADER ||
            prof->subcmd_commit != DIJUN_BTF_MT6639_SUB_SET_MODE ||
            prof->subcmd_clear != 0U ||
            prof->subcmd_query != 0U) {
            return DIJUN_BTF_ERR_INVAL;
        }
        if (prof->adv_header_len == 0U ||
            prof->adv_header_len > DIJUN_BTF_MT6639_ADV_HDR_MAX_LEN) {
            return DIJUN_BTF_ERR_RANGE;
        }
        return DIJUN_BTF_OK;
    }
    /* Must be Bluetooth Vendor-Specific Command (OGF == 0x3F) */
    if ((uint16_t)(prof->opcode >> 10) != 0x3fU) {
        return DIJUN_BTF_ERR_RANGE;
    }
    /* Reject Google std BLE/BQR/A2DP range & known Huawei blocked opcode */
    if (prof->opcode >= 0xfd53U && prof->opcode <= 0xfd5fU) {
        return DIJUN_BTF_ERR_PERM;
    }
    if (prof->opcode == 0xfd61U) {
        return DIJUN_BTF_ERR_PERM;
    }
    /* Reject collisions with existing OS4 MTK native table from bt-mt6639 */
    for (size_t i = 0U; i < sizeof(kReservedMtkOpcodes) / sizeof(kReservedMtkOpcodes[0]); ++i) {
        if (prof->opcode == kReservedMtkOpcodes[i]) {
            return DIJUN_BTF_ERR_PERM;
        }
    }
    /* Subcommand IDs must be mutually distinct */
    uint8_t subs[5] = {
        prof->subcmd_set_params,
        prof->subcmd_load_eid,
        prof->subcmd_commit,
        prof->subcmd_clear,
        prof->subcmd_query,
    };
    for (size_t i = 0U; i < 5U; ++i) {
        for (size_t j = i + 1U; j < 5U; ++j) {
            if (subs[i] == subs[j]) {
                return DIJUN_BTF_ERR_INVAL;
            }
        }
    }
    return DIJUN_BTF_OK;
}

int dijun_btf_validate_policy(const dijun_btf_policy_t *policy)
{
    if (!policy) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (policy->enabled > 1U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    /* Mandatory security invariants cannot be disabled by policy */
    if (policy->forbid_anco != 1U ||
        policy->forbid_persist_frp != 1U ||
        policy->unlocked_bl_fail_closed != 1U) {
        return DIJUN_BTF_ERR_PERM;
    }
    if (policy->rotation_period_sec < DIJUN_BTF_ROTATION_MIN_SEC ||
        policy->rotation_period_sec > DIJUN_BTF_ROTATION_MAX_SEC) {
        return DIJUN_BTF_ERR_RANGE;
    }
    if (policy->tx_power_dbm < DIJUN_BTF_TX_POWER_MIN_DBM ||
        policy->tx_power_dbm > DIJUN_BTF_TX_POWER_MAX_DBM) {
        return DIJUN_BTF_ERR_RANGE;
    }
    if (policy->adv_interval_ms < DIJUN_BTF_ADV_INTV_MIN_MS ||
        policy->adv_interval_ms > DIJUN_BTF_ADV_INTV_MAX_MS) {
        return DIJUN_BTF_ERR_RANGE;
    }
    if (policy->battery_reserve_pct < DIJUN_BTF_BATT_RES_MIN_PCT ||
        policy->battery_reserve_pct > DIJUN_BTF_BATT_RES_MAX_PCT) {
        return DIJUN_BTF_ERR_RANGE;
    }
    if (policy->max_armed_duration_sec < DIJUN_BTF_MAX_ARMED_MIN_S ||
        policy->max_armed_duration_sec > DIJUN_BTF_MAX_ARMED_MAX_S) {
        return DIJUN_BTF_ERR_RANGE;
    }
    if (policy->allowed_uid_count == 0U || policy->allowed_uid_count > DIJUN_BTF_MAX_ALLOWED_UIDS) {
        return DIJUN_BTF_ERR_RANGE;
    }
    for (uint32_t i = 0U; i < policy->allowed_uid_count; ++i) {
        if (policy->allowed_uids[i] == (uid_t)-1) {
            return DIJUN_BTF_ERR_INVAL;
        }
    }
    return dijun_btf_validate_hci_profile(&policy->hci_profile);
}

/* ============================================================================
 * Minimal strict bounded JSON parser (policy & sealed slot files)
 * ============================================================================ */

void btf_j_init(btf_json_r_t *r, const char *buf, size_t len)
{
    r->buf = buf;
    r->len = len;
    r->pos = 0U;
}

void btf_j_skip_ws(btf_json_r_t *r)
{
    while (r->pos < r->len) {
        char c = r->buf[r->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            r->pos++;
        } else {
            break;
        }
    }
}

int btf_j_consume(btf_json_r_t *r, char ch)
{
    btf_j_skip_ws(r);
    if (r->pos < r->len && r->buf[r->pos] == ch) {
        r->pos++;
        return 0;
    }
    return DIJUN_BTF_ERR_BADMSG;
}

int btf_j_read_str(btf_json_r_t *r, char *out, size_t cap, size_t *out_len)
{
    if (!out || cap == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (btf_j_consume(r, '"') != 0) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    size_t n = 0U;
    while (r->pos < r->len) {
        unsigned char c = (unsigned char)r->buf[r->pos++];
        if (c == '"') {
            out[n] = '\0';
            if (out_len) {
                *out_len = n;
            }
            return 0;
        }
        if (c < 0x20U || c == 0x7fU) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        if (c == '\\') {
            if (r->pos >= r->len) {
                return DIJUN_BTF_ERR_BADMSG;
            }
            unsigned char e = (unsigned char)r->buf[r->pos++];
            switch (e) {
                case '"':  c = '"';  break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                default:   return DIJUN_BTF_ERR_BADMSG;
            }
        }
        if (n + 1U >= cap) {
            return DIJUN_BTF_ERR_NAMETOOLONG;
        }
        out[n++] = (char)c;
    }
    return DIJUN_BTF_ERR_BADMSG;
}

int btf_j_read_bool(btf_json_r_t *r, uint8_t *out)
{
    btf_j_skip_ws(r);
    if (r->pos + 4U <= r->len && memcmp(r->buf + r->pos, "true", 4U) == 0) {
        r->pos += 4U;
        *out = 1U;
        return 0;
    }
    if (r->pos + 5U <= r->len && memcmp(r->buf + r->pos, "false", 5U) == 0) {
        r->pos += 5U;
        *out = 0U;
        return 0;
    }
    return DIJUN_BTF_ERR_BADMSG;
}

int btf_j_read_u64(btf_json_r_t *r, uint64_t *out)
{
    btf_j_skip_ws(r);
    if (r->pos >= r->len) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    size_t start = r->pos;
    uint64_t acc = 0U;
    while (r->pos < r->len) {
        unsigned char c = (unsigned char)r->buf[r->pos];
        if (c < '0' || c > '9') {
            break;
        }
        uint64_t d = (uint64_t)(c - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) {
            return DIJUN_BTF_ERR_OVERFLOW;
        }
        acc = acc * 10ULL + d;
        r->pos++;
    }
    if (r->pos == start) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    /* Reject leading zeros like "01" */
    if ((r->pos - start) > 1U && r->buf[start] == '0') {
        return DIJUN_BTF_ERR_BADMSG;
    }
    *out = acc;
    return 0;
}

int btf_j_read_i32(btf_json_r_t *r, int32_t *out)
{
    btf_j_skip_ws(r);
    if (r->pos >= r->len) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    int neg = 0;
    if (r->buf[r->pos] == '-') {
        neg = 1;
        r->pos++;
        if (r->pos >= r->len || r->buf[r->pos] < '0' || r->buf[r->pos] > '9') {
            return DIJUN_BTF_ERR_BADMSG;
        }
    }
    uint64_t mag = 0U;
    int rc = btf_j_read_u64(r, &mag);
    if (rc != 0) {
        return rc;
    }
    if (neg) {
        if (mag == 0U || mag > (uint64_t)INT32_MAX + 1ULL) {
            return DIJUN_BTF_ERR_RANGE;
        }
        *out = (mag == (uint64_t)INT32_MAX + 1ULL) ? INT32_MIN : -(int32_t)mag;
    } else {
        if (mag > (uint64_t)INT32_MAX) {
            return DIJUN_BTF_ERR_RANGE;
        }
        *out = (int32_t)mag;
    }
    return 0;
}

int btf_hex_to_bytes(const char *hex, size_t hex_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!hex || !out || !out_len || (hex_len & 1U) != 0U) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    size_t n = hex_len / 2U;
    if (n > out_cap) {
        return DIJUN_BTF_ERR_RANGE;
    }
    for (size_t i = 0U; i < n; ++i) {
        uint8_t v = 0U;
        for (size_t k = 0U; k < 2U; ++k) {
            unsigned char c = (unsigned char)hex[i * 2U + k];
            uint8_t d;
            if (c >= '0' && c <= '9') d = (uint8_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (uint8_t)(c - 'a' + 10U);
            else if (c >= 'A' && c <= 'F') d = (uint8_t)(c - 'A' + 10U);
            else {
                dijun_btf_secure_zero(out, i);
                return DIJUN_BTF_ERR_BADMSG;
            }
            v = (uint8_t)((v << 4) | d);
        }
        out[i] = v;
    }
    *out_len = n;
    return 0;
}

static int btf_parse_hex_u16(const char *s, size_t len, uint16_t *out)
{
    if (!s || len == 0U || !out) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    size_t i = 0U;
    if (len >= 2U && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        i = 2U;
    }
    if (i >= len || (len - i) > 4U) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    uint32_t acc = 0U;
    for (; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10U);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10U);
        else return DIJUN_BTF_ERR_BADMSG;
        acc = (acc << 4) | d;
    }
    *out = (uint16_t)acc;
    return 0;
}

static int parse_hci_profile_obj(btf_json_r_t *r, dijun_btf_hci_profile_t *prof)
{
    memset(prof, 0, sizeof(*prof));
    if (btf_j_consume(r, '{') != 0) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    uint32_t seen = 0U;
    int first = 1;
    for (;;) {
        btf_j_skip_ws(r);
        if (r->pos < r->len && r->buf[r->pos] == '}') {
            r->pos++;
            break;
        }
        if (!first && btf_j_consume(r, ',') != 0) return DIJUN_BTF_ERR_BADMSG;
        first = 0;

        char key[48];
        size_t klen = 0U;
        if (btf_j_read_str(r, key, sizeof(key), &klen) != 0) return DIJUN_BTF_ERR_BADMSG;
        if (btf_j_consume(r, ':') != 0) return DIJUN_BTF_ERR_BADMSG;

        if (strcmp(key, "verified_from_binary") == 0) {
            if (seen & 1U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 1U;
            if (btf_j_read_bool(r, &prof->verified_from_binary) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "opcode") == 0) {
            if (seen & 2U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 2U;
            char val[16];
            size_t vlen = 0U;
            if (btf_j_read_str(r, val, sizeof(val), &vlen) != 0) return DIJUN_BTF_ERR_BADMSG;
            if (btf_parse_hex_u16(val, vlen, &prof->opcode) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "subcmd_set_params") == 0 ||
                   strcmp(key, "subcmd_load_eid") == 0 ||
                   strcmp(key, "subcmd_set_header") == 0 ||
                   strcmp(key, "subcmd_commit") == 0 ||
                   strcmp(key, "subcmd_clear") == 0 ||
                   strcmp(key, "subcmd_query") == 0) {
            uint64_t v = 0U;
            if (btf_j_read_u64(r, &v) != 0 || v > 0xffU) return DIJUN_BTF_ERR_RANGE;
            if (strcmp(key, "subcmd_set_params") == 0) {
                if (seen & 4U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 4U;
                prof->subcmd_set_params = (uint8_t)v;
            } else if (strcmp(key, "subcmd_load_eid") == 0) {
                if (seen & 8U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 8U;
                prof->subcmd_load_eid = (uint8_t)v;
            } else if (strcmp(key, "subcmd_commit") == 0) {
                if (seen & 16U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 16U;
                prof->subcmd_commit = (uint8_t)v;
            } else if (strcmp(key, "subcmd_clear") == 0) {
                if (seen & 32U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 32U;
                prof->subcmd_clear = (uint8_t)v;
            } else if (strcmp(key, "subcmd_query") == 0) {
                if (seen & 64U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 64U;
                prof->subcmd_query = (uint8_t)v;
            } else {
                if (seen & 256U) return DIJUN_BTF_ERR_BADMSG;
                seen |= 256U;
                prof->subcmd_set_header = (uint8_t)v;
            }
        } else if (strcmp(key, "transport_mode") == 0) {
            if (seen & 512U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 512U;
            char val[32];
            size_t vlen = 0U;
            if (btf_j_read_str(r, val, sizeof(val), &vlen) != 0) return DIJUN_BTF_ERR_BADMSG;
            if (strcmp(val, "mt6639_stpbt_ioctl") == 0) {
                prof->transport_mode = DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL;
            } else if (strcmp(val, "legacy_h4") == 0) {
                prof->transport_mode = DIJUN_BTF_XPORT_LEGACY_H4;
            } else {
                return DIJUN_BTF_ERR_BADMSG;
            }
        } else if (strcmp(key, "adv_disable_opcode") == 0) {
            if (seen & 1024U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 1024U;
            char val[16];
            size_t vlen = 0U;
            if (btf_j_read_str(r, val, sizeof(val), &vlen) != 0) return DIJUN_BTF_ERR_BADMSG;
            if (btf_parse_hex_u16(val, vlen, &prof->adv_disable_opcode) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "adv_header_hex") == 0) {
            if (seen & 2048U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 2048U;
            char hex[DIJUN_BTF_MT6639_ADV_HDR_MAX_LEN * 2U + 4U];
            size_t hlen = 0U, blen = 0U;
            if (btf_j_read_str(r, hex, sizeof(hex), &hlen) != 0) return DIJUN_BTF_ERR_BADMSG;
            if (btf_hex_to_bytes(hex, hlen, prof->adv_header, sizeof(prof->adv_header), &blen) != 0 ||
                blen == 0U || blen > DIJUN_BTF_MT6639_ADV_HDR_MAX_LEN) {
                return DIJUN_BTF_ERR_RANGE;
            }
            prof->adv_header_len = (uint8_t)blen;
        } else if (strcmp(key, "provenance") == 0) {
            if (seen & 128U) return DIJUN_BTF_ERR_BADMSG;
            seen |= 128U;
            size_t vlen = 0U;
            if (btf_j_read_str(r, prof->provenance, sizeof(prof->provenance), &vlen) != 0) {
                return DIJUN_BTF_ERR_NAMETOOLONG;
            }
        } else {
            return DIJUN_BTF_ERR_BADMSG;
        }
    }
    return dijun_btf_validate_hci_profile(prof);
}

int dijun_btf_parse_policy_json(const char *json, size_t len, dijun_btf_policy_t *out)
{
    if (!json || !out || len == 0U || len > DIJUN_BTF_MAX_POLICY_BYTES) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (memchr(json, '\0', len) != NULL) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    dijun_btf_policy_t tmp;
    dijun_btf_policy_init_default(&tmp);

    btf_json_r_t r;
    btf_j_init(&r, json, len);
    if (btf_j_consume(&r, '{') != 0) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    uint32_t seen = 0U;
    int first = 1;
    for (;;) {
        btf_j_skip_ws(&r);
        if (r.pos < r.len && r.buf[r.pos] == '}') {
            r.pos++;
            break;
        }
        if (!first && btf_j_consume(&r, ',') != 0) return DIJUN_BTF_ERR_BADMSG;
        first = 0;

        char key[48];
        size_t klen = 0U;
        if (btf_j_read_str(&r, key, sizeof(key), &klen) != 0) return DIJUN_BTF_ERR_BADMSG;
        if (btf_j_consume(&r, ':') != 0) return DIJUN_BTF_ERR_BADMSG;

        if (strcmp(key, "enabled") == 0) {
            if (seen & (1U << 0)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 0);
            if (btf_j_read_bool(&r, &tmp.enabled) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "forbid_anco") == 0) {
            if (seen & (1U << 1)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 1);
            if (btf_j_read_bool(&r, &tmp.forbid_anco) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "forbid_persist_frp") == 0) {
            if (seen & (1U << 2)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 2);
            if (btf_j_read_bool(&r, &tmp.forbid_persist_frp) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "unlocked_bl_fail_closed") == 0) {
            if (seen & (1U << 3)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 3);
            if (btf_j_read_bool(&r, &tmp.unlocked_bl_fail_closed) != 0) return DIJUN_BTF_ERR_BADMSG;
        } else if (strcmp(key, "rotation_period_sec") == 0) {
            if (seen & (1U << 4)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 4);
            uint64_t v = 0U;
            if (btf_j_read_u64(&r, &v) != 0 || v > UINT32_MAX) return DIJUN_BTF_ERR_RANGE;
            tmp.rotation_period_sec = (uint32_t)v;
        } else if (strcmp(key, "tx_power_dbm") == 0) {
            if (seen & (1U << 5)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 5);
            if (btf_j_read_i32(&r, &tmp.tx_power_dbm) != 0) return DIJUN_BTF_ERR_RANGE;
        } else if (strcmp(key, "adv_interval_ms") == 0) {
            if (seen & (1U << 6)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 6);
            uint64_t v = 0U;
            if (btf_j_read_u64(&r, &v) != 0 || v > UINT32_MAX) return DIJUN_BTF_ERR_RANGE;
            tmp.adv_interval_ms = (uint32_t)v;
        } else if (strcmp(key, "battery_reserve_pct") == 0) {
            if (seen & (1U << 7)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 7);
            uint64_t v = 0U;
            if (btf_j_read_u64(&r, &v) != 0 || v > UINT32_MAX) return DIJUN_BTF_ERR_RANGE;
            tmp.battery_reserve_pct = (uint32_t)v;
        } else if (strcmp(key, "max_armed_duration_sec") == 0) {
            if (seen & (1U << 8)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 8);
            uint64_t v = 0U;
            if (btf_j_read_u64(&r, &v) != 0 || v > UINT32_MAX) return DIJUN_BTF_ERR_RANGE;
            tmp.max_armed_duration_sec = (uint32_t)v;
        } else if (strcmp(key, "allowed_uids") == 0) {
            if (seen & (1U << 9)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 9);
            if (btf_j_consume(&r, '[') != 0) return DIJUN_BTF_ERR_BADMSG;
            tmp.allowed_uid_count = 0U;
            int afirst = 1;
            for (;;) {
                btf_j_skip_ws(&r);
                if (r.pos < r.len && r.buf[r.pos] == ']') {
                    r.pos++;
                    break;
                }
                if (!afirst && btf_j_consume(&r, ',') != 0) return DIJUN_BTF_ERR_BADMSG;
                afirst = 0;
                uint64_t u = 0U;
                if (btf_j_read_u64(&r, &u) != 0 || u >= 0xffffffffULL) return DIJUN_BTF_ERR_RANGE;
                if (tmp.allowed_uid_count >= DIJUN_BTF_MAX_ALLOWED_UIDS) {
                    return DIJUN_BTF_ERR_RANGE;
                }
                tmp.allowed_uids[tmp.allowed_uid_count++] = (uid_t)u;
            }
        } else if (strcmp(key, "hci_profile") == 0) {
            if (seen & (1U << 10)) return DIJUN_BTF_ERR_BADMSG;
            seen |= (1U << 10);
            int rc = parse_hci_profile_obj(&r, &tmp.hci_profile);
            if (rc != 0) return rc;
        } else {
            return DIJUN_BTF_ERR_BADMSG;
        }
    }
    btf_j_skip_ws(&r);
    if (r.pos != r.len) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    int vrc = dijun_btf_validate_policy(&tmp);
    if (vrc != 0) {
        return vrc;
    }
    *out = tmp;
    return DIJUN_BTF_OK;
}

int dijun_btf_load_policy_file(const char *path, dijun_btf_policy_t *out)
{
    if (!out) {
        return DIJUN_BTF_ERR_INVAL;
    }
    uint8_t buf[DIJUN_BTF_MAX_POLICY_BYTES];
    size_t len = 0U;
    int rc = dijun_btf_read_regular_file_strict(path, sizeof(buf), 0, buf, sizeof(buf), &len);
    if (rc != 0) {
        return rc;
    }
    rc = dijun_btf_parse_policy_json((const char *)buf, len, out);
    dijun_btf_secure_zero(buf, sizeof(buf));
    return rc;
}

int btf_parse_slots_array(btf_json_r_t *r,
                          dijun_btf_slot_t *slots_out,
                          size_t max_slots,
                          size_t *count_out)
{
    if (btf_j_consume(r, '[') != 0) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    size_t count = 0U;
    int first = 1;
    for (;;) {
        btf_j_skip_ws(r);
        if (r->pos < r->len && r->buf[r->pos] == ']') {
            r->pos++;
            break;
        }
        if (!first && btf_j_consume(r, ',') != 0) {
            dijun_btf_secure_zero(slots_out, count * sizeof(*slots_out));
            return DIJUN_BTF_ERR_BADMSG;
        }
        first = 0;
        if (count >= max_slots || count >= DIJUN_BTF_MAX_SLOTS) {
            dijun_btf_secure_zero(slots_out, count * sizeof(*slots_out));
            return DIJUN_BTF_ERR_RANGE;
        }
        dijun_btf_slot_t *slot = &slots_out[count];
        memset(slot, 0, sizeof(*slot));

        if (btf_j_consume(r, '{') != 0) {
            dijun_btf_secure_zero(slots_out, (count + 1U) * sizeof(*slots_out));
            return DIJUN_BTF_ERR_BADMSG;
        }
        uint32_t seen = 0U;
        int sfirst = 1;
        for (;;) {
            btf_j_skip_ws(r);
            if (r->pos < r->len && r->buf[r->pos] == '}') {
                r->pos++;
                break;
            }
            if (!sfirst && btf_j_consume(r, ',') != 0) {
                dijun_btf_secure_zero(slots_out, (count + 1U) * sizeof(*slots_out));
                return DIJUN_BTF_ERR_BADMSG;
            }
            sfirst = 0;

            char key[32];
            size_t klen = 0U;
            if (btf_j_read_str(r, key, sizeof(key), &klen) != 0 || btf_j_consume(r, ':') != 0) {
                dijun_btf_secure_zero(slots_out, (count + 1U) * sizeof(*slots_out));
                return DIJUN_BTF_ERR_BADMSG;
            }
            if (strcmp(key, "seq") == 0) {
                if (seen & 1U) goto bad_slot;
                seen |= 1U;
                uint64_t v = 0U;
                if (btf_j_read_u64(r, &v) != 0 || v > UINT32_MAX) goto bad_slot;
                slot->seq_index = (uint32_t)v;
            } else if (strcmp(key, "sealed") == 0) {
                if (seen & 2U) goto bad_slot;
                seen |= 2U;
                uint64_t v = 0U;
                if (btf_j_read_u64(r, &v) != 0 || v > 1U) goto bad_slot;
                slot->sealed = (uint8_t)v;
            } else if (strcmp(key, "eid_hex") == 0) {
                if (seen & 4U) goto bad_slot;
                seen |= 4U;
                char hex[DIJUN_BTF_EID_MAX_LEN * 2U + 4U];
                size_t hlen = 0U, blen = 0U;
                int rc = btf_j_read_str(r, hex, sizeof(hex), &hlen);
                if (rc == 0) {
                    rc = btf_hex_to_bytes(hex, hlen, slot->payload, sizeof(slot->payload), &blen);
                }
                dijun_btf_secure_zero(hex, sizeof(hex));
                if (rc != 0) goto bad_slot;
                slot->payload_len = (uint8_t)blen;
            } else if (strcmp(key, "digest_hex") == 0) {
                if (seen & 8U) goto bad_slot;
                seen |= 8U;
                char hex[DIJUN_BTF_DIGEST_LEN * 2U + 4U];
                size_t hlen = 0U, blen = 0U;
                int rc = btf_j_read_str(r, hex, sizeof(hex), &hlen);
                if (rc == 0) {
                    rc = btf_hex_to_bytes(hex, hlen, slot->digest, sizeof(slot->digest), &blen);
                }
                dijun_btf_secure_zero(hex, sizeof(hex));
                if (rc != 0) goto bad_slot;
                slot->digest_len = (uint8_t)blen;
            } else {
                goto bad_slot;
            }
        }
        if (seen != 0x0fU) {
        bad_slot:
            dijun_btf_secure_zero(slots_out, (count + 1U) * sizeof(*slots_out));
            return DIJUN_BTF_ERR_BADMSG;
        }
        count++;
    }
    if (count == 0U) {
        return DIJUN_BTF_ERR_RANGE;
    }
    *count_out = count;
    return DIJUN_BTF_OK;
}

int dijun_btf_parse_slot_file(const char *buf,
                              size_t len,
                              dijun_btf_slot_t *slots_out,
                              size_t max_slots,
                              size_t *count_out)
{
    if (!buf || !slots_out || !count_out || len == 0U || len > DIJUN_BTF_MAX_SLOT_FILE_BYTES) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (memchr(buf, '\0', len) != NULL) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    btf_json_r_t r;
    btf_j_init(&r, buf, len);
    if (btf_j_consume(&r, '{') != 0) return DIJUN_BTF_ERR_BADMSG;
    char key[16];
    size_t klen = 0U;
    if (btf_j_read_str(&r, key, sizeof(key), &klen) != 0 || strcmp(key, "slots") != 0) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    if (btf_j_consume(&r, ':') != 0) return DIJUN_BTF_ERR_BADMSG;
    size_t cnt = 0U;
    int rc = btf_parse_slots_array(&r, slots_out, max_slots, &cnt);
    if (rc != 0) return rc;
    if (btf_j_consume(&r, '}') != 0) {
        dijun_btf_secure_zero(slots_out, cnt * sizeof(*slots_out));
        return DIJUN_BTF_ERR_BADMSG;
    }
    btf_j_skip_ws(&r);
    if (r.pos != r.len) {
        dijun_btf_secure_zero(slots_out, cnt * sizeof(*slots_out));
        return DIJUN_BTF_ERR_BADMSG;
    }
    *count_out = cnt;
    return DIJUN_BTF_OK;
}

int dijun_btf_load_slot_file(const char *path,
                             dijun_btf_slot_t *slots_out,
                             size_t max_slots,
                             size_t *count_out)
{
    if (!slots_out || !count_out) {
        return DIJUN_BTF_ERR_INVAL;
    }
    uint8_t buf[DIJUN_BTF_MAX_SLOT_FILE_BYTES];
    size_t len = 0U;
    int rc = dijun_btf_read_regular_file_strict(path, sizeof(buf), 1, buf, sizeof(buf), &len);
    if (rc != 0) {
        return rc;
    }
    rc = dijun_btf_parse_slot_file((const char *)buf, len, slots_out, max_slots, count_out);
    dijun_btf_secure_zero(buf, sizeof(buf));
    return rc;
}

/* ============================================================================
 * HCI H4 encoding & Command Complete / Status parsing
 * ============================================================================ */

int dijun_btf_build_hci_cmd(const dijun_btf_hci_profile_t *prof,
                            dijun_btf_hci_op_t op,
                            const uint8_t *param,
                            size_t param_len,
                            uint8_t out_frame[DIJUN_BTF_MAX_HCI_FRAME_LEN],
                            size_t *out_len)
{
    if (!prof || !out_frame || !out_len) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (!prof->verified_from_binary) {
        return DIJUN_BTF_ERR_BACKEND_UNCFG;
    }
    int vrc = dijun_btf_validate_hci_profile(prof);
    if (vrc != 0) {
        return vrc;
    }
    uint8_t subcmd;
    switch (op) {
        case DIJUN_BTF_HCI_OP_SET_PARAMS: subcmd = prof->subcmd_set_params; break;
        case DIJUN_BTF_HCI_OP_LOAD_EID:   subcmd = prof->subcmd_load_eid;   break;
        case DIJUN_BTF_HCI_OP_COMMIT:     subcmd = prof->subcmd_commit;     break;
        case DIJUN_BTF_HCI_OP_CLEAR:      subcmd = prof->subcmd_clear;      break;
        case DIJUN_BTF_HCI_OP_QUERY:      subcmd = prof->subcmd_query;      break;
        default:                          return DIJUN_BTF_ERR_INVAL;
    }
    if (prof->transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL &&
        (op == DIJUN_BTF_HCI_OP_CLEAR || op == DIJUN_BTF_HCI_OP_QUERY || subcmd == 0U)) {
        /* MT6639 firmware has no verified CLEAR/QUERY sub-op; never fabricate one. */
        return DIJUN_BTF_ERR_BACKEND_UNCFG;
    }
    if (param_len > 0U && !param) {
        return DIJUN_BTF_ERR_INVAL;
    }
    if (param_len > 254U) {
        return DIJUN_BTF_ERR_RANGE;
    }
    out_frame[0] = BTF_H4_CMD;
    out_frame[1] = (uint8_t)(prof->opcode & 0xffU);
    out_frame[2] = (uint8_t)((prof->opcode >> 8) & 0xffU);
    out_frame[3] = (uint8_t)(1U + param_len);
    out_frame[4] = subcmd;
    if (param_len > 0U) {
        memcpy(out_frame + 5U, param, param_len);
    }
    *out_len = 5U + param_len;
    return DIJUN_BTF_OK;
}

int dijun_btf_parse_hci_ack(const uint8_t *evt_frame,
                            size_t evt_len,
                            uint16_t expected_opcode,
                            uint8_t *status_out)
{
    if (!evt_frame || !status_out || evt_len < 3U) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    if (evt_frame[0] != BTF_H4_EVENT) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    uint8_t plen = evt_frame[2];
    if ((size_t)plen + 3U != evt_len) {
        return DIJUN_BTF_ERR_BADMSG;
    }
    if (evt_frame[1] == BTF_HCI_EVT_CMD_COMPLETE) {
        if (plen < 4U) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        uint16_t op = (uint16_t)evt_frame[4] | ((uint16_t)evt_frame[5] << 8);
        if (op != expected_opcode) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        *status_out = evt_frame[6];
        return DIJUN_BTF_OK;
    }
    if (evt_frame[1] == BTF_HCI_EVT_CMD_STATUS) {
        if (plen < 4U) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        uint16_t op = (uint16_t)evt_frame[5] | ((uint16_t)evt_frame[6] << 8);
        if (op != expected_opcode) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        *status_out = evt_frame[3];
        return DIJUN_BTF_OK;
    }
    return DIJUN_BTF_ERR_BADMSG;
}

/* ============================================================================
 * State machine & audit helpers (caller must hold ctx->lock)
 * ============================================================================ */

const char *dijun_btf_state_name(dijun_btf_state_t st)
{
    switch (st) {
        case DIJUN_BTF_STATE_DISABLED:          return "DISABLED";
        case DIJUN_BTF_STATE_IDLE_CONFIGURED:   return "IDLE_CONFIGURED";
        case DIJUN_BTF_STATE_EIDS_LOADED:       return "EIDS_LOADED";
        case DIJUN_BTF_STATE_ARMED_SHUTDOWN:    return "ARMED_SHUTDOWN";
        case DIJUN_BTF_STATE_REVOKED:           return "REVOKED";
        case DIJUN_BTF_STATE_FAULT_FAIL_CLOSED: return "FAULT_FAIL_CLOSED";
        default:                                return "UNKNOWN";
    }
}

const char *dijun_btf_strerror(int rc)
{
    switch (rc) {
        case DIJUN_BTF_OK:                return "ok";
        case DIJUN_BTF_ERR_INVAL:         return "invalid_argument";
        case DIJUN_BTF_ERR_RANGE:         return "out_of_range";
        case DIJUN_BTF_ERR_PERM:          return "blocked_fail_closed";
        case DIJUN_BTF_ERR_ACCES:         return "unauthorized_uid";
        case DIJUN_BTF_ERR_NOMEM:         return "out_of_memory";
        case DIJUN_BTF_ERR_NOENT:         return "not_found";
        case DIJUN_BTF_ERR_IO:            return "io_error";
        case DIJUN_BTF_ERR_AGAIN:         return "try_again";
        case DIJUN_BTF_ERR_BUSY:          return "busy";
        case DIJUN_BTF_ERR_NAMETOOLONG:   return "name_too_long";
        case DIJUN_BTF_ERR_BADMSG:        return "malformed_message";
        case DIJUN_BTF_ERR_TIMEDOUT:      return "timed_out";
        case DIJUN_BTF_ERR_CONNREFUSED:   return "connection_refused";
        case DIJUN_BTF_ERR_BACKEND_UNCFG: return "backend_profile_unverified";
        case DIJUN_BTF_ERR_STATE:         return "invalid_state";
        case DIJUN_BTF_ERR_CLOCK:         return "clock_rollback_detected";
        case DIJUN_BTF_ERR_OVERFLOW:      return "integer_overflow";
        default:                          return "error";
    }
}

static uint64_t btf_raw_mono_ms(const dijun_btf_ctx_t *ctx)
{
    if (ctx && ctx->clock_ops && ctx->clock_ops->now_ms) {
        return ctx->clock_ops->now_ms(ctx->clock_ops->user_ctx);
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return UINT64_MAX;
    }
    uint64_t sec_ms = dijun_btf_sat_mul_u64((uint64_t)ts.tv_sec, 1000ULL);
    uint64_t ns_ms  = (uint64_t)(ts.tv_nsec / 1000000L);
    return dijun_btf_sat_add_u64(sec_ms, ns_ms);
}

void btf_log_locked(dijun_btf_ctx_t *ctx, const char *event, uint32_t uid, int32_t rc)
{
    if (!ctx || !event) {
        return;
    }
    uint64_t ts = ctx->has_hwm ? ctx->hwm_mono_ms : 0U;
    uint32_t idx = ctx->audit_head % DIJUN_BTF_AUDIT_CAP;
    ctx->audit[idx].mono_ms = ts;
    ctx->audit[idx].uid     = uid;
    ctx->audit[idx].rc      = rc;
    ctx->audit[idx].state   = (uint8_t)ctx->state;
    snprintf(ctx->audit[idx].event, sizeof(ctx->audit[idx].event), "%s", event);
    ctx->audit_head++;
    if (ctx->audit_count < DIJUN_BTF_AUDIT_CAP) {
        ctx->audit_count++;
    }
    if (ctx->log_fn) {
        char line[160];
        int n = snprintf(line, sizeof(line),
                         "bt_finder evt=%s state=%s uid=%u rc=%d slots=%u rot=%u seq=%llu",
                         ctx->audit[idx].event,
                         dijun_btf_state_name(ctx->state),
                         uid,
                         (int)rc,
                         ctx->staged_slot_count,
                         ctx->policy.rotation_period_sec,
                         (unsigned long long)ctx->commit_seq);
        if (n > 0 && (size_t)n < sizeof(line)) {
            ctx->log_fn(ctx->log_ctx, line);
        }
    }
}

void btf_wipe_slots_locked(dijun_btf_ctx_t *ctx)
{
    dijun_btf_secure_zero(ctx->slots, sizeof(ctx->slots));
    ctx->staged_slot_count = 0U;
}

int btf_sample_clock_locked(dijun_btf_ctx_t *ctx, uint32_t uid, uint64_t *out_ms)
{
    uint64_t sample = btf_raw_mono_ms(ctx);
    if (sample == UINT64_MAX && !(ctx->clock_ops && ctx->clock_ops->now_ms)) {
        ctx->last_error = DIJUN_BTF_ERR_CLOCK;
        return DIJUN_BTF_ERR_CLOCK;
    }
    if (ctx->has_hwm && sample < ctx->hwm_mono_ms) {
        ctx->clock_rollback_detected = 1U;
        ctx->state = DIJUN_BTF_STATE_FAULT_FAIL_CLOSED;
        ctx->last_error = DIJUN_BTF_ERR_CLOCK;
        btf_wipe_slots_locked(ctx);
        btf_log_locked(ctx, "clock_rollback", uid, DIJUN_BTF_ERR_CLOCK);
        return DIJUN_BTF_ERR_CLOCK;
    }
    ctx->hwm_mono_ms = sample;
    ctx->has_hwm = 1U;
    if (out_ms) {
        *out_ms = sample;
    }
    return DIJUN_BTF_OK;
}

static int btf_hci_send_and_ack(dijun_btf_ctx_t *ctx,
                                dijun_btf_hci_op_t op,
                                const uint8_t *param,
                                size_t param_len)
{
    if (!ctx->policy.hci_profile.verified_from_binary) {
        return DIJUN_BTF_ERR_BACKEND_UNCFG;
    }
    if (!ctx->hci_ops || !ctx->hci_ops->exchange_cmd) {
        return DIJUN_BTF_ERR_BACKEND_UNCFG;
    }
    uint8_t cmd[DIJUN_BTF_MAX_HCI_FRAME_LEN];
    size_t cmd_len = 0U;
    int rc = dijun_btf_build_hci_cmd(&ctx->policy.hci_profile, op, param, param_len, cmd, &cmd_len);
    if (rc != 0) {
        dijun_btf_secure_zero(cmd, sizeof(cmd));
        return rc;
    }
    uint8_t evt[64];
    size_t evt_len = 0U;
    rc = ctx->hci_ops->exchange_cmd(ctx->hci_ops->user_ctx,
                                    cmd, cmd_len,
                                    evt, sizeof(evt), &evt_len,
                                    DIJUN_BTF_IPC_TIMEOUT_DEF_MS);
    dijun_btf_secure_zero(cmd, sizeof(cmd));
    if (rc != 0) {
        dijun_btf_secure_zero(evt, sizeof(evt));
        return rc;
    }
    uint8_t status = 0xffU;
    rc = dijun_btf_parse_hci_ack(evt, evt_len, ctx->policy.hci_profile.opcode, &status);
    dijun_btf_secure_zero(evt, sizeof(evt));
    if (rc != 0) {
        return rc;
    }
    if (status != 0x00U) {
        return DIJUN_BTF_ERR_IO;
    }
    return DIJUN_BTF_OK;
}

static int btf_validate_slot_batch(const dijun_btf_slot_t *slots, size_t count)
{
    if (!slots || count == 0U || count > DIJUN_BTF_MAX_SLOTS) {
        return DIJUN_BTF_ERR_RANGE;
    }
    for (size_t i = 0U; i < count; ++i) {
        const dijun_btf_slot_t *s = &slots[i];
        if (s->sealed != 1U) {
            return DIJUN_BTF_ERR_PERM;
        }
        if (s->payload_len < DIJUN_BTF_EID_MIN_LEN || s->payload_len > DIJUN_BTF_EID_MAX_LEN) {
            return DIJUN_BTF_ERR_RANGE;
        }
        if (s->digest_len != DIJUN_BTF_DIGEST_LEN) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        if (btf_is_all_byte(s->payload, s->payload_len, 0x00U) ||
            btf_is_all_byte(s->payload, s->payload_len, 0xffU)) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        if (btf_is_all_byte(s->digest, DIJUN_BTF_DIGEST_LEN, 0x00U)) {
            return DIJUN_BTF_ERR_BADMSG;
        }
        for (size_t j = 0U; j < i; ++j) {
            if (slots[j].seq_index == s->seq_index) {
                return DIJUN_BTF_ERR_INVAL;
            }
        }
        uint8_t calc[DIJUN_BTF_DIGEST_LEN];
        int rc = dijun_btf_compute_slot_digest(s->seq_index, s->sealed, s->payload, s->payload_len, calc);
        int match = (rc == 0) && btf_ct_memeq(calc, s->digest, DIJUN_BTF_DIGEST_LEN);
        dijun_btf_secure_zero(calc, sizeof(calc));
        if (!match) {
            return DIJUN_BTF_ERR_BADMSG;
        }
    }
    return DIJUN_BTF_OK;
}

dijun_btf_ctx_t *dijun_btf_create(const dijun_btf_cfg_t *cfg, const dijun_btf_policy_t *policy)
{
    dijun_btf_policy_t pol;
    if (policy) {
        if (dijun_btf_validate_policy(policy) != 0) {
            return NULL;
        }
        pol = *policy;
    } else {
        dijun_btf_policy_init_default(&pol);
    }

    dijun_btf_ctx_t *ctx = (dijun_btf_ctx_t *)calloc(1U, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }
    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        dijun_btf_secure_zero(ctx, sizeof(*ctx));
        free(ctx);
        return NULL;
    }
    ctx->listen_fd = -1;
    ctx->stop_pipe[0] = -1;
    ctx->stop_pipe[1] = -1;
    ctx->stop_pipe_wr = -1;
    ctx->stop_inflight = 0;
    ctx->idle_timeout_ms = -1;
    ctx->policy = pol;
    ctx->state = pol.enabled ? DIJUN_BTF_STATE_IDLE_CONFIGURED : DIJUN_BTF_STATE_DISABLED;

    if (cfg) {
        if (cfg->sock_path[0] != '\0') {
            if (dijun_btf_validate_safe_path(cfg->sock_path, 1) != DIJUN_BTF_OK) {
                pthread_mutex_destroy(&ctx->lock);
                dijun_btf_secure_zero(ctx, sizeof(*ctx));
                free(ctx);
                return NULL;
            }
            snprintf(ctx->sock_path, sizeof(ctx->sock_path), "%s", cfg->sock_path);
        } else {
            snprintf(ctx->sock_path, sizeof(ctx->sock_path), "%s", DIJUN_BTF_DEFAULT_SOCK);
        }
        if (cfg->stpbt_dev_path[0] != '\0') {
            if (dijun_btf_validate_safe_path(cfg->stpbt_dev_path, 0) != DIJUN_BTF_OK) {
                pthread_mutex_destroy(&ctx->lock);
                dijun_btf_secure_zero(ctx, sizeof(*ctx));
                free(ctx);
                return NULL;
            }
            snprintf(ctx->stpbt_dev_path, sizeof(ctx->stpbt_dev_path), "%s", cfg->stpbt_dev_path);
        } else {
            snprintf(ctx->stpbt_dev_path, sizeof(ctx->stpbt_dev_path), "%s", DIJUN_BTF_DEFAULT_STPBT_DEV);
        }
        ctx->allow_same_uid = cfg->allow_same_uid ? 1U : 0U;
        ctx->extra_allowed_uid = cfg->extra_allowed_uid;
        ctx->has_extra_allowed_uid = cfg->has_extra_allowed_uid ? 1U : 0U;
        ctx->hci_ops = cfg->hci_ops;
        ctx->stpbt_ops = cfg->stpbt_ops;
        ctx->clock_ops = cfg->clock_ops;
        ctx->log_fn = cfg->log_fn;
        ctx->log_ctx = cfg->log_ctx;
#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
        ctx->peer_auth_ops = cfg->peer_auth_ops;
#endif
    } else {
        snprintf(ctx->sock_path, sizeof(ctx->sock_path), "%s", DIJUN_BTF_DEFAULT_SOCK);
        snprintf(ctx->stpbt_dev_path, sizeof(ctx->stpbt_dev_path), "%s", DIJUN_BTF_DEFAULT_STPBT_DEV);
    }

    (void)btf_sample_clock_locked(ctx, DIJUN_BTF_UID_SYSTEM, NULL);
    btf_log_locked(ctx, "create", DIJUN_BTF_UID_SYSTEM, DIJUN_BTF_OK);
    return ctx;
}

void dijun_btf_destroy(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    dijun_btf_server_close(ctx);
    pthread_mutex_lock(&ctx->lock);
    btf_wipe_slots_locked(ctx);
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
    dijun_btf_secure_zero(ctx, sizeof(*ctx));
    free(ctx);
}

int btf_is_uid_allowed_locked(const dijun_btf_ctx_t *ctx, uid_t uid)
{
    if (uid == (uid_t)-1) {
        return 0;
    }
    for (uint32_t i = 0U; i < ctx->policy.allowed_uid_count; ++i) {
        if (ctx->policy.allowed_uids[i] == uid) {
            return 1;
        }
    }
    if (ctx->has_extra_allowed_uid && uid == ctx->extra_allowed_uid) {
        return 1;
    }
    if (ctx->allow_same_uid && uid == geteuid()) {
        return 1;
    }
    return 0;
}

int dijun_btf_is_uid_allowed(dijun_btf_ctx_t *ctx, uid_t uid)
{
    if (!ctx) {
        return 0;
    }
    pthread_mutex_lock(&ctx->lock);
    int allowed = btf_is_uid_allowed_locked(ctx, uid);
    pthread_mutex_unlock(&ctx->lock);
    return allowed;
}

static int btf_apply_configure_locked(dijun_btf_ctx_t *ctx,
                                      const dijun_btf_policy_t *policy,
                                      uint32_t caller_uid)
{
    if (!btf_is_uid_allowed_locked(ctx, (uid_t)caller_uid)) {
        ctx->last_error = DIJUN_BTF_ERR_ACCES;
        btf_log_locked(ctx, "uid_denied", caller_uid, DIJUN_BTF_ERR_ACCES);
        return DIJUN_BTF_ERR_ACCES;
    }
    int vrc = dijun_btf_validate_policy(policy);
    if (vrc != 0) {
        ctx->last_error = vrc;
        btf_log_locked(ctx, "configure_reject", caller_uid, vrc);
        return vrc;
    }
    if (ctx->state == DIJUN_BTF_STATE_FAULT_FAIL_CLOSED) {
        ctx->last_error = DIJUN_BTF_ERR_STATE;
        btf_log_locked(ctx, "configure_fault_locked", caller_uid, DIJUN_BTF_ERR_STATE);
        return DIJUN_BTF_ERR_STATE;
    }
    /* Force explicit revoke()/boot_clear() before altering policy or disabling while armed */
    if (ctx->state == DIJUN_BTF_STATE_ARMED_SHUTDOWN) {
        ctx->last_error = DIJUN_BTF_ERR_STATE;
        btf_log_locked(ctx, "configure_while_armed", caller_uid, DIJUN_BTF_ERR_STATE);
        return DIJUN_BTF_ERR_STATE;
    }
    uint64_t now_ms = 0U;
    int crc = btf_sample_clock_locked(ctx, caller_uid, &now_ms);
    if (crc != 0) {
        return crc;
    }
    ctx->policy = *policy;
    if (!policy->enabled) {
        btf_wipe_slots_locked(ctx);
        ctx->committed_slot_count = 0U;
        ctx->armed_at_mono_ms = 0U;
        ctx->expires_at_mono_ms = 0U;
        ctx->state = DIJUN_BTF_STATE_DISABLED;
    } else if (ctx->state == DIJUN_BTF_STATE_DISABLED || ctx->state == DIJUN_BTF_STATE_REVOKED) {
        ctx->state = DIJUN_BTF_STATE_IDLE_CONFIGURED;
    }
    ctx->last_error = DIJUN_BTF_OK;
    btf_log_locked(ctx, "configure", caller_uid, DIJUN_BTF_OK);
    return DIJUN_BTF_OK;
}

int dijun_btf_configure(dijun_btf_ctx_t *ctx, const dijun_btf_policy_t *policy, uint32_t caller_uid)
{
    if (!ctx || !policy) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    int rc = btf_apply_configure_locked(ctx, policy, caller_uid);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int btf_configure_patch(dijun_btf_ctx_t *ctx,
                        const btf_cfg_patch_t *patch,
                        uint32_t caller_uid,
                        uint8_t *enabled_out,
                        uint32_t *rot_out)
{
    if (!ctx || !patch) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    dijun_btf_policy_t pol = ctx->policy;
    if (patch->has_enabled)   pol.enabled = patch->enabled;
    if (patch->has_rot)       pol.rotation_period_sec = patch->rot;
    if (patch->has_tx)        pol.tx_power_dbm = patch->tx_dbm;
    if (patch->has_adv)       pol.adv_interval_ms = patch->adv_ms;
    if (patch->has_max_armed) pol.max_armed_duration_sec = patch->max_armed;
    int rc = btf_apply_configure_locked(ctx, &pol, caller_uid);
    if (rc == DIJUN_BTF_OK) {
        if (enabled_out) *enabled_out = ctx->policy.enabled;
        if (rot_out) *rot_out = ctx->policy.rotation_period_sec;
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_btf_load_slots(dijun_btf_ctx_t *ctx,
                         const dijun_btf_slot_t *slots,
                         size_t slot_count,
                         uint32_t caller_uid)
{
    if (!ctx) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (!btf_is_uid_allowed_locked(ctx, (uid_t)caller_uid)) {
        ctx->last_error = DIJUN_BTF_ERR_ACCES;
        btf_log_locked(ctx, "uid_denied", caller_uid, DIJUN_BTF_ERR_ACCES);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_ACCES;
    }
    int crc = btf_sample_clock_locked(ctx, caller_uid, NULL);
    if (crc != 0) {
        pthread_mutex_unlock(&ctx->lock);
        return crc;
    }
    if (!ctx->policy.enabled ||
        (ctx->state != DIJUN_BTF_STATE_IDLE_CONFIGURED && ctx->state != DIJUN_BTF_STATE_EIDS_LOADED)) {
        ctx->last_error = DIJUN_BTF_ERR_STATE;
        btf_log_locked(ctx, "load_bad_state", caller_uid, DIJUN_BTF_ERR_STATE);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_STATE;
    }
    int vrc = btf_validate_slot_batch(slots, slot_count);
    if (vrc == 0 &&
        ctx->policy.hci_profile.transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL &&
        ctx->policy.hci_profile.verified_from_binary) {
        for (size_t i = 0U; i < slot_count; ++i) {
            if (slots[i].payload_len != DIJUN_BTF_MT6639_EID_LEN) {
                vrc = DIJUN_BTF_ERR_RANGE;
                break;
            }
        }
    }
    if (vrc != 0) {
        ctx->last_error = vrc;
        btf_log_locked(ctx, "load_invalid_slot", caller_uid, vrc);
        pthread_mutex_unlock(&ctx->lock);
        return vrc;
    }

    btf_wipe_slots_locked(ctx);
    for (size_t i = 0U; i < slot_count; ++i) {
        ctx->slots[i].seq_index = slots[i].seq_index;
        ctx->slots[i].sealed = slots[i].sealed;
        ctx->slots[i].payload_len = slots[i].payload_len;
        ctx->slots[i].digest_len = slots[i].digest_len;
        memcpy(ctx->slots[i].payload, slots[i].payload, slots[i].payload_len);
        memcpy(ctx->slots[i].digest, slots[i].digest, DIJUN_BTF_DIGEST_LEN);
    }
    ctx->staged_slot_count = (uint32_t)slot_count;
    ctx->state = DIJUN_BTF_STATE_EIDS_LOADED;
    ctx->last_error = DIJUN_BTF_OK;
    btf_log_locked(ctx, "load_slots", caller_uid, DIJUN_BTF_OK);
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;
}

static int btf_posix_stpbt_open(void *user_ctx, const char *dev_path, int flags)
{
    (void)user_ctx;
    int fd = open(dev_path, flags);
    return (fd >= 0) ? fd : (errno ? -errno : -EIO);
}

static int btf_posix_stpbt_ioctl(void *user_ctx, int fd, unsigned long req, void *arg)
{
    (void)user_ctx;
    int r = ioctl(fd, req, arg);
    return (r == 0) ? 0 : (errno ? -errno : -EIO);
}

static int btf_posix_stpbt_close(void *user_ctx, int fd)
{
    (void)user_ctx;
    int r = close(fd);
    return (r == 0) ? 0 : (errno ? -errno : -EIO);
}

static dijun_btf_stpbt_ops_t btf_effective_stpbt_ops(const dijun_btf_ctx_t *ctx)
{
    if (ctx && ctx->stpbt_ops &&
        ctx->stpbt_ops->open_dev &&
        ctx->stpbt_ops->ioctl_dev &&
        ctx->stpbt_ops->close_dev) {
        return *ctx->stpbt_ops;
    }
    dijun_btf_stpbt_ops_t def = {
        .open_dev = btf_posix_stpbt_open,
        .ioctl_dev = btf_posix_stpbt_ioctl,
        .close_dev = btf_posix_stpbt_close,
        .user_ctx = NULL,
    };
    return def;
}

static int btf_stpbt_norm_rc(int rc)
{
    if (rc >= 0) {
        return 0;
    }
    return (rc == -1 && errno != 0) ? -errno : rc;
}

static int btf_mt6639_send_disable_adv_locked(const dijun_btf_stpbt_ops_t *ops, int fd)
{
    uint8_t buf256[DIJUN_BTF_MT6639_INTTRX_BUF_LEN];
    memset(buf256, 0, sizeof(buf256));
    buf256[0] = BTF_H4_CMD;
    buf256[1] = (uint8_t)(DIJUN_BTF_BLE_EXT_ADV_EN_OPCODE & 0xffU);
    buf256[2] = (uint8_t)((DIJUN_BTF_BLE_EXT_ADV_EN_OPCODE >> 8) & 0xffU);
    buf256[3] = 0x02U;
    buf256[4] = 0x00U;
    buf256[5] = 0x00U;
    int rc = btf_stpbt_norm_rc(ops->ioctl_dev(ops->user_ctx, fd, DIJUN_BTF_MT6639_IOCTL_INTTRX, buf256));
    dijun_btf_secure_zero(buf256, sizeof(buf256));
    return rc;
}

static int btf_mt6639_send_mode_locked(const dijun_btf_stpbt_ops_t *ops, int fd, uint8_t mode)
{
    uint8_t m = mode;
    int rc = btf_stpbt_norm_rc(ops->ioctl_dev(ops->user_ctx, fd, DIJUN_BTF_MT6639_IOCTL_FINDER_MODE, &m));
    dijun_btf_secure_zero(&m, sizeof(m));
    return rc;
}

static int btf_mt6639_stpbt_commit_locked(dijun_btf_ctx_t *ctx)
{
    const dijun_btf_hci_profile_t *prof = &ctx->policy.hci_profile;
    int vrc = dijun_btf_validate_hci_profile(prof);
    if (vrc != 0) {
        return vrc;
    }
    for (uint32_t i = 0U; i < ctx->staged_slot_count; ++i) {
        if (ctx->slots[i].payload_len != DIJUN_BTF_MT6639_EID_LEN) {
            return DIJUN_BTF_ERR_RANGE;
        }
    }
    const char *dev_path = (ctx->stpbt_dev_path[0] != '\0')
                           ? ctx->stpbt_dev_path
                           : DIJUN_BTF_DEFAULT_STPBT_DEV;
    int prc = dijun_btf_validate_safe_path(dev_path, 0);
    if (prc != 0) {
        return prc;
    }

    dijun_btf_stpbt_ops_t ops = btf_effective_stpbt_ops(ctx);
    int fd = ops.open_dev(ops.user_ctx, dev_path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return (fd == -1 && errno != 0) ? -errno : fd;
    }

    uint8_t buf256[DIJUN_BTF_MT6639_INTTRX_BUF_LEN];
    int rc = DIJUN_BTF_OK;

    /* 1. Disable all extended advertising sets (0x2039) */
    rc = btf_mt6639_send_disable_adv_locked(&ops, fd);
    if (rc != 0) {
        goto fail_io;
    }

    /* 2. SET_HEADER (0xFD64 / 0x06): preserve factory template buf[3]=0x0D */
    memset(buf256, 0, sizeof(buf256));
    buf256[0] = BTF_H4_CMD;
    buf256[1] = (uint8_t)(prof->opcode & 0xffU);
    buf256[2] = (uint8_t)((prof->opcode >> 8) & 0xffU);
    buf256[3] = 0x0dU;
    buf256[4] = prof->subcmd_set_header;
    buf256[5] = prof->adv_header_len;
    memcpy(buf256 + 6U, prof->adv_header, prof->adv_header_len);
    rc = btf_stpbt_norm_rc(ops.ioctl_dev(ops.user_ctx, fd, DIJUN_BTF_MT6639_IOCTL_INTTRX, buf256));
    dijun_btf_secure_zero(buf256, sizeof(buf256));
    if (rc != 0) {
        goto fail_io;
    }

    /* 3. SET_PARAM (0xFD64 / 0x04): adv_us=ms*1000, rot_ticks=sec*1600, b13..14=0, b15=0x0E */
    uint64_t adv_us64 = dijun_btf_sat_mul_u64((uint64_t)ctx->policy.adv_interval_ms, 1000ULL);
    uint64_t rot_t64  = dijun_btf_sat_mul_u64((uint64_t)ctx->policy.rotation_period_sec, 1600ULL);
    if (adv_us64 > UINT32_MAX || rot_t64 > UINT32_MAX) {
        rc = DIJUN_BTF_ERR_RANGE;
        goto fail_io;
    }
    memset(buf256, 0, sizeof(buf256));
    buf256[0] = BTF_H4_CMD;
    buf256[1] = (uint8_t)(prof->opcode & 0xffU);
    buf256[2] = (uint8_t)((prof->opcode >> 8) & 0xffU);
    buf256[3] = 0x0cU;
    buf256[4] = prof->subcmd_set_params;
    btf_write_le32(buf256 + 5U, (uint32_t)adv_us64);
    btf_write_le32(buf256 + 9U, (uint32_t)rot_t64);
    buf256[13] = 0x00U;
    buf256[14] = 0x00U;
    buf256[15] = DIJUN_BTF_MT6639_DEFAULT_PARAM_B15;
    rc = btf_stpbt_norm_rc(ops.ioctl_dev(ops.user_ctx, fd, DIJUN_BTF_MT6639_IOCTL_INTTRX, buf256));
    dijun_btf_secure_zero(buf256, sizeof(buf256));
    if (rc != 0) {
        goto fail_io;
    }

    /* 4. SET_EIDS (0xFD64 / 0x05): <= 12 x 20B (240B) per segment */
    uint32_t total = ctx->staged_slot_count;
    uint32_t total_segs = (total + DIJUN_BTF_MT6639_EIDS_PER_SEG - 1U) / DIJUN_BTF_MT6639_EIDS_PER_SEG;
    uint32_t slot_off = 0U;
    for (uint32_t seg = 0U; seg < total_segs; ++seg) {
        uint32_t rem = total - slot_off;
        uint32_t cnt = (rem > DIJUN_BTF_MT6639_EIDS_PER_SEG) ? DIJUN_BTF_MT6639_EIDS_PER_SEG : rem;
        uint32_t seg_bytes = cnt * DIJUN_BTF_MT6639_EID_LEN;
        if (seg_bytes == 0U || seg_bytes > DIJUN_BTF_MT6639_MAX_EID_SEG_BYTES ||
            7U + seg_bytes > sizeof(buf256)) {
            rc = DIJUN_BTF_ERR_RANGE;
            goto fail_io;
        }
        uint8_t seg_flag;
        if (total_segs == 1U) {
            seg_flag = 0x03U;
        } else if (seg == 0U) {
            seg_flag = 0x01U;
        } else if (seg + 1U == total_segs) {
            seg_flag = 0x02U;
        } else {
            seg_flag = 0x00U;
        }
        memset(buf256, 0, sizeof(buf256));
        buf256[0] = BTF_H4_CMD;
        buf256[1] = (uint8_t)(prof->opcode & 0xffU);
        buf256[2] = (uint8_t)((prof->opcode >> 8) & 0xffU);
        buf256[3] = (uint8_t)(seg_bytes + 3U);
        buf256[4] = prof->subcmd_load_eid;
        buf256[5] = seg_flag;
        buf256[6] = (uint8_t)seg_bytes;
        for (uint32_t k = 0U; k < cnt; ++k) {
            memcpy(buf256 + 7U + k * DIJUN_BTF_MT6639_EID_LEN,
                   ctx->slots[slot_off + k].payload,
                   DIJUN_BTF_MT6639_EID_LEN);
        }
        rc = btf_stpbt_norm_rc(ops.ioctl_dev(ops.user_ctx, fd, DIJUN_BTF_MT6639_IOCTL_INTTRX, buf256));
        dijun_btf_secure_zero(buf256, sizeof(buf256));
        if (rc != 0) {
            goto fail_io;
        }
        slot_off += cnt;
    }

    /* 5. Arm kernel poweroff_finder_mode = 1 (0x4008b006) */
    rc = btf_mt6639_send_mode_locked(&ops, fd, 1U);
    if (rc != 0) {
        goto fail_io;
    }

    /* 6. Close fd immediately so BT_open_count drops to 0 on shutdown */
    int crc = btf_stpbt_norm_rc(ops.close_dev(ops.user_ctx, fd));
    return (crc != 0) ? crc : DIJUN_BTF_OK;

fail_io:
    (void)btf_mt6639_send_mode_locked(&ops, fd, 0U);
    (void)btf_mt6639_send_disable_adv_locked(&ops, fd);
    dijun_btf_secure_zero(buf256, sizeof(buf256));
    (void)ops.close_dev(ops.user_ctx, fd);
    return rc;
}

static int btf_mt6639_stpbt_clear_locked(dijun_btf_ctx_t *ctx, int was_armed)
{
    const char *dev_path = (ctx->stpbt_dev_path[0] != '\0')
                           ? ctx->stpbt_dev_path
                           : DIJUN_BTF_DEFAULT_STPBT_DEV;
    int prc = dijun_btf_validate_safe_path(dev_path, 0);
    if (prc != 0) {
        return prc;
    }
    dijun_btf_stpbt_ops_t ops = btf_effective_stpbt_ops(ctx);
    int fd = ops.open_dev(ops.user_ctx, dev_path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = (fd == -1 && errno != 0) ? -errno : fd;
        if (e == DIJUN_BTF_ERR_NOENT && !was_armed) {
            return DIJUN_BTF_OK;
        }
        return e;
    }
    int r1 = btf_mt6639_send_mode_locked(&ops, fd, 0U);
    int r2 = btf_mt6639_send_disable_adv_locked(&ops, fd);
    int r3 = btf_stpbt_norm_rc(ops.close_dev(ops.user_ctx, fd));
    if (r1 != 0) return r1;
    if (r2 != 0) return r2;
    return r3;
}

int dijun_btf_commit_pre_shutdown(dijun_btf_ctx_t *ctx, uint32_t battery_pct, uint32_t caller_uid)
{
    if (!ctx) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (!btf_is_uid_allowed_locked(ctx, (uid_t)caller_uid)) {
        ctx->last_error = DIJUN_BTF_ERR_ACCES;
        btf_log_locked(ctx, "uid_denied", caller_uid, DIJUN_BTF_ERR_ACCES);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_ACCES;
    }
    if (battery_pct > 100U) {
        ctx->last_error = DIJUN_BTF_ERR_RANGE;
        btf_log_locked(ctx, "commit_bad_batt", caller_uid, DIJUN_BTF_ERR_RANGE);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_RANGE;
    }
    uint64_t now_ms = 0U;
    int crc = btf_sample_clock_locked(ctx, caller_uid, &now_ms);
    if (crc != 0) {
        pthread_mutex_unlock(&ctx->lock);
        return crc;
    }
    if (!ctx->policy.enabled || ctx->state != DIJUN_BTF_STATE_EIDS_LOADED ||
        ctx->staged_slot_count == 0U) {
        ctx->last_error = DIJUN_BTF_ERR_STATE;
        btf_log_locked(ctx, "commit_bad_state", caller_uid, DIJUN_BTF_ERR_STATE);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_STATE;
    }
    int is_mt6639 = (ctx->policy.hci_profile.transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL);
    if (!ctx->policy.hci_profile.verified_from_binary ||
        (!is_mt6639 && (!ctx->hci_ops || !ctx->hci_ops->exchange_cmd))) {
        ctx->last_error = DIJUN_BTF_ERR_BACKEND_UNCFG;
        btf_log_locked(ctx, "commit_uncfg_backend", caller_uid, DIJUN_BTF_ERR_BACKEND_UNCFG);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_BACKEND_UNCFG;
    }

    if (battery_pct < ctx->policy.battery_reserve_pct) {
        ctx->last_error = DIJUN_BTF_ERR_RANGE;
        btf_log_locked(ctx, "commit_low_batt_reject", caller_uid, DIJUN_BTF_ERR_RANGE);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_RANGE;
    }
    if (battery_pct == ctx->policy.battery_reserve_pct) {
        btf_log_locked(ctx, "commit_low_batt", caller_uid, DIJUN_BTF_OK);
    }

    int rc = DIJUN_BTF_OK;
    uint64_t next_seq = dijun_btf_sat_add_u64(ctx->commit_seq, 1ULL);
    if (is_mt6639) {
        rc = btf_mt6639_stpbt_commit_locked(ctx);
        if (rc != 0) {
            goto fail_fault;
        }
    } else {
        /* 1. SET_PARAMS */
        uint8_t p_params[14];
        btf_write_le32(p_params + 0U, ctx->policy.rotation_period_sec);
        btf_write_le32(p_params + 4U, ctx->policy.adv_interval_ms);
        p_params[8] = (uint8_t)(int8_t)ctx->policy.tx_power_dbm;
        p_params[9] = (uint8_t)ctx->staged_slot_count;
        btf_write_le32(p_params + 10U, ctx->policy.max_armed_duration_sec);
        rc = btf_hci_send_and_ack(ctx, DIJUN_BTF_HCI_OP_SET_PARAMS, p_params, sizeof(p_params));
        if (rc != 0) {
            goto fail_fault;
        }

        /* 2. LOAD_EID for each staged slot */
        uint8_t p_eid[5U + DIJUN_BTF_EID_MAX_LEN];
        for (uint32_t i = 0U; i < ctx->staged_slot_count; ++i) {
            const dijun_btf_slot_t *s = &ctx->slots[i];
            btf_write_le32(p_eid + 0U, s->seq_index);
            p_eid[4] = s->payload_len;
            memcpy(p_eid + 5U, s->payload, s->payload_len);
            rc = btf_hci_send_and_ack(ctx, DIJUN_BTF_HCI_OP_LOAD_EID, p_eid, 5U + s->payload_len);
            dijun_btf_secure_zero(p_eid, sizeof(p_eid));
            if (rc != 0) {
                goto fail_fault;
            }
        }

        /* 3. COMMIT one-shot pre-shutdown */
        uint8_t p_commit[5];
        btf_write_le32(p_commit + 0U, (uint32_t)(next_seq & 0xffffffffULL));
        p_commit[4] = 1U;
        rc = btf_hci_send_and_ack(ctx, DIJUN_BTF_HCI_OP_COMMIT, p_commit, sizeof(p_commit));
        if (rc != 0) {
            goto fail_fault;
        }
    }

    uint32_t committed_cnt = ctx->staged_slot_count;
    /* Immediately erase all secret EID bytes from host RAM after controller ACK */
    btf_wipe_slots_locked(ctx);

    ctx->committed_slot_count = committed_cnt;
    ctx->commit_seq = next_seq;
    ctx->armed_at_mono_ms = now_ms;
    ctx->expires_at_mono_ms = dijun_btf_sat_add_u64(
        now_ms,
        dijun_btf_sat_mul_u64((uint64_t)ctx->policy.max_armed_duration_sec, 1000ULL));
    ctx->state = DIJUN_BTF_STATE_ARMED_SHUTDOWN;
    ctx->last_error = DIJUN_BTF_OK;
    btf_log_locked(ctx, "commit_ok", caller_uid, DIJUN_BTF_OK);
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;

fail_fault:
    /* Best-effort clear on controller and mandatory RAM secret wipe */
    if (!is_mt6639) {
        (void)btf_hci_send_and_ack(ctx, DIJUN_BTF_HCI_OP_CLEAR, NULL, 0U);
    }
    btf_wipe_slots_locked(ctx);
    ctx->committed_slot_count = 0U;
    ctx->armed_at_mono_ms = 0U;
    ctx->expires_at_mono_ms = 0U;
    ctx->state = DIJUN_BTF_STATE_FAULT_FAIL_CLOSED;
    ctx->last_error = rc;
    btf_log_locked(ctx, "commit_fail_closed", caller_uid, rc);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

static int btf_clear_or_revoke_common(dijun_btf_ctx_t *ctx, uint32_t caller_uid, int is_boot_clear)
{
    if (!ctx) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (!btf_is_uid_allowed_locked(ctx, (uid_t)caller_uid)) {
        ctx->last_error = DIJUN_BTF_ERR_ACCES;
        btf_log_locked(ctx, "uid_denied", caller_uid, DIJUN_BTF_ERR_ACCES);
        pthread_mutex_unlock(&ctx->lock);
        return DIJUN_BTF_ERR_ACCES;
    }
    int was_armed = (ctx->state == DIJUN_BTF_STATE_ARMED_SHUTDOWN);
    /* Always wipe host RAM secrets first regardless of controller status */
    btf_wipe_slots_locked(ctx);

    int hci_rc = DIJUN_BTF_OK;
    if (ctx->policy.hci_profile.verified_from_binary) {
        if (ctx->policy.hci_profile.transport_mode == DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL) {
            hci_rc = btf_mt6639_stpbt_clear_locked(ctx, was_armed);
        } else if (ctx->hci_ops && ctx->hci_ops->exchange_cmd) {
            hci_rc = btf_hci_send_and_ack(ctx, DIJUN_BTF_HCI_OP_CLEAR, NULL, 0U);
        }
    }
    if (hci_rc != 0) {
        ctx->state = DIJUN_BTF_STATE_FAULT_FAIL_CLOSED;
        ctx->last_error = hci_rc;
        btf_log_locked(ctx, is_boot_clear ? "boot_clear_fail" : "revoke_fail", caller_uid, hci_rc);
        pthread_mutex_unlock(&ctx->lock);
        return hci_rc;
    }

    ctx->committed_slot_count = 0U;
    ctx->armed_at_mono_ms = 0U;
    ctx->expires_at_mono_ms = 0U;
    ctx->revoke_seq = dijun_btf_sat_add_u64(ctx->revoke_seq, 1ULL);
    if (is_boot_clear) {
        /* Simulated fresh boot re-baselines monotonic high-watermark safely */
        ctx->clock_rollback_detected = 0U;
        ctx->has_hwm = 0U;
        ctx->hwm_mono_ms = 0U;
        (void)btf_sample_clock_locked(ctx, caller_uid, NULL);
    }
    ctx->state = ctx->policy.enabled ? DIJUN_BTF_STATE_REVOKED : DIJUN_BTF_STATE_DISABLED;
    ctx->last_error = DIJUN_BTF_OK;
    btf_log_locked(ctx, is_boot_clear ? "boot_clear" : "revoke", caller_uid, DIJUN_BTF_OK);
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;
}

int dijun_btf_boot_clear(dijun_btf_ctx_t *ctx, uint32_t caller_uid)
{
    return btf_clear_or_revoke_common(ctx, caller_uid, 1);
}

int dijun_btf_revoke(dijun_btf_ctx_t *ctx, uint32_t caller_uid)
{
    return btf_clear_or_revoke_common(ctx, caller_uid, 0);
}

int dijun_btf_get_status(dijun_btf_ctx_t *ctx, dijun_btf_status_t *out)
{
    if (!ctx || !out) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    memset(out, 0, sizeof(*out));
    out->state                   = ctx->state;
    out->enabled                 = ctx->policy.enabled;
    out->hci_profile_verified    = ctx->policy.hci_profile.verified_from_binary;
    out->clock_rollback_detected = ctx->clock_rollback_detected;
    out->persist_frp_blocked_cnt = ctx->persist_frp_blocked_cnt;
    out->staged_slot_count       = ctx->staged_slot_count;
    out->committed_slot_count    = ctx->committed_slot_count;
    out->rotation_period_sec     = ctx->policy.rotation_period_sec;
    out->tx_power_dbm            = ctx->policy.tx_power_dbm;
    out->adv_interval_ms         = ctx->policy.adv_interval_ms;
    out->battery_reserve_pct     = ctx->policy.battery_reserve_pct;
    out->max_armed_duration_sec  = ctx->policy.max_armed_duration_sec;
    out->commit_seq              = ctx->commit_seq;
    out->revoke_seq              = ctx->revoke_seq;
    out->hwm_mono_ms             = ctx->hwm_mono_ms;
    out->armed_at_mono_ms        = ctx->armed_at_mono_ms;
    out->expires_at_mono_ms      = ctx->expires_at_mono_ms;
    out->last_error              = ctx->last_error;
    out->audit_count             = ctx->audit_count;
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;
}

int dijun_btf_get_audit(dijun_btf_ctx_t *ctx,
                        dijun_btf_audit_entry_t *entries,
                        size_t max_entries,
                        size_t *count_out)
{
    if (!ctx || !entries || !count_out) {
        return DIJUN_BTF_ERR_INVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    size_t n = ctx->audit_count;
    if (n > max_entries) {
        n = max_entries;
    }
    size_t start = (ctx->audit_head >= n) ? (ctx->audit_head - n) : 0U;
    for (size_t i = 0U; i < n; ++i) {
        entries[i] = ctx->audit[(start + i) % DIJUN_BTF_AUDIT_CAP];
    }
    *count_out = n;
    pthread_mutex_unlock(&ctx->lock);
    return DIJUN_BTF_OK;
}

#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
size_t dijun_btf_test_peek_secret_nonzero_bytes(dijun_btf_ctx_t *ctx)
{
    if (!ctx) {
        return 0U;
    }
    pthread_mutex_lock(&ctx->lock);
    size_t nz = 0U;
    const unsigned char *p = (const unsigned char *)ctx->slots;
    for (size_t i = 0U; i < sizeof(ctx->slots); ++i) {
        if (p[i] != 0U) {
            nz++;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return nz;
}
#endif

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
