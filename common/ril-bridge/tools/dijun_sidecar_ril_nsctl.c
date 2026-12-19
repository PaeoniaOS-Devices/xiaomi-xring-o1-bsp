/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_ril_nsctl.c -- Hardened Sidecar mount-namespace MS_BIND,
 * pre-mount snapshot verifier, double-fork respawn & atomic recovery helper
 * for R4P8-TRACK-R1 R2 (dijun_ril_bridge).
 *
 * Why needed: Sidecar rootfs (sidecar_m4_unified_mod05.erofs) contains only
 * /system/bin/{bootstrap,linker64,servicemanager} with NO sh/toybox/mount,
 * and dijun_sidecar_init does NOT auto-respawn dijun_ril_bridge.
 * This pure-C11 OHOS-musl helper enters Sidecar's CLONE_NEWNS via setns(),
 * verifies staged ELF64 AArch64 snapshots (SHA-256 + build_id + mode/SELinux),
 * performs bind-mounting with exact /proc/self/mountinfo depth tracking,
 * stops Sidecar-namespace daemon instances safely with PID identity checks,
 * respawns via double-fork + O_CLOEXEC exec error pipe into HMOS cgroups,
 * and supports atomic rollback plus idempotent unmount restoration.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define kRilTargetPath  "/vendor/bin/dijun_ril_bridge"
#define kRilSockPath    "/dev/unix/socket/dijun/ril.v1"
#define kRilDiagPath    "/data/vendor/ril_bridge_diag.log"
#define kRilSeconPrim   "u:r:dijun_ril_bridge:s0"
#define kRilSeconFall   "u:r:dijun_sidecar_bridge:s0"
#define kNsctlBuildId   "r4p8-r1-r2-sidecar-ril-nsctl-20261213"

#define NSCTL_MAX_BIN_BYTES      (32u * 1024u * 1024u)
#define NSCTL_MIN_BIN_BYTES      4096u
#define NSCTL_MAX_BUILD_ID_LEN   256u
#define NSCTL_MAX_MOUNT_PEEL     8
#define NSCTL_MAX_COLLECT_PIDS   32

struct host_cg_fds {
    int frz_fd;
    int pids_fd;
    int cg2_fd;
};

struct nsctl_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
};

struct nsctl_verify_res {
    int valid;
    int elf_aarch64;
    int build_id_match;
    unsigned long long size;
    unsigned mode;
    char sha256[65];
    char secon[128];
    char err_msg[192];
};

static inline uint32_t nsctl_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void nsctl_sha256_transform(struct nsctl_sha256_ctx *ctx, const uint8_t data[64])
{
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t m[64];
    for (int i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) |
               ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) |
               ((uint32_t)data[j + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = nsctl_rotr32(m[i - 15], 7u) ^ nsctl_rotr32(m[i - 15], 18u) ^ (m[i - 15] >> 3);
        uint32_t s1 = nsctl_rotr32(m[i - 2], 17u) ^ nsctl_rotr32(m[i - 2], 19u) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = nsctl_rotr32(e, 6u) ^ nsctl_rotr32(e, 11u) ^ nsctl_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = nsctl_rotr32(a, 2u) ^ nsctl_rotr32(a, 13u) ^ nsctl_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void nsctl_sha256_init(struct nsctl_sha256_ctx *ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void nsctl_sha256_update(struct nsctl_sha256_ctx *ctx, const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = buf[i];
        if (ctx->datalen == 64u) {
            nsctl_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512u;
            ctx->datalen = 0;
        }
    }
}

static void nsctl_sha256_final_hex(struct nsctl_sha256_ctx *ctx, char out_hex[65])
{
    static const char hex_digits[] = "0123456789abcdef";
    size_t i = ctx->datalen;
    if (ctx->datalen < 56u) {
        ctx->data[i++] = 0x80u;
        while (i < 56u) ctx->data[i++] = 0x00u;
    } else {
        ctx->data[i++] = 0x80u;
        while (i < 64u) ctx->data[i++] = 0x00u;
        nsctl_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56u);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    nsctl_sha256_transform(ctx, ctx->data);

    for (int w = 0; w < 8; ++w) {
        for (int b = 3; b >= 0; --b) {
            uint8_t byte = (uint8_t)((ctx->state[w] >> (b * 8)) & 0xffu);
            size_t pos = (size_t)w * 8u + (size_t)(3 - b) * 2u;
            out_hex[pos] = hex_digits[(byte >> 4) & 0x0fu];
            out_hex[pos + 1] = hex_digits[byte & 0x0fu];
        }
    }
    out_hex[64] = '\0';
}

#ifdef DIJUN_NSCTL_HOST_TEST
static void nsctl_sha256_buf(const void *buf, size_t len, char out_hex[65])
{
    struct nsctl_sha256_ctx ctx;
    nsctl_sha256_init(&ctx);
    if (buf && len > 0) {
        nsctl_sha256_update(&ctx, (const uint8_t *)buf, len);
    }
    nsctl_sha256_final_hex(&ctx, out_hex);
}
#endif

static int nsctl_sha256_fd(int fd, char out_hex[65])
{
    struct nsctl_sha256_ctx ctx;
    nsctl_sha256_init(&ctx);
    uint8_t buf[8192];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        nsctl_sha256_update(&ctx, buf, (size_t)r);
    }
    nsctl_sha256_final_hex(&ctx, out_hex);
    return 0;
}

static const void *nsctl_memmem(const void *haystack, size_t hlen,
                                const void *needle, size_t nlen)
{
    if (!haystack || !needle || nlen == 0 || hlen < nlen) return NULL;
    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *n = (const uint8_t *)needle;
    size_t limit = hlen - nlen;
    for (size_t i = 0; i <= limit; ++i) {
        if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0) {
            return h + i;
        }
    }
    return NULL;
}

static int nsctl_normalize_sha256_hex(const char *in, char out[65])
{
    if (!in) return -1;
    size_t len = strlen(in);
    if (len != 64u) return -1;
    for (size_t i = 0; i < 64u; ++i) {
        unsigned char ch = (unsigned char)in[i];
        if (!isxdigit(ch)) return -1;
        out[i] = (char)tolower(ch);
    }
    out[64] = '\0';
    return 0;
}

static int nsctl_check_elf64_aarch64(const uint8_t hdr[64])
{
    if (hdr[0] != 0x7fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') return 0;
    if (hdr[4] != 2u || hdr[5] != 1u) return 0; /* ELFCLASS64 + ELFDATA2LSB */
    uint16_t e_type = (uint16_t)hdr[16] | ((uint16_t)hdr[17] << 8);
    uint16_t e_machine = (uint16_t)hdr[18] | ((uint16_t)hdr[19] << 8);
    if (e_type != 2u && e_type != 3u) return 0; /* ET_EXEC or ET_DYN */
    if (e_machine != 183u) return 0; /* EM_AARCH64 */
    return 1;
}

static void nsctl_read_secon(int fd, const char *path, char out[128])
{
    snprintf(out, 128, "UNAVAILABLE");
    char raw[128];
    memset(raw, 0, sizeof(raw));
    long n = -1;
#ifdef SYS_fgetxattr
    if (fd >= 0) {
        n = syscall(SYS_fgetxattr, fd, "security.selinux", raw, sizeof(raw) - 1);
    }
#else
    (void)fd;
#endif
#ifdef SYS_getxattr
    if (n <= 0 && path) {
        n = syscall(SYS_getxattr, path, "security.selinux", raw, sizeof(raw) - 1);
    }
#else
    (void)path;
#endif
    if (n > 0) {
        size_t len = (size_t)n;
        if (len >= sizeof(raw)) len = sizeof(raw) - 1u;
        raw[len] = '\0';
        while (len > 0 && (raw[len - 1u] == '\0' || raw[len - 1u] == '\n' || raw[len - 1u] == '\r')) {
            raw[--len] = '\0';
        }
        if (len > 0) {
            snprintf(out, 128, "%s", raw);
        }
    }
}

static int verify_binary_snapshot(const char *path,
                                  const char *expect_sha256,
                                  const char *expect_build_id,
                                  const char *expect_secon,
                                  int allow_nonexec,
                                  struct nsctl_verify_res *out)
{
    struct nsctl_verify_res local;
    memset(&local, 0, sizeof(local));
    snprintf(local.sha256, sizeof(local.sha256), "ERR");
    snprintf(local.secon, sizeof(local.secon), "UNAVAILABLE");

    if (!path || !path[0]) {
        snprintf(local.err_msg, sizeof(local.err_msg), "empty file path");
        if (out) *out = local;
        return -1;
    }

    char norm_exp_sha[65];
    if (expect_sha256 && expect_sha256[0]) {
        if (nsctl_normalize_sha256_hex(expect_sha256, norm_exp_sha) != 0) {
            snprintf(local.err_msg, sizeof(local.err_msg), "invalid expected sha256 hex format");
            if (out) *out = local;
            return -1;
        }
    } else {
        norm_exp_sha[0] = '\0';
    }

    size_t bid_len = 0;
    if (expect_build_id && expect_build_id[0]) {
        bid_len = strlen(expect_build_id);
        if (bid_len >= NSCTL_MAX_BUILD_ID_LEN) {
            snprintf(local.err_msg, sizeof(local.err_msg), "expected build_id too long");
            if (out) *out = local;
            return -1;
        }
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ELOOP) {
            snprintf(local.err_msg, sizeof(local.err_msg), "symlink rejected (O_NOFOLLOW): %s", path);
        } else {
            snprintf(local.err_msg, sizeof(local.err_msg), "open(%s) failed errno=%d", path, errno);
        }
        if (out) *out = local;
        return -1;
    }

    struct stat st;
    memset(&st, 0, sizeof(st));
    if (fstat(fd, &st) != 0) {
        snprintf(local.err_msg, sizeof(local.err_msg), "fstat(%s) failed errno=%d", path, errno);
        close(fd);
        if (out) *out = local;
        return -1;
    }
    local.size = (unsigned long long)st.st_size;
    local.mode = (unsigned)(st.st_mode & 07777u);
    nsctl_read_secon(fd, path, local.secon);

    if (!S_ISREG(st.st_mode)) {
        snprintf(local.err_msg, sizeof(local.err_msg), "not a regular file: %s", path);
        close(fd);
        if (out) *out = local;
        return -1;
    }
    if ((uint64_t)st.st_size < NSCTL_MIN_BIN_BYTES || (uint64_t)st.st_size > NSCTL_MAX_BIN_BYTES) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "invalid binary size=%llu (expected %u..%u)",
                 local.size, NSCTL_MIN_BIN_BYTES, NSCTL_MAX_BIN_BYTES);
        close(fd);
        if (out) *out = local;
        return -1;
    }
    if ((local.mode & 0002u) != 0u) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "world-writable mode %04o rejected: %s", local.mode, path);
        close(fd);
        if (out) *out = local;
        return -1;
    }
    if (!allow_nonexec && (local.mode & 0111u) == 0u) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "missing executable permission bits mode=%04o: %s", local.mode, path);
        close(fd);
        if (out) *out = local;
        return -1;
    }

    struct nsctl_sha256_ctx ctx;
    nsctl_sha256_init(&ctx);
    uint8_t window[NSCTL_MAX_BUILD_ID_LEN + 8192u];
    size_t carry = 0;
    size_t total_read = 0;
    uint8_t elf_hdr[64];
    memset(elf_hdr, 0, sizeof(elf_hdr));
    int matched_bid = (bid_len == 0u) ? 1 : 0;

    for (;;) {
        ssize_t r = read(fd, window + carry, 8192u);
        if (r < 0) {
            if (errno == EINTR) continue;
            snprintf(local.err_msg, sizeof(local.err_msg), "read(%s) failed errno=%d", path, errno);
            close(fd);
            if (out) *out = local;
            return -1;
        }
        if (r == 0) break;

        size_t chunk_len = (size_t)r;
        if (total_read < sizeof(elf_hdr)) {
            size_t need = sizeof(elf_hdr) - total_read;
            size_t take = chunk_len < need ? chunk_len : need;
            memcpy(elf_hdr + total_read, window + carry, take);
        }
        nsctl_sha256_update(&ctx, window + carry, chunk_len);
        total_read += chunk_len;

        size_t avail = carry + chunk_len;
        if (!matched_bid && avail >= bid_len) {
            if (nsctl_memmem(window, avail, expect_build_id, bid_len) != NULL) {
                matched_bid = 1;
            }
        }
        if (bid_len > 1u) {
            size_t keep = bid_len - 1u;
            if (avail > keep) {
                memmove(window, window + (avail - keep), keep);
                carry = keep;
            } else {
                carry = avail;
            }
        } else {
            carry = 0;
        }
    }
    close(fd);

    nsctl_sha256_final_hex(&ctx, local.sha256);
    local.elf_aarch64 = (total_read >= sizeof(elf_hdr)) ? nsctl_check_elf64_aarch64(elf_hdr) : 0;
    local.build_id_match = matched_bid;

    if (!local.elf_aarch64) {
        snprintf(local.err_msg, sizeof(local.err_msg), "not an ELF64 AArch64 executable/DSO: %s", path);
        if (out) *out = local;
        return -1;
    }
    if (!local.build_id_match) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "missing build_id '%s' in %s", expect_build_id, path);
        if (out) *out = local;
        return -1;
    }
    if (norm_exp_sha[0] && strcmp(local.sha256, norm_exp_sha) != 0) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "sha256 mismatch (got=%s expected=%s)", local.sha256, norm_exp_sha);
        if (out) *out = local;
        return -1;
    }
    if (expect_secon && expect_secon[0] && strcmp(local.secon, expect_secon) != 0) {
        snprintf(local.err_msg, sizeof(local.err_msg),
                 "selinux mismatch (got=%s expected=%s)", local.secon, expect_secon);
        if (out) *out = local;
        return -1;
    }

    local.valid = 1;
    if (out) *out = local;
    return 0;
}

static int nsctl_read_file_sha256(const char *path, char out_hex[65])
{
    snprintf(out_hex, 65, "MISSING");
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    int rc = nsctl_sha256_fd(fd, out_hex);
    close(fd);
    if (rc != 0) {
        snprintf(out_hex, 65, "ERR");
        return -1;
    }
    return 0;
}

static int nsctl_write_all_fd(int fd, const void *buf, size_t len)
{
    if (fd < 0 || !buf) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int write_all_fd(int fd, const char *s)
{
    if (fd < 0 || !s) return -1;
    return nsctl_write_all_fd(fd, s, strlen(s));
}

static int nsctl_read_all_fd(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, p + off, len - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return (int)off;
        off += (size_t)r;
    }
    return (int)off;
}

static int parse_positive_pid(const char *s, pid_t *out)
{
    if (!s || !s[0] || !out) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v <= 1 || v > 4194304L) {
        return -1;
    }
    *out = (pid_t)v;
    return 0;
}

static int nsctl_inspect_mountinfo_fp(FILE *fp, const char *target_path, int *depth_out)
{
    if (!fp || !target_path || !depth_out) return -1;
    char line[2048];
    int depth = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        int col = 0;
        char *col4 = NULL;
        int saw_sep = 0;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
            if (!*p) break;
            char *tok = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
            if (*p) *p++ = '\0';
            if (col == 4) {
                col4 = tok;
            } else if (col > 4 && strcmp(tok, "-") == 0) {
                saw_sep = 1;
                break;
            }
            ++col;
        }
        if (col4 && saw_sep && strcmp(col4, target_path) == 0) {
            ++depth;
        }
    }
    *depth_out = depth;
    return 0;
}

static int nsctl_inspect_mounts_fp(FILE *fp, const char *target_path, int *depth_out)
{
    if (!fp || !target_path || !depth_out) return -1;
    char line[2048];
    int depth = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = line;
        int col = 0;
        char *col1 = NULL;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
            if (!*p) break;
            char *tok = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
            if (*p) *p++ = '\0';
            if (col == 1) {
                col1 = tok;
                break;
            }
            ++col;
        }
        if (col1 && strcmp(col1, target_path) == 0) {
            ++depth;
        }
    }
    *depth_out = depth;
    return 0;
}

static int get_ril_mount_depth(void)
{
    int depth = 0;
    FILE *fp = fopen("/proc/self/mountinfo", "re");
    if (fp) {
        int rc = nsctl_inspect_mountinfo_fp(fp, kRilTargetPath, &depth);
        fclose(fp);
        return (rc == 0) ? depth : -1;
    }
    fp = fopen("/proc/self/mounts", "re");
    if (!fp) return -1;
    int rc = nsctl_inspect_mounts_fp(fp, kRilTargetPath, &depth);
    fclose(fp);
    return (rc == 0) ? depth : -1;
}

static int nsctl_read_small_proc_file(const char *path, char *buf, size_t cap, ssize_t *nread)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while ((size_t)total + 1u < cap) {
        ssize_t r = read(fd, buf + total, (cap - 1u) - (size_t)total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        total += r;
    }
    close(fd);
    buf[total] = '\0';
    if (nread) *nread = total;
    return 0;
}

static const char *nsctl_path_basename(const char *s)
{
    const char *slash = strrchr(s, '/');
    return slash ? (slash + 1) : s;
}

static int nsctl_pid_matches_ril(const char *proc_root, pid_t pid,
                                 const char *stage_path, int *is_staged_out)
{
    if (is_staged_out) *is_staged_out = 0;
    if (!proc_root || pid <= 1) return 0;

    char pbuf[1024];
    char buf[512];
    ssize_t n = 0;

    snprintf(pbuf, sizeof(pbuf), "%s/%d/stat", proc_root, (int)pid);
    if (nsctl_read_small_proc_file(pbuf, buf, sizeof(buf), &n) != 0 || n <= 0) {
        return 0;
    }
    const char *rparen = strrchr(buf, ')');
    if (!rparen) return 0;
    const char *st = rparen + 1;
    while (*st == ' ' || *st == '\t') ++st;
    if (!*st || *st == 'Z' || *st == 'X' || *st == 'x') {
        return 0;
    }

    snprintf(pbuf, sizeof(pbuf), "%s/%d/cmdline", proc_root, (int)pid);
    if (nsctl_read_small_proc_file(pbuf, buf, sizeof(buf), &n) == 0 && n > 0) {
        buf[n] = '\0';
        const char *argv0 = buf;
        const char *base = nsctl_path_basename(argv0);
        if (stage_path && stage_path[0] && strcmp(argv0, stage_path) == 0) {
            if (is_staged_out) *is_staged_out = 1;
            return 1;
        }
        if (strcmp(base, "dijun_ril_bridge") == 0) {
            if (stage_path && stage_path[0] && strcmp(argv0, kRilTargetPath) != 0) {
                const char *sbase = nsctl_path_basename(stage_path);
                if (strcmp(base, sbase) == 0 && strcmp(argv0, stage_path) == 0 && is_staged_out) {
                    *is_staged_out = 1;
                }
            }
            return 1;
        }
        return 0;
    }

    snprintf(pbuf, sizeof(pbuf), "%s/%d/comm", proc_root, (int)pid);
    if (nsctl_read_small_proc_file(pbuf, buf, sizeof(buf), &n) == 0 && n > 0) {
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if (strcmp(buf, "dijun_ril_bridg") == 0 || strcmp(buf, "dijun_ril_bridge") == 0) {
            return 1;
        }
    }
    return 0;
}

static size_t collect_sidecar_ril_pids(const char *proc_root,
                                       dev_t scp_ns_dev,
                                       ino_t scp_ns_ino,
                                       int have_scp_ns,
                                       const char *stage_path,
                                       pid_t *pids_out,
                                       size_t max_pids,
                                       int *has_staged_out)
{
    if (has_staged_out) *has_staged_out = 0;
    if (!proc_root || !pids_out || max_pids == 0) return 0;

    DIR *dp = opendir(proc_root);
    if (!dp) return 0;

    size_t count = 0;
    pid_t self_pid = getpid();
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL && count < max_pids) {
        pid_t pid = -1;
        if (parse_positive_pid(de->d_name, &pid) != 0) continue;
        if (pid == self_pid) continue;

        if (have_scp_ns) {
            char nsp[1024];
            struct stat nsst;
            snprintf(nsp, sizeof(nsp), "%s/%d/ns/mnt", proc_root, (int)pid);
            if (stat(nsp, &nsst) != 0) continue;
            if (nsst.st_dev != scp_ns_dev || nsst.st_ino != scp_ns_ino) continue;
        }

        int staged = 0;
        if (nsctl_pid_matches_ril(proc_root, pid, stage_path, &staged)) {
            pids_out[count++] = pid;
            if (staged && has_staged_out) *has_staged_out = 1;
        }
    }
    closedir(dp);
    return count;
}

static int wait_pid_gone_verified(const char *proc_root, pid_t pid, int max_ms)
{
    if (pid <= 1) return 0;
    int waited = 0;
    while (waited < max_ms) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
        char pbuf[1024];
        char buf[256];
        ssize_t n = 0;
        snprintf(pbuf, sizeof(pbuf), "%s/%d/stat", proc_root, (int)pid);
        if (nsctl_read_small_proc_file(pbuf, buf, sizeof(buf), &n) == 0 && n > 0) {
            const char *rparen = strrchr(buf, ')');
            if (rparen) {
                const char *st = rparen + 1;
                while (*st == ' ' || *st == '\t') ++st;
                if (*st == 'Z' || *st == 'X' || *st == 'x') return 0;
            }
        }
        usleep(50000);
        waited += 50;
    }
    return (kill(pid, 0) != 0 && errno == ESRCH) ? 0 : -1;
}

static int stop_verified_pid(const char *proc_root, pid_t pid)
{
    if (pid <= 1) return 0;
    if (kill(pid, 0) != 0 && errno == ESRCH) return 0;
    if (!nsctl_pid_matches_ril(proc_root, pid, NULL, NULL)) {
        return 0; /* Never touch non-matching or recycled PID */
    }
    (void)kill(pid, SIGTERM);
    if (wait_pid_gone_verified(proc_root, pid, 3000) == 0) return 0;
    if (!nsctl_pid_matches_ril(proc_root, pid, NULL, NULL)) return 0;
    (void)kill(pid, SIGKILL);
    return wait_pid_gone_verified(proc_root, pid, 1500);
}

static void append_unique_pid(pid_t *arr, size_t *cnt, size_t max_cnt, pid_t pid)
{
    if (pid <= 1 || *cnt >= max_cnt) return;
    for (size_t i = 0; i < *cnt; ++i) {
        if (arr[i] == pid) return;
    }
    arr[(*cnt)++] = pid;
}

static int stop_all_sidecar_ril(const char *proc_root,
                                dev_t scp_ns_dev,
                                ino_t scp_ns_ino,
                                int have_scp_ns,
                                pid_t hint_pid,
                                const char *stage_path)
{
    pid_t pids[NSCTL_MAX_COLLECT_PIDS];
    size_t cnt = collect_sidecar_ril_pids(proc_root, scp_ns_dev, scp_ns_ino, have_scp_ns,
                                          stage_path, pids, NSCTL_MAX_COLLECT_PIDS, NULL);
    if (hint_pid > 1 && nsctl_pid_matches_ril(proc_root, hint_pid, stage_path, NULL)) {
        append_unique_pid(pids, &cnt, NSCTL_MAX_COLLECT_PIDS, hint_pid);
    }
    int fail = 0;
    for (size_t i = 0; i < cnt; ++i) {
        if (stop_verified_pid(proc_root, pids[i]) != 0) {
            fail = -1;
        }
    }
    return fail;
}

static void open_host_cgroups(struct host_cg_fds *cg)
{
    cg->frz_fd = open("/dev/frz/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->pids_fd = open("/dev/pids/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    cg->cg2_fd = open("/sys/fs/cgroup/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    if (cg->cg2_fd < 0) {
        cg->cg2_fd = open("/dev/cg2_bpf/dijun_sidecar/cgroup.procs", O_WRONLY | O_CLOEXEC);
    }
}

static void enroll_child_cgroups(const struct host_cg_fds *cg, pid_t cpid)
{
    if (!cg || cpid <= 1) return;
    char pbuf[32];
    snprintf(pbuf, sizeof(pbuf), "%d\n", (int)cpid);
    if (cg->frz_fd >= 0) (void)write_all_fd(cg->frz_fd, pbuf);
    if (cg->pids_fd >= 0) (void)write_all_fd(cg->pids_fd, pbuf);
    if (cg->cg2_fd >= 0) (void)write_all_fd(cg->cg2_fd, pbuf);
}

static void close_host_cgroups(struct host_cg_fds *cg)
{
    if (!cg) return;
    if (cg->frz_fd >= 0) { close(cg->frz_fd); cg->frz_fd = -1; }
    if (cg->pids_fd >= 0) { close(cg->pids_fd); cg->pids_fd = -1; }
    if (cg->cg2_fd >= 0) { close(cg->cg2_fd); cg->cg2_fd = -1; }
}

static int nsctl_capture_mnt_ns(const char *proc_root, pid_t scp_pid, dev_t *dev_out, ino_t *ino_out)
{
    char nspath[1024];
    struct stat st;
    snprintf(nspath, sizeof(nspath), "%s/%d/ns/mnt", proc_root, (int)scp_pid);
    if (stat(nspath, &st) != 0) return -1;
    *dev_out = st.st_dev;
    *ino_out = st.st_ino;
    return 0;
}

static int enter_sidecar_mnt_ns(pid_t scp_pid)
{
    char nspath[128];
    snprintf(nspath, sizeof(nspath), "/proc/%d/ns/mnt", (int)scp_pid);
    int nsfd = open(nspath, O_RDONLY | O_CLOEXEC);
    if (nsfd < 0) {
        fprintf(stderr, "ERROR: open %s failed errno=%d\n", nspath, errno);
        return -1;
    }
    if (setns(nsfd, CLONE_NEWNS) != 0) {
        fprintf(stderr, "ERROR: setns(%s) failed errno=%d\n", nspath, errno);
        close(nsfd);
        return -1;
    }
    close(nsfd);
    if (chdir("/") != 0) {
        fprintf(stderr, "ERROR: chdir(/) after setns failed errno=%d\n", errno);
        return -1;
    }
    return 0;
}

static int nsctl_pid_alive_not_zombie(pid_t pid)
{
    if (pid <= 1) return 0;
    if (kill(pid, 0) != 0) return 0;
    char pbuf[128];
    char buf[256];
    ssize_t n = 0;
    snprintf(pbuf, sizeof(pbuf), "/proc/%d/stat", (int)pid);
    if (nsctl_read_small_proc_file(pbuf, buf, sizeof(buf), &n) == 0 && n > 0) {
        const char *rparen = strrchr(buf, ')');
        if (rparen) {
            const char *st = rparen + 1;
            while (*st == ' ' || *st == '\t') ++st;
            if (*st == 'Z' || *st == 'X' || *st == 'x') return 0;
        }
    }
    return 1;
}

/* Double-fork detached exec with O_CLOEXEC err_pipe & synchronous intermediate reap.
 * apply_hmos_creds!=0 sets HMOS supplementary GIDs + SELinux /proc/thread-self/attr/exec
 * and redirects stdio to /dev/null. Returns grandchild PID (>1) or -1 on error.
 */
static pid_t nsctl_spawn_detached_exec(const char *exec_path,
                                       char *const argv_exec[],
                                       char *const envp_exec[],
                                       const struct host_cg_fds *cg,
                                       int apply_hmos_creds,
                                       const char *wait_sock_path,
                                       int max_wait_iters,
                                       int *exec_errno_out)
{
    if (exec_errno_out) *exec_errno_out = 0;
    if (!exec_path || !exec_path[0] || !argv_exec || !argv_exec[0]) {
        if (exec_errno_out) *exec_errno_out = EINVAL;
        return -1;
    }

    int pid_pipe[2] = {-1, -1};
    int go_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe2(pid_pipe, O_CLOEXEC) != 0) return -1;
    if (pipe2(go_pipe, O_CLOEXEC) != 0) {
        close(pid_pipe[0]); close(pid_pipe[1]);
        return -1;
    }
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        close(pid_pipe[0]); close(pid_pipe[1]);
        close(go_pipe[0]); close(go_pipe[1]);
        return -1;
    }

    struct stat pre_sock_st;
    memset(&pre_sock_st, 0, sizeof(pre_sock_st));
    int had_pre_sock = (wait_sock_path && wait_sock_path[0] &&
                        stat(wait_sock_path, &pre_sock_st) == 0);

    (void)fflush(stdout);
    (void)fflush(stderr);
    pid_t mid = fork();
    if (mid < 0) {
        if (exec_errno_out) *exec_errno_out = errno;
        close(pid_pipe[0]); close(pid_pipe[1]);
        close(go_pipe[0]); close(go_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        return -1;
    }

    if (mid == 0) {
        close(pid_pipe[0]);
        close(go_pipe[1]);
        close(err_pipe[0]);

        pid_t gpid = fork();
        if (gpid < 0) {
            int e = errno ? errno : EAGAIN;
            (void)nsctl_write_all_fd(err_pipe[1], &e, sizeof(e));
            pid_t neg = -1;
            (void)nsctl_write_all_fd(pid_pipe[1], &neg, sizeof(neg));
            close(pid_pipe[1]);
            close(go_pipe[0]);
            close(err_pipe[1]);
            _exit(126);
        }

        if (gpid > 0) {
            (void)nsctl_write_all_fd(pid_pipe[1], &gpid, sizeof(gpid));
            close(pid_pipe[1]);
            close(go_pipe[0]);
            close(err_pipe[1]);
            _exit(0);
        }

        /* Grandchild: becomes reparented to PID 1 / subreaper once mid exits */
        close(pid_pipe[1]);

        char go = 0;
        int rr = nsctl_read_all_fd(go_pipe[0], &go, 1);
        close(go_pipe[0]);
        if (rr != 1 || go != 'G') {
            int e = EINVAL;
            (void)nsctl_write_all_fd(err_pipe[1], &e, sizeof(e));
            close(err_pipe[1]);
            _exit(125);
        }

        (void)setsid();
        if (apply_hmos_creds) {
            /* Match dijun_sidecar_init.c:1857 HMOS hardware supplementary GIDs */
            static const gid_t gids[] = { 0, 1000, 1001, 1005, 1006, 1041, 3127, 6696, 3070, 3090, 3011, 3010 };
            (void)setgroups(sizeof(gids) / sizeof(gids[0]), gids);

            int afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (afd >= 0) {
                ssize_t wr = write(afd, kRilSeconPrim, strlen(kRilSeconPrim));
                close(afd);
                if (wr < 0) {
                    afd = open("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
                    if (afd >= 0) {
                        ssize_t wr2 = write(afd, kRilSeconFall, strlen(kRilSeconFall));
                        (void)wr2;
                        close(afd);
                    }
                }
            }

            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0) {
                (void)dup2(null_fd, STDIN_FILENO);
                (void)dup2(null_fd, STDOUT_FILENO);
                (void)dup2(null_fd, STDERR_FILENO);
                if (null_fd > 2) close(null_fd);
            }
        }

        execve(exec_path, argv_exec, envp_exec);
        int e = errno ? errno : ENOENT;
        (void)nsctl_write_all_fd(err_pipe[1], &e, sizeof(e));
        close(err_pipe[1]);
        _exit(127);
    }

    /* Parent */
    close(pid_pipe[1]);
    close(go_pipe[0]);
    close(err_pipe[1]);

    pid_t gpid = -1;
    int pr = nsctl_read_all_fd(pid_pipe[0], &gpid, sizeof(gpid));
    close(pid_pipe[0]);

    int mid_st = 0;
    while (waitpid(mid, &mid_st, 0) < 0 && errno == EINTR) {}

    if (pr != (int)sizeof(gpid) || gpid <= 1) {
        int child_err = ECHILD;
        (void)nsctl_read_all_fd(err_pipe[0], &child_err, sizeof(child_err));
        close(err_pipe[0]);
        close(go_pipe[1]);
        if (exec_errno_out) *exec_errno_out = child_err;
        return -1;
    }

    enroll_child_cgroups(cg, gpid);
    const char go = 'G';
    if (write(go_pipe[1], &go, 1) != 1) {
        close(go_pipe[1]);
        close(err_pipe[0]);
        (void)kill(gpid, SIGKILL);
        if (exec_errno_out) *exec_errno_out = EPIPE;
        return -1;
    }
    close(go_pipe[1]);

    int exec_err = 0;
    int er = nsctl_read_all_fd(err_pipe[0], &exec_err, sizeof(exec_err));
    close(err_pipe[0]);
    if (er > 0) {
        if (exec_errno_out) *exec_errno_out = exec_err ? exec_err : ENOEXEC;
        return -1;
    }

    for (int i = 0; i < max_wait_iters; ++i) {
        usleep(50000);
        if (!nsctl_pid_alive_not_zombie(gpid)) {
            if (exec_errno_out) *exec_errno_out = ECHILD;
            return -1;
        }
        if (wait_sock_path && wait_sock_path[0] && i >= 16) {
            struct stat cur_sock_st;
            if (stat(wait_sock_path, &cur_sock_st) == 0) {
                if (!had_pre_sock ||
                    cur_sock_st.st_ino != pre_sock_st.st_ino ||
                    cur_sock_st.st_mtime != pre_sock_st.st_mtime) {
                    break;
                }
            }
        }
    }
    return gpid;
}

static pid_t spawn_ril_in_sidecar(struct host_cg_fds *cg)
{
    static char *const envp_ril[] = {
        (char *)"PATH=/system/bin:/vendor/bin:/odm/bin",
        (char *)"MEMTAG_OPTIONS=off",
        NULL
    };
    static char *const argv_ril[] = { (char *)kRilTargetPath, NULL };

    int exec_err = 0;
    pid_t gpid = nsctl_spawn_detached_exec(
        kRilTargetPath, argv_ril, envp_ril, cg, 1, kRilSockPath, 40, &exec_err
    );
    if (gpid <= 0) {
        fprintf(stderr, "ERROR: spawn %s failed errno=%d\n", kRilTargetPath, exec_err);
        return -1;
    }
    (void)chmod(kRilSockPath, 0666);

    FILE *df = fopen(kRilDiagPath, "ae");
    if (df) {
        fprintf(df, "spawned %s pid=%d uid=0 gid=0 secon=%s hotbind=r4p8_r1_r2\n",
                kRilTargetPath, (int)gpid, kRilSeconPrim);
        fclose(df);
    }
    return gpid;
}

static int acquire_nsctl_lock(const char *lock_path)
{
    if (!lock_path || !lock_path[0]) return -2;
    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    if (fcntl(fd, F_SETLK, &fl) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static int peel_ril_mounts_to_zero(int max_peel, const char **umode_out)
{
    const char *umode = "none";
    int depth = get_ril_mount_depth();
    if (depth < 0) return -1;
    int peeled = 0;
    while (depth > 0 && peeled < max_peel) {
        if (umount2(kRilTargetPath, 0) == 0) {
            if (strcmp(umode, "lazy") != 0) umode = "normal";
        } else if (umount2(kRilTargetPath, MNT_DETACH) == 0) {
            umode = "lazy";
        } else {
            return -1;
        }
        ++peeled;
        depth = get_ril_mount_depth();
        if (depth < 0) return -1;
    }
    if (umode_out) *umode_out = umode;
    return (depth == 0) ? 0 : -1;
}

static int cmd_verify(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "ERROR: verify requires <file_path>\n");
        return 1;
    }
    const char *fpath = argv[2];
    const char *exp_sha = NULL;
    const char *exp_bid = NULL;
    const char *exp_secon = NULL;
    int allow_nonexec = 0;

    for (int i = 3; i < argc; ++i) {
        if (strcmp(argv[i], "--expect-sha256") == 0 && i + 1 < argc) {
            exp_sha = argv[++i];
        } else if (strcmp(argv[i], "--expect-build-id") == 0 && i + 1 < argc) {
            exp_bid = argv[++i];
        } else if (strcmp(argv[i], "--expect-secon") == 0 && i + 1 < argc) {
            exp_secon = argv[++i];
        } else if (strcmp(argv[i], "--allow-nonexec") == 0) {
            allow_nonexec = 1;
        } else {
            fprintf(stderr, "ERROR: unknown verify option: %s\n", argv[i]);
            return 1;
        }
    }

    struct nsctl_verify_res res;
    if (verify_binary_snapshot(fpath, exp_sha, exp_bid, exp_secon, allow_nonexec, &res) != 0) {
        fprintf(stderr, "ERROR: verify failed: %s\n", res.err_msg);
        printf("VERIFY_OK=0 SHA256=%s SIZE=%llu MODE=%04o ELF_AARCH64=%d BUILD_ID_MATCH=%d SECON=%s\n",
               res.sha256, res.size, res.mode, res.elf_aarch64, res.build_id_match, res.secon);
        return 3;
    }

    printf("VERIFY_OK=1 SHA256=%s SIZE=%llu MODE=%04o ELF_AARCH64=%d BUILD_ID_MATCH=%d SECON=%s\n",
           res.sha256, res.size, res.mode, res.elf_aarch64, res.build_id_match, res.secon);
    return 0;
}

static int cmd_status(pid_t scp_pid, pid_t cur_pid)
{
    dev_t ns_dev = 0;
    ino_t ns_ino = 0;
    int have_ns = (nsctl_capture_mnt_ns("/proc", scp_pid, &ns_dev, &ns_ino) == 0);
    pid_t pids[NSCTL_MAX_COLLECT_PIDS];
    size_t pcnt = collect_sidecar_ril_pids("/proc", ns_dev, ns_ino, have_ns, NULL,
                                           pids, NSCTL_MAX_COLLECT_PIDS, NULL);
    int hint_alive = (cur_pid > 1) ? nsctl_pid_matches_ril("/proc", cur_pid, NULL, NULL) : 0;
    if (hint_alive && pcnt == 0) {
        pids[pcnt++] = cur_pid;
    }

    if (enter_sidecar_mnt_ns(scp_pid) != 0) return 2;
    int depth = get_ril_mount_depth();
    int mounted = (depth > 0) ? 1 : (depth == 0 ? 0 : -1);

    struct stat st;
    memset(&st, 0, sizeof(st));
    int s_rc = stat(kRilTargetPath, &st);
    char tsha[65];
    (void)nsctl_read_file_sha256(kRilTargetPath, tsha);
    char secon[128];
    nsctl_read_secon(-1, kRilTargetPath, secon);

    printf("NSCTL_BUILD_ID=%s\n", kNsctlBuildId);
    printf("SIDECAR_INIT_PID=%d\n", (int)scp_pid);
    printf("SIDECAR_RIL_PID=%d\n", (int)cur_pid);
    printf("SIDECAR_MOUNTED=%d\n", mounted);
    printf("SIDECAR_MOUNT_DEPTH=%d\n", depth);
    printf("SIDECAR_TARGET_STAT_RC=%d SIZE=%llu INO=%llu MODE=%o\n",
           s_rc, (unsigned long long)st.st_size,
           (unsigned long long)st.st_ino, (unsigned)(st.st_mode & 07777u));
    printf("SIDECAR_TARGET_SHA256=%s\n", tsha);
    printf("SIDECAR_TARGET_SECON=%s\n", secon);
    printf("SIDECAR_RIL_ALIVE=%d\n", (pcnt > 0 || hint_alive) ? 1 : 0);
    printf("SIDECAR_RIL_PIDS=");
    if (pcnt == 0) {
        printf("NONE\n");
    } else {
        for (size_t i = 0; i < pcnt; ++i) {
            printf("%s%d", i ? "," : "", (int)pids[i]);
        }
        printf("\n");
    }
    return (mounted < 0 || s_rc != 0) ? 3 : 0;
}

static int cmd_mount(int argc, char **argv, pid_t scp_pid)
{
    if (argc < 4) {
        fprintf(stderr, "ERROR: mount requires <sidecar_init_pid> <stage_path>\n");
        return 1;
    }
    const char *stage_path = argv[3];
    if (!stage_path || stage_path[0] != '/') {
        fprintf(stderr, "ERROR: stage_path must be an absolute path inside Sidecar\n");
        return 1;
    }

    pid_t old_pid = -1;
    int i = 4;
    if (i < argc && argv[i][0] != '-') {
        (void)parse_positive_pid(argv[i], &old_pid);
        ++i;
    }

    const char *exp_sha = NULL;
    const char *exp_bid = NULL;
    const char *exp_orig_sha = NULL;
    const char *exp_secon = NULL;
    const char *lock_path = NULL;
    for (; i < argc; ++i) {
        if (strcmp(argv[i], "--expect-sha256") == 0 && i + 1 < argc) {
            exp_sha = argv[++i];
        } else if (strcmp(argv[i], "--expect-build-id") == 0 && i + 1 < argc) {
            exp_bid = argv[++i];
        } else if (strcmp(argv[i], "--expect-orig-sha256") == 0 && i + 1 < argc) {
            exp_orig_sha = argv[++i];
        } else if (strcmp(argv[i], "--expect-secon") == 0 && i + 1 < argc) {
            exp_secon = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_path = argv[++i];
        } else {
            fprintf(stderr, "ERROR: unknown mount option: %s\n", argv[i]);
            return 1;
        }
    }

    int lock_fd = acquire_nsctl_lock(lock_path);
    if (lock_fd == -1) {
        fprintf(stderr, "ERROR: nsctl lock busy (%s) errno=%d\n", lock_path, errno);
        return 15;
    }

    dev_t ns_dev = 0;
    ino_t ns_ino = 0;
    int have_ns = (nsctl_capture_mnt_ns("/proc", scp_pid, &ns_dev, &ns_ino) == 0);

    struct host_cg_fds cg;
    open_host_cgroups(&cg);

    if (enter_sidecar_mnt_ns(scp_pid) != 0) {
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 2;
    }

    int already = get_ril_mount_depth();
    if (already < 0) {
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 3;
    }
    if (already > 0) {
        fprintf(stderr, "ERROR: %s already bind-mounted in Sidecar ns depth=%d (run --unmount first)\n",
                kRilTargetPath, already);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 4;
    }

    struct nsctl_verify_res vres;
    if (verify_binary_snapshot(stage_path, exp_sha, exp_bid, exp_secon, 0, &vres) != 0) {
        fprintf(stderr, "ERROR: staged executable snapshot verification failed: %s\n", vres.err_msg);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return (access(stage_path, F_OK) == 0) ? 3 : 5;
    }

    char orig_sha[65];
    if (nsctl_read_file_sha256(kRilTargetPath, orig_sha) != 0) {
        fprintf(stderr, "ERROR: cannot read original %s sha256\n", kRilTargetPath);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 3;
    }
    if (exp_orig_sha && exp_orig_sha[0]) {
        char norm_orig[65];
        if (nsctl_normalize_sha256_hex(exp_orig_sha, norm_orig) != 0 ||
            strcmp(orig_sha, norm_orig) != 0) {
            fprintf(stderr, "ERROR: original %s sha256 mismatch (got=%s expected=%s)\n",
                    kRilTargetPath, orig_sha, exp_orig_sha);
            close_host_cgroups(&cg);
            if (lock_fd >= 0) close(lock_fd);
            return 3;
        }
    }

    if (stop_all_sidecar_ril("/proc", ns_dev, ns_ino, have_ns, old_pid, stage_path) != 0) {
        fprintf(stderr, "ERROR: failed stopping Sidecar dijun_ril_bridge instance(s)\n");
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 6;
    }

    if (mount(stage_path, kRilTargetPath, NULL, MS_BIND, NULL) != 0) {
        fprintf(stderr, "ERROR: mount(MS_BIND %s -> %s) failed errno=%d\n",
                stage_path, kRilTargetPath, errno);
        pid_t rb_pid = spawn_ril_in_sidecar(&cg);
        char rb_sha[65];
        (void)nsctl_read_file_sha256(kRilTargetPath, rb_sha);
        printf("SIDECAR_ROLLBACK_OK=%d RESTORED_SHA256=%s RESPAWN_PID=%d\n",
               (strcmp(rb_sha, orig_sha) == 0 && rb_pid > 0) ? 1 : 0, rb_sha, (int)rb_pid);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 7;
    }

    int post_depth = get_ril_mount_depth();
    char live_sha[65];
    (void)nsctl_read_file_sha256(kRilTargetPath, live_sha);
    if (post_depth != 1 || strcmp(live_sha, vres.sha256) != 0) {
        fprintf(stderr, "ERROR: post-mount verification failed depth=%d live_sha=%s expect=%s\n",
                post_depth, live_sha, vres.sha256);
        (void)peel_ril_mounts_to_zero(NSCTL_MAX_MOUNT_PEEL, NULL);
        pid_t rb_pid = spawn_ril_in_sidecar(&cg);
        char rb_sha[65];
        (void)nsctl_read_file_sha256(kRilTargetPath, rb_sha);
        printf("SIDECAR_ROLLBACK_OK=%d RESTORED_SHA256=%s RESPAWN_PID=%d\n",
               (strcmp(rb_sha, orig_sha) == 0 && rb_pid > 0) ? 1 : 0, rb_sha, (int)rb_pid);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 8;
    }

    pid_t new_pid = spawn_ril_in_sidecar(&cg);
    if (new_pid <= 0) {
        fprintf(stderr, "ERROR: respawn %s failed; rolling back Sidecar mount\n", kRilTargetPath);
        (void)peel_ril_mounts_to_zero(NSCTL_MAX_MOUNT_PEEL, NULL);
        pid_t rb_pid = spawn_ril_in_sidecar(&cg);
        char rb_sha[65];
        (void)nsctl_read_file_sha256(kRilTargetPath, rb_sha);
        printf("SIDECAR_ROLLBACK_OK=%d RESTORED_SHA256=%s RESPAWN_PID=%d\n",
               (strcmp(rb_sha, orig_sha) == 0 && rb_pid > 0) ? 1 : 0, rb_sha, (int)rb_pid);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 9;
    }
    close_host_cgroups(&cg);
    if (lock_fd >= 0) close(lock_fd);

    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)stat(kRilTargetPath, &st);
    printf("SIDECAR_BIND_VERIFIED=1 DEPTH=1 SIZE=%llu INO=%llu SHA256=%s\n",
           (unsigned long long)st.st_size, (unsigned long long)st.st_ino, live_sha);
    printf("SIDECAR_MOUNT_PASS old_pid=%d new_pid=%d\n", (int)old_pid, (int)new_pid);
    return 0;
}

static int cmd_unmount(int argc, char **argv, pid_t scp_pid)
{
    pid_t cur_pid = -1;
    int i = 3;
    if (i < argc && argv[i][0] != '-') {
        (void)parse_positive_pid(argv[i], &cur_pid);
        ++i;
    }

    const char *exp_orig_sha = NULL;
    const char *lock_path = NULL;
    for (; i < argc; ++i) {
        if (strcmp(argv[i], "--expect-orig-sha256") == 0 && i + 1 < argc) {
            exp_orig_sha = argv[++i];
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            lock_path = argv[++i];
        } else {
            fprintf(stderr, "ERROR: unknown unmount option: %s\n", argv[i]);
            return 1;
        }
    }

    int lock_fd = acquire_nsctl_lock(lock_path);
    if (lock_fd == -1) {
        fprintf(stderr, "ERROR: nsctl lock busy (%s) errno=%d\n", lock_path, errno);
        return 15;
    }

    dev_t ns_dev = 0;
    ino_t ns_ino = 0;
    int have_ns = (nsctl_capture_mnt_ns("/proc", scp_pid, &ns_dev, &ns_ino) == 0);

    pid_t pids[NSCTL_MAX_COLLECT_PIDS];
    int has_staged = 0;
    size_t pcnt = collect_sidecar_ril_pids("/proc", ns_dev, ns_ino, have_ns, NULL,
                                           pids, NSCTL_MAX_COLLECT_PIDS, &has_staged);
    int hint_alive = (cur_pid > 1 && nsctl_pid_matches_ril("/proc", cur_pid, NULL, NULL));

    struct host_cg_fds cg;
    open_host_cgroups(&cg);

    if (enter_sidecar_mnt_ns(scp_pid) != 0) {
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 2;
    }

    int depth = get_ril_mount_depth();
    if (depth < 0) {
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 3;
    }

    if (depth == 0 && (pcnt > 0 || hint_alive) && !has_staged) {
        pid_t keep_pid = (pcnt > 0) ? pids[0] : cur_pid;
        char cur_sha[65];
        (void)nsctl_read_file_sha256(kRilTargetPath, cur_sha);
        if (exp_orig_sha && exp_orig_sha[0]) {
            char norm_orig[65];
            if (nsctl_normalize_sha256_hex(exp_orig_sha, norm_orig) != 0 ||
                strcmp(cur_sha, norm_orig) != 0) {
                fprintf(stderr, "ERROR: stock %s sha256 mismatch during idempotent unmount\n", kRilTargetPath);
                close_host_cgroups(&cg);
                if (lock_fd >= 0) close(lock_fd);
                return 3;
            }
        }
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);

        struct stat st;
        memset(&st, 0, sizeof(st));
        (void)stat(kRilTargetPath, &st);
        printf("SIDECAR_UNMOUNT_STATE=IDEMPOTENT_CLEAN\n");
        printf("SIDECAR_UMOUNT_EXECUTED=0 mode=none RESTORED_SIZE=%llu INO=%llu RESTORED_SHA256=%s\n",
               (unsigned long long)st.st_size, (unsigned long long)st.st_ino, cur_sha);
        printf("SIDECAR_UNMOUNT_PASS old_pid=%d new_pid=%d idempotent=1\n", (int)keep_pid, (int)keep_pid);
        return 0;
    }

    if (depth > 0) {
        if (stop_all_sidecar_ril("/proc", ns_dev, ns_ino, have_ns, cur_pid, NULL) != 0) {
            fprintf(stderr, "WARN: stop Sidecar dijun_ril_bridge incomplete\n");
        }
    }

    const char *umode = "none";
    if (depth > 0) {
        if (peel_ril_mounts_to_zero(NSCTL_MAX_MOUNT_PEEL, &umode) != 0) {
            fprintf(stderr, "ERROR: failed unmounting %s (depth=%d errno=%d)\n",
                    kRilTargetPath, depth, errno);
            close_host_cgroups(&cg);
            if (lock_fd >= 0) close(lock_fd);
            return 7;
        }
    }

    char restored_sha[65];
    if (nsctl_read_file_sha256(kRilTargetPath, restored_sha) != 0) {
        fprintf(stderr, "ERROR: stock %s missing after unmount\n", kRilTargetPath);
        close_host_cgroups(&cg);
        if (lock_fd >= 0) close(lock_fd);
        return 8;
    }
    if (exp_orig_sha && exp_orig_sha[0]) {
        char norm_orig[65];
        if (nsctl_normalize_sha256_hex(exp_orig_sha, norm_orig) != 0 ||
            strcmp(restored_sha, norm_orig) != 0) {
            fprintf(stderr, "ERROR: restored %s sha256 mismatch (got=%s expected=%s)\n",
                    kRilTargetPath, restored_sha, exp_orig_sha);
            close_host_cgroups(&cg);
            if (lock_fd >= 0) close(lock_fd);
            return 8;
        }
    }

    pid_t new_pid = spawn_ril_in_sidecar(&cg);
    close_host_cgroups(&cg);
    if (lock_fd >= 0) close(lock_fd);
    if (new_pid <= 0) {
        fprintf(stderr, "ERROR: failed restoring stock %s\n", kRilTargetPath);
        return 9;
    }

    struct stat st;
    memset(&st, 0, sizeof(st));
    (void)stat(kRilTargetPath, &st);
    printf("SIDECAR_UNMOUNT_STATE=%s\n", (depth > 0) ? "RESTORED" : "RECOVERED_RESPAWN");
    printf("SIDECAR_UMOUNT_EXECUTED=%d mode=%s RESTORED_SIZE=%llu INO=%llu RESTORED_SHA256=%s\n",
           (depth > 0) ? 1 : 0, umode,
           (unsigned long long)st.st_size, (unsigned long long)st.st_ino, restored_sha);
    printf("SIDECAR_UNMOUNT_PASS old_pid=%d new_pid=%d idempotent=0\n", (int)cur_pid, (int)new_pid);
    return 0;
}

static void print_usage(const char *prog)
{
    printf("dijun_sidecar_ril_nsctl (%s)\n"
           "usage:\n"
           "  %s --help\n"
           "  %s verify  <file> [--expect-sha256 <hex>] [--expect-build-id <str>] [--expect-secon <ctx>] [--allow-nonexec]\n"
           "  %s status  <sidecar_init_pid> [ril_pid]\n"
           "  %s mount   <sidecar_init_pid> <stage_path_in_sidecar> [old_ril_pid] [--expect-sha256 <hex>] [--expect-build-id <str>] [--expect-orig-sha256 <hex>] [--lock-file <path>]\n"
           "  %s unmount <sidecar_init_pid> [cur_ril_pid] [--expect-orig-sha256 <hex>] [--lock-file <path>]\n",
           kNsctlBuildId, prog, prog, prog, prog, prog);
}

#ifdef DIJUN_NSCTL_HOST_TEST
int nsctl_cli_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argc > 0 ? argv[0] : "dijun_sidecar_ril_nsctl");
        return (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) ? 0 : 1;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "verify") == 0) {
        return cmd_verify(argc, argv);
    }

    pid_t scp_pid = -1;
    if (argc < 3 || parse_positive_pid(argv[2], &scp_pid) != 0) {
        fprintf(stderr, "ERROR: invalid sidecar_init_pid\n");
        return 1;
    }

    if (strcmp(cmd, "status") == 0) {
        pid_t cur_pid = -1;
        if (argc >= 4) (void)parse_positive_pid(argv[3], &cur_pid);
        return cmd_status(scp_pid, cur_pid);
    }
    if (strcmp(cmd, "mount") == 0) {
        return cmd_mount(argc, argv, scp_pid);
    }
    if (strcmp(cmd, "unmount") == 0) {
        return cmd_unmount(argc, argv, scp_pid);
    }

    fprintf(stderr, "ERROR: unknown command: %s\n", cmd);
    return 1;
}

#if defined(__OHOS__) && defined(__aarch64__) && !defined(DIJUN_NSCTL_HOST_TEST)
extern int __libc_start_main(int (*main_fn)(int, char **, char **), int argc, char **argv,
                             void (*init_fn)(void), void (*fini_fn)(void), void (*ldso_fini)(void));

__attribute__((visibility("hidden"), used))
static void dijun_nsctl_start_c(long *sp_top)
{
    int argc = (int)sp_top[0];
    char **argv = (char **)(sp_top + 1);
    (void)__libc_start_main((int (*)(int, char **, char **))(void *)main, argc, argv, NULL, NULL, NULL);
    _exit(127);
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "  bti c\n"
    "  mov x29, #0\n"
    "  mov x30, #0\n"
    "  mov x0, sp\n"
    "  and sp, x0, #-16\n"
    "  b dijun_nsctl_start_c\n"
);
#endif
