/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vdsp_pil.c - Pure C11 native musl VDSP F-2 PIL (cmd_type=0x31/0x51)
 * dynamic plugin client aligned 1:1 with real sram.bin wire protocol,
 * validate_dynamic_splitload (0x10195508), and SMMU-safe quarantine teardown.
 */
#define _GNU_SOURCE
#include "dijun_vdsp_pil.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_VDSP_PAGE_SIZE           4096u
#define DIJUN_VDSP_ALLOWLIST_MAX       16u
#define DIJUN_VDSP_LINUX_O_CLOEXEC     0x00080000u
#define DIJUN_VDSP_LINUX_O_RDWR        0x00000002u

/* ELF32 constants for strict sram.bin validate_dynamic_splitload (0x10195508). */
#define ELF_ET_EXEC                    2u
#define ELF_PT_LOAD                    1u
#define ELF_PT_DYNAMIC                 2u
#define ELF_PF_X                       1u
#define ELF_PF_W                       2u
#define ELF_PF_R                       4u
#define ELF_SHT_NULL                   0u
#define ELF_SHF_WRITE                  0x1u
#define ELF_SHF_ALLOC                  0x2u
#define ELF_SHF_EXECINSTR              0x4u
#define ELF_DT_NULL                    0u
#define ELF_DT_NEEDED                  1u
#define ELF_DT_RELA                    7u
#define ELF_DT_RELASZ                  8u
#define ELF_DT_RELAENT                 9u
#define ELF_DT_INIT                    12u
#define ELF_DT_FINI                    13u
#define ELF_DT_TEXTREL                 22u
#define ELF_DT_FLAGS                   30u
#define ELF_DF_TEXTREL                 0x4u
#define ELF_DT_XTENSA_GOT_LOC_OFF      0x70000000u
#define ELF_DT_XTENSA_GOT_LOC_SZ       0x70000001u
#define ELF_XTENSA_ENTRY_OPCODE        0x36u

struct sha256_local_ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
};

static uint32_t v_rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void v_sha256_block(struct sha256_local_ctx *c, const uint8_t d[64])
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
    uint32_t w[64];
    uint32_t a = c->state[0], b = c->state[1], cc = c->state[2], d0 = c->state[3];
    uint32_t e = c->state[4], f = c->state[5], g = c->state[6], h = c->state[7];
    for (size_t i = 0u; i < 16u; i++) {
        w[i] = ((uint32_t)d[i * 4u] << 24) | ((uint32_t)d[i * 4u + 1u] << 16) |
               ((uint32_t)d[i * 4u + 2u] << 8) | (uint32_t)d[i * 4u + 3u];
    }
    for (size_t i = 16u; i < 64u; i++) {
        uint32_t s0 = v_rotr32(w[i - 15u], 7u) ^ v_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = v_rotr32(w[i - 2u], 17u) ^ v_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    for (size_t i = 0u; i < 64u; i++) {
        uint32_t S1 = v_rotr32(e, 6u) ^ v_rotr32(e, 11u) ^ v_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = v_rotr32(a, 2u) ^ v_rotr32(a, 13u) ^ v_rotr32(a, 22u);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d0 + t1; d0 = cc; cc = b; b = a; a = t1 + t2;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d0;
    c->state[4] += e; c->state[5] += f; c->state[6] += g; c->state[7] += h;
}

static void v_sha256_hex(const uint8_t *data, size_t len, char out_hex[65])
{
    static const char kHex[] = "0123456789abcdef";
    struct sha256_local_ctx c;
    uint8_t digest[32];
    size_t pos = 0u;
    size_t rem;

    c.state[0] = 0x6a09e667u; c.state[1] = 0xbb67ae85u;
    c.state[2] = 0x3c6ef372u; c.state[3] = 0xa54ff53au;
    c.state[4] = 0x510e527fu; c.state[5] = 0x9b05688cu;
    c.state[6] = 0x1f83d9abu; c.state[7] = 0x5be0cd19u;
    c.bitcount = (uint64_t)len * 8u;
    while (len - pos >= 64u) {
        v_sha256_block(&c, data + pos);
        pos += 64u;
    }
    rem = len - pos;
    memset(c.buf, 0, sizeof(c.buf));
    if (rem > 0u) memcpy(c.buf, data + pos, rem);
    c.buf[rem] = 0x80u;
    if (rem >= 56u) {
        v_sha256_block(&c, c.buf);
        memset(c.buf, 0, sizeof(c.buf));
    }
    for (int i = 0; i < 8; i++) {
        c.buf[56 + i] = (uint8_t)((c.bitcount >> (56 - i * 8)) & 0xffu);
    }
    v_sha256_block(&c, c.buf);
    for (int i = 0; i < 8; i++) {
        digest[i * 4 + 0] = (uint8_t)((c.state[i] >> 24) & 0xffu);
        digest[i * 4 + 1] = (uint8_t)((c.state[i] >> 16) & 0xffu);
        digest[i * 4 + 2] = (uint8_t)((c.state[i] >> 8) & 0xffu);
        digest[i * 4 + 3] = (uint8_t)(c.state[i] & 0xffu);
    }
    for (size_t i = 0u; i < 32u; i++) {
        out_hex[i * 2u + 0u] = kHex[(digest[i] >> 4) & 0x0fu];
        out_hex[i * 2u + 1u] = kHex[digest[i] & 0x0fu];
    }
    out_hex[64] = '\0';
}

static uint16_t rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static bool is_pow2_u64(uint64_t v)
{
    return v != 0u && (v & (v - 1u)) == 0u;
}

static uint64_t align_up_u64(uint64_t v, uint64_t a)
{
    uint64_t rem;
    if (a <= 1u) return v;
    rem = v & (a - 1u);
    if (rem == 0u) return v;
    if (v > UINT64_MAX - (a - rem)) return UINT64_MAX;
    return v + (a - rem);
}

static bool u64_ranges_overlap(uint64_t a0, uint64_t a1_incl, uint64_t b0, uint64_t b1_incl)
{
    return a0 <= b1_incl && b0 <= a1_incl;
}

struct pil_dmabuf_map {
    bool     fd_owned;
    bool     cpu_mapped;
    bool     vdsp_mapped;
    int32_t  fd;
    uint32_t aligned_size;
    uint32_t iova;
    void    *cpu_addr;
};

struct pil_plugin_slot {
    bool                  in_use;
    bool                  quarantined;
    uint32_t              handle;
    uint32_t              func_id;
    uint32_t              pil_buf_bytes;
    char                  entry_name[64];
    struct pil_dmabuf_map pil_map;
};

struct pil_allow_entry {
    bool in_use;
    char rel_name[128];
    char sha256_hex[65];
};

struct dijun_vdsp_pil_ctx {
    pthread_mutex_t           lock;
    char                      dev_path[256];
    char                      heap_path[256];
    char                      plugin_root_dir[256];
    struct dijun_npu_ocm_pool *ocm_pool;
    struct dijun_vdsp_pil_ops ops;
    uint32_t                  default_timeout_ms;
    bool                      require_sha256_allowlist;
    int                       xvp_fd;
    enum dijun_vdsp_pil_state state;
    uint32_t                  next_msg_id;
    uint32_t                  active_maps;
    uint32_t                  active_ocm_leases;
    uint64_t                  handshake_calls;
    uint64_t                  load_calls;
    uint64_t                  exec_calls;
    uint64_t                  unload_calls;
    uint64_t                  auto_unloads_on_err;
    uint64_t                  siblings_retired_on_close;
    uint64_t                  cancel_calls;
    uint64_t                  timeouts;
    uint64_t                  path_rejects;
    uint64_t                  elf_rejects;
    uint64_t                  sha256_rejects;
    uint64_t                  iova_rejects;
    struct pil_plugin_slot    slots[DIJUN_VDSP_PIL_MAX_PLUGINS];
    struct pil_allow_entry    allowlist[DIJUN_VDSP_ALLOWLIST_MAX];
};

static int posix_vdsp_open(void *ctx, const char *path, int flags)
{
    int fd;
    (void)ctx;
    fd = open(path, flags);
    return (fd >= 0) ? fd : -errno;
}

static int posix_vdsp_close(void *ctx, int fd)
{
    (void)ctx;
    if (fd < 0) return 0;
    return (close(fd) == 0) ? 0 : -errno;
}

static int posix_vdsp_ioctl(void *ctx, int fd, uint32_t req, void *arg)
{
    (void)ctx;
    if (fd < 0) return -EBADF;
    return (ioctl(fd, (unsigned long)req, arg) == 0) ? 0 : -errno;
}

static int posix_vdsp_mmap(void *ctx, int fd, size_t len, void **out_addr)
{
    void *p;
    (void)ctx;
    if (!out_addr || fd < 0 || len == 0u) return -EINVAL;
    p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return -errno;
    *out_addr = p;
    return 0;
}

static int posix_vdsp_munmap(void *ctx, void *addr, size_t len)
{
    (void)ctx;
    if (!addr || len == 0u) return 0;
    return (munmap(addr, len) == 0) ? 0 : -errno;
}

bool dijun_vdsp_pil_iova_safe(uint32_t addr, uint32_t size)
{
    uint64_t end_incl;
    if (size == 0u) return false;
    if ((uint64_t)addr + (uint64_t)size > UINT64_C(0x100000000)) return false;
    end_incl = (uint64_t)addr + (uint64_t)size - 1u;
    if (addr <= 0x00000FFFu) return false;
    if (u64_ranges_overlap((uint64_t)addr, end_incl, 0x10000000u, 0x102FFFFFu)) return false;
    if (u64_ranges_overlap((uint64_t)addr, end_incl, 0x50000000u, 0x50FFFFFFu)) return false;
    if (u64_ranges_overlap((uint64_t)addr, end_incl, 0x80000000u, 0x80000FFFu)) return false;
    if (end_incl >= 0xD0000000u) return false;
    return true;
}

int dijun_vdsp_pil_guarded_size(size_t logical_bytes, uint32_t *out_aligned)
{
    size_t with_guard;
    size_t aligned;
    if (!out_aligned) return -EINVAL;
    *out_aligned = 0u;
    if (logical_bytes > DIJUN_VDSP_MAX_DATA_BYTES) return -ERANGE;
    if (logical_bytes > SIZE_MAX - DIJUN_VDSP_PREFETCH_GUARD_BYTES) return -EOVERFLOW;
    with_guard = logical_bytes + DIJUN_VDSP_PREFETCH_GUARD_BYTES;
    if (with_guard > SIZE_MAX - (DIJUN_VDSP_PAGE_SIZE - 1u)) return -EOVERFLOW;
    aligned = (with_guard + (DIJUN_VDSP_PAGE_SIZE - 1u)) & ~(size_t)(DIJUN_VDSP_PAGE_SIZE - 1u);
    if (aligned == 0u || aligned > (size_t)UINT32_MAX || aligned > (size_t)DIJUN_VDSP_HARD_POOL_MAX) {
        return -ERANGE;
    }
    *out_aligned = (uint32_t)aligned;
    return 0;
}

/*
 * P0-1 & P0-2: Strict 1:1 mirror of sram.bin validate_dynamic_splitload (0x10195508)
 * and vdsp-xrp/src/xring_vdsp_plugin.c:xring_vdsp_elf_check_sram_xtlib_compat().
 * Never skips p_vaddr == 0 during IOVA/MMIO/wrap validation.
 */
int dijun_vdsp_pil_check_xtlib(const uint8_t *buf,
                               size_t len,
                               struct dijun_vdsp_xtlib_info *out_info)
{
    struct dijun_vdsp_xtlib_info info;
    uint16_t e_type, e_machine, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum;
    uint32_t e_entry, e_phoff, e_shoff;
    uint32_t ph_type[4], ph_off[4], ph_vaddr[4], ph_filesz[4], ph_memsz[4], ph_flags[4], ph_align[4];
    uint32_t max_align = 1u;
    bool has_init = false, has_fini = false, has_rela = false, has_relasz = false;
    bool has_relaent = false, has_got_off = false, has_got_sz = false;
    bool found_dt_null = false;
    uint32_t dt_init = 0u, dt_fini = 0u, dt_rela = 0u, dt_relasz = 0u, dt_relaent = 0u;
    uint32_t dt_got_off = 0u, dt_got_sz = 0u;
    uint64_t worst_code, worst_data, half_need, total_need;

    memset(&info, 0, sizeof(info));
    if (out_info) *out_info = info;

    if (!buf || len < 52u || len > DIJUN_VDSP_MAX_PLUGIN_BYTES) {
        return -EINVAL;
    }
    if (buf[0] != 0x7fu || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'F') {
        return -ENOEXEC;
    }
    if (buf[4] != 1u || buf[5] != 1u || buf[6] != 1u) {
        return -ENOEXEC;
    }
    e_type      = rd_le16(buf + 16u);
    e_machine   = rd_le16(buf + 18u);
    e_entry     = rd_le32(buf + 24u);
    e_phoff     = rd_le32(buf + 28u);
    e_shoff     = rd_le32(buf + 32u);
    e_ehsize    = rd_le16(buf + 40u);
    e_phentsize = rd_le16(buf + 42u);
    e_phnum     = rd_le16(buf + 44u);
    e_shentsize = rd_le16(buf + 46u);
    e_shnum     = rd_le16(buf + 48u);

    if (rd_le32(buf + 20u) != 1u || e_ehsize != 52u || e_machine != DIJUN_VDSP_EM_XTENSA) {
        return -EPROTONOSUPPORT;
    }
    if (e_type != ELF_ET_EXEC) {
        return -EPROTO;
    }
    if (e_phentsize != 32u || e_phnum != 4u || e_phoff < 52u ||
        (uint64_t)e_phoff > (uint64_t)len ||
        (uint64_t)e_phnum * 32u > (uint64_t)len - (uint64_t)e_phoff) {
        return -EPROTO;
    }

    for (uint32_t i = 0u; i < 4u; i++) {
        const uint8_t *ph = buf + (size_t)e_phoff + (size_t)i * 32u;
        ph_type[i]   = rd_le32(ph + 0u);
        ph_off[i]    = rd_le32(ph + 4u);
        ph_vaddr[i]  = rd_le32(ph + 8u);
        ph_filesz[i] = rd_le32(ph + 16u);
        ph_memsz[i]  = rd_le32(ph + 20u);
        ph_flags[i]  = rd_le32(ph + 24u);
        ph_align[i]  = rd_le32(ph + 28u);
        if ((uint64_t)ph_off[i] > (uint64_t)len ||
            (uint64_t)ph_filesz[i] > (uint64_t)len - (uint64_t)ph_off[i] ||
            ph_filesz[i] > ph_memsz[i]) {
            return -EBADMSG;
        }
        if (ph_memsz[i] > DIJUN_VDSP_MAX_PLUGIN_BYTES) {
            return -ERANGE;
        }
        if (ph_align[i] != 0u &&
            (!is_pow2_u64((uint64_t)ph_align[i]) ||
             ((ph_vaddr[i] & (ph_align[i] - 1u)) != (ph_off[i] & (ph_align[i] - 1u))))) {
            return -EBADMSG;
        }
    }

    /* Sequential 4-PHDR contract enforced by sram.bin validate_dynamic_splitload. */
    if (ph_type[0] != ELF_PT_LOAD || (ph_flags[0] & 7u) != (ELF_PF_R | ELF_PF_X) ||
        ph_filesz[0] == 0u || ph_filesz[0] != ph_memsz[0]) {
        return -EPROTO;
    }
    if (ph_type[1] != ELF_PT_LOAD || (ph_flags[1] & 7u) != (ELF_PF_R | ELF_PF_W | ELF_PF_X) ||
        ph_memsz[1] == 0u) {
        return -EPROTO;
    }
    if (ph_type[2] != ELF_PT_LOAD || (ph_flags[2] & 7u) != (ELF_PF_W | ELF_PF_X) ||
        ph_filesz[2] == 0u || ph_filesz[2] != ph_memsz[2]) {
        return -EPROTO;
    }
    if (ph_type[3] != ELF_PT_DYNAMIC || (ph_flags[3] & 7u) != (ELF_PF_R | ELF_PF_W) ||
        ph_filesz[3] < 8u || (ph_filesz[3] % 8u) != 0u) {
        return -EPROTO;
    }

    /* P0-2: Check ALL loadable & dynamic segments unconditionally (NEVER skip p_vaddr == 0). */
    for (uint32_t i = 0u; i < 4u; i++) {
        if ((uint64_t)ph_vaddr[i] + (uint64_t)ph_memsz[i] > UINT64_C(0x100000000)) {
            return -EOVERFLOW;
        }
        if (!dijun_vdsp_pil_iova_safe(ph_vaddr[i], ph_memsz[i])) {
            return -EFAULT;
        }
    }

    if (e_entry < ph_vaddr[0] ||
        (uint64_t)e_entry - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0]) {
        return -EPROTO;
    }
    if (buf[(size_t)ph_off[0] + (size_t)(e_entry - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE) {
        return -EPROTO;
    }
    if ((uint64_t)ph_vaddr[3] < (uint64_t)ph_vaddr[2] ||
        (uint64_t)ph_vaddr[3] + (uint64_t)ph_filesz[3] > (uint64_t)ph_vaddr[2] + (uint64_t)ph_filesz[2] ||
        (uint64_t)ph_off[3] < (uint64_t)ph_off[2] ||
        (uint64_t)ph_off[3] + (uint64_t)ph_filesz[3] > (uint64_t)ph_off[2] + (uint64_t)ph_filesz[2]) {
        return -EPROTO;
    }

    if (e_shnum == 0xFFFFu) return -ENOTSUP;
    if (e_shnum == 0u && e_shoff != 0u) return -EBADMSG;
    if (e_shnum > 0u) {
        if (e_shentsize != 40u || e_shoff < 52u ||
            (uint64_t)e_shoff > (uint64_t)len ||
            (uint64_t)e_shnum * 40u > (uint64_t)len - (uint64_t)e_shoff) {
            return -EBADMSG;
        }
        for (uint32_t i = 0u; i < (uint32_t)e_shnum; i++) {
            const uint8_t *sh = buf + (size_t)e_shoff + (size_t)i * 40u;
            uint32_t sh_type  = rd_le32(sh + 4u);
            uint32_t sh_flags = rd_le32(sh + 8u);
            uint32_t sh_size  = rd_le32(sh + 20u);
            uint32_t sh_align = rd_le32(sh + 32u);
            if ((sh_flags & ELF_SHF_ALLOC) != 0u &&
                (sh_flags & (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) ==
                    (ELF_SHF_WRITE | ELF_SHF_EXECINSTR)) {
                return -EPERM;
            }
            if (sh_type != ELF_SHT_NULL && sh_size != 0u && sh_align > max_align) {
                if (!is_pow2_u64((uint64_t)sh_align) || sh_align > 0x10000u) {
                    return -EBADMSG;
                }
                max_align = sh_align;
            }
        }
    }

    for (uint64_t off = 0u; off + 8u <= (uint64_t)ph_filesz[3]; off += 8u) {
        uint32_t tag = rd_le32(buf + (size_t)((uint64_t)ph_off[3] + off));
        uint32_t val = rd_le32(buf + (size_t)((uint64_t)ph_off[3] + off + 4u));
        if (tag == ELF_DT_NULL) {
            found_dt_null = true;
            break;
        }
        if (tag == ELF_DT_TEXTREL || (tag == ELF_DT_FLAGS && (val & ELF_DF_TEXTREL) != 0u) ||
            tag == ELF_DT_NEEDED) {
            return -EPERM;
        }
        switch (tag) {
        case ELF_DT_INIT:               if (has_init)    return -EBADMSG; has_init = true;    dt_init = val;    break;
        case ELF_DT_FINI:               if (has_fini)    return -EBADMSG; has_fini = true;    dt_fini = val;    break;
        case ELF_DT_RELA:               if (has_rela)    return -EBADMSG; has_rela = true;    dt_rela = val;    break;
        case ELF_DT_RELASZ:             if (has_relasz)  return -EBADMSG; has_relasz = true;  dt_relasz = val;  break;
        case ELF_DT_RELAENT:            if (has_relaent) return -EBADMSG; has_relaent = true; dt_relaent = val; break;
        case ELF_DT_XTENSA_GOT_LOC_OFF: if (has_got_off) return -EBADMSG; has_got_off = true; dt_got_off = val; break;
        case ELF_DT_XTENSA_GOT_LOC_SZ:  if (has_got_sz)  return -EBADMSG; has_got_sz = true;  dt_got_sz = val;  break;
        default: break;
        }
    }
    if (!found_dt_null) return -EBADMSG;
    if (!has_init || !has_fini || !has_rela || !has_relasz ||
        !has_relaent || !has_got_off || !has_got_sz || dt_relaent != 12u) {
        return -EPROTO;
    }
    if (dt_init < ph_vaddr[0] ||
        (uint64_t)dt_init - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0] ||
        dt_fini < ph_vaddr[0] ||
        (uint64_t)dt_fini - (uint64_t)ph_vaddr[0] + 3u > (uint64_t)ph_filesz[0]) {
        return -EPROTO;
    }
    if (buf[(size_t)ph_off[0] + (size_t)(dt_init - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE ||
        buf[(size_t)ph_off[0] + (size_t)(dt_fini - ph_vaddr[0])] != ELF_XTENSA_ENTRY_OPCODE) {
        return -EPROTO;
    }
    if (dt_got_sz != 0u) {
        if ((dt_got_sz % 8u) != 0u || (dt_got_off & 3u) != 0u ||
            (uint64_t)dt_got_off < (uint64_t)ph_vaddr[2] ||
            (uint64_t)dt_got_off - (uint64_t)ph_vaddr[2] > (uint64_t)ph_filesz[2] ||
            (uint64_t)dt_got_sz > (uint64_t)ph_filesz[2] - ((uint64_t)dt_got_off - (uint64_t)ph_vaddr[2])) {
            return -EPROTO;
        }
    }
    if ((dt_relasz % 12u) != 0u) return -EBADMSG;
    if (dt_relasz > 0u) {
        uint64_t rela_foff;
        if ((dt_rela & 3u) != 0u ||
            (uint64_t)dt_rela < (uint64_t)ph_vaddr[2] ||
            (uint64_t)dt_rela - (uint64_t)ph_vaddr[2] > (uint64_t)ph_filesz[2] ||
            (uint64_t)dt_relasz > (uint64_t)ph_filesz[2] - ((uint64_t)dt_rela - (uint64_t)ph_vaddr[2])) {
            return -EPROTO;
        }
        rela_foff = (uint64_t)ph_off[2] + ((uint64_t)dt_rela - (uint64_t)ph_vaddr[2]);
        if (rela_foff > (uint64_t)len || (uint64_t)dt_relasz > (uint64_t)len - rela_foff) {
            return -EBADMSG;
        }
    }

    /* Exact host 2x splitload buffer size required by sram.bin half_sz = size >> 1. */
    worst_code = align_up_u64((uint64_t)ph_memsz[0], (uint64_t)max_align);
    worst_data = align_up_u64((uint64_t)ph_memsz[1], (uint64_t)max_align);
    if (worst_code > (uint64_t)DIJUN_VDSP_HARD_POOL_MAX - (uint64_t)max_align ||
        worst_data > (uint64_t)DIJUN_VDSP_HARD_POOL_MAX - (uint64_t)max_align) {
        return -ERANGE;
    }
    worst_code += (uint64_t)max_align;
    worst_data += (uint64_t)max_align;
    half_need = (uint64_t)len;
    if (worst_code + worst_data > half_need) {
        half_need = worst_code + worst_data;
    }
    half_need = align_up_u64(half_need, 128u);
    {
        uint64_t max_half_guarded =
            ((uint64_t)(DIJUN_VDSP_HARD_POOL_MAX - DIJUN_VDSP_PREFETCH_GUARD_BYTES) / 2u) &
            ~UINT64_C(127);
        if (half_need == 0u || half_need > max_half_guarded) {
            return -ERANGE;
        }
    }
    total_need = half_need * 2u;

    info.compat_ok = true;
    info.max_sh_align = max_align;
    info.code_memsz = ph_memsz[0];
    info.data_memsz = ph_memsz[1];
    info.worst_code_bytes = (uint32_t)worst_code;
    info.worst_data_bytes = (uint32_t)worst_data;
    info.min_pil_buf_bytes = (uint32_t)total_need;
    info.entry_vaddr = e_entry;
    info.init_vaddr = dt_init;
    info.fini_vaddr = dt_fini;
    info.rela_count = dt_relasz / 12u;
    if (out_info) *out_info = info;
    return 0;
}

int dijun_vdsp_pil_validate_elf32(const uint8_t *buf, size_t len)
{
    return dijun_vdsp_pil_check_xtlib(buf, len, NULL);
}

static int validate_rel_plugin_path(const char *rel)
{
    size_t len;
    if (!rel || rel[0] == '\0') return -EINVAL;
    if (rel[0] == '/') return -EPERM;
    len = strlen(rel);
    if (len >= 128u) return -ENAMETOOLONG;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)rel[i];
        if (c < 0x20u || c == 0x7fu || c == '\\') return -EINVAL;
        if (c == '/' && i + 1u < len && rel[i + 1u] == '/') return -EINVAL;
    }
    {
        const char *p = rel;
        for (;;) {
            const char *slash = strchr(p, '/');
            size_t clen = slash ? (size_t)(slash - p) : strlen(p);
            if (clen == 0u) return -EINVAL;
            if ((clen == 1u && p[0] == '.') ||
                (clen == 2u && p[0] == '.' && p[1] == '.')) {
                return -EPERM;
            }
            if (!slash) break;
            p = slash + 1;
        }
    }
    return 0;
}

static int validate_entry_name(const char *name)
{
    size_t len;
    if (!name || name[0] == '\0') return -EINVAL;
    len = strlen(name);
    if (len >= 64u) return -ENAMETOOLONG;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        bool ok = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-');
        if (!ok) return -EINVAL;
    }
    return 0;
}

static int read_allowlisted_plugin_file(const char *root_dir,
                                        const char *rel_path,
                                        uint8_t **out_buf,
                                        size_t *out_len)
{
    int dirfd;
    const char *p;
    struct stat st;
    uint8_t *buf;
    size_t got = 0u;
    int ffd = -1;
    int rc;

    *out_buf = NULL;
    *out_len = 0u;
    rc = validate_rel_plugin_path(rel_path);
    if (rc != 0) return rc;

    dirfd = open(root_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) return -errno;

    p = rel_path;
    for (;;) {
        const char *slash = strchr(p, '/');
        char comp[128];
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0u || clen >= sizeof(comp)) {
            close(dirfd);
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        if (slash) {
            int next = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int e = errno;
            close(dirfd);
            if (next < 0) return -e;
            dirfd = next;
            p = slash + 1;
        } else {
            ffd = openat(dirfd, comp, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            int e = errno;
            close(dirfd);
            if (ffd < 0) return -e;
            break;
        }
    }

    if (fstat(ffd, &st) != 0) {
        rc = -errno;
        close(ffd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(ffd);
        return -EINVAL;
    }
    if ((st.st_mode & 0002u) != 0u) {
        close(ffd);
        return -EPERM;
    }
    if (st.st_size < 52 || (uint64_t)st.st_size > DIJUN_VDSP_MAX_PLUGIN_BYTES) {
        close(ffd);
        return -ERANGE;
    }

    buf = (uint8_t *)malloc((size_t)st.st_size);
    if (!buf) {
        close(ffd);
        return -ENOMEM;
    }
    while (got < (size_t)st.st_size) {
        ssize_t n = pread(ffd, buf + got, (size_t)st.st_size - got, (off_t)got);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            free(buf);
            close(ffd);
            return rc;
        }
        if (n == 0) {
            free(buf);
            close(ffd);
            return -EIO;
        }
        got += (size_t)n;
    }
    close(ffd);
    *out_buf = buf;
    *out_len = got;
    return 0;
}

static int ensure_xvp_open_locked(struct dijun_vdsp_pil_ctx *ctx)
{
    if (ctx->xvp_fd >= 0) return 0;
    int fd = ctx->ops.open_fn(ctx->ops.ctx, ctx->dev_path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return fd;
    ctx->xvp_fd = fd;
    return 0;
}

static uint32_t next_msg_id_locked(struct dijun_vdsp_pil_ctx *ctx)
{
    uint32_t id = ++ctx->next_msg_id;
    if (id == 0u) id = ++ctx->next_msg_id;
    return id;
}

static uint32_t count_active_plugins_locked(const struct dijun_vdsp_pil_ctx *ctx)
{
    uint32_t n = 0u;
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        if (ctx->slots[i].in_use) n++;
    }
    return n;
}

static void refresh_state_locked(struct dijun_vdsp_pil_ctx *ctx)
{
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        if (ctx->slots[i].in_use && ctx->slots[i].quarantined) {
            ctx->state = DIJUN_VDSP_STATE_QUARANTINED;
            return;
        }
    }
    if (count_active_plugins_locked(ctx) > 0u) {
        ctx->state = DIJUN_VDSP_STATE_LOADED;
    } else if (ctx->xvp_fd >= 0) {
        ctx->state = DIJUN_VDSP_STATE_HANDSHAKED;
    } else {
        ctx->state = DIJUN_VDSP_STATE_IDLE;
    }
}

static void maybe_close_idle_xvp_locked(struct dijun_vdsp_pil_ctx *ctx)
{
    if (count_active_plugins_locked(ctx) == 0u && ctx->active_maps == 0u && ctx->xvp_fd >= 0) {
        (void)ctx->ops.close_fn(ctx->ops.ctx, ctx->xvp_fd);
        ctx->xvp_fd = -1;
    }
    refresh_state_locked(ctx);
}

static void release_map_after_xvp_close_locked(struct dijun_vdsp_pil_ctx *ctx,
                                               struct pil_dmabuf_map *m)
{
    if (m->cpu_mapped && m->cpu_addr && ctx->ops.munmap_fn) {
        (void)ctx->ops.munmap_fn(ctx->ops.ctx, m->cpu_addr, m->aligned_size);
        m->cpu_addr = NULL;
        m->cpu_mapped = false;
    }
    if (m->vdsp_mapped) {
        m->vdsp_mapped = false;
        if (ctx->active_maps > 0u) ctx->active_maps--;
    }
    if (m->fd_owned && m->fd >= 0) {
        (void)ctx->ops.close_fn(ctx->ops.ctx, m->fd);
        m->fd = -1;
        m->fd_owned = false;
    }
}

/*
 * P0-4: Whenever ctx->xvp_fd must be closed to trigger kernel queue_release()
 * for SMMU safety, ALL sibling plugin slots sharing that xvp_fd become dead in
 * firmware and MUST be atomically retired with cpu_addr/dmabuf_fd/active_maps
 * reclaimed so zero orphan slots or leaked counters remain.
 */
static void force_close_xvp_and_retire_all_slots_locked(struct dijun_vdsp_pil_ctx *ctx,
                                                        const struct pil_plugin_slot *primary)
{
    if (ctx->xvp_fd >= 0 && ctx->ops.close_fn) {
        (void)ctx->ops.close_fn(ctx->ops.ctx, ctx->xvp_fd);
        ctx->xvp_fd = -1;
    }
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        struct pil_plugin_slot *s = &ctx->slots[i];
        if (!s->in_use) continue;
        if (primary && s != primary) {
            ctx->siblings_retired_on_close++;
        }
        release_map_after_xvp_close_locked(ctx, &s->pil_map);
        memset(s, 0, sizeof(*s));
        s->pil_map.fd = -1;
    }
    refresh_state_locked(ctx);
}

/*
 * P0-1: Allocates a DMA-BUF sized for at least max(logical_alloc_bytes, fill_len)
 * plus 256B prefetch tail guard, maps it into VDSP SMMU, and executes strict
 * DMA_BUF_SYNC_START|WRITE -> memcpy/memset -> DMA_BUF_SYNC_END|WRITE with
 * return-code validation.
 */
static int alloc_and_map_buf_locked(struct dijun_vdsp_pil_ctx *ctx,
                                    size_t logical_alloc_bytes,
                                    const uint8_t *opt_fill,
                                    size_t fill_len,
                                    struct pil_dmabuf_map *out_map)
{
    struct dijun_vdsp_dma_heap_alloc ha;
    struct dijun_vdsp_memmap_info mi;
    uint32_t aligned = 0u;
    int heap_fd;
    int rc;

    memset(out_map, 0, sizeof(*out_map));
    out_map->fd = -1;

    if (fill_len > logical_alloc_bytes) return -EINVAL;

    rc = dijun_vdsp_pil_guarded_size(logical_alloc_bytes, &aligned);
    if (rc != 0) return rc;

    heap_fd = ctx->ops.open_fn(ctx->ops.ctx, ctx->heap_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (heap_fd < 0) return heap_fd;

    memset(&ha, 0, sizeof(ha));
    ha.len = (uint64_t)aligned;
    ha.fd_flags = DIJUN_VDSP_LINUX_O_RDWR | DIJUN_VDSP_LINUX_O_CLOEXEC;
    rc = ctx->ops.ioctl_fn(ctx->ops.ctx, heap_fd, DIJUN_VDSP_DMA_HEAP_IOC_ALLOC, &ha);
    (void)ctx->ops.close_fn(ctx->ops.ctx, heap_fd);
    if (rc != 0) return rc;

    out_map->fd = (int32_t)ha.fd;
    out_map->fd_owned = true;
    out_map->aligned_size = aligned;

    memset(&mi, 0, sizeof(mi));
    mi.fd = out_map->fd;
    mi.size = (int32_t)aligned;
    mi.type = DIJUN_VDSP_MEM_TYPE_GENERIC;
    mi.flag = 1u;
    mi.prot = 0x7;
    rc = ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_MAP, &mi);
    if (rc != 0) {
        (void)ctx->ops.close_fn(ctx->ops.ctx, out_map->fd);
        out_map->fd = -1;
        out_map->fd_owned = false;
        return rc;
    }
    out_map->vdsp_mapped = true;
    out_map->iova = mi.da;
    ctx->active_maps++;

    if (!dijun_vdsp_pil_iova_safe(mi.da, aligned)) {
        struct dijun_vdsp_memmap_info umi;
        ctx->iova_rejects++;
        memset(&umi, 0, sizeof(umi));
        umi.fd = out_map->fd;
        umi.size = (int32_t)aligned;
        umi.type = DIJUN_VDSP_MEM_TYPE_GENERIC;
        (void)ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_UNMAP, &umi);
        out_map->vdsp_mapped = false;
        if (ctx->active_maps > 0u) ctx->active_maps--;
        (void)ctx->ops.close_fn(ctx->ops.ctx, out_map->fd);
        out_map->fd = -1;
        out_map->fd_owned = false;
        return -EFAULT;
    }

    if (ctx->ops.mmap_fn) {
        void *addr = NULL;
        uint64_t sf;
        rc = ctx->ops.mmap_fn(ctx->ops.ctx, out_map->fd, aligned, &addr);
        if (rc != 0 || !addr) {
            rc = (rc != 0) ? rc : -ENOMEM;
            goto fail_unmap;
        }
        out_map->cpu_addr = addr;
        out_map->cpu_mapped = true;

        /* P0-1: Strict cache coherency order: SYNC_START -> write -> SYNC_END. */
        sf = DIJUN_VDSP_DMA_BUF_SYNC_START | DIJUN_VDSP_DMA_BUF_SYNC_WRITE;
        rc = ctx->ops.ioctl_fn(ctx->ops.ctx, out_map->fd, DIJUN_VDSP_DMA_BUF_IOC_SYNC, &sf);
        if (rc != 0) goto fail_unmap;

        if (opt_fill && fill_len > 0u) {
            memcpy(addr, opt_fill, fill_len);
        }
        if ((size_t)aligned > fill_len) {
            memset((uint8_t *)addr + fill_len, 0, (size_t)aligned - fill_len);
        }

        sf = DIJUN_VDSP_DMA_BUF_SYNC_END | DIJUN_VDSP_DMA_BUF_SYNC_WRITE;
        rc = ctx->ops.ioctl_fn(ctx->ops.ctx, out_map->fd, DIJUN_VDSP_DMA_BUF_IOC_SYNC, &sf);
        if (rc != 0) goto fail_unmap;
    }
    return 0;

fail_unmap:
    if (out_map->cpu_mapped && out_map->cpu_addr && ctx->ops.munmap_fn) {
        (void)ctx->ops.munmap_fn(ctx->ops.ctx, out_map->cpu_addr, aligned);
        out_map->cpu_addr = NULL;
        out_map->cpu_mapped = false;
    }
    {
        struct dijun_vdsp_memmap_info umi;
        memset(&umi, 0, sizeof(umi));
        umi.fd = out_map->fd;
        umi.size = (int32_t)aligned;
        umi.type = DIJUN_VDSP_MEM_TYPE_GENERIC;
        (void)ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_UNMAP, &umi);
    }
    out_map->vdsp_mapped = false;
    if (ctx->active_maps > 0u) ctx->active_maps--;
    (void)ctx->ops.close_fn(ctx->ops.ctx, out_map->fd);
    out_map->fd = -1;
    out_map->fd_owned = false;
    return rc;
}

static int release_buf_locked(struct dijun_vdsp_pil_ctx *ctx, struct pil_dmabuf_map *m)
{
    int rc = 0;
    if (m->cpu_mapped && m->cpu_addr && ctx->ops.munmap_fn) {
        int mrc = ctx->ops.munmap_fn(ctx->ops.ctx, m->cpu_addr, m->aligned_size);
        if (mrc != 0 && rc == 0) rc = mrc;
        m->cpu_addr = NULL;
        m->cpu_mapped = false;
    }
    if (m->vdsp_mapped && ctx->xvp_fd >= 0) {
        struct dijun_vdsp_memmap_info umi;
        memset(&umi, 0, sizeof(umi));
        umi.fd = m->fd;
        umi.size = (int32_t)m->aligned_size;
        umi.type = DIJUN_VDSP_MEM_TYPE_GENERIC;
        int urc = ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_UNMAP, &umi);
        if (urc != 0) {
            return (rc != 0) ? rc : urc;
        }
        m->vdsp_mapped = false;
        if (ctx->active_maps > 0u) ctx->active_maps--;
    } else if (m->vdsp_mapped) {
        return -EBUSY;
    }
    if (m->fd_owned && m->fd >= 0) {
        int crc = ctx->ops.close_fn(ctx->ops.ctx, m->fd);
        if (crc != 0 && rc == 0) rc = crc;
        m->fd = -1;
        m->fd_owned = false;
    }
    return rc;
}

static int send_task_and_wait_locked(struct dijun_vdsp_pil_ctx *ctx,
                                     struct dijun_vdsp_task_info *task,
                                     bool *out_enqueued,
                                     bool *out_timed_out,
                                     bool *out_cancel_confirmed,
                                     bool *out_cancel_busy)
{
    int rc;
    if (out_enqueued) *out_enqueued = false;
    if (out_timed_out) *out_timed_out = false;
    if (out_cancel_confirmed) *out_cancel_confirmed = false;
    if (out_cancel_busy) *out_cancel_busy = false;

    task->msg_id = next_msg_id_locked(ctx);
    rc = ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_ENQUEUE, task);
    if (rc != 0) return rc;
    if (out_enqueued) *out_enqueued = true;
    if (task->msg_id == 0u) return -EPROTO;

    rc = ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_WAIT, task);
    if (rc == 0) {
        return 0;
    }

    if (rc == -ETIMEDOUT && out_timed_out) {
        *out_timed_out = true;
        ctx->timeouts++;
    }
    {
        struct dijun_vdsp_task_cancel c;
        int crc;
        memset(&c, 0, sizeof(c));
        c.msg_id = task->msg_id;
        c.priority = task->priority;
        ctx->cancel_calls++;
        crc = ctx->ops.ioctl_fn(ctx->ops.ctx, ctx->xvp_fd, DIJUN_VDSP_IOC_CANCEL, &c);
        if (crc == 0 && c.status == 0u) {
            if (out_cancel_confirmed) *out_cancel_confirmed = true;
        } else if (crc == -EBUSY || c.status == 1u) {
            if (out_cancel_busy) *out_cancel_busy = true;
        }
    }
    return rc;
}

static int unload_slot_locked(struct dijun_vdsp_pil_ctx *ctx,
                              struct pil_plugin_slot *sl,
                              uint32_t priority,
                              uint32_t timeout_ms,
                              bool force_close_on_err)
{
    struct dijun_vdsp_task_info task;
    bool enqueued = false;
    bool timed_out = false;
    bool cancel_confirmed = false;
    bool cancel_busy = false;
    bool unload_ok = false;
    int rc = 0;

    if (!sl->in_use) return -ENOENT;
    ctx->state = DIJUN_VDSP_STATE_UNLOADING;

    if (!sl->quarantined && ctx->xvp_fd >= 0 && sl->func_id >= DIJUN_VDSP_PIL_CUSTOM_ID_BASE) {
        memset(&task, 0, sizeof(task));
        task.priority = priority;
        task.wait_time_ms = timeout_ms;
        task.cmds.cmd_type = DIJUN_VDSP_CMD_PIL_UNLOAD;
        task.cmds.cmd_num = 1u;
        /* P0-1: Real sram.bin 0x51 unload takes buffer_num == 0 and func_id in in_data[0..3]. */
        task.cmds.dsp_cmds[0].buffer_num = 0u;
        wr_le32(task.cmds.dsp_cmds[0].in_data, sl->func_id);
        task.cmds.dsp_cmds[0].in_data_size = 4u;

        rc = send_task_and_wait_locked(ctx, &task, &enqueued, &timed_out,
                                       &cancel_confirmed, &cancel_busy);
        if (rc == 0) {
            if (task.cmds.cmd_type == DIJUN_VDSP_CMD_PIL_UNLOAD &&
                task.cmds.dsp_cmds[0].status == 0u) {
                unload_ok = true;
                ctx->unload_calls++;
            } else {
                /* P0-3: Firmware rejected 0x51 unload; NEVER report 0 or unmap live PIL. */
                rc = (task.cmds.dsp_cmds[0].status != 0u) ? -EIO : -EPROTO;
                sl->quarantined = true;
            }
        } else {
            sl->quarantined = true;
        }
    } else if (sl->quarantined || ctx->xvp_fd < 0) {
        rc = -EBUSY;
    }

    /* P0-3 & P0-4: If 0x51 did not succeed cleanly, NEVER unmap pil_map while PIL is live. */
    if (!unload_ok || sl->quarantined || cancel_busy) {
        if (force_close_on_err && ctx->xvp_fd >= 0) {
            force_close_xvp_and_retire_all_slots_locked(ctx, sl);
        } else {
            refresh_state_locked(ctx);
        }
        return (rc != 0) ? rc : -EIO;
    }

    {
        int rrc = release_buf_locked(ctx, &sl->pil_map);
        if (rrc == 0) {
            memset(sl, 0, sizeof(*sl));
            sl->pil_map.fd = -1;
        } else {
            sl->quarantined = true;
            rc = rrc;
        }
    }
    maybe_close_idle_xvp_locked(ctx);
    return rc;
}

int dijun_vdsp_pil_create(const struct dijun_vdsp_pil_cfg *cfg,
                          struct dijun_vdsp_pil_ctx **out_ctx)
{
    struct dijun_vdsp_pil_ctx *ctx;
    const char *dp = (cfg && cfg->dev_path && cfg->dev_path[0]) ? cfg->dev_path : DIJUN_VDSP_DEV_PATH;
    const char *hp = (cfg && cfg->heap_path && cfg->heap_path[0]) ? cfg->heap_path : DIJUN_VDSP_DMA_HEAP_PATH;
    const char *pr = (cfg && cfg->plugin_root_dir && cfg->plugin_root_dir[0])
                         ? cfg->plugin_root_dir : DIJUN_VDSP_DEFAULT_PLUGIN_DIR;
    int rc;

    if (!out_ctx) return -EINVAL;
    *out_ctx = NULL;
    if (strlen(dp) >= 256u || strlen(hp) >= 256u || strlen(pr) >= 256u) {
        return -ENAMETOOLONG;
    }

    ctx = (struct dijun_vdsp_pil_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) return -ENOMEM;

    rc = pthread_mutex_init(&ctx->lock, NULL);
    if (rc != 0) {
        free(ctx);
        return -rc;
    }
    memcpy(ctx->dev_path, dp, strlen(dp) + 1u);
    memcpy(ctx->heap_path, hp, strlen(hp) + 1u);
    memcpy(ctx->plugin_root_dir, pr, strlen(pr) + 1u);
    ctx->ocm_pool = cfg ? cfg->ocm_pool : NULL;
    ctx->default_timeout_ms = (cfg && cfg->default_timeout_ms > 0u)
                                  ? cfg->default_timeout_ms : DIJUN_VDSP_DEFAULT_TIMEOUT_MS;
    ctx->require_sha256_allowlist = cfg ? cfg->require_sha256_allowlist : false;
    ctx->xvp_fd = -1;
    ctx->state = DIJUN_VDSP_STATE_IDLE;
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        ctx->slots[i].pil_map.fd = -1;
    }
    if (cfg && cfg->ops) {
        ctx->ops = *cfg->ops;
    } else {
        ctx->ops.open_fn = posix_vdsp_open;
        ctx->ops.close_fn = posix_vdsp_close;
        ctx->ops.ioctl_fn = posix_vdsp_ioctl;
        ctx->ops.mmap_fn = posix_vdsp_mmap;
        ctx->ops.munmap_fn = posix_vdsp_munmap;
    }

    *out_ctx = ctx;
    return 0;
}

void dijun_vdsp_pil_destroy(struct dijun_vdsp_pil_ctx *ctx)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->lock);
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        if (ctx->slots[i].in_use) {
            (void)unload_slot_locked(ctx, &ctx->slots[i], 0u, ctx->default_timeout_ms, true);
        }
    }
    if (ctx->xvp_fd >= 0 && ctx->ops.close_fn) {
        force_close_xvp_and_retire_all_slots_locked(ctx, NULL);
    }
    ctx->state = DIJUN_VDSP_STATE_IDLE;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
    free(ctx);
}

int dijun_vdsp_pil_allow_sha256(struct dijun_vdsp_pil_ctx *ctx,
                                const char *rel_name,
                                const char sha256_hex[65])
{
    int free_idx = -1;
    if (!ctx || !sha256_hex) return -EINVAL;
    if (validate_rel_plugin_path(rel_name) != 0) return -EPERM;
    if (strlen(sha256_hex) != 64u) return -EINVAL;
    for (size_t i = 0u; i < 64u; i++) {
        unsigned char c = (unsigned char)sha256_hex[i];
        bool is_hex = ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        if (!is_hex) return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    for (size_t i = 0u; i < DIJUN_VDSP_ALLOWLIST_MAX; i++) {
        if (ctx->allowlist[i].in_use) {
            if (strcmp(ctx->allowlist[i].rel_name, rel_name) == 0) {
                memcpy(ctx->allowlist[i].sha256_hex, sha256_hex, 65u);
                pthread_mutex_unlock(&ctx->lock);
                return 0;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOSPC;
    }
    ctx->allowlist[free_idx].in_use = true;
    memcpy(ctx->allowlist[free_idx].rel_name, rel_name, strlen(rel_name) + 1u);
    memcpy(ctx->allowlist[free_idx].sha256_hex, sha256_hex, 65u);
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_vdsp_pil_handshake(struct dijun_vdsp_pil_ctx *ctx,
                             uint32_t priority,
                             uint32_t timeout_ms)
{
    struct dijun_vdsp_task_info task;
    bool enqueued = false;
    bool timed_out = false;
    bool cancel_confirmed = false;
    bool cancel_busy = false;
    uint32_t tmo;
    int rc;

    if (!ctx) return -EINVAL;
    if (priority > DIJUN_VDSP_MAX_PRIORITY) return -ERANGE;
    tmo = timeout_ms ? timeout_ms : ctx->default_timeout_ms;
    if (tmo > DIJUN_VDSP_MAX_WAIT_TIME_MS) return -ERANGE;

    pthread_mutex_lock(&ctx->lock);
    rc = ensure_xvp_open_locked(ctx);
    if (rc != 0) {
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }
    memset(&task, 0, sizeof(task));
    task.priority = priority;
    task.wait_time_ms = tmo;
    task.cmds.cmd_type = DIJUN_VDSP_CMD_HANDSHAKE_REQ;
    task.cmds.cmd_num = 1u;

    rc = send_task_and_wait_locked(ctx, &task, &enqueued, &timed_out,
                                   &cancel_confirmed, &cancel_busy);
    if (rc == 0) {
        if (task.cmds.cmd_type != DIJUN_VDSP_CMD_HANDSHAKE_RESP) {
            rc = -EPROTO;
        } else {
            ctx->handshake_calls++;
            if (ctx->state == DIJUN_VDSP_STATE_IDLE) {
                ctx->state = DIJUN_VDSP_STATE_HANDSHAKED;
            }
        }
    }
    /* P1-2: Release xvp_fd (power + wakelock) immediately on failed handshake when idle. */
    if (rc != 0) {
        maybe_close_idle_xvp_locked(ctx);
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_vdsp_pil_load(struct dijun_vdsp_pil_ctx *ctx,
                        const char *rel_plugin_path,
                        const char *entry_name,
                        uint32_t priority,
                        uint32_t timeout_ms,
                        uint32_t *out_handle,
                        uint32_t *out_func_id)
{
    uint8_t *elf_buf = NULL;
    size_t elf_len = 0u;
    struct dijun_vdsp_xtlib_info xtlib;
    struct pil_dmabuf_map pil_map;
    struct dijun_vdsp_task_info task;
    bool enqueued = false;
    bool timed_out = false;
    bool cancel_confirmed = false;
    bool cancel_busy = false;
    uint32_t tmo;
    int free_idx = -1;
    int rc;

    if (!ctx || !out_handle || !out_func_id) return -EINVAL;
    *out_handle = 0u;
    *out_func_id = 0u;
    if (priority > DIJUN_VDSP_MAX_PRIORITY) return -ERANGE;
    tmo = timeout_ms ? timeout_ms : ctx->default_timeout_ms;
    if (tmo > DIJUN_VDSP_MAX_WAIT_TIME_MS) return -ERANGE;
    if (validate_entry_name(entry_name) != 0) return -EINVAL;

    rc = read_allowlisted_plugin_file(ctx->plugin_root_dir, rel_plugin_path, &elf_buf, &elf_len);
    if (rc != 0) {
        pthread_mutex_lock(&ctx->lock);
        ctx->path_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    memset(&xtlib, 0, sizeof(xtlib));
    rc = dijun_vdsp_pil_check_xtlib(elf_buf, elf_len, &xtlib);
    if (rc != 0) {
        pthread_mutex_lock(&ctx->lock);
        ctx->elf_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        free(elf_buf);
        return rc;
    }

    pthread_mutex_lock(&ctx->lock);
    if (ctx->require_sha256_allowlist) {
        char got_hex[65];
        bool found = false;
        v_sha256_hex(elf_buf, elf_len, got_hex);
        for (size_t i = 0u; i < DIJUN_VDSP_ALLOWLIST_MAX; i++) {
            if (ctx->allowlist[i].in_use &&
                strcmp(ctx->allowlist[i].rel_name, rel_plugin_path) == 0) {
                if (strcmp(ctx->allowlist[i].sha256_hex, got_hex) == 0) {
                    found = true;
                }
                break;
            }
        }
        if (!found) {
            ctx->sha256_rejects++;
            pthread_mutex_unlock(&ctx->lock);
            free(elf_buf);
            return -EACCES;
        }
    }

    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        if (!ctx->slots[i].in_use) {
            free_idx = (int)i;
            break;
        }
    }
    if (free_idx < 0) {
        pthread_mutex_unlock(&ctx->lock);
        free(elf_buf);
        return -ENOSPC;
    }

    rc = ensure_xvp_open_locked(ctx);
    if (rc != 0) {
        pthread_mutex_unlock(&ctx->lock);
        free(elf_buf);
        return rc;
    }

    /* P0-1: Allocate full 2x min_pil_buf_bytes (sram.bin splits buffer[0] in half). */
    rc = alloc_and_map_buf_locked(ctx, (size_t)xtlib.min_pil_buf_bytes, elf_buf, elf_len, &pil_map);
    free(elf_buf);
    elf_buf = NULL;
    if (rc != 0) {
        maybe_close_idle_xvp_locked(ctx);
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    memset(&task, 0, sizeof(task));
    task.priority = priority;
    task.wait_time_ms = tmo;
    task.cmds.cmd_type = DIJUN_VDSP_CMD_PIL_REGISTER;
    task.cmds.cmd_num = 1u;
    task.cmds.dsp_cmds[0].buffer_num = 1u;
    task.cmds.dsp_cmds[0].buffer[0].flag = DIJUN_VDSP_SRAM_BUF_FLAG_INOUT;
    task.cmds.dsp_cmds[0].buffer[0].size = xtlib.min_pil_buf_bytes;
    task.cmds.dsp_cmds[0].buffer[0].addr = pil_map.iova;
    {
        /* P0-1: Match libVDSPRuntime.so VdspContext::init() (0x8c44): strlen (no NUL), out_data_size=4. */
        size_t nlen = strlen(entry_name);
        memcpy(task.cmds.dsp_cmds[0].in_data, entry_name, nlen);
        task.cmds.dsp_cmds[0].in_data_size = (uint32_t)nlen;
        task.cmds.dsp_cmds[0].out_data_size = 4u;
    }

    rc = send_task_and_wait_locked(ctx, &task, &enqueued, &timed_out,
                                   &cancel_confirmed, &cancel_busy);
    if (rc != 0 || task.cmds.cmd_type != DIJUN_VDSP_CMD_PIL_REGISTER ||
        task.cmds.dsp_cmds[0].status != 0u ||
        task.cmds.dsp_cmds[0].out_data_size < 4u) {
        bool fw_explicit_reject = (rc == 0 &&
                                   task.cmds.cmd_type == DIJUN_VDSP_CMD_PIL_REGISTER &&
                                   task.cmds.dsp_cmds[0].status != 0u);
        if (rc == 0) rc = (task.cmds.dsp_cmds[0].status != 0u) ? -EIO : -EPROTO;

        /* P0-3: If 0x31 was enqueued and neither explicitly rejected nor confirmed
         * cancelled (including -ENOENT / -EBUSY / unexpected reply), NEVER unmap
         * pil_map under a potentially live PIL: close xvp_fd first (retiring siblings). */
        if (enqueued && !fw_explicit_reject && !cancel_confirmed) {
            force_close_xvp_and_retire_all_slots_locked(ctx, NULL);
            release_map_after_xvp_close_locked(ctx, &pil_map);
        } else {
            (void)release_buf_locked(ctx, &pil_map);
            maybe_close_idle_xvp_locked(ctx);
        }
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    {
        uint32_t func_id = rd_le32(task.cmds.dsp_cmds[0].out_data);
        if (func_id < DIJUN_VDSP_PIL_CUSTOM_ID_BASE) {
            /* P1-2: Firmware may have registered an unexpected id -> close xvp_fd first
             * so queue_release cleans SMMU safely and zero wakelock/fd leaks remain. */
            force_close_xvp_and_retire_all_slots_locked(ctx, NULL);
            release_map_after_xvp_close_locked(ctx, &pil_map);
            pthread_mutex_unlock(&ctx->lock);
            return -EPROTO;
        }
        struct pil_plugin_slot *sl = &ctx->slots[free_idx];
        memset(sl, 0, sizeof(*sl));
        sl->in_use = true;
        sl->handle = (uint32_t)(free_idx + 1);
        sl->func_id = func_id;
        sl->pil_buf_bytes = xtlib.min_pil_buf_bytes;
        memcpy(sl->entry_name, entry_name, strlen(entry_name) + 1u);
        sl->pil_map = pil_map;
        ctx->load_calls++;
        ctx->state = DIJUN_VDSP_STATE_LOADED;
        *out_handle = sl->handle;
        *out_func_id = func_id;
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_vdsp_pil_exec(struct dijun_vdsp_pil_ctx *ctx,
                        const struct dijun_vdsp_pil_exec_req *req,
                        struct dijun_vdsp_pil_exec_resp *out_resp)
{
    struct pil_plugin_slot *sl;
    struct pil_dmabuf_map in_map;
    struct pil_dmabuf_map out_map;
    bool has_in = false;
    bool has_out = false;
    bool enqueued = false;
    bool timed_out = false;
    bool cancel_confirmed = false;
    bool cancel_busy = false;
    struct dijun_vdsp_task_info task;
    uint32_t tmo;
    int rc;

    if (!ctx || !req || !out_resp) return -EINVAL;
    memset(out_resp, 0, sizeof(*out_resp));
    memset(&in_map, 0, sizeof(in_map));
    in_map.fd = -1;
    memset(&out_map, 0, sizeof(out_map));
    out_map.fd = -1;

    if (req->plugin_handle == 0u || req->plugin_handle > DIJUN_VDSP_PIL_MAX_PLUGINS) {
        return -ENOENT;
    }
    if (req->priority > DIJUN_VDSP_MAX_PRIORITY) return -ERANGE;
    if (req->inline_in_len > DIJUN_VDSP_INLINE_INDATA_SZ ||
        (req->inline_in_len > 0u && !req->inline_in)) {
        return -EINVAL;
    }
    if ((req->in_len > 0u && !req->in_data) || (req->out_cap > 0u && !req->out_data)) {
        return -EINVAL;
    }
    /* P1-4: Refuse cross-domain NPU vip_da or fake unused OCM leases on VDSP. */
    if (req->use_ocm_scratch) {
        return -ENOTSUP;
    }

    pthread_mutex_lock(&ctx->lock);
    sl = &ctx->slots[req->plugin_handle - 1u];
    if (!sl->in_use) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOENT;
    }
    if (sl->quarantined || ctx->xvp_fd < 0) {
        pthread_mutex_unlock(&ctx->lock);
        return -EIO;
    }

    tmo = req->timeout_ms ? req->timeout_ms : ctx->default_timeout_ms;
    if (tmo > DIJUN_VDSP_MAX_WAIT_TIME_MS) {
        pthread_mutex_unlock(&ctx->lock);
        return -ERANGE;
    }

    if (req->in_len > 0u) {
        rc = alloc_and_map_buf_locked(ctx, req->in_len, req->in_data, req->in_len, &in_map);
        if (rc != 0) goto cleanup_err;
        has_in = true;
    }
    if (req->out_cap > 0u) {
        rc = alloc_and_map_buf_locked(ctx, req->out_cap, NULL, 0u, &out_map);
        if (rc != 0) goto cleanup_err;
        has_out = true;
    }

    ctx->state = DIJUN_VDSP_STATE_RUNNING;
    memset(&task, 0, sizeof(task));
    task.priority = req->priority;
    task.wait_time_ms = tmo;
    task.cmds.cmd_type = DIJUN_VDSP_CMD_RUN_OPS;
    task.cmds.cmd_num = 1u;
    task.cmds.dsp_cmds[0].out_data_size = DIJUN_VDSP_INLINE_OUTDATA_SZ; /* P0-1: 16 B */
    task.cmds.dsp_cmds[0].com_param.op_id = sl->func_id;
    if (req->inline_in_len > 0u) {
        memcpy(task.cmds.dsp_cmds[0].in_data, req->inline_in, req->inline_in_len);
        task.cmds.dsp_cmds[0].in_data_size = req->inline_in_len;
    }
    {
        uint32_t bn = 0u;
        if (has_in) {
            task.cmds.dsp_cmds[0].buffer[bn].flag = DIJUN_VDSP_SRAM_BUF_FLAG_INPUT;
            task.cmds.dsp_cmds[0].buffer[bn].size = (uint32_t)req->in_len;
            task.cmds.dsp_cmds[0].buffer[bn].addr = in_map.iova;
            task.cmds.dsp_cmds[0].com_param.io_size[bn] = (uint32_t)req->in_len;
            task.cmds.dsp_cmds[0].com_param.input_num = 1u;
            bn++;
        }
        if (has_out) {
            task.cmds.dsp_cmds[0].buffer[bn].flag = DIJUN_VDSP_SRAM_BUF_FLAG_OUTPUT;
            task.cmds.dsp_cmds[0].buffer[bn].size = (uint32_t)req->out_cap;
            task.cmds.dsp_cmds[0].buffer[bn].addr = out_map.iova;
            task.cmds.dsp_cmds[0].com_param.io_size[bn] = (uint32_t)req->out_cap;
            task.cmds.dsp_cmds[0].com_param.output_num = 1u;
            bn++;
        }
        task.cmds.dsp_cmds[0].buffer_num = bn;
    }

    rc = send_task_and_wait_locked(ctx, &task, &enqueued, &timed_out,
                                   &cancel_confirmed, &cancel_busy);
    if (rc == 0 && task.cmds.cmd_type == DIJUN_VDSP_CMD_RUN_OPS &&
        task.cmds.dsp_cmds[0].status == 0u) {
        if (has_out && out_map.cpu_addr) {
            uint64_t sf = DIJUN_VDSP_DMA_BUF_SYNC_START | DIJUN_VDSP_DMA_BUF_SYNC_READ;
            int src = ctx->ops.ioctl_fn(ctx->ops.ctx, out_map.fd, DIJUN_VDSP_DMA_BUF_IOC_SYNC, &sf);
            if (src != 0) {
                rc = src;
                goto cleanup_err;
            }
            memcpy(req->out_data, out_map.cpu_addr, req->out_cap);
            sf = DIJUN_VDSP_DMA_BUF_SYNC_END | DIJUN_VDSP_DMA_BUF_SYNC_READ;
            src = ctx->ops.ioctl_fn(ctx->ops.ctx, out_map.fd, DIJUN_VDSP_DMA_BUF_IOC_SYNC, &sf);
            if (src != 0) {
                memset(req->out_data, 0, req->out_cap);
                rc = src;
                goto cleanup_err;
            }
            out_resp->out_bytes = req->out_cap;
        }
        out_resp->func_id = sl->func_id;
        out_resp->msg_id = task.msg_id;
        out_resp->cmd_status = task.cmds.dsp_cmds[0].status;
        out_resp->total_cycle = task.total_cycle;
        out_resp->inline_out_len = (task.cmds.dsp_cmds[0].out_data_size <= DIJUN_VDSP_INLINE_OUTDATA_SZ)
                                       ? task.cmds.dsp_cmds[0].out_data_size
                                       : DIJUN_VDSP_INLINE_OUTDATA_SZ;
        if (out_resp->inline_out_len > 0u) {
            memcpy(out_resp->inline_out, task.cmds.dsp_cmds[0].out_data, out_resp->inline_out_len);
        }
        ctx->exec_calls++;
    } else if (rc == 0) {
        rc = (task.cmds.dsp_cmds[0].status != 0u) ? -EIO : -EPROTO;
    }

cleanup_err:
    if (enqueued && (cancel_busy || (rc != 0 && timed_out && !cancel_confirmed))) {
        /* P0-4: SMMU safety: close xvp_fd FIRST and retire ALL sibling slots + maps. */
        sl->quarantined = true;
        out_resp->quarantined = true;
        force_close_xvp_and_retire_all_slots_locked(ctx, sl);
        if (has_out) release_map_after_xvp_close_locked(ctx, &out_map);
        if (has_in) release_map_after_xvp_close_locked(ctx, &in_map);
        out_resp->auto_unloaded = true;
        ctx->auto_unloads_on_err++;
    } else {
        if (has_out) (void)release_buf_locked(ctx, &out_map);
        if (has_in) (void)release_buf_locked(ctx, &in_map);
        if (rc != 0 && (timed_out || rc == -EIO || rc == -EPROTO)) {
            (void)unload_slot_locked(ctx, sl, req->priority, tmo, true);
            out_resp->auto_unloaded = true;
            ctx->auto_unloads_on_err++;
        } else {
            refresh_state_locked(ctx);
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_vdsp_pil_unload(struct dijun_vdsp_pil_ctx *ctx,
                          uint32_t plugin_handle)
{
    int rc;
    if (!ctx || plugin_handle == 0u || plugin_handle > DIJUN_VDSP_PIL_MAX_PLUGINS) {
        return -ENOENT;
    }
    pthread_mutex_lock(&ctx->lock);
    /* P0-3: On explicit unload, do NOT unmap or silently succeed if 0x51 fails;
     * quarantine the slot and return negative errno so caller can trigger destroy(). */
    rc = unload_slot_locked(ctx, &ctx->slots[plugin_handle - 1u], 0u, ctx->default_timeout_ms, false);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_vdsp_pil_release_idle(struct dijun_vdsp_pil_ctx *ctx,
                                bool *out_idle_clean)
{
    bool clean;
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    clean = (count_active_plugins_locked(ctx) == 0u &&
             ctx->active_maps == 0u &&
             ctx->active_ocm_leases == 0u);
    if (clean && ctx->xvp_fd >= 0 && ctx->ops.close_fn) {
        (void)ctx->ops.close_fn(ctx->ops.ctx, ctx->xvp_fd);
        ctx->xvp_fd = -1;
        ctx->state = DIJUN_VDSP_STATE_IDLE;
    }
    pthread_mutex_unlock(&ctx->lock);
    if (out_idle_clean) *out_idle_clean = clean;
    return 0;
}

int dijun_vdsp_pil_get_stats(struct dijun_vdsp_pil_ctx *ctx,
                             struct dijun_vdsp_pil_stats *out_stats)
{
    struct dijun_vdsp_pil_stats st;
    if (!ctx || !out_stats) return -EINVAL;
    memset(&st, 0, sizeof(st));
    pthread_mutex_lock(&ctx->lock);
    st.state = ctx->state;
    st.active_plugins = count_active_plugins_locked(ctx);
    st.active_maps = ctx->active_maps;
    st.active_ocm_leases = ctx->active_ocm_leases;
    st.xvp_fd_open = (ctx->xvp_fd >= 0);
    st.handshake_calls = ctx->handshake_calls;
    st.load_calls = ctx->load_calls;
    st.exec_calls = ctx->exec_calls;
    st.unload_calls = ctx->unload_calls;
    st.auto_unloads_on_err = ctx->auto_unloads_on_err;
    st.siblings_retired_on_close = ctx->siblings_retired_on_close;
    st.cancel_calls = ctx->cancel_calls;
    st.timeouts = ctx->timeouts;
    st.path_rejects = ctx->path_rejects;
    st.elf_rejects = ctx->elf_rejects;
    st.sha256_rejects = ctx->sha256_rejects;
    st.iova_rejects = ctx->iova_rejects;
    for (size_t i = 0u; i < DIJUN_VDSP_PIL_MAX_PLUGINS; i++) {
        if (ctx->slots[i].in_use && ctx->slots[i].quarantined) {
            st.quarantined_slots++;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    *out_stats = st;
    return 0;
}
