/* SPDX-License-Identifier: Apache-2.0
 * dijun_bpf_devcg.h — Deterministic BPF_PROG_TYPE_CGROUP_DEVICE bytecode builder &
 * pure-C verifier/simulator for dijun Bionic Sidecar (§4.3).
 *
 * Rule order (non-bypassable in devcgroup_check_permission):
 *   1. Explicit hard-deny: char 226:0 (/dev/dri/card0) -> return 0 (protect HMOS DRM Master)
 *   2. Explicit hard-deny: host dijun_hmos_ipc char device (major:minor) -> return 0
 *   3. Block devices (BPF_DEVCG_DEV_BLOCK == 1):
 *      - allow major == 7 (/dev/loop*)
 *      - allow exact runtime-probed nvram (sdd4) & proinfo (sdd3) (major, minor)
 *      - DENY all other block devices (boot*, init_boot*, vendor_boot*, vbmeta*, super,
 *        userdata, xloader*, bl*, uefi*, tee*, sdc*, sdd*, dm-*) -> return 0
 *   4. Char devices (BPF_DEVCG_DEV_CHAR == 2):
 *      - allow standard pseudo devices: 1:{3,5,7,8,9,11}, 5:{0,2}, 136..143:*
 *      - allow ALSA sound devices: major == 116 (/dev/snd/...)
 *      - allow private binderfs dynamic major (probed after mount -t binder)
 *      - allow exact runtime-probed whitelist (major, minor) pairs (§4.2: tee0, teepriv0,
 *        rpmb0, ufs-bsg0, xring_audio_*, wwan*, xiaomi-fp, dma_heap/..., mali0, video*, etc.)
 *      - DENY everything else -> return 0
 */
#ifndef DIJUN_BPF_DEVCG_H
#define DIJUN_BPF_DEVCG_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <linux/bpf.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BPF_MAX_INSNS      512
#define DIJUN_BPF_MAX_CHAR_PAIRS 64
#define DIJUN_BPF_MAX_CHAR_MAJ   16

struct dijun_dev_pair {
    uint32_t major;
    uint32_t minor;
};

struct dijun_bpf_devcg_cfg {
    /* Host binder misc/char nodes to explicitly deny if non-zero */
    struct dijun_dev_pair deny_host_binder[4];
    size_t deny_host_binder_cnt;

    /* Allowed raw block partitions (ONLY nvram sdd4 & proinfo sdd3) */
    struct dijun_dev_pair allow_block_pairs[4];
    size_t allow_block_cnt;

    /* Allowed whole char majors (e.g. private binderfs major, ALSA 116, dynamic TEE/V4L2 if chosen) */
    uint32_t allow_char_majors[DIJUN_BPF_MAX_CHAR_MAJ];
    size_t allow_char_major_cnt;

    /* Allowed exact char (major, minor) pairs from §4.2 */
    struct dijun_dev_pair allow_char_pairs[DIJUN_BPF_MAX_CHAR_PAIRS];
    size_t allow_char_pair_cnt;
};

#define DIJUN_BPF_ALU64_IMM(OP, DST, IMM) \
    ((struct bpf_insn){ .code = BPF_ALU64 | BPF_OP(OP) | BPF_K, .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })
#define DIJUN_BPF_ALU32_IMM(OP, DST, IMM) \
    ((struct bpf_insn){ .code = BPF_ALU | BPF_OP(OP) | BPF_K, .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })
#define DIJUN_BPF_ALU64_REG(OP, DST, SRC) \
    ((struct bpf_insn){ .code = BPF_ALU64 | BPF_OP(OP) | BPF_X, .dst_reg = (DST), .src_reg = (SRC), .off = 0, .imm = 0 })
#define DIJUN_BPF_MOV64_IMM(DST, IMM) \
    ((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = (DST), .src_reg = 0, .off = 0, .imm = (IMM) })
#define DIJUN_BPF_MOV64_REG(DST, SRC) \
    ((struct bpf_insn){ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = (DST), .src_reg = (SRC), .off = 0, .imm = 0 })
#define DIJUN_BPF_LDX_W(DST, SRC, OFF) \
    ((struct bpf_insn){ .code = BPF_LDX | BPF_SIZE(BPF_W) | BPF_MEM, .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = 0 })
#define DIJUN_BPF_JMP_IMM(OP, DST, IMM, OFF) \
    ((struct bpf_insn){ .code = BPF_JMP | BPF_OP(OP) | BPF_K, .dst_reg = (DST), .src_reg = 0, .off = (OFF), .imm = (IMM) })
#define DIJUN_BPF_JA(OFF) \
    ((struct bpf_insn){ .code = BPF_JMP | BPF_JA, .dst_reg = 0, .src_reg = 0, .off = (OFF), .imm = 0 })
#define DIJUN_BPF_EXIT() \
    ((struct bpf_insn){ .code = BPF_JMP | BPF_EXIT, .dst_reg = 0, .src_reg = 0, .off = 0, .imm = 0 })

/* Pack (major, minor) into a 32-bit key ((major << 16) | (minor & 0xffff)) for single-insn JEQ */
static inline int32_t dijun_dev_pack32(uint32_t major, uint32_t minor) {
    return (int32_t)(((major & 0xffffu) << 16) | (minor & 0xffffu));
}

/* Build BPF_PROG_TYPE_CGROUP_DEVICE program into `out` (capacity DIJUN_BPF_MAX_INSNS).
 * Context `struct bpf_cgroup_dev_ctx`:
 *   +0: __u32 access_type  (low 16 bits = BPF_DEVCG_DEV_BLOCK(1) or BPF_DEVCG_DEV_CHAR(2))
 *   +4: __u32 major
 *   +8: __u32 minor
 * Registers inside generated program:
 *   R2 = dev_type (1=block, 2=char)
 *   R3 = major
 *   R4 = minor
 *   R5 = ((major & 0xffff) << 16) | (minor & 0xffff)
 */
static inline size_t dijun_bpf_devcg_build(
    const struct dijun_bpf_devcg_cfg *cfg,
    struct bpf_insn *out,
    size_t cap)
{
    size_t n = 0;
    uint16_t patch_allow[256];
    size_t n_allow = 0;
    uint16_t patch_deny[64];
    size_t n_deny = 0;

#define EMIT(insn) do { if (n >= cap) return 0; out[n++] = (insn); } while (0)
#define EMIT_JEQ_ALLOW(reg, val) do { \
    if (n >= cap || n_allow >= 256) return 0; \
    patch_allow[n_allow++] = (uint16_t)n; \
    out[n++] = DIJUN_BPF_JMP_IMM(BPF_JEQ, (reg), (val), 0); \
} while (0)
#define EMIT_JEQ_DENY(reg, val) do { \
    if (n >= cap || n_deny >= 64) return 0; \
    patch_deny[n_deny++] = (uint16_t)n; \
    out[n++] = DIJUN_BPF_JMP_IMM(BPF_JEQ, (reg), (val), 0); \
} while (0)

    /* Load dev_type, major, minor, and packed pair R5 */
    EMIT(DIJUN_BPF_LDX_W(BPF_REG_2, BPF_REG_1, offsetof(struct bpf_cgroup_dev_ctx, access_type)));
    EMIT(DIJUN_BPF_ALU32_IMM(BPF_AND, BPF_REG_2, 0xffff));
    EMIT(DIJUN_BPF_LDX_W(BPF_REG_3, BPF_REG_1, offsetof(struct bpf_cgroup_dev_ctx, major)));
    EMIT(DIJUN_BPF_LDX_W(BPF_REG_4, BPF_REG_1, offsetof(struct bpf_cgroup_dev_ctx, minor)));
    EMIT(DIJUN_BPF_MOV64_REG(BPF_REG_5, BPF_REG_3));
    EMIT(DIJUN_BPF_ALU64_IMM(BPF_AND, BPF_REG_5, 0xffff));
    EMIT(DIJUN_BPF_ALU64_IMM(BPF_LSH, BPF_REG_5, 16));
    EMIT(DIJUN_BPF_MOV64_REG(BPF_REG_6, BPF_REG_4));
    EMIT(DIJUN_BPF_ALU64_IMM(BPF_AND, BPF_REG_6, 0xffff));
    EMIT(DIJUN_BPF_ALU64_REG(BPF_OR,  BPF_REG_5, BPF_REG_6));

    /* Branch on dev_type: 1 = BLOCK, 2 = CHAR, else DENY */
    size_t jmp_is_char_idx = n;
    EMIT(DIJUN_BPF_JMP_IMM(BPF_JEQ, BPF_REG_2, BPF_DEVCG_DEV_CHAR, 0));
    size_t jmp_not_blk_idx = n;
    EMIT(DIJUN_BPF_JMP_IMM(BPF_JNE, BPF_REG_2, BPF_DEVCG_DEV_BLOCK, 0));

    /* --- BLOCK path (R2 == BPF_DEVCG_DEV_BLOCK) --- */
    /* Allow /dev/loop* (major == 7) */
    EMIT_JEQ_ALLOW(BPF_REG_3, 7);
    if (cfg) {
        for (size_t i = 0; i < cfg->allow_block_cnt && i < 4; i++) {
            EMIT_JEQ_ALLOW(BPF_REG_5, dijun_dev_pack32(
                cfg->allow_block_pairs[i].major, cfg->allow_block_pairs[i].minor));
        }
    }
    /* All other block devices (boot*, super, userdata, xloader*, bl*, uefi*, tee*, dm-*) -> DENY */
    patch_deny[n_deny++] = (uint16_t)n;
    EMIT(DIJUN_BPF_JA(0));

    /* --- CHAR path (R2 == BPF_DEVCG_DEV_CHAR) --- */
    size_t char_start = n;
    out[jmp_is_char_idx].off = (int16_t)(char_start - jmp_is_char_idx - 1);

    /* RULE 1 (Absolute Redline): Explicitly hard-deny /dev/dri/card0 (char 226:0) FIRST! */
    EMIT_JEQ_DENY(BPF_REG_5, dijun_dev_pack32(226, 0));

    /* RULE 2: Explicitly hard-deny host dijun_hmos_ipc binder nodes */
    if (cfg) {
        for (size_t i = 0; i < cfg->deny_host_binder_cnt && i < 4; i++) {
            if (cfg->deny_host_binder[i].major != 0) {
                EMIT_JEQ_DENY(BPF_REG_5, dijun_dev_pack32(
                    cfg->deny_host_binder[i].major, cfg->deny_host_binder[i].minor));
            }
        }
    }

    /* Standard pseudo char devices: 1:{3,5,7,8,9,11} (null,zero,full,random,urandom,kmsg), 5:{0,2} (tty,ptmx) */
    static const uint8_t std_mem_minors[] = { 3, 5, 7, 8, 9, 11 };
    for (size_t i = 0; i < sizeof(std_mem_minors); i++) {
        EMIT_JEQ_ALLOW(BPF_REG_5, dijun_dev_pack32(1, std_mem_minors[i]));
    }
    EMIT_JEQ_ALLOW(BPF_REG_5, dijun_dev_pack32(5, 0));
    EMIT_JEQ_ALLOW(BPF_REG_5, dijun_dev_pack32(5, 2));

    /* Unix98 PTY slaves: major 136..143 */
    for (uint32_t m = 136; m <= 143; m++) {
        EMIT_JEQ_ALLOW(BPF_REG_3, (int32_t)m);
    }

    /* ALSA sound devices (/dev/snd/...): major 116 */
    EMIT_JEQ_ALLOW(BPF_REG_3, 116);

    /* Configured whole char majors (e.g. private binderfs major) */
    if (cfg) {
        for (size_t i = 0; i < cfg->allow_char_major_cnt && i < DIJUN_BPF_MAX_CHAR_MAJ; i++) {
            uint32_t maj = cfg->allow_char_majors[i];
            if (maj != 0 && maj != 226) { /* Never allow whole major 226 (DRM)! */
                EMIT_JEQ_ALLOW(BPF_REG_3, (int32_t)maj);
            }
        }
        for (size_t i = 0; i < cfg->allow_char_pair_cnt && i < DIJUN_BPF_MAX_CHAR_PAIRS; i++) {
            uint32_t maj = cfg->allow_char_pairs[i].major;
            uint32_t min = cfg->allow_char_pairs[i].minor;
            if (maj == 226 && min == 0) continue; /* Never allow 226:0 even if misconfigured */
            if (maj != 0) {
                EMIT_JEQ_ALLOW(BPF_REG_5, dijun_dev_pack32(maj, min));
            }
        }
    }

    /* Default fallthrough -> DENY */
    size_t deny_label = n;
    out[jmp_not_blk_idx].off = (int16_t)(deny_label - jmp_not_blk_idx - 1);
    for (size_t i = 0; i < n_deny; i++) {
        uint16_t idx = patch_deny[i];
        out[idx].off = (int16_t)(deny_label - idx - 1);
    }
    EMIT(DIJUN_BPF_MOV64_IMM(BPF_REG_0, 0));
    EMIT(DIJUN_BPF_EXIT());

    /* ALLOW target -> return 1 */
    size_t allow_label = n;
    for (size_t i = 0; i < n_allow; i++) {
        uint16_t idx = patch_allow[i];
        out[idx].off = (int16_t)(allow_label - idx - 1);
    }
    EMIT(DIJUN_BPF_MOV64_IMM(BPF_REG_0, 1));
    EMIT(DIJUN_BPF_EXIT());

#undef EMIT
#undef EMIT_JEQ_ALLOW
#undef EMIT_JEQ_DENY
    return n;
}

/* Pure-C static bytecode validator & interpreter for host ASan gate tests */
static inline int dijun_bpf_devcg_eval(
    const struct bpf_insn *prog,
    size_t insn_cnt,
    uint32_t dev_type,
    uint32_t major,
    uint32_t minor,
    uint32_t access_bits)
{
    if (!prog || insn_cnt == 0 || insn_cnt > DIJUN_BPF_MAX_INSNS) return -1;
    struct bpf_cgroup_dev_ctx ctx;
    ctx.access_type = (access_bits << 16) | (dev_type & 0xffffu);
    ctx.major = major;
    ctx.minor = minor;

    uint64_t r[11] = {0};
    r[BPF_REG_1] = 1; /* non-null context tag */

    for (size_t pc = 0, steps = 0; pc < insn_cnt && steps < 2048; steps++) {
        struct bpf_insn in = prog[pc];
        switch (in.code) {
        case (BPF_LDX | BPF_W | BPF_MEM):
            if (in.src_reg != BPF_REG_1) return -2;
            if (in.off == (int16_t)offsetof(struct bpf_cgroup_dev_ctx, access_type))
                r[in.dst_reg] = ctx.access_type;
            else if (in.off == (int16_t)offsetof(struct bpf_cgroup_dev_ctx, major))
                r[in.dst_reg] = ctx.major;
            else if (in.off == (int16_t)offsetof(struct bpf_cgroup_dev_ctx, minor))
                r[in.dst_reg] = ctx.minor;
            else
                return -3;
            pc++;
            break;
        case (BPF_ALU | BPF_AND | BPF_K):
            r[in.dst_reg] = (uint32_t)r[in.dst_reg] & (uint32_t)in.imm;
            pc++;
            break;
        case (BPF_ALU64 | BPF_AND | BPF_K):
            r[in.dst_reg] &= (uint64_t)(int64_t)in.imm;
            pc++;
            break;
        case (BPF_ALU64 | BPF_LSH | BPF_K):
            r[in.dst_reg] <<= (uint32_t)in.imm;
            pc++;
            break;
        case (BPF_ALU64 | BPF_OR | BPF_X):
            r[in.dst_reg] |= r[in.src_reg];
            pc++;
            break;
        case (BPF_ALU64 | BPF_MOV | BPF_X):
            r[in.dst_reg] = r[in.src_reg];
            pc++;
            break;
        case (BPF_ALU64 | BPF_MOV | BPF_K):
            r[in.dst_reg] = (uint64_t)(int64_t)in.imm;
            pc++;
            break;
        case (BPF_JMP | BPF_JA):
            pc = (size_t)((ssize_t)pc + 1 + in.off);
            break;
        case (BPF_JMP | BPF_JEQ | BPF_K):
            if (r[in.dst_reg] == (uint64_t)(uint32_t)in.imm ||
                (int64_t)r[in.dst_reg] == (int64_t)in.imm)
                pc = (size_t)((ssize_t)pc + 1 + in.off);
            else
                pc++;
            break;
        case (BPF_JMP | BPF_JNE | BPF_K):
            if (r[in.dst_reg] != (uint64_t)(uint32_t)in.imm &&
                (int64_t)r[in.dst_reg] != (int64_t)in.imm)
                pc = (size_t)((ssize_t)pc + 1 + in.off);
            else
                pc++;
            break;
        case (BPF_JMP | BPF_EXIT):
            return (int)(r[BPF_REG_0] & 1u);
        default:
            return -4;
        }
    }
    return -5;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BPF_DEVCG_H */
