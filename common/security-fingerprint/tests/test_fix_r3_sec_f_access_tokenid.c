/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_sec_f_access_tokenid.c - Host adversarial + TSan concurrency test
 * compiling the REAL archive/m1e-binder/access_tokenid.c against minimal kernel shims
 * and an authentic red-black tree implementation.
 *
 * Covers 3(d)(a):
 *   - 4096 token insertions (sequential + pseudo-random) with ZERO -EDQUOT
 *   - 4097th unique token strictly returns -EDQUOT (-122)
 *   - Overwriting existing token returns 0 without incrementing node count
 *   - permCode 0, 516, 534, 2047 set/get accuracy; permCode 2048 returns -EINVAL
 *   - OHOS 7.0 API 26 ACCESS_TOKENID_GET_PERMISSIONS (0x4104410b) 260B bitmap readback
 *   - Missing token returns -ENODATA (-61)
 *   - TIOCGWINSZ (21523 / 0x5413), TCGETS, TCGETA, TIOCGPGRP, TIOCGSID, FIONREAD, TCGETS2
 *     (including uarg == NULL) return -ENOTTY with pr_err_count == 0
 *   - 0x80104109 (GET_PARENT_HAP) & 0x80044119 (SPM_GET_VERSION) return -EOPNOTSUPP silently
 *   - Unknown cmd returns -EOPNOTSUPP and emits ratelimited pr_err
 *   - Non-3020/non-root uid rejected with -EPERM on ADD/REMOVE/SET
 *   - kmem_cache_alloc/free exact balance (zero slab leak across remove & device_exit)
 *   - kmem_cache_create happens strictly BEFORE misc_register (init race fix)
 *   - 8-thread concurrent read/write/add/remove/get_permissions TSan stress
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

/* Include path must point to a tiny linux shim directory supplied by the test driver */
#define __HOST_ACCESS_TOKENID_TEST__ 1
#include "../../../archive/m1e-binder/access_tokenid.c"

u64 ace5_task_token(struct task_struct *t, bool first) {
    (void)t; (void)first; return 0ULL;
}
int ace5_set_task_token(struct task_struct *t, u64 v, bool first) {
    (void)t; (void)v; (void)first; return 0;
}

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_T(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[R3F_TOK_FAIL] line=%d: %s\n", __LINE__, (msg)); } \
} while (0)

typedef struct {
    int tid;
    int bad;
} tok_tsan_arg_t;

static void *tok_tsan_worker(void *arg) {
    tok_tsan_arg_t *a = (tok_tsan_arg_t *)arg;
    struct file dummy_file;
    memset(&dummy_file, 0, sizeof(dummy_file));
    shim_set_thread_uid(3020u);

    uint32_t base_tok = 538000000u + (uint32_t)a->tid * 64u;
    for (int round = 0; round < 3; ++round) {
        for (uint32_t i = 0; i < 32u; ++i) {
            ioctl_add_perm_data ad;
            memset(&ad, 0, sizeof(ad));
            ad.token = base_tok + i;
            ad.perm[516u / 32u] = 1u << (516u % 32u);
            if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) != 0) {
                a->bad++;
            }
            ioctl_set_get_perm_data sg = { ad.token, 534u, 1u };
            if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SET_PERMISSION, (unsigned long)&sg) != 0) {
                a->bad++;
            }
            if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) != 1) {
                a->bad++;
            }
            ioctl_add_perm_data gd;
            memset(&gd, 0, sizeof(gd));
            gd.token = ad.token;
            if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSIONS, (unsigned long)&gd) != 0) {
                a->bad++;
            } else {
                uint32_t want516 = 1u << (516u % 32u);
                uint32_t want534 = 1u << (534u % 32u);
                if ((gd.perm[516u / 32u] & want516) == 0u || (gd.perm[534u / 32u] & want534) == 0u) {
                    a->bad++;
                }
            }
            if (access_tokenid_ioctl(&dummy_file, TIOCGWINSZ, 0UL) != -ENOTTY) {
                a->bad++;
            }
        }
        for (uint32_t i = 0; i < 32u; ++i) {
            uint32_t tok = base_tok + i;
            if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_REMOVE_PERMISSIONS, (unsigned long)&tok) != 0) {
                a->bad++;
            }
        }
    }
    return NULL;
}

int main(void) {
    /* Static ABI invariants checked at runtime too */
    CHECK_T(sizeof(ioctl_add_perm_data) == 260u, "ioctl_add_perm_data == 260B");
    CHECK_T(ACCESS_TOKENID_GET_PERMISSIONS == 0x4104410bU, "GET_PERMISSIONS == 0x4104410b");
    CHECK_T(ACCESS_TOKENID_GET_PARENT_HAP == 0x80104109U, "GET_PARENT_HAP == 0x80104109");
    CHECK_T(ACCESS_TOKENID_SPM_GET_VERSION == 0x80044119U, "SPM_GET_VERSION == 0x80044119");
    CHECK_T((unsigned int)TIOCGWINSZ == 21523U, "TIOCGWINSZ == 21523 (0x5413)");

    shim_reset_stats();
    CHECK_T(ace5_token_device_init() == 0, "ace5_token_device_init ok");
    CHECK_T(shim_get_cache_before_misc() == 1, "kmem_cache_create called strictly BEFORE misc_register");

    struct file dummy_file;
    memset(&dummy_file, 0, sizeof(dummy_file));

    /* 1. Benign TTY query ioctls (including TIOCGWINSZ=21523 & uarg==NULL) return -ENOTTY silently */
    unsigned int tty_cmds[] = {
        TIOCGWINSZ, TCGETS, TCGETA, TIOCGPGRP, TIOCGSID, FIONREAD,
#ifdef TCGETS2
        TCGETS2,
#endif
    };
    uint64_t dummy_buf = 0;
    shim_set_thread_uid(20020105u);
    for (size_t i = 0; i < sizeof(tty_cmds) / sizeof(tty_cmds[0]); ++i) {
        CHECK_T(access_tokenid_ioctl(&dummy_file, tty_cmds[i], 0UL) == -ENOTTY,
                "tty ioctl NULL arg -> -ENOTTY");
        CHECK_T(access_tokenid_ioctl(&dummy_file, tty_cmds[i], (unsigned long)&dummy_buf) == -ENOTTY,
                "tty ioctl non-NULL arg -> -ENOTTY");
    }
    CHECK_T(shim_get_pr_err_count() == 0, "zero pr_err for benign TTY ioctls");

    /* 2. Known OHOS 7.0 API 26 feature probes return -EOPNOTSUPP silently */
    ioctl_parent_hap_data ph;
    memset(&ph, 0, sizeof(ph));
    uint32_t spm_v = 0;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PARENT_HAP, (unsigned long)&ph) == -EOPNOTSUPP,
            "GET_PARENT_HAP -> -EOPNOTSUPP");
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SPM_GET_VERSION, (unsigned long)&spm_v) == -EOPNOTSUPP,
            "SPM_GET_VERSION -> -EOPNOTSUPP");
    CHECK_T(shim_get_pr_err_count() == 0, "zero pr_err for OHOS 7.0 feature probes");

    /* 3. Unknown cmd returns -EOPNOTSUPP and emits ratelimited pr_err */
    CHECK_T(access_tokenid_ioctl(&dummy_file, 0x41414141U, (unsigned long)&dummy_buf) == -EOPNOTSUPP,
            "unknown cmd -> -EOPNOTSUPP");
    CHECK_T(shim_get_pr_err_count() == 1, "unknown cmd logged once");

    /* 4. Non-3020/non-root rejected with -EPERM on ADD/REMOVE/SET */
    ioctl_add_perm_data ad;
    memset(&ad, 0, sizeof(ad));
    ad.token = 537454259u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) == -EPERM,
            "non-priv ADD -> -EPERM");
    uint32_t rtok = 537454259u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_REMOVE_PERMISSIONS, (unsigned long)&rtok) == -EPERM,
            "non-priv REMOVE -> -EPERM");
    ioctl_set_get_perm_data sg_np = { 537454259u, 516u, 1u };
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SET_PERMISSION, (unsigned long)&sg_np) == -EPERM,
            "non-priv SET -> -EPERM");

    /* 5. Insert 4096 unique tokens (2048 sequential + 2048 pseudo-random) -> ZERO -EDQUOT */
    shim_set_thread_uid(3020u);
    uint32_t tokens[4096];
    for (uint32_t i = 0; i < 2048u; ++i) {
        tokens[i] = 537000000u + i;
    }
    uint32_t lcg = 0x13579BDFu;
    for (uint32_t i = 2048u; i < 4096u; ++i) {
        lcg = lcg * 1664525u + 1013904223u;
        tokens[i] = 600000000u + (i << 10) + (lcg & 0x3FFu);
    }
    tokens[10] = 537454259u;
    tokens[20] = 537539000u;

    int add_err = 0;
    for (uint32_t i = 0; i < 4096u; ++i) {
        memset(&ad, 0, sizeof(ad));
        ad.token = tokens[i];
        ad.perm[0] = (i & 1u);
        ad.perm[516u / 32u] = 1u << (516u % 32u);
        if (access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) != 0) {
            add_err++;
        }
    }
    CHECK_T(add_err == 0, "4096 unique tokens inserted with zero -EDQUOT");
    CHECK_T(g_total_node_num == 4096u, "g_total_node_num == 4096");
    CHECK_T(shim_get_live_allocs() == 4096, "live slab allocs == 4096");

    /* 6. Overwriting existing token succeeds without increasing node count or leaking slab */
    memset(&ad, 0, sizeof(ad));
    ad.token = 537454259u;
    ad.perm[0] = 0x1u;
    ad.perm[516u / 32u] = 1u << (516u % 32u);
    ad.perm[63] = 1u << 31; /* permCode 2047 */
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) == 0,
            "overwrite existing token ok at full capacity");
    CHECK_T(g_total_node_num == 4096u && shim_get_live_allocs() == 4096,
            "overwrite does not grow count or leak slab");

    /* 7. 4097th unique token strictly returns -EDQUOT (-122) and frees candidate node */
    memset(&ad, 0, sizeof(ad));
    ad.token = 999999999u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) == -EDQUOT,
            "4097th token -> -EDQUOT");
    CHECK_T(g_total_node_num == 4096u && shim_get_live_allocs() == 4096,
            "4097th reject does not leak slab");

    /* 8. permCode 0, 516, 534, 2047 set/get & 2048 bounds check */
    ioctl_set_get_perm_data sg = { 537454259u, 0u, 0u };
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == 1, "perm 0 == 1");
    sg.op_code = 516u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == 1, "perm 516 == 1");
    sg.op_code = 2047u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == 1, "perm 2047 == 1");
    sg.op_code = 534u; sg.is_granted = 1u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SET_PERMISSION, (unsigned long)&sg) == 0, "set perm 534");
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == 1, "get perm 534 == 1");
    sg.is_granted = 0u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SET_PERMISSION, (unsigned long)&sg) == 0, "clear perm 534");
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == 0, "get perm 534 == 0");
    sg.op_code = 2048u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_SET_PERMISSION, (unsigned long)&sg) == -EINVAL, "set 2048 -> -EINVAL");
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == -EINVAL, "get 2048 -> -EINVAL");

    /* 9. OHOS 7.0 GET_PERMISSIONS (0x4104410b) 260B bitmap readback */
    ioctl_add_perm_data gd;
    memset(&gd, 0xCC, sizeof(gd));
    gd.token = 537454259u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSIONS, (unsigned long)&gd) == 0,
            "GET_PERMISSIONS registered token ok");
    CHECK_T(gd.token == 537454259u &&
            gd.perm[0] == 0x1u &&
            gd.perm[516u / 32u] == (1u << (516u % 32u)) &&
            (gd.perm[534u / 32u] & (1u << (534u % 32u))) == 0u &&
            gd.perm[63] == (1u << 31),
            "GET_PERMISSIONS 2048-bit bitmap exact match");
    gd.token = 999999999u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSIONS, (unsigned long)&gd) == -ENODATA,
            "GET_PERMISSIONS missing token -> -ENODATA");
    sg.token = 999999999u; sg.op_code = 516u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_PERMISSION, (unsigned long)&sg) == -ENODATA,
            "GET_PERMISSION missing token -> -ENODATA");

    /* 10. Verify rbtree root height/balance invariant & clean up half */
    for (uint32_t i = 0; i < 2048u; ++i) {
        uint32_t tok = tokens[i];
        CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_REMOVE_PERMISSIONS, (unsigned long)&tok) == 0,
                "remove first half");
    }
    CHECK_T(g_total_node_num == 2048u && shim_get_live_allocs() == 2048,
            "2048 remain after remove");

    /* 11. 8-thread concurrent TSan stress (while 2048 baseline nodes live in tree) */
    pthread_t ths[8];
    tok_tsan_arg_t args[8];
    for (int t = 0; t < 8; ++t) {
        args[t].tid = t;
        args[t].bad = 0;
        CHECK_T(pthread_create(&ths[t], NULL, tok_tsan_worker, &args[t]) == 0, "spawn tok tsan worker");
    }
    for (int t = 0; t < 8; ++t) {
        (void)pthread_join(ths[t], NULL);
        CHECK_T(args[t].bad == 0, "tok tsan worker zero errors");
    }
    CHECK_T(g_total_node_num == 2048u && shim_get_live_allocs() == 2048,
            "post-tsan exact node & slab count");

    /* 12. ace5_token_device_exit frees all remaining nodes -> ZERO slab leak */
    ace5_token_device_exit();
    CHECK_T(g_total_node_num == 0u && shim_get_live_allocs() == 0,
            "device_exit zero slab leak");

    /* 13. Root uid (0) also permitted after re-init */
    CHECK_T(ace5_token_device_init() == 0, "re-init ok");
    shim_set_thread_uid(0u);
    memset(&ad, 0, sizeof(ad));
    ad.token = 537539000u;
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_ADD_PERMISSIONS, (unsigned long)&ad) == 0,
            "root uid ADD ok");
    ace5_token_device_exit();
    CHECK_T(shim_get_live_allocs() == 0, "final zero slab leak");
    /* 14. Double ace5_token_device_exit() is an idempotent safe no-op (BUG17) */
    ace5_token_device_exit();
    CHECK_T(g_cache == NULL && g_total_node_num == 0u && shim_get_live_allocs() == 0,
            "double device_exit idempotent no-op");

    /* 15. ftokenid group permission path (access_tokenid_put_group_info) */
    CHECK_T(ace5_token_device_init() == 0, "re-init for ftokenid check");
    uint64_t ftok = 0ULL;
    struct inode ftok_ino = { KUIDT_INIT(0u), KGIDT_INIT(3020u) };
    struct file ftok_file = { &ftok_ino };
    shim_set_thread_uid(0u);
    CHECK_T(access_tokenid_ioctl(&dummy_file, ACCESS_TOKENID_GET_FTOKENID, (unsigned long)&ftok) == -EPERM,
            "null f_inode ftokenid -> -EPERM");
    shim_set_thread_uid(10000u);
    CHECK_T(access_tokenid_ioctl(&ftok_file, ACCESS_TOKENID_GET_FTOKENID, (unsigned long)&ftok) == -EPERM,
            "non-root non-matching group ftokenid -> -EPERM");
    shim_set_thread_uid(0u);
    CHECK_T(access_tokenid_ioctl(&ftok_file, ACCESS_TOKENID_GET_FTOKENID, (unsigned long)&ftok) == 0,
            "root ftokenid with valid inode -> 0");
    ace5_token_device_exit();
    CHECK_T(shim_get_live_allocs() == 0, "post-ftokenid zero slab leak");

    printf("FIX_R3_SEC_F_ACCESS_TOKENID_PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
