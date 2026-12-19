/* SPDX-License-Identifier: Apache-2.0 */
#include_next <linux/errno.h>
#ifdef __HOST_ACCESS_TOKENID_TEST__
#ifndef _R3F_SHIM_COMMON_H
#define _R3F_SHIM_COMMON_H

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#ifndef __user
#define __user
#endif
#define THIS_MODULE NULL
#define GFP_KERNEL 0
#define SLAB_HWCACHE_ALIGN 0
#define MISC_DYNAMIC_MINOR 255

typedef uint64_t u64;
typedef uint32_t u32;
typedef struct { uint32_t val; } kuid_t;
typedef struct { uint32_t val; } kgid_t;
#define KUIDT_INIT(v) ((kuid_t){ (uint32_t)(v) })
#define KGIDT_INIT(v) ((kgid_t){ (uint32_t)(v) })
#define GLOBAL_ROOT_UID KUIDT_INIT(0u)
static inline bool uid_eq(kuid_t a, kuid_t b) { return a.val == b.val; }
static inline bool gid_eq(kgid_t a, kgid_t b) { return a.val == b.val; }

struct task_struct { int dummy; };
struct inode { kuid_t i_uid; kgid_t i_gid; };
struct file { struct inode *f_inode; };
static inline struct inode *file_inode(struct file *f) {
    static struct inode s_ino = { { 0u }, { 0u } };
    return (f && f->f_inode) ? f->f_inode : &s_ino;
}
struct group_info { int ngroups; kgid_t gid[1]; };
static inline struct group_info *get_current_groups(void) {
    static struct group_info g = { 0, { { 0u } } };
    return &g;
}
static inline void put_group_info(struct group_info *g) { (void)g; }

static _Thread_local uint32_t g_shim_uid = 0u;
static struct task_struct g_shim_task = { 0 };
#define current (&g_shim_task)
static inline void shim_set_thread_uid(uint32_t u) { g_shim_uid = u; }
static inline kuid_t current_uid(void) { return KUIDT_INIT(g_shim_uid); }
static inline uint32_t __kuid_val(kuid_t k) { return k.val; }
static inline uint32_t __kgid_val(kgid_t k) { return k.val; }

static inline unsigned long copy_from_user(void *to, const void __user *from, unsigned long n) {
    if (!from || !to) return n;
    memcpy(to, from, n);
    return 0;
}
static inline unsigned long copy_to_user(void __user *to, const void *from, unsigned long n) {
    if (!from || !to) return n;
    memcpy(to, from, n);
    return 0;
}

typedef pthread_rwlock_t rwlock_t;
#define DEFINE_RWLOCK(name) static rwlock_t name = PTHREAD_RWLOCK_INITIALIZER
static inline void read_lock(rwlock_t *l) { (void)pthread_rwlock_rdlock(l); }
static inline void read_unlock(rwlock_t *l) { (void)pthread_rwlock_unlock(l); }
static inline void write_lock(rwlock_t *l) { (void)pthread_rwlock_wrlock(l); }
static inline void write_unlock(rwlock_t *l) { (void)pthread_rwlock_unlock(l); }

static _Atomic int g_shim_pr_err_cnt = 0;
static _Atomic int g_shim_live_allocs = 0;
static _Atomic int g_shim_seq = 0;
static _Atomic int g_shim_cache_seq = 0;
static _Atomic int g_shim_misc_seq = 0;

static inline void shim_reset_stats(void) {
    atomic_store(&g_shim_pr_err_cnt, 0);
    atomic_store(&g_shim_live_allocs, 0);
    atomic_store(&g_shim_seq, 0);
    atomic_store(&g_shim_cache_seq, 0);
    atomic_store(&g_shim_misc_seq, 0);
}
static inline int shim_get_pr_err_count(void) { return atomic_load(&g_shim_pr_err_cnt); }
static inline int shim_get_live_allocs(void) { return atomic_load(&g_shim_live_allocs); }
static inline int shim_get_cache_before_misc(void) {
    int cs = atomic_load(&g_shim_cache_seq);
    int ms = atomic_load(&g_shim_misc_seq);
    return (cs > 0 && ms > 0 && cs < ms) ? 1 : 0;
}

#define pr_info(...) do { (void)0; } while (0)
#define pr_err(...) do { atomic_fetch_add(&g_shim_pr_err_cnt, 1); } while (0)
#define pr_err_ratelimited(...) do { atomic_fetch_add(&g_shim_pr_err_cnt, 1); } while (0)

struct kmem_cache { size_t obj_size; };
static inline struct kmem_cache *kmem_cache_create(const char *name, size_t sz, size_t align,
                                                   unsigned long flags, void (*ctor)(void *)) {
    (void)name; (void)align; (void)flags; (void)ctor;
    atomic_store(&g_shim_cache_seq, atomic_fetch_add(&g_shim_seq, 1) + 1);
    struct kmem_cache *c = (struct kmem_cache *)malloc(sizeof(*c));
    if (c) c->obj_size = sz;
    return c;
}
static inline void *kmem_cache_zalloc(struct kmem_cache *c, int flags) {
    (void)flags;
    if (!c) return NULL;
    void *p = calloc(1u, c->obj_size);
    if (p) atomic_fetch_add(&g_shim_live_allocs, 1);
    return p;
}
static inline void kmem_cache_free(struct kmem_cache *c, void *p) {
    (void)c;
    if (p) {
        atomic_fetch_sub(&g_shim_live_allocs, 1);
        free(p);
    }
}
static inline void kmem_cache_destroy(struct kmem_cache *c) { free(c); }

struct file_operations {
    void *owner;
    long (*unlocked_ioctl)(struct file *, unsigned int, unsigned long);
    long (*compat_ioctl)(struct file *, unsigned int, unsigned long);
};
struct miscdevice {
    int minor;
    const char *name;
    const struct file_operations *fops;
    unsigned short mode;
};
static inline int misc_register(struct miscdevice *m) {
    (void)m;
    atomic_store(&g_shim_misc_seq, atomic_fetch_add(&g_shim_seq, 1) + 1);
    return 0;
}
static inline void misc_deregister(struct miscdevice *m) { (void)m; }

#ifndef TIOCGWINSZ
#define TIOCGWINSZ 0x5413u
#endif
#ifndef TCGETS
#define TCGETS 0x5401u
#endif
#ifndef TCGETA
#define TCGETA 0x5405u
#endif
#ifndef TIOCGPGRP
#define TIOCGPGRP 0x540fu
#endif
#ifndef TIOCGSID
#define TIOCGSID 0x5429u
#endif
#ifndef FIONREAD
#define FIONREAD 0x541bu
#endif
#ifndef TCGETS2
#define TCGETS2 0x802c542au
#endif

#endif
#endif /* __HOST_ACCESS_TOKENID_TEST__ */
