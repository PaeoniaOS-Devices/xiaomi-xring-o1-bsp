/* SPDX-License-Identifier: Apache-2.0
 * dijun_ese_bridge.c - Bionic Sidecar eSE Bridge Daemon (/vendor/bin/dijun_ese_bridge)
 *
 * Bridges OHOS secure_element_host (libsecure_element_ca.z.so over /dev/unix/socket/dijun/ese.v1)
 * to OS4.0.5.0 android.hardware.secure_element.ISecureElement/eSE1 (MiTEE GP eSE / xiaomi_nfcese)
 * via dynamic dlopen("libbinder_ndk.so") so DT_NEEDED stays [libdl.so, libc.so].
 *
 * Strict Hardware & Security Contract:
 *   1. BUG-NFC-3A: ZERO direct access/open/ioctl/close on /dev/nxp-nci (prevents kernel
 *      nfc_dev_flush() from killing dijun_nfc_bridge's RX thread). Any eSE power/reset
 *      assistance is proxied over /dev/unix/socket/dijun/nfc.v1 (DIJUN_NFC_MSG_ESE_POWER_CTL).
 *   2. BUG-NFC-3B: ZERO synthetic ATR, ZERO fake transit FCI, ZERO fake balance, ZERO mock
 *      APDU fallback. Strictly Fail-Closed (DIJUN_SE_ERR_UNAVAILABLE) whenever real
 *      ISecureElement/eSE1 Binder service is unavailable.
 *   3. BH13: Pure blocking poll(-1) with signal self-pipe (0% idle CPU).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_nfc_hce_proto.h"

#define ESE_BRIDGE_TAG          "w49f-t5-ese-failclosed-20261130"
#define ESE_DIAG_CAP_BYTES      (128 * 1024)
#define ESE_MAX_LOGICAL_CHANS   4U
#define ESE_MAX_ACTIVE_CLIENTS  64U
#define AIDL_FLAG_CLEAR_BUF     0x10000000U

#define ESE_AIDL_SVC_NAME       "android.hardware.secure_element.ISecureElement/eSE1"

enum ese_aidl_tx {
    ESE_TX_CLOSE_CHANNEL       = 1,
    ESE_TX_GET_ATR             = 2,
    ESE_TX_INIT                = 3,
    ESE_TX_IS_CARD_PRESENT     = 4,
    ESE_TX_OPEN_BASIC_CHANNEL  = 5,
    ESE_TX_OPEN_LOGICAL_CHAN   = 6,
    ESE_TX_RESET               = 7,
    ESE_TX_TRANSMIT            = 8,
};

struct ese_cfg {
    const char *sock_path;
    const char *nfc_sock_path;
    const char *dev_path;
    const char *ready_file;
    const char *diag_log;
    const char *metrics_out;
    int force_unavail;
    int once_mode;
    uid_t extra_uid;
    int has_extra_uid;
};

/* Minimal dynamic libbinder_ndk.so vtable (zero DT_NEEDED on libbinder_ndk.so) */
struct AIBinder;
struct AParcel;
typedef int32_t binder_status_t;
typedef int32_t (*fn_alloc_byte_arr)(void *data, int32_t len, int8_t **out_buf);

struct binder_api {
    void *dl;
    int   loaded;
    struct AIBinder *(*AServiceManager_checkService)(const char *instance);
    void (*AIBinder_decStrong)(struct AIBinder *binder);
    bool (*AIBinder_isAlive)(const struct AIBinder *binder);
    binder_status_t (*AIBinder_prepareTransaction)(struct AIBinder *binder, struct AParcel **in);
    binder_status_t (*AIBinder_transact)(struct AIBinder *binder, uint32_t code,
                                         struct AParcel **in, struct AParcel **out, uint32_t flags);
    void (*AParcel_delete)(struct AParcel *parcel);
    binder_status_t (*AParcel_writeByte)(struct AParcel *parcel, int8_t v);
    binder_status_t (*AParcel_writeByteArray)(struct AParcel *parcel, const int8_t *arr, int32_t len);
    binder_status_t (*AParcel_writeStrongBinder)(struct AParcel *parcel, struct AIBinder *binder);
    binder_status_t (*AParcel_readInt32)(const struct AParcel *parcel, int32_t *v);
    binder_status_t (*AParcel_readBool)(const struct AParcel *parcel, bool *v);
    binder_status_t (*AParcel_readByte)(const struct AParcel *parcel, int8_t *v);
    binder_status_t (*AParcel_readByteArray)(const struct AParcel *parcel, void *data, fn_alloc_byte_arr alloc);
};

struct byte_vec_ctx {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
};

static int32_t byte_vec_alloc(void *data, int32_t len, int8_t **out_buf)
{
    struct byte_vec_ctx *v = (struct byte_vec_ctx *)data;
    if (!v || !out_buf) return -1;
    if (len < 0) {
        v->len = 0U;
        *out_buf = NULL;
        return 0;
    }
    if ((uint32_t)len > v->cap) return -1;
    v->len = (uint32_t)len;
    *out_buf = (int8_t *)v->buf;
    return 0;
}

static sig_atomic_t g_stop = 0;
static int g_stop_wfd = -1;
static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_diag_capped = 0;

static inline int is_stopped(void)
{
    return __atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) != 0;
}

static void ese_diag_log(const struct ese_cfg *cfg, const char *fmt, ...)
{
    const char *path = (cfg && cfg->diag_log && cfg->diag_log[0]) ? cfg->diag_log : "/data/vendor/ese_bridge_diag.log";
    pthread_mutex_lock(&g_diag_mu);
    if (g_diag_capped) {
        pthread_mutex_unlock(&g_diag_mu);
        return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size >= ESE_DIAG_CAP_BYTES) {
            static const char cap[] = "[ese-bridge] capped=1 (128KiB limit reached)\n";
            (void)write(fd, cap, sizeof(cap) - 1U);
            g_diag_capped = 1;
            close(fd);
            pthread_mutex_unlock(&g_diag_mu);
            return;
        }
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        (void)clock_gettime(CLOCK_BOOTTIME, &ts);
        char buf[384];
        int pfx = snprintf(buf, sizeof(buf), "[%lld.%06ld] ", (long long)ts.tv_sec, (long)(ts.tv_nsec / 1000L));
        if (pfx < 0) pfx = 0;
        if ((size_t)pfx >= sizeof(buf)) pfx = (int)(sizeof(buf) - 1U);
        va_list ap;
        va_start(ap, fmt);
        int body = vsnprintf(buf + pfx, sizeof(buf) - (size_t)pfx, fmt, ap);
        va_end(ap);
        size_t total = (size_t)pfx + (body > 0 ? (size_t)body : 0U);
        if (total >= sizeof(buf) - 1U) total = sizeof(buf) - 2U;
        buf[total++] = '\n';
        (void)write(fd, buf, total);
        close(fd);
    }
    pthread_mutex_unlock(&g_diag_mu);
}

__attribute__((unused))
static void on_sig(int sig)
{
    (void)sig;
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    if (g_stop_wfd >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_stop_wfd, &b, 1U);
        (void)w;
    }
}

__attribute__((unused))
static int ensure_parent_dir(const char *path)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash) return 0;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n == 0) return -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* BUG-NFC-3A: Proxy eSE power/cold-reset through nfc.v1 UDS to sole owner dijun_nfc_bridge.
 * NEVER open or close NFC character device from dijun_ese_bridge! */
static int ese_proxy_nfc_power_ctl(const char *nfc_sock_path, int32_t ese_pwr_arg)
{
    if (!nfc_sock_path || !nfc_sock_path[0]) return -ENOENT;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    if (strlen(nfc_sock_path) >= sizeof(sun.sun_path)) return -ENAMETOOLONG;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", nfc_sock_path);
    if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct dijun_nfc_hdr req, rep;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_NFC_MAGIC;
    req.type = DIJUN_NFC_MSG_ESE_POWER_CTL;
    req.arg0 = ese_pwr_arg;
    req.seq = 1U;
    req.payload_len = 0U;

    int rc = -EIO;
    if (write_full(fd, &req, sizeof(req)) == 0 &&
        read_full(fd, &rep, sizeof(rep)) == 0 &&
        rep.magic == DIJUN_NFC_MAGIC &&
        rep.type == DIJUN_NFC_MSG_REPLY) {
        rc = rep.arg0;
    }
    close(fd);
    return rc;
}

static void binder_api_load(struct binder_api *b)
{
    memset(b, 0, sizeof(*b));
    const char *lib_path = getenv("DIJUN_BINDER_NDK_PATH");
    if (!lib_path || !lib_path[0]) lib_path = "libbinder_ndk.so";
    b->dl = dlopen(lib_path, RTLD_LAZY | RTLD_LOCAL);
    if (!b->dl) return;
    b->AServiceManager_checkService = (struct AIBinder *(*)(const char *))dlsym(b->dl, "AServiceManager_checkService");
    b->AIBinder_decStrong           = (void (*)(struct AIBinder *))dlsym(b->dl, "AIBinder_decStrong");
    b->AIBinder_isAlive             = (bool (*)(const struct AIBinder *))dlsym(b->dl, "AIBinder_isAlive");
    b->AIBinder_prepareTransaction  = (binder_status_t (*)(struct AIBinder *, struct AParcel **))dlsym(b->dl, "AIBinder_prepareTransaction");
    b->AIBinder_transact            = (binder_status_t (*)(struct AIBinder *, uint32_t, struct AParcel **, struct AParcel **, uint32_t))dlsym(b->dl, "AIBinder_transact");
    b->AParcel_delete               = (void (*)(struct AParcel *))dlsym(b->dl, "AParcel_delete");
    b->AParcel_writeByte            = (binder_status_t (*)(struct AParcel *, int8_t))dlsym(b->dl, "AParcel_writeByte");
    b->AParcel_writeByteArray       = (binder_status_t (*)(struct AParcel *, const int8_t *, int32_t))dlsym(b->dl, "AParcel_writeByteArray");
    b->AParcel_writeStrongBinder    = (binder_status_t (*)(struct AParcel *, struct AIBinder *))dlsym(b->dl, "AParcel_writeStrongBinder");
    b->AParcel_readInt32            = (binder_status_t (*)(const struct AParcel *, int32_t *))dlsym(b->dl, "AParcel_readInt32");
    b->AParcel_readBool             = (binder_status_t (*)(const struct AParcel *, bool *))dlsym(b->dl, "AParcel_readBool");
    b->AParcel_readByte             = (binder_status_t (*)(const struct AParcel *, int8_t *))dlsym(b->dl, "AParcel_readByte");
    b->AParcel_readByteArray        = (binder_status_t (*)(const struct AParcel *, void *, fn_alloc_byte_arr))dlsym(b->dl, "AParcel_readByteArray");

    if (b->AServiceManager_checkService && b->AIBinder_decStrong && b->AIBinder_isAlive &&
        b->AIBinder_prepareTransaction && b->AIBinder_transact && b->AParcel_delete &&
        b->AParcel_writeByte && b->AParcel_writeByteArray &&
        b->AParcel_readInt32 && b->AParcel_readBool && b->AParcel_readByte && b->AParcel_readByteArray) {
        b->loaded = 1;
    } else {
        dlclose(b->dl);
        b->dl = NULL;
    }
}

struct ese_client_slot {
    int       in_use;
    int       exited;
    int       cfd;
    pthread_t tid;
};

struct ese_state {
    const struct ese_cfg *cfg;
    struct binder_api bapi;
    struct AIBinder *hw_svc;
    int initialized;
    uint32_t init_ref_count;
    uint64_t init_cids[ESE_MAX_ACTIVE_CLIENTS];
    int hw_online;
    int basic_open;
    uint64_t basic_owner_cid;
    uint8_t logical_open[ESE_MAX_LOGICAL_CHANS];
    uint64_t logical_owner_cid[ESE_MAX_LOGICAL_CHANS];
    uint64_t next_client_id;
    uint32_t reaped_channels;
    uint32_t nfc_pwr_proxy_calls;
    pthread_mutex_t mu;

    /* P1-19: Active client connection registry for ordered drain before dlclose/destroy */
    pthread_mutex_t client_mu;
    pthread_cond_t  client_cv;
    int             clients_stopping;
    uint32_t        active_clients;
    struct ese_client_slot clients[ESE_MAX_ACTIVE_CLIENTS];
};

static int hw_try_connect_locked(struct ese_state *st)
{
    if (st->cfg->force_unavail) {
        st->hw_online = 0;
        return 0;
    }
    if (st->hw_svc && st->bapi.loaded && st->bapi.AIBinder_isAlive(st->hw_svc)) {
        st->hw_online = 1;
        return 1;
    }
    if (st->hw_svc && st->bapi.loaded) {
        st->bapi.AIBinder_decStrong(st->hw_svc);
        st->hw_svc = NULL;
        /* Stage 5A R5 [P2-1]: Remote Binder died/restarted; purge stale channel ownership
         * and initialization refs so no client acts on dead server handles. */
        st->initialized = 0;
        st->init_ref_count = 0U;
        memset(st->init_cids, 0, sizeof(st->init_cids));
        st->basic_open = 0;
        st->basic_owner_cid = 0ULL;
        memset(st->logical_open, 0, sizeof(st->logical_open));
        memset(st->logical_owner_cid, 0, sizeof(st->logical_owner_cid));
    }
    st->hw_online = 0;
    if (!st->bapi.loaded) {
        binder_api_load(&st->bapi);
        if (!st->bapi.loaded) return 0;
    }

    st->hw_svc = st->bapi.AServiceManager_checkService(ESE_AIDL_SVC_NAME);
    if (st->hw_svc && st->bapi.AIBinder_isAlive(st->hw_svc)) {
        st->hw_online = 1;
        return 1;
    }
    if (st->hw_svc) {
        st->bapi.AIBinder_decStrong(st->hw_svc);
        st->hw_svc = NULL;
    }
    return 0;
}

static int hw_aidl_get_atr_locked(struct ese_state *st, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_GET_ATR, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    if (tr != 0 || !reply) {
        if (reply) st->bapi.AParcel_delete(reply);
        return DIJUN_SE_ERR_IO;
    }
    int32_t ex = -1;
    struct byte_vec_ctx bv = { .buf = out, .cap = cap, .len = 0U };
    int rc = DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0 &&
        st->bapi.AParcel_readByteArray(reply, &bv, byte_vec_alloc) == 0 && bv.len > 0U) {
        *out_len = bv.len;
        rc = DIJUN_SE_OK;
    }
    st->bapi.AParcel_delete(reply);
    return rc;
}

static int hw_aidl_transmit_locked(struct ese_state *st, const uint8_t *cmd, uint32_t cmd_len,
                                   uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_writeByteArray(in, (const int8_t *)cmd, (int32_t)cmd_len) != 0) {
        st->bapi.AParcel_delete(in);
        return DIJUN_SE_ERR_IO;
    }
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_TRANSMIT, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    if (tr != 0 || !reply) {
        if (reply) st->bapi.AParcel_delete(reply);
        return DIJUN_SE_ERR_IO;
    }
    int32_t ex = -1;
    struct byte_vec_ctx bv = { .buf = out, .cap = cap, .len = 0U };
    int rc = DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0 &&
        st->bapi.AParcel_readByteArray(reply, &bv, byte_vec_alloc) == 0 && bv.len >= 2U) {
        *out_len = bv.len;
        rc = DIJUN_SE_OK;
    }
    st->bapi.AParcel_delete(reply);
    return rc;
}

static int hw_aidl_open_basic_locked(struct ese_state *st, const uint8_t *aid, uint32_t aid_len,
                                     uint8_t p2, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_writeByteArray(in, (const int8_t *)aid, (int32_t)aid_len) != 0 ||
        st->bapi.AParcel_writeByte(in, (int8_t)p2) != 0) {
        st->bapi.AParcel_delete(in);
        return DIJUN_SE_ERR_IO;
    }
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_OPEN_BASIC_CHANNEL, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    if (tr != 0 || !reply) {
        if (reply) st->bapi.AParcel_delete(reply);
        return DIJUN_SE_ERR_IO;
    }
    int32_t ex = -1;
    struct byte_vec_ctx bv = { .buf = out, .cap = cap, .len = 0U };
    int rc = DIJUN_SE_ERR_NO_SUCH_ELEMENT;
    if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0 &&
        st->bapi.AParcel_readByteArray(reply, &bv, byte_vec_alloc) == 0 && bv.len >= 2U) {
        *out_len = bv.len;
        rc = DIJUN_SE_OK;
    }
    st->bapi.AParcel_delete(reply);
    return rc;
}

static int hw_aidl_open_logical_locked(struct ese_state *st, const uint8_t *aid, uint32_t aid_len,
                                       uint8_t p2, uint8_t *out, uint32_t cap, uint32_t *out_len,
                                       uint8_t *out_chan)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_writeByteArray(in, (const int8_t *)aid, (int32_t)aid_len) != 0 ||
        st->bapi.AParcel_writeByte(in, (int8_t)p2) != 0) {
        st->bapi.AParcel_delete(in);
        return DIJUN_SE_ERR_IO;
    }
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_OPEN_LOGICAL_CHAN, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    if (tr != 0 || !reply) {
        if (reply) st->bapi.AParcel_delete(reply);
        return DIJUN_SE_ERR_IO;
    }
    int32_t ex = -1, has_parcel = 0, psize = 0;
    int8_t ch = 0;
    struct byte_vec_ctx bv = { .buf = out, .cap = cap, .len = 0U };
    int rc = DIJUN_SE_ERR_NO_SUCH_ELEMENT;
    if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0 &&
        st->bapi.AParcel_readInt32(reply, &has_parcel) == 0 && has_parcel != 0 &&
        st->bapi.AParcel_readInt32(reply, &psize) == 0 && psize > 0 &&
        st->bapi.AParcel_readByte(reply, &ch) == 0 &&
        st->bapi.AParcel_readByteArray(reply, &bv, byte_vec_alloc) == 0 && bv.len >= 2U) {
        *out_chan = (uint8_t)ch;
        *out_len = bv.len;
        rc = DIJUN_SE_OK;
    }
    st->bapi.AParcel_delete(reply);
    return rc;
}

static int hw_aidl_close_channel_locked(struct ese_state *st, uint8_t chan)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    if (st->bapi.AParcel_writeByte(in, (int8_t)chan) != 0) {
        st->bapi.AParcel_delete(in);
        return DIJUN_SE_ERR_IO;
    }
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_CLOSE_CHANNEL, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    int rc = DIJUN_SE_ERR_IO;
    if (tr == 0 && reply) {
        int32_t ex = -1;
        if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0) rc = DIJUN_SE_OK;
    }
    if (reply) st->bapi.AParcel_delete(reply);
    return rc;
}

static int hw_aidl_reset_locked(struct ese_state *st)
{
    if (!hw_try_connect_locked(st)) return DIJUN_SE_ERR_UNAVAILABLE;
    struct AParcel *in = NULL, *reply = NULL;
    if (st->bapi.AIBinder_prepareTransaction(st->hw_svc, &in) != 0) return DIJUN_SE_ERR_IO;
    binder_status_t tr = st->bapi.AIBinder_transact(st->hw_svc, ESE_TX_RESET, &in, &reply, AIDL_FLAG_CLEAR_BUF);
    int rc = DIJUN_SE_ERR_IO;
    if (tr == 0 && reply) {
        int32_t ex = -1;
        if (st->bapi.AParcel_readInt32(reply, &ex) == 0 && ex == 0) rc = DIJUN_SE_OK;
    }
    if (reply) st->bapi.AParcel_delete(reply);
    return rc;
}

static int ese_init_ref_add_locked(struct ese_state *st, uint64_t client_id)
{
    if (!st || client_id == 0ULL) return DIJUN_SE_ERR_INVALID_ARG;
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->init_cids[i] == client_id) {
            st->initialized = 1;
            return DIJUN_SE_OK;
        }
    }
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->init_cids[i] == 0ULL) {
            st->init_cids[i] = client_id;
            st->init_ref_count++;
            st->initialized = 1;
            return DIJUN_SE_OK;
        }
    }
    return DIJUN_SE_ERR_UNAVAILABLE;
}

static void ese_init_ref_remove_locked(struct ese_state *st, uint64_t client_id)
{
    if (!st || client_id == 0ULL) return;
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->init_cids[i] == client_id) {
            st->init_cids[i] = 0ULL;
            if (st->init_ref_count > 0U) {
                st->init_ref_count--;
            }
            break;
        }
    }
    if (st->init_ref_count == 0U) {
        st->initialized = 0;
    }
}

static uint32_t ese_reap_client_channels_locked(struct ese_state *st, uint64_t client_id, int close_hw)
{
    if (!st || client_id == 0ULL) return 0U;
    uint32_t reaped = 0U;
    if (st->basic_open && st->basic_owner_cid == client_id) {
        if (close_hw) (void)hw_aidl_close_channel_locked(st, 0U);
        st->basic_open = 0;
        st->basic_owner_cid = 0ULL;
        reaped++;
    }
    for (uint32_t i = 0U; i < ESE_MAX_LOGICAL_CHANS; ++i) {
        if (st->logical_open[i] && st->logical_owner_cid[i] == client_id) {
            if (close_hw) (void)hw_aidl_close_channel_locked(st, (uint8_t)(i + 1U));
            st->logical_open[i] = 0U;
            st->logical_owner_cid[i] = 0ULL;
            reaped++;
        }
    }
    st->reaped_channels += reaped;
    return reaped;
}

static void ese_reap_client_channels(struct ese_state *st, uint64_t client_id)
{
    if (!st || client_id == 0ULL) return;
    pthread_mutex_lock(&st->mu);
    uint32_t reaped = ese_reap_client_channels_locked(st, client_id, 1);
    ese_init_ref_remove_locked(st, client_id);
    uint32_t total_reaped = st->reaped_channels;
    pthread_mutex_unlock(&st->mu);
    if (reaped > 0U) {
        ese_diag_log(st->cfg, "channel_reaper cid=%llu reaped=%u total_reaped=%u",
                     (unsigned long long)client_id, reaped, total_reaped);
    }
}

static int handle_ese_request(struct ese_state *st,
                              uint64_t client_id,
                              const struct dijun_ese_hdr *req,
                              const uint8_t *payload,
                              uint8_t *resp_buf, uint32_t resp_cap,
                              uint32_t *out_len, uint8_t *out_chan,
                              uint8_t *out_flags)
{
    *out_len = 0U;
    *out_chan = 0U;
    if (out_flags) *out_flags = 0U;

    /* Proxy eSE power-on request over nfc.v1 UDS outside state lock on INIT/RESET */
    if ((req->type == DIJUN_ESE_MSG_INIT || req->type == DIJUN_ESE_MSG_RESET) &&
        st->cfg && st->cfg->nfc_sock_path && st->cfg->nfc_sock_path[0]) {
        int32_t pwr_op = (req->type == DIJUN_ESE_MSG_RESET)
                             ? (int32_t)DIJUN_ESE_CLD_RST
                             : (int32_t)DIJUN_ESE_PWR_ON;
        if (ese_proxy_nfc_power_ctl(st->cfg->nfc_sock_path, pwr_op) == 0) {
            pthread_mutex_lock(&st->mu);
            st->nfc_pwr_proxy_calls++;
            pthread_mutex_unlock(&st->mu);
        }
    }

    pthread_mutex_lock(&st->mu);

    int rc = DIJUN_SE_ERR_UNAVAILABLE;
    int avail = hw_try_connect_locked(st);

    switch (req->type) {
    case DIJUN_ESE_MSG_PING:
        rc = DIJUN_SE_OK;
        break;

    case DIJUN_ESE_MSG_ON_START:
        rc = DIJUN_SE_OK;
        break;

    case DIJUN_ESE_MSG_INIT:
        if (!avail) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            /* Multi-client isolation: INIT is idempotent once initialized so a second
             * client (e.g. dijun_anco_s4b_uwb_ese_broker) NEVER wipes active global
             * basic_open / logical_open[] tracking belonging to se_service or other clients. */
            int was_init = st->initialized;
            rc = ese_init_ref_add_locked(st, client_id);
            if (rc == DIJUN_SE_OK && !was_init) {
                st->basic_open = 0;
                st->basic_owner_cid = 0ULL;
                memset(st->logical_open, 0, sizeof(st->logical_open));
                memset(st->logical_owner_cid, 0, sizeof(st->logical_owner_cid));
            }
        }
        break;

    case DIJUN_ESE_MSG_UNINIT:
        /* Stage 5A R5 [P2-1]: Release ONLY caller cid's channels and decrement its init ref. */
        (void)ese_reap_client_channels_locked(st, client_id, avail);
        ese_init_ref_remove_locked(st, client_id);
        rc = DIJUN_SE_OK;
        break;

    case DIJUN_ESE_MSG_IS_PRESENT:
        resp_buf[0] = (uint8_t)(avail ? 1U : 0U);
        *out_len = 1U;
        rc = DIJUN_SE_OK;
        break;

    case DIJUN_ESE_MSG_GET_ATR:
        /* BUG-NFC-3B: Strictly Fail-Closed when real eSE1 service is unavailable */
        if (!avail) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            rc = hw_aidl_get_atr_locked(st, resp_buf, resp_cap, out_len);
        }
        break;

    case DIJUN_ESE_MSG_OPEN_BASIC:
        if (!avail || !st->initialized) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            rc = hw_aidl_open_basic_locked(st, payload, req->payload_len, req->p2_or_chan,
                                           resp_buf, resp_cap, out_len);
            if (rc == DIJUN_SE_OK) {
                st->basic_open = 1;
                st->basic_owner_cid = client_id;
            }
        }
        break;

    case DIJUN_ESE_MSG_OPEN_LOGICAL:
        if (!avail || !st->initialized) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            rc = hw_aidl_open_logical_locked(st, payload, req->payload_len, req->p2_or_chan,
                                             resp_buf, resp_cap, out_len, out_chan);
            if (rc == DIJUN_SE_OK && *out_chan >= 1U && *out_chan <= ESE_MAX_LOGICAL_CHANS) {
                st->logical_open[*out_chan - 1U] = 1U;
                st->logical_owner_cid[*out_chan - 1U] = client_id;
            }
        }
        break;

    case DIJUN_ESE_MSG_CLOSE_CHANNEL: {
        uint8_t ch = req->p2_or_chan;
        if (!avail) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            rc = hw_aidl_close_channel_locked(st, ch);
            if (rc == DIJUN_SE_OK) {
                if (ch == 0U) {
                    st->basic_open = 0;
                    st->basic_owner_cid = 0ULL;
                } else if (ch >= 1U && ch <= ESE_MAX_LOGICAL_CHANS) {
                    st->logical_open[ch - 1U] = 0U;
                    st->logical_owner_cid[ch - 1U] = 0ULL;
                }
            }
        }
        break;
    }

    case DIJUN_ESE_MSG_TRANSMIT:
        if (!avail || !st->initialized) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else if (req->payload_len < 4U) {
            rc = DIJUN_SE_ERR_INVALID_ARG;
        } else {
            rc = hw_aidl_transmit_locked(st, payload, req->payload_len, resp_buf, resp_cap, out_len);
        }
        break;

    case DIJUN_ESE_MSG_RESET:
        st->basic_open = 0;
        st->basic_owner_cid = 0ULL;
        memset(st->logical_open, 0, sizeof(st->logical_open));
        memset(st->logical_owner_cid, 0, sizeof(st->logical_owner_cid));
        if (!avail) {
            rc = DIJUN_SE_ERR_UNAVAILABLE;
        } else {
            rc = hw_aidl_reset_locked(st);
        }
        break;

    default:
        rc = DIJUN_SE_ERR_UNSUPPORTED;
        break;
    }

    if (out_flags) {
        *out_flags = (uint8_t)((st->hw_online ? 1U : 0U) | (st->basic_open ? 2U : 0U));
    }
    pthread_mutex_unlock(&st->mu);
    return rc;
}

__attribute__((unused))
static int check_peer_cred(int cli_fd, const struct ese_cfg *cfg)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(cli_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return -1;
    }
    if (cred.uid == 0U || cred.uid == DIJUN_UID_SYSTEM ||
        cred.uid == DIJUN_UID_SE_HOST || cred.uid == DIJUN_UID_SE_SERVICE ||
        cred.uid == DIJUN_UID_NFC_HOST || cred.uid == DIJUN_UID_NFC ||
        cred.uid == DIJUN_UID_ANCO_CONTAINER) {
        return 0;
    }
    if (cfg->has_extra_uid && cred.uid == cfg->extra_uid) {
        return 0;
    }
    return -1;
}

struct client_thread_arg {
    struct ese_state *st;
    int cli_fd;
    uint64_t client_id;
    int slot; /* >= 0 when registered in st->clients[] */
};

static int ese_client_should_stop(const struct ese_state *st)
{
    return (is_stopped() ||
            (st && __atomic_load_n(&st->clients_stopping, __ATOMIC_ACQUIRE) != 0)) ? 1 : 0;
}

static void *serve_client_thread(void *arg)
{
    struct client_thread_arg *ta = (struct client_thread_arg *)arg;
    struct ese_state *st = ta->st;
    int cfd = ta->cli_fd;
    uint64_t cid = ta->client_id;
    int slot = ta->slot;
    free(ta);

    uint8_t req_buf[DIJUN_ESE_MAX_PAYLOAD];
    uint8_t rsp_buf[DIJUN_ESE_MAX_PAYLOAD];

    while (!ese_client_should_stop(st)) {
        struct dijun_ese_hdr hdr;
        if (read_full(cfd, &hdr, sizeof(hdr)) != 0) break;
        if (hdr.magic != DIJUN_ESE_MAGIC || hdr.payload_len > sizeof(req_buf)) break;
        if (hdr.payload_len > 0U && read_full(cfd, req_buf, hdr.payload_len) != 0) break;

        uint32_t rsp_len = 0U;
        uint8_t out_chan = 0U;
        uint8_t out_flags = 0U;
        int rc = handle_ese_request(st, cid, &hdr, req_buf, rsp_buf, (uint32_t)sizeof(rsp_buf),
                                    &rsp_len, &out_chan, &out_flags);

        struct dijun_ese_hdr rh;
        memset(&rh, 0, sizeof(rh));
        rh.magic = DIJUN_ESE_MAGIC;
        rh.type = DIJUN_ESE_MSG_REPLY;
        rh.p2_or_chan = out_chan;
        rh.flags = out_flags;
        rh.status = rc;
        rh.seq = hdr.seq;
        rh.payload_len = rsp_len;

        if (write_full(cfd, &rh, sizeof(rh)) != 0) break;
        if (rsp_len > 0U && write_full(cfd, rsp_buf, rsp_len) != 0) break;
    }

    ese_reap_client_channels(st, cid);

    if (slot >= 0 && (uint32_t)slot < ESE_MAX_ACTIVE_CLIENTS) {
        /* Clear slot cfd under client_mu BEFORE close(cfd) to prevent fd reuse shutdown race. */
        pthread_mutex_lock(&st->client_mu);
        st->clients[slot].cfd = -1;
        pthread_mutex_unlock(&st->client_mu);
    }

    close(cfd);

    if (slot >= 0 && (uint32_t)slot < ESE_MAX_ACTIVE_CLIENTS) {
        pthread_mutex_lock(&st->client_mu);
        st->clients[slot].exited = 1;
        if (st->active_clients > 0U) st->active_clients--;
        pthread_cond_broadcast(&st->client_cv);
        pthread_mutex_unlock(&st->client_mu);
    }
    return NULL;
}

static void ese_state_init(struct ese_state *st, const struct ese_cfg *cfg)
{
    memset(st, 0, sizeof(*st));
    st->cfg = cfg;
    pthread_mutex_init(&st->mu, NULL);
    pthread_mutex_init(&st->client_mu, NULL);
    pthread_cond_init(&st->client_cv, NULL);
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        st->clients[i].cfd = -1;
    }
}

static void ese_reap_exited_clients(struct ese_state *st)
{
    pthread_t done_tids[ESE_MAX_ACTIVE_CLIENTS];
    uint32_t done_cnt = 0U;

    pthread_mutex_lock(&st->client_mu);
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->clients[i].in_use && st->clients[i].exited) {
            done_tids[done_cnt++] = st->clients[i].tid;
            st->clients[i].in_use = 0;
            st->clients[i].exited = 0;
            st->clients[i].cfd = -1;
        }
    }
    pthread_mutex_unlock(&st->client_mu);

    for (uint32_t i = 0U; i < done_cnt; ++i) {
        (void)pthread_join(done_tids[i], NULL);
    }
}

static int ese_spawn_client(struct ese_state *st, int cfd)
{
    if (!st || cfd < 0) return -EINVAL;
    ese_reap_exited_clients(st);

    struct client_thread_arg *ta = (struct client_thread_arg *)malloc(sizeof(*ta));
    if (!ta) {
        close(cfd);
        return -ENOMEM;
    }

    pthread_mutex_lock(&st->mu);
    uint64_t cid = ++st->next_client_id;
    pthread_mutex_unlock(&st->mu);

    int rc = 0;
    pthread_mutex_lock(&st->client_mu);
    if (__atomic_load_n(&st->clients_stopping, __ATOMIC_ACQUIRE) != 0 || is_stopped()) {
        rc = -ESHUTDOWN;
    } else {
        int slot = -1;
        for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
            if (!st->clients[i].in_use) {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0) {
            rc = -EAGAIN;
        } else {
            ta->st = st;
            ta->cli_fd = cfd;
            ta->client_id = cid;
            ta->slot = slot;
            st->clients[slot].in_use = 1;
            st->clients[slot].exited = 0;
            st->clients[slot].cfd = cfd;
            st->active_clients++;
            int trc = pthread_create(&st->clients[slot].tid, NULL, serve_client_thread, ta);
            if (trc != 0) {
                st->clients[slot].in_use = 0;
                st->clients[slot].cfd = -1;
                st->active_clients--;
                rc = -trc;
            }
        }
    }
    pthread_mutex_unlock(&st->client_mu);

    if (rc != 0) {
        free(ta);
        close(cfd);
    }
    return rc;
}

static void ese_stop_and_drain_clients(struct ese_state *st)
{
    if (!st) return;
    pthread_t join_tids[ESE_MAX_ACTIVE_CLIENTS];
    uint32_t join_cnt = 0U;

    pthread_mutex_lock(&st->client_mu);
    __atomic_store_n(&st->clients_stopping, 1, __ATOMIC_RELEASE);
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->clients[i].in_use && st->clients[i].cfd >= 0) {
            (void)shutdown(st->clients[i].cfd, SHUT_RDWR);
        }
    }
    while (st->active_clients > 0U) {
        pthread_cond_wait(&st->client_cv, &st->client_mu);
    }
    for (uint32_t i = 0U; i < ESE_MAX_ACTIVE_CLIENTS; ++i) {
        if (st->clients[i].in_use) {
            join_tids[join_cnt++] = st->clients[i].tid;
            st->clients[i].in_use = 0;
            st->clients[i].exited = 0;
            st->clients[i].cfd = -1;
        }
    }
    pthread_mutex_unlock(&st->client_mu);

    for (uint32_t i = 0U; i < join_cnt; ++i) {
        (void)pthread_join(join_tids[i], NULL);
    }
}

static void ese_state_destroy(struct ese_state *st)
{
    if (!st) return;
    ese_stop_and_drain_clients(st);

    pthread_mutex_lock(&st->mu);
    if (st->hw_svc && st->bapi.loaded) {
        st->bapi.AIBinder_decStrong(st->hw_svc);
        st->hw_svc = NULL;
    }
    if (st->bapi.dl) {
        dlclose(st->bapi.dl);
        st->bapi.dl = NULL;
    }
    pthread_mutex_unlock(&st->mu);

    pthread_cond_destroy(&st->client_cv);
    pthread_mutex_destroy(&st->client_mu);
    pthread_mutex_destroy(&st->mu);
}

#ifndef DIJUN_ESE_BRIDGE_EMBED
int main(int argc, char **argv)
{
    struct ese_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path = getenv("DIJUN_ESE_SOCK");
    if (!cfg.sock_path || !*cfg.sock_path) cfg.sock_path = DIJUN_ESE_SIDECAR_SOCK;
    cfg.nfc_sock_path = getenv("DIJUN_NFC_SOCK");
    if (!cfg.nfc_sock_path || !*cfg.nfc_sock_path) cfg.nfc_sock_path = DIJUN_NFC_SIDECAR_SOCK;
    cfg.dev_path = getenv("DIJUN_ESE_DEV");
    if (!cfg.dev_path || !*cfg.dev_path) cfg.dev_path = DIJUN_ESE_DEV_NODE;
    cfg.diag_log = getenv("DIJUN_ESE_BRIDGE_LOG");

    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "--sock") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--nfc-sock") == 0 && i + 1 < argc) {
            cfg.nfc_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file = argv[++i];
        } else if (strcmp(argv[i], "--diag-log") == 0 && i + 1 < argc) {
            cfg.diag_log = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            cfg.metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--mock-ese-unavailable") == 0) {
            cfg.force_unavail = 1;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once_mode = 1;
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            cfg.extra_uid = (uid_t)strtoul(argv[++i], NULL, 10);
            cfg.has_extra_uid = 1;
        }
    }

    struct ese_state st;
    ese_state_init(&st, &cfg);
    if (!cfg.force_unavail) {
        binder_api_load(&st.bapi);
    }

    int dev_ok = (access(cfg.dev_path, F_OK) == 0) ? 1 : 0;
    ese_diag_log(&cfg, "ese-bridge-build=%s pid=%d uid=%u sock=%s nfc_sock=%s binder_loaded=%d dev_ok=%d fail_closed=1",
                 ESE_BRIDGE_TAG, (int)getpid(), (unsigned)getuid(),
                 cfg.sock_path, cfg.nfc_sock_path, st.bapi.loaded, dev_ok);

    int stop_pipe[2] = { -1, -1 };
    if (pipe2(stop_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
        g_stop_wfd = stop_pipe[1];
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    ensure_parent_dir(cfg.sock_path);
    (void)unlink(cfg.sock_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        ese_state_destroy(&st);
        return 1;
    }

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) >= sizeof(sun.sun_path)) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        ese_state_destroy(&st);
        return 1;
    }
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", cfg.sock_path);

    mode_t prev_um = umask(0111);
    int brc = bind(lfd, (struct sockaddr *)&sun, sizeof(sun));
    (void)umask(prev_um);
    if (brc != 0) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        ese_state_destroy(&st);
        return 1;
    }
    if (chown(cfg.sock_path, 0, (gid_t)DIJUN_UID_SE_HOST) == 0) {
        (void)chmod(cfg.sock_path, 0660);
    }

    if (listen(lfd, 8) != 0) {
        close(lfd);
        (void)unlink(cfg.sock_path);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        ese_state_destroy(&st);
        return 1;
    }

    if (cfg.ready_file && cfg.ready_file[0]) {
        int rfd = open(cfg.ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (rfd >= 0) {
            static const char ok[] = "READY\n";
            (void)write(rfd, ok, sizeof(ok) - 1U);
            close(rfd);
        }
    }

    uint64_t loop_iters = 0ULL;
    while (!is_stopped()) {
        loop_iters++;
        struct pollfd pfds[2];
        nfds_t nf = 0;
        pfds[nf++] = (struct pollfd){ .fd = lfd, .events = POLLIN, .revents = 0 };
        if (stop_pipe[0] >= 0) {
            pfds[nf++] = (struct pollfd){ .fd = stop_pipe[0], .events = POLLIN, .revents = 0 };
        }
        /* BH13 zero-idle power invariant: pure blocking poll(-1) */
        int pr = poll(pfds, nf, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (nf > 1 && (pfds[1].revents & POLLIN)) {
            uint8_t drain[16];
            while (read(stop_pipe[0], drain, sizeof(drain)) > 0) {}
            if (is_stopped()) break;
        }
        if ((pfds[0].revents & POLLIN) == 0) continue;

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        if (check_peer_cred(cfd, &cfg) != 0) {
            close(cfd);
            continue;
        }
        if (cfg.once_mode) {
            struct client_thread_arg *ta = (struct client_thread_arg *)malloc(sizeof(*ta));
            if (!ta) {
                close(cfd);
                break;
            }
            ta->st = &st;
            ta->cli_fd = cfd;
            ta->slot = -1;
            pthread_mutex_lock(&st.mu);
            ta->client_id = ++st.next_client_id;
            pthread_mutex_unlock(&st.mu);
            serve_client_thread(ta);
            break;
        }
        (void)ese_spawn_client(&st, cfd);
    }

    g_stop_wfd = -1;
    if (stop_pipe[0] >= 0) close(stop_pipe[0]);
    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    close(lfd);
    (void)unlink(cfg.sock_path);
    ese_state_destroy(&st);

    if (cfg.metrics_out && cfg.metrics_out[0]) {
        struct timespec cput = {0, 0};
        (void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cput);
        double cpu_ms = (double)cput.tv_sec * 1000.0 + (double)cput.tv_nsec / 1000000.0;
        int mfd = open(cfg.metrics_out, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (mfd >= 0) {
            char mbuf[160];
            int mn = snprintf(mbuf, sizeof(mbuf),
                              "loop_iterations=%llu\ncpu_time_ms=%.3f\n",
                              (unsigned long long)loop_iters, cpu_ms);
            if (mn > 0) (void)write(mfd, mbuf, (size_t)mn);
            close(mfd);
        }
    }
    return 0;
}
#endif /* DIJUN_ESE_BRIDGE_EMBED */
