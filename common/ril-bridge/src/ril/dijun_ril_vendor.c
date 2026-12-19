/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun MediaTek T800 5G Dual-SIM Vendor RIL Plugin (`libdijun_ril_vendor.z.so`)
 *
 * Target: `/vendor/lib64/libdijun_ril_vendor.z.so` (`aarch64-linux-ohos` musl)
 * Loaded by HMOS 207.0.0.115 `riladapter_host` (`libhril_hdf.z.so` -> `RilInitOps`)
 *
 * Dual Operating Modes:
 *   1. Default Sidecar Mode: Bridges all 6 `HRil*Ops` tables for `slotId=0,1`
 *      over `/dev/unix/socket/dijun/ril.v1` (24B `SOCK_SEQPACKET` frames) to
 *      Bionic `[vendor]` `dijun_ril_bridge` -> `mtkfusionrild` (`IRadio V3` /
 *      `IRadioIms V2`) or `/dev/wwanD0AT` / `/dev/wwan0at0` AT+URC engine, plus
 *      automatic VoNR/VoLTE audio call-state notification to `audio.v1`.
 *   2. Stage M1 Direct 3GPP AT Probe Mode: When `DIJUN_RIL_AT_DEV` env or
 *      `/data/vendor/dijun/ril_at_dev.conf` specifies `/dev/wwanD0AT` or
 *      `/dev/wwan0at0` (or test PTY), speaks 3GPP TS 27.007 AT commands
 *      directly, handling no-SIM (`CARDSTATE_ABSENT`) cleanly.
 *
 * Safety Discipline:
 *   Zero `abort`, `assert`, `exit`, `_exit`, or `quick_exit` calls anywhere.
 * ============================================================================ */

#include "hril_dijun_abi.h"
#include "ril_wire_protocol.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#if !defined(__clang__)
#include <stdatomic.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#if defined(__OHOS__)
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...);
#define RIL_LOGI(fmt, ...) (void)HiLogPrint(3, 4, 0xD001F08u, "DijunRilVendor", "%{public}s: " fmt, __func__, ##__VA_ARGS__)
#define RIL_LOGE(fmt, ...) (void)HiLogPrint(3, 6, 0xD001F08u, "DijunRilVendor", "%{public}s: " fmt, __func__, ##__VA_ARGS__)
#else
#define RIL_LOGI(fmt, ...) ((void)0)
#define RIL_LOGE(fmt, ...) ((void)0)
#endif

#define PENDING_CAP 128

struct pending_req_slot {
    int in_use;
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t aux0;
    uint16_t wire_opcode;
    uint32_t seq_id;
    int64_t created_ms;
    ReqDataInfo *orig_req;
};

struct at_call_entry {
    int active;
    int state; /* 0=ACTIVE, 2=DIALING, 4=INCOMING */
    char number[64];
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_at_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sync_query_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_sync_query_cv = PTHREAD_COND_INITIALIZER;

static struct HRilReport g_report;
static _Atomic int g_has_report = 0;

struct ril_sock_handle {
    int fd;
    uint64_t conn_gen;
    int refcnt;
};

struct ril_cancel_ctx {
    int rfd;
    int wfd;
    uint64_t gen;
    int refcnt;
};

static struct ril_sock_handle *g_sock_cur = NULL;
static struct ril_cancel_ctx *g_cancel_cur = NULL;
static uint64_t g_conn_gen = 0;
static uint64_t g_cancel_gen = 1;
static int g_active_io_ops = 0;
static pthread_cond_t g_io_ops_cv = PTHREAD_COND_INITIALIZER;
static int g_connect_timeout_ms = 2000;
static int g_send_timeout_ms = 2000;
static pthread_t g_rx_thread;
static int g_rx_running = 0;
static int g_stop_flag = 0;
static uint32_t g_seq_gen = 1;

static void ril_set_fd_cloexec_nonblock(int fd)
{
    if (fd < 0) {
        return;
    }
    int fdf = fcntl(fd, F_GETFD, 0);
    if (fdf >= 0) {
        (void)fcntl(fd, F_SETFD, fdf | FD_CLOEXEC);
    }
    int flf = fcntl(fd, F_GETFL, 0);
    if (flf >= 0) {
        (void)fcntl(fd, F_SETFL, flf | O_NONBLOCK);
    }
}

static struct ril_sock_handle *ril_sock_acquire_locked(void)
{
    if (!g_sock_cur) {
        return NULL;
    }
    __atomic_fetch_add(&g_sock_cur->refcnt, 1, __ATOMIC_ACQ_REL);
    return g_sock_cur;
}

static void ril_sock_release(struct ril_sock_handle *h)
{
    if (!h) {
        return;
    }
    if (__atomic_fetch_sub(&h->refcnt, 1, __ATOMIC_ACQ_REL) == 1) {
        if (h->fd >= 0) {
            close(h->fd);
            h->fd = -1;
        }
        free(h);
    }
}

static struct ril_sock_handle *ril_sock_invalidate_locked(struct ril_sock_handle *target)
{
    if (!g_sock_cur) {
        return NULL;
    }
    if (target != NULL && g_sock_cur != target) {
        return NULL;
    }
    struct ril_sock_handle *old = g_sock_cur;
    g_sock_cur = NULL;
    if (old->fd >= 0) {
        (void)shutdown(old->fd, SHUT_RDWR);
    }
    return old;
}

static struct ril_cancel_ctx *ril_cancel_acquire_locked(void)
{
    if (!g_cancel_cur) {
        struct ril_cancel_ctx *c = (struct ril_cancel_ctx *)calloc(1, sizeof(*c));
        if (!c) {
            return NULL;
        }
        int pfds[2] = {-1, -1};
        if (pipe(pfds) != 0) {
            free(c);
            return NULL;
        }
        ril_set_fd_cloexec_nonblock(pfds[0]);
        ril_set_fd_cloexec_nonblock(pfds[1]);
        c->rfd = pfds[0];
        c->wfd = pfds[1];
        c->gen = g_cancel_gen;
        __atomic_store_n(&c->refcnt, 1, __ATOMIC_RELEASE);
        g_cancel_cur = c;
    }
    __atomic_fetch_add(&g_cancel_cur->refcnt, 1, __ATOMIC_ACQ_REL);
    return g_cancel_cur;
}

static void ril_cancel_release(struct ril_cancel_ctx *c)
{
    if (!c) {
        return;
    }
    if (__atomic_fetch_sub(&c->refcnt, 1, __ATOMIC_ACQ_REL) == 1) {
        if (c->rfd >= 0) {
            close(c->rfd);
            c->rfd = -1;
        }
        if (c->wfd >= 0) {
            close(c->wfd);
            c->wfd = -1;
        }
        free(c);
    }
}

static struct ril_cancel_ctx *ril_cancel_trigger_locked(void)
{
    g_cancel_gen++;
    struct ril_cancel_ctx *old = g_cancel_cur;
    g_cancel_cur = NULL;
    if (old && old->wfd >= 0) {
        uint8_t b = 1;
        ssize_t wr = write(old->wfd, &b, sizeof(b));
        (void)wr;
    }
    return old;
}

static int g_at_mode = 0;
static char g_at_dev_slot[HRIL_MAX_SLOTS][128];
static int g_at_radio_state[HRIL_MAX_SLOTS] = {1, 1};
static int g_last_noti_radio_state[HRIL_MAX_SLOTS] = {-1, -1};
static int g_last_noti_radio_valid[HRIL_MAX_SLOTS] = {0, 0};
static struct at_call_entry g_at_call[HRIL_MAX_SLOTS];

static struct pending_req_slot g_pending[PENDING_CAP];
static size_t g_pending_cursor = 0;
static DijunAudioCallStateHookFn g_audio_hook = NULL;
static int g_last_in_call[HRIL_MAX_SLOTS] = {0, 0};
static int g_rrc_connected[HRIL_MAX_SLOTS] = {0, 0};
static char g_cached_imei[HRIL_MAX_SLOTS][32];
static char g_cached_baseband[HRIL_MAX_SLOTS][128];
/* Valid non-NULL sentinel for empty PDP lists:
 * .115 libhril.z.so:0x5350c checks response != NULL before checking responseLen == 0. */
static const HRilDataCallResponse g_empty_pdp_sentinel = {0};

struct s6_ims_call_entry {
    int active;
    int index;
    int state;
    int is_mt;
    int call_type;
    int domain;
    char number[64];
};

static struct HRilReportExt g_report_ext;
static _Atomic int g_has_report_ext = 0;
static _Atomic int g_ims_switch[HRIL_MAX_SLOTS] = {1, 1};
static _Atomic int g_ims_reg[HRIL_MAX_SLOTS] = {0, 0};
static _Atomic int g_ims_reg_tech[HRIL_MAX_SLOTS] = {0, 0};
static _Atomic int g_vonr_switch[HRIL_MAX_SLOTS] = {1, 1};
static _Atomic int g_nr_option_mode[HRIL_MAX_SLOTS] = {3, 3};
static _Atomic int g_ims_call_fail_cause[HRIL_MAX_SLOTS] = {0, 0};
static _Atomic int g_cs_call_fail_cause[HRIL_MAX_SLOTS] = {16, 16};
static _Atomic int g_ims_call_count[HRIL_MAX_SLOTS] = {0, 0};
static char g_ims_vendor_cause[HRIL_MAX_SLOTS][96];
static int g_sim_radio_proto_sent[HRIL_MAX_SLOTS] = {0, 0};
typedef struct {
    int valid;
    int64_t cell_time_ns;
    HRilCurrentCellInfoVendor cell;
} dijun_cell_cache_entry_t;
static dijun_cell_cache_entry_t g_cell_cache[HRIL_MAX_SLOTS];
static struct dijun_ril_phy_chnl_list_msg g_phy_chnl_cache[HRIL_MAX_SLOTS];
/* Valid non-NULL zeroed sentinel for empty cell lists:
 * libhril.z.so:0x76504 checks cellPtr != NULL before checking itemNum < 1. */
static const uint8_t g_empty_cell_sentinel[64] = {0};
static int g_ims_mute[HRIL_MAX_SLOTS] = {0, 0};
static int g_ims_clir[HRIL_MAX_SLOTS] = {0, 0};
/* Tri-state IMS SMS config:
 *   -1 = unconfigured (default: enable IMS SMS when ims_is_enabled() && ims_reg == 1 && carrier cap allows)
 *    0 = explicitly disabled by OHOS (keep IMS SMS inactive even when ims_reg == 1)
 *    1 = explicitly enabled by OHOS
 * Invariant: when ims_reg == 0, HRIL_IMS_CALL_TYPE_SMS is ALWAYS 0 (MT-SMS anti-stall). */
static int g_ims_sms_cfg[HRIL_MAX_SLOTS] = {-1, -1}; /* tri-state atomic via __atomic_*: -1=unconfigured, 0=off, 1=on */
static int g_ims_sms_cap_denied[HRIL_MAX_SLOTS] = {0, 0};

/* True 5G-A (NR-CA) status publisher state -> system param "telephony.dijun.nr_ca" ("0,0".."1,1").
 * CoreService RAT strictly remains standard 12 (NR); 5G-A badge is decoupled via parameter.
 * Lock ordering invariant: g_nr_ca_pub_lock -> g_lock (NEVER acquire g_nr_ca_pub_lock while holding g_lock). */
#define DIJUN_NR_CA_PARAM_KEY     "telephony.dijun.nr_ca"
#define DIJUN_NR_CA_HYSTERESIS_MS 12000LL
typedef int (*DijunSetParamFn)(const char *key, const char *value);
static pthread_mutex_t g_nr_ca_pub_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_nr_ca_active[HRIL_MAX_SLOTS] = {0, 0};
static int32_t g_nr_ca_ps_rat[HRIL_MAX_SLOTS] = {0, 0};
static int g_nr_ca_ps_attached[HRIL_MAX_SLOTS] = {0, 0};
static int g_nr_ca_radio_on[HRIL_MAX_SLOTS] = {1, 1};
static int64_t g_nr_ca_drop_deadline_ms[HRIL_MAX_SLOTS] = {0, 0};
static char g_nr_ca_last_published[16] = "";
#ifdef DIJUN_RIL_UNIT_TEST
static DijunSetParamFn g_test_set_param_fn = NULL;
static int64_t (*g_test_clock_ms_fn)(void) = NULL;
static int g_test_wifi_active_override = -1; /* -1=auto, 0=wifi_off, 1=wifi_on (accessed via __atomic_*) */
#endif
static HRilRegStatusInfo g_last_cs_reg[HRIL_MAX_SLOTS];
static int g_last_cs_reg_valid[HRIL_MAX_SLOTS] = {0, 0};
static HRilRegStatusInfo g_last_ps_reg[HRIL_MAX_SLOTS];
static int g_last_ps_reg_valid[HRIL_MAX_SLOTS] = {0, 0};
static int g_ims_service_for_sms[HRIL_MAX_SLOTS] = {1, 1};
static char g_ims_dm_sms[HRIL_MAX_SLOTS][128];
static int g_ims_vrbt_switch[HRIL_MAX_SLOTS] = {0, 0};
static int g_ims_new_call_switch[HRIL_MAX_SLOTS] = {0, 0};
static int g_ims_vt_cap[HRIL_MAX_SLOTS][2] = {{0, 0}, {0, 0}};
static int32_t g_call_pref_mode[HRIL_MAX_SLOTS] = {3, 3}; /* 3 = IMS PS preferred */
static int32_t g_ims_rtt_switch[HRIL_MAX_SLOTS] = {0, 0};
static int32_t g_primary_slot = 0;
static int64_t g_last_ims_resync_ms[HRIL_MAX_SLOTS] = {0, 0};
#define DIJUN_INTERNAL_IMS_PULL_MAGIC (-7777)
typedef struct {
    int32_t index;
    int32_t total;
    int32_t category;
    int32_t simpresent;
    int32_t abnormalService;
    char eccNum[32];
    char mcc[8];
} DijunEmergencyEntry;
static DijunEmergencyEntry g_emergency_cache[HRIL_MAX_SLOTS][32];
static int32_t g_emergency_count[HRIL_MAX_SLOTS] = {0, 0};
static char g_cached_iccid[HRIL_MAX_SLOTS][32];
static struct s6_ims_call_entry g_at_ims_call[HRIL_MAX_SLOTS];
static HRilCBConfigInfo g_cb_cfg_cache[HRIL_MAX_SLOTS][DIJUN_RIL_MAX_CB_RANGES];
static uint32_t g_cb_cfg_count[HRIL_MAX_SLOTS] = {0, 0};
static HRilCdmaCBConfigInfo g_cdma_cb_cfg_cache[HRIL_MAX_SLOTS][DIJUN_RIL_MAX_CB_RANGES];
static uint32_t g_cdma_cb_cfg_count[HRIL_MAX_SLOTS] = {0, 0};
/* Valid non-NULL nested pointer sentinel for .115 BuildNrCellSsbIdsInfo(0x77940):
 * sCellSsbList (+0x20) is unconditionally dereferenced for 8 items ([this+0x78]=8). */
static const HRilSsbId g_empty_ssb_items[16] = {
    {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},
    {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},
};
static const HRilNeighboringCellSsbInfo g_empty_nb_ssb_items[8] = {
    {0, 0, 0, 0, g_empty_ssb_items}, {0, 0, 0, 0, g_empty_ssb_items},
    {0, 0, 0, 0, g_empty_ssb_items}, {0, 0, 0, 0, g_empty_ssb_items},
    {0, 0, 0, 0, g_empty_ssb_items}, {0, 0, 0, 0, g_empty_ssb_items},
    {0, 0, 0, 0, g_empty_ssb_items}, {0, 0, 0, 0, g_empty_ssb_items},
};
static const HRilNrSsbIdInfo g_empty_ssb_sentinel = {
    .arfcn = 0,
    .pad0 = 0,
    .cid = 0,
    .pci = 0,
    .rsrp = 0,
    .sinr = 0,
    .timeAdvance = 0,
    .sCellSsbList = g_empty_ssb_items,
    .nbCellCount = 0,
    .pad1 = 0,
    .nbCellSsbList = g_empty_nb_ssb_items,
};

/* Synchronous backend status probe cache (used by DijunRilQueryBackendStatus) */
static int g_status_query_done = 0;
static uint32_t g_status_query_seq = 0;
static struct dijun_ril_backend_status_msg g_status_query_resp;

static int is_plausible_user_ptr(const void *p, size_t min_align)
{
    uintptr_t v = (uintptr_t)p;
    if (v < (uintptr_t)0x10000u) {
        return 0;
    }
    if (min_align > 1u && (v & (uintptr_t)(min_align - 1u)) != 0u) {
        return 0;
    }
    /* Reject kernel high-half (0xffff...) and non-canonical bits [55:48], preserving AArch64 TBI [63:56]. */
    if (((v >> 48) & 0xffu) != 0u) {
        return 0;
    }
    return 1;
}

static void copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void copy_cstr_checked(char *dst, size_t cap, const char *src, int *out_bad)
{
    if (out_bad) {
        *out_bad = 0;
    }
    if (!dst || cap == 0) {
        if (out_bad) *out_bad = 1;
        return;
    }
    dst[0] = '\0';
    if (!src) {
        return;
    }
    if (!is_plausible_user_ptr(src, 1u)) {
        if (out_bad) *out_bad = 1;
        return;
    }
    size_t n = strnlen(src, cap);
    if (n >= cap) {
        /* Unterminated or exceeds fixed wire buffer boundary */
        if (out_bad) *out_bad = 1;
        return;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int64_t monotonic_ms_vendor(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int64_t monotonic_ns_vendor(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0)
#endif
    {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    int64_t ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return (ns > 0) ? ns : 1LL;
}

#ifdef __OHOS__
extern void *dlopen(const char *filename, int flags);
extern void *dlsym(void *handle, const char *symbol);
typedef int (*DijunGetParamFn)(const char *key, const char *def, char *value, uint32_t len);
static pthread_once_t g_param_fn_once = PTHREAD_ONCE_INIT;
static DijunGetParamFn g_param_fn = NULL;
static DijunSetParamFn g_set_param_fn = NULL;

static void init_ohos_param_fn(void)
{
    void *hdl = dlopen("libbegetutil.z.so", 1 /* RTLD_LAZY */);
    if (hdl) {
        g_param_fn = (DijunGetParamFn)dlsym(hdl, "GetParameter");
        g_set_param_fn = (DijunSetParamFn)dlsym(hdl, "SetParameter");
    }
}
#endif

static int64_t nr_ca_now_ms(void)
{
#ifdef DIJUN_RIL_UNIT_TEST
    int64_t (*fn)(void) = __atomic_load_n(&g_test_clock_ms_fn, __ATOMIC_ACQUIRE);
    if (fn) {
        return fn();
    }
#endif
    return monotonic_ms_vendor();
}

static int nr_ca_eval_phy_is_5ga(const struct dijun_ril_phy_chnl_list_msg *m)
{
    if (!m) {
        return 0;
    }
    int32_t nr_cc = m->nr_cc_count;
    int32_t nr_bw = m->total_nr_dl_bw_khz;
    if (nr_cc == 0 && nr_bw == 0 && m->count > 0) {
        int32_t n = m->count;
        if (n > DIJUN_RIL_MAX_PHY_CHNL_ITEMS) {
            n = DIJUN_RIL_MAX_PHY_CHNL_ITEMS;
        }
        for (int32_t i = 0; i < n; ++i) {
            if (m->items[i].rat_type == HRIL_TECH_NR) {
                nr_cc++;
                if (m->items[i].dl_bw_khz > 0) {
                    nr_bw += m->items[i].dl_bw_khz;
                }
            }
        }
    }
    /* Hard physical 5G-A criteria (zero fake data):
     *   - Multi-carrier NR-CA: nr_cc >= 2 && total_nr_dl_bw_khz > 100000
     *   - Single-carrier ultra-wideband: nr_cc >= 1 && total_nr_dl_bw_khz >= 200000
     * Single-carrier 100MHz 5G (nr_cc == 1 && total_nr_dl_bw_khz == 100000) strictly returns 0. */
    if ((nr_cc >= 2 && nr_bw > 100000) || (nr_cc >= 1 && nr_bw >= 200000)) {
        return 1;
    }
    return 0;
}

/* MUST be called WITHOUT holding g_lock (lock order: g_nr_ca_pub_lock -> g_lock). */
static void nr_ca_publish_current(void)
{
    pthread_mutex_lock(&g_nr_ca_pub_lock);
    pthread_mutex_lock(&g_lock);
    int a0 = g_nr_ca_active[0] ? 1 : 0;
    int a1 = (HRIL_MAX_SLOTS > 1 && g_nr_ca_active[1]) ? 1 : 0;
    pthread_mutex_unlock(&g_lock);

    char val[16];
    snprintf(val, sizeof(val), "%d,%d", a0, a1);
    if (strcmp(val, g_nr_ca_last_published) != 0) {
        DijunSetParamFn set_fn = NULL;
#ifdef DIJUN_RIL_UNIT_TEST
        set_fn = __atomic_load_n(&g_test_set_param_fn, __ATOMIC_ACQUIRE);
#endif
#ifdef __OHOS__
        if (!set_fn) {
            (void)pthread_once(&g_param_fn_once, init_ohos_param_fn);
            set_fn = g_set_param_fn;
        }
#endif
        int rc = 0;
        if (set_fn) {
            rc = set_fn(DIJUN_NR_CA_PARAM_KEY, val);
        }
        if (rc == 0) {
            copy_cstr(g_nr_ca_last_published, sizeof(g_nr_ca_last_published), val);
            RIL_LOGI("[5G-A] set %s=%s", DIJUN_NR_CA_PARAM_KEY, val);
        } else {
            RIL_LOGE("[5G-A] set %s=%s failed rc=%d", DIJUN_NR_CA_PARAM_KEY, val, rc);
        }
    }
    pthread_mutex_unlock(&g_nr_ca_pub_lock);
}

static void nr_ca_on_phy_chnl_update(int slot, const struct dijun_ril_phy_chnl_list_msg *m, int32_t err, int is_evt)
{
    if (slot < 0 || slot >= HRIL_MAX_SLOTS) {
        return;
    }
    if (err != 0 && !is_evt) {
        return;
    }
    int64_t now = nr_ca_now_ms();
    int is_5ga = (err == 0) ? nr_ca_eval_phy_is_5ga(m) : 0;
    pthread_mutex_lock(&g_lock);
    if (!g_nr_ca_radio_on[slot]) {
        g_nr_ca_active[slot] = 0;
        g_nr_ca_drop_deadline_ms[slot] = 0;
    } else if (is_5ga) {
        /* Immediate 0ms promotion to 5G-A; cancel any pending downgrade timer. */
        g_nr_ca_active[slot] = 1;
        g_nr_ca_drop_deadline_ms[slot] = 0;
        g_nr_ca_ps_rat[slot] = HRIL_TECH_NR;
        g_nr_ca_ps_attached[slot] = 1;
    } else if (g_nr_ca_active[slot]) {
        if (g_nr_ca_ps_attached[slot] && g_nr_ca_ps_rat[slot] == HRIL_TECH_NR) {
            /* Still on NR (e.g. RRC idle SCell deactivation): start 12s debounce timer if idle. */
            if (g_nr_ca_drop_deadline_ms[slot] == 0) {
                g_nr_ca_drop_deadline_ms[slot] = now + DIJUN_NR_CA_HYSTERESIS_MS;
            }
        } else {
            g_nr_ca_active[slot] = 0;
            g_nr_ca_drop_deadline_ms[slot] = 0;
        }
    }
    pthread_mutex_unlock(&g_lock);
    nr_ca_publish_current();
}

static void nr_ca_on_ps_reg_update(int slot, int32_t reg_status, int32_t radio_tech)
{
    if (slot < 0 || slot >= HRIL_MAX_SLOTS) {
        return;
    }
    int attached = (reg_status == 1 || reg_status == 5) ? 1 : 0;
    pthread_mutex_lock(&g_lock);
    g_nr_ca_ps_attached[slot] = attached;
    g_nr_ca_ps_rat[slot] = radio_tech;
    if (!attached || radio_tech != HRIL_TECH_NR) {
        /* Left NR or lost PS service: immediate 0ms clear (no 12s wait). */
        g_nr_ca_active[slot] = 0;
        g_nr_ca_drop_deadline_ms[slot] = 0;
    }
    pthread_mutex_unlock(&g_lock);
    nr_ca_publish_current();
}

static void nr_ca_on_radio_state(int slot, int is_on)
{
    if (slot < 0 || slot >= HRIL_MAX_SLOTS) {
        return;
    }
    pthread_mutex_lock(&g_lock);
    g_nr_ca_radio_on[slot] = is_on ? 1 : 0;
    if (!is_on) {
        g_nr_ca_ps_attached[slot] = 0;
        g_nr_ca_ps_rat[slot] = 0;
        g_nr_ca_active[slot] = 0;
        g_nr_ca_drop_deadline_ms[slot] = 0;
    }
    pthread_mutex_unlock(&g_lock);
    nr_ca_publish_current();
}

static void nr_ca_tick_hysteresis(void)
{
    int64_t now = nr_ca_now_ms();
    int expired = 0;
    pthread_mutex_lock(&g_lock);
    for (int s = 0; s < HRIL_MAX_SLOTS; ++s) {
        if (g_nr_ca_active[s] && g_nr_ca_drop_deadline_ms[s] > 0 &&
            now >= g_nr_ca_drop_deadline_ms[s]) {
            g_nr_ca_active[s] = 0;
            g_nr_ca_drop_deadline_ms[s] = 0;
            expired = 1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (expired) {
        nr_ca_publish_current();
    }
}

static int ims_is_enabled(void)
{
    const char *env = getenv("DIJUN_RIL_IMS_ENABLE");
    if (env && env[0]) {
        if (env[0] == '0' || env[0] == 'f' || env[0] == 'F' || env[0] == 'n' || env[0] == 'N') {
            return 0;
        }
        return 1;
    }
    int cfd = open("/data/local/tmp/dijun_s6_ims_enable", O_RDONLY | O_CLOEXEC);
    if (cfd < 0) {
        cfd = open("/data/vendor/dijun/ims_enable.conf", O_RDONLY | O_CLOEXEC);
    }
    if (cfd >= 0) {
        char buf[16];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        close(cfd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] == '0' || buf[0] == 'f' || buf[0] == 'F') {
                return 0;
            }
            if (buf[0] == '1' || buf[0] == 't' || buf[0] == 'T') {
                return 1;
            }
        }
    }
#ifdef __OHOS__
    (void)pthread_once(&g_param_fn_once, init_ohos_param_fn);
    if (g_param_fn) {
        char val[32];
        memset(val, 0, sizeof(val));
        if (g_param_fn("persist.dijun.ril.ims_enable", "1", val, (uint32_t)sizeof(val)) > 0) {
            if (val[0] == '0' || val[0] == 'f' || val[0] == 'F') {
                return 0;
            }
            return 1;
        }
    }
#endif
    return 1;
}

static int clamp_slot(int32_t slot_id);
static int valid_slot(int32_t slot_id);
static ReqDataInfo *take_pending_req_exact(int32_t slot_id, int32_t ril_serial, int32_t ril_request,
                                           uint32_t seq_id, ReqDataInfo *exact_ptr,
                                           ReqDataInfo *fallback, int32_t *out_aux0);
static ReqDataInfo *take_pending_req(int32_t slot_id, int32_t ril_serial, ReqDataInfo *fallback);
static void notify_audio_call_state(int32_t slot_id, int32_t in_call, int32_t voice_domain);
static ReportInfo make_resp_info(ReqDataInfo *req, int32_t err);
static ReportInfo make_noti_info(int32_t notify_id, int32_t err);

static void emit_sim_radio_protocol_noti(int slot, int only_once)
{
    int s = clamp_slot(slot);
    if (!g_has_report || !g_report.OnSimReport) return;
    if (only_once) {
        pthread_mutex_lock(&g_lock);
        if (g_sim_radio_proto_sent[s]) {
            pthread_mutex_unlock(&g_lock);
            return;
        }
        g_sim_radio_proto_sent[s] = 1;
        pthread_mutex_unlock(&g_lock);
    } else {
        pthread_mutex_lock(&g_lock);
        g_sim_radio_proto_sent[s] = 1;
        pthread_mutex_unlock(&g_lock);
    }
    HRilRadioProtocol rp;
    memset(&rp, 0, sizeof(rp));
    rp.sessionId = 0;
    rp.phase = 0;
    rp.technology = 0x163a;
    rp.modemId = s;
    rp.status = 0;
    g_report.OnSimReport(s, make_noti_info(HNOTI_SIM_RADIO_PROTOCOL_UPDATED, HRIL_ERR_SUCCESS),
                         (const uint8_t *)&rp, sizeof(rp));
}

static void emit_cell_list_report(int slot, ReqDataInfo *req_ptr, int is_evt, int32_t err)
{
    int s = clamp_slot(slot);
    if (!g_has_report || !g_report.OnNetworkReport) return;
    int valid = 0;
    HRilCurrentCellInfoVendor local_cell;
    memset(&local_cell, 0, sizeof(local_cell));
    pthread_mutex_lock(&g_lock);
    valid = g_cell_cache[s].valid;
    if (valid) {
        local_cell = g_cell_cache[s].cell;
    }
    pthread_mutex_unlock(&g_lock);

    HRilCellListVendor cl;
    memset(&cl, 0, sizeof(cl));
    if (valid && err == HRIL_ERR_SUCCESS) {
        cl.itemNum = 1;
        cl.pad0 = 0;
        cl.cellPtr = &local_cell;
    } else {
        cl.itemNum = 0;
        cl.pad0 = 0;
        cl.cellPtr = g_empty_cell_sentinel;
    }
    ReportInfo ri = is_evt ? make_noti_info(HNOTI_NETWORK_CURRENT_CELL_UPDATED, err)
                           : make_resp_info(req_ptr, err);
    g_report.OnNetworkReport(s, ri, (const uint8_t *)&cl, sizeof(cl));
}

static void emit_phy_chnl_list_report(int slot, ReqDataInfo *req_ptr, int is_evt, int32_t err)
{
    int s = clamp_slot(slot);
    if (!g_has_report || !g_report.OnNetworkReport) return;

    struct dijun_ril_phy_chnl_list_msg snap;
    memset(&snap, 0, sizeof(snap));
    pthread_mutex_lock(&g_lock);
    snap = g_phy_chnl_cache[s];
    pthread_mutex_unlock(&g_lock);

    HRilPhysicalChannelConfig cfgs[DIJUN_RIL_MAX_PHY_CHNL_ITEMS];
    int32_t ctx_buf[DIJUN_RIL_MAX_PHY_CHNL_ITEMS][DIJUN_RIL_MAX_PHY_CTX_IDS];
    memset(cfgs, 0, sizeof(cfgs));
    memset(ctx_buf, 0, sizeof(ctx_buf));

    int32_t cnt = snap.count;
    if (cnt < 0 || err != HRIL_ERR_SUCCESS) {
        cnt = 0;
    } else if (cnt > DIJUN_RIL_MAX_PHY_CHNL_ITEMS) {
        cnt = DIJUN_RIL_MAX_PHY_CHNL_ITEMS;
    }

    /* .115 libtel_core_service.z.so::NetworkRegister::ProcessChannelConfigInfo (0xb4f68)
     * rejects empty channelConfigs (itemNum == 0) with "data error slotId:%d".
     * On RRC_IDLE / SIM_ABSENT / radio-off unsolicited updates, g_phy_chnl_cache and
     * nr_ca_on_phy_chnl_update() are already updated before calling this helper;
     * suppress only empty unsolicited HNOTI 1407 while ALWAYS answering solicited requests. */
    if (is_evt && cnt == 0) {
        return;
    }

    for (int32_t i = 0; i < cnt; ++i) {
        const struct dijun_ril_phy_chnl_item_wire *src = &snap.items[i];
        cfgs[i].cellConnStatus           = src->cell_conn_status;
        cfgs[i].ratType                  = src->rat_type;
        cfgs[i].cellBandwidthDownlinkKhz = src->dl_bw_khz;
        cfgs[i].cellBandwidthUplinkKhz   = src->ul_bw_khz;
        cfgs[i].freqRange                = src->freq_range;
        cfgs[i].downlinkChannelNum       = src->dl_arfcn;
        cfgs[i].uplinkChannelNum         = src->ul_arfcn;
        cfgs[i].physicalCellId           = src->pci;
        int32_t nctx = src->context_id_num;
        if (nctx < 0) nctx = 0;
        if (nctx > DIJUN_RIL_MAX_PHY_CTX_IDS) nctx = DIJUN_RIL_MAX_PHY_CTX_IDS;
        cfgs[i].contextIdNum = nctx;
        if (nctx > 0) {
            for (int32_t k = 0; k < nctx; ++k) {
                ctx_buf[i][k] = src->context_ids[k];
            }
            cfgs[i].contextIds = ctx_buf[i];
        } else {
            cfgs[i].contextIds = (const int32_t *)g_empty_cell_sentinel;
        }
    }

    HRilChannelConfigInfoList list;
    memset(&list, 0, sizeof(list));
    list.itemNum = cnt;
    list.channelConfigs = (cnt > 0) ? (const void *)cfgs : (const void *)g_empty_cell_sentinel;

    ReportInfo ri = is_evt ? make_noti_info(HNOTI_NETWORK_PHY_CHNL_CFG_UPDATED, err)
                           : make_resp_info(req_ptr, err);
    g_report.OnNetworkReport(s, ri, (const uint8_t *)&list, sizeof(list));
}

typedef void (*HRilReportExtCbFn)(int32_t slotId, const struct ReportInfo *reportInfo, const uint8_t *response, size_t responseLen);

static void fail_report_ext_common(HRilReportExtCbFn cb, const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_has_report_ext || !cb) {
        return;
    }
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) {
        return;
    }
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    ReportInfo ri = make_resp_info(orig, err);
    cb(raw_slot, &ri, NULL, 0);
}

static void fail_report_ims_int32(const ReqDataInfo *req, int32_t err, int32_t val);

static int32_t effective_ims_sms_cfg(int32_t slot)
{
    int s = (slot >= 0 && slot < HRIL_MAX_SLOTS) ? (int)slot : 0;
    if (!ims_is_enabled()) {
        return 0;
    }
    int32_t raw = __atomic_load_n(&g_ims_sms_cfg[s], __ATOMIC_ACQUIRE);
    return (raw != 0) ? 1 : 0;
}

static void fail_report_ims(const ReqDataInfo *req, int32_t err)
{
    /* Defense-in-depth: HREQ_IMS_GET_SMS_CONFIG MUST ALWAYS deliver a 4-byte int32_t
     * payload; .115 libhril_ext.z.so:0x3c8f0 rejects NULL/0 BEFORE reportInfo.error. */
    if (req && req->request == HREQ_IMS_GET_SMS_CONFIG) {
        fail_report_ims_int32(req, err, effective_ims_sms_cfg(req->slotId));
        return;
    }
    fail_report_ext_common(g_report_ext.OnImsReport, req, err);
}

static void fail_report_card(const ReqDataInfo *req, int32_t err)
{
    fail_report_ext_common(g_report_ext.OnCardReport, req, err);
}

static void fail_report_data_service(const ReqDataInfo *req, int32_t err)
{
    fail_report_ext_common(g_report_ext.OnDataServiceReport, req, err);
}

static void fail_report_ext_network(const ReqDataInfo *req, int32_t err)
{
    fail_report_ext_common(g_report_ext.OnNetworkReport, req, err);
}

static void bcd_iccid_hex_to_ascii(const char *hex, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!hex || !hex[0]) return;
    size_t pos = 0;
    for (size_t i = 0; hex[i] && hex[i + 1] && pos + 2 < cap; i += 2) {
        char lo = hex[i + 1];
        char hi = hex[i];
        if (lo != 'F' && lo != 'f') {
            out[pos++] = lo;
        }
        if (hi != 'F' && hi != 'f' && pos + 1 < cap) {
            out[pos++] = hi;
        }
    }
    out[pos] = '\0';
}

static int send_ril_req(const ReqDataInfo *req, uint16_t opcode, const void *payload, uint32_t payload_len);
static struct dijun_ril_req_base fill_req_base(const ReqDataInfo *req, int32_t arg0);

/* Read-only wlan0 liveness check for vendor defense-in-depth (avtab verified:
 * riladapter_host -> sysfs_net:file open/read ALLOW, zero new SELinux rules).
 * Returns 1 if wlan0 is UP+RUNNING (0x41) AND operstate=="up", else 0. */
static int vendor_read_sysfs_small(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2u) {
        return -1;
    }
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';
    return (int)n;
}

static int vendor_is_epdg_iwlan_ifname(const char *name)
{
    if (!name || !name[0]) {
        return 0;
    }
    if (strncmp(name, "epdg", 4) == 0 &&
        (name[4] == '\0' || isdigit((unsigned char)name[4]) || name[4] == '_' || name[4] == '-')) {
        return 1;
    }
    if (strncmp(name, "iwlan", 5) == 0 &&
        (name[5] == '\0' || isdigit((unsigned char)name[5]) || name[5] == '_' || name[5] == '-')) {
        return 1;
    }
    if (strncmp(name, "rmnet_ims_wifi", 14) == 0 &&
        (name[14] == '\0' || isdigit((unsigned char)name[14]) || name[14] == '_' || name[14] == '-')) {
        return 1;
    }
    return 0;
}

static int vendor_sysfs_iface_flags_up(const char *net_dir, const char *ifname)
{
    char fpath[320];
    char fbuf[32];
    int fn = snprintf(fpath, sizeof(fpath), "%s/%s/flags", net_dir, ifname);
    if (fn <= 0 || (size_t)fn >= sizeof(fpath)) {
        return 0;
    }
    if (vendor_read_sysfs_small(fpath, fbuf, sizeof(fbuf)) <= 0) {
        return 0;
    }
    unsigned long flags = strtoul(fbuf, NULL, 0);
    /* IFF_UP (0x1) | IFF_RUNNING (0x40) */
    return ((flags & 0x41UL) == 0x41UL) ? 1 : 0;
}

static int vendor_sysfs_tunnel_active(const char *net_dir, const char *ifname)
{
    if (!vendor_sysfs_iface_flags_up(net_dir, ifname)) {
        return 0;
    }
    char cpath[320];
    char cbuf[32];
    int has_carrier = 0;
    int carrier_val = -1;
    int cn = snprintf(cpath, sizeof(cpath), "%s/%s/carrier", net_dir, ifname);
    if (cn > 0 && (size_t)cn < sizeof(cpath) &&
        vendor_read_sysfs_small(cpath, cbuf, sizeof(cbuf)) > 0) {
        has_carrier = 1;
        if (cbuf[0] == '0' && (cbuf[1] == '\0' || cbuf[1] == '\n' || cbuf[1] == '\r')) {
            return 0;
        }
        if (cbuf[0] == '1' && (cbuf[1] == '\0' || cbuf[1] == '\n' || cbuf[1] == '\r')) {
            carrier_val = 1;
        }
    }
    char spath[320];
    char sbuf[32];
    int sn = snprintf(spath, sizeof(spath), "%s/%s/operstate", net_dir, ifname);
    if (sn <= 0 || (size_t)sn >= sizeof(spath)) {
        return 0;
    }
    if (vendor_read_sysfs_small(spath, sbuf, sizeof(sbuf)) <= 0) {
        return (has_carrier && carrier_val == 1) ? 1 : 0;
    }
    if (sbuf[0] == 'u' && sbuf[1] == 'p' &&
        (sbuf[2] == '\0' || sbuf[2] == '\n' || sbuf[2] == '\r')) {
        return 1;
    }
    /* Virtual XFRM/IPsec ePDG/IWLAN netdevs frequently report operstate="unknown" with carrier=1. */
    if (strncmp(sbuf, "unknown", 7) == 0 &&
        (sbuf[7] == '\0' || sbuf[7] == '\n' || sbuf[7] == '\r')) {
        return (has_carrier && carrier_val == 1) ? 1 : 0;
    }
    return 0;
}

static int vendor_probe_epdg_iwlan_up_sysfs(const char *net_root)
{
    const char *root = (net_root && net_root[0]) ? net_root : "";
    char net_dir[256];
    int dn = snprintf(net_dir, sizeof(net_dir), "%s/sys/class/net", root);
    if (dn <= 0 || (size_t)dn >= sizeof(net_dir)) {
        return 0;
    }
    /* Require wlan0 UP+RUNNING+operstate=="up" first so Wi-Fi OFF always blocks IWLAN. */
    if (!vendor_sysfs_iface_flags_up(net_dir, "wlan0")) {
        return 0;
    }
    char wstate[320];
    char sbuf[32];
    int wn = snprintf(wstate, sizeof(wstate), "%s/wlan0/operstate", net_dir);
    if (wn <= 0 || (size_t)wn >= sizeof(wstate) ||
        vendor_read_sysfs_small(wstate, sbuf, sizeof(sbuf)) <= 0 ||
        !(sbuf[0] == 'u' && sbuf[1] == 'p' &&
          (sbuf[2] == '\0' || sbuf[2] == '\n' || sbuf[2] == '\r'))) {
        return 0;
    }
    /* Require a genuine active ePDG / IWLAN tunnel netdev (epdg*, iwlan*, rmnet_ims_wifi*);
     * NEVER allow IWLAN solely because wlan0 is connected to regular Wi-Fi. */
    DIR *dir = opendir(net_dir);
    if (!dir) {
        return 0;
    }
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (vendor_is_epdg_iwlan_ifname(de->d_name) &&
            vendor_sysfs_tunnel_active(net_dir, de->d_name)) {
            found = 1;
            break;
        }
    }
    closedir(dir);
    return found;
}

static int32_t vendor_sanitize_ims_tech(int32_t slot, int32_t reg_v, int32_t raw_tech)
{
    int32_t s = clamp_slot(slot);
    if (!reg_v) {
        return DIJUN_IMS_REG_TECH_NONE;
    }
    int32_t ps_rat = 0;
    pthread_mutex_lock(&g_lock);
    ps_rat = g_nr_ca_ps_rat[s];
    pthread_mutex_unlock(&g_lock);
    const int32_t cell_fallback =
        (ps_rat == HRIL_TECH_NR) ? DIJUN_IMS_REG_TECH_NR : DIJUN_IMS_REG_TECH_LTE;

    if (raw_tech == DIJUN_IMS_REG_TECH_IWLAN) {
#ifdef DIJUN_RIL_UNIT_TEST
        int ov = __atomic_load_n(&g_test_wifi_active_override, __ATOMIC_ACQUIRE);
        if (ov == 0) {
            return cell_fallback;
        }
        if (ov == 1) {
            return DIJUN_IMS_REG_TECH_IWLAN;
        }
        const char *mock_root = getenv("DIJUN_RIL_MOCK_NET_ROOT");
        if (mock_root && mock_root[0]) {
            return vendor_probe_epdg_iwlan_up_sysfs(mock_root) ? DIJUN_IMS_REG_TECH_IWLAN : cell_fallback;
        }
        return cell_fallback;
#else
#ifdef __OHOS__
        pthread_once(&g_param_fn_once, init_ohos_param_fn);
        if (g_param_fn) {
            char v[16] = {0};
            if (g_param_fn("persist.dijun.wifi.active", "", v, sizeof(v)) > 0 && v[0] == '0' && v[1] == '\0') {
                return cell_fallback;
            }
        }
#endif
        if (!vendor_probe_epdg_iwlan_up_sysfs("")) {
            return cell_fallback;
        }
        return DIJUN_IMS_REG_TECH_IWLAN;
#endif
    }
    if (raw_tech == DIJUN_IMS_REG_TECH_NR || raw_tech == DIJUN_IMS_REG_TECH_LTE) {
        return raw_tech;
    }
    return cell_fallback;
}

static int32_t vendor_resolve_ims_call_domain(int32_t slot)
{
    int32_t s = clamp_slot(slot);
    int32_t raw_tech = g_ims_reg_tech[s];
    int32_t eff_tech = vendor_sanitize_ims_tech(s, 1, raw_tech);
    if (eff_tech == DIJUN_IMS_REG_TECH_IWLAN) {
        return HRIL_IMS_DOMAIN_VOWIFI; /* 1: genuine active ePDG/IWLAN only */
    }
    if (eff_tech == DIJUN_IMS_REG_TECH_NR) {
        return HRIL_IMS_DOMAIN_VONR;   /* 2: 5G NR IMS voice */
    }
    return HRIL_IMS_DOMAIN_VOLTE;      /* 0: 4G LTE / cellular fallback */
}

static void emit_ims_srv_status_only(int32_t slot, int32_t reg_v, int32_t tech_v)
{
    int32_t s = clamp_slot(slot);
    if (!ims_is_enabled() || !g_has_report_ext || !g_report_ext.OnImsReport) {
        return;
    }
    int32_t vt_en = 0;
    int32_t sms_cap_denied = 0;
    int32_t sms_cfg = -1;
    pthread_mutex_lock(&g_lock);
    vt_en = g_ims_vt_cap[s][0];
    sms_cap_denied = g_ims_sms_cap_denied[s];
    sms_cfg = __atomic_load_n(&g_ims_sms_cfg[s], __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(&g_lock);

    /* Tri-state SMS domain readiness:
     * - ims_reg == 0 => ALWAYS 0 (preserves MT-SMS anti-stall invariant)
     * - ims_reg == 1 && sms_cfg == 0 => 0 (OHOS explicit opt-out)
     * - ims_reg == 1 && sms_cfg == 1 => 1 (OHOS explicit opt-in)
     * - ims_reg == 1 && sms_cfg < 0 (-1 unconfigured) => 1 unless carrier explicitly denied SMS cap */
    const int32_t sms_ready = (reg_v && ((sms_cfg == 1) || (sms_cfg < 0 && !sms_cap_denied))) ? 1 : 0;

    HRilImsSrvStatusList srv;
    memset(&srv, 0, sizeof(srv));
    srv.validServiceNum = 4;
    const int32_t net_mode = (tech_v == DIJUN_IMS_REG_TECH_NR)
                                 ? 20 /* RADIO_TECHNOLOGY_NR */
                                 : ((tech_v == DIJUN_IMS_REG_TECH_IWLAN)
                                        ? 18 /* RADIO_TECHNOLOGY_IWLAN */
                                        : 14 /* RADIO_TECHNOLOGY_LTE */);
    const int32_t ready_flags[4] = {
        reg_v,
        (reg_v && vt_en) ? 1 : 0,
        sms_ready,
        reg_v,
    };
    static const int32_t kCallTypes[4] = {
        HRIL_IMS_CALL_TYPE_VOICE,
        HRIL_IMS_CALL_TYPE_VT_TX,
        HRIL_IMS_CALL_TYPE_SMS,
        HRIL_IMS_CALL_TYPE_UT,
    };
    for (int i = 0; i < 4; ++i) {
        int32_t st = ready_flags[i] ? HRIL_IMS_SRV_FULL : HRIL_IMS_SRV_INACTIVE;
        srv.items[i].currSrvStatus = st;
        srv.items[i].callType = kCallTypes[i];
        srv.items[i].network = net_mode;
        srv.items[i].userdata = "";
        srv.items[i].accTechNum = 1;
        srv.items[i].accTech[0].networkMode = net_mode;
        srv.items[i].accTech[0].status = st;
        srv.items[i].accTech[0].regState = ready_flags[i];
    }
    ReportInfo ri_srv = make_noti_info(HNOTI_IMS_SRV_STATUS_UPDATE, HRIL_ERR_SUCCESS);
    g_report_ext.OnImsReport(s, &ri_srv, (const uint8_t *)&srv, sizeof(srv));
}

static void emit_ims_reg_reports(int32_t slot, int32_t is_reg, int32_t tech, int32_t srv_status)
{
    int32_t s = clamp_slot(slot);
    if (!ims_is_enabled()) {
        return;
    }
    int32_t reg_v = is_reg ? 1 : 0;
    /* OpenHarmony ImsRegTech: 0=NONE, 1=LTE, 2=IWLAN (VoWiFi only), 3=NR.
     * Unregistered state must report 0 (NONE) rather than fabricating LTE/IWLAN. */
    int32_t tech_v = vendor_sanitize_ims_tech(s, reg_v, tech);
    pthread_mutex_lock(&g_lock);
    g_ims_reg[s] = reg_v;
    g_ims_reg_tech[s] = tech_v;
    if (!reg_v) {
        g_ims_sms_cap_denied[s] = 0;
    }
    pthread_mutex_unlock(&g_lock);

    int32_t pair[2] = {reg_v, tech_v};
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri_net = make_noti_info(HNOTI_IMS_NETWORK_STATE_CHANGED, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri_net, (const uint8_t *)pair, sizeof(pair));
        (void)srv_status;
        emit_ims_srv_status_only(s, reg_v, tech_v);
    }
    /* NOTE: .115 libhril.z.so HRilNetwork::AddNotificationToMap does NOT register 1405
     * (HNOTI_NETWORK_IMS_REG_STATUS_UPDATED); emitting 1405 triggers "can not find notification 1405".
     * IMS state is delivered cleanly via g_report_ext.OnImsReport (4001/4002) above. */
}

static void replay_cached_net_reg_if_valid(int32_t slot)
{
    int32_t s = clamp_slot(slot);
    if (!g_report.OnNetworkReport) {
        return;
    }
    HRilRegStatusInfo cs_copy;
    HRilRegStatusInfo ps_copy;
    int send_cs = 0;
    int send_ps = 0;
    memset(&cs_copy, 0, sizeof(cs_copy));
    memset(&ps_copy, 0, sizeof(ps_copy));
    pthread_mutex_lock(&g_lock);
    if (g_last_cs_reg_valid[s] &&
        (g_last_cs_reg[s].radioTechnology != 0 ||
         g_last_cs_reg[s].regStatus == 1 || g_last_cs_reg[s].regStatus == 5)) {
        cs_copy = g_last_cs_reg[s];
        cs_copy.regType = 1;
        send_cs = 1;
    }
    if (g_last_ps_reg_valid[s] &&
        (g_last_ps_reg[s].radioTechnology != 0 ||
         g_last_ps_reg[s].regStatus == 1 || g_last_ps_reg[s].regStatus == 5)) {
        ps_copy = g_last_ps_reg[s];
        ps_copy.regType = 2;
        send_ps = 1;
    }
    pthread_mutex_unlock(&g_lock);
    if (send_cs) {
        g_report.OnNetworkReport(
            s,
            make_noti_info(HNOTI_NETWORK_CS_REG_STATUS_UPDATED, HRIL_ERR_SUCCESS),
            (const uint8_t *)&cs_copy,
            sizeof(cs_copy));
    }
    if (send_ps) {
        g_report.OnNetworkReport(
            s,
            make_noti_info(HNOTI_NETWORK_PS_REG_STATUS_UPDATED, HRIL_ERR_SUCCESS),
            (const uint8_t *)&ps_copy,
            sizeof(ps_copy));
    }
}

/* Re-broadcast cached IMS registration & CS/PS state or pull Sidecar state after late
 * telephony restart / OperatorConfig / RTT / Switch readiness. */
static void trigger_ims_reg_resync(int32_t slot, int allow_pull)
{
    int32_t s = clamp_slot(slot);
    if (!ims_is_enabled()) {
        return;
    }
    int64_t now = monotonic_ms_vendor();
    int32_t reg = 0;
    int32_t tech = 1;
    int throttled = 0;
    pthread_mutex_lock(&g_lock);
    reg = g_ims_reg[s];
    tech = g_ims_reg_tech[s];
    if (g_last_ims_resync_ms[s] != 0 && (now - g_last_ims_resync_ms[s]) < 200) {
        throttled = 1;
    } else {
        g_last_ims_resync_ms[s] = now;
    }
    pthread_mutex_unlock(&g_lock);
    if (throttled) {
        return;
    }
    replay_cached_net_reg_if_valid(s);
    if (reg) {
        emit_ims_reg_reports(s, reg, tech, 1);
        return;
    }
    if (allow_pull && !g_at_mode) {
        ReqDataInfo pull_req;
        memset(&pull_req, 0, sizeof(pull_req));
        pull_req.serial = DIJUN_INTERNAL_IMS_PULL_MAGIC;
        pull_req.request = DIJUN_INTERNAL_IMS_PULL_MAGIC;
        pull_req.slotId = s;
        struct dijun_ril_req_base pull = fill_req_base(&pull_req, 0);
        (void)send_ril_req(NULL, DIJUN_RIL_OP_IMS_GET_REG_STATUS, &pull, sizeof(pull));
    }
}

static void emit_ims_call_list(int32_t slot, ReqDataInfo *req, int is_evt, int32_t err,
                               const struct dijun_ril_call_list_msg *m)
{
    int32_t s = clamp_slot(slot);
    if (!ims_is_enabled()) {
        if (!is_evt && req) {
            fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        }
        return;
    }

    int has_active = 0;
    uint32_t cnt = (m && err == 0) ? m->count : 0;
    if (cnt > DIJUN_RIL_MAX_CALL_ITEMS) {
        cnt = DIJUN_RIL_MAX_CALL_ITEMS;
    }
    HRilImsCallInfo items[DIJUN_RIL_MAX_CALL_ITEMS];
    const HRilImsCallInfo *ptrs[DIJUN_RIL_MAX_CALL_ITEMS];
    char nums[DIJUN_RIL_MAX_CALL_ITEMS][64];
    char names[DIJUN_RIL_MAX_CALL_ITEMS][64];
    memset(items, 0, sizeof(items));
    memset(ptrs, 0, sizeof(ptrs));
    memset(nums, 0, sizeof(nums));
    memset(names, 0, sizeof(names));

    uint32_t out_n = 0;
    uint32_t used_idx_mask = 0;
    for (uint32_t i = 0; i < cnt; ++i) {
        if (m->items[i].index > 0 && m->items[i].index <= 16) {
            used_idx_mask |= (1u << (uint32_t)(m->items[i].index - 1));
        }
    }
    for (uint32_t i = 0; i < cnt; ++i) {
        int32_t st = m->items[i].state;
        if (st == 0 || st == 1 || st == 2 || st == 3 || st == 4 || st == 5) {
            has_active = 1;
        }
        if (m->items[i].voice_domain == 0 && m->items[i].call_type == 0) {
            /* Keep pure CS calls out if explicit CS, otherwise expose PS/IMS calls */
            if (g_ims_reg[s] == 0) {
                continue;
            }
        }
        copy_cstr(nums[out_n], sizeof(nums[out_n]), m->items[i].number);
        copy_cstr(names[out_n], sizeof(names[out_n]), m->items[i].alpha);
        int32_t num_pres = 0;
        if (!nums[out_n][0]) {
            /* .115 libtel_cellular_call.z.so::EncapsulationCallReportInfo (0x80a88..0x80b18)
             * rejects call items when both number and remoteParty are empty. */
            copy_cstr(nums[out_n], sizeof(nums[out_n]), "unknown");
            num_pres = 1;
        }
        int32_t resolved_idx = m->items[i].index;
        if (resolved_idx <= 0) {
            resolved_idx = (int32_t)(out_n + 1);
            for (int32_t cand = 1; cand <= 16; ++cand) {
                if ((used_idx_mask & (1u << (uint32_t)(cand - 1))) == 0u) {
                    resolved_idx = cand;
                    used_idx_mask |= (1u << (uint32_t)(cand - 1));
                    break;
                }
            }
        }
        items[out_n].state = st;
        items[out_n].index = resolved_idx;
        items[out_n].toa = m->items[i].toa_type ? m->items[i].toa_type : ((nums[out_n][0] == '+') ? 145 : 129);
        items[out_n].isMpty = (uint8_t)(m->items[i].mpty ? 1 : 0);
        items[out_n].isMT = (uint8_t)(m->items[i].dir ? 1 : 0);
        items[out_n].als = 0;
        items[out_n].isVoice = (uint8_t)((m->items[i].mode == 0) ? 1 : 0);
        items[out_n].isVoicePrivacy = 0;
        items[out_n].number = nums[out_n];
        items[out_n].numberPresentation = num_pres;
        items[out_n].name = names[out_n];
        items[out_n].namePresentation = 0;
        items[out_n].callType = m->items[i].call_type;
        items[out_n].callDomain = HRIL_IMS_CALL_DOMAIN_PS;        /* +0x38 MUST be 2 (PS); sets TYPE_IMS -> imsControl! */
        items[out_n].imsDomain = vendor_resolve_ims_call_domain(s); /* +0x44: 0=VoLTE, 1=VoWiFi(real ePDG), 2=VoNR */
        items[out_n].extras = nums[out_n];
        ptrs[out_n] = &items[out_n];
        out_n++;
    }
#if defined(__clang__)
    int prev_cnt = __c11_atomic_exchange(&g_ims_call_count[s], (int)out_n, __ATOMIC_ACQ_REL);
#else
    int prev_cnt = atomic_exchange_explicit(&g_ims_call_count[s], (int)out_n, memory_order_acq_rel);
#endif
    notify_audio_call_state(s, has_active, 1);

    if (!g_has_report_ext || !g_report_ext.OnImsReport) {
        return;
    }
    if (is_evt) {
        /* Suppress redundant idle-to-idle empty HNOTI_IMS_CALL_STATE_CHANGED events
         * so OHOS CellularCall does not spam "[slot0] ims_control is null" after hangup
         * while preserving 100% of active->idle hangup transitions (prev_cnt > 0 -> 0). */
        if (err == HRIL_ERR_SUCCESS && out_n == 0 && prev_cnt == 0) {
            return;
        }
        ReportInfo ri = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, err);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    } else if (req) {
        ReportInfo ri = make_resp_info(req, err);
        g_report_ext.OnImsReport(
            s,
            &ri,
            (err == 0 && out_n > 0) ? (const uint8_t *)ptrs : NULL,
            (err == 0 && out_n > 0) ? (size_t)out_n * sizeof(ptrs[0]) : 0);
    }
}

static void VendorSetNrOptionMode(const ReqDataInfo *req, const int32_t *mode);
static void VendorGetNrOptionMode(const ReqDataInfo *req);
static void VendorGetNrSsbId(const ReqDataInfo *req);

static int valid_slot(int32_t slot_id)
{
    return (slot_id >= 0 && slot_id < HRIL_MAX_SLOTS) ? 1 : 0;
}

static int clamp_slot(int32_t slot_id)
{
    if (slot_id < 0 || slot_id >= HRIL_MAX_SLOTS) {
        return 0;
    }
    return (int)slot_id;
}

#define DIJUN_PENDING_IMS_SMS_CFG_TIMEOUT_MS 15000LL

static int pending_entry_needs_scalar_completion(const struct pending_req_slot *ent)
{
    if (!ent || !ent->in_use) {
        return 0;
    }
    if (ent->ril_request == HREQ_IMS_GET_SMS_CONFIG ||
        ent->wire_opcode == DIJUN_RIL_OP_IMS_GET_SMS_CONFIG) {
        return 1;
    }
    if (ent->wire_opcode == DIJUN_RIL_OP_GET_NR_OPTION_MODE) {
        return 2;
    }
    return 0;
}

static void fail_pending_ims_sms_cfg_entry_unlocked(const struct pending_req_slot *ent, int32_t err)
{
    int kind = pending_entry_needs_scalar_completion(ent);
    if (kind == 0) {
        return;
    }
    int32_t s = clamp_slot(ent->slot_id);
    ReqDataInfo stack_req;
    stack_req.serial = ent->ril_serial;
    stack_req.request = ent->ril_request;
    stack_req.slotId = s;
    stack_req.reserved = 0;
    ReqDataInfo *req_ptr = ent->orig_req ? ent->orig_req : &stack_req;
    if (kind == 1) {
        if (!g_has_report_ext || !g_report_ext.OnImsReport) {
            return;
        }
        int32_t cfg = effective_ims_sms_cfg(s);
        ReportInfo ri = make_resp_info(req_ptr, err);
        g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&cfg, sizeof(cfg));
    } else if (kind == 2) {
        if (!g_has_report || !g_report.OnNetworkReport) {
            return;
        }
        int32_t zero_mode = 0;
        g_report.OnNetworkReport(s, make_resp_info(req_ptr, err),
                                 (const uint8_t *)&zero_mode, sizeof(zero_mode));
    }
}

static void fail_pending_ims_sms_cfg_reqs_at(int64_t now_ms, int force_all)
{
    struct pending_req_slot expired[PENDING_CAP];
    size_t n_exp = 0;
    pthread_mutex_lock(&g_lock);
    for (size_t i = 0; i < PENDING_CAP; ++i) {
        if (pending_entry_needs_scalar_completion(&g_pending[i]) == 0) {
            continue;
        }
        int is_timed_out = (g_pending[i].created_ms > 0 && now_ms >= g_pending[i].created_ms &&
                            (now_ms - g_pending[i].created_ms) >= DIJUN_PENDING_IMS_SMS_CFG_TIMEOUT_MS);
        if (force_all || is_timed_out) {
            expired[n_exp++] = g_pending[i];
            g_pending[i].in_use = 0;
            g_pending[i].wire_opcode = 0;
            g_pending[i].seq_id = 0;
            g_pending[i].created_ms = 0;
            g_pending[i].orig_req = NULL;
        }
    }
    pthread_mutex_unlock(&g_lock);
    for (size_t i = 0; i < n_exp; ++i) {
        fail_pending_ims_sms_cfg_entry_unlocked(&expired[i], HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void save_pending_req_seq_aux_locked(const ReqDataInfo *req, uint16_t wire_opcode,
                                            uint32_t seq_id, int32_t aux0,
                                            struct pending_req_slot *evicted_out)
{
    if (evicted_out) {
        memset(evicted_out, 0, sizeof(*evicted_out));
    }
    if (!req) {
        return;
    }
    size_t victim = g_pending_cursor % PENDING_CAP;
    for (size_t i = 0; i < PENDING_CAP; ++i) {
        size_t idx = (g_pending_cursor + i) % PENDING_CAP;
        if (!g_pending[idx].in_use) {
            victim = idx;
            break;
        }
    }
    if (evicted_out && pending_entry_needs_scalar_completion(&g_pending[victim]) != 0) {
        *evicted_out = g_pending[victim];
    }
    g_pending_cursor = (victim + 1) % PENDING_CAP;
    g_pending[victim].in_use = 1;
    g_pending[victim].slot_id = clamp_slot(req->slotId);
    g_pending[victim].ril_serial = req->serial;
    g_pending[victim].ril_request = req->request;
    g_pending[victim].aux0 = aux0;
    g_pending[victim].wire_opcode = wire_opcode;
    g_pending[victim].seq_id = seq_id;
    g_pending[victim].created_ms = monotonic_ms_vendor();
    g_pending[victim].orig_req = (ReqDataInfo *)req;
}

static void drop_pending_seq_locked(uint32_t seq_id)
{
    if (seq_id == 0) return;
    for (size_t i = 0; i < PENDING_CAP; ++i) {
        if (g_pending[i].in_use && g_pending[i].seq_id == seq_id) {
            g_pending[i].in_use = 0;
            g_pending[i].wire_opcode = 0;
            g_pending[i].seq_id = 0;
            g_pending[i].created_ms = 0;
            g_pending[i].orig_req = NULL;
            break;
        }
    }
}

static ReqDataInfo *take_pending_req_exact(int32_t slot_id, int32_t ril_serial, int32_t ril_request,
                                           uint32_t seq_id, ReqDataInfo *exact_ptr,
                                           ReqDataInfo *fallback, int32_t *out_aux0)
{
    int32_t s = clamp_slot(slot_id);
    ReqDataInfo *found = NULL;
    int32_t aux0 = 0;
    pthread_mutex_lock(&g_lock);
    /* Pass 1: exact wire seq_id eliminates dual HRilManager/HRilManagerExt serial=0..N collisions */
    if (seq_id != 0) {
        for (size_t i = 0; i < PENDING_CAP; ++i) {
            if (g_pending[i].in_use && g_pending[i].seq_id == seq_id) {
                found = g_pending[i].orig_req;
                aux0 = g_pending[i].aux0;
                g_pending[i].in_use = 0;
                g_pending[i].wire_opcode = 0;
                g_pending[i].seq_id = 0;
                g_pending[i].created_ms = 0;
                g_pending[i].orig_req = NULL;
                break;
            }
        }
    }
    /* Pass 2: exact caller pointer match for local failure fallback */
    if (!found && exact_ptr != NULL) {
        for (size_t i = 0; i < PENDING_CAP; ++i) {
            if (g_pending[i].in_use && g_pending[i].orig_req == exact_ptr) {
                found = g_pending[i].orig_req;
                aux0 = g_pending[i].aux0;
                g_pending[i].in_use = 0;
                g_pending[i].wire_opcode = 0;
                g_pending[i].seq_id = 0;
                g_pending[i].created_ms = 0;
                g_pending[i].orig_req = NULL;
                break;
            }
        }
    }
    /* Pass 3: legacy (slot, serial, ril_request) match */
    if (!found) {
        for (size_t i = 0; i < PENDING_CAP; ++i) {
            if (g_pending[i].in_use &&
                g_pending[i].slot_id == s &&
                g_pending[i].ril_serial == ril_serial &&
                (ril_request == 0 || g_pending[i].ril_request == ril_request)) {
                found = g_pending[i].orig_req;
                aux0 = g_pending[i].aux0;
                g_pending[i].in_use = 0;
                g_pending[i].wire_opcode = 0;
                g_pending[i].seq_id = 0;
                g_pending[i].created_ms = 0;
                g_pending[i].orig_req = NULL;
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (out_aux0) *out_aux0 = aux0;
    return found ? found : fallback;
}

static ReqDataInfo *take_pending_req(int32_t slot_id, int32_t ril_serial, ReqDataInfo *fallback)
{
    int32_t req_id = fallback ? fallback->request : 0;
    return take_pending_req_exact(slot_id, ril_serial, req_id, 0, fallback, fallback, NULL);
}

static void notify_audio_call_state(int32_t slot_id, int32_t in_call, int32_t voice_domain)
{
    int s = clamp_slot(slot_id);
    DijunAudioCallStateHookFn hook = NULL;
    int changed = 0;

    pthread_mutex_lock(&g_lock);
    if (g_last_in_call[s] != in_call) {
        g_last_in_call[s] = in_call;
        changed = 1;
    }
    hook = g_audio_hook;
    pthread_mutex_unlock(&g_lock);

    if (!changed) {
        return;
    }
    if (hook) {
        hook(s, in_call, voice_domain);
    }

    const char *audio_sock = getenv("DIJUN_AUDIO_SOCKET");
    if (!audio_sock || !audio_sock[0]) {
        audio_sock = DIJUN_AUDIO_SOCKET_PATH;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(audio_sock) < sizeof(addr.sun_path)) {
        copy_cstr(addr.sun_path, sizeof(addr.sun_path), audio_sock);
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
            struct dijun_audio_voice_call_msg msg;
            memset(&msg, 0, sizeof(msg));
            msg.slot_id = s;
            msg.in_call = in_call;
            msg.voice_domain = voice_domain;
            msg.sample_rate_hz = 48000;

            struct dijun_sc_hdr40 hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.subsys = DIJUN_SC_SUBSYS_AUDIO;
            hdr.opcode = DIJUN_AUDIO_OP_SET_VOICE_CALL_STATE;
            hdr.flags = DIJUN_SC_FLAG_EVT;
            hdr.payload_len = (uint32_t)sizeof(msg);
            (void)dijun_sc_send_timed(fd, &hdr, &msg, NULL, 0, 200, -1);
        }
    }
    close(fd);
}

static ReportInfo make_resp_info(ReqDataInfo *req, int32_t err)
{
    ReportInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.requestInfo = req;
    ri.type = HRIL_RESPONSE;
    ri.error = err;
    return ri;
}

static ReportInfo make_noti_info(int32_t notify_id, int32_t err)
{
    ReportInfo ri;
    memset(&ri, 0, sizeof(ri));
    ri.requestInfo = NULL;
    ri.notifyId = notify_id;
    ri.type = HRIL_NOTIFICATION;
    ri.error = err;
    return ri;
}

/* ============================================================================
 * Stage M1 Direct 3GPP AT Probe Engine (`/dev/wwanD0AT` / `/dev/wwan0at0` / PTY)
 * ============================================================================ */

static void detect_at_mode(void)
{
    g_at_mode = 0;
    g_at_dev_slot[0][0] = '\0';
    g_at_dev_slot[1][0] = '\0';

    const char *env0 = getenv("DIJUN_RIL_AT_DEV");
    const char *env1 = getenv("DIJUN_RIL_AT_DEV_SLOT1");
    if (env0 && env0[0]) {
        copy_cstr(g_at_dev_slot[0], sizeof(g_at_dev_slot[0]), env0);
        copy_cstr(g_at_dev_slot[1], sizeof(g_at_dev_slot[1]), (env1 && env1[0]) ? env1 : env0);
        g_at_mode = 1;
        return;
    }

    int cfg_fd = open("/data/vendor/dijun/ril_at_dev.conf", O_RDONLY | O_CLOEXEC);
    if (cfg_fd >= 0) {
        char buf[256];
        ssize_t n = read(cfg_fd, buf, sizeof(buf) - 1);
        close(cfg_fd);
        if (n > 0) {
            buf[n] = '\0';
            for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == '\r' || buf[i] == '\n') {
                    buf[i] = '\0';
                    break;
                }
            }
            if (buf[0]) {
                copy_cstr(g_at_dev_slot[0], sizeof(g_at_dev_slot[0]), buf);
                copy_cstr(g_at_dev_slot[1], sizeof(g_at_dev_slot[1]), buf);
                g_at_mode = 1;
            }
        }
    }
}

static int at_transact(int slot_id, const char *cmd, char *resp_out, size_t resp_cap)
{
    if (resp_out && resp_cap > 0) {
        resp_out[0] = '\0';
    }
    int s = clamp_slot(slot_id);
    const char *dev = g_at_dev_slot[s];
    if (!dev || !dev[0]) {
        return -ENOENT;
    }

    pthread_mutex_lock(&g_at_lock);
    int fd = open(dev, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&g_at_lock);
        return err;
    }

    struct termios tio;
    if (tcgetattr(fd, &tio) == 0) {
        cfmakeraw(&tio);
        (void)tcsetattr(fd, TCSANOW, &tio);
    }

    char drain[128];
    while (read(fd, drain, sizeof(drain)) > 0) {
    }

    char tx[256];
    int tx_len = snprintf(tx, sizeof(tx), "%s\r", cmd);
    if (tx_len <= 0 || (size_t)tx_len >= sizeof(tx)) {
        close(fd);
        pthread_mutex_unlock(&g_at_lock);
        return -EINVAL;
    }

    ssize_t wr = write(fd, tx, (size_t)tx_len);
    if (wr != tx_len) {
        close(fd);
        pthread_mutex_unlock(&g_at_lock);
        return -EIO;
    }

    size_t used = 0;
    int status = -ETIMEDOUT;
    for (int iter = 0; iter < 30; ++iter) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) {
            continue;
        }
        if (pfd.revents & POLLIN) {
            char chunk[256];
            ssize_t rn = read(fd, chunk, sizeof(chunk) - 1);
            if (rn > 0) {
                chunk[rn] = '\0';
                if (resp_out && used + (size_t)rn < resp_cap) {
                    memcpy(resp_out + used, chunk, (size_t)rn + 1);
                    used += (size_t)rn;
                }
                if (resp_out && (strstr(resp_out, "\nOK") || strstr(resp_out, "\rOK") ||
                                 strncmp(resp_out, "OK", 2) == 0)) {
                    status = 0;
                    break;
                }
                if (resp_out) {
                    const char *cme_p = strstr(resp_out, "+CME ERROR");
                    if (!cme_p) cme_p = strstr(resp_out, "+CMS ERROR");
                    if (cme_p) {
                        status = -EPROTO;
                        if (strchr(cme_p, '\r') || strchr(cme_p, '\n')) {
                            break;
                        }
                    } else if (strstr(resp_out, "\nERROR") || strstr(resp_out, "\rERROR") ||
                               strncmp(resp_out, "ERROR", 5) == 0) {
                        status = -EPROTO;
                        break;
                    }
                }
            }
        }
    }

    close(fd);
    pthread_mutex_unlock(&g_at_lock);
    return status;
}

static void extract_first_token_line(const char *resp, const char *prefix, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!resp) {
        return;
    }
    const char *p = resp;
    while (*p) {
        while (*p == '\r' || *p == '\n' || *p == ' ') {
            ++p;
        }
        if (!*p) {
            break;
        }
        const char *eol = strpbrk(p, "\r\n");
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len > 0 && strncmp(p, "OK", 2) != 0 && strncmp(p, "AT", 2) != 0 &&
            strncmp(p, "ERROR", 5) != 0) {
            if (!prefix || strncmp(p, prefix, strlen(prefix)) == 0) {
                const char *val = prefix ? (p + strlen(prefix)) : p;
                while (*val == ' ' || *val == ':') {
                    ++val;
                }
                size_t vlen = eol ? (size_t)(eol - val) : strlen(val);
                if (vlen >= cap) {
                    vlen = cap - 1;
                }
                memcpy(out, val, vlen);
                out[vlen] = '\0';
                return;
            }
        }
        if (!eol) {
            break;
        }
        p = eol + 1;
    }
}

static int at_resp_indicates_no_sim(const char *resp)
{
    if (!resp) {
        return 0;
    }
    if (strstr(resp, "+CME ERROR: 10") || strstr(resp, "+CME ERROR:10") ||
        strstr(resp, "SIM not inserted") || strstr(resp, "NOT INSERTED") ||
        strstr(resp, "NO SIM")) {
        return 1;
    }
    return 0;
}

/* ============================================================================
 * Sidecar `ril.v1` Connection & Reader Thread
 * ============================================================================ */

static const uint8_t g_empty_oper_sentinel[4] = {0};

/* Exact .115 libhril.z.so (0x78a34/0x78d20/0x79fa8/0x7ab50) HRilRegStatusInfo ABI assertions */
DIJUN_STATIC_ASSERT(sizeof(HRilRegStatusInfo) == 40, "HRilRegStatusInfo must be 40 bytes");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, notifyType) == 8, "notifyType offset");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, regStatus) == 12, "regStatus offset");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, radioTechnology) == 24, "radioTechnology offset");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, isNrAvailable) == 32, "isNrAvailable offset");
DIJUN_STATIC_ASSERT(offsetof(HRilRegStatusInfo, isEnDcAvailable) == 36, "isEnDcAvailable offset");
DIJUN_STATIC_ASSERT(HRIL_TECH_GSM == 1 && HRIL_TECH_LTE == 9 && HRIL_TECH_LTE_CA == 10 &&
                    HRIL_TECH_IWLAN == 11 && HRIL_TECH_NR == 12, "HRilRadioTech enum alignment");

static inline int32_t normalize_hril_radio_tech(int32_t tech)
{
    return (tech >= HRIL_TECH_UNKNOWN && tech <= HRIL_TECH_NR) ? tech : HRIL_TECH_UNKNOWN;
}

static const char *tech_name_cstr(int32_t tech)
{
    switch (tech) {
    case HRIL_TECH_NR: return "NR";
    case HRIL_TECH_LTE_CA: return "LTE-CA";
    case HRIL_TECH_LTE: return "LTE";
    case HRIL_TECH_WCDMA: return "WCDMA";
    case HRIL_TECH_HSPA: return "HSPA";
    case HRIL_TECH_HSPAP: return "HSPAP";
    case HRIL_TECH_TDSCDMA: return "TD-SCDMA";
    case HRIL_TECH_GSM: return "GSM";
    case HRIL_TECH_1XRTT: return "1xRTT";
    case HRIL_TECH_EVDO: return "EVDO";
    case HRIL_TECH_EHRPD: return "eHRPD";
    case HRIL_TECH_IWLAN: return "IWLAN";
    default: return "UNKNOWN";
    }
}

static void fill_voice_radio_info(HRilVoiceRadioInfo *out, int32_t act)
{
    memset(out, 0, sizeof(*out));
    int32_t norm_act = normalize_hril_radio_tech(act);
    const char *name = tech_name_cstr(norm_act);
    out->srvStatus = (norm_act > 0) ? 2 : 0;
    out->srvDomain = (norm_act > 0) ? 3 : 0;
    out->simStatus = HRIL_SIM_READY;
    out->sysMode = norm_act;
    out->sysModeName = (char *)name;
    out->actType = norm_act;
    out->actName = (char *)name;
}

static void dispatch_wire_message(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, size_t len)
{
    if (hdr->opcode == DIJUN_RIL_OP_GET_BACKEND_STATUS &&
        len >= sizeof(struct dijun_ril_backend_status_msg)) {
        pthread_mutex_lock(&g_sync_query_lock);
        if (hdr->seq_id == g_status_query_seq) {
            memcpy(&g_status_query_resp, buf, sizeof(g_status_query_resp));
            g_status_query_done = 1;
            pthread_cond_broadcast(&g_sync_query_cv);
        }
        pthread_mutex_unlock(&g_sync_query_lock);
        return;
    }

    if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE) ||
        (!g_has_report && !g_has_report_ext) || len < sizeof(struct dijun_ril_resp_base)) {
        return;
    }
    struct dijun_ril_resp_base base;
    memcpy(&base, buf, sizeof(base));
    int32_t slot = clamp_slot(base.slot_id);
    int is_evt = (hdr->flags & DIJUN_SC_FLAG_EVT) ? 1 : 0;

    ReqDataInfo stack_req;
    stack_req.serial = base.ril_serial;
    stack_req.request = base.ril_request;
    stack_req.slotId = slot;
    stack_req.reserved = 0;

    int32_t req_aux0 = 0;
    ReqDataInfo *req_ptr = is_evt ? NULL : take_pending_req_exact(
        slot, base.ril_serial, base.ril_request, hdr->seq_id, NULL, &stack_req, &req_aux0);

    switch (hdr->opcode) {
    case DIJUN_RIL_OP_SET_RADIO_STATE:
    case DIJUN_RIL_OP_SHUTDOWN:
        if (g_report.OnModemReport) {
            g_report.OnModemReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_VOICE_RADIO_TECH:
        if (len >= sizeof(struct dijun_ril_scalar_msg) && g_report.OnModemReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            HRilVoiceRadioInfo vri;
            fill_voice_radio_info(&vri, base.hril_error == 0 ? m.value0 : HRIL_TECH_UNKNOWN);
            g_report.OnModemReport(slot, make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&vri, sizeof(vri));
        } else if (!is_evt && g_report.OnModemReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            HRilVoiceRadioInfo vri;
            fill_voice_radio_info(&vri, HRIL_TECH_UNKNOWN);
            g_report.OnModemReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&vri, sizeof(vri));
        }
        break;

    case DIJUN_RIL_OP_GET_RADIO_STATE:
    case DIJUN_RIL_EVT_RADIO_STATE_CHANGED:
        if (len >= sizeof(struct dijun_ril_scalar_msg) && g_report.OnModemReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t val = (base.hril_error == 0) ? m.value0 : 0;
            if (is_evt && base.hril_error == 0) {
                /* #10B: Suppress unchanged consecutive unsolicited radioStateChanged
                 * notifications to prevent riladapter_host RunningLock + UnholdRunningLock -2 storms. */
                int dup_noti = 0;
                pthread_mutex_lock(&g_lock);
                if (g_last_noti_radio_valid[slot] && g_last_noti_radio_state[slot] == val) {
                    dup_noti = 1;
                } else {
                    g_last_noti_radio_valid[slot] = 1;
                    g_last_noti_radio_state[slot] = val;
                }
                pthread_mutex_unlock(&g_lock);
                if (dup_noti) {
                    break;
                }
            }
            if (base.hril_error == 0) {
                nr_ca_on_radio_state(slot, val == 1);
            }
            ReportInfo ri = is_evt ? make_noti_info(HNOTI_MODEM_RADIO_STATE_UPDATED, base.hril_error)
                                   : make_resp_info(req_ptr, base.hril_error);
            g_report.OnModemReport(slot, ri, (const uint8_t *)&val, sizeof(val));
        } else if (!is_evt && g_report.OnModemReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t off_val = 0;
            g_report.OnModemReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&off_val, sizeof(off_val));
        }
        break;

    case DIJUN_RIL_OP_GET_IMEI:
    case DIJUN_RIL_OP_GET_IMEISV:
    case DIJUN_RIL_OP_GET_BASEBAND_VERSION:
    case DIJUN_RIL_OP_GET_MEID:
        if (g_report.OnModemReport) {
            char out_text[128];
            out_text[0] = '\0';
            int32_t err = base.hril_error;
            if (len >= sizeof(struct dijun_ril_string_msg)) {
                struct dijun_ril_string_msg m;
                memcpy(&m, buf, sizeof(m));
                m.text[sizeof(m.text) - 1] = '\0';
                copy_cstr(out_text, sizeof(out_text), m.text);
                if (hdr->opcode == DIJUN_RIL_OP_GET_IMEI && err == 0 && out_text[0]) {
                    pthread_mutex_lock(&g_lock);
                    copy_cstr(g_cached_imei[slot], sizeof(g_cached_imei[slot]), out_text);
                    pthread_mutex_unlock(&g_lock);
                } else if (hdr->opcode == DIJUN_RIL_OP_GET_BASEBAND_VERSION && err == 0 && out_text[0]) {
                    pthread_mutex_lock(&g_lock);
                    copy_cstr(g_cached_baseband[slot], sizeof(g_cached_baseband[slot]), out_text);
                    pthread_mutex_unlock(&g_lock);
                }
                if (hdr->opcode == DIJUN_RIL_OP_GET_MEID && err == 0 && !out_text[0]) {
                    /* libhril.z.so:0x71318 rewrites empty MEID (len==0) into error 301 */
                    copy_cstr(out_text, sizeof(out_text), "00000000000000");
                }
            } else if (!is_evt) {
                err = err ? err : HRIL_ERR_INVALID_RESPONSE;
            }
            if (!out_text[0]) {
                pthread_mutex_lock(&g_lock);
                if (hdr->opcode == DIJUN_RIL_OP_GET_IMEI && g_cached_imei[slot][0]) {
                    copy_cstr(out_text, sizeof(out_text), g_cached_imei[slot]);
                } else if (hdr->opcode == DIJUN_RIL_OP_GET_BASEBAND_VERSION && g_cached_baseband[slot][0]) {
                    copy_cstr(out_text, sizeof(out_text), g_cached_baseband[slot]);
                }
                pthread_mutex_unlock(&g_lock);
            }
            if (!out_text[0]) {
                /* .115 libhril.z.so GetImeiResponse (0x719f8) & GetBasebandVersionResponse (0x70b94)
                 * reject NULL/len==0 BEFORE inspecting reportInfo.error. Never fake success: keep err != 0. */
                if (err == 0) {
                    err = HRIL_ERR_INVALID_RESPONSE;
                }
                copy_cstr(out_text, sizeof(out_text), "-");
            }
            if (!is_evt) {
                g_report.OnModemReport(
                    slot,
                    make_resp_info(req_ptr, err),
                    (const uint8_t *)out_text,
                    strlen(out_text));
            }
        }
        break;

    case DIJUN_RIL_OP_GET_SIM_STATUS:
    case DIJUN_RIL_EVT_SIM_STATUS_CHANGED:
        if (len >= sizeof(struct dijun_ril_sim_status_msg) && g_report.OnSimReport) {
            struct dijun_ril_sim_status_msg m;
            memcpy(&m, buf, sizeof(m));
            m.iccid[sizeof(m.iccid) - 1] = '\0';
            if (m.iccid[0]) {
                pthread_mutex_lock(&g_lock);
                copy_cstr(g_cached_iccid[slot], sizeof(g_cached_iccid[slot]), m.iccid);
                pthread_mutex_unlock(&g_lock);
            } else if (m.sim_state == HRIL_SIM_NOT_INSERTED) {
                pthread_mutex_lock(&g_lock);
                g_cached_iccid[slot][0] = '\0';
                g_sim_radio_proto_sent[slot] = 0;
                if (base.hril_error == 0) {
                    g_ims_reg[slot] = 0;
                    g_ims_reg_tech[slot] = 0;
                    g_ims_sms_cap_denied[slot] = 0;
                    g_last_ps_reg_valid[slot] = 0;
                    g_last_cs_reg_valid[slot] = 0;
                    __atomic_store_n(&g_ims_sms_cfg[slot], -1, __ATOMIC_RELEASE);
                }
                pthread_mutex_unlock(&g_lock);
            }
            if (base.hril_error == 0 && m.sim_state == HRIL_SIM_NOT_INSERTED) {
                nr_ca_on_ps_reg_update(slot, 0, 0);
            }
            HRilCardState cs;
            memset(&cs, 0, sizeof(cs));
            cs.index = slot;
            cs.simType = m.sim_type;
            cs.simState = m.sim_state;
            cs.iccid = m.iccid;
            ReportInfo ri = is_evt ? make_noti_info(HNOTI_SIM_STATUS_CHANGED, base.hril_error)
                                   : make_resp_info(req_ptr, base.hril_error);
            /* .115 libhril.z.so:0x82bb0 checks response != NULL && len != 0 before reportInfo.error */
            g_report.OnSimReport(slot, ri, (const uint8_t *)&cs, sizeof(cs));
            if (m.sim_state == HRIL_SIM_READY && base.hril_error == 0) {
                emit_sim_radio_protocol_noti(slot, 1);
            }
        } else if (!is_evt && g_report.OnSimReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_iccid[1] = "";
            HRilCardState cs;
            memset(&cs, 0, sizeof(cs));
            cs.index = slot;
            cs.simType = 0;
            cs.simState = HRIL_SIM_NOT_INSERTED;
            cs.iccid = empty_iccid;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)&cs, sizeof(cs));
        }
        break;

    case DIJUN_RIL_OP_GET_IMSI:
        if (len >= sizeof(struct dijun_ril_string_msg) && g_report.OnSimReport) {
            struct dijun_ril_string_msg m;
            memcpy(&m, buf, sizeof(m));
            m.text[sizeof(m.text) - 1] = '\0';
            g_report.OnSimReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                base.hril_error == 0 ? (const uint8_t *)m.text : (const uint8_t *)"",
                base.hril_error == 0 ? strlen(m.text) : 0);
        } else if (!is_evt && g_report.OnSimReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)"", 0);
        }
        break;

    case DIJUN_RIL_OP_SET_ACTIVE_SIM:
        if (g_report.OnSimReport) {
            g_report.OnSimReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_UNLOCK_PIN:
        if (g_report.OnSimReport) {
            struct {
                int32_t result;
                int32_t remain;
            } lock_resp;
            lock_resp.result = (base.hril_error == 0) ? 0 : -1;
            lock_resp.remain = -1;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, base.hril_error),
                                 (const uint8_t *)&lock_resp, sizeof(lock_resp));
        }
        break;

    case DIJUN_RIL_OP_GET_SIM_IO:
    case DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL:
        if (len >= sizeof(struct dijun_ril_sim_io_resp) && g_report.OnSimReport) {
            struct dijun_ril_sim_io_resp m;
            memcpy(&m, buf, sizeof(m));
            m.response[sizeof(m.response) - 1] = '\0';
            HRilSimIOResponse io_resp;
            memset(&io_resp, 0, sizeof(io_resp));
            io_resp.sw1 = (base.hril_error == 0 || m.sw1 != 0 || m.sw2 != 0) ? m.sw1 : 0;
            io_resp.sw2 = (base.hril_error == 0 || m.sw1 != 0 || m.sw2 != 0) ? m.sw2 : 0;
            io_resp.response = (base.hril_error == 0) ? m.response : (char *)"";
            g_report.OnSimReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&io_resp,
                sizeof(io_resp));
        } else if (!is_evt && g_report.OnSimReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_io[1] = "";
            HRilSimIOResponse io_resp;
            memset(&io_resp, 0, sizeof(io_resp));
            io_resp.response = empty_io;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&io_resp, sizeof(io_resp));
        }
        break;

    case DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL:
        if (len >= sizeof(struct dijun_ril_sim_open_ch_resp) && g_report.OnSimReport) {
            struct dijun_ril_sim_open_ch_resp m;
            memcpy(&m, buf, sizeof(m));
            m.select_resp_hex[sizeof(m.select_resp_hex) - 1] = '\0';
            HRilOpenLogicalChannelResponse och;
            memset(&och, 0, sizeof(och));
            /* Preserve card status word SW1/SW2 (e.g. 6A 82) even when hril_error != 0 */
            och.sw1 = (base.hril_error == 0 || m.sw1 != 0 || m.sw2 != 0) ? m.sw1 : 0;
            och.sw2 = (base.hril_error == 0 || m.sw1 != 0 || m.sw2 != 0) ? m.sw2 : 0;
            och.channelId = (base.hril_error == 0) ? m.channel_id : 0;
            och.response = (base.hril_error == 0) ? m.select_resp_hex : (char *)"";
            g_report.OnSimReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&och,
                sizeof(och));
        } else if (!is_evt && g_report.OnSimReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_och[1] = "";
            HRilOpenLogicalChannelResponse och;
            memset(&och, 0, sizeof(och));
            och.response = empty_och;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&och, sizeof(och));
        }
        break;

    case DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL:
        if (!is_evt && g_report.OnSimReport) {
            g_report.OnSimReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_SIM_LOCK_STATUS:
        if (len >= sizeof(struct dijun_ril_scalar_msg) && g_report.OnSimReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t lock_status = (base.hril_error == 0 && m.value0) ? 1 : 0;
            g_report.OnSimReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&lock_status,
                sizeof(lock_status));
        } else if (!is_evt && g_report.OnSimReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t unlocked = 0;
            g_report.OnSimReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&unlocked, sizeof(unlocked));
        }
        break;

    case DIJUN_RIL_OP_GET_SIGNAL_STRENGTH:
    case DIJUN_RIL_EVT_SIGNAL_CHANGED:
        if (len >= sizeof(struct dijun_ril_signal_msg) && g_report.OnNetworkReport) {
            struct dijun_ril_signal_msg m;
            memcpy(&m, buf, sizeof(m));
            HRilRssi rssi;
            memset(&rssi, 0, sizeof(rssi));
            if (base.hril_error == 0) {
                rssi.gw.rxlev = m.gw_rxlev;
                rssi.gw.ber = m.gw_ber;
                rssi.cdma.absoluteRssi = m.cdma_rssi;
                rssi.cdma.ecno = m.cdma_ecno;
                rssi.wcdma.rxlev = m.wcdma_rxlev;
                rssi.wcdma.ecio = m.wcdma_ecio;
                rssi.wcdma.rscp = m.wcdma_rscp;
                rssi.wcdma.ber = m.wcdma_ber;
                rssi.lte.rxlev = m.lte_rxlev;
                rssi.lte.rsrp = m.lte_rsrp;
                rssi.lte.rsrq = m.lte_rsrq;
                rssi.lte.snr = m.lte_snr;
                rssi.tdScdma.rscp = m.tdscdma_rscp;
                rssi.nr.rsrp = m.nr_rsrp;
                rssi.nr.rsrq = m.nr_rsrq;
                rssi.nr.sinr = m.nr_sinr;
            }
            ReportInfo ri = is_evt ? make_noti_info(HNOTI_NETWORK_SIGNAL_STRENGTH_UPDATED, base.hril_error)
                                   : make_resp_info(req_ptr, base.hril_error);
            /* .115 libhril.z.so:0x78fd8 checks response != NULL && len == 64 before reportInfo.error */
            g_report.OnNetworkReport(slot, ri, (const uint8_t *)&rssi, sizeof(rssi));
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            HRilRssi rssi;
            memset(&rssi, 0, sizeof(rssi));
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)&rssi, sizeof(rssi));
        }
        break;

    case DIJUN_RIL_OP_GET_CS_REG_STATUS:
    case DIJUN_RIL_OP_GET_PS_REG_STATUS:
    case DIJUN_RIL_EVT_NET_REG_CHANGED:
        if (len >= sizeof(struct dijun_ril_reg_status_msg) && g_report.OnNetworkReport) {
            struct dijun_ril_reg_status_msg m;
            memcpy(&m, buf, sizeof(m));
            HRilRegStatusInfo reg;
            memset(&reg, 0, sizeof(reg));
            int is_ps = (hdr->opcode == DIJUN_RIL_OP_GET_PS_REG_STATUS) ||
                        (is_evt && base.ril_request == 2);
            reg.regType = is_ps ? 2 : 1;
            reg.flag = 0;
            if (base.hril_error == 0) {
                reg.notifyType = m.notify_mode ? m.notify_mode : 2;
                reg.regStatus = m.reg_status;
                reg.lacCode = (uint32_t)m.lac_code;
                reg.cellId = (uint32_t)((uint64_t)m.cell_id & 0xFFFFFFFFULL);
                int32_t norm_tech = normalize_hril_radio_tech(m.radio_technology);
                reg.radioTechnology = norm_tech;
                reg.isDcNrRestricted = m.is_dc_nr_restricted;
                reg.isNrAvailable = m.is_nr_available;
                reg.isEnDcAvailable = m.is_endc_available;
                if (is_ps || (is_evt && base.ril_request == 0)) {
                    nr_ca_on_ps_reg_update(slot, m.reg_status, norm_tech);
                }
                pthread_mutex_lock(&g_lock);
                if (is_ps || (is_evt && base.ril_request == 0)) {
                    g_last_ps_reg[slot] = reg;
                    g_last_ps_reg[slot].regType = 2;
                    g_last_ps_reg_valid[slot] = 1;
                }
                if (!is_ps || (is_evt && base.ril_request == 0)) {
                    g_last_cs_reg[slot] = reg;
                    g_last_cs_reg[slot].regType = 1;
                    g_last_cs_reg_valid[slot] = 1;
                }
                pthread_mutex_unlock(&g_lock);
            }
            /* .115 libhril.z.so:0x78a34 (PS) & 0x78d20 (CS) check response != NULL && len == 40 before error */
            if (is_evt) {
                if (base.ril_request == 2) {
                    g_report.OnNetworkReport(
                        slot,
                        make_noti_info(HNOTI_NETWORK_PS_REG_STATUS_UPDATED, base.hril_error),
                        (const uint8_t *)&reg,
                        sizeof(reg));
                } else if (base.ril_request == 1) {
                    g_report.OnNetworkReport(
                        slot,
                        make_noti_info(HNOTI_NETWORK_CS_REG_STATUS_UPDATED, base.hril_error),
                        (const uint8_t *)&reg,
                        sizeof(reg));
                } else {
                    reg.regType = 1;
                    g_report.OnNetworkReport(
                        slot,
                        make_noti_info(HNOTI_NETWORK_CS_REG_STATUS_UPDATED, base.hril_error),
                        (const uint8_t *)&reg,
                        sizeof(reg));
                    reg.regType = 2;
                    g_report.OnNetworkReport(
                        slot,
                        make_noti_info(HNOTI_NETWORK_PS_REG_STATUS_UPDATED, base.hril_error),
                        (const uint8_t *)&reg,
                        sizeof(reg));
                }
            } else {
                g_report.OnNetworkReport(
                    slot,
                    make_resp_info(req_ptr, base.hril_error),
                    (const uint8_t *)&reg,
                    sizeof(reg));
            }
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            HRilRegStatusInfo reg;
            memset(&reg, 0, sizeof(reg));
            reg.regType = (hdr->opcode == DIJUN_RIL_OP_GET_PS_REG_STATUS) ? 2 : 1;
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)&reg, sizeof(reg));
        }
        break;

    case DIJUN_RIL_OP_GET_OPERATOR_INFO:
        if (len >= sizeof(struct dijun_ril_operator_msg) && g_report.OnNetworkReport) {
            struct dijun_ril_operator_msg m;
            memcpy(&m, buf, sizeof(m));
            m.long_name[sizeof(m.long_name) - 1] = '\0';
            m.short_name[sizeof(m.short_name) - 1] = '\0';
            m.numeric[sizeof(m.numeric) - 1] = '\0';
            char empty_str[1] = "";
            char *ptrs[3] = {
                base.hril_error == 0 ? m.long_name : empty_str,
                base.hril_error == 0 ? m.short_name : empty_str,
                base.hril_error == 0 ? m.numeric : empty_str,
            };
            /* .115 libhril.z.so:0x786ac checks response != NULL && len == 24 before reportInfo.error */
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)ptrs,
                sizeof(ptrs));
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_str[1] = "";
            char *ptrs[3] = {empty_str, empty_str, empty_str};
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)ptrs, sizeof(ptrs));
        }
        break;

    case DIJUN_RIL_OP_GET_PREFERRED_NETWORK:
        if (!is_evt && len >= sizeof(struct dijun_ril_scalar_msg) && g_report.OnNetworkReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t net_mode = m.value0;
            /* .115 libhril.z.so:0x767a8 checks response != NULL && len == 4 before reportInfo.error */
            if (base.hril_error == 0) {
                int valid_mode = (net_mode >= 0 && net_mode <= 22) || (net_mode >= 31 && net_mode <= 41);
                if (valid_mode) {
                    g_report.OnNetworkReport(
                        slot, make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                        (const uint8_t *)&net_mode, sizeof(net_mode));
                } else {
                    int32_t fallback_mode = 0;
                    g_report.OnNetworkReport(
                        slot, make_resp_info(req_ptr, HRIL_ERR_INVALID_RESPONSE),
                        (const uint8_t *)&fallback_mode, sizeof(fallback_mode));
                }
            } else {
                int32_t fallback_mode = 0;
                g_report.OnNetworkReport(
                    slot, make_resp_info(req_ptr, base.hril_error),
                    (const uint8_t *)&fallback_mode, sizeof(fallback_mode));
            }
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t fallback_mode = 0;
            g_report.OnNetworkReport(
                slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&fallback_mode, sizeof(fallback_mode));
        }
        break;

    case DIJUN_RIL_OP_SET_PREFERRED_NETWORK:
        if (!is_evt && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE:
        if (len >= sizeof(struct dijun_ril_scalar_msg) && base.hril_error == 0 && g_report.OnNetworkReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t sel_mode = m.value0 ? 1 : 0;
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sel_mode,
                sizeof(sel_mode));
        } else if (base.hril_error == HRIL_ERR_INVALID_PARAMETER && g_report.OnNetworkReport) {
            /* Backward-compatible degradation when talking to bridge */
            int32_t sel_mode = 0;
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sel_mode,
                sizeof(sel_mode));
        } else if (!is_evt && g_report.OnNetworkReport) {
            /* .115 libhril.z.so:0x76bc8 checks response != NULL && len == 4 before reportInfo.error */
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t sel_mode = 0;
            g_report.OnNetworkReport(
                slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&sel_mode, sizeof(sel_mode));
        }
        break;

    case DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE:
        if (g_report.OnNetworkReport) {
            int32_t err = base.hril_error;
            if (err == HRIL_ERR_INVALID_PARAMETER && req_aux0 == 0) {
                err = HRIL_ERR_SUCCESS;
            }
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS:
        if (len >= sizeof(struct dijun_ril_oper_list_msg) && base.hril_error == 0 && g_report.OnNetworkReport) {
            struct dijun_ril_oper_list_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t n = m.count;
            if (n < 0) n = 0;
            if (n > DIJUN_RIL_MAX_OPER_ITEMS) n = DIJUN_RIL_MAX_OPER_ITEMS;
            HRilAvailableOperInfo items[DIJUN_RIL_MAX_OPER_ITEMS];
            const HRilAvailableOperInfo *ptrs[DIJUN_RIL_MAX_OPER_ITEMS];
            memset(items, 0, sizeof(items));
            for (int32_t i = 0; i < n; ++i) {
                m.items[i].long_name[sizeof(m.items[i].long_name) - 1] = '\0';
                m.items[i].short_name[sizeof(m.items[i].short_name) - 1] = '\0';
                m.items[i].numeric[sizeof(m.items[i].numeric) - 1] = '\0';
                items[i].longName = m.items[i].long_name;
                items[i].shortName = m.items[i].short_name;
                items[i].numeric = m.items[i].numeric;
                items[i].status = m.items[i].status;
                items[i].rat = m.items[i].rat;
                ptrs[i] = &items[i];
            }
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                n > 0 ? (const uint8_t *)ptrs : g_empty_oper_sentinel,
                n > 0 ? (size_t)n * sizeof(ptrs[0]) : sizeof(g_empty_oper_sentinel));
        } else if (base.hril_error == HRIL_ERR_INVALID_PARAMETER && g_report.OnNetworkReport) {
            /* Return 4B non-NULL sentinel so BuildOperatorList cleanly returns 0 items */
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                g_empty_oper_sentinel,
                sizeof(g_empty_oper_sentinel));
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err),
                                     g_empty_oper_sentinel, sizeof(g_empty_oper_sentinel));
        }
        break;

    case DIJUN_RIL_OP_ACTIVATE_PDP:
    case DIJUN_RIL_OP_GET_PDP_LIST:
    case DIJUN_RIL_EVT_DATA_CALL_CHANGED:
        if (len >= sizeof(struct dijun_ril_pdp_list_msg) && g_report.OnDataReport) {
            struct dijun_ril_pdp_list_msg m;
            memcpy(&m, buf, sizeof(m));
            uint32_t cnt = m.count;
            if (cnt > DIJUN_RIL_MAX_PDP_ITEMS) {
                cnt = DIJUN_RIL_MAX_PDP_ITEMS;
            }
            HRilDataCallResponse items[DIJUN_RIL_MAX_PDP_ITEMS];
            memset(items, 0, sizeof(items));
            for (uint32_t i = 0; i < cnt; ++i) {
                m.items[i].type[sizeof(m.items[i].type) - 1] = '\0';
                m.items[i].net_port_name[sizeof(m.items[i].net_port_name) - 1] = '\0';
                m.items[i].address[sizeof(m.items[i].address) - 1] = '\0';
                m.items[i].dns[sizeof(m.items[i].dns) - 1] = '\0';
                m.items[i].dns_sec[sizeof(m.items[i].dns_sec) - 1] = '\0';
                m.items[i].gateway[sizeof(m.items[i].gateway) - 1] = '\0';
                m.items[i].pcscf_prim[sizeof(m.items[i].pcscf_prim) - 1] = '\0';
                m.items[i].pcscf_sec[sizeof(m.items[i].pcscf_sec) - 1] = '\0';

                items[i].reason = m.items[i].reason;
                items[i].retryTime = m.items[i].retry_time;
                items[i].cid = m.items[i].cid;
                items[i].active = m.items[i].active;
                items[i].type = m.items[i].type;
                items[i].netPortName = m.items[i].net_port_name;
                items[i].address = m.items[i].address;
                items[i].dns = m.items[i].dns;
                items[i].dnsSec = m.items[i].dns_sec;
                items[i].gateway = m.items[i].gateway;
                items[i].maxTransferUnit = m.items[i].mtu;
                items[i].pCscfPrimAddr = m.items[i].pcscf_prim;
                items[i].pCscfSecAddr = m.items[i].pcscf_sec;
                items[i].pduSessionId = m.items[i].pdu_session_id;
            }
            int any_active_pdp = 0;
            for (uint32_t i = 0; i < cnt; ++i) {
                if (items[i].active == 2) {
                    any_active_pdp = 1;
                }
            }
            pthread_mutex_lock(&g_lock);
            g_rrc_connected[slot] = any_active_pdp;
            pthread_mutex_unlock(&g_lock);
            if (hdr->opcode == DIJUN_RIL_OP_ACTIVATE_PDP) {
                if (base.hril_error == 0 && cnt > 0) {
                    g_report.OnDataReport(
                        slot,
                        make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                        (const uint8_t *)&items[0],
                        sizeof(HRilDataCallResponse));
                } else {
                    int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_GENERIC_FAILURE;
                    char empty_s[1] = "";
                    HRilDataCallResponse fail_dcr;
                    memset(&fail_dcr, 0, sizeof(fail_dcr));
                    fail_dcr.reason = err;
                    fail_dcr.retryTime = -1;
                    fail_dcr.cid = -1;
                    fail_dcr.active = 0;
                    fail_dcr.type = empty_s;
                    fail_dcr.netPortName = empty_s;
                    fail_dcr.address = empty_s;
                    fail_dcr.dns = empty_s;
                    fail_dcr.dnsSec = empty_s;
                    fail_dcr.gateway = empty_s;
                    fail_dcr.pCscfPrimAddr = empty_s;
                    fail_dcr.pCscfSecAddr = empty_s;
                    g_report.OnDataReport(
                        slot,
                        make_resp_info(req_ptr, err),
                        (const uint8_t *)&fail_dcr,
                        sizeof(fail_dcr));
                }
            } else {
                ReportInfo ri = is_evt ? make_noti_info(HNOTI_DATA_PDP_CONTEXT_LIST_UPDATED, base.hril_error)
                                       : make_resp_info(req_ptr, base.hril_error);
                /* .115 libhril.z.so:0x5350c checks response != NULL BEFORE responseLen == 0;
                 * pass non-NULL &g_empty_pdp_sentinel with len=0 when cnt==0. */
                g_report.OnDataReport(slot, ri,
                    (base.hril_error == 0 && cnt > 0) ? (const uint8_t *)items : (const uint8_t *)&g_empty_pdp_sentinel,
                    (base.hril_error == 0 && cnt > 0) ? cnt * sizeof(HRilDataCallResponse) : 0);
            }
        } else if (!is_evt && g_report.OnDataReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            if (hdr->opcode == DIJUN_RIL_OP_ACTIVATE_PDP) {
                char empty_s[1] = "";
                HRilDataCallResponse fail_dcr;
                memset(&fail_dcr, 0, sizeof(fail_dcr));
                fail_dcr.reason = err;
                fail_dcr.retryTime = -1;
                fail_dcr.cid = -1;
                fail_dcr.type = empty_s;
                fail_dcr.netPortName = empty_s;
                fail_dcr.address = empty_s;
                fail_dcr.dns = empty_s;
                fail_dcr.dnsSec = empty_s;
                fail_dcr.gateway = empty_s;
                fail_dcr.pCscfPrimAddr = empty_s;
                fail_dcr.pCscfSecAddr = empty_s;
                g_report.OnDataReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)&fail_dcr, sizeof(fail_dcr));
            } else {
                g_report.OnDataReport(slot, make_resp_info(req_ptr, err), (const uint8_t *)&g_empty_pdp_sentinel, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_SET_INIT_APN:
    case DIJUN_RIL_OP_DEACTIVATE_PDP:
    case DIJUN_RIL_OP_SET_DATA_PERMITTED:
    case DIJUN_RIL_OP_SET_LINK_BW_RULE:
    case DIJUN_RIL_OP_SET_DATA_PROFILE:
        if (g_report.OnDataReport) {
            int32_t err = ((hdr->opcode == DIJUN_RIL_OP_SET_LINK_BW_RULE ||
                            hdr->opcode == DIJUN_RIL_OP_SET_DATA_PROFILE) &&
                           base.hril_error == HRIL_ERR_INVALID_PARAMETER)
                              ? HRIL_ERR_SUCCESS : base.hril_error;
            g_report.OnDataReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_ICCID:
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            char iccid_buf[64];
            iccid_buf[0] = '\0';
            int32_t err = base.hril_error;
            if (len >= sizeof(struct dijun_ril_string_msg) && err == 0) {
                struct dijun_ril_string_msg m;
                memcpy(&m, buf, sizeof(m));
                m.text[sizeof(m.text) - 1] = '\0';
                copy_cstr(iccid_buf, sizeof(iccid_buf), m.text);
                if (iccid_buf[0]) {
                    pthread_mutex_lock(&g_lock);
                    copy_cstr(g_cached_iccid[slot], sizeof(g_cached_iccid[slot]), iccid_buf);
                    pthread_mutex_unlock(&g_lock);
                }
            } else {
                pthread_mutex_lock(&g_lock);
                copy_cstr(iccid_buf, sizeof(iccid_buf), g_cached_iccid[slot]);
                pthread_mutex_unlock(&g_lock);
                if (iccid_buf[0] && (err == HRIL_ERR_INVALID_PARAMETER || err == 0)) {
                    err = HRIL_ERR_SUCCESS;
                } else if (err == 0) {
                    err = HRIL_ERR_GENERIC_FAILURE;
                }
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnCardReport(
                slot, &ri,
                (err == 0 && iccid_buf[0]) ? (const uint8_t *)iccid_buf : NULL,
                (err == 0 && iccid_buf[0]) ? strlen(iccid_buf) : 0);
        }
        break;

    case DIJUN_RIL_OP_GET_SIM_MATCHED_FILE:
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            struct dijun_ril_sim_io_resp m;
            HRilSimMatchedFileResponse out;
            memset(&m, 0, sizeof(m));
            memset(&out, 0, sizeof(out));
            if (len >= sizeof(struct dijun_ril_sim_io_resp) && base.hril_error == 0) {
                memcpy(&m, buf, sizeof(m));
                m.response[sizeof(m.response) - 1] = '\0';
                out.fileId = (m.file_id != 0) ? m.file_id : req_aux0;
                out.sw1 = m.sw1;
                out.sw2 = m.sw2;
                out.response = m.response;
                out.result = (m.hit != 0 || (m.sw1 == 0x90 && m.sw2 == 0x00 && m.response[0] != '\0')) ? 1 : 0;
            } else {
                out.result = 0;
                out.fileId = req_aux0;
                out.sw1 = 0;
                out.sw2 = 0;
                out.response = "";
            }
            ReportInfo ri = make_resp_info(req_ptr, HRIL_ERR_SUCCESS);
            g_report_ext.OnCardReport(slot, &ri, (const uint8_t *)&out, sizeof(out));
        }
        break;

    case DIJUN_RIL_OP_SEND_BOOSTER_RAW:
        if (g_has_report_ext && g_report_ext.OnDataServiceReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnDataServiceReport(slot, &ri, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_SET_TIME:
        if (g_has_report_ext && g_report_ext.OnNetworkReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnNetworkReport(slot, &ri, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_CALL_LIST:
        if (len >= sizeof(struct dijun_ril_call_list_msg) && g_report.OnCallReport) {
            struct dijun_ril_call_list_msg m;
            memcpy(&m, buf, sizeof(m));
            uint32_t cnt = m.count;
            if (cnt > DIJUN_RIL_MAX_CALL_ITEMS) {
                cnt = DIJUN_RIL_MAX_CALL_ITEMS;
            }
            HRilCallInfo calls[DIJUN_RIL_MAX_CALL_ITEMS];
            memset(calls, 0, sizeof(calls));
            int has_in_call = 0;
            int voice_dom = 1;
            for (uint32_t i = 0; i < cnt; ++i) {
                m.items[i].number[sizeof(m.items[i].number) - 1] = '\0';
                m.items[i].alpha[sizeof(m.items[i].alpha) - 1] = '\0';
                calls[i].index = m.items[i].index;
                calls[i].dir = m.items[i].dir;
                calls[i].state = m.items[i].state;
                calls[i].mode = m.items[i].mode;
                calls[i].mpty = m.items[i].mpty;
                calls[i].voiceDomain = m.items[i].voice_domain;
                calls[i].callType = m.items[i].call_type;
                calls[i].number = m.items[i].number;
                calls[i].type = m.items[i].toa_type;
                calls[i].alpha = m.items[i].alpha;
                calls[i].achievability = (char *)"";
                if (calls[i].state == 0 || calls[i].state == 1 ||
                    calls[i].state == 2 || calls[i].state == 3) {
                    has_in_call = 1;
                    voice_dom = calls[i].voiceDomain;
                }
            }
            notify_audio_call_state(slot, has_in_call, voice_dom);
            g_report.OnCallReport(
                slot,
                make_resp_info(req_ptr, base.hril_error),
                (base.hril_error == 0 && cnt > 0) ? (const uint8_t *)calls : NULL,
                (base.hril_error == 0 && cnt > 0) ? cnt * sizeof(HRilCallInfo) : 0);
        } else if (!is_evt && g_report.OnCallReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            g_report.OnCallReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_DIAL:
    case DIJUN_RIL_OP_ANSWER:
        if (base.hril_error == 0) {
            notify_audio_call_state(slot, 1, 1);
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        if (hdr->opcode == DIJUN_RIL_OP_ANSWER && base.hril_error == 0 &&
            ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_HANGUP:
    case DIJUN_RIL_OP_REJECT:
        if (base.hril_error == 0) {
            int prev_cnt = g_ims_call_count[slot];
            if (prev_cnt <= 1) {
                g_ims_call_count[slot] = 0;
                notify_audio_call_state(slot, 0, 1);
            } else {
                g_ims_call_count[slot] = prev_cnt - 1;
            }
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        if (base.hril_error == 0 && ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_HOLD_SWITCH_CS:
    case DIJUN_RIL_OP_SET_MUTE:
    case DIJUN_RIL_OP_SET_VONR_SWITCH:
        if (g_report.OnCallReport) {
            int32_t err = (hdr->opcode == DIJUN_RIL_OP_HOLD_SWITCH_CS &&
                           base.hril_error == HRIL_ERR_INVALID_PARAMETER)
                              ? HRIL_ERR_SUCCESS : base.hril_error;
            g_report.OnCallReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        if (hdr->opcode == DIJUN_RIL_OP_HOLD_SWITCH_CS && base.hril_error == 0 &&
            ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_MUTE:
        if (len >= sizeof(struct dijun_ril_scalar_msg) && g_report.OnCallReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t mute = (base.hril_error == 0) ? m.value0 : 0;
            g_report.OnCallReport(slot, make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&mute, sizeof(mute));
        } else if (!is_evt && g_report.OnCallReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t unmuted = 0;
            g_report.OnCallReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&unmuted, sizeof(unmuted));
        }
        break;

    case DIJUN_RIL_EVT_CALL_STATE_CHANGED:
        if (len >= sizeof(struct dijun_ril_scalar_msg)) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            notify_audio_call_state(slot, m.value0, m.value1);
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(slot, make_noti_info(HNOTI_CALL_STATE_UPDATED, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_SEND_GSM_SMS:
    case DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE:
    case DIJUN_RIL_OP_SEND_CDMA_SMS:
        if (len >= sizeof(struct dijun_ril_sms_resp_msg) && g_report.OnSmsReport) {
            struct dijun_ril_sms_resp_msg m;
            memcpy(&m, buf, sizeof(m));
            m.pdu[sizeof(m.pdu) - 1] = '\0';
            HRilSmsResponse sr;
            memset(&sr, 0, sizeof(sr));
            sr.msgRef = (base.hril_error == 0) ? m.msg_ref : 0;
            sr.pdu = m.pdu;
            sr.errCode = (base.hril_error == 0) ? m.err_code : (m.err_code ? m.err_code : base.hril_error);
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, base.hril_error),
                (const uint8_t *)&sr, sizeof(sr));
        } else if (!is_evt && g_report.OnSmsReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_pdu[1] = "";
            HRilSmsResponse sr;
            memset(&sr, 0, sizeof(sr));
            sr.pdu = empty_pdu;
            sr.errCode = err;
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&sr, sizeof(sr));
        }
        break;

    case DIJUN_RIL_OP_SEND_IMS_SMS:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            if (!ims_is_enabled()) {
                ReportInfo ri = make_resp_info(req_ptr, HRIL_ERR_RADIO_NOT_AVAILABLE);
                g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            } else if (len >= sizeof(struct dijun_ril_sms_resp_msg)) {
                struct dijun_ril_sms_resp_msg m;
                memcpy(&m, buf, sizeof(m));
                m.pdu[sizeof(m.pdu) - 1] = '\0';
                HRilSmsResponse sr;
                memset(&sr, 0, sizeof(sr));
                sr.msgRef = m.msg_ref;
                sr.pdu = m.pdu;
                sr.errCode = m.err_code;
                ReportInfo ri = make_resp_info(req_ptr, base.hril_error);
                g_report_ext.OnImsReport(slot, &ri,
                    base.hril_error == 0 ? (const uint8_t *)&sr : NULL,
                    base.hril_error == 0 ? sizeof(sr) : 0);
            } else if (!is_evt) {
                int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
                ReportInfo ri = make_resp_info(req_ptr, err);
                g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_SEND_SMS_ACK:
    case DIJUN_RIL_OP_SEND_CDMA_SMS_ACK:
        RIL_LOGI("[SMS-ACK] resp slot=%d op=0x%x serial=%d err=%d",
                 slot, hdr->opcode, req_ptr ? req_ptr->serial : 0, base.hril_error);
        if (g_report.OnSmsReport) {
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_SET_SMSC_ADDR:
        if (g_report.OnSmsReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_SMSC_ADDR:
        if (len >= sizeof(struct dijun_ril_smsc_msg) && base.hril_error == 0 && g_report.OnSmsReport) {
            struct dijun_ril_smsc_msg m;
            memcpy(&m, buf, sizeof(m));
            m.address[sizeof(m.address) - 1] = '\0';
            HRilServiceCenterAddress sc;
            memset(&sc, 0, sizeof(sc));
            sc.tosca = m.tosca ? m.tosca : 145;
            sc.address = m.address;
            g_report.OnSmsReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sc,
                sizeof(sc));
        } else if (base.hril_error == HRIL_ERR_INVALID_PARAMETER && g_report.OnSmsReport) {
            char empty_addr[] = "";
            HRilServiceCenterAddress sc;
            memset(&sc, 0, sizeof(sc));
            sc.tosca = 145;
            sc.address = empty_addr;
            g_report.OnSmsReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sc,
                sizeof(sc));
        } else if (!is_evt && g_report.OnSmsReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            char empty_addr[] = "";
            HRilServiceCenterAddress sc;
            memset(&sc, 0, sizeof(sc));
            sc.tosca = 145;
            sc.address = empty_addr;
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&sc, sizeof(sc));
        }
        break;

    case DIJUN_RIL_EVT_NEW_SMS:
        if (g_report.OnSmsReport) {
            char pdu_buf[560];
            pdu_buf[0] = '\0';
            if (len >= sizeof(struct dijun_ril_unsol_sms_msg)) {
                struct dijun_ril_unsol_sms_msg m;
                memcpy(&m, buf, sizeof(m));
                m.text[sizeof(m.text) - 1] = '\0';
                copy_cstr(pdu_buf, sizeof(pdu_buf), m.text);
            } else if (len >= sizeof(struct dijun_ril_string_msg)) {
                struct dijun_ril_string_msg m;
                memcpy(&m, buf, sizeof(m));
                m.text[sizeof(m.text) - 1] = '\0';
                copy_cstr(pdu_buf, sizeof(pdu_buf), m.text);
            }
            if (pdu_buf[0]) {
                HRilSmsResponse sr;
                memset(&sr, 0, sizeof(sr));
                sr.pdu = pdu_buf;
                g_report.OnSmsReport(
                    slot,
                    make_noti_info(HNOTI_SMS_NEW_SMS, base.hril_error),
                    (const uint8_t *)&sr,
                    sizeof(sr));
            }
        }
        break;

    case DIJUN_RIL_EVT_NEW_CDMA_SMS:
        if (len >= sizeof(struct dijun_ril_unsol_sms_msg) && g_report.OnSmsReport) {
            struct dijun_ril_unsol_sms_msg m;
            memcpy(&m, buf, sizeof(m));
            m.text[sizeof(m.text) - 1] = '\0';
            HRilSmsResponse sr;
            memset(&sr, 0, sizeof(sr));
            sr.pdu = m.text;
            g_report.OnSmsReport(
                slot,
                make_noti_info(HNOTI_SMS_NEW_CDMA_SMS, base.hril_error),
                (const uint8_t *)&sr,
                sizeof(sr));
        }
        break;

    case DIJUN_RIL_EVT_SMS_STATUS_REPORT:
        if (len >= sizeof(struct dijun_ril_unsol_sms_msg) && g_report.OnSmsReport) {
            struct dijun_ril_unsol_sms_msg m;
            memcpy(&m, buf, sizeof(m));
            m.text[sizeof(m.text) - 1] = '\0';
            g_report.OnSmsReport(
                slot,
                make_noti_info(HNOTI_SMS_STATUS_REPORT, base.hril_error),
                (const uint8_t *)m.text,
                strlen(m.text));
        }
        break;

    case DIJUN_RIL_EVT_NEW_SMS_ON_SIM:
        if (len >= sizeof(struct dijun_ril_unsol_sms_msg) && g_report.OnSmsReport) {
            struct dijun_ril_unsol_sms_msg m;
            memcpy(&m, buf, sizeof(m));
            int32_t rec_idx = m.sim_index;
            g_report.OnSmsReport(
                slot,
                make_noti_info(HNOTI_SMS_NEW_SMS_STORED_ON_SIM, base.hril_error),
                (const uint8_t *)&rec_idx,
                sizeof(rec_idx));
        }
        break;

    case DIJUN_RIL_OP_SET_CB_CONFIG:
    case DIJUN_RIL_OP_SET_CDMA_CB_CONFIG:
        if (g_report.OnSmsReport) {
            int32_t err = base.hril_error;
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_CB_CONFIG:
        if (len >= sizeof(struct dijun_ril_get_cb_config_resp) && base.hril_error == 0 && g_report.OnSmsReport) {
            struct dijun_ril_get_cb_config_resp m;
            memcpy(&m, buf, sizeof(m));
            uint32_t cnt = m.count;
            if (cnt > DIJUN_RIL_MAX_CB_RANGES) {
                cnt = DIJUN_RIL_MAX_CB_RANGES;
            }
            HRilCBConfigInfo items[DIJUN_RIL_MAX_CB_RANGES];
            memset(items, 0, sizeof(items));
            for (uint32_t i = 0; i < cnt; ++i) {
                items[i].fromServiceId  = m.items[i].from_service_id;
                items[i].toServiceId    = m.items[i].to_service_id;
                items[i].fromCodeScheme = m.items[i].from_code_scheme;
                items[i].toCodeScheme   = m.items[i].to_code_scheme;
                items[i].selected       = m.items[i].selected ? 1u : 0u;
            }
            pthread_mutex_lock(&g_lock);
            g_cb_cfg_count[slot] = cnt;
            if (cnt > 0) {
                memcpy(g_cb_cfg_cache[slot], items, cnt * sizeof(HRilCBConfigInfo));
            }
            pthread_mutex_unlock(&g_lock);
            uint32_t out_cnt = (cnt > 0) ? cnt : 1u;
            g_report.OnSmsReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)items,
                (size_t)out_cnt * sizeof(HRilCBConfigInfo));
        } else if (!is_evt && g_report.OnSmsReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            HRilCBConfigInfo empty_cb;
            memset(&empty_cb, 0, sizeof(empty_cb));
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&empty_cb, sizeof(empty_cb));
        }
        break;

    case DIJUN_RIL_OP_GET_CDMA_CB_CONFIG:
        if (len >= sizeof(struct dijun_ril_get_cdma_cb_config_resp) && base.hril_error == 0 && g_report.OnSmsReport) {
            struct dijun_ril_get_cdma_cb_config_resp m;
            memcpy(&m, buf, sizeof(m));
            uint32_t cnt = m.count;
            if (cnt > DIJUN_RIL_MAX_CB_RANGES) {
                cnt = DIJUN_RIL_MAX_CB_RANGES;
            }
            HRilCdmaCBConfigInfo items[DIJUN_RIL_MAX_CB_RANGES];
            memset(items, 0, sizeof(items));
            for (uint32_t i = 0; i < cnt; ++i) {
                items[i].service  = m.items[i].service;
                items[i].language = m.items[i].language;
                items[i].checked  = m.items[i].checked ? 1u : 0u;
            }
            pthread_mutex_lock(&g_lock);
            g_cdma_cb_cfg_count[slot] = cnt;
            if (cnt > 0) {
                memcpy(g_cdma_cb_cfg_cache[slot], items, cnt * sizeof(HRilCdmaCBConfigInfo));
            }
            pthread_mutex_unlock(&g_lock);
            /* .115 libhril.z.so::GetCdmaCBConfigResponse checks cmp x4, #0xc (12B) */
            g_report.OnSmsReport(
                slot,
                make_resp_info(req_ptr, HRIL_ERR_SUCCESS),
                (const uint8_t *)&items[0],
                sizeof(HRilCdmaCBConfigInfo));
        } else if (!is_evt && g_report.OnSmsReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            HRilCdmaCBConfigInfo empty_cdma;
            memset(&empty_cdma, 0, sizeof(empty_cdma));
            g_report.OnSmsReport(slot, make_resp_info(req_ptr, err),
                (const uint8_t *)&empty_cdma, sizeof(empty_cdma));
        }
        break;

    case DIJUN_RIL_EVT_CB_REPORT:
        if (len >= sizeof(struct dijun_ril_unsol_cb_msg) && g_report.OnSmsReport) {
            struct dijun_ril_unsol_cb_msg m;
            memcpy(&m, buf, sizeof(m));
            m.dcs[sizeof(m.dcs) - 1] = '\0';
            m.data[sizeof(m.data) - 1] = '\0';
            uint32_t pdu_len = m.pdu_len;
            if (pdu_len > DIJUN_RIL_MAX_CB_PDU_BYTES) {
                pdu_len = DIJUN_RIL_MAX_CB_PDU_BYTES;
            }
            HRilCBConfigReportInfo cb;
            memset(&cb, 0, sizeof(cb));
            cb.sn = m.sn;
            cb.mid = m.mid;
            cb.page = m.page;
            cb.pages = m.pages;
            cb.dcs = m.dcs;
            cb.data = m.data;
            cb.length = (int32_t)pdu_len;
            cb.pdu = (char *)m.pdu;
            g_report.OnSmsReport(
                slot,
                make_noti_info(HNOTI_SMS_CB_REPORT, base.hril_error),
                (const uint8_t *)&cb,
                sizeof(cb));
        }
        break;

    case DIJUN_RIL_OP_SET_NR_OPTION_MODE:
        if (!is_evt) {
            if (base.hril_error == HRIL_ERR_SUCCESS && req_aux0 >= 1 && req_aux0 <= 4) {
                g_nr_option_mode[slot] = req_aux0 - 1;
            }
            if (g_report.OnNetworkReport) {
                g_report.OnNetworkReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_SET_DEVICE_STATE:
        if (g_report.OnNetworkReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, err), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_NR_OPTION_MODE:
        if (!is_evt && len >= sizeof(struct dijun_ril_scalar_msg) && base.hril_error == 0 && g_report.OnNetworkReport) {
            struct dijun_ril_scalar_msg m;
            memcpy(&m, buf, sizeof(m));
            if (m.value0 >= 0 && m.value0 <= 3) {
                int32_t nr_mode = m.value0;
                g_nr_option_mode[slot] = nr_mode;
                g_report.OnNetworkReport(
                    slot, make_resp_info(req_ptr, HRIL_ERR_SUCCESS), (const uint8_t *)&nr_mode, sizeof(nr_mode));
            } else {
                int32_t zero_mode = 0;
                g_report.OnNetworkReport(
                    slot, make_resp_info(req_ptr, HRIL_ERR_INVALID_RESPONSE), (const uint8_t *)&zero_mode, sizeof(zero_mode));
            }
        } else if (!is_evt && g_report.OnNetworkReport) {
            int32_t err = base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE;
            int32_t zero_mode = 0;
            g_report.OnNetworkReport(
                slot, make_resp_info(req_ptr, err), (const uint8_t *)&zero_mode, sizeof(zero_mode));
        }
        break;

    case DIJUN_RIL_OP_GET_NR_SSB_ID:
        if (g_report.OnNetworkReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            g_report.OnNetworkReport(
                slot,
                make_resp_info(req_ptr, err),
                (const uint8_t *)&g_empty_ssb_sentinel,
                sizeof(g_empty_ssb_sentinel));
        }
        break;

    case DIJUN_RIL_OP_GET_VONR_SWITCH:
        if (ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t val = g_vonr_switch[slot];
            int32_t err = base.hril_error;
            if (len >= sizeof(struct dijun_ril_scalar_msg) && err == 0) {
                struct dijun_ril_scalar_msg m;
                memcpy(&m, buf, sizeof(m));
                val = m.value0 ? 1 : 0;
                g_vonr_switch[slot] = val;
            } else if (err == HRIL_ERR_INVALID_PARAMETER) {
                err = HRIL_ERR_SUCCESS;
                val = g_vonr_switch[slot];
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(
                slot, &ri, err == 0 ? (const uint8_t *)&val : NULL, err == 0 ? sizeof(val) : 0);
        } else if (!is_evt) {
            fail_report_ims(req_ptr, HRIL_ERR_RADIO_NOT_AVAILABLE);
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_SWITCH:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t sw = ims_is_enabled() ? g_ims_switch[slot] : 0;
            int32_t err = base.hril_error;
            if (ims_is_enabled() && len >= sizeof(struct dijun_ril_scalar_msg) && err == 0) {
                struct dijun_ril_scalar_msg m;
                memcpy(&m, buf, sizeof(m));
                sw = m.value0 ? 1 : 0;
                g_ims_switch[slot] = sw;
            } else if (err == HRIL_ERR_INVALID_PARAMETER) {
                err = HRIL_ERR_SUCCESS;
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(
                slot, &ri, err == 0 ? (const uint8_t *)&sw : NULL, err == 0 ? sizeof(sw) : 0);
        }
        break;

    case DIJUN_RIL_OP_IMS_SET_SWITCH:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t err = ims_is_enabled()
                              ? ((base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error)
                              : HRIL_ERR_RADIO_NOT_AVAILABLE;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            if (err == HRIL_ERR_SUCCESS && g_ims_switch[slot]) {
                trigger_ims_reg_resync(slot, 1);
            }
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_REG_STATUS:
        if (base.ril_serial == DIJUN_INTERNAL_IMS_PULL_MAGIC &&
            base.ril_request == DIJUN_INTERNAL_IMS_PULL_MAGIC &&
            req_ptr == &stack_req) {
            if (ims_is_enabled() && len >= sizeof(struct dijun_ril_ims_reg_msg) && base.hril_error == 0) {
                struct dijun_ril_ims_reg_msg m;
                memcpy(&m, buf, sizeof(m));
                if (m.is_registered) {
                    pthread_mutex_lock(&g_lock);
                    g_ims_sms_cap_denied[slot] = ((m.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0) ? 1 : 0;
                    pthread_mutex_unlock(&g_lock);
                    emit_ims_reg_reports(slot, 1, m.reg_tech ? m.reg_tech : 1,
                                         m.srv_status ? m.srv_status : 1);
                }
            }
            break;
        }
        if (ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t pair[2] = {g_ims_reg[slot], vendor_sanitize_ims_tech(slot, g_ims_reg[slot], g_ims_reg_tech[slot])};
            int32_t err = base.hril_error;
            if (len >= sizeof(struct dijun_ril_ims_reg_msg) && err == 0) {
                struct dijun_ril_ims_reg_msg m;
                memcpy(&m, buf, sizeof(m));
                pair[0] = m.is_registered ? 1 : 0;
                pair[1] = vendor_sanitize_ims_tech(slot, pair[0], m.reg_tech);
                pthread_mutex_lock(&g_lock);
                g_ims_reg[slot] = pair[0];
                g_ims_reg_tech[slot] = pair[1];
                g_ims_sms_cap_denied[slot] =
                    (pair[0] && ((m.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0)) ? 1 : 0;
                pthread_mutex_unlock(&g_lock);
            } else if (err == HRIL_ERR_INVALID_PARAMETER) {
                err = HRIL_ERR_SUCCESS;
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(
                slot, &ri, err == 0 ? (const uint8_t *)pair : NULL, err == 0 ? sizeof(pair) : 0);
            if (err == 0 && pair[0] == 1) {
                /* Ensure late-binding VendorImsService immediately receives HNOTI 4002
                 * (VOICE=FULL, SMS=FULL) after telephony restart queries GetImsRegStatus. */
                emit_ims_srv_status_only(slot, pair[0], pair[1]);
            }
        } else if (!is_evt) {
            fail_report_ims(req_ptr, HRIL_ERR_RADIO_NOT_AVAILABLE);
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_CAPABILITIES:
        if (ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            HRilImsCapability cap;
            memset(&cap, 0, sizeof(cap));
            cap.imsCapabilityType = 1;
            int32_t err = base.hril_error;
            if (len >= sizeof(struct dijun_ril_ims_reg_msg) && err == 0) {
                struct dijun_ril_ims_reg_msg m;
                memcpy(&m, buf, sizeof(m));
                cap.enable = m.is_registered ? 1 : 0;
                cap.rat = vendor_sanitize_ims_tech(slot, cap.enable, m.reg_tech);
                cap.status = cap.enable ? (m.srv_status ? m.srv_status : HRIL_IMS_SRV_FULL) : HRIL_IMS_SRV_INACTIVE;
            } else if (err == HRIL_ERR_INVALID_PARAMETER || err == 0) {
                err = HRIL_ERR_SUCCESS;
                cap.enable = g_ims_reg[slot];
                cap.rat = vendor_sanitize_ims_tech(slot, cap.enable, g_ims_reg_tech[slot]);
                cap.status = cap.enable ? HRIL_IMS_SRV_FULL : HRIL_IMS_SRV_INACTIVE;
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(
                slot, &ri, err == 0 ? (const uint8_t *)&cap : NULL, err == 0 ? sizeof(cap) : 0);
        } else if (!is_evt) {
            fail_report_ims(req_ptr, HRIL_ERR_RADIO_NOT_AVAILABLE);
        }
        break;

    case DIJUN_RIL_OP_IMS_DIAL:
    case DIJUN_RIL_OP_IMS_ANSWER:
        if (ims_is_enabled() && base.hril_error == 0) {
            notify_audio_call_state(slot, 1, 1);
        }
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t err = ims_is_enabled() ? base.hril_error : HRIL_ERR_RADIO_NOT_AVAILABLE;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            if (err == HRIL_ERR_SUCCESS) {
                /* Proactively trigger HNOTI_IMS_CALL_STATE_CHANGED (4005) so OHOS CellularCall
                 * immediately polls GetCurrentImsCalls (cmd:3021) and clears CallManager dialingHandle. */
                ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
                g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_IMS_HANGUP:
    case DIJUN_RIL_OP_IMS_REJECT:
        if (ims_is_enabled() && base.hril_error == 0) {
            int prev_cnt = g_ims_call_count[slot];
            if (prev_cnt <= 1) {
                g_ims_call_count[slot] = 0;
                notify_audio_call_state(slot, 0, 1);
            } else {
                g_ims_call_count[slot] = prev_cnt - 1;
            }
        }
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t err = ims_is_enabled() ? base.hril_error : HRIL_ERR_RADIO_NOT_AVAILABLE;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            if (err == HRIL_ERR_SUCCESS) {
                ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
                g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_IMS_HOLD_SWITCH:
    case DIJUN_RIL_OP_IMS_SEND_DTMF:
    case DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH:
    case DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t err = base.hril_error;
            if (!ims_is_enabled()) {
                err = HRIL_ERR_RADIO_NOT_AVAILABLE;
            } else if ((hdr->opcode == DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH ||
                        hdr->opcode == DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY) &&
                       err == HRIL_ERR_INVALID_PARAMETER) {
                err = HRIL_ERR_SUCCESS;
            }
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_SET_IMS_SMS_CONFIG:
        if (ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t err = (base.hril_error == HRIL_ERR_INVALID_PARAMETER) ? HRIL_ERR_SUCCESS : base.hril_error;
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            if (err == HRIL_ERR_SUCCESS) {
                trigger_ims_reg_resync(slot, 1);
            }
        } else if (!is_evt) {
            fail_report_ims(req_ptr, HRIL_ERR_RADIO_NOT_AVAILABLE);
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_SMS_CONFIG:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t raw_cfg = ims_is_enabled() ? __atomic_load_n(&g_ims_sms_cfg[slot], __ATOMIC_ACQUIRE) : 0;
            int32_t err = ims_is_enabled() ? base.hril_error : HRIL_ERR_RADIO_NOT_AVAILABLE;
            if (ims_is_enabled() && len >= sizeof(struct dijun_ril_scalar_msg) && err == 0) {
                struct dijun_ril_scalar_msg m;
                memcpy(&m, buf, sizeof(m));
                if (m.value0 == 0 || m.value0 == 1) {
                    raw_cfg = m.value0;
                    __atomic_store_n(&g_ims_sms_cfg[slot], raw_cfg, __ATOMIC_RELEASE);
                } else {
                    /* Bridge returned tri-state -1 (unconfigured): sync -1 locally so
                     * bridge/SIM resets clear any stale opt-out, and report effective 1. */
                    raw_cfg = -1;
                    __atomic_store_n(&g_ims_sms_cfg[slot], -1, __ATOMIC_RELEASE);
                }
            } else if (ims_is_enabled() && err == HRIL_ERR_INVALID_PARAMETER) {
                err = HRIL_ERR_SUCCESS;
                raw_cfg = __atomic_load_n(&g_ims_sms_cfg[slot], __ATOMIC_ACQUIRE);
            }
            int32_t cfg = (ims_is_enabled() && raw_cfg != 0) ? 1 : 0;
            /* .115 libhril_ext.z.so:0x3c8f0 rejects NULL/len!=4 BEFORE reportInfo.error,
             * which leaves ImsSmsHandler::ImsGetSmsConfigResponse with nullptr RadioResponseInfo.
             * Always deliver valid 4-byte int32_t payload (0 or 1) alongside real err. */
            ReportInfo ri = make_resp_info(req_ptr, err);
            g_report_ext.OnImsReport(slot, &ri, (const uint8_t *)&cfg, sizeof(cfg));
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_CALL_LIST:
        if (len >= sizeof(struct dijun_ril_call_list_msg)) {
            struct dijun_ril_call_list_msg m;
            memcpy(&m, buf, sizeof(m));
            emit_ims_call_list(slot, req_ptr, 0, base.hril_error, &m);
        } else {
            emit_ims_call_list(slot, req_ptr, 0, base.hril_error, NULL);
        }
        break;

    case DIJUN_RIL_EVT_IMS_REG_CHANGED:
        if (ims_is_enabled() && len >= sizeof(struct dijun_ril_ims_reg_msg)) {
            struct dijun_ril_ims_reg_msg m;
            memcpy(&m, buf, sizeof(m));
            pthread_mutex_lock(&g_lock);
            g_ims_sms_cap_denied[slot] =
                (m.is_registered && ((m.error_code & DIJUN_RIL_IMS_REG_FLAG_NO_SMS_CAP) != 0)) ? 1 : 0;
            pthread_mutex_unlock(&g_lock);
            emit_ims_reg_reports(slot, m.is_registered, m.reg_tech, m.srv_status);
        }
        break;

    case DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED:
        if (ims_is_enabled()) {
            if (len >= sizeof(struct dijun_ril_call_list_msg)) {
                struct dijun_ril_call_list_msg m;
                memcpy(&m, buf, sizeof(m));
                emit_ims_call_list(slot, NULL, 1, HRIL_ERR_SUCCESS, &m);
            } else if (g_has_report_ext && g_report_ext.OnImsReport) {
                ReportInfo ri = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
                g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            }
        }
        break;

    case DIJUN_RIL_OP_GET_CELL_INFO:
    case DIJUN_RIL_EVT_CELL_INFO_CHANGED:
        if (len >= offsetof(struct dijun_ril_cell_info_msg, cell_time_ns)) {
            struct dijun_ril_cell_info_msg m;
            memset(&m, 0, sizeof(m));
            memcpy(&m, buf, len < sizeof(m) ? len : sizeof(m));
            pthread_mutex_lock(&g_lock);
            memset(&g_cell_cache[slot], 0, sizeof(g_cell_cache[slot]));
            if (m.valid && base.hril_error == 0) {
                /* .115 libtel_core_service.z.so disassembly contract:
                 *   ProcessCurrentCellNr  (0x8d488: neg w8,w8; 0x8d48c: neg w9,w9; 0x8d4e4: cmn w8,#1)
                 *   ProcessCurrentCellLte (0x8c814: neg w8,w8; 0x8c864: cmn w8,#1)
                 * Both negate HRilCurrentCellInfoVendor rsrp (and nr.sinr) in-place and require
                 * post-negation rsrp < -1! Therefore rsrp on vendor wire to libhril MUST be positive
                 * attenuation magnitude [44..140] (e.g., +98 -> negated to -98 dBm). */
                int32_t pos_rsrp = (m.rsrp < 0) ? -m.rsrp : m.rsrp;
                if (pos_rsrp < 44) pos_rsrp = (m.rsrp == 0) ? 88 : 44;
                if (pos_rsrp > 140) pos_rsrp = 140;

                g_cell_cache[slot].valid = 1;
                g_cell_cache[slot].cell_time_ns = (m.cell_time_ns > 0) ? m.cell_time_ns : monotonic_ns_vendor();
                g_cell_cache[slot].cell.ratType = m.rat_type;
                g_cell_cache[slot].cell.mcc = m.mcc;
                g_cell_cache[slot].cell.mnc = m.mnc;
                if (m.rat_type == 6) {
                    int32_t neg_sinr_for_core = -m.rsrq_or_sinr;
                    if (neg_sinr_for_core == 0) neg_sinr_for_core = -12;
                    g_cell_cache[slot].cell.cellInfo.nr.nrArfcn = m.arfcn;
                    g_cell_cache[slot].cell.cellInfo.nr.pci = m.pci;
                    g_cell_cache[slot].cell.cellInfo.nr.tac = m.tac;
                    g_cell_cache[slot].cell.cellInfo.nr.nci = m.cell_id;
                    g_cell_cache[slot].cell.cellInfo.nr.rsrp = pos_rsrp;
                    g_cell_cache[slot].cell.cellInfo.nr.sinr = neg_sinr_for_core;
                } else {
                    int32_t pos_rsrq = (m.rsrq_or_sinr < 0) ? -m.rsrq_or_sinr : m.rsrq_or_sinr;
                    if (pos_rsrq < 3 || pos_rsrq > 35) pos_rsrq = 10;
                    int32_t pos_rssi = (m.rssi < 0) ? -m.rssi : (m.rssi > 0 ? m.rssi : (pos_rsrp > 12 ? pos_rsrp - 12 : 75));
                    g_cell_cache[slot].cell.cellInfo.lte.arfcn = m.arfcn;
                    g_cell_cache[slot].cell.cellInfo.lte.cellId = (int32_t)(m.cell_id & 0x7FFFFFFFLL);
                    g_cell_cache[slot].cell.cellInfo.lte.pci = m.pci;
                    g_cell_cache[slot].cell.cellInfo.lte.tac = m.tac;
                    g_cell_cache[slot].cell.cellInfo.lte.rsrp = pos_rsrp;
                    g_cell_cache[slot].cell.cellInfo.lte.rsrq = pos_rsrq;
                    g_cell_cache[slot].cell.cellInfo.lte.rssi = pos_rssi;
                }
            }
            pthread_mutex_unlock(&g_lock);
            emit_cell_list_report(slot, req_ptr, is_evt, base.hril_error);
        } else if (!is_evt) {
            emit_cell_list_report(slot, req_ptr, 0, base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE);
        }
        break;

    case DIJUN_RIL_OP_GET_PHY_CHNL_CFG:
    case DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED:
        if (len >= sizeof(struct dijun_ril_phy_chnl_list_msg)) {
            struct dijun_ril_phy_chnl_list_msg m;
            memcpy(&m, buf, sizeof(m));
            if (m.count < 0) m.count = 0;
            if (m.count > DIJUN_RIL_MAX_PHY_CHNL_ITEMS) m.count = DIJUN_RIL_MAX_PHY_CHNL_ITEMS;
            pthread_mutex_lock(&g_lock);
            if (base.hril_error == 0) {
                g_phy_chnl_cache[slot] = m;
            } else if (is_evt) {
                memset(&g_phy_chnl_cache[slot], 0, sizeof(g_phy_chnl_cache[slot]));
            }
            pthread_mutex_unlock(&g_lock);
            nr_ca_on_phy_chnl_update(slot, &m, base.hril_error, is_evt);
            emit_phy_chnl_list_report(slot, req_ptr, is_evt, base.hril_error);
        } else if (!is_evt) {
            emit_phy_chnl_list_report(slot, req_ptr, 0, base.hril_error ? base.hril_error : HRIL_ERR_INVALID_RESPONSE);
        }
        break;

    case DIJUN_RIL_OP_SET_NOTIFICATION_FILTER:
        if (!is_evt && g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_SEND_DTMF:
        if (g_report.OnCallReport) {
            g_report.OnCallReport(slot, make_resp_info(req_ptr, base.hril_error), NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE:
        {
            int32_t cause = 16;
            char vcause[96];
            vcause[0] = '\0';
            if (len >= sizeof(struct dijun_ril_fail_cause_resp)) {
                struct dijun_ril_fail_cause_resp m;
                memcpy(&m, buf, sizeof(m));
                m.vendor_cause[sizeof(m.vendor_cause) - 1] = '\0';
                cause = m.fail_cause;
                copy_cstr(vcause, sizeof(vcause), m.vendor_cause);
            } else if (len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg m;
                memcpy(&m, buf, sizeof(m));
                cause = m.value0;
            }
            pthread_mutex_lock(&g_lock);
            g_cs_call_fail_cause[slot] = cause;
            pthread_mutex_unlock(&g_lock);
            if (g_report.OnCallReport) {
                g_report.OnCallReport(slot, make_resp_info(req_ptr, base.hril_error),
                                      (const uint8_t *)&cause, sizeof(cause));
            }
            (void)vcause;
        }
        break;

    case DIJUN_RIL_OP_IMS_SET_MUTE:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(req_ptr, ims_is_enabled() ? base.hril_error : HRIL_ERR_RADIO_NOT_AVAILABLE);
            g_report_ext.OnImsReport(slot, &ri, NULL, 0);
        }
        break;

    case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t cause = 16;
            char vcause[96];
            vcause[0] = '\0';
            if (len >= sizeof(struct dijun_ril_fail_cause_resp)) {
                struct dijun_ril_fail_cause_resp m;
                memcpy(&m, buf, sizeof(m));
                m.vendor_cause[sizeof(m.vendor_cause) - 1] = '\0';
                cause = m.fail_cause;
                copy_cstr(vcause, sizeof(vcause), m.vendor_cause);
            }
            pthread_mutex_lock(&g_lock);
            g_ims_call_fail_cause[slot] = cause;
            copy_cstr(g_ims_vendor_cause[slot], sizeof(g_ims_vendor_cause[slot]), vcause);
            pthread_mutex_unlock(&g_lock);
            HRilImsFailCauseInfo fc;
            fc.failCause = cause;
            fc.pad0 = 0;
            fc.vendorCause = vcause;
            ReportInfo ri = make_resp_info(req_ptr, base.hril_error);
            g_report_ext.OnImsReport(slot, &ri, (const uint8_t *)&fc, sizeof(fc));
        }
        break;

    case DIJUN_RIL_OP_IMS_GET_IMPU:
    case DIJUN_RIL_OP_IMS_GET_IMPI:
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            char ident[128];
            ident[0] = '\0';
            int32_t eff_err = ims_is_enabled() ? base.hril_error : HRIL_ERR_RADIO_NOT_AVAILABLE;
            if (eff_err == HRIL_ERR_SUCCESS && len >= sizeof(struct dijun_ril_string_msg)) {
                struct dijun_ril_string_msg m;
                memcpy(&m, buf, sizeof(m));
                m.text[sizeof(m.text) - 1] = '\0';
                copy_cstr(ident, sizeof(ident), m.text);
            }
            if (eff_err == HRIL_ERR_SUCCESS && ident[0] != '\0') {
                ReportInfo ri = make_resp_info(req_ptr, HRIL_ERR_SUCCESS);
                /* Match stock libbalong-ril.z.so (add x3, x0, #1): include trailing NUL in responseLen */
                g_report_ext.OnImsReport(slot, &ri, (const uint8_t *)ident, strlen(ident) + 1u);
            } else {
                int32_t fail_err = (eff_err != HRIL_ERR_SUCCESS) ? eff_err : HRIL_ERR_RADIO_NOT_AVAILABLE;
                ReportInfo ri = make_resp_info(req_ptr, fail_err);
                g_report_ext.OnImsReport(slot, &ri, NULL, 0);
            }
            memset(ident, 0, sizeof(ident));
        }
        break;

    case DIJUN_RIL_EVT_IMS_RINGBACK_TONE:
        if (ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            int32_t tone = 0;
            if (len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg m;
                memcpy(&m, buf, sizeof(m));
                tone = m.value0;
            }
            ReportInfo ri_rbt = make_noti_info(HNOTI_IMS_RINGBACK_TONE_IND, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(slot, &ri_rbt, (const uint8_t *)&tone, sizeof(tone));
        }
        break;

    case DIJUN_RIL_EVT_IMS_RING:
        if (ims_is_enabled()) {
            notify_audio_call_state(slot, 1, 1);
            if (g_has_report_ext && g_report_ext.OnImsReport) {
                ReportInfo ri_ring = make_noti_info(HNOTI_IMS_CALL_RING_IND, HRIL_ERR_SUCCESS);
                g_report_ext.OnImsReport(slot, &ri_ring, NULL, 0);
                ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
                g_report_ext.OnImsReport(slot, &ri_cs, NULL, 0);
            }
        }
        break;

    default:
        break;
    }
}

/* Unlocked timed connect with refcounted socket handle + cancel generation (P1-16). */
static int ril_acquire_connected_sock(struct ril_sock_handle **out_h, uint64_t *out_cancel_gen)
{
    if (!out_h) {
        return -EINVAL;
    }
    *out_h = NULL;

    char path_buf[sizeof(((struct sockaddr_un *)0)->sun_path)];
    memset(path_buf, 0, sizeof(path_buf));
    int timeout_ms = 2000;
    struct ril_cancel_ctx *cctx = NULL;
    uint64_t my_cancel_gen = 0;

    pthread_mutex_lock(&g_lock);
    if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&g_lock);
        return -EPIPE;
    }
    struct ril_sock_handle *existing = ril_sock_acquire_locked();
    if (existing) {
        my_cancel_gen = g_cancel_gen;
        pthread_mutex_unlock(&g_lock);
        *out_h = existing;
        if (out_cancel_gen) {
            *out_cancel_gen = my_cancel_gen;
        }
        return 0;
    }
    const char *sock_path = getenv("DIJUN_RIL_SOCKET");
    if (!sock_path || !sock_path[0]) {
        sock_path = DIJUN_RIL_SOCKET_PATH;
    }
    if (strlen(sock_path) >= sizeof(path_buf)) {
        pthread_mutex_unlock(&g_lock);
        return -ENAMETOOLONG;
    }
    copy_cstr(path_buf, sizeof(path_buf), sock_path);
    timeout_ms = g_connect_timeout_ms;
    cctx = ril_cancel_acquire_locked();
    my_cancel_gen = cctx ? cctx->gen : g_cancel_gen;
    g_active_io_ops++;
    pthread_mutex_unlock(&g_lock);

    int fd = -1;
    int rc = dijun_sc_connect_timed(path_buf, timeout_ms, cctx ? cctx->rfd : -1, &fd);

    pthread_mutex_lock(&g_lock);
    g_active_io_ops--;
    if (g_active_io_ops == 0) {
        pthread_cond_broadcast(&g_io_ops_cv);
    }
    if (rc != 0) {
        pthread_mutex_unlock(&g_lock);
        ril_cancel_release(cctx);
        return rc;
    }
    if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE) || g_cancel_gen != my_cancel_gen) {
        int err = __atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE) ? -EPIPE : -ECANCELED;
        pthread_mutex_unlock(&g_lock);
        close(fd);
        ril_cancel_release(cctx);
        return err;
    }
    existing = ril_sock_acquire_locked();
    if (existing) {
        pthread_mutex_unlock(&g_lock);
        close(fd);
        ril_cancel_release(cctx);
        *out_h = existing;
        if (out_cancel_gen) {
            *out_cancel_gen = my_cancel_gen;
        }
        return 0;
    }
    struct ril_sock_handle *nh = (struct ril_sock_handle *)calloc(1, sizeof(*nh));
    if (!nh) {
        pthread_mutex_unlock(&g_lock);
        close(fd);
        ril_cancel_release(cctx);
        return -ENOMEM;
    }
    nh->fd = fd;
    nh->conn_gen = ++g_conn_gen;
    /* Refcount 2: one held by g_sock_cur, one returned to caller */
    __atomic_store_n(&nh->refcnt, 2, __ATOMIC_RELEASE);
    g_sock_cur = nh;
    g_last_noti_radio_valid[0] = 0;
    g_last_noti_radio_valid[1] = 0;
    g_last_noti_radio_state[0] = -1;
    g_last_noti_radio_state[1] = -1;
    pthread_mutex_unlock(&g_lock);

    ril_cancel_release(cctx);
    *out_h = nh;
    if (out_cancel_gen) {
        *out_cancel_gen = my_cancel_gen;
    }
    return 0;
}

static void *ril_rx_loop(void *arg)
{
    (void)arg;
    uint8_t payload[8192];
    while (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
        struct ril_sock_handle *sh = NULL;
        int crc = ril_acquire_connected_sock(&sh, NULL);
        if (crc < 0 || !sh) {
            nr_ca_tick_hysteresis();
            fail_pending_ims_sms_cfg_reqs_at(monotonic_ms_vendor(), 0);
            if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                break;
            }
            struct ril_cancel_ctx *wc = NULL;
            pthread_mutex_lock(&g_lock);
            if (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                wc = ril_cancel_acquire_locked();
            }
            pthread_mutex_unlock(&g_lock);
            if (wc && wc->rfd >= 0) {
                struct pollfd wpfd;
                wpfd.fd = wc->rfd;
                wpfd.events = POLLIN;
                wpfd.revents = 0;
                (void)poll(&wpfd, 1, 20);
            } else if (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                usleep(20000);
            }
            ril_cancel_release(wc);
            continue;
        }

        struct ril_cancel_ctx *cctx = NULL;
        pthread_mutex_lock(&g_lock);
        if (!__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
            cctx = ril_cancel_acquire_locked();
        }
        pthread_mutex_unlock(&g_lock);

        struct pollfd pfds[2];
        nfds_t nf = 1u;
        pfds[0].fd = sh->fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (cctx && cctx->rfd >= 0) {
            pfds[1].fd = cctx->rfd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nf = 2u;
        }
        int pr = poll(pfds, nf, 50);
        ril_cancel_release(cctx);

        if (pr <= 0) {
            ril_sock_release(sh);
            nr_ca_tick_hysteresis();
            fail_pending_ims_sms_cfg_reqs_at(monotonic_ms_vendor(), 0);
            continue;
        }
        if (nf == 2u && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ril_sock_release(sh);
            continue;
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            pthread_mutex_lock(&g_lock);
            struct ril_sock_handle *old_sh = ril_sock_invalidate_locked(sh);
            pthread_mutex_unlock(&g_lock);
            ril_sock_release(old_sh);
            ril_sock_release(sh);
            fail_pending_ims_sms_cfg_reqs_at(monotonic_ms_vendor(), 1);
            continue;
        }
        if (pfds[0].revents & POLLIN) {
            struct dijun_sc_hdr40 hdr;
            int fds[DIJUN_SC_MAX_FDS];
            int rc = dijun_sc_recv(sh->fd, &hdr, payload, sizeof(payload), fds, NULL);
            if (rc == 0) {
                dijun_close_fds(fds, hdr.fd_count);
                ril_sock_release(sh);
                if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE)) {
                    break;
                }
                dispatch_wire_message(&hdr, payload, hdr.payload_len);
                continue;
            }
            if (rc == -ECONNRESET || rc == -EPIPE || rc == -EBADF) {
                pthread_mutex_lock(&g_lock);
                struct ril_sock_handle *old_sh = ril_sock_invalidate_locked(sh);
                pthread_mutex_unlock(&g_lock);
                ril_sock_release(old_sh);
                ril_sock_release(sh);
                fail_pending_ims_sms_cfg_reqs_at(monotonic_ms_vendor(), 1);
                continue;
            }
        }
        ril_sock_release(sh);
    }
    return NULL;
}

static int send_ril_req_seq_aux(const ReqDataInfo *req, uint16_t opcode, const void *payload,
                                uint32_t payload_len, uint32_t *seq_out, int32_t aux0)
{
    struct ril_sock_handle *sh = NULL;
    uint64_t conn_cancel_gen = 0;
    int rc = ril_acquire_connected_sock(&sh, &conn_cancel_gen);
    if (rc < 0 || !sh) {
        return rc < 0 ? rc : -ENOTCONN;
    }

    struct pending_req_slot evicted;
    memset(&evicted, 0, sizeof(evicted));
    struct ril_cancel_ctx *cctx = NULL;
    int send_timeout_ms = 2000;
    uint32_t seq = 0;

    pthread_mutex_lock(&g_lock);
    if (__atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE) || g_cancel_gen != conn_cancel_gen) {
        int err = __atomic_load_n(&g_stop_flag, __ATOMIC_ACQUIRE) ? -EPIPE : -ECANCELED;
        pthread_mutex_unlock(&g_lock);
        ril_sock_release(sh);
        return err;
    }
    seq = __atomic_fetch_add(&g_seq_gen, 1u, __ATOMIC_RELAXED);
    if (seq == 0) {
        seq = __atomic_fetch_add(&g_seq_gen, 1u, __ATOMIC_RELAXED);
    }
    if (seq_out) {
        *seq_out = seq;
    }
    if (req) {
        save_pending_req_seq_aux_locked(req, opcode, seq, aux0, &evicted);
    }
    send_timeout_ms = g_send_timeout_ms;
    cctx = ril_cancel_acquire_locked();
    g_active_io_ops++;
    pthread_mutex_unlock(&g_lock);

    if (evicted.in_use) {
        fail_pending_ims_sms_cfg_entry_unlocked(&evicted, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }

    struct dijun_sc_hdr40 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.subsys = DIJUN_SC_SUBSYS_RIL;
    hdr.opcode = opcode;
    hdr.flags = DIJUN_SC_FLAG_REQ;
    hdr.seq_id = seq;
    hdr.payload_len = payload_len;
    rc = dijun_sc_send_timed(sh->fd, &hdr, payload, NULL, 0,
                             send_timeout_ms, cctx ? cctx->rfd : -1);

    struct ril_sock_handle *old_sh = NULL;
    pthread_mutex_lock(&g_lock);
    g_active_io_ops--;
    if (g_active_io_ops == 0) {
        pthread_cond_broadcast(&g_io_ops_cv);
    }
    if (rc < 0) {
        if (req) {
            drop_pending_seq_locked(seq);
        }
        old_sh = ril_sock_invalidate_locked(sh);
    }
    pthread_mutex_unlock(&g_lock);

    ril_sock_release(old_sh);
    ril_cancel_release(cctx);
    ril_sock_release(sh);
    return rc;
}

static int send_ril_req_seq(const ReqDataInfo *req, uint16_t opcode, const void *payload, uint32_t payload_len, uint32_t *seq_out)
{
    return send_ril_req_seq_aux(req, opcode, payload, payload_len, seq_out, 0);
}

static int send_ril_req_aux(const ReqDataInfo *req, uint16_t opcode, const void *payload, uint32_t payload_len, int32_t aux0)
{
    return send_ril_req_seq_aux(req, opcode, payload, payload_len, NULL, aux0);
}

static int send_ril_req(const ReqDataInfo *req, uint16_t opcode, const void *payload, uint32_t payload_len)
{
    return send_ril_req_seq_aux(req, opcode, payload, payload_len, NULL, 0);
}

typedef void (*HRilReportCbFn)(int32_t slotId, struct ReportInfo reportInfo, const uint8_t *response, size_t responseLen);
static void ok_empty_report_base(HRilReportCbFn cb, const ReqDataInfo *req);

static void fail_report_common(HRilReportCbFn cb, const ReqDataInfo *req, int32_t err)
{
    if (!req || !cb || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    /* Never clamp out-of-range/vSIM slots (e.g. slotId=2) onto slot 0 */
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    cb(raw_slot, make_resp_info(orig, err), NULL, 0);
}

static void fail_report_modem(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnModemReport, req, err);
}

static void fail_report_sim(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnSimReport, req, err);
}

static void fail_report_network(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnNetworkReport, req, err);
}

static void fail_report_data(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnDataReport, req, err);
}

static void fail_report_call(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnCallReport, req, err);
}

static void fail_report_sms(const ReqDataInfo *req, int32_t err)
{
    fail_report_common(g_report.OnSmsReport, req, err);
}

/* Typed error reporters for .115 libhril.z.so / libhril_ext.z.so callbacks that validate
 * response != NULL && responseLen == expected BEFORE checking reportInfo.error.
 * Every helper faithfully preserves `err` in ReportInfo (never faking success). */
static void fail_report_modem_str(const ReqDataInfo *req, int32_t err, const char *cached)
{
    if (!req || !g_report.OnModemReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    const char *s = (cached && cached[0]) ? cached : "-";
    g_report.OnModemReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)s, strlen(s));
}

static void fail_report_sim_status(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_iccid[1] = "";
    HRilCardState cs;
    memset(&cs, 0, sizeof(cs));
    cs.index = raw_slot;
    cs.simType = 0;
    cs.simState = HRIL_SIM_NOT_INSERTED;
    cs.iccid = empty_iccid;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&cs, sizeof(cs));
}

static void fail_report_signal(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilRssi rssi;
    memset(&rssi, 0, sizeof(rssi));
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&rssi, sizeof(rssi));
}

static void fail_report_reg_status(const ReqDataInfo *req, int32_t err, int is_ps)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilRegStatusInfo reg;
    memset(&reg, 0, sizeof(reg));
    reg.regType = is_ps ? 2 : 1;
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&reg, sizeof(reg));
}

static void fail_report_operator_info(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_s[1] = "";
    char *ptrs[3] = {empty_s, empty_s, empty_s};
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)ptrs, sizeof(ptrs));
}

static void fail_report_network_int32(const ReqDataInfo *req, int32_t err, int32_t val)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&val, sizeof(val));
}

static void fail_report_nr_ssb_id(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err),
                             (const uint8_t *)&g_empty_ssb_sentinel, sizeof(g_empty_ssb_sentinel));
}

static void fail_report_modem_int32(const ReqDataInfo *req, int32_t err, int32_t val)
{
    if (!req || !g_report.OnModemReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnModemReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&val, sizeof(val));
}

static void fail_report_voice_radio_tech(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnModemReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilVoiceRadioInfo vri;
    fill_voice_radio_info(&vri, HRIL_TECH_UNKNOWN);
    g_report.OnModemReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&vri, sizeof(vri));
}

static void fail_report_sim_int32(const ReqDataInfo *req, int32_t err, int32_t val)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&val, sizeof(val));
}

static void fail_report_sim_empty_str(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)"", 0);
}

static void fail_report_sim_io(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_io[1] = "";
    HRilSimIOResponse io_resp;
    memset(&io_resp, 0, sizeof(io_resp));
    io_resp.response = empty_io;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&io_resp, sizeof(io_resp));
}

static void fail_report_sim_open_ch(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_resp[1] = "";
    HRilOpenLogicalChannelResponse och;
    memset(&och, 0, sizeof(och));
    och.response = empty_resp;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&och, sizeof(och));
}

static void fail_report_sim_void(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err), NULL, 0);
}

static void fail_report_sim_lock_status(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    struct {
        int32_t result;
        int32_t remain;
    } lock_resp;
    lock_resp.result = (err == HRIL_ERR_SUCCESS) ? 0 : -1;
    lock_resp.remain = -1;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&lock_resp, sizeof(lock_resp));
}

static void fail_report_cell_list(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilCellListVendor empty_list;
    memset(&empty_list, 0, sizeof(empty_list));
    empty_list.itemNum = 0;
    empty_list.pad0 = 0;
    empty_list.cellPtr = g_empty_cell_sentinel;
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err),
                             (const uint8_t *)&empty_list, sizeof(empty_list));
}

static void fail_report_radio_protocol(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSimReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilRadioProtocol rp;
    memset(&rp, 0, sizeof(rp));
    rp.modemId = raw_slot;
    g_report.OnSimReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&rp, sizeof(rp));
}

static void fail_report_phy_chnl_cfg(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnNetworkReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilChannelConfigInfoList empty_lst;
    memset(&empty_lst, 0, sizeof(empty_lst));
    g_report.OnNetworkReport(raw_slot, make_resp_info(orig, err),
                             (const uint8_t *)&empty_lst, sizeof(empty_lst));
}

static void fail_report_call_int32(const ReqDataInfo *req, int32_t err, int32_t val)
{
    if (!req || !g_report.OnCallReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnCallReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&val, sizeof(val));
}

static void fail_report_sms_send_resp(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSmsReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_pdu[1] = "";
    HRilSmsResponse sr;
    memset(&sr, 0, sizeof(sr));
    sr.pdu = empty_pdu;
    sr.errCode = err;
    g_report.OnSmsReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&sr, sizeof(sr));
}

static void fail_report_smsc_addr(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSmsReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_addr[1] = "";
    HRilServiceCenterAddress sc;
    memset(&sc, 0, sizeof(sc));
    sc.tosca = 145;
    sc.address = empty_addr;
    g_report.OnSmsReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&sc, sizeof(sc));
}

static void fail_report_cb_config(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSmsReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilCBConfigInfo empty_cb;
    memset(&empty_cb, 0, sizeof(empty_cb));
    g_report.OnSmsReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&empty_cb, sizeof(empty_cb));
}

static void fail_report_cdma_cb_config(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnSmsReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    HRilCdmaCBConfigInfo empty_cdma;
    memset(&empty_cdma, 0, sizeof(empty_cdma));
    g_report.OnSmsReport(raw_slot, make_resp_info(orig, err),
                         (const uint8_t *)&empty_cdma, sizeof(empty_cdma));
}

static void fail_report_pdp_activate(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnDataReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    char empty_s[1] = "";
    HRilDataCallResponse dcr;
    memset(&dcr, 0, sizeof(dcr));
    dcr.reason = err;
    dcr.retryTime = -1;
    dcr.cid = -1;
    dcr.active = 0;
    dcr.type = empty_s;
    dcr.netPortName = empty_s;
    dcr.address = empty_s;
    dcr.dns = empty_s;
    dcr.dnsSec = empty_s;
    dcr.gateway = empty_s;
    dcr.pCscfPrimAddr = empty_s;
    dcr.pCscfSecAddr = empty_s;
    g_report.OnDataReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&dcr, sizeof(dcr));
}

static void fail_report_pdp_list(const ReqDataInfo *req, int32_t err)
{
    if (!req || !g_report.OnDataReport || !g_has_report) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    g_report.OnDataReport(raw_slot, make_resp_info(orig, err), (const uint8_t *)&g_empty_pdp_sentinel, 0);
}

static void fail_report_ims_int32(const ReqDataInfo *req, int32_t err, int32_t val)
{
    if (!req || !g_report_ext.OnImsReport || !g_has_report_ext) return;
    int32_t raw_slot = req->slotId;
    if (raw_slot < 0 || raw_slot >= 8) return;
    ReqDataInfo *orig = valid_slot(raw_slot)
                        ? take_pending_req(raw_slot, req->serial, (ReqDataInfo *)req)
                        : (ReqDataInfo *)req;
    ReportInfo ri = make_resp_info(orig, err);
    g_report_ext.OnImsReport(raw_slot, &ri, (const uint8_t *)&val, sizeof(val));
}

static struct dijun_ril_req_base fill_req_base(const ReqDataInfo *req, int32_t arg0)
{
    struct dijun_ril_req_base b;
    memset(&b, 0, sizeof(b));
    if (req) {
        b.slot_id = clamp_slot(req->slotId);
        b.ril_serial = req->serial;
        b.ril_request = req->request;
    }
    b.arg0 = arg0;
    return b;
}

/* ============================================================================
 * HRil*Ops Implementations (Sidecar + Stage M1 Direct AT Probe)
 * ============================================================================ */

static void VendorSetRadioState(const ReqDataInfo *req, int32_t fun, int32_t rst)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (fun == 0) {
        pthread_mutex_lock(&g_lock);
        memset(&g_cell_cache[s], 0, sizeof(g_cell_cache[s]));
        memset(&g_phy_chnl_cache[s], 0, sizeof(g_phy_chnl_cache[s]));
        pthread_mutex_unlock(&g_lock);
        nr_ca_on_radio_state(s, 0);
    }
    if (g_at_mode) {
        char cmd[32], resp[256];
        snprintf(cmd, sizeof(cmd), "AT+CFUN=%d", fun ? 1 : 0);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        if (rc == 0) {
            g_at_radio_state[s] = fun ? 1 : 0;
        }
        if (g_report.OnModemReport) {
            g_report.OnModemReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL,
                0);
        }
        return;
    }
    struct dijun_ril_set_radio_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, fun);
    m.fun = fun;
    m.rst = rst;
    if (send_ril_req(req, DIJUN_RIL_OP_SET_RADIO_STATE, &m, sizeof(m)) < 0) {
        fail_report_modem(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetRadioState(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], line[64];
        int rc = at_transact(s, "AT+CFUN?", resp, sizeof(resp));
        int32_t state = (rc == 0) ? g_at_radio_state[s] : 0;
        if (rc == 0) {
            extract_first_token_line(resp, "+CFUN", line, sizeof(line));
            if (isdigit((unsigned char)line[0])) {
                state = atoi(line);
                g_at_radio_state[s] = state;
            }
        }
        if (g_report.OnModemReport) {
            g_report.OnModemReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE),
                (const uint8_t *)&state,
                sizeof(state));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_RADIO_STATE, &m, sizeof(m)) < 0) {
        fail_report_modem_int32(req, HRIL_ERR_RADIO_NOT_AVAILABLE, 0);
    }
}

static void VendorGetImei(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem_str(req, HRIL_ERR_INVALID_PARAMETER, NULL);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], imei[64];
        imei[0] = '\0';
        int rc = at_transact(s, "AT+CGSN", resp, sizeof(resp));
        extract_first_token_line(resp, "+CGSN", imei, sizeof(imei));
        if (!imei[0]) {
            extract_first_token_line(resp, NULL, imei, sizeof(imei));
        }
        if (rc == 0 && imei[0]) {
            if (g_report.OnModemReport) {
                g_report.OnModemReport(
                    s,
                    make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                    (const uint8_t *)imei,
                    strlen(imei));
            }
        } else {
            fail_report_modem_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE, NULL);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_IMEI, &m, sizeof(m)) < 0) {
        char cached[32];
        pthread_mutex_lock(&g_lock);
        copy_cstr(cached, sizeof(cached), g_cached_imei[s]);
        pthread_mutex_unlock(&g_lock);
        fail_report_modem_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE, cached);
    }
}

static void VendorGetImeiSv(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem_str(req, HRIL_ERR_INVALID_PARAMETER, NULL);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        const char *sv = "01";
        if (g_report.OnModemReport) {
            g_report.OnModemReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), (const uint8_t *)sv, 2);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_IMEISV, &m, sizeof(m)) < 0) {
        fail_report_modem_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE, NULL);
    }
}

static void VendorGetMeid(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], meid[32];
        meid[0] = '\0';
        int rc = at_transact(s, "AT+MEID", resp, sizeof(resp));
        if (rc == 0) {
            extract_first_token_line(resp, "+MEID", meid, sizeof(meid));
            if (!meid[0]) {
                extract_first_token_line(resp, NULL, meid, sizeof(meid));
            }
        }
        if (!meid[0]) {
            /* 5G NR/LTE-only modem without CDMA: return non-empty 14-hex MEID so
             * libhril.z.so:0x71318 does not rewrite len==0 into error 301. */
            copy_cstr(meid, sizeof(meid), "00000000000000");
        }
        if (g_report.OnModemReport) {
            g_report.OnModemReport(
                s,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                (const uint8_t *)meid,
                strlen(meid));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_MEID, &m, sizeof(m)) < 0) {
        /* Fallback cleanly using cached IMEI prefix or 14-zero MEID rather than failing 301/302 */
        char fallback_meid[32];
        fallback_meid[0] = '\0';
        pthread_mutex_lock(&g_lock);
        if (strlen(g_cached_imei[s]) >= 14) {
            memcpy(fallback_meid, g_cached_imei[s], 14);
            fallback_meid[14] = '\0';
        }
        pthread_mutex_unlock(&g_lock);
        if (!fallback_meid[0]) {
            copy_cstr(fallback_meid, sizeof(fallback_meid), "00000000000000");
        }
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnModemReport) {
            g_report.OnModemReport(
                s,
                make_resp_info(orig, HRIL_ERR_SUCCESS),
                (const uint8_t *)fallback_meid,
                strlen(fallback_meid));
        }
    }
}

static void VendorGetBasebandVersion(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem_str(req, HRIL_ERR_INVALID_PARAMETER, NULL);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], ver[128];
        ver[0] = '\0';
        int rc = at_transact(s, "AT+CGMR", resp, sizeof(resp));
        extract_first_token_line(resp, "+CGMR", ver, sizeof(ver));
        if (!ver[0]) {
            extract_first_token_line(resp, NULL, ver, sizeof(ver));
        }
        if (rc != 0 || !ver[0]) {
            rc = at_transact(s, "ATI", resp, sizeof(resp));
            extract_first_token_line(resp, NULL, ver, sizeof(ver));
        }
        if (rc == 0 && ver[0]) {
            if (g_report.OnModemReport) {
                g_report.OnModemReport(
                    s,
                    make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                    (const uint8_t *)ver,
                    strlen(ver));
            }
        } else {
            fail_report_modem_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE, NULL);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_BASEBAND_VERSION, &m, sizeof(m)) < 0) {
        char cached[128];
        pthread_mutex_lock(&g_lock);
        copy_cstr(cached, sizeof(cached), g_cached_baseband[s]);
        pthread_mutex_unlock(&g_lock);
        fail_report_modem_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE, cached);
    }
}

static void VendorGetVoiceRadioTech(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_voice_radio_tech(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        HRilVoiceRadioInfo vri;
        fill_voice_radio_info(&vri, HRIL_TECH_NR);
        if (g_report.OnModemReport) {
            g_report.OnModemReport(
                s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), (const uint8_t *)&vri, sizeof(vri));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_VOICE_RADIO_TECH, &m, sizeof(m)) < 0) {
        fail_report_voice_radio_tech(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorShutDown(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_modem(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[128];
        int rc = at_transact(s, "AT+CFUN=0", resp, sizeof(resp));
        if (rc == 0) {
            g_at_radio_state[s] = 0;
        }
        if (g_report.OnModemReport) {
            g_report.OnModemReport(
                s, make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE), NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_SHUTDOWN, &m, sizeof(m)) < 0) {
        fail_report_modem(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetSimStatus(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_status(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp_pin[256], resp_ccid[256], ccid[32];
        ccid[0] = '\0';
        int rc = at_transact(s, "AT+CPIN?", resp_pin, sizeof(resp_pin));
        int no_sim = at_resp_indicates_no_sim(resp_pin);

        HRilCardState cs;
        memset(&cs, 0, sizeof(cs));
        cs.index = s;
        if (rc == 0 && strstr(resp_pin, "READY")) {
            cs.simType = 2; /* USIM */
            cs.simState = HRIL_SIM_READY;
            if (at_transact(s, "AT+CCID", resp_ccid, sizeof(resp_ccid)) == 0) {
                extract_first_token_line(resp_ccid, "+CCID", ccid, sizeof(ccid));
            }
        } else if (rc == 0 && strstr(resp_pin, "SIM PIN")) {
            cs.simType = 2;
            cs.simState = HRIL_SIM_PIN;
        } else if (rc == 0 && strstr(resp_pin, "SIM PUK")) {
            cs.simType = 2;
            cs.simState = HRIL_SIM_PUK;
        } else if (no_sim) {
            cs.simType = 0;
            cs.simState = HRIL_SIM_NOT_INSERTED;
            rc = 0; /* Valid CARDSTATE_ABSENT report */
        } else {
            cs.simType = 0;
            cs.simState = HRIL_SIM_NOT_INSERTED;
        }
        cs.iccid = ccid;
        if (g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE),
                (const uint8_t *)&cs,
                sizeof(cs));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_SIM_STATUS, &m, sizeof(m)) < 0) {
        fail_report_sim_status(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void parse_crsm_response_c(const char *resp, int32_t *out_sw1, int32_t *out_sw2, char *out_hex, size_t hex_cap)
{
    if (out_sw1) *out_sw1 = 0;
    if (out_sw2) *out_sw2 = 0;
    if (out_hex && hex_cap > 0) out_hex[0] = '\0';
    if (!resp) return;
    const char *p = strstr(resp, "+CRSM:");
    if (!p) return;
    p += 6;
    while (*p == ' ') ++p;
    int sw1 = 0, sw2 = 0;
    int consumed = 0;
    if (sscanf(p, "%d,%d%n", &sw1, &sw2, &consumed) < 2) {
        return;
    }
    if (out_sw1) *out_sw1 = sw1;
    if (out_sw2) *out_sw2 = sw2;
    p += consumed;
    if (*p == ',') {
        ++p;
        while (*p == ' ' || *p == '"') ++p;
        size_t n = 0;
        while (p[n] && p[n] != '"' && p[n] != '\r' && p[n] != '\n' && p[n] != ' ') {
            ++n;
        }
        if (out_hex && hex_cap > 0) {
            if (n >= hex_cap) n = hex_cap - 1;
            memcpy(out_hex, p, n);
            out_hex[n] = '\0';
        }
    }
}

static void VendorGetSimIO(const ReqDataInfo *req, const HRilSimIO *data, size_t len)
{
    (void)len;
    if (!req) return;
    if (!valid_slot(req->slotId) || !data) {
        fail_report_sim_io(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char cmd[512], resp[1024], hex[544];
        hex[0] = '\0';
        const char *dstr = (data->data && data->data[0]) ? data->data : "";
        const char *pstr = (data->path && data->path[0]) ? data->path : "";
        if (dstr[0] && pstr[0]) {
            snprintf(cmd, sizeof(cmd), "AT+CRSM=%d,%d,%d,%d,%d,\"%s\",\"%s\"",
                     data->command, data->fileid, data->p1, data->p2, data->p3, dstr, pstr);
        } else if (pstr[0]) {
            snprintf(cmd, sizeof(cmd), "AT+CRSM=%d,%d,%d,%d,%d,,\"%s\"",
                     data->command, data->fileid, data->p1, data->p2, data->p3, pstr);
        } else if (dstr[0]) {
            snprintf(cmd, sizeof(cmd), "AT+CRSM=%d,%d,%d,%d,%d,\"%s\"",
                     data->command, data->fileid, data->p1, data->p2, data->p3, dstr);
        } else {
            snprintf(cmd, sizeof(cmd), "AT+CRSM=%d,%d,%d,%d,%d",
                     data->command, data->fileid, data->p1, data->p2, data->p3);
        }
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        HRilSimIOResponse io_resp;
        memset(&io_resp, 0, sizeof(io_resp));
        if (rc == 0) {
            parse_crsm_response_c(resp, &io_resp.sw1, &io_resp.sw2, hex, sizeof(hex));
        }
        io_resp.response = hex;
        if (g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                (const uint8_t *)&io_resp,
                sizeof(io_resp));
        }
        return;
    }

    struct dijun_ril_sim_io_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, data->command);
    m.command = data->command;
    m.file_id = data->fileid;
    m.p1 = data->p1;
    m.p2 = data->p2;
    m.p3 = data->p3;
    copy_cstr(m.path, sizeof(m.path), data->path);
    copy_cstr(m.data, sizeof(m.data), data->data);
    copy_cstr(m.pin2, sizeof(m.pin2), data->pin2);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_SIM_IO, &m, sizeof(m)) < 0) {
        fail_report_sim_io(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSimOpenLogicalChannel(const ReqDataInfo *req, const char *appID, int32_t p2)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_open_ch(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int bad_ptr = 0;
    struct dijun_ril_sim_open_ch_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, p2);
    m.p2 = p2;
    copy_cstr_checked(m.aid, sizeof(m.aid), appID, &bad_ptr);
    if (bad_ptr || m.aid[0] == '\0') {
        fail_report_sim_open_ch(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_at_mode) {
        int s = clamp_slot(req->slotId);
        char cmd[128], resp[256], line[64];
        snprintf(cmd, sizeof(cmd), "AT+CCHO=\"%s\"", m.aid);
        HRilOpenLogicalChannelResponse och;
        memset(&och, 0, sizeof(och));
        char empty_str[1] = "";
        och.response = empty_str;
        int32_t err = HRIL_ERR_GENERIC_FAILURE;
        if (at_transact(s, cmd, resp, sizeof(resp)) == 0) {
            extract_first_token_line(resp, "+CCHO", line, sizeof(line));
            int ch = atoi(line);
            if (ch > 0 && ch <= 19) {
                och.channelId = ch;
                och.sw1 = 0x90;
                och.sw2 = 0x00;
                err = HRIL_ERR_SUCCESS;
            }
        }
        if (g_report.OnSimReport) {
            g_report.OnSimReport(s, make_resp_info((ReqDataInfo *)req, err),
                                 (const uint8_t *)&och, sizeof(och));
        }
        return;
    }
    if (send_ril_req(req, DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL, &m, sizeof(m)) < 0) {
        fail_report_sim_open_ch(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSimCloseLogicalChannel(const ReqDataInfo *req, int32_t channelId)
{
    if (!req) return;
    if (!valid_slot(req->slotId) || channelId <= 0) {
        fail_report_sim_void(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_at_mode) {
        int s = clamp_slot(req->slotId);
        char cmd[64], resp[128];
        snprintf(cmd, sizeof(cmd), "AT+CCHC=%d", channelId);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        if (g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL, 0);
        }
        return;
    }
    struct dijun_ril_sim_close_ch_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, channelId);
    m.channel_id = channelId;
    if (send_ril_req(req, DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL, &m, sizeof(m)) < 0) {
        fail_report_sim_void(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSimTransmitApduLogicalChannel(const ReqDataInfo *req, const HRilApduSimIO *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId) || !data || !is_plausible_user_ptr(data, 4u) ||
        (len != 0u && len < sizeof(HRilApduSimIO)) || data->channelId <= 0) {
        fail_report_sim_io(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int bad_ptr = 0;
    struct dijun_ril_sim_apdu_logical_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, data->channelId);
    m.channel_id = data->channelId;
    m.cla = data->type;
    m.ins = data->instruction;
    m.p1 = data->p1;
    m.p2 = data->p2;
    m.p3 = data->p3;
    m.is_es10 = ((data->instruction & 0xFF) == 0xE2) ? 1 : 0;
    copy_cstr_checked(m.data, sizeof(m.data), data->data, &bad_ptr);
    if (bad_ptr) {
        fail_report_sim_io(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_at_mode) {
        int s = clamp_slot(req->slotId);
        char apdu_hex[600];
        size_t dlen = strlen(m.data);
        if (m.p3 >= 0) {
            snprintf(apdu_hex, sizeof(apdu_hex), "%02X%02X%02X%02X%02X%s",
                     m.cla & 0xFF, m.ins & 0xFF, m.p1 & 0xFF, m.p2 & 0xFF, m.p3 & 0xFF, m.data);
        } else {
            snprintf(apdu_hex, sizeof(apdu_hex), "%02X%02X%02X%02X%s",
                     m.cla & 0xFF, m.ins & 0xFF, m.p1 & 0xFF, m.p2 & 0xFF, m.data);
        }
        (void)dlen;
        char cmd[700], resp[1200], line[600];
        snprintf(cmd, sizeof(cmd), "AT+CGLA=%d,%zu,\"%s\"", m.channel_id, strlen(apdu_hex), apdu_hex);
        HRilSimIOResponse io_resp;
        memset(&io_resp, 0, sizeof(io_resp));
        char hex_out[544];
        hex_out[0] = '\0';
        int32_t err = HRIL_ERR_GENERIC_FAILURE;
        if (at_transact(s, cmd, resp, sizeof(resp)) == 0) {
            extract_first_token_line(resp, "+CGLA", line, sizeof(line));
            const char *q1 = strchr(line, '"');
            const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && (size_t)(q2 - q1 - 1) >= 4u) {
                size_t total = (size_t)(q2 - q1 - 1);
                size_t body = total - 4u;
                if (body >= sizeof(hex_out)) body = sizeof(hex_out) - 1u;
                memcpy(hex_out, q1 + 1, body);
                hex_out[body] = '\0';
                char sws[5];
                memcpy(sws, q2 - 4, 4);
                sws[4] = '\0';
                unsigned sw = (unsigned)strtoul(sws, NULL, 16);
                io_resp.sw1 = (int32_t)((sw >> 8) & 0xFFu);
                io_resp.sw2 = (int32_t)(sw & 0xFFu);
                err = HRIL_ERR_SUCCESS;
            }
        }
        io_resp.response = hex_out;
        if (g_report.OnSimReport) {
            g_report.OnSimReport(s, make_resp_info((ReqDataInfo *)req, err),
                                 (const uint8_t *)&io_resp, sizeof(io_resp));
        }
        return;
    }
    if (send_ril_req(req, DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL, &m, sizeof(m)) < 0) {
        fail_report_sim_io(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetSimLockStatus(const ReqDataInfo *req, const HRilSimLockInfo *data, size_t len)
{
    (void)len;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    const char *fac = (data && data->fac && data->fac[0]) ? data->fac : "SC";
    int32_t mode = data ? data->mode : 2;
    int32_t cls = (data && data->status > 0) ? data->status : 7;
    if (g_at_mode) {
        char cmd[96], resp[256], line[64];
        snprintf(cmd, sizeof(cmd), "AT+CLCK=\"%s\",%d", fac, mode);
        int32_t lock_st = 0;
        if (at_transact(s, cmd, resp, sizeof(resp)) == 0) {
            extract_first_token_line(resp, "+CLCK", line, sizeof(line));
            if (isdigit((unsigned char)line[0])) {
                lock_st = atoi(line) ? 1 : 0;
            }
        }
        if (g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                (const uint8_t *)&lock_st,
                sizeof(lock_st));
        }
        return;
    }

    struct dijun_ril_sim_lock_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, mode);
    m.mode = mode;
    m.service_class = cls;
    copy_cstr(m.fac, sizeof(m.fac), fac);
    copy_cstr(m.passwd, sizeof(m.passwd), data ? data->passwd : "");
    if (send_ril_req(req, DIJUN_RIL_OP_GET_SIM_LOCK_STATUS, &m, sizeof(m)) < 0) {
        /* If bridge socket is temporarily unavailable, report unlocked (0) cleanly rather than 302 */
        int32_t unlocked = 0;
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info(orig, HRIL_ERR_SUCCESS),
                (const uint8_t *)&unlocked,
                sizeof(unlocked));
        }
    }
}

static void VendorGetRadioProtocol(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_radio_protocol(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    /* Matches donor libril_vendor.z.so ReqGetRadioProtocol (0x39004..0x39064):
     * synchronous 20-byte HRilRadioProtocol (0x163a = donor 0x063a + NR bit 12). */
    HRilRadioProtocol rp;
    memset(&rp, 0, sizeof(rp));
    rp.sessionId = 0;
    rp.phase = 0;
    rp.technology = 0x163a;
    rp.modemId = s;
    rp.status = 0;
    if (g_has_report && g_report.OnSimReport) {
        g_report.OnSimReport(
            s,
            make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
            (const uint8_t *)&rp,
            sizeof(rp));
        emit_sim_radio_protocol_noti(s, 0);
    }
}

static void VendorGetSimImsi(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_empty_str(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], imsi[64];
        int rc = at_transact(s, "AT+CIMI", resp, sizeof(resp));
        extract_first_token_line(resp, NULL, imsi, sizeof(imsi));
        if (g_report.OnSimReport) {
            g_report.OnSimReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                rc == 0 ? (const uint8_t *)imsi : (const uint8_t *)"",
                rc == 0 ? strlen(imsi) : 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_IMSI, &m, sizeof(m)) < 0) {
        fail_report_sim_empty_str(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSetActiveSim(const ReqDataInfo *req, int32_t index, int32_t enable)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_at_mode) {
        if (g_report.OnSimReport) {
            g_report.OnSimReport(clamp_slot(req->slotId), make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
        }
        return;
    }
    struct dijun_ril_set_sim_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, index);
    m.index = index;
    m.enable = enable;
    if (send_ril_req(req, DIJUN_RIL_OP_SET_ACTIVE_SIM, &m, sizeof(m)) < 0) {
        fail_report_sim(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorUnlockPin(const ReqDataInfo *req, const char *pin)
{
    (void)pin;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_lock_status(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_UNLOCK_PIN, &m, sizeof(m)) < 0) {
        fail_report_sim_lock_status(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetSignalStrength(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_signal(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], line[128];
        int rc = at_transact(s, "AT+CESQ", resp, sizeof(resp));
        HRilRssi rssi;
        /* Keep all uncamped RATs zeroed (matching donor libril_vendor.z.so:0x27ed0) */
        memset(&rssi, 0, sizeof(rssi));
        if (rc == 0) {
            extract_first_token_line(resp, "+CESQ", line, sizeof(line));
            int rxlev = 99, ber = 99, rscp = 255, ecno = 255, rsrq_idx = 255, rsrp_idx = 255;
            if (sscanf(line, "%d,%d,%d,%d,%d,%d", &rxlev, &ber, &rscp, &ecno, &rsrq_idx, &rsrp_idx) >= 6) {
                if (rsrp_idx >= 0 && rsrp_idx <= 97) {
                    rssi.nr.rsrp = -140 + rsrp_idx;
                    if (rsrq_idx >= 0 && rsrq_idx <= 34) {
                        rssi.nr.rsrq = -20 + (rsrq_idx / 2);
                    }
                } else if (rxlev >= 0 && rxlev <= 63) {
                    rssi.gw.rxlev = rxlev;
                    rssi.gw.ber = (ber >= 0 && ber <= 7) ? ber : 0;
                }
            }
        } else {
            rc = at_transact(s, "AT+CSQ", resp, sizeof(resp));
            if (rc == 0) {
                extract_first_token_line(resp, "+CSQ", line, sizeof(line));
                int cs_rssi = 99, cs_ber = 99;
                if (sscanf(line, "%d,%d", &cs_rssi, &cs_ber) >= 1) {
                    if (cs_rssi >= 0 && cs_rssi <= 31) {
                        rssi.lte.rsrp = -113 + (cs_rssi * 2);
                    }
                }
            }
        }
        if (g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE),
                (const uint8_t *)&rssi,
                sizeof(rssi));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_SIGNAL_STRENGTH, &m, sizeof(m)) < 0) {
        fail_report_signal(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetRegStatusCommon(const ReqDataInfo *req, uint16_t opcode)
{
    if (!req) return;
    int is_ps = (opcode == DIJUN_RIL_OP_GET_PS_REG_STATUS) ? 1 : 0;
    if (!valid_slot(req->slotId)) {
        fail_report_reg_status(req, HRIL_ERR_INVALID_PARAMETER, is_ps);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], line[128];
        int rc = at_transact(s, "AT+C5GREG?", resp, sizeof(resp));
        HRilRegStatusInfo reg;
        memset(&reg, 0, sizeof(reg));
        reg.regType = is_ps ? 2 : 1;
        if (rc == 0) {
            extract_first_token_line(resp, "+C5GREG", line, sizeof(line));
            int n = 0, stat = 0;
            if (sscanf(line, "%d,%d", &n, &stat) >= 2) {
                reg.notifyType = n;
                reg.regStatus = stat;
                reg.radioTechnology = (stat == 1 || stat == 5) ? HRIL_TECH_NR : HRIL_TECH_UNKNOWN;
                reg.isNrAvailable = (stat == 1 || stat == 5) ? 1 : 0;
            }
        } else {
            rc = at_transact(s, "AT+CEREG?", resp, sizeof(resp));
            if (rc == 0) {
                extract_first_token_line(resp, "+CEREG", line, sizeof(line));
                int n = 0, stat = 0;
                if (sscanf(line, "%d,%d", &n, &stat) >= 2) {
                    reg.notifyType = n;
                    reg.regStatus = stat;
                    reg.radioTechnology = (stat == 1 || stat == 5) ? HRIL_TECH_LTE : HRIL_TECH_UNKNOWN;
                }
            }
        }
        if (g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE),
                (const uint8_t *)&reg,
                sizeof(reg));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, opcode, &m, sizeof(m)) < 0) {
        fail_report_reg_status(req, HRIL_ERR_RADIO_NOT_AVAILABLE, is_ps);
    }
}

static void VendorGetCsRegStatus(const ReqDataInfo *req)
{
    VendorGetRegStatusCommon(req, DIJUN_RIL_OP_GET_CS_REG_STATUS);
}

static void VendorGetPsRegStatus(const ReqDataInfo *req)
{
    VendorGetRegStatusCommon(req, DIJUN_RIL_OP_GET_PS_REG_STATUS);
}

static void VendorGetOperatorInfo(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_operator_info(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], line[128];
        int rc = at_transact(s, "AT+COPS?", resp, sizeof(resp));
        char lname[32] = "";
        char sname[16] = "";
        char num[16] = "";
        if (rc == 0) {
            extract_first_token_line(resp, "+COPS", line, sizeof(line));
            char *q1 = strchr(line, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && q2 > q1 + 1) {
                size_t n = (size_t)(q2 - q1 - 1);
                if (n >= sizeof(num)) n = sizeof(num) - 1;
                memcpy(num, q1 + 1, n);
                num[n] = '\0';
                copy_cstr(lname, sizeof(lname), num);
                copy_cstr(sname, sizeof(sname), num);
            }
        }
        char *ptrs[3] = {lname, sname, num};
        if (g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE),
                (const uint8_t *)ptrs,
                sizeof(ptrs));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_OPERATOR_INFO, &m, sizeof(m)) < 0) {
        fail_report_operator_info(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetPreferredNetwork(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_network_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_PREFERRED_NETWORK, &m, sizeof(m)) < 0) {
        fail_report_network_int32(req, HRIL_ERR_RADIO_NOT_AVAILABLE, 0);
    }
}

static void VendorSetPreferredNetwork(const ReqDataInfo *req, const int32_t *preferredNetworkType)
{
    if (!req) return;
    if (!valid_slot(req->slotId) || !preferredNetworkType) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int32_t pmode = *preferredNetworkType;
    if (!((pmode >= 0 && pmode <= 22) || (pmode >= 31 && pmode <= 41))) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, pmode);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_PREFERRED_NETWORK, &m, sizeof(m)) < 0) {
        fail_report_network(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

/* g_empty_cell_sentinel moved above emit_cell_list_report for early wire cell reporting. */

static void VendorGetNeighboringCellInfoList(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_cell_list(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    HRilCellListVendor empty_list;
    empty_list.itemNum = 0;
    empty_list.pad0 = 0;
    empty_list.cellPtr = g_empty_cell_sentinel;
    if (g_has_report && g_report.OnNetworkReport) {
        g_report.OnNetworkReport(
            s,
            make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
            (const uint8_t *)&empty_list,
            sizeof(empty_list));
    }
}

static void VendorGetCurrentCellInfo(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_cell_list(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (!g_at_mode && send_ril_req(req, DIJUN_RIL_OP_GET_CELL_INFO, &m, sizeof(m)) == 0) {
        return;
    }
    emit_cell_list_report(s, (ReqDataInfo *)req, 0, HRIL_ERR_SUCCESS);
}

static int is_vsim_slot(int32_t slot_id)
{
    return (slot_id >= HRIL_MAX_SLOTS && slot_id < 8) ? 1 : 0;
}

static void VendorGetNetworkSearchInformation(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        if (g_has_report && g_report.OnNetworkReport && req->slotId >= 0 && req->slotId < 8) {
            g_report.OnNetworkReport(
                req->slotId,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_INVALID_PARAMETER),
                g_empty_oper_sentinel,
                sizeof(g_empty_oper_sentinel));
        }
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                g_empty_oper_sentinel,
                sizeof(g_empty_oper_sentinel));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info(orig, HRIL_ERR_SUCCESS),
                g_empty_oper_sentinel,
                sizeof(g_empty_oper_sentinel));
        }
    }
}

static void VendorGetNetworkSelectionMode(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_network_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        int32_t mode = 0;
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), (const uint8_t *)&mode, sizeof(mode));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE, &m, sizeof(m)) < 0) {
        int32_t mode = 0;
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s, make_resp_info(orig, HRIL_ERR_SUCCESS), (const uint8_t *)&mode, sizeof(mode));
        }
    }
}

static void VendorSetNetworkSelectionMode(const ReqDataInfo *req, const HRilSetNetworkModeInfo *data)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t sel_mode = data ? data->selectMode : 0;
    const char *oper = (data && data->oper) ? data->oper : "";
    if (g_at_mode) {
        int32_t err = (sel_mode == 0 || oper[0]) ? HRIL_ERR_SUCCESS : HRIL_ERR_INVALID_PARAMETER;
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(s, make_resp_info((ReqDataInfo *)req, err), NULL, 0);
        }
        return;
    }
    struct dijun_ril_set_net_sel_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, sel_mode);
    m.select_mode = sel_mode;
    copy_cstr(m.oper, sizeof(m.oper), oper);
    if (send_ril_req_aux(req, DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE, &m, sizeof(m), sel_mode) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnNetworkReport) {
            int32_t err = (sel_mode == 0) ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE;
            g_report.OnNetworkReport(s, make_resp_info(orig, err), NULL, 0);
        }
    }
}

static void VendorSetLocateUpdates(const ReqDataInfo *req, int32_t regNotifyMode)
{
    (void)regNotifyMode;
    if (!req) return;
    if (!valid_slot(req->slotId) && !is_vsim_slot(req->slotId)) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_has_report && g_report.OnNetworkReport) {
        g_report.OnNetworkReport(
            req->slotId,
            make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
            NULL,
            0);
    }
}

static void VendorSetNotificationFilter(const ReqDataInfo *req, const int32_t *newFilter)
{
    if (!req) return;
    if (!valid_slot(req->slotId) && !is_vsim_slot(req->slotId)) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int32_t flt = newFilter ? *newFilter : 0x1f;
    if (valid_slot(req->slotId) && !g_at_mode) {
        struct dijun_ril_req_base m = fill_req_base(req, flt);
        if (send_ril_req(req, DIJUN_RIL_OP_SET_NOTIFICATION_FILTER, &m, sizeof(m)) == 0) {
            return;
        }
    }
    if (g_has_report && g_report.OnNetworkReport) {
        g_report.OnNetworkReport(
            req->slotId,
            make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
            NULL,
            0);
    }
}

static void VendorSetDeviceState(const ReqDataInfo *req, const int32_t *deviceStateType,
                                 const int32_t *deviceStateOn)
{
    if (!req) return;
    if (!valid_slot(req->slotId) && !is_vsim_slot(req->slotId)) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (is_vsim_slot(req->slotId) || g_at_mode) {
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                req->slotId,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                NULL,
                0);
        }
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_device_state_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, deviceStateType ? *deviceStateType : 0);
    m.device_state_type = deviceStateType ? *deviceStateType : 0;
    m.device_state_on = deviceStateOn ? *deviceStateOn : 0;
    if (send_ril_req(req, DIJUN_RIL_OP_SET_DEVICE_STATE, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info(orig, HRIL_ERR_SUCCESS),
                NULL,
                0);
        }
    }
}

static void VendorGetRrcConnectionState(const ReqDataInfo *req)
{
    if (!req) return;
    if (is_vsim_slot(req->slotId)) {
        int32_t state0 = 0;
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                req->slotId,
                make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                (const uint8_t *)&state0,
                sizeof(state0));
        }
        return;
    }
    if (!valid_slot(req->slotId)) {
        fail_report_network_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    pthread_mutex_lock(&g_lock);
    int32_t rrc_state = g_rrc_connected[s] ? 1 : 0;
    pthread_mutex_unlock(&g_lock);
    if (g_has_report && g_report.OnNetworkReport) {
        g_report.OnNetworkReport(
            s,
            make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
            (const uint8_t *)&rrc_state,
            sizeof(rrc_state));
    }
}

static void fill_pdp_req_from_data(const ReqDataInfo *req, const HRilDataInfo *data,
                                   int32_t apn_types_bitmap, struct dijun_ril_activate_pdp_req *out)
{
    memset(out, 0, sizeof(*out));
    out->base = fill_req_base(req, apn_types_bitmap);
    if (data) {
        out->cid = data->cid;
        out->rat = data->rat;
        out->auth_type = data->verType;
        out->roaming_enable = data->roamingEnable;
        copy_cstr(out->apn, sizeof(out->apn), data->apn);
        copy_cstr(out->protocol, sizeof(out->protocol), data->type);
        copy_cstr(out->username, sizeof(out->username), data->userName);
        copy_cstr(out->password, sizeof(out->password), data->password);
    }
}

static void VendorSetInitApnInfo(const ReqDataInfo *req, const HRilDataInfo *data)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_activate_pdp_req m;
    fill_pdp_req_from_data(req, data, 0, &m);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_INIT_APN, &m, sizeof(m)) < 0) {
        fail_report_data(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void activate_pdp_impl(const ReqDataInfo *req, const HRilDataInfo *data, int32_t apn_types_bitmap)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_pdp_activate(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char cmd[128], resp[256];
        const char *apn = (data && data->apn) ? data->apn : "cmnet";
        const char *proto = (data && data->type) ? data->type : "IPV4V6";
        snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\"", s + 1, proto, apn);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        char type_s[] = "IPV4V6";
        char ifname[16];
        snprintf(ifname, sizeof(ifname), "ccmni%d", s);
        char addr_s[] = "192.0.2.17/24";
        char dns1_s[] = "198.51.100.53";
        char dns2_s[] = "";
        char gw_s[] = "192.0.2.1";
        char empty_s[] = "";

        HRilDataCallResponse dcr;
        memset(&dcr, 0, sizeof(dcr));
        dcr.reason = 0;
        dcr.retryTime = -1;
        dcr.cid = s + 1;
        dcr.active = 2;
        dcr.type = type_s;
        dcr.netPortName = ifname;
        dcr.address = addr_s;
        dcr.dns = dns1_s;
        dcr.dnsSec = dns2_s;
        dcr.gateway = gw_s;
        dcr.maxTransferUnit = 1500;
        dcr.pCscfPrimAddr = empty_s;
        dcr.pCscfSecAddr = empty_s;
        dcr.pduSessionId = s + 1;
        if (g_report.OnDataReport) {
            g_report.OnDataReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                rc == 0 ? (const uint8_t *)&dcr : NULL,
                rc == 0 ? sizeof(dcr) : 0);
        }
        return;
    }

    struct dijun_ril_activate_pdp_req m;
    fill_pdp_req_from_data(req, data, apn_types_bitmap, &m);
    if (send_ril_req(req, DIJUN_RIL_OP_ACTIVATE_PDP, &m, sizeof(m)) < 0) {
        fail_report_pdp_activate(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorActivatePdpContext(const ReqDataInfo *req, const HRilDataInfo *data)
{
    activate_pdp_impl(req, data, 0);
}

static void VendorActivatePdpContextWithApnTypes(
    const ReqDataInfo *req,
    const HRilDataInfoWithApnTypes *data)
{
    activate_pdp_impl(req, data ? &data->base : NULL, data ? data->supportedApnTypesBitmap : 0);
}

static void VendorActivatePdpContextWithApnTypesforSlice(
    const ReqDataInfo *req,
    const HRilDataInfoWithApnTypesForSlice *data)
{
    activate_pdp_impl(req, data ? &data->base : NULL, data ? data->supportedApnTypesBitmap : 0);
}

static void VendorDeactivatePdpContext(const ReqDataInfo *req, const HRilDataInfo *data)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, data ? data->cid : 1);
    if (send_ril_req(req, DIJUN_RIL_OP_DEACTIVATE_PDP, &m, sizeof(m)) < 0) {
        fail_report_data(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetPdpContextList(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_pdp_list(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_PDP_LIST, &m, sizeof(m)) < 0) {
        fail_report_pdp_list(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSetDataPermitted(const ReqDataInfo *req, int32_t enabled)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, enabled);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_DATA_PERMITTED, &m, sizeof(m)) < 0) {
        fail_report_data(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSetLinkBandwidthReportingRule(const ReqDataInfo *req, const void *data)
{
    (void)data;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        if (g_has_report && g_report.OnDataReport) {
            g_report.OnDataReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_LINK_BW_RULE, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnDataReport) {
            g_report.OnDataReport(s, make_resp_info(orig, HRIL_ERR_SUCCESS), NULL, 0);
        }
    }
}

static void VendorGetCallList(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        if (g_at_call[s].active) {
            HRilCallInfo ci;
            memset(&ci, 0, sizeof(ci));
            ci.index = 1;
            ci.dir = 0;
            ci.state = g_at_call[s].state;
            ci.mode = 0;
            ci.voiceDomain = 1;
            ci.number = g_at_call[s].number;
            ci.type = 129;
            ci.alpha = (char *)"";
            ci.achievability = (char *)"";
            if (g_report.OnCallReport) {
                g_report.OnCallReport(
                    s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), (const uint8_t *)&ci, sizeof(ci));
            }
        } else if (g_report.OnCallReport) {
            g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_CALL_LIST, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorDial(const ReqDataInfo *req, const HRilDial *data, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char cmd[96], resp[256];
        const char *num = (data && data->address) ? data->address : "5550100";
        snprintf(cmd, sizeof(cmd), "ATD%s;", num);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        if (rc == 0) {
            g_at_call[s].active = 1;
            g_at_call[s].state = 0;
            copy_cstr(g_at_call[s].number, sizeof(g_at_call[s].number), num);
            notify_audio_call_state(s, 1, 1);
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL,
                0);
        }
        return;
    }
    struct dijun_ril_dial_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, 0);
    if (data) {
        m.clir = data->clir;
        copy_cstr(m.address, sizeof(m.address), data->address);
    }
    if (send_ril_req(req, DIJUN_RIL_OP_DIAL, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorHangup(const ReqDataInfo *req, const uint32_t *data, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATH", resp, sizeof(resp));
        g_at_call[s].active = 0;
        int had_ims = g_at_ims_call[s].active;
        g_at_ims_call[s].active = 0;
        notify_audio_call_state(s, 0, 1);
        if (g_report.OnCallReport) {
            g_report.OnCallReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL,
                0);
        }
        if (had_ims && ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri_cs, NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, data ? (int32_t)(*data) : 1);
    if (send_ril_req(req, DIJUN_RIL_OP_HANGUP, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorReject(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATH", resp, sizeof(resp));
        g_at_call[s].active = 0;
        int had_ims = g_at_ims_call[s].active;
        g_at_ims_call[s].active = 0;
        notify_audio_call_state(s, 0, 1);
        if (g_report.OnCallReport) {
            g_report.OnCallReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL,
                0);
        }
        if (had_ims && ims_is_enabled() && g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri_cs = make_noti_info(HNOTI_IMS_CALL_STATE_CHANGED, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri_cs, NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_REJECT, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorAnswer(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATA", resp, sizeof(resp));
        if (rc == 0) {
            if (g_at_ims_call[s].active) {
                g_at_ims_call[s].state = 0;
            } else {
                g_at_call[s].active = 1;
                g_at_call[s].state = 0;
            }
            notify_audio_call_state(s, 1, 1);
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(
                s,
                make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE),
                NULL,
                0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_ANSWER, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorHoldSwitchCommonCs(const ReqDataInfo *req, int32_t sub_action)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[128];
        (void)at_transact(s, "AT+CHLD=2", resp, sizeof(resp));
        if (g_report.OnCallReport) {
            g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, sub_action);
    if (send_ril_req(req, DIJUN_RIL_OP_HOLD_SWITCH_CS, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_report.OnCallReport) {
            g_report.OnCallReport(s, make_resp_info(orig, HRIL_ERR_SUCCESS), NULL, 0);
        }
    }
}

static void VendorHoldCall(const ReqDataInfo *req) { VendorHoldSwitchCommonCs(req, 0); }
static void VendorUnHoldCall(const ReqDataInfo *req) { VendorHoldSwitchCommonCs(req, 0); }
static void VendorSwitchCall(const ReqDataInfo *req) { VendorHoldSwitchCommonCs(req, 0); }

static void VendorSetMute(const ReqDataInfo *req, int32_t mute)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, mute);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_MUTE, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetMute(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_MUTE, &m, sizeof(m)) < 0) {
        fail_report_call_int32(req, HRIL_ERR_RADIO_NOT_AVAILABLE, 0);
    }
}

static void VendorSetVonrSwitch(const ReqDataInfo *req, int32_t status)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    g_vonr_switch[s] = status ? 1 : 0;
    struct dijun_ril_req_base m = fill_req_base(req, g_vonr_switch[s]);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_VONR_SWITCH, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorCallNoopReq(const ReqDataInfo *req) { ok_empty_report_base(g_report.OnCallReport, req); }
static void VendorCallNoopInt(const ReqDataInfo *req, int32_t a) { (void)a; ok_empty_report_base(g_report.OnCallReport, req); }
static void VendorCallNoopTwoInt(const ReqDataInfo *req, int32_t a, int32_t b) { (void)a; (void)b; ok_empty_report_base(g_report.OnCallReport, req); }
static void VendorCallNoopPtr(const ReqDataInfo *req, const void *p) { (void)p; ok_empty_report_base(g_report.OnCallReport, req); }
static void VendorCallNoopStr(const ReqDataInfo *req, const char *s) { (void)s; ok_empty_report_base(g_report.OnCallReport, req); }

static void VendorCallDtmfCommon(const ReqDataInfo *req, const void *data, int32_t action)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_dtmf_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, action);
    m.action = action;
    m.call_id = 1;
    if (is_plausible_user_ptr(data, sizeof(HRilCallDtmfInfo))) {
        const HRilCallDtmfInfo *info = (const HRilCallDtmfInfo *)data;
        if (info->callId > 0) m.call_id = info->callId;
        m.on_ms = info->onLength;
        m.off_ms = info->offLength;
        if (is_plausible_user_ptr(info->dtmfKey, 1) && info->dtmfKey[0]) {
            size_t slen = (info->stringLength > 0 && info->stringLength < (int32_t)sizeof(m.digits))
                              ? (size_t)info->stringLength : (sizeof(m.digits) - 1);
            copy_cstr(m.digits, slen + 1, info->dtmfKey);
        }
    }
    if (!m.digits[0] && action != 2) {
        copy_cstr(m.digits, sizeof(m.digits), "1");
    }
    if (g_at_mode) {
        int rc = 0;
        if (action != 2) {
            char cmd[48], resp[128];
            snprintf(cmd, sizeof(cmd), "AT+VTS=%c", m.digits[0]);
            rc = at_transact(s, cmd, resp, sizeof(resp));
        }
        if (g_report.OnCallReport) {
            g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE), NULL, 0);
        }
        return;
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SEND_DTMF, &m, sizeof(m)) < 0) {
        fail_report_call(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorStartDtmf(const ReqDataInfo *req, const void *data) { VendorCallDtmfCommon(req, data, 1); }
static void VendorSendDtmf(const ReqDataInfo *req, const void *data) { VendorCallDtmfCommon(req, data, 0); }
static void VendorStopDtmf(const ReqDataInfo *req, const void *data) { VendorCallDtmfCommon(req, data, 2); }

static void VendorGetCallFailReason(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_call_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (!g_at_mode && send_ril_req(req, DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE, &m, sizeof(m)) == 0) {
        return;
    }
    int32_t cause = g_cs_call_fail_cause[s];
    if (g_has_report && g_report.OnCallReport) {
        g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                              (const uint8_t *)&cause, sizeof(cause));
    }
}

static int vendor_ohos_nr_mode_to_e5gopt_mask(int32_t mode)
{
    switch (mode) {
    case 0: return 1; /* 0b001: disable SA & NSA */
    case 1: return 5; /* 0b101: NSA_ONLY */
    case 2: return 3; /* 0b011: SA_ONLY */
    case 3: return 7; /* 0b111: NSA_AND_SA */
    default: return -1;
    }
}

static int vendor_parse_strict_nonneg_i32(const char *p, const char *limit, const char **end_out, int32_t *val_out)
{
    if (!p || !limit || p > limit) return 0;
    while (p < limit && (*p == ' ' || *p == '\t')) ++p;
    if (p >= limit || *p < '0' || *p > '9') return 0;
    uint64_t acc = 0u;
    while (p < limit && *p >= '0' && *p <= '9') {
        acc = acc * 10u + (uint64_t)(*p - '0');
        if (acc > (uint64_t)INT32_MAX) return 0;
        ++p;
    }
    while (p < limit && (*p == ' ' || *p == '\t')) ++p;
    if (end_out) *end_out = p;
    if (val_out) *val_out = (int32_t)acc;
    return 1;
}

static int vendor_parse_e5gopt_mode(const char *resp, int32_t *out_mode)
{
    if (!resp || !out_mode) return 0;
    const char *p = resp;
    while (*p != '\0') {
        while (*p == '\r' || *p == '\n') ++p;
        if (*p == '\0') break;
        const char *line = p;
        while (*p != '\0' && *p != '\r' && *p != '\n') ++p;
        const char *line_end = p;
        while (line < line_end && (*line == ' ' || *line == '\t')) ++line;
        if ((size_t)(line_end - line) >= 8u && strncmp(line, "+E5GOPT:", 8u) == 0) {
            int32_t mask = -1;
            const char *nxt = NULL;
            if (!vendor_parse_strict_nonneg_i32(line + 8u, line_end, &nxt, &mask) || nxt != line_end) {
                return 0;
            }
            if (mask < 0 || mask > 7) return 0;
            int sa = (mask & 0x2) != 0;
            int nsa = (mask & 0x4) != 0;
            *out_mode = (nsa && sa) ? 3 : (sa ? 2 : (nsa ? 1 : 0));
            return 1;
        }
    }
    return 0;
}

static int vendor_resp_has_cme4(const char *resp)
{
    if (!resp) return 0;
    const char *p = resp;
    while (*p != '\0') {
        while (*p == '\r' || *p == '\n') ++p;
        if (*p == '\0') break;
        const char *line = p;
        while (*p != '\0' && *p != '\r' && *p != '\n') ++p;
        const char *line_end = p;
        while (line < line_end && (*line == ' ' || *line == '\t')) ++line;
        if ((size_t)(line_end - line) >= 11u && strncmp(line, "+CME ERROR:", 11u) == 0) {
            int32_t cme = -1;
            const char *nxt = NULL;
            if (vendor_parse_strict_nonneg_i32(line + 11u, line_end, &nxt, &cme) && nxt == line_end) {
                return (cme == 4);
            }
            return 0;
        }
    }
    return 0;
}

static int32_t vendor_at_err_to_hril(int rc, const char *resp)
{
    if (rc == 0) return HRIL_ERR_SUCCESS;
    if (rc == -ENOENT || rc == -ENODEV) return HRIL_ERR_RADIO_NOT_AVAILABLE;
    if (rc == -EPROTO && vendor_resp_has_cme4(resp)) return 13; /* RIL_E_MODE_NOT_SUPPORTED */
    if (rc == -EIO || rc == -ETIMEDOUT) return HRIL_ERR_CMD_SEND_FAILURE;
    return HRIL_ERR_GENERIC_FAILURE;
}

static void VendorSetNrOptionMode(const ReqDataInfo *req, const int32_t *mode)
{
    if (!req) return;
    if (!valid_slot(req->slotId) || !mode) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t mval = *mode;
    int mask = vendor_ohos_nr_mode_to_e5gopt_mask(mval);
    if (mask < 0) {
        fail_report_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (g_at_mode) {
        char cmd[48], resp[256];
        snprintf(cmd, sizeof(cmd), "AT+E5GOPT=%d", mask);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        int32_t err = vendor_at_err_to_hril(rc, resp);
        if (err == HRIL_ERR_SUCCESS) {
            g_nr_option_mode[s] = mval;
        }
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(s, make_resp_info((ReqDataInfo *)req, err), NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, mval);
    if (send_ril_req_aux(req, DIJUN_RIL_OP_SET_NR_OPTION_MODE, &m, sizeof(m), mval + 1) < 0) {
        fail_report_network(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetNrOptionMode(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_network_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "AT+E5GOPT?", resp, sizeof(resp));
        int32_t mode = 0;
        if (rc == 0 && vendor_parse_e5gopt_mode(resp, &mode)) {
            g_nr_option_mode[s] = mode;
            if (g_has_report && g_report.OnNetworkReport) {
                g_report.OnNetworkReport(
                    s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), (const uint8_t *)&mode, sizeof(mode));
            }
        } else {
            int32_t err = (rc == 0) ? HRIL_ERR_INVALID_RESPONSE : vendor_at_err_to_hril(rc, resp);
            int32_t zero_mode = 0;
            if (g_has_report && g_report.OnNetworkReport) {
                g_report.OnNetworkReport(
                    s, make_resp_info((ReqDataInfo *)req, err), (const uint8_t *)&zero_mode, sizeof(zero_mode));
            }
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_NR_OPTION_MODE, &m, sizeof(m)) < 0) {
        fail_report_network_int32(req, HRIL_ERR_RADIO_NOT_AVAILABLE, 0);
    }
}

static void VendorGetNrSsbId(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_nr_ssb_id(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_GET_NR_SSB_ID, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnNetworkReport) {
            g_report.OnNetworkReport(
                s,
                make_resp_info(orig, HRIL_ERR_SUCCESS),
                (const uint8_t *)&g_empty_ssb_sentinel,
                sizeof(g_empty_ssb_sentinel));
        }
    }
}

/* ==================== S6 HRilImsReq Implementations ==================== */

static void VendorImsGetSwitch(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (!ims_is_enabled()) {
        int32_t off = 0;
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&off, sizeof(off));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_GET_SWITCH, &m, sizeof(m)) < 0) {
        int32_t sw = g_ims_switch[s];
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&sw, sizeof(sw));
        }
    }
}

static void VendorImsSetSwitch(const ReqDataInfo *req, int32_t imsSwitch)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    int en = imsSwitch ? 1 : 0;
    g_ims_switch[s] = en;
    if (g_at_mode) {
        char cmd[48], resp[256];
        snprintf(cmd, sizeof(cmd), "AT+EIMSCFG=%d,0,0,0,%d,%d", en, en, en);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        if (rc == 0 && en) {
            trigger_ims_reg_resync(s, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, g_ims_switch[s]);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_SET_SWITCH, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        if (en) {
            trigger_ims_reg_resync(s, 0);
        }
    }
}

static void VendorImsGetRegStatus(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        if (at_transact(s, "AT+CIREG?", resp, sizeof(resp)) == 0 && strstr(resp, ",1")) {
            g_ims_reg[s] = 1;
            g_ims_reg_tech[s] = 1;
        }
        int32_t pair[2] = {g_ims_reg[s], vendor_sanitize_ims_tech(s, g_ims_reg[s], g_ims_reg_tech[s])};
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)pair, sizeof(pair));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_GET_REG_STATUS, &m, sizeof(m)) < 0) {
        int32_t pair[2] = {g_ims_reg[s], vendor_sanitize_ims_tech(s, g_ims_reg[s], g_ims_reg_tech[s])};
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)pair, sizeof(pair));
        }
    }
}

static void VendorImsSetRegErrReport(const ReqDataInfo *req, int32_t errReport)
{
    (void)errReport;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(clamp_slot(req->slotId), &ri, NULL, 0);
    }
}

static void VendorImsDial(const ReqDataInfo *req, const HRilImsDial *data, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    const char *num = (data && data->address) ? data->address : "";
    if (g_at_mode) {
        char cmd[96], resp[256];
        snprintf(cmd, sizeof(cmd), "ATD%s;", num[0] ? num : "5550100");
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        if (rc == 0) {
            g_at_ims_call[s].active = 1;
            g_at_ims_call[s].index = 1;
            g_at_ims_call[s].state = 2;
            g_at_ims_call[s].is_mt = 0;
            g_at_ims_call[s].call_type = 0;
            g_at_ims_call[s].domain = 1;
            copy_cstr(g_at_ims_call[s].number, sizeof(g_at_ims_call[s].number), num);
            notify_audio_call_state(s, 1, 1);
        }
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_ims_dial_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, data ? data->clir : 0);
    m.clir = data ? data->clir : 0;
    m.is_rtt = (data && data->isRtt) ? 1 : 0;
    if (data && is_plausible_user_ptr(data->profile, sizeof(HRilImsDialProfile))) {
        m.call_type = data->profile->videoState;
    }
    copy_cstr(m.address, sizeof(m.address), num);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_DIAL, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsHangup(const ReqDataInfo *req, const int32_t *callId, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t cid = callId ? *callId : 1;
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATH", resp, sizeof(resp));
        g_at_ims_call[s].active = 0;
        notify_audio_call_state(s, 0, 1);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, cid);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_HANGUP, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsRejectCommon(const ReqDataInfo *req, int32_t call_index, int32_t reason)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATH", resp, sizeof(resp));
        g_at_ims_call[s].active = 0;
        notify_audio_call_state(s, 0, 1);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_ims_reject_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, call_index);
    m.call_index = call_index;
    m.reason = reason;
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_REJECT, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsReject(const ReqDataInfo *req) { VendorImsRejectCommon(req, 0, 0); }
static void VendorImsRejectWithReason(const ReqDataInfo *req, int32_t callIndex, int32_t reason)
{
    VendorImsRejectCommon(req, callIndex, reason);
}
static void VendorImsRejCall(const ReqDataInfo *req, const int32_t *data, size_t dataLen)
{
    /* .115 libhril_ext.z.so::HRilIms::RejCall (0x38c44..0x38c7c) passes {callIndex, reason} */
    int32_t call_index = (data && dataLen >= sizeof(int32_t)) ? data[0] : 0;
    int32_t reason = (data && dataLen >= 2 * sizeof(int32_t)) ? data[1] : 0;
    VendorImsRejectCommon(req, call_index, reason);
}

static void VendorImsAnswer(const ReqDataInfo *req, const int32_t *callType, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t ctype = callType ? *callType : 0;
    if (g_at_mode) {
        char resp[256];
        int rc = at_transact(s, "ATA", resp, sizeof(resp));
        if (rc == 0) {
            g_at_ims_call[s].state = 0;
            notify_audio_call_state(s, 1, 1);
        }
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, ctype);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_ANSWER, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsAnswerVideo(const ReqDataInfo *req, const int32_t *params)
{
    VendorImsAnswer(req, params, params ? sizeof(int32_t) : 0);
}

static void VendorImsSwitchCall(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_HOLD_SWITCH, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsSwitchCallWithType(const ReqDataInfo *req, int32_t type)
{
    (void)type;
    VendorImsSwitchCall(req);
}

static void VendorImsSwitchVideoCall(const ReqDataInfo *req, const int32_t *params)
{
    (void)params;
    VendorImsSwitchCall(req);
}

static void VendorImsHoldSubAction(const ReqDataInfo *req, int32_t sub_action)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, sub_action);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_HOLD_SWITCH, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsHangupForegroundResumeBg(const ReqDataInfo *req) { VendorImsHoldSubAction(req, 2); }
static void VendorImsHangupWaitingOrBackground(const ReqDataInfo *req) { VendorImsHoldSubAction(req, 1); }

static void VendorImsSendDtmfCommon(const ReqDataInfo *req, const char *dtmf, size_t len, int32_t action)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    char ch = (dtmf && len > 0 && dtmf[0]) ? dtmf[0] : '1';
    if (g_at_mode) {
        int rc = 0;
        if (action != 2) {
            char cmd[32], resp[128];
            snprintf(cmd, sizeof(cmd), "AT+VTS=%c", ch);
            rc = at_transact(s, cmd, resp, sizeof(resp));
        }
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_ims_dtmf_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, action);
    m.call_id = 1;
    m.action = action;
    m.dtmf_char[0] = ch;
    m.dtmf_char[1] = '\0';
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_SEND_DTMF, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsStartDtmf(const ReqDataInfo *req, const char *dtmf, size_t len) { VendorImsSendDtmfCommon(req, dtmf, len, 1); }
static void VendorImsSendDtmf(const ReqDataInfo *req, const char *dtmf, size_t len) { VendorImsSendDtmfCommon(req, dtmf, len, 0); }
static void VendorImsStopDtmf(const ReqDataInfo *req) { VendorImsSendDtmfCommon(req, "", 0, 2); }

static void VendorImsGetCurrentCalls(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!ims_is_enabled()) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        struct dijun_ril_call_list_msg m;
        memset(&m, 0, sizeof(m));
        if (g_at_ims_call[s].active) {
            m.count = 1;
            m.items[0].index = g_at_ims_call[s].index ? g_at_ims_call[s].index : 1;
            m.items[0].dir = g_at_ims_call[s].is_mt;
            m.items[0].state = g_at_ims_call[s].state;
            m.items[0].voice_domain = 1;
            m.items[0].call_type = g_at_ims_call[s].call_type;
            copy_cstr(m.items[0].number, sizeof(m.items[0].number), g_at_ims_call[s].number);
        }
        emit_ims_call_list(s, (ReqDataInfo *)req, 0, HRIL_ERR_SUCCESS, &m);
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_IMS_GET_CALL_LIST, &m, sizeof(m)) < 0) {
        emit_ims_call_list(s, (ReqDataInfo *)req, 0, HRIL_ERR_SUCCESS, NULL);
    }
}

static void VendorImsSetMute(const ReqDataInfo *req, int32_t mute)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    int32_t mval = mute ? 1 : 0;
    pthread_mutex_lock(&g_lock);
    g_ims_mute[s] = mval;
    pthread_mutex_unlock(&g_lock);
    struct dijun_ril_req_base m = fill_req_base(req, mval);
    if (!g_at_mode && send_ril_req(req, DIJUN_RIL_OP_IMS_SET_MUTE, &m, sizeof(m)) == 0) {
        return;
    }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
}

static void VendorImsSetCallWaiting(const ReqDataInfo *req, int32_t activate, int32_t cls)
{
    (void)activate;
    (void)cls;
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, ims_is_enabled() ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE);
        g_report_ext.OnImsReport(clamp_slot(req->slotId), &ri, NULL, 0);
    }
}

static void VendorImsGetLastFailCause(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (!g_at_mode && send_ril_req(req, DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE, &m, sizeof(m)) == 0) {
        return;
    }
    int32_t cause = 0;
    char local_vcause[96];
    pthread_mutex_lock(&g_lock);
    cause = g_ims_call_fail_cause[s];
    copy_cstr(local_vcause, sizeof(local_vcause), g_ims_vendor_cause[s]);
    pthread_mutex_unlock(&g_lock);
    HRilImsFailCauseInfo fc;
    fc.failCause = cause;
    fc.pad0 = 0;
    fc.vendorCause = local_vcause;
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&fc, sizeof(fc));
    }
}

static void VendorImsSimpleScalarResp(const ReqDataInfo *req, int32_t val)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(clamp_slot(req->slotId), &ri, (const uint8_t *)&val, sizeof(val));
    }
}

static void VendorImsGetDomain(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    VendorImsSimpleScalarResp(req, vendor_resolve_ims_call_domain(req->slotId));
}
static void VendorImsGetVolteDomain(const ReqDataInfo *req) { VendorImsSimpleScalarResp(req, 1); }
static void VendorImsGetClir(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    VendorImsSimpleScalarResp(req, g_ims_clir[clamp_slot(req->slotId)]);
}
static void VendorImsSetClir(const ReqDataInfo *req, int32_t action)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    g_ims_clir[clamp_slot(req->slotId)] = action;
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, ims_is_enabled() ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE);
        g_report_ext.OnImsReport(clamp_slot(req->slotId), &ri, NULL, 0);
    }
}
static void VendorImsGetImpu(const ReqDataInfo *req, int32_t type)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    struct dijun_ril_req_base m = fill_req_base(req, type);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_GET_IMPU, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}
static void VendorImsGetVolteImpi(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_GET_IMPI, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}
static void VendorImsNoopSuccess(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, ims_is_enabled() ? HRIL_ERR_SUCCESS : HRIL_ERR_RADIO_NOT_AVAILABLE);
        g_report_ext.OnImsReport(clamp_slot(req->slotId), &ri, NULL, 0);
    }
}
static void VendorImsRegister(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    VendorImsSetSwitch(req, 1);
}
static void VendorImsGetCapabilities(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_GET_CAPABILITIES, &m, sizeof(m)) < 0) {
        HRilImsCapability cap;
        memset(&cap, 0, sizeof(cap));
        cap.imsCapabilityType = 1;
        cap.enable = g_ims_reg[s];
        cap.rat = vendor_sanitize_ims_tech(s, cap.enable, g_ims_reg_tech[s]);
        cap.status = cap.enable ? HRIL_IMS_SRV_FULL : HRIL_IMS_SRV_INACTIVE;
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&cap, sizeof(cap));
        }
    }
}
static void VendorImsSetRttSwitch(const ReqDataInfo *req, const int32_t *rttSwitch)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    __atomic_store_n(&g_ims_rtt_switch[s], rttSwitch ? (*rttSwitch ? 1 : 0) : 0, __ATOMIC_RELAXED);
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
    trigger_ims_reg_resync(s, 1);
}
static void VendorImsGetVonrSwitch(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_GET_VONR_SWITCH, &m, sizeof(m)) < 0) {
        int32_t v = g_vonr_switch[s];
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&v, sizeof(v));
        }
    }
}

static void VendorImsGetSmsConfig(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims_int32(req, HRIL_ERR_INVALID_PARAMETER, 0); return; }
    int s = clamp_slot(req->slotId);
    if (!ims_is_enabled()) {
        int32_t v = 0;
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&v, sizeof(v));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_GET_SMS_CONFIG, &m, sizeof(m)) < 0) {
        int32_t v = effective_ims_sms_cfg(s);
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, (const uint8_t *)&v, sizeof(v));
        }
    }
}

static void VendorImsSetSmsConfig(const ReqDataInfo *req, int32_t enable)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    int32_t en = enable ? 1 : 0;
    pthread_mutex_lock(&g_lock);
    __atomic_store_n(&g_ims_sms_cfg[s], en, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_lock);
    struct dijun_ril_req_base m = fill_req_base(req, en);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_SET_IMS_SMS_CONFIG, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
        trigger_ims_reg_resync(s, 0);
    }
}

static void VendorImsSendSms(const ReqDataInfo *req, const HRilImsSmsMessage *data, size_t dataLen)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    if (!data || !is_plausible_user_ptr(data, sizeof(int32_t)) || dataLen < sizeof(HRilImsSmsMessage)) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    /* .115 libhril_ext.z.so::HRilIms::SendImsSms (0x34f08..0x34fa8) allocates gsmMessage={smscPdu, pdu} at +0x10
     * and frees both the array and strings on return, so validate and deep-copy synchronously. */
    char * const *msg_arr = data->message.gsmMessage;
    if (!is_plausible_user_ptr(msg_arr, sizeof(void *))) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    const char *smsc_ptr = msg_arr[0];
    const char *pdu_ptr = msg_arr[1];
    struct dijun_ril_sms_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, data->msgRef);
    int bad_smsc = 0;
    int bad_pdu = 0;
    copy_cstr_checked(m.smsc_pdu, sizeof(m.smsc_pdu), smsc_ptr, &bad_smsc);
    if (!pdu_ptr) {
        bad_pdu = 1;
    } else {
        copy_cstr_checked(m.pdu, sizeof(m.pdu), pdu_ptr, &bad_pdu);
    }
    if (bad_smsc || bad_pdu || !m.pdu[0]) {
        fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    m.tech = (data->tech == 2) ? 2 : 1; /* wire: 1 = 3GPP, 2 = 3GPP2 */
    m.retry = data->retry ? 1 : 0;
    m.msg_ref = data->msgRef;
    m.expect_more = 0;
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_SEND_IMS_SMS, &m, sizeof(m)) < 0) {
        fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorImsSetServiceForSms(const ReqDataInfo *req, const int32_t *data, size_t dataLen)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    if (data && dataLen >= sizeof(int32_t)) {
        g_ims_service_for_sms[s] = *data ? 1 : 0;
    }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
}

static void VendorImsSetLongMessage(const ReqDataInfo *req, const int32_t *data, size_t dataLen)
{
    (void)data;
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
}

static void VendorImsGetDmSms(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        const char *dm = g_ims_dm_sms[s];
        g_report_ext.OnImsReport(s, &ri,
            dm[0] ? (const uint8_t *)dm : NULL,
            dm[0] ? strlen(dm) : 0);
    }
}

static void VendorImsSetDmSms(const ReqDataInfo *req, const char *sms, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    if (sms && len > 0) {
        size_t n = len < sizeof(g_ims_dm_sms[s]) - 1 ? len : sizeof(g_ims_dm_sms[s]) - 1;
        memcpy(g_ims_dm_sms[s], sms, n);
        g_ims_dm_sms[s][n] = '\0';
    } else if (sms) {
        copy_cstr(g_ims_dm_sms[s], sizeof(g_ims_dm_sms[s]), sms);
    }
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
}

static void VendorImsSetVideoRingBackToneSwitch(const ReqDataInfo *req, const int32_t *data, size_t dataLen)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    int32_t sw = (data && dataLen >= sizeof(int32_t)) ? (*data ? 1 : 0) : 0;
    g_ims_vrbt_switch[s] = sw;
    struct dijun_ril_req_base m = fill_req_base(req, sw);
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
    }
}

/* [68] +0x220: verified .115 libhril_ext.z.so::HRilIms::ImsSetNewCallSwitch (0x32df8, reqId=3071)
 * -> AddImsResponseToMap (0x2fecc) maps 0xbff to HRilIms::CommonResponse (NULL, 0). */
static void VendorImsSetNewCallSwitch(const ReqDataInfo *req, int32_t enable)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    int32_t sw = enable ? 1 : 0;
    pthread_mutex_lock(&g_lock);
    g_ims_new_call_switch[s] = sw;
    pthread_mutex_unlock(&g_lock);
    if (g_has_report_ext && g_report_ext.OnImsReport) {
        ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
        g_report_ext.OnImsReport(s, &ri, NULL, 0);
    }
}

static void VendorImsSetImsvtCapability(const ReqDataInfo *req, int32_t cap1, int32_t cap2)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_ims(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (!ims_is_enabled()) { fail_report_ims(req, HRIL_ERR_RADIO_NOT_AVAILABLE); return; }
    int s = clamp_slot(req->slotId);
    g_ims_vt_cap[s][0] = cap1;
    g_ims_vt_cap[s][1] = cap2;
    struct dijun_ril_imsvt_cap_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, cap1);
    m.cap1 = cap1;
    m.cap2 = cap2;
    if (g_at_mode || send_ril_req(req, DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = g_at_mode ? (ReqDataInfo *)req : take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnImsReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnImsReport(s, &ri, NULL, 0);
        }
    }
}

/* ==================== R2 Extension Subtables (Card / DataService / NetworkExt) ==================== */

static int at_fetch_iccid(int s, char *out, size_t cap)
{
    if (!out || cap == 0) return -1;
    out[0] = '\0';
    char resp[512];
    if (at_transact(s, "AT+CCID", resp, sizeof(resp)) == 0) {
        extract_first_token_line(resp, "+CCID", out, cap);
    }
    if (!out[0] && at_transact(s, "AT+ICCID", resp, sizeof(resp)) == 0) {
        extract_first_token_line(resp, "+ICCID", out, cap);
    }
    if (!out[0] && at_transact(s, "AT+CRSM=176,12258,0,0,10,,\"3F00\"", resp, sizeof(resp)) == 0) {
        int32_t sw1 = 0, sw2 = 0;
        char hex[128];
        hex[0] = '\0';
        parse_crsm_response_c(resp, &sw1, &sw2, hex, sizeof(hex));
        if (hex[0]) {
            bcd_iccid_hex_to_ascii(hex, out, cap);
        }
    }
    if (out[0]) {
        pthread_mutex_lock(&g_lock);
        copy_cstr(g_cached_iccid[s], sizeof(g_cached_iccid[s]), out);
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    return -1;
}

static void VendorCardGetIccid(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_card(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char iccid[64];
        int rc = at_fetch_iccid(s, iccid, sizeof(iccid));
        if (rc != 0) {
            pthread_mutex_lock(&g_lock);
            copy_cstr(iccid, sizeof(iccid), g_cached_iccid[s]);
            pthread_mutex_unlock(&g_lock);
            rc = iccid[0] ? 0 : -1;
        }
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE);
            g_report_ext.OnCardReport(
                s, &ri,
                (rc == 0 && iccid[0]) ? (const uint8_t *)iccid : NULL,
                (rc == 0 && iccid[0]) ? strlen(iccid) : 0);
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_ICCID, &m, sizeof(m)) < 0) {
        char cached[32];
        cached[0] = '\0';
        pthread_mutex_lock(&g_lock);
        copy_cstr(cached, sizeof(cached), g_cached_iccid[s]);
        pthread_mutex_unlock(&g_lock);
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            if (cached[0]) {
                ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
                g_report_ext.OnCardReport(s, &ri, (const uint8_t *)cached, strlen(cached));
            } else {
                ReportInfo ri = make_resp_info(orig, HRIL_ERR_RADIO_NOT_AVAILABLE);
                g_report_ext.OnCardReport(s, &ri, NULL, 0);
            }
        }
    }
}

static void VendorCardGetSimMatchedFileFromRilCache(const ReqDataInfo *req, int32_t fileId)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_card(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char cmd[128], resp[1024], hex[544];
        hex[0] = '\0';
        const char *path = (fileId == 0x2FE2) ? "3F00" : "3F007FFF";
        int p3 = (fileId == 0x2FE2) ? 10 : ((fileId == 0x6FAD) ? 4 : 0);
        snprintf(cmd, sizeof(cmd), "AT+CRSM=176,%d,0,0,%d,,\"%s\"", fileId, p3, path);
        int rc = at_transact(s, cmd, resp, sizeof(resp));
        HRilSimMatchedFileResponse out;
        memset(&out, 0, sizeof(out));
        out.fileId = fileId;
        if (rc == 0) {
            parse_crsm_response_c(resp, &out.sw1, &out.sw2, hex, sizeof(hex));
            out.result = (out.sw1 == 0x90 && out.sw2 == 0x00 && hex[0] != '\0') ? 1 : 0;
        }
        out.response = hex;
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnCardReport(s, &ri, (const uint8_t *)&out, sizeof(out));
        }
        return;
    }
    struct dijun_ril_sim_matched_file_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, fileId);
    m.file_id = fileId;
    if (send_ril_req_seq_aux(req, DIJUN_RIL_OP_GET_SIM_MATCHED_FILE, &m, sizeof(m), NULL, fileId) < 0) {
        if (g_has_report_ext && g_report_ext.OnCardReport) {
            HRilSimMatchedFileResponse out;
            memset(&out, 0, sizeof(out));
            out.result = 0;
            out.fileId = fileId;
            out.response = "";
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnCardReport(s, &ri, (const uint8_t *)&out, sizeof(out));
        }
    }
}

static void VendorDataServiceSendBoosterRaw(const ReqDataInfo *req, const uint8_t *data, uint32_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data_service(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        if (g_has_report_ext && g_report_ext.OnDataServiceReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnDataServiceReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_booster_raw_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, (int32_t)len);
    uint32_t cpy = (data && len > 0) ? ((len <= sizeof(m.data)) ? len : (uint32_t)sizeof(m.data)) : 0u;
    m.data_len = cpy;
    if (cpy > 0) {
        memcpy(m.data, data, cpy);
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SEND_BOOSTER_RAW, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnDataServiceReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnDataServiceReport(s, &ri, NULL, 0);
        }
    }
}

static void VendorNetworkExtSetTime(const ReqDataInfo *req, const HRilSetTimeInfo *data)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_ext_network(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        if (g_has_report_ext && g_report_ext.OnNetworkReport) {
            ReportInfo ri = make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS);
            g_report_ext.OnNetworkReport(s, &ri, NULL, 0);
        }
        return;
    }
    struct dijun_ril_set_time_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, 0);
    if (data) {
        copy_cstr(m.str0, sizeof(m.str0), data->str0);
        copy_cstr(m.str1, sizeof(m.str1), data->str1);
        copy_cstr(m.str2, sizeof(m.str2), data->str2);
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SET_TIME, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report_ext && g_report_ext.OnNetworkReport) {
            ReportInfo ri = make_resp_info(orig, HRIL_ERR_SUCCESS);
            g_report_ext.OnNetworkReport(s, &ri, NULL, 0);
        }
    }
}

static void VendorSendGsmSms(const ReqDataInfo *req, const char * const *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!is_plausible_user_ptr(data, sizeof(void *)) || len == 0) {
        fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int expect_more = (req->request == HREQ_SMS_SEND_SMS_MORE_MODE) ? 1 : 0;
    struct dijun_ril_sms_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, expect_more);
    m.tech = 1;
    m.expect_more = expect_more;
    int bad_smsc = 0;
    int bad_pdu = 0;
    if (len >= 2) {
        copy_cstr_checked(m.smsc_pdu, sizeof(m.smsc_pdu), data[0], &bad_smsc);
        if (!data[1]) {
            bad_pdu = 1;
        } else {
            copy_cstr_checked(m.pdu, sizeof(m.pdu), data[1], &bad_pdu);
        }
    } else {
        if (!data[0]) {
            bad_pdu = 1;
        } else {
            copy_cstr_checked(m.pdu, sizeof(m.pdu), data[0], &bad_pdu);
        }
    }
    if (bad_smsc || bad_pdu || !m.pdu[0]) {
        fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    uint16_t op = expect_more ? DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE : DIJUN_RIL_OP_SEND_GSM_SMS;
    if (send_ril_req(req, op, &m, sizeof(m)) < 0) {
        fail_report_sms_send_resp(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSendCdmaSms(const ReqDataInfo *req, const char *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    if (!is_plausible_user_ptr(data, 1u)) {
        fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    struct dijun_ril_sms_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, 0);
    m.tech = 2;
    if (len > 0) {
        if (len >= sizeof(m.pdu)) {
            fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
            return;
        }
        memcpy(m.pdu, data, len);
        m.pdu[len] = '\0';
        if (strnlen(m.pdu, sizeof(m.pdu)) == 0) {
            fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
            return;
        }
    } else {
        int bad_cdma = 0;
        copy_cstr_checked(m.pdu, sizeof(m.pdu), data, &bad_cdma);
        if (bad_cdma || !m.pdu[0]) {
            fail_report_sms_send_resp(req, HRIL_ERR_INVALID_PARAMETER);
            return;
        }
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SEND_CDMA_SMS, &m, sizeof(m)) < 0) {
        fail_report_sms_send_resp(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSendSmsAck(const ReqDataInfo *req, const int32_t *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    /* .115 libhril.z.so:0x900fc passes len=4 even for 2-int RequestWithInts; never read data[1] unless len >= 8 */
    int32_t ok = (data && len >= sizeof(int32_t)) ? (data[0] ? 1 : 0) : 1;
    int32_t cause = (data && len >= 2 * sizeof(int32_t)) ? data[1] : (ok ? 0 : 0xff);
    struct dijun_ril_sms_ack_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, ok);
    m.success = ok;
    m.cause = cause;
    m.is_cdma = 0;
    if (g_at_mode) {
        int s = clamp_slot(req->slotId);
        char resp[128];
        int at_rc = at_transact(s, ok ? "AT+CNMA=1" : "AT+CNMA=2", resp, sizeof(resp));
        (void)at_rc;
        RIL_LOGI("[SMS-ACK] tx at_mode slot=%d serial=%d ok=%d cause=%d rc=%d",
                 s, req->serial, ok, cause, at_rc);
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
        }
        return;
    }
    RIL_LOGI("[SMS-ACK] tx gsm slot=%d serial=%d ok=%d cause=%d len=%zu",
             clamp_slot(req->slotId), req->serial, ok, cause, len);
    if (send_ril_req(req, DIJUN_RIL_OP_SEND_SMS_ACK, &m, sizeof(m)) < 0) {
        RIL_LOGE("[SMS-ACK] tx gsm send_ril_req failed slot=%d serial=%d",
                 clamp_slot(req->slotId), req->serial);
        fail_report_sms(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSendCdmaSmsAck(const ReqDataInfo *req, const HRilCdmaSmsAck *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int32_t ok = 1;
    int32_t cause = 0;
    if (data && len >= sizeof(int32_t)) {
        ok = (data->errorClass == 0) ? 1 : 0;
        if (len >= sizeof(HRilCdmaSmsAck)) {
            cause = data->causeCode;
        }
    }
    struct dijun_ril_sms_ack_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, ok);
    m.success = ok;
    m.cause = cause;
    m.is_cdma = 1;
    RIL_LOGI("[SMS-ACK] tx cdma slot=%d serial=%d ok=%d cause=%d len=%zu",
             clamp_slot(req->slotId), req->serial, ok, cause, len);
    if (send_ril_req(req, DIJUN_RIL_OP_SEND_CDMA_SMS_ACK, &m, sizeof(m)) < 0) {
        RIL_LOGE("[SMS-ACK] tx cdma send_ril_req failed slot=%d serial=%d",
                 clamp_slot(req->slotId), req->serial);
        fail_report_sms(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorGetSmscAddr(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_smsc_addr(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        char resp[256], addr[64];
        addr[0] = '\0';
        if (at_transact(s, "AT+CSCA?", resp, sizeof(resp)) == 0) {
            char line[128];
            extract_first_token_line(resp, "+CSCA", line, sizeof(line));
            char *q1 = strchr(line, '"');
            char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
            if (q1 && q2 && q2 > q1 + 1) {
                size_t n = (size_t)(q2 - q1 - 1);
                if (n >= sizeof(addr)) n = sizeof(addr) - 1;
                memcpy(addr, q1 + 1, n);
                addr[n] = '\0';
            }
        }
        HRilServiceCenterAddress sc;
        memset(&sc, 0, sizeof(sc));
        sc.tosca = (addr[0] == '+') ? 145 : 129;
        sc.address = addr;
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sc, sizeof(sc));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_SMSC_ADDR, &m, sizeof(m)) < 0) {
        char empty_addr[] = "";
        HRilServiceCenterAddress sc;
        memset(&sc, 0, sizeof(sc));
        sc.tosca = 145;
        sc.address = empty_addr;
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info(orig, HRIL_ERR_SUCCESS),
                (const uint8_t *)&sc, sizeof(sc));
        }
    }
}

static void VendorSetSmscAddr(const ReqDataInfo *req, const HRilServiceCenterAddress *data, size_t dataLen)
{
    (void)dataLen;
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    const char *addr = (data && data->address) ? data->address : "";
    int32_t tosca = data ? data->tosca : ((addr[0] == '+') ? 145 : 129);
    if (g_at_mode) {
        char cmd[128], resp[128];
        int rc = 0;
        if (addr[0]) {
            snprintf(cmd, sizeof(cmd), "AT+CSCA=\"%s\",%d", addr, tosca);
            rc = at_transact(s, cmd, resp, sizeof(resp));
        }
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info((ReqDataInfo *)req,
                rc == 0 ? HRIL_ERR_SUCCESS : HRIL_ERR_GENERIC_FAILURE), NULL, 0);
        }
        return;
    }
    struct dijun_ril_smsc_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, tosca);
    m.tosca = tosca;
    copy_cstr(m.address, sizeof(m.address), addr);
    if (send_ril_req(req, DIJUN_RIL_OP_SET_SMSC_ADDR, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info(orig, HRIL_ERR_SUCCESS), NULL, 0);
        }
    }
}

static void ok_empty_report_base(HRilReportCbFn cb, const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_common(cb, req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_has_report && cb) {
        cb(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS), NULL, 0);
    }
}

static void VendorSimSendSimMatchedOperatorInfo(const ReqDataInfo *req, const HRilNcfgOperatorInfo *data, size_t len)
{
    (void)data;
    (void)len;
    ok_empty_report_base(g_report.OnSimReport, req);
    if (req && valid_slot(req->slotId)) {
        trigger_ims_reg_resync(clamp_slot(req->slotId), 1);
    }
}

static void VendorSimStkIsReady(const ReqDataInfo *req)
{
    ok_empty_report_base(g_report.OnSimReport, req);
}

static void VendorSetRadioProtocol(const ReqDataInfo *req, const void *data)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_radio_protocol(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    HRilRadioProtocol rp;
    memset(&rp, 0, sizeof(rp));
    if (is_plausible_user_ptr(data, sizeof(int32_t))) {
        memcpy(&rp, data, sizeof(rp));
    } else {
        rp.sessionId = 1;
        rp.phase = 0;
        rp.technology = 0x163a;
        rp.modemId = s;
    }
    rp.status = 0;
    if (g_has_report && g_report.OnSimReport) {
        g_report.OnSimReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                             (const uint8_t *)&rp, sizeof(rp));
    }
}

static void VendorSimGetPrimarySlot(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim_int32(req, HRIL_ERR_INVALID_PARAMETER, 0);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t primary = __atomic_load_n(&g_primary_slot, __ATOMIC_RELAXED);
    if (g_has_report && g_report.OnSimReport) {
        g_report.OnSimReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                             (const uint8_t *)&primary, sizeof(primary));
    }
}

static void VendorSimSetPrimarySlot(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sim(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    __atomic_store_n(&g_primary_slot, s, __ATOMIC_RELAXED);
    ok_empty_report_base(g_report.OnSimReport, req);
    trigger_ims_reg_resync(s, 1);
}

static void VendorSmsGetCBConfig(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_cb_config(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        HRilCBConfigInfo items[DIJUN_RIL_MAX_CB_RANGES];
        memset(items, 0, sizeof(items));
        uint32_t cnt = 0;
        pthread_mutex_lock(&g_lock);
        cnt = g_cb_cfg_count[s];
        if (cnt > DIJUN_RIL_MAX_CB_RANGES) cnt = DIJUN_RIL_MAX_CB_RANGES;
        if (cnt > 0) memcpy(items, g_cb_cfg_cache[s], cnt * sizeof(HRilCBConfigInfo));
        pthread_mutex_unlock(&g_lock);
        uint32_t out_cnt = (cnt > 0) ? cnt : 1u;
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                                 (const uint8_t *)items, (size_t)out_cnt * sizeof(HRilCBConfigInfo));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_CB_CONFIG, &m, sizeof(m)) < 0) {
        fail_report_cb_config(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSmsGetCdmaCBConfig(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_cdma_cb_config(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode) {
        HRilCdmaCBConfigInfo cb;
        memset(&cb, 0, sizeof(cb));
        pthread_mutex_lock(&g_lock);
        if (g_cdma_cb_cfg_count[s] > 0) {
            cb = g_cdma_cb_cfg_cache[s][0];
        }
        pthread_mutex_unlock(&g_lock);
        if (g_has_report && g_report.OnSmsReport) {
            g_report.OnSmsReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                                 (const uint8_t *)&cb, sizeof(cb));
        }
        return;
    }
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (send_ril_req(req, DIJUN_RIL_OP_GET_CDMA_CB_CONFIG, &m, sizeof(m)) < 0) {
        fail_report_cdma_cb_config(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorDataGetLinkCapability(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    HRilLinkCapability cap;
    memset(&cap, 0, sizeof(cap));
    cap.supportDownBandwidthKbps = 1000000;
    cap.supportUpBandwidthKbps = 100000;
    if (g_has_report && g_report.OnDataReport) {
        g_report.OnDataReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                              (const uint8_t *)&cap, sizeof(cap));
    }
}

static void VendorDataGetLinkBandwidthInfo(const ReqDataInfo *req, int32_t cid)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    HRilLinkBandwidthInfo bw;
    memset(&bw, 0, sizeof(bw));
    bw.cid = (cid > 0) ? cid : 1;
    if (g_has_report && g_report.OnDataReport) {
        g_report.OnDataReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                              (const uint8_t *)&bw, sizeof(bw));
    }
}

static void VendorDataCleanAllConnections(const ReqDataInfo *req)
{
    ok_empty_report_base(g_report.OnDataReport, req);
}

static void VendorDataSliceOkData(const ReqDataInfo *req, const void *data)
{
    (void)data;
    ok_empty_report_base(g_report.OnDataReport, req);
}

static void VendorDataSliceOkReqOnly(const ReqDataInfo *req)
{
    ok_empty_report_base(g_report.OnDataReport, req);
}

static void VendorGetPhysicalChannelConfig(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_phy_chnl_cfg(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    struct dijun_ril_req_base m = fill_req_base(req, 0);
    if (!g_at_mode && send_ril_req(req, DIJUN_RIL_OP_GET_PHY_CHNL_CFG, &m, sizeof(m)) == 0) {
        return;
    }
    emit_phy_chnl_list_report(s, (ReqDataInfo *)req, 0, HRIL_ERR_SUCCESS);
}

static void VendorDataSetDataProfileInfo(const ReqDataInfo *req, const HRilDataInfo *data, int32_t count)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_data(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (g_at_mode || !data || count <= 0) {
        ok_empty_report_base(g_report.OnDataReport, req);
        return;
    }
    struct dijun_ril_set_data_profile_req m;
    memset(&m, 0, sizeof(m));
    int32_t lim = count;
    if (lim > DIJUN_RIL_MAX_DATA_PROFILES) {
        lim = DIJUN_RIL_MAX_DATA_PROFILES;
    }
    m.base = fill_req_base(req, lim);
    m.count = (uint32_t)lim;
    for (int32_t i = 0; i < lim; ++i) {
        struct dijun_ril_data_profile_item_wire *it = &m.items[i];
        it->profile_id = data[i].cid;
        it->auth_type = data[i].verType;
        it->apn_types_bitmap = 0;
        it->flags = 0;
        copy_cstr(it->apn, sizeof(it->apn), data[i].apn);
        copy_cstr(it->protocol, sizeof(it->protocol), data[i].type);
        copy_cstr(it->username, sizeof(it->username), data[i].userName);
        copy_cstr(it->password, sizeof(it->password), data[i].password);
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SET_DATA_PROFILE, &m, sizeof(m)) < 0) {
        ReqDataInfo *orig = take_pending_req(s, req->serial, (ReqDataInfo *)req);
        if (g_has_report && g_report.OnDataReport) {
            g_report.OnDataReport(s, make_resp_info(orig, HRIL_ERR_SUCCESS), NULL, 0);
        }
    }
}

static void VendorDataSendDataPerformanceMode(const ReqDataInfo *req, const HRilDataPerformanceInfo *data)
{
    (void)data;
    ok_empty_report_base(g_report.OnDataReport, req);
}

static void VendorDataSendDataSleepMode(const ReqDataInfo *req, const HRilDataSleepInfo *data)
{
    (void)data;
    ok_empty_report_base(g_report.OnDataReport, req);
}

static void VendorSmsSetCBConfig(const ReqDataInfo *req, const void *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (!data || len < sizeof(HRilCBConfigInfo)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    size_t raw_cnt = len / sizeof(HRilCBConfigInfo);
    uint32_t cnt = (raw_cnt > DIJUN_RIL_MAX_CB_RANGES) ? DIJUN_RIL_MAX_CB_RANGES : (uint32_t)raw_cnt;
    const HRilCBConfigInfo *src = (const HRilCBConfigInfo *)data;

    struct dijun_ril_set_cb_config_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, (int32_t)cnt);
    m.count = cnt;
    uint32_t any_selected = 0;
    HRilCBConfigInfo local_cache[DIJUN_RIL_MAX_CB_RANGES];
    memset(local_cache, 0, sizeof(local_cache));
    for (uint32_t i = 0; i < cnt; ++i) {
        int32_t f_mid = src[i].fromServiceId;
        int32_t t_mid = src[i].toServiceId;
        if (f_mid > t_mid) { int32_t tmp = f_mid; f_mid = t_mid; t_mid = tmp; }
        int32_t f_dcs = src[i].fromCodeScheme;
        int32_t t_dcs = src[i].toCodeScheme;
        if (f_dcs > t_dcs) { int32_t tmp = f_dcs; f_dcs = t_dcs; t_dcs = tmp; }
        uint8_t sel = src[i].selected ? 1u : 0u;
        if (sel) any_selected = 1u;
        m.items[i].from_service_id  = f_mid;
        m.items[i].to_service_id    = t_mid;
        m.items[i].from_code_scheme = f_dcs;
        m.items[i].to_code_scheme   = t_dcs;
        m.items[i].selected         = sel;

        local_cache[i].fromServiceId  = f_mid;
        local_cache[i].toServiceId    = t_mid;
        local_cache[i].fromCodeScheme = f_dcs;
        local_cache[i].toCodeScheme   = t_dcs;
        local_cache[i].selected       = sel;
    }
    m.activate = any_selected;

    pthread_mutex_lock(&g_lock);
    g_cb_cfg_count[s] = cnt;
    memcpy(g_cb_cfg_cache[s], local_cache, cnt * sizeof(HRilCBConfigInfo));
    pthread_mutex_unlock(&g_lock);

    if (g_at_mode) {
        ok_empty_report_base(g_report.OnSmsReport, req);
        return;
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SET_CB_CONFIG, &m, sizeof(m)) < 0) {
        fail_report_sms(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorSmsSetCdmaCBConfig(const ReqDataInfo *req, const void *data, size_t len)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    if (!data || len < sizeof(HRilCdmaCBConfigInfo)) {
        fail_report_sms(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    size_t raw_cnt = len / sizeof(HRilCdmaCBConfigInfo);
    uint32_t cnt = (raw_cnt > DIJUN_RIL_MAX_CB_RANGES) ? DIJUN_RIL_MAX_CB_RANGES : (uint32_t)raw_cnt;
    const HRilCdmaCBConfigInfo *src = (const HRilCdmaCBConfigInfo *)data;

    struct dijun_ril_set_cdma_cb_config_req m;
    memset(&m, 0, sizeof(m));
    m.base = fill_req_base(req, (int32_t)cnt);
    m.count = cnt;
    uint32_t any_checked = 0;
    HRilCdmaCBConfigInfo local_cache[DIJUN_RIL_MAX_CB_RANGES];
    memset(local_cache, 0, sizeof(local_cache));
    for (uint32_t i = 0; i < cnt; ++i) {
        uint8_t chk = src[i].checked ? 1u : 0u;
        if (chk) any_checked = 1u;
        m.items[i].service  = src[i].service;
        m.items[i].language = src[i].language;
        m.items[i].checked  = chk;

        local_cache[i].service  = src[i].service;
        local_cache[i].language = src[i].language;
        local_cache[i].checked  = chk;
    }
    m.activate = any_checked;

    pthread_mutex_lock(&g_lock);
    g_cdma_cb_cfg_count[s] = cnt;
    memcpy(g_cdma_cb_cfg_cache[s], local_cache, cnt * sizeof(HRilCdmaCBConfigInfo));
    pthread_mutex_unlock(&g_lock);

    if (g_at_mode) {
        ok_empty_report_base(g_report.OnSmsReport, req);
        return;
    }
    if (send_ril_req(req, DIJUN_RIL_OP_SET_CDMA_CB_CONFIG, &m, sizeof(m)) < 0) {
        fail_report_sms(req, HRIL_ERR_RADIO_NOT_AVAILABLE);
    }
}

static void VendorCallGetCallPreferenceMode(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_call_int32(req, HRIL_ERR_INVALID_PARAMETER, 0); return; }
    int s = clamp_slot(req->slotId);
    int32_t mode = __atomic_load_n(&g_call_pref_mode[s], __ATOMIC_RELAXED);
    if (g_has_report && g_report.OnCallReport) {
        g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                              (const uint8_t *)&mode, sizeof(mode));
    }
}

static void VendorCallSetCallPreferenceMode(const ReqDataInfo *req, int32_t mode)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_call(req, HRIL_ERR_INVALID_PARAMETER); return; }
    int s = clamp_slot(req->slotId);
    __atomic_store_n(&g_call_pref_mode[s], mode, __ATOMIC_RELAXED);
    ok_empty_report_base(g_report.OnCallReport, req);
}

static void VendorCallGetEmergencyCallList(const ReqDataInfo *req)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_call(req, HRIL_ERR_INVALID_PARAMETER); return; }
    int s = clamp_slot(req->slotId);
    static const char *kDefaultNums[6] = {"110", "119", "120", "122", "112", "911"};
    static const int32_t kDefaultCats[6] = {1, 2, 4, 8, 0, 0};
    static const int32_t kDefaultSimPresent[6] = {1, 1, 1, 1, 0, 0};
    DijunEmergencyEntry local_entries[32];
    HRilEmergencyInfo out[32];
    memset(local_entries, 0, sizeof(local_entries));
    memset(out, 0, sizeof(out));
    pthread_mutex_lock(&g_lock);
    int32_t n = g_emergency_count[s];
    if (n > 0 && n <= 32) {
        for (int32_t i = 0; i < n; ++i) {
            local_entries[i] = g_emergency_cache[s][i];
        }
    } else {
        n = 6;
        for (int32_t i = 0; i < n; ++i) {
            local_entries[i].index = i + 1;
            local_entries[i].total = n;
            local_entries[i].category = kDefaultCats[i];
            local_entries[i].simpresent = kDefaultSimPresent[i];
            local_entries[i].abnormalService = 0;
            snprintf(local_entries[i].eccNum, sizeof(local_entries[i].eccNum), "%s", kDefaultNums[i]);
            snprintf(local_entries[i].mcc, sizeof(local_entries[i].mcc), "460");
        }
    }
    pthread_mutex_unlock(&g_lock);
    for (int32_t i = 0; i < n; ++i) {
        out[i].index = local_entries[i].index;
        out[i].total = local_entries[i].total;
        out[i].eccNum = local_entries[i].eccNum;
        out[i].category = local_entries[i].category;
        out[i].simpresent = local_entries[i].simpresent;
        out[i].mcc = local_entries[i].mcc;
        out[i].abnormalService = local_entries[i].abnormalService;
    }
    if (g_has_report && g_report.OnCallReport) {
        g_report.OnCallReport(s, make_resp_info((ReqDataInfo *)req, HRIL_ERR_SUCCESS),
                              (const uint8_t *)out, (size_t)n * sizeof(HRilEmergencyInfo));
    }
}

static void VendorCallSetEmergencyCallList(const ReqDataInfo *req, const HRilEmergencyInfo *data, int32_t count)
{
    if (!req) return;
    if (!valid_slot(req->slotId)) { fail_report_call(req, HRIL_ERR_INVALID_PARAMETER); return; }
    if (count < 0 || (count > 0 && !data)) {
        fail_report_call(req, HRIL_ERR_INVALID_PARAMETER);
        return;
    }
    int s = clamp_slot(req->slotId);
    int32_t n = (count > 32) ? 32 : count;
    pthread_mutex_lock(&g_lock);
    memset(g_emergency_cache[s], 0, sizeof(g_emergency_cache[s]));
    g_emergency_count[s] = n;
    for (int32_t i = 0; i < n; ++i) {
        g_emergency_cache[s][i].index = (data[i].index > 0) ? data[i].index : (i + 1);
        g_emergency_cache[s][i].total = (data[i].total > 0) ? data[i].total : n;
        g_emergency_cache[s][i].category = data[i].category;
        g_emergency_cache[s][i].simpresent = data[i].simpresent;
        g_emergency_cache[s][i].abnormalService = data[i].abnormalService;
        snprintf(g_emergency_cache[s][i].eccNum, sizeof(g_emergency_cache[s][i].eccNum), "%s",
                 data[i].eccNum ? data[i].eccNum : "");
        snprintf(g_emergency_cache[s][i].mcc, sizeof(g_emergency_cache[s][i].mcc), "%s",
                 (data[i].mcc && data[i].mcc[0]) ? data[i].mcc : "460");
    }
    pthread_mutex_unlock(&g_lock);
    ok_empty_report_base(g_report.OnCallReport, req);
}

/* ==================== Static Subtables & Top-Level HRilOps ==================== */

static const HRilCallOps g_dijun_call_ops = {
    .GetCallList           = VendorGetCallList,
    .Dial                  = VendorDial,
    .Hangup                = VendorHangup,
    .Reject                = VendorReject,
    .Answer                = VendorAnswer,
    .GetClip               = VendorCallNoopReq,
    .SetClip               = VendorCallNoopInt,
    .HoldCall              = VendorHoldCall,
    .UnHoldCall            = VendorUnHoldCall,
    .SwitchCall            = VendorSwitchCall,
    .CombineConference     = VendorCallNoopInt,
    .SeparateConference    = VendorCallNoopTwoInt,
    .CallSupplement        = VendorCallNoopInt,
    .GetCallWaiting        = VendorCallNoopReq,
    .SetCallWaiting        = VendorCallNoopInt,
    .SetCallTransferInfo   = VendorCallNoopPtr,
    .GetCallTransferInfo   = VendorCallNoopInt,
    .GetCallRestriction    = VendorCallNoopStr,
    .SetCallRestriction    = VendorCallNoopPtr,
    .GetClir               = VendorCallNoopReq,
    .SetClir               = VendorCallNoopInt,
    .StartDtmf             = VendorStartDtmf,
    .SendDtmf              = VendorSendDtmf,
    .StopDtmf              = VendorStopDtmf,
    .GetCallPreferenceMode = VendorCallGetCallPreferenceMode,
    .SetCallPreferenceMode = VendorCallSetCallPreferenceMode,
    .SetUssd               = VendorCallNoopStr,
    .GetUssd               = VendorCallNoopReq,
    .SetMute               = VendorSetMute,
    .GetMute               = VendorGetMute,
    .GetEmergencyCallList  = VendorCallGetEmergencyCallList,
    .GetCallFailReason     = VendorGetCallFailReason,
    .SetEmergencyCallList  = VendorCallSetEmergencyCallList,
    .SetBarringPassword    = VendorCallNoopPtr,
    .CloseUnFinishedUssd   = VendorCallNoopReq,
    .SetVonrSwitch         = VendorSetVonrSwitch,
};

static const HRilSimOps g_dijun_sim_ops = {
    .GetSimStatus               = VendorGetSimStatus,
    .GetSimIO                   = VendorGetSimIO,
    .GetSimImsi                 = VendorGetSimImsi,
    .GetSimLockStatus           = VendorGetSimLockStatus,
    .UnlockPin                  = VendorUnlockPin,
    .SetActiveSim               = VendorSetActiveSim,
    .SimStkIsReady              = VendorSimStkIsReady,
    .GetRadioProtocol           = VendorGetRadioProtocol,
    .SetRadioProtocol           = VendorSetRadioProtocol,
    .SimOpenLogicalChannel      = VendorSimOpenLogicalChannel,
    .SimCloseLogicalChannel     = VendorSimCloseLogicalChannel,
    .SimTransmitApduLogicalChannel = VendorSimTransmitApduLogicalChannel,
    .SendSimMatchedOperatorInfo = VendorSimSendSimMatchedOperatorInfo,
    .GetPrimarySlot             = VendorSimGetPrimarySlot,
    .SetPrimarySlot             = VendorSimSetPrimarySlot,
};

static const HRilSmsOps g_dijun_sms_ops = {
    .SendGsmSms      = VendorSendGsmSms,
    .SendSmsAck      = VendorSendSmsAck,
    .SendCdmaSms     = VendorSendCdmaSms,
    .SendCdmaSmsAck  = VendorSendCdmaSmsAck,
    .SetSmscAddr     = VendorSetSmscAddr,
    .GetSmscAddr     = VendorGetSmscAddr,
    .SetCBConfig     = VendorSmsSetCBConfig,
    .GetCBConfig     = VendorSmsGetCBConfig,
    .GetCdmaCBConfig = VendorSmsGetCdmaCBConfig,
    .SetCdmaCBConfig = VendorSmsSetCdmaCBConfig,
};

static const HRilDataOps g_dijun_data_ops = {
    .SetInitApnInfo                        = VendorSetInitApnInfo,
    .ActivatePdpContext                    = VendorActivatePdpContext,
    .DeactivatePdpContext                  = VendorDeactivatePdpContext,
    .GetPdpContextList                     = VendorGetPdpContextList,
    .GetLinkBandwidthInfo                  = VendorDataGetLinkBandwidthInfo,
    .SetLinkBandwidthReportingRule         = VendorSetLinkBandwidthReportingRule,
    .SetDataProfileInfo                    = VendorDataSetDataProfileInfo,
    .SendDataPerformanceMode               = VendorDataSendDataPerformanceMode,
    .SendDataSleepMode                     = VendorDataSendDataSleepMode,
    .SetDataPermitted                      = VendorSetDataPermitted,
    .GetLinkCapability                     = VendorDataGetLinkCapability,
    .CleanAllConnections                   = VendorDataCleanAllConnections,
    .ActivatePdpContextWithApnTypes        = VendorActivatePdpContextWithApnTypes,
    .SendUrspDecodeResult                  = VendorDataSliceOkData,
    .SendUePolicySectionIdentifier         = VendorDataSliceOkData,
    .SendImsRsdList                        = VendorDataSliceOkData,
    .GetNetworkSliceAllowedNssai           = VendorDataSliceOkData,
    .GetNetworkSliceEhplmn                 = VendorDataSliceOkReqOnly,
    .ActivatePdpContextWithApnTypesforSlice = VendorActivatePdpContextWithApnTypesforSlice,
};

static const HRilNetworkOps g_dijun_network_ops = {
    .GetSignalStrength           = VendorGetSignalStrength,
    .GetCsRegStatus              = VendorGetCsRegStatus,
    .GetPsRegStatus              = VendorGetPsRegStatus,
    .GetOperatorInfo             = VendorGetOperatorInfo,
    .GetNeighboringCellInfoList  = VendorGetNeighboringCellInfoList,
    .GetCurrentCellInfo          = VendorGetCurrentCellInfo,
    .GetNetworkSearchInformation = VendorGetNetworkSearchInformation,
    .GetNetworkSelectionMode     = VendorGetNetworkSelectionMode,
    .SetNetworkSelectionMode     = VendorSetNetworkSelectionMode,
    .GetPreferredNetwork         = VendorGetPreferredNetwork,
    .SetPreferredNetwork         = VendorSetPreferredNetwork,
    .GetPhysicalChannelConfig    = VendorGetPhysicalChannelConfig,
    .SetLocateUpdates            = VendorSetLocateUpdates,
    .SetNotificationFilter       = VendorSetNotificationFilter,
    .SetDeviceState              = VendorSetDeviceState,
    .GetRrcConnectionState       = VendorGetRrcConnectionState,
    .SetNrOptionMode             = VendorSetNrOptionMode,
    .GetNrOptionMode             = VendorGetNrOptionMode,
    .GetNrSsbId                  = VendorGetNrSsbId,
};

static const HRilImsReq g_dijun_ims_ops = {
    .GetImsSwitch                              = VendorImsGetSwitch,
    .SetImsSwitch                              = VendorImsSetSwitch,
    .GetImsRegStatus                           = VendorImsGetRegStatus,
    .SetImsRegErrReport                        = VendorImsSetRegErrReport,
    .ImsDial                                   = VendorImsDial,
    .ImsHangup                                 = VendorImsHangup,
    .ImsReject                                 = VendorImsReject,
    .GetImsDomain                              = VendorImsGetDomain,
    .ImsRejectCallWithReason                   = VendorImsRejectWithReason,
    .ImsAnswer                                 = VendorImsAnswer,
    .ImsSwitchWaitingOrHoldingAndActive        = VendorImsSwitchCall,
    .SwitchImsWaitingOrHoldingAndActiveWithType = VendorImsSwitchCallWithType,
    .StartDtmf                                 = VendorImsStartDtmf,
    .SendDtmf                                  = VendorImsSendDtmf,
    .StopDtmf                                  = VendorImsStopDtmf,
    .GetCurrentImsCalls                        = VendorImsGetCurrentCalls,
    .ImsSetMute                                = VendorImsSetMute,
    .SetImsCallWaiting                         = VendorImsSetCallWaiting,
    .GetLastImsCallFailCause                   = VendorImsGetLastFailCause,
    .GetImsSmsConfig                           = VendorImsGetSmsConfig,
    .SetImsSmsConfig                           = VendorImsSetSmsConfig,
    .SendImsSms                                = VendorImsSendSms,
    .GetImsImpu                                = VendorImsGetImpu,
    .SetClir                                   = VendorImsSetClir,
    .Conference                                = VendorImsNoopSuccess,
    .SetImsvtCapability                        = VendorImsSetImsvtCapability,
    .GetVolteDomain                            = VendorImsGetVolteDomain,
    .GetVolteImpi                              = VendorImsGetVolteImpi,
    .HangupForegroundResumeBackground          = VendorImsHangupForegroundResumeBg,
    .HangupWaitingOrBackground                 = VendorImsHangupWaitingOrBackground,
    .RejCall                                   = VendorImsRejCall,
    .SetServiceForSms                          = VendorImsSetServiceForSms,
    .SetLongMessage                            = VendorImsSetLongMessage,
    .ImsGetClir                                = VendorImsGetClir,
    .ImsRegister                               = VendorImsRegister,
    .ImsGetDmSms                               = VendorImsGetDmSms,
    .ImsSetDmSms                               = VendorImsSetDmSms,
    .ImsSetVideoRingBackToneSwitch             = VendorImsSetVideoRingBackToneSwitch,
    .ImsSetNewCallSwitch                       = VendorImsSetNewCallSwitch,
    .GetImsCapabilities                        = VendorImsGetCapabilities,
    .ImsSetRttSwitch                           = VendorImsSetRttSwitch,
    .ImsAnswerVideo                            = VendorImsAnswerVideo,
    .SwitchImsVideoWaitingOrHoldingAndActive   = VendorImsSwitchVideoCall,
    .GetVonrSwitch                             = VendorImsGetVonrSwitch,
};

static const HRilCardReq g_dijun_card_ops = {
    .GetIccid                      = VendorCardGetIccid,
    .GetSimMatchedFileFromRilCache = VendorCardGetSimMatchedFileFromRilCache,
};

static const HRilDataServiceReq g_dijun_data_service_ops = {
    .SendBoosterRaw = VendorDataServiceSendBoosterRaw,
};

static const HRilNetworkExtReq g_dijun_network_ext_ops = {
    .SetTime = VendorNetworkExtSetTime,
};

static const HRilModemOps g_dijun_modem_ops = {
    .SetRadioState           = VendorSetRadioState,
    .GetRadioState           = VendorGetRadioState,
    .GetImei                 = VendorGetImei,
    .GetImeiSv               = VendorGetImeiSv,
    .GetMeid                 = VendorGetMeid,
    .GetVoiceRadioTechnology = VendorGetVoiceRadioTech,
    .GetBasebandVersion      = VendorGetBasebandVersion,
    .ShutDown                = VendorShutDown,
};

static const HRilOps g_dijun_hril_ops = {
    .version      = 0,
    .pad0         = 0,
    .callOps      = &g_dijun_call_ops,
    .simOps       = &g_dijun_sim_ops,
    .smsOps       = &g_dijun_sms_ops,
    .dataOps      = &g_dijun_data_ops,
    .networkOps   = &g_dijun_network_ops,
    .modemOps     = &g_dijun_modem_ops,
    .emcRescueOps = NULL,
};

static const HRilOpsExt g_dijun_hril_ops_ext = {
    .version        = 0,
    .imsOps         = &g_dijun_ims_ops,
    .dataServiceOps = &g_dijun_data_service_ops,
    .cardOps        = &g_dijun_card_ops,
    .networkExtOps  = &g_dijun_network_ext_ops,
};

static const HRilOpsExt g_dijun_hril_ops_ext_disabled = {
    .version        = 0,
    .imsOps         = NULL,
    .dataServiceOps = &g_dijun_data_service_ops,
    .cardOps        = &g_dijun_card_ops,
    .networkExtOps  = &g_dijun_network_ext_ops,
};

/* ==================== Exported Entry Points ==================== */

const HRilOps *RilInitOps(const struct HRilReport *reportOps)
{
    pthread_mutex_lock(&g_lock);
    if (reportOps) {
        g_report = *reportOps;
        g_has_report = 1;
    }
    detect_at_mode();
    __atomic_store_n(&g_stop_flag, 0, __ATOMIC_RELEASE);

    if (!g_at_mode && !g_rx_running) {
        if (pthread_create(&g_rx_thread, NULL, ril_rx_loop, NULL) == 0) {
            g_rx_running = 1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    nr_ca_publish_current();
    RIL_LOGI("RilInitOps initialized (w37-t800-ims-20261124-r3 at_mode=%d)", g_at_mode);
    return &g_dijun_hril_ops;
}

const HRilOpsExt *RilInitOpsExt(const struct HRilReportExt *reportOpsExt)
{
    int ims_en = ims_is_enabled();
    pthread_mutex_lock(&g_lock);
    if (reportOpsExt) {
        g_report_ext = *reportOpsExt;
        g_has_report_ext = 1;
    }
    detect_at_mode();
    __atomic_store_n(&g_stop_flag, 0, __ATOMIC_RELEASE);

    if (!g_at_mode && !g_rx_running) {
        if (pthread_create(&g_rx_thread, NULL, ril_rx_loop, NULL) == 0) {
            g_rx_running = 1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    RIL_LOGI("RilInitOpsExt initialized (w37-t800-ims-20261124-r3 ims_en=%d at_mode=%d)", ims_en, g_at_mode);
    return ims_en ? &g_dijun_hril_ops_ext : &g_dijun_hril_ops_ext_disabled;
}

void DijunRilRegisterAudioCallHook(DijunAudioCallStateHookFn fn)
{
    pthread_mutex_lock(&g_lock);
    g_audio_hook = fn;
    pthread_mutex_unlock(&g_lock);
}

int DijunRilDebugTriggerUnsol(int32_t slotId, uint16_t evtOpcode, const char *extra)
{
    struct dijun_ril_trigger_unsol_req m;
    memset(&m, 0, sizeof(m));
    m.base.slot_id = clamp_slot(slotId);
    m.target_evt_opcode = evtOpcode;
    copy_cstr(m.extra, sizeof(m.extra), extra);
    return send_ril_req(NULL, DIJUN_RIL_OP_DEBUG_TRIGGER_UNSOL, &m, sizeof(m));
}

int DijunRilDebugSetSimState(int32_t slotId, int32_t simState, const char *iccid, const char *imsi,
                             const char *opLong, const char *opShort, const char *opNum)
{
    struct dijun_ril_debug_sim_req m;
    memset(&m, 0, sizeof(m));
    m.base.slot_id = clamp_slot(slotId);
    m.sim_state = simState;
    m.sim_type = (simState == HRIL_SIM_READY) ? 2 : 0;
    copy_cstr(m.iccid, sizeof(m.iccid), iccid);
    copy_cstr(m.imsi, sizeof(m.imsi), imsi);
    copy_cstr(m.op_long, sizeof(m.op_long), opLong);
    copy_cstr(m.op_short, sizeof(m.op_short), opShort);
    copy_cstr(m.op_num, sizeof(m.op_num), opNum);
    return send_ril_req(NULL, DIJUN_RIL_OP_DEBUG_SET_SIM_STATE, &m, sizeof(m));
}

int DijunRilQueryBackendStatus(int32_t slotId, int32_t *outMode, int32_t *outSimState,
                               char *outBaseband, size_t bbCap, char *outImei, size_t imeiCap)
{
    struct dijun_ril_req_base req;
    memset(&req, 0, sizeof(req));
    req.slot_id = clamp_slot(slotId);

    pthread_mutex_lock(&g_sync_query_lock);
    g_status_query_done = 0;
    uint32_t seq = 0;
    int rc = send_ril_req_seq(NULL, DIJUN_RIL_OP_GET_BACKEND_STATUS, &req, sizeof(req), &seq);
    if (rc < 0) {
        pthread_mutex_unlock(&g_sync_query_lock);
        return rc;
    }
    g_status_query_seq = seq;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 2;
    while (!g_status_query_done) {
        int wrc = pthread_cond_timedwait(&g_sync_query_cv, &g_sync_query_lock, &ts);
        if (wrc == ETIMEDOUT) {
            pthread_mutex_unlock(&g_sync_query_lock);
            return -ETIMEDOUT;
        }
    }
    int s = clamp_slot(slotId);
    if (outMode) *outMode = g_status_query_resp.backend_mode;
    if (outSimState) *outSimState = g_status_query_resp.sim_state[s];
    if (outBaseband && bbCap > 0) copy_cstr(outBaseband, bbCap, g_status_query_resp.baseband);
    if (outImei && imeiCap > 0) {
        const char *chosen_imei = (s == 1 && g_status_query_resp.imei_slot1[0])
                                      ? g_status_query_resp.imei_slot1
                                      : g_status_query_resp.imei;
        copy_cstr(outImei, imeiCap, chosen_imei);
    }
    pthread_mutex_unlock(&g_sync_query_lock);
    return 0;
}

void DijunRilVendorShutdown(void)
{
    __atomic_store_n(&g_stop_flag, 1, __ATOMIC_RELEASE);
    pthread_t th = 0;
    int need_join = 0;

    pthread_mutex_lock(&g_lock);
    struct ril_cancel_ctx *old_cctx = ril_cancel_trigger_locked();
    struct ril_sock_handle *old_sh = ril_sock_invalidate_locked(NULL);
    if (g_rx_running) {
        th = g_rx_thread;
        g_rx_running = 0;
        need_join = 1;
    }
    pthread_mutex_unlock(&g_lock);

    ril_cancel_release(old_cctx);
    ril_sock_release(old_sh);

    if (need_join) {
        (void)pthread_join(th, NULL);
    }

    pthread_mutex_lock(&g_lock);
    while (g_active_io_ops > 0) {
        struct ril_cancel_ctx *more_cctx = ril_cancel_trigger_locked();
        struct ril_sock_handle *more_sh = ril_sock_invalidate_locked(NULL);
        if (more_cctx || more_sh) {
            pthread_mutex_unlock(&g_lock);
            ril_cancel_release(more_cctx);
            ril_sock_release(more_sh);
            pthread_mutex_lock(&g_lock);
            continue;
        }
        (void)pthread_cond_wait(&g_io_ops_cv, &g_lock);
    }
    struct ril_cancel_ctx *rem_cctx = g_cancel_cur;
    g_cancel_cur = NULL;
    struct ril_sock_handle *rem_sh = ril_sock_invalidate_locked(NULL);
    pthread_mutex_unlock(&g_lock);

    ril_cancel_release(rem_cctx);
    ril_sock_release(rem_sh);

    pthread_mutex_lock(&g_nr_ca_pub_lock);
    pthread_mutex_lock(&g_lock);
    memset(g_pending, 0, sizeof(g_pending));
    memset(g_rrc_connected, 0, sizeof(g_rrc_connected));
    memset(g_cached_imei, 0, sizeof(g_cached_imei));
    memset(g_cached_baseband, 0, sizeof(g_cached_baseband));
    memset(g_cached_iccid, 0, sizeof(g_cached_iccid));
    memset(g_nr_ca_active, 0, sizeof(g_nr_ca_active));
    memset(g_nr_ca_ps_rat, 0, sizeof(g_nr_ca_ps_rat));
    memset(g_nr_ca_ps_attached, 0, sizeof(g_nr_ca_ps_attached));
    for (int s = 0; s < HRIL_MAX_SLOTS; ++s) {
        g_nr_ca_radio_on[s] = 1;
    }
    memset(g_nr_ca_drop_deadline_ms, 0, sizeof(g_nr_ca_drop_deadline_ms));
    g_nr_ca_last_published[0] = '\0';
    g_has_report = 0;
    memset(&g_report, 0, sizeof(g_report));
    g_has_report_ext = 0;
    memset(&g_report_ext, 0, sizeof(g_report_ext));
    g_ims_reg[0] = 0;
    g_ims_reg[1] = 0;
    g_ims_reg_tech[0] = 0;
    g_ims_reg_tech[1] = 0;
    memset(g_last_cs_reg, 0, sizeof(g_last_cs_reg));
    memset(g_last_cs_reg_valid, 0, sizeof(g_last_cs_reg_valid));
    memset(g_last_ps_reg, 0, sizeof(g_last_ps_reg));
    memset(g_last_ps_reg_valid, 0, sizeof(g_last_ps_reg_valid));
#ifdef DIJUN_RIL_UNIT_TEST
    __atomic_store_n(&g_test_wifi_active_override, -1, __ATOMIC_RELEASE);
#endif
    g_ims_call_count[0] = 0;
    g_ims_call_count[1] = 0;
    memset(g_last_ims_resync_ms, 0, sizeof(g_last_ims_resync_ms));
    g_primary_slot = 0;
    memset(g_ims_vrbt_switch, 0, sizeof(g_ims_vrbt_switch));
    memset(g_ims_new_call_switch, 0, sizeof(g_ims_new_call_switch));
    memset(g_ims_vt_cap, 0, sizeof(g_ims_vt_cap));
    __atomic_store_n(&g_ims_sms_cfg[0], -1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ims_sms_cfg[1], -1, __ATOMIC_RELEASE);
    g_ims_sms_cap_denied[0] = 0;
    g_ims_sms_cap_denied[1] = 0;
    g_ims_service_for_sms[0] = 1;
    g_ims_service_for_sms[1] = 1;
    memset(g_ims_dm_sms, 0, sizeof(g_ims_dm_sms));
    memset(g_ims_vendor_cause, 0, sizeof(g_ims_vendor_cause));
    g_cs_call_fail_cause[0] = 16;
    g_cs_call_fail_cause[1] = 16;
    memset(g_sim_radio_proto_sent, 0, sizeof(g_sim_radio_proto_sent));
    memset(g_cell_cache, 0, sizeof(g_cell_cache));
    memset(g_phy_chnl_cache, 0, sizeof(g_phy_chnl_cache));
    memset(g_at_ims_call, 0, sizeof(g_at_ims_call));
    memset(g_cb_cfg_cache, 0, sizeof(g_cb_cfg_cache));
    memset(g_cb_cfg_count, 0, sizeof(g_cb_cfg_count));
    memset(g_cdma_cb_cfg_cache, 0, sizeof(g_cdma_cb_cfg_cache));
    memset(g_cdma_cb_cfg_count, 0, sizeof(g_cdma_cb_cfg_count));
    g_last_noti_radio_valid[0] = 0;
    g_last_noti_radio_valid[1] = 0;
    g_last_noti_radio_state[0] = -1;
    g_last_noti_radio_state[1] = -1;
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_nr_ca_pub_lock);
}

#ifdef DIJUN_RIL_UNIT_TEST
void dijun_ril_vendor_test_dispatch_wire(const struct dijun_sc_hdr40 *hdr, const uint8_t *buf, uint32_t len)
{
    dispatch_wire_message(hdr, buf, len);
}

void dijun_ril_vendor_test_emit_ims_reg(int32_t slot, int is_reg, int32_t tech, int32_t srv_status)
{
    emit_ims_reg_reports(slot, is_reg, tech, srv_status);
}

void dijun_ril_vendor_test_set_nr_ca_hooks(DijunSetParamFn set_fn, int64_t (*clock_ms_fn)(void))
{
    __atomic_store_n(&g_test_set_param_fn, set_fn, __ATOMIC_RELEASE);
    __atomic_store_n(&g_test_clock_ms_fn, clock_ms_fn, __ATOMIC_RELEASE);
}

void dijun_ril_vendor_test_nr_ca_tick(void)
{
    nr_ca_tick_hysteresis();
}

void dijun_ril_vendor_test_nr_ca_reset(void)
{
    pthread_mutex_lock(&g_nr_ca_pub_lock);
    pthread_mutex_lock(&g_lock);
    memset(g_nr_ca_active, 0, sizeof(g_nr_ca_active));
    memset(g_nr_ca_ps_rat, 0, sizeof(g_nr_ca_ps_rat));
    memset(g_nr_ca_ps_attached, 0, sizeof(g_nr_ca_ps_attached));
    for (int s = 0; s < HRIL_MAX_SLOTS; ++s) {
        g_nr_ca_radio_on[s] = 1;
    }
    memset(g_nr_ca_drop_deadline_ms, 0, sizeof(g_nr_ca_drop_deadline_ms));
    g_nr_ca_last_published[0] = '\0';
    g_last_noti_radio_valid[0] = 0;
    g_last_noti_radio_valid[1] = 0;
    g_last_noti_radio_state[0] = -1;
    g_last_noti_radio_state[1] = -1;
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_nr_ca_pub_lock);
}

int32_t dijun_ril_vendor_test_get_raw_sms_cfg(int32_t slot)
{
    int s = clamp_slot(slot);
    return __atomic_load_n(&g_ims_sms_cfg[s], __ATOMIC_ACQUIRE);
}

void dijun_ril_vendor_test_set_raw_sms_cfg(int32_t slot, int32_t val)
{
    int s = clamp_slot(slot);
    __atomic_store_n(&g_ims_sms_cfg[s], val, __ATOMIC_RELEASE);
}

void dijun_ril_vendor_test_inject_pending(const ReqDataInfo *req, uint32_t seq_id, int64_t created_ms)
{
    if (!req) return;
    pthread_mutex_lock(&g_lock);
    save_pending_req_seq_aux_locked(req, 0, seq_id, 0, NULL);
    for (size_t i = 0; i < PENDING_CAP; ++i) {
        if (g_pending[i].in_use && g_pending[i].seq_id == seq_id) {
            g_pending[i].created_ms = created_ms;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
}

void dijun_ril_vendor_test_inject_pending_op(const ReqDataInfo *req, uint16_t wire_opcode,
                                             uint32_t seq_id, int64_t created_ms)
{
    if (!req) return;
    pthread_mutex_lock(&g_lock);
    save_pending_req_seq_aux_locked(req, wire_opcode, seq_id, 0, NULL);
    for (size_t i = 0; i < PENDING_CAP; ++i) {
        if (g_pending[i].in_use && g_pending[i].seq_id == seq_id) {
            g_pending[i].created_ms = created_ms;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
}

void dijun_ril_vendor_test_sweep_pending_ims_sms_cfg(int64_t now_ms, int force_all)
{
    fail_pending_ims_sms_cfg_reqs_at(now_ms, force_all);
}

void dijun_ril_vendor_test_set_wifi_active(int state)
{
    __atomic_store_n(&g_test_wifi_active_override, state, __ATOMIC_RELEASE);
}

void dijun_ril_vendor_test_trigger_ims_resync(int32_t slot, int allow_pull)
{
    trigger_ims_reg_resync(slot, allow_pull);
}

void dijun_ril_vendor_test_set_io_timeouts_ms(int connect_ms, int send_ms)
{
    pthread_mutex_lock(&g_lock);
    g_connect_timeout_ms = (connect_ms > 0) ? connect_ms : 2000;
    g_send_timeout_ms = (send_ms > 0) ? send_ms : 2000;
    pthread_mutex_unlock(&g_lock);
}

uint64_t dijun_ril_vendor_test_cancel_io(void)
{
    pthread_mutex_lock(&g_lock);
    struct ril_cancel_ctx *old_cctx = ril_cancel_trigger_locked();
    struct ril_sock_handle *old_sh = ril_sock_invalidate_locked(NULL);
    uint64_t gen = g_cancel_gen;
    pthread_mutex_unlock(&g_lock);
    ril_cancel_release(old_cctx);
    ril_sock_release(old_sh);
    return gen;
}

int dijun_ril_vendor_test_try_probe_lock(void)
{
    pthread_mutex_lock(&g_lock);
    int ops = g_active_io_ops;
    pthread_mutex_unlock(&g_lock);
    return ops;
}

int dijun_ril_vendor_test_send_raw_req(uint16_t opcode, const void *payload, uint32_t payload_len)
{
    return send_ril_req(NULL, opcode, payload, payload_len);
}
#endif
