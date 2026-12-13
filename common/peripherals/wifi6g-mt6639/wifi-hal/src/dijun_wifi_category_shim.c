/* SPDX-License-Identifier: Apache-2.0
 * dijun_wifi_category_shim.c - Pure musl LD_PRELOAD ioctl shim producing
 * /vendor/lib64/libsheng_wifi_category_v134.so for HMOS NEXT 7.0 wifi_host
 * on Xiaomi 15S Pro (dijun / XRING O1 / MediaTek MT6639 Wi-Fi 7 Tri-band).
 *
 * Mod06 WS-A native rewrite & archival (replaces legacy w42 wifi_category_ioctl_v134.c):
 *   1. CMD_WIFI_CATEGORY (0x89f1): queries NL80211_CMD_GET_WIPHY and returns
 *      1=DEFAULT | 2=HE | 4=EHT bitmask (= 7 on MT6639) for Wi-Fi 7 UI icon.
 *   2. GET_WIFI_PRIV_FEATURE_CAPABILITY (0x89f1):
 *      - Base mask: 0x0220003BU (INFRA | INFRA_5G | P2P | SOFT_AP | GSCAN |
 *        LINK_LAYER_STATS | INFRA_6G; bit 11 0x800 Hi110x LP scan kept 0).
 *      - MLO bit 7 (0x00000080U -> 0x022000BBU): gates WMS StaStateMachine
 *        @ 0x1ff2a4 (`tbnz w8, #0x7, 0x1ff304`, "%{public}s MLO linked").
 *      - A/B toggle via env DIJUN_WIFI_MLO_CAP:
 *          "0"          -> force 0x0220003BU (single-link fallback)
 *          "1"          -> force 0x022000BBU (explicit MLO bit 7 enable)
 *          unset/other  -> auto-detect via ShengReadWifiCaps (caps.eht ? 0x022000BBU
 *                          : 0x0220003BU; fail-closed to 0x0220003BU on probe error).
 *      - NOTE: Active vendor_b:/lib64/libwifi_hal_hw_stock.z.so @ 0x12664 has a
 *        branch (`b 0x653c`) hardcoding 0x0220003B; restore 0x12664 to
 *        `mov x19, x0` (0xaa0003f3) via patch_wms_6ghz_coex.py --patch-hal-stock-mlo
 *        so WifiGetSupportedFeatureSet invokes this ioctl handler.
 *   3. SetPowerMode / GetPowerMode (0x8bfd):
 *      - Real env var verified at stock foff 0x9f7: DIJUN_WIFI_ALLOW_PS.
 *      - Default ALLOW dynamic power save (=1 when unset or != "0"); set
 *        DIJUN_WIFI_ALLOW_PS=0 only as an A/B debug escape hatch to force CAM (ps=0).
 *      - Pointer table verified in libwifi_hal_hw_stock.z.so (.data.rel.ro 0x17e40..0x17e50):
 *          [0] "pow_mode sleep" (SLEEPING=0)     -> ps=1 (when allowed)
 *          [1] "pow_mode third" (GENERAL=1)      -> ps=1 (when allowed)
 *          [2] "pow_mode init"  (THROUGH_WALL=2) -> ps=0 (active high-power mode)
 *      - "get_pow_mode" verified against libwifi_hal_hw_stock.z.so::ParsePowerMode
 *        (0x11934..0x11ce8, ctor 0x7324..0x7394): caller calloc(13, 1) and searches
 *        for substring "sleep" (->0), "third" (->1), or "init" (->2).
 *        Queries real ShengGetPowerSave(ifname, &ps_en) and writes matching string.
 *
 * Discipline:
 *   - Pure C11, zero abort/assert/exit, zero fchmod, zero emutls, zero TEXTREL,
 *     exact 6-symbol dynamic export parity with active libsheng_wifi_category_v134.so,
 *     bounded diagnostic log (<= 24 lines, O_CLOEXEC | O_NOFOLLOW, fd_delta=0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "wifi_caps_v134.h"

#define HISI_SIOCDEVPRIVATE_CMD 0x89f1U
#define HISI_SIOCIWFIRSTPRIV_PM 0x8bfdU

#define MT6639_WIFI_PRIV_FEATURE_CAP_BASE   0x0220003BU
#define MT6639_WIFI_PRIV_FEATURE_BIT_MLO    0x00000080U
#define MT6639_WIFI_PRIV_FEATURE_CAP_MLO    (MT6639_WIFI_PRIV_FEATURE_CAP_BASE | MT6639_WIFI_PRIV_FEATURE_BIT_MLO)

_Static_assert(MT6639_WIFI_PRIV_FEATURE_CAP_MLO == 0x022000BBU, "MLO cap mask must be 0x022000BB");
_Static_assert((MT6639_WIFI_PRIV_FEATURE_CAP_MLO & 0x00000800U) == 0U, "Hi110x LP scan bit 11 must stay 0");

enum DijunPowerMode {
    DIJUN_PM_SLEEPING     = 0, /* "pow_mode sleep" */
    DIJUN_PM_GENERAL      = 1, /* "pow_mode third" */
    DIJUN_PM_THROUGH_WALL = 2, /* "pow_mode init"  */
};

struct DonorPrivCmd {
    unsigned char *buf;
    uint32_t       size;
    uint32_t       len;
};

struct DonorIwPoint {
    char    *pointer;
    uint16_t length;
    uint16_t flags;
};

struct DonorIwreq {
    char                ifname[IFNAMSIZ];
    struct DonorIwPoint data;
};

_Static_assert(sizeof(struct DonorPrivCmd) == 16, "DonorPrivCmd must be 16B");
_Static_assert(sizeof(struct ifreq) == 40, "ifreq must be 40B");
_Static_assert(sizeof(struct DonorIwreq) == 32, "DonorIwreq must be 32B");

/* Fixed per-interface power mode cache (default GENERAL = 1 = "third", dynamic PS enabled). */
#define DIJUN_PM_CACHE_SLOTS 8U
struct DijunIfPmEntry {
    char     ifname[IFNAMSIZ];
    int      mode;
    uint64_t seq;
    int      used;
};
static pthread_mutex_t g_pm_mu = PTHREAD_MUTEX_INITIALIZER;
static struct DijunIfPmEntry g_pm_cache[DIJUN_PM_CACHE_SLOTS];
static uint64_t g_pm_seq = 0U;

static int pm_cache_get(const char *ifname)
{
    int mode = DIJUN_PM_GENERAL;
    pthread_mutex_lock(&g_pm_mu);
    for (size_t i = 0U; i < DIJUN_PM_CACHE_SLOTS; ++i) {
        if (g_pm_cache[i].used && strncmp(g_pm_cache[i].ifname, ifname, IFNAMSIZ) == 0) {
            mode = g_pm_cache[i].mode;
            break;
        }
    }
    pthread_mutex_unlock(&g_pm_mu);
    return mode;
}

static void pm_cache_set(const char *ifname, int mode)
{
    size_t n = strnlen(ifname, IFNAMSIZ - 1U);
    pthread_mutex_lock(&g_pm_mu);
    size_t slot = DIJUN_PM_CACHE_SLOTS;
    size_t oldest = 0U;
    for (size_t i = 0U; i < DIJUN_PM_CACHE_SLOTS; ++i) {
        if (g_pm_cache[i].used && strncmp(g_pm_cache[i].ifname, ifname, IFNAMSIZ) == 0) {
            slot = i;
            break;
        }
        if (!g_pm_cache[i].used && slot == DIJUN_PM_CACHE_SLOTS) {
            slot = i;
        }
        if (g_pm_cache[i].seq < g_pm_cache[oldest].seq) {
            oldest = i;
        }
    }
    if (slot == DIJUN_PM_CACHE_SLOTS) {
        slot = oldest;
    }
    memset(g_pm_cache[slot].ifname, 0, IFNAMSIZ);
    memcpy(g_pm_cache[slot].ifname, ifname, n);
    g_pm_cache[slot].mode = mode;
    g_pm_cache[slot].seq = ++g_pm_seq;
    g_pm_cache[slot].used = 1;
    pthread_mutex_unlock(&g_pm_mu);
}

#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define DIJUN_UNDER_SANITIZER 1
#endif
#endif
#if !defined(DIJUN_UNDER_SANITIZER) && (defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__))
#define DIJUN_UNDER_SANITIZER 1
#endif

static int allow_dynamic_ps(void)
{
    const char *v = getenv("DIJUN_WIFI_ALLOW_PS");
    if (v != NULL && v[0] == '0' && v[1] == '\0') {
        return 0;
    }
    return 1;
}

static uint32_t resolve_priv_feature_cap(const char *ifname, const char **mode_out, unsigned *eht_out)
{
    const char *v = getenv("DIJUN_WIFI_MLO_CAP");
    if (v != NULL && v[0] == '0' && v[1] == '\0') {
        *mode_out = "env_off";
        *eht_out = 0U;
        return MT6639_WIFI_PRIV_FEATURE_CAP_BASE;
    }
    if (v != NULL && v[0] == '1' && v[1] == '\0') {
        *mode_out = "env_on";
        *eht_out = 1U;
        return MT6639_WIFI_PRIV_FEATURE_CAP_MLO;
    }
    struct ShengWifiCaps caps;
    if (ShengReadWifiCaps(ifname, &caps) == 0) {
        *mode_out = "auto";
        *eht_out = caps.eht ? 1U : 0U;
        return caps.eht ? MT6639_WIFI_PRIV_FEATURE_CAP_MLO : MT6639_WIFI_PRIV_FEATURE_CAP_BASE;
    }
    /* Fail-closed when nl80211 capability probe fails in auto mode */
    *mode_out = "auto_err";
    *eht_out = 0U;
    return MT6639_WIFI_PRIV_FEATURE_CAP_BASE;
}

static int cmd_exact_token(const char *cmd, const char *tok, size_t tok_len)
{
    if (strncmp(cmd, tok, tok_len) != 0) {
        return 0;
    }
    char tail = cmd[tok_len];
    return (tail == '\0' || tail == ' ' || tail == '\t' || tail == '\r' || tail == '\n');
}

static const char *power_mode_to_str(int mode)
{
    switch (mode) {
    case DIJUN_PM_SLEEPING:
        return "sleep";
    case DIJUN_PM_THROUGH_WALL:
        return "init";
    case DIJUN_PM_GENERAL:
    default:
        return "third";
    }
}

static ssize_t safe_copy(void *local, const void *remote, size_t size, int write_remote)
{
    if (!local || !remote || size == 0U) {
        return -EINVAL;
    }
#if defined(DIJUN_UNDER_SANITIZER)
    if (write_remote) {
        memcpy((void *)remote, local, size);
    } else {
        memcpy(local, remote, size);
    }
    return (ssize_t)size;
#else
    struct iovec here = { local, size };
    struct iovec there = { (void *)remote, size };
    errno = 0;
    ssize_t n = (ssize_t)syscall(
        (long)(write_remote ? SYS_process_vm_writev : SYS_process_vm_readv),
        (long)getpid(), &here, 1UL, &there, 1UL, 0UL);
    if (n == (ssize_t)size) {
        return n;
    }
    /* Never crash on invalid caller pointer (EFAULT); only fall back to memcpy when
     * seccomp / kernel disables process_vm_readv/writev (ENOSYS / EPERM / EACCES). */
    if (n < 0 && (errno == ENOSYS || errno == EPERM || errno == EACCES)) {
        if (write_remote) {
            memcpy((void *)remote, local, size);
        } else {
            memcpy(local, remote, size);
        }
        return (ssize_t)size;
    }
    return -EFAULT;
#endif
}

static void shim_log_line(const char *fmt, ...)
{
    static unsigned int s_log_count = 0U;
    unsigned int cur = __atomic_load_n(&s_log_count, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= 24U) {
            return;
        }
        if (__atomic_compare_exchange_n(&s_log_count, &cur, cur + 1U, 1,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            break;
        }
    }
    const char *log_path = getenv("DIJUN_WIFI_SHIM_LOG");
    if (!log_path || !*log_path) {
        log_path = "/data/service/el1/public/wifi/wifi_category_shim.log";
    }
    int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return;
    }
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t wlen = (size_t)n < sizeof(line) ? (size_t)n : (sizeof(line) - 1U);
        (void)write(fd, line, wlen);
    }
    close(fd);
}

static int handle_hisi_priv_0x89f1(void *arg, int saved_errno)
{
    struct ifreq ifr;
    struct DonorPrivCmd priv;
    if (safe_copy(&ifr, arg, sizeof(ifr), 0) != (ssize_t)sizeof(ifr)) {
        return -1;
    }
    if (!memchr(ifr.ifr_name, 0, IFNAMSIZ) || ifr.ifr_name[0] == '\0' || !ifr.ifr_data) {
        return -1;
    }
    if (safe_copy(&priv, ifr.ifr_data, sizeof(priv), 0) != (ssize_t)sizeof(priv)) {
        return -1;
    }
    if (!priv.buf || priv.size < 32U || priv.size > 65536U ||
        priv.len == 0U || priv.len > priv.size) {
        return -1;
    }

    char cmd_buf[40];
    memset(cmd_buf, 0, sizeof(cmd_buf));
    size_t inspect_len = priv.len < sizeof(cmd_buf) ? priv.len : (sizeof(cmd_buf) - 1U);
    if (safe_copy(cmd_buf, priv.buf, inspect_len, 0) != (ssize_t)inspect_len) {
        return -1;
    }

    static const char kCmdCategory[] = "CMD_WIFI_CATEGORY";
    static const char kCmdFeatCap[] = "GET_WIFI_PRIV_FEATURE_CAPABILITY";
    const size_t cat_len = sizeof(kCmdCategory) - 1U;
    const size_t feat_len = sizeof(kCmdFeatCap) - 1U;

    if (inspect_len >= cat_len &&
        memcmp(cmd_buf, kCmdCategory, cat_len) == 0 &&
        cmd_buf[cat_len] == '\0') {
        struct ShengWifiCaps caps;
        int rc = ShengReadWifiCaps(ifr.ifr_name, &caps);
        if (rc == 0) {
            uint32_t out_val = (uint32_t)caps.mask;
            if (safe_copy(&out_val, priv.buf, sizeof(out_val), 1) == (ssize_t)sizeof(out_val)) {
                shim_log_line(
                    "vdi-build=mt6639-wifi-mod06 CMD_WIFI_CATEGORY if=%s idx=%u phy=%u "
                    "he=%u eht=%u 320m=%u ch6g=%u quirk=%u mask=%u uid=%u\n",
                    ifr.ifr_name, caps.ifindex, caps.wiphy, caps.he, caps.eht,
                    caps.eht_320mhz_6g, caps.ch_6g_enabled,
                    caps.mt6639_mcs_zero_quirk_seen, caps.mask, (unsigned)getuid());
                errno = saved_errno;
                return 0;
            }
        } else {
            shim_log_line("vdi-build=mt6639-wifi-mod06 CMD_WIFI_CATEGORY_ERR if=%s rc=%d\n",
                          ifr.ifr_name, rc);
        }
        return -1;
    }

    if (inspect_len >= feat_len &&
        memcmp(cmd_buf, kCmdFeatCap, feat_len) == 0 &&
        cmd_buf[feat_len] == '\0') {
        const char *mode_str = "auto";
        unsigned eht_seen = 0U;
        uint32_t feat = resolve_priv_feature_cap(ifr.ifr_name, &mode_str, &eht_seen);
        if (safe_copy(&feat, priv.buf, sizeof(feat), 1) == (ssize_t)sizeof(feat)) {
            shim_log_line(
                "vdi-build=mt6639-wifi-mod06 PRIV_FEAT_CAP if=%s mode=%s eht=%u -> 0x%08x\n",
                ifr.ifr_name, mode_str, eht_seen, feat);
            errno = saved_errno;
            return 0;
        }
    }

    return -1;
}

static int handle_hisi_pm_0x8bfd(void *arg, int saved_errno)
{
    struct DonorIwreq wrq;
    if (safe_copy(&wrq, arg, sizeof(wrq), 0) != (ssize_t)sizeof(wrq)) {
        return -1;
    }
    if (!memchr(wrq.ifname, 0, IFNAMSIZ) || wrq.ifname[0] == '\0' ||
        !wrq.data.pointer || wrq.data.length == 0U || wrq.data.length > 256U) {
        return -1;
    }

    char cmd[64];
    memset(cmd, 0, sizeof(cmd));
    size_t clen = wrq.data.length < sizeof(cmd) ? wrq.data.length : (sizeof(cmd) - 1U);
    if (safe_copy(cmd, wrq.data.pointer, clen, 0) != (ssize_t)clen) {
        return -1;
    }

    int allow_ps = allow_dynamic_ps();

    if (cmd_exact_token(cmd, "pow_mode sleep", 14U)) {
        int want_ps = allow_ps ? 1 : 0;
        int rc = ShengSetPowerSave(wrq.ifname, want_ps);
        if (rc == 0) {
            pm_cache_set(wrq.ifname, want_ps ? DIJUN_PM_SLEEPING : DIJUN_PM_THROUGH_WALL);
        }
        shim_log_line("vdi-build=mt6639-wifi-mod06 SET_PM if=%s sleep->ps=%d allow=%d rc=%d\n",
                      wrq.ifname, want_ps, allow_ps, rc);
        errno = saved_errno;
        return 0;
    }
    if (cmd_exact_token(cmd, "pow_mode third", 14U)) {
        int want_ps = allow_ps ? 1 : 0;
        int rc = ShengSetPowerSave(wrq.ifname, want_ps);
        if (rc == 0) {
            pm_cache_set(wrq.ifname, want_ps ? DIJUN_PM_GENERAL : DIJUN_PM_THROUGH_WALL);
        }
        shim_log_line("vdi-build=mt6639-wifi-mod06 SET_PM if=%s third->ps=%d allow=%d rc=%d\n",
                      wrq.ifname, want_ps, allow_ps, rc);
        errno = saved_errno;
        return 0;
    }
    if (cmd_exact_token(cmd, "pow_mode init", 13U)) {
        int rc = ShengSetPowerSave(wrq.ifname, 0);
        if (rc == 0) {
            pm_cache_set(wrq.ifname, DIJUN_PM_THROUGH_WALL);
        }
        shim_log_line("vdi-build=mt6639-wifi-mod06 SET_PM if=%s init->ps=0 rc=%d\n",
                      wrq.ifname, rc);
        errno = saved_errno;
        return 0;
    }
    if (cmd_exact_token(cmd, "get_pow_mode", 12U)) {
        int ps_en = -1;
        int rc = ShengGetPowerSave(wrq.ifname, &ps_en);
        int cached = pm_cache_get(wrq.ifname);
        int reported_mode;
        if (rc == 0) {
            if (ps_en == 0) {
                reported_mode = DIJUN_PM_THROUGH_WALL;
            } else {
                reported_mode = (cached == DIJUN_PM_SLEEPING) ? DIJUN_PM_SLEEPING : DIJUN_PM_GENERAL;
            }
        } else {
            reported_mode = allow_ps ? cached : DIJUN_PM_THROUGH_WALL;
        }
        const char *reply = power_mode_to_str(reported_mode);
        size_t reply_len = strlen(reply) + 1U;
        if ((size_t)wrq.data.length < reply_len) {
            return -1;
        }
        if (safe_copy((void *)reply, wrq.data.pointer, reply_len, 1) == (ssize_t)reply_len) {
            shim_log_line("vdi-build=mt6639-wifi-mod06 GET_PM if=%s rc=%d ps=%d -> %s\n",
                          wrq.ifname, rc, ps_en, reply);
            errno = saved_errno;
            return 0;
        }
    }
    return -1;
}

#ifdef __GLIBC__
__attribute__((visibility("default")))
int ioctl(int fd, unsigned long request, ...)
#else
__attribute__((visibility("default")))
int ioctl(int fd, int request, ...)
#endif
{
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);

    unsigned int ureq = (unsigned int)request;
    if (arg != NULL && (ureq == HISI_SIOCDEVPRIVATE_CMD || ureq == HISI_SIOCIWFIRSTPRIV_PM)) {
        int saved_errno = errno;
        if (ureq == HISI_SIOCDEVPRIVATE_CMD) {
            if (handle_hisi_priv_0x89f1(arg, saved_errno) == 0) {
                return 0;
            }
        } else {
            if (handle_hisi_pm_0x8bfd(arg, saved_errno) == 0) {
                return 0;
            }
        }
        errno = saved_errno;
    }

#ifdef __GLIBC__
    return (int)syscall((long)SYS_ioctl, (long)fd, (unsigned long)request, arg);
#else
    /* Zero-extend signed int request on musl so bit-31-set ioctls (e.g. Binder 0xc0306201)
     * do not sign-extend to 0xffffffffc0306201 in syscall x2/x1. */
    return (int)syscall((long)SYS_ioctl, (long)fd, (unsigned long)(unsigned int)request, arg);
#endif
}
