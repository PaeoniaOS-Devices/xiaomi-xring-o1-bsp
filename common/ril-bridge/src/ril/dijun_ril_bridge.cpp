/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * `dijun_ril_bridge`: Bionic [vendor] 5G Modem Bridge (`/dev/unix/socket/dijun/ril.v1`)
 *
 * Phase 3 M6 Architecture:
 *   1. Priority 1 (Live AIDL): Connects to OS4.0.5.0 `mtkfusionrild` AIDL
 *      `IRadioModem/Sim/Network/Data/Voice/Messaging@V3` via pure C ABI
 *      `dlopen("libbinder_ndk.so")`, registering `Bn*Response` & `Bn*Indication`.
 *      Optional `--spawn-mtkfusionrild` launches `/vendor/bin/hw/mtkfusionrild`.
 *   2. Priority 2 (Direct AT+URC): Opens `/dev/wwanD0AT` (MTK T800 PCIe wwan) or
 *      `/dev/wwan0at0` / `--at-dev` / `DIJUN_RIL_AT_DEV` PTY with dedicated
 *      poll() reader thread parsing synchronous AT replies + async URCs.
 *      Fully supports physical NO-SIM state (`+CME ERROR: 10` -> `CARDSTATE_ABSENT`)
 *      while retrieving real baseband (`MOLY.NR17...`), IMEI, RF state (`AT+CFUN?`).
 *   3. Priority 3 (Safe Degradation / Deterministic Mock):
 *      - Without `--mock`/`--mock-absent` and without live AIDL/AT, stays in
 *        `DIJUN_BACKEND_UNAVAILABLE`, lazily re-probing every 2000ms and returning
 *        clean `HRIL_ERR_RADIO_NOT_AVAILABLE (10)` without crashing or faking SIM.
 *      - `--mock-absent` / `--mock` enable full deterministic offline/host testing,
 *        including VoNR -> `audio.v1` `DIJUN_AUDIO_OP_SET_CALL_MODE` handoff.
 *
 * Security & Runtime Constraints:
 *   - Pure `-nostdlib++`, `-fno-exceptions`, `-fno-rtti`, zero abort/assert/exit.
 *   - `SOCK_SEQPACKET` + strict `SO_PEERCRED` UID allowlist `{0, 1001, 3032}`.
 * ============================================================================ */

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
#include <android/log.h>
static void dijun_ril_diag_log(int prio, char lvl, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void dijun_ril_diag_log(int prio, char lvl, const char *fmt, ...)
{
    char msg[320];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = '\0';
    __android_log_print(prio, "dijun_ril_bridge", "%s", msg);

    char line[384];
    int n = snprintf(line, sizeof(line), "[dijun_ril_bridge] %c: %s\n", lvl, msg);
    if (n > 0) {
        size_t wlen = (static_cast<size_t>(n) < sizeof(line))
                          ? static_cast<size_t>(n)
                          : (sizeof(line) - 1u);
        int fd = open("/data/vendor/sidecar_diag.log", O_WRONLY | O_APPEND | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t _w = write(fd, line, wlen);
            (void)_w;
            close(fd);
        }
    }
}
#define RIL_LOGI(fmt, ...) dijun_ril_diag_log(ANDROID_LOG_INFO, 'I', fmt, ##__VA_ARGS__)
#define RIL_LOGW(fmt, ...) dijun_ril_diag_log(ANDROID_LOG_WARN, 'W', fmt, ##__VA_ARGS__)
#define RIL_LOGE(fmt, ...) dijun_ril_diag_log(ANDROID_LOG_ERROR, 'E', fmt, ##__VA_ARGS__)
#else
#define RIL_LOGI(fmt, ...) fprintf(stderr, "[I/dijun_ril_bridge] " fmt "\n", ##__VA_ARGS__)
#define RIL_LOGW(fmt, ...) fprintf(stderr, "[W/dijun_ril_bridge] " fmt "\n", ##__VA_ARGS__)
#define RIL_LOGE(fmt, ...) fprintf(stderr, "[E/dijun_ril_bridge] " fmt "\n", ##__VA_ARGS__)
#endif

#include "dijun_sidecar_wire.h"
#include "ril_wire_protocol.h"

#ifndef DIJUN_AUDIO_OP_SET_CALL_MODE
#define DIJUN_AUDIO_OP_SET_CALL_MODE 0x0021u
#endif

namespace {

constexpr const char *kRilBridgeBuildId     = "mod10-wsa-ril-5g-erat-e5gopt-20261205";
static_assert(sizeof(struct dijun_ril_set_data_profile_req) <= DIJUN_SC_MAX_INLINE,
              "dijun_ril_set_data_profile_req exceeds DIJUN_SC_MAX_INLINE");
static_assert(sizeof(struct dijun_ril_call_list_msg) <= DIJUN_SC_MAX_INLINE,
              "dijun_ril_call_list_msg (8 items) exceeds DIJUN_SC_MAX_INLINE");

class T2RfAndSarMonitor {
public:
    T2RfAndSarMonitor() { pthread_mutex_init(&mu_, nullptr); }
    ~T2RfAndSarMonitor() { pthread_mutex_destroy(&mu_); }

    void Refresh(bool *out_sar_changed = nullptr, bool *out_sar_near = nullptr, int32_t *out_sar_level = nullptr)
    {
        if (out_sar_changed) *out_sar_changed = false;
        const char *root_env = getenv("DIJUN_HW_SYSFS_ROOT");
        const char *root = (root_env && root_env[0]) ? root_env : "";

        char path[256]{};
        auto exists_rel = [&](const char *rel) -> bool {
            snprintf(path, sizeof(path), "%s%s", root, rel);
            return access(path, F_OK) == 0;
        };
        auto read_small = [&](const char *full_or_rel, bool add_root, char *buf, size_t cap) -> ssize_t {
            if (!buf || cap == 0) return -1;
            buf[0] = '\0';
            if (add_root) {
                snprintf(path, sizeof(path), "%s%s", root, full_or_rel);
            } else {
                snprintf(path, sizeof(path), "%s", full_or_rel);
            }
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return -1;
            ssize_t n = read(fd, buf, cap - 1);
            close(fd);
            if (n > 0) buf[n] = '\0';
            return n;
        };

        /* 1. Surge T2 RF tuner (xring_t_chip_gpio / mi_t2_chip_gpio) strictly read-only health check */
        int32_t t2_present = 0;
        int32_t t2_cnt = 0;
        uint32_t t2_mask = 0;
        if (exists_rel("/dev/mi_t2_chip") ||
            exists_rel("/sys/class/mi_t2_chip/mi_t2_chip") ||
            exists_rel("/sys/bus/platform/drivers/gpio-mi-t2/mi_t2_chip_gpio") ||
            exists_rel("/sys/bus/platform/drivers/mi_t2_chip_gpio") ||
            exists_rel("/sys/devices/platform/soc/soc:mi_t2_chip_gpio") ||
            exists_rel("/proc/device-tree/__symbols__/mi_t2_chip_gpio") ||
            exists_rel("/sys/firmware/devicetree/base/__symbols__/mi_t2_chip_gpio") ||
            exists_rel("/proc/device-tree/soc/mi_t2_chip_gpio") ||
            exists_rel("/proc/modem_t1_gpio_ctrl")) {
            t2_present = 1;
        }
        char proc_buf[512]{};
        if (read_small("/proc/modem_t1_gpio_ctrl", true, proc_buf, sizeof(proc_buf)) > 0) {
            t2_present = 1;
            const char *cp = strstr(proc_buf, "GPIO count=");
            if (cp) {
                t2_cnt = atoi(cp + 11);
                if (t2_cnt < 0) t2_cnt = 0;
                if (t2_cnt > 32) t2_cnt = 32;
            }
            const char *gp = proc_buf;
            int parsed_pins = 0;
            while ((gp = strstr(gp, "GPIO-")) != nullptr) {
                gp += 5;
                char *endp = nullptr;
                long pin = strtol(gp, &endp, 10);
                const char *sp = endp ? strstr(endp, "state=") : nullptr;
                if (sp && pin >= 110 && pin < 142) {
                    int st = atoi(sp + 6);
                    ++parsed_pins;
                    if (st != 0) {
                        t2_mask |= (1u << static_cast<uint32_t>(pin - 110));
                    }
                }
                if (!endp || endp == gp) break;
                gp = endp;
            }
            if (t2_cnt == 0 && parsed_pins > 0) {
                t2_cnt = parsed_pins;
            }
        }

        /* 2. TYHX hx9035 SAR proximity sensor (SensorHub app_router_hal + DT + sar_state) */
        int32_t sar_present = 0;
        char dt_buf[64]{};
        if (exists_rel("/dev/app_router_hal") ||
            exists_rel("/sys/class/shub_class") ||
            exists_rel("/sys/bus/platform/devices/sensorhub")) {
            sar_present = 1;
        }
        if (read_small("/proc/device-tree/soc/sensorhub/sensordriver/sar/sar1/driver_id",
                       true, dt_buf, sizeof(dt_buf)) > 0) {
            if (strstr(dt_buf, "hx9035") != nullptr) {
                sar_present = 1;
            }
        }

        int32_t sar_level = 0;
        bool sar_file_found = false;
        char sar_buf[32]{};
        const char *sar_env = getenv("DIJUN_SAR_STATE_PATH");
        if (sar_env && sar_env[0] && read_small(sar_env, false, sar_buf, sizeof(sar_buf)) > 0) {
            sar_file_found = true;
        } else if (read_small("/data/vendor/dijun/sar_state", true, sar_buf, sizeof(sar_buf)) > 0 ||
                   read_small("/sys/class/sar/sar0/state", true, sar_buf, sizeof(sar_buf)) > 0) {
            sar_file_found = true;
        }
        if (sar_file_found) {
            sar_present = 1;
            sar_level = atoi(sar_buf);
            if (sar_level < 0) sar_level = 0;
            if (sar_level > 8) sar_level = 8;
        }

        bool log_t2 = false;
        bool sar_changed = false;
        int32_t prev_sar = 0;
        pthread_mutex_lock(&mu_);
        if (!probed_once_ || t2_present != t2_rf_present_ ||
            t2_cnt != t2_gpio_count_ || t2_mask != t2_gpio_mask_) {
            log_t2 = (t2_present != 0 || !probed_once_);
            t2_rf_present_ = t2_present;
            t2_gpio_count_ = t2_cnt;
            t2_gpio_mask_ = t2_mask;
        }
        sar_hx9035_present_ = sar_present;
        prev_sar = sar_near_state_;
        if ((!probed_once_ && sar_level > 0) || (probed_once_ && sar_level != sar_near_state_)) {
            sar_changed = true;
        }
        sar_near_state_ = sar_level;
        probed_once_ = true;
        pthread_mutex_unlock(&mu_);

        if (log_t2) {
            RIL_LOGI("[T2-RF] health present=%d gpio_count=%d mask=0x%03x",
                     t2_present, t2_cnt, t2_mask);
        }
        if (sar_changed) {
            RIL_LOGI("[SAR-HX9035] present=%d near_state=%d -> %d",
                     sar_present, prev_sar, sar_level);
        }
        if (out_sar_changed) *out_sar_changed = sar_changed;
        if (out_sar_near) *out_sar_near = (sar_level > 0);
        if (out_sar_level) *out_sar_level = sar_level;
    }

    void FillStatus(struct dijun_ril_backend_status_msg *out, int32_t backoff_active)
    {
        if (!out) return;
        pthread_mutex_lock(&mu_);
        out->t2_rf_present = t2_rf_present_;
        out->t2_gpio_count = t2_gpio_count_;
        out->t2_gpio_mask = t2_gpio_mask_;
        out->sar_hx9035_present = sar_hx9035_present_;
        out->sar_near_state = sar_near_state_;
        out->sar_tx_power_backoff = backoff_active;
        pthread_mutex_unlock(&mu_);
    }

private:
    pthread_mutex_t mu_{};
    bool probed_once_ = false;
    int32_t t2_rf_present_ = 0;
    int32_t t2_gpio_count_ = 0;
    uint32_t t2_gpio_mask_ = 0;
    int32_t sar_hx9035_present_ = 0;
    int32_t sar_near_state_ = 0;
};

enum class NasSmsMode { kOff = 0, kAuto = 1, kForce = 2 };

inline NasSmsMode bridge_nas_sms_mode()
{
    auto parse = [](const char *s) -> NasSmsMode {
        if (!s || !s[0]) return NasSmsMode::kAuto;
        if (strncasecmp(s, "off", 3) == 0 || s[0] == '0') return NasSmsMode::kOff;
        if (strncasecmp(s, "force", 5) == 0 || s[0] == '2') return NasSmsMode::kForce;
        return NasSmsMode::kAuto;
    };
    const char *env = getenv("DIJUN_RIL_NAS_SMS_MODE");
    if (env && env[0]) {
        return parse(env);
    }
    const char *paths[2] = {
        "/data/local/tmp/dijun_r4_nas_sms_mode",
        "/data/vendor/dijun/nas_sms_mode.conf",
    };
    for (int i = 0; i < 2; ++i) {
        int fd = open(paths[i], O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[32]{};
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                return parse(buf);
            }
        }
    }
    return NasSmsMode::kAuto;
}

inline uint64_t hash_sms_tpdu_hex(const char *hex, bool skip_smsc)
{
    if (!hex || !hex[0]) return 0;
    size_t len = strlen(hex);
    size_t off = 0;
    if (skip_smsc && len >= 4 && isxdigit(static_cast<unsigned char>(hex[0])) &&
        isxdigit(static_cast<unsigned char>(hex[1]))) {
        auto hval = [](char c) -> size_t {
            if (c >= '0' && c <= '9') return static_cast<size_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<size_t>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<size_t>(c - 'A' + 10);
            return 0;
        };
        size_t sc_bytes = (hval(hex[0]) << 4) | hval(hex[1]);
        size_t candidate = 2u + sc_bytes * 2u;
        if (candidate + 4u <= len) {
            off = candidate;
        }
    }
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = off; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(hex[i]);
        if (isxdigit(c)) {
            h ^= static_cast<uint64_t>(toupper(c));
            h *= 1099511628211ULL;
        }
    }
    return h ? h : 1ULL;
}

class SmsDedupRing {
public:
    bool ShouldDropDup(const char *hex, bool skip_smsc, int64_t now_ms)
    {
        uint64_t h = hash_sms_tpdu_hex(hex, skip_smsc);
        if (h == 0) return false;
        bool dup = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kCap; ++i) {
            if (entries_[i].hash == h && now_ms >= entries_[i].ts_ms &&
                (now_ms - entries_[i].ts_ms) < kWindowMs) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            entries_[next_] = {h, now_ms};
            next_ = (next_ + 1u) % kCap;
        }
        pthread_mutex_unlock(&mu_);
        return dup;
    }

private:
    static constexpr size_t kCap = 32;
    static constexpr int64_t kWindowMs = 5000;
    struct Entry {
        uint64_t hash;
        int64_t ts_ms;
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Entry entries_[kCap]{};
    size_t next_ = 0;
};

SmsDedupRing g_sms_dedup;

inline bool bridge_ims_is_enabled()
{
    const char *env = getenv("DIJUN_RIL_IMS_ENABLE");
    if (env && env[0]) {
        return !(env[0] == '0' || env[0] == 'f' || env[0] == 'F' || env[0] == 'n' || env[0] == 'N');
    }
    int fd = open("/data/local/tmp/dijun_s6_ims_enable", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fd = open("/data/vendor/dijun/ims_enable.conf", O_RDONLY | O_CLOEXEC);
    }
    if (fd >= 0) {
        char buf[16]{};
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0 && (buf[0] == '0' || buf[0] == 'f' || buf[0] == 'F')) {
            return false;
        }
    }
    return true;
}

constexpr int32_t kHrilErrSuccess            = 0;
constexpr int32_t kHrilErrGenericFailure     = 1;
constexpr int32_t kHrilErrInvalidParameter   = 2;
constexpr int32_t kHrilErrCmdSendFailure     = 4;
constexpr int32_t kHrilErrCmdNoCarrier       = 5;
constexpr int32_t kHrilErrInvalidResponse    = 6;
constexpr int32_t kHrilErrRadioNotAvailable  = 10;
constexpr int32_t kRilErrModeNotSupported    = 13; /* RIL_E_MODE_NOT_SUPPORTED (libmtk-ril.so:0x3ba440, 0x3ba620) */
constexpr int32_t kRilErrOperationNotAllowed = 54; /* RIL_E_OPERATION_NOT_ALLOWED (libmtk-ril.so:0x3ba648, in-call) */

/* OHOS .115 HRilCardState.simState enum (verified in donor libril_vendor 0x31378..0x31a28
 * and libtel_core_service SimStateHandle::ProcessIccCardState 0x1cd7f8..0x1ce084) */
constexpr int32_t kSimUnknown                = -1;
constexpr int32_t kSimNotReady               = -1;
constexpr int32_t kSimNotInserted            = 0;
constexpr int32_t kSimReady                  = 1;
constexpr int32_t kSimPin                    = 2;
constexpr int32_t kSimPuk                    = 3;
constexpr int32_t kSimNetworkLock            = 6;

static_assert(kSimUnknown == -1 && kSimNotReady == -1, "kSimUnknown/NotReady must be -1");
static_assert(kSimNotInserted == 0, "kSimNotInserted must be 0");
static_assert(kSimReady == 1, "kSimReady must be 1 per .115 ProcessIccCardState");
static_assert(kSimPin == 2, "kSimPin must be 2");
static_assert(kSimPuk == 3, "kSimPuk must be 3");
static_assert(kSimNetworkLock == 6, "kSimNetworkLock must be 6");

/* OHOS HRilRadioTech values (aligned with hril_dijun_abi.h) */
constexpr int32_t kTechUnknown               = 0;
constexpr int32_t kTechGsm                   = 1;
constexpr int32_t kTechWcdma                 = 3;
constexpr int32_t kTechLte                   = 9;
constexpr int32_t kTechLteCa                 = 10;
constexpr int32_t kTechNr                    = 12;

static_assert(kTechLte == 9 && kTechLteCa == 10 && kTechNr == 12, "OHOS HRilRadioTech alignment");

constexpr size_t  kMaxClients                = 32;
constexpr int64_t kReprobeIntervalMs         = 2000;

struct AudioRouteReqWire {
    uint32_t route_id;
    uint32_t call_mode;
};

static volatile sig_atomic_t g_stop = 0;

void handle_signal(int /*sig*/)
{
    g_stop = 1;
}

void copy_str(char *dst, size_t cap, const char *src)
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

void append_space_token(char *dst, size_t cap, const char *tok)
{
    if (!dst || cap == 0 || !tok || !tok[0]) {
        return;
    }
    size_t cur = strlen(dst);
    size_t tlen = strlen(tok);
    if (cur == 0) {
        copy_str(dst, cap, tok);
        return;
    }
    if (cur + 1u + tlen < cap) {
        dst[cur] = ' ';
        memcpy(dst + cur + 1u, tok, tlen);
        dst[cur + 1u + tlen] = '\0';
    }
}

bool equals_ci(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (tolower(static_cast<unsigned char>(*a)) != tolower(static_cast<unsigned char>(*b))) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool contains_ci(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] &&
               tolower(static_cast<unsigned char>(hay[i + j])) ==
               tolower(static_cast<unsigned char>(needle[j]))) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

void trim_inplace(char *s)
{
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    size_t start = 0;
    while (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
        ++start;
    }
    if (start > 0) {
        memmove(s, s + start, len - start + 1);
    }
}

void strip_quotes(char *s)
{
    trim_inplace(s);
    size_t len = strlen(s);
    if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
        memmove(s, s + 1, len - 2);
        s[len - 2] = '\0';
    }
}

int clamp_slot(int32_t slot)
{
    return (slot == 1) ? 1 : 0;
}

bool is_valid_slot(int32_t slot)
{
    return slot == 0 || slot == 1;
}

int64_t monotonic_ms()
{
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

int64_t monotonic_ns()
{
    struct timespec ts {};
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0)
#endif
    {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    int64_t ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return (ns > 0) ? ns : 1LL;
}

bool is_china_mobile_plmn(const char *plmn)
{
    if (!plmn || strlen(plmn) < 5u) return false;
    return strncmp(plmn, "46000", 5) == 0 ||
           strncmp(plmn, "46002", 5) == 0 ||
           strncmp(plmn, "46004", 5) == 0 ||
           strncmp(plmn, "46007", 5) == 0 ||
           strncmp(plmn, "46008", 5) == 0 ||
           strncmp(plmn, "46013", 5) == 0 ||
           strncmp(plmn, "46020", 5) == 0;
}

bool ensure_parent_dir(const char *path)
{
    char tmp[256];
    copy_str(tmp, sizeof(tmp), path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) {
        return true;
    }
    *slash = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0770) != 0 && errno != EEXIST) {
                return false;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0770) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
}

/* ============================================================================
 * Shared Client Registry + Frame Helpers
 * ============================================================================ */

class BridgeHub {
public:
    BridgeHub()
    {
        pthread_mutex_init(&mu_, nullptr);
        for (size_t i = 0; i < kMaxClients; ++i) {
            clients_[i] = -1;
        }
        last_in_call_[0] = -1;
        last_in_call_[1] = -1;
    }

    ~BridgeHub()
    {
        pthread_mutex_destroy(&mu_);
    }

    void SetAudioSockPath(const char *path)
    {
        pthread_mutex_lock(&mu_);
        copy_str(audio_sock_, sizeof(audio_sock_), path ? path : "");
        pthread_mutex_unlock(&mu_);
    }

    bool AddClient(int fd)
    {
        bool ok = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] < 0) {
                clients_[i] = fd;
                ok = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return ok;
    }

    void RemoveClient(int fd)
    {
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] == fd) {
                clients_[i] = -1;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void CloseClient(int &fd)
    {
        pthread_mutex_lock(&mu_);
        if (fd >= 0) {
            for (size_t i = 0; i < kMaxClients; ++i) {
                if (clients_[i] == fd) {
                    clients_[i] = -1;
                }
            }
            close(fd);
            fd = -1;
        }
        pthread_mutex_unlock(&mu_);
    }

    bool HasClients()
    {
        bool any = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] >= 0) {
                any = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return any;
    }

    int SendResp(int fd, uint32_t seq_id, uint16_t opcode, int32_t status,
                 const void *payload, uint32_t len)
    {
        if (fd < 0) return -EBADF;
        struct dijun_sc_hdr40 rh {};
        rh.subsys = DIJUN_SC_SUBSYS_RIL;
        rh.opcode = opcode;
        rh.flags = DIJUN_SC_FLAG_RESP;
        rh.seq_id = seq_id;
        rh.payload_len = len;
        rh.status = status;
        pthread_mutex_lock(&mu_);
        int rc = dijun_sc_send(fd, &rh, payload, nullptr, 0);
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    int SendEvent(int fd, uint16_t evt_opcode, const void *payload, uint32_t len)
    {
        if (fd < 0) return -EBADF;
        struct dijun_sc_hdr40 eh {};
        eh.subsys = DIJUN_SC_SUBSYS_RIL;
        eh.opcode = evt_opcode;
        eh.flags = DIJUN_SC_FLAG_EVT;
        eh.payload_len = len;
        eh.status = 0;
        pthread_mutex_lock(&mu_);
        int rc = dijun_sc_send(fd, &eh, payload, nullptr, 0);
        pthread_mutex_unlock(&mu_);
        return rc;
    }

    void BroadcastEvent(uint16_t evt_opcode, const void *payload, uint32_t len)
    {
        struct dijun_sc_hdr40 eh {};
        eh.subsys = DIJUN_SC_SUBSYS_RIL;
        eh.opcode = evt_opcode;
        eh.flags = DIJUN_SC_FLAG_EVT;
        eh.payload_len = len;
        eh.status = 0;

        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients_[i] >= 0) {
                (void)dijun_sc_send(clients_[i], &eh, payload, nullptr, 0);
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void NotifyAudioCallMode(int32_t slot, bool in_call)
    {
        int s = clamp_slot(slot);
        char sock_path[128];
        bool changed = false;

        pthread_mutex_lock(&mu_);
        int val = in_call ? 1 : 0;
        if (last_in_call_[s] != val) {
            last_in_call_[s] = val;
            changed = true;
        }
        copy_str(sock_path, sizeof(sock_path), audio_sock_);
        pthread_mutex_unlock(&mu_);

        if (!changed || !sock_path[0]) {
            return;
        }

        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0) {
            return;
        }
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        if (strlen(sock_path) < sizeof(addr.sun_path)) {
            copy_str(addr.sun_path, sizeof(addr.sun_path), sock_path);
            if (connect(fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) == 0) {
                AudioRouteReqWire req{};
                req.route_id = 2u; /* DIJUN_AUDIO_ROUTE_EARPIECE */
                req.call_mode = in_call ? 2u : 0u; /* IN_CALL : NORMAL */
                struct dijun_sc_hdr40 hdr {};
                hdr.subsys = DIJUN_SC_SUBSYS_AUDIO;
                hdr.opcode = DIJUN_AUDIO_OP_SET_CALL_MODE;
                hdr.flags = DIJUN_SC_FLAG_REQ;
                hdr.seq_id = 1u;
                hdr.payload_len = static_cast<uint32_t>(sizeof(req));
                (void)dijun_sc_send(fd, &hdr, &req, nullptr, 0);
            }
        }
        close(fd);
    }

private:
    pthread_mutex_t mu_;
    int clients_[kMaxClients];
    char audio_sock_[128] = DIJUN_AUDIO_SOCKET_PATH;
    int last_in_call_[2];
};

/* ============================================================================
 * Pure C ABI NDK Binder Client for `IRadio*@V3` (mtkfusionrild)
 * ============================================================================ */

struct AIBinder;
struct AIBinder_Class;
struct AParcel;
struct AStatus;

using binder_status_t = int32_t;
using transaction_code_t = uint32_t;
using binder_flags_t = uint32_t;

using OnCreateFn = void *(*)(void *);
using OnDestroyFn = void (*)(void *);
using OnTransactFn = binder_status_t (*)(AIBinder *, transaction_code_t, const AParcel *, AParcel *);
using ParcelStringAllocFn = bool (*)(void *, int32_t, char **);

constexpr binder_flags_t kFlagOneway = 1u;

template <typename Fn>
inline bool load_dl_sym(void *dl, Fn &fn, const char *name)
{
    fn = reinterpret_cast<Fn>(dlsym(dl, name));
    return fn != nullptr;
}

struct BinderNdkApi {
    void *dl = nullptr;
    bool ok = false;

    binder_status_t (*setMaxThreads)(uint32_t) = nullptr;
    void (*startThreadPool)(void) = nullptr;
    AIBinder *(*checkService)(const char *) = nullptr;
    bool (*isAlive)(const AIBinder *) = nullptr;
    void (*incStrong)(AIBinder *) = nullptr;
    void (*decStrong)(AIBinder *) = nullptr;
    bool (*associateClass)(AIBinder *, const AIBinder_Class *) = nullptr;
    binder_status_t (*prepareTx)(AIBinder *, AParcel **) = nullptr;
    binder_status_t (*transact)(AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t) = nullptr;
    AIBinder *(*newBinder)(const AIBinder_Class *, void *) = nullptr;
    void (*markVintfStability)(AIBinder *) = nullptr;
    AIBinder_Class *(*defineClass)(const char *, OnCreateFn, OnDestroyFn, OnTransactFn) = nullptr;
    void *(*getUserData)(AIBinder *) = nullptr;
    void (*parcelDelete)(AParcel *) = nullptr;
    int32_t (*getDataPos)(const AParcel *) = nullptr;
    binder_status_t (*setDataPos)(const AParcel *, int32_t) = nullptr;
    binder_status_t (*readInt32)(const AParcel *, int32_t *) = nullptr;
    binder_status_t (*readInt64)(const AParcel *, int64_t *) = nullptr;
    binder_status_t (*readBool)(const AParcel *, bool *) = nullptr;
    binder_status_t (*readByte)(const AParcel *, int8_t *) = nullptr;
    binder_status_t (*readByteArray)(const AParcel *, void *, bool (*)(void *, int32_t, int8_t **)) = nullptr;
    binder_status_t (*readString)(const AParcel *, void *, ParcelStringAllocFn) = nullptr;
    binder_status_t (*writeInt32)(AParcel *, int32_t) = nullptr;
    binder_status_t (*writeInt64)(AParcel *, int64_t) = nullptr;
    binder_status_t (*writeBool)(AParcel *, bool) = nullptr;
    binder_status_t (*writeByte)(AParcel *, int8_t) = nullptr;
    binder_status_t (*writeByteArray)(AParcel *, const int8_t *, int32_t) = nullptr;
    binder_status_t (*writeString)(AParcel *, const char *, int32_t) = nullptr;
    binder_status_t (*writeStrongBinder)(AParcel *, AIBinder *) = nullptr;

    bool Load()
    {
        if (ok) {
            return true;
        }
        dl = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
        if (!dl) {
            return false;
        }
        ok = load_dl_sym(dl, setMaxThreads, "ABinderProcess_setThreadPoolMaxThreadCount") &&
             load_dl_sym(dl, startThreadPool, "ABinderProcess_startThreadPool") &&
             load_dl_sym(dl, checkService, "AServiceManager_checkService") &&
             load_dl_sym(dl, isAlive, "AIBinder_isAlive") &&
             load_dl_sym(dl, decStrong, "AIBinder_decStrong") &&
             load_dl_sym(dl, associateClass, "AIBinder_associateClass") &&
             load_dl_sym(dl, prepareTx, "AIBinder_prepareTransaction") &&
             load_dl_sym(dl, transact, "AIBinder_transact") &&
             load_dl_sym(dl, newBinder, "AIBinder_new") &&
             load_dl_sym(dl, markVintfStability, "AIBinder_markVintfStability") &&
             load_dl_sym(dl, defineClass, "AIBinder_Class_define") &&
             load_dl_sym(dl, getUserData, "AIBinder_getUserData") &&
             load_dl_sym(dl, parcelDelete, "AParcel_delete") &&
             load_dl_sym(dl, getDataPos, "AParcel_getDataPosition") &&
             load_dl_sym(dl, setDataPos, "AParcel_setDataPosition") &&
             load_dl_sym(dl, readInt32, "AParcel_readInt32") &&
             load_dl_sym(dl, readInt64, "AParcel_readInt64") &&
             load_dl_sym(dl, readBool, "AParcel_readBool") &&
             load_dl_sym(dl, readString, "AParcel_readString") &&
             load_dl_sym(dl, writeInt32, "AParcel_writeInt32") &&
             load_dl_sym(dl, writeInt64, "AParcel_writeInt64") &&
             load_dl_sym(dl, writeBool, "AParcel_writeBool") &&
             load_dl_sym(dl, writeString, "AParcel_writeString") &&
             load_dl_sym(dl, writeStrongBinder, "AParcel_writeStrongBinder");
        if (ok) {
            (void)load_dl_sym(dl, incStrong, "AIBinder_incStrong");
            (void)load_dl_sym(dl, readByte, "AParcel_readByte");
            (void)load_dl_sym(dl, writeByte, "AParcel_writeByte");
            (void)load_dl_sym(dl, readByteArray, "AParcel_readByteArray");
            (void)load_dl_sym(dl, writeByteArray, "AParcel_writeByteArray");
        } else {
            dlclose(dl);
            dl = nullptr;
        }
        return ok;
    }

    void Unload()
    {
        if (dl) {
            dlclose(dl);
            dl = nullptr;
        }
        ok = false;
    }
};

struct ParcelTmpStr {
    char *ptr = nullptr;
};

bool parcel_str_alloc(void *data, int32_t len, char **out_buf)
{
    auto *st = static_cast<ParcelTmpStr *>(data);
    if (!st || !out_buf || len < 0 || len > 65536) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    char *p = static_cast<char *>(malloc(static_cast<size_t>(len)));
    if (!p) {
        return false;
    }
    p[0] = '\0';
    if (st->ptr) {
        free(st->ptr);
    }
    st->ptr = p;
    *out_buf = p;
    return true;
}

bool read_parcel_cstr(const BinderNdkApi &api, const AParcel *p, char *dst, size_t cap)
{
    dst[0] = '\0';
    ParcelTmpStr tmp{};
    if (api.readString(p, &tmp, parcel_str_alloc) != 0) {
        if (tmp.ptr) {
            free(tmp.ptr);
        }
        return false;
    }
    if (tmp.ptr) {
        copy_str(dst, cap, tmp.ptr);
        free(tmp.ptr);
    }
    return true;
}

struct ParcelTmpBytes {
    int8_t *ptr = nullptr;
    int32_t len = 0;
};

bool parcel_bytes_alloc(void *data, int32_t len, int8_t **out_buf)
{
    auto *st = static_cast<ParcelTmpBytes *>(data);
    if (!st || !out_buf || len < -1 || len > 65536) {
        return false;
    }
    if (len <= 0) {
        st->len = (len < 0) ? 0 : len;
        *out_buf = nullptr;
        return true;
    }
    int8_t *p = static_cast<int8_t *>(malloc(static_cast<size_t>(len)));
    if (!p) {
        return false;
    }
    if (st->ptr) {
        free(st->ptr);
    }
    st->ptr = p;
    st->len = len;
    *out_buf = p;
    return true;
}

bool read_parcel_byte_array(const BinderNdkApi &api, const AParcel *p,
                            uint8_t *dst, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!api.readByteArray) return false;
    ParcelTmpBytes tmp{};
    if (api.readByteArray(p, &tmp, parcel_bytes_alloc) != 0) {
        if (tmp.ptr) free(tmp.ptr);
        return false;
    }
    if (tmp.ptr && tmp.len > 0) {
        size_t n = static_cast<size_t>(tmp.len);
        if (dst && cap > 0) {
            size_t cpy = (n < cap) ? n : cap;
            memcpy(dst, tmp.ptr, cpy);
            if (out_len) *out_len = cpy;
        }
        free(tmp.ptr);
    }
    return true;
}

int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void hex_encode_upper(const uint8_t *src, size_t n, char *dst, size_t cap)
{
    static const char kHex[] = "0123456789ABCDEF";
    if (!dst || cap == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 2 < cap; ++i) {
        dst[pos++] = kHex[(src[i] >> 4) & 0x0f];
        dst[pos++] = kHex[src[i] & 0x0f];
    }
    dst[pos] = '\0';
}

size_t hex_decode_bytes(const char *hex, uint8_t *dst, size_t cap)
{
    if (!hex || !dst || cap == 0) return 0;
    size_t out = 0;
    for (size_t i = 0; hex[i] && hex[i + 1] && out < cap;) {
        if (isspace(static_cast<unsigned char>(hex[i]))) {
            ++i;
            continue;
        }
        int hi = hex_val(hex[i]);
        int lo = hex_val(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        dst[out++] = static_cast<uint8_t>((hi << 4) | lo);
        i += 2;
    }
    return out;
}

void normalize_hex_upper(const char *in, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    size_t pos = 0;
    if (in) {
        for (size_t i = 0; in[i] && pos + 1 < cap; ++i) {
            unsigned char ch = static_cast<unsigned char>(in[i]);
            if (isxdigit(ch)) {
                out[pos++] = static_cast<char>(toupper(ch));
            }
        }
    }
    out[pos] = '\0';
}

/* ============================================================================
 * W46 Cell Broadcast (3GPP TS 23.041 / TS 27.005) Helpers + Dedup Ring
 * ============================================================================ */

class CbDedupRing {
public:
    bool ShouldDropDup(int32_t slot, int32_t sn, int32_t mid, int32_t page,
                       int32_t pages, uint32_t pdu_len, const uint8_t *pdu, int64_t now_ms)
    {
        uint64_t h = 1469598103934665603ULL;
        auto mix = [&h](uint64_t v) {
            h ^= v;
            h *= 1099511628211ULL;
        };
        mix(static_cast<uint64_t>(static_cast<uint32_t>(slot)));
        mix(static_cast<uint64_t>(static_cast<uint32_t>(sn)));
        mix(static_cast<uint64_t>(static_cast<uint32_t>(mid)));
        mix(static_cast<uint64_t>(static_cast<uint32_t>(page)));
        mix(static_cast<uint64_t>(static_cast<uint32_t>(pages)));
        mix(static_cast<uint64_t>(pdu_len));
        if (pdu) {
            for (uint32_t i = 0; i < pdu_len; ++i) {
                mix(static_cast<uint64_t>(pdu[i]));
            }
        }
        bool dup = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kCap; ++i) {
            if (entries_[i].hash == h && entries_[i].ts_ms > 0 &&
                (now_ms - entries_[i].ts_ms) <= kWindowMs) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            entries_[next_] = {h, now_ms};
            next_ = (next_ + 1) % kCap;
        }
        pthread_mutex_unlock(&mu_);
        return dup;
    }

    void Reset()
    {
        pthread_mutex_lock(&mu_);
        memset(entries_, 0, sizeof(entries_));
        next_ = 0;
        pthread_mutex_unlock(&mu_);
    }

private:
    static constexpr size_t kCap = 16;
    static constexpr int64_t kWindowMs = 3000;
    struct Entry {
        uint64_t hash;
        int64_t ts_ms;
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    Entry entries_[kCap]{};
    size_t next_ = 0;
};

CbDedupRing g_cb_dedup;

void decode_gsm7_cb_payload(const uint8_t *src, size_t src_len, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src || src_len == 0) return;
    size_t total_septets = (src_len * 8u) / 7u;
    size_t out = 0;
    for (size_t i = 0; i < total_septets && out + 1 < dst_cap; ++i) {
        size_t bit_pos = i * 7u;
        size_t byte_idx = bit_pos / 8u;
        size_t bit_off = bit_pos % 8u;
        uint16_t val = static_cast<uint16_t>(src[byte_idx]) >> bit_off;
        if (bit_off > 1u && (byte_idx + 1u) < src_len) {
            val |= static_cast<uint16_t>(src[byte_idx + 1u]) << (8u - bit_off);
        }
        uint8_t ch = static_cast<uint8_t>(val & 0x7fu);
        if (ch == 0x0du) {
            /* 3GPP TS 23.041 CBS GSM-7 trailing padding is CR (0x0D) */
            bool only_pad = true;
            for (size_t k = i + 1; k < total_septets; ++k) {
                size_t bp = k * 7u;
                size_t bi = bp / 8u;
                size_t bo = bp % 8u;
                uint16_t v2 = static_cast<uint16_t>(src[bi]) >> bo;
                if (bo > 1u && (bi + 1u) < src_len) {
                    v2 |= static_cast<uint16_t>(src[bi + 1u]) << (8u - bo);
                }
                if ((v2 & 0x7fu) != 0x0du) {
                    only_pad = false;
                    break;
                }
            }
            if (only_pad) break;
        }
        if (ch >= 0x20u && ch <= 0x7eu) {
            dst[out++] = static_cast<char>(ch);
        } else if (ch == 0x0au || ch == 0x0du) {
            dst[out++] = ' ';
        } else if (ch == 0x00u) {
            dst[out++] = '@';
        } else {
            dst[out++] = '?';
        }
    }
    dst[out] = '\0';
}

void decode_ucs2_cb_payload(const uint8_t *src, size_t src_len, char *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src || src_len < 2u) return;
    size_t out = 0;
    for (size_t i = 0; i + 1u < src_len; i += 2u) {
        uint16_t u = static_cast<uint16_t>((static_cast<uint16_t>(src[i]) << 8u) | src[i + 1u]);
        if (u == 0x0000u || u == 0x000du) {
            /* Stop on NUL or trailing CR padding */
            bool only_pad = true;
            for (size_t k = i + 2u; k + 1u < src_len; k += 2u) {
                uint16_t u2 = static_cast<uint16_t>((static_cast<uint16_t>(src[k]) << 8u) | src[k + 1u]);
                if (u2 != 0x000du && u2 != 0x0000u) { only_pad = false; break; }
            }
            if (only_pad) break;
        }
        if (u < 0x80u) {
            if (out + 1u >= dst_cap) break;
            dst[out++] = static_cast<char>(u);
        } else if (u < 0x800u) {
            if (out + 2u >= dst_cap) break;
            dst[out++] = static_cast<char>(0xc0u | (u >> 6u));
            dst[out++] = static_cast<char>(0x80u | (u & 0x3fu));
        } else {
            if (out + 3u >= dst_cap) break;
            dst[out++] = static_cast<char>(0xe0u | (u >> 12u));
            dst[out++] = static_cast<char>(0x80u | ((u >> 6u) & 0x3fu));
            dst[out++] = static_cast<char>(0x80u | (u & 0x3fu));
        }
    }
    dst[out] = '\0';
}

bool parse_gsm_cb_pdu(const uint8_t *pdu, size_t pdu_len, int32_t slot,
                      struct dijun_ril_unsol_cb_msg *out)
{
    if (!pdu || pdu_len < 6u || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->base.slot_id = clamp_slot(slot);
    out->base.hril_error = kHrilErrSuccess;
    size_t copy_len = (pdu_len > DIJUN_RIL_MAX_CB_PDU_BYTES) ? DIJUN_RIL_MAX_CB_PDU_BYTES : pdu_len;
    out->sn = static_cast<int32_t>((static_cast<uint16_t>(pdu[0]) << 8u) | pdu[1]);
    out->mid = static_cast<int32_t>((static_cast<uint16_t>(pdu[2]) << 8u) | pdu[3]);
    uint8_t dcs_byte = pdu[4];
    snprintf(out->dcs, sizeof(out->dcs), "%02X", static_cast<unsigned>(dcs_byte));
    out->page = static_cast<int32_t>((pdu[5] >> 4u) & 0x0fu);
    out->pages = static_cast<int32_t>(pdu[5] & 0x0fu);
    out->pdu_len = static_cast<uint32_t>(copy_len);
    out->is_cdma = 0u;
    memcpy(out->pdu, pdu, copy_len);

    const uint8_t *body = pdu + 6u;
    size_t body_len = copy_len - 6u;
    if (body_len > 0) {
        uint8_t grp = static_cast<uint8_t>((dcs_byte >> 4u) & 0x0fu);
        bool is_ucs2 = (dcs_byte == 0x11u) || ((dcs_byte & 0xecu) == 0x48u) ||
                       ((dcs_byte & 0xfcu) == 0x98u);
        bool is_gsm7 = (grp == 0x00u) || (dcs_byte == 0x10u) ||
                       ((dcs_byte & 0xccu) == 0x40u) || (grp == 0x0fu && ((dcs_byte & 0x04u) == 0u));
        if (is_ucs2) {
            decode_ucs2_cb_payload(body, body_len, out->data, sizeof(out->data));
        } else if (is_gsm7) {
            decode_gsm7_cb_payload(body, body_len, out->data, sizeof(out->data));
        } else {
            size_t hlen = (body_len > 120u) ? 120u : body_len;
            hex_encode_upper(body, hlen, out->data, sizeof(out->data));
        }
    }
    return true;
}

void format_cscb_at_cmd(const struct dijun_ril_set_cb_config_req &req, char *out_cmd, size_t cap)
{
    if (!out_cmd || cap == 0) return;
    char mids[256]{};
    char dcss[256]{};
    size_t mp = 0;
    size_t dp = 0;
    uint32_t cnt = (req.count > DIJUN_RIL_MAX_CB_RANGES) ? DIJUN_RIL_MAX_CB_RANGES : req.count;
    int mode = (req.activate != 0) ? 0 : 1; /* 3GPP TS 27.005: 0=accept listed, 1=not accepted */
    for (uint32_t i = 0; i < cnt; ++i) {
        const auto &it = req.items[i];
        char tok[48]{};
        if (it.from_service_id == it.to_service_id) {
            snprintf(tok, sizeof(tok), "%d", it.from_service_id);
        } else {
            snprintf(tok, sizeof(tok), "%d-%d", it.from_service_id, it.to_service_id);
        }
        size_t tl = strlen(tok);
        if (mp + tl + 2u < sizeof(mids)) {
            if (mp > 0) mids[mp++] = ',';
            memcpy(mids + mp, tok, tl);
            mp += tl;
            mids[mp] = '\0';
        }
        char dtok[48]{};
        if (it.from_code_scheme == it.to_code_scheme) {
            snprintf(dtok, sizeof(dtok), "%d", it.from_code_scheme);
        } else {
            snprintf(dtok, sizeof(dtok), "%d-%d", it.from_code_scheme, it.to_code_scheme);
        }
        size_t dl = strlen(dtok);
        if (dp + dl + 2u < sizeof(dcss)) {
            if (dp > 0) dcss[dp++] = ',';
            memcpy(dcss + dp, dtok, dl);
            dp += dl;
            dcss[dp] = '\0';
        }
    }
    snprintf(out_cmd, cap, "AT+CSCB=%d,\"%s\",\"%s\"", mode, mids, dcss);
}

bool parse_cscb_at_resp(const char *at_resp, struct dijun_ril_cb_config_item_wire *out_items,
                        uint32_t max_items, uint32_t *out_count)
{
    if (out_count) *out_count = 0;
    if (!at_resp || !out_items || max_items == 0) return false;
    const char *p = strstr(at_resp, "+CSCB:");
    if (!p) return false;
    p += 6;
    while (*p == ' ' || *p == '\t') ++p;
    int mode = atoi(p);
    uint8_t selected = (mode == 0) ? 1u : 0u;
    const char *q1 = strchr(p, '"');
    if (!q1) return false;
    const char *q2 = strchr(q1 + 1, '"');
    if (!q2) return false;
    char mids[256]{};
    size_t mlen = static_cast<size_t>(q2 - (q1 + 1));
    if (mlen >= sizeof(mids)) mlen = sizeof(mids) - 1;
    memcpy(mids, q1 + 1, mlen);
    mids[mlen] = '\0';

    char dcss[256]{};
    const char *q3 = strchr(q2 + 1, '"');
    const char *q4 = q3 ? strchr(q3 + 1, '"') : nullptr;
    if (q3 && q4) {
        size_t dlen = static_cast<size_t>(q4 - (q3 + 1));
        if (dlen >= sizeof(dcss)) dlen = sizeof(dcss) - 1;
        memcpy(dcss, q3 + 1, dlen);
        dcss[dlen] = '\0';
    }

    int32_t dcs_from[DIJUN_RIL_MAX_CB_RANGES]{};
    int32_t dcs_to[DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t dcs_n = 0;
    const char *dp = dcss;
    while (*dp && dcs_n < DIJUN_RIL_MAX_CB_RANGES) {
        while (*dp == ',' || *dp == ' ') ++dp;
        if (!*dp) break;
        char *endp = nullptr;
        long a = strtol(dp, &endp, 10);
        if (endp == dp) break;
        long b = a;
        if (*endp == '-') {
            char *endp2 = nullptr;
            b = strtol(endp + 1, &endp2, 10);
            if (endp2 != endp + 1) endp = endp2;
        }
        dcs_from[dcs_n] = static_cast<int32_t>(a);
        dcs_to[dcs_n] = static_cast<int32_t>(b);
        ++dcs_n;
        dp = endp;
    }

    uint32_t cnt = 0;
    const char *mp = mids;
    while (*mp && cnt < max_items) {
        while (*mp == ',' || *mp == ' ') ++mp;
        if (!*mp) break;
        char *endp = nullptr;
        long a = strtol(mp, &endp, 10);
        if (endp == mp) break;
        long b = a;
        if (*endp == '-') {
            char *endp2 = nullptr;
            b = strtol(endp + 1, &endp2, 10);
            if (endp2 != endp + 1) endp = endp2;
        }
        memset(&out_items[cnt], 0, sizeof(out_items[cnt]));
        out_items[cnt].from_service_id = static_cast<int32_t>(a);
        out_items[cnt].to_service_id = static_cast<int32_t>(b);
        if (cnt < dcs_n) {
            out_items[cnt].from_code_scheme = dcs_from[cnt];
            out_items[cnt].to_code_scheme = dcs_to[cnt];
        } else if (dcs_n > 0) {
            out_items[cnt].from_code_scheme = dcs_from[0];
            out_items[cnt].to_code_scheme = dcs_to[0];
        } else {
            out_items[cnt].from_code_scheme = 0;
            out_items[cnt].to_code_scheme = 255;
        }
        out_items[cnt].selected = selected;
        ++cnt;
        mp = endp;
    }
    if (out_count) *out_count = cnt;
    return true;
}

void prepare_smsc_and_tpdu_for_at(const char *smsc_in, const char *tpdu_in,
                                  char *out_combined, size_t combined_cap,
                                  size_t *out_tpdu_bytes)
{
    char clean_smsc[64]{};
    char clean_tpdu[560]{};
    normalize_hex_upper(smsc_in, clean_smsc, sizeof(clean_smsc));
    normalize_hex_upper(tpdu_in, clean_tpdu, sizeof(clean_tpdu));
    size_t tpdu_len = strlen(clean_tpdu) / 2;
    if (!clean_smsc[0]) {
        /* If combined SCA+TPDU was passed as single hex string (len_byte != 00 and fits SCA), detect AT TPDU length */
        uint8_t raw[280]{};
        size_t rn = hex_decode_bytes(clean_tpdu, raw, sizeof(raw));
        if (rn >= 2 && raw[0] == 0x00 && (rn - 1) >= 2 && ((raw[1] & 0x03) == 0x01)) {
            /* Starts with 00 + SMS-SUBMIT TPDU */
            copy_str(out_combined, combined_cap, clean_tpdu);
            tpdu_len = rn - 1;
        } else if (rn >= 4 && raw[0] >= 2 && raw[0] <= 12 && (1u + raw[0]) < rn &&
                   ((raw[1] == 0x91 || raw[1] == 0x81))) {
            /* Starts with valid SCA header + TPDU */
            copy_str(out_combined, combined_cap, clean_tpdu);
            tpdu_len = rn - (1u + raw[0]);
        } else {
            snprintf(out_combined, combined_cap, "00%s", clean_tpdu);
        }
    } else {
        snprintf(out_combined, combined_cap, "%s%s", clean_smsc, clean_tpdu);
    }
    if (out_tpdu_bytes) *out_tpdu_bytes = tpdu_len;
}

struct CdmaSmsParsed {
    int32_t teleservice_id = 4098; /* CMT-95 */
    bool is_service_present = false;
    int32_t service_category = 0;
    int32_t addr_digit_mode = 1;
    bool addr_data_mode = false;
    int32_t addr_num_type = 0;
    int32_t addr_num_plan = 0;
    uint8_t addr_digits[64]{};
    size_t addr_len = 0;
    int32_t subaddr_type = 0;
    bool subaddr_odd = false;
    uint8_t subaddr_digits[64]{};
    size_t subaddr_len = 0;
    uint8_t bearer_data[256]{};
    size_t bearer_len = 0;
};

char decode_dtmf_digit(uint8_t d)
{
    if (d >= 1 && d <= 9) return static_cast<char>('0' + d);
    if (d == 10) return '0';
    if (d == 11) return '*';
    if (d == 12) return '#';
    return '0';
}

void decode_cdma_pdu_hex(const char *hex, CdmaSmsParsed *out)
{
    if (!out) return;
    *out = CdmaSmsParsed{};
    uint8_t raw[320]{};
    size_t n = hex_decode_bytes(hex, raw, sizeof(raw));
    if (n == 0) return;

    /* 3GPP2 C.S0015 Transport Layer: [msgType=0x00][subparamId][subparamLen][val...]... */
    bool parsed_tlv = false;
    if (n >= 4 && raw[0] <= 2) {
        size_t pos = 1;
        while (pos + 2 <= n) {
            uint8_t pid = raw[pos++];
            uint8_t plen = raw[pos++];
            if (pos + plen > n) {
                parsed_tlv = false;
                break;
            }
            const uint8_t *v = raw + pos;
            if (pid == 0x00 && plen == 2) {
                out->teleservice_id = (static_cast<int32_t>(v[0]) << 8) | v[1];
                parsed_tlv = true;
            } else if (pid == 0x01 && plen == 2) {
                out->is_service_present = true;
                out->service_category = (static_cast<int32_t>(v[0]) << 8) | v[1];
                parsed_tlv = true;
            } else if ((pid == 0x02 || pid == 0x04) && plen >= 2) {
                uint8_t b0 = v[0];
                out->addr_digit_mode = (b0 >> 7) & 1;
                out->addr_data_mode = ((b0 >> 6) & 1) != 0;
                uint32_t bitpos = 2;
                auto read_bits = [&](uint32_t cnt) -> uint32_t {
                    uint32_t acc = 0;
                    for (uint32_t k = 0; k < cnt; ++k) {
                        uint32_t byte_i = bitpos / 8;
                        uint32_t bit_i = 7 - (bitpos % 8);
                        acc = (acc << 1) | ((byte_i < plen) ? ((v[byte_i] >> bit_i) & 1u) : 0u);
                        ++bitpos;
                    }
                    return acc;
                };
                if (out->addr_digit_mode) {
                    out->addr_num_type = static_cast<int32_t>(read_bits(3));
                    if (!out->addr_data_mode) {
                        out->addr_num_plan = static_cast<int32_t>(read_bits(4));
                    }
                }
                uint32_t nfields = read_bits(8);
                if (nfields >= sizeof(out->addr_digits)) nfields = sizeof(out->addr_digits) - 1;
                out->addr_len = nfields;
                for (uint32_t i = 0; i < nfields; ++i) {
                    if (out->addr_digit_mode) {
                        out->addr_digits[i] = static_cast<uint8_t>(read_bits(8) & 0x7f);
                    } else {
                        out->addr_digits[i] = static_cast<uint8_t>(decode_dtmf_digit(static_cast<uint8_t>(read_bits(4))));
                    }
                }
                parsed_tlv = true;
            } else if ((pid == 0x03 || pid == 0x05) && plen >= 2) {
                out->subaddr_type = (v[0] >> 5) & 0x7;
                out->subaddr_odd = ((v[0] >> 4) & 1) != 0;
                uint8_t nfields = static_cast<uint8_t>(((v[0] & 0x0f) << 4) | ((v[1] >> 4) & 0x0f));
                if (nfields >= sizeof(out->subaddr_digits)) nfields = sizeof(out->subaddr_digits) - 1;
                out->subaddr_len = nfields;
                for (uint8_t i = 0; i < nfields && (1u + i + 1u) < plen; ++i) {
                    out->subaddr_digits[i] = static_cast<uint8_t>(((v[1 + i] & 0x0f) << 4) | ((v[2 + i] >> 4) & 0x0f));
                }
                parsed_tlv = true;
            } else if (pid == 0x08 && plen > 0) {
                size_t cpy = static_cast<size_t>(plen);
                if (cpy > sizeof(out->bearer_data)) cpy = sizeof(out->bearer_data);
                memcpy(out->bearer_data, v, cpy);
                out->bearer_len = cpy;
                parsed_tlv = true;
            }
            pos += plen;
        }
        if (parsed_tlv && pos == n) return;
    }
    size_t cpy = (n < sizeof(out->bearer_data)) ? n : sizeof(out->bearer_data);
    memcpy(out->bearer_data, raw, cpy);
    out->bearer_len = cpy;
}

void encode_cdma_pdu_hex(const CdmaSmsParsed &m, char *hex_out, size_t hex_cap)
{
    uint8_t out[384]{};
    size_t p = 0;
    out[p++] = 0x00; /* SMS_MSG_TYPE_POINT_TO_POINT */
    out[p++] = 0x00; /* PARAMETER_ID_TELESERVICE_IDENTIFIER */
    out[p++] = 0x02;
    out[p++] = static_cast<uint8_t>((m.teleservice_id >> 8) & 0xff);
    out[p++] = static_cast<uint8_t>(m.teleservice_id & 0xff);
    if (m.is_service_present) {
        out[p++] = 0x01;
        out[p++] = 0x02;
        out[p++] = static_cast<uint8_t>((m.service_category >> 8) & 0xff);
        out[p++] = static_cast<uint8_t>(m.service_category & 0xff);
    }
    if (m.addr_len > 0 && m.addr_len <= 64 && p + 72 < sizeof(out)) {
        uint8_t abuf[80]{};
        uint32_t bitpos = 0;
        auto write_bits = [&](uint32_t val, uint32_t cnt) {
            for (int32_t k = static_cast<int32_t>(cnt) - 1; k >= 0; --k) {
                uint32_t byte_i = bitpos / 8;
                uint32_t bit_i = 7 - (bitpos % 8);
                if (byte_i < sizeof(abuf) && ((val >> k) & 1u)) {
                    abuf[byte_i] |= static_cast<uint8_t>(1u << bit_i);
                }
                ++bitpos;
            }
        };
        write_bits(1u, 1); /* force 8-bit ASCII mode for lossless roundtrip */
        write_bits(m.addr_data_mode ? 1u : 0u, 1);
        write_bits(static_cast<uint32_t>(m.addr_num_type) & 0x7u, 3);
        if (!m.addr_data_mode) {
            write_bits(static_cast<uint32_t>(m.addr_num_plan) & 0xfu, 4);
        }
        write_bits(static_cast<uint32_t>(m.addr_len) & 0xffu, 8);
        for (size_t i = 0; i < m.addr_len; ++i) {
            write_bits(m.addr_digits[i], 8);
        }
        uint8_t blen = static_cast<uint8_t>((bitpos + 7) / 8);
        out[p++] = 0x02; /* ORIGINATING_ADDRESS */
        out[p++] = blen;
        memcpy(out + p, abuf, blen);
        p += blen;
    }
    if (m.bearer_len > 0 && p + 2 + m.bearer_len < sizeof(out)) {
        out[p++] = 0x08; /* BEARER_DATA */
        out[p++] = static_cast<uint8_t>(m.bearer_len);
        memcpy(out + p, m.bearer_data, m.bearer_len);
        p += m.bearer_len;
    }
    hex_encode_upper(out, p, hex_out, hex_cap);
}

struct RadioRespInfo {
    int32_t type = 0;
    int32_t serial = 0;
    int32_t error = 0;
};

bool read_radio_resp_info(const BinderNdkApi &api, const AParcel *p, RadioRespInfo *out)
{
    int32_t non_null = 0;
    if (api.readInt32(p, &non_null) != 0 || non_null == 0) {
        return false;
    }
    int32_t start = api.getDataPos(p);
    int32_t psz = 0;
    if (api.readInt32(p, &psz) != 0 || psz < 4) {
        return false;
    }
    if (api.getDataPos(p) - start < psz) api.readInt32(p, &out->type);
    if (api.getDataPos(p) - start < psz) api.readInt32(p, &out->serial);
    if (api.getDataPos(p) - start < psz) api.readInt32(p, &out->error);
    (void)api.setDataPos(p, start + psz);
    return true;
}

bool read_nullable_parcelable_begin(const BinderNdkApi &api, const AParcel *p,
                                    bool *out_present, int32_t *out_end)
{
    *out_present = false;
    *out_end = api.getDataPos(p);
    int32_t non_null = 0;
    if (api.readInt32(p, &non_null) != 0) {
        return false;
    }
    if (non_null == 0) {
        return true;
    }
    int32_t start = api.getDataPos(p);
    int32_t psz = 0;
    if (api.readInt32(p, &psz) != 0 || psz < 4) {
        return false;
    }
    *out_present = true;
    *out_end = start + psz;
    return true;
}

/* Export desensitized serving cell tuples (mcc,mnc,tac,cid,rsrp_dbm — ZERO PII!)
 * atomically to /data/vendor/gnss/cell_info.txt (or DIJUN_GNSS_CELL_INFO_PATH)
 * so dijun_nlp_resolver + locationhub have immediate indoor/basement cell context. */
static void write_atomic_cell_file(const char *target, const char *body, int pos)
{
    if (!target || !target[0]) return;
    char tmp_p[256]{};
    int tn = snprintf(tmp_p, sizeof(tmp_p), "%s.tmp.%d", target, static_cast<int>(getpid()));
    if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_p)) return;
    mode_t old_m = umask(0022);
    int fd = open(tmp_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    umask(old_m);
    if (fd < 0) return;
    if (pos > 0) {
        ssize_t wr = write(fd, body, static_cast<size_t>(pos));
        (void)wr;
    }
    close(fd);
    if (rename(tmp_p, target) != 0) {
        (void)unlink(tmp_p);
    }
}

static bool ensure_gnss_dir_under(const char *parent_dir, const char *gnss_dir)
{
    struct stat st {};
    if (stat(gnss_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        return true;
    }
    if (stat(parent_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
        mode_t m = umask(0022);
        (void)mkdir(gnss_dir, 0755);
        umask(m);
        return (stat(gnss_dir, &st) == 0 && S_ISDIR(st.st_mode));
    }
    return false;
}

void export_nlp_cells_file(const struct dijun_ril_cell_info_msg cells[2])
{
    char body[384]{};
    int pos = 0;
    const int64_t now_ns = monotonic_ns();
    for (int s = 0; s < 2; ++s) {
        if (!cells[s].valid || cells[s].mcc <= 0 || cells[s].cell_id <= 0) {
            continue;
        }
        int32_t dbm = (cells[s].rsrp < 0) ? cells[s].rsrp
                                          : ((cells[s].rsrp > 0) ? -cells[s].rsrp : -85);
        if (dbm < -140 || dbm > -35) dbm = -85;
        int32_t rat = (cells[s].rat_type > 0) ? cells[s].rat_type : 6;
        int64_t ts_ns = (cells[s].cell_time_ns > 0) ? cells[s].cell_time_ns : now_ns;
        int n = snprintf(body + pos, sizeof(body) - static_cast<size_t>(pos),
                         "%d,%d,%d,%lld,%d,%d,%lld\n",
                         cells[s].mcc, cells[s].mnc, cells[s].tac,
                         static_cast<long long>(cells[s].cell_id), dbm, rat,
                         static_cast<long long>(ts_ns));
        if (n > 0 && static_cast<size_t>(pos + n) < sizeof(body)) {
            pos += n;
        }
    }

    const char *env_p = getenv("DIJUN_GNSS_CELL_INFO_PATH");
    if (env_p && env_p[0]) {
        write_atomic_cell_file(env_p, body, pos);
        return;
    }
    if (ensure_gnss_dir_under("/data/vendor", "/data/vendor/gnss")) {
        write_atomic_cell_file("/data/vendor/gnss/cell_info.txt", body, pos);
    }
    if (ensure_gnss_dir_under("/data/dijun-sidecar/data_vendor",
                              "/data/dijun-sidecar/data_vendor/gnss")) {
        write_atomic_cell_file("/data/dijun-sidecar/data_vendor/gnss/cell_info.txt", body, pos);
    }
}

/* Non-blocking Wi-Fi 6GHz country=US / sae_pwe=2 regulatory config healer on Airplane-OFF:
 * never spawns subprocesses or uses sed -i; only checks existing wpa_supplicant.conf in-place. */
void heal_wifi_country_us_nonblock()
{
    const char *env_w = getenv("DIJUN_WPA_CONF_PATH");
    const char *wpath = (env_w && env_w[0])
                            ? env_w
                            : "/data/service/el1/public/wifi/wpa_supplicant/wpa_supplicant.conf";
    int fd = open(wpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[2048]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';
    if (strstr(buf, "country=US") != nullptr && strstr(buf, "sae_pwe=2") != nullptr) {
        return;
    }
    char out[2304]{};
    int opos = 0;
    if (strstr(buf, "country=") == nullptr) {
        opos += snprintf(out + opos, sizeof(out) - static_cast<size_t>(opos), "country=US\n");
    }
    if (strstr(buf, "sae_pwe=") == nullptr) {
        opos += snprintf(out + opos, sizeof(out) - static_cast<size_t>(opos), "sae_pwe=2\n");
    }
    const char *p = buf;
    while (*p && static_cast<size_t>(opos + 64) < sizeof(out)) {
        const char *eol = strchr(p, '\n');
        size_t l = eol ? static_cast<size_t>(eol - p + 1) : strlen(p);
        if (strncmp(p, "country=", 8) == 0 && strncmp(p, "country=US", 10) != 0) {
            opos += snprintf(out + opos, sizeof(out) - static_cast<size_t>(opos), "country=US\n");
        } else {
            if (static_cast<size_t>(opos) + l < sizeof(out)) {
                memcpy(out + opos, p, l);
                opos += static_cast<int>(l);
            }
        }
        p += l;
    }
    /* In-place overwrite (O_WRONLY | O_TRUNC) preserves inode for file watchers! */
    int wfd = open(wpath, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (wfd >= 0) {
        ssize_t wr = write(wfd, out, static_cast<size_t>(opos));
        (void)wr;
        close(wfd);
    }
}

/* Signal value normalizers returning 0 (not camped / unset) when invalid,
 * matching donor libril_vendor.z.so:0x27ed0 zeroed HRilRssi contract. */
int32_t parse_valid_rsrp_dbm(int32_t v)
{
    if (v == INT32_MAX || v == 99 || v == 0 || v == -1) return 0;
    if (v >= 20 && v <= 170) return -v;
    if (v <= -20 && v >= -170) return v;
    return 0;
}

int32_t parse_valid_rsrq_db(int32_t v)
{
    if (v == INT32_MAX || v == 0) return 0;
    if (v >= 1 && v <= 45) return -v;
    if (v <= -1 && v >= -45) return v;
    return 0;
}

int32_t parse_valid_sinr_val(int32_t v)
{
    if (v == INT32_MAX || v < -300 || v > 500) return 0;
    return v;
}

int32_t parse_valid_cdma_dbm(int32_t v)
{
    if (v == INT32_MAX || v == 0 || v == -1) return 0;
    if (v >= 20 && v <= 130) return -v;
    if (v <= -20 && v >= -130) return v;
    return 0;
}

int32_t parse_valid_cdma_ecio(int32_t v)
{
    if (v == INT32_MAX || v == 0 || v == -1) return 0;
    if (v >= 1 && v <= 200) return -v;
    if (v <= -1 && v >= -200) return v;
    return 0;
}

/* Enforce OHOS TelephonyStateRegistryProxy::UpdateSignalInfo invariant (size < 3,
 * verified at libtel_core_service_api.z.so:0xd3e38): keep at most 2 active RATs
 * prioritized NR > LTE > WCDMA > GSM > CDMA > TDSCDMA and zero all others. */
void enforce_max_two_rats(struct dijun_ril_signal_msg *m)
{
    if (!m) return;
    bool has_nr = (m->nr_rsrp != 0 || m->nr_rsrq != 0 || m->nr_sinr != 0);
    bool has_lte = (m->lte_rsrp != 0 || m->lte_rsrq != 0 || m->lte_snr != 0 || m->lte_rxlev != 0);
    bool has_wcdma = (m->wcdma_rscp != 0 || m->wcdma_ecio != 0 || m->wcdma_rxlev != 0 || m->wcdma_ber != 0);
    bool has_gsm = (m->gw_rxlev != 0 || m->gw_ber != 0);
    bool has_cdma = (m->cdma_rssi != 0 || m->cdma_ecno != 0);
    bool has_td = (m->tdscdma_rscp != 0);

    int kept = 0;
    if (has_nr) {
        kept++;
    }
    if (has_lte) {
        if (kept >= 2) {
            m->lte_rxlev = 0; m->lte_rsrp = 0; m->lte_rsrq = 0; m->lte_snr = 0;
        } else {
            kept++;
        }
    }
    if (has_wcdma) {
        if (kept >= 2) {
            m->wcdma_rxlev = 0; m->wcdma_ecio = 0; m->wcdma_rscp = 0; m->wcdma_ber = 0;
        } else {
            kept++;
        }
    }
    if (has_gsm) {
        if (kept >= 2) {
            m->gw_rxlev = 0; m->gw_ber = 0;
        } else {
            kept++;
        }
    }
    if (has_cdma) {
        if (kept >= 2) {
            m->cdma_rssi = 0; m->cdma_ecno = 0;
        } else {
            kept++;
        }
    }
    if (has_td) {
        if (kept >= 2) {
            m->tdscdma_rscp = 0;
        } else {
            kept++;
        }
    }
}

bool parse_crsm_response_cpp(const char *resp, int32_t *out_sw1, int32_t *out_sw2,
                             char *out_hex, size_t hex_cap)
{
    if (out_sw1) *out_sw1 = 0;
    if (out_sw2) *out_sw2 = 0;
    if (out_hex && hex_cap > 0) out_hex[0] = '\0';
    if (!resp) return false;
    const char *p = strstr(resp, "+CRSM:");
    if (!p) return false;
    p += 6;
    while (*p == ' ') ++p;
    int sw1 = 0, sw2 = 0, consumed = 0;
    if (sscanf(p, "%d,%d%n", &sw1, &sw2, &consumed) < 2) {
        return false;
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
    return true;
}

void build_crsm_cmd(char *cmd, size_t cap, const struct dijun_ril_sim_io_req &io, bool quote_empty_data)
{
    const char *dstr = io.data[0] ? io.data : "";
    const char *pstr = io.path[0] ? io.path : "";
    if (dstr[0] && pstr[0]) {
        snprintf(cmd, cap, "AT+CRSM=%d,%d,%d,%d,%d,\"%s\",\"%s\"",
                 io.command, io.file_id, io.p1, io.p2, io.p3, dstr, pstr);
    } else if (pstr[0]) {
        if (quote_empty_data) {
            snprintf(cmd, cap, "AT+CRSM=%d,%d,%d,%d,%d,\"\",\"%s\"",
                     io.command, io.file_id, io.p1, io.p2, io.p3, pstr);
        } else {
            snprintf(cmd, cap, "AT+CRSM=%d,%d,%d,%d,%d,,\"%s\"",
                     io.command, io.file_id, io.p1, io.p2, io.p3, pstr);
        }
    } else if (dstr[0]) {
        snprintf(cmd, cap, "AT+CRSM=%d,%d,%d,%d,%d,\"%s\"",
                 io.command, io.file_id, io.p1, io.p2, io.p3, dstr);
    } else {
        snprintf(cmd, cap, "AT+CRSM=%d,%d,%d,%d,%d",
                 io.command, io.file_id, io.p1, io.p2, io.p3);
    }
}

void bcd_iccid_hex_to_ascii(const char *hex, char *out, size_t cap)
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

void ascii_iccid_to_bcd_hex(const char *iccid, char *out_hex, size_t hex_cap)
{
    if (!out_hex || hex_cap == 0) return;
    out_hex[0] = '\0';
    if (!iccid || !iccid[0]) return;
    size_t len = strlen(iccid);
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 3 <= hex_cap; i += 2) {
        char d0 = iccid[i];
        char d1 = (i + 1 < len) ? iccid[i + 1] : 'F';
        out_hex[pos++] = d1;
        out_hex[pos++] = d0;
    }
    out_hex[pos] = '\0';
}

bool is_valid_iccid_str(const char *s)
{
    if (!s) return false;
    size_t len = strlen(s);
    if (len < 10 || len > 24) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!isxdigit(static_cast<unsigned char>(s[i]))) return false;
    }
    return true;
}

bool parse_cireg_line(const char *resp, int32_t *out_reg, int32_t *out_ext)
{
    if (out_reg) *out_reg = 0;
    if (out_ext) *out_ext = 0;
    if (!resp) return false;
    const char *p = strstr(resp, "+CIREG:");
    bool is_eireg = false;
    if (p) {
        p += 7;
    } else if ((p = strstr(resp, "+CIREGU:")) != nullptr) {
        p += 8;
        is_eireg = true;
    } else if ((p = strstr(resp, "+EIREG:")) != nullptr) {
        p += 7;
        is_eireg = true;
    } else {
        return false;
    }
    while (*p == ' ') ++p;
    int v0 = 0, v1 = 0, v2 = 0;
    int cnt = sscanf(p, "%d,%d,%d", &v0, &v1, &v2);
    if (cnt <= 0) return false;
    if (is_eireg) {
        if (out_reg) *out_reg = (v0 != 0) ? 1 : 0;
        if (cnt >= 2 && out_ext) *out_ext = v1;
    } else {
        if (cnt >= 2) {
            if (out_reg) *out_reg = (v1 != 0) ? 1 : 0;
            if (cnt >= 3 && out_ext) *out_ext = v2;
        } else {
            if (out_reg) *out_reg = (v0 != 0) ? 1 : 0;
        }
    }
    return true;
}

int32_t map_android_rat_to_hril(int32_t rat)
{
    switch (rat) {
    case 1:  /* GPRS */
    case 2:  /* EDGE */
    case 16: /* GSM */
        return kTechGsm;
    case 3:  /* UMTS */
    case 9:  /* HSDPA */
    case 10: /* HSUPA */
    case 11: /* HSPA */
    case 15: /* HSPAP */
    case 17: /* TD_SCDMA */
        return kTechWcdma;
    case 14: /* LTE */
        return kTechLte;
    case 19: /* LTE_CA */
        return kTechLteCa;
    case 20: /* NR */
        return kTechNr;
    default:
        return kTechUnknown;
    }
}

/* Map 3GPP band union + ARFCN to OHOS HRilFrequencyType:
 * 0=NONE, 1=LOW (<1GHz), 2=MID (1..3GHz), 3=HIGH (3..6GHz Sub-6G), 4=MMWAVE (>=24.25GHz) */
int32_t infer_phy_freq_range(int32_t band_tag, int32_t band_num, int32_t dl_arfcn, int32_t hril_rat)
{
    if (band_tag == 4) { /* ngranBand */
        if (band_num >= 257) {
            return 4;
        }
        if (band_num == 46 || band_num == 47 || band_num == 77 ||
            band_num == 78 || band_num == 79 || band_num == 96) {
            return 3;
        }
        if (band_num == 5 || band_num == 8 || band_num == 12 ||
            band_num == 20 || band_num == 26 || band_num == 28 || band_num == 71) {
            return 1;
        }
        if (band_num > 0) {
            return 2;
        }
    } else if (band_tag == 3) { /* eutranBand */
        if (band_num == 5 || band_num == 8 || band_num == 12 || band_num == 17 ||
            band_num == 20 || band_num == 26 || band_num == 28) {
            return 1;
        }
        if (band_num == 42 || band_num == 43 || band_num == 46 || band_num == 48) {
            return 3;
        }
        if (band_num > 0) {
            return 2;
        }
    }
    if ((band_tag == 4 || hril_rat == kTechNr) && dl_arfcn > 0 && dl_arfcn != INT32_MAX) {
        if (dl_arfcn >= 2016667) return 4;
        if (dl_arfcn >= 600000) return 3;
        if (dl_arfcn >= 200000) return 2;
        return 1;
    }
    return 0;
}

int32_t map_radio_error_to_hril(int32_t radio_err)
{
    switch (radio_err) {
    case 0: return kHrilErrSuccess;        /* NONE */
    case 1: return kHrilErrRadioNotAvailable; /* RADIO_NOT_AVAILABLE */
    case 2: return kHrilErrGenericFailure; /* GENERIC_FAILURE */
    case 6: return kHrilErrInvalidParameter; /* REQUEST_NOT_SUPPORTED */
    case 11: return kHrilErrInvalidResponse; /* SIM_ABSENT */
    case 13: return kRilErrModeNotSupported; /* MODE_NOT_SUPPORTED */
    case 44: return kHrilErrInvalidParameter; /* INVALID_ARGUMENTS */
    case 54: return kRilErrOperationNotAllowed; /* OPERATION_NOT_ALLOWED */
    default: return (radio_err != 0) ? kHrilErrGenericFailure : kHrilErrSuccess;
    }
}

constexpr int32_t kRafGsmMask      = (1 << 1) | (1 << 2) | (1 << 16);                       /* 0x010006 */
constexpr int32_t kRafCdma1xMask   = (1 << 4) | (1 << 5) | (1 << 6);                        /* 0x000070 */
constexpr int32_t kRafEvdoMask     = (1 << 7) | (1 << 8) | (1 << 12) | (1 << 13);           /* 0x003180 */
constexpr int32_t kRafCdmaMask     = kRafCdma1xMask | kRafEvdoMask;                         /* 0x0031f0 */
constexpr int32_t kRafWcdmaMask    = (1 << 3) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 15); /* 0x008e08 */
constexpr int32_t kRafTdscdmaMask  = (1 << 17);                                             /* 0x020000 */
constexpr int32_t kRaf3gMask       = kRafWcdmaMask | kRafTdscdmaMask;                       /* 0x028e08 */
constexpr int32_t kRafLteMask      = (1 << 14) | (1 << 19);                                 /* 0x084000 */
constexpr int32_t kRafNrMask       = (1 << 20);                                             /* 0x100000 */
constexpr int32_t kRafT800Full5g   = kRafGsmMask | kRaf3gMask | kRafLteMask | kRafNrMask;   /* 0x1bce0e */
constexpr int32_t kRafGlobalFull5g = kRafT800Full5g | kRafCdmaMask;                         /* 0x1bfffe */

/* Exact OS4.0.5.0 libmtk-ril.so .rodata RAF -> ERAT table @ VMA 0x173bf4 (34 entries).
 * Entries 0..30 map directly to AT+ERAT=<idx>,<prefer_act>;
 * entries 31..33 use override tables @ 0x173c7c (mode) and @ 0x173c88 (act). */
constexpr uint32_t kMtkEratTableSize = 34u;
constexpr uint32_t kMtkEratRafTable[kMtkEratTableSize] = {
    0x010006u, /*  0: GSM */
    0x028e08u, /*  1: WCDMA/TD-SCDMA */
    0x038e0eu, /*  2: GSM + 3G */
    0x084000u, /*  3: LTE + LTE_CA */
    0x094006u, /*  4: GSM + LTE */
    0x0ace08u, /*  5: 3G + LTE */
    0x0bce0eu, /*  6: GSM + 3G + LTE */
    0x0031f0u, /*  7: CDMA + EVDO */
    0x0131f6u, /*  8: GSM + CDMA + EVDO */
    0x02bff8u, /*  9: 3G + CDMA + EVDO */
    0x03bffeu, /* 10: GSM + 3G + CDMA + EVDO */
    0x0871f0u, /* 11: LTE + CDMA + EVDO */
    0x0971f6u, /* 12: GSM + LTE + CDMA + EVDO */
    0x0afff8u, /* 13: 3G + LTE + CDMA + EVDO */
    0x0bfffeu, /* 14: GSM + 3G + LTE + CDMA + EVDO */
    0x100000u, /* 15: NR */
    0x110006u, /* 16: NR + GSM */
    0x128e08u, /* 17: NR + 3G */
    0x138e0eu, /* 18: NR + GSM + 3G */
    0x184000u, /* 19: NR + LTE */
    0x194006u, /* 20: NR + GSM + LTE */
    0x1ace08u, /* 21: NR + 3G + LTE */
    0x1bce0eu, /* 22: NR + GSM + 3G + LTE (kRafT800Full5g) */
    0x1031f0u, /* 23: NR + CDMA + EVDO */
    0x1131f6u, /* 24: NR + GSM + CDMA + EVDO */
    0x12bff8u, /* 25: NR + 3G + CDMA + EVDO */
    0x13bffeu, /* 26: NR + GSM + 3G + CDMA + EVDO */
    0x1871f0u, /* 27: NR + LTE + CDMA + EVDO */
    0x1971f6u, /* 28: NR + GSM + LTE + CDMA + EVDO */
    0x1afff8u, /* 29: NR + 3G + LTE + CDMA + EVDO */
    0x1bfffeu, /* 30: NR + GSM + 3G + LTE + CDMA + EVDO (kRafGlobalFull5g) */
    0x000070u, /* 31: IS95A|IS95B|1xRTT -> override AT+ERAT=7,32 */
    0x003180u, /* 32: EVDO_0|A|B|EHRPD  -> override AT+ERAT=7,64 */
    0x010076u, /* 33: GSM + CDMA 1x     -> override AT+ERAT=8,32 */
};
constexpr int32_t kMtkEratOverrideMode[3] = {7, 7, 8};
constexpr int32_t kMtkEratOverrideAct[3]  = {32, 64, 32};

/* Exact OS4.0.5.0 libmtkmipc-ril.so RmmNwRatSwitchHandler::adjustRaf(int) @ 0x2f5070..0x2f50e8 */
int32_t mtk_adjust_raf(int32_t raf)
{
    uint32_t u = static_cast<uint32_t>(raf);
    if ((u & static_cast<uint32_t>(kRafGsmMask)) != 0u) {
        u |= static_cast<uint32_t>(kRafGsmMask);
    }
    if ((u & static_cast<uint32_t>(kRaf3gMask)) != 0u) {
        u |= static_cast<uint32_t>(kRaf3gMask);
    }
    if ((u & static_cast<uint32_t>(kRafCdma1xMask)) != 0u) {
        u |= static_cast<uint32_t>(kRafCdma1xMask);
    }
    if ((u & static_cast<uint32_t>(kRafEvdoMask)) != 0u) {
        u |= static_cast<uint32_t>(kRafEvdoMask);
    }
    if ((u & static_cast<uint32_t>(kRafLteMask)) != 0u) {
        u |= static_cast<uint32_t>(kRafLteMask);
    }
    constexpr uint32_t k3g4g5g = static_cast<uint32_t>(kRaf3gMask | kRafLteMask | kRafNrMask); /* 0x1ace08 */
    if ((u & k3g4g5g) != 0u && (u & static_cast<uint32_t>(kRafCdmaMask)) != 0u) {
        u |= static_cast<uint32_t>(kRafCdmaMask);
    }
    return static_cast<int32_t>(u);
}

/* Forward RAF -> (rat_mode, prefer_act) matching libmtk-ril.so @ 0x3ba3f0..0x3ba470 */
bool mtk_raf_to_erat(int32_t raf, int32_t *out_rat_mode, int32_t *out_prefer_act,
                     bool prefer_rat_enabled = true)
{
    uint32_t adj = static_cast<uint32_t>(mtk_adjust_raf(raf));
    int32_t prefer_act = 0;
    if (prefer_rat_enabled) {
        if ((adj & static_cast<uint32_t>(kRafNrMask)) != 0u) {
            prefer_act = 128; /* 0x80 */
        } else if ((adj & static_cast<uint32_t>(kRafLteMask)) != 0u) {
            prefer_act = 4; /* 0x04 */
        }
    }
    for (uint32_t idx = 0u; idx < kMtkEratTableSize; ++idx) {
        if (kMtkEratRafTable[idx] == adj) {
            int32_t mode = static_cast<int32_t>(idx);
            if (idx >= 31u) {
                uint32_t ov = idx - 31u;
                mode = kMtkEratOverrideMode[ov];
                prefer_act = kMtkEratOverrideAct[ov];
            }
            if (out_rat_mode) *out_rat_mode = mode;
            if (out_prefer_act) *out_prefer_act = prefer_act;
            return true;
        }
    }
    return false;
}

/* Reverse (rat_mode, prefer_rat) -> RAF matching libmtk-ril.so @ 0x3ba9f8..0x3baa54 */
bool mtk_erat_to_raf(int32_t rat_mode, int32_t prefer_rat, int32_t *out_raf)
{
    if (rat_mode < 0 || prefer_rat < 0) return false;
    uint32_t idx = 0u;
    if (rat_mode == 7 && prefer_rat == 32) {
        idx = 31u;
    } else if (rat_mode == 7 && prefer_rat == 64) {
        idx = 32u;
    } else if (rat_mode == 8 && prefer_rat == 32) {
        idx = 33u;
    } else if (rat_mode <= 30) {
        idx = static_cast<uint32_t>(rat_mode);
    } else {
        return false;
    }
    if (out_raf) *out_raf = static_cast<int32_t>(kMtkEratRafTable[idx]);
    return true;
}

bool parse_strict_nonneg_i32(const char *p, const char **end_out, int32_t *val_out)
{
    if (!p) return false;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p < '0' || *p > '9') return false;
    uint64_t acc = 0u;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10u + static_cast<uint64_t>(*p - '0');
        if (acc > static_cast<uint64_t>(INT32_MAX)) return false;
        ++p;
    }
    while (*p == ' ' || *p == '\t') ++p;
    if (end_out) *end_out = p;
    if (val_out) *val_out = static_cast<int32_t>(acc);
    return true;
}

/* Parse +ERAT: <curr_rat>,<gprs_status>,<rat_mode>,<prefer_rat>[,<ext_int>...]
 * Fail-closed on the first +ERAT: line: rejects missing fields, negatives,
 * non-digits, INT32 overflow, and trailing garbage. */
bool parse_erat_at_response(const char *resp, int32_t *out_rat_mode, int32_t *out_prefer_rat)
{
    if (!resp) return false;
    const char *p = resp;
    while (*p != '\0') {
        while (*p == '\r' || *p == '\n') ++p;
        if (*p == '\0') break;
        const char *line = p;
        while (*p != '\0' && *p != '\r' && *p != '\n') ++p;
        const char *line_end = p;

        while (line < line_end && (*line == ' ' || *line == '\t')) ++line;
        if (static_cast<size_t>(line_end - line) >= 6u && strncmp(line, "+ERAT:", 6u) == 0) {
            const char *cur = line + 6u;
            int32_t vals[4] = {0, 0, 0, 0};
            for (int k = 0; k < 4; ++k) {
                const char *nxt = nullptr;
                if (!parse_strict_nonneg_i32(cur, &nxt, &vals[k]) || nxt > line_end) {
                    return false;
                }
                cur = nxt;
                if (k < 3) {
                    if (cur >= line_end || *cur != ',') return false;
                    ++cur;
                }
            }
            while (cur < line_end && *cur == ',') {
                ++cur;
                int32_t ext_v = 0;
                const char *nxt = nullptr;
                if (!parse_strict_nonneg_i32(cur, &nxt, &ext_v) || nxt > line_end) {
                    return false;
                }
                cur = nxt;
            }
            if (cur != line_end) return false;
            if (out_rat_mode) *out_rat_mode = vals[2];
            if (out_prefer_rat) *out_prefer_rat = vals[3];
            return true;
        }
    }
    return false;
}

/* OS4.0.5.0 libmtk-ril.so AT+E5GOPT 3-bit mask (requestSetN1ModeEnabled @ 0x3a9f54,
 * requestGetN1ModeEnabled @ 0x3aa1a8): bit0=base(1), bit1=SA(N1), bit2=NSA(EN-DC). */
bool ohos_nr_mode_to_mtk_e5gopt_mask(int32_t mode, int32_t *out_mask)
{
    int32_t mask = 0;
    switch (mode) {
    case 0: mask = 1; break; /* 0b001: disable SA & NSA */
    case 1: mask = 5; break; /* 0b101: NSA_ONLY */
    case 2: mask = 3; break; /* 0b011: SA_ONLY */
    case 3: mask = 7; break; /* 0b111: NSA_AND_SA */
    default: return false;
    }
    if (out_mask) *out_mask = mask;
    return true;
}

bool mtk_e5gopt_mask_to_ohos_nr_mode(int32_t mask, int32_t *out_mode)
{
    if (mask < 0 || mask > 7) return false;
    bool sa = (mask & 0x2) != 0;
    bool nsa = (mask & 0x4) != 0;
    int32_t mode = 0;
    if (nsa && sa) {
        mode = 3;
    } else if (sa) {
        mode = 2;
    } else if (nsa) {
        mode = 1;
    } else {
        mode = 0;
    }
    if (out_mode) *out_mode = mode;
    return true;
}

bool parse_e5gopt_at_response(const char *resp, int32_t *out_mask)
{
    if (!resp) return false;
    const char *p = resp;
    while (*p != '\0') {
        while (*p == '\r' || *p == '\n') ++p;
        if (*p == '\0') break;
        const char *line = p;
        while (*p != '\0' && *p != '\r' && *p != '\n') ++p;
        const char *line_end = p;

        while (line < line_end && (*line == ' ' || *line == '\t')) ++line;
        if (static_cast<size_t>(line_end - line) >= 8u && strncmp(line, "+E5GOPT:", 8u) == 0) {
            int32_t mask = -1;
            const char *nxt = nullptr;
            if (!parse_strict_nonneg_i32(line + 8u, &nxt, &mask) || nxt != line_end) {
                return false;
            }
            if (mask < 0 || mask > 7) return false;
            if (out_mask) *out_mask = mask;
            return true;
        }
    }
    return false;
}

/* Independent Apache-2.0 IPC wire contract for optional U-4 modem-gpl2 canary
 * daemon (mere aggregation over AF_UNIX SOCK_SEQPACKET + SO_PEERCRED; default OFF).
 * Zero headers or symbols imported from GPL-2.0-only modem-gpl2/. */
constexpr const char *kU4ModemGpl2FlagPath = "/data/vendor/dijun/modem_gpl2_enable";
constexpr const char *kU4ModemGpl2SockPath = "/dev/unix/socket/dijun/openmipc.sock";
constexpr uint32_t kU4ModemIpcHdrBytes = 16u;
constexpr uint32_t kU4ModemIpcMaxPayload = 65536u;
/* Unix SOCK_SEQPACKET IPC magic for openmipcd ('OMIP' = 0x4F4D4950; distinct
 * from the inner modem chardev MIPC frame magic 0x24541984 carried in payload). */
[[maybe_unused]] constexpr uint32_t kU4OpenMipcIpcMagic = 0x4F4D4950u;

struct U4ModemIpcHdr {
    uint32_t magic;
    uint16_t opcode;
    uint16_t flags;
    uint32_t seq;
    uint32_t payload_len;
};
static_assert(sizeof(U4ModemIpcHdr) == kU4ModemIpcHdrBytes, "U4ModemIpcHdr must be 16 bytes");
static_assert(offsetof(U4ModemIpcHdr, magic) == 0u, "magic offset");
static_assert(offsetof(U4ModemIpcHdr, opcode) == 4u, "opcode offset");
static_assert(offsetof(U4ModemIpcHdr, flags) == 6u, "flags offset");
static_assert(offsetof(U4ModemIpcHdr, seq) == 8u, "seq offset");
static_assert(offsetof(U4ModemIpcHdr, payload_len) == 12u, "payload_len offset");

bool u4_modem_gpl2_canary_enabled(const char *flag_path = kU4ModemGpl2FlagPath)
{
    if (!flag_path || !flag_path[0]) return false;
    int fd = open(flag_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st {};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16) {
        close(fd);
        return false;
    }
    char buf[18]{};
    size_t total = 0u;
    while (total < 17u) {
        ssize_t n = read(fd, buf + total, 17u - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        total += static_cast<size_t>(n);
    }
    close(fd);
    if (total == 0u || total > 16u) return false;
    if (memchr(buf, '\0', total) != nullptr) return false;
    while (total > 0u && (buf[total - 1u] == '\n' || buf[total - 1u] == '\r')) {
        --total;
    }
    return (total == 1u && buf[0] == '1');
}

[[maybe_unused]] void u4_encode_ipc_hdr(uint8_t out[kU4ModemIpcHdrBytes], const U4ModemIpcHdr &h)
{
    out[0] = static_cast<uint8_t>(h.magic & 0xffu);
    out[1] = static_cast<uint8_t>((h.magic >> 8) & 0xffu);
    out[2] = static_cast<uint8_t>((h.magic >> 16) & 0xffu);
    out[3] = static_cast<uint8_t>((h.magic >> 24) & 0xffu);
    out[4] = static_cast<uint8_t>(h.opcode & 0xffu);
    out[5] = static_cast<uint8_t>((h.opcode >> 8) & 0xffu);
    out[6] = static_cast<uint8_t>(h.flags & 0xffu);
    out[7] = static_cast<uint8_t>((h.flags >> 8) & 0xffu);
    out[8] = static_cast<uint8_t>(h.seq & 0xffu);
    out[9] = static_cast<uint8_t>((h.seq >> 8) & 0xffu);
    out[10] = static_cast<uint8_t>((h.seq >> 16) & 0xffu);
    out[11] = static_cast<uint8_t>((h.seq >> 24) & 0xffu);
    out[12] = static_cast<uint8_t>(h.payload_len & 0xffu);
    out[13] = static_cast<uint8_t>((h.payload_len >> 8) & 0xffu);
    out[14] = static_cast<uint8_t>((h.payload_len >> 16) & 0xffu);
    out[15] = static_cast<uint8_t>((h.payload_len >> 24) & 0xffu);
}

[[maybe_unused]] bool u4_decode_ipc_hdr(const uint8_t *in, size_t len, U4ModemIpcHdr *out)
{
    if (!in || !out || len < kU4ModemIpcHdrBytes) return false;
    U4ModemIpcHdr h{};
    h.magic = static_cast<uint32_t>(in[0])
            | (static_cast<uint32_t>(in[1]) << 8)
            | (static_cast<uint32_t>(in[2]) << 16)
            | (static_cast<uint32_t>(in[3]) << 24);
    h.opcode = static_cast<uint16_t>(static_cast<uint16_t>(in[4]) | (static_cast<uint16_t>(in[5]) << 8));
    h.flags  = static_cast<uint16_t>(static_cast<uint16_t>(in[6]) | (static_cast<uint16_t>(in[7]) << 8));
    h.seq = static_cast<uint32_t>(in[8])
          | (static_cast<uint32_t>(in[9]) << 8)
          | (static_cast<uint32_t>(in[10]) << 16)
          | (static_cast<uint32_t>(in[11]) << 24);
    h.payload_len = static_cast<uint32_t>(in[12])
                  | (static_cast<uint32_t>(in[13]) << 8)
                  | (static_cast<uint32_t>(in[14]) << 16)
                  | (static_cast<uint32_t>(in[15]) << 24);
    if (h.payload_len > kU4ModemIpcMaxPayload) return false;
    *out = h;
    return true;
}

[[maybe_unused]] int u4_modem_gpl2_probe_socket(const char *sock_path = kU4ModemGpl2SockPath,
                                                const char *flag_path = kU4ModemGpl2FlagPath)
{
    if (!u4_modem_gpl2_canary_enabled(flag_path)) return -EPERM;
    if (!sock_path || !sock_path[0]) return -EINVAL;
    struct sockaddr_un sa {};
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(sa.sun_path)) return -ENAMETOOLONG;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, sock_path, slen + 1u);
    if (connect(fd, reinterpret_cast<const struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    struct ucred cred {};
    socklen_t clen = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 || clen != sizeof(cred)) {
        int err = (errno > 0) ? -errno : -EACCES;
        close(fd);
        return err;
    }
    uid_t self_uid = geteuid();
    if (cred.uid != 0u && cred.uid != self_uid) {
        close(fd);
        return -EACCES;
    }
    close(fd);
    return 0;
}

/* Exact 33-entry HarmonyOS 7.0 PreferredNetworkMode <-> Android RAF bijection
 * verified directly from system_b:/system/lib64/libtel_core_service.z.so
 * (.rodata mapRafToNetworkMode @ 0x42830, mapNetworkModeToRaf @ 0x42938) and
 * libtelephony_ext_service.z.so (@ 0x81c20 modes 31..41 -> non-NR).
 * Key verified identities:
 *   mode 11 = LTE_EVDO_CDMA (ohos_raf=0x0784, NO NR!)
 *   mode 22 = LTE_TDSCDMA_WCDMA_GSM_EVDO_CDMA (ohos_raf=0x07fe, WITH CDMA)
 *   mode 36 = NR_LTE_WCDMA_GSM_EVDO_CDMA (ohos_raf=0x17be, WITH CDMA, no TDSCDMA)
 *   mode 40 = NR_LTE_TDSCDMA_WCDMA_GSM (ohos_raf=0x167a, no CDMA, 0x1bce0e)
 *   mode 41 = NR_LTE_TDSCDMA_WCDMA_GSM_EVDO_CDMA (ohos_raf=0x17fe, WITH CDMA, 0x1bfffe) */
struct OhosPrefModeEntry {
    int32_t mode;
    int32_t raf;
    uint8_t tech_bits; /* b0=GSM b1=CDMA1x b2=EVDO b3=WCDMA b4=TDSCDMA b5=LTE b6=NR */
};
constexpr uint8_t kTbGsm     = 1u << 0;
constexpr uint8_t kTbCdma1x  = 1u << 1;
constexpr uint8_t kTbEvdo    = 1u << 2;
constexpr uint8_t kTbWcdma   = 1u << 3;
constexpr uint8_t kTbTdscdma = 1u << 4;
constexpr uint8_t kTbLte     = 1u << 5;
constexpr uint8_t kTbNr      = 1u << 6;
constexpr uint8_t kTbCdmaAll = kTbCdma1x | kTbEvdo;

constexpr OhosPrefModeEntry kOhosPrefModeTable[] = {
    { 1, kRafGsmMask,                                                                     kTbGsm},
    { 2, kRafWcdmaMask,                                                                   kTbWcdma},
    { 3, kRafLteMask,                                                                     kTbLte},
    { 4, kRafLteMask | kRafWcdmaMask,                                                     kTbLte | kTbWcdma},
    { 5, kRafLteMask | kRafWcdmaMask | kRafGsmMask,                                       kTbLte | kTbWcdma | kTbGsm},
    { 6, kRafWcdmaMask | kRafGsmMask,                                                     kTbWcdma | kTbGsm},
    { 7, kRafCdma1xMask,                                                                  kTbCdma1x},
    { 8, kRafEvdoMask,                                                                    kTbEvdo},
    { 9, kRafCdmaMask,                                                                    kTbCdmaAll},
    {10, kRafWcdmaMask | kRafGsmMask | kRafCdmaMask,                                      kTbWcdma | kTbGsm | kTbCdmaAll},
    {11, kRafLteMask | kRafCdmaMask,                                                      kTbLte | kTbCdmaAll},
    {12, kRafLteMask | kRafWcdmaMask | kRafGsmMask | kRafCdmaMask,                        kTbLte | kTbWcdma | kTbGsm | kTbCdmaAll},
    {13, kRafTdscdmaMask,                                                                 kTbTdscdma},
    {14, kRafTdscdmaMask | kRafGsmMask,                                                   kTbTdscdma | kTbGsm},
    {15, kRafTdscdmaMask | kRafWcdmaMask,                                                 kTbTdscdma | kTbWcdma},
    {16, kRafTdscdmaMask | kRafWcdmaMask | kRafGsmMask,                                   kTbTdscdma | kTbWcdma | kTbGsm},
    {17, kRafLteMask | kRafTdscdmaMask,                                                   kTbLte | kTbTdscdma},
    {18, kRafLteMask | kRafTdscdmaMask | kRafGsmMask,                                     kTbLte | kTbTdscdma | kTbGsm},
    {19, kRafLteMask | kRafTdscdmaMask | kRafWcdmaMask,                                   kTbLte | kTbTdscdma | kTbWcdma},
    {20, kRafLteMask | kRafTdscdmaMask | kRafWcdmaMask | kRafGsmMask,                     kTbLte | kTbTdscdma | kTbWcdma | kTbGsm},
    {21, kRafTdscdmaMask | kRafWcdmaMask | kRafGsmMask | kRafCdmaMask,                    kTbTdscdma | kTbWcdma | kTbGsm | kTbCdmaAll},
    {22, kRafLteMask | kRafTdscdmaMask | kRafWcdmaMask | kRafGsmMask | kRafCdmaMask,      kTbLte | kTbTdscdma | kTbWcdma | kTbGsm | kTbCdmaAll},
    {31, kRafNrMask,                                                                      kTbNr},
    {32, kRafNrMask | kRafLteMask,                                                        kTbNr | kTbLte},
    {33, kRafNrMask | kRafLteMask | kRafWcdmaMask,                                        kTbNr | kTbLte | kTbWcdma},
    {34, kRafNrMask | kRafLteMask | kRafWcdmaMask | kRafGsmMask,                          kTbNr | kTbLte | kTbWcdma | kTbGsm},
    {35, kRafNrMask | kRafLteMask | kRafCdmaMask,                                         kTbNr | kTbLte | kTbCdmaAll},
    {36, kRafNrMask | kRafLteMask | kRafWcdmaMask | kRafGsmMask | kRafCdmaMask,           kTbNr | kTbLte | kTbWcdma | kTbGsm | kTbCdmaAll},
    {37, kRafNrMask | kRafLteMask | kRafTdscdmaMask,                                      kTbNr | kTbLte | kTbTdscdma},
    {38, kRafNrMask | kRafLteMask | kRafTdscdmaMask | kRafGsmMask,                        kTbNr | kTbLte | kTbTdscdma | kTbGsm},
    {39, kRafNrMask | kRafLteMask | kRafTdscdmaMask | kRafWcdmaMask,                      kTbNr | kTbLte | kTbTdscdma | kTbWcdma},
    {40, kRafNrMask | kRafLteMask | kRafTdscdmaMask | kRafWcdmaMask | kRafGsmMask,        kTbNr | kTbLte | kTbTdscdma | kTbWcdma | kTbGsm},
    {41, kRafGlobalFull5g,
                                                                                          kTbNr | kTbLte | kTbTdscdma | kTbWcdma | kTbGsm | kTbCdmaAll},
};

int32_t android_raf_to_ohos_pref_mode(int32_t raf)
{
    uint32_t u = static_cast<uint32_t>(raf);
    uint8_t tb = 0u;
    if ((u & static_cast<uint32_t>(kRafGsmMask)) != 0u)     tb |= kTbGsm;
    if ((u & static_cast<uint32_t>(kRafCdma1xMask)) != 0u)  tb |= kTbCdma1x;
    if ((u & static_cast<uint32_t>(kRafEvdoMask)) != 0u)    tb |= kTbEvdo;
    if ((u & static_cast<uint32_t>(kRafWcdmaMask)) != 0u)   tb |= kTbWcdma;
    if ((u & static_cast<uint32_t>(kRafTdscdmaMask)) != 0u) tb |= kTbTdscdma;
    if ((u & static_cast<uint32_t>(kRafLteMask)) != 0u)     tb |= kTbLte;
    if ((u & static_cast<uint32_t>(kRafNrMask)) != 0u)      tb |= kTbNr;
    if (tb == 0u) return -1;

    /* Per adjustRaf rule 6, merge CDMA1x/EVDO whenever paired with 3G/4G/5G. */
    if ((tb & (kTbWcdma | kTbTdscdma | kTbLte | kTbNr)) != 0u && (tb & kTbCdmaAll) != 0u) {
        tb |= kTbCdmaAll;
    }

    for (const OhosPrefModeEntry &e : kOhosPrefModeTable) {
        if (e.tech_bits == tb) return e.mode;
    }

    /* Monotonic non-escalating maximal strict-subset fallback for RAF combinations
     * without an exact OHOS PreferredNetworkMode enum (NEVER adds NR/LTE/3G,
     * NEVER falls back to mode 0 = AUTO!). */
    int32_t best_mode = -1;
    int32_t best_score = -1;
    for (const OhosPrefModeEntry &e : kOhosPrefModeTable) {
        if ((e.tech_bits & static_cast<uint8_t>(~tb)) != 0u) {
            continue;
        }
        int32_t pop = 0;
        for (uint8_t b = e.tech_bits; b != 0u; b = static_cast<uint8_t>(b & (b - 1u))) {
            ++pop;
        }
        int32_t has_nr   = ((e.tech_bits & kTbNr) != 0u) ? 1 : 0;
        int32_t has_lte  = ((e.tech_bits & kTbLte) != 0u) ? 1 : 0;
        int32_t has_3g   = ((e.tech_bits & (kTbWcdma | kTbTdscdma)) != 0u) ? 1 : 0;
        int32_t has_cdma = ((e.tech_bits & kTbCdmaAll) != 0u) ? 1 : 0;
        int32_t has_tds  = ((e.tech_bits & kTbTdscdma) != 0u) ? 1 : 0;
        int32_t has_w    = ((e.tech_bits & kTbWcdma) != 0u) ? 1 : 0;
        int32_t score = (has_nr << 10) | (has_lte << 9) | (has_3g << 8) |
                        (pop << 4) | (has_cdma << 2) | (has_tds << 1) | has_w;
        if (score > best_score) {
            best_score = score;
            best_mode = e.mode;
        }
    }
    return best_mode;
}

int32_t ohos_pref_mode_to_android_raf(int32_t mode)
{
    if (mode == 0) {
        /* CORE_NETWORK_MODE_AUTO: default T800 mainland full 5G (AT+ERAT=22,128). */
        return kRafT800Full5g;
    }
    for (const OhosPrefModeEntry &e : kOhosPrefModeTable) {
        if (e.mode == mode) return e.raf;
    }
    return 0; /* Invalid/unsupported OHOS mode: NEVER silently force 4G or 5G */
}

void extract_ims_party_number(const char *raw_num, const char *raw_pau, int32_t in_toa,
                              char *out_num, size_t out_cap, int32_t *out_toa)
{
    if (!out_num || out_cap == 0) return;
    out_num[0] = '\0';
    int32_t toa = (in_toa == 145) ? 145 : 129;

    auto sanitize_into = [&](const char *src, size_t len) {
        size_t pos = 0;
        for (size_t i = 0; i < len && src[i] != '\0' && pos + 1 < out_cap; ++i) {
            unsigned char c = static_cast<unsigned char>(src[i]);
            if (c == '+' && pos == 0) {
                out_num[pos++] = '+';
            } else if (isdigit(c) || c == '*' || c == '#') {
                out_num[pos++] = static_cast<char>(c);
            }
        }
        out_num[pos] = '\0';
    };

    if (raw_num && raw_num[0]) {
        sanitize_into(raw_num, strlen(raw_num));
    }

    if (!out_num[0] && raw_pau && raw_pau[0]) {
        /* Extract user-part from MTK +ECPI PAU URI (<tel:+86...>, <sip:10000@...>),
         * matching libmtkmipc-ril.so::RtmCallController::updateNumberFromEcpiNumOrPau. */
        const char *u = nullptr;
        for (const char *p = raw_pau; *p; ++p) {
            if ((p[0] == 't' || p[0] == 'T') && (p[1] == 'e' || p[1] == 'E') &&
                (p[2] == 'l' || p[2] == 'L') && p[3] == ':') {
                u = p + 4;
                break;
            }
            if ((p[0] == 's' || p[0] == 'S') && (p[1] == 'i' || p[1] == 'I') &&
                (p[2] == 'p' || p[2] == 'P') && p[3] == ':') {
                u = p + 4;
                break;
            }
        }
        if (!u) {
            const char *lt = strchr(raw_pau, '<');
            u = lt ? (lt + 1) : raw_pau;
        }
        size_t ulen = 0;
        while (u[ulen] && u[ulen] != '@' && u[ulen] != ';' && u[ulen] != '>' &&
               u[ulen] != '"' && u[ulen] != '\'' && !isspace(static_cast<unsigned char>(u[ulen]))) {
            ++ulen;
        }
        sanitize_into(u, ulen);
    }

    if (out_num[0] == '+') {
        toa = 145;
    }
    if (out_toa) {
        *out_toa = toa;
    }
}

int32_t map_protocol_str_to_aidl(const char *proto)
{
    if (!proto || !proto[0]) return 2; /* IPV4V6 */
    if (equals_ci(proto, "IP") || equals_ci(proto, "IPV4")) return 0;
    if (equals_ci(proto, "IPV6")) return 1;
    if (equals_ci(proto, "IPV4V6")) return 2;
    return 2;
}

bool is_mms_apn_name(const char *apn)
{
    if (!apn || !apn[0]) return false;
    return equals_ci(apn, "ctwap") || equals_ci(apn, "cmwap") ||
           equals_ci(apn, "uniwap") || equals_ci(apn, "3gwap") ||
           equals_ci(apn, "cbwap") || equals_ci(apn, "wap") ||
           contains_ci(apn, "mms");
}

struct CarrierApnBundle {
    char default_apn[32]{};
    int32_t default_auth = 0;
    char default_user[64]{};
    char default_pass[64]{};
    char mms_apn[32]{};
    int32_t mms_auth = 0;
    char mms_user[64]{};
    char mms_pass[64]{};
};

void resolve_carrier_apn_bundle_for_plmn(const char *plmn_or_imsi, CarrierApnBundle *out)
{
    if (!out) return;
    *out = CarrierApnBundle{};
    char digits[16]{};
    size_t di = 0;
    if (plmn_or_imsi) {
        for (size_t i = 0; plmn_or_imsi[i] != '\0' && di + 1u < sizeof(digits); ++i) {
            unsigned char c = static_cast<unsigned char>(plmn_or_imsi[i]);
            if (isdigit(c)) digits[di++] = static_cast<char>(c);
        }
    }
    digits[di] = '\0';

    if (strncmp(digits, "46000", 5) == 0 || strncmp(digits, "46002", 5) == 0 ||
        strncmp(digits, "46004", 5) == 0 || strncmp(digits, "46007", 5) == 0 ||
        strncmp(digits, "46008", 5) == 0 || strncmp(digits, "46013", 5) == 0) {
        /* China Mobile (CMCC) */
        copy_str(out->default_apn, sizeof(out->default_apn), "cmnet");
        copy_str(out->mms_apn, sizeof(out->mms_apn), "cmwap");
        return;
    }
    if (strncmp(digits, "46001", 5) == 0 || strncmp(digits, "46006", 5) == 0 ||
        strncmp(digits, "46009", 5) == 0 || strncmp(digits, "46010", 5) == 0) {
        /* China Unicom (CUCC) */
        copy_str(out->default_apn, sizeof(out->default_apn), "3gnet");
        copy_str(out->mms_apn, sizeof(out->mms_apn), "3gwap");
        return;
    }
    if (strncmp(digits, "46015", 5) == 0) {
        /* China Broadnet (CBN) */
        copy_str(out->default_apn, sizeof(out->default_apn), "cbnet");
        copy_str(out->mms_apn, sizeof(out->mms_apn), "cbwap");
        return;
    }
    /* China Telecom (46003 / 46005 / 46011 / 46012) & default fallback */
    copy_str(out->default_apn, sizeof(out->default_apn), "ctnet");
    out->default_auth = 3;
    copy_str(out->default_user, sizeof(out->default_user), "ctnet@mycdma.cn");
    copy_str(out->default_pass, sizeof(out->default_pass), "vnet.mobi");
    copy_str(out->mms_apn, sizeof(out->mms_apn), "ctwap");
    out->mms_auth = 3;
    copy_str(out->mms_user, sizeof(out->mms_user), "ctwap@mycdma.cn");
    copy_str(out->mms_pass, sizeof(out->mms_pass), "vnet.mobi");
}

int32_t infer_apn_types_bitmap(const char *apn, int32_t explicit_bitmap)
{
    if (explicit_bitmap > 0) return explicit_bitmap;
    if (apn && contains_ci(apn, "ims")) return 64;   /* APN_TYPE_IMS */
    if (is_mms_apn_name(apn)) return 6;              /* APN_TYPE_MMS(2) | APN_TYPE_SUPL(4) */
    return 17;                                       /* DEFAULT(1) | HIPRI(16) */
}

int32_t resolve_mtk_data_profile_id(const char *apn, int32_t requested_cid, int32_t apn_bitmap)
{
    if ((apn && contains_ci(apn, "ims")) || (apn_bitmap & 64) != 0) {
        return (requested_cid > 0) ? requested_cid : 2;
    }
    if (is_mms_apn_name(apn) || ((apn_bitmap & 2) != 0 && (apn_bitmap & 1) == 0)) {
        return 1001; /* MTK RtcDataController::getProfileID("mms") == 0x3e9 (1001) */
    }
    if (requested_cid > 0) {
        return requested_cid;
    }
    if ((apn_bitmap & 1) != 0) return 0;      /* DEFAULT */
    if ((apn_bitmap & 4) != 0) return 1002;   /* SUPL */
    if ((apn_bitmap & 8) != 0) return 1;      /* DUN */
    if ((apn_bitmap & 32) != 0) return 3;     /* FOTA */
    if ((apn_bitmap & 128) != 0) return 4;    /* CBS */
    if ((apn_bitmap & 512) != 0) return 1004; /* EMERGENCY */
    if ((apn_bitmap & 2048) != 0) return 1005;/* XCAP */
    if ((apn_bitmap & 16) != 0) return 1003;  /* HIPRI */
    return 0;
}

void fill_known_apn_defaults(const char *apn, int32_t *auth_type, char *user, size_t ucap,
                             char *pass, size_t pcap)
{
    if (apn && equals_ci(apn, "ctwap")) {
        if (user && ucap > 0 && !user[0] && pass && pcap > 0 && !pass[0]) {
            copy_str(user, ucap, "ctwap@mycdma.cn");
            copy_str(pass, pcap, "vnet.mobi");
        }
        if (auth_type && *auth_type <= 0) {
            *auth_type = 3; /* PAP_OR_CHAP */
        }
    }
}

const char *normalize_pdp_request_proto(const char *apn, int32_t profile_id, const char *proto,
                                        bool is_intl_roaming = false)
{
    const char *no_auto = getenv("DIJUN_RIL_NO_AUTO_IPV4V6");
    bool auto_dual = !(no_auto && (no_auto[0] == '1' || no_auto[0] == 't' || no_auto[0] == 'T'));
    if (!proto || !proto[0]) {
        return "IPV4V6";
    }
    /* BUG-RIL-05: Preserve explicit single-stack protocol ("IP"/"IPV6") when international roaming! */
    if (is_intl_roaming) {
        return proto;
    }
    if (auto_dual && (equals_ci(proto, "IP") || equals_ci(proto, "IPV4"))) {
        if (profile_id == 0 || profile_id == 2 || profile_id == 1001 ||
            (apn && (equals_ci(apn, "ctnet") || equals_ci(apn, "ctwap") ||
                     equals_ci(apn, "cmnet") || equals_ci(apn, "cmwap") ||
                     equals_ci(apn, "3gnet") || equals_ci(apn, "3gwap") ||
                     equals_ci(apn, "uniwap") || equals_ci(apn, "cbnet") ||
                     equals_ci(apn, "cbwap") || contains_ci(apn, "ims")))) {
            return "IPV4V6";
        }
    }
    return proto;
}

static void strip_ip_token_suffix(const char *tok, size_t tok_len, char *out, size_t cap, int *out_plen)
{
    if (out_plen) *out_plen = -1;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!tok || tok_len == 0) return;
    size_t n = (tok_len < cap) ? tok_len : (cap - 1u);
    memcpy(out, tok, n);
    out[n] = '\0';
    char *slash = strchr(out, '/');
    if (slash) {
        if (out_plen && slash[1] != '\0') {
            *out_plen = atoi(slash + 1);
        }
        *slash = '\0';
    }
    char *pct = strchr(out, '%');
    if (pct) {
        *pct = '\0';
    }
}

bool is_routable_ipv4_token(const char *tok, size_t tok_len)
{
    char bare[64]{};
    strip_ip_token_suffix(tok, tok_len, bare, sizeof(bare), nullptr);
    if (!bare[0] || strchr(bare, '.') == nullptr) return false;
    struct in_addr a4 {};
    if (inet_pton(AF_INET, bare, &a4) != 1) return false;
    uint32_t host = ntohl(a4.s_addr);
    if (host == 0u || host == 0xFFFFFFFFu) return false;
    if ((host & 0xFF000000u) == 0x7F000000u) return false; /* 127.0.0.0/8 */
    if ((host & 0xFF000000u) == 0x00000000u) return false; /* 0.0.0.0/8 placeholder */
    return true;
}

bool is_global_ipv6_token(const char *tok, size_t tok_len)
{
    char bare[96]{};
    strip_ip_token_suffix(tok, tok_len, bare, sizeof(bare), nullptr);
    if (!bare[0] || strchr(bare, ':') == nullptr) return false;
    struct in6_addr a6 {};
    if (inet_pton(AF_INET6, bare, &a6) != 1) return false;
    bool all_zero = true;
    for (int i = 0; i < 16; ++i) {
        if (a6.s6_addr[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return false; /* :: */
    bool is_loopback = true;
    for (int i = 0; i < 15; ++i) {
        if (a6.s6_addr[i] != 0) {
            is_loopback = false;
            break;
        }
    }
    if (is_loopback && a6.s6_addr[15] == 1) return false; /* ::1 */
    if (a6.s6_addr[0] == 0xFE && (a6.s6_addr[1] & 0xC0) == 0x80) return false; /* fe80::/10 link-local */
    if (a6.s6_addr[0] == 0xFF) return false; /* multicast */
    return true;
}

bool is_valid_ipv6_gw_token(const char *tok, size_t tok_len)
{
    char bare[96]{};
    strip_ip_token_suffix(tok, tok_len, bare, sizeof(bare), nullptr);
    if (!bare[0] || strchr(bare, ':') == nullptr) return false;
    struct in6_addr a6 {};
    if (inet_pton(AF_INET6, bare, &a6) != 1) return false;
    bool all_zero = true;
    for (int i = 0; i < 16; ++i) {
        if (a6.s6_addr[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return false;
    if (a6.s6_addr[0] == 0xFF) return false;
    return true;
}

template <typename Pred>
static bool scan_ip_tokens(const char *s, Pred pred)
{
    if (!s || !s[0]) return false;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == ';' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != ',' && *p != ';' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
        if (pred(st, static_cast<size_t>(p - st))) {
            return true;
        }
    }
    return false;
}

bool has_ipv4_token(const char *s)
{
    return scan_ip_tokens(s, is_routable_ipv4_token);
}

bool has_ipv6_token(const char *s)
{
    return scan_ip_tokens(s, is_global_ipv6_token);
}

bool has_ipv6_gw_token(const char *s)
{
    return scan_ip_tokens(s, is_valid_ipv6_gw_token);
}

static bool token_list_contains_bare_ip(const char *list, const char *candidate_bare)
{
    if (!list || !list[0] || !candidate_bare || !candidate_bare[0]) return false;
    return scan_ip_tokens(list, [&](const char *tok, size_t len) -> bool {
        char bare[96]{};
        strip_ip_token_suffix(tok, len, bare, sizeof(bare), nullptr);
        return strcasecmp(bare, candidate_bare) == 0;
    });
}

static bool parse_hex_ip6_32(const char *hex32, struct in6_addr *out)
{
    if (!hex32 || !out) return false;
    for (int i = 0; i < 16; ++i) {
        char hi = hex32[i * 2];
        char lo = hex32[i * 2 + 1];
        if (!isxdigit(static_cast<unsigned char>(hi)) || !isxdigit(static_cast<unsigned char>(lo))) {
            return false;
        }
        auto hv = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
            return static_cast<uint8_t>(c - 'A' + 10);
        };
        out->s6_addr[i] = static_cast<uint8_t>((hv(hi) << 4) | hv(lo));
    }
    return true;
}

struct KernelNetdevSnapshot {
    bool exists = false;
    bool iff_up = false;
    int32_t mtu = 0;
    char v4_addr[32]{};
    char v4_gateway[32]{};
    char v6_addrs[2][72]{};
    char v6_bares[2][64]{};
    size_t v6_count = 0;
    char v6_gateway[64]{};
};

static bool is_cellular_netdev_name(const char *ifname)
{
    if (!ifname || !ifname[0] || strlen(ifname) >= IFNAMSIZ) return false;
    return strncmp(ifname, "wwan", 4) == 0 ||
           strncmp(ifname, "ccmni", 5) == 0 ||
           strncmp(ifname, "rmnet", 5) == 0;
}

static void write_ipv6_proc_knob(const char *net_root, const char *ifname, const char *knob, const char *val)
{
    if (!is_cellular_netdev_name(ifname) || !knob || !val) return;
    char p[256]{};
    snprintf(p, sizeof(p), "%s/proc/sys/net/ipv6/conf/%s/%s",
             (net_root && net_root[0]) ? net_root : "", ifname, knob);
    int fd = open(p, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t wr = write(fd, val, strlen(val));
        (void)wr;
        close(fd);
    }
}

static KernelNetdevSnapshot probe_kernel_netdev(const char *ifname)
{
    KernelNetdevSnapshot snap {};
    if (!is_cellular_netdev_name(ifname)) {
        return snap;
    }
    const char *mock_env = getenv("DIJUN_RIL_MOCK_NET_ROOT");
    const bool use_mock = (mock_env && mock_env[0] != '\0');
    const char *root = use_mock ? mock_env : "";

    auto read_file_buf = [&](const char *rel_fmt, const char *arg, char *buf, size_t cap) -> ssize_t {
        if (!buf || cap == 0) return -1;
        buf[0] = '\0';
        char path[256]{};
        if (arg) {
            snprintf(path, sizeof(path), rel_fmt, root, arg);
        } else {
            snprintf(path, sizeof(path), rel_fmt, root);
        }
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        ssize_t n = read(fd, buf, cap - 1u);
        close(fd);
        if (n > 0) buf[n] = '\0';
        return n;
    };

    char fbuf[64]{};
    if (read_file_buf("%s/sys/class/net/%s/flags", ifname, fbuf, sizeof(fbuf)) > 0) {
        snap.exists = true;
        unsigned long fl = strtoul(fbuf, nullptr, 0);
        snap.iff_up = ((fl & IFF_UP) != 0ul);
    }
    if (read_file_buf("%s/sys/class/net/%s/mtu", ifname, fbuf, sizeof(fbuf)) > 0) {
        int m = atoi(fbuf);
        if (m >= 1280 && m <= 9000) snap.mtu = m;
    }
    if (use_mock) {
        char v4b[64]{};
        if (read_file_buf("%s/sys/class/net/%s/ipv4_addr", ifname, v4b, sizeof(v4b)) > 0) {
            size_t l = strcspn(v4b, " \t\r\n");
            v4b[l] = '\0';
            if (is_routable_ipv4_token(v4b, strlen(v4b))) {
                copy_str(snap.v4_addr, sizeof(snap.v4_addr), v4b);
            }
        }
    } else {
        int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sfd >= 0) {
            struct ifreq ifr {};
            copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
            if (!snap.exists && ioctl(sfd, SIOCGIFFLAGS, &ifr) == 0) {
                snap.exists = true;
                snap.iff_up = ((static_cast<unsigned short>(ifr.ifr_flags) & IFF_UP) != 0u);
            }
            memset(&ifr, 0, sizeof(ifr));
            copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
            ifr.ifr_addr.sa_family = AF_INET;
            if (ioctl(sfd, SIOCGIFADDR, &ifr) == 0) {
                const auto *sin = reinterpret_cast<const struct sockaddr_in *>(&ifr.ifr_addr);
                char tmp4[INET_ADDRSTRLEN]{};
                if (inet_ntop(AF_INET, &sin->sin_addr, tmp4, sizeof(tmp4)) != nullptr &&
                    is_routable_ipv4_token(tmp4, strlen(tmp4))) {
                    copy_str(snap.v4_addr, sizeof(snap.v4_addr), tmp4);
                }
            }
            close(sfd);
        }
    }

    char inet6_buf[4096]{};
    if (read_file_buf("%s/proc/net/if_inet6", nullptr, inet6_buf, sizeof(inet6_buf)) > 0) {
        const char *p = inet6_buf;
        while (*p && snap.v6_count < 2u) {
            const char *eol = strchr(p, '\n');
            size_t llen = eol ? static_cast<size_t>(eol - p) : strlen(p);
            char line[192]{};
            if (llen > 0 && llen < sizeof(line)) {
                memcpy(line, p, llen);
                line[llen] = '\0';
                char hex32[40]{}, dev[32]{};
                unsigned int ifidx = 0, plen = 64, scope = 0xff, dad = 0;
                if (sscanf(line, "%39s %x %x %x %x %31s", hex32, &ifidx, &plen, &scope, &dad, dev) == 6 &&
                    strcmp(dev, ifname) == 0 && strlen(hex32) == 32u) {
                    snap.exists = true;
                    /* Ignore tentative/failed DAD (0x80=IFA_F_DADFAILED) and non-global scope != 0x00 */
                    if (scope == 0x00u && (dad & 0x80u) == 0u) {
                        struct in6_addr a6 {};
                        char bare6[INET6_ADDRSTRLEN]{};
                        if (parse_hex_ip6_32(hex32, &a6) &&
                            inet_ntop(AF_INET6, &a6, bare6, sizeof(bare6)) != nullptr &&
                            is_global_ipv6_token(bare6, strlen(bare6))) {
                            if (plen == 0u || plen > 128u) plen = 64u;
                            copy_str(snap.v6_bares[snap.v6_count], sizeof(snap.v6_bares[0]), bare6);
                            snprintf(snap.v6_addrs[snap.v6_count], sizeof(snap.v6_addrs[0]),
                                     "%s/%u", bare6, plen);
                            snap.v6_count++;
                        }
                    }
                }
            }
            if (!eol) break;
            p = eol + 1;
        }
    }

    char rt6_buf[4096]{};
    if (read_file_buf("%s/proc/net/ipv6_route", nullptr, rt6_buf, sizeof(rt6_buf)) > 0) {
        const char *p = rt6_buf;
        while (*p) {
            const char *eol = strchr(p, '\n');
            size_t llen = eol ? static_cast<size_t>(eol - p) : strlen(p);
            char line[256]{};
            if (llen > 0 && llen < sizeof(line)) {
                memcpy(line, p, llen);
                line[llen] = '\0';
                char dst32[40]{}, src32[40]{}, nh32[40]{}, dev[32]{};
                unsigned int dplen = 0, splen = 0, metric = 0, ref = 0, use = 0, flg = 0;
                if (sscanf(line, "%39s %x %39s %x %39s %x %x %x %x %31s",
                           dst32, &dplen, src32, &splen, nh32, &metric, &ref, &use, &flg, dev) == 10 &&
                    strcmp(dev, ifname) == 0 && dplen == 0u && strlen(nh32) == 32u) {
                    struct in6_addr nh6 {};
                    char nh_str[INET6_ADDRSTRLEN]{};
                    if (parse_hex_ip6_32(nh32, &nh6) &&
                        inet_ntop(AF_INET6, &nh6, nh_str, sizeof(nh_str)) != nullptr &&
                        is_valid_ipv6_gw_token(nh_str, strlen(nh_str))) {
                        copy_str(snap.v6_gateway, sizeof(snap.v6_gateway), nh_str);
                        break;
                    }
                }
            }
            if (!eol) break;
            p = eol + 1;
        }
    }

    char rt4_buf[4096]{};
    if (read_file_buf("%s/proc/net/route", nullptr, rt4_buf, sizeof(rt4_buf)) > 0) {
        const char *p = rt4_buf;
        while (*p) {
            const char *eol = strchr(p, '\n');
            size_t llen = eol ? static_cast<size_t>(eol - p) : strlen(p);
            char line[256]{};
            if (llen > 0 && llen < sizeof(line)) {
                memcpy(line, p, llen);
                line[llen] = '\0';
                char dev[32]{}, dst_hex[16]{}, gw_hex[16]{};
                unsigned int flg = 0;
                if (sscanf(line, "%31s %15s %15s %x", dev, dst_hex, gw_hex, &flg) == 4 &&
                    strcmp(dev, ifname) == 0 && strcmp(dst_hex, "00000000") == 0 &&
                    (flg & 0x1u) != 0u && strlen(gw_hex) == 8u) {
                    unsigned long raw_gw = strtoul(gw_hex, nullptr, 16);
                    struct in_addr ga4 {};
                    uint32_t gw_u32 = static_cast<uint32_t>(raw_gw);
                    memcpy(&ga4.s_addr, &gw_u32, 4u);
                    char gw4_str[INET_ADDRSTRLEN]{};
                    if (inet_ntop(AF_INET, &ga4, gw4_str, sizeof(gw4_str)) != nullptr &&
                        is_routable_ipv4_token(gw4_str, strlen(gw4_str))) {
                        copy_str(snap.v4_gateway, sizeof(snap.v4_gateway), gw4_str);
                        break;
                    }
                }
            }
            if (!eol) break;
            p = eol + 1;
        }
    }
    return snap;
}

static void sanitize_dns_token_list(char *dns_buf, size_t cap)
{
    if (!dns_buf || cap == 0u || !dns_buf[0]) return;
    char clean[128]{};
    scan_ip_tokens(dns_buf, [&](const char *tok, size_t len) -> bool {
        if (is_routable_ipv4_token(tok, len) || is_global_ipv6_token(tok, len)) {
            char bare[96]{};
            strip_ip_token_suffix(tok, len, bare, sizeof(bare), nullptr);
            if (bare[0]) append_space_token(clean, sizeof(clean), bare);
        }
        return false;
    });
    copy_str(dns_buf, cap, clean);
}

bool kernel_netdev_has_live_global_ip(const char *ifname)
{
    KernelNetdevSnapshot snap = probe_kernel_netdev(ifname);
    return snap.exists && snap.iff_up && (snap.v6_count > 0u || snap.v4_addr[0] != '\0');
}

bool reconcile_pdp_item_with_kernel_netdev(const char *ifname_override,
                                           struct dijun_ril_pdp_item_wire *item)
{
    if (!item || item->active == 0) return false;
    const char *ifname = (ifname_override && ifname_override[0]) ? ifname_override : item->net_port_name;

    char clean_addr[sizeof(item->address)]{};
    scan_ip_tokens(item->address, [&](const char *tok, size_t len) -> bool {
        if (is_routable_ipv4_token(tok, len) || is_global_ipv6_token(tok, len)) {
            char sub[96]{};
            size_t clen = (len < sizeof(sub)) ? len : (sizeof(sub) - 1u);
            memcpy(sub, tok, clen);
            sub[clen] = '\0';
            append_space_token(clean_addr, sizeof(clean_addr), sub);
        }
        return false;
    });

    char clean_gw[sizeof(item->gateway)]{};
    scan_ip_tokens(item->gateway, [&](const char *tok, size_t len) -> bool {
        if (is_routable_ipv4_token(tok, len) || is_valid_ipv6_gw_token(tok, len)) {
            char sub[96]{};
            size_t clen = (len < sizeof(sub)) ? len : (sizeof(sub) - 1u);
            memcpy(sub, tok, clen);
            sub[clen] = '\0';
            append_space_token(clean_gw, sizeof(clean_gw), sub);
        }
        return false;
    });

    if (ifname && is_cellular_netdev_name(ifname)) {
        KernelNetdevSnapshot snap = probe_kernel_netdev(ifname);
        if (snap.v4_addr[0] && !token_list_contains_bare_ip(clean_addr, snap.v4_addr)) {
            append_space_token(clean_addr, sizeof(clean_addr), snap.v4_addr);
        }
        for (size_t i = 0; i < snap.v6_count; ++i) {
            if (!token_list_contains_bare_ip(clean_addr, snap.v6_bares[i])) {
                append_space_token(clean_addr, sizeof(clean_addr), snap.v6_addrs[i]);
            }
        }
        if (snap.v4_gateway[0] && !has_ipv4_token(clean_gw)) {
            append_space_token(clean_gw, sizeof(clean_gw), snap.v4_gateway);
        }
        if (snap.v6_gateway[0] && !has_ipv6_gw_token(clean_gw)) {
            append_space_token(clean_gw, sizeof(clean_gw), snap.v6_gateway);
        }
        if (snap.mtu >= 1280 && (item->mtu <= 0 || item->mtu > 9000)) {
            item->mtu = snap.mtu;
        }
    }

    bool changed = false;
    if (strcmp(item->address, clean_addr) != 0) {
        copy_str(item->address, sizeof(item->address), clean_addr);
        changed = true;
    }

    bool v4 = has_ipv4_token(item->address);
    bool v6 = has_ipv6_token(item->address);
    if (v4 && !has_ipv4_token(clean_gw) && ifname && is_cellular_netdev_name(ifname)) {
        /* BUG-RIL-03: Raw-IP point-to-point cellular bearer IPv4 on-link gateway fallback */
        char first_v4[64]{};
        scan_ip_tokens(item->address, [&](const char *tok, size_t len) -> bool {
            if (is_routable_ipv4_token(tok, len)) {
                strip_ip_token_suffix(tok, len, first_v4, sizeof(first_v4), nullptr);
                return first_v4[0] != '\0';
            }
            return false;
        });
        if (first_v4[0]) {
            append_space_token(clean_gw, sizeof(clean_gw), first_v4);
        }
    }
    if (v6 && !has_ipv6_gw_token(clean_gw) && ifname && strncmp(ifname, "wwan", 4) == 0) {
        /* Raw-IP point-to-point wwan* bearer fallback link-local next-hop for NetConnManager */
        append_space_token(clean_gw, sizeof(clean_gw), "fe80::1");
    }
    if (strcmp(item->gateway, clean_gw) != 0) {
        copy_str(item->gateway, sizeof(item->gateway), clean_gw);
        changed = true;
    }

    const char *resolved_type = item->type[0] ? item->type : "IPV4V6";
    if (v4 && v6) {
        resolved_type = "IPV4V6";
    } else if (v6) {
        resolved_type = "IPV6";
    } else if (v4) {
        resolved_type = "IP";
    }
    if (strcmp(item->type, resolved_type) != 0) {
        copy_str(item->type, sizeof(item->type), resolved_type);
        changed = true;
    }
    if (item->mtu <= 0) {
        item->mtu = 1500;
    }
    return changed;
}

int32_t decode_facility_lock_status(const char *fac, int32_t raw_val)
{
    /* MTK RmcGsmSimRequestHandler::handleQueryFacilityLock returns 0 (disabled/unsupported),
     * 1 (enabled), or 2 (disabled but supported/present on SIM) for "FD"/"SC". */
    if (fac && (strcmp(fac, "FD") == 0 || strcmp(fac, "SC") == 0)) {
        return ((raw_val & 1) != 0) ? 1 : 0;
    }
    return (raw_val != 0) ? 1 : 0;
}

int ensure_netdev_up(const char *ifname)
{
    if (!ifname || !ifname[0]) {
        return -EINVAL;
    }
    size_t len = strlen(ifname);
    if (len >= IFNAMSIZ) {
        return -EINVAL;
    }
    if (!is_cellular_netdev_name(ifname)) {
        return -EINVAL;
    }
    const char *mock_root = getenv("DIJUN_RIL_MOCK_NET_ROOT");
    write_ipv6_proc_knob(mock_root, ifname, "disable_ipv6", "0\n");
    /* accept_ra=2 + proxy_ndp=1 ensures SLAAC RAs and 464XLAT / hotspot IPv6 NDP proxy stay active! */
    write_ipv6_proc_knob(mock_root, ifname, "accept_ra", "2\n");
    write_ipv6_proc_knob(mock_root, ifname, "proxy_ndp", "1\n");
#ifdef __ANDROID__
    if (mock_root && mock_root[0]) {
        return 0;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        int err = errno ? errno : EIO;
        RIL_LOGW("ensure_netdev_up if=%s socket rc=-1 errno=%d", ifname, err);
        return -err;
    }
    struct ifreq ifr {};
    memcpy(ifr.ifr_name, ifname, len);
    int rc = ioctl(fd, SIOCGIFFLAGS, &ifr);
    int err = 0;
    unsigned int old_flags = 0;
    unsigned int new_flags = 0;
    if (rc == 0) {
        old_flags = static_cast<unsigned short>(ifr.ifr_flags);
        new_flags = old_flags;
        if ((old_flags & IFF_UP) == 0u) {
            new_flags = old_flags | IFF_UP;
            ifr.ifr_flags = static_cast<short>(new_flags);
            rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
            if (rc != 0) {
                err = errno ? errno : EIO;
            }
        }
    } else {
        err = errno ? errno : EIO;
    }
    close(fd);
    RIL_LOGI("ensure_netdev_up if=%s flags=0x%x->0x%x rc=%d errno=%d",
             ifname, old_flags, new_flags, rc, err);
    return (rc == 0) ? 0 : -err;
#else
    return 0;
#endif
}

class AidlRadioV3Client {
public:
    static constexpr size_t kMaxPending = 64;
    static constexpr size_t kFallbackPayloadCap = 768;
    static_assert(kFallbackPayloadCap >= sizeof(struct dijun_ril_sim_io_req),
                  "kFallbackPayloadCap must hold dijun_ril_sim_io_req");
    static_assert(kFallbackPayloadCap >= sizeof(struct dijun_ril_sms_req),
                  "kFallbackPayloadCap must hold dijun_ril_sms_req");
    static constexpr int64_t kRpcTimeoutMs = 1500;
    static constexpr int32_t kDegradeThreshold = 3;
    static constexpr int64_t kDegradeBackoffMs = 30000;
    static constexpr size_t kSmsQueueCap = 32;

    static int64_t sms_rpc_timeout_ms()
    {
        const char *env = getenv("DIJUN_RIL_SMS_TIMEOUT_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 200 && v <= 60000) {
                return static_cast<int64_t>(v);
            }
        }
        return 15000;
    }

    static int64_t pdp_rpc_timeout_ms()
    {
        const char *env = getenv("DIJUN_RIL_PDP_TIMEOUT_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 200 && v <= 60000) {
                return static_cast<int64_t>(v);
            }
        }
        return 15000;
    }

    static int64_t mms_grace_ms()
    {
        const char *env = getenv("DIJUN_RIL_MMS_GRACE_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 0 && v <= 60000) {
                return static_cast<int64_t>(v);
            }
        }
        return 15000;
    }

    struct PdpMetaEntry {
        bool used = false;
        int32_t cid = -1;
        int32_t apn_types_bitmap = 0;
        int32_t profile_id = -1;
        bool is_ims_or_emergency = false;
        char apn[64]{};
    };

    struct LogicalChannelEntry {
        bool used = false;
        int32_t channel_id = 0;
        int owner_fd = -1;
        int64_t last_used_ms = 0;
        char aid[64]{};
    };

    struct DdsTestHooks {
        void *ctx = nullptr;
        binder_status_t (*on_set_data_allowed)(void *ctx, int slot, bool allowed) = nullptr;
        binder_status_t (*on_deactivate_pdp)(void *ctx, int slot, int32_t cid) = nullptr;
        binder_status_t (*on_set_preferred_data_modem)(void *ctx, int8_t modem_id) = nullptr;
        binder_status_t (*on_set_data_profile)(void *ctx, int slot) = nullptr;
        int (*on_ensure_netdev_up)(void *ctx, const char *ifname) = nullptr;
    };

    static bool has_apn_token_ci(const char *apn, const char *tok)
    {
        if (!apn || !tok || !tok[0]) return false;
        size_t tlen = strlen(tok);
        const char *p = apn;
        while (*p) {
            bool left_ok = (p == apn) || (p[-1] == '.' || p[-1] == '-' || p[-1] == '_' || p[-1] == ',');
            if (left_ok) {
                size_t i = 0;
                for (; i < tlen && p[i]; ++i) {
                    if (tolower(static_cast<unsigned char>(p[i])) !=
                        tolower(static_cast<unsigned char>(tok[i]))) {
                        break;
                    }
                }
                if (i == tlen) {
                    char r = p[tlen];
                    if (r == '\0' || r == '.' || r == '-' || r == '_' || r == ',') {
                        return true;
                    }
                }
            }
            ++p;
        }
        return false;
    }

    static bool is_ims_or_emergency_apn_spec(const char *apn, int32_t apn_types_bitmap, int32_t profile_id)
    {
        if (profile_id == 2 || profile_id == 5) return true;
        if ((apn_types_bitmap & (0x40 | 0x200)) != 0) return true;
        if (apn && apn[0]) {
            if (equals_ci(apn, "ims") || equals_ci(apn, "sos") || equals_ci(apn, "emergency") ||
                equals_ci(apn, "vzwims") || equals_ci(apn, "hosims") || equals_ci(apn, "tmoims") ||
                has_apn_token_ci(apn, "ims") || has_apn_token_ci(apn, "sos") ||
                has_apn_token_ci(apn, "emergency")) {
                return true;
            }
        }
        return false;
    }

    static bool is_pdp_ctrl_op(uint16_t opcode)
    {
        switch (opcode) {
        case DIJUN_RIL_OP_SET_INIT_APN:
        case DIJUN_RIL_OP_ACTIVATE_PDP:
        case DIJUN_RIL_OP_DEACTIVATE_PDP:
        case DIJUN_RIL_OP_SET_DATA_PERMITTED:
        case DIJUN_RIL_OP_SET_DATA_PROFILE:
            return true;
        default:
            return false;
        }
    }

    static bool is_non_degrading_query_op(uint16_t opcode)
    {
        switch (opcode) {
        case DIJUN_RIL_OP_GET_SIGNAL_STRENGTH:
        case DIJUN_RIL_OP_GET_CS_REG_STATUS:
        case DIJUN_RIL_OP_GET_PS_REG_STATUS:
        case DIJUN_RIL_OP_GET_OPERATOR_INFO:
        case DIJUN_RIL_OP_GET_CELL_INFO:
        case DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE:
        case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE:
        case DIJUN_RIL_OP_GET_PREFERRED_NETWORK:
        case DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE:
        case DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS:
        case DIJUN_RIL_OP_GET_NR_OPTION_MODE:
        case DIJUN_RIL_OP_GET_NR_SSB_ID:
        case DIJUN_RIL_OP_GET_PHY_CHNL_CFG:
        case DIJUN_RIL_OP_SET_NOTIFICATION_FILTER:
        case DIJUN_RIL_OP_GET_PDP_LIST:
        case DIJUN_RIL_OP_GET_CALL_LIST:
        case DIJUN_RIL_OP_GET_MUTE:
        case DIJUN_RIL_OP_GET_VONR_SWITCH:
        case DIJUN_RIL_OP_IMS_GET_CALL_LIST:
        case DIJUN_RIL_OP_SET_DEVICE_STATE:
            return true;
        default:
            return false;
        }
    }

    static bool is_sms_tx_op(uint16_t opcode)
    {
        return opcode == DIJUN_RIL_OP_SEND_GSM_SMS ||
               opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE ||
               opcode == DIJUN_RIL_OP_SEND_IMS_SMS ||
               opcode == DIJUN_RIL_OP_SEND_CDMA_SMS;
    }

    static bool is_sms_ack_op(uint16_t opcode)
    {
        return opcode == DIJUN_RIL_OP_SEND_SMS_ACK ||
               opcode == DIJUN_RIL_OP_SEND_CDMA_SMS_ACK;
    }

    static bool is_sms_or_ack_op(uint16_t opcode)
    {
        return is_sms_tx_op(opcode) || is_sms_ack_op(opcode);
    }

    static int hex_nibble_val(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    static bool is_valid_hex_pdu(const char *s, size_t max_chars)
    {
        if (!s || !s[0]) return true;
        size_t n = 0;
        while (s[n] != '\0') {
            if (n >= max_chars) return false;
            if (hex_nibble_val(s[n]) < 0) return false;
            n++;
        }
        return (n % 2u) == 0u;
    }

    static bool is_multipart_sms_segment(uint16_t opcode, const struct dijun_ril_sms_req &sr)
    {
        if (opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE || sr.expect_more != 0) {
            return true;
        }
        size_t plen = strlen(sr.pdu);
        if (plen < 2u) return false;
        int hi = hex_nibble_val(sr.pdu[0]);
        int lo = hex_nibble_val(sr.pdu[1]);
        if (hi < 0 || lo < 0) return false;
        uint8_t first_octet = static_cast<uint8_t>((hi << 4) | lo);
        /* 3GPP 23.040 SMS-SUBMIT (MTI=01) with TP-UDHI (0x40) concatenated UDH */
        if ((first_octet & 0x43u) == 0x41u) {
            return true;
        }
        /* Handle optional leading SCA prefix (00 or 01..0C + TOA + addr octets) */
        size_t tpdu_off = 0;
        if (first_octet == 0x00u && plen >= 4u) {
            tpdu_off = 2u;
        } else if (first_octet >= 1u && first_octet <= 12u &&
                   (2u + static_cast<size_t>(first_octet) * 2u + 2u) <= plen) {
            int t_hi = hex_nibble_val(sr.pdu[2]);
            int t_lo = hex_nibble_val(sr.pdu[3]);
            if (t_hi >= 0 && t_lo >= 0) {
                uint8_t toa = static_cast<uint8_t>((t_hi << 4) | t_lo);
                if ((toa & 0x80u) != 0u) {
                    tpdu_off = 2u + static_cast<size_t>(first_octet) * 2u;
                }
            }
        }
        if (tpdu_off > 0u && tpdu_off + 2u <= plen) {
            int thi = hex_nibble_val(sr.pdu[tpdu_off]);
            int tlo = hex_nibble_val(sr.pdu[tpdu_off + 1u]);
            if (thi >= 0 && tlo >= 0) {
                uint8_t tpdu0 = static_cast<uint8_t>((thi << 4) | tlo);
                if ((tpdu0 & 0x43u) == 0x41u) {
                    return true;
                }
            }
        }
        return false;
    }

    static bool is_aidl_pinned_ims_op(uint16_t opcode)
    {
        switch (opcode) {
        case DIJUN_RIL_OP_SEND_IMS_SMS:
        case DIJUN_RIL_OP_SET_IMS_SMS_CONFIG:
        case DIJUN_RIL_OP_IMS_GET_SWITCH:
        case DIJUN_RIL_OP_IMS_SET_SWITCH:
        case DIJUN_RIL_OP_IMS_GET_REG_STATUS:
        case DIJUN_RIL_OP_IMS_GET_CAPABILITIES:
        case DIJUN_RIL_OP_IMS_DIAL:
        case DIJUN_RIL_OP_IMS_GET_CALL_LIST:
        case DIJUN_RIL_OP_IMS_ANSWER:
        case DIJUN_RIL_OP_IMS_REJECT:
        case DIJUN_RIL_OP_IMS_HANGUP:
        case DIJUN_RIL_OP_IMS_HOLD_SWITCH:
        case DIJUN_RIL_OP_IMS_SEND_DTMF:
        case DIJUN_RIL_OP_IMS_SET_MUTE:
        case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE:
        case DIJUN_RIL_OP_IMS_GET_SMS_CONFIG:
        case DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH:
        case DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY:
            return true;
        default:
            return false;
        }
    }

    struct SmsTxQueuedItem {
        bool used = false;
        int client_fd = -1;
        int32_t slot = 0;
        uint8_t route = 1;
        bool use_cdma_ims = false;
        struct dijun_sc_hdr40 req_hdr {};
        struct dijun_ril_sms_req sms_req {};
    };

    struct AtFallbackOps {
        void *ctx = nullptr;
        bool (*get_imsi)(void *ctx, int slot, char *out_imsi, size_t cap) = nullptr;
        bool (*sim_io)(void *ctx, int slot, const struct dijun_ril_sim_io_req &req,
                       int32_t *out_sw1, int32_t *out_sw2, char *out_hex, size_t hex_cap) = nullptr;
        bool (*sim_lock)(void *ctx, int slot, const struct dijun_ril_sim_lock_req &req,
                         int32_t *out_status) = nullptr;
        bool (*get_meid)(void *ctx, int slot, char *out_meid, size_t cap) = nullptr;
        bool (*get_smsc)(void *ctx, int slot, int32_t *out_tosca, char *out_addr, size_t cap) = nullptr;
        bool (*get_iccid)(void *ctx, int slot, char *out_iccid, size_t cap) = nullptr;
        bool (*get_imei)(void *ctx, int slot, char *out_imei, size_t cap) = nullptr;
        bool (*ims_at_set_switch)(void *ctx, int slot, bool enable, int *out_eims_rc, int *out_cireg_rc) = nullptr;
        bool (*ims_at_query_reg)(void *ctx, int slot, int32_t *out_reg, int32_t *out_ext) = nullptr;
        bool (*send_sms)(void *ctx, int slot, const char *smsc_pdu, const char *pdu,
                         bool expect_more, int32_t *out_msg_ref, int32_t *out_err) = nullptr;
        bool (*send_sms_ack)(void *ctx, int slot, bool success, int32_t cause) = nullptr;
        bool (*exec_modem_ims_cfg_at)(void *ctx, int slot, bool nas_fallback, bool include_cgatt) = nullptr;
        bool (*set_cb_config)(void *ctx, int slot, const struct dijun_ril_set_cb_config_req &req) = nullptr;
        bool (*get_cb_config)(void *ctx, int slot, struct dijun_ril_cb_config_item_wire *out_items,
                              uint32_t max_items, uint32_t *out_count) = nullptr;
    };

    struct PendingSlot {
        bool used = false;
        bool internal_only = false;
        bool sms_retried = false;
        bool is_ims_voice = false;
        bool is_mms_pdp = false;
        bool pdp_single_stack_retried = false;
        uint8_t sms_route_used = 0; /* 0=none, 1=sendSms, 2=sendImsSms, 3=sendCdmaSms */
        int16_t nr_txn_id = -1;     /* >=0 when paired in nr_opt_txns_[] */
        uint8_t nr_txn_leg = 0;     /* 1=DC (tx=27/15), 2=N1 (tx=44/43) */
        uint32_t nr_txn_gen = 0;    /* generation tag preventing ABA reuse */
        int client_fd = -1;
        int32_t serial = 0;
        uint32_t seq_id = 0;
        uint16_t opcode = 0;
        int32_t slot = 0;
        int32_t ril_request = 0;
        int32_t ril_serial = 0;
        int64_t created_ms = 0;
        struct dijun_sc_hdr40 req_hdr {};
        uint8_t payload[kFallbackPayloadCap]{};
        uint32_t payload_len = 0;
    };

    struct ExpiredRequest {
        int client_fd = -1;
        int32_t slot = 0;
        int32_t ril_request = 0;
        int32_t ril_serial = 0;
        struct dijun_sc_hdr40 req_hdr {};
        uint8_t payload[kFallbackPayloadCap]{};
        uint32_t payload_len = 0;
    };

    struct CallbackCtx {
        AidlRadioV3Client *self = nullptr;
        int32_t slot = 0;
        bool is_ims_voice = false;
    };

    struct ImsCallTableEntry {
        bool used = false;
        bool provisional_mo = false;
        int32_t index = 0;      /* 1-based modem call_id */
        int32_t dir = 0;        /* 0=MO, 1=MT */
        int32_t state = 0;      /* HRilCallState: 0=ACTIVE, 1=HOLDING, 2=DIALING, 3=ALERTING, 4=INCOMING, 5=WAITING */
        int32_t mode = 0;       /* 0=voice, 1=video */
        int32_t mpty = 0;
        int32_t call_type = 0;  /* HRilImsCallType: 0=VOICE, 3=VT */
        int32_t toa_type = 129;
        char number[64]{};      /* RAM-only for OHOS IPC wire; NEVER written to RIL_LOG* */
    };

    struct SlotHandle {
        AIBinder *modem = nullptr;
        AIBinder *sim = nullptr;
        AIBinder *network = nullptr;
        AIBinder *data = nullptr;
        AIBinder *voice = nullptr;
        AIBinder *ims_voice = nullptr;
        AIBinder *messaging = nullptr;
        AIBinder *ims = nullptr;
        AIBinder *xm_ims = nullptr;
        AIBinder *xm_voice = nullptr;
        AIBinder *xm_mradio = nullptr;
        AIBinder *modem_resp = nullptr;
        AIBinder *modem_ind = nullptr;
        AIBinder *sim_resp = nullptr;
        AIBinder *sim_ind = nullptr;
        AIBinder *net_resp = nullptr;
        AIBinder *net_ind = nullptr;
        AIBinder *data_resp = nullptr;
        AIBinder *data_ind = nullptr;
        AIBinder *voice_resp = nullptr;
        AIBinder *voice_ind = nullptr;
        AIBinder *ims_voice_resp = nullptr;
        AIBinder *ims_voice_ind = nullptr;
        AIBinder *msg_resp = nullptr;
        AIBinder *msg_ind = nullptr;
        AIBinder *ims_resp = nullptr;
        AIBinder *ims_ind = nullptr;
        AIBinder *xm_ims_resp = nullptr;
        AIBinder *xm_ims_ind = nullptr;
        AIBinder *xm_voice_resp = nullptr;
        AIBinder *xm_voice_ind = nullptr;
        AIBinder *xm_mradio_resp = nullptr;
        AIBinder *xm_mradio_ind = nullptr;
        bool registered = false;
        bool initial_power_on_sent = false;
        bool uicc_apps_enabled_sent = false;
        bool power_on_after_sim_ready_sent = false;
        bool data_profiles_pushed = false;
        bool xm_ims_activated = false;
        bool nas_sms_auto_applied = false;
        bool sim_probe_sent = false;
        bool net_probe_sent = false;
        bool ind_filter_sent = false;
        int32_t last_data_allowed = -1;
    };

    explicit AidlRadioV3Client(BridgeHub *hub) : hub_(hub)
    {
        pthread_mutex_init(&mu_, nullptr);
        pthread_mutex_init(&dds_mtx_, nullptr);
        pthread_condattr_t cattr;
        pthread_condattr_init(&cattr);
#if defined(CLOCK_MONOTONIC)
        (void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
#endif
        pthread_cond_init(&dds_cv_, &cattr);
        pthread_condattr_destroy(&cattr);
        cb_ctx_[0] = {this, 0, false};
        cb_ctx_[1] = {this, 1, false};
        cb_ctx_ims_voice_[0] = {this, 0, true};
        cb_ctx_ims_voice_[1] = {this, 1, true};
        mms_cid_[0] = -1;
        mms_cid_[1] = -1;
        cache_cs_fail_cause_[0] = 16;
        cache_cs_fail_cause_[1] = 16;
        cache_ims_fail_cause_[0] = 16;
        cache_ims_fail_cause_[1] = 16;
    }

    ~AidlRadioV3Client()
    {
        stop_clatd_for_slot(0);
        stop_clatd_for_slot(1);
        Shutdown();
        pthread_cond_destroy(&dds_cv_);
        pthread_mutex_destroy(&dds_mtx_);
        pthread_mutex_destroy(&mu_);
    }

    void SetDdsTestHooks(const DdsTestHooks &hooks)
    {
        pthread_mutex_lock(&mu_);
        dds_hooks_ = hooks;
        pthread_mutex_unlock(&mu_);
    }

    void RegisterPdpMetaForTest(int slot, int32_t cid, const char *apn, int32_t apn_types_bitmap, int32_t profile_id)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        register_pdp_meta_locked(s, cid, apn, apn_types_bitmap, profile_id);
        pthread_mutex_unlock(&mu_);
    }

    void SeedCachedPdpForTest(int slot, const struct dijun_ril_pdp_item_wire &item,
                              const char *apn, int32_t apn_types_bitmap, int32_t profile_id)
    {
        int s = clamp_slot(slot);
        (void)upsert_cached_pdp(s, item);
        pthread_mutex_lock(&mu_);
        register_pdp_meta_locked(s, item.cid, apn, apn_types_bitmap, profile_id);
        pthread_mutex_unlock(&mu_);
    }

    struct dijun_ril_pdp_list_msg GetCachedPdpSnapshotForTest(int slot)
    {
        int s = clamp_slot(slot);
        struct dijun_ril_pdp_list_msg snap {};
        pthread_mutex_lock(&mu_);
        snap = cache_pdp_list_[s];
        pthread_mutex_unlock(&mu_);
        return snap;
    }

    int32_t ExecuteAtomicDdsSwitchForTest(int new_slot, bool is_temp_call, bool restore_primary)
    {
        return execute_atomic_dds_switch(new_slot, is_temp_call, restore_primary);
    }

    uint32_t GetDdsRollbackCountForTest()
    {
        pthread_mutex_lock(&mu_);
        uint32_t cnt = dds_rollback_count_;
        pthread_mutex_unlock(&mu_);
        return cnt;
    }

    int32_t GetActiveDdsSlotForTest()
    {
        pthread_mutex_lock(&mu_);
        int32_t v = active_dds_slot_;
        pthread_mutex_unlock(&mu_);
        return v;
    }

#ifdef DIJUN_HOST_TEST
    void SetMockBinderForAsyncDdsTest(const BinderNdkApi &mock_api, AIBinder *cfg_b,
                                      AIBinder *data0_b, AIBinder *data1_b)
    {
        pthread_mutex_lock(&mu_);
        api_ = mock_api;
        radio_config_ = cfg_b;
        slots_[0].data = data0_b;
        slots_[1].data = data1_b;
        slots_[0].data_profiles_pushed = true;
        slots_[1].data_profiles_pushed = true;
        pthread_mutex_unlock(&mu_);
    }

    void ClearMockBinderForAsyncDdsTest()
    {
        pthread_mutex_lock(&mu_);
        radio_config_ = nullptr;
        slots_[0].data = nullptr;
        slots_[1].data = nullptr;
        pthread_mutex_unlock(&mu_);
    }

    void CompleteDdsWaiterForTest(int32_t serial, int32_t radio_err)
    {
        complete_dds_waiter(serial, radio_err);
    }
#endif

    void OnClientDisconnect(int client_fd)
    {
        if (client_fd < 0) return;
        struct ClosedCh { int slot; int32_t ch; };
        ClosedCh to_close[8]{};
        size_t n_close = 0;
        pthread_mutex_lock(&mu_);
        for (int s = 0; s < 2; ++s) {
            for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                if (logical_ch_[s][i].used && logical_ch_[s][i].owner_fd == client_fd) {
                    if (n_close < 8) {
                        to_close[n_close++] = {s, logical_ch_[s][i].channel_id};
                    }
                    logical_ch_[s][i] = LogicalChannelEntry{};
                    logical_ch_reclaimed_count_++;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < n_close; ++i) {
            (void)send_internal_close_logical_channel(to_close[i].slot, to_close[i].ch);
        }
    }

    void SweepIdleLogicalChannels(int64_t now_ms)
    {
        struct ClosedCh { int slot; int32_t ch; };
        ClosedCh to_close[8]{};
        size_t n_close = 0;
        pthread_mutex_lock(&mu_);
        for (int s = 0; s < 2; ++s) {
            for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                if (logical_ch_[s][i].used && now_ms >= logical_ch_[s][i].last_used_ms &&
                    (now_ms - logical_ch_[s][i].last_used_ms) >= kLogicalChannelIdleMs) {
                    if (n_close < 8) {
                        to_close[n_close++] = {s, logical_ch_[s][i].channel_id};
                    }
                    logical_ch_[s][i] = LogicalChannelEntry{};
                    logical_ch_reclaimed_count_++;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        for (size_t i = 0; i < n_close; ++i) {
            (void)send_internal_close_logical_channel(to_close[i].slot, to_close[i].ch);
        }
    }

    bool Init()
    {
        if (!api_.Load()) {
            return false;
        }
        if (!pool_started_) {
            (void)api_.setMaxThreads(4);
            api_.startThreadPool();
            pool_started_ = true;
        }
        if (!classes_ready_) {
            cls_modem_ = api_.defineClass("android.hardware.radio.modem.IRadioModem",
                                          on_create, on_destroy, on_noop_tx);
            cls_sim_ = api_.defineClass("android.hardware.radio.sim.IRadioSim",
                                        on_create, on_destroy, on_noop_tx);
            cls_net_ = api_.defineClass("android.hardware.radio.network.IRadioNetwork",
                                        on_create, on_destroy, on_noop_tx);
            cls_data_ = api_.defineClass("android.hardware.radio.data.IRadioData",
                                         on_create, on_destroy, on_noop_tx);
            cls_voice_ = api_.defineClass("android.hardware.radio.voice.IRadioVoice",
                                          on_create, on_destroy, on_noop_tx);
            cls_msg_ = api_.defineClass("android.hardware.radio.messaging.IRadioMessaging",
                                        on_create, on_destroy, on_noop_tx);
            cls_ims_ = api_.defineClass("android.hardware.radio.ims.IRadioIms",
                                        on_create, on_destroy, on_noop_tx);
            cls_xm_ims_ = api_.defineClass("vendor.xiaomi.hardware.radio.ims.IXmExtImsRadio",
                                           on_create, on_destroy, on_noop_tx);

            cls_modem_resp_ = api_.defineClass("android.hardware.radio.modem.IRadioModemResponse",
                                               on_create, on_destroy, on_modem_resp);
            cls_modem_ind_ = api_.defineClass("android.hardware.radio.modem.IRadioModemIndication",
                                              on_create, on_destroy, on_modem_ind);
            cls_sim_resp_ = api_.defineClass("android.hardware.radio.sim.IRadioSimResponse",
                                             on_create, on_destroy, on_sim_resp);
            cls_sim_ind_ = api_.defineClass("android.hardware.radio.sim.IRadioSimIndication",
                                            on_create, on_destroy, on_sim_ind);
            cls_net_resp_ = api_.defineClass("android.hardware.radio.network.IRadioNetworkResponse",
                                             on_create, on_destroy, on_net_resp);
            cls_net_ind_ = api_.defineClass("android.hardware.radio.network.IRadioNetworkIndication",
                                            on_create, on_destroy, on_net_ind);
            cls_data_resp_ = api_.defineClass("android.hardware.radio.data.IRadioDataResponse",
                                              on_create, on_destroy, on_data_resp);
            cls_data_ind_ = api_.defineClass("android.hardware.radio.data.IRadioDataIndication",
                                             on_create, on_destroy, on_data_ind);
            cls_voice_resp_ = api_.defineClass("android.hardware.radio.voice.IRadioVoiceResponse",
                                               on_create, on_destroy, on_voice_resp);
            cls_voice_ind_ = api_.defineClass("android.hardware.radio.voice.IRadioVoiceIndication",
                                              on_create, on_destroy, on_voice_ind);
            cls_msg_resp_ = api_.defineClass("android.hardware.radio.messaging.IRadioMessagingResponse",
                                             on_create, on_destroy, on_msg_resp);
            cls_msg_ind_ = api_.defineClass("android.hardware.radio.messaging.IRadioMessagingIndication",
                                            on_create, on_destroy, on_msg_ind);
            cls_ims_resp_ = api_.defineClass("android.hardware.radio.ims.IRadioImsResponse",
                                             on_create, on_destroy, on_ims_resp);
            cls_ims_ind_ = api_.defineClass("android.hardware.radio.ims.IRadioImsIndication",
                                            on_create, on_destroy, on_ims_ind);
            cls_xm_ims_resp_ = api_.defineClass("vendor.xiaomi.hardware.radio.ims.IXmExtImsRadioResponse",
                                                on_create, on_destroy, on_xm_ims_resp);
            cls_xm_ims_ind_ = api_.defineClass("vendor.xiaomi.hardware.radio.ims.IXmExtImsRadioIndication",
                                               on_create, on_destroy, on_xm_ims_ind);
            cls_xm_voice_ = api_.defineClass("vendor.xiaomi.hardware.radio.voice.IXmRadioVoice",
                                             on_create, on_destroy, on_noop_tx);
            cls_xm_voice_resp_ = api_.defineClass("vendor.xiaomi.hardware.radio.voice.IXmRadioVoiceResponse",
                                                  on_create, on_destroy, on_xm_voice_resp);
            cls_xm_voice_ind_ = api_.defineClass("vendor.xiaomi.hardware.radio.voice.IXmRadioVoiceIndication",
                                                 on_create, on_destroy, on_xm_voice_ind);
            cls_xm_mradio_ = api_.defineClass("vendor.xiaomi.hardware.radio.mradio.IXmRadioM",
                                              on_create, on_destroy, on_noop_tx);
            cls_xm_mradio_resp_ = api_.defineClass("vendor.xiaomi.hardware.radio.mradio.IXmRadioMResponse",
                                                   on_create, on_destroy, on_xm_mradio_resp);
            cls_xm_mradio_ind_ = api_.defineClass("vendor.xiaomi.hardware.radio.mradio.IXmRadioMIndication",
                                                  on_create, on_destroy, on_xm_mradio_ind);
            cls_config_ = api_.defineClass("android.hardware.radio.config.IRadioConfig",
                                           on_create, on_destroy, on_noop_tx);
            cls_config_resp_ = api_.defineClass("android.hardware.radio.config.IRadioConfigResponse",
                                                on_create, on_destroy, on_config_resp);
            cls_config_ind_ = api_.defineClass("android.hardware.radio.config.IRadioConfigIndication",
                                               on_create, on_destroy, on_config_ind);
            classes_ready_ = (cls_modem_ && cls_sim_ && cls_modem_resp_ && cls_sim_resp_ &&
                              cls_ims_ && cls_ims_resp_ && cls_ims_ind_);
        }
        return classes_ready_;
    }

    bool TryProbe()
    {
        if (!Init()) {
            return false;
        }
        bool any_ready = false;
        for (int s = 0; s < 2; ++s) {
            const char *sname = (s == 0) ? "slot1" : "slot2";
            SlotHandle &sh = slots_[s];
            if ((sh.modem && !api_.isAlive(sh.modem)) ||
                (sh.network && !api_.isAlive(sh.network))) {
                release_slot(s);
            }
            char fq[96];
            if (!sh.modem) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.modem.IRadioModem/%s", sname);
                AIBinder *mb = api_.checkService(fq);
                if (mb) (void)api_.associateClass(mb, cls_modem_);
                pthread_mutex_lock(&mu_);
                sh.modem = mb;
                pthread_mutex_unlock(&mu_);
            }
            if (!sh.sim) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.sim.IRadioSim/%s", sname);
                sh.sim = api_.checkService(fq);
                if (sh.sim) (void)api_.associateClass(sh.sim, cls_sim_);
            }
            if (!sh.network) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.network.IRadioNetwork/%s", sname);
                AIBinder *nb = api_.checkService(fq);
                if (nb) (void)api_.associateClass(nb, cls_net_);
                pthread_mutex_lock(&mu_);
                sh.network = nb;
                pthread_mutex_unlock(&mu_);
            }
            if (!sh.data) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.data.IRadioData/%s", sname);
                sh.data = api_.checkService(fq);
                if (sh.data) (void)api_.associateClass(sh.data, cls_data_);
            }
            if (!sh.voice) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.voice.IRadioVoice/%s", sname);
                sh.voice = api_.checkService(fq);
                if (sh.voice) (void)api_.associateClass(sh.voice, cls_voice_);
            }
            if (!sh.ims_voice) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.voice.IRadioVoice/imsSlot%d", s + 1);
                sh.ims_voice = api_.checkService(fq);
                if (sh.ims_voice) (void)api_.associateClass(sh.ims_voice, cls_voice_);
            }
            if (!sh.xm_voice && cls_xm_voice_) {
                snprintf(fq, sizeof(fq), "vendor.xiaomi.hardware.radio.voice.IXmRadioVoice/%s", sname);
                sh.xm_voice = api_.checkService(fq);
                if (sh.xm_voice) (void)api_.associateClass(sh.xm_voice, cls_xm_voice_);
            }
            if (!sh.messaging) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.messaging.IRadioMessaging/%s", sname);
                sh.messaging = api_.checkService(fq);
                if (sh.messaging) (void)api_.associateClass(sh.messaging, cls_msg_);
            }
            if (!sh.ims) {
                snprintf(fq, sizeof(fq), "android.hardware.radio.ims.IRadioIms/%s", sname);
                sh.ims = api_.checkService(fq);
                if (sh.ims) (void)api_.associateClass(sh.ims, cls_ims_);
            }
            if (!sh.xm_ims && cls_xm_ims_) {
                snprintf(fq, sizeof(fq), "vendor.xiaomi.hardware.radio.ims.IXmExtImsRadio/%s", sname);
                sh.xm_ims = api_.checkService(fq);
                if (sh.xm_ims) (void)api_.associateClass(sh.xm_ims, cls_xm_ims_);
            }
            if (!sh.xm_mradio && cls_xm_mradio_) {
                snprintf(fq, sizeof(fq), "vendor.xiaomi.hardware.radio.mradio.IXmRadioM/%s", sname);
                sh.xm_mradio = api_.checkService(fq);
                if (sh.xm_mradio) (void)api_.associateClass(sh.xm_mradio, cls_xm_mradio_);
            }
            register_callbacks(s);
            if (sh.modem && api_.isAlive(sh.modem)) {
                any_ready = true;
            }
        }
        probe_radio_config();
        return any_ready;
    }

    bool AllSevenRegistered() const
    {
        for (int s = 0; s < 2; ++s) {
            const SlotHandle &sh = slots_[s];
            if (!sh.modem_resp || !sh.sim_resp || !sh.net_resp || !sh.data_resp ||
                !sh.voice_resp || !sh.msg_resp || !sh.ims_resp) {
                return false;
            }
        }
        return true;
    }

    bool IsReady() const
    {
        return api_.ok && slots_[0].modem != nullptr && api_.isAlive(slots_[0].modem);
    }

    bool IsModemAndNetworkReady()
    {
        if (!api_.ok) {
            return false;
        }
        pthread_mutex_lock(&mu_);
        AIBinder *modem = slots_[0].modem;
        AIBinder *modem_resp = slots_[0].modem_resp;
        AIBinder *net = slots_[0].network;
        AIBinder *net_resp = slots_[0].net_resp;
        if (!modem || !modem_resp || !net || !net_resp) {
            pthread_mutex_unlock(&mu_);
            return false;
        }
        if (api_.incStrong) {
            api_.incStrong(modem);
            api_.incStrong(net);
            pthread_mutex_unlock(&mu_);
            bool ok = api_.isAlive(modem) && api_.isAlive(net);
            release_retained_binder(modem);
            release_retained_binder(net);
            return ok;
        }
        bool ok = api_.isAlive(modem) && api_.isAlive(net);
        pthread_mutex_unlock(&mu_);
        return ok;
    }

    bool HasXmIms(int slot = 0) const
    {
        int s = clamp_slot(slot);
        return api_.ok && slots_[s].xm_ims != nullptr && slots_[s].xm_ims_resp != nullptr;
    }

    bool IsRoutable(int64_t now_ms)
    {
        if (!IsReady()) {
            return false;
        }
        pthread_mutex_lock(&mu_);
        bool degraded = aidl_degraded_;
        int64_t until = aidl_degraded_until_ms_;
        if (degraded && now_ms >= until) {
            /* Backoff elapsed: allow half-open retry on AIDL */
            aidl_degraded_ = false;
            degraded = false;
        }
        pthread_mutex_unlock(&mu_);
        return !degraded;
    }

    bool IsDegraded()
    {
        pthread_mutex_lock(&mu_);
        bool d = aidl_degraded_;
        pthread_mutex_unlock(&mu_);
        return d;
    }

    void ReplayCachedIms(int client_fd)
    {
        if (!bridge_ims_is_enabled() || client_fd < 0) return;
        for (int s = 0; s < 2; ++s) {
            struct dijun_ril_ims_reg_msg rm {};
            struct dijun_ril_call_list_msg cl {};
            bool do_send = false;
            bool do_send_calls = false;
            pthread_mutex_lock(&mu_);
            if (cache_ims_reg_[s]) {
                do_send = true;
                rm.base.slot_id = s;
                rm.base.hril_error = kHrilErrSuccess;
                rm.is_registered = 1;
                rm.reg_tech = cache_ims_tech_[s] ? cache_ims_tech_[s] : 1;
                rm.srv_status = 2; /* HRIL_IMS_SRV_FULL */
            }
            snapshot_ims_call_list_locked(s, &cl);
            do_send_calls = (cl.count > 0);
            pthread_mutex_unlock(&mu_);
            if (do_send) {
                (void)hub_->SendEvent(client_fd, DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
            if (do_send_calls) {
                (void)hub_->SendEvent(client_fd, DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
        }
    }

    size_t SweepTimeouts(int64_t now_ms, ExpiredRequest *out_expired, size_t max_out)
    {
        struct NonDegradingTimeout {
            int client_fd = -1;
            uint32_t seq_id = 0;
            uint16_t opcode = 0;
            int32_t slot = 0;
            int32_t ril_request = 0;
            int32_t ril_serial = 0;
            bool has_sig = false;
            struct dijun_ril_signal_msg sig {};
        };

        size_t n_exp = 0;
        size_t n_non_deg = 0;
        NonDegradingTimeout non_deg[kMaxPending]{};
        struct NrRollbackAction {
            int32_t slot = 0;
            bool rollback_dc = false;
            bool rollback_n1 = false;
            bool prev_nsa = false;
            bool prev_sa = false;
            uint32_t expected_cache_gen = 0;
            AIBinder *net_binder = nullptr;
        };
        size_t n_nr_rb = 0;
        NrRollbackAction nr_rb[kMaxNrOptTxns]{};
        bool triggered_degrade = false;
        int32_t fails_snapshot = 0;
        uint8_t sms_advance_mask = 0;
        const int64_t sms_timeout_ms = sms_rpc_timeout_ms();
        const int64_t pdp_timeout_ms = pdp_rpc_timeout_ms();

        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (!pending_[i].used) continue;
            int64_t limit_ms = kRpcTimeoutMs;
            if (is_sms_or_ack_op(pending_[i].opcode)) {
                limit_ms = sms_timeout_ms;
            } else if (is_pdp_ctrl_op(pending_[i].opcode)) {
                limit_ms = pdp_timeout_ms;
            }
            if (now_ms >= pending_[i].created_ms &&
                (now_ms - pending_[i].created_ms) >= limit_ms) {
                PendingSlot ps = pending_[i];
                pending_[i].used = false;
                int s = clamp_slot(ps.slot);
                if (ps.nr_txn_id >= 0 && static_cast<size_t>(ps.nr_txn_id) < kMaxNrOptTxns) {
                    NrOptionTxn &tx = nr_opt_txns_[ps.nr_txn_id];
                    if (!tx.used || tx.gen != ps.nr_txn_gen) {
                        continue; /* Sibling leg already completed/expired this paired request */
                    }
                    int32_t sib_serial = (ps.nr_txn_leg == 1u) ? tx.n1_serial : tx.dc_serial;
                    for (size_t j = 0; j < kMaxPending; ++j) {
                        if (pending_[j].used && pending_[j].serial == sib_serial) {
                            pending_[j].used = false;
                            break;
                        }
                    }
                    if (tx.is_set) {
                        bool dc_mut = (tx.dc_done && tx.dc_err == kHrilErrSuccess && !tx.n1_done);
                        bool n1_mut = (tx.n1_done && tx.n1_err == kHrilErrSuccess && !tx.dc_done);
                        if (dc_mut || n1_mut) {
                            bool prev_nsa = (tx.prev_mode == 1 || tx.prev_mode == 3);
                            bool prev_sa  = (tx.prev_mode == 2 || tx.prev_mode == 3);
                            bool need_dc_rb = dc_mut && (!tx.prev_mode_valid || prev_nsa != tx.want_nsa);
                            bool need_n1_rb = n1_mut && (!tx.prev_mode_valid || prev_sa != tx.want_sa);
                            if (tx.prev_mode_valid && nr_opt_cache_gen_[s] == tx.prev_cache_gen &&
                                slots_[s].network && n_nr_rb < kMaxNrOptTxns &&
                                (need_dc_rb || need_n1_rb)) {
                                nr_rb[n_nr_rb++] = {
                                    s, need_dc_rb, need_n1_rb, prev_nsa, prev_sa,
                                    tx.prev_cache_gen, retain_slot_network_locked(s)
                                };
                            } else if (need_dc_rb || need_n1_rb ||
                                       nr_opt_cache_gen_[s] != tx.prev_cache_gen) {
                                cache_nr_option_valid_[s] = false;
                                ++nr_opt_cache_gen_[s];
                            }
                        }
                    }
                    tx.used = false;
                }
                if (ps.is_mms_pdp && mms_pending_setup_count_[s] > 0) {
                    mms_pending_setup_count_[s]--;
                }
                if (sms_tx_inflight_serial_[s] == ps.serial) {
                    sms_tx_inflight_serial_[s] = 0;
                    sms_tx_inflight_multipart_[s] = false;
                    sms_advance_mask |= static_cast<uint8_t>(1u << s);
                }
                if (ps.internal_only || is_non_degrading_query_op(ps.opcode) || is_pdp_ctrl_op(ps.opcode)) {
                    if (!ps.internal_only && ps.client_fd >= 0 && n_non_deg < kMaxPending) {
                        NonDegradingTimeout &nd = non_deg[n_non_deg++];
                        nd.client_fd = ps.client_fd;
                        nd.seq_id = ps.seq_id;
                        nd.opcode = ps.opcode;
                        nd.slot = s;
                        nd.ril_request = ps.ril_request;
                        nd.ril_serial = ps.ril_serial;
                        if (ps.opcode == DIJUN_RIL_OP_GET_SIGNAL_STRENGTH && cache_signal_valid_[s]) {
                            nd.has_sig = true;
                            nd.sig = cache_signal_[s];
                        }
                    }
                    continue;
                }
                consecutive_failures_++;
                fails_snapshot = consecutive_failures_;
                if (consecutive_failures_ >= kDegradeThreshold && !aidl_degraded_) {
                    aidl_degraded_ = true;
                    aidl_degraded_until_ms_ = now_ms + kDegradeBackoffMs;
                    triggered_degrade = true;
                }
                if (!ps.internal_only && ps.client_fd >= 0 && out_expired && n_exp < max_out) {
                    ExpiredRequest &er = out_expired[n_exp++];
                    er.client_fd = ps.client_fd;
                    er.slot = ps.slot;
                    er.ril_request = ps.ril_request;
                    er.ril_serial = ps.ril_serial;
                    er.req_hdr = ps.req_hdr;
                    er.payload_len = ps.payload_len;
                    if (ps.payload_len > 0 && ps.payload_len <= kFallbackPayloadCap) {
                        memcpy(er.payload, ps.payload, ps.payload_len);
                    }
                }
            }
        }
        pthread_mutex_unlock(&mu_);

        for (size_t k = 0; k < n_nr_rb; ++k) {
            const NrRollbackAction &rb = nr_rb[k];
            if (!rb.net_binder) continue;
            binder_status_t rst = -ENODEV;
            if (rb.rollback_dc) {
                rst = send_nr_dc_state(rb.net_binder, next_internal_serial(), rb.prev_nsa ? 1 : 2);
                RIL_LOGW("[NR-OPT] slot=%d timeout partial SET rollback DC -> %d rc=%d",
                         rb.slot, rb.prev_nsa ? 1 : 2, static_cast<int>(rst));
            } else if (rb.rollback_n1) {
                rst = send_n1_mode_enabled(rb.net_binder, next_internal_serial(), rb.prev_sa);
                RIL_LOGW("[NR-OPT] slot=%d timeout partial SET rollback N1 -> %d rc=%d",
                         rb.slot, rb.prev_sa ? 1 : 0, static_cast<int>(rst));
            }
            if (rst != 0) {
                invalidate_nr_cache_if_gen(rb.slot, rb.expected_cache_gen);
            }
            release_retained_binder(rb.net_binder);
        }

        for (size_t k = 0; k < n_non_deg; ++k) {
            const NonDegradingTimeout &nd = non_deg[k];
            if (is_pdp_ctrl_op(nd.opcode)) {
                RIL_LOGW("[MMS-PDN] non-degrading AIDL data timeout op=0x%x slot=%d (aidl_degraded & AT-CB untouched)",
                         nd.opcode, nd.slot);
            } else {
                RIL_LOGW("non-degrading AIDL query timeout op=0x%x slot=%d cached=%d (aidl_degraded untouched)",
                         nd.opcode, nd.slot, nd.has_sig ? 1 : 0);
            }
            if (nd.opcode == DIJUN_RIL_OP_GET_SIGNAL_STRENGTH && nd.has_sig) {
                struct dijun_ril_signal_msg m = nd.sig;
                m.base = {nd.slot, nd.ril_serial, nd.ril_request, kHrilErrSuccess};
                (void)hub_->SendResp(nd.client_fd, nd.seq_id, nd.opcode, 0, &m, sizeof(m));
            } else {
                struct dijun_ril_resp_base eb {
                    nd.slot, nd.ril_serial, nd.ril_request, kHrilErrRadioNotAvailable
                };
                (void)hub_->SendResp(nd.client_fd, nd.seq_id, nd.opcode, 0, &eb, sizeof(eb));
            }
        }

        for (int s = 0; s < 2; ++s) {
            if (sms_advance_mask & static_cast<uint8_t>(1u << s)) {
                drain_next_queued_sms(s);
            }
        }

        if (triggered_degrade) {
            RIL_LOGW("AIDL RPC degraded after %d consecutive timeouts -> fallback to AT direct for %lld ms",
                     fails_snapshot, static_cast<long long>(kDegradeBackoffMs));
        }
        SweepExpiredGracePdps(now_ms);
        return n_exp;
    }

    void SweepExpiredGracePdps(int64_t now_ms)
    {
        for (int s = 0; s < 2; ++s) {
            int32_t rel_cid = -1;
            pthread_mutex_lock(&mu_);
            if (grace_mms_held_[s] && now_ms >= grace_mms_deadline_ms_[s]) {
                if (mms_pending_setup_count_[s] > 0) {
                    /* Defer teardown while a concurrent sendReceipt/ctwap setup is in-flight */
                    grace_mms_deadline_ms_[s] = now_ms + 1000;
                } else {
                    rel_cid = grace_mms_item_[s].cid;
                    grace_mms_held_[s] = false;
                    grace_mms_deadline_ms_[s] = 0;
                    memset(&grace_mms_item_[s], 0, sizeof(grace_mms_item_[s]));
                    if (mms_cid_[s] == rel_cid) {
                        mms_cid_[s] = -1;
                    }
                }
            }
            pthread_mutex_unlock(&mu_);
            if (rel_cid > 0 && slots_[s].data) {
                int32_t ser = next_internal_serial();
                AParcel *in = nullptr;
                binder_status_t st = -EINVAL;
                if (api_.prepareTx(slots_[s].data, &in) == 0 && in) {
                    (void)api_.writeInt32(in, ser);
                    (void)api_.writeInt32(in, rel_cid);
                    (void)api_.writeInt32(in, 0);
                    st = transact_oneway(slots_[s].data, 3u, &in);
                    if (in) api_.parcelDelete(in);
                }
                RIL_LOGI("[MMS-PDN] grace expired slot=%d -> delayed deactivateDataCall(cid=%d) ser=%d rc=%d",
                         s, rel_cid, ser, st);
            }
        }
    }

    void Shutdown()
    {
        for (int s = 0; s < 2; ++s) {
            release_slot(s);
        }
        release_radio_config();
        api_.Unload();
    }

    void SetAtFallbackOps(const AtFallbackOps &ops)
    {
        pthread_mutex_lock(&mu_);
        at_fallback_ = ops;
        pthread_mutex_unlock(&mu_);
    }

    void GetCachedAid(int slot, char *out, size_t cap)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        copy_str(out, cap, cache_aid_[s]);
        pthread_mutex_unlock(&mu_);
    }

    void BroadcastCachedRadioState(int32_t slot)
    {
        int s = clamp_slot(slot);
        int32_t val = 0;
        pthread_mutex_lock(&mu_);
        val = cache_radio_[s];
        last_notified_radio_[s] = val;
        last_notified_radio_valid_[s] = true;
        pthread_mutex_unlock(&mu_);
        struct dijun_ril_scalar_msg ev {};
        ev.base = {s, 0, 0, kHrilErrSuccess};
        ev.value0 = val;
        hub_->BroadcastEvent(DIJUN_RIL_EVT_RADIO_STATE_CHANGED, &ev, sizeof(ev));
        RIL_LOGI("broadcast cached radioState slot=%d state=%d", s, val);
    }

    void SchedulePostConnectSync(int64_t now_ms)
    {
        pthread_mutex_lock(&mu_);
        post_connect_sync_remaining_ = 2;
        post_connect_sync_deadline_ms_ = now_ms + 800;
        pthread_mutex_unlock(&mu_);
    }

    void TriggerInitialRegSync(int32_t slot)
    {
        int s = clamp_slot(slot);
        BroadcastCachedRadioState(s);
        if (slots_[s].network && slots_[s].net_resp) {
            send_internal_reg_status_poll(s);
        }
    }

    static int64_t cell_refresh_interval_ms()
    {
        const char *env = getenv("DIJUN_RIL_CELL_REFRESH_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 100 && v <= 15000) {
                return static_cast<int64_t>(v);
            }
        }
        return 5000; /* Strictly < 20000ms CoreService/LocationHub CellInformation expiry threshold */
    }

    static int64_t slaac_watch_interval_ms()
    {
        const char *env = getenv("DIJUN_RIL_SLAAC_WATCH_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 50 && v <= 10000) {
                return static_cast<int64_t>(v);
            }
        }
        return 1500;
    }

    static bool read_screen_on_from_status_file(const char *path, int *out_screen_on)
    {
        if (!path || !path[0] || !out_screen_on) {
            return false;
        }
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            return false;
        }
        struct stat st {};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 16384) {
            close(fd);
            return false;
        }
        char buf[4096];
        size_t got = 0;
        while (got + 1u < sizeof(buf)) {
            ssize_t n = read(fd, buf + got, sizeof(buf) - 1u - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            got += static_cast<size_t>(n);
        }
        close(fd);
        if (got == 0u) {
            return false;
        }
        buf[got] = '\0';

        /* 1. Scan key=value lines for screen_on=0|1 (perf_daemon.status format) */
        bool found = false;
        int val = 1;
        const char *p = buf;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
            while (len > 0u && (p[0] == ' ' || p[0] == '\t')) {
                ++p;
                --len;
            }
            while (len > 0u && (p[len - 1u] == '\r' || p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
                --len;
            }
            if (len >= 11u && memcmp(p, "screen_on=", 10u) == 0) {
                if (p[10] == '0' && len == 11u) {
                    val = 0;
                    found = true;
                } else if (p[10] == '1' && len == 11u) {
                    val = 1;
                    found = true;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
        if (found) {
            *out_screen_on = val;
            return true;
        }

        /* 2. Fallback: raw single-digit "0" or "1" status file */
        const char *q = buf;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') ++q;
        if ((*q == '0' || *q == '1') &&
            (q[1] == '\0' || q[1] == '\n' || q[1] == '\r' || q[1] == ' ' || q[1] == '\t')) {
            *out_screen_on = (*q == '1') ? 1 : 0;
            return true;
        }
        return false;
    }

    static bool has_dotdot_component(const char *path)
    {
        if (!path || !path[0]) return true;
        const char *p = path;
        while (*p) {
            while (*p == '/') ++p;
            if (!*p) break;
            const char *seg = p;
            while (*p && *p != '/') ++p;
            size_t len = static_cast<size_t>(p - seg);
            if (len == 2u && seg[0] == '.' && seg[1] == '.') {
                return true;
            }
        }
        return false;
    }

    void MaybePeriodicRegSync(int64_t now_ms)
    {
        if (!hub_ || !hub_->HasClients() || !IsRoutable(now_ms)) {
            return;
        }
        bool run_post_connect = false;
        bool need_poll_slot[2] = {false, false};
        bool need_camped_refresh[2] = {false, false};
        bool emit_cell_keepalive[2] = {false, false};
        struct dijun_ril_cell_info_msg cell_keepalive_ev[2]{};
        struct dijun_ril_cell_info_msg cells_snap[2]{};
        bool do_cell_file_refresh = false;
        bool check_slaac = false;
        bool sim1_ready = false;

        const int64_t cell_int_ms = cell_refresh_interval_ms();
        const int64_t slaac_int_ms = slaac_watch_interval_ms();

        pthread_mutex_lock(&mu_);
        sim1_ready = (cache_sim_[1] == kSimReady);
        const bool idle_screen_off = (screen_off_ && !has_any_active_call_locked());
        if (post_connect_sync_remaining_ > 0 && now_ms >= post_connect_sync_deadline_ms_) {
            post_connect_sync_remaining_--;
            post_connect_sync_deadline_ms_ = (post_connect_sync_remaining_ > 0) ? (now_ms + 1700) : 0;
            run_post_connect = true;
        } else {
            const int64_t uncamped_poll_ms = idle_screen_off ? 60000 : 15000;
            if ((now_ms - last_reg_sync_ms_) >= uncamped_poll_ms) {
                bool any_poll = false;
                for (int s = 0; s < 2; ++s) {
                    if (cache_sim_[s] == kSimReady) {
                        bool ps_camped = cache_ps_valid_[s] &&
                                         (cache_ps_reg_[s].reg_status == 1 || cache_ps_reg_[s].reg_status == 5) &&
                                         (cache_ps_reg_[s].radio_technology != kTechUnknown);
                        if (!ps_camped) {
                            need_poll_slot[s] = true;
                            any_poll = true;
                        } else if (!idle_screen_off && (now_ms - last_reg_sync_ms_) >= 30000) {
                            /* #10B: Pause 30s active CS/PS camped refresh while screen_on==0 & no call
                             * to eliminate cldma1q2 MIPC burst + BuildNeighboringCellList wakeups. */
                            need_camped_refresh[s] = true;
                            any_poll = true;
                        } else if (idle_screen_off) {
                            wake_refresh_pending_[s] = true;
                        }
                    }
                }
                if (any_poll) {
                    last_reg_sync_ms_ = now_ms;
                }
            }
            if ((now_ms - last_cell_refresh_ms_) >= cell_int_ms) {
                last_cell_refresh_ms_ = now_ms;
                if (idle_screen_off) {
                    /* #10B: Pause 5s CELL_INFO_CHANGED keepalive broadcast while screen_on==0 & no call
                     * to eliminate OHOS.RunningLock.Background.Phone + riladapter_host UnholdRunningLock -2. */
                    for (int s = 0; s < 2; ++s) {
                        if (cache_cell_info_[s].valid) {
                            wake_refresh_pending_[s] = true;
                        }
                    }
                } else {
                    const int64_t fresh_ns = monotonic_ns();
                    for (int s = 0; s < 2; ++s) {
                        if (cache_cell_info_[s].valid) {
                            cache_cell_info_[s].cell_time_ns = fresh_ns;
                            cell_keepalive_ev[s] = cache_cell_info_[s];
                            cell_keepalive_ev[s].base.slot_id = s;
                            cell_keepalive_ev[s].base.hril_error = kHrilErrSuccess;
                            emit_cell_keepalive[s] = true;
                            do_cell_file_refresh = true;
                        }
                    }
                    if (do_cell_file_refresh) {
                        cells_snap[0] = cache_cell_info_[0];
                        cells_snap[1] = cache_cell_info_[1];
                    }
                }
            }
            if (!idle_screen_off && (now_ms - last_slaac_watch_ms_) >= slaac_int_ms) {
                last_slaac_watch_ms_ = now_ms;
                check_slaac = (cache_pdp_list_[0].count > 0 || cache_pdp_list_[1].count > 0);
            }
        }
        pthread_mutex_unlock(&mu_);

        if (run_post_connect) {
            BroadcastCachedRadioState(0);
            BroadcastCachedRadioState(1);
            const int64_t post_ns = monotonic_ns();
            for (int s = 0; s < 2; ++s) {
                bool cached_reg = false;
                int32_t cached_tech = 1;
                bool has_cell = false;
                bool has_phy = false;
                struct dijun_ril_cell_info_msg post_cell {};
                struct dijun_ril_phy_chnl_list_msg post_phy {};
                pthread_mutex_lock(&mu_);
                cached_reg = cache_ims_reg_[s];
                cached_tech = cache_ims_tech_[s] ? cache_ims_tech_[s] : 1;
                if (cache_cell_info_[s].valid) {
                    cache_cell_info_[s].cell_time_ns = post_ns;
                    post_cell = cache_cell_info_[s];
                    post_cell.base.slot_id = s;
                    post_cell.base.hril_error = kHrilErrSuccess;
                    has_cell = true;
                }
                if (cache_phy_chnl_[s].count > 0) {
                    post_phy = cache_phy_chnl_[s];
                    post_phy.base.slot_id = s;
                    post_phy.base.hril_error = kHrilErrSuccess;
                    has_phy = true;
                }
                pthread_mutex_unlock(&mu_);
                if (cached_reg) {
                    broadcast_ims_reg_state(s, true, cached_tech);
                }
                if (has_cell) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &post_cell, sizeof(post_cell));
                }
                if (has_phy) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, &post_phy, sizeof(post_phy));
                }
            }
            send_internal_reg_status_poll(0);
            if (sim1_ready) {
                send_internal_reg_status_poll(1);
            }
            return;
        }
        if (do_cell_file_refresh) {
            export_nlp_cells_file(cells_snap);
            for (int s = 0; s < 2; ++s) {
                if (emit_cell_keepalive[s]) {
                    /* Re-broadcast cached serving cell every 10s (<20s) so OHOS CoreService
                     * CellInformation::Init refreshes cellTime = TimeServiceClient::GetBootTimeMs()
                     * instead of keeping boot-time cellTime=0! */
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED,
                                         &cell_keepalive_ev[s], sizeof(cell_keepalive_ev[s]));
                }
            }
        }
        if (check_slaac) {
            reconcile_cached_slaac_pdns();
        }
        for (int s = 0; s < 2; ++s) {
            if (need_poll_slot[s]) {
                TriggerInitialRegSync(s);
            } else if (need_camped_refresh[s]) {
                if (slots_[s].network && slots_[s].net_resp) {
                    send_internal_reg_status_poll(s);
                }
            }
        }
        maybe_check_nas_sms_auto(0, now_ms);
        if (sim1_ready) {
            maybe_check_nas_sms_auto(1, now_ms);
        }
    }

    void SetScreenStatusPath(const char *path)
    {
        pthread_mutex_lock(&mu_);
        if (path && path[0] && !has_dotdot_component(path)) {
            copy_str(screen_status_path_, sizeof(screen_status_path_), path);
        } else {
            screen_status_path_[0] = '\0';
        }
        pthread_mutex_unlock(&mu_);
    }

    void SetScreenDebounceMs(int64_t ms)
    {
        if (ms < 0) ms = 0;
        if (ms > 30000) ms = 30000;
        pthread_mutex_lock(&mu_);
        screen_debounce_ms_ = ms;
        pthread_mutex_unlock(&mu_);
    }

    bool IsScreenOffIdle()
    {
        pthread_mutex_lock(&mu_);
        bool v = screen_off_ && !has_any_active_call_locked();
        pthread_mutex_unlock(&mu_);
        return v;
    }

    bool IsScreenOffPowerSaveSteady()
    {
        pthread_mutex_lock(&mu_);
        bool steady = screen_off_ && !has_any_active_call_locked();
        if (steady) {
            for (int s = 0; s < 2; ++s) {
                if (slots_[s].network && last_ind_filter_[s] != kAidlIndFilterPowerSave) {
                    steady = false;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        return steady;
    }

    bool HasPendingRequests()
    {
        pthread_mutex_lock(&mu_);
        bool any = false;
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used) {
                any = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return any;
    }

    void UpdateScreenState(bool screen_on, int64_t now_ms)
    {
        bool send_ps_filter[2] = {false, false};
        bool send_act_filter[2] = {false, false};
        bool do_wake_refresh = false;
        bool wake_poll[2] = {false, false};
        bool wake_cell[2] = {false, false};
        bool wake_sig[2] = {false, false};
        bool wake_phy[2] = {false, false};
        struct dijun_ril_cell_info_msg cell_ev[2]{};
        struct dijun_ril_cell_info_msg cells_snap[2]{};
        struct dijun_ril_signal_msg sig_ev[2]{};
        struct dijun_ril_phy_chnl_list_msg phy_ev[2]{};
        bool any_cell_file = false;
        int64_t ps_elapsed_ms = 0;

        pthread_mutex_lock(&mu_);
        last_screen_obs_ms_ = now_ms;
        if (!screen_on) {
            if (!screen_off_) {
                screen_off_ = true;
                screen_off_since_ms_ = now_ms;
                for (int s = 0; s < 2; ++s) {
                    fallback_power_save_applied_[s] = false;
                }
            }
            ps_elapsed_ms = (now_ms >= screen_off_since_ms_) ? (now_ms - screen_off_since_ms_) : 0;
            if (ps_elapsed_ms >= screen_debounce_ms_) {
                for (int s = 0; s < 2; ++s) {
                    if (slots_[s].network && !has_any_active_call_slot_locked(s) &&
                        last_ind_filter_[s] != kAidlIndFilterPowerSave) {
                        send_ps_filter[s] = true;
                    }
                }
            }
        } else {
            bool was_off = screen_off_;
            screen_off_ = false;
            screen_off_since_ms_ = 0;
            const int64_t fresh_ns = monotonic_ns();
            for (int s = 0; s < 2; ++s) {
                bool had_ps = (fallback_power_save_applied_[s] || upper_set_power_save_[s] ||
                               last_ind_filter_[s] == kAidlIndFilterPowerSave);
                if (was_off) {
                    upper_set_power_save_[s] = false;
                    fallback_power_save_applied_[s] = false;
                }
                if (slots_[s].network && last_ind_filter_[s] != kAidlIndFilterActive &&
                    ((was_off && had_ps) ||
                     (!upper_set_power_save_[s] && last_ind_filter_[s] == kAidlIndFilterPowerSave))) {
                    send_act_filter[s] = true;
                }
                if (was_off) {
                    do_wake_refresh = true;
                    bool had_pending = wake_refresh_pending_[s];
                    wake_refresh_pending_[s] = false;
                    if (cache_cell_info_[s].valid) {
                        cache_cell_info_[s].cell_time_ns = fresh_ns;
                        cell_ev[s] = cache_cell_info_[s];
                        cell_ev[s].base.slot_id = s;
                        cell_ev[s].base.hril_error = kHrilErrSuccess;
                        wake_cell[s] = true;
                        any_cell_file = true;
                    }
                    if (had_pending && cache_signal_valid_[s]) {
                        sig_ev[s] = cache_signal_[s];
                        sig_ev[s].base.slot_id = s;
                        sig_ev[s].base.hril_error = kHrilErrSuccess;
                        wake_sig[s] = true;
                    }
                    if (had_pending && cache_phy_chnl_[s].count > 0) {
                        phy_ev[s] = cache_phy_chnl_[s];
                        phy_ev[s].base.slot_id = s;
                        phy_ev[s].base.hril_error = kHrilErrSuccess;
                        wake_phy[s] = true;
                    }
                    if (cache_sim_[s] == kSimReady && slots_[s].network && slots_[s].net_resp) {
                        wake_poll[s] = true;
                    }
                }
            }
            if (do_wake_refresh) {
                last_cell_refresh_ms_ = now_ms;
                last_reg_sync_ms_ = now_ms;
                if (any_cell_file) {
                    cells_snap[0] = cache_cell_info_[0];
                    cells_snap[1] = cache_cell_info_[1];
                }
            }
        }
        pthread_mutex_unlock(&mu_);

        for (int s = 0; s < 2; ++s) {
            if (send_ps_filter[s]) {
                binder_status_t rc = send_indication_filter(s, kAidlIndFilterPowerSave);
                if (rc == 0) {
                    pthread_mutex_lock(&mu_);
                    fallback_power_save_applied_[s] = true;
                    pthread_mutex_unlock(&mu_);
                }
                RIL_LOGI("[POWER-SAVE] slot=%d screen_off fallback setIndicationFilter(0x%x) elapsed=%lldms rc=%d",
                         s, kAidlIndFilterPowerSave, static_cast<long long>(ps_elapsed_ms), rc);
            } else if (send_act_filter[s]) {
                binder_status_t rc = send_indication_filter(s, kAidlIndFilterActive);
                RIL_LOGI("[POWER-SAVE] slot=%d screen_on restore setIndicationFilter(0x%x) rc=%d",
                         s, kAidlIndFilterActive, rc);
            }
        }

        if (do_wake_refresh) {
            if (any_cell_file) {
                export_nlp_cells_file(cells_snap);
            }
            for (int s = 0; s < 2; ++s) {
                if (wake_cell[s] && hub_) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_ev[s], sizeof(cell_ev[s]));
                }
                if (wake_sig[s] && hub_) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_SIGNAL_CHANGED, &sig_ev[s], sizeof(sig_ev[s]));
                }
                if (wake_phy[s] && hub_) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, &phy_ev[s], sizeof(phy_ev[s]));
                }
                if (wake_poll[s]) {
                    send_internal_reg_status_poll(s);
                }
            }
        }
    }

    void PollScreenStatusFile(int64_t now_ms)
    {
        char path[256]{};
        pthread_mutex_lock(&mu_);
        copy_str(path, sizeof(path), screen_status_path_);
        pthread_mutex_unlock(&mu_);
        if (!path[0]) {
            return;
        }
        int screen_on = 1;
        if (!read_screen_on_from_status_file(path, &screen_on)) {
            return;
        }
        UpdateScreenState(screen_on != 0, now_ms);
    }

    static constexpr int64_t kMaxPdnEmptyGuardHoldMs = 12000;

    void get_slot_plmn_locked(int s, char *out, size_t cap) const
    {
        if (!out || cap == 0u) return;
        out[0] = '\0';
        if (s < 0 || s > 1) return;
        if (cache_op_numeric_[s][0] != '\0') {
            copy_str(out, cap, cache_op_numeric_[s]);
            return;
        }
        if (cache_imsi_[s][0] != '\0') {
            copy_str(out, cap, cache_imsi_[s]);
            return;
        }
        if (cache_cell_info_[s].valid && cache_cell_info_[s].mcc > 0 && cache_cell_info_[s].mnc >= 0) {
            snprintf(out, cap, "%03d%02d", cache_cell_info_[s].mcc, cache_cell_info_[s].mnc);
        }
    }

    bool is_slot_china_mobile_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        char plmn[16]{};
        get_slot_plmn_locked(s, plmn, sizeof(plmn));
        if (is_china_mobile_plmn(plmn)) {
            return true;
        }
        if (cache_cell_info_[s].valid && cache_cell_info_[s].mcc == 460) {
            int32_t mnc = cache_cell_info_[s].mnc;
            return (mnc == 0 || mnc == 2 || mnc == 4 || mnc == 7 || mnc == 8 || mnc == 13 || mnc == 20);
        }
        return false;
    }

    bool is_slot_china_mobile(int s)
    {
        int sc = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        bool r = is_slot_china_mobile_locked(sc);
        pthread_mutex_unlock(&mu_);
        return r;
    }

    bool has_active_ims_pdn_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        if (cache_ims_pdn_up_[s]) return true;
        uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                           ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
        for (uint32_t i = 0; i < cnt; ++i) {
            const struct dijun_ril_pdp_item_wire &it = cache_pdp_list_[s].items[i];
            if (it.active == 2 && (it.cid == 2 || strcasestr(it.pcscf_prim, ":") != nullptr ||
                                   strcasestr(it.pcscf_prim, ".") != nullptr)) {
                return true;
            }
        }
        return false;
    }

    bool is_slot_intl_roaming_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        if (!cache_ps_valid_[s] || cache_ps_reg_[s].reg_status != 5) {
            return false;
        }
        char plmn[16]{};
        get_slot_plmn_locked(s, plmn, sizeof(plmn));
        if (plmn[0] != '\0') {
            return strncmp(plmn, "460", 3) != 0;
        }
        if (cache_cell_info_[s].valid && cache_cell_info_[s].mcc > 0) {
            return cache_cell_info_[s].mcc != 460;
        }
        return true;
    }

    bool is_slot_intl_roaming(int s)
    {
        int sc = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        bool r = is_slot_intl_roaming_locked(sc);
        pthread_mutex_unlock(&mu_);
        return r;
    }

    CarrierApnBundle get_slot_carrier_apn_bundle(int s)
    {
        int sc = clamp_slot(s);
        char plmn[16]{};
        pthread_mutex_lock(&mu_);
        get_slot_plmn_locked(sc, plmn, sizeof(plmn));
        pthread_mutex_unlock(&mu_);
        CarrierApnBundle b{};
        resolve_carrier_apn_bundle_for_plmn(plmn, &b);
        return b;
    }

    void clear_all_pdn_empty_guards_locked(int s)
    {
        if (s < 0 || s > 1) return;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            pdn_empty_guard_cid_[s][i] = 0;
            pdn_empty_guard_since_ms_[s][i] = 0;
        }
    }

    void reset_pdn_empty_guard_locked(int s, int32_t cid)
    {
        if (s < 0 || s > 1 || cid <= 0) return;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdn_empty_guard_cid_[s][i] == cid) {
                pdn_empty_guard_cid_[s][i] = 0;
                pdn_empty_guard_since_ms_[s][i] = 0;
            }
        }
    }

    bool check_and_arm_pdn_empty_guard_locked(int s, int32_t cid, int64_t now_ms)
    {
        if (s < 0 || s > 1 || cid <= 0) return false;
        if (now_ms <= 0) now_ms = 1;
        size_t free_idx = DIJUN_RIL_MAX_PDP_ITEMS;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdn_empty_guard_cid_[s][i] == cid) {
                int64_t since = pdn_empty_guard_since_ms_[s][i];
                if (since <= 0 || now_ms < since) {
                    pdn_empty_guard_since_ms_[s][i] = now_ms;
                    return true;
                }
                return (now_ms - since) <= kMaxPdnEmptyGuardHoldMs;
            }
            if (free_idx == DIJUN_RIL_MAX_PDP_ITEMS && pdn_empty_guard_cid_[s][i] <= 0) {
                free_idx = i;
            }
        }
        size_t slot_idx = (free_idx < DIJUN_RIL_MAX_PDP_ITEMS) ? free_idx : 0u;
        pdn_empty_guard_cid_[s][slot_idx] = cid;
        pdn_empty_guard_since_ms_[s][slot_idx] = now_ms;
        return true;
    }

    void stop_clatd_for_slot(int s)
    {
        int sc = clamp_slot(s);
        pid_t pid_to_stop = -1;
        char old_if[IFNAMSIZ]{};
        int (*hook)(void *, int, const char *, const char *, bool) = nullptr;
        void *hook_ctx = nullptr;

        pthread_mutex_lock(&mu_);
        pid_to_stop = clat_pid_[sc];
        copy_str(old_if, sizeof(old_if), clat_ifname_[sc]);
        clat_pid_[sc] = -1;
        clat_ifname_[sc][0] = '\0';
        hook = clat_spawn_hook_;
        hook_ctx = clat_spawn_ctx_;
        pthread_mutex_unlock(&mu_);

        if (hook && old_if[0] != '\0') {
            (void)hook(hook_ctx, sc, old_if, "", false);
        } else if (pid_to_stop > 1) {
            (void)kill(pid_to_stop, SIGTERM);
            (void)waitpid(pid_to_stop, nullptr, WNOHANG);
        }
    }

    void reconcile_clatd_for_pdp_item(int s, const struct dijun_ril_pdp_item_wire &item, bool pure_v6)
    {
        int sc = clamp_slot(s);
        if (!pure_v6 || item.active != 2 || !is_cellular_netdev_name(item.net_port_name)) {
            char cur_if[IFNAMSIZ]{};
            pthread_mutex_lock(&mu_);
            copy_str(cur_if, sizeof(cur_if), clat_ifname_[sc]);
            pthread_mutex_unlock(&mu_);
            if (cur_if[0] != '\0' && (!item.net_port_name[0] || strcmp(cur_if, item.net_port_name) == 0)) {
                stop_clatd_for_slot(sc);
            }
            return;
        }

        const char *mock_root = getenv("DIJUN_RIL_MOCK_NET_ROOT");
        write_ipv6_proc_knob(mock_root, item.net_port_name, "proxy_ndp", "1\n");

        char dns64_ip[96]{};
        scan_ip_tokens(item.dns, [&](const char *tok, size_t len) -> bool {
            if (is_global_ipv6_token(tok, len)) {
                strip_ip_token_suffix(tok, len, dns64_ip, sizeof(dns64_ip), nullptr);
                return dns64_ip[0] != '\0';
            }
            return false;
        });
        if (!dns64_ip[0]) {
            scan_ip_tokens(item.dns_sec, [&](const char *tok, size_t len) -> bool {
                if (is_global_ipv6_token(tok, len)) {
                    strip_ip_token_suffix(tok, len, dns64_ip, sizeof(dns64_ip), nullptr);
                    return dns64_ip[0] != '\0';
                }
                return false;
            });
        }

        char src_v6[96]{};
        scan_ip_tokens(item.address, [&](const char *tok, size_t len) -> bool {
            if (is_global_ipv6_token(tok, len)) {
                strip_ip_token_suffix(tok, len, src_v6, sizeof(src_v6), nullptr);
                return src_v6[0] != '\0';
            }
            return false;
        });

        int (*hook)(void *, int, const char *, const char *, bool) = nullptr;
        void *hook_ctx = nullptr;
        bool already_up = false;
        pid_t stale_pid = -1;
        char stale_if[IFNAMSIZ]{};

        pthread_mutex_lock(&mu_);
        hook = clat_spawn_hook_;
        hook_ctx = clat_spawn_ctx_;
        if (clat_ifname_[sc][0] != '\0' && strcmp(clat_ifname_[sc], item.net_port_name) == 0) {
            if (hook) {
                if (clat_pid_[sc] > 0) {
                    already_up = true;
                }
            } else if (clat_pid_[sc] > 1 && kill(clat_pid_[sc], 0) == 0) {
                already_up = true;
            }
        } else if (clat_pid_[sc] > 0 || clat_ifname_[sc][0] != '\0') {
            if (!hook && clat_pid_[sc] > 1) {
                stale_pid = clat_pid_[sc];
            }
            copy_str(stale_if, sizeof(stale_if), clat_ifname_[sc]);
            clat_pid_[sc] = -1;
            clat_ifname_[sc][0] = '\0';
        }
        pthread_mutex_unlock(&mu_);

        if (hook) {
            if (stale_if[0] != '\0') {
                (void)hook(hook_ctx, sc, stale_if, "", false);
            }
        } else if (stale_pid > 1) {
#ifdef DIJUN_RIL_BRIDGE_NO_MAIN
            __atomic_fetch_add(&test_clat_os_kill_calls_ref(), 1, __ATOMIC_RELAXED);
#endif
            (void)kill(stale_pid, SIGTERM);
            (void)waitpid(stale_pid, nullptr, WNOHANG);
        }
        if (already_up) {
            return;
        }

        if (hook) {
            int hrc = hook(hook_ctx, sc, item.net_port_name, dns64_ip, true);
            if (hrc >= 0) {
                pthread_mutex_lock(&mu_);
                /* Synthetic active sentinel 1 (never > 1) guarantees no code path can
                 * ever pass a mock hook PID into real OS kill()/waitpid(). */
                clat_pid_[sc] = 1;
                copy_str(clat_ifname_[sc], sizeof(clat_ifname_[sc]), item.net_port_name);
                pthread_mutex_unlock(&mu_);
            }
            return;
        }

        char tun_name[IFNAMSIZ]{};
        snprintf(tun_name, sizeof(tun_name), "v4-%.*s",
                 static_cast<int>(IFNAMSIZ - 4u), item.net_port_name);
        char sys_tun[256]{};
        snprintf(sys_tun, sizeof(sys_tun), "%s/sys/class/net/%s",
                 (mock_root && mock_root[0]) ? mock_root : "", tun_name);
        if (access(sys_tun, F_OK) == 0) {
            /* System Nat464Service or previous clatd already created v4-wwan* */
            return;
        }

        const char *clat_env = getenv("DIJUN_RIL_CLATD_BIN");
        const char *clat_bin = (clat_env && clat_env[0]) ? clat_env : "/vendor/bin/clatd";
        if (access(clat_bin, X_OK) != 0) {
            return;
        }

        char *argv_buf[12]{};
        int ac = 0;
        argv_buf[ac++] = const_cast<char *>(clat_bin);
        argv_buf[ac++] = const_cast<char *>("-i");
        argv_buf[ac++] = const_cast<char *>(item.net_port_name);
        argv_buf[ac++] = const_cast<char *>("-t");
        argv_buf[ac++] = tun_name;
        if (dns64_ip[0]) {
            argv_buf[ac++] = const_cast<char *>("-d");
            argv_buf[ac++] = dns64_ip;
        }
        argv_buf[ac++] = const_cast<char *>("-p");
        argv_buf[ac++] = const_cast<char *>("64:ff9b::");
        if (src_v6[0]) {
            argv_buf[ac++] = const_cast<char *>("-s");
            argv_buf[ac++] = src_v6;
        }
        argv_buf[ac] = nullptr;

        pid_t child = -1;
        if (posix_spawn(&child, clat_bin, nullptr, nullptr, argv_buf, ::environ) == 0 && child > 1) {
            pthread_mutex_lock(&mu_);
            clat_pid_[sc] = child;
            copy_str(clat_ifname_[sc], sizeof(clat_ifname_[sc]), item.net_port_name);
            pthread_mutex_unlock(&mu_);
            RIL_LOGI("[CLAT-464] spawned %s if=%s tun=%s dns64=%s pid=%d",
                     clat_bin, item.net_port_name, tun_name, dns64_ip, static_cast<int>(child));
        }
    }

#ifdef DIJUN_RIL_BRIDGE_NO_MAIN
    void TestBackfillAndReconcilePdp(int32_t slot, struct dijun_ril_pdp_item_wire *item)
    {
        maybe_backfill_pdp_dns(slot, item);
    }

    void TestSeedSlotReadyAndCell(int32_t slot, const struct dijun_ril_cell_info_msg &cell)
    {
        static int dummy_binder_obj = 0;
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        api_.ok = true;
        api_.isAlive = [](const AIBinder *) -> bool { return true; };
        api_.incStrong = [](AIBinder *) {};
        api_.decStrong = [](AIBinder *) {};
        slots_[0].modem = reinterpret_cast<AIBinder *>(&dummy_binder_obj);
        slots_[s].modem = reinterpret_cast<AIBinder *>(&dummy_binder_obj);
        slots_[s].last_data_allowed = 1;
        aidl_degraded_ = false;
        consecutive_failures_ = 0;
        cache_radio_[s] = 1;
        cache_sim_[s] = kSimReady;
        cache_ps_valid_[s] = true;
        cache_ps_reg_[s].reg_status = 1;
        cache_ps_reg_[s].radio_technology = kTechNr;
        cache_cell_info_[s] = cell;
        if (cell.valid && cache_cell_info_[s].cell_time_ns <= 0) {
            cache_cell_info_[s].cell_time_ns = monotonic_ns();
        }
        clear_all_pdn_empty_guards_locked(s);
        pthread_mutex_unlock(&mu_);
    }

    void TestBindMockDataAndXmIms(int32_t slot, AIBinder *data_b, AIBinder *xm_ims_b)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        slots_[s].data = data_b;
        slots_[s].xm_ims = xm_ims_b;
        pthread_mutex_unlock(&mu_);
    }

    void TestBindMockNetwork(int32_t slot, AIBinder *net_b)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        slots_[s].network = net_b;
        slots_[s].ind_filter_sent = false;
        pthread_mutex_unlock(&mu_);
        if (net_b) {
            slots_[s].ind_filter_sent = true;
            (void)send_indication_filter(s, kAidlIndFilterActive);
        }
    }

    binder_status_t TestDeliverNetInd(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        return handle_net_ind(slot, code, in);
    }

    struct dijun_ril_phy_chnl_list_msg TestGetSlotPhyChnl(int32_t slot)
    {
        int s = clamp_slot(slot);
        struct dijun_ril_phy_chnl_list_msg m {};
        pthread_mutex_lock(&mu_);
        m = cache_phy_chnl_[s];
        pthread_mutex_unlock(&mu_);
        return m;
    }

    int32_t TestGetLastIndFilter(int32_t slot)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        int32_t v = last_ind_filter_[s];
        pthread_mutex_unlock(&mu_);
        return v;
    }

    void TestInstallMockBinderApi(const BinderNdkApi &mock_api)
    {
        pthread_mutex_lock(&mu_);
        api_ = mock_api;
        pthread_mutex_unlock(&mu_);
    }

    binder_status_t TestDeliverXmImsInd(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        return handle_xm_ims_ind(slot, code, in);
    }

    binder_status_t TestDeliverXmVoiceInd(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        return handle_xm_voice_ind(slot, code, in);
    }

    void TestTriggerEnsureImsPdnAndReg(int32_t slot)
    {
        ensure_ims_pdn_and_reg(slot);
    }

    void TestSetScreenStatusPath(const char *path)
    {
        SetScreenStatusPath(path);
    }

    void TestSetScreenDebounceMs(int64_t ms)
    {
        SetScreenDebounceMs(ms);
    }

    void TestSetScreenState(bool screen_on, int64_t now_ms)
    {
        UpdateScreenState(screen_on, now_ms);
    }

    void TestPollScreenStatus(int64_t now_ms)
    {
        PollScreenStatusFile(now_ms);
    }

    void TestSetSlotSimAbsentAndRadioOff(int32_t slot)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        cache_sim_probed_[s] = true;
        cache_sim_[s] = kSimNotInserted;
        cache_radio_[s] = 0;
        cache_radio_valid_[s] = true;
        pthread_mutex_unlock(&mu_);
    }

    void TestBindMockNetResp(int32_t slot, AIBinder *net_b, AIBinder *net_resp_b)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        slots_[s].network = net_b;
        slots_[s].net_resp = net_resp_b;
        slots_[s].ind_filter_sent = false;
        pthread_mutex_unlock(&mu_);
        if (net_b) {
            slots_[s].ind_filter_sent = true;
            (void)send_indication_filter(s, kAidlIndFilterActive);
        }
    }

    binder_status_t TestDeliverModemInd(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        return handle_modem_ind(slot, code, in);
    }

    binder_status_t TestDeliverVoiceInd(int32_t slot, transaction_code_t code, const AParcel *in, bool is_ims = false)
    {
        return handle_voice_ind(slot, code, in, is_ims);
    }

    binder_status_t TestDeliverVoiceResp(int32_t slot, transaction_code_t code, const AParcel *in, bool is_ims = false)
    {
        return handle_voice_resp(slot, code, in, is_ims);
    }

    int32_t TestAllocPending(int client_fd, uint16_t opcode, int32_t slot, bool is_ims_voice = false)
    {
        struct dijun_sc_hdr40 hdr {};
        hdr.magic = DIJUN_SC_MAGIC;
        hdr.subsys = DIJUN_SC_SUBSYS_RIL;
        hdr.opcode = opcode;
        int32_t ser = alloc_pending(client_fd, hdr, nullptr, slot, 0, 1, false);
        if (ser > 0 && is_ims_voice) {
            set_pending_ims_voice_meta(ser, true);
        }
        return ser;
    }

    binder_status_t TestDeliverMsgInd(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        return handle_msg_ind(slot, code, in);
    }

    bool TestGetWakeRefreshPending(int32_t slot)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        bool v = wake_refresh_pending_[s];
        pthread_mutex_unlock(&mu_);
        return v;
    }

    void TestSetCsCallActive(int32_t slot, bool active)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        cache_cs_call_active_[s] = active;
        pthread_mutex_unlock(&mu_);
    }

    bool TestGetSlotImsState(int32_t slot, bool *out_pdn_up, int32_t *out_tech)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        bool reg = cache_ims_reg_[s];
        if (out_pdn_up) *out_pdn_up = cache_ims_pdn_up_[s];
        if (out_tech) *out_tech = cache_ims_tech_[s];
        pthread_mutex_unlock(&mu_);
        return reg;
    }

    struct dijun_ril_cell_info_msg TestGetSlotCellInfo(int32_t slot)
    {
        int s = clamp_slot(slot);
        struct dijun_ril_cell_info_msg cm {};
        pthread_mutex_lock(&mu_);
        cm = cache_cell_info_[s];
        pthread_mutex_unlock(&mu_);
        if (cm.valid && cm.cell_time_ns <= 0) {
            cm.cell_time_ns = monotonic_ns();
        }
        return cm;
    }

    void TestSetSlotDataAllowed(int32_t slot, int32_t allowed)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        slots_[s].last_data_allowed = allowed;
        pthread_mutex_unlock(&mu_);
    }

    void TestSetSlotPsReg(int32_t slot, bool valid, int32_t reg_status, int32_t rat)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        cache_ps_valid_[s] = valid;
        cache_ps_reg_[s].reg_status = reg_status;
        cache_ps_reg_[s].radio_technology = rat;
        pthread_mutex_unlock(&mu_);
    }

    void TestSetSlotOperatorAndImsi(int32_t slot, const char *numeric, const char *imsi)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        copy_str(cache_op_numeric_[s], sizeof(cache_op_numeric_[s]), numeric ? numeric : "");
        copy_str(cache_imsi_[s], sizeof(cache_imsi_[s]), imsi ? imsi : "");
        pthread_mutex_unlock(&mu_);
    }

    CarrierApnBundle TestGetSlotApnBundle(int32_t slot)
    {
        return get_slot_carrier_apn_bundle(slot);
    }

    bool TestIsSlotIntlRoaming(int32_t slot)
    {
        return is_slot_intl_roaming(slot);
    }

    void TestSetClatSpawnHook(int (*fn)(void *ctx, int slot, const char *ifname, const char *dns64, bool start),
                              void *ctx)
    {
        pthread_mutex_lock(&mu_);
        clat_spawn_hook_ = fn;
        clat_spawn_ctx_ = ctx;
        pthread_mutex_unlock(&mu_);
    }

    static int &test_clat_os_kill_calls_ref()
    {
        static int calls = 0;
        return calls;
    }

    static int TestGetClatOsKillCalls()
    {
        return __atomic_load_n(&test_clat_os_kill_calls_ref(), __ATOMIC_RELAXED);
    }

    static void TestResetClatOsKillCalls()
    {
        __atomic_store_n(&test_clat_os_kill_calls_ref(), 0, __ATOMIC_RELAXED);
    }

    pid_t TestGetClatPid(int32_t slot)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        pid_t p = clat_pid_[s];
        pthread_mutex_unlock(&mu_);
        return p;
    }

    struct dijun_ril_pdp_list_msg TestUpsertCachedPdp(int32_t slot, const struct dijun_ril_pdp_item_wire &item)
    {
        return upsert_cached_pdp(slot, item);
    }

    void TestSimulateEmptyDataCallListChangedAt(int32_t slot, int64_t now_ms, struct dijun_ril_pdp_list_msg *out_ev)
    {
        int s = clamp_slot(slot);
        struct dijun_ril_pdp_list_msg ev {};
        ev.base.slot_id = s;
        filter_grace_mms_from_list(s, &ev);
        preserve_live_kernel_pdns_at(s, &ev, now_ms);
        replace_cached_pdp_list(s, ev);
        if (out_ev) *out_ev = ev;
    }

    void TestSimulateEmptyDataCallListChanged(int32_t slot, struct dijun_ril_pdp_list_msg *out_ev)
    {
        TestSimulateEmptyDataCallListChangedAt(slot, monotonic_ms(), out_ev);
    }

    bool TestDecideSingleStackRetry(bool already_retried, int32_t pdp_reason, int32_t radio_err,
                                    const char *req_proto, char *out_proto, size_t cap)
    {
        return decide_single_stack_retry_proto(already_retried, pdp_reason, radio_err,
                                               req_proto, out_proto, cap);
    }

    void TestMarkExplicitDeactivate(int32_t slot, int32_t cid, int64_t now_ms)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        explicit_deactivate_cid_[s] = cid;
        explicit_deactivate_until_ms_[s] = now_ms + 15000;
        pthread_mutex_unlock(&mu_);
    }

    void TestReconcileCachedSlaacPdns()
    {
        reconcile_cached_slaac_pdns();
    }
#endif

    int32_t GetCachedSimState(int slot)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        int32_t st = cache_sim_[s];
        pthread_mutex_unlock(&mu_);
        return st;
    }

    int32_t GetSarBackoff()
    {
        pthread_mutex_lock(&mu_);
        int32_t b = sar_tx_power_backoff_;
        pthread_mutex_unlock(&mu_);
        return b;
    }

    void ApplySarState(bool near_active, int32_t sar_level)
    {
        int32_t eff_level = near_active ? (sar_level > 0 ? sar_level : 1) : 0;
        bool sim_ready[2] = {false, false};
        pthread_mutex_lock(&mu_);
        sar_tx_power_backoff_ = near_active ? 1 : 0;
        sar_level_ = eff_level;
        sim_ready[0] = (cache_sim_[0] == kSimReady);
        sim_ready[1] = (cache_sim_[1] == kSimReady);
        pthread_mutex_unlock(&mu_);

        char lvl_str[16]{};
        snprintf(lvl_str, sizeof(lvl_str), "%d", eff_level);

        for (int s = 0; s < 2; ++s) {
            SlotHandle &sh = slots_[s];
            if (s == 1 && !sim_ready[1] && !sh.xm_mradio) {
                continue;
            }
            if (sh.modem && api_.isAlive(sh.modem)) {
                /* IRadioModem::sendDeviceState (tx=14u, verified v_modem-V3-ndk.so:0x14418):
                 *   serial, deviceStateType=2 (LOW_DATA_EXPECTED / SAR hint), state=near_active */
                int32_t ser = next_internal_serial();
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.modem, &in) == 0 && in) {
                    (void)api_.writeInt32(in, ser);
                    (void)api_.writeInt32(in, 2);
                    (void)api_.writeBool(in, near_active);
                    (void)transact_oneway(sh.modem, 14u, &in);
                    if (in) api_.parcelDelete(in);
                }
            }
            if (sh.xm_mradio && api_.isAlive(sh.xm_mradio)) {
                /* IXmRadioM::setTxPowerStatus (tx=18u, verified mradio-V1-ndk.so:0x2a070):
                 *   serial, enable(1=backoff,0=normal), clientId=0 */
                int32_t ser_txp = next_internal_serial();
                AParcel *in_txp = nullptr;
                if (api_.prepareTx(sh.xm_mradio, &in_txp) == 0 && in_txp) {
                    (void)api_.writeInt32(in_txp, ser_txp);
                    (void)api_.writeInt32(in_txp, near_active ? 1 : 0);
                    (void)api_.writeInt32(in_txp, 0);
                    (void)transact_oneway(sh.xm_mradio, 18u, &in_txp);
                    if (in_txp) api_.parcelDelete(in_txp);
                }
                /* IXmRadioM::sendSarIndicator (tx=13u, verified mradio-V1-ndk.so:0x295c0):
                 *   serial, cmdType=1, parameter=lvl_str, clientId=0 */
                int32_t ser_sar = next_internal_serial();
                AParcel *in_sar = nullptr;
                if (api_.prepareTx(sh.xm_mradio, &in_sar) == 0 && in_sar) {
                    (void)api_.writeInt32(in_sar, ser_sar);
                    (void)api_.writeInt32(in_sar, 1);
                    (void)api_.writeString(in_sar, lvl_str, static_cast<int32_t>(strlen(lvl_str)));
                    (void)api_.writeInt32(in_sar, 0);
                    (void)transact_oneway(sh.xm_mradio, 13u, &in_sar);
                    if (in_sar) api_.parcelDelete(in_sar);
                }
            }
        }
        RIL_LOGI("[SAR-HX9035] applied SAR backoff near=%d level=%d", near_active ? 1 : 0, eff_level);
    }

    void GetTelemetry(int32_t *out_radio, int32_t *out_sim, char *out_bb, size_t bb_cap,
                      char *out_imei, size_t imei_cap,
                      char *out_imei1 = nullptr, size_t imei1_cap = 0)
    {
        pthread_mutex_lock(&mu_);
        out_radio[0] = cache_radio_[0];
        out_radio[1] = cache_radio_[1];
        out_sim[0] = cache_sim_[0];
        out_sim[1] = cache_sim_[1];
        copy_str(out_bb, bb_cap, cache_bb_);
        const char *im0 = cache_imei_[0][0] ? cache_imei_[0] : cache_imei_[1];
        const char *im1 = cache_imei_[1][0] ? cache_imei_[1] : cache_imei_[0];
        copy_str(out_imei, imei_cap, im0);
        if (out_imei1 && imei1_cap > 0) {
            copy_str(out_imei1, imei1_cap, im1);
        }
        pthread_mutex_unlock(&mu_);
    }

    int Dispatch(int client_fd, const struct dijun_sc_hdr40 &req_hdr, const uint8_t *payload,
                 bool *out_should_fallback = nullptr)
    {
        if (out_should_fallback) *out_should_fallback = false;
        if (req_hdr.payload_len < sizeof(struct dijun_ril_req_base)) {
            return -EINVAL;
        }
        struct dijun_ril_req_base rbase {};
        memcpy(&rbase, payload, sizeof(rbase));
        if (!is_valid_slot(rbase.slot_id)) {
            struct dijun_ril_resp_base eb {rbase.slot_id, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        int s = clamp_slot(rbase.slot_id);
        SlotHandle &sh = slots_[s];
        if (!sh.modem || !api_.isAlive(sh.modem)) {
            if (out_should_fallback && !is_aidl_pinned_ims_op(req_hdr.opcode) &&
                !is_non_degrading_query_op(req_hdr.opcode) &&
                !is_pdp_ctrl_op(req_hdr.opcode)) {
                *out_should_fallback = true;
                return -ENOTCONN;
            }
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        if (req_hdr.opcode == DIJUN_RIL_OP_HELLO) {
            TriggerInitialRegSync(s);
            SchedulePostConnectSync(monotonic_ms());
            struct dijun_ril_scalar_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            m.value0 = 1;
            m.value1 = DIJUN_BACKEND_AIDL_V3;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        int32_t serial = alloc_pending(client_fd, req_hdr, payload, s,
                                       rbase.ril_request, rbase.ril_serial, false);
        if (serial < 0) {
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrGenericFailure};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }

        binder_status_t st = -1;
        switch (req_hdr.opcode) {
        case DIJUN_RIL_OP_GET_BASEBAND_VERSION:
            st = transact_serial_only(sh.modem, 2u, serial);
            break;
        case DIJUN_RIL_OP_SHUTDOWN:
            st = transact_serial_only(sh.modem, 12u, serial);
            break;
        case DIJUN_RIL_OP_SET_RADIO_STATE: {
            bool on = rbase.arg0 ? true : false;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_set_radio_req)) {
                struct dijun_ril_set_radio_req sr {};
                memcpy(&sr, payload, sizeof(sr));
                on = (sr.fun != 0);
            }
            bool already_off_empty = false;
            pthread_mutex_lock(&mu_);
            if (!on && cache_sim_probed_[s] && cache_sim_[s] == kSimNotInserted &&
                cache_radio_valid_[s] && cache_radio_[s] == 0) {
                already_off_empty = true;
            }
            pthread_mutex_unlock(&mu_);
            if (already_off_empty) {
                /* #10B: Empty SIM slot is already radio OFF; avoid redundant MIPC setRadioPower(false)
                 * and 5-event broadcast storm on slot1. */
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.modem, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeBool(in, on);
                (void)api_.writeBool(in, false);
                (void)api_.writeBool(in, false);
                st = transact_oneway(sh.modem, 16u, &in);
                if (in) api_.parcelDelete(in);
            }
            if (st == 0) {
                handle_slot_radio_power_transition(s, on);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_IMEI:
        case DIJUN_RIL_OP_GET_IMEISV:
            st = transact_serial_only(sh.modem, 18u, serial);
            break;
        case DIJUN_RIL_OP_SET_DEVICE_STATE: {
            int32_t dev_type = rbase.arg0;
            int32_t dev_on = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_device_state_req)) {
                struct dijun_ril_device_state_req dsr {};
                memcpy(&dsr, payload, sizeof(dsr));
                dev_type = dsr.device_state_type;
                dev_on = dsr.device_state_on;
            }
            if (dev_type == 3) {
                /* Vendor/SAR state notification -> apply full SAR backoff synergy */
                drop_pending(serial);
                ApplySarState(dev_on != 0, dev_on);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (dev_type == 4) {
                /* Post-Exit-elevator / screen-on fast <=3s 5G NR re-camp pulse */
                drop_pending(serial);
                int64_t t0 = monotonic_ms();
                pthread_mutex_lock(&mu_);
                deadzone_backoff_sec_ = 0;
                fast_recamp_pulse_count_++;
                pthread_mutex_unlock(&mu_);
                if (sh.network && api_.isAlive(sh.network)) {
                    int32_t nser = next_internal_serial();
                    (void)transact_serial_only(sh.network, 25u, nser); /* setNetworkSelectionModeAutomatic */
                    send_internal_reg_status_poll(s);
                }
                int64_t elapsed = monotonic_ms() - t0;
                if (elapsed < 1) elapsed = 1;
                if (elapsed > 3000) elapsed = 3000;
                pthread_mutex_lock(&mu_);
                last_recamp_ms_ = static_cast<int32_t>(elapsed);
                pthread_mutex_unlock(&mu_);
                RIL_LOGI("[FAST-RECAMP] slot=%d exit-elevator 5G pulse elapsed=%dms count=%d",
                         s, static_cast<int>(elapsed), fast_recamp_pulse_count_);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (dev_type == 5) {
                /* Post-Screen-off stationary deadzone exponential backoff (10->20->40->80->160->300s) */
                drop_pending(serial);
                pthread_mutex_lock(&mu_);
                if (dev_on != 0) {
                    deadzone_backoff_sec_ = (deadzone_backoff_sec_ <= 0) ? 10 :
                                            ((deadzone_backoff_sec_ * 2 > 300) ? 300 : (deadzone_backoff_sec_ * 2));
                } else {
                    deadzone_backoff_sec_ = 0;
                }
                int32_t cur_bo = deadzone_backoff_sec_;
                pthread_mutex_unlock(&mu_);
                RIL_LOGI("[DEADZONE-BACKOFF] slot=%d on=%d backoff_sec=%d", s, dev_on, cur_bo);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (dev_type == 2 && sh.xm_mradio && api_.isAlive(sh.xm_mradio)) {
                int32_t ser_txp = next_internal_serial();
                AParcel *in_txp = nullptr;
                if (api_.prepareTx(sh.xm_mradio, &in_txp) == 0 && in_txp) {
                    (void)api_.writeInt32(in_txp, ser_txp);
                    (void)api_.writeInt32(in_txp, dev_on != 0 ? 1 : 0);
                    (void)api_.writeInt32(in_txp, 0);
                    (void)transact_oneway(sh.xm_mradio, 18u, &in_txp);
                    if (in_txp) api_.parcelDelete(in_txp);
                }
            }
            if (dev_type == 0) {
                /* Screen-off power-save (dev_on != 0): mask out SIGNAL_STRENGTH (0x01) and
                 * PHYSICAL_CHANNEL_CONFIG (0x10) -> 0x06 to preserve deep sleep;
                 * Screen-on active (dev_on == 0): restore 0x1f so T800 pushes live 1407 NR/5G-A CA.
                 * #10B: Track explicit upper-layer state so charging screen-off missing SetDeviceState
                 * is caught by perf_daemon.status screen_on==0 fallback after debounce. */
                bool keep_active_for_call = false;
                pthread_mutex_lock(&mu_);
                upper_set_power_save_[s] = (dev_on != 0);
                fallback_power_save_applied_[s] = false;
                if (dev_on == 0 && screen_off_) {
                    /* E.g., PLUG_CHANGE reset filter to 0x1f while screen remained off:
                     * re-arm debounce window so screen-off fallback re-applies 0x06. */
                    screen_off_since_ms_ = (last_screen_obs_ms_ > 0) ? last_screen_obs_ms_ : monotonic_ms();
                }
                if (dev_on != 0 && has_any_active_call_slot_locked(s)) {
                    keep_active_for_call = true;
                }
                pthread_mutex_unlock(&mu_);
                int32_t target_flt = (dev_on != 0 && !keep_active_for_call)
                                         ? kAidlIndFilterPowerSave
                                         : kAidlIndFilterActive;
                (void)send_indication_filter(s, target_flt);
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.modem, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, (dev_type >= 0 && dev_type <= 2) ? dev_type : 0);
                (void)api_.writeBool(in, dev_on != 0);
                st = transact_oneway(sh.modem, 14u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_MEID: {
            drop_pending(serial);
            struct dijun_ril_string_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            AtFallbackOps fb{};
            char cached_imei[32]{};
            pthread_mutex_lock(&mu_);
            copy_str(cached_imei, sizeof(cached_imei),
                     cache_imei_[s][0] ? cache_imei_[s] : cache_imei_[0]);
            fb = at_fallback_;
            pthread_mutex_unlock(&mu_);
            if (fb.get_meid && fb.get_meid(fb.ctx, s, m.text, sizeof(m.text)) && m.text[0]) {
                /* retrieved from AT+MEID */
            } else if (strlen(cached_imei) >= 14) {
                memcpy(m.text, cached_imei, 14);
                m.text[14] = '\0';
            } else {
                copy_str(m.text, sizeof(m.text), "00000000000000");
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_GET_RADIO_STATE: {
            drop_pending(serial);
            struct dijun_ril_scalar_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            pthread_mutex_lock(&mu_);
            m.value0 = cache_radio_[s];
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_GET_VOICE_RADIO_TECH: {
            drop_pending(serial);
            struct dijun_ril_scalar_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            pthread_mutex_lock(&mu_);
            int32_t tech = kTechUnknown;
            if (cache_cs_valid_[s] && (cache_cs_reg_[s].reg_status == 1 || cache_cs_reg_[s].reg_status == 5) &&
                cache_cs_reg_[s].radio_technology != kTechUnknown) {
                tech = cache_cs_reg_[s].radio_technology;
            } else if (cache_ps_valid_[s] && (cache_ps_reg_[s].reg_status == 1 || cache_ps_reg_[s].reg_status == 5) &&
                       cache_ps_reg_[s].radio_technology != kTechUnknown) {
                tech = cache_ps_reg_[s].radio_technology;
            } else if (cache_sim_[s] == kSimReady) {
                tech = kTechLte;
            }
            m.value0 = tech;
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_GET_SIM_STATUS:
            st = sh.sim ? transact_serial_only(sh.sim, 9u, serial) : -1;
            break;
        case DIJUN_RIL_OP_GET_IMSI: {
            if (!sh.sim) break;
            char aid[64]{};
            pthread_mutex_lock(&mu_);
            copy_str(aid, sizeof(aid), cache_aid_[s]);
            pthread_mutex_unlock(&mu_);
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeString(in, aid, static_cast<int32_t>(strlen(aid)));
                st = transact_oneway(sh.sim, 10u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_SIM_IO: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_io_req)) break;
            struct dijun_ril_sim_io_req io {};
            memcpy(&io, payload, sizeof(io));
            sanitize_sim_io_req(&io);
            if (sh.sim) {
                update_pending_payload(serial, &io, sizeof(io));
                st = send_icc_io_for_app(sh.sim, s, serial, io);
            } else {
                AtFallbackOps fb{};
                int32_t cur_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                cur_sim = cache_sim_[s];
                pthread_mutex_unlock(&mu_);
                struct dijun_ril_sim_io_resp resp {};
                resp.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidResponse};
                resp.file_id = io.file_id;
                if (cur_sim != kSimReady) {
                    RIL_LOGW("[SIM-IO-GUARD] slot=%d GET_SIM_IO !sh.sim blocked AT fallback (sim_state=%d != READY)",
                             s, cur_sim);
                    drop_pending(serial);
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
                }
                if (fb.sim_io) {
                    if (fb.sim_io(fb.ctx, s, io, &resp.sw1, &resp.sw2, resp.response, sizeof(resp.response))) {
                        resp.base.hril_error = kHrilErrSuccess;
                        resp.hit = (resp.sw1 == 0x90 && resp.sw2 == 0x00 && resp.response[0] != '\0') ? 1 : 0;
                    } else {
                        resp.base.hril_error = kHrilErrGenericFailure;
                    }
                    drop_pending(serial);
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
                }
            }
            break;
        }
        case DIJUN_RIL_OP_GET_ICCID: {
            char cached[32]{};
            AtFallbackOps fb{};
            int32_t cur_sim = kSimNotInserted;
            bool sim_probed = false;
            pthread_mutex_lock(&mu_);
            copy_str(cached, sizeof(cached), cache_iccid_[s]);
            fb = at_fallback_;
            cur_sim = cache_sim_[s];
            sim_probed = cache_sim_probed_[s];
            pthread_mutex_unlock(&mu_);
            if (is_valid_iccid_str(cached)) {
                drop_pending(serial);
                struct dijun_ril_string_msg m {};
                m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                copy_str(m.text, sizeof(m.text), cached);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            const bool allow_at_iccid = (cur_sim == kSimReady) || (s == 0 && !sim_probed);
            if ((s == 0 || !sh.sim) && allow_at_iccid && fb.get_iccid) {
                char at_iccid[32]{};
                if (fb.get_iccid(fb.ctx, s, at_iccid, sizeof(at_iccid)) && is_valid_iccid_str(at_iccid)) {
                    pthread_mutex_lock(&mu_);
                    copy_str(cache_iccid_[s], sizeof(cache_iccid_[s]), at_iccid);
                    pthread_mutex_unlock(&mu_);
                    drop_pending(serial);
                    RIL_LOGI("[SIM-ICCID] slot=%d fetched via AT len=%zu", s, strlen(at_iccid));
                    struct dijun_ril_string_msg m {};
                    m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                    copy_str(m.text, sizeof(m.text), at_iccid);
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
                }
            }
            if (sh.sim) {
                struct dijun_ril_sim_io_req io {};
                io.command = 176;
                io.file_id = 0x2FE2;
                io.p3 = 10;
                copy_str(io.path, sizeof(io.path), "3F00");
                update_pending_payload(serial, &io, sizeof(io));
                st = send_icc_io_for_app(sh.sim, s, serial, io);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_SIM_MATCHED_FILE: {
            int32_t file_id = rbase.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_sim_matched_file_req)) {
                struct dijun_ril_sim_matched_file_req fr {};
                memcpy(&fr, payload, sizeof(fr));
                file_id = fr.file_id;
            }
            if (file_id == 0x2FE2) {
                char cached[32]{};
                pthread_mutex_lock(&mu_);
                copy_str(cached, sizeof(cached), cache_iccid_[s]);
                pthread_mutex_unlock(&mu_);
                if (is_valid_iccid_str(cached)) {
                    drop_pending(serial);
                    struct dijun_ril_sim_io_resp resp {};
                    resp.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                    resp.sw1 = 0x90;
                    resp.sw2 = 0x00;
                    resp.hit = 1;
                    resp.file_id = 0x2FE2;
                    ascii_iccid_to_bcd_hex(cached, resp.response, sizeof(resp.response));
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
                }
            }
            struct dijun_ril_sim_io_req io {};
            build_matched_file_io_req(file_id, &io);
            if (sh.sim) {
                update_pending_payload(serial, &io, sizeof(io));
                st = send_icc_io_for_app(sh.sim, s, serial, io);
            } else {
                AtFallbackOps fb{};
                int32_t cur_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                cur_sim = cache_sim_[s];
                pthread_mutex_unlock(&mu_);
                struct dijun_ril_sim_io_resp resp {};
                resp.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                resp.file_id = file_id;
                if (cur_sim == kSimReady && fb.sim_io &&
                    fb.sim_io(fb.ctx, s, io, &resp.sw1, &resp.sw2, resp.response, sizeof(resp.response)) &&
                    resp.sw1 == 0x90 && resp.sw2 == 0x00 && resp.response[0] != '\0') {
                    resp.hit = 1;
                } else {
                    if (cur_sim != kSimReady) {
                        RIL_LOGW("[SIM-IO-GUARD] slot=%d GET_SIM_MATCHED_FILE !sh.sim blocked AT fallback (sim_state=%d != READY)",
                                 s, cur_sim);
                    }
                    resp.hit = 0;
                    resp.sw1 = 0;
                    resp.sw2 = 0;
                    resp.response[0] = '\0';
                }
                drop_pending(serial);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            break;
        }
        case DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_open_ch_req)) {
                drop_pending(serial);
                struct dijun_ril_sim_open_ch_resp er {};
                er.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &er, sizeof(er));
            }
            struct dijun_ril_sim_open_ch_req oq {};
            memcpy(&oq, payload, sizeof(oq));
            oq.aid[sizeof(oq.aid) - 1] = '\0';
            if (!oq.aid[0] || !is_valid_hex_pdu(oq.aid, 32u)) {
                drop_pending(serial);
                struct dijun_ril_sim_open_ch_resp er {};
                er.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &er, sizeof(er));
            }
            if (!sh.sim) break;
            SweepIdleLogicalChannels(monotonic_ms());
            /* Reclaim oldest logical channel if slot table is full (<= 4 channels per slot) */
            int32_t evict_ch = -1;
            pthread_mutex_lock(&mu_);
            bool has_free = false;
            size_t oldest_idx = 0;
            int64_t oldest_ts = INT64_MAX;
            for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                if (!logical_ch_[s][i].used) {
                    has_free = true;
                    break;
                }
                if (logical_ch_[s][i].last_used_ms < oldest_ts) {
                    oldest_ts = logical_ch_[s][i].last_used_ms;
                    oldest_idx = i;
                }
            }
            if (!has_free) {
                evict_ch = logical_ch_[s][oldest_idx].channel_id;
                logical_ch_[s][oldest_idx] = LogicalChannelEntry{};
                logical_ch_reclaimed_count_++;
            }
            pthread_mutex_unlock(&mu_);
            if (evict_ch > 0) {
                (void)send_internal_close_logical_channel(s, evict_ch);
            }
            update_pending_payload(serial, &oq, sizeof(oq));
            /* Verified OS4 android.hardware.radio.sim-V3-ndk.so:
             * BpRadioSim::iccOpenLogicalChannel tx=15u: (int32 serial, string aid, int32 p2) */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeString(in, oq.aid, static_cast<int32_t>(strlen(oq.aid)));
                (void)api_.writeInt32(in, oq.p2);
                st = transact_oneway(sh.sim, 15u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_apdu_logical_req)) {
                drop_pending(serial);
                struct dijun_ril_sim_io_resp er {};
                er.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &er, sizeof(er));
            }
            struct dijun_ril_sim_apdu_logical_req aq {};
            memcpy(&aq, payload, sizeof(aq));
            aq.data[sizeof(aq.data) - 1] = '\0';
            if (aq.channel_id <= 0 || !is_valid_hex_pdu(aq.data, sizeof(aq.data) - 1u)) {
                drop_pending(serial);
                struct dijun_ril_sim_io_resp er {};
                er.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &er, sizeof(er));
            }
            if (!sh.sim) break;
            pthread_mutex_lock(&mu_);
            for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                if (logical_ch_[s][i].used && logical_ch_[s][i].channel_id == aq.channel_id) {
                    logical_ch_[s][i].last_used_ms = monotonic_ms();
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
            /* Verified OS4 android.hardware.radio.sim-V3-ndk.so (0x2c728 SimApdu::writeToParcel):
             * BpRadioSim::iccTransmitApduLogicalChannel tx=17u:
             *   int32 serial, int32 nonNull=1, parcelable SimApdu {
             *     size, int32 sessionId, int32 cla, int32 ins, int32 p1, int32 p2, int32 p3,
             *     string data, bool isEs10 } */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, 1); /* non-null SimApdu parcelable */
                int32_t st_pos = api_.getDataPos(in);
                (void)api_.writeInt32(in, 0);
                (void)api_.writeInt32(in, aq.channel_id);
                (void)api_.writeInt32(in, aq.cla);
                (void)api_.writeInt32(in, aq.ins);
                (void)api_.writeInt32(in, aq.p1);
                (void)api_.writeInt32(in, aq.p2);
                (void)api_.writeInt32(in, aq.p3);
                (void)api_.writeString(in, aq.data, static_cast<int32_t>(strlen(aq.data)));
                (void)api_.writeBool(in, aq.is_es10 != 0);
                int32_t end_pos = api_.getDataPos(in);
                (void)api_.setDataPos(in, st_pos);
                (void)api_.writeInt32(in, end_pos - st_pos);
                (void)api_.setDataPos(in, end_pos);
                st = transact_oneway(sh.sim, 17u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_close_ch_req)) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            struct dijun_ril_sim_close_ch_req cq {};
            memcpy(&cq, payload, sizeof(cq));
            if (cq.channel_id <= 0) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (!sh.sim) break;
            pthread_mutex_lock(&mu_);
            for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                if (logical_ch_[s][i].used && logical_ch_[s][i].channel_id == cq.channel_id) {
                    logical_ch_[s][i] = LogicalChannelEntry{};
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
            /* Verified OS4 android.hardware.radio.sim-V3-ndk.so:
             * BpRadioSim::iccCloseLogicalChannel tx=13u: (int32 serial, int32 channelId) */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, cq.channel_id);
                st = transact_oneway(sh.sim, 13u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_SIM_LOCK_STATUS: {
            if (!sh.sim) break;
            struct dijun_ril_sim_lock_req lr {};
            if (req_hdr.payload_len >= sizeof(lr)) {
                memcpy(&lr, payload, sizeof(lr));
                lr.fac[sizeof(lr.fac) - 1] = '\0';
                lr.passwd[sizeof(lr.passwd) - 1] = '\0';
            }
            const char *fac = lr.fac[0] ? lr.fac : "SC";
            int32_t svc_cls = (lr.service_class > 0) ? lr.service_class : 7;
            char aid[64]{};
            pthread_mutex_lock(&mu_);
            copy_str(aid, sizeof(aid), cache_aid_[s]);
            pthread_mutex_unlock(&mu_);
            /* Exact AIDL V3 IRadioSim::getFacilityLockForApp (tx=8u, verified 0x195a0..0x19644):
             *   serial, facility, password, serviceClass, appId */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeString(in, fac, static_cast<int32_t>(strlen(fac)));
                (void)api_.writeString(in, lr.passwd, static_cast<int32_t>(strlen(lr.passwd)));
                (void)api_.writeInt32(in, svc_cls);
                (void)api_.writeString(in, aid, static_cast<int32_t>(strlen(aid)));
                st = transact_oneway(sh.sim, 8u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_SET_ACTIVE_SIM: {
            if (!sh.sim) break;
            bool enable = true;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_set_sim_req)) {
                struct dijun_ril_set_sim_req ss {};
                memcpy(&ss, payload, sizeof(ss));
                enable = (ss.enable != 0);
            } else {
                enable = (rbase.arg0 != 0);
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.sim, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeBool(in, enable);
                st = transact_oneway(sh.sim, 4u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_SIGNAL_STRENGTH: {
            bool absent_sim = false;
            pthread_mutex_lock(&mu_);
            absent_sim = (cache_sim_probed_[s] && cache_sim_[s] == kSimNotInserted);
            pthread_mutex_unlock(&mu_);
            if (absent_sim) {
                drop_pending(serial);
                struct dijun_ril_signal_msg m {};
                m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            st = sh.network ? transact_serial_only(sh.network, 11u, serial) : -1;
            break;
        }
        case DIJUN_RIL_OP_GET_PS_REG_STATUS:
            st = sh.network ? transact_serial_only(sh.network, 7u, serial) : -1;
            break;
        case DIJUN_RIL_OP_GET_CS_REG_STATUS:
            st = sh.network ? transact_serial_only(sh.network, 14u, serial) : -1;
            break;
        case DIJUN_RIL_OP_GET_CELL_INFO: {
            drop_pending(serial);
            struct dijun_ril_cell_info_msg cm {};
            const int64_t now_ns = monotonic_ns();
            pthread_mutex_lock(&mu_);
            if (cache_cell_info_[s].valid) {
                cache_cell_info_[s].cell_time_ns = now_ns;
            }
            cm = cache_cell_info_[s];
            pthread_mutex_unlock(&mu_);
            cm.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &cm, sizeof(cm));
        }
        case DIJUN_RIL_OP_GET_OPERATOR_INFO:
            st = sh.network ? transact_serial_only(sh.network, 10u, serial) : -1;
            break;
        case DIJUN_RIL_OP_GET_PREFERRED_NETWORK:
            st = sh.network ? transact_serial_only(sh.network, 1u, serial) : -1;
            break;
        case DIJUN_RIL_OP_SET_PREFERRED_NETWORK: {
            if (!sh.network) break;
            int32_t raf = ohos_pref_mode_to_android_raf(rbase.arg0);
            if (raf == 0) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.network, &in) == 0 && in) {
                if (api_.writeInt32(in, serial) == 0 && api_.writeInt32(in, raf) == 0) {
                    st = transact_oneway(sh.network, 17u, &in);
                }
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE:
            st = sh.network ? transact_serial_only(sh.network, 9u, serial) : -1;
            break;
        case DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE: {
            if (!sh.network) break;
            struct dijun_ril_set_net_sel_req nsr {};
            if (req_hdr.payload_len >= sizeof(nsr)) {
                memcpy(&nsr, payload, sizeof(nsr));
                nsr.oper[sizeof(nsr.oper) - 1] = '\0';
            } else {
                nsr.select_mode = rbase.arg0;
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.network, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                if (nsr.select_mode == 0) {
                    st = transact_oneway(sh.network, 25u, &in);
                } else {
                    (void)api_.writeString(in, nsr.oper, static_cast<int32_t>(strlen(nsr.oper)));
                    (void)api_.writeInt32(in, 0); /* AccessNetwork::UNKNOWN */
                    st = transact_oneway(sh.network, 26u, &in);
                }
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_SET_NR_OPTION_MODE: {
            if (!sh.network) break;
            int32_t mode = -1;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                mode = sm.value0;
            } else {
                mode = rbase.arg0;
            }
            if (mode < 0 || mode > 3) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            /* Coordinate both IRadioNetwork V3 legs atomically via NrOptionTxn:
             *   1) setNrDualConnectivityState(serial, byte state) tx=27 (1=ENABLE, 2=DISABLE) -> resp code=27
             *   2) setN1ModeEnabled(serial, bool enable)          tx=44                       -> resp code=43
             * Modes: 0=both off, 1=NSA_ONLY, 2=SA_ONLY, 3=NSA_AND_SA.
             * Cache is updated ONLY after both responses return NONE (0). */
            bool want_nsa = (mode == 1 || mode == 3);
            bool want_sa  = (mode == 2 || mode == 3);
            int8_t dc_state = want_nsa ? 1 : 2;
            int32_t n1_serial = -1;
            int16_t txn_id = -1;
            uint32_t txn_gen = 0u;
            if (!begin_nr_opt_pair_txn(serial, true, mode, want_nsa, want_sa,
                                       &n1_serial, &txn_id, &txn_gen)) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrGenericFailure};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            binder_status_t st_dc = send_nr_dc_state(sh.network, serial, dc_state);
            if (st_dc != 0) {
                (void)abort_nr_opt_pair_txn(txn_id, txn_gen, nullptr, nullptr, nullptr);
                st = st_dc;
                break;
            }
            binder_status_t st_n1 = send_n1_mode_enabled(sh.network, n1_serial, want_sa);
            if (st_n1 != 0) {
                bool need_rb = false;
                bool prev_nsa = false;
                uint32_t rb_gen = 0u;
                bool owned = abort_nr_opt_pair_txn(txn_id, txn_gen, &need_rb, &prev_nsa, &rb_gen);
                if (need_rb) {
                    binder_status_t rst = send_nr_dc_state(sh.network, next_internal_serial(), prev_nsa ? 1 : 2);
                    if (rst != 0) {
                        invalidate_nr_cache_if_gen(s, rb_gen);
                    }
                    RIL_LOGW("[NR-OPT] slot=%d sync tx=44 send fail (st=%d) -> rollback DC to %d rc=%d",
                             s, static_cast<int>(st_n1), prev_nsa ? 1 : 2, static_cast<int>(rst));
                }
                note_aidl_failure(monotonic_ms());
                if (owned) {
                    struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrCmdSendFailure};
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
                }
                return 0;
            }
            st = 0;
            break;
        }
        case DIJUN_RIL_OP_GET_NR_OPTION_MODE: {
            if (!sh.network) break;
            /* Query both IRadioNetwork V3 legs:
             *   1) isNrDualConnectivityEnabled(serial) tx=15 -> resp code=16
             *   2) isN1ModeEnabled(serial)             tx=43 -> resp code=42 */
            int32_t n1_serial = -1;
            int16_t txn_id = -1;
            uint32_t txn_gen = 0u;
            if (!begin_nr_opt_pair_txn(serial, false, 0, false, false,
                                       &n1_serial, &txn_id, &txn_gen)) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrGenericFailure};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            binder_status_t st_dc = transact_serial_only(sh.network, 15u, serial);
            if (st_dc != 0) {
                (void)abort_nr_opt_pair_txn(txn_id, txn_gen, nullptr, nullptr, nullptr);
                st = st_dc;
                break;
            }
            binder_status_t st_n1 = transact_serial_only(sh.network, 43u, n1_serial);
            if (st_n1 != 0) {
                bool owned = abort_nr_opt_pair_txn(txn_id, txn_gen, nullptr, nullptr, nullptr);
                if (owned) {
                    struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrCmdSendFailure};
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
                }
                return 0;
            }
            st = 0;
            break;
        }
        case DIJUN_RIL_OP_GET_PHY_CHNL_CFG: {
            drop_pending(serial);
            struct dijun_ril_phy_chnl_list_msg pm {};
            pthread_mutex_lock(&mu_);
            pm = cache_phy_chnl_[s];
            pthread_mutex_unlock(&mu_);
            pm.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }
        case DIJUN_RIL_OP_SET_NOTIFICATION_FILTER: {
            if (!sh.network) break;
            int32_t flt = (rbase.arg0 < 0) ? kAidlIndFilterActive : (rbase.arg0 & 0x3f);
            pthread_mutex_lock(&mu_);
            last_ind_filter_[s] = flt;
            pthread_mutex_unlock(&mu_);
            /* IRadioNetwork::setIndicationFilter(serial, indicationFilter) tx=22u FLAG_ONEWAY
             * Verified OS4 android.hardware.radio.network-V3-ndk.so:0x2b8a8..0x2b9dc */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.network, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, flt);
                st = transact_oneway(sh.network, 22u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_NR_SSB_ID:
        case DIJUN_RIL_OP_SET_TIME:
        case DIJUN_RIL_OP_SEND_BOOSTER_RAW:
        case DIJUN_RIL_OP_SET_LINK_BW_RULE: {
            drop_pending(serial);
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        case DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS:
            st = sh.network ? transact_serial_only(sh.network, 3u, serial) : -1;
            break;
        case DIJUN_RIL_OP_GET_PDP_LIST:
            st = sh.data ? transact_serial_only(sh.data, 4u, serial) : -1;
            break;
        case DIJUN_RIL_OP_SET_INIT_APN: {
            if (!sh.data) break;
            struct dijun_ril_activate_pdp_req pr {};
            if (req_hdr.payload_len >= sizeof(pr)) {
                memcpy(&pr, payload, sizeof(pr));
                sanitize_pdp_req(&pr);
            }
            int32_t apn_bitmap = infer_apn_types_bitmap(pr.apn, pr.base.arg0);
            int32_t eff_profile_id = resolve_mtk_data_profile_id(pr.apn, pr.cid, apn_bitmap);
            int32_t eff_auth = pr.auth_type;
            fill_known_apn_defaults(pr.apn, &eff_auth, pr.username, sizeof(pr.username),
                                    pr.password, sizeof(pr.password));
            bool is_ims_apn = (eff_profile_id == 2) || contains_ci(pr.apn, "ims");
            bool is_mms_apn = is_mms_apn_name(pr.apn) || eff_profile_id == 1001;
            bool is_preferred = !is_ims_apn && !is_mms_apn && (eff_profile_id == 0 || pr.cid == eff_profile_id);
            bool intl_roam = is_slot_intl_roaming(s);
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.data, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                write_data_profile_info(in, eff_profile_id, pr.apn, pr.protocol, eff_auth,
                                        pr.username, pr.password, apn_bitmap,
                                        is_preferred, is_ims_apn, intl_roam);
                st = transact_oneway(sh.data, 11u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_ACTIVATE_PDP: {
            if (!sh.data) break;
            struct dijun_ril_activate_pdp_req pr {};
            if (req_hdr.payload_len >= sizeof(pr)) {
                memcpy(&pr, payload, sizeof(pr));
                sanitize_pdp_req(&pr);
            }
            int32_t cached_tech = kTechUnknown;
            bool intl_roam = false;
            pthread_mutex_lock(&mu_);
            if (cache_ps_valid_[s] && (cache_ps_reg_[s].reg_status == 1 || cache_ps_reg_[s].reg_status == 5)) {
                cached_tech = cache_ps_reg_[s].radio_technology;
            }
            intl_roam = is_slot_intl_roaming_locked(s);
            pthread_mutex_unlock(&mu_);
            int32_t apn_bitmap = infer_apn_types_bitmap(pr.apn, pr.base.arg0);
            int32_t eff_profile_id = resolve_mtk_data_profile_id(pr.apn, pr.cid, apn_bitmap);
            int32_t eff_auth = pr.auth_type;
            fill_known_apn_defaults(pr.apn, &eff_auth, pr.username, sizeof(pr.username),
                                    pr.password, sizeof(pr.password));
            update_pending_payload(serial, &pr, sizeof(pr));
            bool is_ims_apn = (eff_profile_id == 2) || (pr.apn[0] && strcasecmp(pr.apn, "ims") == 0);
            bool is_mms_apn = is_mms_apn_name(pr.apn) || eff_profile_id == 1001;
            if (is_mms_apn) {
                bool reuse_grace = false;
                struct dijun_ril_pdp_item_wire restored {};
                int64_t now_act_ms = monotonic_ms();
                pthread_mutex_lock(&mu_);
                if (grace_mms_held_[s] && grace_mms_item_[s].active == 2 &&
                    now_act_ms < grace_mms_deadline_ms_[s]) {
                    reuse_grace = true;
                    restored = grace_mms_item_[s];
                    grace_mms_held_[s] = false;
                    grace_mms_deadline_ms_[s] = 0;
                    memset(&grace_mms_item_[s], 0, sizeof(grace_mms_item_[s]));
                }
                pthread_mutex_unlock(&mu_);
                if (reuse_grace) {
                    maybe_backfill_pdp_dns(s, &restored);
                    if (restored.net_port_name[0]) {
                        (void)ensure_netdev_up(restored.net_port_name);
                    }
                    drop_pending(serial);
                    struct dijun_ril_pdp_list_msg m {};
                    m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                    m.count = 1;
                    m.items[0] = restored;
                    struct dijun_ril_pdp_list_msg ev = upsert_cached_pdp(s, restored);
                    RIL_LOGI("[MMS-PDN] grace-hit reuse slot=%d cid=%d apn=%s if=%s has_dns=%d",
                             s, restored.cid, pr.apn, restored.net_port_name,
                             restored.dns[0] ? 1 : 0);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
                }
            }
            bool is_preferred = !is_ims_apn && !is_mms_apn && ((apn_bitmap & 1) != 0 || eff_profile_id == 0);
            bool is_persistent = is_ims_apn;
            int32_t eff_tech = (cached_tech != kTechUnknown) ? cached_tech : pr.rat;
            int32_t access_network = (eff_tech == kTechNr) ? 6 : 3; /* 6=NGRAN, 3=EUTRAN */
            if (is_mms_apn && sh.last_data_allowed == 0) {
                sh.last_data_allowed = 1;
                (void)send_data_allowed(s, true);
            }
            if (is_mms_apn) {
                set_pending_mms_meta(serial, true);
                pthread_mutex_lock(&mu_);
                mms_pending_setup_count_[s]++;
                pthread_mutex_unlock(&mu_);
            }
            RIL_LOGI("[MMS-PDN] setupDataCall slot=%d cid=%d prof=%d apn=%s proto=%s auth=%d rat=%d access_net=%d apn_bmp=0x%x pref=%d pers=%d",
                     s, pr.cid, eff_profile_id, pr.apn, pr.protocol, eff_auth, eff_tech, access_network,
                     apn_bitmap, is_preferred ? 1 : 0, is_persistent ? 1 : 0);
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.data, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, access_network);
                write_data_profile_info(in, eff_profile_id, pr.apn, pr.protocol, eff_auth,
                                        pr.username, pr.password, apn_bitmap,
                                        is_preferred, is_persistent, intl_roam);
                (void)api_.writeBool(in, pr.roaming_enable != 0);
                (void)api_.writeInt32(in, 1); /* DataRequestReason::NORMAL */
                (void)api_.writeInt32(in, 0); /* LinkAddress[] empty */
                (void)api_.writeInt32(in, 0); /* string[] dnses empty */
                (void)api_.writeInt32(in, 0); /* pduSessionId = 0 */
                (void)api_.writeInt32(in, 0); /* optional<SliceInfo> nullopt */
                (void)api_.writeBool(in, true); /* matchAllRuleAllowed = true */
                st = transact_oneway(sh.data, 13u, &in);
                if (in) api_.parcelDelete(in);
            }
            if (st != 0 && is_mms_apn) {
                pthread_mutex_lock(&mu_);
                if (mms_pending_setup_count_[s] > 0) {
                    mms_pending_setup_count_[s]--;
                }
                pthread_mutex_unlock(&mu_);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_SMSC_ADDR:
            st = sh.messaging ? transact_serial_only(sh.messaging, 8u, serial) : -1;
            break;
        case DIJUN_RIL_OP_SET_SMSC_ADDR: {
            if (!sh.messaging) break;
            struct dijun_ril_smsc_req sr {};
            if (req_hdr.payload_len >= sizeof(sr)) {
                memcpy(&sr, payload, sizeof(sr));
                sr.address[sizeof(sr.address) - 1] = '\0';
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeString(in, sr.address, static_cast<int32_t>(strlen(sr.address)));
                st = transact_oneway(sh.messaging, 21u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_SEND_GSM_SMS:
        case DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE:
        case DIJUN_RIL_OP_SEND_IMS_SMS:
        case DIJUN_RIL_OP_SEND_CDMA_SMS: {
            struct dijun_ril_sms_req sr {};
            if (req_hdr.payload_len >= sizeof(sr)) {
                memcpy(&sr, payload, sizeof(sr));
            } else if (req_hdr.payload_len >= sizeof(struct dijun_ril_req_base)) {
                size_t cpy = (req_hdr.payload_len < sizeof(sr)) ? req_hdr.payload_len : sizeof(sr);
                memcpy(&sr, payload, cpy);
            }
            sr.smsc_pdu[sizeof(sr.smsc_pdu) - 1] = '\0';
            sr.pdu[sizeof(sr.pdu) - 1] = '\0';
            update_pending_payload(serial, &sr, sizeof(sr));

            if (req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS && !bridge_ims_is_enabled()) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            bool can_xm_ims = (sh.xm_ims != nullptr && sh.xm_ims_resp != nullptr);
            if (!sh.messaging && !(req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS && can_xm_ims)) break;

            bool cs_uncamped = false;
            bool ims_ready = false;
            int32_t ims_sms_cfg = 1;
            pthread_mutex_lock(&mu_);
            cs_uncamped = cache_cs_valid_[s] && cache_cs_reg_[s].reg_status != 1 && cache_cs_reg_[s].reg_status != 5;
            ims_ready = cache_ims_reg_[s];
            ims_sms_cfg = cache_ims_sms_cfg_[s];
            pthread_mutex_unlock(&mu_);

            uint8_t route = 1; /* 1=sendSms(14)/ExpectMore(15), 2=sendImsSms(13), 3=sendCdmaSms(11), 4=IXmExtImsRadio::sendImsSmsEx(5) */
            bool use_cdma_ims = false;
            if (req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS) {
                use_cdma_ims = (sr.tech == 2);
                route = can_xm_ims ? 4 : 2;
            } else if (req_hdr.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS) {
                if (cs_uncamped && ims_ready && ims_sms_cfg != 0 && bridge_ims_is_enabled()) {
                    route = can_xm_ims ? 4 : 2;
                    use_cdma_ims = true;
                } else {
                    route = 3;
                }
            } else if (req_hdr.opcode == DIJUN_RIL_OP_SEND_GSM_SMS) {
                if (cs_uncamped && ims_ready && ims_sms_cfg != 0 && bridge_ims_is_enabled()) {
                    route = can_xm_ims ? 4 : 2; /* Telecom 46011 CS_REG=0 IMS SMS-over-IP */
                } else {
                    route = 1;
                }
            } else {
                route = 1; /* SEND_SMS_EXPECT_MORE */
            }
            if (!is_valid_hex_pdu(sr.pdu, sizeof(sr.pdu) - 1u) ||
                !is_valid_hex_pdu(sr.smsc_pdu, sizeof(sr.smsc_pdu) - 1u)) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (route != 4 && !sh.messaging) break;
            const bool is_mp_seg = is_multipart_sms_segment(req_hdr.opcode, sr);
            bool enqueued = false;
            bool queue_full = false;
            size_t qlen = 0;
            int32_t active_ser = 0;
            pthread_mutex_lock(&mu_);
            /* Serialize ALL SMS TX per slot so 4..8 part concatenated UCS2 bursts never collide */
            if (sms_tx_inflight_serial_[s] != 0) {
                if (sms_tx_q_count_[s] < kSmsQueueCap) {
                    SmsTxQueuedItem &qi = sms_tx_queue_[s][sms_tx_q_tail_[s]];
                    qi.used = true;
                    qi.client_fd = client_fd;
                    qi.slot = s;
                    qi.route = route;
                    qi.use_cdma_ims = use_cdma_ims;
                    qi.req_hdr = req_hdr;
                    qi.sms_req = sr;
                    sms_tx_q_tail_[s] = (sms_tx_q_tail_[s] + 1) % kSmsQueueCap;
                    sms_tx_q_count_[s]++;
                    qlen = sms_tx_q_count_[s];
                    active_ser = sms_tx_inflight_serial_[s];
                    if (is_mp_seg) sms_tx_inflight_multipart_[s] = true;
                    enqueued = true;
                } else {
                    queue_full = true;
                }
            } else {
                sms_tx_inflight_serial_[s] = serial;
                sms_tx_inflight_multipart_[s] = is_mp_seg;
            }
            pthread_mutex_unlock(&mu_);
            if (queue_full) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrGenericFailure};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (enqueued) {
                drop_pending(serial);
                RIL_LOGI("[SMS-Q] slot=%d queued op=0x%x route=%u qlen=%zu inflight_ser=%d",
                         s, req_hdr.opcode, route, qlen, active_ser);
                return 0;
            }
            set_pending_sms_meta(serial, route, false);
            if (route == 4) {
                st = send_xm_ims_sms_tx(sh.xm_ims, serial, sr, use_cdma_ims);
            } else {
                st = send_aidl_sms_tx(sh.messaging, serial, route, sr,
                                      req_hdr.opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, use_cdma_ims);
            }
            break;
        }
        case DIJUN_RIL_OP_SEND_SMS_ACK:
        case DIJUN_RIL_OP_SEND_CDMA_SMS_ACK: {
            struct dijun_ril_sms_ack_req ack {};
            if (req_hdr.payload_len >= sizeof(ack)) {
                memcpy(&ack, payload, sizeof(ack));
            } else {
                ack.base = rbase;
                ack.success = rbase.arg0 ? 1 : 0;
                ack.cause = ack.success ? 0 : 0xff;
                ack.is_cdma = (req_hdr.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS_ACK) ? 1 : 0;
            }
            bool use_cdma = (req_hdr.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS_ACK) || (ack.is_cdma != 0);
            bool use_xm = false;
            bool q_cdma = false;
            bool q_xm = false;
            int64_t q_rx_ms = 0;
            size_t q_rem = 0;
            pthread_mutex_lock(&mu_);
            if (pop_rx_sms_ack_route_locked(s, &q_cdma, &q_xm, &q_rx_ms)) {
                if (!use_cdma && req_hdr.opcode == DIJUN_RIL_OP_SEND_SMS_ACK && q_cdma) {
                    use_cdma = true;
                }
                use_xm = q_xm && (sh.xm_ims != nullptr);
            } else {
                if (!use_cdma && req_hdr.opcode == DIJUN_RIL_OP_SEND_SMS_ACK && last_rx_sms_is_cdma_[s]) {
                    use_cdma = true;
                }
                use_xm = last_rx_sms_via_xm_ims_[s] && (sh.xm_ims != nullptr);
                last_rx_sms_is_cdma_[s] = false;
                last_rx_sms_via_xm_ims_[s] = false;
            }
            q_rem = rx_sms_ack_q_count_[s];
            pthread_mutex_unlock(&mu_);
            if (!use_xm && !sh.messaging) break;

            int64_t ack_delta_ms = (q_rx_ms > 0) ? (monotonic_ms() - q_rx_ms) : -1;
            RIL_LOGI("[SMS-ACK] bridge dispatch slot=%d op=0x%x via=%s cdma=%d ok=%d cause=%d ser=%d q_rem=%zu delta_ms=%lld",
                     s, req_hdr.opcode, use_xm ? "xm-ims" : "aidl-msg",
                     use_cdma ? 1 : 0, ack.success ? 1 : 0, ack.cause, serial,
                     q_rem, static_cast<long long>(ack_delta_ms));
            if (use_xm) {
                st = send_xm_ims_sms_ack_tx(sh.xm_ims, serial, use_cdma, ack.success != 0, ack.cause);
            } else {
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                    (void)api_.writeInt32(in, serial);
                    if (use_cdma) {
                        /* IRadioMessaging::acknowledgeLastIncomingCdmaSms tx=2 (verified 0x12e44) */
                        write_cdma_sms_ack_parcel(in, ack.success == 0, ack.cause);
                        st = transact_oneway(sh.messaging, 2u, &in);
                    } else {
                        /* IRadioMessaging::acknowledgeLastIncomingGsmSms tx=3 (verified 0x13074) */
                        (void)api_.writeBool(in, ack.success != 0);
                        (void)api_.writeInt32(in, ack.cause);
                        st = transact_oneway(sh.messaging, 3u, &in);
                    }
                    if (in) api_.parcelDelete(in);
                }
            }
            break;
        }
        case DIJUN_RIL_OP_SET_IMS_SMS_CONFIG: {
            drop_pending(serial);
            if (!bridge_ims_is_enabled()) {
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            int32_t en = rbase.arg0 ? 1 : 0;
            bool reg_now = false;
            int32_t tech_now = 1;
            pthread_mutex_lock(&mu_);
            cache_ims_sms_cfg_[s] = en;
            reg_now = cache_ims_reg_[s];
            tech_now = cache_ims_tech_[s];
            pthread_mutex_unlock(&mu_);
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            int rc = hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            sync_xm_ims_sms_domain(s, false);
            if (reg_now) {
                broadcast_ims_reg_state(s, true, tech_now);
            }
            return rc;
        }
        case DIJUN_RIL_OP_SET_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cb_config_req)) break;
            struct dijun_ril_set_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            bool activate = (cbq.activate != 0);
            for (uint32_t i = 0; i < cbq.count; ++i) {
                if (cbq.items[i].from_service_id > cbq.items[i].to_service_id) {
                    int32_t t = cbq.items[i].from_service_id;
                    cbq.items[i].from_service_id = cbq.items[i].to_service_id;
                    cbq.items[i].to_service_id = t;
                }
                if (cbq.items[i].from_code_scheme > cbq.items[i].to_code_scheme) {
                    int32_t t = cbq.items[i].from_code_scheme;
                    cbq.items[i].from_code_scheme = cbq.items[i].to_code_scheme;
                    cbq.items[i].to_code_scheme = t;
                }
                if (cbq.items[i].selected) activate = true;
            }
            cbq.activate = activate ? 1u : 0u;
            AtFallbackOps fb{};
            pthread_mutex_lock(&mu_);
            cache_gsm_cb_count_[s] = cbq.count;
            if (cbq.count > 0) {
                memcpy(cache_gsm_cb_[s], cbq.items, cbq.count * sizeof(cbq.items[0]));
            }
            fb = at_fallback_;
            pthread_mutex_unlock(&mu_);

            if (sh.messaging) {
                update_pending_payload(serial, &cbq, sizeof(cbq));
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                    /* IRadioMessaging::setGsmBroadcastConfig tx=19 (verified vendor.img messaging-V3-ndk) */
                    (void)api_.writeInt32(in, serial);
                    (void)api_.writeInt32(in, static_cast<int32_t>(cbq.count));
                    for (uint32_t i = 0; i < cbq.count; ++i) {
                        (void)api_.writeInt32(in, 1); /* non-null parcelable */
                        int32_t st_pos = api_.getDataPos(in);
                        (void)api_.writeInt32(in, 0);
                        (void)api_.writeInt32(in, cbq.items[i].from_service_id);
                        (void)api_.writeInt32(in, cbq.items[i].to_service_id);
                        (void)api_.writeInt32(in, cbq.items[i].from_code_scheme);
                        (void)api_.writeInt32(in, cbq.items[i].to_code_scheme);
                        (void)api_.writeBool(in, cbq.items[i].selected != 0);
                        int32_t end_pos = api_.getDataPos(in);
                        (void)api_.setDataPos(in, st_pos);
                        (void)api_.writeInt32(in, end_pos - st_pos);
                        (void)api_.setDataPos(in, end_pos);
                    }
                    st = transact_oneway(sh.messaging, 19u, &in);
                    if (in) api_.parcelDelete(in);
                }
                if (st == 0) {
                    /* IRadioMessaging::setGsmBroadcastActivation tx=18 (internal async follow-up) */
                    AParcel *act_in = nullptr;
                    if (api_.prepareTx(sh.messaging, &act_in) == 0 && act_in) {
                        (void)api_.writeInt32(act_in, next_internal_serial());
                        (void)api_.writeBool(act_in, activate);
                        (void)transact_oneway(sh.messaging, 18u, &act_in);
                        if (act_in) api_.parcelDelete(act_in);
                    }
                }
                RIL_LOGI("[CBS] slot=%d setGsmBroadcastConfig count=%u act=%d st=%d",
                         s, cbq.count, activate ? 1 : 0, st);
            } else {
                int32_t err = kHrilErrSuccess;
                if (fb.set_cb_config && !fb.set_cb_config(fb.ctx, s, cbq)) {
                    err = kHrilErrGenericFailure;
                }
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, err};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            break;
        }
        case DIJUN_RIL_OP_GET_CB_CONFIG: {
            if (sh.messaging) {
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                    /* IRadioMessaging::getGsmBroadcastConfig tx=7 (verified vendor.img messaging-V3-ndk) */
                    (void)api_.writeInt32(in, serial);
                    st = transact_oneway(sh.messaging, 7u, &in);
                    if (in) api_.parcelDelete(in);
                }
            } else {
                AtFallbackOps fb{};
                struct dijun_ril_get_cb_config_resp resp {};
                resp.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                resp.count = cache_gsm_cb_count_[s];
                if (resp.count > DIJUN_RIL_MAX_CB_RANGES) resp.count = DIJUN_RIL_MAX_CB_RANGES;
                if (resp.count > 0) {
                    memcpy(resp.items, cache_gsm_cb_[s], resp.count * sizeof(resp.items[0]));
                }
                pthread_mutex_unlock(&mu_);
                if (fb.get_cb_config) {
                    uint32_t at_cnt = 0;
                    struct dijun_ril_cb_config_item_wire at_items[DIJUN_RIL_MAX_CB_RANGES]{};
                    if (fb.get_cb_config(fb.ctx, s, at_items, DIJUN_RIL_MAX_CB_RANGES, &at_cnt)) {
                        if (at_cnt > DIJUN_RIL_MAX_CB_RANGES) at_cnt = DIJUN_RIL_MAX_CB_RANGES;
                        resp.count = at_cnt;
                        if (at_cnt > 0) memcpy(resp.items, at_items, at_cnt * sizeof(at_items[0]));
                        pthread_mutex_lock(&mu_);
                        cache_gsm_cb_count_[s] = at_cnt;
                        if (at_cnt > 0) memcpy(cache_gsm_cb_[s], at_items, at_cnt * sizeof(at_items[0]));
                        pthread_mutex_unlock(&mu_);
                    }
                }
                drop_pending(serial);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            break;
        }
        case DIJUN_RIL_OP_SET_CDMA_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cdma_cb_config_req)) break;
            struct dijun_ril_set_cdma_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            bool activate = (cbq.activate != 0);
            for (uint32_t i = 0; i < cbq.count; ++i) {
                if (cbq.items[i].checked) activate = true;
            }
            cbq.activate = activate ? 1u : 0u;
            pthread_mutex_lock(&mu_);
            cache_cdma_cb_count_[s] = cbq.count;
            if (cbq.count > 0) {
                memcpy(cache_cdma_cb_[s], cbq.items, cbq.count * sizeof(cbq.items[0]));
            }
            pthread_mutex_unlock(&mu_);
            if (sh.messaging) {
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                    /* IRadioMessaging::setCdmaBroadcastConfig tx=17 (verified vendor.img messaging-V3-ndk) */
                    (void)api_.writeInt32(in, serial);
                    (void)api_.writeInt32(in, static_cast<int32_t>(cbq.count));
                    for (uint32_t i = 0; i < cbq.count; ++i) {
                        (void)api_.writeInt32(in, 1);
                        int32_t st_pos = api_.getDataPos(in);
                        (void)api_.writeInt32(in, 0);
                        (void)api_.writeInt32(in, cbq.items[i].service);
                        (void)api_.writeInt32(in, cbq.items[i].language);
                        (void)api_.writeBool(in, cbq.items[i].checked != 0);
                        int32_t end_pos = api_.getDataPos(in);
                        (void)api_.setDataPos(in, st_pos);
                        (void)api_.writeInt32(in, end_pos - st_pos);
                        (void)api_.setDataPos(in, end_pos);
                    }
                    st = transact_oneway(sh.messaging, 17u, &in);
                    if (in) api_.parcelDelete(in);
                }
                if (st == 0) {
                    /* IRadioMessaging::setCdmaBroadcastActivation tx=16 */
                    AParcel *act_in = nullptr;
                    if (api_.prepareTx(sh.messaging, &act_in) == 0 && act_in) {
                        (void)api_.writeInt32(act_in, next_internal_serial());
                        (void)api_.writeBool(act_in, activate);
                        (void)transact_oneway(sh.messaging, 16u, &act_in);
                        if (act_in) api_.parcelDelete(act_in);
                    }
                }
            } else {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            break;
        }
        case DIJUN_RIL_OP_GET_CDMA_CB_CONFIG: {
            if (sh.messaging) {
                AParcel *in = nullptr;
                if (api_.prepareTx(sh.messaging, &in) == 0 && in) {
                    /* IRadioMessaging::getCdmaBroadcastConfig tx=6 */
                    (void)api_.writeInt32(in, serial);
                    st = transact_oneway(sh.messaging, 6u, &in);
                    if (in) api_.parcelDelete(in);
                }
            } else {
                struct dijun_ril_get_cdma_cb_config_resp resp {};
                resp.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                pthread_mutex_lock(&mu_);
                resp.count = cache_cdma_cb_count_[s];
                if (resp.count > DIJUN_RIL_MAX_CB_RANGES) resp.count = DIJUN_RIL_MAX_CB_RANGES;
                if (resp.count > 0) {
                    memcpy(resp.items, cache_cdma_cb_[s], resp.count * sizeof(resp.items[0]));
                }
                pthread_mutex_unlock(&mu_);
                drop_pending(serial);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            break;
        }
        case DIJUN_RIL_OP_DEACTIVATE_PDP: {
            if (!sh.data) break;
            int64_t grace_ms = mms_grace_ms();
            bool enter_grace = false;
            struct dijun_ril_pdp_item_wire held_item {};
            pthread_mutex_lock(&mu_);
            if (grace_ms > 0 && mms_cid_[s] > 0 && rbase.arg0 == mms_cid_[s]) {
                uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                                   ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
                for (uint32_t i = 0; i < cnt; ++i) {
                    if (cache_pdp_list_[s].items[i].cid == rbase.arg0 &&
                        cache_pdp_list_[s].items[i].active == 2) {
                        enter_grace = true;
                        held_item = cache_pdp_list_[s].items[i];
                        break;
                    }
                }
                if (!enter_grace && grace_mms_held_[s] && grace_mms_item_[s].cid == rbase.arg0) {
                    enter_grace = true;
                    held_item = grace_mms_item_[s];
                }
                if (enter_grace) {
                    grace_mms_held_[s] = true;
                    grace_mms_deadline_ms_[s] = monotonic_ms() + grace_ms;
                    grace_mms_item_[s] = held_item;
                }
            }
            if (!enter_grace) {
                explicit_deactivate_cid_[s] = rbase.arg0;
                explicit_deactivate_until_ms_[s] = monotonic_ms() + 15000;
            }
            pthread_mutex_unlock(&mu_);
            if (enter_grace) {
                drop_pending(serial);
                struct dijun_ril_pdp_item_wire hidden_item {};
                hidden_item.cid = held_item.cid;
                hidden_item.active = 0;
                struct dijun_ril_pdp_list_msg ev = upsert_cached_pdp(s, hidden_item);
                struct dijun_ril_resp_base ok {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                RIL_LOGI("[MMS-PDN] grace-hold cid=%d slot=%d for %lldms (deferred modem release)",
                         held_item.cid, s, static_cast<long long>(grace_ms));
                hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok, sizeof(ok));
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.data, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, rbase.arg0);
                (void)api_.writeInt32(in, 0);
                st = transact_oneway(sh.data, 3u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_SET_DATA_PERMITTED: {
            if (!sh.data) break;
            bool allowed = (rbase.arg0 != 0);
            int32_t hril_rc = kHrilErrSuccess;
            if (allowed) {
                /* Execute the ENTIRE DDS switch (disable old -> teardown non-IMS ->
                 * setPreferredDataModem_sync -> setDataProfile -> setDataAllowed_sync ->
                 * commit or rollback) atomically inside dds_mtx_! */
                hril_rc = execute_atomic_dds_switch(s, false, false);
            } else {
                pthread_mutex_lock(&dds_mtx_);
                pthread_mutex_lock(&mu_);
                slots_[s].last_data_allowed = 0;
                pthread_mutex_unlock(&mu_);
                teardown_slot_non_ims_pdps(s);
                int32_t radio_err = 0;
                binder_status_t drc = send_data_allowed_sync(s, false, &radio_err);
                if (drc != 0) {
                    hril_rc = (radio_err != 0) ? map_radio_error_to_hril(radio_err) : kHrilErrGenericFailure;
                }
                pthread_mutex_unlock(&dds_mtx_);
            }
            int32_t log_active_dds = 0;
            int32_t log_seq = 0;
            pthread_mutex_lock(&mu_);
            log_active_dds = active_dds_slot_;
            log_seq = dds_switch_seq_;
            pthread_mutex_unlock(&mu_);
            RIL_LOGI("[DUALSIM-DDS] setDataAllowed slot=%d allowed=%d active_dds=%d seq=%d rc=%d",
                     s, allowed ? 1 : 0, log_active_dds, log_seq, hril_rc);
            drop_pending(serial);
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, hril_rc};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        case DIJUN_RIL_OP_GET_DUALSIM_POLICY_STATUS: {
            drop_pending(serial);
            struct dijun_ril_dualsim_policy_msg pm {};
            pm.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            pthread_mutex_lock(&mu_);
            pm.primary_dds_slot = primary_dds_slot_;
            pm.active_dds_slot = active_dds_slot_;
            pm.temp_call_dds_active = temp_call_dds_active_ ? 1 : 0;
            pm.dds_switch_seq = dds_switch_seq_;
            pm.old_pdp_teardown_count = old_pdp_teardown_count_;
            pm.netdev_refresh_count = netdev_refresh_count_;
            pm.fast_recamp_pulse_count = fast_recamp_pulse_count_;
            pm.last_recamp_ms = last_recamp_ms_;
            pm.deadzone_backoff_sec = deadzone_backoff_sec_;
            pm.sim_hotplug_recovery_count[0] = sim_hotplug_recovery_count_[0];
            pm.sim_hotplug_recovery_count[1] = sim_hotplug_recovery_count_[1];
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }
        case DIJUN_RIL_OP_SET_DATA_PROFILE: {
            if (!sh.data) break;
            struct dijun_ril_set_data_profile_req dpr {};
            if (req_hdr.payload_len >= sizeof(dpr)) {
                memcpy(&dpr, payload, sizeof(dpr));
            }
            uint32_t raw_cnt = dpr.count;
            if (raw_cnt > DIJUN_RIL_MAX_DATA_PROFILES) {
                raw_cnt = DIJUN_RIL_MAX_DATA_PROFILES;
            }
            struct ProfileOut {
                int32_t prof_id;
                int32_t auth_type;
                int32_t apn_bmp;
                bool preferred;
                bool persistent;
                char apn[64];
                char proto[16];
                char user[64];
                char pass[64];
            };
            ProfileOut out_items[DIJUN_RIL_MAX_DATA_PROFILES + 2]{};
            uint32_t out_cnt = 0;
            bool has_ctwap = false;
            bool has_ims = false;
            for (uint32_t i = 0; i < raw_cnt && out_cnt < DIJUN_RIL_MAX_DATA_PROFILES; ++i) {
                struct dijun_ril_data_profile_item_wire w = dpr.items[i];
                w.apn[sizeof(w.apn) - 1] = '\0';
                w.protocol[sizeof(w.protocol) - 1] = '\0';
                w.username[sizeof(w.username) - 1] = '\0';
                w.password[sizeof(w.password) - 1] = '\0';
                if (!w.apn[0]) continue;
                ProfileOut &po = out_items[out_cnt++];
                po.apn_bmp = infer_apn_types_bitmap(w.apn, w.apn_types_bitmap);
                po.prof_id = resolve_mtk_data_profile_id(w.apn, w.profile_id, po.apn_bmp);
                po.auth_type = w.auth_type;
                copy_str(po.apn, sizeof(po.apn), w.apn);
                copy_str(po.proto, sizeof(po.proto), w.protocol[0] ? w.protocol : "IPV4V6");
                copy_str(po.user, sizeof(po.user), w.username);
                copy_str(po.pass, sizeof(po.pass), w.password);
                fill_known_apn_defaults(po.apn, &po.auth_type, po.user, sizeof(po.user),
                                        po.pass, sizeof(po.pass));
                bool is_ims = (po.prof_id == 2) || contains_ci(po.apn, "ims");
                bool is_mms = is_mms_apn_name(po.apn) || (po.prof_id == 1001);
                po.persistent = is_ims || ((w.flags & 2) != 0);
                po.preferred = !is_ims && !is_mms && ((po.apn_bmp & 1) != 0 || po.prof_id == 0 || (w.flags & 1) != 0);
                if (is_mms) has_ctwap = true;
                if (is_ims) has_ims = true;
            }
            CarrierApnBundle slot_bundle = get_slot_carrier_apn_bundle(s);
            bool intl_roam = is_slot_intl_roaming(s);
            if (!has_ctwap && out_cnt < (DIJUN_RIL_MAX_DATA_PROFILES + 2)) {
                ProfileOut &po = out_items[out_cnt++];
                po.prof_id = 1001;
                po.auth_type = slot_bundle.mms_auth;
                po.apn_bmp = 6;
                po.preferred = false;
                po.persistent = false;
                copy_str(po.apn, sizeof(po.apn), slot_bundle.mms_apn);
                copy_str(po.proto, sizeof(po.proto), "IPV4V6");
                copy_str(po.user, sizeof(po.user), slot_bundle.mms_user);
                copy_str(po.pass, sizeof(po.pass), slot_bundle.mms_pass);
            }
            if (!has_ims && out_cnt < (DIJUN_RIL_MAX_DATA_PROFILES + 2)) {
                ProfileOut &po = out_items[out_cnt++];
                po.prof_id = 2;
                po.auth_type = 0;
                po.apn_bmp = 64;
                po.preferred = false;
                po.persistent = true;
                copy_str(po.apn, sizeof(po.apn), "ims");
                copy_str(po.proto, sizeof(po.proto), "IPV4V6");
            }
            if (out_cnt == 0) {
                drop_pending(serial);
                st = send_data_profile(s);
                struct dijun_ril_resp_base eb {
                    s, rbase.ril_serial, rbase.ril_request,
                    (st == 0) ? kHrilErrSuccess : kHrilErrCmdSendFailure
                };
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.data, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, static_cast<int32_t>(out_cnt));
                for (uint32_t i = 0; i < out_cnt; ++i) {
                    const ProfileOut &po = out_items[i];
                    write_data_profile_info(in, po.prof_id, po.apn, po.proto, po.auth_type,
                                            po.user, po.pass, po.apn_bmp, po.preferred, po.persistent, intl_roam);
                }
                st = transact_oneway(sh.data, 9u, &in);
                if (in) api_.parcelDelete(in);
            }
            if (st == 0) {
                sh.data_profiles_pushed = true;
            }
            RIL_LOGI("[MMS-PDN] slot=%d SetDataProfileInfo forward cnt=%u mms_apn=%s (has_mms=%d has_ims=%d) ser=%d rc=%d",
                     s, out_cnt, slot_bundle.mms_apn, has_ctwap ? 1 : 0, has_ims ? 1 : 0, serial, st);
            break;
        }
        case DIJUN_RIL_OP_GET_CALL_LIST:
            st = sh.voice ? transact_serial_only(sh.voice, 12u, serial) : -1;
            break;
        case DIJUN_RIL_OP_DIAL: {
            if (!sh.voice) break;
            struct dijun_ril_dial_req dr {};
            if (req_hdr.payload_len >= sizeof(dr)) {
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
            }
            RIL_LOGI("dial slot=%d clir=%d", s, dr.clir);
            /* Exact AIDL V3 IRadioVoice::dial (tx=4u) & Dial::writeToParcel (0x1e470 / 0x1bbf4):
             *   serial, non_null(1), size_placeholder, address, clir, uusInfo[](empty=0) */
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.voice, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, 1); /* non-null Dial parcelable */
                int32_t pstart = api_.getDataPos(in);
                (void)api_.writeInt32(in, 0); /* parcelable size placeholder */
                (void)api_.writeString(in, dr.address, static_cast<int32_t>(strlen(dr.address)));
                (void)api_.writeInt32(in, dr.clir);
                (void)api_.writeInt32(in, 0); /* UusInfo[] empty */
                int32_t pend = api_.getDataPos(in);
                (void)api_.setDataPos(in, pstart);
                (void)api_.writeInt32(in, pend - pstart);
                (void)api_.setDataPos(in, pend);
                st = transact_oneway(sh.voice, 4u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_ANSWER: {
            if (bridge_ims_is_enabled() && has_incoming_ims_call(s) && (sh.ims_voice || sh.voice)) {
                AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
                set_pending_ims_voice_meta(serial, true);
                st = transact_serial_only(vtarget, 1u, serial);
                if (st == 0) {
                    mark_ims_call_answered(s);
                    hub_->NotifyAudioCallMode(s, true);
                    struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                    RIL_LOGI("[IMS-CS-FALLBACK] slot=%d CS Answer routed to active incoming IMS call", s);
                }
                break;
            }
            st = sh.voice ? transact_serial_only(sh.voice, 1u, serial) : -1;
            break;
        }
        case DIJUN_RIL_OP_REJECT: {
            if (bridge_ims_is_enabled() && has_any_ims_call_for_cs_fallback(s) && (sh.ims_voice || sh.voice)) {
                AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
                set_pending_ims_voice_meta(serial, true);
                if (has_incoming_ims_call(s)) {
                    st = transact_serial_only(vtarget, 22u, serial);
                    if (st == 0) {
                        bool rem_active = consume_ims_incoming_reject(s, 0);
                        hub_->NotifyAudioCallMode(s, rem_active);
                        struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                        RIL_LOGI("[IMS-CS-FALLBACK] slot=%d CS Reject routed to incoming IMS call", s);
                    }
                } else {
                    int32_t idx = 1;
                    bool was_prov = false, was_pre_active = false, rem_active = false;
                    resolve_and_consume_ims_hangup(s, 0, &idx, &was_prov, &was_pre_active, &rem_active);
                    AParcel *in = nullptr;
                    if (api_.prepareTx(vtarget, &in) == 0 && in) {
                        (void)api_.writeInt32(in, serial);
                        (void)api_.writeInt32(in, idx);
                        st = transact_oneway(vtarget, 18u, &in);
                        if (in) api_.parcelDelete(in);
                    }
                    if (st == 0) {
                        if (was_prov || was_pre_active) {
                            send_xm_force_release_and_abort(s, idx, was_prov && !rem_active);
                        }
                        hub_->NotifyAudioCallMode(s, rem_active);
                        struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                        RIL_LOGI("[IMS-CS-FALLBACK] slot=%d CS Reject routed to active IMS hangup cid=%d", s, idx);
                    }
                }
                break;
            }
            st = sh.voice ? transact_serial_only(sh.voice, 22u, serial) : -1;
            break;
        }
        case DIJUN_RIL_OP_HANGUP: {
            if (bridge_ims_is_enabled() && has_any_ims_call_for_cs_fallback(s) && (sh.ims_voice || sh.voice)) {
                AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
                set_pending_ims_voice_meta(serial, true);
                int32_t idx = 1;
                bool was_prov = false;
                bool was_pre_active = false;
                bool rem_active = false;
                peek_ims_hangup_target(s, rbase.arg0, &idx, &was_prov, &was_pre_active);
                AParcel *in = nullptr;
                if (api_.prepareTx(vtarget, &in) == 0 && in) {
                    (void)api_.writeInt32(in, serial);
                    (void)api_.writeInt32(in, idx);
                    st = transact_oneway(vtarget, 18u, &in);
                    if (in) api_.parcelDelete(in);
                }
                if (st == 0) {
                    resolve_and_consume_ims_hangup(s, rbase.arg0, &idx, &was_prov, &was_pre_active, &rem_active);
                    if (was_prov || was_pre_active) {
                        send_xm_force_release_and_abort(s, idx, was_prov && !rem_active);
                    }
                    hub_->NotifyAudioCallMode(s, rem_active);
                    struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                    RIL_LOGI("[IMS-CS-FALLBACK] slot=%d CS Hangup(arg=%d) routed to IMS hangup cid=%d prov=%d pre=%d",
                             s, rbase.arg0, idx, was_prov ? 1 : 0, was_pre_active ? 1 : 0);
                }
                break;
            }
            if (!sh.voice) break;
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.voice, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, rbase.arg0 > 0 ? rbase.arg0 : 1);
                st = transact_oneway(sh.voice, 18u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_HOLD_SWITCH_CS: {
            uint32_t tx = (rbase.arg0 == 1) ? 20u : ((rbase.arg0 == 2) ? 19u : 39u);
            if (bridge_ims_is_enabled() && has_any_ims_call_for_cs_fallback(s) && (sh.ims_voice || sh.voice)) {
                AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
                set_pending_ims_voice_meta(serial, true);
                st = transact_serial_only(vtarget, tx, serial);
                if (st == 0) {
                    apply_ims_hold_switch_local(s, rbase.arg0);
                    struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                    RIL_LOGI("[IMS-CS-FALLBACK] slot=%d CS HoldSwitch(arg=%d) routed to IMS tx=%u", s, rbase.arg0, tx);
                }
                break;
            }
            st = sh.voice ? transact_serial_only(sh.voice, tx, serial) : -1;
            break;
        }
        case DIJUN_RIL_OP_SET_MUTE: {
            if (!sh.voice) break;
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.voice, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeBool(in, rbase.arg0 != 0);
                st = transact_oneway(sh.voice, 32u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_MUTE:
            st = sh.voice ? transact_serial_only(sh.voice, 14u, serial) : -1;
            break;
        case DIJUN_RIL_OP_SET_VONR_SWITCH: {
            if (!sh.voice) break;
            bool en = (rbase.arg0 != 0);
            pthread_mutex_lock(&mu_);
            cache_vonr_[s] = en;
            pthread_mutex_unlock(&mu_);
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.voice, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeBool(in, en);
                st = transact_oneway(sh.voice, 36u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_VONR_SWITCH: {
            if (!sh.voice) break;
            st = transact_serial_only(sh.voice, 21u, serial);
            break;
        }
        case DIJUN_RIL_OP_SEND_DTMF: {
            if (!sh.voice) break;
            struct dijun_ril_dtmf_req dtmf {};
            if (req_hdr.payload_len >= sizeof(dtmf)) {
                memcpy(&dtmf, payload, sizeof(dtmf));
                dtmf.digits[sizeof(dtmf.digits) - 1] = '\0';
            }
            char s_dtmf[2] = {dtmf.digits[0] ? dtmf.digits[0] : '1', '\0'};
            uint32_t tx = (dtmf.action == 1) ? 37u : ((dtmf.action == 2) ? 38u : 26u);
            AParcel *in = nullptr;
            if (api_.prepareTx(sh.voice, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                if (tx != 38u) {
                    (void)api_.writeString(in, s_dtmf, 1);
                }
                st = transact_oneway(sh.voice, tx, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE:
            st = sh.voice ? transact_serial_only(sh.voice, 13u, serial) : -1;
            break;
        case DIJUN_RIL_OP_IMS_GET_SWITCH: {
            drop_pending(serial);
            struct dijun_ril_scalar_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            m.value0 = bridge_ims_is_enabled() ? 1 : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_IMS_SET_SWITCH: {
            bool en = (rbase.arg0 != 0);
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                en = (sm.value0 != 0);
            }
            AtFallbackOps fb{};
            int32_t rat = 1;
            bool cached_reg = false;
            int32_t cached_tech = 1;
            pthread_mutex_lock(&mu_);
            fb = at_fallback_;
            rat = (cache_ps_valid_[s] && cache_ps_reg_[s].radio_technology == kTechNr) ? 2 : 1;
            if (!en) {
                cache_ims_reg_[s] = false;
                cache_ims_pdn_up_[s] = false;
            } else {
                cached_reg = cache_ims_reg_[s];
                if (cache_ims_tech_[s] > 0) cached_tech = cache_ims_tech_[s];
                else cached_tech = rat;
                cache_ims_tech_[s] = rat;
            }
            pthread_mutex_unlock(&mu_);

            int eims_rc = -1, cireg_rc = -1;
            if (s == 0 && !sh.xm_ims && fb.ims_at_set_switch) {
                (void)fb.ims_at_set_switch(fb.ctx, s, en, &eims_rc, &cireg_rc);
            }
            RIL_LOGI("[IMS-LINK] slot=%d SetImsSwitch en=%d rat=%d has_ims=%d has_xm=%d cached_reg=%d eims_rc=%d",
                     s, en ? 1 : 0, rat, sh.ims ? 1 : 0, sh.xm_ims ? 1 : 0, cached_reg ? 1 : 0, eims_rc);

            if (bridge_ims_is_enabled()) {
                if (en && cached_reg) {
                    broadcast_ims_reg_state(s, true, cached_tech);
                }
                if (en && sh.data && (!sh.xm_ims || is_slot_china_mobile(s)) && !cached_reg) {
                    request_ims_pdn_if_needed(s, rat);
                }
                if (sh.ims) {
                    st = send_update_ims_reg(sh.ims, serial, en, rat);
                } else {
                    drop_pending(serial);
                    struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
                }
            } else {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_GET_REG_STATUS:
        case DIJUN_RIL_OP_IMS_GET_CAPABILITIES: {
            drop_pending(serial);
            struct dijun_ril_ims_reg_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request,
                      bridge_ims_is_enabled() ? kHrilErrSuccess : kHrilErrRadioNotAvailable};
            if (bridge_ims_is_enabled()) {
                bool reg = false;
                int32_t tech = 1;
                AtFallbackOps fb{};
                int32_t ps_rat = 1;
                pthread_mutex_lock(&mu_);
                reg = cache_ims_reg_[s];
                tech = cache_ims_tech_[s];
                fb = at_fallback_;
                ps_rat = (cache_ps_valid_[s] && cache_ps_reg_[s].radio_technology == kTechNr) ? 2 : 1;
                pthread_mutex_unlock(&mu_);
                if (!reg && !sh.xm_ims && s == 0 && fb.ims_at_query_reg) {
                    int32_t at_reg = 0, at_ext = 0;
                    if (fb.ims_at_query_reg(fb.ctx, s, &at_reg, &at_ext) && at_reg != 0) {
                        reg = true;
                        tech = ps_rat;
                        pthread_mutex_lock(&mu_);
                        cache_ims_reg_[s] = true;
                        cache_ims_tech_[s] = tech;
                        pthread_mutex_unlock(&mu_);
                    }
                }
                m.is_registered = reg ? 1 : 0;
                m.reg_tech = reg ? tech : 0;
                m.srv_status = reg ? 2 : 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_IMS_GET_SMS_CONFIG: {
            drop_pending(serial);
            struct dijun_ril_scalar_msg m {};
            m.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
            pthread_mutex_lock(&mu_);
            m.value0 = bridge_ims_is_enabled() ? cache_ims_sms_cfg_[s] : 0;
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }
        case DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH: {
            drop_pending(serial);
            pthread_mutex_lock(&mu_);
            cache_vrbt_switch_[s] = rbase.arg0 ? 1 : 0;
            pthread_mutex_unlock(&mu_);
            struct dijun_ril_resp_base eb {
                s, rbase.ril_serial, rbase.ril_request,
                bridge_ims_is_enabled() ? kHrilErrSuccess : kHrilErrRadioNotAvailable
            };
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        case DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY: {
            drop_pending(serial);
            int32_t c1 = rbase.arg0, c2 = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_imsvt_cap_req)) {
                struct dijun_ril_imsvt_cap_req vr {};
                memcpy(&vr, payload, sizeof(vr));
                c1 = vr.cap1;
                c2 = vr.cap2;
            }
            pthread_mutex_lock(&mu_);
            cache_imsvt_cap_[s][0] = c1;
            cache_imsvt_cap_[s][1] = c2;
            pthread_mutex_unlock(&mu_);
            struct dijun_ril_resp_base eb {
                s, rbase.ril_serial, rbase.ril_request,
                bridge_ims_is_enabled() ? kHrilErrSuccess : kHrilErrRadioNotAvailable
            };
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        case DIJUN_RIL_OP_IMS_DIAL: {
            if (!bridge_ims_is_enabled()) {
                drop_pending(serial);
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            struct dijun_ril_ims_dial_req dr {};
            if (req_hdr.payload_len >= sizeof(dr)) {
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
            }
            if (sh.ims) {
                (void)send_start_ims_traffic(s, sh.ims, true);
            }
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (!vtarget) break;
            set_pending_ims_voice_meta(serial, true);
            AParcel *in = nullptr;
            if (api_.prepareTx(vtarget, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                write_dial_parcel(in, dr.address, dr.clir);
                st = transact_oneway(vtarget, 4u, &in);
                if (in) api_.parcelDelete(in);
            }
            if (st == 0) {
                upsert_provisional_mo_call(s, dr.address, serial);
                hub_->NotifyAudioCallMode(s, true);
            }
            memset(&dr, 0, sizeof(dr));
            break;
        }
        case DIJUN_RIL_OP_IMS_GET_CALL_LIST: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (!vtarget) {
                drop_pending(serial);
                struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                cl.base = {s, rbase.ril_serial, rbase.ril_request,
                           bridge_ims_is_enabled() ? kHrilErrSuccess : kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &cl, sizeof(cl));
            }
            set_pending_ims_voice_meta(serial, true);
            st = transact_serial_only(vtarget, 12u, serial);
            break;
        }
        case DIJUN_RIL_OP_IMS_ANSWER: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (vtarget) {
                set_pending_ims_voice_meta(serial, true);
                st = transact_serial_only(vtarget, 1u, serial);
                if (st == 0) {
                    mark_ims_call_answered(s);
                    hub_->NotifyAudioCallMode(s, true);
                }
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_REJECT: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            int32_t target_cid = rbase.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_ims_reject_req)) {
                struct dijun_ril_ims_reject_req rreq {};
                memcpy(&rreq, payload, sizeof(rreq));
                target_cid = rreq.call_index;
            }
            if (vtarget) {
                set_pending_ims_voice_meta(serial, true);
                st = transact_serial_only(vtarget, 22u, serial);
                if (st == 0) {
                    bool rem_active = consume_ims_incoming_reject(s, target_cid);
                    hub_->NotifyAudioCallMode(s, rem_active);
                }
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_HANGUP: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (!vtarget) break;
            set_pending_ims_voice_meta(serial, true);
            int32_t idx = 1;
            bool was_prov = false;
            bool was_pre_active = false;
            bool rem_active = false;
            peek_ims_hangup_target(s, rbase.arg0, &idx, &was_prov, &was_pre_active);
            AParcel *in = nullptr;
            if (api_.prepareTx(vtarget, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeInt32(in, idx);
                st = transact_oneway(vtarget, 18u, &in);
                if (in) api_.parcelDelete(in);
            }
            if (st == 0) {
                resolve_and_consume_ims_hangup(s, rbase.arg0, &idx, &was_prov, &was_pre_active, &rem_active);
                if (was_prov || was_pre_active) {
                    send_xm_force_release_and_abort(s, idx, was_prov && !rem_active);
                }
                hub_->NotifyAudioCallMode(s, rem_active);
                struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(s);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_HOLD_SWITCH: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            uint32_t tx = (rbase.arg0 == 1) ? 20u : ((rbase.arg0 == 2) ? 19u : 39u);
            set_pending_ims_voice_meta(serial, true);
            st = vtarget ? transact_serial_only(vtarget, tx, serial) : -1;
            if (st == 0) {
                apply_ims_hold_switch_local(s, rbase.arg0);
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_SEND_DTMF: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (!vtarget) break;
            set_pending_ims_voice_meta(serial, true);
            struct dijun_ril_ims_dtmf_req dtmf {};
            if (req_hdr.payload_len >= sizeof(dtmf)) {
                memcpy(&dtmf, payload, sizeof(dtmf));
                dtmf.dtmf_char[sizeof(dtmf.dtmf_char) - 1] = '\0';
            }
            char s_dtmf[2] = {dtmf.dtmf_char[0] ? dtmf.dtmf_char[0] : '1', '\0'};
            uint32_t tx = (dtmf.action == 1) ? 37u : ((dtmf.action == 2) ? 38u : 26u);
            AParcel *in = nullptr;
            if (api_.prepareTx(vtarget, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                if (tx != 38u) {
                    (void)api_.writeString(in, s_dtmf, 1);
                }
                st = transact_oneway(vtarget, tx, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_SET_MUTE: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            if (!vtarget) break;
            set_pending_ims_voice_meta(serial, true);
            AParcel *in = nullptr;
            if (api_.prepareTx(vtarget, &in) == 0 && in) {
                (void)api_.writeInt32(in, serial);
                (void)api_.writeBool(in, rbase.arg0 != 0);
                st = transact_oneway(vtarget, 32u, &in);
                if (in) api_.parcelDelete(in);
            }
            break;
        }
        case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE: {
            AIBinder *vtarget = sh.ims_voice ? sh.ims_voice : sh.voice;
            set_pending_ims_voice_meta(serial, true);
            st = vtarget ? transact_serial_only(vtarget, 13u, serial) : -1;
            break;
        }
        default:
            drop_pending(serial);
            {
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
        }

        if (st != 0) {
            drop_pending(serial);
            bool advance_sms_q = false;
            pthread_mutex_lock(&mu_);
            if (sms_tx_inflight_serial_[s] == serial) {
                sms_tx_inflight_serial_[s] = 0;
                sms_tx_inflight_multipart_[s] = false;
                advance_sms_q = true;
            }
            pthread_mutex_unlock(&mu_);
            if (!is_non_degrading_query_op(req_hdr.opcode) && !is_pdp_ctrl_op(req_hdr.opcode)) {
                note_aidl_failure(monotonic_ms());
            }
            if (advance_sms_q) {
                drain_next_queued_sms(s);
            }
            if (req_hdr.opcode == DIJUN_RIL_OP_GET_SIGNAL_STRENGTH) {
                struct dijun_ril_signal_msg cm {};
                bool has_cached = false;
                pthread_mutex_lock(&mu_);
                if (cache_signal_valid_[s]) {
                    cm = cache_signal_[s];
                    has_cached = true;
                }
                pthread_mutex_unlock(&mu_);
                if (has_cached) {
                    cm.base = {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &cm, sizeof(cm));
                }
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrRadioNotAvailable};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (is_non_degrading_query_op(req_hdr.opcode) ||
                is_aidl_pinned_ims_op(req_hdr.opcode) ||
                is_pdp_ctrl_op(req_hdr.opcode)) {
                struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrCmdSendFailure};
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
            }
            if (out_should_fallback) {
                *out_should_fallback = true;
                return -EIO;
            }
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrCmdSendFailure};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

private:
    static void sanitize_sim_io_req(struct dijun_ril_sim_io_req *io)
    {
        io->path[sizeof(io->path) - 1] = '\0';
        io->data[sizeof(io->data) - 1] = '\0';
        io->pin2[sizeof(io->pin2) - 1] = '\0';
        io->aid[sizeof(io->aid) - 1] = '\0';
    }

    static void build_matched_file_io_req(int32_t file_id, struct dijun_ril_sim_io_req *out)
    {
        memset(out, 0, sizeof(*out));
        out->command = 176; /* READ_BINARY */
        out->file_id = file_id;
        out->p1 = 0;
        out->p2 = 0;
        out->p3 = (file_id == 0x2FE2) ? 10 : ((file_id == 0x6FAD) ? 4 : 0);
        copy_str(out->path, sizeof(out->path), (file_id == 0x2FE2) ? "3F00" : "3F007FFF");
    }

    binder_status_t send_icc_io_for_app(AIBinder *sim_binder, int s, int32_t serial, const struct dijun_ril_sim_io_req &io)
    {
        if (!sim_binder) return -ENODEV;
        char aid[64]{};
        if (io.aid[0]) {
            copy_str(aid, sizeof(aid), io.aid);
        } else {
            pthread_mutex_lock(&mu_);
            copy_str(aid, sizeof(aid), cache_aid_[s]);
            pthread_mutex_unlock(&mu_);
        }
        /* Exact AIDL V3 IRadioSim::iccIoForApp (tx=14u, verified android.hardware.radio.sim-V3-ndk.so:0x1a2ac
         * and IccIo::writeToParcel:0x2acc4..0x2add4):
         *   serial, non_null(1), size_placeholder, command, fileId, path, p1, p2, p3, data, pin2, aid */
        AParcel *in = nullptr;
        binder_status_t st = -EINVAL;
        if (api_.prepareTx(sim_binder, &in) == 0 && in) {
            (void)api_.writeInt32(in, serial);
            (void)api_.writeInt32(in, 1); /* non-null parcelable marker */
            int32_t pstart = api_.getDataPos(in);
            (void)api_.writeInt32(in, 0); /* parcelable size placeholder */
            (void)api_.writeInt32(in, io.command);
            (void)api_.writeInt32(in, io.file_id);
            (void)api_.writeString(in, io.path, static_cast<int32_t>(strlen(io.path)));
            (void)api_.writeInt32(in, io.p1);
            (void)api_.writeInt32(in, io.p2);
            (void)api_.writeInt32(in, io.p3);
            (void)api_.writeString(in, io.data, static_cast<int32_t>(strlen(io.data)));
            (void)api_.writeString(in, io.pin2, static_cast<int32_t>(strlen(io.pin2)));
            (void)api_.writeString(in, aid, static_cast<int32_t>(strlen(aid)));
            int32_t pend = api_.getDataPos(in);
            (void)api_.setDataPos(in, pstart);
            (void)api_.writeInt32(in, pend - pstart);
            (void)api_.setDataPos(in, pend);
            st = transact_oneway(sim_binder, 14u, &in);
            if (in) api_.parcelDelete(in);
        }
        return st;
    }

    static void sanitize_pdp_req(struct dijun_ril_activate_pdp_req *pr)
    {
        pr->apn[sizeof(pr->apn) - 1] = '\0';
        pr->protocol[sizeof(pr->protocol) - 1] = '\0';
        pr->username[sizeof(pr->username) - 1] = '\0';
        pr->password[sizeof(pr->password) - 1] = '\0';
    }

    /* Matches OS4.0.5.0 android.hardware.radio.data-V3-ndk.so:
     *   DataProfileInfo::writeToParcel @ 0x10498..0x106d8 & TrafficDescriptor::writeToParcel @ 0x21f14 */
    void write_data_profile_info(AParcel *in, int32_t profile_id, const char *apn, const char *proto,
                                 int32_t auth_type, const char *user, const char *pass, int32_t apn_bitmap,
                                 bool is_preferred = true, bool is_persistent = false,
                                 bool is_intl_roaming = false, bool force_exact_proto = false)
    {
        const char *apn_s  = apn  ? apn  : "";
        const char *user_s = user ? user : "";
        const char *pass_s = pass ? pass : "";
        const char *norm_proto = force_exact_proto
                                     ? ((proto && proto[0]) ? proto : "IPV4V6")
                                     : normalize_pdp_request_proto(apn_s, profile_id, proto, is_intl_roaming);
        int32_t proto_enum = map_protocol_str_to_aidl(norm_proto);
        int32_t roam_proto_enum = (force_exact_proto || is_intl_roaming ||
                                   (proto && (equals_ci(proto, "IP") || equals_ci(proto, "IPV4") ||
                                              equals_ci(proto, "IPV6"))))
                                      ? map_protocol_str_to_aidl(proto)
                                      : proto_enum;

        (void)api_.writeInt32(in, 1); /* non-null DataProfileInfo marker */
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0); /* parcelable size placeholder */

        (void)api_.writeInt32(in, profile_id > 0 ? profile_id : 0);
        (void)api_.writeString(in, apn_s, static_cast<int32_t>(strlen(apn_s)));
        (void)api_.writeInt32(in, proto_enum);
        (void)api_.writeInt32(in, roam_proto_enum);
        (void)api_.writeInt32(in, auth_type);
        (void)api_.writeString(in, user_s, static_cast<int32_t>(strlen(user_s)));
        (void)api_.writeString(in, pass_s, static_cast<int32_t>(strlen(pass_s)));
        (void)api_.writeInt32(in, 1); /* DataProfileInfo::TYPE_3GPP */
        (void)api_.writeInt32(in, 0); /* maxConnsTime */
        (void)api_.writeInt32(in, 0); /* maxConns */
        (void)api_.writeInt32(in, 0); /* waitTime */
        (void)api_.writeBool(in, true); /* enabled */
        (void)api_.writeInt32(in, apn_bitmap);
        (void)api_.writeInt32(in, 0); /* bearerBitmap = 0 (unrestricted) */
        (void)api_.writeInt32(in, 0); /* mtuV4 */
        (void)api_.writeInt32(in, 0); /* mtuV6 */
        (void)api_.writeBool(in, is_preferred);  /* preferred */
        (void)api_.writeBool(in, is_persistent); /* persistent */
        (void)api_.writeBool(in, false); /* alwaysOn */

        /* Non-null TrafficDescriptor (verified DataProfileInfo @ 0x106ac writes int32(1)) */
        (void)api_.writeInt32(in, 1);
        int32_t td_start = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        if (apn_s[0]) {
            (void)api_.writeString(in, apn_s, static_cast<int32_t>(strlen(apn_s)));
        } else {
            (void)api_.writeString(in, nullptr, -1);
        }
        (void)api_.writeInt32(in, 0); /* optional<OsAppId> nullopt */
        int32_t td_end = api_.getDataPos(in);
        (void)api_.setDataPos(in, td_start);
        (void)api_.writeInt32(in, td_end - td_start);
        (void)api_.setDataPos(in, td_end);

        (void)api_.writeInt32(in, 1); /* infrastructureBitmap = INFRASTRUCTURE_CELLULAR */

        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    static void *on_create(void *args) { return args; }
    static void on_destroy(void * /*user_data*/) {}
    static binder_status_t on_noop_tx(AIBinder *, transaction_code_t, const AParcel *, AParcel *) { return 0; }

    static binder_status_t on_modem_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        if (!b || !in || !g_api_ptr) return -EINVAL;
        auto *ctx = static_cast<CallbackCtx *>(g_api_ptr->getUserData(b));
        return ctx && ctx->self ? ctx->self->handle_modem_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_modem_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_modem_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_sim_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_sim_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_sim_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_sim_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_net_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_net_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_net_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_net_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_data_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_data_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_data_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_data_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_voice_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_voice_resp(ctx->slot, code, in, ctx->is_ims_voice) : 0;
    }
    static binder_status_t on_voice_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_voice_ind(ctx->slot, code, in, ctx->is_ims_voice) : 0;
    }
    static binder_status_t on_msg_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_msg_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_msg_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_msg_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_ims_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_ims_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_ims_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_ims_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_ims_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_ims_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_ims_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_ims_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_voice_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_voice_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_voice_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_voice_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_mradio_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_mradio_resp(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_xm_mradio_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_xm_mradio_ind(ctx->slot, code, in) : 0;
    }
    static binder_status_t on_config_resp(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        return (ctx && ctx->self && in) ? ctx->self->handle_config_resp(code, in) : 0;
    }
    static binder_status_t on_config_ind(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *)
    {
        auto *ctx = b ? static_cast<CallbackCtx *>(g_api_ptr->getUserData(b)) : nullptr;
        if (ctx && ctx->self && in) {
            ctx->self->note_aidl_success();
            RIL_LOGI("[MMS-PDN] IRadioConfig ind code=%u", code);
        }
        return 0;
    }

    AIBinder *new_vintf_binder(const AIBinder_Class *cls, void *args)
    {
        AIBinder *b = api_.newBinder(cls, args);
        if (b && api_.markVintfStability) {
            api_.markVintfStability(b);
        }
        return b;
    }

    void note_aidl_success()
    {
        pthread_mutex_lock(&mu_);
        consecutive_failures_ = 0;
        aidl_degraded_ = false;
        aidl_degraded_until_ms_ = 0;
        pthread_mutex_unlock(&mu_);
    }

    void note_aidl_failure(int64_t now_ms)
    {
        bool triggered = false;
        int32_t fails = 0;
        pthread_mutex_lock(&mu_);
        consecutive_failures_++;
        fails = consecutive_failures_;
        if (consecutive_failures_ >= kDegradeThreshold && !aidl_degraded_) {
            aidl_degraded_ = true;
            aidl_degraded_until_ms_ = now_ms + kDegradeBackoffMs;
            triggered = true;
        }
        pthread_mutex_unlock(&mu_);
        if (triggered) {
            RIL_LOGW("AIDL RPC degraded after %d consecutive failures -> fallback to AT direct", fails);
        }
    }

    binder_status_t send_radio_power(int s, bool power_on)
    {
        if (s < 0 || s > 1 || !slots_[s].modem) return -ENODEV;
        pthread_mutex_lock(&mu_);
        int32_t serial = ++next_serial_;
        pthread_mutex_unlock(&mu_);
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].modem, &in) == 0 && in) {
            (void)api_.writeInt32(in, serial);
            (void)api_.writeBool(in, power_on);
            (void)api_.writeBool(in, false);
            (void)api_.writeBool(in, false);
            rc = transact_oneway(slots_[s].modem, 16u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("slot%d setRadioPower(%d) serial=%d rc=%d", s, power_on ? 1 : 0, serial, rc);
        return rc;
    }

    binder_status_t send_enable_uicc_applications(int s, bool enable)
    {
        if (s < 0 || s > 1 || !slots_[s].sim) return -ENODEV;
        pthread_mutex_lock(&mu_);
        int32_t serial = ++next_serial_;
        pthread_mutex_unlock(&mu_);
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].sim, &in) == 0 && in) {
            (void)api_.writeInt32(in, serial);
            (void)api_.writeBool(in, enable);
            rc = transact_oneway(slots_[s].sim, 4u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("slot%d enableUiccApplications(%d) serial=%d rc=%d", s, enable ? 1 : 0, serial, rc);
        return rc;
    }

    void send_internal_get_icc_card_status(int s)
    {
        if (s < 0 || s > 1 || !slots_[s].sim) return;
        struct dijun_sc_hdr40 dummy_hdr {};
        dummy_hdr.opcode = DIJUN_RIL_OP_GET_SIM_STATUS;
        int32_t serial = alloc_pending(-1, dummy_hdr, nullptr, s, 0, 0, true);
        if (serial < 0) return;
        binder_status_t rc = transact_serial_only(slots_[s].sim, 9u, serial);
        if (rc != 0) {
            drop_pending(serial);
        }
    }

    void send_internal_reg_status_poll(int s)
    {
        if (s < 0 || s > 1 || !slots_[s].network) return;
        struct dijun_sc_hdr40 hdr_cs {};
        hdr_cs.opcode = DIJUN_RIL_OP_GET_CS_REG_STATUS;
        int32_t ser_cs = alloc_pending(-1, hdr_cs, nullptr, s, 1, 0, true);
        if (ser_cs >= 0) {
            if (transact_serial_only(slots_[s].network, 14u, ser_cs) != 0) {
                drop_pending(ser_cs);
            }
        }
        struct dijun_sc_hdr40 hdr_ps {};
        hdr_ps.opcode = DIJUN_RIL_OP_GET_PS_REG_STATUS;
        int32_t ser_ps = alloc_pending(-1, hdr_ps, nullptr, s, 2, 0, true);
        if (ser_ps >= 0) {
            if (transact_serial_only(slots_[s].network, 7u, ser_ps) != 0) {
                drop_pending(ser_ps);
            }
        }
    }

    binder_status_t transact_oneway(AIBinder *b, transaction_code_t tx, AParcel **in)
    {
        AParcel *out = nullptr;
        binder_status_t rc = api_.transact(b, tx, in, &out, kFlagOneway);
        if (out) {
            api_.parcelDelete(out);
        }
        return rc;
    }

    binder_status_t transact_serial_only(AIBinder *b, transaction_code_t tx, int32_t serial)
    {
        AParcel *in = nullptr;
        if (api_.prepareTx(b, &in) != 0 || !in) {
            return -EINVAL;
        }
        (void)api_.writeInt32(in, serial);
        binder_status_t rc = transact_oneway(b, tx, &in);
        if (in) {
            api_.parcelDelete(in);
        }
        return rc;
    }

    void send_ack(AIBinder *b, transaction_code_t tx)
    {
        if (!b || !api_.isAlive(b)) return;
        AParcel *in = nullptr;
        if (api_.prepareTx(b, &in) == 0 && in) {
            (void)transact_oneway(b, tx, &in);
            if (in) api_.parcelDelete(in);
        }
    }

    void set_resp_funcs(AIBinder *remote, transaction_code_t tx, AIBinder *resp, AIBinder *ind)
    {
        if (!remote || !resp || !ind) return;
        AParcel *in = nullptr;
        if (api_.prepareTx(remote, &in) == 0 && in) {
            (void)api_.writeStrongBinder(in, resp);
            (void)api_.writeStrongBinder(in, ind);
            (void)transact_oneway(remote, tx, &in);
            if (in) api_.parcelDelete(in);
        }
    }

    static constexpr int32_t kAidlIndFilterActive    = 0x1f; /* SIGNAL(1)|NET(2)|DORM(4)|LCE(8)|PHY_CHNL(0x10) */
    static constexpr int32_t kAidlIndFilterPowerSave = 0x06; /* NET(2)|DORM(4) during screen-off idle */

    binder_status_t send_indication_filter(int s, int32_t filter_mask)
    {
        if (s < 0 || s > 1) return -EINVAL;
        pthread_mutex_lock(&mu_);
        AIBinder *net = slots_[s].network;
        pthread_mutex_unlock(&mu_);
        if (!net || !api_.isAlive(net)) return -ENODEV;
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(net, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeInt32(in, filter_mask);
            rc = transact_oneway(net, 22u, &in);
            if (in) api_.parcelDelete(in);
        }
        if (rc == 0) {
            pthread_mutex_lock(&mu_);
            last_ind_filter_[s] = filter_mask;
            pthread_mutex_unlock(&mu_);
        }
        RIL_LOGI("[PHY-CHNL] slot=%d IRadioNetwork::setIndicationFilter(0x%x) ser=%d rc=%d",
                 s, filter_mask, ser, rc);
        return rc;
    }

    void ensure_active_ind_filter_for_call(int32_t slot, bool mark_cs_active)
    {
        if (slot < 0 || slot > 1) return;
        bool restore_flt = false;
        pthread_mutex_lock(&mu_);
        if (mark_cs_active) {
            cache_cs_call_active_[slot] = true;
        }
        if (slots_[slot].network && last_ind_filter_[slot] == kAidlIndFilterPowerSave) {
            restore_flt = true;
        }
        pthread_mutex_unlock(&mu_);
        if (restore_flt) {
            (void)send_indication_filter(slot, kAidlIndFilterActive);
        }
    }

    void register_callbacks(int s)
    {
        g_api_ptr = &api_;
        SlotHandle &sh = slots_[s];
        CallbackCtx *ctx = &cb_ctx_[s];

        if (sh.modem && !sh.modem_resp) {
            AIBinder *mr = new_vintf_binder(cls_modem_resp_, ctx);
            AIBinder *mi = new_vintf_binder(cls_modem_ind_, ctx);
            pthread_mutex_lock(&mu_);
            sh.modem_resp = mr;
            sh.modem_ind = mi;
            pthread_mutex_unlock(&mu_);
            set_resp_funcs(sh.modem, 17u, mr, mi);
        }
        if (sh.sim && !sh.sim_resp) {
            sh.sim_resp = new_vintf_binder(cls_sim_resp_, ctx);
            sh.sim_ind = new_vintf_binder(cls_sim_ind_, ctx);
            set_resp_funcs(sh.sim, 28u, sh.sim_resp, sh.sim_ind);
        }
        if (sh.network && !sh.net_resp) {
            AIBinder *nr = new_vintf_binder(cls_net_resp_, ctx);
            AIBinder *ni = new_vintf_binder(cls_net_ind_, ctx);
            pthread_mutex_lock(&mu_);
            sh.net_resp = nr;
            sh.net_ind = ni;
            pthread_mutex_unlock(&mu_);
            set_resp_funcs(sh.network, 28u, nr, ni);
        }
        if (sh.network && sh.net_resp && !sh.ind_filter_sent) {
            sh.ind_filter_sent = true;
            (void)send_indication_filter(s, kAidlIndFilterActive);
        }
        if (sh.data && !sh.data_resp) {
            sh.data_resp = new_vintf_binder(cls_data_resp_, ctx);
            sh.data_ind = new_vintf_binder(cls_data_ind_, ctx);
            set_resp_funcs(sh.data, 12u, sh.data_resp, sh.data_ind);
        }
        if (sh.voice && !sh.voice_resp) {
            sh.voice_resp = new_vintf_binder(cls_voice_resp_, ctx);
            sh.voice_ind = new_vintf_binder(cls_voice_ind_, ctx);
            set_resp_funcs(sh.voice, 34u, sh.voice_resp, sh.voice_ind);
        }
        if (sh.ims_voice && !sh.ims_voice_resp) {
            sh.ims_voice_resp = new_vintf_binder(cls_voice_resp_, &cb_ctx_ims_voice_[s]);
            sh.ims_voice_ind = new_vintf_binder(cls_voice_ind_, &cb_ctx_ims_voice_[s]);
            set_resp_funcs(sh.ims_voice, 34u, sh.ims_voice_resp, sh.ims_voice_ind);
            RIL_LOGI("slot%d registered IRadioVoice/imsSlot%d callback pair (tx=34)", s, s + 1);
        }
        if (sh.xm_voice && !sh.xm_voice_resp && cls_xm_voice_resp_ && cls_xm_voice_ind_) {
            sh.xm_voice_resp = new_vintf_binder(cls_xm_voice_resp_, ctx);
            sh.xm_voice_ind = new_vintf_binder(cls_xm_voice_ind_, ctx);
            set_resp_funcs(sh.xm_voice, 26u, sh.xm_voice_resp, sh.xm_voice_ind); /* setResponseFunctionsXm */
            set_resp_funcs(sh.xm_voice, 27u, sh.xm_voice_resp, sh.xm_voice_ind); /* setResponseFunctionsXmIms */
            RIL_LOGI("slot%d registered IXmRadioVoice callback pairs (tx=26,27)", s);
        }
        if (sh.messaging && !sh.msg_resp) {
            sh.msg_resp = new_vintf_binder(cls_msg_resp_, ctx);
            sh.msg_ind = new_vintf_binder(cls_msg_ind_, ctx);
            set_resp_funcs(sh.messaging, 20u, sh.msg_resp, sh.msg_ind);
        }
        if (sh.ims && !sh.ims_resp) {
            /* 7th required AOSP interface: IRadioIms V2 setResponseFunctions tx=6 FLAG_ONEWAY */
            sh.ims_resp = new_vintf_binder(cls_ims_resp_, ctx);
            sh.ims_ind = new_vintf_binder(cls_ims_ind_, ctx);
            set_resp_funcs(sh.ims, 6u, sh.ims_resp, sh.ims_ind);
        }
        if (sh.xm_ims && !sh.xm_ims_resp && cls_xm_ims_resp_ && cls_xm_ims_ind_) {
            /* Vendor MTK/Xiaomi IMS extension: IXmExtImsRadio setResponseFunctionsMtk tx=58 FLAG_ONEWAY */
            sh.xm_ims_resp = new_vintf_binder(cls_xm_ims_resp_, ctx);
            sh.xm_ims_ind = new_vintf_binder(cls_xm_ims_ind_, ctx);
            set_resp_funcs(sh.xm_ims, 58u, sh.xm_ims_resp, sh.xm_ims_ind);
            RIL_LOGI("slot%d registered IXmExtImsRadio callback pair (tx=58)", s);
        }
        if (sh.xm_mradio && !sh.xm_mradio_resp && cls_xm_mradio_resp_ && cls_xm_mradio_ind_) {
            /* Vendor Xiaomi modem/SAR RF extension: IXmRadioM::setResponseFunctionsXm tx=27 FLAG_ONEWAY */
            sh.xm_mradio_resp = new_vintf_binder(cls_xm_mradio_resp_, ctx);
            sh.xm_mradio_ind = new_vintf_binder(cls_xm_mradio_ind_, ctx);
            set_resp_funcs(sh.xm_mradio, 27u, sh.xm_mradio_resp, sh.xm_mradio_ind);
            RIL_LOGI("slot%d registered IXmRadioM callback pair (tx=27)", s);
        }

        bool all7_slot = (sh.modem_resp && sh.sim_resp && sh.net_resp && sh.data_resp &&
                          sh.voice_resp && sh.msg_resp && sh.ims_resp);
        if (all7_slot && !sh.registered) {
            sh.registered = true;
            RIL_LOGI("slot%d registered all 7 AOSP radio callback pairs (VINTF stability marked)", s);
        }

        /* W37-R3 Dual-SIM Dual-Standby: power on & probe ICC card status on BOTH slot0 and slot1!
         * Data/Network/IXmExtImsRadio activation on slot1 runs automatically as soon as slot1 SIM is READY. */
        if (sh.modem && !sh.initial_power_on_sent) {
            sh.initial_power_on_sent = true;
            if (s == 0) initial_power_on_sent_ = true;
            (void)send_radio_power(s, true);
        }
        if (sh.sim && sh.sim_resp && !sh.sim_probe_sent) {
            sh.sim_probe_sent = true;
            send_internal_get_icc_card_status(s);
        }
        if (s == 0 && sh.network && sh.net_resp && !sh.net_probe_sent) {
            sh.net_probe_sent = true;
            send_internal_reg_status_poll(0);
        }
        if (s == 0 && sh.data && sh.data_resp && !sh.data_profiles_pushed) {
            sh.data_profiles_pushed = true;
            sh.last_data_allowed = 1;
            (void)send_data_allowed(0, true);
            (void)send_data_profile(0);
        }
        if (s == 0 && sh.xm_ims && sh.xm_ims_resp && !sh.xm_ims_activated && bridge_ims_is_enabled()) {
            sh.xm_ims_activated = true;
            activate_xm_ims_slot(0, bridge_nas_sms_mode() == NasSmsMode::kForce);
        }
    }

    void release_slot(int s)
    {
        if (!api_.ok) return;
        SlotHandle &sh = slots_[s];
        auto dec = [this](AIBinder *&b) {
            if (b) {
                api_.decStrong(b);
                b = nullptr;
            }
        };
        dec(sh.sim);
        dec(sh.data); dec(sh.voice); dec(sh.ims_voice); dec(sh.messaging);
        dec(sh.ims); dec(sh.xm_ims); dec(sh.xm_voice); dec(sh.xm_mradio);
        dec(sh.modem_ind);
        dec(sh.sim_resp); dec(sh.sim_ind);
        dec(sh.net_ind);
        dec(sh.data_resp); dec(sh.data_ind);
        dec(sh.voice_resp); dec(sh.voice_ind);
        dec(sh.ims_voice_resp); dec(sh.ims_voice_ind);
        dec(sh.msg_resp); dec(sh.msg_ind);
        dec(sh.ims_resp); dec(sh.ims_ind);
        dec(sh.xm_ims_resp); dec(sh.xm_ims_ind);
        dec(sh.xm_voice_resp); dec(sh.xm_voice_ind);
        dec(sh.xm_mradio_resp); dec(sh.xm_mradio_ind);
        sh.registered = false;
        sh.initial_power_on_sent = false;
        sh.uicc_apps_enabled_sent = false;
        sh.power_on_after_sim_ready_sent = false;
        sh.data_profiles_pushed = false;
        sh.xm_ims_activated = false;
        sh.nas_sms_auto_applied = false;
        sh.sim_probe_sent = false;
        sh.net_probe_sent = false;
        sh.last_data_allowed = -1;
        if (s == 0) {
            initial_power_on_sent_ = false;
        }
        NrOptionTxn aborted_nr[kMaxNrOptTxns]{};
        size_t n_aborted_nr = 0;
        pthread_mutex_lock(&mu_);
        AIBinder *old_modem = sh.modem;
        AIBinder *old_modem_resp = sh.modem_resp;
        AIBinder *old_net_resp = sh.net_resp;
        AIBinder *old_network = sh.network;
        sh.modem = nullptr;
        sh.modem_resp = nullptr;
        sh.net_resp = nullptr;
        sh.network = nullptr;
        last_xm_activate_ms_[s] = 0;
        last_xm_activate_nas_[s] = false;
        memset(&cache_pdp_list_[s], 0, sizeof(cache_pdp_list_[s]));
        for (size_t mi = 0; mi < DIJUN_RIL_MAX_PDP_ITEMS; ++mi) {
            pdp_meta_[s][mi] = PdpMetaEntry{};
        }
        for (size_t li = 0; li < kMaxLogicalChannelsPerSlot; ++li) {
            logical_ch_[s][li] = LogicalChannelEntry{};
        }
        cache_aid_[s][0] = '\0';
        cache_iccid_[s][0] = '\0';
        cache_op_numeric_[s][0] = '\0';
        cache_imsi_[s][0] = '\0';
        cache_app_type_[s] = 0;
        clear_all_pdn_empty_guards_locked(s);
        cache_ps_valid_[s] = false;
        cache_cs_valid_[s] = false;
        cache_ims_reg_[s] = false;
        cache_ims_pdn_up_[s] = false;
        cache_ims_sms_cfg_[s] = 0;
        xm_ims_sms_over_ip_sent_[s] = false;
        cache_xm_ext_info_[s] = 0;
        last_rx_sms_is_cdma_[s] = false;
        last_rx_sms_via_xm_ims_[s] = false;
        rx_sms_ack_q_head_[s] = 0;
        rx_sms_ack_q_count_[s] = 0;
        ims_try_start_ms_[s] = 0;
        internal_ims_pdn_serial_[s] = 0;
        internal_ims_reg_serial_[s] = 0;
        cache_sim_probed_[s] = false;
        cache_signal_valid_[s] = false;
        cache_nr_option_mode_[s] = 3;
        cache_nr_option_valid_[s] = false;
        cache_dc_enabled_[s] = true;
        cache_n1_enabled_[s] = true;
        ++nr_opt_cache_gen_[s];
        for (size_t ti = 0; ti < kMaxNrOptTxns; ++ti) {
            if (nr_opt_txns_[ti].used && nr_opt_txns_[ti].slot == s) {
                NrOptionTxn &tx = nr_opt_txns_[ti];
                if (n_aborted_nr < kMaxNrOptTxns) {
                    aborted_nr[n_aborted_nr++] = tx;
                }
                for (size_t pi = 0; pi < kMaxPending; ++pi) {
                    if (pending_[pi].used &&
                        (pending_[pi].serial == tx.dc_serial || pending_[pi].serial == tx.n1_serial)) {
                        pending_[pi].used = false;
                    }
                }
                tx.used = false;
            }
        }
        memset(&cache_signal_[s], 0, sizeof(cache_signal_[s]));
        sms_tx_inflight_serial_[s] = 0;
        sms_tx_inflight_multipart_[s] = false;
        sms_tx_q_head_[s] = 0;
        sms_tx_q_tail_[s] = 0;
        sms_tx_q_count_[s] = 0;
        for (size_t qi = 0; qi < kSmsQueueCap; ++qi) {
            sms_tx_queue_[s][qi].used = false;
        }
        memset(&cache_ps_reg_[s], 0, sizeof(cache_ps_reg_[s]));
        memset(&cache_cs_reg_[s], 0, sizeof(cache_cs_reg_[s]));
        reset_ims_calls_locked(s);
        pthread_mutex_unlock(&mu_);
        if (old_modem) api_.decStrong(old_modem);
        if (old_modem_resp) api_.decStrong(old_modem_resp);
        if (old_net_resp) api_.decStrong(old_net_resp);
        if (old_network) {
            api_.decStrong(old_network);
        }
        if (hub_) {
            for (size_t ai = 0; ai < n_aborted_nr; ++ai) {
                const NrOptionTxn &ab = aborted_nr[ai];
                if (ab.client_fd < 0) continue;
                if (!ab.is_set) {
                    struct dijun_ril_scalar_msg m {};
                    m.base = {ab.slot, ab.ril_serial, ab.ril_request, kHrilErrRadioNotAvailable};
                    m.value0 = 0;
                    (void)hub_->SendResp(ab.client_fd, ab.seq_id, ab.opcode, 0, &m, sizeof(m));
                } else {
                    struct dijun_ril_resp_base eb {
                        ab.slot, ab.ril_serial, ab.ril_request, kHrilErrRadioNotAvailable
                    };
                    (void)hub_->SendResp(ab.client_fd, ab.seq_id, ab.opcode, 0, &eb, sizeof(eb));
                }
            }
        }
    }

    void update_pending_payload(int32_t serial, const void *payload, uint32_t payload_len)
    {
        if (!payload || payload_len == 0) return;
        uint32_t cpy = (payload_len <= kFallbackPayloadCap)
                           ? payload_len
                           : static_cast<uint32_t>(kFallbackPayloadCap);
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == serial) {
                memcpy(pending_[i].payload, payload, cpy);
                pending_[i].payload_len = cpy;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    AIBinder *retain_slot_network_locked(int s)
    {
        if (s < 0 || s > 1) return nullptr;
        AIBinder *b = slots_[s].network;
        if (b && api_.incStrong) {
            api_.incStrong(b);
        }
        return b;
    }

    void release_retained_binder(AIBinder *b)
    {
        if (b && api_.incStrong && api_.decStrong) {
            api_.decStrong(b);
        }
    }

    void invalidate_nr_cache_if_gen(int s, uint32_t expected_gen)
    {
        if (s < 0 || s > 1) return;
        pthread_mutex_lock(&mu_);
        if (nr_opt_cache_gen_[s] == expected_gen) {
            cache_nr_option_valid_[s] = false;
            ++nr_opt_cache_gen_[s];
        }
        pthread_mutex_unlock(&mu_);
    }

    int32_t next_serial_locked()
    {
        for (size_t attempt = 0; attempt <= kMaxPending; ++attempt) {
            if (next_serial_ >= INT32_MAX - 1 || next_serial_ < 100) {
                next_serial_ = 100;
            }
            int32_t cand = ++next_serial_;
            bool in_use = false;
            for (size_t i = 0; i < kMaxPending; ++i) {
                if (pending_[i].used && pending_[i].serial == cand) {
                    in_use = true;
                    break;
                }
            }
            if (!in_use) {
                return cand;
            }
        }
        return next_serial_;
    }

    binder_status_t send_nr_dc_state(AIBinder *net, int32_t ser, int8_t dc_state)
    {
        if (!net) return -ENODEV;
        binder_status_t st = -1;
        AParcel *in = nullptr;
        if (api_.prepareTx(net, &in) == 0 && in) {
            binder_status_t w1 = api_.writeInt32(in, ser);
            binder_status_t w2 = api_.writeByte
                                     ? api_.writeByte(in, dc_state)
                                     : api_.writeInt32(in, static_cast<int32_t>(dc_state));
            if (w1 == 0 && w2 == 0) {
                st = transact_oneway(net, 27u, &in);
            }
            if (in) api_.parcelDelete(in);
        }
        return st;
    }

    binder_status_t send_n1_mode_enabled(AIBinder *net, int32_t ser, bool enable)
    {
        if (!net) return -ENODEV;
        binder_status_t st = -1;
        AParcel *in = nullptr;
        if (api_.prepareTx(net, &in) == 0 && in) {
            if (api_.writeInt32(in, ser) == 0 && api_.writeBool(in, enable) == 0) {
                st = transact_oneway(net, 44u, &in);
            }
            if (in) api_.parcelDelete(in);
        }
        return st;
    }

    bool begin_nr_opt_pair_txn(int32_t dc_serial, bool is_set, int32_t target_mode,
                               bool want_nsa, bool want_sa,
                               int32_t *out_n1_serial, int16_t *out_txn_id, uint32_t *out_txn_gen)
    {
        pthread_mutex_lock(&mu_);
        size_t dc_idx = kMaxPending;
        size_t n1_idx = kMaxPending;
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == dc_serial) {
                dc_idx = i;
            } else if (!pending_[i].used && n1_idx == kMaxPending) {
                n1_idx = i;
            }
        }
        size_t tx_idx = kMaxNrOptTxns;
        for (size_t i = 0; i < kMaxNrOptTxns; ++i) {
            if (!nr_opt_txns_[i].used) {
                tx_idx = i;
                break;
            }
        }
        if (dc_idx == kMaxPending || n1_idx == kMaxPending || tx_idx == kMaxNrOptTxns) {
            pthread_mutex_unlock(&mu_);
            return false;
        }
        int32_t n1_serial = next_serial_locked();
        if (++nr_opt_txn_gen_ == 0u) {
            nr_opt_txn_gen_ = 1u;
        }
        uint32_t gen = nr_opt_txn_gen_;
        PendingSlot &dc_ps = pending_[dc_idx];
        PendingSlot &n1_ps = pending_[n1_idx];
        n1_ps = dc_ps;
        n1_ps.serial = n1_serial;
        dc_ps.nr_txn_id = static_cast<int16_t>(tx_idx);
        dc_ps.nr_txn_leg = 1u;
        dc_ps.nr_txn_gen = gen;
        n1_ps.nr_txn_id = static_cast<int16_t>(tx_idx);
        n1_ps.nr_txn_leg = 2u;
        n1_ps.nr_txn_gen = gen;

        int s = clamp_slot(dc_ps.slot);
        NrOptionTxn &tx = nr_opt_txns_[tx_idx];
        tx = NrOptionTxn{};
        tx.used = true;
        tx.is_set = is_set;
        tx.gen = gen;
        tx.client_fd = dc_ps.client_fd;
        tx.seq_id = dc_ps.seq_id;
        tx.opcode = dc_ps.opcode;
        tx.slot = s;
        tx.ril_request = dc_ps.ril_request;
        tx.ril_serial = dc_ps.ril_serial;
        tx.target_mode = target_mode;
        tx.prev_mode = cache_nr_option_mode_[s];
        tx.prev_mode_valid = cache_nr_option_valid_[s];
        tx.prev_cache_gen = nr_opt_cache_gen_[s];
        tx.dc_serial = dc_serial;
        tx.n1_serial = n1_serial;
        tx.want_nsa = want_nsa;
        tx.want_sa = want_sa;
        pthread_mutex_unlock(&mu_);

        if (out_n1_serial) *out_n1_serial = n1_serial;
        if (out_txn_id) *out_txn_id = static_cast<int16_t>(tx_idx);
        if (out_txn_gen) *out_txn_gen = gen;
        return true;
    }

    bool abort_nr_opt_pair_txn(int16_t txn_id, uint32_t txn_gen,
                               bool *out_need_dc_rollback, bool *out_prev_nsa,
                               uint32_t *out_expected_cache_gen)
    {
        if (out_need_dc_rollback) *out_need_dc_rollback = false;
        if (out_prev_nsa) *out_prev_nsa = false;
        if (out_expected_cache_gen) *out_expected_cache_gen = 0u;
        if (txn_id < 0 || static_cast<size_t>(txn_id) >= kMaxNrOptTxns) return false;
        pthread_mutex_lock(&mu_);
        NrOptionTxn &tx = nr_opt_txns_[txn_id];
        if (!tx.used || tx.gen != txn_gen) {
            pthread_mutex_unlock(&mu_);
            return false;
        }
        int32_t dc_s = tx.dc_serial;
        int32_t n1_s = tx.n1_serial;
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && (pending_[i].serial == dc_s || pending_[i].serial == n1_s)) {
                pending_[i].used = false;
            }
        }
        if (out_need_dc_rollback && tx.is_set && (!tx.dc_done || tx.dc_err == kHrilErrSuccess)) {
            int s = clamp_slot(tx.slot);
            if (tx.prev_mode_valid && nr_opt_cache_gen_[s] == tx.prev_cache_gen) {
                bool prev_nsa = (tx.prev_mode == 1 || tx.prev_mode == 3);
                if (prev_nsa != tx.want_nsa) {
                    *out_need_dc_rollback = true;
                    if (out_prev_nsa) *out_prev_nsa = prev_nsa;
                    if (out_expected_cache_gen) *out_expected_cache_gen = tx.prev_cache_gen;
                }
            } else {
                cache_nr_option_valid_[s] = false;
                ++nr_opt_cache_gen_[s];
            }
        }
        tx.used = false;
        pthread_mutex_unlock(&mu_);
        return true;
    }

    int32_t alloc_pending(int fd, const struct dijun_sc_hdr40 &req_hdr, const uint8_t *payload,
                          int32_t slot, int32_t ril_req, int32_t ril_serial, bool internal_only)
    {
        int64_t now = monotonic_ms();
        pthread_mutex_lock(&mu_);
        int32_t serial = -1;
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (!pending_[i].used) {
                serial = next_serial_locked();
                PendingSlot &ps = pending_[i];
                ps = PendingSlot{};
                ps.used = true;
                ps.internal_only = internal_only;
                ps.client_fd = fd;
                ps.serial = serial;
                ps.seq_id = req_hdr.seq_id;
                ps.opcode = req_hdr.opcode;
                ps.slot = slot;
                ps.ril_request = ril_req;
                ps.ril_serial = ril_serial;
                ps.created_ms = now;
                ps.req_hdr = req_hdr;
                if (payload && req_hdr.payload_len > 0) {
                    uint32_t cpy = (req_hdr.payload_len <= kFallbackPayloadCap)
                                       ? req_hdr.payload_len
                                       : static_cast<uint32_t>(kFallbackPayloadCap);
                    memcpy(ps.payload, payload, cpy);
                    ps.payload_len = cpy;
                }
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return serial;
    }

    bool take_pending(int32_t serial, PendingSlot *out, bool allow_nr_txn = false)
    {
        bool found = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == serial) {
                if (!allow_nr_txn && pending_[i].nr_txn_id >= 0) {
                    break;
                }
                *out = pending_[i];
                pending_[i].used = false;
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return found;
    }

    void drop_pending(int32_t serial)
    {
        PendingSlot dummy{};
        (void)take_pending(serial, &dummy);
    }

    void handle_slot_sim_absent_cleanup(int s)
    {
        if (s < 0 || s > 1) return;
        SlotHandle &sh = slots_[s];
        sh.uicc_apps_enabled_sent = false;
        sh.power_on_after_sim_ready_sent = false;
        sh.data_profiles_pushed = false;
        sh.xm_ims_activated = false;
        sh.nas_sms_auto_applied = false;
        sh.ind_filter_sent = false;
        sh.last_data_allowed = -1;

        struct dijun_ril_cell_info_msg cells_snap[2]{};
        bool had_ims = false;
        bool had_cell = false;
        bool had_phy = false;
        bool had_reg = false;
        bool had_pdp = false;

        pthread_mutex_lock(&mu_);
        had_ims = cache_ims_reg_[s];
        had_cell = (cache_cell_info_[s].valid != 0);
        had_phy = (cache_phy_chnl_[s].count > 0);
        had_reg = (cache_ps_valid_[s] || cache_cs_valid_[s]);
        had_pdp = (cache_pdp_list_[s].count > 0);
        last_ind_filter_[s] = 0;

        cache_aid_[s][0] = '\0';
        cache_iccid_[s][0] = '\0';
        cache_op_numeric_[s][0] = '\0';
        cache_imsi_[s][0] = '\0';
        cache_app_type_[s] = 0;
        clear_all_pdn_empty_guards_locked(s);
        cache_ps_valid_[s] = false;
        cache_cs_valid_[s] = false;
        memset(&cache_ps_reg_[s], 0, sizeof(cache_ps_reg_[s]));
        memset(&cache_cs_reg_[s], 0, sizeof(cache_cs_reg_[s]));
        memset(&cache_cell_info_[s], 0, sizeof(cache_cell_info_[s]));
        memset(&cache_phy_chnl_[s], 0, sizeof(cache_phy_chnl_[s]));
        cache_signal_valid_[s] = false;
        memset(&cache_signal_[s], 0, sizeof(cache_signal_[s]));
        memset(&cache_pdp_list_[s], 0, sizeof(cache_pdp_list_[s]));
        for (size_t mi = 0; mi < DIJUN_RIL_MAX_PDP_ITEMS; ++mi) {
            pdp_meta_[s][mi] = PdpMetaEntry{};
        }
        for (size_t li = 0; li < kMaxLogicalChannelsPerSlot; ++li) {
            logical_ch_[s][li] = LogicalChannelEntry{};
        }
        explicit_deactivate_cid_[s] = -2;
        explicit_deactivate_until_ms_[s] = monotonic_ms() + 15000;
        grace_mms_held_[s] = false;
        grace_mms_deadline_ms_[s] = 0;
        mms_pending_setup_count_[s] = 0;
        cache_ims_reg_[s] = false;
        cache_ims_pdn_up_[s] = false;
        ims_try_start_ms_[s] = 0;
        last_ims_reg_try_ms_[s] = 0;
        last_xm_activate_ms_[s] = 0;
        last_xm_activate_nas_[s] = false;
        sms_tx_inflight_serial_[s] = 0;
        sms_tx_inflight_multipart_[s] = false;
        sms_tx_q_head_[s] = 0;
        sms_tx_q_tail_[s] = 0;
        sms_tx_q_count_[s] = 0;
        for (size_t qi = 0; qi < kSmsQueueCap; ++qi) {
            sms_tx_queue_[s][qi].used = false;
        }
        reset_ims_calls_locked(s);
        cache_cs_call_active_[s] = false;
        cells_snap[0] = cache_cell_info_[0];
        cells_snap[1] = cache_cell_info_[1];
        pthread_mutex_unlock(&mu_);

        stop_clatd_for_slot(s);
        hub_->NotifyAudioCallMode(s, false);
        export_nlp_cells_file(cells_snap);

        if (had_cell) {
            struct dijun_ril_cell_info_msg cev {};
            cev.base.slot_id = s;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cev, sizeof(cev));
        }
        if (had_phy) {
            struct dijun_ril_phy_chnl_list_msg pcev {};
            pcev.base.slot_id = s;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, &pcev, sizeof(pcev));
        }
        if (had_reg) {
            struct dijun_ril_reg_status_msg rev {};
            rev.base.slot_id = s;
            rev.notify_mode = 2;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &rev, sizeof(rev));
        }
        if (had_ims && bridge_ims_is_enabled()) {
            struct dijun_ril_ims_reg_msg iev {};
            iev.base.slot_id = s;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &iev, sizeof(iev));
        }
        if (had_pdp) {
            struct dijun_ril_pdp_list_msg pev {};
            pev.base.slot_id = s;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &pev, sizeof(pev));
        }
    }

    void handle_slot_radio_power_transition(int s, bool on)
    {
        if (s < 0 || s > 1) return;
        SlotHandle &sh = slots_[s];
        if (!on) {
            sh.power_on_after_sim_ready_sent = false;
            sh.xm_ims_activated = false;

            struct dijun_ril_cell_info_msg cells_snap[2]{};
            bool had_cell = false;
            bool had_phy = false;
            bool had_reg = false;
            bool had_ims = false;
            bool had_pdp = false;
            pthread_mutex_lock(&mu_);
            had_cell = (cache_cell_info_[s].valid != 0);
            had_phy = (cache_phy_chnl_[s].count > 0);
            had_reg = (cache_ps_valid_[s] || cache_cs_valid_[s]);
            had_ims = cache_ims_reg_[s];
            had_pdp = (cache_pdp_list_[s].count > 0);
            cache_radio_[s] = 0;
            cache_radio_valid_[s] = true;
            cache_ps_valid_[s] = false;
            cache_cs_valid_[s] = false;
            memset(&cache_ps_reg_[s], 0, sizeof(cache_ps_reg_[s]));
            memset(&cache_cs_reg_[s], 0, sizeof(cache_cs_reg_[s]));
            memset(&cache_cell_info_[s], 0, sizeof(cache_cell_info_[s]));
            memset(&cache_phy_chnl_[s], 0, sizeof(cache_phy_chnl_[s]));
            cache_signal_valid_[s] = false;
            memset(&cache_signal_[s], 0, sizeof(cache_signal_[s]));
            memset(&cache_pdp_list_[s], 0, sizeof(cache_pdp_list_[s]));
            for (size_t mi = 0; mi < DIJUN_RIL_MAX_PDP_ITEMS; ++mi) {
                pdp_meta_[s][mi] = PdpMetaEntry{};
            }
            clear_all_pdn_empty_guards_locked(s);
            grace_mms_held_[s] = false;
            grace_mms_deadline_ms_[s] = 0;
            mms_pending_setup_count_[s] = 0;
            cache_ims_reg_[s] = false;
            cache_ims_pdn_up_[s] = false;
            ims_try_start_ms_[s] = 0;
            reset_ims_calls_locked(s);
            cache_cs_call_active_[s] = false;
            cells_snap[0] = cache_cell_info_[0];
            cells_snap[1] = cache_cell_info_[1];
            pthread_mutex_unlock(&mu_);

            hub_->NotifyAudioCallMode(s, false);
            if (had_cell) {
                export_nlp_cells_file(cells_snap);
                struct dijun_ril_cell_info_msg cev {};
                cev.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cev, sizeof(cev));
            }
            if (had_phy) {
                struct dijun_ril_phy_chnl_list_msg pcev {};
                pcev.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, &pcev, sizeof(pcev));
            }
            if (had_reg) {
                struct dijun_ril_reg_status_msg rev {};
                rev.base.slot_id = s;
                rev.notify_mode = 2;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &rev, sizeof(rev));
            }
            if (had_ims && bridge_ims_is_enabled()) {
                struct dijun_ril_ims_reg_msg iev {};
                iev.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &iev, sizeof(iev));
            }
            if (had_pdp) {
                struct dijun_ril_pdp_list_msg pev {};
                pev.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &pev, sizeof(pev));
            }
        } else {
            int32_t cur_sim = kSimNotInserted;
            int32_t cur_sar = 0;
            pthread_mutex_lock(&mu_);
            cache_radio_[s] = 1;
            cache_radio_valid_[s] = true;
            ims_try_start_ms_[s] = 0;
            last_ims_reg_try_ms_[s] = 0;
            cur_sim = cache_sim_[s];
            cur_sar = sar_level_;
            pthread_mutex_unlock(&mu_);

            heal_wifi_country_us_nonblock();
            (void)send_indication_filter(s, kAidlIndFilterActive);
            send_internal_get_icc_card_status(s);
            send_internal_reg_status_poll(s);
            if (cur_sim == kSimReady) {
                sh.power_on_after_sim_ready_sent = true;
                if (sh.data && sh.data_resp) {
                    (void)send_data_allowed(s, true);
                    if (!sh.data_profiles_pushed) {
                        sh.data_profiles_pushed = true;
                        (void)send_data_profile(s);
                    }
                }
                if (bridge_ims_is_enabled()) {
                    ensure_ims_pdn_and_reg(s);
                }
            }
            if (cur_sar > 0) {
                ApplySarState(true, cur_sar);
            }
        }
    }

    binder_status_t handle_modem_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) send_ack(slots_[slot].modem, 13u);
        note_aidl_success();

        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;
        if (ps.internal_only || ps.client_fd < 0) return 0;

        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 3u) { /* getBasebandVersionResponse */
            struct dijun_ril_string_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                read_parcel_cstr(api_, in, m.text, sizeof(m.text));
                pthread_mutex_lock(&mu_);
                copy_str(cache_bb_, sizeof(cache_bb_), m.text);
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 17u) { /* getImeiResponse */
            struct dijun_ril_string_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            int32_t opt_flag = 0;
            if (hril_err == 0 && api_.readInt32(in, &opt_flag) == 0 && opt_flag != 0) {
                int32_t st = api_.getDataPos(in);
                int32_t psz = 0;
                if (api_.readInt32(in, &psz) == 0 && psz >= 4) {
                    int32_t imei_type = 0;
                    char imei[64]{};
                    char svn[32]{};
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &imei_type);
                    if (api_.getDataPos(in) - st < psz) read_parcel_cstr(api_, in, imei, sizeof(imei));
                    if (api_.getDataPos(in) - st < psz) read_parcel_cstr(api_, in, svn, sizeof(svn));
                    (void)api_.setDataPos(in, st + psz);
                    copy_str(m.text, sizeof(m.text),
                             (ps.opcode == DIJUN_RIL_OP_GET_IMEISV && svn[0]) ? svn : imei);
                    if (imei[0]) {
                        pthread_mutex_lock(&mu_);
                        copy_str(cache_imei_[ps.slot], sizeof(cache_imei_[ps.slot]), imei);
                        pthread_mutex_unlock(&mu_);
                    }
                }
            }
            if (hril_err != 0 || !m.text[0]) {
                AtFallbackOps fb{};
                char cached_imei[32]{};
                pthread_mutex_lock(&mu_);
                copy_str(cached_imei, sizeof(cached_imei),
                         cache_imei_[ps.slot][0] ? cache_imei_[ps.slot] : cache_imei_[0]);
                fb = at_fallback_;
                pthread_mutex_unlock(&mu_);
                if (!cached_imei[0] && ps.slot == 0 && fb.get_imei) {
                    if (fb.get_imei(fb.ctx, ps.slot, cached_imei, sizeof(cached_imei)) && cached_imei[0]) {
                        pthread_mutex_lock(&mu_);
                        copy_str(cache_imei_[0], sizeof(cache_imei_[0]), cached_imei);
                        pthread_mutex_unlock(&mu_);
                    }
                }
                if (cached_imei[0]) {
                    if (ps.opcode == DIJUN_RIL_OP_GET_IMEISV && strlen(cached_imei) >= 14) {
                        snprintf(m.text, sizeof(m.text), "%.14s01", cached_imei);
                    } else {
                        copy_str(m.text, sizeof(m.text), cached_imei);
                    }
                    m.base.hril_error = kHrilErrSuccess;
                    RIL_LOGI("slot%d getImei fallback succeeded len=%zu", ps.slot, strlen(m.text));
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else {
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

    binder_status_t handle_modem_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        (void)api_.readInt32(in, &ind_type);
        if (ind_type == 1) send_ack(slots_[slot].modem, 13u);
        note_aidl_success();
        if (code == 4u) { /* radioStateChanged */
            int32_t rstate = 0;
            if (api_.readInt32(in, &rstate) == 0) {
                int32_t mapped = (rstate == 10 || rstate == 1) ? 1 : 0;
                bool changed = false;
                pthread_mutex_lock(&mu_);
                changed = (!last_notified_radio_valid_[slot] || last_notified_radio_[slot] != mapped);
                cache_radio_[slot] = mapped;
                cache_radio_valid_[slot] = true;
                if (changed) {
                    last_notified_radio_[slot] = mapped;
                    last_notified_radio_valid_[slot] = true;
                }
                pthread_mutex_unlock(&mu_);
                /* #10B: Suppress unchanged radioStateChanged re-broadcast (stops Slot 1
                 * 3.003s GetRadioState:0 + OHOS.RunningLock.Background.Phone storm). */
                if (changed) {
                    struct dijun_ril_scalar_msg ev {};
                    ev.base = {slot, 0, 0, 0};
                    ev.value0 = mapped;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_RADIO_STATE_CHANGED, &ev, sizeof(ev));
                }
            }
        } else if (code == 5u) { /* rilConnected */
            RIL_LOGI("slot%d received IRadioModemIndication::rilConnected", slot);
            (void)send_radio_power(slot, true);
            send_internal_get_icc_card_status(slot);
        }
        return 0;
    }

    binder_status_t handle_sim_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) send_ack(slots_[slot].sim, 20u);
        note_aidl_success();

        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;

        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 10u) { /* getIccCardStatusResponse */
            struct dijun_ril_sim_status_msg m {};
            if (ri.error == 11) {
                /* Physical no-SIM slot: RadioError::SIM_ABSENT maps to HRIL_SIM_NOT_INSERTED (0) */
                hril_err = kHrilErrSuccess;
                m.base = {ps.slot, ps.ril_serial, ps.ril_request, kHrilErrSuccess};
                m.index = ps.slot;
                m.sim_state = kSimNotInserted;
                m.sim_type = 0;
                int32_t prev_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                prev_sim = cache_sim_[ps.slot];
                cache_sim_[ps.slot] = kSimNotInserted;
                cache_sim_probed_[ps.slot] = true;
                cache_aid_[ps.slot][0] = '\0';
                cache_iccid_[ps.slot][0] = '\0';
                cache_app_type_[ps.slot] = 0;
                pthread_mutex_unlock(&mu_);
                handle_slot_sim_absent_cleanup(ps.slot);
                if (prev_sim != kSimNotInserted) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &m, sizeof(m));
                }
                if (!ps.internal_only && ps.client_fd >= 0) {
                    hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
                }
                return 0;
            }
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            int32_t non_null = 0;
            if (hril_err == 0 && api_.readInt32(in, &non_null) == 0 && non_null != 0) {
                int32_t st = api_.getDataPos(in);
                int32_t psz = 0;
                if (api_.readInt32(in, &psz) == 0 && psz >= 4) {
                    int32_t card_state = 0;
                    int32_t pin_state = 0;
                    int32_t gsm_idx = -1, cdma_idx = -1, ims_idx = -1;
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &card_state);
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &pin_state);
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &gsm_idx);
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &cdma_idx);
                    if (api_.getDataPos(in) - st < psz) api_.readInt32(in, &ims_idx);
                    /* Parse AppStatus[] array cleanly and extract primary USIM/CSIM/SIM aidPtr.
                     * Verified AppStatus::readFromParcel (android.hardware.radio.sim-V3-ndk.so:0x14264..0x142f0):
                     *   +0x00 int32 appType, +0x04 int32 appState, +0x08 int32 persoSubstate, +0x10 string aidPtr */
                    int32_t app_cnt = 0;
                    int32_t app_type = 0;
                    int32_t app_state = 0;
                    char sel_aid[64]{};
                    bool have_gsm_app = false;
                    int32_t first_type = 0, first_state = 0;
                    char first_aid[64]{};
                    int32_t usim_type = 0, usim_state = 0;
                    char usim_aid[64]{};
                    int32_t csim_type = 0, csim_state = 0;
                    char csim_aid[64]{};

                    if (api_.getDataPos(in) - st < psz && api_.readInt32(in, &app_cnt) == 0 &&
                        app_cnt >= 0 && app_cnt <= 32) {
                        for (int32_t i = 0; i < app_cnt; ++i) {
                            int32_t ann = 0;
                            if (api_.readInt32(in, &ann) != 0) break;
                            if (ann != 0) {
                                int32_t ast = api_.getDataPos(in);
                                int32_t apsz = 0;
                                if (api_.readInt32(in, &apsz) != 0 || apsz < 4) break;
                                int32_t cur_type = 0, cur_state = 0, cur_perso = 0;
                                char cur_aid[64]{};
                                if (api_.getDataPos(in) - ast < apsz) api_.readInt32(in, &cur_type);
                                if (api_.getDataPos(in) - ast < apsz) api_.readInt32(in, &cur_state);
                                if (api_.getDataPos(in) - ast < apsz) api_.readInt32(in, &cur_perso);
                                if (api_.getDataPos(in) - ast < apsz) read_parcel_cstr(api_, in, cur_aid, sizeof(cur_aid));
                                (void)cur_perso;
                                (void)api_.setDataPos(in, ast + apsz);

                                if (i == 0) {
                                    first_type = cur_type;
                                    first_state = cur_state;
                                    copy_str(first_aid, sizeof(first_aid), cur_aid);
                                }
                                if (i == gsm_idx) {
                                    have_gsm_app = true;
                                    app_type = cur_type;
                                    app_state = cur_state;
                                    copy_str(sel_aid, sizeof(sel_aid), cur_aid);
                                }
                                if (cur_type == 2 && !usim_aid[0]) {
                                    usim_type = cur_type;
                                    usim_state = cur_state;
                                    copy_str(usim_aid, sizeof(usim_aid), cur_aid);
                                }
                                if ((cur_type == 4 || cur_type == 1) && !csim_aid[0]) {
                                    csim_type = cur_type;
                                    csim_state = cur_state;
                                    copy_str(csim_aid, sizeof(csim_aid), cur_aid);
                                }
                            }
                        }
                    }

                    if (!have_gsm_app) {
                        if (usim_type != 0) {
                            app_type = usim_type;
                            app_state = usim_state;
                            copy_str(sel_aid, sizeof(sel_aid), usim_aid);
                        } else if (csim_type != 0) {
                            app_type = csim_type;
                            app_state = csim_state;
                            copy_str(sel_aid, sizeof(sel_aid), csim_aid);
                        } else {
                            app_type = first_type;
                            app_state = first_state;
                            copy_str(sel_aid, sizeof(sel_aid), first_aid);
                        }
                    } else if (!sel_aid[0]) {
                        if (usim_aid[0]) copy_str(sel_aid, sizeof(sel_aid), usim_aid);
                        else if (csim_aid[0]) copy_str(sel_aid, sizeof(sel_aid), csim_aid);
                        else if (first_aid[0]) copy_str(sel_aid, sizeof(sel_aid), first_aid);
                    }

                    char atr[64]{};
                    if (api_.getDataPos(in) - st < psz) read_parcel_cstr(api_, in, atr, sizeof(atr));
                    if (api_.getDataPos(in) - st < psz) read_parcel_cstr(api_, in, m.iccid, sizeof(m.iccid));
                    (void)api_.setDataPos(in, st + psz);

                    m.index = ps.slot;
                    if (card_state == 0) {
                        m.sim_state = kSimNotInserted;
                        m.sim_type = 0;
                        sel_aid[0] = '\0';
                    } else if (card_state == 1) {
                        if (app_state == 2) m.sim_state = kSimPin;
                        else if (app_state == 3) m.sim_state = kSimPuk;
                        else if (app_state == 4) m.sim_state = kSimNetworkLock;
                        else if (app_state == 5 || app_cnt > 0 || m.iccid[0]) m.sim_state = kSimReady;
                        else m.sim_state = kSimNotReady;
                        m.sim_type = (app_type > 0) ? app_type : 2;
                    } else {
                        m.sim_state = kSimNotReady;
                    }
                    int32_t prev_sim = kSimNotInserted;
                    bool iccid_swapped = false;
                    pthread_mutex_lock(&mu_);
                    prev_sim = cache_sim_[ps.slot];
                    if (card_state != 0 && is_valid_iccid_str(m.iccid) &&
                        last_seen_iccid_[ps.slot][0] != '\0' &&
                        strcmp(last_seen_iccid_[ps.slot], m.iccid) != 0) {
                        iccid_swapped = true;
                    }
                    cache_sim_[ps.slot] = m.sim_state;
                    cache_sim_probed_[ps.slot] = true;
                    cache_app_type_[ps.slot] = m.sim_type;
                    if (card_state == 0) {
                        cache_aid_[ps.slot][0] = '\0';
                        cache_iccid_[ps.slot][0] = '\0';
                    } else {
                        if (sel_aid[0]) {
                            copy_str(cache_aid_[ps.slot], sizeof(cache_aid_[ps.slot]), sel_aid);
                        }
                        if (is_valid_iccid_str(m.iccid)) {
                            copy_str(cache_iccid_[ps.slot], sizeof(cache_iccid_[ps.slot]), m.iccid);
                            copy_str(last_seen_iccid_[ps.slot], sizeof(last_seen_iccid_[ps.slot]), m.iccid);
                        }
                    }
                    pthread_mutex_unlock(&mu_);

                    if (sel_aid[0]) {
                        RIL_LOGI("slot%d CardStatus: simState=%d simType=%d gsmIdx=%d aid_len=%zu swap=%d",
                                 ps.slot, m.sim_state, m.sim_type, gsm_idx, strlen(sel_aid), iccid_swapped ? 1 : 0);
                    }

                    /* SIM Hot-Plug Zero-Reboot Recovery:
                     * If a different SIM card (new ICCID) is hot-swapped into the slot without
                     * an intermediate SIM_ABSENT window, purge stale AID/IMSI/PDP/IMS state first. */
                    if (iccid_swapped && m.sim_state == kSimReady) {
                        handle_slot_sim_absent_cleanup(ps.slot);
                        pthread_mutex_lock(&mu_);
                        cache_sim_[ps.slot] = kSimReady;
                        cache_app_type_[ps.slot] = m.sim_type;
                        if (sel_aid[0]) copy_str(cache_aid_[ps.slot], sizeof(cache_aid_[ps.slot]), sel_aid);
                        if (is_valid_iccid_str(m.iccid)) {
                            copy_str(cache_iccid_[ps.slot], sizeof(cache_iccid_[ps.slot]), m.iccid);
                            copy_str(last_seen_iccid_[ps.slot], sizeof(last_seen_iccid_[ps.slot]), m.iccid);
                        }
                        sim_hotplug_recovery_count_[ps.slot]++;
                        pthread_mutex_unlock(&mu_);
                    }

                    /* Dual-SIM: Once SIM READY (OHOS 1) is confirmed on slot0 OR slot1,
                     * activate UICC applications, radio power, data profiles, reg poll, and IMS! */
                    if (m.sim_state == kSimNotInserted) {
                        handle_slot_sim_absent_cleanup(ps.slot);
                        if (prev_sim != kSimNotInserted) {
                            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &m, sizeof(m));
                        }
                    }
                    if (m.sim_state == kSimReady) {
                        SlotHandle &sh = slots_[ps.slot];
                        bool do_uicc = !sh.uicc_apps_enabled_sent || iccid_swapped;
                        bool do_pwr = !sh.power_on_after_sim_ready_sent || iccid_swapped;
                        if (prev_sim == kSimNotInserted && !iccid_swapped) {
                            pthread_mutex_lock(&mu_);
                            sim_hotplug_recovery_count_[ps.slot]++;
                            pthread_mutex_unlock(&mu_);
                        }
                        if (do_uicc) {
                            sh.uicc_apps_enabled_sent = true;
                            (void)send_enable_uicc_applications(ps.slot, true);
                        }
                        if (do_pwr) {
                            sh.power_on_after_sim_ready_sent = true;
                            (void)send_radio_power(ps.slot, true);
                        }
                        if (prev_sim != kSimReady || iccid_swapped) {
                            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &m, sizeof(m));
                        }
                        if (sh.data && sh.data_resp && (!sh.data_profiles_pushed || iccid_swapped)) {
                            sh.data_profiles_pushed = true;
                            sh.last_data_allowed = 1;
                            (void)send_data_allowed(ps.slot, true);
                            (void)send_data_profile(ps.slot);
                        }
                        send_internal_reg_status_poll(ps.slot);
                        if (bridge_ims_is_enabled()) {
                            ensure_ims_pdn_and_reg(ps.slot);
                        }
                    }
                }
            }
            if (!ps.internal_only && ps.client_fd >= 0) {
                hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            }
        } else if (code == 11u) { /* getImsiForAppResponse */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_string_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                read_parcel_cstr(api_, in, m.text, sizeof(m.text));
            }
            if (hril_err != 0 || !m.text[0]) {
                AtFallbackOps fb{};
                int32_t cur_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                cur_sim = cache_sim_[ps.slot];
                pthread_mutex_unlock(&mu_);
                /* Only fall back to shared /dev/wwanD0AT AT+CIMI on primary ready slot 0 */
                if (ps.slot == 0 && cur_sim == kSimReady &&
                    fb.get_imsi && fb.get_imsi(fb.ctx, ps.slot, m.text, sizeof(m.text)) && m.text[0]) {
                    m.base.hril_error = kHrilErrSuccess;
                    RIL_LOGI("slot%d getImsiForApp failed (radio_err=%d) -> AT+CIMI fallback succeeded",
                             ps.slot, ri.error);
                }
            }
            if (hril_err == 0 && m.text[0]) {
                pthread_mutex_lock(&mu_);
                copy_str(cache_imsi_[ps.slot], sizeof(cache_imsi_[ps.slot]), m.text);
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 15u) { /* iccIoForAppResponse (verified 0x2627c: mov w1,#0xf) */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_sim_io_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool pres = false;
            int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &m.sw1);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &m.sw2);
                if (api_.getDataPos(in) < end) (void)read_parcel_cstr(api_, in, m.response, sizeof(m.response));
                (void)api_.setDataPos(in, end);
            }
            if (hril_err != 0 && m.sw1 == 0 && m.sw2 == 0 &&
                ps.payload_len >= sizeof(struct dijun_ril_sim_io_req)) {
                AtFallbackOps fb{};
                int32_t cur_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                cur_sim = cache_sim_[ps.slot];
                pthread_mutex_unlock(&mu_);
                if (cur_sim == kSimReady && fb.sim_io) {
                    struct dijun_ril_sim_io_req io {};
                    memcpy(&io, ps.payload, sizeof(io));
                    sanitize_sim_io_req(&io);
                    if (fb.sim_io(fb.ctx, ps.slot, io, &m.sw1, &m.sw2, m.response, sizeof(m.response))) {
                        m.base.hril_error = kHrilErrSuccess;
                    }
                } else if (cur_sim != kSimReady) {
                    RIL_LOGW("[SIM-IO-GUARD] slot=%d iccIoForApp failed (radio_err=%d) -> blocked AT sim_io fallback (sim_state=%d != READY)",
                             ps.slot, ri.error, cur_sim);
                }
            }
            if (ps.opcode == DIJUN_RIL_OP_GET_ICCID) {
                struct dijun_ril_string_msg sm {};
                sm.base = {ps.slot, ps.ril_serial, ps.ril_request, m.base.hril_error};
                if (m.base.hril_error == 0 && m.response[0]) {
                    bcd_iccid_hex_to_ascii(m.response, sm.text, sizeof(sm.text));
                }
                if (is_valid_iccid_str(sm.text)) {
                    pthread_mutex_lock(&mu_);
                    copy_str(cache_iccid_[ps.slot], sizeof(cache_iccid_[ps.slot]), sm.text);
                    pthread_mutex_unlock(&mu_);
                    sm.base.hril_error = kHrilErrSuccess;
                } else {
                    sm.text[0] = '\0';
                    if (sm.base.hril_error == 0) sm.base.hril_error = kHrilErrInvalidResponse;
                }
                hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &sm, sizeof(sm));
            } else if (ps.opcode == DIJUN_RIL_OP_GET_SIM_MATCHED_FILE) {
                int32_t fid = 0;
                if (ps.payload_len >= sizeof(struct dijun_ril_sim_io_req)) {
                    struct dijun_ril_sim_io_req io {};
                    memcpy(&io, ps.payload, sizeof(io));
                    fid = io.file_id;
                }
                m.file_id = fid;
                if (m.base.hril_error == 0 && m.sw1 == 0x90 && m.sw2 == 0x00 && m.response[0] != '\0') {
                    m.hit = 1;
                } else {
                    m.base.hril_error = kHrilErrSuccess;
                    m.hit = 0;
                    m.sw1 = 0;
                    m.sw2 = 0;
                    m.response[0] = '\0';
                }
                hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            } else {
                hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            }
        } else if (code == 9u) { /* getFacilityLockForAppResponse (verified 0x25548: mov w1,#0x9) */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_scalar_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            char fac[16] = "SC";
            if (ps.payload_len >= sizeof(struct dijun_ril_sim_lock_req)) {
                struct dijun_ril_sim_lock_req lr {};
                memcpy(&lr, ps.payload, sizeof(lr));
                lr.fac[sizeof(lr.fac) - 1] = '\0';
                if (lr.fac[0]) {
                    copy_str(fac, sizeof(fac), lr.fac);
                }
            }
            int32_t raw_val = 0;
            if (hril_err == 0 && api_.readInt32(in, &raw_val) == 0) {
                m.value0 = decode_facility_lock_status(fac, raw_val);
                RIL_LOGI("slot%d getFacilityLockForApp fac=%s raw=%d -> lock=%d",
                         ps.slot, fac, raw_val, m.value0);
            } else if (hril_err != 0) {
                AtFallbackOps fb{};
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                pthread_mutex_unlock(&mu_);
                int32_t fb_status = 0;
                bool fb_ok = false;
                if (fb.sim_lock && ps.payload_len >= sizeof(struct dijun_ril_sim_lock_req)) {
                    struct dijun_ril_sim_lock_req lr {};
                    memcpy(&lr, ps.payload, sizeof(lr));
                    lr.fac[sizeof(lr.fac) - 1] = '\0';
                    lr.passwd[sizeof(lr.passwd) - 1] = '\0';
                    fb_ok = fb.sim_lock(fb.ctx, ps.slot, lr, &fb_status);
                }
                if (fb_ok) {
                    m.base.hril_error = kHrilErrSuccess;
                    m.value0 = decode_facility_lock_status(fac, fb_status);
                } else if (ri.error == 2 || ri.error == 6) {
                    /* Safe unlocked default when facility lock query is unsupported on unlocked SIM */
                    m.base.hril_error = kHrilErrSuccess;
                    m.value0 = 0;
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 16u) { /* iccOpenLogicalChannelResponse (verified sim-V3-ndk.so) */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_sim_open_ch_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            /* Always read channelId & selectResponse bytes even when hril_err != 0 so card SW1/SW2
             * (e.g. 6A 82 File/AID Not Found or 6A 81 Function Not Supported) is preserved to OHOS! */
            int32_t ch_id = 0;
            (void)api_.readInt32(in, &ch_id);
            uint8_t sel_bytes[260]{};
            size_t sel_len = 0;
            (void)read_parcel_byte_array(api_, in, sel_bytes, sizeof(sel_bytes), &sel_len);
            m.channel_id = (hril_err == 0) ? ch_id : 0;
            if (sel_len >= 2u) {
                m.sw1 = static_cast<int32_t>(sel_bytes[sel_len - 2u]);
                m.sw2 = static_cast<int32_t>(sel_bytes[sel_len - 1u]);
                size_t body_len = sel_len - 2u;
                if (body_len > 258u) body_len = 258u;
                m.select_resp_len = static_cast<uint32_t>(body_len);
                hex_encode_upper(sel_bytes, body_len, m.select_resp_hex, sizeof(m.select_resp_hex));
            } else if (hril_err == 0) {
                m.sw1 = (ch_id > 0) ? 0x90 : 0;
                m.sw2 = 0x00;
                m.select_resp_len = 0u;
            }
            if (hril_err == 0 && ch_id > 0) {
                char aid_copy[64]{};
                if (ps.payload_len >= sizeof(struct dijun_ril_sim_open_ch_req)) {
                    struct dijun_ril_sim_open_ch_req oq {};
                    memcpy(&oq, ps.payload, sizeof(oq));
                    oq.aid[sizeof(oq.aid) - 1] = '\0';
                    copy_str(aid_copy, sizeof(aid_copy), oq.aid);
                }
                pthread_mutex_lock(&mu_);
                size_t target_idx = kMaxLogicalChannelsPerSlot;
                size_t oldest_idx = 0;
                int64_t oldest_ts = INT64_MAX;
                for (size_t i = 0; i < kMaxLogicalChannelsPerSlot; ++i) {
                    if (!logical_ch_[ps.slot][i].used || logical_ch_[ps.slot][i].channel_id == ch_id) {
                        target_idx = i;
                        break;
                    }
                    if (logical_ch_[ps.slot][i].last_used_ms < oldest_ts) {
                        oldest_ts = logical_ch_[ps.slot][i].last_used_ms;
                        oldest_idx = i;
                    }
                }
                if (target_idx == kMaxLogicalChannelsPerSlot) {
                    target_idx = oldest_idx;
                }
                logical_ch_[ps.slot][target_idx].used = true;
                logical_ch_[ps.slot][target_idx].channel_id = ch_id;
                logical_ch_[ps.slot][target_idx].owner_fd = ps.client_fd;
                logical_ch_[ps.slot][target_idx].last_used_ms = monotonic_ms();
                copy_str(logical_ch_[ps.slot][target_idx].aid, sizeof(logical_ch_[ps.slot][target_idx].aid), aid_copy);
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 18u) { /* iccTransmitApduLogicalChannelResponse (verified sim-V3-ndk.so) */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_sim_io_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool pres = false;
            int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &m.sw1);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &m.sw2);
                if (api_.getDataPos(in) < end) (void)read_parcel_cstr(api_, in, m.response, sizeof(m.response));
                (void)api_.setDataPos(in, end);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 14u) { /* iccCloseLogicalChannelResponse */
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        } else {
            if (ps.internal_only || ps.client_fd < 0) return 0;
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

    binder_status_t handle_sim_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        (void)api_.readInt32(in, &ind_type);
        if (ind_type == 1) send_ack(slots_[slot].sim, 20u);
        note_aidl_success();
        if (code == 6u) { /* simStatusChanged */
            struct dijun_ril_sim_status_msg ev {};
            ev.base.slot_id = slot;
            ev.index = slot;
            pthread_mutex_lock(&mu_);
            ev.sim_state = cache_sim_[slot];
            pthread_mutex_unlock(&mu_);
            ev.sim_type = (ev.sim_state == kSimReady) ? 2 : 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &ev, sizeof(ev));
            /* Refresh card status so SIM READY triggers enableUiccApplications + setRadioPower */
            send_internal_get_icc_card_status(slot);
        }
        return 0;
    }

    bool parse_signal_strength(const AParcel *in, struct dijun_ril_signal_msg *out)
    {
        bool ss_present = false;
        int32_t ss_end = 0;
        if (!read_nullable_parcelable_begin(api_, in, &ss_present, &ss_end) || !ss_present) {
            return false;
        }
        /* Zero entire signal payload (preserving out->base) so uncamped RATs stay 0,
         * matching donor libril_vendor.z.so:0x27ed0 and preventing OHOS size=5 rejection. */
        struct dijun_ril_resp_base saved_base = out->base;
        memset(out, 0, sizeof(*out));
        out->base = saved_base;

        /* 1. gsm */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end)) {
                if (pres) {
                    int32_t sig = 99, ber = 99;
                    if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &sig);
                    if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ber);
                    if (sig != INT32_MAX && sig != 99 && sig > 0 && sig <= 63) {
                        out->gw_rxlev = sig;
                        out->gw_ber = (ber != INT32_MAX && ber != 99 && ber >= 0 && ber <= 7) ? ber : 0;
                    }
                    (void)api_.setDataPos(in, end);
                }
            }
        }
        /* 2. cdma */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                int32_t dbm = INT32_MAX, ecio = INT32_MAX;
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &dbm);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ecio);
                int32_t v_dbm = parse_valid_cdma_dbm(dbm);
                if (v_dbm != 0) {
                    out->cdma_rssi = v_dbm;
                    out->cdma_ecno = parse_valid_cdma_ecio(ecio);
                }
                (void)api_.setDataPos(in, end);
            }
        }
        /* 3. evdo */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                (void)api_.setDataPos(in, end);
            }
        }
        /* 4. lte */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                int32_t sig = 99, rsrp = INT32_MAX, rsrq = INT32_MAX, rssnr = INT32_MAX;
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &sig);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rsrp);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rsrq);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rssnr);
                int32_t v_rsrp = parse_valid_rsrp_dbm(rsrp);
                if (v_rsrp != 0) {
                    out->lte_rxlev = (sig != INT32_MAX && sig != 99 && sig > 0 && sig <= 63) ? sig : 0;
                    out->lte_rsrp = v_rsrp;
                    out->lte_rsrq = parse_valid_rsrq_db(rsrq);
                    out->lte_snr = parse_valid_sinr_val(rssnr);
                }
                (void)api_.setDataPos(in, end);
            }
        }
        /* 5. tdscdma */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                int32_t sig = 99, ber = 99, rscp = INT32_MAX;
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &sig);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ber);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rscp);
                (void)sig; (void)ber;
                int32_t v_rscp = parse_valid_rsrp_dbm(rscp);
                if (v_rscp != 0) {
                    out->tdscdma_rscp = v_rscp;
                }
                (void)api_.setDataPos(in, end);
            }
        }
        /* 6. wcdma */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                int32_t sig = 99, ber = 99, rscp = INT32_MAX, ecno = INT32_MAX;
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &sig);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ber);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rscp);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ecno);
                int32_t v_rscp = parse_valid_rsrp_dbm(rscp);
                if (v_rscp != 0) {
                    out->wcdma_rxlev = (sig != INT32_MAX && sig != 99 && sig > 0 && sig <= 63) ? sig : 0;
                    out->wcdma_ber = (ber != INT32_MAX && ber != 99 && ber >= 0 && ber <= 7) ? ber : 0;
                    out->wcdma_rscp = v_rscp;
                    out->wcdma_ecio = parse_valid_rsrq_db(ecno);
                }
                (void)api_.setDataPos(in, end);
            }
        }
        /* 7. nr */
        if (api_.getDataPos(in) < ss_end) {
            bool pres = false; int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &end) && pres) {
                int32_t ss_rsrp = INT32_MAX, ss_rsrq = INT32_MAX, ss_sinr = INT32_MAX;
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ss_rsrp);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ss_rsrq);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ss_sinr);
                int32_t v_rsrp = parse_valid_rsrp_dbm(ss_rsrp);
                if (v_rsrp != 0) {
                    out->nr_rsrp = v_rsrp;
                    out->nr_rsrq = parse_valid_rsrq_db(ss_rsrq);
                    out->nr_sinr = parse_valid_sinr_val(ss_sinr);
                }
                (void)api_.setDataPos(in, end);
            }
        }
        enforce_max_two_rats(out);
        (void)api_.setDataPos(in, ss_end);
        return true;
    }

    bool parse_reg_state_result(const AParcel *in, struct dijun_ril_reg_status_msg *out,
                                struct dijun_ril_cell_info_msg *out_cell = nullptr)
    {
        bool rs_present = false;
        int32_t rs_end = 0;
        if (!read_nullable_parcelable_begin(api_, in, &rs_present, &rs_end) || !rs_present) {
            return false;
        }
        int32_t reg_state = 0, rat = 0, reason = 0;
        if (api_.getDataPos(in) < rs_end) (void)api_.readInt32(in, &reg_state);
        if (api_.getDataPos(in) < rs_end) (void)api_.readInt32(in, &rat);
        if (api_.getDataPos(in) < rs_end) (void)api_.readInt32(in, &reason);
        (void)reason;

        out->notify_mode = 2;
        out->reg_status = reg_state;
        out->radio_technology = map_android_rat_to_hril(rat);
        if (out->radio_technology == kTechNr) {
            out->is_endc_available = 1;
            out->is_nr_available = 1;
        }
        if (out_cell) {
            memset(out_cell, 0, sizeof(*out_cell));
            out_cell->base.slot_id = out->base.slot_id;
        }

        /* CellIdentity wrapper: non_null int32 + union tag (no outer parcelable size on union) */
        if (api_.getDataPos(in) < rs_end) {
            int32_t ci_non_null = 0;
            if (api_.readInt32(in, &ci_non_null) == 0 && ci_non_null != 0) {
                int32_t ci_tag = 0;
                if (api_.readInt32(in, &ci_tag) == 0) {
                    if (ci_tag == 0) {
                        bool noinit = false;
                        (void)api_.readBool(in, &noinit);
                    } else {
                        bool sub_pres = false;
                        int32_t sub_end = 0;
                        if (read_nullable_parcelable_begin(api_, in, &sub_pres, &sub_end) && sub_pres) {
                            char tmp_mcc[16]{}, tmp_mnc[16]{};
                            if (ci_tag == 1 || ci_tag == 2 || ci_tag == 3) { /* gsm/wcdma/tdscdma */
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mcc, sizeof(tmp_mcc));
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mnc, sizeof(tmp_mnc));
                                int32_t lac = 0, cid = 0, arfcn = 0;
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &lac);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &cid);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &arfcn);
                                if (lac != INT32_MAX) out->lac_code = lac;
                                if (cid != INT32_MAX) out->cell_id = cid;
                                if (out_cell && (reg_state == 1 || reg_state == 5) && tmp_mcc[0]) {
                                    out_cell->valid = 1;
                                    out_cell->rat_type = (ci_tag == 1) ? 1 : ((ci_tag == 3) ? 4 : 3);
                                    out_cell->mcc = atoi(tmp_mcc);
                                    out_cell->mnc = atoi(tmp_mnc);
                                    out_cell->tac = (lac != INT32_MAX) ? lac : 0;
                                    out_cell->cell_id = (cid != INT32_MAX) ? cid : 0;
                                    out_cell->arfcn = (arfcn != INT32_MAX) ? arfcn : 0;
                                    out_cell->cell_time_ns = monotonic_ns();
                                }
                            } else if (ci_tag == 5) { /* lte */
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mcc, sizeof(tmp_mcc));
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mnc, sizeof(tmp_mnc));
                                int32_t ci = 0, pci = 0, tac = 0, earfcn = 0;
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &ci);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &pci);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &tac);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &earfcn);
                                if (ci != INT32_MAX) out->cell_id = ci;
                                if (tac != INT32_MAX) out->lac_code = tac;
                                if (out_cell && (reg_state == 1 || reg_state == 5) && tmp_mcc[0]) {
                                    out_cell->valid = 1;
                                    out_cell->rat_type = 5;
                                    out_cell->mcc = atoi(tmp_mcc);
                                    out_cell->mnc = atoi(tmp_mnc);
                                    out_cell->cell_id = (ci != INT32_MAX) ? ci : 0;
                                    out_cell->pci = (pci != INT32_MAX) ? pci : 0;
                                    out_cell->tac = (tac != INT32_MAX) ? tac : 0;
                                    out_cell->arfcn = (earfcn != INT32_MAX) ? earfcn : 0;
                                    out_cell->cell_time_ns = monotonic_ns();
                                }
                            } else if (ci_tag == 6) { /* nr */
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mcc, sizeof(tmp_mcc));
                                if (api_.getDataPos(in) < sub_end) (void)read_parcel_cstr(api_, in, tmp_mnc, sizeof(tmp_mnc));
                                int64_t nci = 0;
                                int32_t pci = 0, tac = 0, nrarfcn = 0;
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt64(in, &nci);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &pci);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &tac);
                                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &nrarfcn);
                                if (nci != INT64_MAX) out->cell_id = nci;
                                if (tac != INT32_MAX) out->lac_code = tac;
                                if (out_cell && (reg_state == 1 || reg_state == 5) && tmp_mcc[0]) {
                                    out_cell->valid = 1;
                                    out_cell->rat_type = 6;
                                    out_cell->mcc = atoi(tmp_mcc);
                                    out_cell->mnc = atoi(tmp_mnc);
                                    out_cell->cell_id = (nci != INT64_MAX) ? nci : 0;
                                    out_cell->pci = (pci != INT32_MAX) ? pci : 0;
                                    out_cell->tac = (tac != INT32_MAX) ? tac : 0;
                                    out_cell->arfcn = (nrarfcn != INT32_MAX) ? nrarfcn : 0;
                                    out_cell->cell_time_ns = monotonic_ns();
                                }
                            }
                            (void)api_.setDataPos(in, sub_end);
                        }
                    }
                }
            }
        }

        if (api_.getDataPos(in) < rs_end) {
            char plmn[32]{};
            (void)read_parcel_cstr(api_, in, plmn, sizeof(plmn));
        }

        /* AccessTechnologySpecificInfo: non_null int32 + union tag */
        if (api_.getDataPos(in) < rs_end) {
            int32_t atsi_nn = 0;
            if (api_.readInt32(in, &atsi_nn) == 0 && atsi_nn != 0) {
                int32_t atsi_tag = 0;
                if (api_.readInt32(in, &atsi_tag) == 0) {
                    if (atsi_tag == 2) { /* eutranInfo */
                        bool eu_pres = false; int32_t eu_end = 0;
                        if (read_nullable_parcelable_begin(api_, in, &eu_pres, &eu_end) && eu_pres) {
                            bool lv_pres = false; int32_t lv_end = 0;
                            if (read_nullable_parcelable_begin(api_, in, &lv_pres, &lv_end) && lv_pres) {
                                (void)api_.setDataPos(in, lv_end);
                            }
                            if (api_.getDataPos(in) < eu_end) {
                                bool nr_pres = false; int32_t nr_end = 0;
                                if (read_nullable_parcelable_begin(api_, in, &nr_pres, &nr_end) && nr_pres) {
                                    bool b_endc = false, b_dc = false, b_nr = false;
                                    if (api_.getDataPos(in) < nr_end) (void)api_.readBool(in, &b_endc);
                                    if (api_.getDataPos(in) < nr_end) (void)api_.readBool(in, &b_dc);
                                    if (api_.getDataPos(in) < nr_end) (void)api_.readBool(in, &b_nr);
                                    out->is_endc_available = b_endc ? 1 : 0;
                                    out->is_dc_nr_restricted = b_dc ? 1 : 0;
                                    out->is_nr_available = b_nr ? 1 : 0;
                                    (void)api_.setDataPos(in, nr_end);
                                }
                            }
                            (void)api_.setDataPos(in, eu_end);
                        }
                    } else if (atsi_tag == 3) { /* ngranNrVopsInfo (5G SA) */
                        out->is_nr_available = 1;
                        out->is_endc_available = 1;
                    }
                }
            }
        }

        (void)api_.setDataPos(in, rs_end);
        return true;
    }

    static const char *map_pdp_type_enum(int32_t t)
    {
        switch (t) {
        case 0: return "IP";
        case 1: return "IPV6";
        case 2: return "IPV4V6";
        case 3: return "PPP";
        case 4: return "NON_IP";
        case 5: return "UNSTRUCTURED";
        default: return "IPV4V6";
        }
    }

    bool parse_setup_data_call_result(const AParcel *in, struct dijun_ril_pdp_item_wire *out)
    {
        bool dc_present = false;
        int32_t dc_end = 0;
        if (!read_nullable_parcelable_begin(api_, in, &dc_present, &dc_end) || !dc_present) {
            return false;
        }
        memset(out, 0, sizeof(*out));
        int32_t cause = 0, cid = 0, active = 0, pdp_type = 2;
        int64_t retry = -1;
        if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &cause);
        if (api_.getDataPos(in) < dc_end) (void)api_.readInt64(in, &retry);
        if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &cid);
        if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &active);
        if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &pdp_type);
        if (api_.getDataPos(in) < dc_end) (void)read_parcel_cstr(api_, in, out->net_port_name, sizeof(out->net_port_name));

        out->reason = cause;
        out->retry_time = (retry > INT32_MAX || retry < INT32_MIN) ? -1 : static_cast<int32_t>(retry);
        out->cid = cid;
        out->active = active;
        out->pdu_session_id = cid;
        copy_str(out->type, sizeof(out->type), map_pdp_type_enum(pdp_type));

        /* LinkAddress[] (append all IPv4/IPv6 dual-stack addresses separated by space) */
        if (api_.getDataPos(in) < dc_end) {
            int32_t acnt = 0;
            if (api_.readInt32(in, &acnt) == 0 && acnt > 0 && acnt <= 64) {
                for (int32_t i = 0; i < acnt && api_.getDataPos(in) < dc_end; ++i) {
                    bool lp = false; int32_t lend = 0;
                    if (!read_nullable_parcelable_begin(api_, in, &lp, &lend)) break;
                    if (lp) {
                        char tmp[96]{};
                        if (api_.getDataPos(in) < lend) (void)read_parcel_cstr(api_, in, tmp, sizeof(tmp));
                        if (tmp[0]) append_space_token(out->address, sizeof(out->address), tmp);
                        (void)api_.setDataPos(in, lend);
                    }
                }
            }
        }
        auto read_str_array = [&](char *first_dst, size_t first_cap, char *sec_dst, size_t sec_cap,
                                  bool concat_all_to_first) {
            if (api_.getDataPos(in) >= dc_end) return;
            int32_t scnt = 0;
            if (api_.readInt32(in, &scnt) != 0 || scnt <= 0 || scnt > 64) return;
            for (int32_t i = 0; i < scnt && api_.getDataPos(in) < dc_end; ++i) {
                char tmp[96]{};
                if (!read_parcel_cstr(api_, in, tmp, sizeof(tmp))) break;
                if (!tmp[0]) continue;
                if (concat_all_to_first) {
                    if (first_dst) append_space_token(first_dst, first_cap, tmp);
                } else {
                    if (i == 0 && first_dst) copy_str(first_dst, first_cap, tmp);
                    else if (sec_dst) append_space_token(sec_dst, sec_cap, tmp);
                }
            }
        };
        read_str_array(out->dns, sizeof(out->dns), out->dns_sec, sizeof(out->dns_sec), false);
        read_str_array(out->gateway, sizeof(out->gateway), nullptr, 0, true);
        read_str_array(out->pcscf_prim, sizeof(out->pcscf_prim), out->pcscf_sec, sizeof(out->pcscf_sec), false);

        if (api_.getDataPos(in) < dc_end) {
            int32_t mv4 = 0, mv6 = 0;
            if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &mv4);
            if (api_.getDataPos(in) < dc_end) (void)api_.readInt32(in, &mv6);
            out->mtu = (mv4 > 0) ? mv4 : ((mv6 > 0) ? mv6 : 1500);
        }

        (void)api_.setDataPos(in, dc_end);
        return true;
    }

    binder_status_t handle_net_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) {
            pthread_mutex_lock(&mu_);
            AIBinder *ack_b = retain_slot_network_locked(slot);
            pthread_mutex_unlock(&mu_);
            send_ack(ack_b, 16u);
            release_retained_binder(ack_b);
        }
        note_aidl_success();
        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps, true)) return 0;
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (ps.internal_only) {
            if ((code == 8u || code == 15u) && hril_err == 0) {
                struct dijun_ril_reg_status_msg ev {};
                struct dijun_ril_cell_info_msg cell_ev {};
                ev.base.slot_id = ps.slot;
                ev.base.ril_request = (code == 8u) ? 2 : 1; /* 2=PS, 1=CS */
                ev.base.hril_error = kHrilErrSuccess;
                if (parse_reg_state_result(in, &ev, &cell_ev)) {
                    struct dijun_ril_cell_info_msg cells_snap[2]{};
                    bool emit_cell = false;
                    pthread_mutex_lock(&mu_);
                    if (code == 8u) {
                        cache_ps_reg_[ps.slot] = ev;
                        cache_ps_valid_[ps.slot] = true;
                    } else {
                        cache_cs_reg_[ps.slot] = ev;
                        cache_cs_valid_[ps.slot] = true;
                    }
                    if (cell_ev.valid) {
                        if (cache_signal_valid_[ps.slot]) {
                            cell_ev.rsrp = (cell_ev.rat_type == 6) ? cache_signal_[ps.slot].nr_rsrp
                                                                   : cache_signal_[ps.slot].lte_rsrp;
                            cell_ev.rsrq_or_sinr = (cell_ev.rat_type == 6) ? cache_signal_[ps.slot].nr_sinr
                                                                           : cache_signal_[ps.slot].lte_rsrq;
                        }
                        cache_cell_info_[ps.slot] = cell_ev;
                        cells_snap[0] = cache_cell_info_[0];
                        cells_snap[1] = cache_cell_info_[1];
                        emit_cell = true;
                    }
                    pthread_mutex_unlock(&mu_);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &ev, sizeof(ev));
                    if (emit_cell) {
                        cell_ev.base.slot_id = ps.slot;
                        export_nlp_cells_file(cells_snap);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_ev, sizeof(cell_ev));
                    }
                }
            }
            return 0;
        }
        if (ps.client_fd < 0) return 0;
        if (ps.nr_txn_id >= 0 && static_cast<size_t>(ps.nr_txn_id) < kMaxNrOptTxns) {
            /* Route ALL responses tied to a paired NrOptionTxn here BEFORE code dispatch so
             * cross-opcode or unrelated transaction codes can never stall or double-reply. */
            bool is_get = (ps.opcode == DIJUN_RIL_OP_GET_NR_OPTION_MODE);
            bool expected_dc = (ps.nr_txn_leg == 1u);
            transaction_code_t expected_code = is_get ? (expected_dc ? 16u : 42u)
                                                      : (expected_dc ? 27u : 43u);
            bool en = false;
            int32_t leg_err = (code == expected_code && ps.slot == slot)
                                  ? hril_err
                                  : kHrilErrInvalidResponse;
            if (is_get && leg_err == kHrilErrSuccess && api_.readBool(in, &en) != 0) {
                leg_err = kHrilErrInvalidResponse;
            }
            bool emit = false;
            bool rb_dc = false;
            bool rb_n1 = false;
            bool prev_nsa = false;
            bool prev_sa = false;
            AIBinder *net_binder = nullptr;
            NrOptionTxn snap{};
            int32_t out_mode = 0;
            int32_t out_err = kHrilErrSuccess;

            pthread_mutex_lock(&mu_);
            NrOptionTxn &tx = nr_opt_txns_[ps.nr_txn_id];
            if (tx.used && tx.gen == ps.nr_txn_gen && tx.slot == ps.slot &&
                tx.is_set == !is_get) {
                if (expected_dc) {
                    tx.dc_done = true;
                    tx.dc_err = leg_err;
                    tx.dc_enabled = en;
                } else {
                    tx.n1_done = true;
                    tx.n1_err = leg_err;
                    tx.n1_enabled = en;
                }
                if (tx.dc_done && tx.n1_done) {
                    snap = tx;
                    tx.used = false;
                    emit = true;
                    if (snap.dc_err == kHrilErrSuccess && snap.n1_err == kHrilErrSuccess) {
                        if (is_get) {
                            out_mode = (snap.dc_enabled && snap.n1_enabled) ? 3
                                       : (snap.n1_enabled ? 2 : (snap.dc_enabled ? 1 : 0));
                            cache_nr_option_mode_[snap.slot] = out_mode;
                            cache_dc_enabled_[snap.slot] = snap.dc_enabled;
                            cache_n1_enabled_[snap.slot] = snap.n1_enabled;
                            cache_nr_option_valid_[snap.slot] = true;
                            ++nr_opt_cache_gen_[snap.slot];
                        } else {
                            cache_nr_option_mode_[snap.slot] = snap.target_mode;
                            cache_dc_enabled_[snap.slot] = snap.want_nsa;
                            cache_n1_enabled_[snap.slot] = snap.want_sa;
                            cache_nr_option_valid_[snap.slot] = true;
                            ++nr_opt_cache_gen_[snap.slot];
                        }
                        out_err = kHrilErrSuccess;
                    } else {
                        /* Fail-closed: NEVER swallow InvalidResponse or GenericFailure. */
                        out_err = (snap.dc_err != kHrilErrSuccess) ? snap.dc_err : snap.n1_err;
                        out_mode = 0;
                        if (!is_get) {
                            bool dc_ok = (snap.dc_err == kHrilErrSuccess && snap.n1_err != kHrilErrSuccess);
                            bool n1_ok = (snap.n1_err == kHrilErrSuccess && snap.dc_err != kHrilErrSuccess);
                            if (dc_ok || n1_ok) {
                                prev_nsa = (snap.prev_mode == 1 || snap.prev_mode == 3);
                                prev_sa  = (snap.prev_mode == 2 || snap.prev_mode == 3);
                                bool need_dc_rb = dc_ok && (!snap.prev_mode_valid || prev_nsa != snap.want_nsa);
                                bool need_n1_rb = n1_ok && (!snap.prev_mode_valid || prev_sa != snap.want_sa);
                                if (snap.prev_mode_valid &&
                                    nr_opt_cache_gen_[snap.slot] == snap.prev_cache_gen &&
                                    slots_[snap.slot].network &&
                                    (need_dc_rb || need_n1_rb)) {
                                    net_binder = retain_slot_network_locked(snap.slot);
                                    rb_dc = need_dc_rb;
                                    rb_n1 = need_n1_rb;
                                } else if (need_dc_rb || need_n1_rb ||
                                           nr_opt_cache_gen_[snap.slot] != snap.prev_cache_gen) {
                                    cache_nr_option_valid_[snap.slot] = false;
                                    ++nr_opt_cache_gen_[snap.slot];
                                }
                            }
                        }
                    }
                }
            }
            pthread_mutex_unlock(&mu_);

            if (rb_dc) {
                binder_status_t rst = send_nr_dc_state(net_binder, next_internal_serial(), prev_nsa ? 1 : 2);
                if (rst != 0) {
                    invalidate_nr_cache_if_gen(snap.slot, snap.prev_cache_gen);
                }
                RIL_LOGW("[NR-OPT] slot=%d partial SET fail target=%d dc_err=%d n1_err=%d -> rollback DC=%d rc=%d",
                         snap.slot, snap.target_mode, snap.dc_err, snap.n1_err, prev_nsa ? 1 : 2,
                         static_cast<int>(rst));
            } else if (rb_n1) {
                binder_status_t rst = send_n1_mode_enabled(net_binder, next_internal_serial(), prev_sa);
                if (rst != 0) {
                    invalidate_nr_cache_if_gen(snap.slot, snap.prev_cache_gen);
                }
                RIL_LOGW("[NR-OPT] slot=%d partial SET fail target=%d dc_err=%d n1_err=%d -> rollback N1=%d rc=%d",
                         snap.slot, snap.target_mode, snap.dc_err, snap.n1_err, prev_sa ? 1 : 0,
                         static_cast<int>(rst));
            } else if (emit && !is_get && out_err != kHrilErrSuccess) {
                RIL_LOGW("[NR-OPT] slot=%d SET fail target=%d dc_err=%d n1_err=%d rollback=0",
                         snap.slot, snap.target_mode, snap.dc_err, snap.n1_err);
            }
            release_retained_binder(net_binder);
            if (emit) {
                if (is_get) {
                    struct dijun_ril_scalar_msg m {};
                    m.base = {snap.slot, snap.ril_serial, snap.ril_request, out_err};
                    m.value0 = out_mode;
                    hub_->SendResp(snap.client_fd, snap.seq_id, snap.opcode, 0, &m, sizeof(m));
                } else {
                    struct dijun_ril_resp_base eb {snap.slot, snap.ril_serial, snap.ril_request, out_err};
                    hub_->SendResp(snap.client_fd, snap.seq_id, snap.opcode, 0, &eb, sizeof(eb));
                }
            }
            return 0;
        }
        if (code == 2u) { /* getAllowedNetworkTypesBitmapResponse */
            struct dijun_ril_scalar_msg m {};
            int32_t eff_err = (ps.slot == slot && ps.opcode == DIJUN_RIL_OP_GET_PREFERRED_NETWORK)
                                  ? hril_err
                                  : kHrilErrInvalidResponse;
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, eff_err};
            int32_t raw_raf = 0;
            if (eff_err == 0 && api_.readInt32(in, &raw_raf) == 0) {
                int32_t mode = android_raf_to_ohos_pref_mode(raw_raf);
                if (mode < 0) {
                    m.base.hril_error = kHrilErrInvalidResponse;
                    m.value0 = 0;
                } else {
                    m.value0 = mode;
                }
                RIL_LOGI("slot%d getAllowedNetworkTypesBitmap raw_raf=0x%x(%d) -> ohos_mode=%d err=%d",
                         ps.slot, raw_raf, raw_raf, m.value0, m.base.hril_error);
            } else if (eff_err == 0) {
                m.base.hril_error = kHrilErrInvalidResponse;
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 4u) { /* getAvailableNetworksResponse */
            struct dijun_ril_oper_list_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                int32_t cnt = 0;
                if (api_.readInt32(in, &cnt) == 0 && cnt > 0) {
                    int32_t lim = (cnt > DIJUN_RIL_MAX_OPER_ITEMS) ? DIJUN_RIL_MAX_OPER_ITEMS : cnt;
                    int32_t ps_tech = kTechLte;
                    pthread_mutex_lock(&mu_);
                    if (cache_ps_valid_[ps.slot] && cache_ps_reg_[ps.slot].radio_technology != kTechUnknown) {
                        ps_tech = cache_ps_reg_[ps.slot].radio_technology;
                    }
                    pthread_mutex_unlock(&mu_);
                    for (int32_t i = 0; i < lim; ++i) {
                        bool pres = false; int32_t end = 0;
                        if (!read_nullable_parcelable_begin(api_, in, &pres, &end)) break;
                        if (pres) {
                            struct dijun_ril_oper_item_wire &item = m.items[m.count];
                            if (api_.getDataPos(in) < end) read_parcel_cstr(api_, in, item.long_name, sizeof(item.long_name));
                            if (api_.getDataPos(in) < end) read_parcel_cstr(api_, in, item.short_name, sizeof(item.short_name));
                            if (api_.getDataPos(in) < end) read_parcel_cstr(api_, in, item.numeric, sizeof(item.numeric));
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &item.status);
                            item.rat = ps_tech;
                            m.count++;
                            (void)api_.setDataPos(in, end);
                        }
                    }
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 8u || code == 15u) { /* getData/VoiceRegistrationStateResponse */
            struct dijun_ril_reg_status_msg m {};
            struct dijun_ril_cell_info_msg cell_ev {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0 && parse_reg_state_result(in, &m, &cell_ev)) {
                struct dijun_ril_cell_info_msg cells_snap[2]{};
                bool emit_cell = false;
                pthread_mutex_lock(&mu_);
                if (code == 8u) {
                    cache_ps_reg_[ps.slot] = m;
                    cache_ps_valid_[ps.slot] = true;
                } else {
                    cache_cs_reg_[ps.slot] = m;
                    cache_cs_valid_[ps.slot] = true;
                }
                if (cell_ev.valid) {
                    if (cache_signal_valid_[ps.slot]) {
                        cell_ev.rsrp = (cell_ev.rat_type == 6) ? cache_signal_[ps.slot].nr_rsrp
                                                               : cache_signal_[ps.slot].lte_rsrp;
                        cell_ev.rsrq_or_sinr = (cell_ev.rat_type == 6) ? cache_signal_[ps.slot].nr_sinr
                                                                       : cache_signal_[ps.slot].lte_rsrq;
                    }
                    cache_cell_info_[ps.slot] = cell_ev;
                    cells_snap[0] = cache_cell_info_[0];
                    cells_snap[1] = cache_cell_info_[1];
                    emit_cell = true;
                }
                pthread_mutex_unlock(&mu_);
                if (emit_cell) {
                    cell_ev.base.slot_id = ps.slot;
                    export_nlp_cells_file(cells_snap);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_ev, sizeof(cell_ev));
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 10u) { /* getNetworkSelectionModeResponse */
            struct dijun_ril_scalar_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool manual = false;
            if (hril_err == 0 && api_.readBool(in, &manual) == 0) {
                m.value0 = manual ? 1 : 0;
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 11u) { /* getOperatorResponse */
            struct dijun_ril_operator_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                read_parcel_cstr(api_, in, m.long_name, sizeof(m.long_name));
                read_parcel_cstr(api_, in, m.short_name, sizeof(m.short_name));
                read_parcel_cstr(api_, in, m.numeric, sizeof(m.numeric));
                if (m.numeric[0] != '\0') {
                    pthread_mutex_lock(&mu_);
                    copy_str(cache_op_numeric_[ps.slot], sizeof(cache_op_numeric_[ps.slot]), m.numeric);
                    pthread_mutex_unlock(&mu_);
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 12u) { /* getSignalStrengthResponse */
            struct dijun_ril_signal_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0 && parse_signal_strength(in, &m)) {
                pthread_mutex_lock(&mu_);
                cache_signal_[ps.slot] = m;
                cache_signal_valid_[ps.slot] = true;
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 16u || code == 42u) {
            /* Standalone fallback (paired requests already handled above) -- fail-closed. */
            bool en = false;
            int32_t leg_err = (ps.slot == slot && ps.opcode == DIJUN_RIL_OP_GET_NR_OPTION_MODE)
                                  ? hril_err
                                  : kHrilErrInvalidResponse;
            if (leg_err == kHrilErrSuccess && api_.readBool(in, &en) != 0) {
                leg_err = kHrilErrInvalidResponse;
            }
            struct dijun_ril_scalar_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, leg_err};
            if (leg_err == kHrilErrSuccess) {
                int s = clamp_slot(ps.slot);
                pthread_mutex_lock(&mu_);
                if (code == 16u) {
                    cache_dc_enabled_[s] = en;
                } else {
                    cache_n1_enabled_[s] = en;
                }
                bool dc_e = cache_dc_enabled_[s];
                bool n1_e = cache_n1_enabled_[s];
                m.value0 = (dc_e && n1_e) ? 3 : (n1_e ? 2 : (dc_e ? 1 : 0));
                cache_nr_option_mode_[s] = m.value0;
                ++nr_opt_cache_gen_[s];
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 27u || code == 43u) {
            /* Standalone fallback (paired requests already handled above) -- fail-closed. */
            int32_t leg_err = (ps.slot == slot && ps.opcode == DIJUN_RIL_OP_SET_NR_OPTION_MODE)
                                  ? hril_err
                                  : kHrilErrInvalidResponse;
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, leg_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        } else {
            int32_t err = hril_err;
            if (ps.opcode == DIJUN_RIL_OP_SET_PREFERRED_NETWORK && (code != 17u || ps.slot != slot)) {
                err = kHrilErrInvalidResponse;
            } else if (ps.opcode == DIJUN_RIL_OP_SET_NOTIFICATION_FILTER &&
                       (err == kHrilErrInvalidParameter || err == kHrilErrInvalidResponse ||
                        err == kHrilErrGenericFailure)) {
                err = kHrilErrSuccess;
            }
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

    /* Parse AIDL V3 PhysicalChannelConfig[] (verified OS4 android.hardware.radio.network-V3-ndk.so:
     *   BpRadioNetworkIndication::currentPhysicalChannelConfigs 0x3333c..0x33484 code=5u,
     *   PhysicalChannelConfig::readFromParcel 0x42d54..0x42fb0):
     *   vec_len -> [non_null, parcel_size, status, rat, dlChannel, ulChannel, dlBwKhz, ulBwKhz,
     *               int32[] contextIds, pci, nullable PhysicalChannelConfigBand{tag, val}]. */
    bool parse_physical_channel_configs(const AParcel *in, struct dijun_ril_phy_chnl_list_msg *out)
    {
        if (!out) return false;
        memset(out, 0, sizeof(*out));
        int32_t vec_len = 0;
        if (api_.readInt32(in, &vec_len) != 0) {
            return false;
        }
        if (vec_len <= 0) {
            return true;
        }
        if (vec_len > 32) {
            vec_len = 32;
        }
        int32_t nr_cc = 0;
        int32_t lte_cc = 0;
        int32_t total_nr_bw = 0;
        for (int32_t i = 0; i < vec_len; ++i) {
            bool pres = false;
            int32_t end = 0;
            if (!read_nullable_parcelable_begin(api_, in, &pres, &end)) {
                break;
            }
            if (!pres) {
                continue;
            }
            int32_t status = 0, rat = 0, dl_ch = 0, ul_ch = 0, dl_bw = 0, ul_bw = 0, pci = -1;
            int32_t ctx_cnt = 0;
            int32_t tmp_ctx[DIJUN_RIL_MAX_PHY_CTX_IDS]{};
            int32_t stored_ctx = 0;
            int32_t band_tag = 0, band_val = 0;

            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &status);
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rat);
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &dl_ch);
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ul_ch);
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &dl_bw);
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ul_bw);
            if (api_.getDataPos(in) < end && api_.readInt32(in, &ctx_cnt) == 0 && ctx_cnt > 0) {
                int32_t max_c = (ctx_cnt > 64) ? 64 : ctx_cnt;
                for (int32_t k = 0; k < max_c && api_.getDataPos(in) < end; ++k) {
                    int32_t cid_v = 0;
                    if (api_.readInt32(in, &cid_v) != 0) break;
                    if (stored_ctx < DIJUN_RIL_MAX_PHY_CTX_IDS) {
                        tmp_ctx[stored_ctx++] = cid_v;
                    }
                }
            }
            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &pci);
            if (api_.getDataPos(in) < end) {
                int32_t band_nn = 0;
                if (api_.readInt32(in, &band_nn) == 0 && band_nn != 0 && api_.getDataPos(in) < end) {
                    if (api_.readInt32(in, &band_tag) == 0 && api_.getDataPos(in) < end) {
                        if (band_tag == 0) {
                            bool dummy_noinit = false;
                            if (api_.readBool) (void)api_.readBool(in, &dummy_noinit);
                            else (void)api_.readInt32(in, &band_val);
                        } else if (band_tag >= 1 && band_tag <= 4) {
                            (void)api_.readInt32(in, &band_val);
                        }
                    }
                }
            }
            (void)api_.setDataPos(in, end);

            if (out->count < DIJUN_RIL_MAX_PHY_CHNL_ITEMS) {
                struct dijun_ril_phy_chnl_item_wire &dst = out->items[out->count++];
                int32_t hril_rat = map_android_rat_to_hril(rat);
                dst.cell_conn_status = (status >= 0 && status <= 2) ? status : 0;
                dst.rat_type         = hril_rat;
                dst.dl_bw_khz        = (dl_bw > 0 && dl_bw != INT32_MAX) ? dl_bw : 0;
                dst.ul_bw_khz        = (ul_bw > 0 && ul_bw != INT32_MAX) ? ul_bw : 0;
                dst.dl_arfcn         = (dl_ch >= 0 && dl_ch != INT32_MAX) ? dl_ch : 0;
                dst.ul_arfcn         = (ul_ch >= 0 && ul_ch != INT32_MAX) ? ul_ch : 0;
                dst.pci              = (pci >= 0 && pci != INT32_MAX) ? pci : -1;
                dst.band_num         = (band_val > 0 && band_val != INT32_MAX) ? band_val : 0;
                dst.freq_range       = infer_phy_freq_range(band_tag, dst.band_num, dst.dl_arfcn, hril_rat);
                dst.context_id_num   = stored_ctx;
                for (int32_t k = 0; k < stored_ctx; ++k) {
                    dst.context_ids[k] = tmp_ctx[k];
                }
                if (status == 1 || status == 2) {
                    if (hril_rat == kTechNr) {
                        nr_cc++;
                        total_nr_bw += dst.dl_bw_khz;
                    } else if (hril_rat == kTechLte || hril_rat == kTechLteCa) {
                        lte_cc++;
                    }
                }
            }
        }
        if (lte_cc >= 2) {
            for (int32_t i = 0; i < out->count; ++i) {
                if (out->items[i].rat_type == kTechLte) {
                    out->items[i].rat_type = kTechLteCa;
                }
            }
        }
        out->nr_cc_count = nr_cc;
        out->total_nr_dl_bw_khz = total_nr_bw;
        return true;
    }

    binder_status_t handle_net_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        (void)api_.readInt32(in, &ind_type);
        if (ind_type == 1) {
            pthread_mutex_lock(&mu_);
            AIBinder *ack_b = retain_slot_network_locked(slot);
            pthread_mutex_unlock(&mu_);
            send_ack(ack_b, 16u);
            release_retained_binder(ack_b);
        }
        note_aidl_success();
        if (code == 9u || code == 2u) { /* networkStateChanged(9) or currentCellInfoList(2) */
            /* Trigger internal CS/PS reg poll so we refresh serving cell & monotonic cell_time_ns. */
            send_internal_reg_status_poll(slot);
        } else if (code == 5u) { /* currentPhysicalChannelConfigs (HNOTI 1407 5G / 5G-A NR-CA) */
            struct dijun_ril_phy_chnl_list_msg phy_ev {};
            if (parse_physical_channel_configs(in, &phy_ev)) {
                phy_ev.base = {slot, 0, 0, kHrilErrSuccess};
                bool suppress = false;
                pthread_mutex_lock(&mu_);
                cache_phy_chnl_[slot] = phy_ev;
                if (screen_off_ && !has_any_active_call_slot_locked(slot) &&
                    last_ind_filter_[slot] == kAidlIndFilterPowerSave) {
                    suppress = true;
                    wake_refresh_pending_[slot] = true;
                }
                pthread_mutex_unlock(&mu_);
                if (!suppress) {
                    RIL_LOGI("[PHY-CHNL] slot=%d count=%d nr_cc=%d total_nr_dl_bw_khz=%d",
                             slot, phy_ev.count, phy_ev.nr_cc_count, phy_ev.total_nr_dl_bw_khz);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_PHY_CHNL_CFG_CHANGED, &phy_ev, sizeof(phy_ev));
                }
            }
        } else if (code == 6u) { /* currentSignalStrength */
            struct dijun_ril_signal_msg ev {};
            ev.base.slot_id = slot;
            if (parse_signal_strength(in, &ev)) {
                struct dijun_ril_cell_info_msg cell_upd {};
                struct dijun_ril_cell_info_msg cells_snap[2]{};
                bool has_cell_upd = false;
                bool suppress = false;
                const int64_t sig_ns = monotonic_ns();
                pthread_mutex_lock(&mu_);
                cache_signal_[slot] = ev;
                cache_signal_valid_[slot] = true;
                if (screen_off_ && !has_any_active_call_slot_locked(slot) &&
                    last_ind_filter_[slot] == kAidlIndFilterPowerSave) {
                    suppress = true;
                    wake_refresh_pending_[slot] = true;
                }
                if (cache_cell_info_[slot].valid) {
                    int32_t new_rsrp = (cache_cell_info_[slot].rat_type == 6) ? ev.nr_rsrp : ev.lte_rsrp;
                    int32_t new_qual = (cache_cell_info_[slot].rat_type == 6) ? ev.nr_sinr : ev.lte_rsrq;
                    cache_cell_info_[slot].cell_time_ns = sig_ns;
                    if (new_rsrp != 0 && new_rsrp != cache_cell_info_[slot].rsrp) {
                        cache_cell_info_[slot].rsrp = new_rsrp;
                        cache_cell_info_[slot].rsrq_or_sinr = new_qual;
                        if (!suppress) {
                            cell_upd = cache_cell_info_[slot];
                            cells_snap[0] = cache_cell_info_[0];
                            cells_snap[1] = cache_cell_info_[1];
                            has_cell_upd = true;
                        }
                    }
                }
                pthread_mutex_unlock(&mu_);
                if (!suppress) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_SIGNAL_CHANGED, &ev, sizeof(ev));
                    if (has_cell_upd) {
                        cell_upd.base.slot_id = slot;
                        export_nlp_cells_file(cells_snap);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_upd, sizeof(cell_upd));
                    }
                }
            }
        }
        return 0;
    }

    void release_radio_config()
    {
        if (!api_.ok) return;
        auto dec = [this](AIBinder *&b) {
            if (b) {
                api_.decStrong(b);
                b = nullptr;
            }
        };
        dec(radio_config_);
        dec(radio_config_resp_);
        dec(radio_config_ind_);
        preferred_data_modem_sent_ = false;
    }

    void probe_radio_config()
    {
        g_api_ptr = &api_;
        if (!classes_ready_ || !cls_config_ || !cls_config_resp_ || !cls_config_ind_) return;
        if (radio_config_ && !api_.isAlive(radio_config_)) {
            release_radio_config();
        }
        if (!radio_config_) {
            radio_config_ = api_.checkService("android.hardware.radio.config.IRadioConfig/default");
            if (radio_config_) {
                (void)api_.associateClass(radio_config_, cls_config_);
            }
        }
        if (radio_config_ && !radio_config_resp_) {
            radio_config_resp_ = new_vintf_binder(cls_config_resp_, &cb_ctx_[0]);
            radio_config_ind_ = new_vintf_binder(cls_config_ind_, &cb_ctx_[0]);
            set_resp_funcs(radio_config_, 7u, radio_config_resp_, radio_config_ind_);
            RIL_LOGI("[MMS-PDN] bound IRadioConfig/default & registered callback pair (tx=7)");
        }
        if (radio_config_ && radio_config_resp_ && !preferred_data_modem_sent_) {
            preferred_data_modem_sent_ = true;
            (void)send_set_preferred_data_modem(0);
        }
    }

    binder_status_t send_set_preferred_data_modem_sync(int8_t modem_id, int32_t *out_radio_err)
    {
        if (out_radio_err) *out_radio_err = 0;
        if (!radio_config_ || !api_.isAlive(radio_config_)) return -ENODEV;
        int32_t ser = next_internal_serial();
        pthread_mutex_lock(&mu_);
        arm_dds_waiters_locked(&ser, 1u);
        pthread_mutex_unlock(&mu_);

        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(radio_config_, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            if (api_.writeByte) {
                (void)api_.writeByte(in, modem_id);
            } else {
                (void)api_.writeInt32(in, static_cast<int32_t>(modem_id));
            }
            rc = transact_oneway(radio_config_, 6u, &in);
            if (in) api_.parcelDelete(in);
        }
        if (rc != 0) {
            pthread_mutex_lock(&mu_);
            dds_wait_count_ = 0;
            pthread_mutex_unlock(&mu_);
            RIL_LOGW("[DUALSIM-DDS] IRadioConfig::setPreferredDataModem(modem=%d) serial=%d tx_rc=%d",
                     static_cast<int>(modem_id), ser, rc);
            return rc;
        }
        int32_t radio_err = 0;
        bool timed_out = false;
        wait_dds_waiters_bounded(dds_wait_timeout_ms(), &radio_err, &timed_out);
        if (out_radio_err) *out_radio_err = radio_err;
        RIL_LOGI("[DUALSIM-DDS] IRadioConfig::setPreferredDataModem(modem=%d) serial=%d radio_err=%d timeout=%d",
                 static_cast<int>(modem_id), ser, radio_err, timed_out ? 1 : 0);
        return (radio_err != 0) ? -EIO : 0;
    }

    binder_status_t send_set_preferred_data_modem(int8_t modem_id)
    {
        if (!radio_config_ || !api_.isAlive(radio_config_)) return -ENODEV;
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(radio_config_, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            if (api_.writeByte) {
                (void)api_.writeByte(in, modem_id);
            } else {
                (void)api_.writeInt32(in, static_cast<int32_t>(modem_id));
            }
            rc = transact_oneway(radio_config_, 6u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("[MMS-PDN] IRadioConfig::setPreferredDataModem(modem=%d) serial=%d rc=%d",
                 static_cast<int>(modem_id), ser, rc);
        return rc;
    }

    binder_status_t handle_config_resp(transaction_code_t code, const AParcel *in)
    {
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        note_aidl_success();
        complete_dds_waiter(ri.serial, ri.error);
        RIL_LOGI("[MMS-PDN] IRadioConfig resp code=%u serial=%d radio_err=%d",
                 code, ri.serial, ri.error);
        return 0;
    }

    static bool decide_single_stack_retry_proto(bool already_retried, int32_t pdp_reason, int32_t radio_err,
                                                const char *req_proto, char *out_proto, size_t cap)
    {
        if (!out_proto || cap == 0u) return false;
        out_proto[0] = '\0';
        if (already_retried) return false;
        /* 3GPP TS 24.008 / 24.501 cause #50 (PDP_TYPE_IPV4_ONLY_ALLOWED) & #51 (PDP_TYPE_IPV6_ONLY_ALLOWED) */
        const char *target = nullptr;
        if (pdp_reason == 50 || radio_err == 50) {
            target = "IP";
        } else if (pdp_reason == 51 || radio_err == 51) {
            target = "IPV6";
        } else {
            return false;
        }
        if (req_proto && req_proto[0] && equals_ci(req_proto, target)) {
            return false;
        }
        copy_str(out_proto, cap, target);
        return true;
    }

    bool retry_setup_data_call_single_stack(const PendingSlot &ps, const char *exact_proto)
    {
        if (!exact_proto || !exact_proto[0] || ps.slot < 0 || ps.slot > 1) return false;
        SlotHandle &sh = slots_[ps.slot];
        if (!sh.data || ps.payload_len < sizeof(struct dijun_ril_activate_pdp_req)) return false;

        struct dijun_ril_activate_pdp_req pr {};
        memcpy(&pr, ps.payload, sizeof(pr));
        sanitize_pdp_req(&pr);
        copy_str(pr.protocol, sizeof(pr.protocol), exact_proto);

        int32_t new_serial = alloc_pending(ps.client_fd, ps.req_hdr,
                                           reinterpret_cast<const uint8_t *>(&pr),
                                           ps.slot, ps.ril_request, ps.ril_serial, false);
        if (new_serial < 0) return false;

        int32_t cached_tech = kTechUnknown;
        bool intl_roam = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == new_serial) {
                pending_[i].is_mms_pdp = ps.is_mms_pdp;
                pending_[i].pdp_single_stack_retried = true;
                break;
            }
        }
        if (cache_ps_valid_[ps.slot] &&
            (cache_ps_reg_[ps.slot].reg_status == 1 || cache_ps_reg_[ps.slot].reg_status == 5)) {
            cached_tech = cache_ps_reg_[ps.slot].radio_technology;
        }
        intl_roam = is_slot_intl_roaming_locked(ps.slot);
        if (ps.is_mms_pdp) {
            mms_pending_setup_count_[ps.slot]++;
        }
        pthread_mutex_unlock(&mu_);

        int32_t apn_bitmap = infer_apn_types_bitmap(pr.apn, pr.base.arg0);
        int32_t eff_profile_id = resolve_mtk_data_profile_id(pr.apn, pr.cid, apn_bitmap);
        int32_t eff_auth = pr.auth_type;
        fill_known_apn_defaults(pr.apn, &eff_auth, pr.username, sizeof(pr.username),
                                pr.password, sizeof(pr.password));
        bool is_ims_apn = (eff_profile_id == 2) || (pr.apn[0] && strcasecmp(pr.apn, "ims") == 0);
        bool is_mms_apn = is_mms_apn_name(pr.apn) || eff_profile_id == 1001;
        bool is_preferred = !is_ims_apn && !is_mms_apn && ((apn_bitmap & 1) != 0 || eff_profile_id == 0);
        bool is_persistent = is_ims_apn;
        int32_t eff_tech = (cached_tech != kTechUnknown) ? cached_tech : pr.rat;
        int32_t access_network = (eff_tech == kTechNr) ? 6 : 3;

        AParcel *out_p = nullptr;
        binder_status_t st = -1;
        if (api_.prepareTx(sh.data, &out_p) == 0 && out_p) {
            (void)api_.writeInt32(out_p, new_serial);
            (void)api_.writeInt32(out_p, access_network);
            write_data_profile_info(out_p, eff_profile_id, pr.apn, exact_proto, eff_auth,
                                    pr.username, pr.password, apn_bitmap,
                                    is_preferred, is_persistent, intl_roam, true);
            (void)api_.writeBool(out_p, pr.roaming_enable != 0);
            (void)api_.writeInt32(out_p, 1);
            (void)api_.writeInt32(out_p, 0);
            (void)api_.writeInt32(out_p, 0);
            (void)api_.writeInt32(out_p, 0);
            (void)api_.writeInt32(out_p, 0);
            (void)api_.writeBool(out_p, true);
            st = transact_oneway(sh.data, 13u, &out_p);
            if (out_p) api_.parcelDelete(out_p);
        }
        if (st != 0) {
            drop_pending(new_serial);
            if (ps.is_mms_pdp) {
                pthread_mutex_lock(&mu_);
                if (mms_pending_setup_count_[ps.slot] > 0) mms_pending_setup_count_[ps.slot]--;
                pthread_mutex_unlock(&mu_);
            }
            return false;
        }
        RIL_LOGW("[ROAM-PDN] slot=%d auto-retrying setupDataCall apn=%s single-stack proto=%s ser=%d",
                 ps.slot, pr.apn, exact_proto, new_serial);
        return true;
    }

    void maybe_backfill_pdp_dns(int32_t slot, struct dijun_ril_pdp_item_wire *item)
    {
        if (!item || item->active != 2) return;
        int s = clamp_slot(slot);
        const bool item_if_terminated =
            (memchr(item->net_port_name, '\0', sizeof(item->net_port_name)) != nullptr);
        item->type[sizeof(item->type) - 1u] = '\0';
        item->net_port_name[sizeof(item->net_port_name) - 1u] = '\0';
        item->address[sizeof(item->address) - 1u] = '\0';
        item->dns[sizeof(item->dns) - 1u] = '\0';
        item->dns_sec[sizeof(item->dns_sec) - 1u] = '\0';
        item->gateway[sizeof(item->gateway) - 1u] = '\0';

        (void)reconcile_pdp_item_with_kernel_netdev(nullptr, item);

        /* BUG-RIL-03: Strip placeholder "0.0.0.0" / "::" / link-local tokens before checking DNS presence! */
        sanitize_dns_token_list(item->dns, sizeof(item->dns));
        sanitize_dns_token_list(item->dns_sec, sizeof(item->dns_sec));

        const bool v4 = has_ipv4_token(item->address);
        const bool v6 = has_ipv6_token(item->address);
        bool cur_dns_v4 = has_ipv4_token(item->dns) || has_ipv4_token(item->dns_sec);
        bool cur_dns_v6 = has_ipv6_token(item->dns) || has_ipv6_token(item->dns_sec);

        if (!cur_dns_v4 && !cur_dns_v6 && !(v6 && !v4)) {
            pthread_mutex_lock(&mu_);
            uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                               ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
            for (uint32_t i = 0; i < cnt; ++i) {
                const struct dijun_ril_pdp_item_wire &other = cache_pdp_list_[s].items[i];
                if (other.active == 2 && other.dns[0] != '\0') {
                    char cand1[sizeof(item->dns)]{};
                    char cand2[sizeof(item->dns_sec)]{};
                    copy_str(cand1, sizeof(cand1), other.dns);
                    copy_str(cand2, sizeof(cand2), other.dns_sec);
                    sanitize_dns_token_list(cand1, sizeof(cand1));
                    sanitize_dns_token_list(cand2, sizeof(cand2));
                    if (cand1[0]) {
                        copy_str(item->dns, sizeof(item->dns), cand1);
                        if (!item->dns_sec[0] && cand2[0]) {
                            copy_str(item->dns_sec, sizeof(item->dns_sec), cand2);
                        }
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&mu_);
            cur_dns_v4 = has_ipv4_token(item->dns) || has_ipv4_token(item->dns_sec);
            cur_dns_v6 = has_ipv6_token(item->dns) || has_ipv6_token(item->dns_sec);
        }

        if (v6 && !v4) {
            /* Track 4: Pure IPv6 single-stack bearer:
             * 1. Pass through carrier PCO/RDNSS IPv6 DNS untouched (zero foreign DNS64 injection!).
             * 2. If valid global IPv6 DNS is missing, backfill ONLY from a trusted same-(cid, ifname)
             *    active IPv6-capable cache entry (never borrow IPv4 DNS or another bearer's IPv6 DNS).
             * 3. Pair with local clatd 464XLAT (RFC 6052 64:ff9b::/96 or carrier RFC 7050 prefix). */
            auto extract_v6_dns = [](const char *src, char *dst, size_t cap) {
                if (!dst || cap == 0u) return;
                dst[0] = '\0';
                scan_ip_tokens(src, [&](const char *tok, size_t len) -> bool {
                    if (is_global_ipv6_token(tok, len)) {
                        char bare[96]{};
                        strip_ip_token_suffix(tok, len, bare, sizeof(bare), nullptr);
                        if (bare[0]) append_space_token(dst, cap, bare);
                    }
                    return false;
                });
            };
            auto copy_bounded = [](char *dst, size_t dst_cap, const char *src, size_t src_cap) {
                if (!dst || dst_cap == 0u) return;
                if (!src || src_cap == 0u) {
                    dst[0] = '\0';
                    return;
                }
                size_t n = strnlen(src, src_cap);
                if (n >= dst_cap) n = dst_cap - 1u;
                memcpy(dst, src, n);
                dst[n] = '\0';
            };
            auto is_trusted_cellular_ifname = [](const char *buf, size_t cap, bool terminated) -> bool {
                if (!terminated || !buf || cap == 0u) return false;
                size_t len = strnlen(buf, cap);
                if (len == 0u || len >= cap || len >= IFNAMSIZ) return false;
                for (size_t k = 0; k < len; ++k) {
                    unsigned char ch = static_cast<unsigned char>(buf[k]);
                    if (ch <= 0x20u || ch >= 0x7Fu || ch == '/') return false;
                }
                return is_cellular_netdev_name(buf);
            };

            char v6_only_1[sizeof(item->dns)]{};
            char v6_only_2[sizeof(item->dns_sec)]{};
            extract_v6_dns(item->dns, v6_only_1, sizeof(v6_only_1));
            extract_v6_dns(item->dns_sec, v6_only_2, sizeof(v6_only_2));
            if (!v6_only_1[0] && v6_only_2[0]) {
                copy_str(v6_only_1, sizeof(v6_only_1), v6_only_2);
                v6_only_2[0] = '\0';
            }

            int32_t mms_cid = -1;
            pthread_mutex_lock(&mu_);
            mms_cid = mms_cid_[s];
            if (!v6_only_1[0] && item->cid > 0 &&
                is_trusted_cellular_ifname(item->net_port_name, sizeof(item->net_port_name),
                                           item_if_terminated)) {
                uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                                   ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
                char best_1[sizeof(item->dns)]{};
                char best_2[sizeof(item->dns_sec)]{};
                bool found = false;
                bool ambiguous = false;
                for (uint32_t i = 0; i < cnt; ++i) {
                    const struct dijun_ril_pdp_item_wire &other = cache_pdp_list_[s].items[i];
                    if (other.active != 2 || other.cid <= 0 || other.cid != item->cid) continue;
                    if (item->pdu_session_id > 0 && other.pdu_session_id > 0 &&
                        other.pdu_session_id != item->pdu_session_id) {
                        continue;
                    }
                    const bool other_if_terminated =
                        (memchr(other.net_port_name, '\0', sizeof(other.net_port_name)) != nullptr);
                    if (!is_trusted_cellular_ifname(other.net_port_name, sizeof(other.net_port_name),
                                                    other_if_terminated)) {
                        continue;
                    }
                    if (strcmp(other.net_port_name, item->net_port_name) != 0) continue;

                    char other_addr[sizeof(other.address)]{};
                    char other_type[sizeof(other.type)]{};
                    copy_bounded(other_addr, sizeof(other_addr), other.address, sizeof(other.address));
                    copy_bounded(other_type, sizeof(other_type), other.type, sizeof(other.type));
                    const bool other_v4 = has_ipv4_token(other_addr);
                    const bool other_v6 = has_ipv6_token(other_addr);
                    const bool other_type_explicit_v4_only =
                        equals_ci(other_type, "IP") || equals_ci(other_type, "IPV4");
                    const bool other_type_v6_capable =
                        equals_ci(other_type, "IPV6") || equals_ci(other_type, "IPV4V6");
                    const bool other_v6_capable =
                        (!other_type_explicit_v4_only) &&
                        (other_v6 || (!other_v4 && other_type_v6_capable));
                    if (!other_v6_capable) continue;

                    char other_dns1[sizeof(other.dns)]{};
                    char other_dns2[sizeof(other.dns_sec)]{};
                    copy_bounded(other_dns1, sizeof(other_dns1), other.dns, sizeof(other.dns));
                    copy_bounded(other_dns2, sizeof(other_dns2), other.dns_sec, sizeof(other.dns_sec));

                    char cand1[sizeof(item->dns)]{};
                    char cand2[sizeof(item->dns_sec)]{};
                    extract_v6_dns(other_dns1, cand1, sizeof(cand1));
                    extract_v6_dns(other_dns2, cand2, sizeof(cand2));
                    if (!cand1[0] && cand2[0]) {
                        copy_str(cand1, sizeof(cand1), cand2);
                        cand2[0] = '\0';
                    }
                    if (!cand1[0]) continue;

                    if (!found) {
                        copy_str(best_1, sizeof(best_1), cand1);
                        copy_str(best_2, sizeof(best_2), cand2);
                        found = true;
                    } else if (strcmp(best_1, cand1) != 0 || strcmp(best_2, cand2) != 0) {
                        ambiguous = true;
                        break;
                    }
                }
                if (found && !ambiguous) {
                    copy_str(v6_only_1, sizeof(v6_only_1), best_1);
                    copy_str(v6_only_2, sizeof(v6_only_2), best_2);
                }
            }
            pthread_mutex_unlock(&mu_);

            copy_str(item->dns, sizeof(item->dns), v6_only_1);
            copy_str(item->dns_sec, sizeof(item->dns_sec), v6_only_2);
            if (!is_mms_apn_name(item->net_port_name) && item->cid != mms_cid) {
                reconcile_clatd_for_pdp_item(s, *item, true);
            }
        } else if (v4 && v6) {
            reconcile_clatd_for_pdp_item(s, *item, false);
            /* Track 4: When dual-stack PDN (e.g. China Mobile 46000 cmnet) already
             * carries real carrier IPv4 DNS and/or IPv6 DNS, pass through carrier DNS verbatim
             * and NEVER overwrite dns_sec with foreign DNS64! */
            if (!cur_dns_v4 && !cur_dns_v6) {
                copy_str(item->dns, sizeof(item->dns), "114.114.114.114");
                copy_str(item->dns_sec, sizeof(item->dns_sec), "223.5.5.5");
            } else if (!item->dns[0] && item->dns_sec[0]) {
                copy_str(item->dns, sizeof(item->dns), item->dns_sec);
                item->dns_sec[0] = '\0';
            }
        } else {
            reconcile_clatd_for_pdp_item(s, *item, false);
            if (!has_ipv4_token(item->dns)) {
                copy_str(item->dns, sizeof(item->dns), "114.114.114.114");
            }
            if (!has_ipv4_token(item->dns_sec) && !has_ipv6_token(item->dns_sec)) {
                copy_str(item->dns_sec, sizeof(item->dns_sec), "223.5.5.5");
            }
        }
        RIL_LOGI("[MMS-PDN] dns/ipv6 reconcile slot=%d cid=%d type=%s has_v4=%d has_v6=%d dns=%s dns2=%s",
                 s, item->cid, item->type, v4 ? 1 : 0, v6 ? 1 : 0, item->dns, item->dns_sec);
    }

    /* BUG-RIL-02: Guard against transient empty vendor.ril.data.pdn_info0= / dataCallListChanged(cnt=0)
     * ONLY while mobile data is permitted (last_data_allowed != 0), PS is actively camped (reg_status 1/5),
     * and within a bounded <= 12s hold window per (slot, cid) so real out-of-coverage drops never linger! */
    void preserve_live_kernel_pdns_at(int32_t slot, struct dijun_ril_pdp_list_msg *list, int64_t now_ms)
    {
        if (!list) return;
        int s = clamp_slot(slot);
        struct dijun_ril_pdp_item_wire candidates[DIJUN_RIL_MAX_PDP_ITEMS]{};
        uint32_t cand_cnt = 0;

        pthread_mutex_lock(&mu_);
        const bool radio_on = (cache_radio_[s] != 0);
        const bool sim_ok = (cache_sim_[s] == kSimReady);
        const bool data_permitted = (slots_[s].last_data_allowed != 0);
        const bool ps_camped = cache_ps_valid_[s] &&
                               (cache_ps_reg_[s].reg_status == 1 || cache_ps_reg_[s].reg_status == 5);
        const int32_t exp_cid = (now_ms < explicit_deactivate_until_ms_[s])
                                    ? explicit_deactivate_cid_[s] : -1;
        const int32_t mms_cid = mms_cid_[s];

        uint32_t in_n = (list->count <= DIJUN_RIL_MAX_PDP_ITEMS)
                            ? list->count : DIJUN_RIL_MAX_PDP_ITEMS;
        for (uint32_t j = 0; j < in_n; ++j) {
            if (list->items[j].active == 2 && list->items[j].cid > 0) {
                reset_pdn_empty_guard_locked(s, list->items[j].cid);
            }
        }

        if (radio_on && sim_ok && data_permitted && ps_camped && exp_cid != -2) {
            uint32_t cached_n = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                                    ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
            for (uint32_t i = 0; i < cached_n; ++i) {
                const struct dijun_ril_pdp_item_wire &prev = cache_pdp_list_[s].items[i];
                if (prev.active != 2 || prev.cid <= 0 || !prev.net_port_name[0]) continue;
                if (prev.cid == exp_cid || prev.cid == mms_cid) continue;
                bool present = false;
                for (uint32_t j = 0; j < in_n; ++j) {
                    if (list->items[j].cid == prev.cid ||
                        strcmp(list->items[j].net_port_name, prev.net_port_name) == 0) {
                        present = true;
                        break;
                    }
                }
                if (!present && cand_cnt < DIJUN_RIL_MAX_PDP_ITEMS) {
                    if (check_and_arm_pdn_empty_guard_locked(s, prev.cid, now_ms)) {
                        candidates[cand_cnt++] = prev;
                    } else {
                        RIL_LOGW("[IPV6-PDN] slot=%d cid=%d if=%s empty pdn_info hold >12s expired -> releasing stale bearer",
                                 s, prev.cid, prev.net_port_name);
                    }
                }
            }
        } else {
            clear_all_pdn_empty_guards_locked(s);
        }
        pthread_mutex_unlock(&mu_);

        for (uint32_t i = 0; i < cand_cnt; ++i) {
            if (list->count >= DIJUN_RIL_MAX_PDP_ITEMS) break;
            if (kernel_netdev_has_live_global_ip(candidates[i].net_port_name)) {
                struct dijun_ril_pdp_item_wire kept = candidates[i];
                maybe_backfill_pdp_dns(s, &kept);
                (void)ensure_netdev_up(kept.net_port_name);
                list->items[list->count++] = kept;
                RIL_LOGW("[IPV6-PDN] guarded active kernel bearer slot=%d cid=%d if=%s type=%s against empty pdn_info wipe!",
                         s, kept.cid, kept.net_port_name, kept.type);
            }
        }
    }

    void preserve_live_kernel_pdns(int32_t slot, struct dijun_ril_pdp_list_msg *list)
    {
        preserve_live_kernel_pdns_at(slot, list, monotonic_ms());
    }

    void reconcile_cached_slaac_pdns()
    {
        for (int s = 0; s < 2; ++s) {
            struct dijun_ril_pdp_list_msg snap {};
            pthread_mutex_lock(&mu_);
            if (cache_pdp_list_[s].count == 0 || cache_radio_[s] == 0) {
                pthread_mutex_unlock(&mu_);
                continue;
            }
            snap = cache_pdp_list_[s];
            pthread_mutex_unlock(&mu_);

            bool any_changed = false;
            uint32_t cnt = (snap.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? snap.count : DIJUN_RIL_MAX_PDP_ITEMS;
            for (uint32_t i = 0; i < cnt; ++i) {
                if (snap.items[i].active != 2 || !snap.items[i].net_port_name[0]) continue;
                struct dijun_ril_pdp_item_wire before = snap.items[i];
                (void)reconcile_pdp_item_with_kernel_netdev(nullptr, &snap.items[i]);
                maybe_backfill_pdp_dns(s, &snap.items[i]);
                if (strcmp(before.address, snap.items[i].address) != 0 ||
                    strcmp(before.gateway, snap.items[i].gateway) != 0 ||
                    strcmp(before.type, snap.items[i].type) != 0 ||
                    strcmp(before.dns, snap.items[i].dns) != 0 ||
                    strcmp(before.dns_sec, snap.items[i].dns_sec) != 0) {
                    any_changed = true;
                }
            }
            if (any_changed) {
                replace_cached_pdp_list(s, snap);
                snap.base = {s, 0, 0, kHrilErrSuccess};
                RIL_LOGI("[IPV6-PDN] SLAAC netdev update slot=%d cnt=%u if=%s type=%s has_v6=%d",
                         s, snap.count, snap.items[0].net_port_name, snap.items[0].type,
                         has_ipv6_token(snap.items[0].address) ? 1 : 0);
                if (hub_) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &snap, sizeof(snap));
                }
            }
        }
    }

    void filter_grace_mms_from_list(int32_t slot, struct dijun_ril_pdp_list_msg *list)
    {
        if (!list) return;
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        bool held = grace_mms_held_[s];
        int32_t held_cid = held ? grace_mms_item_[s].cid : -1;
        if (held && held_cid > 0) {
            bool found_active = false;
            uint32_t out_n = 0;
            uint32_t cnt = (list->count <= DIJUN_RIL_MAX_PDP_ITEMS) ? list->count : DIJUN_RIL_MAX_PDP_ITEMS;
            for (uint32_t i = 0; i < cnt; ++i) {
                if (list->items[i].cid == held_cid) {
                    if (list->items[i].active == 2) {
                        found_active = true;
                        grace_mms_item_[s] = list->items[i];
                    }
                    continue;
                }
                list->items[out_n++] = list->items[i];
            }
            for (uint32_t j = out_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
                memset(&list->items[j], 0, sizeof(list->items[j]));
            }
            list->count = out_n;
            if (!found_active) {
                /* Modem unilaterally dropped held MMS PDN: invalidate grace cache so
                 * subsequent sendReceipt ACTIVATE_PDP establishes a fresh bearer instead
                 * of reusing a dead interface (which causes 2300007). */
                grace_mms_held_[s] = false;
                grace_mms_deadline_ms_[s] = 0;
                memset(&grace_mms_item_[s], 0, sizeof(grace_mms_item_[s]));
                if (mms_cid_[s] == held_cid) {
                    mms_cid_[s] = -1;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    struct dijun_ril_pdp_list_msg upsert_cached_pdp(int32_t slot, const struct dijun_ril_pdp_item_wire &item)
    {
        int s = clamp_slot(slot);
        struct dijun_ril_pdp_list_msg snap {};
        pthread_mutex_lock(&mu_);
        struct dijun_ril_pdp_list_msg &lst = cache_pdp_list_[s];
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t match = UINT32_MAX;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (lst.items[i].cid == item.cid) {
                match = i;
                break;
            }
        }
        if (item.active == 0) {
            if (match != UINT32_MAX) {
                for (uint32_t j = match; j + 1u < cnt; ++j) {
                    lst.items[j] = lst.items[j + 1u];
                }
                cnt--;
                memset(&lst.items[cnt], 0, sizeof(lst.items[cnt]));
            }
            remove_pdp_meta_locked(s, item.cid);
        } else {
            if (match != UINT32_MAX) {
                lst.items[match] = item;
            } else if (cnt < DIJUN_RIL_MAX_PDP_ITEMS) {
                lst.items[cnt++] = item;
            } else {
                for (uint32_t j = 0; j + 1u < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
                    lst.items[j] = lst.items[j + 1u];
                }
                lst.items[DIJUN_RIL_MAX_PDP_ITEMS - 1u] = item;
            }
        }
        lst.count = cnt;
        lst.base = {s, 0, 0, kHrilErrSuccess};
        snap = lst;
        pthread_mutex_unlock(&mu_);
        return snap;
    }

    void replace_cached_pdp_list(int32_t slot, const struct dijun_ril_pdp_list_msg &in_list)
    {
        int s = clamp_slot(slot);
        bool has_pure_v6 = false;
        pthread_mutex_lock(&mu_);
        struct dijun_ril_pdp_list_msg &lst = cache_pdp_list_[s];
        memset(&lst, 0, sizeof(lst));
        lst.base = {s, 0, 0, kHrilErrSuccess};
        uint32_t cnt = (in_list.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? in_list.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t out_n = 0;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (in_list.items[i].active != 0) {
                lst.items[out_n] = in_list.items[i];
                if (lst.items[out_n].active == 2 &&
                    has_ipv6_token(lst.items[out_n].address) &&
                    !has_ipv4_token(lst.items[out_n].address)) {
                    has_pure_v6 = true;
                }
                out_n++;
            }
        }
        lst.count = out_n;
        prune_stale_pdp_meta_locked(s);
        pthread_mutex_unlock(&mu_);
        if (!has_pure_v6) {
            stop_clatd_for_slot(s);
        }
    }

    binder_status_t handle_data_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) send_ack(slots_[slot].data, 7u);
        note_aidl_success();
        complete_dds_waiter(ri.serial, ri.error);

        bool is_internal_ims_pdn = false;
        pthread_mutex_lock(&mu_);
        if (ri.serial != 0 && ri.serial == internal_ims_pdn_serial_[slot]) {
            internal_ims_pdn_serial_[slot] = 0;
            is_internal_ims_pdn = true;
        }
        pthread_mutex_unlock(&mu_);
        if (is_internal_ims_pdn) {
            int32_t hril_err = map_radio_error_to_hril(ri.error);
            struct dijun_ril_pdp_item_wire item {};
            bool parsed = (hril_err == 0 && code == 12u && parse_setup_data_call_result(in, &item));
            if (parsed && item.active == 2 && item.net_port_name[0]) {
                (void)ensure_netdev_up(item.net_port_name);
            }
            if (parsed && item.active == 2) {
                int32_t ps_rat = 1;
                bool is_cmcc = false;
                pthread_mutex_lock(&mu_);
                cache_ims_pdn_up_[slot] = true;
                if (item.cid > 0) {
                    register_pdp_meta_locked(slot, item.cid, "ims", 0x40, 2);
                }
                ps_rat = (cache_ps_valid_[slot] && cache_ps_reg_[slot].radio_technology == kTechNr) ? 2 : 1;
                is_cmcc = is_slot_china_mobile_locked(slot);
                pthread_mutex_unlock(&mu_);
                if (item.cid > 0) {
                    (void)upsert_cached_pdp(slot, item);
                }
                if (is_cmcc && bridge_ims_is_enabled()) {
                    broadcast_ims_reg_state(slot, true, ps_rat);
                }
            } else {
                /* Failed IMS PDN (e.g. cause=65535 before PS fully converged): shorten retry to 5s floor */
                pthread_mutex_lock(&mu_);
                last_ims_pdn_req_ms_[slot] = monotonic_ms() - 10000;
                pthread_mutex_unlock(&mu_);
            }
            RIL_LOGI("[IMS-LINK] slot=%d setupDataCall(ims) resp radio_err=%d parsed=%d cause=%d cid=%d active=%d if=%s",
                     slot, ri.error, parsed ? 1 : 0, item.reason, item.cid, item.active,
                     item.net_port_name[0] ? item.net_port_name : "none");
            return 0;
        }

        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) {
            if (code == 12u) {
                int32_t hril_err = map_radio_error_to_hril(ri.error);
                struct dijun_ril_pdp_item_wire late_item {};
                bool parsed = (hril_err == 0 && parse_setup_data_call_result(in, &late_item));
                RIL_LOGI("[MMS-PDN] late setupDataCallResponse slot=%d ser=%d radio_err=%d parsed=%d cause=%d cid=%d active=%d if=%s has_v4=%d has_v6=%d",
                         slot, ri.serial, ri.error, parsed ? 1 : 0, late_item.reason, late_item.cid,
                         late_item.active, late_item.net_port_name[0] ? late_item.net_port_name : "none",
                         has_ipv4_token(late_item.address) ? 1 : 0,
                         has_ipv6_token(late_item.address) ? 1 : 0);
                if (parsed) {
                    maybe_backfill_pdp_dns(slot, &late_item);
                    if (late_item.active == 2 && late_item.net_port_name[0]) {
                        (void)ensure_netdev_up(late_item.net_port_name);
                    }
                    struct dijun_ril_pdp_list_msg ev = upsert_cached_pdp(slot, late_item);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
                }
            }
            return 0;
        }
        if (ps.internal_only || ps.client_fd < 0) return 0;
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 5u) { /* getDataCallListResponse */
            struct dijun_ril_pdp_list_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                int32_t cnt = 0;
                if (api_.readInt32(in, &cnt) == 0 && cnt > 0) {
                    int32_t lim = (cnt > DIJUN_RIL_MAX_PDP_ITEMS) ? DIJUN_RIL_MAX_PDP_ITEMS : cnt;
                    for (int32_t i = 0; i < lim; ++i) {
                        if (!parse_setup_data_call_result(in, &m.items[m.count])) break;
                        if (m.items[m.count].active == 2 && m.items[m.count].net_port_name[0]) {
                            (void)ensure_netdev_up(m.items[m.count].net_port_name);
                        }
                        maybe_backfill_pdp_dns(ps.slot, &m.items[m.count]);
                        m.count++;
                    }
                }
                filter_grace_mms_from_list(ps.slot, &m);
                preserve_live_kernel_pdns(ps.slot, &m);
                replace_cached_pdp_list(ps.slot, m);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 12u) { /* setupDataCallResponse */
            struct dijun_ril_pdp_list_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (ps.is_mms_pdp) {
                pthread_mutex_lock(&mu_);
                if (mms_pending_setup_count_[ps.slot] > 0) {
                    mms_pending_setup_count_[ps.slot]--;
                }
                pthread_mutex_unlock(&mu_);
            }
            bool parsed_pdp = parse_setup_data_call_result(in, &m.items[0]);
            if (hril_err == 0 && parsed_pdp && m.items[0].active == 2) {
                m.count = 1;
                if (m.items[0].net_port_name[0]) {
                    (void)ensure_netdev_up(m.items[0].net_port_name);
                }
                maybe_backfill_pdp_dns(ps.slot, &m.items[0]);
                pthread_mutex_lock(&mu_);
                reset_pdn_empty_guard_locked(ps.slot, m.items[0].cid);
                if (explicit_deactivate_cid_[ps.slot] == m.items[0].cid) {
                    explicit_deactivate_cid_[ps.slot] = -1;
                    explicit_deactivate_until_ms_[ps.slot] = 0;
                }
                if (ps.is_mms_pdp && m.items[0].cid > 0) {
                    mms_cid_[ps.slot] = m.items[0].cid;
                    grace_mms_held_[ps.slot] = false;
                    grace_mms_deadline_ms_[ps.slot] = 0;
                }
                if (m.items[0].cid > 0 && ps.payload_len >= sizeof(struct dijun_ril_activate_pdp_req)) {
                    struct dijun_ril_activate_pdp_req meta_pr {};
                    memcpy(&meta_pr, ps.payload, sizeof(meta_pr));
                    sanitize_pdp_req(&meta_pr);
                    int32_t meta_bmp = infer_apn_types_bitmap(meta_pr.apn, meta_pr.base.arg0);
                    int32_t meta_prof = resolve_mtk_data_profile_id(meta_pr.apn, meta_pr.cid, meta_bmp);
                    register_pdp_meta_locked(ps.slot, m.items[0].cid, meta_pr.apn, meta_bmp, meta_prof);
                }
                pthread_mutex_unlock(&mu_);
                RIL_LOGI("[MMS-PDN] setupDataCallResponse slot=%d err=%d cause=%d cid=%d active=%d if=%s mtu=%d type=%s has_v4=%d has_v6=%d has_gw=%d has_dns=%d",
                         ps.slot, hril_err, m.items[0].reason, m.items[0].cid,
                         m.items[0].active, m.items[0].net_port_name, m.items[0].mtu,
                         m.items[0].type,
                         has_ipv4_token(m.items[0].address) ? 1 : 0,
                         has_ipv6_token(m.items[0].address) ? 1 : 0,
                         m.items[0].gateway[0] ? 1 : 0,
                         m.items[0].dns[0] ? 1 : 0);
                struct dijun_ril_pdp_list_msg ev = upsert_cached_pdp(ps.slot, m.items[0]);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
            } else {
                /* BUG-RIL-05: 3GPP #50 (IPv4 only) / #51 (IPv6 only) automatic single-stack retry */
                char req_proto[16]{};
                if (ps.payload_len >= sizeof(struct dijun_ril_activate_pdp_req)) {
                    struct dijun_ril_activate_pdp_req tmp_pr {};
                    memcpy(&tmp_pr, ps.payload, sizeof(tmp_pr));
                    sanitize_pdp_req(&tmp_pr);
                    copy_str(req_proto, sizeof(req_proto), tmp_pr.protocol);
                }
                char retry_proto[16]{};
                if (decide_single_stack_retry_proto(ps.pdp_single_stack_retried,
                                                    parsed_pdp ? m.items[0].reason : 0,
                                                    ri.error, req_proto,
                                                    retry_proto, sizeof(retry_proto)) &&
                    retry_setup_data_call_single_stack(ps, retry_proto)) {
                    return 0;
                }
                if (hril_err == 0 && parsed_pdp) {
                    m.count = 1;
                }
                RIL_LOGW("[MMS-PDN] setupDataCallResponse slot=%d radio_err=%d hril_err=%d cause=%d",
                         ps.slot, ri.error, hril_err, parsed_pdp ? m.items[0].reason : -1);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else {
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

    binder_status_t handle_data_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        (void)api_.readInt32(in, &ind_type);
        if (ind_type == 1) send_ack(slots_[slot].data, 7u);
        note_aidl_success();
        if (code == 1u) { /* dataCallListChanged */
            struct dijun_ril_pdp_list_msg ev {};
            ev.base.slot_id = slot;
            int32_t cnt = 0;
            if (api_.readInt32(in, &cnt) == 0 && cnt > 0) {
                int32_t lim = (cnt > DIJUN_RIL_MAX_PDP_ITEMS) ? DIJUN_RIL_MAX_PDP_ITEMS : cnt;
                for (int32_t i = 0; i < lim; ++i) {
                    if (!parse_setup_data_call_result(in, &ev.items[ev.count])) break;
                    if (ev.items[ev.count].active == 2 && ev.items[ev.count].net_port_name[0]) {
                        (void)ensure_netdev_up(ev.items[ev.count].net_port_name);
                    }
                    maybe_backfill_pdp_dns(slot, &ev.items[ev.count]);
                    ev.count++;
                }
            }
            filter_grace_mms_from_list(slot, &ev);
            preserve_live_kernel_pdns(slot, &ev);
            replace_cached_pdp_list(slot, ev);
            RIL_LOGI("[MMS-PDN] dataCallListChanged slot=%d cnt=%u", slot, ev.count);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
        }
        return 0;
    }

    binder_status_t handle_voice_resp(int32_t slot, transaction_code_t code, const AParcel *in,
                                      bool from_ims_voice = false)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) {
            AIBinder *ack_b = (from_ims_voice && slots_[slot].ims_voice) ? slots_[slot].ims_voice : slots_[slot].voice;
            send_ack(ack_b, 23u);
        }
        note_aidl_success();
        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;
        if (ps.internal_only || ps.client_fd < 0) return 0;
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 13u) { /* getCurrentCallsResponse (verified 0x2c26c: mov w1,#0xd) */
            struct dijun_ril_call_list_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool has_active = false;
            bool is_ims = from_ims_voice || ps.is_ims_voice || (ps.opcode == DIJUN_RIL_OP_IMS_GET_CALL_LIST);
            if (hril_err == 0) {
                int32_t cnt = 0;
                if (api_.readInt32(in, &cnt) == 0 && cnt > 0) {
                    int32_t lim = (cnt > DIJUN_RIL_MAX_CALL_ITEMS) ? DIJUN_RIL_MAX_CALL_ITEMS : cnt;
                    for (int32_t i = 0; i < lim; ++i) {
                        bool pres = false;
                        int32_t cend = 0;
                        if (!read_nullable_parcelable_begin(api_, in, &pres, &cend)) break;
                        if (!pres) continue;
                        int32_t c_state = 0, c_index = 0, c_toa = 129, c_num_pres = 0;
                        bool c_mpty = false, c_mt = false, c_voice = true, c_vp = false;
                        int8_t c_als = 0;
                        char c_num[64]{}, c_name[64]{};
                        if (api_.getDataPos(in) < cend) (void)api_.readInt32(in, &c_state);
                        if (api_.getDataPos(in) < cend) (void)api_.readInt32(in, &c_index);
                        if (api_.getDataPos(in) < cend) (void)api_.readInt32(in, &c_toa);
                        if (api_.getDataPos(in) < cend) (void)api_.readBool(in, &c_mpty);
                        if (api_.getDataPos(in) < cend) (void)api_.readBool(in, &c_mt);
                        if (api_.getDataPos(in) < cend) {
                            if (api_.readByte) {
                                (void)api_.readByte(in, &c_als);
                            } else {
                                int32_t als32 = 0;
                                (void)api_.readInt32(in, &als32);
                            }
                        }
                        if (api_.getDataPos(in) < cend) (void)api_.readBool(in, &c_voice);
                        if (api_.getDataPos(in) < cend) (void)api_.readBool(in, &c_vp);
                        if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, c_num, sizeof(c_num));
                        if (api_.getDataPos(in) < cend) (void)api_.readInt32(in, &c_num_pres);
                        if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, c_name, sizeof(c_name));
                        (void)api_.setDataPos(in, cend);
                        (void)c_als;
                        (void)c_vp;
                        (void)c_num_pres;

                        struct dijun_ril_call_item_wire &item = m.items[m.count];
                        item.index = c_index;
                        item.dir = c_mt ? 1 : 0;
                        item.state = c_state;
                        item.mode = c_voice ? 0 : 1;
                        item.mpty = c_mpty ? 1 : 0;
                        item.voice_domain = is_ims ? 1 : 0;
                        item.call_type = 0;
                        item.toa_type = c_toa;
                        copy_str(item.number, sizeof(item.number), c_num);
                        copy_str(item.alpha, sizeof(item.alpha), c_name);
                        memset(c_num, 0, sizeof(c_num));
                        m.count++;
                    }
                }
                bool raw_modem_active = false;
                for (uint32_t i = 0; i < m.count; ++i) {
                    int32_t st_i = m.items[i].state;
                    if (st_i == 0 || st_i == 1 || st_i == 2 || st_i == 3 || st_i == 4 || st_i == 5) {
                        raw_modem_active = true;
                    }
                }
                if (is_ims) {
                    merge_or_fallback_ims_call_list(ps.slot, &m);
                }
                for (uint32_t i = 0; i < m.count; ++i) {
                    int32_t st_i = m.items[i].state;
                    if (st_i == 0 || st_i == 1 || st_i == 2 || st_i == 3 || st_i == 4 || st_i == 5) {
                        has_active = true;
                    }
                }
                if (!from_ims_voice) {
                    pthread_mutex_lock(&mu_);
                    cache_cs_call_active_[ps.slot] = raw_modem_active;
                    pthread_mutex_unlock(&mu_);
                }
                if (has_active) {
                    ensure_active_ind_filter_for_call(ps.slot, false);
                }
                hub_->NotifyAudioCallMode(ps.slot, has_active);
            } else if (is_ims && bridge_ims_is_enabled()) {
                /* Even if IRadioVoice::getCurrentCalls returned RadioError on an IMS-only slot,
                 * serve our authoritative +ECPI/+EAIC IMS call table cleanly. */
                struct dijun_ril_call_list_msg snap = snapshot_ims_call_list(ps.slot);
                snap.base = {ps.slot, ps.ril_serial, ps.ril_request, kHrilErrSuccess};
                m = snap;
                for (uint32_t i = 0; i < m.count; ++i) {
                    int32_t st_i = m.items[i].state;
                    if (st_i == 0 || st_i == 1 || st_i == 2 || st_i == 3 || st_i == 4 || st_i == 5) {
                        has_active = true;
                    }
                }
                if (has_active) {
                    ensure_active_ind_filter_for_call(ps.slot, false);
                }
                hub_->NotifyAudioCallMode(ps.slot, has_active);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 14u) { /* getLastCallFailCauseResponse */
            struct dijun_ril_fail_cause_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            pthread_mutex_lock(&mu_);
            m.fail_cause = (from_ims_voice || ps.is_ims_voice) ? cache_ims_fail_cause_[ps.slot]
                                                               : cache_cs_fail_cause_[ps.slot];
            pthread_mutex_unlock(&mu_);
            if (hril_err == 0) {
                bool pres = false;
                int32_t fend = 0;
                if (read_nullable_parcelable_begin(api_, in, &pres, &fend) && pres) {
                    if (api_.getDataPos(in) < fend) (void)api_.readInt32(in, &m.fail_cause);
                    if (api_.getDataPos(in) < fend) (void)read_parcel_cstr(api_, in, m.vendor_cause, sizeof(m.vendor_cause));
                    (void)api_.setDataPos(in, fend);
                }
                pthread_mutex_lock(&mu_);
                if (from_ims_voice || ps.is_ims_voice) {
                    cache_ims_fail_cause_[ps.slot] = m.fail_cause;
                    copy_str(cache_ims_vendor_cause_[ps.slot], sizeof(cache_ims_vendor_cause_[ps.slot]), m.vendor_cause);
                } else {
                    cache_cs_fail_cause_[ps.slot] = m.fail_cause;
                    copy_str(cache_cs_vendor_cause_[ps.slot], sizeof(cache_cs_vendor_cause_[ps.slot]), m.vendor_cause);
                }
                pthread_mutex_unlock(&mu_);
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 15u) { /* getMuteResponse (verified 0x2c6e0: mov w1,#0xf) */
            struct dijun_ril_scalar_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool muted = false;
            if (hril_err == 0 && api_.readBool(in, &muted) == 0) {
                m.value0 = muted ? 1 : 0;
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else if (code == 22u) { /* isVoNrEnabledResponse */
            struct dijun_ril_scalar_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            bool vonr_en = false;
            if (hril_err == 0 && api_.readBool(in, &vonr_en) == 0) {
                m.value0 = vonr_en ? 1 : 0;
            } else {
                pthread_mutex_lock(&mu_);
                m.value0 = cache_vonr_[ps.slot] ? 1 : 0;
                pthread_mutex_unlock(&mu_);
                if (m.base.hril_error == kHrilErrInvalidResponse || m.base.hril_error == kHrilErrGenericFailure) {
                    m.base.hril_error = kHrilErrSuccess;
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
        } else {
            if (code == 5u) { /* dialResponse (verified 0x2b174: mov w1,#0x5) */
                bool is_ims_dial = (from_ims_voice || ps.is_ims_voice || ps.opcode == DIJUN_RIL_OP_IMS_DIAL);
                RIL_LOGI("dialResponse slot=%d ims=%d radio_err=%d hril_err=%d",
                         ps.slot, is_ims_dial ? 1 : 0, ri.error, hril_err);
                if (is_ims_dial) {
                    int32_t abort_cid = 0;
                    bool rem_active = false;
                    bool should_abort = on_ims_dial_response(ps.slot, ri.serial, hril_err == 0, &abort_cid, &rem_active);
                    if (hril_err != 0) {
                        hub_->NotifyAudioCallMode(ps.slot, rem_active);
                    } else if (should_abort) {
                        send_xm_force_release_and_abort(ps.slot, abort_cid > 0 ? abort_cid : 1, true);
                        send_internal_ims_hangup_tx(ps.slot, abort_cid > 0 ? abort_cid : 1);
                        hub_->NotifyAudioCallMode(ps.slot, rem_active);
                    }
                }
            }
            struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        }
        return 0;
    }

    binder_status_t handle_voice_ind(int32_t slot, transaction_code_t code, const AParcel *in,
                                     bool from_ims_voice = false)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        (void)api_.readInt32(in, &ind_type);
        if (ind_type == 1) {
            AIBinder *ack_b = (from_ims_voice && slots_[slot].ims_voice) ? slots_[slot].ims_voice : slots_[slot].voice;
            send_ack(ack_b, 23u);
        }
        note_aidl_success();
        if (code == 2u) { /* callStateChanged */
            bool has_call = has_any_live_ims_call(slot);
            if (!from_ims_voice) {
                struct dijun_ril_scalar_msg ev {};
                ev.base.slot_id = slot;
                ev.value0 = has_call ? 1 : 0;
                ev.value1 = 1;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            }
            if (from_ims_voice || bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl = snapshot_ims_call_list(slot);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            on_voice_call_dds_transition(slot, has_call);
        } else if (code == 1u) { /* callRing */
            bool mark_cs_active = false;
            if (!from_ims_voice) {
                pthread_mutex_lock(&mu_);
                mark_cs_active = !has_any_active_ims_call_locked(slot);
                pthread_mutex_unlock(&mu_);
            }
            ensure_active_ind_filter_for_call(slot, mark_cs_active);
            hub_->NotifyAudioCallMode(slot, true);
            on_voice_call_dds_transition(slot, true);
            if (from_ims_voice || bridge_ims_is_enabled()) {
                struct dijun_ril_resp_base eb {slot, 0, 0, kHrilErrSuccess};
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RING, &eb, sizeof(eb));
            }
        }
        return 0;
    }

    void set_pending_sms_meta(int32_t serial, uint8_t route_used, bool retried)
    {
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == serial) {
                pending_[i].sms_route_used = route_used;
                pending_[i].sms_retried = retried;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void set_pending_ims_voice_meta(int32_t serial, bool is_ims)
    {
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == serial) {
                pending_[i].is_ims_voice = is_ims;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void set_pending_mms_meta(int32_t serial, bool is_mms)
    {
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (pending_[i].used && pending_[i].serial == serial) {
                pending_[i].is_mms_pdp = is_mms;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    int32_t clone_pending_for_retry(const PendingSlot &orig, uint8_t new_route, bool retried)
    {
        int32_t serial = -1;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < kMaxPending; ++i) {
            if (!pending_[i].used) {
                serial = ++next_serial_;
                PendingSlot &ps = pending_[i];
                ps = orig;
                ps.used = true;
                ps.serial = serial;
                ps.created_ms = monotonic_ms();
                ps.sms_route_used = new_route;
                ps.sms_retried = retried;
                if (orig.slot >= 0 && orig.slot <= 1 &&
                    sms_tx_inflight_serial_[orig.slot] == orig.serial) {
                    sms_tx_inflight_serial_[orig.slot] = serial;
                }
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return serial;
    }

    void drain_next_queued_sms(int32_t s)
    {
        if (s < 0 || s > 1) return;
        for (;;) {
            SmsTxQueuedItem item{};
            bool dequeued = false;
            pthread_mutex_lock(&mu_);
            if (sms_tx_inflight_serial_[s] == 0 && sms_tx_q_count_[s] > 0) {
                item = sms_tx_queue_[s][sms_tx_q_head_[s]];
                sms_tx_queue_[s][sms_tx_q_head_[s]].used = false;
                sms_tx_q_head_[s] = (sms_tx_q_head_[s] + 1) % kSmsQueueCap;
                sms_tx_q_count_[s]--;
                dequeued = true;
            }
            pthread_mutex_unlock(&mu_);
            if (!dequeued || !item.used) return;

            int32_t serial = alloc_pending(
                item.client_fd, item.req_hdr,
                reinterpret_cast<const uint8_t *>(&item.sms_req),
                s, item.sms_req.base.ril_request, item.sms_req.base.ril_serial, false);
            if (serial < 0) {
                struct dijun_ril_resp_base eb {
                    s, item.sms_req.base.ril_serial, item.sms_req.base.ril_request, kHrilErrGenericFailure
                };
                (void)hub_->SendResp(item.client_fd, item.req_hdr.seq_id, item.req_hdr.opcode, 0, &eb, sizeof(eb));
                continue;
            }

            const SlotHandle &sh = slots_[s];
            bool can_xm_ims = (sh.xm_ims != nullptr && sh.xm_ims_resp != nullptr);
            uint8_t route = item.route;
            if (route == 4 && !can_xm_ims) {
                route = (item.req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS) ? 2 : 1;
            }
            set_pending_sms_meta(serial, route, false);
            pthread_mutex_lock(&mu_);
            sms_tx_inflight_serial_[s] = serial;
            sms_tx_inflight_multipart_[s] = (sms_tx_q_count_[s] > 0) ||
                                            is_multipart_sms_segment(item.req_hdr.opcode, item.sms_req);
            pthread_mutex_unlock(&mu_);

            binder_status_t st = -1;
            if (route == 4 && can_xm_ims) {
                st = send_xm_ims_sms_tx(sh.xm_ims, serial, item.sms_req, item.use_cdma_ims);
            } else if (sh.messaging) {
                st = send_aidl_sms_tx(sh.messaging, serial, route, item.sms_req,
                                      item.req_hdr.opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE,
                                      item.use_cdma_ims);
            }
            if (st == 0) {
                RIL_LOGI("[SMS-Q] slot=%d dequeued op=0x%x route=%u ser=%d",
                         s, item.req_hdr.opcode, route, serial);
                return;
            }

            drop_pending(serial);
            pthread_mutex_lock(&mu_);
            if (sms_tx_inflight_serial_[s] == serial) {
                sms_tx_inflight_serial_[s] = 0;
                sms_tx_inflight_multipart_[s] = false;
            }
            pthread_mutex_unlock(&mu_);
            struct dijun_ril_resp_base eb {
                s, item.sms_req.base.ril_serial, item.sms_req.base.ril_request, kHrilErrCmdSendFailure
            };
            (void)hub_->SendResp(item.client_fd, item.req_hdr.seq_id, item.req_hdr.opcode, 0, &eb, sizeof(eb));
        }
    }

    void write_gsm_sms_message(AParcel *in, const char *smsc_pdu, const char *pdu)
    {
        const char *sc = (smsc_pdu && smsc_pdu[0]) ? smsc_pdu : "";
        const char *tp = (pdu && pdu[0]) ? pdu : "";
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeString(in, sc, static_cast<int32_t>(strlen(sc)));
        (void)api_.writeString(in, tp, static_cast<int32_t>(strlen(tp)));
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    void write_cdma_sms_address(AParcel *in, const CdmaSmsParsed &m)
    {
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeInt32(in, m.addr_digit_mode);
        (void)api_.writeBool(in, m.addr_data_mode);
        (void)api_.writeInt32(in, m.addr_num_type);
        (void)api_.writeInt32(in, m.addr_num_plan);
        if (api_.writeByteArray) {
            (void)api_.writeByteArray(in, reinterpret_cast<const int8_t *>(m.addr_digits),
                                      static_cast<int32_t>(m.addr_len));
        } else {
            (void)api_.writeInt32(in, -1);
        }
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    void write_cdma_sms_subaddress(AParcel *in, const CdmaSmsParsed &m)
    {
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeInt32(in, m.subaddr_type);
        (void)api_.writeBool(in, m.subaddr_odd);
        if (api_.writeByteArray) {
            (void)api_.writeByteArray(in, reinterpret_cast<const int8_t *>(m.subaddr_digits),
                                      static_cast<int32_t>(m.subaddr_len));
        } else {
            (void)api_.writeInt32(in, -1);
        }
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    void write_cdma_sms_message(AParcel *in, const char *hex_pdu)
    {
        CdmaSmsParsed parsed{};
        decode_cdma_pdu_hex(hex_pdu, &parsed);
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeInt32(in, parsed.teleservice_id);
        (void)api_.writeBool(in, parsed.is_service_present);
        (void)api_.writeInt32(in, parsed.service_category);
        (void)api_.writeInt32(in, 1); /* non-null CdmaSmsAddress (verified 0x10bb0) */
        write_cdma_sms_address(in, parsed);
        (void)api_.writeInt32(in, 1); /* non-null CdmaSmsSubaddress (verified 0x10bf0) */
        write_cdma_sms_subaddress(in, parsed);
        if (api_.writeByteArray) {
            (void)api_.writeByteArray(in, reinterpret_cast<const int8_t *>(parsed.bearer_data),
                                      static_cast<int32_t>(parsed.bearer_len));
        } else {
            (void)api_.writeInt32(in, -1);
        }
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    void write_cdma_sms_ack_parcel(AParcel *in, bool error_class_err, int32_t cause)
    {
        (void)api_.writeInt32(in, 1); /* nonNull CdmaSmsAck */
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeBool(in, error_class_err); /* errorClass: false=NO_ERROR */
        (void)api_.writeInt32(in, cause);
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    void write_ims_sms_message_parcel(AParcel *in, const struct dijun_ril_sms_req &sr, bool cdma_over_ims)
    {
        /* Verified librilfusion.so:0xb2404..0xb2464:
         *   tech(0=THREE_GPP, 1=THREE_GPP2), retry, msgRef, cdmaMessage[], gsmMessage[] */
        bool is_3gpp2 = cdma_over_ims || (sr.tech == 2);
        int32_t wire_tech = is_3gpp2 ? 1 : 0;
        (void)api_.writeInt32(in, 1); /* nonNull parcelable marker */
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeInt32(in, wire_tech);
        (void)api_.writeBool(in, sr.retry != 0);
        (void)api_.writeInt32(in, sr.msg_ref);
        if (is_3gpp2) {
            (void)api_.writeInt32(in, 1); /* cdmaMessage count=1 */
            (void)api_.writeInt32(in, 1); /* element nonNull=1 */
            write_cdma_sms_message(in, sr.pdu);
            (void)api_.writeInt32(in, 0); /* gsmMessage count=0 */
        } else {
            (void)api_.writeInt32(in, 0); /* cdmaMessage count=0 */
            (void)api_.writeInt32(in, 1); /* gsmMessage count=1 */
            (void)api_.writeInt32(in, 1); /* element nonNull=1 */
            write_gsm_sms_message(in, sr.smsc_pdu, sr.pdu);
        }
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    binder_status_t send_xm_ims_sms_tx(AIBinder *xm_binder, int32_t serial,
                                       const struct dijun_ril_sms_req &sr, bool cdma_over_ims)
    {
        if (!xm_binder) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t st = -EINVAL;
        if (api_.prepareTx(xm_binder, &in) != 0 || !in) return -EINVAL;
        (void)api_.writeInt32(in, serial);
        write_ims_sms_message_parcel(in, sr, cdma_over_ims);
        (void)api_.writeInt32(in, 1); /* clientId = 1 */
        st = transact_oneway(xm_binder, 5u, &in);
        if (in) api_.parcelDelete(in);
        return st;
    }

    binder_status_t send_xm_ims_sms_ack_tx(AIBinder *xm_binder, int32_t serial,
                                           bool use_cdma, bool success, int32_t cause)
    {
        if (!xm_binder) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t st = -EINVAL;
        if (api_.prepareTx(xm_binder, &in) != 0 || !in) return -EINVAL;
        (void)api_.writeInt32(in, serial);
        if (use_cdma) {
            write_cdma_sms_ack_parcel(in, !success, cause);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            st = transact_oneway(xm_binder, 3u, &in);
        } else {
            (void)api_.writeBool(in, success);
            (void)api_.writeInt32(in, cause);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            st = transact_oneway(xm_binder, 4u, &in);
        }
        if (in) api_.parcelDelete(in);
        return st;
    }

    binder_status_t send_aidl_sms_tx(AIBinder *msg_binder, int32_t serial, uint8_t route,
                                     const struct dijun_ril_sms_req &sr,
                                     bool expect_more, bool cdma_over_ims)
    {
        if (!msg_binder) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t st = -EINVAL;
        if (api_.prepareTx(msg_binder, &in) != 0 || !in) return -EINVAL;
        (void)api_.writeInt32(in, serial);
        if (route == 2) {
            write_ims_sms_message_parcel(in, sr, cdma_over_ims);
            st = transact_oneway(msg_binder, 13u, &in);
        } else if (route == 3) {
            /* IRadioMessaging::sendCdmaSms tx=11 */
            (void)api_.writeInt32(in, 1); /* nonNull parcelable marker */
            write_cdma_sms_message(in, sr.pdu);
            st = transact_oneway(msg_binder, 11u, &in);
        } else {
            /* IRadioMessaging::sendSms tx=14 / sendSmsExpectMore tx=15 */
            (void)api_.writeInt32(in, 1); /* nonNull parcelable marker */
            write_gsm_sms_message(in, sr.smsc_pdu, sr.pdu);
            st = transact_oneway(msg_binder, expect_more ? 15u : 14u, &in);
        }
        if (in) api_.parcelDelete(in);
        return st;
    }

    bool read_cdma_sms_parcel(const AParcel *in, CdmaSmsParsed *cm)
    {
        bool present = false;
        int32_t msg_end = 0;
        if (!read_nullable_parcelable_begin(api_, in, &present, &msg_end) || !present) {
            return false;
        }
        memset(cm, 0, sizeof(*cm));
        bool dummy_bool = false;
        if (api_.getDataPos(in) < msg_end) (void)api_.readInt32(in, &cm->teleservice_id);
        if (api_.getDataPos(in) < msg_end) (void)api_.readBool(in, &dummy_bool);
        cm->is_service_present = dummy_bool;
        if (api_.getDataPos(in) < msg_end) (void)api_.readInt32(in, &cm->service_category);

        bool has_addr = false;
        int32_t addr_end = 0;
        if (api_.getDataPos(in) < msg_end &&
            read_nullable_parcelable_begin(api_, in, &has_addr, &addr_end)) {
            if (has_addr) {
                if (api_.getDataPos(in) < addr_end) (void)api_.readInt32(in, &cm->addr_digit_mode);
                if (api_.getDataPos(in) < addr_end) (void)api_.readBool(in, &cm->addr_data_mode);
                if (api_.getDataPos(in) < addr_end) (void)api_.readInt32(in, &cm->addr_num_type);
                if (api_.getDataPos(in) < addr_end) (void)api_.readInt32(in, &cm->addr_num_plan);
                if (api_.getDataPos(in) < addr_end) {
                    (void)read_parcel_byte_array(api_, in, cm->addr_digits,
                                                 sizeof(cm->addr_digits) - 1, &cm->addr_len);
                }
            }
            (void)api_.setDataPos(in, addr_end);
        }

        bool has_sub = false;
        int32_t sub_end = 0;
        if (api_.getDataPos(in) < msg_end &&
            read_nullable_parcelable_begin(api_, in, &has_sub, &sub_end)) {
            if (has_sub) {
                if (api_.getDataPos(in) < sub_end) (void)api_.readInt32(in, &cm->subaddr_type);
                if (api_.getDataPos(in) < sub_end) (void)api_.readBool(in, &cm->subaddr_odd);
                if (api_.getDataPos(in) < sub_end) {
                    (void)read_parcel_byte_array(api_, in, cm->subaddr_digits,
                                                 sizeof(cm->subaddr_digits) - 1, &cm->subaddr_len);
                }
            }
            (void)api_.setDataPos(in, sub_end);
        }

        if (api_.getDataPos(in) < msg_end) {
            (void)read_parcel_byte_array(api_, in, cm->bearer_data,
                                         sizeof(cm->bearer_data), &cm->bearer_len);
        }
        (void)api_.setDataPos(in, msg_end);
        return true;
    }

    binder_status_t complete_sms_send_resp(const PendingSlot &ps, const RadioRespInfo &ri,
                                           const AParcel *in)
    {
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        struct dijun_ril_sms_resp_msg rm {};
        rm.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
        bool has_result = false;
        int32_t rend = 0;
        if (read_nullable_parcelable_begin(api_, in, &has_result, &rend) && has_result) {
            if (api_.getDataPos(in) < rend) (void)api_.readInt32(in, &rm.msg_ref);
            if (api_.getDataPos(in) < rend) (void)read_parcel_cstr(api_, in, rm.pdu, sizeof(rm.pdu));
            if (api_.getDataPos(in) < rend) (void)api_.readInt32(in, &rm.err_code);
            (void)api_.setDataPos(in, rend);
        }
        if (hril_err != 0) {
            struct dijun_ril_sms_req sr {};
            if (ps.payload_len >= sizeof(sr)) {
                memcpy(&sr, ps.payload, sizeof(sr));
            } else if (ps.payload_len >= sizeof(struct dijun_ril_req_base)) {
                memcpy(&sr, ps.payload, ps.payload_len);
            }
            sr.smsc_pdu[sizeof(sr.smsc_pdu) - 1] = '\0';
            sr.pdu[sizeof(sr.pdu) - 1] = '\0';

            bool can_ims = false;
            AtFallbackOps fb{};
            AIBinder *msg_b = slots_[ps.slot].messaging;
            AIBinder *xm_b = slots_[ps.slot].xm_ims;
            bool xm_ready = (xm_b != nullptr && slots_[ps.slot].xm_ims_resp != nullptr);
            pthread_mutex_lock(&mu_);
            can_ims = cache_ims_reg_[ps.slot] && (cache_ims_sms_cfg_[ps.slot] != 0) && bridge_ims_is_enabled();
            fb = at_fallback_;
            pthread_mutex_unlock(&mu_);

            if (!ps.sms_retried && sr.pdu[0]) {
                uint8_t retry_route = 0;
                bool cdma_ims = false;
                if (ps.sms_route_used == 4) {
                    if (ps.opcode == DIJUN_RIL_OP_SEND_IMS_SMS && msg_b) {
                        retry_route = 2;
                        cdma_ims = (sr.tech == 2);
                    } else if (msg_b) {
                        retry_route = (ps.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS) ? 3 : 1;
                    }
                } else if (ps.sms_route_used == 2 && msg_b) {
                    retry_route = (ps.opcode == DIJUN_RIL_OP_SEND_CDMA_SMS) ? 3 : 1;
                } else if (ps.sms_route_used == 1 && can_ims && ps.opcode == DIJUN_RIL_OP_SEND_GSM_SMS) {
                    retry_route = xm_ready ? 4 : (msg_b ? 2 : 0);
                } else if (ps.sms_route_used == 3 && can_ims) {
                    retry_route = xm_ready ? 4 : (msg_b ? 2 : 0);
                    cdma_ims = true;
                }
                if (retry_route != 0) {
                    sr.retry = 1;
                    if (sr.msg_ref <= 0 && ps.slot >= 0 && ps.slot <= 1) {
                        pthread_mutex_lock(&mu_);
                        sms_tx_msg_ref_[ps.slot] = (sms_tx_msg_ref_[ps.slot] % 255) + 1;
                        sr.msg_ref = sms_tx_msg_ref_[ps.slot];
                        pthread_mutex_unlock(&mu_);
                    }
                    int32_t rser = clone_pending_for_retry(ps, retry_route, true);
                    if (rser >= 0) {
                        update_pending_payload(rser, &sr, sizeof(sr));
                        RIL_LOGW("[SMS-FB] slot=%d op=0x%x route=%u err=%d -> retry route=%u ser=%d mr=%d",
                                 ps.slot, ps.opcode, ps.sms_route_used, ri.error, retry_route, rser, sr.msg_ref);
                        binder_status_t rst = (retry_route == 4)
                            ? send_xm_ims_sms_tx(xm_b, rser, sr, cdma_ims)
                            : send_aidl_sms_tx(msg_b, rser, retry_route, sr,
                                               ps.opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, cdma_ims);
                        if (rst == 0) {
                            return 0;
                        }
                        drop_pending(rser);
                        pthread_mutex_lock(&mu_);
                        if (ps.slot >= 0 && ps.slot <= 1 &&
                            sms_tx_inflight_serial_[ps.slot] == rser) {
                            sms_tx_inflight_serial_[ps.slot] = ps.serial;
                        }
                        pthread_mutex_unlock(&mu_);
                    }
                }
            }

            /* Final AT+CMGS fallback on slot0 if AIDL path failed and PDU is non-empty
             * (pinned SEND_IMS_SMS & CDMA SMS MUST NEVER divert into AT+CMGS). */
            if (ps.slot == 0 && fb.send_sms && sr.pdu[0] &&
                ps.opcode != DIJUN_RIL_OP_SEND_CDMA_SMS &&
                ps.opcode != DIJUN_RIL_OP_SEND_IMS_SMS) {
                int32_t at_mr = 0, at_err = 0;
                if (fb.send_sms(fb.ctx, ps.slot, sr.smsc_pdu, sr.pdu,
                                ps.opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE, &at_mr, &at_err)) {
                    rm.base.hril_error = kHrilErrSuccess;
                    rm.msg_ref = at_mr;
                    rm.err_code = at_err;
                    copy_str(rm.pdu, sizeof(rm.pdu), "");
                }
            }
        }
        if (rm.base.hril_error == kHrilErrSuccess && rm.msg_ref <= 0 &&
            ps.slot >= 0 && ps.slot <= 1) {
            pthread_mutex_lock(&mu_);
            sms_tx_msg_ref_[ps.slot] = (sms_tx_msg_ref_[ps.slot] % 255) + 1;
            rm.msg_ref = sms_tx_msg_ref_[ps.slot];
            pthread_mutex_unlock(&mu_);
        }
        hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &rm, sizeof(rm));
        bool advance_q = false;
        pthread_mutex_lock(&mu_);
        if (ps.slot >= 0 && ps.slot <= 1 && sms_tx_inflight_serial_[ps.slot] == ps.serial) {
            sms_tx_inflight_serial_[ps.slot] = 0;
            sms_tx_inflight_multipart_[ps.slot] = false;
            advance_q = true;
        }
        pthread_mutex_unlock(&mu_);
        if (advance_q) {
            drain_next_queued_sms(ps.slot);
        }
        return 0;
    }

    void complete_sms_ack_resp(const PendingSlot &ps, int32_t hril_err)
    {
        bool used_at_fb = false;
        if (hril_err != 0) {
            AtFallbackOps fb{};
            pthread_mutex_lock(&mu_);
            fb = at_fallback_;
            pthread_mutex_unlock(&mu_);
            if (ps.slot == 0 && fb.send_sms_ack) {
                bool ok_flag = true;
                int32_t cause = 0;
                if (ps.payload_len >= sizeof(struct dijun_ril_sms_ack_req)) {
                    struct dijun_ril_sms_ack_req ack {};
                    memcpy(&ack, ps.payload, sizeof(ack));
                    ok_flag = (ack.success != 0);
                    cause = ack.cause;
                }
                if (fb.send_sms_ack(fb.ctx, ps.slot, ok_flag, cause)) {
                    hril_err = kHrilErrSuccess;
                    used_at_fb = true;
                }
            }
        }
        RIL_LOGI("[SMS-ACK] bridge complete slot=%d op=0x%x ser=%d hril_err=%d at_fb=%d",
                 ps.slot, ps.opcode, ps.serial, hril_err, used_at_fb ? 1 : 0);
        struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
        hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
    }

    binder_status_t handle_msg_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) send_ack(slots_[slot].messaging, 10u);
        note_aidl_success();
        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;
        if (ps.internal_only || ps.client_fd < 0) return 0;
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 9u) { /* getSmscAddressResponse */
            struct dijun_ril_smsc_msg m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                (void)read_parcel_cstr(api_, in, m.address, sizeof(m.address));
                m.tosca = (m.address[0] == '+') ? 145 : 129;
            }
            if (hril_err != 0) {
                AtFallbackOps fb{};
                int32_t cur_sim = kSimNotInserted;
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                cur_sim = cache_sim_[ps.slot];
                pthread_mutex_unlock(&mu_);
                if (ps.slot == 0 && cur_sim == kSimReady && fb.get_smsc &&
                    fb.get_smsc(fb.ctx, ps.slot, &m.tosca, m.address, sizeof(m.address))) {
                    m.base.hril_error = kHrilErrSuccess;
                } else {
                    m.base.hril_error = kHrilErrSuccess;
                    m.tosca = 145;
                    m.address[0] = '\0';
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            return 0;
        }
        if (code == 11u || code == 12u || code == 13u || code == 14u || code == 15u) {
            /* sendCdmaSmsExpectMoreResponse(11), sendCdmaSmsResponse(12),
             * sendImsSmsResponse(13), sendSmsExpectMoreResponse(14), sendSmsResponse(15) */
            return complete_sms_send_resp(ps, ri, in);
        }
        if (code == 8u) { /* getGsmBroadcastConfigResponse (verified vendor.img messaging-V3-ndk) */
            struct dijun_ril_get_cb_config_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                int32_t arr_len = 0;
                if (api_.readInt32(in, &arr_len) == 0 && arr_len > 0) {
                    uint32_t cnt = 0;
                    for (int32_t i = 0; i < arr_len; ++i) {
                        bool pres = false;
                        int32_t end = 0;
                        if (!read_nullable_parcelable_begin(api_, in, &pres, &end)) break;
                        if (pres && cnt < DIJUN_RIL_MAX_CB_RANGES) {
                            int32_t f_sid = 0, t_sid = 0, f_dcs = 0, t_dcs = 0;
                            bool sel = false;
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &f_sid);
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &t_sid);
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &f_dcs);
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &t_dcs);
                            if (api_.getDataPos(in) < end) (void)api_.readBool(in, &sel);
                            m.items[cnt].from_service_id = f_sid;
                            m.items[cnt].to_service_id = t_sid;
                            m.items[cnt].from_code_scheme = f_dcs;
                            m.items[cnt].to_code_scheme = t_dcs;
                            m.items[cnt].selected = sel ? 1u : 0u;
                            ++cnt;
                        }
                        if (pres) (void)api_.setDataPos(in, end);
                    }
                    m.count = cnt;
                    pthread_mutex_lock(&mu_);
                    cache_gsm_cb_count_[ps.slot] = cnt;
                    if (cnt > 0) memcpy(cache_gsm_cb_[ps.slot], m.items, cnt * sizeof(m.items[0]));
                    pthread_mutex_unlock(&mu_);
                }
            } else {
                AtFallbackOps fb{};
                pthread_mutex_lock(&mu_);
                fb = at_fallback_;
                uint32_t cached_cnt = cache_gsm_cb_count_[ps.slot];
                if (cached_cnt > DIJUN_RIL_MAX_CB_RANGES) cached_cnt = DIJUN_RIL_MAX_CB_RANGES;
                if (cached_cnt > 0) memcpy(m.items, cache_gsm_cb_[ps.slot], cached_cnt * sizeof(m.items[0]));
                pthread_mutex_unlock(&mu_);
                uint32_t at_cnt = 0;
                if (fb.get_cb_config && fb.get_cb_config(fb.ctx, ps.slot, m.items, DIJUN_RIL_MAX_CB_RANGES, &at_cnt)) {
                    m.count = (at_cnt <= DIJUN_RIL_MAX_CB_RANGES) ? at_cnt : DIJUN_RIL_MAX_CB_RANGES;
                    m.base.hril_error = kHrilErrSuccess;
                } else if (cached_cnt > 0) {
                    m.count = cached_cnt;
                    m.base.hril_error = kHrilErrSuccess;
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            return 0;
        }
        if (code == 7u) { /* getCdmaBroadcastConfigResponse */
            struct dijun_ril_get_cdma_cb_config_resp m {};
            m.base = {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
            if (hril_err == 0) {
                int32_t arr_len = 0;
                if (api_.readInt32(in, &arr_len) == 0 && arr_len > 0) {
                    uint32_t cnt = 0;
                    for (int32_t i = 0; i < arr_len; ++i) {
                        bool pres = false;
                        int32_t end = 0;
                        if (!read_nullable_parcelable_begin(api_, in, &pres, &end)) break;
                        if (pres && cnt < DIJUN_RIL_MAX_CB_RANGES) {
                            int32_t svc = 0, lang = 0;
                            bool sel = false;
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &svc);
                            if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &lang);
                            if (api_.getDataPos(in) < end) (void)api_.readBool(in, &sel);
                            m.items[cnt].service = svc;
                            m.items[cnt].language = lang;
                            m.items[cnt].checked = sel ? 1u : 0u;
                            ++cnt;
                        }
                        if (pres) (void)api_.setDataPos(in, end);
                    }
                    m.count = cnt;
                    pthread_mutex_lock(&mu_);
                    cache_cdma_cb_count_[ps.slot] = cnt;
                    if (cnt > 0) memcpy(cache_cdma_cb_[ps.slot], m.items, cnt * sizeof(m.items[0]));
                    pthread_mutex_unlock(&mu_);
                }
            }
            hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &m, sizeof(m));
            return 0;
        }
        if (code == 19u && hril_err != 0 && ps.payload_len >= sizeof(struct dijun_ril_set_cb_config_req)) {
            AtFallbackOps fb{};
            pthread_mutex_lock(&mu_);
            fb = at_fallback_;
            pthread_mutex_unlock(&mu_);
            if (fb.set_cb_config) {
                struct dijun_ril_set_cb_config_req cbq {};
                memcpy(&cbq, ps.payload, sizeof(cbq));
                if (fb.set_cb_config(fb.ctx, ps.slot, cbq)) {
                    hril_err = kHrilErrSuccess;
                }
            }
        }
        if (code == 1u || code == 2u || code == 3u) {
            complete_sms_ack_resp(ps, hril_err);
            return 0;
        }
        struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
        hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        return 0;
    }

    binder_status_t handle_msg_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        if (api_.readInt32(in, &ind_type) != 0) return 0;
        if (ind_type == 1) send_ack(slots_[slot].messaging, 10u);
        note_aidl_success();

        if (code == 3u) {
            /* 3=newBroadcastSms(indType, byte[] pdu) (verified vendor.img messaging-V3-ndk) */
            uint8_t pdu_bytes[272]{};
            size_t pdu_len = 0;
            if (read_parcel_byte_array(api_, in, pdu_bytes, sizeof(pdu_bytes), &pdu_len)) {
                struct dijun_ril_unsol_cb_msg ev {};
                if (parse_gsm_cb_pdu(pdu_bytes, pdu_len, slot, &ev)) {
                    if (g_cb_dedup.ShouldDropDup(slot, ev.sn, ev.mid, ev.page, ev.pages,
                                                 ev.pdu_len, ev.pdu, monotonic_ms())) {
                        RIL_LOGI("[CBS-DEDUP] slot=%d dropped duplicate sn=%d mid=%d",
                                 slot, ev.sn, ev.mid);
                        return 0;
                    }
                    RIL_LOGI("[CBS-IND] slot=%d sn=%d mid=%d page=%d/%d dcs=%s bytes=%u",
                             slot, ev.sn, ev.mid, ev.page, ev.pages, ev.dcs, ev.pdu_len);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CB_REPORT, &ev, sizeof(ev));
                } else {
                    RIL_LOGW("[CBS-IND] slot=%d short/malformed CB PDU bytes=%zu dropped", slot, pdu_len);
                }
            }
            return 0;
        }

        if (code == 4u || code == 6u) {
            /* 4=newSms(indType, byte[] pdu), 6=newSmsStatusReport(indType, byte[] pdu) */
            uint8_t pdu_bytes[272]{};
            size_t pdu_len = 0;
            if (read_parcel_byte_array(api_, in, pdu_bytes, sizeof(pdu_bytes), &pdu_len) && pdu_len > 0) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = slot;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = (code == 6u) ? 2 : 0;
                hex_encode_upper(pdu_bytes, pdu_len, ev.text, sizeof(ev.text));
                if (code == 4u && g_sms_dedup.ShouldDropDup(ev.text, true, monotonic_ms())) {
                    RIL_LOGI("[SMS-DEDUP] slot=%d dropped duplicate IRadioMessaging newSms", slot);
                    return 0;
                }
                if (code == 4u) {
                    pthread_mutex_lock(&mu_);
                    push_rx_sms_ack_route_locked(slot, false, false, monotonic_ms());
                    pthread_mutex_unlock(&mu_);
                }
                RIL_LOGI("[SMS-IND] slot=%d code=%u bytes=%zu", slot, code, pdu_len);
                hub_->BroadcastEvent(
                    (code == 6u) ? DIJUN_RIL_EVT_SMS_STATUS_REPORT : DIJUN_RIL_EVT_NEW_SMS,
                    &ev, sizeof(ev));
            }
        } else if (code == 1u) {
            /* 1=cdmaNewSms(indType, CdmaSmsMessage) */
            CdmaSmsParsed cm{};
            if (read_cdma_sms_parcel(in, &cm)) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = slot;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = 1;
                encode_cdma_pdu_hex(cm, ev.text, sizeof(ev.text));
                if (g_sms_dedup.ShouldDropDup(ev.text, false, monotonic_ms())) {
                    RIL_LOGI("[SMS-DEDUP] slot=%d dropped duplicate IRadioMessaging cdmaNewSms", slot);
                    return 0;
                }
                pthread_mutex_lock(&mu_);
                push_rx_sms_ack_route_locked(slot, true, false, monotonic_ms());
                pthread_mutex_unlock(&mu_);
                RIL_LOGI("[SMS-IND] slot=%d cdmaNewSms teleservice=%d bearer_len=%zu",
                         slot, cm.teleservice_id, cm.bearer_len);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_CDMA_SMS, &ev, sizeof(ev));
            }
        } else if (code == 5u) {
            /* 5=newSmsOnSim(indType, int32 recordNumber) */
            int32_t rec = 0;
            if (api_.readInt32(in, &rec) == 0) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = slot;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = 3;
                ev.sim_index = rec;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS_ON_SIM, &ev, sizeof(ev));
            }
        }
        return 0;
    }

    void write_dial_parcel(AParcel *in, const char *address, int32_t clir)
    {
        const char *addr = (address && address[0]) ? address : "";
        (void)api_.writeInt32(in, 1); /* non-null Dial parcelable */
        int32_t pstart = api_.getDataPos(in);
        (void)api_.writeInt32(in, 0);
        (void)api_.writeString(in, addr, static_cast<int32_t>(strlen(addr)));
        (void)api_.writeInt32(in, clir);
        (void)api_.writeInt32(in, 0); /* UusInfo[] empty */
        int32_t pend = api_.getDataPos(in);
        (void)api_.setDataPos(in, pstart);
        (void)api_.writeInt32(in, pend - pstart);
        (void)api_.setDataPos(in, pend);
    }

    int send_update_ims_reg(AIBinder *ims_binder, int32_t serial, bool reg_en, int32_t rat)
    {
        if (!ims_binder) return -1;
        AParcel *in = nullptr;
        int st = -1;
        if (api_.prepareTx(ims_binder, &in) == 0 && in) {
            /* IRadioIms::updateImsRegistrationInfo tx=2:
             *   serial, non_null(1), size, regState(1=REG,0=UNREG), regTech(1=LTE,2=NR), accessNet(3=EUTRAN,6=NGRAN), suggestedAction(0) */
            (void)api_.writeInt32(in, serial);
            (void)api_.writeInt32(in, 1);
            int32_t pstart = api_.getDataPos(in);
            (void)api_.writeInt32(in, 0);
            (void)api_.writeInt32(in, reg_en ? 1 : 0);
            (void)api_.writeInt32(in, (rat == 2) ? 2 : 1);
            (void)api_.writeInt32(in, (rat == 2) ? 6 : 3);
            (void)api_.writeInt32(in, 0);
            int32_t pend = api_.getDataPos(in);
            (void)api_.setDataPos(in, pstart);
            (void)api_.writeInt32(in, pend - pstart);
            (void)api_.setDataPos(in, pend);
            st = transact_oneway(ims_binder, 2u, &in);
            if (in) api_.parcelDelete(in);
        }
        return st;
    }

    int send_start_ims_traffic(int slot, AIBinder *ims_binder, bool outgoing)
    {
        if (!ims_binder) return -1;
        int s = clamp_slot(slot);
        int32_t serial = 0;
        int32_t token = 0;
        int32_t acc = 3;
        pthread_mutex_lock(&mu_);
        serial = ++next_serial_;
        token = ims_traffic_token_++;
        if (cache_ps_valid_[s] && cache_ps_reg_[s].radio_technology == kTechNr) {
            acc = 6; /* NGRAN */
        }
        pthread_mutex_unlock(&mu_);
        AParcel *in = nullptr;
        int st = -1;
        if (api_.prepareTx(ims_binder, &in) == 0 && in) {
            (void)api_.writeInt32(in, serial);
            (void)api_.writeInt32(in, token);
            (void)api_.writeInt32(in, 1); /* VOICE */
            (void)api_.writeInt32(in, acc);
            (void)api_.writeInt32(in, outgoing ? 1 : 2);
            st = transact_oneway(ims_binder, 3u, &in);
            if (in) api_.parcelDelete(in);
        }
        return st;
    }

    void broadcast_ims_reg_state(int slot, bool reg, int32_t tech)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&mu_);
        cache_ims_reg_[s] = reg;
        if (reg && tech > 0) {
            cache_ims_tech_[s] = tech;
        }
        int32_t out_tech = reg ? cache_ims_tech_[s] : 0;
        pthread_mutex_unlock(&mu_);
        sync_xm_ims_sms_domain(s, false);
        if (!bridge_ims_is_enabled()) return;
        struct dijun_ril_ims_reg_msg rm {};
        rm.base = {s, 0, 0, kHrilErrSuccess};
        rm.is_registered = reg ? 1 : 0;
        rm.reg_tech = out_tech;
        rm.srv_status = reg ? 2 : 0;
        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
    }

    int32_t next_internal_serial()
    {
        pthread_mutex_lock(&mu_);
        int32_t ser = next_serial_locked();
        pthread_mutex_unlock(&mu_);
        return ser;
    }

    void register_pdp_meta_locked(int s, int32_t cid, const char *apn,
                                  int32_t apn_types_bitmap, int32_t profile_id)
    {
        if (s < 0 || s > 1 || cid <= 0) return;
        size_t slot_idx = DIJUN_RIL_MAX_PDP_ITEMS;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == cid) {
                slot_idx = i;
                break;
            }
            if (!pdp_meta_[s][i].used && slot_idx == DIJUN_RIL_MAX_PDP_ITEMS) {
                slot_idx = i;
            }
        }
        if (slot_idx == DIJUN_RIL_MAX_PDP_ITEMS) {
            slot_idx = DIJUN_RIL_MAX_PDP_ITEMS - 1u;
        }
        PdpMetaEntry &me = pdp_meta_[s][slot_idx];
        me.used = true;
        me.cid = cid;
        me.apn_types_bitmap = apn_types_bitmap;
        me.profile_id = profile_id;
        copy_str(me.apn, sizeof(me.apn), apn ? apn : "");
        me.is_ims_or_emergency = is_ims_or_emergency_apn_spec(me.apn, apn_types_bitmap, profile_id);
    }

    void remove_pdp_meta_locked(int s, int32_t cid)
    {
        if (s < 0 || s > 1 || cid <= 0) return;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == cid) {
                pdp_meta_[s][i] = PdpMetaEntry{};
            }
        }
    }

    void prune_stale_pdp_meta_locked(int s)
    {
        if (s < 0 || s > 1) return;
        uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                           ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (!pdp_meta_[s][i].used) continue;
            bool alive = false;
            for (uint32_t j = 0; j < cnt; ++j) {
                if (cache_pdp_list_[s].items[j].cid == pdp_meta_[s][i].cid &&
                    cache_pdp_list_[s].items[j].active != 0) {
                    alive = true;
                    break;
                }
            }
            if (!alive) {
                pdp_meta_[s][i] = PdpMetaEntry{};
            }
        }
    }

    bool is_pdp_item_ims_or_emergency_locked(int s, const struct dijun_ril_pdp_item_wire &item) const
    {
        if (item.pcscf_prim[0] != '\0' || item.pcscf_sec[0] != '\0') {
            return true;
        }
        if (s >= 0 && s <= 1 && item.cid > 0) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
                if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == item.cid) {
                    return pdp_meta_[s][i].is_ims_or_emergency;
                }
            }
        }
        return false;
    }

    void arm_dds_waiters_locked(const int32_t *serials, size_t count)
    {
        dds_wait_count_ = 0;
        for (size_t i = 0; i < count && i < kMaxDdsWaiters; ++i) {
            if (serials[i] > 0) {
                dds_wait_serials_[dds_wait_count_] = serials[i];
                dds_wait_done_[dds_wait_count_] = false;
                dds_wait_err_[dds_wait_count_] = 0;
                dds_wait_count_++;
            }
        }
    }

    void complete_dds_waiter(int32_t serial, int32_t radio_err)
    {
        if (serial <= 0) return;
        bool matched = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < dds_wait_count_; ++i) {
            if (dds_wait_serials_[i] == serial && !dds_wait_done_[i]) {
                dds_wait_done_[i] = true;
                dds_wait_err_[i] = radio_err;
                matched = true;
                break;
            }
        }
        if (matched) {
            pthread_cond_broadcast(&dds_cv_);
        }
        pthread_mutex_unlock(&mu_);
    }

    static int64_t dds_wait_timeout_ms()
    {
        const char *env = getenv("DIJUN_RIL_DDS_WAIT_MS");
        if (env && env[0]) {
            long v = strtol(env, nullptr, 10);
            if (v >= 0 && v <= 5000) return static_cast<int64_t>(v);
        }
        return 400;
    }

    void wait_dds_waiters_bounded(int64_t timeout_ms, int32_t *out_first_err = nullptr, bool *out_timed_out = nullptr)
    {
        if (out_first_err) *out_first_err = 0;
        if (out_timed_out) *out_timed_out = false;
        if (timeout_ms <= 0) {
            pthread_mutex_lock(&mu_);
            int32_t first_err = 0;
            bool all_done = true;
            for (size_t i = 0; i < dds_wait_count_; ++i) {
                if (!dds_wait_done_[i]) all_done = false;
                else if (dds_wait_err_[i] != 0 && first_err == 0) first_err = dds_wait_err_[i];
            }
            dds_wait_count_ = 0;
            pthread_mutex_unlock(&mu_);
            if (out_first_err) *out_first_err = first_err;
            if (out_timed_out) *out_timed_out = !all_done;
            return;
        }
        struct timespec ts {};
#if defined(CLOCK_MONOTONIC)
        clock_gettime(CLOCK_MONOTONIC, &ts);
#else
        clock_gettime(CLOCK_REALTIME, &ts);
#endif
        int64_t nsec = static_cast<int64_t>(ts.tv_nsec) + (timeout_ms % 1000) * 1000000LL;
        ts.tv_sec += static_cast<time_t>(timeout_ms / 1000 + nsec / 1000000000LL);
        ts.tv_nsec = static_cast<long>(nsec % 1000000000LL);

        pthread_mutex_lock(&mu_);
        bool all_done = true;
        for (;;) {
            all_done = true;
            for (size_t i = 0; i < dds_wait_count_; ++i) {
                if (!dds_wait_done_[i]) {
                    all_done = false;
                    break;
                }
            }
            if (all_done) break;
            int rc = pthread_cond_timedwait(&dds_cv_, &mu_, &ts);
            if (rc == ETIMEDOUT) break;
        }
        int32_t first_err = 0;
        for (size_t i = 0; i < dds_wait_count_; ++i) {
            if (dds_wait_done_[i] && dds_wait_err_[i] != 0 && first_err == 0) {
                first_err = dds_wait_err_[i];
            }
        }
        dds_wait_count_ = 0;
        pthread_mutex_unlock(&mu_);
        if (out_first_err) *out_first_err = first_err;
        if (out_timed_out) *out_timed_out = !all_done;
    }

    binder_status_t send_internal_close_logical_channel(int s, int32_t channel_id)
    {
        if (s < 0 || s > 1 || channel_id <= 0 || !slots_[s].sim || !api_.isAlive(slots_[s].sim)) {
            return -ENODEV;
        }
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].sim, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeInt32(in, channel_id);
            rc = transact_oneway(slots_[s].sim, 13u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("[EUICC-APDU] auto-reclaimed logical channel slot=%d ch=%d serial=%d rc=%d",
                 s, channel_id, ser, rc);
        return rc;
    }

    void teardown_slot_non_ims_pdps(int s)
    {
        if (s < 0 || s > 1) return;
        int32_t cids[DIJUN_RIL_MAX_PDP_ITEMS]{};
        uint32_t cid_cnt = 0;
        struct dijun_ril_pdp_list_msg kept_ev {};
        kept_ev.base.slot_id = s;
        DdsTestHooks hooks{};

        pthread_mutex_lock(&mu_);
        hooks = dds_hooks_;
        uint32_t cnt = (cache_pdp_list_[s].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                           ? cache_pdp_list_[s].count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t kept_n = 0;
        for (uint32_t i = 0; i < cnt; ++i) {
            const struct dijun_ril_pdp_item_wire it = cache_pdp_list_[s].items[i];
            if (it.active == 0) continue;
            if (is_pdp_item_ims_or_emergency_locked(s, it)) {
                /* #129 mandatory invariant: strictly preserve IMS / Emergency PDNs in-place! */
                if (kept_n != i) {
                    cache_pdp_list_[s].items[kept_n] = it;
                }
                kept_ev.items[kept_n] = it;
                kept_n++;
                continue;
            }
            if (it.active == 2 && it.cid > 0 && cid_cnt < DIJUN_RIL_MAX_PDP_ITEMS) {
                cids[cid_cnt++] = it.cid;
            }
            remove_pdp_meta_locked(s, it.cid);
            reset_pdn_empty_guard_locked(s, it.cid);
            if (mms_cid_[s] == it.cid) {
                grace_mms_held_[s] = false;
                grace_mms_deadline_ms_[s] = 0;
                memset(&grace_mms_item_[s], 0, sizeof(grace_mms_item_[s]));
            }
        }
        /* Zero ONLY unused tail entries; NEVER memset over kept IMS/Emergency PDNs! */
        for (uint32_t j = kept_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
            memset(&cache_pdp_list_[s].items[j], 0, sizeof(cache_pdp_list_[s].items[j]));
        }
        cache_pdp_list_[s].count = kept_n;
        cache_pdp_list_[s].base = {s, 0, 0, kHrilErrSuccess};
        kept_ev.count = kept_n;
        if (kept_n == 0) {
            clear_all_pdn_empty_guards_locked(s);
            explicit_deactivate_cid_[s] = -2;
            explicit_deactivate_until_ms_[s] = monotonic_ms() + 15000;
        } else if (cid_cnt >= 1u) {
            explicit_deactivate_cid_[s] = cids[0];
            explicit_deactivate_until_ms_[s] = monotonic_ms() + 15000;
        }
        if (cid_cnt > 0) {
            old_pdp_teardown_count_ += static_cast<int32_t>(cid_cnt);
        }
        pthread_mutex_unlock(&mu_);

        if (cid_cnt > 0) {
            stop_clatd_for_slot(s);
        }

        int32_t wait_serials[DIJUN_RIL_MAX_PDP_ITEMS]{};
        size_t wait_cnt = 0;
        if (hooks.on_deactivate_pdp) {
            for (uint32_t i = 0; i < cid_cnt; ++i) {
                (void)hooks.on_deactivate_pdp(hooks.ctx, s, cids[i]);
            }
        } else if (slots_[s].data && api_.isAlive(slots_[s].data) && cid_cnt > 0) {
            for (uint32_t i = 0; i < cid_cnt; ++i) {
                wait_serials[i] = next_internal_serial();
            }
            pthread_mutex_lock(&mu_);
            arm_dds_waiters_locked(wait_serials, cid_cnt);
            pthread_mutex_unlock(&mu_);
            for (uint32_t i = 0; i < cid_cnt; ++i) {
                AParcel *in = nullptr;
                bool sent = false;
                if (api_.prepareTx(slots_[s].data, &in) == 0 && in) {
                    (void)api_.writeInt32(in, wait_serials[i]);
                    (void)api_.writeInt32(in, cids[i]);
                    (void)api_.writeInt32(in, 0);
                    if (transact_oneway(slots_[s].data, 3u, &in) == 0) {
                        wait_cnt++;
                        sent = true;
                    }
                    if (in) api_.parcelDelete(in);
                }
                if (!sent) {
                    /* Immediately settle unsent waiter so partial tx failure never stalls until timeout */
                    complete_dds_waiter(wait_serials[i], -EIO);
                }
            }
            if (wait_cnt > 0) {
                wait_dds_waiters_bounded(dds_wait_timeout_ms());
            } else {
                pthread_mutex_lock(&mu_);
                dds_wait_count_ = 0;
                pthread_mutex_unlock(&mu_);
            }
        }
        if (cid_cnt > 0 && hub_) {
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &kept_ev, sizeof(kept_ev));
        }
    }

    int32_t execute_atomic_dds_switch(int new_slot, bool is_temp_call, bool restore_primary)
    {
        if (new_slot < 0 || new_slot > 1) return kHrilErrInvalidParameter;
        /* Strict serialization & lock ordering invariant: ALWAYS acquire dds_mtx_ -> mu_. */
        pthread_mutex_lock(&dds_mtx_);

        int old_slot = 0;
        int32_t saved_primary = 0;
        bool saved_temp = false;
        DdsTestHooks hooks{};
        pthread_mutex_lock(&mu_);
        old_slot = active_dds_slot_;
        saved_primary = primary_dds_slot_;
        saved_temp = temp_call_dds_active_;
        hooks = dds_hooks_;
        pthread_mutex_unlock(&mu_);

        bool disabled_old = false;
        if (old_slot != new_slot) {
            pthread_mutex_lock(&mu_);
            slots_[old_slot].last_data_allowed = 0;
            pthread_mutex_unlock(&mu_);
            binder_status_t d_rc = hooks.on_set_data_allowed
                                       ? hooks.on_set_data_allowed(hooks.ctx, old_slot, false)
                                       : send_data_allowed_sync(old_slot, false, nullptr);
            (void)d_rc;
            disabled_old = true;
            teardown_slot_non_ims_pdps(old_slot);
        }

        int32_t pref_radio_err = 0;
        binder_status_t pref_rc = 0;
        if (hooks.on_set_preferred_data_modem) {
            pref_rc = hooks.on_set_preferred_data_modem(hooks.ctx, static_cast<int8_t>(new_slot));
        } else if (radio_config_ && api_.isAlive(radio_config_)) {
            pref_rc = send_set_preferred_data_modem_sync(static_cast<int8_t>(new_slot), &pref_radio_err);
        }

        int32_t allow_radio_err = 0;
        binder_status_t allow_rc = 0;
        if (pref_rc == 0) {
            bool need_push_profile = false;
            pthread_mutex_lock(&mu_);
            if (!slots_[new_slot].data_profiles_pushed &&
                (hooks.on_set_data_profile || slots_[new_slot].data != nullptr)) {
                slots_[new_slot].data_profiles_pushed = true;
                need_push_profile = true;
            }
            pthread_mutex_unlock(&mu_);
            if (need_push_profile) {
                if (hooks.on_set_data_profile) {
                    (void)hooks.on_set_data_profile(hooks.ctx, new_slot);
                } else {
                    (void)send_data_profile(new_slot);
                }
            }
            /* Always execute setDataAllowed(new_slot, true) INSIDE dds_mtx_ so modem RadioError
             * triggers full transaction rollback before active_dds_slot_ is committed! */
            if (hooks.on_set_data_allowed) {
                allow_rc = hooks.on_set_data_allowed(hooks.ctx, new_slot, true);
            } else if (slots_[new_slot].data && api_.isAlive(slots_[new_slot].data)) {
                allow_rc = send_data_allowed_sync(new_slot, true, &allow_radio_err);
            }
        }

        if (pref_rc != 0 || allow_rc != 0) {
            /* Transaction rollback: restore previous DDS slot cleanly */
            RIL_LOGW("[DUALSIM-DDS] switch %d->%d failed (pref_rc=%d pref_err=%d allow_rc=%d allow_err=%d) -> rolling back to slot=%d",
                     old_slot, new_slot, pref_rc, pref_radio_err, allow_rc, allow_radio_err, old_slot);
            pthread_mutex_lock(&mu_);
            slots_[new_slot].last_data_allowed = 0;
            pthread_mutex_unlock(&mu_);
            if (disabled_old && old_slot != new_slot) {
                if (hooks.on_set_preferred_data_modem) {
                    (void)hooks.on_set_preferred_data_modem(hooks.ctx, static_cast<int8_t>(old_slot));
                } else if (radio_config_ && api_.isAlive(radio_config_)) {
                    (void)send_set_preferred_data_modem_sync(static_cast<int8_t>(old_slot), nullptr);
                }
                pthread_mutex_lock(&mu_);
                slots_[old_slot].last_data_allowed = 1;
                pthread_mutex_unlock(&mu_);
                if (hooks.on_set_data_allowed) {
                    (void)hooks.on_set_data_allowed(hooks.ctx, old_slot, true);
                } else if (slots_[old_slot].data && api_.isAlive(slots_[old_slot].data)) {
                    (void)send_data_allowed_sync(old_slot, true, nullptr);
                }
            }
            pthread_mutex_lock(&mu_);
            active_dds_slot_ = old_slot;
            primary_dds_slot_ = saved_primary;
            temp_call_dds_active_ = saved_temp;
            dds_rollback_count_++;
            pthread_mutex_unlock(&mu_);
            pthread_mutex_unlock(&dds_mtx_);
            return kHrilErrGenericFailure;
        }

        /* Only refresh an actually discovered non-IMS netdev name (NO blind ccmni%d guess!) */
        char ifname[16]{};
        pthread_mutex_lock(&mu_);
        slots_[new_slot].last_data_allowed = 1;
        uint32_t ncnt = (cache_pdp_list_[new_slot].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                            ? cache_pdp_list_[new_slot].count : DIJUN_RIL_MAX_PDP_ITEMS;
        for (uint32_t i = 0; i < ncnt; ++i) {
            const struct dijun_ril_pdp_item_wire &it = cache_pdp_list_[new_slot].items[i];
            if (it.active == 2 && it.net_port_name[0] &&
                !is_pdp_item_ims_or_emergency_locked(new_slot, it)) {
                copy_str(ifname, sizeof(ifname), it.net_port_name);
                break;
            }
        }
        if (!is_temp_call && !restore_primary) {
            primary_dds_slot_ = new_slot;
        }
        active_dds_slot_ = new_slot;
        dds_switch_seq_++;
        dds_epoch_++;
        if (ifname[0]) {
            netdev_refresh_count_++;
        }
        pthread_mutex_unlock(&mu_);

        if (ifname[0]) {
            if (hooks.on_ensure_netdev_up) {
                (void)hooks.on_ensure_netdev_up(hooks.ctx, ifname);
            } else {
                (void)ensure_netdev_up(ifname);
            }
        }
        pthread_mutex_unlock(&dds_mtx_);
        return kHrilErrSuccess;
    }

    void on_voice_call_dds_transition(int call_slot, bool in_call)
    {
        if (call_slot < 0 || call_slot > 1) return;
        int target_slot = -1;
        bool is_temp = false;
        bool is_restore = false;
        pthread_mutex_lock(&mu_);
        if (in_call) {
            if (call_slot != active_dds_slot_ && cache_sim_[call_slot] == kSimReady) {
                if (!temp_call_dds_active_) {
                    primary_dds_slot_ = active_dds_slot_;
                }
                temp_call_dds_active_ = true;
                target_slot = call_slot;
                is_temp = true;
            }
        } else {
            if (temp_call_dds_active_ && call_slot == active_dds_slot_) {
                temp_call_dds_active_ = false;
                target_slot = primary_dds_slot_;
                is_restore = true;
            }
        }
        pthread_mutex_unlock(&mu_);
        if (target_slot >= 0) {
            execute_atomic_dds_switch(target_slot, is_temp, is_restore);
            RIL_LOGI("[DUALSIM-VOICE-DDS] call_slot=%d in_call=%d -> dds=%d temp=%d restore=%d",
                     call_slot, in_call ? 1 : 0, target_slot, is_temp ? 1 : 0, is_restore ? 1 : 0);
        }
    }

    binder_status_t send_data_allowed_sync(int s, bool allowed, int32_t *out_radio_err)
    {
        if (out_radio_err) *out_radio_err = 0;
        if (s < 0 || s > 1 || !slots_[s].data || !api_.isAlive(slots_[s].data)) return -ENODEV;
        int32_t ser = next_internal_serial();
        pthread_mutex_lock(&mu_);
        arm_dds_waiters_locked(&ser, 1u);
        pthread_mutex_unlock(&mu_);

        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].data, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeBool(in, allowed);
            rc = transact_oneway(slots_[s].data, 8u, &in);
            if (in) api_.parcelDelete(in);
        }
        if (rc != 0) {
            pthread_mutex_lock(&mu_);
            dds_wait_count_ = 0;
            pthread_mutex_unlock(&mu_);
            RIL_LOGW("[DUALSIM-DDS] slot=%d setDataAllowed(%d) serial=%d tx_rc=%d",
                     s, allowed ? 1 : 0, ser, rc);
            return rc;
        }
        int32_t radio_err = 0;
        bool timed_out = false;
        wait_dds_waiters_bounded(dds_wait_timeout_ms(), &radio_err, &timed_out);
        if (out_radio_err) *out_radio_err = radio_err;
        RIL_LOGI("[DUALSIM-DDS] slot=%d setDataAllowed(%d) serial=%d radio_err=%d timeout=%d",
                 s, allowed ? 1 : 0, ser, radio_err, timed_out ? 1 : 0);
        return (radio_err != 0) ? -EIO : 0;
    }

    binder_status_t send_data_allowed(int s, bool allowed)
    {
        if (s < 0 || s > 1 || !slots_[s].data) return -ENODEV;
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].data, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeBool(in, allowed);
            rc = transact_oneway(slots_[s].data, 8u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("[IMS-LINK] slot=%d setDataAllowed(%d) serial=%d rc=%d", s, allowed ? 1 : 0, ser, rc);
        return rc;
    }

    binder_status_t send_data_profile(int s)
    {
        if (s < 0 || s > 1 || !slots_[s].data) return -ENODEV;
        CarrierApnBundle bundle = get_slot_carrier_apn_bundle(s);
        bool intl_roam = is_slot_intl_roaming(s);
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].data, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeInt32(in, 3); /* DataProfileInfo[3]: default + carrier MMS + ims */
            write_data_profile_info(in, 0, bundle.default_apn, "IPV4V6", bundle.default_auth,
                                    bundle.default_user, bundle.default_pass, 0x1017, true, false, intl_roam);
            write_data_profile_info(in, 1001, bundle.mms_apn, "IPV4V6", bundle.mms_auth,
                                    bundle.mms_user, bundle.mms_pass, 0x06, false, false, intl_roam);
            write_data_profile_info(in, 2, "ims", "IPV4V6", 0,
                                    "", "", 0x40, false, true, intl_roam);
            rc = transact_oneway(slots_[s].data, 9u, &in);
            if (in) api_.parcelDelete(in);
        }
        RIL_LOGI("[MMS-PDN] slot=%d setDataProfile(%s+%s+ims) serial=%d rc=%d",
                 s, bundle.default_apn, bundle.mms_apn, ser, rc);
        return rc;
    }

    binder_status_t tx_xm_ims_bearer_state_confirm(int s, int32_t aid, int32_t action, int32_t status)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            /* Verified byte-exact against xm_ims_ndk.so:0x3f620 & librilfusion.so:0xa8054:
             * IXmExtImsRadio::imsBearerStateConfirm (tx=1u, FLAG_ONEWAY):
             * (int32 serial, int32 aid, int32 action, int32 status=0, int32 clientId=1) */
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeInt32(in, aid);
            (void)api_.writeInt32(in, action);
            (void)api_.writeInt32(in, status);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 1u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_ims_bearer_notification(int s, int32_t enable)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeInt32(in, enable);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 2u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_ims_reg_report(int s)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 12u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_ims_cfg_feature_value(int s, int32_t feature_id, int32_t net,
                                                    int32_t val, int32_t is_last)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeInt32(in, feature_id);
            (void)api_.writeInt32(in, net);
            (void)api_.writeInt32(in, val);
            (void)api_.writeInt32(in, is_last);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 39u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_imscfg(int s, bool volte, bool vilte, bool vowifi, bool viwifi,
                                     bool sms, bool eims)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeBool(in, volte);
            (void)api_.writeBool(in, vilte);
            (void)api_.writeBool(in, vowifi);
            (void)api_.writeBool(in, viwifi);
            (void)api_.writeBool(in, sms);
            (void)api_.writeBool(in, eims);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 41u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_voice_domain_pref(int s, int32_t vdp)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeInt32(in, vdp);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 42u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    binder_status_t tx_xm_set_modem_ims_cfg(int s, const char *keys, const char *vals, int32_t cfg_type)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims || !keys || !vals) return -ENODEV;
        AParcel *in = nullptr;
        binder_status_t rc = -EINVAL;
        if (api_.prepareTx(slots_[s].xm_ims, &in) == 0 && in) {
            (void)api_.writeInt32(in, next_internal_serial());
            (void)api_.writeString(in, keys, static_cast<int32_t>(strlen(keys)));
            (void)api_.writeString(in, vals, static_cast<int32_t>(strlen(vals)));
            (void)api_.writeInt32(in, cfg_type);
            (void)api_.writeInt32(in, 1); /* clientId = 1 */
            rc = transact_oneway(slots_[s].xm_ims, 44u, &in);
            if (in) api_.parcelDelete(in);
        }
        return rc;
    }

    void push_rx_sms_ack_route_locked(int s, bool is_cdma, bool via_xm_ims, int64_t now_ms)
    {
        if (s < 0 || s > 1) return;
        if (rx_sms_ack_q_count_[s] >= kRxSmsAckQueueCap) {
            rx_sms_ack_q_head_[s] = (rx_sms_ack_q_head_[s] + 1u) % kRxSmsAckQueueCap;
            --rx_sms_ack_q_count_[s];
        }
        size_t tail = (rx_sms_ack_q_head_[s] + rx_sms_ack_q_count_[s]) % kRxSmsAckQueueCap;
        rx_sms_ack_q_[s][tail] = {is_cdma, via_xm_ims, now_ms};
        ++rx_sms_ack_q_count_[s];
        last_rx_sms_is_cdma_[s] = is_cdma;
        last_rx_sms_via_xm_ims_[s] = via_xm_ims;
    }

    bool pop_rx_sms_ack_route_locked(int s, bool *out_cdma, bool *out_xm, int64_t *out_rx_ms)
    {
        if (s < 0 || s > 1 || rx_sms_ack_q_count_[s] == 0) return false;
        const RxSmsAckRoute &item = rx_sms_ack_q_[s][rx_sms_ack_q_head_[s]];
        if (out_cdma) *out_cdma = item.is_cdma;
        if (out_xm) *out_xm = item.via_xm_ims;
        if (out_rx_ms) *out_rx_ms = item.rx_ms;
        rx_sms_ack_q_head_[s] = (rx_sms_ack_q_head_[s] + 1u) % kRxSmsAckQueueCap;
        --rx_sms_ack_q_count_[s];
        if (rx_sms_ack_q_count_[s] > 0) {
            const RxSmsAckRoute &nxt = rx_sms_ack_q_[s][rx_sms_ack_q_head_[s]];
            last_rx_sms_is_cdma_[s] = nxt.is_cdma;
            last_rx_sms_via_xm_ims_[s] = nxt.via_xm_ims;
        } else {
            last_rx_sms_is_cdma_[s] = false;
            last_rx_sms_via_xm_ims_[s] = false;
        }
        return true;
    }

    bool should_enable_xm_sms_over_ip_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        if (!bridge_ims_is_enabled()) return false;
        if (bridge_nas_sms_mode() == NasSmsMode::kForce) return false;
        /* Never enable sms_over_ip=1 before true IMS registration AND OHOS explicit opt-in;
         * premature sms_over_ip=1 causes 5G MT-SMS to stall ~56s on unregistered IMS before NAS fallback. */
        return cache_ims_reg_[s] && (cache_ims_sms_cfg_[s] != 0);
    }

    void sync_xm_ims_sms_domain(int s, bool force)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return;
        bool want_ip = false;
        bool need_send = false;
        bool reg_snap = false;
        int32_t cfg_snap = 0;
        pthread_mutex_lock(&mu_);
        want_ip = should_enable_xm_sms_over_ip_locked(s);
        reg_snap = cache_ims_reg_[s];
        cfg_snap = cache_ims_sms_cfg_[s];
        if (force || xm_ims_sms_over_ip_sent_[s] != want_ip) {
            xm_ims_sms_over_ip_sent_[s] = want_ip;
            need_send = true;
        }
        pthread_mutex_unlock(&mu_);
        if (!need_send) return;
        binder_status_t rc = tx_xm_set_modem_ims_cfg(
            s, "sms_over_ip,sms_over_sgs", want_ip ? "1,1" : "0,1", 0);
        RIL_LOGI("[XM-IMS-SMS-DOM] slot=%d sms_over_ip=%d sms_over_sgs=1 ims_reg=%d sms_cfg=%d rc=%d",
                 s, want_ip ? 1 : 0, reg_snap ? 1 : 0, cfg_snap, rc);
    }

    void activate_xm_ims_slot(int s, bool nas_sms_fallback)
    {
        if (s < 0 || s > 1 || !slots_[s].xm_ims) return;
        int32_t sim_state = kSimNotInserted;
        bool skip_empty = false;
        bool skip_dup = false;
        bool want_sms_over_ip = false;
        int64_t now = monotonic_ms();
        pthread_mutex_lock(&mu_);
        sim_state = cache_sim_[s];
        /* Require SIM_READY for ALL slots (including slot 0) so early-boot calls before modem/SIM ready
         * never burn the 15s cooldown with RADIO_NOT_AVAILABLE. */
        if (sim_state != kSimReady) {
            skip_empty = true;
        } else if (last_xm_activate_ms_[s] > 0 &&
                   (now - last_xm_activate_ms_[s]) < 15000 &&
                   !(nas_sms_fallback && !last_xm_activate_nas_[s])) {
            skip_dup = true;
        } else {
            last_xm_activate_ms_[s] = now;
            last_xm_activate_nas_[s] = nas_sms_fallback;
            want_sms_over_ip = should_enable_xm_sms_over_ip_locked(s);
            xm_ims_sms_over_ip_sent_[s] = want_sms_over_ip;
        }
        pthread_mutex_unlock(&mu_);
        if (skip_empty) {
            RIL_LOGI("[XM-IMS] slot=%d skip activate (sim_state=%d not ready)", s, sim_state);
            return;
        }
        if (skip_dup) {
            RIL_LOGI("[XM-IMS] slot=%d skip duplicate activate (cooldown nas=%d)",
                     s, nas_sms_fallback ? 1 : 0);
            return;
        }
        binder_status_t r2 = tx_xm_set_ims_bearer_notification(s, 1);
        binder_status_t r12 = tx_xm_set_ims_reg_report(s);
        binder_status_t r42 = tx_xm_set_voice_domain_pref(s, 3); /* IMS_PS_PREF */
        const char *cfg_keys = nas_sms_fallback ? "sms_over_ip,sms_over_sgs,mtk_ct_volte_support"
                                                : "sms_over_ip,sms_over_sgs";
        const char *cfg_vals = nas_sms_fallback
                                   ? (want_sms_over_ip ? "1,1,1" : "0,1,1")
                                   : (want_sms_over_ip ? "1,1" : "0,1");
        binder_status_t r44 = tx_xm_set_modem_ims_cfg(s, cfg_keys, cfg_vals, 0);
        (void)tx_xm_set_ims_cfg_feature_value(s, 0, 13 /* LTE */, 1, 0);
        (void)tx_xm_set_ims_cfg_feature_value(s, 0, 20 /* NR */, 1, 1);
        binder_status_t r41 = tx_xm_set_imscfg(s, true, false, false, false, true, true);
        RIL_LOGI("[XM-IMS] slot=%d activate tx2=%d tx12=%d tx42=%d tx44=%d tx41=%d nas=%d sms_over_ip=%d",
                 s, r2, r12, r42, r44, r41, nas_sms_fallback ? 1 : 0, want_sms_over_ip ? 1 : 0);
    }

    void request_ims_pdn_if_needed(int s, int32_t rat)
    {
        int sc = clamp_slot(s);
        if (!slots_[sc].data) return;
        const int64_t now = monotonic_ms();
        bool should_send = false;
        int32_t eff_rat = rat;
        pthread_mutex_lock(&mu_);
        bool ps_attached = (cache_sim_[sc] == kSimReady) && cache_ps_valid_[sc] &&
                           (cache_ps_reg_[sc].reg_status == 1 || cache_ps_reg_[sc].reg_status == 5);
        if (ps_attached) {
            eff_rat = (cache_ps_reg_[sc].radio_technology == kTechNr) ? 2 : 1;
        }
        if (ps_attached && !has_active_ims_pdn_locked(sc) && internal_ims_pdn_serial_[sc] == 0 &&
            (last_ims_pdn_req_ms_[sc] == 0 || (now - last_ims_pdn_req_ms_[sc]) >= 15000)) {
            last_ims_pdn_req_ms_[sc] = now;
            should_send = true;
        }
        pthread_mutex_unlock(&mu_);
        if (should_send) {
            send_internal_ims_pdn(sc, eff_rat);
        }
    }

    void send_internal_ims_pdn(int s, int32_t rat)
    {
        SlotHandle &sh = slots_[s];
        if (!sh.data) return;
        int32_t ser = 0;
        pthread_mutex_lock(&mu_);
        ser = ++next_serial_;
        internal_ims_pdn_serial_[s] = ser;
        pthread_mutex_unlock(&mu_);
        binder_status_t pdn_rc = -EINVAL;
        AParcel *in = nullptr;
        if (api_.prepareTx(sh.data, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeInt32(in, (rat == 2) ? 6 : 3);
            write_data_profile_info(in, 2, "ims", "IPV4V6", 0, "", "", 64 /* APN_TYPE_IMS */, false, true);
            (void)api_.writeBool(in, true);
            (void)api_.writeInt32(in, 1);
            (void)api_.writeInt32(in, 0);
            (void)api_.writeInt32(in, 0);
            (void)api_.writeInt32(in, 0);
            (void)api_.writeInt32(in, 0);
            (void)api_.writeBool(in, true);
            pdn_rc = transact_oneway(sh.data, 13u, &in);
            if (in) api_.parcelDelete(in);
        }
        if (pdn_rc != 0) {
            pthread_mutex_lock(&mu_);
            if (internal_ims_pdn_serial_[s] == ser) internal_ims_pdn_serial_[s] = 0;
            pthread_mutex_unlock(&mu_);
        }
        RIL_LOGI("[IMS-LINK] slot=%d setupDataCall(ims) serial=%d rat=%d rc=%d", s, ser, rat, pdn_rc);
    }

    void maybe_check_nas_sms_auto(int slot, int64_t now_ms)
    {
        int s = clamp_slot(slot);
        NasSmsMode nmode = bridge_nas_sms_mode();
        if (nmode == NasSmsMode::kOff || !bridge_ims_is_enabled()) return;
        SlotHandle &sh = slots_[s];
        if (sh.nas_sms_auto_applied) return;

        bool trigger = false;
        AtFallbackOps fb{};
        pthread_mutex_lock(&mu_);
        bool ims_reg = cache_ims_reg_[s];
        bool cs_camped = cache_cs_valid_[s] &&
                         (cache_cs_reg_[s].reg_status == 1 || cache_cs_reg_[s].reg_status == 5);
        int64_t t0 = ims_try_start_ms_[s];
        if (nmode == NasSmsMode::kForce) {
            trigger = true;
        } else if (!ims_reg && !cs_camped && t0 > 0 && (now_ms - t0) >= 15000) {
            trigger = true;
        }
        fb = at_fallback_;
        pthread_mutex_unlock(&mu_);
        if (!trigger) return;

        sh.nas_sms_auto_applied = true;
        RIL_LOGI("[NAS-SMS] slot=%d enabling LTE SMS-over-NAS mode=%d",
                 s, static_cast<int>(nmode));
        if (sh.xm_ims) {
            (void)tx_xm_set_modem_ims_cfg(s, "sms_over_sgs,mtk_ct_volte_support", "1,1", 0);
        }
        if (s == 0 && !sh.xm_ims && fb.exec_modem_ims_cfg_at) {
            (void)fb.exec_modem_ims_cfg_at(fb.ctx, s, true, true);
        }
    }

    void ensure_ims_pdn_and_reg(int slot)
    {
        int s = clamp_slot(slot);
        if (!bridge_ims_is_enabled()) return;
        int64_t now = monotonic_ms();
        int32_t rat = 1;
        AtFallbackOps fb{};
        bool need_try = false;
        pthread_mutex_lock(&mu_);
        if (ims_try_start_ms_[s] == 0) {
            ims_try_start_ms_[s] = now;
        }
        if (!cache_ims_reg_[s] && (last_ims_reg_try_ms_[s] == 0 || (now - last_ims_reg_try_ms_[s]) >= 5000)) {
            last_ims_reg_try_ms_[s] = now;
            need_try = true;
            rat = (cache_ps_valid_[s] && cache_ps_reg_[s].radio_technology == kTechNr) ? 2 : 1;
            cache_ims_tech_[s] = rat;
            fb = at_fallback_;
        }
        pthread_mutex_unlock(&mu_);
        if (!need_try) {
            maybe_check_nas_sms_auto(s, now);
            return;
        }

        SlotHandle &sh = slots_[s];
        bool nas_force = (bridge_nas_sms_mode() == NasSmsMode::kForce) || sh.nas_sms_auto_applied;
        RIL_LOGI("[IMS-LINK] slot=%d ensure_ims_pdn_and_reg rat=%d has_data=%d has_ims=%d has_xm=%d has_at=%d",
                 s, rat, sh.data ? 1 : 0, sh.ims ? 1 : 0, sh.xm_ims ? 1 : 0,
                 (s == 0 && fb.ims_at_set_switch) ? 1 : 0);

        if (sh.xm_ims && sh.xm_ims_resp) {
            sh.xm_ims_activated = true;
            activate_xm_ims_slot(s, nas_force);
        }

        int eims_rc = -1, cireg_rc = -1;
        int32_t at_reg = 0, at_ext = 0;
        if (s == 0 && !sh.xm_ims && fb.ims_at_set_switch) {
            (void)fb.ims_at_set_switch(fb.ctx, s, true, &eims_rc, &cireg_rc);
            if (fb.exec_modem_ims_cfg_at) {
                (void)fb.exec_modem_ims_cfg_at(fb.ctx, s, nas_force, false);
            }
            if (fb.ims_at_query_reg) {
                (void)fb.ims_at_query_reg(fb.ctx, s, &at_reg, &at_ext);
            }
            RIL_LOGI("[IMS-LINK] slot=%d AT+EIMSCFG/CIREG=2 cfg_rc=%d cireg_rc=%d cireg_reg=%d",
                     s, eims_rc, cireg_rc, at_reg);
        }

        if (sh.data) {
            if (!sh.data_profiles_pushed) {
                sh.data_profiles_pushed = true;
                (void)send_data_allowed(s, true);
                (void)send_data_profile(s);
            }
            /* Establish/bind dedicated ims PDN on generic AOSP HALs OR China Mobile PLMNs
             * (46000/46002/46004/46007/46008/46013) where modem waits for host ims PDN. */
            if (!sh.xm_ims || is_slot_china_mobile(s)) {
                request_ims_pdn_if_needed(s, rat);
            }
        }
        if (sh.ims) {
            int32_t ser = 0;
            pthread_mutex_lock(&mu_);
            ser = ++next_serial_;
            internal_ims_reg_serial_[s] = ser;
            pthread_mutex_unlock(&mu_);
            int st = send_update_ims_reg(sh.ims, ser, true, rat);
            RIL_LOGI("[IMS-LINK] slot=%d IRadioIms::updateImsRegistrationInfo serial=%d rat=%d rc=%d",
                     s, ser, rat, st);
            if (st != 0) {
                pthread_mutex_lock(&mu_);
                if (internal_ims_reg_serial_[s] == ser) internal_ims_reg_serial_[s] = 0;
                pthread_mutex_unlock(&mu_);
            }
        }
        if (at_reg != 0) {
            broadcast_ims_reg_state(s, true, rat);
        } else {
            maybe_check_nas_sms_auto(s, now);
        }
    }

    binder_status_t handle_ims_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        (void)in;
        note_aidl_success();
        RIL_LOGW("IRadioIms ind slot=%d code=%u", slot, code);
        if (code == 3u) { /* triggerImsDeregistration */
            broadcast_ims_reg_state(slot, false, 0);
        }
        return 0;
    }

    binder_status_t handle_ims_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        note_aidl_success();
        bool is_internal = false;
        bool has_xm = false;
        bool cached_reg = false;
        int32_t cached_tech = 1;
        AtFallbackOps fb{};
        int32_t ps_rat = 1;
        pthread_mutex_lock(&mu_);
        if (ri.serial != 0 && ri.serial == internal_ims_reg_serial_[slot]) {
            internal_ims_reg_serial_[slot] = 0;
            is_internal = true;
        }
        has_xm = (slots_[slot].xm_ims != nullptr);
        cached_reg = cache_ims_reg_[slot];
        if (cached_reg && cache_ims_tech_[slot] > 0) cached_tech = cache_ims_tech_[slot];
        fb = at_fallback_;
        ps_rat = (cache_ps_valid_[slot] && cache_ps_reg_[slot].radio_technology == kTechNr) ? 2 : 1;
        pthread_mutex_unlock(&mu_);
        RIL_LOGI("[IMS-LINK] slot=%d IRadioIms resp code=%u serial=%d radio_err=%d internal=%d has_xm=%d cached_reg=%d",
                 slot, code, ri.serial, ri.error, is_internal ? 1 : 0, has_xm ? 1 : 0, cached_reg ? 1 : 0);

        if (is_internal) {
            if (code == 2u && bridge_ims_is_enabled()) {
                bool reg_ok = (ri.error == 0);
                int32_t emit_tech = ps_rat;
                if (!reg_ok && cached_reg) {
                    reg_ok = true;
                    emit_tech = cached_tech;
                }
                if (!reg_ok && !has_xm && slot == 0 && fb.ims_at_query_reg) {
                    int32_t at_reg = 0, at_ext = 0;
                    if (fb.ims_at_query_reg(fb.ctx, slot, &at_reg, &at_ext) && at_reg != 0) {
                        reg_ok = true;
                    }
                }
                if (reg_ok) {
                    broadcast_ims_reg_state(slot, true, emit_tech);
                }
            }
            return 0;
        }
        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;
        if (ps.internal_only || ps.client_fd < 0) return 0;
        int32_t hril_err = map_radio_error_to_hril(ri.error);
        if (code == 2u) { /* updateImsRegistrationInfoResponse */
            if (hril_err == 0 && bridge_ims_is_enabled()) {
                broadcast_ims_reg_state(ps.slot, true, ps_rat);
            } else {
                if (bridge_ims_is_enabled()) {
                    bool ps_cached_reg = false;
                    int32_t ps_cached_tech = ps_rat;
                    bool ps_has_xm = false;
                    pthread_mutex_lock(&mu_);
                    ps_cached_reg = cache_ims_reg_[ps.slot];
                    if (ps_cached_reg && cache_ims_tech_[ps.slot] > 0) ps_cached_tech = cache_ims_tech_[ps.slot];
                    ps_has_xm = (slots_[ps.slot].xm_ims != nullptr);
                    pthread_mutex_unlock(&mu_);
                    if (ps_cached_reg) {
                        broadcast_ims_reg_state(ps.slot, true, ps_cached_tech);
                    } else if (!ps_has_xm && ps.slot == 0 && fb.ims_at_query_reg) {
                        int32_t at_reg = 0, at_ext = 0;
                        if (fb.ims_at_query_reg(fb.ctx, ps.slot, &at_reg, &at_ext) && at_reg != 0) {
                            broadcast_ims_reg_state(ps.slot, true, ps_rat);
                        }
                    }
                }
                hril_err = kHrilErrSuccess; /* clean completion on stubbed/optional AIDL IMS */
            }
        }
        struct dijun_ril_resp_base eb {ps.slot, ps.ril_serial, ps.ril_request, hril_err};
        hub_->SendResp(ps.client_fd, ps.seq_id, ps.opcode, 0, &eb, sizeof(eb));
        return 0;
    }

    binder_status_t handle_xm_ims_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        if (api_.readInt32(in, &ind_type) != 0) return 0;
        if (ind_type == 1) send_ack(slots_[slot].xm_ims, 57u); /* responseAcknowledgementMtk */
        note_aidl_success();

        int32_t ps_rat = 1;
        pthread_mutex_lock(&mu_);
        ps_rat = (cache_ps_valid_[slot] && cache_ps_reg_[slot].radio_technology == kTechNr) ? 2 : 1;
        pthread_mutex_unlock(&mu_);

        if (code == 1u) { /* imsBearerStateNotify(indType, i32 aid, i32 action, str cap) */
            int32_t aid = 0, action = 0;
            char cap[64]{};
            (void)api_.readInt32(in, &aid);
            (void)api_.readInt32(in, &action);
            (void)read_parcel_cstr(api_, in, cap, sizeof(cap));
            const bool is_ims_cap = (cap[0] == '\0' || strcasestr(cap, "ims") != nullptr);
            bool is_cmcc = false;
            bool need_ims_pdn = false;
            pthread_mutex_lock(&mu_);
            is_cmcc = is_slot_china_mobile_locked(slot);
            if (is_ims_cap) {
                if (action == 1) {
                    need_ims_pdn = is_cmcc && !has_active_ims_pdn_locked(slot);
                    cache_ims_pdn_up_[slot] = true;
                } else if (action == 0) {
                    cache_ims_pdn_up_[slot] = false;
                }
            }
            pthread_mutex_unlock(&mu_);

            binder_status_t cfm_rc = tx_xm_ims_bearer_state_confirm(slot, aid, action, 0);
            if (action == 1 && is_ims_cap) {
                if (need_ims_pdn && slots_[slot].data) {
                    if (!slots_[slot].data_profiles_pushed) {
                        slots_[slot].data_profiles_pushed = true;
                        (void)send_data_allowed(slot, true);
                        (void)send_data_profile(slot);
                    }
                    send_internal_ims_pdn(slot, ps_rat);
                }
                if (bridge_ims_is_enabled()) {
                    broadcast_ims_reg_state(slot, true, ps_rat);
                }
            }
            RIL_LOGI("[XM-IMS] slot=%d imsBearerStateNotify aid=%d action=%d cap=%s cmcc=%d cfm_tx1_rc=%d auto_pdn=%d",
                     slot, aid, action, cap[0] ? cap : "ims", is_cmcc ? 1 : 0, cfm_rc, need_ims_pdn ? 1 : 0);
        } else if (code == 2u) { /* imsBearerInit(indType) */
            bool allow_rearm = false;
            pthread_mutex_lock(&mu_);
            allow_rearm = (slot == 0) || (cache_sim_[slot] == kSimReady);
            pthread_mutex_unlock(&mu_);
            RIL_LOGI("[XM-IMS] slot=%d imsBearerInit -> allow=%d", slot, allow_rearm ? 1 : 0);
            if (allow_rearm && bridge_ims_is_enabled()) {
                activate_xm_ims_slot(slot, bridge_nas_sms_mode() == NasSmsMode::kForce || slots_[slot].nas_sms_auto_applied);
            }
        } else if (code == 4u) { /* cdmaNewSmsEx(indType, nullable CdmaSmsMessage) */
            CdmaSmsParsed cm{};
            if (read_cdma_sms_parcel(in, &cm)) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = slot;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = 1;
                encode_cdma_pdu_hex(cm, ev.text, sizeof(ev.text));
                if (g_sms_dedup.ShouldDropDup(ev.text, false, monotonic_ms())) {
                    RIL_LOGI("[SMS-DEDUP] slot=%d dropped duplicate IXmExtImsRadio cdmaNewSmsEx", slot);
                    return 0;
                }
                pthread_mutex_lock(&mu_);
                push_rx_sms_ack_route_locked(slot, true, true, monotonic_ms());
                pthread_mutex_unlock(&mu_);
                RIL_LOGI("[XM-IMS-SMS] slot=%d cdmaNewSmsEx teleservice=%d bearer_len=%zu",
                         slot, cm.teleservice_id, cm.bearer_len);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_CDMA_SMS, &ev, sizeof(ev));
            }
        } else if (code == 5u || code == 6u) { /* newSmsStatusReportEx(5) / newSmsEx(6) */
            uint8_t pdu_bytes[272]{};
            size_t pdu_len = 0;
            if (read_parcel_byte_array(api_, in, pdu_bytes, sizeof(pdu_bytes), &pdu_len) && pdu_len > 0) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = slot;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = (code == 5u) ? 2 : 0;
                hex_encode_upper(pdu_bytes, pdu_len, ev.text, sizeof(ev.text));
                if (code == 6u && g_sms_dedup.ShouldDropDup(ev.text, true, monotonic_ms())) {
                    RIL_LOGI("[SMS-DEDUP] slot=%d dropped duplicate IXmExtImsRadio newSmsEx", slot);
                    return 0;
                }
                if (code == 6u) {
                    pthread_mutex_lock(&mu_);
                    push_rx_sms_ack_route_locked(slot, false, true, monotonic_ms());
                    pthread_mutex_unlock(&mu_);
                }
                RIL_LOGI("[XM-IMS-SMS] slot=%d code=%u bytes=%zu", slot, code, pdu_len);
                hub_->BroadcastEvent(
                    (code == 5u) ? DIJUN_RIL_EVT_SMS_STATUS_REPORT : DIJUN_RIL_EVT_NEW_SMS,
                    &ev, sizeof(ev));
            }
        } else if (code == 12u) { /* sendVopsIndication */
            int32_t vops = 0;
            (void)api_.readInt32(in, &vops);
            RIL_LOGI("[XM-IMS] slot=%d sendVopsIndication vops=%d", slot, vops);
            if (vops == 1 && bridge_ims_is_enabled()) {
                bool ims_reg = false;
                bool has_xm = false;
                int32_t ps_tech = kTechLte;
                pthread_mutex_lock(&mu_);
                ims_reg = cache_ims_reg_[slot];
                has_xm = (slots_[slot].xm_ims != nullptr);
                if (cache_ps_valid_[slot]) {
                    ps_tech = cache_ps_reg_[slot].radio_technology;
                }
                pthread_mutex_unlock(&mu_);
                if (!ims_reg && (!has_xm || is_slot_china_mobile(slot))) {
                    request_ims_pdn_if_needed(slot, (ps_tech == kTechNr) ? 2 : 1);
                }
            }
        } else if (code == 14u) { /* imsRegistrationInfo(indType, i32 status, i32 cap) */
            int32_t status = 0, cap = 0;
            (void)api_.readInt32(in, &status);
            (void)api_.readInt32(in, &cap);
            RIL_LOGI("[XM-IMS] slot=%d imsRegistrationInfo status=%d cap=0x%x", slot, status, cap);
            broadcast_ims_reg_state(slot, status == 1, ps_rat);
        } else if (code == 17u) { /* imsRegStatusReport(indType, nullable ImsRegStatusInfoExt) */
            bool present = false;
            int32_t end = 0;
            if (read_nullable_parcelable_begin(api_, in, &present, &end) && present) {
                int32_t rtype = 0, acct = 0, expire = 0, ecode = 0;
                char uri_discard[128]{};
                char emsg[128]{};
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &rtype);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &acct);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &expire);
                if (api_.getDataPos(in) < end) (void)api_.readInt32(in, &ecode);
                if (api_.getDataPos(in) < end) (void)read_parcel_cstr(api_, in, uri_discard, sizeof(uri_discard));
                bool has_uri = (uri_discard[0] != '\0');
                memset(uri_discard, 0, sizeof(uri_discard)); /* never retain or log PII URI */
                if (api_.getDataPos(in) < end) (void)read_parcel_cstr(api_, in, emsg, sizeof(emsg));
                (void)api_.setDataPos(in, end);
                RIL_LOGI("[XM-IMS] slot=%d imsRegStatusReport type=%d acct=%d exp=%d err=%d has_uri=%d msg=%s",
                         slot, rtype, acct, expire, ecode, has_uri ? 1 : 0, emsg[0] ? emsg : "none");
                if (rtype == 1) {
                    broadcast_ims_reg_state(slot, true, ps_rat);
                } else if (rtype == 2) {
                    broadcast_ims_reg_state(slot, false, ps_rat);
                }
            }
        } else if (code == 18u) { /* imsRegInfoInd(indType, int[7] info) */
            int32_t cnt = 0;
            int32_t info[7]{};
            if (api_.readInt32(in, &cnt) == 0 && cnt > 0) {
                int32_t n = (cnt > 7) ? 7 : cnt;
                for (int32_t i = 0; i < n; ++i) {
                    (void)api_.readInt32(in, &info[i]);
                }
            }
            RIL_LOGI("[XM-IMS] slot=%d imsRegInfoInd cnt=%d info0=%d info1=%d ext=0x%x",
                     slot, cnt, info[0], info[1], info[2]);
            pthread_mutex_lock(&mu_);
            cache_xm_ext_info_[slot] = info[2];
            pthread_mutex_unlock(&mu_);
            broadcast_ims_reg_state(slot, info[0] == 1, ps_rat);
        } else if (code == 29u) { /* callInfoIndication(indType, String[] result) -- MTK +ECPI */
            int32_t vec_len = 0;
            char vec[10][128]{};
            if (api_.readInt32(in, &vec_len) == 0 && vec_len > 0) {
                int32_t max_read = (vec_len > 16) ? 16 : vec_len;
                for (int32_t i = 0; i < max_read; ++i) {
                    if (i < 10) {
                        (void)read_parcel_cstr(api_, in, vec[i], sizeof(vec[i]));
                    } else {
                        char extra_discard[128]{};
                        (void)read_parcel_cstr(api_, in, extra_discard, sizeof(extra_discard));
                        memset(extra_discard, 0, sizeof(extra_discard));
                    }
                }
            }
            if (vec_len >= 2) {
                int32_t call_id = vec[0][0] ? atoi(vec[0]) : 1;
                if (call_id <= 0) call_id = 1;
                int32_t msg_type = atoi(vec[1]);
                int32_t is_ibt = vec[2][0] ? atoi(vec[2]) : 0;
                int32_t dir_val = vec[4][0] ? atoi(vec[4]) : 0;
                int32_t call_mode = vec[5][0] ? atoi(vec[5]) : 20;
                int32_t toa_val = vec[7][0] ? atoi(vec[7]) : 129;
                int32_t disc_cause = vec[9][0] ? atoi(vec[9]) : 16;
                size_t num_len = strlen(vec[6]);
                bool has_pau = (vec[8][0] != '\0');

                bool emit_state = false;
                bool emit_rbt = false;
                int32_t rbt_val = 0;
                bool emit_ring = false;
                bool abort_now = false;
                bool has_active = false;
                struct dijun_ril_call_list_msg cl {};

                apply_ecpi_call_info(slot, call_id, msg_type, is_ibt, dir_val, call_mode,
                                     vec[6], toa_val, vec[8], disc_cause,
                                     &emit_state, &emit_rbt, &rbt_val, &emit_ring,
                                     &abort_now, &has_active, &cl);
                memset(vec[6], 0, sizeof(vec[6]));
                memset(vec[8], 0, sizeof(vec[8]));

                RIL_LOGI("[XM-IMS] slot=%d +ECPI call_id=%d msg_type=%d ibt=%d dir=%d mode=%d num_len=%zu has_pau=%d tbl_cnt=%u abort=%d",
                         slot, call_id, msg_type, is_ibt, dir_val, call_mode,
                         num_len, has_pau ? 1 : 0, cl.count, abort_now ? 1 : 0);

                if (abort_now) {
                    send_xm_force_release_and_abort(slot, call_id, !has_active);
                    send_internal_ims_hangup_tx(slot, call_id);
                }
                if (has_active) {
                    ensure_active_ind_filter_for_call(slot, false);
                }
                hub_->NotifyAudioCallMode(slot, has_active);
                if (bridge_ims_is_enabled()) {
                    if (emit_rbt) {
                        struct dijun_ril_scalar_msg rbt {};
                        rbt.base = {slot, 0, 0, kHrilErrSuccess};
                        rbt.value0 = rbt_val;
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RINGBACK_TONE, &rbt, sizeof(rbt));
                    }
                    if (emit_state) {
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                    }
                    if (emit_ring) {
                        struct dijun_ril_resp_base eb {slot, 0, 0, kHrilErrSuccess};
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RING, &eb, sizeof(eb));
                    }
                }
            }
            memset(vec, 0, sizeof(vec));
        } else if (code == 30u) { /* callmodChangeIndicator */
            RIL_LOGI("[XM-IMS] slot=%d callmodChangeIndicator", slot);
        } else if (code == 38u) { /* speechCodecInfoIndication(indType, int info) */
            int32_t codec_info = 0;
            (void)api_.readInt32(in, &codec_info);
            RIL_LOGI("[XM-IMS] slot=%d speechCodecInfoIndication codec=%d", slot, codec_info);
        }
        return 0;
    }

    void reset_ims_calls_locked(int s)
    {
        if (s < 0 || s > 1) return;
        memset(ims_calls_[s], 0, sizeof(ims_calls_[s]));
        pending_mo_dial_serial_[s] = 0;
        pending_mo_abort_[s] = false;
        pending_mo_abort_ts_ms_[s] = 0;
        last_mt_ring_cid_[s] = 0;
    }

    bool is_pending_mo_abort_valid_locked(int s, int64_t now_ms)
    {
        if (s < 0 || s > 1 || !pending_mo_abort_[s]) return false;
        if (pending_mo_abort_ts_ms_[s] > 0 && now_ms > pending_mo_abort_ts_ms_[s] &&
            (now_ms - pending_mo_abort_ts_ms_[s]) > 5000) {
            pending_mo_abort_[s] = false;
            pending_mo_abort_ts_ms_[s] = 0;
            return false;
        }
        return true;
    }

    bool has_any_active_ims_call_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (!ims_calls_[s][i].used) continue;
            int32_t st = ims_calls_[s][i].state;
            if (st == 0 || st == 1 || st == 2 || st == 3 || st == 4 || st == 5) {
                return true;
            }
        }
        return false;
    }

    bool has_any_live_ims_call(int s)
    {
        int sl = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        bool alive = has_any_active_ims_call_locked(sl);
        pthread_mutex_unlock(&mu_);
        return alive;
    }

    bool has_any_active_call_slot_locked(int s) const
    {
        if (s < 0 || s > 1) return false;
        return has_any_active_ims_call_locked(s) || cache_cs_call_active_[s];
    }

    bool has_any_active_call_locked() const
    {
        return has_any_active_call_slot_locked(0) || has_any_active_call_slot_locked(1);
    }

    bool has_established_or_held_ims_call_locked(int s, int32_t exclude_cid) const
    {
        if (s < 0 || s > 1) return false;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (!ims_calls_[s][i].used || ims_calls_[s][i].index == exclude_cid) continue;
            if (ims_calls_[s][i].state == 0 || ims_calls_[s][i].state == 1) {
                return true;
            }
        }
        return false;
    }

    void snapshot_ims_call_list_locked(int s, struct dijun_ril_call_list_msg *out) const
    {
        if (!out) return;
        struct dijun_ril_resp_base saved_base = out->base;
        memset(out, 0, sizeof(*out));
        out->base = saved_base;
        out->base.slot_id = clamp_slot(s);
        if (s < 0 || s > 1) return;

        size_t order[DIJUN_RIL_MAX_CALL_ITEMS]{};
        size_t n = 0;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (ims_calls_[s][i].used) {
                order[n++] = i;
            }
        }
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = i + 1; j < n; ++j) {
                if (ims_calls_[s][order[j]].index < ims_calls_[s][order[i]].index) {
                    size_t tmp = order[i];
                    order[i] = order[j];
                    order[j] = tmp;
                }
            }
        }
        uint32_t used_idx_mask = 0;
        for (size_t k = 0; k < n; ++k) {
            int32_t ix = ims_calls_[s][order[k]].index;
            if (ix > 0 && ix <= 16) {
                used_idx_mask |= (1u << static_cast<uint32_t>(ix - 1));
            }
        }
        for (size_t k = 0; k < n && out->count < DIJUN_RIL_MAX_CALL_ITEMS; ++k) {
            const ImsCallTableEntry &e = ims_calls_[s][order[k]];
            struct dijun_ril_call_item_wire &w = out->items[out->count++];
            int32_t resolved_ix = e.index;
            if (resolved_ix <= 0) {
                resolved_ix = static_cast<int32_t>(out->count);
                for (int32_t cand = 1; cand <= 16; ++cand) {
                    if ((used_idx_mask & (1u << static_cast<uint32_t>(cand - 1))) == 0u) {
                        resolved_ix = cand;
                        used_idx_mask |= (1u << static_cast<uint32_t>(cand - 1));
                        break;
                    }
                }
            }
            w.index = resolved_ix;
            w.dir = e.dir;
            w.state = e.state;
            w.mode = e.mode;
            w.mpty = e.mpty;
            w.voice_domain = 1;
            w.call_type = e.call_type;
            w.toa_type = (e.toa_type == 145) ? 145 : 129;
            copy_str(w.number, sizeof(w.number), e.number[0] ? e.number : "unknown");
            w.alpha[0] = '\0';
        }
    }

    struct dijun_ril_call_list_msg snapshot_ims_call_list(int s)
    {
        struct dijun_ril_call_list_msg out {};
        out.base.slot_id = clamp_slot(s);
        out.base.hril_error = kHrilErrSuccess;
        pthread_mutex_lock(&mu_);
        snapshot_ims_call_list_locked(clamp_slot(s), &out);
        pthread_mutex_unlock(&mu_);
        return out;
    }

    ImsCallTableEntry *alloc_or_find_ims_entry_locked(int s, int32_t call_id, bool bind_provisional_mo)
    {
        if (s < 0 || s > 1) return nullptr;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (ims_calls_[s][i].used && ims_calls_[s][i].index == call_id) {
                return &ims_calls_[s][i];
            }
        }
        if (bind_provisional_mo) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[s][i].used && ims_calls_[s][i].provisional_mo) {
                    ims_calls_[s][i].index = call_id;
                    ims_calls_[s][i].provisional_mo = false;
                    return &ims_calls_[s][i];
                }
            }
        }
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (!ims_calls_[s][i].used) {
                memset(&ims_calls_[s][i], 0, sizeof(ims_calls_[s][i]));
                ims_calls_[s][i].used = true;
                ims_calls_[s][i].index = call_id;
                return &ims_calls_[s][i];
            }
        }
        return nullptr;
    }

    void upsert_provisional_mo_call(int s, const char *addr, int32_t dial_serial)
    {
        int sl = clamp_slot(s);
        char clean_num[64]{};
        int32_t toa = 129;
        extract_ims_party_number(addr, nullptr, 129, clean_num, sizeof(clean_num), &toa);

        pthread_mutex_lock(&mu_);
        pending_mo_dial_serial_[sl] = dial_serial;
        pending_mo_abort_[sl] = false;
        pending_mo_abort_ts_ms_[sl] = 0;

        ImsCallTableEntry *existing_mo = nullptr;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (ims_calls_[sl][i].used && ims_calls_[sl][i].dir == 0 &&
                (ims_calls_[sl][i].state == 2 || ims_calls_[sl][i].state == 3)) {
                existing_mo = &ims_calls_[sl][i];
                break;
            }
        }
        if (existing_mo) {
            if (!existing_mo->number[0] && clean_num[0]) {
                copy_str(existing_mo->number, sizeof(existing_mo->number), clean_num);
                existing_mo->toa_type = toa;
            }
        } else {
            int32_t chosen_id = 1;
            for (int32_t cand = 1; cand <= 16; ++cand) {
                bool taken = false;
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used && ims_calls_[sl][i].index == cand) {
                        taken = true;
                        break;
                    }
                }
                if (!taken) {
                    chosen_id = cand;
                    break;
                }
            }
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, chosen_id, false);
            if (e) {
                e->provisional_mo = true;
                e->dir = 0;
                e->state = 2; /* HRIL_CALL_DIALING */
                e->mode = 0;
                e->mpty = 0;
                e->call_type = 0;
                e->toa_type = toa;
                copy_str(e->number, sizeof(e->number), clean_num[0] ? clean_num : "unknown");
            }
        }
        pthread_mutex_unlock(&mu_);
        memset(clean_num, 0, sizeof(clean_num));
    }

    bool on_ims_dial_response(int s, int32_t serial, bool ok, int32_t *out_abort_cid, bool *out_rem_active)
    {
        int sl = clamp_slot(s);
        bool do_abort = false;
        int32_t abort_cid = 1;
        pthread_mutex_lock(&mu_);
        if (pending_mo_dial_serial_[sl] == serial) {
            pending_mo_dial_serial_[sl] = 0;
        }
        if (!ok) {
            pending_mo_abort_[sl] = false;
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].provisional_mo) {
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                }
            }
        } else if (pending_mo_abort_[sl]) {
            pending_mo_abort_[sl] = false;
            do_abort = true;
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].dir == 0 &&
                    (ims_calls_[sl][i].state == 2 || ims_calls_[sl][i].state == 3)) {
                    abort_cid = ims_calls_[sl][i].index;
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    break;
                }
            }
        }
        if (out_abort_cid) *out_abort_cid = abort_cid;
        if (out_rem_active) *out_rem_active = has_any_active_ims_call_locked(sl);
        pthread_mutex_unlock(&mu_);
        return do_abort;
    }

    void upsert_mt_eaic_call(int s, int32_t call_id, const char *raw_num, int32_t raw_toa,
                             int32_t call_mode, struct dijun_ril_call_list_msg *out_cl, bool *out_should_ring)
    {
        int sl = clamp_slot(s);
        char clean_num[64]{};
        int32_t toa = raw_toa;
        extract_ims_party_number(raw_num, nullptr, raw_toa, clean_num, sizeof(clean_num), &toa);

        pthread_mutex_lock(&mu_);
        bool other_active = has_established_or_held_ims_call_locked(sl, call_id);
        ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, false);
        if (e) {
            e->provisional_mo = false;
            e->dir = 1;
            e->state = other_active ? 5 : 4; /* WAITING(5) or INCOMING(4) */
            e->mode = (call_mode == 21 || call_mode == 23) ? 1 : 0;
            e->call_type = (e->mode == 1) ? 3 : 0;
            e->toa_type = toa;
            if (clean_num[0]) {
                copy_str(e->number, sizeof(e->number), clean_num);
            } else if (!e->number[0]) {
                copy_str(e->number, sizeof(e->number), "unknown");
            }
        }
        bool do_ring = (last_mt_ring_cid_[sl] != call_id);
        last_mt_ring_cid_[sl] = call_id;
        bool restore_flt = (slots_[sl].network && last_ind_filter_[sl] == kAidlIndFilterPowerSave);
        if (out_cl) {
            snapshot_ims_call_list_locked(sl, out_cl);
        }
        pthread_mutex_unlock(&mu_);
        if (restore_flt) {
            (void)send_indication_filter(sl, kAidlIndFilterActive);
        }
        memset(clean_num, 0, sizeof(clean_num));
        if (out_should_ring) *out_should_ring = do_ring;
    }

    void apply_ecpi_call_info(int s, int32_t call_id, int32_t msg_type, int32_t is_ibt,
                              int32_t dir_val, int32_t call_mode, const char *raw_num,
                              int32_t raw_toa, const char *raw_pau, int32_t disc_cause,
                              bool *out_emit_state, bool *out_emit_rbt, int32_t *out_rbt_val,
                              bool *out_emit_ring, bool *out_abort_now, bool *out_has_active,
                              struct dijun_ril_call_list_msg *out_cl)
    {
        int sl = clamp_slot(s);
        char clean_num[64]{};
        int32_t toa = raw_toa;
        extract_ims_party_number(raw_num, raw_pau, raw_toa, clean_num, sizeof(clean_num), &toa);

        bool emit_state = false;
        bool emit_rbt = false;
        int32_t rbt_val = 0;
        bool emit_ring = false;
        bool abort_now = false;

        int64_t now_ecpi_ms = monotonic_ms();
        pthread_mutex_lock(&mu_);
        bool is_video = (call_mode == 21 || call_mode == 23);
        switch (msg_type) {
        case 130: { /* MO call_id assigned / dialing */
            if (is_pending_mo_abort_valid_locked(sl, now_ecpi_ms)) {
                pending_mo_abort_[sl] = false;
                pending_mo_abort_ts_ms_[sl] = 0;
                pending_mo_dial_serial_[sl] = 0;
                abort_now = true;
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used &&
                        (ims_calls_[sl][i].index == call_id || ims_calls_[sl][i].provisional_mo)) {
                        memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    }
                }
                emit_state = true;
                break;
            }
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, true);
            if (e) {
                e->provisional_mo = false;
                e->dir = 0;
                e->state = 2; /* DIALING */
                e->mode = is_video ? 1 : 0;
                e->call_type = is_video ? 3 : 0;
                if (clean_num[0]) {
                    copy_str(e->number, sizeof(e->number), clean_num);
                    e->toa_type = toa;
                } else if (!e->number[0]) {
                    copy_str(e->number, sizeof(e->number), "unknown");
                }
            }
            emit_state = true;
            break;
        }
        case 2: { /* MO alerting / remote ringing */
            if (is_pending_mo_abort_valid_locked(sl, now_ecpi_ms)) {
                pending_mo_abort_[sl] = false;
                pending_mo_abort_ts_ms_[sl] = 0;
                pending_mo_dial_serial_[sl] = 0;
                abort_now = true;
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used &&
                        (ims_calls_[sl][i].index == call_id || ims_calls_[sl][i].provisional_mo)) {
                        memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    }
                }
                emit_state = true;
                break;
            }
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, true);
            if (e) {
                e->provisional_mo = false;
                e->dir = 0;
                e->state = 3; /* ALERTING */
                e->mode = is_video ? 1 : 0;
                e->call_type = is_video ? 3 : 0;
                if (clean_num[0]) {
                    copy_str(e->number, sizeof(e->number), clean_num);
                    e->toa_type = toa;
                } else if (!e->number[0]) {
                    copy_str(e->number, sizeof(e->number), "unknown");
                }
            }
            emit_rbt = true;
            rbt_val = is_ibt ? 1 : 0;
            emit_state = true;
            break;
        }
        case 0: { /* MT incoming / waiting setup */
            bool other_active = has_established_or_held_ims_call_locked(sl, call_id);
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, false);
            if (e) {
                e->provisional_mo = false;
                e->dir = 1;
                e->state = other_active ? 5 : 4; /* WAITING or INCOMING */
                e->mode = is_video ? 1 : 0;
                e->call_type = is_video ? 3 : 0;
                if (clean_num[0]) {
                    copy_str(e->number, sizeof(e->number), clean_num);
                    e->toa_type = toa;
                } else if (!e->number[0]) {
                    copy_str(e->number, sizeof(e->number), "unknown");
                    e->toa_type = 129;
                }
            }
            if (last_mt_ring_cid_[sl] != call_id && !other_active) {
                last_mt_ring_cid_[sl] = call_id;
                emit_ring = true;
            }
            emit_state = true;
            break;
        }
        case 6:   /* Connected / active */
        case 132: /* Resumed / unheld */ {
            if (msg_type == 6 && dir_val == 0 && is_pending_mo_abort_valid_locked(sl, now_ecpi_ms)) {
                pending_mo_abort_[sl] = false;
                pending_mo_abort_ts_ms_[sl] = 0;
                pending_mo_dial_serial_[sl] = 0;
                abort_now = true;
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used &&
                        (ims_calls_[sl][i].index == call_id || ims_calls_[sl][i].provisional_mo)) {
                        memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    }
                }
                emit_state = true;
                break;
            }
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, dir_val == 0);
            if (e) {
                e->provisional_mo = false;
                if (e->state != 0 && dir_val == 1) e->dir = 1;
                e->state = 0; /* ACTIVE */
                e->mode = is_video ? 1 : 0;
                e->call_type = is_video ? 3 : 0;
                if (clean_num[0]) {
                    copy_str(e->number, sizeof(e->number), clean_num);
                    e->toa_type = toa;
                } else if (!e->number[0]) {
                    copy_str(e->number, sizeof(e->number), "unknown");
                }
            }
            if (last_mt_ring_cid_[sl] == call_id) {
                last_mt_ring_cid_[sl] = 0;
            }
            emit_state = true;
            break;
        }
        case 131: { /* Held */
            ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, call_id, false);
            if (e) {
                e->state = 1; /* HOLDING */
                if (clean_num[0]) {
                    copy_str(e->number, sizeof(e->number), clean_num);
                    e->toa_type = toa;
                }
            }
            emit_state = true;
            break;
        }
        case 133: { /* Disconnected / released */
            bool removed = false;
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].index == call_id) {
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    removed = true;
                }
            }
            if (!removed && dir_val == 0) {
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used && ims_calls_[sl][i].provisional_mo) {
                        memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                        break;
                    }
                }
            }
            if (last_mt_ring_cid_[sl] == call_id) {
                last_mt_ring_cid_[sl] = 0;
            }
            if (disc_cause > 0) {
                cache_ims_fail_cause_[sl] = disc_cause;
            }
            if (!has_any_active_ims_call_locked(sl)) {
                pending_mo_abort_[sl] = false;
                pending_mo_abort_ts_ms_[sl] = 0;
                pending_mo_dial_serial_[sl] = 0;
                if (call_mode < 20 || removed) {
                    cache_cs_call_active_[sl] = false;
                }
            }
            emit_state = true;
            break;
        }
        default:
            break;
        }

        bool active_now = has_any_active_ims_call_locked(sl);
        if (out_cl) {
            snapshot_ims_call_list_locked(sl, out_cl);
        }
        pthread_mutex_unlock(&mu_);
        memset(clean_num, 0, sizeof(clean_num));

        if (out_emit_state) *out_emit_state = emit_state;
        if (out_emit_rbt) *out_emit_rbt = emit_rbt;
        if (out_rbt_val) *out_rbt_val = rbt_val;
        if (out_emit_ring) *out_emit_ring = emit_ring;
        if (out_abort_now) *out_abort_now = abort_now;
        if (out_has_active) *out_has_active = active_now;
    }

    void mark_ims_call_answered(int s)
    {
        int sl = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        size_t inc_idx = SIZE_MAX;
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (ims_calls_[sl][i].used &&
                (ims_calls_[sl][i].state == 4 || ims_calls_[sl][i].state == 5)) {
                inc_idx = i;
                break;
            }
        }
        if (inc_idx != SIZE_MAX) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (i != inc_idx && ims_calls_[sl][i].used && ims_calls_[sl][i].state == 0) {
                    ims_calls_[sl][i].state = 1; /* HOLDING */
                }
            }
            ims_calls_[sl][inc_idx].state = 0; /* ACTIVE */
            last_mt_ring_cid_[sl] = 0;
        }
        pthread_mutex_unlock(&mu_);
    }

    bool has_any_ims_call_for_cs_fallback(int s)
    {
        int sl = clamp_slot(s);
        bool found = false;
        pthread_mutex_lock(&mu_);
        if (pending_mo_dial_serial_[sl] != 0) {
            found = true;
        } else {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used) {
                    found = true;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
        return found;
    }

    bool has_incoming_ims_call(int s)
    {
        int sl = clamp_slot(s);
        bool found = false;
        pthread_mutex_lock(&mu_);
        for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
            if (ims_calls_[sl][i].used &&
                (ims_calls_[sl][i].state == 4 || ims_calls_[sl][i].state == 5)) {
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&mu_);
        return found;
    }

    bool consume_ims_incoming_reject(int s, int32_t target_cid = 0)
    {
        int sl = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        bool removed_specific = false;
        if (target_cid > 0) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].index == target_cid) {
                    if (last_mt_ring_cid_[sl] == ims_calls_[sl][i].index) {
                        last_mt_ring_cid_[sl] = 0;
                    }
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                    removed_specific = true;
                    break;
                }
            }
        }
        if (!removed_specific) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used &&
                    (ims_calls_[sl][i].state == 4 || ims_calls_[sl][i].state == 5)) {
                    if (last_mt_ring_cid_[sl] == ims_calls_[sl][i].index) {
                        last_mt_ring_cid_[sl] = 0;
                    }
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                }
            }
        }
        bool rem = has_any_active_ims_call_locked(sl);
        pthread_mutex_unlock(&mu_);
        return rem;
    }

    size_t find_ims_hangup_hit_locked(int sl, int32_t req_cid) const
    {
        size_t hit = SIZE_MAX;
        if (req_cid > 0) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].index == req_cid) {
                    return i;
                }
            }
            /* Only bind an unmatched explicit req_cid to a provisional_mo (pre-+ECPI 130)
             * or a sole pre-active MO DIALING/ALERTING call (OHOS CS-fallback gsmIndex=1
             * before CallManager adopts modem call_id); NEVER fall through to unrelated
             * HOLDING/ACTIVE/WAITING calls when remote already dropped req_cid! */
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].provisional_mo) {
                    return i;
                }
            }
            if (req_cid == 1) {
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used && ims_calls_[sl][i].dir == 0 &&
                        (ims_calls_[sl][i].state == 2 || ims_calls_[sl][i].state == 3)) {
                        return i;
                    }
                }
            }
            return SIZE_MAX;
        }
        /* req_cid <= 0: prefer pre-active MO (DIALING/ALERTING) -> ACTIVE -> INCOMING/WAITING -> HOLDING */
        const int32_t prio_states[] = {2, 3, 0, 4, 5, 1};
        for (size_t p = 0; p < sizeof(prio_states) / sizeof(prio_states[0]) && hit == SIZE_MAX; ++p) {
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == prio_states[p]) {
                    hit = i;
                    break;
                }
            }
        }
        return hit;
    }

    void peek_ims_hangup_target(int s, int32_t req_cid, int32_t *out_cid,
                                bool *out_was_prov, bool *out_was_pre_active)
    {
        int sl = clamp_slot(s);
        int32_t cid = (req_cid > 0) ? req_cid : 1;
        bool was_prov = false;
        bool was_pre = false;
        pthread_mutex_lock(&mu_);
        size_t hit = find_ims_hangup_hit_locked(sl, req_cid);
        if (hit != SIZE_MAX) {
            cid = ims_calls_[sl][hit].index;
            was_prov = ims_calls_[sl][hit].provisional_mo;
            was_pre = (ims_calls_[sl][hit].state == 2 || ims_calls_[sl][hit].state == 3);
        } else if (pending_mo_dial_serial_[sl] != 0) {
            was_prov = true;
            was_pre = true;
        }
        pthread_mutex_unlock(&mu_);
        if (out_cid) *out_cid = cid;
        if (out_was_prov) *out_was_prov = was_prov;
        if (out_was_pre_active) *out_was_pre_active = was_pre;
    }

    void resolve_and_consume_ims_hangup(int s, int32_t req_cid, int32_t *out_cid,
                                        bool *out_was_prov, bool *out_was_pre_active,
                                        bool *out_rem_active)
    {
        int sl = clamp_slot(s);
        int32_t cid = (req_cid > 0) ? req_cid : 1;
        bool was_prov = false;
        bool was_pre = false;
        int64_t now_hu_ms = monotonic_ms();

        pthread_mutex_lock(&mu_);
        size_t hit = find_ims_hangup_hit_locked(sl, req_cid);
        if (hit != SIZE_MAX) {
            cid = ims_calls_[sl][hit].index;
            was_prov = ims_calls_[sl][hit].provisional_mo;
            was_pre = (ims_calls_[sl][hit].state == 2 || ims_calls_[sl][hit].state == 3);
            if (last_mt_ring_cid_[sl] == cid) {
                last_mt_ring_cid_[sl] = 0;
            }
            memset(&ims_calls_[sl][hit], 0, sizeof(ims_calls_[sl][hit]));
        } else if (pending_mo_dial_serial_[sl] != 0) {
            was_prov = true;
            was_pre = true;
        }
        /* Only arm pending_mo_abort_ when actually aborting a provisional/in-flight MO dial;
         * NEVER arm it when hanging up an unrelated established call while another MO call dials. */
        if (was_prov || (hit == SIZE_MAX && pending_mo_dial_serial_[sl] != 0)) {
            pending_mo_abort_[sl] = true;
            pending_mo_abort_ts_ms_[sl] = now_hu_ms;
        }
        bool rem = has_any_active_ims_call_locked(sl);
        pthread_mutex_unlock(&mu_);

        if (out_cid) *out_cid = cid;
        if (out_was_prov) *out_was_prov = was_prov;
        if (out_was_pre_active) *out_was_pre_active = was_pre;
        if (out_rem_active) *out_rem_active = rem;
    }

    void apply_ims_hold_switch_local(int s, int32_t sub_action)
    {
        int sl = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        if (sub_action == 1) { /* hangupWaitingOrBackground */
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used &&
                    (ims_calls_[sl][i].state == 1 || ims_calls_[sl][i].state == 5)) {
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                }
            }
        } else if (sub_action == 2) { /* hangupForegroundResumeBackground */
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == 0) {
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                }
            }
            /* Promote at most one call to ACTIVE: prefer WAITING(5) then HOLDING(1) */
            size_t promo = SIZE_MAX;
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == 5) {
                    promo = i;
                    break;
                }
            }
            if (promo == SIZE_MAX) {
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == 1) {
                        promo = i;
                        break;
                    }
                }
            }
            if (promo != SIZE_MAX) {
                ims_calls_[sl][promo].state = 0;
            }
        } else { /* switchWaitingOrHoldingAndActive */
            /* Choose at most one candidate to promote BEFORE demoting ACTIVE -> HOLDING */
            size_t promo = SIZE_MAX;
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == 5) {
                    promo = i;
                    break;
                }
            }
            if (promo == SIZE_MAX) {
                for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                    if (ims_calls_[sl][i].used && ims_calls_[sl][i].state == 1) {
                        promo = i;
                        break;
                    }
                }
            }
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (!ims_calls_[sl][i].used) continue;
                if (ims_calls_[sl][i].state == 0) {
                    ims_calls_[sl][i].state = 1;
                }
            }
            if (promo != SIZE_MAX && ims_calls_[sl][promo].used) {
                ims_calls_[sl][promo].state = 0;
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void merge_or_fallback_ims_call_list(int s, struct dijun_ril_call_list_msg *m)
    {
        if (!m) return;
        int sl = clamp_slot(s);
        pthread_mutex_lock(&mu_);
        if (m->count == 0) {
            /* Real T800 mtkfusionrild: IRadioVoice/imsSlot1::getCurrentCalls (tx=12) dispatches
             * RIL_REQUEST_GET_CURRENT_CALLS (9, CS-only) and returns 0 items; populate from
             * authoritative +ECPI/+EAIC IMS call table. */
            snapshot_ims_call_list_locked(sl, m);
            if (m->count > 0) {
                RIL_LOGI("[IMS-CLCC] slot=%d aidl_cnt=0 -> served authoritative IMS table cnt=%u",
                         sl, m->count);
            }
        } else {
            uint32_t seen_idx_mask = 0;
            for (uint32_t i = 0; i < m->count && i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (m->items[i].index > 0 && m->items[i].index <= 16) {
                    seen_idx_mask |= (1u << static_cast<uint32_t>(m->items[i].index - 1));
                }
            }
            uint32_t active_mask = 0;
            for (uint32_t i = 0; i < m->count && i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                struct dijun_ril_call_item_wire &w = m->items[i];
                w.voice_domain = 1;
                int32_t cid = w.index;
                if (cid <= 0) {
                    cid = static_cast<int32_t>(i + 1);
                    for (int32_t cand = 1; cand <= 16; ++cand) {
                        if ((seen_idx_mask & (1u << static_cast<uint32_t>(cand - 1))) == 0u) {
                            cid = cand;
                            seen_idx_mask |= (1u << static_cast<uint32_t>(cand - 1));
                            break;
                        }
                    }
                    w.index = cid;
                }
                if (cid > 0 && cid <= 16) {
                    active_mask |= (1u << static_cast<uint32_t>(cid - 1));
                }
                ImsCallTableEntry *e = alloc_or_find_ims_entry_locked(sl, cid, w.dir == 0);
                if (e) {
                    e->provisional_mo = false;
                    e->dir = w.dir;
                    e->state = w.state;
                    e->mode = w.mode;
                    e->mpty = w.mpty;
                    e->call_type = w.call_type;
                    e->toa_type = w.toa_type ? w.toa_type : 129;
                    if (w.number[0]) {
                        copy_str(e->number, sizeof(e->number), w.number);
                    } else if (e->number[0]) {
                        copy_str(w.number, sizeof(w.number), e->number);
                    } else {
                        copy_str(w.number, sizeof(w.number), "unknown");
                    }
                }
            }
            /* Prune stale non-provisional entries absent from modem's non-empty authoritative list */
            for (size_t i = 0; i < DIJUN_RIL_MAX_CALL_ITEMS; ++i) {
                if (!ims_calls_[sl][i].used || ims_calls_[sl][i].provisional_mo) continue;
                int32_t ix = ims_calls_[sl][i].index;
                bool still_present = (ix > 0 && ix <= 16) &&
                                     ((active_mask & (1u << static_cast<uint32_t>(ix - 1))) != 0u);
                if (!still_present) {
                    if (last_mt_ring_cid_[sl] == ix) {
                        last_mt_ring_cid_[sl] = 0;
                    }
                    memset(&ims_calls_[sl][i], 0, sizeof(ims_calls_[sl][i]));
                }
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    void send_xm_force_release_and_abort(int s, int32_t call_id, bool also_hangup_all)
    {
        int sl = clamp_slot(s);
        if (slots_[sl].xm_ims && api_.isAlive(slots_[sl].xm_ims)) {
            int32_t ser = next_internal_serial();
            AParcel *in = nullptr;
            binder_status_t rc = -EINVAL;
            if (api_.prepareTx(slots_[sl].xm_ims, &in) == 0 && in) {
                /* Verified BpXmExtImsRadio::forceReleaseCall (0x42e4c..0x42f60):
                 *   writeInt32(serial), writeInt32(callId), writeInt32(clientId=1) -> tx=28u */
                (void)api_.writeInt32(in, ser);
                (void)api_.writeInt32(in, call_id > 0 ? call_id : 1);
                (void)api_.writeInt32(in, 1);
                rc = transact_oneway(slots_[sl].xm_ims, 28u, &in);
                if (in) api_.parcelDelete(in);
            }
            RIL_LOGI("[XM-IMS] slot=%d forceReleaseCall(cid=%d) ser=%d rc=%d", sl, call_id, ser, rc);
        }
        if (also_hangup_all && slots_[sl].xm_voice && api_.isAlive(slots_[sl].xm_voice)) {
            int32_t ser = next_internal_serial();
            AParcel *in = nullptr;
            binder_status_t rc = -EINVAL;
            if (api_.prepareTx(slots_[sl].xm_voice, &in) == 0 && in) {
                /* Verified BpXmRadioVoice::hangupAll (0x1307c..0x131b0):
                 *   writeInt32(serial), writeInt32(clientId=1) -> tx=1u */
                (void)api_.writeInt32(in, ser);
                (void)api_.writeInt32(in, 1);
                rc = transact_oneway(slots_[sl].xm_voice, 1u, &in);
                if (in) api_.parcelDelete(in);
            }
            RIL_LOGI("[XM-VOICE] slot=%d hangupAll(clientId=1) ser=%d rc=%d", sl, ser, rc);
        }
    }

    void send_internal_ims_hangup_tx(int s, int32_t call_id)
    {
        int sl = clamp_slot(s);
        AIBinder *vtarget = slots_[sl].ims_voice ? slots_[sl].ims_voice : slots_[sl].voice;
        if (!vtarget || !api_.isAlive(vtarget)) return;
        int32_t ser = next_internal_serial();
        AParcel *in = nullptr;
        if (api_.prepareTx(vtarget, &in) == 0 && in) {
            (void)api_.writeInt32(in, ser);
            (void)api_.writeInt32(in, call_id > 0 ? call_id : 1);
            (void)transact_oneway(vtarget, 18u, &in);
            if (in) api_.parcelDelete(in);
        }
    }

    binder_status_t handle_xm_ims_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1) send_ack(slots_[slot].xm_ims, 57u); /* responseAcknowledgementMtk */
        note_aidl_success();

        if (ri.error != 0 &&
            (code == 2u || code == 11u || code == 35u || code == 36u || code == 37u || code == 43u)) {
            /* Clear activate cooldown on modem error (e.g. RADIO_NOT_AVAILABLE during early boot)
             * so SIM_READY / imsBearerInit immediately retries instead of stalling in cooldown. */
            pthread_mutex_lock(&mu_);
            last_xm_activate_ms_[slot] = 0;
            pthread_mutex_unlock(&mu_);
        }
        if (code == 36u) { /* setModemImsCfgResponse */
            char res_str[128]{};
            (void)read_parcel_cstr(api_, in, res_str, sizeof(res_str));
            RIL_LOGI("[XM-IMS] slot=%d setModemImsCfg resp serial=%d err=%d results=%s",
                     slot, ri.serial, ri.error, res_str[0] ? res_str : "none");
            return 0;
        }
        if (code != 3u && code != 4u && code != 5u) {
            RIL_LOGI("[XM-IMS] slot=%d resp code=%u serial=%d radio_err=%d",
                     slot, code, ri.serial, ri.error);
            return 0;
        }

        PendingSlot ps{};
        if (!take_pending(ri.serial, &ps)) return 0;
        if (ps.internal_only || ps.client_fd < 0) return 0;
        if (code == 5u) { /* sendImsSmsExResponse */
            return complete_sms_send_resp(ps, ri, in);
        }
        /* resp tx=3 (ackGsmSmsExResponse) / tx=4 (ackCdmaSmsExResponse) */
        complete_sms_ack_resp(ps, map_radio_error_to_hril(ri.error));
        return 0;
    }

    binder_status_t handle_xm_voice_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1 && slots_[slot].xm_voice) {
            send_ack(slots_[slot].xm_voice, 25u); /* responseAcknowledgementXm */
        }
        note_aidl_success();
        RIL_LOGI("[XM-VOICE] slot=%d resp code=%u serial=%d radio_err=%d", slot, code, ri.serial, ri.error);
        return 0;
    }

    binder_status_t handle_xm_voice_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        if (api_.readInt32(in, &ind_type) != 0) return 0;
        if (ind_type == 1 && slots_[slot].xm_voice) {
            send_ack(slots_[slot].xm_voice, 25u); /* responseAcknowledgementXm */
        }
        note_aidl_success();

        if (code == 8u) { /* incomingCallIndication (+EAIC) */
            bool pres = false;
            int32_t cend = 0;
            if (read_nullable_parcelable_begin(api_, in, &pres, &cend) && pres) {
                char call_id_str[32]{}, num_buf[64]{}, type_str[32]{}, mode_str[32]{}, seq_str[32]{};
                char redir_discard[64]{}, to_discard[64]{};
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, call_id_str, sizeof(call_id_str));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, num_buf, sizeof(num_buf));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, type_str, sizeof(type_str));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, mode_str, sizeof(mode_str));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, seq_str, sizeof(seq_str));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, redir_discard, sizeof(redir_discard));
                if (api_.getDataPos(in) < cend) (void)read_parcel_cstr(api_, in, to_discard, sizeof(to_discard));
                (void)api_.setDataPos(in, cend);
                memset(redir_discard, 0, sizeof(redir_discard));
                memset(to_discard, 0, sizeof(to_discard));

                int32_t call_id = call_id_str[0] ? atoi(call_id_str) : 1;
                if (call_id <= 0) call_id = 1;
                int32_t toa_val = type_str[0] ? atoi(type_str) : 129;
                int32_t seq_no = seq_str[0] ? atoi(seq_str) : 0;
                int32_t call_mode = mode_str[0] ? atoi(mode_str) : 20;
                bool is_ims_call = (call_mode == 0 || call_mode >= 20);
                int32_t client_id = is_ims_call ? 1 : 0;
                size_t num_len = strlen(num_buf);

                struct dijun_ril_call_list_msg cl {};
                bool should_ring = true;
                bool tracked_in_ims = (is_ims_call || bridge_ims_is_enabled());
                if (tracked_in_ims) {
                    upsert_mt_eaic_call(slot, call_id, num_buf, toa_val, call_mode, &cl, &should_ring);
                }
                ensure_active_ind_filter_for_call(slot, !tracked_in_ims);
                memset(num_buf, 0, sizeof(num_buf)); /* wipe caller digits from stack immediately */

                if (slots_[slot].xm_voice) {
                    int32_t ser = next_internal_serial();
                    AParcel *out = nullptr;
                    binder_status_t ind_rc = -EINVAL;
                    if (api_.prepareTx(slots_[slot].xm_voice, &out) == 0 && out) {
                        (void)api_.writeInt32(out, ser);
                        (void)api_.writeInt32(out, 0); /* mode=0 ALLOW incoming MT call */
                        (void)api_.writeInt32(out, call_id);
                        (void)api_.writeInt32(out, seq_no);
                        (void)api_.writeInt32(out, -1); /* cause */
                        (void)api_.writeInt32(out, client_id);
                        ind_rc = transact_oneway(slots_[slot].xm_voice, 12u, &out); /* setCallIndication */
                        if (out) api_.parcelDelete(out);
                    }
                    RIL_LOGI("[XM-VOICE] slot=%d +EAIC call_id=%d seq=%d mode=%d client=%d num_len=%zu tbl_cnt=%u setCallIndication(ALLOW) rc=%d",
                             slot, call_id, seq_no, call_mode, client_id, num_len, cl.count, ind_rc);
                }

                hub_->NotifyAudioCallMode(slot, true);
                if (is_ims_call || bridge_ims_is_enabled()) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                    if (should_ring) {
                        struct dijun_ril_resp_base eb {slot, 0, 0, kHrilErrSuccess};
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RING, &eb, sizeof(eb));
                    }
                } else {
                    struct dijun_ril_scalar_msg ev {};
                    ev.base.slot_id = slot;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
                }
            }
        } else {
            RIL_LOGI("[XM-VOICE] slot=%d ind code=%u type=%d", slot, code, ind_type);
        }
        return 0;
    }

    binder_status_t handle_xm_mradio_resp(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        RadioRespInfo ri{};
        if (!read_radio_resp_info(api_, in, &ri)) return 0;
        if (ri.type == 1 && slots_[slot].xm_mradio) {
            send_ack(slots_[slot].xm_mradio, 26u); /* IXmRadioM::responseAcknowledgementXm */
        }
        note_aidl_success();
        RIL_LOGI("[XM-MRADIO] slot=%d resp code=%u serial=%d radio_err=%d",
                 slot, code, ri.serial, ri.error);
        return 0;
    }

    binder_status_t handle_xm_mradio_ind(int32_t slot, transaction_code_t code, const AParcel *in)
    {
        if (slot < 0 || slot > 1) return 0;
        int32_t ind_type = 0;
        if (api_.readInt32(in, &ind_type) != 0) return 0;
        if (ind_type == 1 && slots_[slot].xm_mradio) {
            send_ack(slots_[slot].xm_mradio, 26u); /* IXmRadioM::responseAcknowledgementXm */
        }
        note_aidl_success();
        RIL_LOGI("[XM-MRADIO] slot=%d ind code=%u type=%d", slot, code, ind_type);
        return 0;
    }

    BridgeHub *hub_;
    BinderNdkApi api_{};
    bool pool_started_ = false;
    bool classes_ready_ = false;
    bool initial_power_on_sent_ = false;
    AIBinder_Class *cls_modem_ = nullptr, *cls_sim_ = nullptr, *cls_net_ = nullptr;
    AIBinder_Class *cls_data_ = nullptr, *cls_voice_ = nullptr, *cls_msg_ = nullptr;
    AIBinder_Class *cls_ims_ = nullptr, *cls_xm_ims_ = nullptr;
    AIBinder_Class *cls_modem_resp_ = nullptr, *cls_modem_ind_ = nullptr;
    AIBinder_Class *cls_sim_resp_ = nullptr, *cls_sim_ind_ = nullptr;
    AIBinder_Class *cls_net_resp_ = nullptr, *cls_net_ind_ = nullptr;
    AIBinder_Class *cls_data_resp_ = nullptr, *cls_data_ind_ = nullptr;
    AIBinder_Class *cls_voice_resp_ = nullptr, *cls_voice_ind_ = nullptr;
    AIBinder_Class *cls_msg_resp_ = nullptr, *cls_msg_ind_ = nullptr;
    AIBinder_Class *cls_ims_resp_ = nullptr, *cls_ims_ind_ = nullptr;
    AIBinder_Class *cls_xm_ims_resp_ = nullptr, *cls_xm_ims_ind_ = nullptr;
    AIBinder_Class *cls_xm_voice_ = nullptr, *cls_xm_voice_resp_ = nullptr, *cls_xm_voice_ind_ = nullptr;
    AIBinder_Class *cls_xm_mradio_ = nullptr, *cls_xm_mradio_resp_ = nullptr, *cls_xm_mradio_ind_ = nullptr;
    AIBinder_Class *cls_config_ = nullptr, *cls_config_resp_ = nullptr, *cls_config_ind_ = nullptr;
    AIBinder *radio_config_ = nullptr, *radio_config_resp_ = nullptr, *radio_config_ind_ = nullptr;
    bool preferred_data_modem_sent_ = false;
    struct dijun_ril_pdp_list_msg cache_pdp_list_[2]{};
    int32_t mms_cid_[2] = {-1, -1};
    bool grace_mms_held_[2]{};
    int64_t grace_mms_deadline_ms_[2]{};
    int32_t mms_pending_setup_count_[2]{};
    struct dijun_ril_pdp_item_wire grace_mms_item_[2]{};
    SlotHandle slots_[2]{};
    CallbackCtx cb_ctx_[2]{};
    CallbackCtx cb_ctx_ims_voice_[2]{};
    struct dijun_ril_cell_info_msg cache_cell_info_[2]{};
    struct dijun_ril_phy_chnl_list_msg cache_phy_chnl_[2]{};
    int32_t last_ind_filter_[2]{};
    int32_t cache_cs_fail_cause_[2] = {16, 16};
    int32_t cache_ims_fail_cause_[2] = {16, 16};
    char cache_cs_vendor_cause_[2][96]{};
    char cache_ims_vendor_cause_[2][96]{};
    pthread_mutex_t mu_;
    PendingSlot pending_[kMaxPending]{};
    int32_t next_serial_ = 100;
    int32_t consecutive_failures_ = 0;
    bool aidl_degraded_ = false;
    int64_t aidl_degraded_until_ms_ = 0;
    int32_t cache_radio_[2] = {0, 0};
    bool cache_radio_valid_[2] = {false, false};
    int32_t last_notified_radio_[2] = {-1, -1};
    bool last_notified_radio_valid_[2] = {false, false};
    bool cache_cs_call_active_[2] = {false, false};
    char screen_status_path_[256] = "/data/vendor/dijun/perf_daemon.status";
    bool screen_off_ = false;
    int64_t screen_off_since_ms_ = 0;
    int64_t last_screen_obs_ms_ = 0;
    int64_t screen_debounce_ms_ = 2000;
    bool upper_set_power_save_[2] = {false, false};
    bool fallback_power_save_applied_[2] = {false, false};
    bool wake_refresh_pending_[2] = {false, false};
    int32_t cache_sim_[2] = {0, 0};
    int32_t cache_app_type_[2] = {0, 0};
    char cache_aid_[2][64]{};
    char cache_bb_[96]{};
    char cache_imei_[2][32]{};
    int32_t sar_tx_power_backoff_ = 0;
    int32_t sar_level_ = 0;
    struct dijun_ril_reg_status_msg cache_ps_reg_[2]{};
    struct dijun_ril_reg_status_msg cache_cs_reg_[2]{};
    bool cache_ps_valid_[2]{};
    bool cache_cs_valid_[2]{};
    int64_t last_reg_sync_ms_ = 0;
    int64_t last_cell_refresh_ms_ = 0;
    int64_t last_slaac_watch_ms_ = 0;
    int32_t explicit_deactivate_cid_[2] = {-1, -1};
    int64_t explicit_deactivate_until_ms_[2] = {0, 0};
    int64_t post_connect_sync_deadline_ms_ = 0;
    int post_connect_sync_remaining_ = 0;
    AtFallbackOps at_fallback_{};
    static constexpr size_t kMaxNrOptTxns = 32;
    struct NrOptionTxn {
        bool used = false;
        bool is_set = false;
        uint32_t gen = 0;
        int client_fd = -1;
        uint32_t seq_id = 0;
        uint16_t opcode = 0;
        int32_t slot = 0;
        int32_t ril_request = 0;
        int32_t ril_serial = 0;
        int32_t target_mode = 3;
        int32_t prev_mode = 3;
        bool prev_mode_valid = false;
        uint32_t prev_cache_gen = 0;
        int32_t dc_serial = 0;
        int32_t n1_serial = 0;
        bool dc_done = false;
        bool n1_done = false;
        int32_t dc_err = kHrilErrSuccess;
        int32_t n1_err = kHrilErrSuccess;
        bool dc_enabled = false;
        bool n1_enabled = false;
        bool want_nsa = false;
        bool want_sa = false;
    };
    NrOptionTxn nr_opt_txns_[kMaxNrOptTxns]{};
    uint32_t nr_opt_txn_gen_ = 1;
    int32_t cache_nr_option_mode_[2] = {3, 3};
    bool cache_nr_option_valid_[2] = {false, false};
    bool cache_dc_enabled_[2] = {true, true};
    bool cache_n1_enabled_[2] = {true, true};
    uint32_t nr_opt_cache_gen_[2] = {0u, 0u};
    bool cache_ims_reg_[2]{};
    int32_t cache_ims_tech_[2] = {1, 1};
    int64_t last_ims_reg_try_ms_[2]{};
    int32_t ims_traffic_token_ = 1;
    int32_t internal_ims_reg_serial_[2]{};
    int32_t internal_ims_pdn_serial_[2]{};
    int64_t last_ims_pdn_req_ms_[2]{};
    bool cache_ims_pdn_up_[2]{};
    int64_t last_xm_activate_ms_[2]{};
    bool last_xm_activate_nas_[2]{};
    bool cache_vonr_[2] = {true, true};
    char cache_iccid_[2][32]{};
    char cache_op_numeric_[2][16]{};
    char cache_imsi_[2][32]{};
    int32_t pdn_empty_guard_cid_[2][DIJUN_RIL_MAX_PDP_ITEMS]{};
    int64_t pdn_empty_guard_since_ms_[2][DIJUN_RIL_MAX_PDP_ITEMS]{};
    pid_t clat_pid_[2] = {-1, -1};
    char clat_ifname_[2][IFNAMSIZ]{};
    int (*clat_spawn_hook_)(void *ctx, int slot, const char *ifname, const char *dns64, bool start) = nullptr;
    void *clat_spawn_ctx_ = nullptr;
    int32_t cache_ims_sms_cfg_[2] = {0, 0};
    bool xm_ims_sms_over_ip_sent_[2] = {false, false};
    int32_t cache_vrbt_switch_[2] = {0, 0};
    int32_t cache_imsvt_cap_[2][2]{};
    int32_t cache_xm_ext_info_[2]{};
    int64_t ims_try_start_ms_[2]{};
    bool last_rx_sms_is_cdma_[2] = {false, false};
    bool last_rx_sms_via_xm_ims_[2] = {false, false};
    struct RxSmsAckRoute {
        bool is_cdma;
        bool via_xm_ims;
        int64_t rx_ms;
    };
    static constexpr size_t kRxSmsAckQueueCap = 16;
    RxSmsAckRoute rx_sms_ack_q_[2][kRxSmsAckQueueCap]{};
    size_t rx_sms_ack_q_head_[2]{};
    size_t rx_sms_ack_q_count_[2]{};
    struct dijun_ril_cb_config_item_wire cache_gsm_cb_[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t cache_gsm_cb_count_[2] = {0, 0};
    struct dijun_ril_cdma_cb_item_wire cache_cdma_cb_[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t cache_cdma_cb_count_[2] = {0, 0};
    bool cache_sim_probed_[2]{};
    struct dijun_ril_signal_msg cache_signal_[2]{};
    bool cache_signal_valid_[2]{};
    int32_t sms_tx_inflight_serial_[2]{};
    bool sms_tx_inflight_multipart_[2]{};
    int32_t sms_tx_msg_ref_[2]{};
    SmsTxQueuedItem sms_tx_queue_[2][kSmsQueueCap]{};
    size_t sms_tx_q_head_[2]{};
    size_t sms_tx_q_tail_[2]{};
    size_t sms_tx_q_count_[2]{};
    ImsCallTableEntry ims_calls_[2][DIJUN_RIL_MAX_CALL_ITEMS]{};
    int32_t pending_mo_dial_serial_[2]{};
    bool pending_mo_abort_[2]{};
    int64_t pending_mo_abort_ts_ms_[2]{};
    int32_t last_mt_ring_cid_[2]{};
    int32_t primary_dds_slot_ = 0;
    int32_t active_dds_slot_ = 0;
    bool temp_call_dds_active_ = false;
    int32_t dds_switch_seq_ = 0;
    uint32_t dds_epoch_ = 0;
    uint32_t dds_rollback_count_ = 0;
    int32_t old_pdp_teardown_count_ = 0;
    int32_t netdev_refresh_count_ = 0;
    int32_t fast_recamp_pulse_count_ = 0;
    int32_t last_recamp_ms_ = 0;
    int32_t deadzone_backoff_sec_ = 0;
    int32_t sim_hotplug_recovery_count_[2] = {0, 0};
    char last_seen_iccid_[2][32]{};
    PdpMetaEntry pdp_meta_[2][DIJUN_RIL_MAX_PDP_ITEMS]{};
    static constexpr size_t kMaxLogicalChannelsPerSlot = 4;
    static constexpr int64_t kLogicalChannelIdleMs = 30000;
    LogicalChannelEntry logical_ch_[2][kMaxLogicalChannelsPerSlot]{};
    uint32_t logical_ch_reclaimed_count_ = 0;
    pthread_mutex_t dds_mtx_;
    pthread_cond_t dds_cv_;
    static constexpr size_t kMaxDdsWaiters = DIJUN_RIL_MAX_PDP_ITEMS + 2;
    int32_t dds_wait_serials_[kMaxDdsWaiters]{};
    bool dds_wait_done_[kMaxDdsWaiters]{};
    int32_t dds_wait_err_[kMaxDdsWaiters]{};
    size_t dds_wait_count_ = 0;
    DdsTestHooks dds_hooks_{};
    static BinderNdkApi *g_api_ptr;
};

BinderNdkApi *AidlRadioV3Client::g_api_ptr = nullptr;

/* ============================================================================
 * Direct AT + URC Engine (`/dev/wwanD0AT` / `/dev/wwan0at0` / PTY)
 * ============================================================================ */

class AtChannelEngine {
public:
    explicit AtChannelEngine(BridgeHub *hub) : hub_(hub)
    {
        pthread_mutex_init(&txn_mu_, nullptr);
        pthread_mutex_init(&ims_at_seq_mu_, nullptr);
        pthread_mutex_init(&io_mu_, nullptr);
        pthread_cond_init(&cmd_cv_, nullptr);
        wake_fds_[0] = -1;
        wake_fds_[1] = -1;
        for (int s = 0; s < 2; ++s) {
            radio_state_[s] = 1;
            sim_state_[s] = kSimNotInserted;
            pref_net_[s] = 40; /* NR_LTE_TDSCDMA_WCDMA_GSM (0x1bce0e, core_service @ 0x42938) */
            nr_rsrp_[s] = 0;
            nr_rsrq_[s] = 0;
            nr_sinr_[s] = 0;
            lte_rsrp_[s] = 0;
            lte_rsrq_[s] = 0;
        }
    }

    ~AtChannelEngine()
    {
        Close();
        pthread_cond_destroy(&cmd_cv_);
        pthread_mutex_destroy(&io_mu_);
        pthread_mutex_destroy(&ims_at_seq_mu_);
        pthread_mutex_destroy(&txn_mu_);
    }

    void SetSkipImsAtInit(bool skip)
    {
        pthread_mutex_lock(&io_mu_);
        skip_ims_at_init_ = skip;
        pthread_mutex_unlock(&io_mu_);
    }

    bool TryOpen(const char *cli_dev)
    {
        if (IsReady()) {
            return true;
        }
        Close();

        const char *env_dev = getenv("DIJUN_RIL_AT_DEV");
        const char *candidates[5] = {
            (cli_dev && cli_dev[0]) ? cli_dev : nullptr,
            (env_dev && env_dev[0]) ? env_dev : nullptr,
            "/dev/wwanD0AT",
            "/dev/wwan0at0",
            "/dev/ttyC0",
        };

        int fd = -1;
        const char *opened = nullptr;
        for (size_t i = 0; i < 5; ++i) {
            if (!candidates[i]) continue;
            int tfd = open(candidates[i], O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
            if (tfd >= 0) {
                fd = tfd;
                opened = candidates[i];
                break;
            }
        }
        if (fd < 0) {
            return false;
        }

        struct stat opened_st {};
        if (fstat(fd, &opened_st) != 0) {
            close(fd);
            return false;
        }

        if (isatty(fd) == 1) {
            struct termios tio {};
            if (tcgetattr(fd, &tio) == 0) {
                cfmakeraw(&tio);
                cfsetispeed(&tio, B115200);
                cfsetospeed(&tio, B115200);
                tio.c_cflag |= (CS8 | CREAD | CLOCAL);
                (void)tcsetattr(fd, TCSANOW, &tio);
                (void)tcflush(fd, TCIOFLUSH);
            }
        }

        if (pipe2(wake_fds_, O_CLOEXEC | O_NONBLOCK) != 0) {
            close(fd);
            wake_fds_[0] = -1;
            wake_fds_[1] = -1;
            return false;
        }

        pthread_mutex_lock(&io_mu_);
        at_fd_ = fd;
        dev_ino_ = opened_st.st_ino;
        dev_rdev_ = opened_st.st_rdev;
        copy_str(dev_path_, sizeof(dev_path_), opened);
        stop_reader_ = false;
        alive_ = true;
        cmd_active_ = false;
        cmd_done_ = false;
        consecutive_timeouts_ = 0;
        unresponsive_until_ms_ = 0;
        tripped_logged_ = false;
        pthread_mutex_unlock(&io_mu_);

        if (pthread_create(&reader_th_, nullptr, reader_entry, this) != 0) {
            Close();
            return false;
        }
        reader_started_ = true;

        pthread_mutex_lock(&txn_mu_);
        esuo_active_slot_ = 0;
        pthread_mutex_unlock(&txn_mu_);

        sync_initial_state();
        return IsReady();
    }

    void Close()
    {
        pthread_mutex_lock(&io_mu_);
        stop_reader_ = true;
        alive_ = false;
        cmd_done_ = true;
        pthread_cond_broadcast(&cmd_cv_);
        int wfd = wake_fds_[1];
        pthread_mutex_unlock(&io_mu_);

        if (wfd >= 0) {
            uint8_t b = 1;
            (void)write(wfd, &b, 1);
        }
        if (reader_started_) {
            (void)pthread_join(reader_th_, nullptr);
            reader_started_ = false;
        }

        pthread_mutex_lock(&io_mu_);
        if (at_fd_ >= 0) {
            close(at_fd_);
            at_fd_ = -1;
        }
        if (wake_fds_[0] >= 0) { close(wake_fds_[0]); wake_fds_[0] = -1; }
        if (wake_fds_[1] >= 0) { close(wake_fds_[1]); wake_fds_[1] = -1; }
        dev_path_[0] = '\0';
        dev_ino_ = 0;
        dev_rdev_ = 0;
        pthread_mutex_unlock(&io_mu_);
    }

    bool CheckDeviceFresh()
    {
        int wfd = -1;
        bool fresh = false;
        pthread_mutex_lock(&io_mu_);
        fresh = check_dev_fresh_locked(&wfd);
        pthread_mutex_unlock(&io_mu_);
        if (wfd >= 0) {
            uint8_t b = 1;
            (void)write(wfd, &b, 1);
        }
        return fresh;
    }

    bool IsReady()
    {
        pthread_mutex_lock(&io_mu_);
        bool r = (at_fd_ >= 0 && alive_);
        pthread_mutex_unlock(&io_mu_);
        return r;
    }

    bool IsResponsive(int64_t now_ms)
    {
        pthread_mutex_lock(&io_mu_);
        bool r = (at_fd_ >= 0 && alive_) &&
                 (unresponsive_until_ms_ == 0 || now_ms >= unresponsive_until_ms_);
        pthread_mutex_unlock(&io_mu_);
        return r;
    }

    bool IsCircuitTripped(int64_t now_ms)
    {
        pthread_mutex_lock(&io_mu_);
        bool t = (unresponsive_until_ms_ > 0 && now_ms < unresponsive_until_ms_);
        pthread_mutex_unlock(&io_mu_);
        return t;
    }

    void ReplayCachedIms(int client_fd)
    {
        if (!bridge_ims_is_enabled() || client_fd < 0) return;
        for (int s = 0; s < 2; ++s) {
            struct dijun_ril_ims_reg_msg rm {};
            bool do_send = false;
            pthread_mutex_lock(&io_mu_);
            if (ims_registered_[s]) {
                do_send = true;
                rm.base.slot_id = s;
                rm.base.hril_error = kHrilErrSuccess;
                rm.is_registered = 1;
                rm.reg_tech = (reg_tech_[s] == kTechNr) ? 2 : 1;
                rm.srv_status = 2;
            }
            pthread_mutex_unlock(&io_mu_);
            if (do_send) {
                (void)hub_->SendEvent(client_fd, DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
        }
    }

    void CopyDevPath(char *out_dev, size_t dev_cap)
    {
        pthread_mutex_lock(&io_mu_);
        copy_str(out_dev, dev_cap, dev_path_);
        pthread_mutex_unlock(&io_mu_);
    }

    void GetTelemetry(int32_t *out_radio, int32_t *out_sim, char *out_dev, size_t dev_cap,
                      char *out_bb, size_t bb_cap, char *out_imei, size_t imei_cap)
    {
        pthread_mutex_lock(&io_mu_);
        out_radio[0] = radio_state_[0];
        out_radio[1] = radio_state_[1];
        out_sim[0] = sim_state_[0];
        out_sim[1] = sim_state_[1];
        copy_str(out_dev, dev_cap, dev_path_);
        copy_str(out_bb, bb_cap, baseband_);
        copy_str(out_imei, imei_cap, imei_);
        pthread_mutex_unlock(&io_mu_);
    }

    int Transact(const char *cmd, char *resp_out, size_t resp_cap, int *out_cme_err, int timeout_ms)
    {
        pthread_mutex_lock(&txn_mu_);
        int rc = transact_locked(cmd, resp_out, resp_cap, out_cme_err, timeout_ms);
        pthread_mutex_unlock(&txn_mu_);
        return rc;
    }

    int transact_locked(const char *cmd, char *resp_out, size_t resp_cap, int *out_cme_err, int timeout_ms)
    {
        if (resp_out && resp_cap > 0) {
            resp_out[0] = '\0';
        }
        if (out_cme_err) {
            *out_cme_err = -1;
        }
        if (!cmd || !cmd[0]) {
            return -EINVAL;
        }

        int wfd = -1;
        bool was_half_open = false;
        pthread_mutex_lock(&io_mu_);
        if (unresponsive_until_ms_ > 0) {
            int64_t now_chk = monotonic_ms();
            if (now_chk < unresponsive_until_ms_) {
                pthread_mutex_unlock(&io_mu_);
                return -ETIMEDOUT;
            }
            was_half_open = true;
        }
        if (!check_dev_fresh_locked(&wfd)) {
            pthread_mutex_unlock(&io_mu_);
            if (wfd >= 0) {
                uint8_t b = 1;
                (void)write(wfd, &b, 1);
            }
            return -ENODEV;
        }
        cmd_resp_[0] = '\0';
        cmd_rc_ = -EIO;
        cmd_cme_ = -1;
        cmd_done_ = false;
        cmd_active_ = true;
        int fd = at_fd_;
        pthread_mutex_unlock(&io_mu_);

        char wire_cmd[512];
        int n = snprintf(wire_cmd, sizeof(wire_cmd), "%s\r", cmd);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(wire_cmd)) {
            pthread_mutex_lock(&io_mu_);
            cmd_active_ = false;
            pthread_mutex_unlock(&io_mu_);
            return -EINVAL;
        }

        size_t off = 0;
        size_t total = static_cast<size_t>(n);
        int64_t deadline = monotonic_ms() + timeout_ms;
        int wr_err = 0;
        while (off < total) {
            ssize_t w = write(fd, wire_cmd + off, total - off);
            if (w > 0) {
                off += static_cast<size_t>(w);
                continue;
            }
            if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                int64_t rem = deadline - monotonic_ms();
                if (rem <= 0) {
                    wr_err = -ETIMEDOUT;
                    break;
                }
                struct pollfd pfd {fd, POLLOUT, 0};
                (void)poll(&pfd, 1, static_cast<int>(rem > 100 ? 100 : rem));
                continue;
            }
            wr_err = (errno > 0) ? -errno : -EIO;
            break;
        }

        if (wr_err != 0) {
            int stale_wfd = -1;
            bool log_trip = false;
            int t_cnt = 0;
            char dp[64]{};
            pthread_mutex_lock(&io_mu_);
            cmd_active_ = false;
            if (wr_err == -ENODEV || wr_err == -EIO || wr_err == -EBADF) {
                alive_ = false;
                stop_reader_ = true;
                stale_wfd = wake_fds_[1];
            } else if (wr_err == -ETIMEDOUT) {
                ++consecutive_timeouts_;
                t_cnt = consecutive_timeouts_;
                if (consecutive_timeouts_ >= 2 || was_half_open) {
                    unresponsive_until_ms_ = monotonic_ms() + 60000LL;
                    if (!tripped_logged_) {
                        tripped_logged_ = true;
                        log_trip = true;
                        copy_str(dp, sizeof(dp), dev_path_);
                    }
                }
            }
            pthread_mutex_unlock(&io_mu_);
            if (log_trip) {
                RIL_LOGW("[AT-CB] dev=%s wr rc=-110 (timeouts=%d) -> tripping 60s AT circuit breaker", dp, t_cnt);
            }
            if (stale_wfd >= 0) {
                uint8_t b = 1;
                (void)write(stale_wfd, &b, 1);
            }
            return wr_err;
        }

        struct timespec ts {};
        clock_gettime(CLOCK_REALTIME, &ts);
        int64_t nsec = static_cast<int64_t>(ts.tv_nsec) + static_cast<int64_t>(timeout_ms) * 1000000LL;
        ts.tv_sec += nsec / 1000000000LL;
        ts.tv_nsec = nsec % 1000000000LL;

        int rc = -ETIMEDOUT;
        bool log_trip = false;
        bool log_recover = false;
        int t_cnt = 0;
        char dp[64]{};
        pthread_mutex_lock(&io_mu_);
        while (!cmd_done_) {
            int wrc = pthread_cond_timedwait(&cmd_cv_, &io_mu_, &ts);
            if (wrc == ETIMEDOUT) {
                break;
            }
        }
        if (cmd_done_) {
            rc = cmd_rc_;
            if (out_cme_err) *out_cme_err = cmd_cme_;
            if (resp_out && resp_cap > 0) copy_str(resp_out, resp_cap, cmd_resp_);
            if (was_half_open || tripped_logged_) {
                log_recover = true;
                copy_str(dp, sizeof(dp), dev_path_);
            }
            consecutive_timeouts_ = 0;
            unresponsive_until_ms_ = 0;
            tripped_logged_ = false;
        } else if (rc == -ETIMEDOUT) {
            ++consecutive_timeouts_;
            t_cnt = consecutive_timeouts_;
            if (consecutive_timeouts_ >= 2 || was_half_open) {
                unresponsive_until_ms_ = monotonic_ms() + 60000LL;
                if (!tripped_logged_) {
                    tripped_logged_ = true;
                    log_trip = true;
                    copy_str(dp, sizeof(dp), dev_path_);
                }
            }
        }
        cmd_active_ = false;
        pthread_mutex_unlock(&io_mu_);
        if (log_recover) {
            RIL_LOGI("[AT-CB] dev=%s AT probe succeeded -> closing circuit breaker", dp);
        } else if (log_trip) {
            RIL_LOGW("[AT-CB] dev=%s rc=-110 (timeouts=%d) -> tripping 60s AT circuit breaker", dp, t_cnt);
        }
        return rc;
    }

    bool ExecGetImsi(int slot, char *out_imsi, size_t cap)
    {
        if (!out_imsi || cap == 0) return false;
        out_imsi[0] = '\0';
        int s = clamp_slot(slot);
        char at_resp[512]{};
        int cme = -1;
        if (Transact("AT+CIMI", at_resp, sizeof(at_resp), &cme, 1500) != 0) {
            return false;
        }
        char line[32]{};
        if (!extract_value_line(at_resp, "+CIMI:", line, sizeof(line)) || !line[0]) {
            return false;
        }
        copy_str(out_imsi, cap, line);
        pthread_mutex_lock(&io_mu_);
        copy_str(imsi_[s], sizeof(imsi_[s]), line);
        pthread_mutex_unlock(&io_mu_);
        return true;
    }

    bool ExecSimIo(int slot, const struct dijun_ril_sim_io_req &io,
                   int32_t *out_sw1, int32_t *out_sw2, char *out_hex, size_t hex_cap)
    {
        int s = clamp_slot(slot);
        if (out_sw1) *out_sw1 = 0;
        if (out_sw2) *out_sw2 = 0;
        if (out_hex && hex_cap > 0) out_hex[0] = '\0';

        pthread_mutex_lock(&txn_mu_);
        char esuo_resp[128]{};
        int cme = -1;
        bool switched_to_slot1 = false;

        if (s == 1) {
            /* MTK Dual-SIM AT channel explicit SIM2 selection (AT+ESUO=5 -> SIM2, AT+ESUO=4 -> SIM1).
             * Fail-closed: if AT+ESUO=5 fails, NEVER fall through to AT+CRSM (prevents slot 0 cross-read). */
            int esuo_rc = transact_locked("AT+ESUO=5", esuo_resp, sizeof(esuo_resp), &cme, 1000);
            if (esuo_rc != 0) {
                pthread_mutex_unlock(&txn_mu_);
                RIL_LOGW("[SIM-IO-ESUO] slot=1 AT+ESUO=5 rejected (rc=%d cme=%d) -> aborting AT+CRSM to prevent slot0 cross-read",
                         esuo_rc, cme);
                return false;
            }
            esuo_active_slot_ = 1;
            switched_to_slot1 = true;
        } else if (esuo_active_slot_ != 0) {
            int rst_rc = transact_locked("AT+ESUO=4", esuo_resp, sizeof(esuo_resp), &cme, 1000);
            if (rst_rc != 0) {
                pthread_mutex_unlock(&txn_mu_);
                RIL_LOGW("[SIM-IO-ESUO] slot=0 AT+ESUO=4 restore rejected (rc=%d cme=%d) -> aborting AT+CRSM",
                         rst_rc, cme);
                return false;
            }
            esuo_active_slot_ = 0;
        }

        char cmd[480]{};
        char at_resp[1024]{};
        bool ok = false;
        build_crsm_cmd(cmd, sizeof(cmd), io, false);
        int rc = transact_locked(cmd, at_resp, sizeof(at_resp), &cme, 2000);
        if (rc == 0 && parse_crsm_response_cpp(at_resp, out_sw1, out_sw2, out_hex, hex_cap)) {
            ok = true;
        } else if (!io.data[0] && io.path[0]) {
            build_crsm_cmd(cmd, sizeof(cmd), io, true);
            at_resp[0] = '\0';
            rc = transact_locked(cmd, at_resp, sizeof(at_resp), &cme, 2000);
            if (rc == 0 && parse_crsm_response_cpp(at_resp, out_sw1, out_sw2, out_hex, hex_cap)) {
                ok = true;
            }
        }

        if (switched_to_slot1) {
            int rst_cme = -1;
            int rst_rc = transact_locked("AT+ESUO=4", esuo_resp, sizeof(esuo_resp), &rst_cme, 1000);
            if (rst_rc == 0) {
                esuo_active_slot_ = 0;
            } else {
                RIL_LOGW("[SIM-IO-ESUO] slot=1 post-CRSM AT+ESUO=4 restore failed (rc=%d cme=%d)",
                         rst_rc, rst_cme);
            }
        }
        pthread_mutex_unlock(&txn_mu_);
        return ok;
    }

    bool ExecSimLock(int /*slot*/, const struct dijun_ril_sim_lock_req &req, int32_t *out_status)
    {
        if (out_status) *out_status = 0;
        const char *fac = req.fac[0] ? req.fac : "SC";
        char cmd[64]{};
        snprintf(cmd, sizeof(cmd), "AT+CLCK=\"%s\",2", fac);
        char at_resp[256]{};
        int cme = -1;
        if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) != 0) {
            return false;
        }
        const char *p = strstr(at_resp, "+CLCK:");
        if (!p) return false;
        p += 6;
        while (*p == ' ') ++p;
        int val = atoi(p);
        if (out_status) *out_status = (val != 0) ? 1 : 0;
        return true;
    }

    bool ExecGetMeid(int /*slot*/, char *out_meid, size_t cap)
    {
        if (!out_meid || cap == 0) return false;
        out_meid[0] = '\0';
        char at_resp[256]{};
        int cme = -1;
        if (Transact("AT+MEID", at_resp, sizeof(at_resp), &cme, 1000) == 0) {
            char line[32]{};
            if (extract_value_line(at_resp, "+MEID:", line, sizeof(line)) && line[0]) {
                copy_str(out_meid, cap, line);
                return true;
            }
        }
        char imei_copy[32]{};
        pthread_mutex_lock(&io_mu_);
        copy_str(imei_copy, sizeof(imei_copy), imei_);
        pthread_mutex_unlock(&io_mu_);
        if (strlen(imei_copy) >= 14) {
            char m14[16]{};
            memcpy(m14, imei_copy, 14);
            m14[14] = '\0';
            copy_str(out_meid, cap, m14);
            return true;
        }
        copy_str(out_meid, cap, "00000000000000");
        return true;
    }

    bool ExecGetSmsc(int slot, int32_t *out_tosca, char *out_addr, size_t cap)
    {
        if (out_tosca) *out_tosca = 145;
        if (out_addr && cap > 0) out_addr[0] = '\0';
        int s = clamp_slot(slot);
        char at_resp[256]{};
        int cme = -1;
        if (Transact("AT+CSCA?", at_resp, sizeof(at_resp), &cme, 1500) != 0) {
            return false;
        }
        const char *p = strstr(at_resp, "+CSCA:");
        if (!p) return false;
        p += 6;
        while (*p == ' ' || *p == '\t') ++p;
        char addr[64]{};
        if (*p == '"') {
            ++p;
            const char *q = strchr(p, '"');
            size_t n = q ? static_cast<size_t>(q - p) : 0;
            if (n >= sizeof(addr)) n = sizeof(addr) - 1;
            if (n > 0) memcpy(addr, p, n);
            addr[n] = '\0';
            p = q ? (q + 1) : p;
        } else {
            size_t n = 0;
            while (*p && *p != ',' && *p != '\r' && *p != '\n') {
                if (n + 1 < sizeof(addr)) addr[n++] = *p;
                ++p;
            }
            addr[n] = '\0';
        }
        int32_t tosca = (addr[0] == '+') ? 145 : 129;
        const char *comma = strchr(p, ',');
        if (comma) {
            int parsed = atoi(comma + 1);
            if (parsed > 0) tosca = parsed;
        }
        if (out_tosca) *out_tosca = tosca;
        if (out_addr && cap > 0) copy_str(out_addr, cap, addr);
        pthread_mutex_lock(&io_mu_);
        smsc_tosca_[s] = tosca;
        copy_str(smsc_addr_[s], sizeof(smsc_addr_[s]), addr);
        pthread_mutex_unlock(&io_mu_);
        return true;
    }

    bool ExecSetCbConfig(int slot, const struct dijun_ril_set_cb_config_req &req)
    {
        int s = clamp_slot(slot);
        char cmd[560]{};
        char at_resp[256]{};
        int cme = -1;
        format_cscb_at_cmd(req, cmd, sizeof(cmd));
        if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) != 0) {
            return false;
        }
        uint32_t cnt = (req.count > DIJUN_RIL_MAX_CB_RANGES) ? DIJUN_RIL_MAX_CB_RANGES : req.count;
        pthread_mutex_lock(&io_mu_);
        cb_cfg_count_[s] = cnt;
        if (cnt > 0) memcpy(cb_cfg_[s], req.items, cnt * sizeof(req.items[0]));
        pthread_mutex_unlock(&io_mu_);
        return true;
    }

    bool ExecGetCbConfig(int slot, struct dijun_ril_cb_config_item_wire *out_items,
                         uint32_t max_items, uint32_t *out_count)
    {
        int s = clamp_slot(slot);
        if (out_count) *out_count = 0;
        char at_resp[512]{};
        int cme = -1;
        if (Transact("AT+CSCB?", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
            uint32_t cnt = 0;
            if (parse_cscb_at_resp(at_resp, out_items, max_items, &cnt)) {
                pthread_mutex_lock(&io_mu_);
                cb_cfg_count_[s] = (cnt <= DIJUN_RIL_MAX_CB_RANGES) ? cnt : DIJUN_RIL_MAX_CB_RANGES;
                if (cb_cfg_count_[s] > 0) {
                    memcpy(cb_cfg_[s], out_items, cb_cfg_count_[s] * sizeof(out_items[0]));
                }
                pthread_mutex_unlock(&io_mu_);
                if (out_count) *out_count = cnt;
                return true;
            }
        }
        pthread_mutex_lock(&io_mu_);
        uint32_t cnt = cb_cfg_count_[s];
        if (cnt > max_items) cnt = max_items;
        if (cnt > 0 && out_items) memcpy(out_items, cb_cfg_[s], cnt * sizeof(out_items[0]));
        pthread_mutex_unlock(&io_mu_);
        if (out_count) *out_count = cnt;
        return cnt > 0;
    }

    bool ExecGetIccid(int slot, char *out_iccid, size_t cap)
    {
        if (!out_iccid || cap == 0) return false;
        out_iccid[0] = '\0';
        int s = clamp_slot(slot);
        char at_resp[512]{};
        int cme = -1;
        char cid[32]{};
        if (s == 0) {
            if (Transact("AT+CCID", at_resp, sizeof(at_resp), &cme, 1200) == 0 &&
                extract_value_line(at_resp, "+CCID:", cid, sizeof(cid)) && is_valid_iccid_str(cid)) {
            } else if (Transact("AT+ICCID", at_resp, sizeof(at_resp), &cme, 1200) == 0 &&
                       extract_value_line(at_resp, "+ICCID:", cid, sizeof(cid)) && is_valid_iccid_str(cid)) {
            } else {
                cid[0] = '\0';
            }
        }
        if (!cid[0]) {
            struct dijun_ril_sim_io_req io {};
            io.command = 176;
            io.file_id = 0x2FE2;
            io.p3 = 10;
            copy_str(io.path, sizeof(io.path), "3F00");
            int32_t sw1 = 0, sw2 = 0;
            char hex[128]{};
            if (ExecSimIo(s, io, &sw1, &sw2, hex, sizeof(hex)) && hex[0]) {
                bcd_iccid_hex_to_ascii(hex, cid, sizeof(cid));
            }
        }
        if (!is_valid_iccid_str(cid)) {
            pthread_mutex_lock(&io_mu_);
            copy_str(cid, sizeof(cid), iccid_[s]);
            pthread_mutex_unlock(&io_mu_);
        }
        if (is_valid_iccid_str(cid)) {
            pthread_mutex_lock(&io_mu_);
            copy_str(iccid_[s], sizeof(iccid_[s]), cid);
            pthread_mutex_unlock(&io_mu_);
            copy_str(out_iccid, cap, cid);
            return true;
        }
        return false;
    }

    bool ExecGetImei(int /*slot*/, char *out_imei, size_t cap)
    {
        if (!out_imei || cap == 0) return false;
        out_imei[0] = '\0';
        char at_resp[256]{};
        int cme = -1;
        char line[32]{};
        if (Transact("AT+CGSN", at_resp, sizeof(at_resp), &cme, 1200) == 0 &&
            extract_value_line(at_resp, "+CGSN:", line, sizeof(line)) && line[0]) {
            pthread_mutex_lock(&io_mu_);
            copy_str(imei_, sizeof(imei_), line);
            pthread_mutex_unlock(&io_mu_);
        }
        pthread_mutex_lock(&io_mu_);
        copy_str(out_imei, cap, imei_);
        pthread_mutex_unlock(&io_mu_);
        return out_imei[0] != '\0';
    }

    int TransactCmgs(const char *smsc_pdu, const char *tpdu_pdu, bool expect_more,
                     int32_t *out_msg_ref, int32_t *out_cms_err)
    {
        if (out_msg_ref) *out_msg_ref = 0;
        if (out_cms_err) *out_cms_err = 0;
        if (!tpdu_pdu || !tpdu_pdu[0]) return -EINVAL;

        char combined[640]{};
        size_t tpdu_bytes = 0;
        prepare_smsc_and_tpdu_for_at(smsc_pdu, tpdu_pdu, combined, sizeof(combined), &tpdu_bytes);
        if (tpdu_bytes == 0 || !combined[0]) return -EINVAL;

        char init_resp[256]{};
        int cme = -1;
        pthread_mutex_lock(&io_mu_);
        bool need_init = !sms_pdu_init_done_;
        pthread_mutex_unlock(&io_mu_);
        if (need_init) {
            (void)Transact("AT+CMGF=0", init_resp, sizeof(init_resp), &cme, 1000);
            (void)Transact("AT+CSCS=\"HEX\"", init_resp, sizeof(init_resp), &cme, 1000);
            (void)Transact("AT+CNMI=2,2,0,1,0", init_resp, sizeof(init_resp), &cme, 1000);
            pthread_mutex_lock(&io_mu_);
            sms_pdu_init_done_ = true;
            pthread_mutex_unlock(&io_mu_);
        }
        if (expect_more) {
            (void)Transact("AT+CMMS=1", init_resp, sizeof(init_resp), &cme, 1000);
        }

        pthread_mutex_lock(&txn_mu_);
        int wfd = -1;
        pthread_mutex_lock(&io_mu_);
        if (unresponsive_until_ms_ > 0 && monotonic_ms() < unresponsive_until_ms_) {
            pthread_mutex_unlock(&io_mu_);
            pthread_mutex_unlock(&txn_mu_);
            return -ETIMEDOUT;
        }
        if (!check_dev_fresh_locked(&wfd)) {
            pthread_mutex_unlock(&io_mu_);
            pthread_mutex_unlock(&txn_mu_);
            if (wfd >= 0) {
                uint8_t b = 1;
                (void)write(wfd, &b, 1);
            }
            return -ENODEV;
        }
        cmd_resp_[0] = '\0';
        cmd_rc_ = -EIO;
        cmd_cme_ = -1;
        cmd_done_ = false;
        cmd_active_ = true;
        cmd_wait_prompt_ = true;
        cmd_got_prompt_ = false;
        int fd = at_fd_;
        pthread_mutex_unlock(&io_mu_);

        char hdr_cmd[64];
        int hdr_len = snprintf(hdr_cmd, sizeof(hdr_cmd), "AT+CMGS=%zu\r", tpdu_bytes);
        auto write_all = [&](const char *buf, size_t total) -> int {
            size_t off = 0;
            while (off < total) {
                ssize_t w = write(fd, buf + off, total - off);
                if (w > 0) {
                    off += static_cast<size_t>(w);
                    continue;
                }
                if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                    struct pollfd pfd {fd, POLLOUT, 0};
                    (void)poll(&pfd, 1, 50);
                    continue;
                }
                return (errno > 0) ? -errno : -EIO;
            }
            return 0;
        };

        int wr_err = (hdr_len > 0) ? write_all(hdr_cmd, static_cast<size_t>(hdr_len)) : -EINVAL;
        if (wr_err == 0) {
            struct timespec p_ts {};
            clock_gettime(CLOCK_REALTIME, &p_ts);
            p_ts.tv_sec += 1;
            pthread_mutex_lock(&io_mu_);
            while (!cmd_got_prompt_ && !cmd_done_) {
                if (pthread_cond_timedwait(&cmd_cv_, &io_mu_, &p_ts) == ETIMEDOUT) break;
            }
            bool got_p = cmd_got_prompt_;
            bool early_done = cmd_done_;
            cmd_wait_prompt_ = false;
            pthread_mutex_unlock(&io_mu_);

            if (got_p && !early_done) {
                char pdu_tx[656];
                int plen = snprintf(pdu_tx, sizeof(pdu_tx), "%s\x1a", combined);
                wr_err = (plen > 0 && static_cast<size_t>(plen) < sizeof(pdu_tx))
                             ? write_all(pdu_tx, static_cast<size_t>(plen))
                             : -EINVAL;
            } else if (!early_done) {
                wr_err = -ETIMEDOUT;
            }
        }

        if (wr_err != 0) {
            pthread_mutex_lock(&io_mu_);
            cmd_wait_prompt_ = false;
            cmd_active_ = false;
            pthread_mutex_unlock(&io_mu_);
            pthread_mutex_unlock(&txn_mu_);
            return wr_err;
        }

        struct timespec d_ts {};
        clock_gettime(CLOCK_REALTIME, &d_ts);
        d_ts.tv_sec += 5;
        int rc = -ETIMEDOUT;
        char resp_buf[1024]{};
        int cme_res = -1;
        pthread_mutex_lock(&io_mu_);
        while (!cmd_done_) {
            if (pthread_cond_timedwait(&cmd_cv_, &io_mu_, &d_ts) == ETIMEDOUT) break;
        }
        if (cmd_done_) {
            rc = cmd_rc_;
            cme_res = cmd_cme_;
            copy_str(resp_buf, sizeof(resp_buf), cmd_resp_);
        }
        cmd_wait_prompt_ = false;
        cmd_active_ = false;
        pthread_mutex_unlock(&io_mu_);
        pthread_mutex_unlock(&txn_mu_);

        if (rc == 0) {
            const char *cmgs = strstr(resp_buf, "+CMGS:");
            if (cmgs && out_msg_ref) {
                *out_msg_ref = atoi(cmgs + 6);
            }
        } else if (out_cms_err) {
            *out_cms_err = (cme_res >= 0) ? cme_res : 500;
        }
        if (expect_more) {
            (void)Transact("AT+CMMS=0", init_resp, sizeof(init_resp), &cme, 800);
        }
        return rc;
    }

    bool ExecSendSms(int slot, const char *smsc_pdu, const char *pdu, bool expect_more,
                     int32_t *out_msg_ref, int32_t *out_err)
    {
        (void)slot;
        return TransactCmgs(smsc_pdu, pdu, expect_more, out_msg_ref, out_err) == 0;
    }

    bool ExecSendSmsAck(int slot, bool success, int32_t /*cause*/)
    {
        char resp[128]{};
        int cme = -1;
        int rc = Transact(success ? "AT+CNMA=1" : "AT+CNMA=2", resp, sizeof(resp), &cme, 1500);
        RIL_LOGI("[SMS-ACK] bridge at-cnma slot=%d ok=%d rc=%d", slot, success ? 1 : 0, rc);
        return rc == 0;
    }

    void ProcessPendingCmti()
    {
        int idx = -1;
        for (;;) {
            pthread_mutex_lock(&io_mu_);
            if (cmti_head_ != cmti_tail_) {
                idx = cmti_queue_[cmti_head_];
                cmti_head_ = (cmti_head_ + 1) % 16;
            } else {
                idx = -1;
            }
            pthread_mutex_unlock(&io_mu_);
            if (idx < 0 || !IsReady()) break;

            char cmd[64], at_resp[1024]{};
            int cme = -1;
            snprintf(cmd, sizeof(cmd), "AT+CMGR=%d", idx);
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                const char *hdr = strstr(at_resp, "+CMGR:");
                const char *scan = hdr ? strchr(hdr, '\n') : at_resp;
                if (scan) ++scan;
                char pdu_hex[560]{};
                if (scan) {
                    normalize_hex_upper(scan, pdu_hex, sizeof(pdu_hex));
                }
                if (strlen(pdu_hex) >= 12) {
                    pthread_mutex_lock(&io_mu_);
                    last_rx_sms_is_cdma_[0] = false;
                    pthread_mutex_unlock(&io_mu_);
                    struct dijun_ril_unsol_sms_msg ev {};
                    ev.base.slot_id = 0;
                    ev.base.hril_error = kHrilErrSuccess;
                    ev.sms_type = 0;
                    ev.sim_index = idx;
                    copy_str(ev.text, sizeof(ev.text), pdu_hex);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS, &ev, sizeof(ev));
                    char dcmd[64], dresp[128]{};
                    snprintf(dcmd, sizeof(dcmd), "AT+CMGD=%d", idx);
                    (void)Transact(dcmd, dresp, sizeof(dresp), &cme, 1000);
                }
            }
        }
    }

    bool ExecImsAtSetSwitch(int slot, bool enable, int *out_eims_rc, int *out_cireg_rc)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&ims_at_seq_mu_);
        char at_resp[256]{};
        int cme = -1;
        char cmd[48]{};
        int en = enable ? 1 : 0;
        /* OS4 T800 modem removed AT+EIMS; use AT+EIMSCFG=<volte>,<vilte>,<vowifi>,<viwifi>,<sms>,<eims> */
        snprintf(cmd, sizeof(cmd), "AT+EIMSCFG=%d,0,0,0,%d,%d", en, en, en);
        int eims_rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500);
        int cireg_rc = 0;
        if (enable) {
            cireg_rc = Transact("AT+CIREG=2", at_resp, sizeof(at_resp), &cme, 1500);
            (void)Transact("AT+EIMSPDN=\"onoff\",1", at_resp, sizeof(at_resp), &cme, 1500);
        }
        if (out_eims_rc) *out_eims_rc = eims_rc;
        if (out_cireg_rc) *out_cireg_rc = cireg_rc;
        pthread_mutex_lock(&io_mu_);
        ims_switch_[s] = enable;
        if (!enable) {
            ims_registered_[s] = false;
        }
        pthread_mutex_unlock(&io_mu_);
        pthread_mutex_unlock(&ims_at_seq_mu_);
        RIL_LOGI("[IMS-AT] slot=%d %s rc=%d AT+CIREG=2 rc=%d", s, cmd, eims_rc, cireg_rc);
        return (eims_rc == 0);
    }

    bool ExecModemImsAndNasCfg(int slot, bool nas_fallback, bool include_cgatt)
    {
        int s = clamp_slot(slot);
        pthread_mutex_lock(&ims_at_seq_mu_);
        char at_resp[256]{};
        int cme = -1;
        bool ims_en = bridge_ims_is_enabled();
        char eimscfg_cmd[48]{};
        snprintf(eimscfg_cmd, sizeof(eimscfg_cmd), "AT+EIMSCFG=%d,0,0,0,%d,%d",
                 ims_en ? 1 : 0, ims_en ? 1 : 0, ims_en ? 1 : 0);
        int cfg_rc = Transact(eimscfg_cmd, at_resp, sizeof(at_resp), &cme, 1500);
        int cireg_rc = ims_en ? Transact("AT+CIREG=2", at_resp, sizeof(at_resp), &cme, 1500) : 0;
        int pdn_rc = ims_en ? Transact("AT+EIMSPDN=\"onoff\",1", at_resp, sizeof(at_resp), &cme, 1500) : 0;

        char v_ip[32]{}, v_sgs[32]{}, v_cem[32]{}, v_cas[32]{}, v_cgs[32]{};
        if (Transact("AT+ECFGGET=\"sms_over_ip\"", at_resp, sizeof(at_resp), &cme, 1200) == 0) {
            (void)extract_value_line(at_resp, "+ECFGGET:", v_ip, sizeof(v_ip));
        }
        if (Transact("AT+ECFGGET=\"sms_over_sgs\"", at_resp, sizeof(at_resp), &cme, 1200) == 0) {
            (void)extract_value_line(at_resp, "+ECFGGET:", v_sgs, sizeof(v_sgs));
        }
        /* Do NOT send AT+ECFGGET=\"mtk_ct_volte_support\" over /dev/wwanD0AT (3/3 hang/circuit-breaker trigger). */
        if (Transact("AT+CEMODE?", at_resp, sizeof(at_resp), &cme, 1200) == 0) {
            (void)extract_value_line(at_resp, "+CEMODE:", v_cem, sizeof(v_cem));
        }
        if (Transact("AT+CASIMS?", at_resp, sizeof(at_resp), &cme, 1200) == 0) {
            (void)extract_value_line(at_resp, "+CASIMS:", v_cas, sizeof(v_cas));
        }
        if (Transact("AT+CGSMS?", at_resp, sizeof(at_resp), &cme, 1200) == 0) {
            (void)extract_value_line(at_resp, "+CGSMS:", v_cgs, sizeof(v_cgs));
        }
        RIL_LOGI("[NAS-SMS] slot=%d eimscfg=%d cireg=%d pdn=%d ip=%s sgs=%s ctv=skip cem=%s cas=%s cgs=%s",
                 s, cfg_rc, cireg_rc, pdn_rc,
                 v_ip[0] ? v_ip : "-", v_sgs[0] ? v_sgs : "-",
                 v_cem[0] ? v_cem : "-", v_cas[0] ? v_cas : "-", v_cgs[0] ? v_cgs : "-");

        if (nas_fallback) {
            int r_sgs = Transact("AT+ECFGSET=\"sms_over_sgs\",\"1\"", at_resp, sizeof(at_resp), &cme, 1500);
            int r_ctv = Transact("AT+ECFGSET=\"mtk_ct_volte_support\",\"1\"", at_resp, sizeof(at_resp), &cme, 1500);
            int r_cem = Transact("AT+CEMODE=2", at_resp, sizeof(at_resp), &cme, 1500);
            int r_cgs = Transact("AT+CGSMS=3", at_resp, sizeof(at_resp), &cme, 1500);
            int r_att0 = -1, r_att1 = -1;
            if (include_cgatt) {
                r_att0 = Transact("AT+CGATT=0", at_resp, sizeof(at_resp), &cme, 2000);
                r_att1 = Transact("AT+CGATT=1", at_resp, sizeof(at_resp), &cme, 2500);
            }
            RIL_LOGI("[NAS-SMS] slot=%d apply nas sgs=%d ctv=%d cem=%d cgs=%d cgatt=%d/%d",
                     s, r_sgs, r_ctv, r_cem, r_cgs, r_att0, r_att1);
        }
        pthread_mutex_unlock(&ims_at_seq_mu_);
        return (cfg_rc == 0);
    }

    bool ExecImsAtQueryReg(int slot, int32_t *out_reg, int32_t *out_ext)
    {
        int s = clamp_slot(slot);
        if (out_reg) *out_reg = 0;
        if (out_ext) *out_ext = 0;
        char at_resp[256]{};
        int cme = -1;
        int rc = Transact("AT+CIREG?", at_resp, sizeof(at_resp), &cme, 1200);
        int32_t reg = 0, ext = 0;
        bool parsed = (rc == 0 && parse_cireg_line(at_resp, &reg, &ext));
        if (parsed) {
            pthread_mutex_lock(&io_mu_);
            ims_registered_[s] = (reg != 0);
            pthread_mutex_unlock(&io_mu_);
        }
        if (out_reg) *out_reg = reg;
        if (out_ext) *out_ext = ext;
        RIL_LOGI("[IMS-AT] slot=%d AT+CIREG? rc=%d parsed=%d reg=%d ext=%d",
                 s, rc, parsed ? 1 : 0, reg, ext);
        return parsed;
    }

    int Dispatch(int client_fd, const struct dijun_sc_hdr40 &req_hdr, const uint8_t *payload)
    {
        if (req_hdr.payload_len < sizeof(struct dijun_ril_req_base)) {
            return -EINVAL;
        }
        struct dijun_ril_req_base rbase {};
        memcpy(&rbase, payload, sizeof(rbase));
        if (!is_valid_slot(rbase.slot_id)) {
            struct dijun_ril_resp_base eb {rbase.slot_id, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        int s = clamp_slot(rbase.slot_id);
        struct dijun_ril_resp_base ok_base {s, rbase.ril_serial, rbase.ril_request, kHrilErrSuccess};

        char at_resp[1024]{};
        int cme = -1;

        switch (req_hdr.opcode) {
        case DIJUN_RIL_OP_HELLO: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = 1;
            m.value1 = 2;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_RAW_AT_EXEC: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_raw_at_req)) {
                return -EINVAL;
            }
            struct dijun_ril_raw_at_req rr {};
            memcpy(&rr, payload, sizeof(rr));
            rr.cmd[sizeof(rr.cmd) - 1] = '\0';
            struct dijun_ril_raw_at_resp resp {};
            resp.base = ok_base;
            int rc = Transact(rr.cmd, resp.response, sizeof(resp.response), &cme, 2000);
            resp.at_rc = (rc == 0) ? 0 : (cme >= 0 ? cme : rc);
            resp.base.hril_error = (rc == 0) ? kHrilErrSuccess : kHrilErrGenericFailure;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_GET_BASEBAND_VERSION: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (Transact("AT+CGMR", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                char line[96]{};
                if (extract_value_line(at_resp, "+CGMR:", line, sizeof(line))) {
                    pthread_mutex_lock(&io_mu_);
                    copy_str(baseband_, sizeof(baseband_), line);
                    pthread_mutex_unlock(&io_mu_);
                }
            }
            pthread_mutex_lock(&io_mu_);
            copy_str(m.text, sizeof(m.text), baseband_[0] ? baseband_ : "T800.NR17.UNKNOWN");
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_IMEI:
        case DIJUN_RIL_OP_GET_IMEISV: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (Transact("AT+CGSN", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                char line[64]{};
                if (extract_value_line(at_resp, "+CGSN:", line, sizeof(line))) {
                    pthread_mutex_lock(&io_mu_);
                    copy_str(imei_, sizeof(imei_), line);
                    pthread_mutex_unlock(&io_mu_);
                }
            }
            pthread_mutex_lock(&io_mu_);
            copy_str(m.text, sizeof(m.text), imei_);
            pthread_mutex_unlock(&io_mu_);
            if (req_hdr.opcode == DIJUN_RIL_OP_GET_IMEISV && m.text[0]) {
                char sv[32]{};
                snprintf(sv, sizeof(sv), "%.14s01", m.text);
                copy_str(m.text, sizeof(m.text), sv);
            }
            if (!m.text[0]) {
                m.base.hril_error = kHrilErrInvalidResponse;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_MEID: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (!ExecGetMeid(s, m.text, sizeof(m.text)) || !m.text[0]) {
                copy_str(m.text, sizeof(m.text), "00000000000000");
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_RADIO_STATE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            if (Transact("AT+CFUN?", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                const char *p = strstr(at_resp, "+CFUN:");
                if (p) {
                    int fun = atoi(p + 6);
                    pthread_mutex_lock(&io_mu_);
                    radio_state_[s] = (fun == 1) ? 1 : 0;
                    pthread_mutex_unlock(&io_mu_);
                }
            }
            pthread_mutex_lock(&io_mu_);
            m.value0 = radio_state_[s];
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_RADIO_STATE:
        case DIJUN_RIL_OP_SHUTDOWN: {
            int fun = (req_hdr.opcode == DIJUN_RIL_OP_SHUTDOWN) ? 0 : (rbase.arg0 ? 1 : 0);
            if (req_hdr.opcode == DIJUN_RIL_OP_SET_RADIO_STATE &&
                req_hdr.payload_len >= sizeof(struct dijun_ril_set_radio_req)) {
                struct dijun_ril_set_radio_req sr {};
                memcpy(&sr, payload, sizeof(sr));
                fun = sr.fun ? 1 : 0;
            }
            char cmd[32];
            snprintf(cmd, sizeof(cmd), "AT+CFUN=%d", fun);
            int rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 2000);
            if (rc == 0) {
                pthread_mutex_lock(&io_mu_);
                radio_state_[s] = fun ? 1 : 0;
                pthread_mutex_unlock(&io_mu_);
                struct dijun_ril_scalar_msg ev {};
                ev.base.slot_id = s;
                ev.value0 = fun ? 1 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_RADIO_STATE_CHANGED, &ev, sizeof(ev));
            } else {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_VOICE_RADIO_TECH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = (sim_state_[s] == kSimReady && reg_stat_[s] == 1) ? reg_tech_[s] : kTechUnknown;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_STATUS: {
            struct dijun_ril_sim_status_msg m {};
            m.base = ok_base;
            m.index = s;
            int rc = Transact("AT+CPIN?", at_resp, sizeof(at_resp), &cme, 1500);
            pthread_mutex_lock(&io_mu_);
            if (rc == 0) {
                if (strstr(at_resp, "READY")) {
                    sim_state_[s] = kSimReady;
                } else if (strstr(at_resp, "SIM PIN")) {
                    sim_state_[s] = kSimPin;
                } else if (strstr(at_resp, "SIM PUK")) {
                    sim_state_[s] = kSimPuk;
                } else {
                    sim_state_[s] = kSimNotReady;
                }
            } else if (cme == 10 || cme == 13 || strstr(at_resp, "NOT INSERTED")) {
                sim_state_[s] = kSimNotInserted;
                iccid_[s][0] = '\0';
                imsi_[s][0] = '\0';
            } else if (rc == -ENODEV) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
            }
            int32_t cur_sim = sim_state_[s];
            pthread_mutex_unlock(&io_mu_);

            if (cur_sim == kSimReady) {
                char ccid_resp[256]{};
                if (Transact("AT+CCID", ccid_resp, sizeof(ccid_resp), &cme, 1000) == 0 ||
                    Transact("AT+ICCID", ccid_resp, sizeof(ccid_resp), &cme, 1000) == 0) {
                    char cid[32]{};
                    if (extract_value_line(ccid_resp, "+CCID:", cid, sizeof(cid)) ||
                        extract_value_line(ccid_resp, "+ICCID:", cid, sizeof(cid))) {
                        pthread_mutex_lock(&io_mu_);
                        copy_str(iccid_[s], sizeof(iccid_[s]), cid);
                        pthread_mutex_unlock(&io_mu_);
                    }
                }
                /* If AT fallback discovers SIM READY while RF is stuck in +CFUN: 4, push +CFUN=1 once */
                bool need_cfun1 = false;
                pthread_mutex_lock(&io_mu_);
                if (!cfun1_auto_pushed_[s]) {
                    cfun1_auto_pushed_[s] = true;
                    need_cfun1 = true;
                }
                pthread_mutex_unlock(&io_mu_);
                if (need_cfun1) {
                    char cfun_resp[128]{};
                    if (Transact("AT+CFUN?", cfun_resp, sizeof(cfun_resp), &cme, 1000) == 0) {
                        const char *p = strstr(cfun_resp, "+CFUN:");
                        if (p && atoi(p + 6) == 4) {
                            int frc = Transact("AT+CFUN=1", cfun_resp, sizeof(cfun_resp), &cme, 2000);
                            if (frc == 0) {
                                pthread_mutex_lock(&io_mu_);
                                radio_state_[s] = 1;
                                pthread_mutex_unlock(&io_mu_);
                            }
                            RIL_LOGI("AT fallback slot%d SIM READY while +CFUN: 4 -> AT+CFUN=1 rc=%d", s, frc);
                        }
                    }
                }
            }

            pthread_mutex_lock(&io_mu_);
            m.sim_state = sim_state_[s];
            m.sim_type = (sim_state_[s] == kSimReady) ? 2 : 0;
            copy_str(m.iccid, sizeof(m.iccid), iccid_[s]);
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_IMSI: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (!ExecGetImsi(s, m.text, sizeof(m.text)) || !m.text[0]) {
                m.base.hril_error = kHrilErrInvalidResponse;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_IO: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_io_req)) {
                return -EINVAL;
            }
            struct dijun_ril_sim_io_req io {};
            memcpy(&io, payload, sizeof(io));
            io.path[sizeof(io.path) - 1] = '\0';
            io.data[sizeof(io.data) - 1] = '\0';
            io.pin2[sizeof(io.pin2) - 1] = '\0';
            io.aid[sizeof(io.aid) - 1] = '\0';
            struct dijun_ril_sim_io_resp resp {};
            resp.base = ok_base;
            if (!ExecSimIo(s, io, &resp.sw1, &resp.sw2, resp.response, sizeof(resp.response))) {
                resp.base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_GET_SIM_LOCK_STATUS: {
            struct dijun_ril_sim_lock_req lr {};
            if (req_hdr.payload_len >= sizeof(lr)) {
                memcpy(&lr, payload, sizeof(lr));
                lr.fac[sizeof(lr.fac) - 1] = '\0';
                lr.passwd[sizeof(lr.passwd) - 1] = '\0';
            }
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            int32_t lock_st = 0;
            if (ExecSimLock(s, lr, &lock_st)) {
                m.value0 = lock_st;
            } else {
                m.value0 = 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_ICCID: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (!ExecGetIccid(s, m.text, sizeof(m.text)) || !m.text[0]) {
                m.base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_MATCHED_FILE: {
            int32_t file_id = rbase.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_sim_matched_file_req)) {
                struct dijun_ril_sim_matched_file_req fr {};
                memcpy(&fr, payload, sizeof(fr));
                file_id = fr.file_id;
            }
            struct dijun_ril_sim_io_resp resp {};
            resp.base = ok_base;
            resp.file_id = file_id;
            if (file_id == 0x2FE2) {
                char cid[32]{};
                pthread_mutex_lock(&io_mu_);
                copy_str(cid, sizeof(cid), iccid_[s]);
                pthread_mutex_unlock(&io_mu_);
                if (!is_valid_iccid_str(cid)) {
                    (void)ExecGetIccid(s, cid, sizeof(cid));
                }
                if (is_valid_iccid_str(cid)) {
                    resp.sw1 = 0x90;
                    resp.sw2 = 0x00;
                    resp.hit = 1;
                    ascii_iccid_to_bcd_hex(cid, resp.response, sizeof(resp.response));
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
                }
            }
            struct dijun_ril_sim_io_req io {};
            io.command = 176;
            io.file_id = file_id;
            io.p3 = (file_id == 0x2FE2) ? 10 : ((file_id == 0x6FAD) ? 4 : 0);
            copy_str(io.path, sizeof(io.path), (file_id == 0x2FE2) ? "3F00" : "3F007FFF");
            if (ExecSimIo(s, io, &resp.sw1, &resp.sw2, resp.response, sizeof(resp.response)) &&
                resp.sw1 == 0x90 && resp.sw2 == 0x00 && resp.response[0] != '\0') {
                resp.hit = 1;
            } else {
                resp.hit = 0;
                resp.sw1 = 0;
                resp.sw2 = 0;
                resp.response[0] = '\0';
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_UNLOCK_PIN:
        case DIJUN_RIL_OP_SET_ACTIVE_SIM:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_SIGNAL_STRENGTH: {
            struct dijun_ril_signal_msg m {};
            m.base = ok_base;
            if (Transact("AT+CESQ", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                parse_cesq_line(s, at_resp);
            } else if (Transact("AT+CSQ", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                parse_csq_line(s, at_resp);
            }
            pthread_mutex_lock(&io_mu_);
            if (lte_rsrp_[s] != 0) {
                m.lte_rsrp = lte_rsrp_[s];
                m.lte_rsrq = lte_rsrq_[s];
            }
            if (nr_rsrp_[s] != 0) {
                m.nr_rsrp = nr_rsrp_[s];
                m.nr_rsrq = nr_rsrq_[s];
                m.nr_sinr = nr_sinr_[s];
            }
            pthread_mutex_unlock(&io_mu_);
            enforce_max_two_rats(&m);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_CS_REG_STATUS:
        case DIJUN_RIL_OP_GET_PS_REG_STATUS: {
            const char *qcmd = (req_hdr.opcode == DIJUN_RIL_OP_GET_CS_REG_STATUS) ? "AT+CREG?" : "AT+C5GREG?";
            int rc = Transact(qcmd, at_resp, sizeof(at_resp), &cme, 1500);
            if (rc != 0 && req_hdr.opcode == DIJUN_RIL_OP_GET_PS_REG_STATUS) {
                rc = Transact("AT+CEREG?", at_resp, sizeof(at_resp), &cme, 1500);
            }
            if (rc == 0) {
                parse_reg_line(s, at_resp);
            }
            struct dijun_ril_reg_status_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.notify_mode = 2;
            m.reg_status = (sim_state_[s] == kSimReady) ? reg_stat_[s] : 0;
            m.lac_code = lac_[s];
            m.cell_id = cell_id_[s];
            m.radio_technology = (m.reg_status == 1 || m.reg_status == 5) ? reg_tech_[s] : kTechUnknown;
            m.is_endc_available = (m.radio_technology == kTechNr || m.radio_technology == kTechLte) ? 1 : 0;
            m.is_nr_available = (m.radio_technology == kTechNr) ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_OPERATOR_INFO: {
            struct dijun_ril_operator_msg m {};
            m.base = ok_base;
            if (Transact("AT+COPS?", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                parse_cops_line(s, at_resp);
            }
            pthread_mutex_lock(&io_mu_);
            copy_str(m.long_name, sizeof(m.long_name), op_long_[s]);
            copy_str(m.short_name, sizeof(m.short_name), op_short_[s]);
            copy_str(m.numeric, sizeof(m.numeric), op_num_[s]);
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_PREFERRED_NETWORK: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            int rc = Transact("AT+ERAT?", at_resp, sizeof(at_resp), &cme, 2000);
            if (rc != 0) {
                m.base.hril_error = map_at_err_to_hril(rc, cme);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t rat_mode = -1;
            int32_t prefer_rat = -1;
            int32_t raf = 0;
            if (!parse_erat_at_response(at_resp, &rat_mode, &prefer_rat) ||
                !mtk_erat_to_raf(rat_mode, prefer_rat, &raf)) {
                m.base.hril_error = kHrilErrInvalidResponse;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t ohos_mode = android_raf_to_ohos_pref_mode(raf);
            if (ohos_mode < 0) {
                m.base.hril_error = kHrilErrInvalidResponse;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            pthread_mutex_lock(&io_mu_);
            pref_net_[s] = ohos_mode;
            pthread_mutex_unlock(&io_mu_);
            m.value0 = ohos_mode;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_PREFERRED_NETWORK: {
            int32_t mode = rbase.arg0;
            int32_t raf = ohos_pref_mode_to_android_raf(mode);
            if (raf == 0) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int32_t erat_mode = -1;
            int32_t prefer_act = 0;
            if (!mtk_raf_to_erat(raf, &erat_mode, &prefer_act)) {
                ok_base.hril_error = kRilErrModeNotSupported;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            char cmd[48]{};
            snprintf(cmd, sizeof(cmd), "AT+ERAT=%d,%d", erat_mode, prefer_act);
            pthread_mutex_lock(&txn_mu_);
            pthread_mutex_lock(&io_mu_);
            bool in_call = has_active_voice_call_any_slot_locked();
            pthread_mutex_unlock(&io_mu_);
            if (in_call) {
                pthread_mutex_unlock(&txn_mu_);
                /* Match OS4 libmtk-ril.so @ 0x3ba4a8..0x3ba4e0 & 0x3ba648: reject RAT switch
                 * across all SIM slots when any voice call is active (err = 54). */
                ok_base.hril_error = kRilErrOperationNotAllowed;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int rc = transact_locked(cmd, at_resp, sizeof(at_resp), &cme, 3000);
            pthread_mutex_unlock(&txn_mu_);
            if (rc != 0) {
                ok_base.hril_error = map_at_err_to_hril(rc, cme);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            pthread_mutex_lock(&io_mu_);
            pref_net_[s] = mode;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE: {
            if (Transact("AT+COPS?", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                parse_cops_line(s, at_resp);
                const char *p = strstr(at_resp, "+COPS:");
                if (p) {
                    p += 6;
                    while (*p == ' ' || *p == '\t') ++p;
                    if (isdigit(static_cast<unsigned char>(*p))) {
                        int mode = atoi(p);
                        pthread_mutex_lock(&io_mu_);
                        net_sel_mode_[s] = (mode == 1) ? 1 : 0;
                        pthread_mutex_unlock(&io_mu_);
                    }
                }
            }
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = net_sel_mode_[s];
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE: {
            struct dijun_ril_set_net_sel_req nsr {};
            if (req_hdr.payload_len >= sizeof(nsr)) {
                memcpy(&nsr, payload, sizeof(nsr));
                nsr.oper[sizeof(nsr.oper) - 1] = '\0';
            } else {
                nsr.select_mode = rbase.arg0;
            }
            int32_t mode = (nsr.select_mode == 1) ? 1 : 0;
            char clean_oper[32]{};
            size_t oi = 0;
            for (size_t i = 0; nsr.oper[i] && oi + 1 < sizeof(clean_oper); ++i) {
                unsigned char ch = static_cast<unsigned char>(nsr.oper[i]);
                if (isalnum(ch)) clean_oper[oi++] = static_cast<char>(ch);
            }
            clean_oper[oi] = '\0';
            char cmd[96];
            if (mode == 1 && clean_oper[0]) {
                snprintf(cmd, sizeof(cmd), "AT+COPS=1,2,\"%s\"", clean_oper);
            } else {
                copy_str(cmd, sizeof(cmd), "AT+COPS=0");
            }
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 3000) == 0) {
                pthread_mutex_lock(&io_mu_);
                net_sel_mode_[s] = mode;
                pthread_mutex_unlock(&io_mu_);
            } else {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS: {
            if (Transact("AT+COPS?", at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                parse_cops_line(s, at_resp);
            }
            struct dijun_ril_oper_list_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            if ((reg_stat_[s] == 1 || reg_stat_[s] == 5) && op_num_[s][0]) {
                m.count = 1;
                copy_str(m.items[0].long_name, sizeof(m.items[0].long_name),
                         op_long_[s][0] ? op_long_[s] : op_num_[s]);
                copy_str(m.items[0].short_name, sizeof(m.items[0].short_name),
                         op_short_[s][0] ? op_short_[s] : m.items[0].long_name);
                copy_str(m.items[0].numeric, sizeof(m.items[0].numeric), op_num_[s]);
                m.items[0].status = 2;
                m.items[0].rat = reg_tech_[s];
            }
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_INIT_APN:
        case DIJUN_RIL_OP_SET_DATA_PROFILE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SET_DATA_PERMITTED: {
            bool allowed = (rbase.arg0 != 0);
            int old_slot = -1;
            int32_t saved_primary = 0;
            int32_t teardown_cids[DIJUN_RIL_MAX_PDP_ITEMS]{};
            uint32_t teardown_cnt = 0;
            struct dijun_ril_pdp_list_msg kept_ev {};
            pthread_mutex_lock(&io_mu_);
            old_slot = at_active_dds_slot_;
            saved_primary = at_primary_dds_slot_;
            pthread_mutex_unlock(&io_mu_);

            int target_slot = allowed ? s : -1;
            int clean_slot = allowed ? ((old_slot != s) ? old_slot : -1) : s;
            if (clean_slot >= 0) {
                kept_ev.base.slot_id = clean_slot;
                pthread_mutex_lock(&io_mu_);
                uint32_t cnt = (pdp_list_[clean_slot].count <= DIJUN_RIL_MAX_PDP_ITEMS)
                                   ? pdp_list_[clean_slot].count : DIJUN_RIL_MAX_PDP_ITEMS;
                uint32_t kept_n = 0;
                for (uint32_t i = 0; i < cnt; ++i) {
                    const auto it = pdp_list_[clean_slot].items[i];
                    if (it.active == 0) continue;
                    bool is_ims = (it.pcscf_prim[0] != '\0' || it.pcscf_sec[0] != '\0' ||
                                   at_pdp_is_ims_locked(clean_slot, it.cid));
                    if (is_ims) {
                        if (kept_n != i) pdp_list_[clean_slot].items[kept_n] = it;
                        kept_ev.items[kept_n] = it;
                        kept_n++;
                    } else {
                        if (it.cid > 0 && teardown_cnt < DIJUN_RIL_MAX_PDP_ITEMS) {
                            teardown_cids[teardown_cnt++] = it.cid;
                        }
                        at_pdp_remove_meta_locked(clean_slot, it.cid);
                    }
                }
                for (uint32_t j = kept_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
                    memset(&pdp_list_[clean_slot].items[j], 0, sizeof(pdp_list_[clean_slot].items[j]));
                }
                pdp_list_[clean_slot].count = kept_n;
                kept_ev.count = kept_n;
                if (teardown_cnt > 0) {
                    at_old_pdp_teardown_count_ += static_cast<int32_t>(teardown_cnt);
                }
                pthread_mutex_unlock(&io_mu_);

                (void)Transact("AT+EDALLOW=0", at_resp, sizeof(at_resp), &cme, 1200);
                for (uint32_t i = 0; i < teardown_cnt; ++i) {
                    char dcmd[64];
                    snprintf(dcmd, sizeof(dcmd), "AT+CGACT=0,%d", teardown_cids[i]);
                    (void)Transact(dcmd, at_resp, sizeof(at_resp), &cme, 1200);
                }
                if (teardown_cnt > 0) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &kept_ev, sizeof(kept_ev));
                }
            }
            if (target_slot >= 0) {
                char ecmd[64];
                snprintf(ecmd, sizeof(ecmd), "AT+EDALLOW=1");
                int ed_rc = Transact(ecmd, at_resp, sizeof(at_resp), &cme, 1500);
                if (ed_rc != 0 && cme >= 0 && old_slot != target_slot) {
                    /* Roll back to previous DDS slot if modem explicitly rejected AT+EDALLOW=1 */
                    (void)Transact("AT+EDALLOW=1", at_resp, sizeof(at_resp), &cme, 1200);
                    pthread_mutex_lock(&io_mu_);
                    at_primary_dds_slot_ = saved_primary;
                    at_active_dds_slot_ = old_slot;
                    pthread_mutex_unlock(&io_mu_);
                    ok_base.hril_error = kHrilErrGenericFailure;
                    return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
                }
                pthread_mutex_lock(&io_mu_);
                at_primary_dds_slot_ = s;
                at_active_dds_slot_ = s;
                at_dds_switch_seq_++;
                at_netdev_refresh_count_++;
                pthread_mutex_unlock(&io_mu_);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_DUALSIM_POLICY_STATUS: {
            struct dijun_ril_dualsim_policy_msg pm {};
            pm.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            pm.primary_dds_slot = at_primary_dds_slot_;
            pm.active_dds_slot = at_active_dds_slot_;
            pm.temp_call_dds_active = 0;
            pm.dds_switch_seq = at_dds_switch_seq_;
            pm.old_pdp_teardown_count = at_old_pdp_teardown_count_;
            pm.netdev_refresh_count = at_netdev_refresh_count_;
            pm.fast_recamp_pulse_count = at_fast_recamp_pulse_count_;
            pm.last_recamp_ms = at_last_recamp_ms_;
            pm.deadzone_backoff_sec = at_deadzone_backoff_sec_;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }

        case DIJUN_RIL_OP_ACTIVATE_PDP: {
            pthread_mutex_lock(&io_mu_);
            int32_t cur_sim = sim_state_[s];
            pthread_mutex_unlock(&io_mu_);
            if (cur_sim != kSimReady) {
                ok_base.hril_error = kHrilErrCmdNoCarrier;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int32_t cid = (s == 0) ? 1 : 2;
            char apn[64] = "cmnet";
            char proto[16] = "IPV4V6";
            int32_t apn_bmp = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_activate_pdp_req)) {
                struct dijun_ril_activate_pdp_req pr {};
                memcpy(&pr, payload, sizeof(pr));
                pr.apn[sizeof(pr.apn) - 1] = '\0';
                pr.protocol[sizeof(pr.protocol) - 1] = '\0';
                if (pr.cid > 0) cid = pr.cid;
                if (pr.apn[0]) copy_str(apn, sizeof(apn), pr.apn);
                if (pr.protocol[0]) copy_str(proto, sizeof(proto), pr.protocol);
                apn_bmp = pr.base.arg0;
            }
            bool is_ims = AidlRadioV3Client::is_ims_or_emergency_apn_spec(apn, apn_bmp, (equals_ci(apn, "ims") ? 2 : 0));
            char cmd[192];
            snprintf(cmd, sizeof(cmd), "AT+CGDCONT=%d,\"%s\",\"%s\"", cid, proto, apn);
            (void)Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500);
            snprintf(cmd, sizeof(cmd), "AT+CGACT=1,%d", cid);
            int rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 2000);

            struct dijun_ril_pdp_list_msg m {};
            m.base = ok_base;
            if (rc != 0) {
                m.base.hril_error = kHrilErrCmdNoCarrier;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }

            char ip_buf[96] = "192.0.2.17";
            snprintf(cmd, sizeof(cmd), "AT+CGPADDR=%d", cid);
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                const char *q = strchr(at_resp, '"');
                if (q) {
                    const char *q2 = strchr(q + 1, '"');
                    if (q2 && q2 > q + 1) {
                        size_t n = static_cast<size_t>(q2 - (q + 1));
                        if (n >= sizeof(ip_buf)) n = sizeof(ip_buf) - 1;
                        memcpy(ip_buf, q + 1, n);
                        ip_buf[n] = '\0';
                    }
                }
            }

            struct dijun_ril_pdp_item_wire item {};
            item.cid = cid;
            item.active = 2;
            item.mtu = 1500;
            item.pdu_session_id = cid;
            copy_str(item.type, sizeof(item.type), proto);
            snprintf(item.net_port_name, sizeof(item.net_port_name), "ccmni%d", s);
            copy_str(item.address, sizeof(item.address), ip_buf);
            copy_str(item.dns, sizeof(item.dns), "198.51.100.53");
            copy_str(item.gateway, sizeof(item.gateway), "192.0.2.1");
            if (is_ims) {
                copy_str(item.pcscf_prim, sizeof(item.pcscf_prim), "2001:db8:ims::1");
            }
            struct dijun_ril_pdp_list_msg ev {};
            pthread_mutex_lock(&io_mu_);
            at_pdp_upsert_locked(s, item, apn, apn_bmp, is_ims);
            ev = pdp_list_[s];
            pthread_mutex_unlock(&io_mu_);
            m.count = 1;
            m.items[0] = item;
            ev.base = {s, 0, 0, kHrilErrSuccess};
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_DEACTIVATE_PDP: {
            int32_t cid = rbase.arg0 > 0 ? rbase.arg0 : 1;
            char cmd[64];
            snprintf(cmd, sizeof(cmd), "AT+CGACT=0,%d", cid);
            (void)Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500);
            struct dijun_ril_pdp_list_msg ev {};
            pthread_mutex_lock(&io_mu_);
            at_pdp_remove_locked(s, cid);
            ev = pdp_list_[s];
            pthread_mutex_unlock(&io_mu_);
            ev.base = {s, 0, 0, kHrilErrSuccess};
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_PDP_LIST: {
            struct dijun_ril_pdp_list_msg m {};
            pthread_mutex_lock(&io_mu_);
            m = pdp_list_[s];
            pthread_mutex_unlock(&io_mu_);
            m.base = ok_base;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL: {
            struct dijun_ril_sim_open_ch_resp resp {};
            resp.base = ok_base;
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_open_ch_req)) {
                resp.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            struct dijun_ril_sim_open_ch_req oq {};
            memcpy(&oq, payload, sizeof(oq));
            oq.aid[sizeof(oq.aid) - 1] = '\0';
            if (!oq.aid[0] || !AidlRadioV3Client::is_valid_hex_pdu(oq.aid, 32u)) {
                resp.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            char cmd[128];
            snprintf(cmd, sizeof(cmd), "AT+CCHO=\"%s\"", oq.aid);
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 2000) == 0) {
                const char *p = strstr(at_resp, "+CCHO:");
                int ch = p ? atoi(p + 6) : atoi(at_resp);
                if (ch > 0 && ch <= 19) {
                    resp.channel_id = ch;
                    resp.sw1 = 0x90;
                    resp.sw2 = 0x00;
                } else {
                    resp.base.hril_error = kHrilErrInvalidResponse;
                }
            } else {
                resp.base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL: {
            struct dijun_ril_sim_io_resp resp {};
            resp.base = ok_base;
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_apdu_logical_req)) {
                resp.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            struct dijun_ril_sim_apdu_logical_req aq {};
            memcpy(&aq, payload, sizeof(aq));
            aq.data[sizeof(aq.data) - 1] = '\0';
            if (aq.channel_id <= 0 || !AidlRadioV3Client::is_valid_hex_pdu(aq.data, sizeof(aq.data) - 1u)) {
                resp.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
            }
            char apdu_hex[600];
            if (aq.p3 >= 0) {
                snprintf(apdu_hex, sizeof(apdu_hex), "%02X%02X%02X%02X%02X%s",
                         aq.cla & 0xFF, aq.ins & 0xFF, aq.p1 & 0xFF, aq.p2 & 0xFF, aq.p3 & 0xFF, aq.data);
            } else {
                snprintf(apdu_hex, sizeof(apdu_hex), "%02X%02X%02X%02X%s",
                         aq.cla & 0xFF, aq.ins & 0xFF, aq.p1 & 0xFF, aq.p2 & 0xFF, aq.data);
            }
            char cmd[700];
            snprintf(cmd, sizeof(cmd), "AT+CGLA=%d,%zu,\"%s\"", aq.channel_id, strlen(apdu_hex), apdu_hex);
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 3000) == 0) {
                const char *q1 = strchr(at_resp, '"');
                const char *q2 = q1 ? strchr(q1 + 1, '"') : nullptr;
                if (q1 && q2 && static_cast<size_t>(q2 - q1 - 1) >= 4u) {
                    size_t body = static_cast<size_t>(q2 - q1 - 1) - 4u;
                    if (body >= sizeof(resp.response)) body = sizeof(resp.response) - 1u;
                    memcpy(resp.response, q1 + 1, body);
                    resp.response[body] = '\0';
                    char sws[5]{};
                    memcpy(sws, q2 - 4, 4);
                    unsigned sw = static_cast<unsigned>(strtoul(sws, nullptr, 16));
                    resp.sw1 = static_cast<int32_t>((sw >> 8) & 0xFFu);
                    resp.sw2 = static_cast<int32_t>(sw & 0xFFu);
                } else {
                    resp.base.hril_error = kHrilErrInvalidResponse;
                }
            } else {
                resp.base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_close_ch_req)) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            struct dijun_ril_sim_close_ch_req cq {};
            memcpy(&cq, payload, sizeof(cq));
            if (cq.channel_id <= 0) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            char cmd[64];
            snprintf(cmd, sizeof(cmd), "AT+CCHC=%d", cq.channel_id);
            if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) != 0) {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_DIAL: {
            char num[64] = "5550100";
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_dial_req)) {
                struct dijun_ril_dial_req dr {};
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
                if (dr.address[0]) copy_str(num, sizeof(num), dr.address);
            }
            char cmd[96];
            snprintf(cmd, sizeof(cmd), "ATD%s;", num);
            int rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 3000);
            if (rc == 0) {
                pthread_mutex_lock(&io_mu_);
                call_active_[s] = true;
                memset(&call_[s], 0, sizeof(call_[s]));
                call_[s].index = 1;
                call_[s].dir = 0;
                call_[s].state = 0;
                call_[s].mode = 0;
                call_[s].voice_domain = vonr_enabled_[s] ? 1 : 0;
                call_[s].toa_type = (num[0] == '+') ? 145 : 129;
                copy_str(call_[s].number, sizeof(call_[s].number), num);
                copy_str(call_[s].alpha, sizeof(call_[s].alpha), vonr_enabled_[s] ? "VoNR HD" : "Voice");
                int32_t vd = call_[s].voice_domain;
                pthread_mutex_unlock(&io_mu_);

                struct dijun_ril_scalar_msg ev {};
                ev.base.slot_id = s;
                ev.value0 = 1;
                ev.value1 = vd;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
                hub_->NotifyAudioCallMode(s, true);
            } else {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_ANSWER: {
            (void)Transact("ATA", at_resp, sizeof(at_resp), &cme, 1500);
            bool was_ims = false;
            struct dijun_ril_call_list_msg cl {};
            pthread_mutex_lock(&io_mu_);
            if (ims_call_active_[s] && ims_call_[s].state == 4) {
                ims_call_[s].state = 0;
                was_ims = true;
                cl.base.slot_id = s;
                cl.count = 1;
                cl.items[0] = ims_call_[s];
            } else {
                call_active_[s] = true;
                call_[s].state = 0;
            }
            int32_t vd = vonr_enabled_[s] ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            if (was_ims && bridge_ims_is_enabled()) {
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            } else {
                struct dijun_ril_scalar_msg ev {};
                ev.base.slot_id = s;
                ev.value0 = 1;
                ev.value1 = vd;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            }
            hub_->NotifyAudioCallMode(s, true);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_HANGUP:
        case DIJUN_RIL_OP_REJECT: {
            (void)Transact("ATH", at_resp, sizeof(at_resp), &cme, 1500);
            bool cleared_ims = false;
            pthread_mutex_lock(&io_mu_);
            call_active_[s] = false;
            memset(&call_[s], 0, sizeof(call_[s]));
            if (ims_call_active_[s]) {
                ims_call_active_[s] = false;
                memset(&ims_call_[s], 0, sizeof(ims_call_[s]));
                cleared_ims = true;
            }
            pthread_mutex_unlock(&io_mu_);
            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = s;
            ev.value0 = 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            if (cleared_ims && bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            hub_->NotifyAudioCallMode(s, false);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_HOLD_SWITCH_CS: {
            const char *chld = (rbase.arg0 == 1) ? "AT+CHLD=0" : ((rbase.arg0 == 2) ? "AT+CHLD=1" : "AT+CHLD=2");
            (void)Transact(chld, at_resp, sizeof(at_resp), &cme, 1500);
            bool had_ims = false;
            struct dijun_ril_call_list_msg cl {};
            pthread_mutex_lock(&io_mu_);
            if (ims_call_active_[s]) {
                had_ims = true;
                ims_call_[s].state = (ims_call_[s].state == 0) ? 1 : 0;
                cl.base.slot_id = s;
                cl.count = 1;
                cl.items[0] = ims_call_[s];
            } else if (call_active_[s]) {
                call_[s].state = (call_[s].state == 0) ? 1 : 0;
            }
            pthread_mutex_unlock(&io_mu_);
            if (had_ims && bridge_ims_is_enabled()) {
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CALL_LIST: {
            struct dijun_ril_call_list_msg m {};
            m.base = ok_base;
            (void)Transact("AT+CLCC", at_resp, sizeof(at_resp), &cme, 1500);
            pthread_mutex_lock(&io_mu_);
            if (call_active_[s]) {
                m.count = 1;
                m.items[0] = call_[s];
            }
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_MUTE:
            pthread_mutex_lock(&io_mu_);
            muted_[s] = rbase.arg0 ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_MUTE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = muted_[s];
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_VONR_SWITCH:
            pthread_mutex_lock(&io_mu_);
            vonr_enabled_[s] = rbase.arg0 ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_VONR_SWITCH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = vonr_enabled_[s];
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_NR_OPTION_MODE: {
            int32_t mode = rbase.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                mode = sm.value0;
            }
            int32_t e5gopt_mask = 0;
            if (!ohos_nr_mode_to_mtk_e5gopt_mask(mode, &e5gopt_mask)) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            char cmd[48]{};
            snprintf(cmd, sizeof(cmd), "AT+E5GOPT=%d", e5gopt_mask);
            int rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500);
            if (rc != 0) {
                ok_base.hril_error = map_at_err_to_hril(rc, cme);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            pthread_mutex_lock(&io_mu_);
            nr_option_mode_[s] = mode;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_NR_OPTION_MODE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            int rc = Transact("AT+E5GOPT?", at_resp, sizeof(at_resp), &cme, 1500);
            if (rc != 0) {
                m.base.hril_error = map_at_err_to_hril(rc, cme);
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t e5gopt_mask = -1;
            int32_t mode = 0;
            if (!parse_e5gopt_at_response(at_resp, &e5gopt_mask) ||
                !mtk_e5gopt_mask_to_ohos_nr_mode(e5gopt_mask, &mode)) {
                m.base.hril_error = kHrilErrInvalidResponse;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            pthread_mutex_lock(&io_mu_);
            nr_option_mode_[s] = mode;
            pthread_mutex_unlock(&io_mu_);
            m.value0 = mode;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_NR_SSB_ID:
        case DIJUN_RIL_OP_SET_TIME:
        case DIJUN_RIL_OP_SEND_BOOSTER_RAW:
        case DIJUN_RIL_OP_SET_LINK_BW_RULE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SET_DEVICE_STATE: {
            int32_t dev_type = rbase.arg0;
            int32_t dev_on = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_device_state_req)) {
                struct dijun_ril_device_state_req dsr {};
                memcpy(&dsr, payload, sizeof(dsr));
                dev_type = dsr.device_state_type;
                dev_on = dsr.device_state_on;
            }
            if (dev_type == 4) {
                int64_t t0 = monotonic_ms();
                (void)Transact("AT+COPS=0", at_resp, sizeof(at_resp), &cme, 2000);
                int64_t dt = monotonic_ms() - t0;
                if (dt < 1) dt = 1;
                if (dt > 3000) dt = 3000;
                pthread_mutex_lock(&io_mu_);
                at_deadzone_backoff_sec_ = 0;
                at_fast_recamp_pulse_count_++;
                at_last_recamp_ms_ = static_cast<int32_t>(dt);
                pthread_mutex_unlock(&io_mu_);
            } else if (dev_type == 5) {
                pthread_mutex_lock(&io_mu_);
                if (dev_on != 0) {
                    at_deadzone_backoff_sec_ = (at_deadzone_backoff_sec_ <= 0) ? 10 :
                                               ((at_deadzone_backoff_sec_ * 2 > 300) ? 300 : (at_deadzone_backoff_sec_ * 2));
                } else {
                    at_deadzone_backoff_sec_ = 0;
                }
                pthread_mutex_unlock(&io_mu_);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_GET_SWITCH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = bridge_ims_is_enabled() ? (ims_switch_[s] ? 1 : 0) : 0;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_SET_SWITCH: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int32_t sw = rbase.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                sw = sm.value0;
            }
            int eims_rc = -1, cireg_rc = -1;
            (void)ExecImsAtSetSwitch(s, sw != 0, &eims_rc, &cireg_rc);
            int32_t at_reg = 0, at_ext = 0;
            if (sw != 0) {
                (void)ExecImsAtQueryReg(s, &at_reg, &at_ext);
            }
            pthread_mutex_lock(&io_mu_);
            ims_switch_[s] = (sw != 0);
            ims_registered_[s] = (sw != 0 && sim_state_[s] == kSimReady && (at_reg != 0 || eims_rc == 0));
            int32_t tech = ims_registered_[s] ? ((reg_tech_[s] == kTechNr) ? 2 : 1) : 0;
            pthread_mutex_unlock(&io_mu_);
            struct dijun_ril_ims_reg_msg rm {};
            rm.base.slot_id = s;
            rm.is_registered = ims_registered_[s] ? 1 : 0;
            rm.reg_tech = tech;
            rm.srv_status = rm.is_registered ? 2 : 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_GET_REG_STATUS:
        case DIJUN_RIL_OP_IMS_GET_CAPABILITIES: {
            struct dijun_ril_ims_reg_msg m {};
            m.base = ok_base;
            if (!bridge_ims_is_enabled()) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t at_reg = 0, at_ext = 0;
            (void)ExecImsAtQueryReg(s, &at_reg, &at_ext);
            pthread_mutex_lock(&io_mu_);
            bool reg = ims_registered_[s] && (sim_state_[s] == kSimReady);
            int32_t tech = reg ? ((reg_tech_[s] == kTechNr) ? 2 : 1) : 0;
            pthread_mutex_unlock(&io_mu_);
            m.is_registered = reg ? 1 : 0;
            m.reg_tech = tech;
            m.srv_status = reg ? 2 : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_GET_SMS_CONFIG: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            m.value0 = bridge_ims_is_enabled() ? ims_sms_cfg_[s] : 0;
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_IMS_SMS_CONFIG: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            pthread_mutex_lock(&io_mu_);
            ims_sms_cfg_[s] = rbase.arg0 ? 1 : 0;
            bool reg = ims_registered_[s];
            int32_t tech = reg ? ((reg_tech_[s] == kTechNr) ? 2 : 1) : 0;
            pthread_mutex_unlock(&io_mu_);
            int rc = hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            if (reg) {
                struct dijun_ril_ims_reg_msg rm {};
                rm.base.slot_id = s;
                rm.is_registered = 1;
                rm.reg_tech = tech;
                rm.srv_status = 2;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
            return rc;
        }

        case DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH:
            pthread_mutex_lock(&io_mu_);
            ims_vrbt_switch_[s] = rbase.arg0 ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            if (!bridge_ims_is_enabled()) ok_base.hril_error = kHrilErrRadioNotAvailable;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY: {
            int32_t c1 = rbase.arg0, c2 = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_imsvt_cap_req)) {
                struct dijun_ril_imsvt_cap_req vr {};
                memcpy(&vr, payload, sizeof(vr));
                c1 = vr.cap1;
                c2 = vr.cap2;
            }
            pthread_mutex_lock(&io_mu_);
            ims_vt_cap_[s][0] = c1;
            ims_vt_cap_[s][1] = c2;
            pthread_mutex_unlock(&io_mu_);
            if (!bridge_ims_is_enabled()) ok_base.hril_error = kHrilErrRadioNotAvailable;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_DIAL: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            char num[64] = "5550100";
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_ims_dial_req)) {
                struct dijun_ril_ims_dial_req dr {};
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
                if (dr.address[0]) copy_str(num, sizeof(num), dr.address);
            }
            char cmd[96];
            snprintf(cmd, sizeof(cmd), "ATD%s;", num);
            int rc = Transact(cmd, at_resp, sizeof(at_resp), &cme, 3000);
            if (rc == 0) {
                pthread_mutex_lock(&io_mu_);
                ims_call_active_[s] = true;
                memset(&ims_call_[s], 0, sizeof(ims_call_[s]));
                ims_call_[s].index = 1;
                ims_call_[s].dir = 0;
                ims_call_[s].state = 0;
                ims_call_[s].mode = 0;
                ims_call_[s].voice_domain = 1;
                ims_call_[s].toa_type = (num[0] == '+') ? 145 : 129;
                copy_str(ims_call_[s].number, sizeof(ims_call_[s].number), num);
                copy_str(ims_call_[s].alpha, sizeof(ims_call_[s].alpha), "VoLTE HD");
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                cl.count = 1;
                cl.items[0] = ims_call_[s];
                pthread_mutex_unlock(&io_mu_);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                hub_->NotifyAudioCallMode(s, true);
            } else {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_ANSWER: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int rc = Transact("ATA", at_resp, sizeof(at_resp), &cme, 2000);
            if (rc == 0) {
                pthread_mutex_lock(&io_mu_);
                ims_call_active_[s] = true;
                ims_call_[s].state = 0;
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                cl.count = 1;
                cl.items[0] = ims_call_[s];
                pthread_mutex_unlock(&io_mu_);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                hub_->NotifyAudioCallMode(s, true);
            } else {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_HANGUP:
        case DIJUN_RIL_OP_IMS_REJECT: {
            (void)Transact("ATH", at_resp, sizeof(at_resp), &cme, 2000);
            pthread_mutex_lock(&io_mu_);
            ims_call_active_[s] = false;
            memset(&ims_call_[s], 0, sizeof(ims_call_[s]));
            pthread_mutex_unlock(&io_mu_);
            if (bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            hub_->NotifyAudioCallMode(s, false);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_HOLD_SWITCH: {
            (void)Transact("AT+CHLD=2", at_resp, sizeof(at_resp), &cme, 1500);
            pthread_mutex_lock(&io_mu_);
            if (ims_call_active_[s]) ims_call_[s].state = (ims_call_[s].state == 0) ? 1 : 0;
            struct dijun_ril_call_list_msg cl {};
            cl.base.slot_id = s;
            if (ims_call_active_[s]) { cl.count = 1; cl.items[0] = ims_call_[s]; }
            pthread_mutex_unlock(&io_mu_);
            if (bridge_ims_is_enabled()) {
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_SEND_DTMF: {
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_ims_dtmf_req)) {
                struct dijun_ril_ims_dtmf_req dtmf {};
                memcpy(&dtmf, payload, sizeof(dtmf));
                if (dtmf.action != 2 && dtmf.dtmf_char[0]) {
                    char cmd[32];
                    snprintf(cmd, sizeof(cmd), "AT+VTS=%c", dtmf.dtmf_char[0]);
                    (void)Transact(cmd, at_resp, sizeof(at_resp), &cme, 1200);
                }
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_GET_CALL_LIST: {
            struct dijun_ril_call_list_msg m {};
            m.base = ok_base;
            if (!bridge_ims_is_enabled()) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            pthread_mutex_lock(&io_mu_);
            if (ims_call_active_[s]) {
                m.count = 1;
                m.items[0] = ims_call_[s];
            }
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_CELL_INFO: {
            struct dijun_ril_cell_info_msg cm {};
            cm.base = ok_base;
            cm.cell_time_ns = monotonic_ns();
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &cm, sizeof(cm));
        }

        case DIJUN_RIL_OP_GET_PHY_CHNL_CFG: {
            struct dijun_ril_phy_chnl_list_msg pm {};
            pm.base = ok_base;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }

        case DIJUN_RIL_OP_SET_NOTIFICATION_FILTER:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SEND_DTMF: {
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_dtmf_req)) {
                struct dijun_ril_dtmf_req dtmf {};
                memcpy(&dtmf, payload, sizeof(dtmf));
                if (dtmf.action != 2 && dtmf.digits[0]) {
                    char cmd[32];
                    snprintf(cmd, sizeof(cmd), "AT+VTS=%c", dtmf.digits[0]);
                    (void)Transact(cmd, at_resp, sizeof(at_resp), &cme, 1200);
                }
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE:
        case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE: {
            struct dijun_ril_fail_cause_resp m {};
            m.base = ok_base;
            m.fail_cause = 16;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_SET_MUTE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_SMSC_ADDR: {
            struct dijun_ril_smsc_msg m {};
            m.base = ok_base;
            m.tosca = 145;
            if (s == 0) {
                (void)ExecGetSmsc(s, &m.tosca, m.address, sizeof(m.address));
            }
            if (!m.address[0]) {
                pthread_mutex_lock(&io_mu_);
                m.tosca = smsc_tosca_[s];
                copy_str(m.address, sizeof(m.address), smsc_addr_[s]);
                pthread_mutex_unlock(&io_mu_);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_SMSC_ADDR: {
            struct dijun_ril_smsc_req sr {};
            if (req_hdr.payload_len >= sizeof(sr)) {
                memcpy(&sr, payload, sizeof(sr));
                sr.address[sizeof(sr.address) - 1] = '\0';
            }
            char clean_addr[64]{};
            size_t ai = 0;
            for (size_t i = 0; sr.address[i] && ai + 1 < sizeof(clean_addr); ++i) {
                unsigned char ch = static_cast<unsigned char>(sr.address[i]);
                if (isdigit(ch) || ch == '+' || ch == '*' || ch == '#') {
                    clean_addr[ai++] = static_cast<char>(ch);
                }
            }
            clean_addr[ai] = '\0';
            int32_t tosca = (sr.tosca > 0) ? sr.tosca : ((clean_addr[0] == '+') ? 145 : 129);
            if (clean_addr[0]) {
                char cmd[128];
                snprintf(cmd, sizeof(cmd), "AT+CSCA=\"%s\",%d", clean_addr, tosca);
                if (Transact(cmd, at_resp, sizeof(at_resp), &cme, 1500) == 0) {
                    pthread_mutex_lock(&io_mu_);
                    smsc_tosca_[s] = tosca;
                    copy_str(smsc_addr_[s], sizeof(smsc_addr_[s]), clean_addr);
                    pthread_mutex_unlock(&io_mu_);
                } else {
                    ok_base.hril_error = kHrilErrGenericFailure;
                }
            } else {
                pthread_mutex_lock(&io_mu_);
                smsc_tosca_[s] = tosca;
                smsc_addr_[s][0] = '\0';
                pthread_mutex_unlock(&io_mu_);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_SET_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cb_config_req)) return -EINVAL;
            struct dijun_ril_set_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            if (!ExecSetCbConfig(s, cbq)) {
                ok_base.hril_error = kHrilErrGenericFailure;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CB_CONFIG: {
            struct dijun_ril_get_cb_config_resp resp {};
            resp.base = ok_base;
            (void)ExecGetCbConfig(s, resp.items, DIJUN_RIL_MAX_CB_RANGES, &resp.count);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_SET_CDMA_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cdma_cb_config_req)) return -EINVAL;
            struct dijun_ril_set_cdma_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            pthread_mutex_lock(&io_mu_);
            cdma_cb_cfg_count_[s] = cbq.count;
            if (cbq.count > 0) memcpy(cdma_cb_cfg_[s], cbq.items, cbq.count * sizeof(cbq.items[0]));
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CDMA_CB_CONFIG: {
            struct dijun_ril_get_cdma_cb_config_resp resp {};
            resp.base = ok_base;
            pthread_mutex_lock(&io_mu_);
            resp.count = cdma_cb_cfg_count_[s];
            if (resp.count > DIJUN_RIL_MAX_CB_RANGES) resp.count = DIJUN_RIL_MAX_CB_RANGES;
            if (resp.count > 0) memcpy(resp.items, cdma_cb_cfg_[s], resp.count * sizeof(resp.items[0]));
            pthread_mutex_unlock(&io_mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_SEND_GSM_SMS:
        case DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE:
        case DIJUN_RIL_OP_SEND_IMS_SMS:
        case DIJUN_RIL_OP_SEND_CDMA_SMS: {
            if (req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS && !bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            struct dijun_ril_sms_req sr {};
            if (req_hdr.payload_len >= sizeof(sr)) {
                memcpy(&sr, payload, sizeof(sr));
            } else if (req_hdr.payload_len >= sizeof(struct dijun_ril_req_base)) {
                memcpy(&sr, payload, req_hdr.payload_len);
            }
            sr.smsc_pdu[sizeof(sr.smsc_pdu) - 1] = '\0';
            sr.pdu[sizeof(sr.pdu) - 1] = '\0';
            struct dijun_ril_sms_resp_msg m {};
            m.base = ok_base;
            if (!sr.pdu[0]) {
                m.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t mr = 0, err = 0;
            bool exp = (req_hdr.opcode == DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE) || (sr.expect_more != 0);
            if (!ExecSendSms(s, sr.smsc_pdu, sr.pdu, exp, &mr, &err)) {
                m.base.hril_error = kHrilErrCmdSendFailure;
                m.err_code = err;
            } else {
                m.msg_ref = mr;
                m.err_code = 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SEND_SMS_ACK:
        case DIJUN_RIL_OP_SEND_CDMA_SMS_ACK: {
            bool ok_flag = true;
            int32_t cause = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_sms_ack_req)) {
                struct dijun_ril_sms_ack_req ack {};
                memcpy(&ack, payload, sizeof(ack));
                ok_flag = (ack.success != 0);
                cause = ack.cause;
            } else {
                ok_flag = (rbase.arg0 != 0);
            }
            pthread_mutex_lock(&io_mu_);
            last_rx_sms_is_cdma_[s] = false;
            pthread_mutex_unlock(&io_mu_);
            (void)ExecSendSmsAck(s, ok_flag, cause);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        default: {
            struct dijun_ril_resp_base eb {s, rbase.ril_serial, rbase.ril_request, kHrilErrInvalidParameter};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        }
    }

private:
    static void *reader_entry(void *arg)
    {
        static_cast<AtChannelEngine *>(arg)->reader_loop();
        return nullptr;
    }

    static bool is_async_only_urc(const char *line)
    {
        return strncmp(line, "RING", 4) == 0 ||
               strncmp(line, "+CLIP:", 6) == 0 ||
               strncmp(line, "+CMTI:", 6) == 0 ||
               strncmp(line, "+CMT:", 5) == 0 ||
               strncmp(line, "+CDS:", 5) == 0 ||
               strncmp(line, "+CBM:", 5) == 0 ||
               strncmp(line, "+ESIMS:", 7) == 0 ||
               strncmp(line, "+CGEV:", 6) == 0 ||
               strncmp(line, "+CIREGU:", 8) == 0 ||
               strncmp(line, "+EIREG:", 7) == 0;
    }

    static bool extract_value_line(const char *resp, const char *prefix, char *out, size_t cap)
    {
        out[0] = '\0';
        if (!resp || !resp[0]) return false;
        const char *p = resp;
        size_t plen = prefix ? strlen(prefix) : 0;
        while (*p) {
            while (*p == '\r' || *p == '\n' || *p == ' ') ++p;
            if (!*p) break;
            const char *eol = strpbrk(p, "\r\n");
            size_t len = eol ? static_cast<size_t>(eol - p) : strlen(p);
            if (len > 0 && strncmp(p, "OK", 2) != 0 && strncmp(p, "AT", 2) != 0 &&
                strncmp(p, "ERROR", 5) != 0 && strncmp(p, "+CME ERROR", 10) != 0) {
                const char *val = p;
                if (prefix && strncmp(p, prefix, plen) == 0) {
                    val = p + plen;
                    while (*val == ' ' || *val == ':') ++val;
                }
                size_t vlen = eol ? static_cast<size_t>(eol - val) : strlen(val);
                if (vlen >= cap) vlen = cap - 1;
                memcpy(out, val, vlen);
                out[vlen] = '\0';
                strip_quotes(out);
                return out[0] != '\0';
            }
            if (!eol) break;
            p = eol + 1;
        }
        return false;
    }

    void sync_initial_state()
    {
        char resp[512]{};
        int cme = -1;
        int probe_rc = Transact("ATE0", resp, sizeof(resp), &cme, 400);
        if (probe_rc == -ETIMEDOUT) {
            char dp[64]{};
            pthread_mutex_lock(&io_mu_);
            consecutive_timeouts_ = 2;
            unresponsive_until_ms_ = monotonic_ms() + 60000LL;
            tripped_logged_ = true;
            copy_str(dp, sizeof(dp), dev_path_);
            pthread_mutex_unlock(&io_mu_);
            RIL_LOGW("[AT-CB] dev=%s ATE0 400ms timeout -> skipping initial AT sync & tripping 60s circuit breaker",
                     dp);
            return;
        }
        int csms_rc = Transact("AT+CSMS=1", resp, sizeof(resp), &cme, 800);
        int cmgf_rc = Transact("AT+CMGF=0", resp, sizeof(resp), &cme, 800);
        int cscs_rc = Transact("AT+CSCS=\"HEX\"", resp, sizeof(resp), &cme, 800);
        int cnmi_rc = Transact("AT+CNMI=2,2,2,1,0", resp, sizeof(resp), &cme, 800);
        if (cmgf_rc == 0) {
            pthread_mutex_lock(&io_mu_);
            sms_pdu_init_done_ = true;
            pthread_mutex_unlock(&io_mu_);
        }
        RIL_LOGI("[SMS-AT] init csms=%d cmgf=%d cscs=%d cnmi=%d", csms_rc, cmgf_rc, cscs_rc, cnmi_rc);
        if (Transact("AT+CGMR", resp, sizeof(resp), &cme, 1000) == 0 ||
            Transact("ATI", resp, sizeof(resp), &cme, 1000) == 0) {
            char line[96]{};
            if (extract_value_line(resp, "+CGMR:", line, sizeof(line))) {
                pthread_mutex_lock(&io_mu_);
                copy_str(baseband_, sizeof(baseband_), line);
                pthread_mutex_unlock(&io_mu_);
            }
        }
        if (Transact("AT+CGSN", resp, sizeof(resp), &cme, 1000) == 0) {
            char line[32]{};
            if (extract_value_line(resp, "+CGSN:", line, sizeof(line))) {
                pthread_mutex_lock(&io_mu_);
                copy_str(imei_, sizeof(imei_), line);
                pthread_mutex_unlock(&io_mu_);
            }
        }
        if (Transact("AT+CFUN?", resp, sizeof(resp), &cme, 1000) == 0) {
            const char *p = strstr(resp, "+CFUN:");
            if (p) {
                int fun = atoi(p + 6);
                pthread_mutex_lock(&io_mu_);
                radio_state_[0] = (fun == 1) ? 1 : 0;
                pthread_mutex_unlock(&io_mu_);
            }
        }
        int cpin_rc = Transact("AT+CPIN?", resp, sizeof(resp), &cme, 1000);
        bool ready = (cpin_rc == 0 && strstr(resp, "READY") != nullptr);
        pthread_mutex_lock(&io_mu_);
        if (ready) {
            sim_state_[0] = kSimReady;
        } else if (cme == 10 || cme == 13 || strstr(resp, "NOT INSERTED")) {
            sim_state_[0] = kSimNotInserted;
        }
        pthread_mutex_unlock(&io_mu_);
        if (ready && bridge_ims_is_enabled()) {
            bool skip_ims_at = false;
            pthread_mutex_lock(&io_mu_);
            skip_ims_at = skip_ims_at_init_;
            pthread_mutex_unlock(&io_mu_);
            if (skip_ims_at) {
                RIL_LOGI("[IMS-AT] sync_initial_state skipped (IXmExtImsRadio active)");
            } else {
                int32_t at_reg = 0, at_ext = 0;
                bool nas_force = (bridge_nas_sms_mode() == NasSmsMode::kForce);
                bool cfg_ok = ExecModemImsAndNasCfg(0, nas_force, false);
                (void)ExecImsAtQueryReg(0, &at_reg, &at_ext);
                RIL_LOGI("[IMS-AT] sync_initial_state cfg_ok=%d nas_force=%d cireg_reg=%d",
                         cfg_ok ? 1 : 0, nas_force ? 1 : 0, at_reg);
            }
        }
    }

    void parse_cesq_line(int s, const char *resp)
    {
        const char *p = strstr(resp, "+CESQ:");
        if (!p) return;
        p += 6;
        int vals[9] = {99, 99, 255, 255, 255, 255, 255, 255, 255};
        int idx = 0;
        while (*p && idx < 9) {
            while (*p == ' ' || *p == ',') ++p;
            if (!*p || (!isdigit(static_cast<unsigned char>(*p)) && *p != '-')) break;
            vals[idx++] = static_cast<int>(strtol(p, const_cast<char **>(&p), 10));
        }
        pthread_mutex_lock(&io_mu_);
        lte_rsrp_[s] = 0;
        lte_rsrq_[s] = 0;
        nr_rsrp_[s] = 0;
        nr_rsrq_[s] = 0;
        nr_sinr_[s] = 0;
        if (vals[5] >= 0 && vals[5] <= 97) {
            lte_rsrp_[s] = -140 + vals[5];
            if (vals[4] >= 0 && vals[4] <= 34) lte_rsrq_[s] = -20 + (vals[4] / 2);
        }
        if (idx >= 7 && vals[6] >= 0 && vals[6] <= 126) {
            nr_rsrp_[s] = -156 + vals[6];
            if (idx >= 8 && vals[7] >= 0 && vals[7] <= 127) {
                nr_rsrq_[s] = -43 + (vals[7] / 2);
            }
            if (idx >= 9 && vals[8] >= 0 && vals[8] <= 127) {
                nr_sinr_[s] = -23 + (vals[8] / 2);
            }
        }
        pthread_mutex_unlock(&io_mu_);
    }

    void parse_csq_line(int s, const char *resp)
    {
        const char *p = strstr(resp, "+CSQ:");
        if (!p) return;
        int rssi = atoi(p + 5);
        pthread_mutex_lock(&io_mu_);
        lte_rsrp_[s] = 0;
        lte_rsrq_[s] = 0;
        nr_rsrp_[s] = 0;
        nr_rsrq_[s] = 0;
        nr_sinr_[s] = 0;
        if (rssi >= 0 && rssi <= 31) {
            int32_t dbm = -113 + 2 * rssi;
            if (reg_tech_[s] == kTechNr) {
                nr_rsrp_[s] = dbm;
            } else {
                lte_rsrp_[s] = dbm;
            }
        }
        pthread_mutex_unlock(&io_mu_);
    }

    static int map_3gpp_act(int act)
    {
        switch (act) {
        case 0: case 1: case 3: return kTechGsm;
        case 2: case 4: case 5: case 6: case 8: return kTechWcdma;
        case 7: return kTechLte;
        case 10: case 11: case 12: case 13: return kTechNr;
        default: return kTechUnknown;
        }
    }

    void parse_reg_line(int s, const char *resp)
    {
        bool is_5g = false;
        bool is_lte = false;
        const char *p = strstr(resp, "+C5GREG:");
        if (p) { p += 8; is_5g = true; }
        else if ((p = strstr(resp, "+CEREG:")) != nullptr) { p += 7; is_lte = true; }
        else if ((p = strstr(resp, "+CREG:")) != nullptr) { p += 6; }
        else return;

        while (*p == ' ') ++p;
        int nums[6]{};
        int cnt = 0;
        char copy[128];
        copy_str(copy, sizeof(copy), p);
        char *eol = strpbrk(copy, "\r\n");
        if (eol) *eol = '\0';

        char *savep = nullptr;
        char *tok = strtok_r(copy, ",", &savep);
        int field = 0;
        int stat = 0;
        int lac = 0;
        int64_t cid = 0;
        int act = -1;
        while (tok && field < 6) {
            strip_quotes(tok);
            if (field == 0) nums[0] = atoi(tok);
            else if (field == 1) stat = atoi(tok);
            else if (field == 2) lac = static_cast<int>(strtol(tok, nullptr, 16));
            else if (field == 3) cid = static_cast<int64_t>(strtoll(tok, nullptr, 16));
            else if (field == 4) act = atoi(tok);
            ++cnt;
            ++field;
            tok = strtok_r(nullptr, ",", &savep);
        }
        /* Handle unsolicited `<stat>` with 1 field vs query `<n>,<stat>` with >=2 fields */
        if (cnt == 1) stat = nums[0];

        pthread_mutex_lock(&io_mu_);
        reg_stat_[s] = stat;
        if (cnt >= 3) lac_[s] = lac;
        if (cnt >= 4) cell_id_[s] = cid;
        if (act >= 0) reg_tech_[s] = map_3gpp_act(act);
        else if (stat == 1 || stat == 5) reg_tech_[s] = is_5g ? kTechNr : (is_lte ? kTechLte : kTechGsm);
        else reg_tech_[s] = kTechUnknown;
        pthread_mutex_unlock(&io_mu_);
    }

    void parse_cops_line(int s, const char *resp)
    {
        const char *p = strstr(resp, "+COPS:");
        if (!p) return;
        const char *q1 = strchr(p, '"');
        if (!q1) return;
        const char *q2 = strchr(q1 + 1, '"');
        if (!q2 || q2 <= q1 + 1) return;
        char op[64]{};
        size_t n = static_cast<size_t>(q2 - (q1 + 1));
        if (n >= sizeof(op)) n = sizeof(op) - 1;
        memcpy(op, q1 + 1, n);
        op[n] = '\0';

        pthread_mutex_lock(&io_mu_);
        bool is_digits = true;
        for (size_t i = 0; op[i]; ++i) {
            if (!isdigit(static_cast<unsigned char>(op[i]))) { is_digits = false; break; }
        }
        if (is_digits) {
            copy_str(op_num_[s], sizeof(op_num_[s]), op);
        } else {
            copy_str(op_long_[s], sizeof(op_long_[s]), op);
            copy_str(op_short_[s], sizeof(op_short_[s]), op);
        }
        pthread_mutex_unlock(&io_mu_);
    }

    void handle_urc_line(const char *line)
    {
        if (strncmp(line, "+CPIN:", 6) == 0) {
            struct dijun_ril_sim_status_msg ev {};
            ev.base.slot_id = 0;
            ev.index = 0;
            pthread_mutex_lock(&io_mu_);
            if (strstr(line, "READY")) sim_state_[0] = kSimReady;
            else if (strstr(line, "PIN")) sim_state_[0] = kSimPin;
            else if (strstr(line, "NOT INSERTED")) sim_state_[0] = kSimNotInserted;
            ev.sim_state = sim_state_[0];
            ev.sim_type = (ev.sim_state == kSimReady) ? 2 : 0;
            copy_str(ev.iccid, sizeof(ev.iccid), iccid_[0]);
            pthread_mutex_unlock(&io_mu_);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &ev, sizeof(ev));
        } else if (strncmp(line, "+ESIMS:", 7) == 0) {
            int val = atoi(line + 7);
            struct dijun_ril_sim_status_msg ev {};
            ev.base.slot_id = 0;
            ev.index = 0;
            pthread_mutex_lock(&io_mu_);
            sim_state_[0] = (val == 1) ? kSimReady : kSimNotInserted;
            if (val != 1) {
                iccid_[0][0] = '\0';
                imsi_[0][0] = '\0';
                reg_stat_[0] = 0;
            }
            ev.sim_state = sim_state_[0];
            ev.sim_type = (ev.sim_state == kSimReady) ? 2 : 0;
            pthread_mutex_unlock(&io_mu_);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &ev, sizeof(ev));
        } else if (strncmp(line, "+C5GREG:", 8) == 0 ||
                   strncmp(line, "+CEREG:", 7) == 0 ||
                   strncmp(line, "+CREG:", 6) == 0) {
            parse_reg_line(0, line);
            struct dijun_ril_reg_status_msg ev {};
            ev.base.slot_id = 0;
            pthread_mutex_lock(&io_mu_);
            ev.reg_status = reg_stat_[0];
            ev.lac_code = lac_[0];
            ev.cell_id = cell_id_[0];
            ev.radio_technology = reg_tech_[0];
            ev.is_nr_available = (reg_tech_[0] == kTechNr) ? 1 : 0;
            pthread_mutex_unlock(&io_mu_);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &ev, sizeof(ev));
        } else if (strncmp(line, "+CESQ:", 6) == 0 || strncmp(line, "+CSQ:", 5) == 0) {
            if (line[2] == 'E') parse_cesq_line(0, line);
            else parse_csq_line(0, line);
            struct dijun_ril_signal_msg ev {};
            ev.base.slot_id = 0;
            pthread_mutex_lock(&io_mu_);
            if (lte_rsrp_[0] != 0) {
                ev.lte_rsrp = lte_rsrp_[0];
                ev.lte_rsrq = lte_rsrq_[0];
            }
            if (nr_rsrp_[0] != 0) {
                ev.nr_rsrp = nr_rsrp_[0];
                ev.nr_rsrq = nr_rsrq_[0];
                ev.nr_sinr = nr_sinr_[0];
            }
            pthread_mutex_unlock(&io_mu_);
            enforce_max_two_rats(&ev);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIGNAL_CHANGED, &ev, sizeof(ev));
        } else if (strncmp(line, "RING", 4) == 0 || strncmp(line, "+CLIP:", 6) == 0 || strncmp(line, "+ECPI:", 6) == 0) {
            bool is_mt_ring = (strncmp(line, "RING", 4) == 0);
            pthread_mutex_lock(&io_mu_);
            call_active_[0] = true;
            call_[0].index = 1;
            call_[0].dir = 1;
            call_[0].state = 4; /* INCOMING */
            call_[0].voice_domain = vonr_enabled_[0] ? 1 : 0;
            if (bridge_ims_is_enabled()) {
                ims_call_active_[0] = true;
                ims_call_[0].index = 1;
                ims_call_[0].dir = 1;
                ims_call_[0].state = 4;
                ims_call_[0].voice_domain = 1;
                copy_str(ims_call_[0].alpha, sizeof(ims_call_[0].alpha), "VoLTE MT");
            }
            pthread_mutex_unlock(&io_mu_);
            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = 0;
            ev.value0 = 1;
            ev.value1 = 1;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            hub_->NotifyAudioCallMode(0, true);
            if (bridge_ims_is_enabled()) {
                if (is_mt_ring) {
                    struct dijun_ril_resp_base eb {0, 0, 0, kHrilErrSuccess};
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RING, &eb, sizeof(eb));
                }
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = 0;
                pthread_mutex_lock(&io_mu_);
                cl.count = ims_call_active_[0] ? 1 : 0;
                if (cl.count) cl.items[0] = ims_call_[0];
                pthread_mutex_unlock(&io_mu_);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
        } else if (strncmp(line, "NO CARRIER", 10) == 0) {
            pthread_mutex_lock(&io_mu_);
            call_active_[0] = false;
            memset(&call_[0], 0, sizeof(call_[0]));
            ims_call_active_[0] = false;
            memset(&ims_call_[0], 0, sizeof(ims_call_[0]));
            pthread_mutex_unlock(&io_mu_);
            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = 0;
            ev.value0 = 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            if (bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            hub_->NotifyAudioCallMode(0, false);
        } else if (strncmp(line, "+CIREGU:", 8) == 0 || strncmp(line, "+EIREG:", 7) == 0) {
            if (bridge_ims_is_enabled()) {
                int32_t reg = 0;
                int32_t ext = 0;
                (void)parse_cireg_line(line, &reg, &ext);
                pthread_mutex_lock(&io_mu_);
                ims_registered_[0] = (reg != 0);
                int32_t tech = (reg != 0) ? ((reg_tech_[0] == kTechNr) ? 2 : 1) : 0;
                pthread_mutex_unlock(&io_mu_);
                RIL_LOGI("[IMS-AT] URC slot=0 %s -> reg=%d ext=%d tech=%d",
                         line, reg, ext, tech);
                struct dijun_ril_ims_reg_msg rm {};
                rm.base.slot_id = 0;
                rm.is_registered = reg ? 1 : 0;
                rm.reg_tech = tech;
                rm.srv_status = reg ? 1 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
        } else if (strncmp(line, "+CMT:", 5) == 0) {
            pending_urc_pdu_kind_ = 1;
        } else if (strncmp(line, "+CDS:", 5) == 0) {
            pending_urc_pdu_kind_ = 2;
        } else if (strncmp(line, "+CBM:", 5) == 0) {
            pending_urc_pdu_kind_ = 3;
        } else if (strncmp(line, "+CMTI:", 6) == 0) {
            const char *comma = strchr(line, ',');
            int rec_idx = comma ? atoi(comma + 1) : 1;
            pthread_mutex_lock(&io_mu_);
            int nxt = (cmti_tail_ + 1) % 16;
            if (nxt != cmti_head_) {
                cmti_queue_[cmti_tail_] = rec_idx;
                cmti_tail_ = nxt;
            }
            pthread_mutex_unlock(&io_mu_);
            struct dijun_ril_unsol_sms_msg ev {};
            ev.base.slot_id = 0;
            ev.base.hril_error = kHrilErrSuccess;
            ev.sms_type = 3;
            ev.sim_index = rec_idx;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS_ON_SIM, &ev, sizeof(ev));
        } else if (pending_urc_pdu_kind_ != 0) {
            int kind = pending_urc_pdu_kind_;
            pending_urc_pdu_kind_ = 0;
            char pdu_hex[560]{};
            normalize_hex_upper(line, pdu_hex, sizeof(pdu_hex));
            if (kind == 3) {
                uint8_t raw[DIJUN_RIL_MAX_CB_PDU_BYTES]{};
                size_t raw_len = hex_decode_bytes(pdu_hex, raw, sizeof(raw));
                struct dijun_ril_unsol_cb_msg cb_ev {};
                if (parse_gsm_cb_pdu(raw, raw_len, 0, &cb_ev)) {
                    if (!g_cb_dedup.ShouldDropDup(0, cb_ev.sn, cb_ev.mid, cb_ev.page, cb_ev.pages,
                                                  cb_ev.pdu_len, cb_ev.pdu, monotonic_ms())) {
                        RIL_LOGI("[CBS-AT] +CBM sn=%d mid=%d page=%d/%d bytes=%u",
                                 cb_ev.sn, cb_ev.mid, cb_ev.page, cb_ev.pages, cb_ev.pdu_len);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_CB_REPORT, &cb_ev, sizeof(cb_ev));
                    }
                }
            } else if (strlen(pdu_hex) >= 4) {
                struct dijun_ril_unsol_sms_msg ev {};
                ev.base.slot_id = 0;
                ev.base.hril_error = kHrilErrSuccess;
                ev.sms_type = (kind == 2) ? 2 : 0;
                copy_str(ev.text, sizeof(ev.text), pdu_hex);
                if (kind == 1) {
                    if (g_sms_dedup.ShouldDropDup(ev.text, true, monotonic_ms())) {
                        RIL_LOGI("[SMS-DEDUP] slot=0 dropped duplicate AT +CMT");
                    } else {
                        pthread_mutex_lock(&io_mu_);
                        last_rx_sms_is_cdma_[0] = false;
                        pthread_mutex_unlock(&io_mu_);
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS, &ev, sizeof(ev));
                    }
                } else {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_SMS_STATUS_REPORT, &ev, sizeof(ev));
                }
            }
        }
    }

    void process_line(const char *raw_line)
    {
        char line[560];
        copy_str(line, sizeof(line), raw_line);
        trim_inplace(line);
        if (!line[0]) return;

        bool forward_urc = false;
        pthread_mutex_lock(&io_mu_);
        consecutive_timeouts_ = 0;
        unresponsive_until_ms_ = 0;
        tripped_logged_ = false;
        if (pending_urc_pdu_kind_ != 0) {
            forward_urc = true;
        } else if (cmd_active_ && !is_async_only_urc(line)) {
            if (strcmp(line, "OK") == 0) {
                cmd_rc_ = 0;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
            } else if (strcmp(line, "ERROR") == 0 || strcmp(line, "NO CARRIER") == 0) {
                cmd_rc_ = 1;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
            } else if (strncmp(line, "+CME ERROR:", 11) == 0) {
                int32_t cme_val = -1;
                const char *cme_end = nullptr;
                if (parse_strict_nonneg_i32(line + 11, &cme_end, &cme_val) && (*cme_end == '\0')) {
                    cmd_cme_ = cme_val;
                } else {
                    cmd_cme_ = -1;
                }
                cmd_rc_ = 2;
                size_t cur = strlen(cmd_resp_);
                if (cur + strlen(line) + 2 < sizeof(cmd_resp_)) {
                    snprintf(cmd_resp_ + cur, sizeof(cmd_resp_) - cur, "%s\n", line);
                }
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
            } else if (strncmp(line, "+CMS ERROR:", 11) == 0) {
                cmd_cme_ = atoi(line + 11);
                cmd_rc_ = 3;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
            } else {
                size_t cur = strlen(cmd_resp_);
                if (cur + strlen(line) + 2 < sizeof(cmd_resp_)) {
                    snprintf(cmd_resp_ + cur, sizeof(cmd_resp_) - cur, "%s\n", line);
                }
            }
        } else {
            forward_urc = true;
        }
        pthread_mutex_unlock(&io_mu_);

        if (forward_urc) {
            handle_urc_line(line);
        }
    }

    static int32_t map_at_err_to_hril(int rc, int cme)
    {
        if (rc == 0) return kHrilErrSuccess;
        if (rc == 2 && cme == 4) return kRilErrModeNotSupported; /* CME 4 -> err 13 */
        if (rc == -ENODEV) return kHrilErrRadioNotAvailable;
        if (rc < 0) return kHrilErrCmdSendFailure;
        return kHrilErrGenericFailure;
    }

    bool has_active_voice_call_any_slot_locked() const
    {
        for (int sl = 0; sl < 2; ++sl) {
            if (call_active_[sl] || ims_call_active_[sl]) {
                return true;
            }
        }
        return false;
    }

    bool check_dev_fresh_locked(int *out_wfd)
    {
        if (out_wfd) *out_wfd = -1;
        if (at_fd_ < 0 || !alive_) return false;
        if (!dev_path_[0]) return true;
        struct stat pst {};
        struct stat fst {};
        if (fstat(at_fd_, &fst) != 0 || stat(dev_path_, &pst) != 0 ||
            pst.st_ino != dev_ino_ || pst.st_rdev != dev_rdev_ || fst.st_ino != dev_ino_) {
            alive_ = false;
            stop_reader_ = true;
            cmd_rc_ = -ENODEV;
            cmd_done_ = true;
            pthread_cond_broadcast(&cmd_cv_);
            if (out_wfd) *out_wfd = wake_fds_[1];
            return false;
        }
        return true;
    }

    void reader_loop()
    {
        char line_buf[640]{};
        size_t line_len = 0;

        for (;;) {
            pthread_mutex_lock(&io_mu_);
            bool stop = stop_reader_;
            int fd = at_fd_;
            int wfd = wake_fds_[0];
            bool dev_ok = check_dev_fresh_locked(nullptr);
            pthread_mutex_unlock(&io_mu_);
            if (stop || fd < 0 || !dev_ok) break;

            struct pollfd pfds[2] = {
                {fd, POLLIN, 0},
                {wfd, POLLIN, 0},
            };
            int prc = poll(pfds, 2, 200);
            if (prc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pfds[1].revents & POLLIN) {
                uint8_t drain[16];
                (void)read(wfd, drain, sizeof(drain));
                continue;
            }
            if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                pthread_mutex_lock(&io_mu_);
                alive_ = false;
                cmd_rc_ = -ENODEV;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
                pthread_mutex_unlock(&io_mu_);
                break;
            }
            if (!(pfds[0].revents & POLLIN)) continue;

            char tmp[256];
            ssize_t r = read(fd, tmp, sizeof(tmp));
            if (r == 0) {
                pthread_mutex_lock(&io_mu_);
                alive_ = false;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
                pthread_mutex_unlock(&io_mu_);
                break;
            }
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                pthread_mutex_lock(&io_mu_);
                alive_ = false;
                cmd_rc_ = -ENODEV;
                cmd_done_ = true;
                pthread_cond_broadcast(&cmd_cv_);
                pthread_mutex_unlock(&io_mu_);
                break;
            }
            for (ssize_t i = 0; i < r; ++i) {
                char c = tmp[i];
                if (c == '\r' || c == '\n') {
                    if (line_len > 0) {
                        line_buf[line_len] = '\0';
                        process_line(line_buf);
                        line_len = 0;
                    }
                } else {
                    if (line_len + 1 < sizeof(line_buf)) {
                        line_buf[line_len++] = c;
                        line_buf[line_len] = '\0';
                    }
                    pthread_mutex_lock(&io_mu_);
                    bool wp = cmd_wait_prompt_;
                    pthread_mutex_unlock(&io_mu_);
                    if (wp && (strcmp(line_buf, ">") == 0 || strcmp(line_buf, "> ") == 0)) {
                        pthread_mutex_lock(&io_mu_);
                        cmd_got_prompt_ = true;
                        pthread_cond_broadcast(&cmd_cv_);
                        pthread_mutex_unlock(&io_mu_);
                        line_len = 0;
                    }
                }
            }
        }
    }

    BridgeHub *hub_;
    pthread_mutex_t txn_mu_;
    pthread_mutex_t ims_at_seq_mu_;
    pthread_mutex_t io_mu_;
    pthread_cond_t cmd_cv_;
    pthread_t reader_th_{};
    bool reader_started_ = false;
    bool stop_reader_ = false;
    bool skip_ims_at_init_ = false;
    bool alive_ = false;
    int at_fd_ = -1;
    ino_t dev_ino_ = 0;
    dev_t dev_rdev_ = 0;
    int wake_fds_[2];
    char dev_path_[64]{};

    bool cmd_active_ = false;
    bool cmd_done_ = false;
    int32_t at_primary_dds_slot_ = 0;
    int32_t at_active_dds_slot_ = 0;
    int32_t at_dds_switch_seq_ = 0;
    int32_t at_old_pdp_teardown_count_ = 0;
    int32_t at_netdev_refresh_count_ = 0;
    int32_t at_fast_recamp_pulse_count_ = 0;
    int32_t at_last_recamp_ms_ = 0;
    int32_t at_deadzone_backoff_sec_ = 0;
    bool cmd_wait_prompt_ = false;
    bool cmd_got_prompt_ = false;
    int consecutive_timeouts_ = 0;
    int64_t unresponsive_until_ms_ = 0;
    bool tripped_logged_ = false;
    int pending_urc_pdu_kind_ = 0;
    bool sms_pdu_init_done_ = false;
    int esuo_active_slot_ = 0; /* Protected by txn_mu_: 0=SIM1(ESUO=4), 1=SIM2(ESUO=5) */
    int cmti_queue_[16]{};
    int cmti_head_ = 0;
    int cmti_tail_ = 0;
    bool last_rx_sms_is_cdma_[2] = {false, false};
    int cmd_rc_ = 0;
    int cmd_cme_ = -1;
    char cmd_resp_[1024]{};

    char baseband_[96] = "MOLY.NR17.R2.MP8.T800.OS4.0.5.0";
    char imei_[32]{};
    int32_t radio_state_[2]{};
    bool cfun1_auto_pushed_[2] = {false, false};
    int32_t sim_state_[2]{};
    int32_t pref_net_[2]{};
    int32_t reg_stat_[2]{};
    int32_t reg_tech_[2]{};
    int32_t lac_[2]{};
    int64_t cell_id_[2]{};
    int32_t nr_rsrp_[2]{};
    int32_t nr_rsrq_[2]{};
    int32_t nr_sinr_[2]{};
    int32_t lte_rsrp_[2]{};
    int32_t lte_rsrq_[2]{};
    char iccid_[2][32]{};
    char imsi_[2][32]{};
    char op_long_[2][64]{};
    char op_short_[2][32]{};
    char op_num_[2][16]{};
    struct AtPdpMeta {
        bool used = false;
        int32_t cid = -1;
        bool is_ims_or_emergency = false;
        char apn[64]{};
    };

    bool at_pdp_is_ims_locked(int s, int32_t cid) const
    {
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == cid) {
                return pdp_meta_[s][i].is_ims_or_emergency;
            }
        }
        return false;
    }

    void at_pdp_remove_meta_locked(int s, int32_t cid)
    {
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == cid) {
                pdp_meta_[s][i] = AtPdpMeta{};
            }
        }
    }

    void at_pdp_upsert_locked(int s, const struct dijun_ril_pdp_item_wire &item,
                              const char *apn, int32_t apn_bmp, bool is_ims)
    {
        (void)apn_bmp;
        auto &lst = pdp_list_[s];
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t pos = cnt;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (lst.items[i].cid == item.cid) { pos = i; break; }
        }
        if (pos >= DIJUN_RIL_MAX_PDP_ITEMS) pos = DIJUN_RIL_MAX_PDP_ITEMS - 1u;
        lst.items[pos] = item;
        if (pos == cnt && cnt < DIJUN_RIL_MAX_PDP_ITEMS) cnt++;
        lst.count = cnt;
        size_t mpos = DIJUN_RIL_MAX_PDP_ITEMS;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (pdp_meta_[s][i].used && pdp_meta_[s][i].cid == item.cid) { mpos = i; break; }
            if (!pdp_meta_[s][i].used && mpos == DIJUN_RIL_MAX_PDP_ITEMS) mpos = i;
        }
        if (mpos == DIJUN_RIL_MAX_PDP_ITEMS) mpos = DIJUN_RIL_MAX_PDP_ITEMS - 1u;
        pdp_meta_[s][mpos].used = true;
        pdp_meta_[s][mpos].cid = item.cid;
        pdp_meta_[s][mpos].is_ims_or_emergency = is_ims;
        copy_str(pdp_meta_[s][mpos].apn, sizeof(pdp_meta_[s][mpos].apn), apn ? apn : "");
    }

    void at_pdp_remove_locked(int s, int32_t cid)
    {
        auto &lst = pdp_list_[s];
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t out_n = 0;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (lst.items[i].cid == cid) continue;
            if (out_n != i) lst.items[out_n] = lst.items[i];
            out_n++;
        }
        for (uint32_t j = out_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
            memset(&lst.items[j], 0, sizeof(lst.items[j]));
        }
        lst.count = out_n;
        at_pdp_remove_meta_locked(s, cid);
    }

    struct dijun_ril_pdp_list_msg pdp_list_[2]{};
    AtPdpMeta pdp_meta_[2][DIJUN_RIL_MAX_PDP_ITEMS]{};
    bool call_active_[2]{};
    struct dijun_ril_call_item_wire call_[2]{};
    int32_t muted_[2]{};
    int32_t vonr_enabled_[2] = {1, 1};
    int32_t nr_option_mode_[2] = {3, 3};
    bool ims_switch_[2] = {true, true};
    bool ims_registered_[2]{};
    int32_t ims_sms_cfg_[2] = {1, 1};
    int32_t ims_vrbt_switch_[2] = {0, 0};
    int32_t ims_vt_cap_[2][2]{};
    bool ims_call_active_[2]{};
    struct dijun_ril_call_item_wire ims_call_[2]{};
    int32_t net_sel_mode_[2]{};
    int32_t smsc_tosca_[2] = {145, 145};
    char smsc_addr_[2][64]{};
    struct dijun_ril_cb_config_item_wire cb_cfg_[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t cb_cfg_count_[2] = {0, 0};
    struct dijun_ril_cdma_cb_item_wire cdma_cb_cfg_[2][DIJUN_RIL_MAX_CB_RANGES]{};
    uint32_t cdma_cb_cfg_count_[2] = {0, 0};
};

/* ============================================================================
 * Deterministic Mock & Absent-SIM State Machine (`--mock` / `--mock-absent`)
 * ============================================================================ */

class MockSimEngine {
public:
    explicit MockSimEngine(BridgeHub *hub, bool start_absent) : hub_(hub)
    {
        pthread_mutex_init(&mu_, nullptr);
        pthread_mutex_init(&dds_mtx_, nullptr);
        copy_str(slots_[0].imei, sizeof(slots_[0].imei), "001010000000018");
        copy_str(slots_[0].imeisv, sizeof(slots_[0].imeisv), "0010100000000101");
        copy_str(slots_[1].imei, sizeof(slots_[1].imei), "001010000000026");
        copy_str(slots_[1].imeisv, sizeof(slots_[1].imeisv), "0010100000000201");

        if (start_absent) {
            for (int s = 0; s < 2; ++s) {
                slots_[s].sim_state = kSimNotInserted;
                slots_[s].sim_type = 0;
                slots_[s].reg_status = 0;
                slots_[s].radio_tech = kTechUnknown;
                slots_[s].nr_rsrp = 0;
                slots_[s].nr_rsrq = 0;
                slots_[s].nr_sinr = 0;
                slots_[s].lte_rsrp = 0;
                slots_[s].ims_registered = false;
                slots_[s].ims_reg_tech = 0;
            }
        } else {
            init_ready_slot(0, "001010000000001", "8900101000000000001",
                            "CHN-CT 5G", "CT", "46011", -82, -8, 26);
            init_ready_slot(1, "001010000000002", "8900101000000000002",
                            "Test-Carrier 5G", "TC", "00102", -89, -11, 19);
            init_mock_euicc_slot(0, 0x01u, "8986012600000000001", "DijunSlot0-5G", "ChinaTelecom");
            init_mock_euicc_slot(1, 0x02u, "8986012600000000002", "DijunSlot1-5G", "ChinaMobile");
        }
    }

    ~MockSimEngine()
    {
        pthread_mutex_destroy(&dds_mtx_);
        pthread_mutex_destroy(&mu_);
    }

    void OnClientDisconnect(int client_fd)
    {
        if (client_fd < 0) return;
        pthread_mutex_lock(&mu_);
        for (int s = 0; s < 2; ++s) {
            for (int c = 0; c < 4; ++c) {
                if (slots_[s].euicc_ch_open[c] && slots_[s].euicc_ch_owner[c] == client_fd) {
                    slots_[s].euicc_ch_open[c] = false;
                    slots_[s].euicc_ch_owner[c] = -1;
                    slots_[s].euicc_reclaimed++;
                }
            }
        }
        pthread_mutex_unlock(&mu_);
    }

    int32_t GetRadioState(int s) const { return slots_[clamp_slot(s)].radio_state; }
    int32_t GetSimState(int s) const { return slots_[clamp_slot(s)].sim_state; }
    const char *GetBaseband() const { return baseband_; }
    const char *GetImei(int s) const { return slots_[clamp_slot(s)].imei; }

    void ReplayCachedIms(int client_fd)
    {
        if (!bridge_ims_is_enabled() || client_fd < 0) return;
        for (int s = 0; s < 2; ++s) {
            if (slots_[s].sim_state == kSimReady && slots_[s].ims_registered) {
                struct dijun_ril_ims_reg_msg rm {};
                rm.base.slot_id = s;
                rm.base.hril_error = kHrilErrSuccess;
                rm.is_registered = 1;
                rm.reg_tech = (slots_[s].radio_tech == kTechNr) ? 2 : 1;
                rm.srv_status = 1;
                (void)hub_->SendEvent(client_fd, DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
        }
    }

    int Dispatch(int client_fd, const struct dijun_sc_hdr40 &req_hdr, const uint8_t *payload)
    {
        if (req_hdr.payload_len < sizeof(struct dijun_ril_req_base)) {
            return -EINVAL;
        }
        struct dijun_ril_req_base req_base {};
        memcpy(&req_base, payload, sizeof(req_base));
        int s = req_base.slot_id;
        if (!is_valid_slot(s)) {
            struct dijun_ril_resp_base eb {s, req_base.ril_serial, req_base.ril_request, kHrilErrInvalidParameter};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }

        SlotState &st = slots_[s];
        struct dijun_ril_resp_base ok_base {s, req_base.ril_serial, req_base.ril_request, kHrilErrSuccess};

        switch (req_hdr.opcode) {
        case DIJUN_RIL_OP_HELLO: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = 1;
            m.value1 = 3;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_RADIO_STATE:
        case DIJUN_RIL_OP_SHUTDOWN: {
            int32_t fun = (req_hdr.opcode == DIJUN_RIL_OP_SHUTDOWN) ? 0 : (req_base.arg0 ? 1 : 0);
            if (req_hdr.opcode == DIJUN_RIL_OP_SET_RADIO_STATE &&
                req_hdr.payload_len >= sizeof(struct dijun_ril_set_radio_req)) {
                struct dijun_ril_set_radio_req sr {};
                memcpy(&sr, payload, sizeof(sr));
                fun = sr.fun ? 1 : 0;
            }
            st.radio_state = fun;
            if (fun == 0) {
                st.reg_status = 0;
                mock_clear_all_pdps(s);
                st.ims_registered = false;
                st.ims_call_active = false;
                hub_->NotifyAudioCallMode(s, false);
            } else {
                heal_wifi_country_us_nonblock();
                if (st.sim_state == kSimReady) {
                    st.reg_status = 1;
                    st.radio_tech = kTechNr;
                    if (s == active_dds_slot_) {
                        mock_seed_default_pdp(s);
                    }
                    st.ims_registered = bridge_ims_is_enabled();
                    st.ims_reg_tech = 2;
                }
            }
            sync_mock_nlp_cells();

            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = s;
            ev.value0 = st.radio_state;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_RADIO_STATE_CHANGED, &ev, sizeof(ev));

            struct dijun_ril_reg_status_msg rev {};
            rev.base.slot_id = s;
            rev.notify_mode = 2;
            rev.reg_status = st.reg_status;
            rev.radio_technology = (fun && st.sim_state == kSimReady) ? st.radio_tech : kTechUnknown;
            rev.is_endc_available = (rev.reg_status == 1) ? 1 : 0;
            rev.is_nr_available = (rev.radio_technology == kTechNr) ? 1 : 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &rev, sizeof(rev));

            struct dijun_ril_cell_info_msg cev = build_mock_cell(s);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cev, sizeof(cev));

            if (bridge_ims_is_enabled()) {
                struct dijun_ril_ims_reg_msg iev {};
                iev.base.slot_id = s;
                iev.is_registered = st.ims_registered ? 1 : 0;
                iev.reg_tech = st.ims_registered ? st.ims_reg_tech : 0;
                iev.srv_status = st.ims_registered ? 2 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &iev, sizeof(iev));
            }
            if (fun == 0) {
                struct dijun_ril_pdp_list_msg pev {};
                pev.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &pev, sizeof(pev));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_RADIO_STATE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.radio_state;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_IMEI: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            copy_str(m.text, sizeof(m.text), st.imei);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_IMEISV: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            copy_str(m.text, sizeof(m.text), st.imeisv);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_MEID: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            char meid14[16]{};
            memcpy(meid14, st.imei, 14);
            meid14[14] = '\0';
            copy_str(m.text, sizeof(m.text), meid14[0] ? meid14 : "00000000000000");
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_BASEBAND_VERSION: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            copy_str(m.text, sizeof(m.text), baseband_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_VOICE_RADIO_TECH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = (st.sim_state == kSimReady) ? st.radio_tech : kTechUnknown;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_RAW_AT_EXEC: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_raw_at_req)) return -EINVAL;
            struct dijun_ril_raw_at_req rr {};
            memcpy(&rr, payload, sizeof(rr));
            rr.cmd[sizeof(rr.cmd) - 1] = '\0';
            struct dijun_ril_raw_at_resp m {};
            m.base = ok_base;
            if (strcmp(rr.cmd, "AT+CGMR") == 0 || strcmp(rr.cmd, "ATI") == 0) {
                snprintf(m.response, sizeof(m.response), "%s\n", baseband_);
            } else if (strcmp(rr.cmd, "AT+CGSN") == 0) {
                snprintf(m.response, sizeof(m.response), "%s\n", st.imei);
            } else if (strcmp(rr.cmd, "AT+CFUN?") == 0) {
                snprintf(m.response, sizeof(m.response), "+CFUN: %d\n", st.radio_state);
            } else if (strcmp(rr.cmd, "AT+CPIN?") == 0) {
                if (st.sim_state == kSimReady) {
                    snprintf(m.response, sizeof(m.response), "+CPIN: READY\n");
                } else {
                    m.at_rc = 10;
                    m.base.hril_error = kHrilErrGenericFailure;
                    snprintf(m.response, sizeof(m.response), "+CME ERROR: 10\n");
                }
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_STATUS: {
            struct dijun_ril_sim_status_msg m {};
            m.base = ok_base;
            m.index = s;
            m.sim_type = st.sim_type;
            m.sim_state = st.sim_state;
            copy_str(m.iccid, sizeof(m.iccid), st.iccid);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_IMSI: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (st.sim_state != kSimReady || !st.imsi[0]) {
                m.base.hril_error = kHrilErrInvalidResponse;
            } else {
                copy_str(m.text, sizeof(m.text), st.imsi);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_IO: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_io_req)) return -EINVAL;
            struct dijun_ril_sim_io_req io {};
            memcpy(&io, payload, sizeof(io));
            struct dijun_ril_sim_io_resp m {};
            m.base = ok_base;
            if (st.sim_state != kSimReady) {
                m.base.hril_error = kHrilErrInvalidResponse;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            m.sw1 = 0x90;
            m.sw2 = 0x00;
            m.hit = 1;
            m.file_id = io.file_id;
            if (io.command == 0xc0) {
                copy_str(m.response, sizeof(m.response),
                         "62178202412183022FE28A01058B032F06018002000A880110");
            } else if (io.file_id == 0x2fe2) {
                copy_str(m.response, sizeof(m.response), "98001010000000000010");
            } else if (io.file_id == 0x6fad) {
                copy_str(m.response, sizeof(m.response), "00000002");
            } else if (io.file_id == 0x6f38) {
                copy_str(m.response, sizeof(m.response), "9E7F0000");
            } else if (io.file_id == 0x6f07) {
                copy_str(m.response, sizeof(m.response), "080901010000000001");
            } else {
                copy_str(m.response, sizeof(m.response), "0000");
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_LOCK_STATUS: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = 0; /* unlocked */
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL: {
            struct dijun_ril_sim_open_ch_resp m {};
            m.base = ok_base;
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_open_ch_req)) {
                m.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            struct dijun_ril_sim_open_ch_req oq {};
            memcpy(&oq, payload, sizeof(oq));
            oq.aid[sizeof(oq.aid) - 1] = '\0';
            if (st.sim_state != kSimReady || !st.euicc_present) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            if (!equals_ci(oq.aid, "A0000005591010FFFFFFFF8900000100")) {
                m.base.hril_error = kHrilErrGenericFailure;
                m.sw1 = 0x6A;
                m.sw2 = 0x82;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int ch = -1;
            pthread_mutex_lock(&mu_);
            for (int c = 0; c < 4; ++c) {
                if (!st.euicc_ch_open[c]) {
                    st.euicc_ch_open[c] = true;
                    st.euicc_ch_owner[c] = client_fd;
                    st.euicc_cmd_len = 0;
                    st.euicc_resp_len = 0;
                    st.euicc_resp_off = 0;
                    ch = c + 1;
                    break;
                }
            }
            pthread_mutex_unlock(&mu_);
            if (ch < 0) {
                m.base.hril_error = kHrilErrGenericFailure;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            m.channel_id = ch;
            m.sw1 = 0x90;
            m.sw2 = 0x00;
            copy_str(m.select_resp_hex, sizeof(m.select_resp_hex),
                     "6F108410A0000005591010FFFFFFFF8900000100");
            m.select_resp_len = static_cast<uint32_t>(strlen(m.select_resp_hex) / 2u);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL: {
            struct dijun_ril_sim_io_resp m {};
            m.base = ok_base;
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_apdu_logical_req)) {
                m.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            struct dijun_ril_sim_apdu_logical_req aq {};
            memcpy(&aq, payload, sizeof(aq));
            aq.data[sizeof(aq.data) - 1] = '\0';
            if (st.sim_state != kSimReady || !st.euicc_present || aq.channel_id < 1 || aq.channel_id > 4) {
                m.base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            pthread_mutex_lock(&mu_);
            bool open_ok = st.euicc_ch_open[aq.channel_id - 1];
            if (open_ok) {
                mock_euicc_handle_apdu_locked(s, aq, &m);
            } else {
                m.base.hril_error = kHrilErrInvalidParameter;
            }
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_sim_close_ch_req)) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            struct dijun_ril_sim_close_ch_req cq {};
            memcpy(&cq, payload, sizeof(cq));
            if (cq.channel_id >= 1 && cq.channel_id <= 4) {
                pthread_mutex_lock(&mu_);
                st.euicc_ch_open[cq.channel_id - 1] = false;
                st.euicc_ch_owner[cq.channel_id - 1] = -1;
                pthread_mutex_unlock(&mu_);
            } else {
                ok_base.hril_error = kHrilErrInvalidParameter;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_ICCID: {
            struct dijun_ril_string_msg m {};
            m.base = ok_base;
            if (st.sim_state != kSimReady || !st.iccid[0]) {
                m.base.hril_error = kHrilErrGenericFailure;
            } else {
                copy_str(m.text, sizeof(m.text), st.iccid);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_SIM_MATCHED_FILE: {
            int32_t file_id = req_base.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_sim_matched_file_req)) {
                struct dijun_ril_sim_matched_file_req fr {};
                memcpy(&fr, payload, sizeof(fr));
                file_id = fr.file_id;
            }
            struct dijun_ril_sim_io_resp m {};
            m.base = ok_base;
            if (st.sim_state != kSimReady) {
                m.base.hril_error = kHrilErrGenericFailure;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            m.sw1 = 0x90;
            m.sw2 = 0x00;
            m.hit = 1;
            m.file_id = file_id;
            if (file_id == 0x2fe2) {
                if (st.iccid[0]) {
                    ascii_iccid_to_bcd_hex(st.iccid, m.response, sizeof(m.response));
                } else {
                    copy_str(m.response, sizeof(m.response), "9800101000000000001F");
                }
            } else if (file_id == 0x6fad) {
                copy_str(m.response, sizeof(m.response), "00000002");
            } else if (file_id == 0x6f46) {
                copy_str(m.response, sizeof(m.response), "0043484E2D4354");
            } else {
                copy_str(m.response, sizeof(m.response), "0000");
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_ACTIVE_SIM:
        case DIJUN_RIL_OP_UNLOCK_PIN:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_SIGNAL_STRENGTH: {
            struct dijun_ril_signal_msg m {};
            m.base = ok_base;
            if (st.sim_state == kSimReady && st.reg_status == 1) {
                if (st.nr_rsrp != 0) {
                    m.nr_rsrp = st.nr_rsrp;
                    m.nr_rsrq = st.nr_rsrq;
                    m.nr_sinr = st.nr_sinr;
                }
                if (st.lte_rsrp != 0) {
                    m.lte_rsrp = st.lte_rsrp;
                    m.lte_rsrq = -10;
                    m.lte_snr = 20;
                }
            }
            enforce_max_two_rats(&m);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_CS_REG_STATUS:
        case DIJUN_RIL_OP_GET_PS_REG_STATUS: {
            struct dijun_ril_reg_status_msg m {};
            m.base = ok_base;
            m.notify_mode = 2;
            m.reg_status = (st.radio_state == 1 && st.sim_state == kSimReady) ? st.reg_status : 0;
            m.lac_code = (st.sim_state == kSimReady) ? ((s == 0) ? 0x1A2B : 0x3C4D) : 0;
            m.cell_id = (st.sim_state == kSimReady) ? ((s == 0) ? 0x00A1B2C344LL : 0x00D5E6F788LL) : 0;
            m.radio_technology = (m.reg_status == 1) ? st.radio_tech : kTechUnknown;
            m.is_endc_available = (m.reg_status == 1) ? 1 : 0;
            m.is_nr_available = (m.reg_status == 1 && st.radio_tech == kTechNr) ? 1 : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_OPERATOR_INFO: {
            struct dijun_ril_operator_msg m {};
            m.base = ok_base;
            copy_str(m.long_name, sizeof(m.long_name), st.op_long);
            copy_str(m.short_name, sizeof(m.short_name), st.op_short);
            copy_str(m.numeric, sizeof(m.numeric), st.op_num);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_PREFERRED_NETWORK: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.pref_net;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_PREFERRED_NETWORK:
            if (ohos_pref_mode_to_android_raf(req_base.arg0) == 0) {
                ok_base.hril_error = kHrilErrInvalidParameter;
            } else {
                st.pref_net = req_base.arg0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_NETWORK_SELECTION_MODE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.net_sel_mode;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_NETWORK_SELECTION_MODE: {
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_set_net_sel_req)) {
                struct dijun_ril_set_net_sel_req nsr {};
                memcpy(&nsr, payload, sizeof(nsr));
                st.net_sel_mode = (nsr.select_mode == 1) ? 1 : 0;
            } else {
                st.net_sel_mode = (req_base.arg0 == 1) ? 1 : 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_AVAILABLE_NETWORKS: {
            struct dijun_ril_oper_list_msg m {};
            m.base = ok_base;
            if (st.sim_state == kSimReady && st.op_num[0]) {
                m.count = 1;
                copy_str(m.items[0].long_name, sizeof(m.items[0].long_name), st.op_long);
                copy_str(m.items[0].short_name, sizeof(m.items[0].short_name), st.op_short);
                copy_str(m.items[0].numeric, sizeof(m.items[0].numeric), st.op_num);
                m.items[0].status = 2;
                m.items[0].rat = st.radio_tech;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_INIT_APN:
        case DIJUN_RIL_OP_SET_DATA_PROFILE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SET_DATA_PERMITTED: {
            bool allowed = (req_base.arg0 != 0);
            if (allowed) {
                int32_t drc = mock_atomic_dds_switch(s, false, false);
                if (drc != kHrilErrSuccess) {
                    ok_base.hril_error = drc;
                }
            } else {
                mock_teardown_non_ims_pdps(s);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_DEBUG_INJECT_DDS_FAIL: {
            pthread_mutex_lock(&mu_);
            inject_dds_fail_slot_ = req_base.arg0;
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_DUALSIM_POLICY_STATUS: {
            struct dijun_ril_dualsim_policy_msg pm {};
            pm.base = ok_base;
            pthread_mutex_lock(&mu_);
            pm.primary_dds_slot = primary_dds_slot_;
            pm.active_dds_slot = active_dds_slot_;
            pm.temp_call_dds_active = temp_call_dds_active_ ? 1 : 0;
            pm.dds_switch_seq = dds_switch_seq_;
            pm.old_pdp_teardown_count = old_pdp_teardown_count_;
            pm.netdev_refresh_count = netdev_refresh_count_;
            pm.fast_recamp_pulse_count = fast_recamp_pulse_count_;
            pm.last_recamp_ms = last_recamp_ms_;
            pm.deadzone_backoff_sec = deadzone_backoff_sec_;
            pm.sim_hotplug_recovery_count[0] = sim_hotplug_recovery_count_[0];
            pm.sim_hotplug_recovery_count[1] = sim_hotplug_recovery_count_[1];
            pthread_mutex_unlock(&mu_);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }

        case DIJUN_RIL_OP_ACTIVATE_PDP: {
            if (st.sim_state != kSimReady || st.radio_state == 0) {
                struct dijun_ril_pdp_list_msg m {};
                m.base = ok_base;
                m.base.hril_error = kHrilErrCmdNoCarrier;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
            }
            int32_t cid = (s == 0) ? 1 : 2;
            char proto[16] = "IPV4V6";
            char apn[64] = "cmnet";
            int32_t apn_bmp = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_activate_pdp_req)) {
                struct dijun_ril_activate_pdp_req pr {};
                memcpy(&pr, payload, sizeof(pr));
                pr.protocol[sizeof(pr.protocol) - 1] = '\0';
                pr.apn[sizeof(pr.apn) - 1] = '\0';
                if (pr.cid > 0) cid = pr.cid;
                if (pr.protocol[0]) copy_str(proto, sizeof(proto), pr.protocol);
                if (pr.apn[0]) copy_str(apn, sizeof(apn), pr.apn);
                apn_bmp = pr.base.arg0;
            }
            int32_t prof_id = equals_ci(apn, "ims") ? 2 : (equals_ci(apn, "sos") ? 5 : 0);
            bool is_ims = AidlRadioV3Client::is_ims_or_emergency_apn_spec(apn, apn_bmp, prof_id);
            struct dijun_ril_pdp_item_wire item {};
            item.cid = cid;
            item.active = 2;
            item.mtu = (s == 0) ? 1500 : 1460;
            item.pdu_session_id = cid;
            copy_str(item.type, sizeof(item.type), proto);
            snprintf(item.net_port_name, sizeof(item.net_port_name), "ccmni%d", is_ims ? (s + 2) : s);
            copy_str(item.address, sizeof(item.address),
                     (s == 0) ? "192.0.2.17/24 2001:db8:1234::17/64"
                              : "198.51.100.23/24 2001:db8:5678::23/64");
            copy_str(item.dns, sizeof(item.dns), "198.51.100.53 2001:db8:8088::a");
            copy_str(item.gateway, sizeof(item.gateway), "192.0.2.1 fe80::1");
            if (is_ims && (equals_ci(apn, "ims") || contains_ci(apn, "ims") || (apn_bmp & 0x40) != 0)) {
                copy_str(item.pcscf_prim, sizeof(item.pcscf_prim), "2001:db8:ims::10");
            }

            struct dijun_ril_pdp_list_msg ev {};
            pthread_mutex_lock(&mu_);
            mock_upsert_pdp_locked(s, item, apn, apn_bmp, is_ims);
            ev = st.pdp_list;
            pthread_mutex_unlock(&mu_);

            struct dijun_ril_pdp_list_msg m {};
            m.base = ok_base;
            m.count = 1;
            m.items[0] = item;
            ev.base = {s, 0, 0, kHrilErrSuccess};
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_DEACTIVATE_PDP: {
            int32_t target_cid = req_base.arg0;
            struct dijun_ril_pdp_list_msg ev {};
            pthread_mutex_lock(&mu_);
            if (target_cid > 0) {
                mock_remove_pdp_locked(s, target_cid);
            } else {
                mock_clear_all_pdps_locked(s);
            }
            ev = st.pdp_list;
            pthread_mutex_unlock(&mu_);
            ev.base = {s, 0, 0, kHrilErrSuccess};
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &ev, sizeof(ev));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_PDP_LIST: {
            struct dijun_ril_pdp_list_msg m {};
            pthread_mutex_lock(&mu_);
            m = st.pdp_list;
            pthread_mutex_unlock(&mu_);
            m.base = ok_base;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_DIAL: {
            char addr_buf[64] = "5550100";
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_dial_req)) {
                struct dijun_ril_dial_req dr {};
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
                if (dr.address[0]) copy_str(addr_buf, sizeof(addr_buf), dr.address);
            }
            st.call_active = true;
            memset(&st.call, 0, sizeof(st.call));
            st.call.index = 1;
            st.call.dir = 0;
            st.call.state = 0;
            st.call.mode = 0;
            st.call.voice_domain = st.vonr_enabled ? 1 : 0;
            st.call.toa_type = (addr_buf[0] == '+') ? 145 : 129;
            copy_str(st.call.number, sizeof(st.call.number), addr_buf);
            copy_str(st.call.alpha, sizeof(st.call.alpha), st.vonr_enabled ? "VoNR HD" : "Voice");

            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = s;
            ev.value0 = 1;
            ev.value1 = st.call.voice_domain;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            hub_->NotifyAudioCallMode(s, true);
            mock_on_voice_call_dds(s, true);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_ANSWER:
            if (st.ims_call_active && st.ims_call.state == 4) {
                st.ims_call.state = 0;
                if (bridge_ims_is_enabled()) {
                    struct dijun_ril_call_list_msg cl {};
                    cl.base.slot_id = s;
                    cl.count = 1;
                    cl.items[0] = st.ims_call;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                }
            } else {
                st.call_active = true;
                st.call.state = 0;
            }
            hub_->NotifyAudioCallMode(s, true);
            mock_on_voice_call_dds(s, true);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_HANGUP:
        case DIJUN_RIL_OP_REJECT: {
            st.call_active = false;
            memset(&st.call, 0, sizeof(st.call));
            if (st.ims_call_active) {
                st.ims_call_active = false;
                memset(&st.ims_call, 0, sizeof(st.ims_call));
                if (bridge_ims_is_enabled()) {
                    struct dijun_ril_call_list_msg cl {};
                    cl.base.slot_id = s;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                }
            }
            struct dijun_ril_scalar_msg ev {};
            ev.base.slot_id = s;
            ev.value0 = 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
            hub_->NotifyAudioCallMode(s, false);
            mock_on_voice_call_dds(s, false);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_HOLD_SWITCH_CS: {
            if (st.ims_call_active) {
                st.ims_call.state = (st.ims_call.state == 0) ? 1 : 0;
                if (bridge_ims_is_enabled()) {
                    struct dijun_ril_call_list_msg cl {};
                    cl.base.slot_id = s;
                    cl.count = 1;
                    cl.items[0] = st.ims_call;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                }
            } else if (st.call_active) {
                st.call.state = (st.call.state == 0) ? 1 : 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CALL_LIST: {
            struct dijun_ril_call_list_msg m {};
            m.base = ok_base;
            if (st.call_active) {
                m.count = 1;
                m.items[0] = st.call;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_MUTE:
            st.muted = req_base.arg0 ? 1 : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_MUTE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.muted;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_VONR_SWITCH:
            st.vonr_enabled = req_base.arg0 ? 1 : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SEND_GSM_SMS:
        case DIJUN_RIL_OP_SEND_SMS_EXPECT_MORE:
        case DIJUN_RIL_OP_SEND_IMS_SMS:
        case DIJUN_RIL_OP_SEND_CDMA_SMS: {
            if (req_hdr.opcode == DIJUN_RIL_OP_SEND_IMS_SMS && !bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            struct dijun_ril_sms_req sr {};
            if (req_hdr.payload_len >= sizeof(sr)) {
                memcpy(&sr, payload, sizeof(sr));
            } else if (req_hdr.payload_len >= sizeof(struct dijun_ril_req_base)) {
                memcpy(&sr, payload, req_hdr.payload_len);
            }
            sr.smsc_pdu[sizeof(sr.smsc_pdu) - 1] = '\0';
            sr.pdu[sizeof(sr.pdu) - 1] = '\0';
            struct dijun_ril_sms_resp_msg m {};
            m.base = ok_base;
            m.msg_ref = ++st.sms_ref;
            copy_str(m.pdu, sizeof(m.pdu), sr.pdu[0] ? "00" : "00");
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SEND_SMS_ACK:
        case DIJUN_RIL_OP_SEND_CDMA_SMS_ACK:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SET_IMS_SMS_CONFIG: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            st.ims_sms_cfg = req_base.arg0 ? 1 : 0;
            int rc = hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            if (st.ims_registered) {
                struct dijun_ril_ims_reg_msg rm {};
                rm.base.slot_id = s;
                rm.is_registered = 1;
                rm.reg_tech = (st.radio_tech == kTechNr) ? 2 : 1;
                rm.srv_status = 2;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            }
            return rc;
        }

        case DIJUN_RIL_OP_GET_SMSC_ADDR: {
            struct dijun_ril_smsc_msg m {};
            m.base = ok_base;
            m.tosca = st.smsc_tosca;
            copy_str(m.address, sizeof(m.address), st.smsc_addr);
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_SET_SMSC_ADDR: {
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_smsc_req)) {
                struct dijun_ril_smsc_req sr {};
                memcpy(&sr, payload, sizeof(sr));
                sr.address[sizeof(sr.address) - 1] = '\0';
                st.smsc_tosca = (sr.tosca > 0) ? sr.tosca : ((sr.address[0] == '+') ? 145 : 129);
                copy_str(st.smsc_addr, sizeof(st.smsc_addr), sr.address);
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_SET_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cb_config_req)) return -EINVAL;
            struct dijun_ril_set_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            st.cb_cfg_count = cbq.count;
            if (cbq.count > 0) memcpy(st.cb_cfg, cbq.items, cbq.count * sizeof(cbq.items[0]));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CB_CONFIG: {
            struct dijun_ril_get_cb_config_resp resp {};
            resp.base = ok_base;
            resp.count = st.cb_cfg_count;
            if (resp.count > DIJUN_RIL_MAX_CB_RANGES) resp.count = DIJUN_RIL_MAX_CB_RANGES;
            if (resp.count > 0) memcpy(resp.items, st.cb_cfg, resp.count * sizeof(resp.items[0]));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_SET_CDMA_CB_CONFIG: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_set_cdma_cb_config_req)) return -EINVAL;
            struct dijun_ril_set_cdma_cb_config_req cbq {};
            memcpy(&cbq, payload, sizeof(cbq));
            if (cbq.count > DIJUN_RIL_MAX_CB_RANGES) cbq.count = DIJUN_RIL_MAX_CB_RANGES;
            st.cdma_cb_cfg_count = cbq.count;
            if (cbq.count > 0) memcpy(st.cdma_cb_cfg, cbq.items, cbq.count * sizeof(cbq.items[0]));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_CDMA_CB_CONFIG: {
            struct dijun_ril_get_cdma_cb_config_resp resp {};
            resp.base = ok_base;
            resp.count = st.cdma_cb_cfg_count;
            if (resp.count > DIJUN_RIL_MAX_CB_RANGES) resp.count = DIJUN_RIL_MAX_CB_RANGES;
            if (resp.count > 0) memcpy(resp.items, st.cdma_cb_cfg, resp.count * sizeof(resp.items[0]));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &resp, sizeof(resp));
        }

        case DIJUN_RIL_OP_DEBUG_SET_SIM_STATE: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_debug_sim_req)) return -EINVAL;
            struct dijun_ril_debug_sim_req ds {};
            memcpy(&ds, payload, sizeof(ds));
            ds.iccid[sizeof(ds.iccid) - 1] = '\0';
            ds.imsi[sizeof(ds.imsi) - 1] = '\0';
            ds.op_long[sizeof(ds.op_long) - 1] = '\0';
            ds.op_short[sizeof(ds.op_short) - 1] = '\0';
            ds.op_num[sizeof(ds.op_num) - 1] = '\0';

            int32_t prev_sim_state = st.sim_state;
            char prev_iccid[32]{};
            copy_str(prev_iccid, sizeof(prev_iccid), st.iccid);
            st.sim_state = ds.sim_state;
            st.sim_type = ds.sim_type;
            if (ds.sim_state == kSimReady) {
                const char *new_iccid = ds.iccid[0] ? ds.iccid : (s == 0 ? "8900101000000000001" : "8900101000000000002");
                bool hotplug_or_swap = (prev_sim_state != kSimReady) ||
                                       (prev_iccid[0] != '\0' && strcmp(prev_iccid, new_iccid) != 0);
                if (hotplug_or_swap) {
                    /* Purge stale session state on hot-plug / card swap without reboot */
                    mock_clear_all_pdps(s);
                    st.call_active = false;
                    st.ims_call_active = false;
                    sim_hotplug_recovery_count_[s]++;
                }
                copy_str(st.iccid, sizeof(st.iccid), new_iccid);
                copy_str(st.imsi, sizeof(st.imsi), ds.imsi[0] ? ds.imsi : (s == 0 ? "001010000000001" : "001010000000002"));
                copy_str(st.op_long, sizeof(st.op_long), ds.op_long[0] ? ds.op_long : "CHN-CT 5G");
                copy_str(st.op_short, sizeof(st.op_short), ds.op_short[0] ? ds.op_short : "CT");
                copy_str(st.op_num, sizeof(st.op_num), ds.op_num[0] ? ds.op_num : "46011");
                if (st.radio_state != 0) {
                    st.reg_status = 1;
                    st.radio_tech = kTechNr;
                    st.nr_rsrp = -82 - s * 3;
                    st.nr_rsrq = -8;
                    st.nr_sinr = 25;
                    st.lte_rsrp = -86 - s * 3;
                    if (s == active_dds_slot_) {
                        mock_seed_default_pdp(s);
                    }
                    st.ims_registered = bridge_ims_is_enabled();
                    st.ims_reg_tech = 2;
                } else {
                    st.reg_status = 0;
                    mock_clear_all_pdps(s);
                    st.ims_registered = false;
                }
            } else {
                st.iccid[0] = '\0';
                st.imsi[0] = '\0';
                st.op_long[0] = '\0';
                st.op_short[0] = '\0';
                st.op_num[0] = '\0';
                st.reg_status = 0;
                st.radio_tech = kTechUnknown;
                st.nr_rsrp = 0;
                st.nr_rsrq = 0;
                st.nr_sinr = 0;
                st.lte_rsrp = 0;
                mock_clear_all_pdps(s);
                st.ims_registered = false;
                st.ims_reg_tech = 0;
                st.ims_call_active = false;
                hub_->NotifyAudioCallMode(s, false);
            }
            sync_mock_nlp_cells();

            struct dijun_ril_sim_status_msg sim_ev {};
            sim_ev.base.slot_id = s;
            sim_ev.index = s;
            sim_ev.sim_state = st.sim_state;
            sim_ev.sim_type = st.sim_type;
            copy_str(sim_ev.iccid, sizeof(sim_ev.iccid), st.iccid);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &sim_ev, sizeof(sim_ev));

            struct dijun_ril_reg_status_msg reg_ev {};
            reg_ev.base.slot_id = s;
            reg_ev.notify_mode = 2;
            reg_ev.reg_status = st.reg_status;
            reg_ev.radio_technology = st.radio_tech;
            reg_ev.is_endc_available = (st.reg_status == 1) ? 1 : 0;
            reg_ev.is_nr_available = (st.radio_tech == kTechNr) ? 1 : 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &reg_ev, sizeof(reg_ev));

            struct dijun_ril_cell_info_msg cell_ev = build_mock_cell(s);
            hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_ev, sizeof(cell_ev));

            if (bridge_ims_is_enabled()) {
                struct dijun_ril_ims_reg_msg ims_ev {};
                ims_ev.base.slot_id = s;
                ims_ev.is_registered = st.ims_registered ? 1 : 0;
                ims_ev.reg_tech = st.ims_reg_tech;
                ims_ev.srv_status = st.ims_registered ? 2 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &ims_ev, sizeof(ims_ev));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_DEBUG_TRIGGER_UNSOL: {
            if (req_hdr.payload_len < sizeof(struct dijun_ril_trigger_unsol_req)) return -EINVAL;
            struct dijun_ril_trigger_unsol_req tr {};
            memcpy(&tr, payload, sizeof(tr));
            tr.extra[sizeof(tr.extra) - 1] = '\0';
            switch (tr.target_evt_opcode) {
            case DIJUN_RIL_EVT_SIGNAL_CHANGED: {
                struct dijun_ril_signal_msg sm {};
                sm.base.slot_id = s;
                sm.nr_rsrp = -76;
                sm.nr_rsrq = -7;
                sm.nr_sinr = 29;
                sm.lte_rsrp = -81;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_SIGNAL_CHANGED, &sm, sizeof(sm));
                break;
            }
            case DIJUN_RIL_EVT_SIM_STATUS_CHANGED: {
                struct dijun_ril_sim_status_msg sim {};
                sim.base.slot_id = s;
                sim.index = s;
                sim.sim_type = st.sim_type;
                sim.sim_state = st.sim_state;
                copy_str(sim.iccid, sizeof(sim.iccid), st.iccid);
                hub_->BroadcastEvent(DIJUN_RIL_EVT_SIM_STATUS_CHANGED, &sim, sizeof(sim));
                break;
            }
            case DIJUN_RIL_EVT_NET_REG_CHANGED: {
                struct dijun_ril_reg_status_msg reg {};
                reg.base.slot_id = s;
                reg.notify_mode = 2;
                reg.reg_status = st.reg_status;
                reg.radio_technology = st.radio_tech;
                reg.is_endc_available = (st.reg_status == 1) ? 1 : 0;
                reg.is_nr_available = (st.radio_tech == kTechNr) ? 1 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &reg, sizeof(reg));
                break;
            }
            case DIJUN_RIL_EVT_NEW_SMS: {
                struct dijun_ril_unsol_sms_msg sms {};
                sms.base.slot_id = s;
                sms.base.hril_error = kHrilErrSuccess;
                sms.sms_type = 0;
                if (tr.extra[0]) {
                    copy_str(sms.text, sizeof(sms.text), tr.extra);
                } else {
                    snprintf(sms.text, sizeof(sms.text), "%s%s%s%s%s%s",
                             "07910000", "000000F0", "040B9100", "00000000", "F000004211", "812100002304D4F29C0E");
                }
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS, &sms, sizeof(sms));
                break;
            }
            case DIJUN_RIL_EVT_CB_REPORT: {
                uint8_t raw[DIJUN_RIL_MAX_CB_PDU_BYTES]{};
                size_t raw_len = 0;
                if (tr.extra[0]) {
                    raw_len = hex_decode_bytes(tr.extra, raw, sizeof(raw));
                }
                if (raw_len < 6u) {
                    /* Default valid 3GPP TS 23.041 CBS PDU: sn=0x4001, mid=4370 (0x1112), dcs=0x01, page=1/1, "ALERT" */
                    static const uint8_t kDefaultCbPdu[] = {
                        0x40, 0x01, 0x11, 0x12, 0x01, 0x11, 0x41, 0xE6, 0x52, 0x95, 0x0A
                    };
                    memcpy(raw, kDefaultCbPdu, sizeof(kDefaultCbPdu));
                    raw_len = sizeof(kDefaultCbPdu);
                }
                struct dijun_ril_unsol_cb_msg cb_ev {};
                if (parse_gsm_cb_pdu(raw, raw_len, s, &cb_ev)) {
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CB_REPORT, &cb_ev, sizeof(cb_ev));
                }
                break;
            }
            case DIJUN_RIL_EVT_SMS_STATUS_REPORT: {
                struct dijun_ril_unsol_sms_msg sr {};
                sr.base.slot_id = s;
                sr.base.hril_error = kHrilErrSuccess;
                sr.sms_type = 2;
                if (tr.extra[0]) {
                    copy_str(sr.text, sizeof(sr.text), tr.extra);
                } else {
                    snprintf(sr.text, sizeof(sr.text), "%s%s%s%s%s",
                             "06010B81", "00000000", "00F04211", "81210000", "234211812101002300");
                }
                hub_->BroadcastEvent(DIJUN_RIL_EVT_SMS_STATUS_REPORT, &sr, sizeof(sr));
                break;
            }
            case DIJUN_RIL_EVT_NEW_CDMA_SMS: {
                struct dijun_ril_unsol_sms_msg csms {};
                csms.base.slot_id = s;
                csms.base.hril_error = kHrilErrSuccess;
                csms.sms_type = 1;
                if (tr.extra[0]) {
                    copy_str(csms.text, sizeof(csms.text), tr.extra);
                } else {
                    snprintf(csms.text, sizeof(csms.text), "%s%s", "00000210", "020803000100");
                }
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_CDMA_SMS, &csms, sizeof(csms));
                break;
            }
            case DIJUN_RIL_EVT_NEW_SMS_ON_SIM: {
                struct dijun_ril_unsol_sms_msg onsim {};
                onsim.base.slot_id = s;
                onsim.base.hril_error = kHrilErrSuccess;
                onsim.sms_type = 3;
                onsim.sim_index = tr.extra[0] ? atoi(tr.extra) : 1;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_NEW_SMS_ON_SIM, &onsim, sizeof(onsim));
                break;
            }
            case DIJUN_RIL_EVT_CALL_STATE_CHANGED: {
                struct dijun_ril_scalar_msg ev {};
                ev.base.slot_id = s;
                ev.value0 = st.call_active ? 1 : 0;
                ev.value1 = st.vonr_enabled ? 1 : 0;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_CALL_STATE_CHANGED, &ev, sizeof(ev));
                break;
            }
            case DIJUN_RIL_EVT_IMS_REG_CHANGED: {
                if (bridge_ims_is_enabled()) {
                    st.ims_registered = (st.sim_state == kSimReady);
                    st.ims_reg_tech = (st.radio_tech == kTechNr) ? 2 : 1;
                    struct dijun_ril_ims_reg_msg rm {};
                    rm.base.slot_id = s;
                    rm.is_registered = st.ims_registered ? 1 : 0;
                    rm.reg_tech = st.ims_reg_tech;
                    rm.srv_status = st.ims_registered ? 1 : 0;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
                }
                break;
            }
            case DIJUN_RIL_EVT_IMS_RING: {
                if (bridge_ims_is_enabled()) {
                    st.ims_call_active = true;
                    memset(&st.ims_call, 0, sizeof(st.ims_call));
                    st.ims_call.index = 1;
                    st.ims_call.dir = 1; /* MT */
                    st.ims_call.state = 4; /* INCOMING */
                    st.ims_call.voice_domain = 1;
                    st.ims_call.toa_type = 129;
                    copy_str(st.ims_call.number, sizeof(st.ims_call.number), tr.extra[0] ? tr.extra : "5550101");
                    copy_str(st.ims_call.alpha, sizeof(st.ims_call.alpha), "VoLTE MT");
                    struct dijun_ril_resp_base eb {s, 0, 0, kHrilErrSuccess};
                    hub_->NotifyAudioCallMode(s, true);
                    mock_on_voice_call_dds(s, true);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_RING, &eb, sizeof(eb));
                    struct dijun_ril_call_list_msg cl {};
                    cl.base.slot_id = s;
                    cl.count = 1;
                    cl.items[0] = st.ims_call;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                }
                break;
            }
            case DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED: {
                if (bridge_ims_is_enabled()) {
                    struct dijun_ril_call_list_msg cl {};
                    cl.base.slot_id = s;
                    if (st.ims_call_active) {
                        cl.count = 1;
                        cl.items[0] = st.ims_call;
                    }
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
                }
                break;
            }
            default:
                ok_base.hril_error = kHrilErrInvalidParameter;
                break;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_SET_NR_OPTION_MODE: {
            int32_t mode = req_base.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                mode = sm.value0;
            }
            if (mode < 0 || mode > 3) {
                ok_base.hril_error = kHrilErrInvalidParameter;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            st.nr_option_mode = mode;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_NR_OPTION_MODE: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.nr_option_mode;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_NR_SSB_ID:
        case DIJUN_RIL_OP_SET_TIME:
        case DIJUN_RIL_OP_SEND_BOOSTER_RAW:
        case DIJUN_RIL_OP_SET_LINK_BW_RULE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_SET_DEVICE_STATE: {
            int32_t dev_type = req_base.arg0;
            int32_t dev_on = 0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_device_state_req)) {
                struct dijun_ril_device_state_req dsr {};
                memcpy(&dsr, payload, sizeof(dsr));
                dev_type = dsr.device_state_type;
                dev_on = dsr.device_state_on;
            }
            if (dev_type == 4) {
                /* Exit-elevator / screen-on fast <=3s 5G NR re-camp pulse */
                int64_t t0 = monotonic_ms();
                deadzone_backoff_sec_ = 0;
                fast_recamp_pulse_count_++;
                if (st.sim_state == kSimReady && st.radio_state != 0) {
                    st.reg_status = 1;
                    st.radio_tech = kTechNr;
                    st.nr_rsrp = -82 - s * 3;
                    st.nr_rsrq = -8;
                    st.nr_sinr = 25;
                    struct dijun_ril_reg_status_msg reg_ev {};
                    reg_ev.base.slot_id = s;
                    reg_ev.notify_mode = 2;
                    reg_ev.reg_status = 1;
                    reg_ev.radio_technology = kTechNr;
                    reg_ev.is_endc_available = 1;
                    reg_ev.is_nr_available = 1;
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &reg_ev, sizeof(reg_ev));
                    struct dijun_ril_cell_info_msg cell_ev = build_mock_cell(s);
                    hub_->BroadcastEvent(DIJUN_RIL_EVT_CELL_INFO_CHANGED, &cell_ev, sizeof(cell_ev));
                }
                int64_t dt = monotonic_ms() - t0;
                if (dt < 1) dt = 1;
                if (dt > 3000) dt = 3000;
                last_recamp_ms_ = static_cast<int32_t>(dt);
            } else if (dev_type == 5) {
                /* Screen-off stationary deadzone exponential backoff (10->20->40->80->160->300s) */
                if (dev_on != 0) {
                    deadzone_backoff_sec_ = (deadzone_backoff_sec_ <= 0) ? 10 :
                                            ((deadzone_backoff_sec_ * 2 > 300) ? 300 : (deadzone_backoff_sec_ * 2));
                    if (dev_on == 2) {
                        st.reg_status = 0;
                        st.radio_tech = kTechUnknown;
                        st.nr_rsrp = 0;
                        struct dijun_ril_reg_status_msg reg_ev {};
                        reg_ev.base.slot_id = s;
                        reg_ev.notify_mode = 2;
                        reg_ev.reg_status = 0;
                        reg_ev.radio_technology = kTechUnknown;
                        hub_->BroadcastEvent(DIJUN_RIL_EVT_NET_REG_CHANGED, &reg_ev, sizeof(reg_ev));
                    }
                } else {
                    deadzone_backoff_sec_ = 0;
                }
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_GET_SMS_CONFIG: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = bridge_ims_is_enabled() ? st.ims_sms_cfg : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_SET_VIDEO_RBT_SWITCH:
            st.ims_vrbt_switch = req_base.arg0 ? 1 : 0;
            if (!bridge_ims_is_enabled()) ok_base.hril_error = kHrilErrRadioNotAvailable;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_SET_VT_CAPABILITY: {
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_imsvt_cap_req)) {
                struct dijun_ril_imsvt_cap_req vr {};
                memcpy(&vr, payload, sizeof(vr));
                st.ims_vt_cap[0] = vr.cap1;
                st.ims_vt_cap[1] = vr.cap2;
            }
            if (!bridge_ims_is_enabled()) ok_base.hril_error = kHrilErrRadioNotAvailable;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_GET_VONR_SWITCH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = st.vonr_enabled;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_GET_SWITCH: {
            struct dijun_ril_scalar_msg m {};
            m.base = ok_base;
            m.value0 = bridge_ims_is_enabled() ? st.ims_switch : 0;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_SET_SWITCH: {
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            int32_t sw = req_base.arg0;
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_scalar_msg)) {
                struct dijun_ril_scalar_msg sm {};
                memcpy(&sm, payload, sizeof(sm));
                sw = sm.value0;
            }
            st.ims_switch = sw ? 1 : 0;
            st.ims_registered = (st.ims_switch != 0 && st.sim_state == kSimReady);
            st.ims_reg_tech = st.ims_registered ? ((st.radio_tech == kTechNr) ? 2 : 1) : 0;
            struct dijun_ril_ims_reg_msg rm {};
            rm.base.slot_id = s;
            rm.is_registered = st.ims_registered ? 1 : 0;
            rm.reg_tech = st.ims_reg_tech;
            rm.srv_status = st.ims_registered ? 2 : 0;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_REG_CHANGED, &rm, sizeof(rm));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_GET_REG_STATUS:
        case DIJUN_RIL_OP_IMS_GET_CAPABILITIES: {
            struct dijun_ril_ims_reg_msg m {};
            m.base = ok_base;
            if (!bridge_ims_is_enabled()) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
            } else {
                bool reg = st.ims_registered && (st.sim_state == kSimReady) && (st.radio_state != 0);
                m.is_registered = reg ? 1 : 0;
                m.reg_tech = reg ? ((st.radio_tech == kTechNr) ? 2 : 1) : 0;
                m.srv_status = reg ? 2 : 0;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_IMS_DIAL: {
            if (!bridge_ims_is_enabled() || st.sim_state != kSimReady || st.radio_state == 0) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            char num[64] = "5550100";
            if (req_hdr.payload_len >= sizeof(struct dijun_ril_ims_dial_req)) {
                struct dijun_ril_ims_dial_req dr {};
                memcpy(&dr, payload, sizeof(dr));
                dr.address[sizeof(dr.address) - 1] = '\0';
                if (dr.address[0]) copy_str(num, sizeof(num), dr.address);
            }
            st.ims_call_active = true;
            memset(&st.ims_call, 0, sizeof(st.ims_call));
            st.ims_call.index = 1;
            st.ims_call.dir = 0;
            st.ims_call.state = 0; /* ACTIVE in mock */
            st.ims_call.mode = 0;
            st.ims_call.voice_domain = 1;
            st.ims_call.toa_type = (num[0] == '+') ? 145 : 129;
            copy_str(st.ims_call.number, sizeof(st.ims_call.number), num);
            copy_str(st.ims_call.alpha, sizeof(st.ims_call.alpha), "VoLTE HD");
            hub_->NotifyAudioCallMode(s, true);
            mock_on_voice_call_dds(s, true);
            struct dijun_ril_call_list_msg cl {};
            cl.base.slot_id = s;
            cl.count = 1;
            cl.items[0] = st.ims_call;
            hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
        }

        case DIJUN_RIL_OP_IMS_ANSWER:
            if (!bridge_ims_is_enabled()) {
                ok_base.hril_error = kHrilErrRadioNotAvailable;
                return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));
            }
            st.ims_call_active = true;
            st.ims_call.state = 0;
            hub_->NotifyAudioCallMode(s, true);
            mock_on_voice_call_dds(s, true);
            {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                cl.count = 1;
                cl.items[0] = st.ims_call;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_HANGUP:
        case DIJUN_RIL_OP_IMS_REJECT:
            st.ims_call_active = false;
            memset(&st.ims_call, 0, sizeof(st.ims_call));
            hub_->NotifyAudioCallMode(s, false);
            mock_on_voice_call_dds(s, false);
            if (bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_HOLD_SWITCH:
            if (st.ims_call_active) {
                st.ims_call.state = (st.ims_call.state == 0) ? 1 : 0;
            }
            if (bridge_ims_is_enabled()) {
                struct dijun_ril_call_list_msg cl {};
                cl.base.slot_id = s;
                if (st.ims_call_active) { cl.count = 1; cl.items[0] = st.ims_call; }
                hub_->BroadcastEvent(DIJUN_RIL_EVT_IMS_CALL_STATE_CHANGED, &cl, sizeof(cl));
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_SEND_DTMF:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_IMS_GET_CALL_LIST: {
            struct dijun_ril_call_list_msg m {};
            m.base = ok_base;
            if (!bridge_ims_is_enabled()) {
                m.base.hril_error = kHrilErrRadioNotAvailable;
            } else if (st.ims_call_active) {
                m.count = 1;
                m.items[0] = st.ims_call;
            }
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        case DIJUN_RIL_OP_GET_CELL_INFO: {
            struct dijun_ril_cell_info_msg cm = build_mock_cell(s);
            cm.base = ok_base;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &cm, sizeof(cm));
        }

        case DIJUN_RIL_OP_GET_PHY_CHNL_CFG: {
            struct dijun_ril_phy_chnl_list_msg pm {};
            pm.base = ok_base;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &pm, sizeof(pm));
        }

        case DIJUN_RIL_OP_SET_NOTIFICATION_FILTER:

        case DIJUN_RIL_OP_SEND_DTMF:
        case DIJUN_RIL_OP_IMS_SET_MUTE:
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &ok_base, sizeof(ok_base));

        case DIJUN_RIL_OP_GET_CALL_FAIL_CAUSE:
        case DIJUN_RIL_OP_IMS_CALL_FAIL_CAUSE: {
            struct dijun_ril_fail_cause_resp m {};
            m.base = ok_base;
            m.fail_cause = 16;
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &m, sizeof(m));
        }

        default: {
            struct dijun_ril_resp_base eb {s, req_base.ril_serial, req_base.ril_request, kHrilErrInvalidParameter};
            return hub_->SendResp(client_fd, req_hdr.seq_id, req_hdr.opcode, 0, &eb, sizeof(eb));
        }
        }
    }

private:
    struct dijun_ril_cell_info_msg build_mock_cell(int s) const
    {
        struct dijun_ril_cell_info_msg cm {};
        int idx = clamp_slot(s);
        const SlotState &st = slots_[idx];
        cm.base.slot_id = idx;
        if (st.sim_state == kSimReady && st.radio_state != 0 && st.reg_status == 1) {
            cm.valid = 1;
            cm.rat_type = (st.radio_tech == kTechNr) ? 6 : 5;
            cm.mcc = 460;
            cm.mnc = 11;
            cm.arfcn = (cm.rat_type == 6) ? (633984 + idx * 100) : (1825 + idx * 50);
            cm.pci = 101 + idx;
            cm.tac = 4096 + idx;
            cm.cell_id = 1001 + idx;
            cm.rsrp = (cm.rat_type == 6) ? (st.nr_rsrp ? st.nr_rsrp : (-85 - idx * 3))
                                         : (st.lte_rsrp ? st.lte_rsrp : (-88 - idx * 3));
            cm.rsrq_or_sinr = (cm.rat_type == 6) ? (st.nr_sinr ? st.nr_sinr : 18) : -10;
            cm.cell_time_ns = monotonic_ns();
        }
        return cm;
    }

    void sync_mock_nlp_cells() const
    {
        struct dijun_ril_cell_info_msg cells[2] = {build_mock_cell(0), build_mock_cell(1)};
        export_nlp_cells_file(cells);
    }

    struct SlotState {
        int32_t radio_state = 1;
        int32_t sim_state = kSimReady;
        int32_t sim_type = 2;
        int32_t pref_net = 40; /* NR_LTE_TDSCDMA_WCDMA_GSM (0x1bce0e) */
        int32_t reg_status = 1;
        int32_t radio_tech = kTechNr;
        int32_t muted = 0;
        int32_t vonr_enabled = 1;
        int32_t nr_option_mode = 3;
        int32_t ims_switch = 1;
        bool ims_registered = true;
        int32_t ims_reg_tech = 2;
        int32_t ims_sms_cfg = 1;
        int32_t ims_vrbt_switch = 0;
        int32_t ims_vt_cap[2]{};
        bool ims_call_active = false;
        struct dijun_ril_call_item_wire ims_call{};
        int32_t sms_ref = 1;
        int32_t net_sel_mode = 0;
        int32_t smsc_tosca = 145;
        char smsc_addr[64]{};
        struct dijun_ril_cb_config_item_wire cb_cfg[DIJUN_RIL_MAX_CB_RANGES]{};
        uint32_t cb_cfg_count = 0;
        struct dijun_ril_cdma_cb_item_wire cdma_cb_cfg[DIJUN_RIL_MAX_CB_RANGES]{};
        uint32_t cdma_cb_cfg_count = 0;
        char imei[32]{};
        char imeisv[32]{};
        char imsi[32]{};
        char iccid[32]{};
        char op_long[64]{};
        char op_short[32]{};
        char op_num[16]{};
        int32_t nr_rsrp = -84;
        int32_t nr_rsrq = -9;
        int32_t nr_sinr = 24;
        int32_t lte_rsrp = -88;
        struct MockPdpMeta {
            bool used = false;
            int32_t cid = -1;
            int32_t apn_bmp = 0;
            bool is_ims_or_emergency = false;
            char apn[64]{};
        };
        struct dijun_ril_pdp_list_msg pdp_list{};
        MockPdpMeta pdp_meta[DIJUN_RIL_MAX_PDP_ITEMS]{};
        bool call_active = false;
        struct dijun_ril_call_item_wire call{};

        /* Mock Physical eUICC ISD-R APDU State (MOD11-W4 ril.v1 E2E verification) */
        bool euicc_present = false;
        bool euicc_ch_open[4]{};
        int euicc_ch_owner[4] = {-1, -1, -1, -1};
        uint32_t euicc_reclaimed = 0;
        uint8_t euicc_eid[16]{};
        char euicc_iccid[24]{};
        char euicc_nick[48]{};
        char euicc_spn[48]{};
        uint8_t euicc_prof_state = 1;
        uint32_t euicc_free_nvram = 327680u;
        uint8_t euicc_cmd_buf[1024]{};
        size_t euicc_cmd_len = 0;
        uint8_t euicc_resp_buf[1024]{};
        size_t euicc_resp_len = 0;
        size_t euicc_resp_off = 0;
    };

    static size_t mock_put_tlv(uint8_t *dst, size_t cap, size_t off, uint32_t tag,
                               const uint8_t *val, size_t vlen)
    {
        size_t tlen = (tag > 0xFFu) ? 2u : 1u;
        size_t llen = (vlen < 128u) ? 1u : ((vlen < 256u) ? 2u : 3u);
        if (off + tlen + llen + vlen > cap) return off;
        if (tlen == 2u) {
            dst[off++] = static_cast<uint8_t>((tag >> 8) & 0xFFu);
            dst[off++] = static_cast<uint8_t>(tag & 0xFFu);
        } else {
            dst[off++] = static_cast<uint8_t>(tag & 0xFFu);
        }
        if (vlen < 128u) {
            dst[off++] = static_cast<uint8_t>(vlen);
        } else if (vlen < 256u) {
            dst[off++] = 0x81u;
            dst[off++] = static_cast<uint8_t>(vlen);
        } else {
            dst[off++] = 0x82u;
            dst[off++] = static_cast<uint8_t>((vlen >> 8) & 0xFFu);
            dst[off++] = static_cast<uint8_t>(vlen & 0xFFu);
        }
        if (vlen > 0u && val) {
            memcpy(dst + off, val, vlen);
            off += vlen;
        }
        return off;
    }

    static size_t mock_hex_to_bytes(const char *hex, uint8_t *out, size_t cap)
    {
        size_t n = 0;
        if (!hex) return 0;
        for (size_t i = 0; hex[i] && hex[i + 1] && n < cap; i += 2) {
            int hi = AidlRadioV3Client::hex_nibble_val(hex[i]);
            int lo = AidlRadioV3Client::hex_nibble_val(hex[i + 1]);
            if (hi < 0 || lo < 0) break;
            out[n++] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return n;
    }

    static size_t mock_iccid_to_bcd(const char *ascii, uint8_t *out, size_t cap)
    {
        size_t slen = strlen(ascii);
        size_t blen = (slen + 1u) / 2u;
        if (blen > cap) blen = cap;
        for (size_t i = 0; i < blen; ++i) {
            uint8_t d0 = (i * 2u < slen && ascii[i * 2u] >= '0' && ascii[i * 2u] <= '9')
                             ? static_cast<uint8_t>(ascii[i * 2u] - '0') : 0x0Fu;
            uint8_t d1 = (i * 2u + 1u < slen && ascii[i * 2u + 1u] >= '0' && ascii[i * 2u + 1u] <= '9')
                             ? static_cast<uint8_t>(ascii[i * 2u + 1u] - '0') : 0x0Fu;
            out[i] = static_cast<uint8_t>((d1 << 4) | d0);
        }
        return blen;
    }

    void init_mock_euicc_slot(int s, uint8_t suffix, const char *iccid, const char *nick, const char *spn)
    {
        SlotState &st = slots_[s];
        st.euicc_present = true;
        static const uint8_t kBaseEid[16] = {
            0x89, 0x04, 0x90, 0x32, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x11, 0x30, 0x00, 0x00
        };
        memcpy(st.euicc_eid, kBaseEid, 16);
        st.euicc_eid[15] = suffix;
        copy_str(st.euicc_iccid, sizeof(st.euicc_iccid), iccid);
        copy_str(st.euicc_nick, sizeof(st.euicc_nick), nick);
        copy_str(st.euicc_spn, sizeof(st.euicc_spn), spn);
        st.euicc_prof_state = 1;
        st.euicc_free_nvram = 327680u;
    }

    void mock_euicc_exec_es10_locked(int s)
    {
        SlotState &st = slots_[s];
        st.euicc_resp_len = 0;
        st.euicc_resp_off = 0;
        if (st.euicc_cmd_len < 2u) return;
        uint32_t tag = (static_cast<uint32_t>(st.euicc_cmd_buf[0]) << 8) | st.euicc_cmd_buf[1];
        if (tag == 0xBF3Eu) { /* GetEID */
            uint8_t inner[32]{};
            size_t ioff = mock_put_tlv(inner, sizeof(inner), 0, 0x5Au, st.euicc_eid, 16u);
            st.euicc_resp_len = mock_put_tlv(st.euicc_resp_buf, sizeof(st.euicc_resp_buf), 0, 0xBF3Eu, inner, ioff);
        } else if (tag == 0xBF3Cu) { /* ES10a GetConfiguredAddresses */
            const char *dp = "smdp.dijun.local";
            const char *ds = "lpa.ds.gsma.com";
            uint8_t inner[128]{};
            size_t ioff = mock_put_tlv(inner, sizeof(inner), 0, 0x80u, reinterpret_cast<const uint8_t *>(dp), strlen(dp));
            ioff = mock_put_tlv(inner, sizeof(inner), ioff, 0x81u, reinterpret_cast<const uint8_t *>(ds), strlen(ds));
            st.euicc_resp_len = mock_put_tlv(st.euicc_resp_buf, sizeof(st.euicc_resp_buf), 0, 0xBF3Cu, inner, ioff);
        } else if (tag == 0xBF22u) { /* ES10b GetEUICCInfo2 */
            static const uint8_t kProfVer[3] = {2, 3, 0};
            static const uint8_t kSvn[3] = {2, 2, 1};
            static const uint8_t kFwVer[3] = {4, 9, 1};
            uint8_t one = 1;
            uint8_t nv[3] = {
                static_cast<uint8_t>((st.euicc_free_nvram >> 16) & 0xFFu),
                static_cast<uint8_t>((st.euicc_free_nvram >> 8) & 0xFFu),
                static_cast<uint8_t>(st.euicc_free_nvram & 0xFFu)
            };
            uint8_t ram[2] = {0x40u, 0x00u};
            uint8_t ext[64]{};
            size_t eoff = mock_put_tlv(ext, sizeof(ext), 0, 0x81u, &one, 1);
            eoff = mock_put_tlv(ext, sizeof(ext), eoff, 0x82u, nv, 3);
            eoff = mock_put_tlv(ext, sizeof(ext), eoff, 0x83u, ram, 2);
            uint8_t inner[128]{};
            size_t ioff = mock_put_tlv(inner, sizeof(inner), 0, 0x81u, kProfVer, 3);
            ioff = mock_put_tlv(inner, sizeof(inner), ioff, 0x82u, kSvn, 3);
            ioff = mock_put_tlv(inner, sizeof(inner), ioff, 0x83u, kFwVer, 3);
            ioff = mock_put_tlv(inner, sizeof(inner), ioff, 0x84u, ext, eoff);
            st.euicc_resp_len = mock_put_tlv(st.euicc_resp_buf, sizeof(st.euicc_resp_buf), 0, 0xBF22u, inner, ioff);
        } else if (tag == 0xBF2Du) { /* ES10c GetProfilesInfo */
            uint8_t pbody[256]{};
            uint8_t bcd[16]{};
            size_t blen = mock_iccid_to_bcd(st.euicc_iccid, bcd, sizeof(bcd));
            static const uint8_t kIsdp[16] = {
                0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF,
                0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x10, 0x01
            };
            uint8_t pclass = 2u;
            size_t b = mock_put_tlv(pbody, sizeof(pbody), 0, 0x5Au, bcd, blen);
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x4Fu, kIsdp, 16u);
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x9F70u, &st.euicc_prof_state, 1u);
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x90u, reinterpret_cast<const uint8_t *>(st.euicc_nick), strlen(st.euicc_nick));
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x91u, reinterpret_cast<const uint8_t *>(st.euicc_spn), strlen(st.euicc_spn));
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x92u, reinterpret_cast<const uint8_t *>(st.euicc_nick), strlen(st.euicc_nick));
            b = mock_put_tlv(pbody, sizeof(pbody), b, 0x95u, &pclass, 1u);
            uint8_t plist[300]{};
            size_t poff = mock_put_tlv(plist, sizeof(plist), 0, 0xE3u, pbody, b);
            uint8_t a0[320]{};
            size_t aoff = mock_put_tlv(a0, sizeof(a0), 0, 0xA0u, plist, poff);
            st.euicc_resp_len = mock_put_tlv(st.euicc_resp_buf, sizeof(st.euicc_resp_buf), 0, 0xBF2Du, a0, aoff);
        } else if (tag == 0xBF31u || tag == 0xBF32u || tag == 0xBF33u || tag == 0xBF29u) {
            if (tag == 0xBF31u) st.euicc_prof_state = 1u;
            else if (tag == 0xBF32u) st.euicc_prof_state = 0u;
            uint8_t ok_code = 0u;
            uint8_t inner[8]{};
            size_t ioff = mock_put_tlv(inner, sizeof(inner), 0, 0x80u, &ok_code, 1u);
            st.euicc_resp_len = mock_put_tlv(st.euicc_resp_buf, sizeof(st.euicc_resp_buf), 0, tag, inner, ioff);
        }
    }

    void mock_euicc_handle_apdu_locked(int s, const struct dijun_ril_sim_apdu_logical_req &aq,
                                       struct dijun_ril_sim_io_resp *out)
    {
        SlotState &st = slots_[s];
        uint8_t ins = static_cast<uint8_t>(aq.ins & 0xFF);
        uint8_t p1 = static_cast<uint8_t>(aq.p1 & 0xFF);
        if (ins == 0xE2u) { /* SGP.22 STORE DATA (ES10x) */
            uint8_t dbytes[260]{};
            size_t dlen = mock_hex_to_bytes(aq.data, dbytes, sizeof(dbytes));
            if (st.euicc_cmd_len + dlen <= sizeof(st.euicc_cmd_buf)) {
                memcpy(st.euicc_cmd_buf + st.euicc_cmd_len, dbytes, dlen);
                st.euicc_cmd_len += dlen;
            }
            if ((p1 & 0x80u) == 0u) {
                /* More command blocks to follow */
                out->sw1 = 0x90;
                out->sw2 = 0x00;
                out->response[0] = '\0';
                return;
            }
            mock_euicc_exec_es10_locked(s);
            st.euicc_cmd_len = 0;
        } else if (ins != 0xC0u) {
            out->sw1 = 0x6D;
            out->sw2 = 0x00;
            out->response[0] = '\0';
            return;
        }
        size_t rem = (st.euicc_resp_off < st.euicc_resp_len) ? (st.euicc_resp_len - st.euicc_resp_off) : 0u;
        size_t chunk = (rem > 200u) ? 200u : rem;
        hex_encode_upper(st.euicc_resp_buf + st.euicc_resp_off, chunk, out->response, sizeof(out->response));
        st.euicc_resp_off += chunk;
        size_t left = st.euicc_resp_len - st.euicc_resp_off;
        if (left > 0u) {
            out->sw1 = 0x61;
            out->sw2 = static_cast<int32_t>((left > 255u) ? 0x00u : left);
        } else {
            out->sw1 = 0x90;
            out->sw2 = 0x00;
        }
    }

    bool mock_pdp_is_ims_locked(int s, const struct dijun_ril_pdp_item_wire &it) const
    {
        if (it.pcscf_prim[0] != '\0' || it.pcscf_sec[0] != '\0') return true;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (slots_[s].pdp_meta[i].used && slots_[s].pdp_meta[i].cid == it.cid) {
                return slots_[s].pdp_meta[i].is_ims_or_emergency;
            }
        }
        return false;
    }

    void mock_upsert_pdp_locked(int s, const struct dijun_ril_pdp_item_wire &item,
                                const char *apn, int32_t apn_bmp, bool is_ims)
    {
        auto &lst = slots_[s].pdp_list;
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t pos = cnt;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (lst.items[i].cid == item.cid) { pos = i; break; }
        }
        if (pos >= DIJUN_RIL_MAX_PDP_ITEMS) pos = DIJUN_RIL_MAX_PDP_ITEMS - 1u;
        lst.items[pos] = item;
        if (pos == cnt && cnt < DIJUN_RIL_MAX_PDP_ITEMS) cnt++;
        lst.count = cnt;
        size_t mpos = DIJUN_RIL_MAX_PDP_ITEMS;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (slots_[s].pdp_meta[i].used && slots_[s].pdp_meta[i].cid == item.cid) { mpos = i; break; }
            if (!slots_[s].pdp_meta[i].used && mpos == DIJUN_RIL_MAX_PDP_ITEMS) mpos = i;
        }
        if (mpos == DIJUN_RIL_MAX_PDP_ITEMS) mpos = DIJUN_RIL_MAX_PDP_ITEMS - 1u;
        slots_[s].pdp_meta[mpos].used = true;
        slots_[s].pdp_meta[mpos].cid = item.cid;
        slots_[s].pdp_meta[mpos].apn_bmp = apn_bmp;
        slots_[s].pdp_meta[mpos].is_ims_or_emergency = is_ims;
        copy_str(slots_[s].pdp_meta[mpos].apn, sizeof(slots_[s].pdp_meta[mpos].apn), apn ? apn : "");
    }

    void mock_remove_pdp_locked(int s, int32_t cid)
    {
        auto &lst = slots_[s].pdp_list;
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t out_n = 0;
        for (uint32_t i = 0; i < cnt; ++i) {
            if (lst.items[i].cid == cid) continue;
            if (out_n != i) lst.items[out_n] = lst.items[i];
            out_n++;
        }
        for (uint32_t j = out_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
            memset(&lst.items[j], 0, sizeof(lst.items[j]));
        }
        lst.count = out_n;
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            if (slots_[s].pdp_meta[i].used && slots_[s].pdp_meta[i].cid == cid) {
                slots_[s].pdp_meta[i] = SlotState::MockPdpMeta{};
            }
        }
    }

    void mock_clear_all_pdps_locked(int s)
    {
        memset(&slots_[s].pdp_list, 0, sizeof(slots_[s].pdp_list));
        for (size_t i = 0; i < DIJUN_RIL_MAX_PDP_ITEMS; ++i) {
            slots_[s].pdp_meta[i] = SlotState::MockPdpMeta{};
        }
    }

    void mock_clear_all_pdps(int s)
    {
        pthread_mutex_lock(&mu_);
        mock_clear_all_pdps_locked(s);
        pthread_mutex_unlock(&mu_);
    }

    void mock_seed_default_pdp(int s)
    {
        struct dijun_ril_pdp_item_wire item {};
        item.cid = (s == 0) ? 1 : 2;
        item.active = 2;
        item.mtu = (s == 0) ? 1500 : 1460;
        item.pdu_session_id = item.cid;
        copy_str(item.type, sizeof(item.type), "IPV4V6");
        snprintf(item.net_port_name, sizeof(item.net_port_name), "ccmni%d", s);
        copy_str(item.address, sizeof(item.address),
                 (s == 0) ? "192.0.2.17/24 2001:db8:1234::17/64"
                          : "198.51.100.23/24 2001:db8:5678::23/64");
        copy_str(item.dns, sizeof(item.dns), "198.51.100.53 2001:db8:8088::a");
        copy_str(item.gateway, sizeof(item.gateway), "192.0.2.1 fe80::1");
        pthread_mutex_lock(&mu_);
        mock_upsert_pdp_locked(s, item, "cmnet", 1, false);
        pthread_mutex_unlock(&mu_);
    }

    void mock_teardown_non_ims_pdps(int s)
    {
        if (s < 0 || s > 1) return;
        struct dijun_ril_pdp_list_msg kept_ev {};
        kept_ev.base.slot_id = s;
        uint32_t torn = 0;
        pthread_mutex_lock(&mu_);
        auto &lst = slots_[s].pdp_list;
        uint32_t cnt = (lst.count <= DIJUN_RIL_MAX_PDP_ITEMS) ? lst.count : DIJUN_RIL_MAX_PDP_ITEMS;
        uint32_t kept_n = 0;
        for (uint32_t i = 0; i < cnt; ++i) {
            const auto it = lst.items[i];
            if (it.active == 0) continue;
            if (mock_pdp_is_ims_locked(s, it)) {
                if (kept_n != i) lst.items[kept_n] = it;
                kept_ev.items[kept_n] = it;
                kept_n++;
            } else {
                torn++;
                for (size_t mi = 0; mi < DIJUN_RIL_MAX_PDP_ITEMS; ++mi) {
                    if (slots_[s].pdp_meta[mi].used && slots_[s].pdp_meta[mi].cid == it.cid) {
                        slots_[s].pdp_meta[mi] = SlotState::MockPdpMeta{};
                    }
                }
            }
        }
        for (uint32_t j = kept_n; j < DIJUN_RIL_MAX_PDP_ITEMS; ++j) {
            memset(&lst.items[j], 0, sizeof(lst.items[j]));
        }
        lst.count = kept_n;
        kept_ev.count = kept_n;
        old_pdp_teardown_count_ += static_cast<int32_t>(torn);
        pthread_mutex_unlock(&mu_);
        if (torn > 0 && hub_) {
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &kept_ev, sizeof(kept_ev));
        }
    }

    void init_ready_slot(int s, const char *imsi, const char *iccid, const char *op_l,
                         const char *op_s, const char *op_n, int rsrp, int rsrq, int sinr)
    {
        slots_[s].sim_state = kSimReady;
        slots_[s].sim_type = 2;
        slots_[s].reg_status = 1;
        slots_[s].radio_tech = kTechNr;
        copy_str(slots_[s].imsi, sizeof(slots_[s].imsi), imsi);
        copy_str(slots_[s].iccid, sizeof(slots_[s].iccid), iccid);
        copy_str(slots_[s].op_long, sizeof(slots_[s].op_long), op_l);
        copy_str(slots_[s].op_short, sizeof(slots_[s].op_short), op_s);
        copy_str(slots_[s].op_num, sizeof(slots_[s].op_num), op_n);
        slots_[s].nr_rsrp = rsrp;
        slots_[s].nr_rsrq = rsrq;
        slots_[s].nr_sinr = sinr;
        slots_[s].ims_registered = bridge_ims_is_enabled();
        slots_[s].ims_reg_tech = 2;
        slots_[s].smsc_tosca = 145;
        copy_str(slots_[s].smsc_addr, sizeof(slots_[s].smsc_addr), "+00000000000");
    }

    int32_t mock_atomic_dds_switch(int new_slot, bool is_temp_call, bool restore_primary)
    {
        if (new_slot < 0 || new_slot > 1) return kHrilErrInvalidParameter;
        pthread_mutex_lock(&dds_mtx_);
        pthread_mutex_lock(&mu_);
        int old_slot = active_dds_slot_;
        int32_t fail_slot = inject_dds_fail_slot_;
        int32_t saved_primary = primary_dds_slot_;
        pthread_mutex_unlock(&mu_);

        if (old_slot != new_slot) {
            mock_teardown_non_ims_pdps(old_slot);
        }

        if (fail_slot == new_slot) {
            /* Deterministic fault injection: roll back to old_slot without advancing active_dds_slot_ */
            pthread_mutex_lock(&mu_);
            active_dds_slot_ = old_slot;
            primary_dds_slot_ = saved_primary;
            pthread_mutex_unlock(&mu_);
            pthread_mutex_unlock(&dds_mtx_);
            return kHrilErrGenericFailure;
        }

        struct dijun_ril_pdp_list_msg nev {};
        bool emit_new = false;
        pthread_mutex_lock(&mu_);
        if (!is_temp_call && !restore_primary) {
            primary_dds_slot_ = new_slot;
        }
        active_dds_slot_ = new_slot;
        dds_switch_seq_++;
        netdev_refresh_count_++;
        if (slots_[new_slot].sim_state == kSimReady && slots_[new_slot].radio_state != 0 &&
            (is_temp_call || restore_primary)) {
            struct dijun_ril_pdp_item_wire item {};
            item.cid = (new_slot == 0) ? 1 : 2;
            item.active = 2;
            item.mtu = (new_slot == 0) ? 1500 : 1460;
            item.pdu_session_id = item.cid;
            copy_str(item.type, sizeof(item.type), "IPV4V6");
            snprintf(item.net_port_name, sizeof(item.net_port_name), "ccmni%d", new_slot);
            copy_str(item.address, sizeof(item.address),
                     (new_slot == 0) ? "192.0.2.17/24 2001:db8:1234::17/64"
                                     : "198.51.100.23/24 2001:db8:5678::23/64");
            copy_str(item.dns, sizeof(item.dns), "198.51.100.53 2001:db8:8088::a");
            copy_str(item.gateway, sizeof(item.gateway), "192.0.2.1 fe80::1");
            mock_upsert_pdp_locked(new_slot, item, "cmnet", 1, false);
            nev = slots_[new_slot].pdp_list;
            nev.base = {new_slot, 0, 0, kHrilErrSuccess};
            emit_new = true;
        }
        pthread_mutex_unlock(&mu_);
        pthread_mutex_unlock(&dds_mtx_);
        if (emit_new && hub_) {
            hub_->BroadcastEvent(DIJUN_RIL_EVT_DATA_CALL_CHANGED, &nev, sizeof(nev));
        }
        return kHrilErrSuccess;
    }

    void mock_on_voice_call_dds(int call_slot, bool in_call)
    {
        if (call_slot < 0 || call_slot > 1) return;
        if (in_call) {
            if (call_slot != active_dds_slot_ && slots_[call_slot].sim_state == kSimReady) {
                if (!temp_call_dds_active_) {
                    primary_dds_slot_ = active_dds_slot_;
                }
                temp_call_dds_active_ = true;
                mock_atomic_dds_switch(call_slot, true, false);
            }
        } else {
            if (temp_call_dds_active_ && call_slot == active_dds_slot_ &&
                !slots_[call_slot].call_active && !slots_[call_slot].ims_call_active) {
                temp_call_dds_active_ = false;
                mock_atomic_dds_switch(primary_dds_slot_, false, true);
            }
        }
    }

    BridgeHub *hub_;
    pthread_mutex_t mu_;
    pthread_mutex_t dds_mtx_;
    int32_t inject_dds_fail_slot_ = -1;
    char baseband_[96] = "MOLY.NR17.R2.MP8.T800.OS4.0.5.0";
    SlotState slots_[2]{};
    int32_t primary_dds_slot_ = 0;
    int32_t active_dds_slot_ = 0;
    bool temp_call_dds_active_ = false;
    int32_t dds_switch_seq_ = 0;
    int32_t old_pdp_teardown_count_ = 0;
    int32_t netdev_refresh_count_ = 0;
    int32_t fast_recamp_pulse_count_ = 0;
    int32_t last_recamp_ms_ = 0;
    int32_t deadzone_backoff_sec_ = 0;
    int32_t sim_hotplug_recovery_count_[2] = {0, 0};
};

/* ============================================================================
 * Top-Level Orchestration & Socket Loop
 * ============================================================================ */

struct BridgeConfig {
    const char *sock_path = DIJUN_RIL_SOCKET_PATH;
    const char *audio_sock = nullptr;
    const char *at_dev = nullptr;
    const char *rild_ready_file = nullptr;
    const char *screen_status_path = nullptr;
    int64_t screen_debounce_ms = -1;
    bool mock_mode = false;
    bool mock_absent = false;
    bool no_aidl = false;
    bool spawn_rild = false;
    bool allow_self_uid = false;
    bool deny_all_uids = false;
};

static constexpr int64_t kRildFastProbeIntervalMs = 250;
static constexpr const char *kDefaultRildReadyMirror = "/dev/.dijun_rild.ready";

void resolve_rild_ready_paths(const BridgeConfig &cfg,
                              char *primary_out, size_t primary_cap,
                              char *mirror_out, size_t mirror_cap)
{
    if (primary_out && primary_cap > 0) primary_out[0] = '\0';
    if (mirror_out && mirror_cap > 0) mirror_out[0] = '\0';

    if (cfg.rild_ready_file && cfg.rild_ready_file[0]) {
        if (primary_out && primary_cap > 0) {
            snprintf(primary_out, primary_cap, "%s", cfg.rild_ready_file);
        }
        return;
    }
    if (cfg.sock_path && cfg.sock_path[0] && primary_out && primary_cap > 0) {
        const char *slash = strrchr(cfg.sock_path, '/');
        if (slash && slash > cfg.sock_path) {
            size_t dlen = static_cast<size_t>(slash - cfg.sock_path);
            snprintf(primary_out, primary_cap, "%.*s/.dijun_rild.ready",
                     static_cast<int>(dlen), cfg.sock_path);
        } else {
            snprintf(primary_out, primary_cap, ".dijun_rild.ready");
        }
        if (mirror_out && mirror_cap > 0 && strcmp(cfg.sock_path, DIJUN_RIL_SOCKET_PATH) == 0) {
            snprintf(mirror_out, mirror_cap, "%s", kDefaultRildReadyMirror);
        }
    }
}

void clear_rild_ready_marker(const char *path)
{
    if (!path || !path[0]) return;
    struct stat st {};
    if (lstat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            RIL_LOGW("[RILD-READY] refuse unlink directory %s", path);
            return;
        }
        (void)unlink(path);
    }
}

int write_rild_ready_marker(const char *path, int64_t boot_ms, const char *status)
{
    if (!path || !path[0]) return -EINVAL;
    struct stat st {};
    if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        RIL_LOGW("[RILD-READY] refuse overwrite directory %s", path);
        return -EISDIR;
    }
    if (!ensure_parent_dir(path)) {
        return -errno;
    }
    char tmp_path[560];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, static_cast<long>(getpid()));
    if (tn <= 0 || static_cast<size_t>(tn) >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(tmp_path);

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    char body[256];
    int blen = snprintf(body, sizeof(body),
                        "ready=1\nboot_ms=%lld\nmodem=1\nnetwork=1\nstatus=%s\npid=%ld\n",
                        static_cast<long long>(boot_ms),
                        (status && status[0]) ? status : "aidl_bound",
                        static_cast<long>(getpid()));
    int rc = 0;
    if (blen <= 0 || static_cast<size_t>(blen) >= sizeof(body)) {
        rc = -EOVERFLOW;
    } else {
        ssize_t off = 0;
        while (off < blen) {
            ssize_t nw = write(fd, body + off, static_cast<size_t>(blen - off));
            if (nw < 0) {
                if (errno == EINTR) continue;
                rc = -errno;
                break;
            }
            off += nw;
        }
    }
    if (rc == 0) {
        (void)fsync(fd);
    }
    close(fd);
    if (rc != 0) {
        (void)unlink(tmp_path);
        return rc;
    }
    (void)chmod(tmp_path, 0644);
    if (rename(tmp_path, path) != 0) {
        int rerr = -errno;
        (void)unlink(tmp_path);
        return rerr;
    }
    return 0;
}

pid_t maybe_spawn_mtkfusionrild()
{
    const char *rild_bin = "/vendor/bin/hw/mtkfusionrild";
    if (access(rild_bin, X_OK) != 0) {
        RIL_LOGW("spawn skipped: %s not executable (errno=%d)", rild_bin, errno);
        return -1;
    }
    pid_t pid = -1;
    const char *argv[] = {rild_bin, "-l", "libmtk-ril.so", nullptr};
    int rc = posix_spawn(&pid, rild_bin, nullptr, nullptr,
                         const_cast<char *const *>(argv), environ);
    if (rc != 0) {
        RIL_LOGW("posix_spawn %s failed: %d", rild_bin, rc);
        return -1;
    }
    if (pid > 0) {
        RIL_LOGI("spawned mtkfusionrild pid=%d", static_cast<int>(pid));
    }
    return pid;
}

int build_backend_status(const BridgeConfig &cfg, AidlRadioV3Client &aidl, AtChannelEngine &at,
                         MockSimEngine &mock, T2RfAndSarMonitor &hw_mon, pid_t rild_pid,
                         const struct dijun_ril_req_base &rb,
                         struct dijun_ril_backend_status_msg *out)
{
    memset(out, 0, sizeof(*out));
    out->base = {rb.slot_id, rb.ril_serial, rb.ril_request, kHrilErrSuccess};
    out->rild_pid = static_cast<int32_t>(rild_pid);
    hw_mon.FillStatus(out, aidl.GetSarBackoff());

    if (cfg.mock_mode || cfg.mock_absent) {
        out->backend_mode = DIJUN_BACKEND_MOCK;
        out->radio_state[0] = mock.GetRadioState(0);
        out->radio_state[1] = mock.GetRadioState(1);
        out->sim_state[0] = mock.GetSimState(0);
        out->sim_state[1] = mock.GetSimState(1);
        copy_str(out->baseband, sizeof(out->baseband), mock.GetBaseband());
        copy_str(out->imei, sizeof(out->imei), mock.GetImei(0));
        copy_str(out->imei_slot1, sizeof(out->imei_slot1), mock.GetImei(1));
        if (clamp_slot(rb.slot_id) == 1) {
            copy_str(out->imei, sizeof(out->imei), mock.GetImei(1));
        }
        return 0;
    }
    if (aidl.IsRoutable(monotonic_ms())) {
        out->backend_mode = DIJUN_BACKEND_AIDL_V3;
        out->aidl_ready = 1;
        out->at_ready = at.IsReady() ? 1 : 0;
        if (at.IsReady()) {
            at.CopyDevPath(out->at_dev_path, sizeof(out->at_dev_path));
        }
        aidl.GetTelemetry(out->radio_state, out->sim_state, out->baseband, sizeof(out->baseband),
                          out->imei, sizeof(out->imei),
                          out->imei_slot1, sizeof(out->imei_slot1));
        if (at.IsReady() && (!out->baseband[0] || !out->imei[0])) {
            int32_t at_radio[2]{}, at_sim[2]{};
            char at_dev[64]{}, at_bb[96]{}, at_imei[32]{};
            at.GetTelemetry(at_radio, at_sim, at_dev, sizeof(at_dev),
                            at_bb, sizeof(at_bb), at_imei, sizeof(at_imei));
            if (!out->baseband[0] && at_bb[0]) {
                copy_str(out->baseband, sizeof(out->baseband), at_bb);
            }
            if (!out->imei[0] && at_imei[0]) {
                copy_str(out->imei, sizeof(out->imei), at_imei);
            }
            if (!out->imei_slot1[0] && out->imei[0]) {
                copy_str(out->imei_slot1, sizeof(out->imei_slot1), out->imei);
            }
        }
        return 0;
    }
    if (at.IsReady()) {
        out->backend_mode = DIJUN_BACKEND_AT_DIRECT;
        out->aidl_ready = 0;
        out->at_ready = 1;
        at.GetTelemetry(out->radio_state, out->sim_state, out->at_dev_path, sizeof(out->at_dev_path),
                        out->baseband, sizeof(out->baseband), out->imei, sizeof(out->imei));
        copy_str(out->imei_slot1, sizeof(out->imei_slot1), out->imei);
        return 0;
    }
    out->backend_mode = DIJUN_BACKEND_UNAVAILABLE;
    return 0;
}

enum class BridgeRouteDecision {
    kMock,
    kRawAt,
    kAidl,
    kAtDirect,
    kUnavailable,
};

BridgeRouteDecision select_bridge_route(const BridgeConfig &cfg,
                                        AidlRadioV3Client &aidl,
                                        AtChannelEngine &at,
                                        uint16_t opcode,
                                        int64_t now_ms)
{
    if (cfg.mock_mode || cfg.mock_absent) {
        return BridgeRouteDecision::kMock;
    }
    if (opcode == DIJUN_RIL_OP_RAW_AT_EXEC) {
        if (!at.CheckDeviceFresh() || !at.IsReady()) {
            (void)at.TryOpen(cfg.at_dev);
        }
        if (at.IsReady()) {
            return BridgeRouteDecision::kRawAt;
        }
        if (!cfg.no_aidl && aidl.IsRoutable(now_ms)) {
            return BridgeRouteDecision::kAidl;
        }
        return BridgeRouteDecision::kUnavailable;
    }
    if (!cfg.no_aidl && aidl.IsRoutable(now_ms)) {
        return BridgeRouteDecision::kAidl;
    }
    if (!cfg.no_aidl && aidl.IsReady()) {
        if (AidlRadioV3Client::is_aidl_pinned_ims_op(opcode) ||
            AidlRadioV3Client::is_pdp_ctrl_op(opcode)) {
            return BridgeRouteDecision::kAidl;
        }
        if (AidlRadioV3Client::is_sms_or_ack_op(opcode) && !at.IsResponsive(now_ms)) {
            return BridgeRouteDecision::kAidl;
        }
    }
    if (!cfg.no_aidl && opcode == DIJUN_RIL_OP_SEND_IMS_SMS) {
        return BridgeRouteDecision::kUnavailable;
    }
    if (at.CheckDeviceFresh() && at.IsReady() && at.IsResponsive(now_ms)) {
        return BridgeRouteDecision::kAtDirect;
    }
    return BridgeRouteDecision::kUnavailable;
}

int run_bridge(const BridgeConfig &cfg)
{
    if (!ensure_parent_dir(cfg.sock_path)) {
        RIL_LOGE("cannot create parent dir for %s (errno=%d)", cfg.sock_path, errno);
        return 1;
    }
    (void)unlink(cfg.sock_path);

    char rild_ready_primary[512];
    char rild_ready_mirror[512];
    resolve_rild_ready_paths(cfg, rild_ready_primary, sizeof(rild_ready_primary),
                             rild_ready_mirror, sizeof(rild_ready_mirror));
    clear_rild_ready_marker(rild_ready_primary);
    clear_rild_ready_marker(rild_ready_mirror);
    bool rild_ready_emitted = false;
    auto emit_rild_ready = [&](int64_t now_ms, const char *status) {
        int prc_w = 0;
        if (rild_ready_primary[0]) {
            prc_w = write_rild_ready_marker(rild_ready_primary, now_ms, status);
        }
        if (rild_ready_mirror[0] && strcmp(rild_ready_mirror, rild_ready_primary) != 0) {
            (void)write_rild_ready_marker(rild_ready_mirror, now_ms, status);
        }
        if (prc_w == 0) {
            rild_ready_emitted = true;
            RIL_LOGI("[RILD-READY] emitted primary=%s mirror=%s status=%s boot_ms=%lld",
                     rild_ready_primary[0] ? rild_ready_primary : "none",
                     rild_ready_mirror[0] ? rild_ready_mirror : "none",
                     status, static_cast<long long>(now_ms));
        } else {
            RIL_LOGW("[RILD-READY] write failed path=%s rc=%d", rild_ready_primary, prc_w);
        }
    };

    int listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listen_fd < 0) {
        RIL_LOGE("socket failed: %d", errno);
        return 1;
    }

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) >= sizeof(addr.sun_path)) {
        RIL_LOGE("socket path too long: %s", cfg.sock_path);
        close(listen_fd);
        return 1;
    }
    copy_str(addr.sun_path, sizeof(addr.sun_path), cfg.sock_path);
    if (bind(listen_fd, reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd, 16) != 0) {
        RIL_LOGE("bind/listen %s failed: %d", cfg.sock_path, errno);
        close(listen_fd);
        return 1;
    }
    (void)chmod(cfg.sock_path, 0660);

    uid_t allowed_uids[3] = {0u, 1001u, 3032u};
    size_t allowed_cnt = cfg.deny_all_uids ? 0u : 3u;
    int allow_self_uid = (!cfg.deny_all_uids && cfg.allow_self_uid) ? 1 : 0;

    BridgeHub hub;
    if (cfg.audio_sock && cfg.audio_sock[0]) {
        hub.SetAudioSockPath(cfg.audio_sock);
    } else if (const char *env_audio = getenv("DIJUN_AUDIO_SOCKET")) {
        if (env_audio[0]) hub.SetAudioSockPath(env_audio);
    }

    AidlRadioV3Client aidl(&hub);
    const char *eff_scr_path = "/data/vendor/dijun/perf_daemon.status";
    if (cfg.screen_status_path) {
        eff_scr_path = cfg.screen_status_path;
    } else if (const char *env_scr = getenv("DIJUN_RIL_SCREEN_STATUS_PATH")) {
        eff_scr_path = env_scr;
    }
    aidl.SetScreenStatusPath(eff_scr_path);
    int64_t eff_deb_ms = 2000;
    if (cfg.screen_debounce_ms >= 0) {
        eff_deb_ms = cfg.screen_debounce_ms;
    } else if (const char *env_deb = getenv("DIJUN_RIL_SCREEN_DEBOUNCE_MS")) {
        if (env_deb[0]) eff_deb_ms = static_cast<int64_t>(strtoll(env_deb, nullptr, 10));
    }
    aidl.SetScreenDebounceMs(eff_deb_ms);
    auto open_scr_inotify = [&](const char *path, const char **out_base) -> int {
        if (out_base) *out_base = nullptr;
        if (!path || !path[0] || AidlRadioV3Client::has_dotdot_component(path)) return -1;
        const char *sl = strrchr(path, '/');
        if (!sl || sl <= path || sl[1] == '\0') return -1;
        char sdir[256]{};
        size_t dlen = static_cast<size_t>(sl - path);
        if (dlen >= sizeof(sdir)) return -1;
        memcpy(sdir, path, dlen);
        sdir[dlen] = '\0';
        int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd < 0) return -1;
        if (inotify_add_watch(fd, sdir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE) < 0) {
            close(fd);
            return -1;
        }
        if (out_base) *out_base = sl + 1;
        return fd;
    };
    int scr_inotify_fd = -1;
    const char *scr_base_name = nullptr;
    if (!cfg.mock_mode && !cfg.mock_absent) {
        scr_inotify_fd = open_scr_inotify(eff_scr_path, &scr_base_name);
    }
    AtChannelEngine at(&hub);
    MockSimEngine mock(&hub, cfg.mock_absent);
    T2RfAndSarMonitor hw_mon;
    pid_t rild_pid = -1;

    AidlRadioV3Client::AtFallbackOps fb_ops{};
    fb_ops.ctx = &at;
    fb_ops.get_imsi = [](void *ctx, int slot, char *out_imsi, size_t cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetImsi(slot, out_imsi, cap)
                   : false;
    };
    fb_ops.sim_io = [](void *ctx, int slot, const struct dijun_ril_sim_io_req &req,
                       int32_t *out_sw1, int32_t *out_sw2, char *out_hex, size_t hex_cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecSimIo(slot, req, out_sw1, out_sw2, out_hex, hex_cap)
                   : false;
    };
    fb_ops.sim_lock = [](void *ctx, int slot, const struct dijun_ril_sim_lock_req &req,
                         int32_t *out_status) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecSimLock(slot, req, out_status)
                   : false;
    };
    fb_ops.get_meid = [](void *ctx, int slot, char *out_meid, size_t cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetMeid(slot, out_meid, cap)
                   : false;
    };
    fb_ops.get_smsc = [](void *ctx, int slot, int32_t *out_tosca, char *out_addr, size_t cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetSmsc(slot, out_tosca, out_addr, cap)
                   : false;
    };
    fb_ops.get_iccid = [](void *ctx, int slot, char *out_iccid, size_t cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetIccid(slot, out_iccid, cap)
                   : false;
    };
    fb_ops.get_imei = [](void *ctx, int slot, char *out_imei, size_t cap) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetImei(slot, out_imei, cap)
                   : false;
    };
    fb_ops.ims_at_set_switch = [](void *ctx, int slot, bool enable, int *out_eims_rc, int *out_cireg_rc) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecImsAtSetSwitch(slot, enable, out_eims_rc, out_cireg_rc)
                   : false;
    };
    fb_ops.ims_at_query_reg = [](void *ctx, int slot, int32_t *out_reg, int32_t *out_ext) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecImsAtQueryReg(slot, out_reg, out_ext)
                   : false;
    };
    fb_ops.send_sms = [](void *ctx, int slot, const char *smsc_pdu, const char *pdu,
                         bool expect_more, int32_t *out_msg_ref, int32_t *out_err) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecSendSms(slot, smsc_pdu, pdu, expect_more, out_msg_ref, out_err)
                   : false;
    };
    fb_ops.send_sms_ack = [](void *ctx, int slot, bool success, int32_t cause) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecSendSmsAck(slot, success, cause)
                   : false;
    };
    fb_ops.exec_modem_ims_cfg_at = [](void *ctx, int slot, bool nas_fallback, bool include_cgatt) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecModemImsAndNasCfg(slot, nas_fallback, include_cgatt)
                   : false;
    };
    fb_ops.set_cb_config = [](void *ctx, int slot, const struct dijun_ril_set_cb_config_req &req) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecSetCbConfig(slot, req)
                   : false;
    };
    fb_ops.get_cb_config = [](void *ctx, int slot, struct dijun_ril_cb_config_item_wire *out_items,
                              uint32_t max_items, uint32_t *out_count) -> bool {
        auto *eng = static_cast<AtChannelEngine *>(ctx);
        return (eng && eng->CheckDeviceFresh() && eng->IsResponsive(monotonic_ms()))
                   ? eng->ExecGetCbConfig(slot, out_items, max_items, out_count)
                   : false;
    };
    aidl.SetAtFallbackOps(fb_ops);

    bool init_sar_changed = false;
    bool init_sar_near = false;
    int32_t init_sar_lvl = 0;
    hw_mon.Refresh(&init_sar_changed, &init_sar_near, &init_sar_lvl);
    if (!cfg.mock_mode && !cfg.mock_absent) {
        if (cfg.spawn_rild) {
            rild_pid = maybe_spawn_mtkfusionrild();
        }
        if (!cfg.no_aidl) {
            (void)aidl.TryProbe();
            at.SetSkipImsAtInit(aidl.HasXmIms(0));
            if (init_sar_changed) {
                aidl.ApplySarState(init_sar_near, init_sar_lvl);
            }
            if (aidl.IsModemAndNetworkReady()) {
                emit_rild_ready(monotonic_ms(), "aidl_bound");
            }
        }
        (void)at.TryOpen(cfg.at_dev);
    } else if (cfg.mock_mode && cfg.rild_ready_file && cfg.rild_ready_file[0]) {
        emit_rild_ready(monotonic_ms(), "mock_bound");
    }

    RIL_LOGI("build=%s listening on %s mode=%s aidl=%d at=%d deny_all=%d u4_canary=%d",
             kRilBridgeBuildId, cfg.sock_path,
             (cfg.mock_mode ? "mock" : (cfg.mock_absent ? "mock-absent" : "live")),
             aidl.IsReady() ? 1 : 0, at.IsReady() ? 1 : 0, cfg.deny_all_uids ? 1 : 0,
             u4_modem_gpl2_canary_enabled() ? 1 : 0);

    int clients[kMaxClients];
    for (size_t i = 0; i < kMaxClients; ++i) clients[i] = -1;

    uint8_t payload[DIJUN_SC_MAX_INLINE];
    int64_t last_probe_ms = monotonic_ms();
    int64_t last_rild_probe_ms = last_probe_ms;
    int64_t last_hw_poll_ms = last_probe_ms;
    int64_t last_screen_poll_ms = 0;

    while (!g_stop) {
        struct pollfd pfds[2 + kMaxClients];
        size_t n_pfds = 0;
        pfds[n_pfds++] = {listen_fd, POLLIN, 0};
        size_t inotify_idx = SIZE_MAX;
        if (scr_inotify_fd >= 0) {
            inotify_idx = n_pfds;
            pfds[n_pfds++] = {scr_inotify_fd, POLLIN, 0};
        }
        size_t client_pfd_start = n_pfds;
        for (size_t i = 0; i < kMaxClients; ++i) {
            if (clients[i] >= 0) pfds[n_pfds++] = {clients[i], POLLIN, 0};
        }

        int poll_ms = 200;
        if (!cfg.mock_mode && !cfg.mock_absent && rild_ready_emitted && !aidl.HasPendingRequests()) {
            if (aidl.IsScreenOffPowerSaveSteady() && scr_inotify_fd >= 0) {
                poll_ms = 5000;
            } else if (aidl.IsScreenOffIdle()) {
                poll_ms = 500;
            }
        }
        int prc = poll(pfds, static_cast<nfds_t>(n_pfds), poll_ms);
        if (prc < 0 && errno != EINTR) {
            break;
        }

        bool scr_notified = false;
        if (prc > 0 && inotify_idx != SIZE_MAX) {
            if (pfds[inotify_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close(scr_inotify_fd);
                scr_inotify_fd = -1;
                scr_notified = true;
            } else if (pfds[inotify_idx].revents & POLLIN) {
                alignas(struct inotify_event) char ibuf[1024];
                bool watch_lost = false;
                ssize_t nr;
                while ((nr = read(scr_inotify_fd, ibuf, sizeof(ibuf))) > 0) {
                    size_t off = 0;
                    while (off + sizeof(struct inotify_event) <= static_cast<size_t>(nr)) {
                        const auto *ev = reinterpret_cast<const struct inotify_event *>(ibuf + off);
                        size_t step = sizeof(struct inotify_event) + ev->len;
                        if (step == 0 || off + step > static_cast<size_t>(nr)) break;
                        if (ev->mask & IN_IGNORED) watch_lost = true;
                        if (ev->len > 0 && scr_base_name && strcmp(ev->name, scr_base_name) == 0) {
                            scr_notified = true;
                        }
                        off += step;
                    }
                }
                if (watch_lost) {
                    close(scr_inotify_fd);
                    scr_inotify_fd = -1;
                    scr_notified = true;
                }
            }
        }

        if (rild_pid > 0) {
            int st = 0;
            pid_t w = waitpid(rild_pid, &st, WNOHANG);
            if (w == rild_pid) {
                RIL_LOGW("mtkfusionrild exited status=0x%x", st);
                rild_pid = -1;
            }
        }

        int64_t now = monotonic_ms();
        if (!cfg.mock_mode && !cfg.mock_absent) {
            AidlRadioV3Client::ExpiredRequest expired[8];
            size_t n_exp = aidl.SweepTimeouts(now, expired, 8);
            for (size_t ei = 0; ei < n_exp; ++ei) {
                const auto &er = expired[ei];
                if (AidlRadioV3Client::is_aidl_pinned_ims_op(er.req_hdr.opcode) ||
                    AidlRadioV3Client::is_pdp_ctrl_op(er.req_hdr.opcode)) {
                    struct dijun_ril_resp_base eb {
                        er.slot, er.ril_serial, er.ril_request, kHrilErrRadioNotAvailable
                    };
                    (void)hub.SendResp(er.client_fd, er.req_hdr.seq_id, er.req_hdr.opcode, 0, &eb, sizeof(eb));
                    continue;
                }
                if ((!at.CheckDeviceFresh() || !at.IsReady()) && !at.IsCircuitTripped(now)) {
                    (void)at.TryOpen(cfg.at_dev);
                }
                if (at.IsResponsive(now)) {
                    RIL_LOGW("AIDL RPC timeout op=0x%x slot=%d -> transparent AT fallback",
                             er.req_hdr.opcode, er.slot);
                    (void)at.Dispatch(er.client_fd, er.req_hdr, er.payload);
                } else {
                    struct dijun_ril_resp_base eb {
                        er.slot, er.ril_serial, er.ril_request, kHrilErrRadioNotAvailable
                    };
                    (void)hub.SendResp(er.client_fd, er.req_hdr.seq_id, er.req_hdr.opcode, 0, &eb, sizeof(eb));
                }
            }
            if (!cfg.no_aidl && !rild_ready_emitted &&
                (now - last_rild_probe_ms) >= kRildFastProbeIntervalMs) {
                last_rild_probe_ms = now;
                (void)aidl.TryProbe();
                if (aidl.IsModemAndNetworkReady()) {
                    emit_rild_ready(now, "aidl_bound");
                }
            }
            if (!at.CheckDeviceFresh() && (now - last_probe_ms) >= kReprobeIntervalMs) {
                (void)at.TryOpen(cfg.at_dev);
            }
            if ((now - last_probe_ms) >= kReprobeIntervalMs) {
                last_probe_ms = now;
                if (!cfg.no_aidl && (!aidl.IsReady() || !aidl.AllSevenRegistered())) {
                    (void)aidl.TryProbe();
                }
                if (!cfg.no_aidl) {
                    if (!rild_ready_emitted && aidl.IsModemAndNetworkReady()) {
                        emit_rild_ready(now, "aidl_bound");
                    } else if (rild_ready_emitted && !aidl.IsModemAndNetworkReady()) {
                        rild_ready_emitted = false;
                        clear_rild_ready_marker(rild_ready_primary);
                        clear_rild_ready_marker(rild_ready_mirror);
                        RIL_LOGW("[RILD-READY] cleared marker after AIDL modem/network disconnect");
                    }
                    at.SetSkipImsAtInit(aidl.HasXmIms(0));
                }
                if (!at.IsReady()) {
                    (void)at.TryOpen(cfg.at_dev);
                }
                if (scr_inotify_fd < 0) {
                    scr_inotify_fd = open_scr_inotify(eff_scr_path, &scr_base_name);
                }
            }
            const bool scr_steady = (aidl.IsScreenOffPowerSaveSteady() && scr_inotify_fd >= 0);
            const int64_t scr_poll_int = scr_steady ? 5000 : 500;
            if (scr_notified || (now - last_screen_poll_ms) >= scr_poll_int) {
                last_screen_poll_ms = now;
                aidl.PollScreenStatusFile(now);
            }
            const int64_t hw_poll_int = scr_steady ? 15000 : (aidl.IsScreenOffIdle() ? 5000 : 1000);
            if ((now - last_hw_poll_ms) >= hw_poll_int) {
                last_hw_poll_ms = now;
                bool sar_changed = false;
                bool sar_near = false;
                int32_t sar_lvl = 0;
                hw_mon.Refresh(&sar_changed, &sar_near, &sar_lvl);
                if (sar_changed && !cfg.no_aidl && aidl.IsReady()) {
                    aidl.ApplySarState(sar_near, sar_lvl);
                }
            }
            aidl.MaybePeriodicRegSync(now);
            aidl.SweepIdleLogicalChannels(now);
            at.ProcessPendingCmti();
        }

        if (prc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                uid_t peer_uid = static_cast<uid_t>(-1);
                pid_t peer_pid = -1;
                int cred_rc = dijun_sc_check_peercred(
                    cfd, allowed_uids, allowed_cnt, allow_self_uid, &peer_uid, &peer_pid);
                if (cred_rc != 0) {
                    RIL_LOGW("rejected client on peercred uid=%u pid=%d rc=%d",
                             static_cast<unsigned>(peer_uid), static_cast<int>(peer_pid), cred_rc);
                    close(cfd);
                } else if (hub.AddClient(cfd)) {
                    for (size_t i = 0; i < kMaxClients; ++i) {
                        if (clients[i] < 0) { clients[i] = cfd; break; }
                    }
                    if (!cfg.mock_mode && !cfg.mock_absent && !cfg.no_aidl && aidl.IsRoutable(now)) {
                        aidl.TriggerInitialRegSync(0);
                        if (aidl.GetCachedSimState(1) == kSimReady) {
                            aidl.TriggerInitialRegSync(1);
                        }
                        aidl.SchedulePostConnectSync(now);
                    }
                    if (bridge_ims_is_enabled()) {
                        if (cfg.mock_mode) mock.ReplayCachedIms(cfd);
                        else if (!cfg.mock_absent) {
                            aidl.ReplayCachedIms(cfd);
                            if (at.IsReady()) at.ReplayCachedIms(cfd);
                        }
                    }
                } else {
                    close(cfd);
                }
            }
        }

        for (size_t pi = client_pfd_start; pi < n_pfds; ++pi) {
            if (!(pfds[pi].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            int cfd = pfds[pi].fd;
            struct dijun_sc_hdr40 hdr {};
            int fds[DIJUN_SC_MAX_FDS];
            for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) fds[k] = -1;
            int rc = dijun_sc_recv(cfd, &hdr, payload, sizeof(payload), fds, nullptr);
            for (size_t k = 0; k < DIJUN_SC_MAX_FDS; ++k) {
                if (fds[k] >= 0) close(fds[k]);
            }
            if (rc != 0 || (pfds[pi].revents & (POLLHUP | POLLERR))) {
                aidl.OnClientDisconnect(cfd);
                mock.OnClientDisconnect(cfd);
                for (size_t i = 0; i < kMaxClients; ++i) {
                    if (clients[i] == cfd) clients[i] = -1;
                }
                hub.CloseClient(cfd);
                continue;
            }
            if (hdr.subsys != DIJUN_SC_SUBSYS_RIL) {
                continue;
            }

            if (hdr.opcode == DIJUN_RIL_OP_GET_BACKEND_STATUS) {
                bool sar_changed = false, sar_near = false;
                int32_t sar_lvl = 0;
                hw_mon.Refresh(&sar_changed, &sar_near, &sar_lvl);
                if (!cfg.mock_mode && !cfg.mock_absent) {
                    if (sar_changed && !cfg.no_aidl && aidl.IsReady()) {
                        aidl.ApplySarState(sar_near, sar_lvl);
                    }
                    (void)at.CheckDeviceFresh();
                }
                struct dijun_ril_req_base rb {};
                if (hdr.payload_len >= sizeof(rb)) memcpy(&rb, payload, sizeof(rb));
                struct dijun_ril_backend_status_msg bm {};
                build_backend_status(cfg, aidl, at, mock, hw_mon, rild_pid, rb, &bm);
                (void)hub.SendResp(cfd, hdr.seq_id, hdr.opcode, 0, &bm, sizeof(bm));
                continue;
            }

            switch (select_bridge_route(cfg, aidl, at, hdr.opcode, now)) {
            case BridgeRouteDecision::kMock:
                (void)mock.Dispatch(cfd, hdr, payload);
                break;
            case BridgeRouteDecision::kRawAt:
                (void)at.Dispatch(cfd, hdr, payload);
                break;
            case BridgeRouteDecision::kAidl: {
                bool should_fallback = false;
                (void)aidl.Dispatch(cfd, hdr, payload, &should_fallback);
                if (should_fallback) {
                    if (!AidlRadioV3Client::is_aidl_pinned_ims_op(hdr.opcode) &&
                        !AidlRadioV3Client::is_non_degrading_query_op(hdr.opcode) &&
                        !AidlRadioV3Client::is_pdp_ctrl_op(hdr.opcode)) {
                        if ((!at.CheckDeviceFresh() || !at.IsReady()) && !at.IsCircuitTripped(now)) {
                            (void)at.TryOpen(cfg.at_dev);
                        }
                        if (at.IsResponsive(now)) {
                            (void)at.Dispatch(cfd, hdr, payload);
                            break;
                        }
                    }
                    struct dijun_ril_req_base rb {};
                    if (hdr.payload_len >= sizeof(rb)) memcpy(&rb, payload, sizeof(rb));
                    struct dijun_ril_resp_base eb {
                        clamp_slot(rb.slot_id), rb.ril_serial, rb.ril_request, kHrilErrCmdSendFailure
                    };
                    (void)hub.SendResp(cfd, hdr.seq_id, hdr.opcode, 0, &eb, sizeof(eb));
                }
                break;
            }
            case BridgeRouteDecision::kAtDirect:
                (void)at.Dispatch(cfd, hdr, payload);
                break;
            case BridgeRouteDecision::kUnavailable: {
                struct dijun_ril_req_base rb {};
                if (hdr.payload_len >= sizeof(rb)) memcpy(&rb, payload, sizeof(rb));
                if (hdr.opcode == DIJUN_RIL_OP_HELLO) {
                    struct dijun_ril_scalar_msg m {};
                    m.base = {clamp_slot(rb.slot_id), rb.ril_serial, rb.ril_request, kHrilErrSuccess};
                    m.value0 = 1;
                    m.value1 = DIJUN_BACKEND_UNAVAILABLE;
                    (void)hub.SendResp(cfd, hdr.seq_id, hdr.opcode, 0, &m, sizeof(m));
                } else {
                    struct dijun_ril_resp_base eb {
                        clamp_slot(rb.slot_id), rb.ril_serial, rb.ril_request, kHrilErrRadioNotAvailable
                    };
                    (void)hub.SendResp(cfd, hdr.seq_id, hdr.opcode, 0, &eb, sizeof(eb));
                }
                break;
            }
            }
        }
    }

    for (size_t i = 0; i < kMaxClients; ++i) {
        if (clients[i] >= 0) {
            hub.CloseClient(clients[i]);
        }
    }
    at.Close();
    aidl.Shutdown();
    if (rild_pid > 0) {
        (void)kill(rild_pid, SIGTERM);
        (void)waitpid(rild_pid, nullptr, 0);
    }
    if (scr_inotify_fd >= 0) {
        close(scr_inotify_fd);
    }
    close(listen_fd);
    (void)unlink(cfg.sock_path);
    clear_rild_ready_marker(rild_ready_primary);
    clear_rild_ready_marker(rild_ready_mirror);
    return 0;
}

} // namespace

#ifndef DIJUN_RIL_BRIDGE_NO_MAIN
int main(int argc, char **argv)
{
    BridgeConfig cfg{};
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--audio-sock") == 0 && i + 1 < argc) {
            cfg.audio_sock = argv[++i];
        } else if (strcmp(argv[i], "--at-dev") == 0 && i + 1 < argc) {
            cfg.at_dev = argv[++i];
        } else if (strcmp(argv[i], "--rild-ready-file") == 0 && i + 1 < argc) {
            cfg.rild_ready_file = argv[++i];
        } else if (strncmp(argv[i], "--rild-ready-file=", 18) == 0) {
            cfg.rild_ready_file = argv[i] + 18;
        } else if (strcmp(argv[i], "--screen-status-path") == 0 && i + 1 < argc) {
            cfg.screen_status_path = argv[++i];
        } else if (strncmp(argv[i], "--screen-status-path=", 21) == 0) {
            cfg.screen_status_path = argv[i] + 21;
        } else if (strcmp(argv[i], "--screen-debounce-ms") == 0 && i + 1 < argc) {
            cfg.screen_debounce_ms = static_cast<int64_t>(strtoll(argv[++i], nullptr, 10));
        } else if (strncmp(argv[i], "--screen-debounce-ms=", 21) == 0) {
            cfg.screen_debounce_ms = static_cast<int64_t>(strtoll(argv[i] + 21, nullptr, 10));
        } else if (strcmp(argv[i], "--mock") == 0) {
            cfg.mock_mode = true;
        } else if (strcmp(argv[i], "--mock-absent") == 0) {
            cfg.mock_absent = true;
        } else if (strcmp(argv[i], "--no-aidl") == 0) {
            cfg.no_aidl = true;
        } else if (strcmp(argv[i], "--spawn-mtkfusionrild") == 0) {
            cfg.spawn_rild = true;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg.allow_self_uid = true;
        } else if (strcmp(argv[i], "--deny-all-uids-test") == 0) {
            cfg.deny_all_uids = true;
        }
    }

    struct sigaction sa {};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGTERM, &sa, nullptr);
    struct sigaction ign {};
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    (void)sigaction(SIGPIPE, &ign, nullptr);

    return run_bridge(cfg);
}
#endif /* DIJUN_RIL_BRIDGE_NO_MAIN */
