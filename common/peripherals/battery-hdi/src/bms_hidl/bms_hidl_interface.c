/* SPDX-License-Identifier: Apache-2.0
 * Independent OHOS musl implementation of libbms_hidl_interface.so for Xiaomi 15S Pro (dijun).
 *
 * R4P10-W1 Single-Writer Convergence:
 *   - ZERO direct write-mode opens to /sys/class/xm_power/ or /sys/class/power_supply/!
 *   - All write-side charging controls (soc_control, chrg_enable, iin/iin_thermal,
 *     ichg_limit/ichg_ilmit, vterm_dec/basp_coul_vdec/smart_fv, turbo_charge_status,
 *     hpcd recharge_from_charge_done, usb_not_charging, charge_temp_limit) are delegated
 *     exclusively over AF_UNIX SOCK_STREAM /dev/unix/socket/dijun/pd_jeita.v1, reusing the
 *     pre-whitelisted W39_UID_BATTERY_EXTRA_HOST (5001) SO_PEERCRED policy in dijun_pd_jeita_guard.
 *   - Read-only telemetry queries delegate to dijun_battery_ro_sample() + strictly O_RDONLY
 *     sysfs reads (eliminates dual-writer race & Enforcing=1 sysfs write denials).
 *
 * Exact ABI verified against donor libbms_hidl_interface.so (5 unversioned C symbols):
 *   PowerHidlGetState, PowerHidlSetState, PowerHidlFactoryTest,
 *   PowerHidlGetBatteryInfo, BuckOcpThreshold
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../dijun_battery_ro.h"
#include "../compat-include/hilog_compat.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define BMS_TAG "dijun-bms-hidl"
#define BMS_OUT_CAP 1024U
#define BMS_PD_JEITA_SOCK_REL "/dev/unix/socket/dijun/pd_jeita.v1"
#define BMS_IPC_CONNECT_TIMEOUT_MS 300
#define BMS_IPC_IO_TIMEOUT_MS 500

static pthread_mutex_t g_bms_state_mtx = PTHREAD_MUTEX_INITIALIZER;
static int g_turbo_status = 1;
static int g_batt_status_val = 0;
static int g_hpcd_sfcs_state = 0;
static int g_hpcd_recharge_state = 1;
static bool g_logged_banner = false;
static char g_close_scheme[32] = "";
static int64_t g_wls_refresh_ms = -1000LL;

#define BMS_VTERM_SLOTS 16U
struct bms_vterm_slot {
    char key[24];
    int mv;
};
static pthread_mutex_t g_vterm_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct bms_vterm_slot g_vterm_slots[BMS_VTERM_SLOTS];
static size_t g_vterm_slot_cnt = 0U;

static int64_t bms_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void log_banner_once(void)
{
    pthread_mutex_lock(&g_bms_state_mtx);
    if (!g_logged_banner) {
        g_logged_banner = true;
        pthread_mutex_unlock(&g_bms_state_mtx);
        DIJUN_LOGI(BMS_TAG, "vdi-build: dijun-bms-hidl r4p10-w1 single-writer pd_jeita.v1 ready");
        return;
    }
    pthread_mutex_unlock(&g_bms_state_mtx);
}

static void write_fail_str(char *buf)
{
    if (buf != NULL) {
        memcpy(buf, "fail;", 6);
    }
}

static bool bms_path_is_canonical_safe(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }
    for (const char *p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
    }
    return true;
}

static bool bms_resolve_sock_path(char *out, size_t cap)
{
    if (out == NULL || cap < 64U) {
        return false;
    }
#ifdef DIJUN_HOST_TEST
    const char *sr = dijun_battery_ro_get_sysroot();
    if (sr != NULL && sr[0] != '\0' && strcmp(sr, "/") != 0) {
        int n = snprintf(out, cap, "%s%s", sr, BMS_PD_JEITA_SOCK_REL);
        return (n > 0 && (size_t)n < cap);
    }
#endif
    int n = snprintf(out, cap, "%s", BMS_PD_JEITA_SOCK_REL);
    return (n > 0 && (size_t)n < cap);
}

static int bms_read_sysfs_ro_str(const char *rel, char *out, size_t cap)
{
    if (rel == NULL || out == NULL || cap < 2U || strstr(rel, "..") != NULL) {
        return -EINVAL;
    }
    char full[PATH_MAX];
    const char *sr = dijun_battery_ro_get_sysroot();
    int n;
    if (sr != NULL && sr[0] != '\0' && strcmp(sr, "/") != 0) {
        n = snprintf(full, sizeof(full), "%s/sys/%s", sr, rel);
    } else {
        n = snprintf(full, sizeof(full), "/sys/%s", rel);
    }
    if (n <= 0 || (size_t)n >= sizeof(full)) {
        return -ENAMETOOLONG;
    }
    int fd = open(full, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t got = 0U;
    while (got + 1U < cap) {
        ssize_t r = read(fd, out + got, cap - 1U - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            return -err;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    out[got] = '\0';
    while (got > 0U && (out[got - 1U] == '\n' || out[got - 1U] == '\r' ||
                        out[got - 1U] == ' ' || out[got - 1U] == '\t')) {
        out[--got] = '\0';
    }
    return 0;
}

static int bms_read_sysfs_ro_i64(const char *rel, int64_t *out_val)
{
    char buf[64];
    if (out_val == NULL) return -EINVAL;
    int rc = bms_read_sysfs_ro_str(rel, buf, sizeof(buf));
    if (rc != 0 || buf[0] == '\0') return (rc == 0) ? -ENODATA : rc;
    char *endp = NULL;
    errno = 0;
    long long v = strtoll(buf, &endp, 10);
    if (errno != 0 || endp == buf) return -EINVAL;
    *out_val = (int64_t)v;
    return 0;
}

/* Single-writer AF_UNIX SOCK_STREAM roundtrip to dijun_pd_jeita_guard (/dev/unix/socket/dijun/pd_jeita.v1).
 * Strictly zero direct /sys writes; bounded non-blocking connect/send/recv + symlink/FIFO refusal. */
static int bms_ipc_roundtrip(const char *req_line, char *resp_buf, size_t resp_cap)
{
    if (req_line == NULL || resp_buf == NULL || resp_cap < 16U) {
        return -EINVAL;
    }
    char sock_path[256];
    if (!bms_resolve_sock_path(sock_path, sizeof(sock_path)) ||
        !bms_path_is_canonical_safe(sock_path)) {
        return -EINVAL;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return -ENOENT;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int crc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (crc != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            int err = errno;
            close(fd);
            return -err;
        }
        int64_t cdeadline = bms_mono_ms() + BMS_IPC_CONNECT_TIMEOUT_MS;
        bool connected = false;
        for (;;) {
            int64_t rem = cdeadline - bms_mono_ms();
            if (rem <= 0) break;
            struct pollfd cpfd;
            cpfd.fd = fd;
            cpfd.events = POLLOUT;
            cpfd.revents = 0;
            int pr = poll(&cpfd, 1, (int)rem);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                connected = true;
            }
            break;
        }
        if (!connected) {
            close(fd);
            return -ETIMEDOUT;
        }
    }

    const size_t req_len = strlen(req_line);
    size_t sent = 0U;
    const int64_t io_deadline = bms_mono_ms() + BMS_IPC_IO_TIMEOUT_MS;
    while (sent < req_len) {
        ssize_t w = send(fd, req_line + sent, req_len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = io_deadline - bms_mono_ms();
            if (rem <= 0) {
                close(fd);
                return -ETIMEDOUT;
            }
            struct pollfd wpfd;
            wpfd.fd = fd;
            wpfd.events = POLLOUT;
            wpfd.revents = 0;
            int pr = poll(&wpfd, 1, (int)rem);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) continue;
                close(fd);
                return -ETIMEDOUT;
            }
            if ((wpfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(fd);
                return -EPIPE;
            }
            continue;
        }
        close(fd);
        return -EIO;
    }

    size_t got = 0U;
    bool got_eol = false;
    while (got + 1U < resp_cap) {
        ssize_t r = recv(fd, resp_buf + got, resp_cap - 1U - got, MSG_DONTWAIT);
        if (r > 0) {
            for (ssize_t i = 0; i < r; ++i) {
                if (resp_buf[got + (size_t)i] == '\0') {
                    close(fd);
                    return -EPROTO;
                }
                if (resp_buf[got + (size_t)i] == '\n') {
                    resp_buf[got + (size_t)i] = '\0';
                    got_eol = true;
                    break;
                }
            }
            got += (size_t)r;
            if (got_eol) break;
            continue;
        }
        if (r == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int64_t rem = io_deadline - bms_mono_ms();
            if (rem <= 0) {
                close(fd);
                return -ETIMEDOUT;
            }
            struct pollfd rpfd;
            rpfd.fd = fd;
            rpfd.events = POLLIN;
            rpfd.revents = 0;
            int pr = poll(&rpfd, 1, (int)rem);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) continue;
                close(fd);
                return -ETIMEDOUT;
            }
            if ((rpfd.revents & (POLLERR | POLLNVAL)) != 0) {
                close(fd);
                return -EIO;
            }
            if ((rpfd.revents & POLLHUP) != 0 && (rpfd.revents & POLLIN) == 0) break;
            continue;
        }
        close(fd);
        return -EIO;
    }
    close(fd);
    if (!got_eol) {
        return -EPROTO;
    }
    return 0;
}

static int bms_ipc_expect_ok(const char *req_line)
{
    char resp[192];
    memset(resp, 0, sizeof(resp));
    int rc = bms_ipc_roundtrip(req_line, resp, sizeof(resp));
    if (rc != 0) {
        return 1;
    }
    if (strncmp(resp, "OK ", 3) == 0 || strcmp(resp, "OK") == 0) {
        return 0;
    }
    return 1;
}

static int map_donor_charger_type_code(const DijunBatteryRoSnapshot *snap)
{
    if (snap->plugged_type == 0) {
        return 0;
    }
    if (snap->charge_type == 3 || snap->charge_type == 6) {
        return 10; /* Super quick charge code */
    }
    if (snap->charge_type == 2 || snap->charge_type == 5) {
        return 12; /* Quick charge code */
    }
    return 5; /* Standard 5V charger */
}

static int32_t read_cycle_count_ro(void)
{
    static const char *const kCyclePaths[4] = {
        "class/power_supply/battery/cycle_count",
        "class/power_supply/bms/cycle_count",
        "class/xm_power/fg_master/cycle_count",
        "class/xm_power/fuelgauge/strategy_fg/cycle_count",
    };
    int64_t v = 0;
    for (size_t i = 0U; i < 4U; ++i) {
        if (bms_read_sysfs_ro_i64(kCyclePaths[i], &v) == 0 && v >= 0) {
            return (int32_t)v;
        }
    }
    return 0;
}

static bool bms_contains_ci(const char *hay, const char *needle)
{
    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return false;
    }
    const size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

#define BMS_UI_SOH_MAX_LEAD_PCT 10

/* Strictly parse the first unsigned decimal percentage (1..100) from a regular
 * sysfs attribute (O_NOFOLLOW + S_ISREG, rejects truncation, embedded NUL,
 * signs, trailing non-whitespace characters, and out-of-range values). */
static bool bms_read_sysfs_ro_first_pct(const char *rel, int32_t *out_pct)
{
    if (rel == NULL || out_pct == NULL || strstr(rel, "..") != NULL) {
        return false;
    }
    char full[PATH_MAX];
    const char *sr = dijun_battery_ro_get_sysroot();
    int n;
    if (sr != NULL && sr[0] != '\0' && strcmp(sr, "/") != 0) {
        n = snprintf(full, sizeof(full), "%s/sys/%s", sr, rel);
    } else {
        n = snprintf(full, sizeof(full), "/sys/%s", rel);
    }
    if (n <= 0 || (size_t)n >= sizeof(full)) {
        return false;
    }
    int fd = open(full, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    char buf[128];
    size_t got = 0U;
    bool truncated = false;
    for (;;) {
        if (got >= sizeof(buf)) {
            truncated = true;
            break;
        }
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    if (truncated || got == 0U || memchr(buf, '\0', got) != NULL) {
        return false;
    }
    char zbuf[129];
    memcpy(zbuf, buf, got);
    zbuf[got] = '\0';
    const char *p = zbuf;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 10);
    if (errno != 0 || endp == p || (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        v < 1UL || v > 100UL) {
        return false;
    }
    *out_pct = (int32_t)v;
    return true;
}

/* Prefer HyperOS UI SOH (fg_master/ui_soh[0], never soh_new which bq27z561
 * probe hardcodes to 100 without reading 0x007B). Since HMOS does not write
 * back 0x007B, cap any positive lead over BQ27Z561 hardware-smoothed SOH to
 * BMS_UI_SOH_MAX_LEAD_PCT (10%) without ever pulling ui_soh upward or reacting
 * to instantaneous non-FFC FCC dips. */
static int32_t bms_read_soh_pct_ro_ex(const DijunBatteryRoSnapshot *snap, bool *out_from_gauge)
{
    static const char *const kRawSohPaths[3] = {
        "class/xm_power/fg_master/soh",
        "class/power_supply/bms/soh",
        "class/power_supply/battery/soh",
    };
    int32_t ui_soh = 0;
    const bool has_ui = bms_read_sysfs_ro_first_pct("class/xm_power/fg_master/ui_soh", &ui_soh);
    int32_t raw_soh = 0;
    bool has_raw = false;
    for (size_t i = 0U; i < 3U; ++i) {
        if (bms_read_sysfs_ro_first_pct(kRawSohPaths[i], &raw_soh)) {
            has_raw = true;
            break;
        }
    }
    if (has_ui) {
        if (out_from_gauge != NULL) {
            *out_from_gauge = true;
        }
        if (has_raw && ui_soh > raw_soh + BMS_UI_SOH_MAX_LEAD_PCT) {
            return raw_soh + BMS_UI_SOH_MAX_LEAD_PCT;
        }
        return ui_soh;
    }
    if (has_raw) {
        if (out_from_gauge != NULL) {
            *out_from_gauge = true;
        }
        return raw_soh;
    }
    if (out_from_gauge != NULL) {
        *out_from_gauge = false;
    }
    int32_t hp = (snap != NULL) ? snap->battery_health_pct : 100;
    if (hp < 0) hp = 0;
    if (hp > 100) hp = 100;
    return hp;
}

static int32_t bms_read_soh_pct_ro(const DijunBatteryRoSnapshot *snap)
{
    return bms_read_soh_pct_ro_ex(snap, NULL);
}

static int32_t bms_read_aligned_fcc_mah(const DijunBatteryRoSnapshot *snap)
{
    if (snap == NULL) {
        return 0;
    }
    bool from_gauge = false;
    int32_t soh = bms_read_soh_pct_ro_ex(snap, &from_gauge);
    if (from_gauge && snap->charge_design_mah > 0 && soh >= 1 && soh <= 100 &&
        soh != snap->battery_health_pct) {
        return (int32_t)(((int64_t)snap->charge_design_mah * (int64_t)soh + 50LL) / 100LL);
    }
    return snap->charge_full_mah;
}

static bool bms_parse_vterm_val(const char *val, const char *ns_pfx,
                                char *out_key, size_t key_cap, int *out_mv)
{
    if (val == NULL || ns_pfx == NULL || out_key == NULL || key_cap < 24U ||
        out_mv == NULL || val[0] == '\0') {
        return false;
    }
    if (isdigit((unsigned char)val[0]) && strchr(val, ' ') == NULL) {
        char *endp = NULL;
        errno = 0;
        long mv = strtol(val, &endp, 10);
        if (errno != 0 || endp == val || *endp != '\0' || mv < 0L || mv > 200L) {
            return false;
        }
        snprintf(out_key, key_cap, "%s*", ns_pfx);
        *out_mv = (int)mv;
        return true;
    }
    char mode[20];
    size_t mlen = 0U;
    bool has_alpha = false;
    const char *p = val;
    while (*p != '\0' && *p != ' ') {
        unsigned char c = (unsigned char)*p;
        if (mlen >= 16U || !(isalnum(c) || c == '_')) {
            return false;
        }
        if (isalpha(c)) {
            has_alpha = true;
        }
        mode[mlen++] = (char)tolower(c);
        ++p;
    }
    mode[mlen] = '\0';
    if (mlen == 0U || !has_alpha || *p != ' ') {
        return false;
    }
    while (*p == ' ') {
        ++p;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    long mv = strtol(p, &endp, 10);
    if (errno != 0 || endp == p || *endp != '\0' || mv < 0L || mv > 200L) {
        return false;
    }
    snprintf(out_key, key_cap, "%s%s", ns_pfx, mode);
    *out_mv = (int)mv;
    return true;
}

static int bms_set_vterm_dec(const char *ns_pfx, const char *val)
{
    char key[24];
    int mv = 0;
    if (!bms_parse_vterm_val(val, ns_pfx, key, sizeof(key), &mv)) {
        return 1;
    }
    pthread_mutex_lock(&g_vterm_mtx);
    size_t slot_idx = BMS_VTERM_SLOTS;
    size_t zero_idx = BMS_VTERM_SLOTS;
    for (size_t i = 0U; i < g_vterm_slot_cnt; ++i) {
        if (strcmp(g_vterm_slots[i].key, key) == 0) {
            slot_idx = i;
            break;
        }
        if (g_vterm_slots[i].mv == 0 && zero_idx == BMS_VTERM_SLOTS) {
            zero_idx = i;
        }
    }
    if (slot_idx == BMS_VTERM_SLOTS && g_vterm_slot_cnt >= BMS_VTERM_SLOTS &&
        zero_idx == BMS_VTERM_SLOTS && mv > 0) {
        pthread_mutex_unlock(&g_vterm_mtx);
        return 1;
    }
    int max_mv = mv;
    for (size_t i = 0U; i < g_vterm_slot_cnt; ++i) {
        if (i == slot_idx) {
            continue;
        }
        if (g_vterm_slots[i].mv > max_mv) {
            max_mv = g_vterm_slots[i].mv;
        }
    }
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "SET smart_fv %d\n", max_mv);
    int rc = bms_ipc_expect_ok(cmd);
    if (rc == 0) {
        if (slot_idx < g_vterm_slot_cnt) {
            g_vterm_slots[slot_idx].mv = mv;
        } else if (mv > 0) {
            size_t dst = (g_vterm_slot_cnt < BMS_VTERM_SLOTS) ? g_vterm_slot_cnt++ : zero_idx;
            snprintf(g_vterm_slots[dst].key, sizeof(g_vterm_slots[dst].key), "%s", key);
            g_vterm_slots[dst].mv = mv;
        }
    }
    pthread_mutex_unlock(&g_vterm_mtx);
    return rc;
}

__attribute__((visibility("default")))
int PowerHidlGetState(const char *attr, char *buf)
{
    log_banner_once();
    if (attr == NULL || buf == NULL || attr[0] == '\0') {
        write_fail_str(buf);
        return 1;
    }

    while (*attr != '\0' && isspace((unsigned char)*attr)) {
        attr++;
    }
    if (*attr == '\0') {
        write_fail_str(buf);
        return 1;
    }

    /* Prefix handler for "hpcd <subkey>" queries from libbatterycare_base.z.so */
    if (strncasecmp(attr, "hpcd", 4) == 0 && (attr[4] == '\0' || isspace((unsigned char)attr[4]))) {
        const char *sub = attr + 4;
        while (*sub != '\0' && isspace((unsigned char)*sub)) {
            sub++;
        }
        int val = 0;
        pthread_mutex_lock(&g_bms_state_mtx);
        if (strncasecmp(sub, "recharge_from_charge_done", 25) == 0) {
            val = g_hpcd_recharge_state;
        } else {
            val = g_hpcd_sfcs_state;
        }
        pthread_mutex_unlock(&g_bms_state_mtx);
        snprintf(buf, BMS_OUT_CAP, "%d", val);
        return 0;
    }

    if (strcasecmp(attr, "soc_control") == 0) {
        char resp[192];
        memset(resp, 0, sizeof(resp));
        if (bms_ipc_roundtrip("GET soc_control\n", resp, sizeof(resp)) == 0 &&
            strncmp(resp, "OK ", 3) == 0) {
            int s = 0, mn = 0, mx = 100, en = 0;
            if (sscanf(resp + 3, "%d %d %d %d", &s, &mn, &mx, &en) == 4) {
                snprintf(buf, BMS_OUT_CAP, "%d %d %d %d", s, mn, mx, en);
                return 0;
            }
        }
        DijunBatteryRoSnapshot snap;
        (void)dijun_battery_ro_sample(&snap);
        int en = (snap.charge_limit_pct >= 50 && snap.charge_limit_pct < 100) ? 1 : 0;
        int mn = (en != 0 && snap.charge_limit_pct > 5) ? (snap.charge_limit_pct - 5) : 0;
        snprintf(buf, BMS_OUT_CAP, "%d %d %d %d", en, mn, snap.charge_limit_pct, en);
        return 0;
    }

    if (strcasecmp(attr, "ndc_vstep") == 0 || strcasecmp(attr, "basp_ndc_vstep") == 0) {
        /* XRING O1 smart_fv operates in exact 1 mV integer steps (0..200 mV);
         * CalcVtermRoundDec((target - 1) / step * step + step) preserves 1 mV accuracy. */
        snprintf(buf, BMS_OUT_CAP, "1");
        return 0;
    }

    if (strcasecmp(attr, "vterm_dec") == 0 || strcasecmp(attr, "dc_vterm_dec") == 0 ||
        strcasecmp(attr, "nondc_vterm_dec") == 0 || strcasecmp(attr, "basp_coul_vdec") == 0 ||
        strcasecmp(attr, "smart_fv") == 0) {
        char resp[128];
        memset(resp, 0, sizeof(resp));
        if (bms_ipc_roundtrip("GET smart_fv\n", resp, sizeof(resp)) == 0 &&
            strncmp(resp, "OK ", 3) == 0) {
            int mv = 0;
            if (sscanf(resp + 3, "%d", &mv) == 1 && mv >= 0 && mv <= 200) {
                snprintf(buf, BMS_OUT_CAP, "%d", mv);
                return 0;
            }
        }
        snprintf(buf, BMS_OUT_CAP, "0");
        return 0;
    }

    DijunBatteryRoSnapshot snap;
    (void)dijun_battery_ro_sample(&snap);

    if (strcasecmp(attr, "batt_rated_fcc") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.charge_design_mah);
        return 0;
    }
    if (strcasecmp(attr, "batt_cur_fcc") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", bms_read_aligned_fcc_mah(&snap));
        return 0;
    }
    if (strcasecmp(attr, "batt_cycle") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", read_cycle_count_ro());
        return 0;
    }
    if (strcasecmp(attr, "batt_rm") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.charged_mah);
        return 0;
    }
    if (strcasecmp(attr, "batt_qmax") == 0) {
        int64_t qmax = 0;
        if (bms_read_sysfs_ro_i64("class/xm_power/fg_master/qmax", &qmax) == 0 && qmax > 0) {
            int32_t qm = (qmax >= 100000) ? (int32_t)(qmax / 1000) : (int32_t)qmax;
            snprintf(buf, BMS_OUT_CAP, "%d", qm);
        } else {
            snprintf(buf, BMS_OUT_CAP, "%d", snap.charge_design_mah);
        }
        return 0;
    }
    if (strcasecmp(attr, "capacity") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.capacity);
        return 0;
    }
    if (strcasecmp(attr, "vbat") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.voltage_uv);
        return 0;
    }
    if (strcasecmp(attr, "ibat") == 0 || strcasecmp(attr, "current_raw") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.current_now_ua);
        return 0;
    }
    if (strcasecmp(attr, "ibus") == 0 || strcasecmp(attr, "dc_ibus") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.plugged_max_curr_ua);
        return 0;
    }
    if (strcasecmp(attr, "vsys") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.voltage_uv / 1000);
        return 0;
    }
    if (strcasecmp(attr, "batt_temp") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.temperature_tenth_c);
        return 0;
    }
    if (strcasecmp(attr, "batt_brand") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%s", snap.present ? "SWD" : "UNKNOWN");
        return 0;
    }
    if (strcasecmp(attr, "batt_removed") == 0 ||
        strcasecmp(attr, "bcyc_batt_removed") == 0 ||
        strcasecmp(attr, "bcyc_ft_remind") == 0) {
        snprintf(buf, BMS_OUT_CAP, "0");
        return 0;
    }
    if (strcasecmp(attr, "batt_rated_vol") == 0 || strcasecmp(attr, "vterm_design") == 0) {
        int64_t vmax = 0;
        if (bms_read_sysfs_ro_i64("class/power_supply/battery/voltage_max", &vmax) == 0 && vmax > 0) {
            int32_t uv = (vmax < 20000) ? (int32_t)(vmax * 1000) : (int32_t)vmax;
            snprintf(buf, BMS_OUT_CAP, "%d", uv);
        } else {
            snprintf(buf, BMS_OUT_CAP, "4580000");
        }
        return 0;
    }
    if (strcasecmp(attr, "charge_status") == 0) {
        char st_buf[64];
        if (bms_read_sysfs_ro_str("class/power_supply/battery/status", st_buf, sizeof(st_buf)) == 0 &&
            st_buf[0] != '\0') {
            snprintf(buf, BMS_OUT_CAP, "%s", st_buf);
        } else {
            snprintf(buf, BMS_OUT_CAP, "Discharging");
        }
        return 0;
    }
    if (strcasecmp(attr, "charge_done_status") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", (snap.charge_state == 3) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "usb_online") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", (snap.plugged_type == 1 || snap.plugged_type == 2) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "wireless_online") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", (snap.plugged_type == 3) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "mains_online") == 0) {
        /* Matches donor Mains/online & ac/online (AC/fast adapter only, distinct from USB SDP). */
        snprintf(buf, BMS_OUT_CAP, "%d", (snap.plugged_type == 1) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "charger_online") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", (snap.plugged_type != 0) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "charger_type") == 0 ||
        strcasecmp(attr, "icon_type") == 0 ||
        strcasecmp(attr, "max_power") == 0 ||
        strcasecmp(attr, "display_max_power") == 0 ||
        strcasecmp(attr, "inner_max_power") == 0) {
        if (snap.plugged_type == 3 && snap.display_power_mw < 50000) {
            int64_t usb_on = 0;
            if (bms_read_sysfs_ro_i64("class/power_supply/usb/online", &usb_on) != 0 || usb_on <= 0) {
                int64_t now_ms = bms_mono_ms();
                bool do_refresh = false;
                pthread_mutex_lock(&g_bms_state_mtx);
                if (g_wls_refresh_ms < 0 || now_ms < g_wls_refresh_ms ||
                    now_ms - g_wls_refresh_ms >= 100LL) {
                    g_wls_refresh_ms = now_ms;
                    do_refresh = true;
                }
                pthread_mutex_unlock(&g_bms_state_mtx);
                if (do_refresh) {
                    dijun_battery_ro_invalidate_telem_cache(0);
                    (void)dijun_battery_ro_sample(&snap);
                }
            }
        }
    }
    if (strcasecmp(attr, "charger_type") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", map_donor_charger_type_code(&snap));
        return 0;
    }
    if (strcasecmp(attr, "icon_type") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.icon_type);
        return 0;
    }
    if (strcasecmp(attr, "max_power") == 0 ||
        strcasecmp(attr, "display_max_power") == 0 ||
        strcasecmp(attr, "inner_max_power") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.display_power_mw);
        return 0;
    }
    if (strcasecmp(attr, "turbo_support") == 0) {
        snprintf(buf, BMS_OUT_CAP, "1");
        return 0;
    }
    if (strcasecmp(attr, "turbo_charge_status") == 0) {
        pthread_mutex_lock(&g_bms_state_mtx);
        int ts = g_turbo_status;
        pthread_mutex_unlock(&g_bms_state_mtx);
        snprintf(buf, BMS_OUT_CAP, "%d", ts);
        return 0;
    }
    if (strcasecmp(attr, "batt_status") == 0) {
        pthread_mutex_lock(&g_bms_state_mtx);
        int bs = g_batt_status_val;
        pthread_mutex_unlock(&g_bms_state_mtx);
        snprintf(buf, BMS_OUT_CAP, "%d", bs);
        return 0;
    }
    if (strcasecmp(attr, "battery_official") == 0 ||
        strcasecmp(attr, "battery_permit") == 0 ||
        strcasecmp(attr, "battery_board_status") == 0 ||
        strcasecmp(attr, "batt_nv_sn_good") == 0) {
        int64_t auth = 1;
        (void)bms_read_sysfs_ro_i64("class/xm_power/fuelgauge/strategy_fg/authentic", &auth);
        snprintf(buf, BMS_OUT_CAP, "%d", (auth == 0) ? 0 : 1);
        return 0;
    }
    if (strcasecmp(attr, "battery_aging_status") == 0 ||
        strcasecmp(attr, "battery_used_degree") == 0 ||
        strcasecmp(attr, "non_standard_charger") == 0 ||
        strcasecmp(attr, "support_ecm") == 0 ||
        strcasecmp(attr, "ecm_status") == 0 ||
        strcasecmp(attr, "support_ship_mode") == 0 ||
        strcasecmp(attr, "power_debug_enable") == 0) {
        snprintf(buf, BMS_OUT_CAP, "0");
        return 0;
    }
    if (strcasecmp(attr, "batt_cathode_type") == 0) {
        snprintf(buf, BMS_OUT_CAP, "1");
        return 0;
    }
    if (strcasecmp(attr, "battery_sn") == 0) {
        char sn[128];
        if (bms_read_sysfs_ro_str("class/xm_power/fg_master/batt_sn", sn, sizeof(sn)) == 0 &&
            sn[0] != '\0') {
            snprintf(buf, BMS_OUT_CAP, "%s", sn);
        } else {
            snprintf(buf, BMS_OUT_CAP, "DIJUN_6100_BM66");
        }
        return 0;
    }
    if (strncasecmp(attr, "batt_info", 9) == 0) {
        const char *sub = attr + 9;
        if (bms_contains_ci(sub, "sn") || bms_contains_ci(sub, "serial")) {
            char sn[128];
            if (bms_read_sysfs_ro_str("class/xm_power/fg_master/batt_sn", sn, sizeof(sn)) == 0 &&
                sn[0] != '\0') {
                snprintf(buf, BMS_OUT_CAP, "%s", sn);
            } else {
                snprintf(buf, BMS_OUT_CAP, "DIJUN_6100_BM66");
            }
        } else if (bms_contains_ci(sub, "brand") || bms_contains_ci(sub, "mfr")) {
            snprintf(buf, BMS_OUT_CAP, "%s", snap.present ? "SWD" : "UNKNOWN");
        } else if (bms_contains_ci(sub, "cycle")) {
            snprintf(buf, BMS_OUT_CAP, "%d", read_cycle_count_ro());
        } else if (bms_contains_ci(sub, "fcc") || bms_contains_ci(sub, "cap")) {
            snprintf(buf, BMS_OUT_CAP, "%d", bms_read_aligned_fcc_mah(&snap));
        } else {
            snprintf(buf, BMS_OUT_CAP, "%d", bms_read_soh_pct_ro(&snap));
        }
        return 0;
    }
    if (strcasecmp(attr, "cc_orientation") == 0) {
        int64_t cc = 0;
        (void)bms_read_sysfs_ro_i64("class/xm_power/typec/cc_orientation", &cc);
        snprintf(buf, BMS_OUT_CAP, "%d", (int)cc);
        return 0;
    }
    if (strcasecmp(attr, "pd_state") == 0) {
        int64_t ver = 0;
        (void)bms_read_sysfs_ro_i64("class/xm_power/typec/strategy_pd_auth/verified", &ver);
        snprintf(buf, BMS_OUT_CAP, "%d", (ver > 0) ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "data_role") == 0) {
        snprintf(buf, BMS_OUT_CAP, "device");
        return 0;
    }
    if (strcasecmp(attr, "adp_product_type") == 0) {
        snprintf(buf, BMS_OUT_CAP, "0");
        return 0;
    }
    if (strcasecmp(attr, "usb_not_charging") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%s", snap.usb_not_charging_active ? "STOP_SINK" : "START_SINK");
        return 0;
    }
    if (strcasecmp(attr, "wireless_tx_status") == 0 || strcasecmp(attr, "wireless_tx") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.wireless_tx_status);
        return 0;
    }
    if (strcasecmp(attr, "typec_safety") == 0) {
        const char *reason = "none";
        if (snap.typec_lpd_active && snap.typec_antiburn_active) {
            reason = "lpd_and_antiburn";
        } else if (snap.typec_lpd_active) {
            reason = "lpd_liquid";
        } else if (snap.typec_antiburn_active) {
            reason = "connector_antiburn";
        }
        snprintf(buf, BMS_OUT_CAP, "%s", reason);
        return 0;
    }
    if (strcasecmp(attr, "lpd_status") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.typec_lpd_active ? 1 : 0);
        return 0;
    }
    if (strcasecmp(attr, "antiburn_status") == 0) {
        snprintf(buf, BMS_OUT_CAP, "%d", snap.typec_antiburn_active ? 1 : 0);
        return 0;
    }
    if (strncasecmp(attr, "psy ", 4) == 0) {
        const char *p = attr + 4;
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        char node_raw[64];
        size_t nlen = 0U;
        while (*p != '\0' && !isspace((unsigned char)*p) && nlen + 1U < sizeof(node_raw)) {
            node_raw[nlen++] = *p++;
        }
        node_raw[nlen] = '\0';
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        char prop[64];
        size_t plen = 0U;
        while (*p != '\0' && !isspace((unsigned char)*p) && plen + 1U < sizeof(prop)) {
            prop[plen++] = *p++;
        }
        prop[plen] = '\0';
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        if (nlen == 0U || plen == 0U || *p != '\0' ||
            strchr(node_raw, '/') != NULL || strstr(node_raw, "..") != NULL ||
            strchr(prop, '/') != NULL || strstr(prop, "..") != NULL) {
            write_fail_str(buf);
            return 1;
        }
        char node[64];
        for (size_t i = 0U; i <= nlen; ++i) {
            node[i] = (char)tolower((unsigned char)node_raw[i]);
        }
        char rel[160];
        snprintf(rel, sizeof(rel), "class/power_supply/%s/%s", node, prop);
        char val[256];
        if (bms_read_sysfs_ro_str(rel, val, sizeof(val)) == 0 && val[0] != '\0') {
            snprintf(buf, BMS_OUT_CAP, "%s", val);
            return 0;
        }
        if (strcmp(node, "battery_gauge") == 0) {
            if (strcasecmp(prop, "soh") == 0) {
                snprintf(buf, BMS_OUT_CAP, "%d", bms_read_soh_pct_ro(&snap));
                return 0;
            }
            static const char *const kGaugeAliases[2] = { "battery", "bms" };
            for (size_t i = 0U; i < 2U; ++i) {
                snprintf(rel, sizeof(rel), "class/power_supply/%s/%s", kGaugeAliases[i], prop);
                if (bms_read_sysfs_ro_str(rel, val, sizeof(val)) == 0 && val[0] != '\0') {
                    snprintf(buf, BMS_OUT_CAP, "%s", val);
                    return 0;
                }
            }
            if (strcasecmp(prop, "cycle_count") == 0) {
                snprintf(buf, BMS_OUT_CAP, "%d", read_cycle_count_ro());
                return 0;
            }
        }
        if (strcmp(node, "battery") == 0 && strcasecmp(prop, "status") == 0) {
            snprintf(buf, BMS_OUT_CAP, "Discharging");
            return 0;
        }
        write_fail_str(buf);
        return 1;
    }

    write_fail_str(buf);
    return 1;
}

__attribute__((visibility("default")))
int PowerHidlSetState(const char *attr, const char *val)
{
    log_banner_once();
    if (attr == NULL || val == NULL || attr[0] == '\0') {
        return 1;
    }

    while (*attr != '\0' && isspace((unsigned char)*attr)) {
        attr++;
    }
    if (*attr == '\0') {
        return 1;
    }

#ifdef DIJUN_HOST_TEST
    if (strcmp(attr, "__dijun_test_sysroot") == 0) {
        dijun_battery_ro_set_sysroot(val);
        pthread_mutex_lock(&g_vterm_mtx);
        memset(g_vterm_slots, 0, sizeof(g_vterm_slots));
        g_vterm_slot_cnt = 0U;
        pthread_mutex_unlock(&g_vterm_mtx);
        pthread_mutex_lock(&g_bms_state_mtx);
        g_close_scheme[0] = '\0';
        g_wls_refresh_ms = -1000LL;
        pthread_mutex_unlock(&g_bms_state_mtx);
        return 0;
    }
#endif

    if (strcasecmp(attr, "soc_control") == 0) {
        /* Validate strictly digits + spaces to prevent IPC line injection */
        size_t vlen = strlen(val);
        if (vlen == 0U || vlen > 64U) {
            return 1;
        }
        for (size_t i = 0U; i < vlen; ++i) {
            unsigned char c = (unsigned char)val[i];
            if (!(isdigit(c) || c == ' ')) {
                return 1;
            }
        }
        char cmd[128];
        int n = snprintf(cmd, sizeof(cmd), "SET soc_control %s\n", val);
        if (n <= 0 || (size_t)n >= sizeof(cmd)) {
            return 1;
        }
        return bms_ipc_expect_ok(cmd);
    }

    if (strncasecmp(attr, "hpcd", 4) == 0 && (attr[4] == '\0' || isspace((unsigned char)attr[4]))) {
        const char *sub = attr + 4;
        while (*sub != '\0' && isspace((unsigned char)*sub)) sub++;
        int parsed = atoi(val);
        pthread_mutex_lock(&g_bms_state_mtx);
        if (strncasecmp(sub, "recharge_from_charge_done", 25) == 0) {
            g_hpcd_recharge_state = parsed;
        } else {
            g_hpcd_sfcs_state = parsed;
        }
        pthread_mutex_unlock(&g_bms_state_mtx);
        if (strncasecmp(sub, "recharge_from_charge_done", 25) == 0 && parsed != 0) {
            return bms_ipc_expect_ok("SET hpcd_recharge 1\n");
        }
        return 0;
    }

    if (strcasecmp(attr, "chrg_enable") == 0 || strcasecmp(attr, "chargestatus") == 0) {
        char *endp = NULL;
        errno = 0;
        long en = strtol(val, &endp, 10);
        if (errno != 0 || endp == val || *endp != '\0') {
            return 1;
        }
        return bms_ipc_expect_ok((en != 0L) ? "SET chrg_enable 1\n" : "SET chrg_enable 0\n");
    }

    if (strcasecmp(attr, "iin") == 0 || strcasecmp(attr, "iin_thermal") == 0) {
        char *endp = NULL;
        errno = 0;
        long ma = strtol(val, &endp, 10);
        if (errno != 0 || endp == val || *endp != '\0' || ma < 0L || ma > 16200L) {
            return 1;
        }
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SET iin_limit %ld\n", ma);
        return bms_ipc_expect_ok(cmd);
    }

    if (strcasecmp(attr, "ichg_ilmit") == 0 || strcasecmp(attr, "ichg_limit") == 0) {
        char *endp = NULL;
        errno = 0;
        long ma = strtol(val, &endp, 10);
        if (errno != 0 || endp == val || *endp != '\0' || ma < 0L || ma > 16200L) {
            return 1;
        }
        char cmd[64];
        snprintf(cmd, sizeof(cmd), "SET ichg_limit %ld\n", ma);
        return bms_ipc_expect_ok(cmd);
    }

    if (strcasecmp(attr, "vterm_dec") == 0 || strcasecmp(attr, "dc_vterm_dec") == 0 ||
        strcasecmp(attr, "nondc_vterm_dec") == 0 || strcasecmp(attr, "basp_coul_vdec") == 0 ||
        strcasecmp(attr, "smart_fv") == 0) {
        const char *ns_pfx = "";
        if (strcasecmp(attr, "nondc_vterm_dec") == 0) {
            ns_pfx = "n:";
        } else if (strcasecmp(attr, "dc_vterm_dec") == 0) {
            ns_pfx = "d:";
        }
        return bms_set_vterm_dec(ns_pfx, val);
    }

    if (strcasecmp(attr, "cccv_ichg_ratio") == 0) {
        size_t vlen = strlen(val);
        bool saw_at = false;
        if (vlen == 0U || vlen > 96U || val[0] == ',' || val[0] == '@' ||
            val[vlen - 1U] == ',' || val[vlen - 1U] == '@') {
            return 1;
        }
        for (size_t i = 0U; i < vlen; ++i) {
            unsigned char c = (unsigned char)val[i];
            if (c == '@') {
                saw_at = true;
            } else if (!(isdigit(c) || c == ',')) {
                return 1;
            }
        }
        if (!saw_at) {
            return 1;
        }
        char cmd[128];
        int n = snprintf(cmd, sizeof(cmd), "SET cccv_ichg_ratio %s\n", val);
        if (n <= 0 || (size_t)n >= sizeof(cmd)) {
            return 1;
        }
        return bms_ipc_expect_ok(cmd);
    }

    if (strcasecmp(attr, "close_scheme") == 0) {
        size_t vlen = strlen(val);
        if (vlen == 0U || vlen > 24U) {
            return 1;
        }
        for (size_t i = 0U; i < vlen; ++i) {
            unsigned char c = (unsigned char)val[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
                return 1;
            }
        }
        pthread_mutex_lock(&g_bms_state_mtx);
        snprintf(g_close_scheme, sizeof(g_close_scheme), "%s", val);
        pthread_mutex_unlock(&g_bms_state_mtx);
        return 0;
    }

    if (strcasecmp(attr, "turbo_charge_status") == 0) {
        int en = (atoi(val) != 0) ? 1 : 0;
        int rc = bms_ipc_expect_ok(en ? "SET turbo_charge_status 1\n" : "SET turbo_charge_status 0\n");
        if (rc == 0) {
            pthread_mutex_lock(&g_bms_state_mtx);
            g_turbo_status = en;
            pthread_mutex_unlock(&g_bms_state_mtx);
        }
        return rc;
    }

    if (strcasecmp(attr, "usb_not_charging") == 0) {
        if (strcasecmp(val, "stopsink") == 0 || strcmp(val, "1") == 0) {
            return bms_ipc_expect_ok("SET usb_not_charging stopsink\n");
        }
        if (strcasecmp(val, "startsink") == 0 || strcmp(val, "0") == 0) {
            return bms_ipc_expect_ok("SET usb_not_charging startsink\n");
        }
        return 1;
    }

    if (strcasecmp(attr, "wireless_tx") == 0 || strcasecmp(attr, "wireless_tx_status") == 0) {
        if (strcmp(val, "1") == 0) {
            return bms_ipc_expect_ok("SET wireless_tx 1\n");
        }
        if (strcmp(val, "0") == 0) {
            return bms_ipc_expect_ok("SET wireless_tx 0\n");
        }
        return 1;
    }

    if (strcasecmp(attr, "charge_temp_limit") == 0) {
        if (strcmp(val, "1") == 0) {
            return bms_ipc_expect_ok("SET charge_temp_limit 1\n");
        }
        if (strcmp(val, "0") == 0) {
            return bms_ipc_expect_ok("SET charge_temp_limit 0\n");
        }
        return 1;
    }

    if (strcasecmp(attr, "batt_status") == 0 || strcasecmp(attr, "thermal_reason") == 0 ||
        strcasecmp(attr, "bcyc_ft_oper") == 0) {
        pthread_mutex_lock(&g_bms_state_mtx);
        if (strcasecmp(attr, "batt_status") == 0) {
            g_batt_status_val = atoi(val);
        }
        pthread_mutex_unlock(&g_bms_state_mtx);
        return 0;
    }

    return 1;
}

__attribute__((visibility("default")))
int PowerHidlFactoryTest(const char *name, char *buf,
                         const char *arg1, const char *arg2, const char *arg3)
{
    (void)arg1;
    (void)arg2;
    (void)arg3;
    if (name == NULL || buf == NULL) {
        return 2;
    }
    snprintf(buf, BMS_OUT_CAP, "unsupported_factory_test:%s", name);
    return 1;
}

__attribute__((visibility("default")))
int PowerHidlGetBatteryInfo(int type, char *buf, int len)
{
    if (buf == NULL) {
        return 2;
    }
    if (len <= 0x7f || type < 0 || type >= 7) {
        return 3;
    }
    DijunBatteryRoSnapshot snap;
    (void)dijun_battery_ro_sample(&snap);
    switch (type) {
        case 0:
            snprintf(buf, (size_t)len, "%s", snap.present ? "SWD" : "UNKNOWN");
            return 0;
        case 1:
            snprintf(buf, (size_t)len, "%d", snap.charge_design_mah);
            return 0;
        case 2:
            snprintf(buf, (size_t)len, "%d", bms_read_aligned_fcc_mah(&snap));
            return 0;
        case 3:
            snprintf(buf, (size_t)len, "%d", read_cycle_count_ro());
            return 0;
        default:
            snprintf(buf, (size_t)len, "%d", bms_read_soh_pct_ro(&snap));
            return 0;
    }
}

__attribute__((visibility("default")))
int BuckOcpThreshold(void)
{
    return 0;
}
