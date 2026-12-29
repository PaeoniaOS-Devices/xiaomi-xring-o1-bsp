/* SPDX-License-Identifier: MIT */
/*
 * Strictly Read-Only BatteryInterface 2.0 implementation for Xiaomi 15S Pro (dijun).
 * Zero direct /sys writes; SetBatteryConfig("wireless_tx", "0"|"1") delegates via
 * /dev/unix/socket/dijun/pd_jeita.v1 (SO_PEERCRED + 0x20 interlock); all other configs
 * and SetChargingLimit remain memory-only safe no-ops.
 */

#include "battery_interface_impl.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifndef DIJUN_HOST_TEST
#include <linux/netlink.h>
#endif
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#ifdef DIJUN_HOST_TEST
#include <stdlib.h>
#endif
#include <string.h>
#include <strings.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "hilog_compat.h"

namespace OHOS {
namespace HDI {
namespace Battery {
namespace V2_0 {

namespace {
constexpr const char* kLogTag = "DijunBatteryRo";
constexpr const char* kBuildId = DIJUN_BATT_BUILD_TAG;
#ifdef DIJUN_HOST_TEST
constexpr int kHostRapidTimeoutMs = 20;
constexpr int kHostPollTimeoutMs = 40;
#endif
constexpr int32_t kTierRapidPollMs = 200;
constexpr int32_t kTierScreenOnChargingMs = 2000;
constexpr int32_t kTierScreenOnSteadyMs = 5000;
constexpr int32_t kTierScreenOffChargingMs = 10000;
constexpr int32_t kTierScreenOffFullBypassMs = 30000;
constexpr int32_t kTierScreenOffUnpluggedMs = 60000;
constexpr int64_t kMinCacheFreshMs = 500;
constexpr int64_t kMinMonitorStaleGraceMs = 1500;
constexpr int64_t kAsyncWakeThrottleMs = 100;
constexpr int64_t kLowFreqTelemetryIntervalMs = 30000;
constexpr int32_t kLowFreqVoltDeltaUv = 100000;
constexpr int64_t kUeventMinSampleIntervalMs = 150;
constexpr unsigned kUeventMaxDrainBatch = 256U;
constexpr unsigned kUeventMaxEnobufs = 8U;
constexpr unsigned kUeventMaxEintr = 16U;
constexpr int64_t kUeventReopenBackoffMs = 15000;
constexpr int64_t kPerfStatusMaxAgeSec = 660;   /* >2x STANDBY_HEARTBEAT_MS (300s) */
constexpr int64_t kGuardStatusMaxAgeSec = 180;
constexpr int64_t kStatusFutureSkewMaxSec = 60;
constexpr const char* kPerfStatusRel = "/data/vendor/dijun/perf_daemon.status";
constexpr const char* kGuardStatusRel = "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status";

int64_t MonotonicNowMs()
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

bool RealtimeNowSec(int64_t& out_sec)
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0)
        return false;
    out_sec = static_cast<int64_t>(ts.tv_sec);
    return true;
}

bool IsAsciiSpace(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool SliceEquals(const char* s, size_t len, const char* lit)
{
    const size_t llen = strlen(lit);
    return len == llen && memcmp(s, lit, llen) == 0;
}

bool SliceStartsWith(const char* s, size_t len, const char* prefix)
{
    const size_t plen = strlen(prefix);
    return len >= plen && memcmp(s, prefix, plen) == 0;
}

bool SliceContains(const char* s, size_t len, const char* needle)
{
    const size_t nlen = strlen(needle);
    if (nlen == 0)
        return true;
    if (len < nlen)
        return false;
    for (size_t i = 0; i + nlen <= len; ++i) {
        if (s[i] == needle[0] && memcmp(s + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

bool BuildDataFilePath(const char* sysroot, const char* rel, char* out, size_t cap)
{
    const size_t rel_len = strlen(rel);
    if (sysroot == nullptr || sysroot[0] == '\0' || strcmp(sysroot, "/") == 0) {
        if (rel_len >= cap)
            return false;
        memcpy(out, rel, rel_len + 1U);
        return true;
    }
    const size_t rlen = strlen(sysroot);
    if (rlen + rel_len >= cap)
        return false;
    memcpy(out, sysroot, rlen);
    memcpy(out + rlen, rel, rel_len + 1U);
    return true;
}

/* Read a bounded regular file under /data/vendor/dijun/ (dijun_sidecar_data_file, already
 * granted read-only to power_host_40 in w49b_unified_vendor_common_delta.cil:63-65).
 * Rejects symlinks, FIFOs/dirs/sockets, empty/oversize files, embedded NUL, and stale mtime. */
ssize_t ReadFreshRegularFileRo(const char* path, int64_t max_age_sec, int64_t max_file_size,
                               char* buf, size_t cap)
{
    if (path == nullptr || buf == nullptr || cap < 2U || max_file_size <= 0)
        return -1;
    const int64_t cap_limit = static_cast<int64_t>(cap - 1U);
    const int64_t eff_max = (max_file_size < cap_limit) ? max_file_size : cap_limit;
    int64_t now_sec = 0;
    if (!RealtimeNowSec(now_sec))
        return -1;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || static_cast<int64_t>(st.st_size) > eff_max) {
        close(fd);
        return -1;
    }
    const int64_t mtime_sec = static_cast<int64_t>(st.st_mtim.tv_sec);
    if (mtime_sec < 0) {
        close(fd);
        return -1;
    }
    if (mtime_sec > now_sec && (mtime_sec - now_sec) > kStatusFutureSkewMaxSec) {
        close(fd);
        return -1;
    }
    if (now_sec > mtime_sec && (now_sec - mtime_sec) > max_age_sec) {
        close(fd);
        return -1;
    }
    const size_t max_read = static_cast<size_t>(eff_max);
    size_t got = 0;
    while (got < max_read) {
        ssize_t n = read(fd, buf + got, max_read - got);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        got += static_cast<size_t>(n);
    }
    if (got == max_read) {
        char extra = 0;
        for (;;) {
            ssize_t en = read(fd, &extra, 1U);
            if (en < 0 && errno == EINTR)
                continue;
            if (en != 0) {
                close(fd);
                return -1;
            }
            break;
        }
    }
    close(fd);
    if (got == 0 || memchr(buf, '\0', got) != nullptr)
        return -1;
    buf[got] = '\0';
    return static_cast<ssize_t>(got);
}

/* Returns: 1 = screen on, 0 = screen off / hardware AOD doze, -1 = unknown/malformed. */
int ParsePerfDaemonScreenState(const char* buf, size_t len)
{
    size_t i = 0;
    if (len >= 3U &&
        static_cast<unsigned char>(buf[0]) == 0xEFU &&
        static_cast<unsigned char>(buf[1]) == 0xBBU &&
        static_cast<unsigned char>(buf[2]) == 0xBFU) {
        i = 3U;
    }
    bool saw_screen_0 = false;
    bool saw_screen_1 = false;
    bool saw_aod_0 = false;
    bool saw_aod_1 = false;
    bool state_standby = false;
    bool state_aod = false;
    bool state_active = false;

    while (i < len) {
        size_t ls = i;
        while (i < len && buf[i] != '\n' && buf[i] != '\r')
            i++;
        size_t le = i;
        while (i < len && (buf[i] == '\n' || buf[i] == '\r'))
            i++;
        while (ls < le && (buf[ls] == ' ' || buf[ls] == '\t'))
            ls++;
        while (le > ls && (buf[le - 1] == ' ' || buf[le - 1] == '\t'))
            le--;
        if (ls >= le || buf[ls] == '#')
            continue;
        const char* line = buf + ls;
        const size_t llen = le - ls;
        if (SliceStartsWith(line, llen, "screen_on=")) {
            if (SliceEquals(line, llen, "screen_on=0")) {
                saw_screen_0 = true;
            } else if (SliceEquals(line, llen, "screen_on=1")) {
                saw_screen_1 = true;
            } else {
                return 1; /* Malformed screen_on value -> Fail-Safe screen-on */
            }
        } else if (SliceStartsWith(line, llen, "aod_doze_active=")) {
            if (SliceEquals(line, llen, "aod_doze_active=0")) {
                saw_aod_0 = true;
            } else if (SliceEquals(line, llen, "aod_doze_active=1")) {
                saw_aod_1 = true;
            } else {
                return 1; /* Malformed aod_doze_active value -> Fail-Safe screen-on */
            }
        } else if (SliceStartsWith(line, llen, "state=")) {
            if (SliceEquals(line, llen, "state=STANDBY")) {
                state_standby = true;
            } else if (SliceEquals(line, llen, "state=AOD_DOZE")) {
                state_aod = true;
            } else if (SliceEquals(line, llen, "state=IDLE") ||
                       SliceEquals(line, llen, "state=INTERACTION") ||
                       SliceEquals(line, llen, "state=THERMAL_GUARD")) {
                state_active = true;
            } else {
                return 1; /* Unknown/uninit state -> Fail-Safe screen-on */
            }
        }
    }

    if (!saw_screen_0 && !saw_screen_1 && !state_standby && !state_aod && !state_active)
        return -1;
    /* Fail-Safe on contradictory fields toward screen-on */
    if (saw_screen_0 && saw_screen_1)
        return 1;
    if (saw_aod_0 && saw_aod_1)
        return 1;
    if (state_active)
        return 1;
    if (state_standby && state_aod)
        return 1;
    if (state_aod && saw_aod_0)
        return 1;
    if (state_standby && (saw_screen_1 || saw_aod_1))
        return 1;
    if (saw_screen_0)
        return 0;
    if (saw_aod_1 || state_aod)
        return 0;
    if (saw_screen_1)
        return 1;
    if (state_standby)
        return 0;
    return -1;
}

int HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/* Strict RFC 8259 JSON string scanner. Optionally captures decoded ASCII key bytes to detect
 * both literal "screen_on" and \u00XX-escaped variants like "screen_\u006fn". */
bool ParseJsonString(const char* buf, size_t len, size_t& pos,
                     char* key_out, size_t key_cap, size_t* key_len_out, bool* key_exact_ascii)
{
    if (pos >= len || buf[pos] != '"')
        return false;
    pos++;
    size_t klen = 0;
    bool ascii_ok = true;
    while (pos < len) {
        const unsigned char uc = static_cast<unsigned char>(buf[pos]);
        if (uc == '"') {
            pos++;
            if (key_out != nullptr && key_cap > 0U)
                key_out[(klen < key_cap) ? klen : (key_cap - 1U)] = '\0';
            if (key_len_out != nullptr)
                *key_len_out = klen;
            if (key_exact_ascii != nullptr)
                *key_exact_ascii = ascii_ok;
            return true;
        }
        if (uc < 0x20U)
            return false; /* Unescaped control character forbidden by RFC 8259 */
        if (uc == '\\') {
            pos++;
            if (pos >= len)
                return false;
            const char esc = buf[pos++];
            char decoded = '\0';
            switch (esc) {
            case '"':  decoded = '"';  break;
            case '\\': decoded = '\\'; break;
            case '/':  decoded = '/';  break;
            case 'b':  decoded = '\b'; break;
            case 'f':  decoded = '\f'; break;
            case 'n':  decoded = '\n'; break;
            case 'r':  decoded = '\r'; break;
            case 't':  decoded = '\t'; break;
            case 'u': {
                if (pos + 4U > len)
                    return false;
                int h0 = HexVal(buf[pos]);
                int h1 = HexVal(buf[pos + 1U]);
                int h2 = HexVal(buf[pos + 2U]);
                int h3 = HexVal(buf[pos + 3U]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0)
                    return false;
                unsigned cp = static_cast<unsigned>((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                pos += 4U;
                if (cp < 0x80U) {
                    decoded = static_cast<char>(cp);
                } else {
                    ascii_ok = false;
                }
                break;
            }
            default:
                return false;
            }
            if (key_out != nullptr && ascii_ok) {
                if (klen + 1U < key_cap)
                    key_out[klen++] = decoded;
                else
                    ascii_ok = false;
            }
            continue;
        }
        pos++;
        if (key_out != nullptr && ascii_ok) {
            if (klen + 1U < key_cap)
                key_out[klen++] = static_cast<char>(uc);
            else
                ascii_ok = false;
        }
    }
    return false;
}

bool ParseJsonNumber(const char* buf, size_t len, size_t& pos)
{
    if (pos >= len)
        return false;
    if (buf[pos] == '-') {
        pos++;
        if (pos >= len)
            return false;
    }
    if (buf[pos] == '0') {
        pos++;
        if (pos < len && buf[pos] >= '0' && buf[pos] <= '9')
            return false; /* Leading zeros forbidden by RFC 8259 */
    } else if (buf[pos] >= '1' && buf[pos] <= '9') {
        pos++;
        while (pos < len && buf[pos] >= '0' && buf[pos] <= '9')
            pos++;
    } else {
        return false;
    }
    if (pos < len && buf[pos] == '.') {
        pos++;
        if (pos >= len || buf[pos] < '0' || buf[pos] > '9')
            return false;
        while (pos < len && buf[pos] >= '0' && buf[pos] <= '9')
            pos++;
    }
    if (pos < len && (buf[pos] == 'e' || buf[pos] == 'E')) {
        pos++;
        if (pos < len && (buf[pos] == '+' || buf[pos] == '-'))
            pos++;
        if (pos >= len || buf[pos] < '0' || buf[pos] > '9')
            return false;
        while (pos < len && buf[pos] >= '0' && buf[pos] <= '9')
            pos++;
    }
    return true;
}

/* Fallback parser for JSON pd_jeita_guard.status ("screen_on":0|1).
 * Iterative RFC 8259 validator with bounded nesting (zero heap, zero recursion).
 * Returns: 1 = screen on, 0 = screen off, -1 = unknown/malformed. */
int ParseGuardStatusScreenState(const char* buf, size_t len)
{
    constexpr size_t kMaxDepth = 32U;
    enum class Container : uint8_t { kObj, kArr };
    enum class Expect : uint8_t {
        kObjKeyOrEnd,
        kObjKey,
        kValue,
        kArrValOrEnd,
        kAfterValue,
    };
    auto skip_ws = [&](size_t& p) {
        while (p < len && IsAsciiSpace(buf[p]))
            p++;
    };

    size_t pos = 0U;
    skip_ws(pos);
    if (pos >= len || buf[pos] != '{')
        return -1;
    pos++;

    Container stack[kMaxDepth];
    size_t depth = 1U;
    stack[0] = Container::kObj;
    Expect expect = Expect::kObjKeyOrEnd;
    bool capture_screen_on = false;
    int found = -1;
    bool conflict = false;

    while (depth > 0U) {
        skip_ws(pos);
        if (pos >= len)
            return -1;

        if (expect == Expect::kObjKeyOrEnd || expect == Expect::kObjKey) {
            if (buf[pos] == '}') {
                if (expect == Expect::kObjKey)
                    return -1; /* Trailing comma */
                pos++;
                depth--;
                expect = Expect::kAfterValue;
                continue;
            }
            char kbuf[16]{};
            size_t klen = 0U;
            bool kascii = false;
            const bool is_top = (depth == 1U);
            if (!ParseJsonString(buf, len, pos,
                                 is_top ? kbuf : nullptr, is_top ? sizeof(kbuf) : 0U,
                                 is_top ? &klen : nullptr, is_top ? &kascii : nullptr)) {
                return -1;
            }
            capture_screen_on = is_top && kascii && SliceEquals(kbuf, klen, "screen_on");
            skip_ws(pos);
            if (pos >= len || buf[pos] != ':')
                return -1;
            pos++;
            expect = Expect::kValue;
            continue;
        }

        if (expect == Expect::kArrValOrEnd && buf[pos] == ']') {
            pos++;
            depth--;
            expect = Expect::kAfterValue;
            continue;
        }

        if (expect == Expect::kValue || expect == Expect::kArrValOrEnd) {
            const char c = buf[pos];
            if (capture_screen_on) {
                capture_screen_on = false;
                if (c != '0' && c != '1')
                    return -1;
                const size_t nstart = pos;
                if (!ParseJsonNumber(buf, len, pos) || pos != nstart + 1U)
                    return -1; /* Reject 0.0, 0e0, 10, etc. */
                const int v = (c == '1') ? 1 : 0;
                if (found != -1 && found != v)
                    conflict = true;
                found = v;
                expect = Expect::kAfterValue;
                continue;
            }
            if (c == '{') {
                if (depth >= kMaxDepth)
                    return -1;
                pos++;
                stack[depth++] = Container::kObj;
                expect = Expect::kObjKeyOrEnd;
            } else if (c == '[') {
                if (depth >= kMaxDepth)
                    return -1;
                pos++;
                stack[depth++] = Container::kArr;
                expect = Expect::kArrValOrEnd;
            } else if (c == '"') {
                if (!ParseJsonString(buf, len, pos, nullptr, 0U, nullptr, nullptr))
                    return -1;
                expect = Expect::kAfterValue;
            } else if (c == 't') {
                if (pos + 4U > len || memcmp(buf + pos, "true", 4U) != 0)
                    return -1;
                pos += 4U;
                expect = Expect::kAfterValue;
            } else if (c == 'f') {
                if (pos + 5U > len || memcmp(buf + pos, "false", 5U) != 0)
                    return -1;
                pos += 5U;
                expect = Expect::kAfterValue;
            } else if (c == 'n') {
                if (pos + 4U > len || memcmp(buf + pos, "null", 4U) != 0)
                    return -1;
                pos += 4U;
                expect = Expect::kAfterValue;
            } else {
                if (!ParseJsonNumber(buf, len, pos))
                    return -1;
                expect = Expect::kAfterValue;
            }
            continue;
        }

        /* Expect::kAfterValue */
        const char c = buf[pos];
        if (stack[depth - 1U] == Container::kObj) {
            if (c == ',') {
                pos++;
                expect = Expect::kObjKey;
            } else if (c == '}') {
                pos++;
                depth--;
                expect = Expect::kAfterValue;
            } else {
                return -1;
            }
        } else {
            if (c == ',') {
                pos++;
                expect = Expect::kValue;
            } else if (c == ']') {
                pos++;
                depth--;
                expect = Expect::kAfterValue;
            } else {
                return -1;
            }
        }
    }

    skip_ws(pos);
    if (pos != len)
        return -1;
    if (conflict)
        return 1; /* Fail-Safe on conflicting duplicate top-level screen_on */
    return found;
}

/* Zero-AVC screen-on detector using only dijun_sidecar_data_file state snapshots.
 * Never opens backlight sysfs. Fail-Safe returns true (bright-screen cadence) on any error/staleness. */
bool ReadScreenStateRo(const char* sysroot)
{
    char path[PATH_MAX];
    char buf[8193];

    if (BuildDataFilePath(sysroot, kPerfStatusRel, path, sizeof(path))) {
        ssize_t n = ReadFreshRegularFileRo(path, kPerfStatusMaxAgeSec, 8192, buf, sizeof(buf));
        if (n > 0) {
            int st = ParsePerfDaemonScreenState(buf, static_cast<size_t>(n));
            if (st == 0)
                return false;
            if (st == 1)
                return true;
        }
    }
    if (BuildDataFilePath(sysroot, kGuardStatusRel, path, sizeof(path))) {
        ssize_t n = ReadFreshRegularFileRo(path, kGuardStatusMaxAgeSec, 4096, buf, sizeof(buf));
        if (n > 0) {
            int st = ParseGuardStatusScreenState(buf, static_cast<size_t>(n));
            if (st == 0)
                return false;
            if (st == 1)
                return true;
        }
    }
    return true;
}

int32_t ComputePollCadenceMs(const DijunBatteryRoSnapshot& snap, bool screen_on, bool rapid)
{
    if (rapid || snap.fg_unready != 0 || (snap.plugged_type != 0 && snap.display_power_mw == 0))
        return kTierRapidPollMs;

    if (snap.plugged_type == 0)
        return screen_on ? kTierScreenOnSteadyMs : kTierScreenOffUnpluggedMs;

    if (screen_on) {
        const bool steady_on = (snap.capacity >= 100 ||
                                snap.bypass_active != 0 ||
                                snap.charge_state == 3);
        return steady_on ? kTierScreenOnSteadyMs : kTierScreenOnChargingMs;
    }

    const bool charging_off = (snap.capacity < 98 &&
                               snap.bypass_active == 0 &&
                               snap.charge_state != 3);
    return charging_off ? kTierScreenOffChargingMs : kTierScreenOffFullBypassMs;
}

void ComputeCacheWindowsMs(int32_t eff_poll_ms, int64_t& out_fresh_ms, int64_t& out_stale_grace_ms)
{
    if (eff_poll_ms <= 0) {
        out_fresh_ms = kMinCacheFreshMs;
        out_stale_grace_ms = kMinMonitorStaleGraceMs;
        return;
    }
    const int64_t half_poll = static_cast<int64_t>(eff_poll_ms) / 2LL;
    const int64_t plus_grace = static_cast<int64_t>(eff_poll_ms) + 500LL;
    out_fresh_ms = (half_poll > kMinCacheFreshMs) ? half_poll : kMinCacheFreshMs;
    out_stale_grace_ms = (plus_grace > kMinMonitorStaleGraceMs) ? plus_grace : kMinMonitorStaleGraceMs;
}

int OpenOptionalUeventSocket()
{
#ifdef DIJUN_HOST_TEST
    return -1;
#else
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (fd < 0)
        return -1;
    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    struct sockaddr_nl addr{};
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = 1U;
    if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#endif
}

void ClassifyUeventPacket(const char* buf, size_t len, bool truncated,
                          bool& out_power, bool& out_plug_reset, bool& out_force_refresh)
{
    out_power = false;
    out_plug_reset = false;
    out_force_refresh = false;
    if (buf == nullptr || len == 0U)
        return;
    bool matched_power = false;
    bool saw_any_subsystem = false;
    bool saw_mca_log_full = false;
    bool saw_typec_safety_event = false;
    bool is_typec = false;
    bool possible_typec_trunc = false;
    bool saw_charge_power_event = false;
    bool is_online_zero = false;
    bool is_add_remove = false;
    static const char kSubTypec[] = "SUBSYSTEM=typec";
    const size_t kSubTypecLen = sizeof(kSubTypec) - 1U;
    size_t off = 0U;
    while (off < len) {
        const char* line = buf + off;
        const size_t slen = strnlen(line, len - off);
        const bool line_truncated = truncated && (off + slen == len);
        if (slen > 0U) {
            /* Scan full prefix so MCA_LOG_FULL_EVENT noise is filtered while preserving
             * explicit Type-C LPD / connector anti-burn safety alerts. */
            if (SliceContains(line, slen, "MCA_LOG_FULL_EVENT"))
                saw_mca_log_full = true;
            if (SliceContains(line, slen, "LPD_STATUS=") ||
                SliceContains(line, slen, "POWER_SUPPLY_NTC_ALARM") ||
                SliceContains(line, slen, "POWER_SUPPLY_ADAPTER_RESET_VSAFE0V")) {
                saw_typec_safety_event = true;
                matched_power = true;
            }
            if (SliceStartsWith(line, slen, "POWER_SUPPLY_QUICK_CHARGE_TYPE=") ||
                SliceStartsWith(line, slen, "POWER_SUPPLY_TX_ADAPTER=") ||
                SliceStartsWith(line, slen, "POWER_SUPPLY_WLS_MAX_POWER=") ||
                SliceStartsWith(line, slen, "POWER_SUPPLY_REVERSE_CHG_STATE=") ||
                SliceStartsWith(line, slen, "POWER_SUPPLY_REVERSE_CHG_MODE=") ||
                SliceStartsWith(line, slen, "POWER_SUPPLY_REVERSE_FOD=")) {
                saw_charge_power_event = true;
                matched_power = true;
            }
            if (!line_truncated && SliceStartsWith(line, slen, "SUBSYSTEM="))
                saw_any_subsystem = true;
            if (line_truncated && slen < kSubTypecLen && slen >= 10U &&
                memcmp(line, kSubTypec, slen) == 0) {
                possible_typec_trunc = true;
            }
            if (SliceEquals(line, slen, "SUBSYSTEM=typec")) {
                matched_power = true;
                is_typec = true;
            } else if (SliceEquals(line, slen, "SUBSYSTEM=power_supply") ||
                       SliceEquals(line, slen, "SUBSYSTEM=subpmic-battery") ||
                       SliceEquals(line, slen, "SUBSYSTEM=xm_power") ||
                       SliceStartsWith(line, slen, "POWER_SUPPLY_")) {
                matched_power = true;
            }
            if (SliceEquals(line, slen, "POWER_SUPPLY_ONLINE=0") ||
                (line_truncated && SliceStartsWith(line, slen, "POWER_SUPPLY_ONLINE="))) {
                is_online_zero = true;
            } else if (SliceEquals(line, slen, "ACTION=add") ||
                       SliceEquals(line, slen, "ACTION=remove") ||
                       SliceEquals(line, slen, "ACTION=bind") ||
                       SliceEquals(line, slen, "ACTION=unbind") ||
                       (line_truncated && SliceStartsWith(line, slen, "ACTION="))) {
                is_add_remove = true;
            }
        }
        if (slen >= len - off)
            break;
        off += slen + 1U;
    }
    if (saw_mca_log_full && !saw_typec_safety_event && !saw_charge_power_event)
        return;
    if (saw_typec_safety_event || saw_charge_power_event)
        out_force_refresh = true;
    if (truncated && !matched_power && !saw_any_subsystem) {
        out_power = true;
        if (possible_typec_trunc)
            out_plug_reset = true;
        else
            out_force_refresh = true;
        return;
    }
    out_power = matched_power;
    out_plug_reset = matched_power && (is_typec || is_online_zero || is_add_remove);
    if (truncated && matched_power && !out_plug_reset)
        out_force_refresh = true;
}

struct UeventDrainResult {
    bool saw_power = false;
    bool saw_plug_reset = false;
    bool saw_force_refresh = false;
    bool saw_enobufs = false;
    bool fatal_err = false;
    bool hit_limit = false;
    unsigned drained = 0;
    unsigned filtered = 0;
    unsigned enobufs_cnt = 0;
};

UeventDrainResult DrainUeventSocket(int nlfd, bool check_payload)
{
    UeventDrainResult res{};
    if (nlfd < 0)
        return res;
    int sock_type = SOCK_DGRAM;
    socklen_t sock_type_len = sizeof(sock_type);
    const bool is_dgram =
        (getsockopt(nlfd, SOL_SOCKET, SO_TYPE, &sock_type, &sock_type_len) == 0 &&
         sock_type == SOCK_DGRAM);
    char nlbuf[4096];
    unsigned eintr_cnt = 0U;

    while (res.drained < kUeventMaxDrainBatch) {
#ifdef DIJUN_HOST_TEST
        ssize_t n = recv(nlfd, nlbuf, sizeof(nlbuf) - 1U, MSG_DONTWAIT | MSG_TRUNC);
        const bool from_kernel = true;
#else
        struct sockaddr_nl src{};
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(nlfd, nlbuf, sizeof(nlbuf) - 1U, MSG_DONTWAIT | MSG_TRUNC,
                             reinterpret_cast<struct sockaddr*>(&src), &slen);
        const bool from_kernel = (slen >= sizeof(src) && src.nl_family == AF_NETLINK && src.nl_pid == 0U);
#endif
        if (n > 0) {
            res.drained++;
            const bool truncated = (n >= static_cast<ssize_t>(sizeof(nlbuf)));
            const size_t avail = truncated ? (sizeof(nlbuf) - 1U) : static_cast<size_t>(n);
            nlbuf[avail] = '\0';
            if (from_kernel) {
                bool is_pwr = false;
                bool is_plug = false;
                bool is_fref = false;
                ClassifyUeventPacket(nlbuf, avail, truncated, is_pwr, is_plug, is_fref);
                if (is_plug)
                    res.saw_plug_reset = true;
                if (is_fref)
                    res.saw_force_refresh = true;
                if (check_payload) {
                    if (is_pwr) {
                        res.saw_power = true;
                    } else {
                        res.filtered++;
                    }
                }
            }
            continue;
        }
        if (n == 0) {
            if (is_dgram) {
                /* Zero-length datagram on SOCK_DGRAM/AF_NETLINK is NOT EOF; discard safely */
                res.drained++;
                if (check_payload)
                    res.filtered++;
                continue;
            }
            res.fatal_err = true;
            break;
        }
        if (errno == EINTR) {
            if (++eintr_cnt >= kUeventMaxEintr) {
                res.hit_limit = true;
                break;
            }
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
        if (errno == ENOBUFS) {
            /* Transient netlink receive overrun cleared sk_err; keep socket open and coalesce resample */
            res.saw_enobufs = true;
            res.enobufs_cnt++;
            if (check_payload)
                res.saw_power = true;
            if (res.enobufs_cnt >= kUeventMaxEnobufs) {
                res.hit_limit = true;
                break;
            }
            continue;
        }
        res.fatal_err = true;
        break;
    }
    if (res.drained >= kUeventMaxDrainBatch)
        res.hit_limit = true;
    return res;
}

void DrainEventFd(int efd)
{
    uint64_t val = 0;
    for (unsigned i = 0; i < 16U; ++i) {
        ssize_t r = read(efd, &val, sizeof(val));
        if (r > 0)
            continue;
        if (r < 0 && errno == EINTR)
            continue;
        break;
    }
}

int64_t AbsDiffI32(int32_t a, int32_t b)
{
    int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
    return (d < 0) ? -d : d;
}

int RemainingTimeoutMs(int64_t start_ms, int64_t now_ms, int max_timeout_ms)
{
    if (max_timeout_ms <= 0 || now_ms < start_ms)
        return 0;
    const uint64_t elapsed = static_cast<uint64_t>(now_ms) - static_cast<uint64_t>(start_ms);
    if (elapsed >= static_cast<uint64_t>(max_timeout_ms))
        return 0;
    return max_timeout_ms - static_cast<int>(elapsed);
}

bool ElapsedOrRewoundMs(int64_t start_ms, int64_t now_ms, int64_t threshold_ms)
{
    if (threshold_ms <= 0 || now_ms < start_ms)
        return true;
    const uint64_t elapsed = static_cast<uint64_t>(now_ms) - static_cast<uint64_t>(start_ms);
    return elapsed >= static_cast<uint64_t>(threshold_ms);
}

constexpr const char* kPdJeitaSockRel = "/dev/unix/socket/dijun/pd_jeita.v1";
constexpr int kPdJeitaConnectTimeoutMs = 300;
constexpr int kPdJeitaIoTimeoutMs = 500;

bool IsCanonicalSafeSockPath(const char* path)
{
    if (path == nullptr || path[0] != '/') {
        return false;
    }
    for (const char* p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char* seg = p + 1;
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

bool ReplyMatchesPrefixToken(const char* resp, const char* prefix)
{
    size_t plen = strlen(prefix);
    if (strncmp(resp, prefix, plen) != 0) {
        return false;
    }
    char tail = resp[plen];
    return (tail == '\0' || tail == ' ' || tail == '\n' || tail == '\r');
}

/* Strictly zero direct /sys writes: delegate control toggles over AF_UNIX SOCK_STREAM
 * to single-writer dijun_pd_jeita_guard (SO_PEERCRED + safety interlocks enforced). */
int32_t DelegateGuardRequest(const char* sock_path, const char* req, const char* expected_ok_prefix)
{
    if (req == nullptr || expected_ok_prefix == nullptr || !IsCanonicalSafeSockPath(sock_path)) {
        return HDF_ERR_INVALID_PARAM;
    }
    struct sockaddr_un addr{};
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return HDF_FAILURE;
    }
    /* Reject symlinks, FIFOs, and non-socket paths before connect() */
    struct stat st{};
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return HDF_FAILURE;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return HDF_FAILURE;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    int crc = connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), sizeof(addr));
    if (crc != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return HDF_FAILURE;
        }
        struct pollfd cpfd{};
        cpfd.fd = fd;
        cpfd.events = POLLOUT;
        const int64_t cstart = MonotonicNowMs();
        bool connected = false;
        for (;;) {
            int rem = RemainingTimeoutMs(cstart, MonotonicNowMs(), kPdJeitaConnectTimeoutMs);
            if (rem <= 0) {
                break;
            }
            int pr = poll(&cpfd, 1, rem);
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (pr == 0) {
                break;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                connected = true;
            }
            break;
        }
        if (!connected) {
            close(fd);
            return HDF_FAILURE;
        }
    }

    const size_t req_len = strlen(req);
    size_t sent = 0;
    const int64_t io_start = MonotonicNowMs();
    while (sent < req_len) {
        ssize_t w = send(fd, req + sent, req_len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            sent += static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int rem = RemainingTimeoutMs(io_start, MonotonicNowMs(), kPdJeitaIoTimeoutMs);
            if (rem <= 0) {
                close(fd);
                return HDF_FAILURE;
            }
            struct pollfd wpfd{};
            wpfd.fd = fd;
            wpfd.events = POLLOUT;
            int pr = poll(&wpfd, 1, rem);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                close(fd);
                return HDF_FAILURE;
            }
            if ((wpfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close(fd);
                return HDF_FAILURE;
            }
            continue;
        }
        close(fd);
        return HDF_FAILURE;
    }

    char resp[160]{};
    size_t got = 0;
    bool got_eol = false;
    while (got + 1 < sizeof(resp)) {
        ssize_t r = recv(fd, resp + got, sizeof(resp) - 1 - got, MSG_DONTWAIT);
        if (r > 0) {
            for (ssize_t i = 0; i < r; ++i) {
                if (resp[got + static_cast<size_t>(i)] == '\0') {
                    close(fd);
                    return HDF_FAILURE;
                }
                if (resp[got + static_cast<size_t>(i)] == '\n') {
                    resp[got + static_cast<size_t>(i)] = '\0';
                    got_eol = true;
                    break;
                }
            }
            got += static_cast<size_t>(r);
            if (got_eol) {
                break;
            }
            continue;
        }
        if (r == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int rem = RemainingTimeoutMs(io_start, MonotonicNowMs(), kPdJeitaIoTimeoutMs);
            if (rem <= 0) {
                close(fd);
                return HDF_FAILURE;
            }
            struct pollfd rpfd{};
            rpfd.fd = fd;
            rpfd.events = POLLIN;
            int pr = poll(&rpfd, 1, rem);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                close(fd);
                return HDF_FAILURE;
            }
            if ((rpfd.revents & (POLLERR | POLLNVAL)) != 0) {
                close(fd);
                return HDF_FAILURE;
            }
            if ((rpfd.revents & POLLHUP) != 0 && (rpfd.revents & POLLIN) == 0) {
                break;
            }
            continue;
        }
        close(fd);
        return HDF_FAILURE;
    }
    close(fd);

    if (!got_eol) {
        return HDF_FAILURE;
    }
    if (ReplyMatchesPrefixToken(resp, expected_ok_prefix)) {
        return HDF_SUCCESS;
    }
    if (ReplyMatchesPrefixToken(resp, "ERR BUSY")) {
        return HDF_ERR_DEVICE_BUSY;
    }
    if (ReplyMatchesPrefixToken(resp, "ERR INVAL")) {
        return HDF_ERR_INVALID_PARAM;
    }
    return HDF_FAILURE;
}

bool ResolvePdJeitaSockPath(pthread_mutex_t* mtx, const std::string* test_sysroot,
                            char* sock_path, size_t cap)
{
    if (sock_path == nullptr || cap < 64) {
        return false;
    }
#ifdef DIJUN_HOST_TEST
    char root_copy[192]{};
    pthread_mutex_lock(mtx);
    if (test_sysroot != nullptr && !test_sysroot->empty()) {
        if (test_sysroot->size() >= sizeof(root_copy)) {
            pthread_mutex_unlock(mtx);
            return false;
        }
        memcpy(root_copy, test_sysroot->data(), test_sysroot->size() + 1U);
    } else {
        const char* sr = dijun_battery_ro_get_sysroot();
        if (sr != nullptr && sr[0] != '\0' && strcmp(sr, "/") != 0) {
            snprintf(root_copy, sizeof(root_copy), "%s", sr);
        }
    }
    pthread_mutex_unlock(mtx);
    if (root_copy[0] != '\0') {
        int n = snprintf(sock_path, cap, "%s%s", root_copy, kPdJeitaSockRel);
        return (n > 0 && static_cast<size_t>(n) < cap);
    }
#else
    (void)mtx;
    (void)test_sysroot;
#endif
    int n = snprintf(sock_path, cap, "%s", kPdJeitaSockRel);
    return (n > 0 && static_cast<size_t>(n) < cap);
}

const char* FormatTypeCSafetyReason(const DijunBatteryRoSnapshot& snap)
{
    if (snap.typec_lpd_active != 0 && snap.typec_antiburn_active != 0) {
        return "lpd_and_antiburn";
    }
    if (snap.typec_lpd_active != 0) {
        return "lpd_liquid";
    }
    if (snap.typec_antiburn_active != 0) {
        return "connector_antiburn";
    }
    return "none";
}

const char* FormatTypeCSafetyAlertToken(const DijunBatteryRoSnapshot& snap)
{
    if (snap.typec_lpd_active != 0 && snap.typec_antiburn_active != 0) {
        return "LPD_ANTIBURN";
    }
    if (snap.typec_lpd_active != 0) {
        return "LPD";
    }
    if (snap.typec_antiburn_active != 0) {
        return "ANTIBURN";
    }
    return "CLEAR";
}
} // namespace

BatteryInterfaceImpl::BatteryInterfaceImpl()
    : worker_thread_{},
      wake_efd_(-1),
      uevent_fd_(-1),
      worker_running_(false),
      worker_stopping_(false),
      stop_requested_(false),
      force_initial_push_(false),
      has_last_snap_(false),
      has_last_push_(false),
      last_push_mono_ms_(0),
      cached_snap_valid_(false),
      cached_snap_mono_ms_(0),
      has_last_async_wake_(false),
      last_async_wake_mono_ms_(0),
      snap_epoch_(0),
      monitor_active_(false),
      monitor_sampling_(false),
      eff_poll_ms_(0),
      uevent_reopen_pending_(false),
      uevent_closed_mono_ms_(0)
#ifdef DIJUN_HOST_TEST
      ,
      test_sample_count_(0),
      test_cache_hits_(0),
      test_async_wakes_(0),
      test_uevent_wakes_(0),
      test_uevent_drained_(0),
      test_uevent_filtered_(0),
      test_uevent_enobufs_(0),
      test_uevent_closed_(0),
      test_sample_delay_ms_(0),
      test_use_fake_clock_(false),
      test_fake_mono_ms_(0),
      test_real_cadence_(false),
      test_injected_uevent_fd_(-1)
#endif
{
    pthread_mutex_init(&mtx_, nullptr);
    pthread_cond_init(&stop_cv_, nullptr);
    pthread_mutex_init(&snap_mtx_, nullptr);
    pthread_mutex_init(&refresh_mtx_, nullptr);
    memset(&last_snap_, 0, sizeof(last_snap_));
    memset(&cached_snap_, 0, sizeof(cached_snap_));
}

BatteryInterfaceImpl::~BatteryInterfaceImpl()
{
    StopMonitor();
#ifdef DIJUN_HOST_TEST
    if (test_injected_uevent_fd_ >= 0) {
        close(test_injected_uevent_fd_);
        test_injected_uevent_fd_ = -1;
    }
#endif
    pthread_mutex_destroy(&refresh_mtx_);
    pthread_mutex_destroy(&snap_mtx_);
    pthread_cond_destroy(&stop_cv_);
    pthread_mutex_destroy(&mtx_);
}

int64_t BatteryInterfaceImpl::NowMonoMsLocked() const
{
#ifdef DIJUN_HOST_TEST
    if (test_use_fake_clock_) {
        return test_fake_mono_ms_;
    }
#endif
    return MonotonicNowMs();
}

int64_t BatteryInterfaceImpl::NowMonoMs()
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&snap_mtx_);
    const int64_t v = NowMonoMsLocked();
    pthread_mutex_unlock(&snap_mtx_);
    return v;
#else
    return MonotonicNowMs();
#endif
}

void BatteryInterfaceImpl::CloseUeventFdIfMatch(int fd, bool already_invalid)
{
    if (fd < 0)
        return;
    bool closed = false;
    pthread_mutex_lock(&mtx_);
    if (uevent_fd_ == fd) {
        if (!already_invalid)
            close(uevent_fd_);
        uevent_fd_ = -1;
        closed = true;
    }
    pthread_mutex_unlock(&mtx_);
#ifdef DIJUN_HOST_TEST
    if (closed) {
        pthread_mutex_lock(&snap_mtx_);
        test_uevent_closed_++;
        pthread_mutex_unlock(&snap_mtx_);
    }
#else
    (void)closed;
#endif
}

int32_t BatteryInterfaceImpl::Init()
{
    DIJUN_LOGI(kLogTag, "%{public}s initialized (100%% read-only)", kBuildId);
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::WakeMonitorLocked()
{
    if (wake_efd_ >= 0) {
        uint64_t one = 1;
        ssize_t unused = write(wake_efd_, &one, sizeof(one));
        (void)unused;
    }
}

int32_t BatteryInterfaceImpl::StartMonitorLocked()
{
    if (worker_running_)
        return HDF_SUCCESS;

    if (wake_efd_ < 0) {
        wake_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ < 0)
            return HDF_FAILURE;
    }
    if (uevent_fd_ < 0) {
#ifdef DIJUN_HOST_TEST
        if (test_injected_uevent_fd_ >= 0) {
            uevent_fd_ = test_injected_uevent_fd_;
            test_injected_uevent_fd_ = -1;
        } else {
            uevent_fd_ = OpenOptionalUeventSocket();
        }
#else
        uevent_fd_ = OpenOptionalUeventSocket();
#endif
    }
    uevent_reopen_pending_ = false;
    uevent_closed_mono_ms_ = 0;

    stop_requested_ = false;
    int rc = pthread_create(&worker_thread_, nullptr, &BatteryInterfaceImpl::MonitorThreadEntry, this);
    if (rc != 0) {
        if (uevent_fd_ >= 0) {
            close(uevent_fd_);
            uevent_fd_ = -1;
        }
        close(wake_efd_);
        wake_efd_ = -1;
        return HDF_FAILURE;
    }
    worker_running_ = true;
    pthread_mutex_lock(&snap_mtx_);
    monitor_active_ = true;
    pthread_mutex_unlock(&snap_mtx_);
    return HDF_SUCCESS;
}

void BatteryInterfaceImpl::CleanupStoppedWorkerLocked()
{
    worker_running_ = false;
    stop_requested_ = false;
    pthread_mutex_lock(&snap_mtx_);
    monitor_active_ = false;
    monitor_sampling_ = false;
    eff_poll_ms_ = 0;
    pthread_mutex_unlock(&snap_mtx_);
    uevent_reopen_pending_ = false;
    uevent_closed_mono_ms_ = 0;
    if (uevent_fd_ >= 0) {
        close(uevent_fd_);
        uevent_fd_ = -1;
    }
    if (wake_efd_ >= 0) {
        close(wake_efd_);
        wake_efd_ = -1;
    }
}

void BatteryInterfaceImpl::StopMonitor()
{
    bool need_join = false;
    pthread_t tid{};

    pthread_mutex_lock(&mtx_);
    /* Check self-thread BEFORE waiting on worker_stopping_ to avoid deadlock when an external
     * StopMonitor() is actively blocked inside pthread_join(worker_thread_) during cb->Update(). */
    if (worker_running_ && pthread_equal(pthread_self(), worker_thread_)) {
        callback_ = nullptr;
        stop_requested_ = true;
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return;
    }
    while (worker_stopping_) {
        pthread_cond_wait(&stop_cv_, &mtx_);
    }
    callback_ = nullptr;
    if (worker_running_) {
        worker_stopping_ = true;
        stop_requested_ = true;
        WakeMonitorLocked();
        tid = worker_thread_;
        need_join = true;
    }
    pthread_mutex_unlock(&mtx_);

    if (need_join) {
        pthread_join(tid, nullptr);
    }

    pthread_mutex_lock(&mtx_);
    if (need_join || !worker_running_) {
        CleanupStoppedWorkerLocked();
    }
    if (need_join) {
        worker_stopping_ = false;
        pthread_cond_broadcast(&stop_cv_);
    }
    pthread_mutex_unlock(&mtx_);
}

void BatteryInterfaceImpl::PublishCachedSnapshot(const DijunBatteryRoSnapshot& snap,
                                                 uint64_t expectedEpoch)
{
    pthread_mutex_lock(&snap_mtx_);
    if (expectedEpoch == snap_epoch_) {
        cached_snap_ = snap;
        cached_snap_valid_ = true;
        cached_snap_mono_ms_ = NowMonoMsLocked();
    }
    pthread_mutex_unlock(&snap_mtx_);
}

void BatteryInterfaceImpl::InvalidateCachedSnapshot()
{
    pthread_mutex_lock(&snap_mtx_);
    cached_snap_valid_ = false;
    cached_snap_mono_ms_ = 0;
    has_last_async_wake_ = false;
    last_async_wake_mono_ms_ = 0;
    snap_epoch_++;
    pthread_mutex_unlock(&snap_mtx_);
}

void BatteryInterfaceImpl::GetCachedSnapshot(DijunBatteryRoSnapshot& out)
{
    bool hit = false;
    bool need_async_wake = false;

    /* Fast path: lock snap_mtx_ briefly for memory-only copy (<0.05ms, zero I/O).
     * Reading NowMonoMsLocked() under snap_mtx_ eliminates cross-thread preemption skew,
     * so now_ms < cached_snap_mono_ms_ uniquely indicates a monotonic clock rewind -> cache miss. */
    pthread_mutex_lock(&snap_mtx_);
    const int64_t now_ms = NowMonoMsLocked();
    int64_t eff_fresh_ms = kMinCacheFreshMs;
    int64_t eff_stale_grace_ms = kMinMonitorStaleGraceMs;
    ComputeCacheWindowsMs(monitor_active_ ? eff_poll_ms_ : 0, eff_fresh_ms, eff_stale_grace_ms);
    if (cached_snap_valid_ && now_ms >= cached_snap_mono_ms_) {
        const uint64_t age_ms = static_cast<uint64_t>(now_ms) - static_cast<uint64_t>(cached_snap_mono_ms_);
        if (age_ms < static_cast<uint64_t>(eff_fresh_ms)) {
            out = cached_snap_;
            hit = true;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
        } else if (monitor_active_ &&
                   (age_ms < static_cast<uint64_t>(eff_stale_grace_ms) || monitor_sampling_)) {
            out = cached_snap_;
            hit = true;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
            if (!monitor_sampling_ &&
                (!has_last_async_wake_ ||
                 ElapsedOrRewoundMs(last_async_wake_mono_ms_, now_ms, kAsyncWakeThrottleMs))) {
                has_last_async_wake_ = true;
                last_async_wake_mono_ms_ = now_ms;
                need_async_wake = true;
#ifdef DIJUN_HOST_TEST
                test_async_wakes_++;
#endif
            }
        }
    }
    pthread_mutex_unlock(&snap_mtx_);

    if (hit) {
        if (need_async_wake) {
            pthread_mutex_lock(&mtx_);
            if (worker_running_) {
                WakeMonitorLocked();
            }
            pthread_mutex_unlock(&mtx_);
        }
        return;
    }

    /* Slow path: single-flight synchronous refresh with double-check (never hold snap_mtx_ across I/O). */
    pthread_mutex_lock(&refresh_mtx_);

    uint64_t sample_epoch = 0;
#ifdef DIJUN_HOST_TEST
    int32_t delay_ms = 0;
#endif
    pthread_mutex_lock(&snap_mtx_);
    const int64_t recheck_ms = NowMonoMsLocked();
    ComputeCacheWindowsMs(monitor_active_ ? eff_poll_ms_ : 0, eff_fresh_ms, eff_stale_grace_ms);
    if (cached_snap_valid_ && recheck_ms >= cached_snap_mono_ms_) {
        const uint64_t age_ms = static_cast<uint64_t>(recheck_ms) - static_cast<uint64_t>(cached_snap_mono_ms_);
        if (age_ms < static_cast<uint64_t>(eff_fresh_ms) ||
            (monitor_active_ &&
             (age_ms < static_cast<uint64_t>(eff_stale_grace_ms) || monitor_sampling_))) {
            out = cached_snap_;
#ifdef DIJUN_HOST_TEST
            test_cache_hits_++;
#endif
            pthread_mutex_unlock(&snap_mtx_);
            pthread_mutex_unlock(&refresh_mtx_);
            return;
        }
    }
    sample_epoch = snap_epoch_;
#ifdef DIJUN_HOST_TEST
    delay_ms = test_sample_delay_ms_;
#endif
    pthread_mutex_unlock(&snap_mtx_);

#ifdef DIJUN_HOST_TEST
    if (delay_ms > 0) {
        usleep(static_cast<useconds_t>(delay_ms) * 1000u);
    }
#endif
    DijunBatteryRoSnapshot fresh{};
    dijun_battery_ro_sample(&fresh);
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&snap_mtx_);
    test_sample_count_++;
    pthread_mutex_unlock(&snap_mtx_);
#endif
    PublishCachedSnapshot(fresh, sample_epoch);

    pthread_mutex_unlock(&refresh_mtx_);
    out = fresh;
}

void* BatteryInterfaceImpl::MonitorThreadEntry(void* arg)
{
    auto* self = static_cast<BatteryInterfaceImpl*>(arg);
    if (self != nullptr) {
        self->MonitorLoop();
    }
    return nullptr;
}

bool BatteryInterfaceImpl::SnapshotChanged(const DijunBatteryRoSnapshot& a, const DijunBatteryRoSnapshot& b)
{
    if (a.capacity != b.capacity ||
        a.raw_capacity != b.raw_capacity ||
        a.charge_limit_pct != b.charge_limit_pct ||
        a.bypass_active != b.bypass_active ||
        a.wireless_revchg_active != b.wireless_revchg_active ||
        a.wireless_tx_status != b.wireless_tx_status ||
        a.usb_not_charging_active != b.usb_not_charging_active ||
        a.typec_lpd_active != b.typec_lpd_active ||
        a.typec_antiburn_active != b.typec_antiburn_active ||
        a.typec_alert_seq != b.typec_alert_seq ||
        a.health_state != b.health_state ||
        a.plugged_type != b.plugged_type ||
        a.charge_state != b.charge_state ||
        a.charge_type != b.charge_type ||
        a.icon_type != b.icon_type ||
        a.display_power_mw != b.display_power_mw ||
        a.is_turbo != b.is_turbo ||
        a.present != b.present) {
        return true;
    }
    if ((a.plugged_max_volt_uv == 0) != (b.plugged_max_volt_uv == 0) ||
        (a.plugged_max_curr_ua == 0) != (b.plugged_max_curr_ua == 0)) {
        return true;
    }
    if (AbsDiffI32(a.temperature_tenth_c, b.temperature_tenth_c) >= 10) {
        return true;
    }
    return false;
}

void BatteryInterfaceImpl::FillBatteryInfo(const DijunBatteryRoSnapshot& snap, BatteryInfo& outInfo)
{
    outInfo.capacity = snap.capacity;
    outInfo.voltage = snap.voltage_uv;
    outInfo.temperature = snap.temperature_tenth_c;
    outInfo.healthState = snap.health_state;
    outInfo.pluggedType = snap.plugged_type;
    outInfo.pluggedMaxCurrent = snap.plugged_max_curr_ua;
    outInfo.pluggedMaxVoltage = snap.plugged_max_volt_uv;
    outInfo.chargeState = snap.charge_state;
    outInfo.chargeCounter = snap.charge_counter_uah;
    outInfo.totalEnergy = snap.total_energy_uah;
    outInfo.curAverage = snap.current_avg_ua;
    outInfo.curNow = snap.current_now_ua;
    outInfo.remainEnergy = snap.remain_energy_uah;
    outInfo.present = snap.present;
    outInfo.technology = snap.technology[0] ? snap.technology : "Li-poly";
    outInfo.uevent.clear();
}

void BatteryInterfaceImpl::EmitFastChargeUiEvents(const sptr<IBatteryCallback>& cb,
                                                  const DijunBatteryRoSnapshot& cur,
                                                  bool sendTurbo)
{
    if (cb == nullptr)
        return;
    BatteryInfo ev{};
    FillBatteryInfo(cur, ev);
    ev.uevent = "UI_ICON_TYPE=" + std::to_string(cur.icon_type) + "$sendcommonevent";
    cb->Update(ev);
    ev.uevent = "UI_MAX_POWER=" + std::to_string(cur.display_power_mw) + "$sendcommonevent";
    cb->Update(ev);
    if (sendTurbo && cur.is_turbo != 0) {
        ev.uevent = "BMS_EVT=TURBO_CHARGE$sendcommonevent";
        cb->Update(ev);
    }
}

void BatteryInterfaceImpl::MonitorLoop()
{
    int rapid_ticks_left = 0;

    for (;;) {
        pthread_mutex_lock(&mtx_);
        if (stop_requested_) {
            /* Clear monitor_active_ immediately so GetCachedSnapshot() never trusts an exited
             * self-unregistered worker before an external Register()/UnRegister() joins it. */
            pthread_mutex_lock(&snap_mtx_);
            monitor_active_ = false;
            monitor_sampling_ = false;
            eff_poll_ms_ = 0;
            pthread_mutex_unlock(&snap_mtx_);
            pthread_mutex_unlock(&mtx_);
            break;
        }
        sptr<IBatteryCallback> cb = callback_;
        bool push_initial = force_initial_push_;
        force_initial_push_ = false;
        int efd = wake_efd_;
        int nlfd = uevent_fd_;
        bool had_prev = has_last_snap_;
        bool had_last_push = has_last_push_;
        int64_t last_push_ms = last_push_mono_ms_;
        DijunBatteryRoSnapshot prev = last_snap_;
#ifdef DIJUN_HOST_TEST
        char root_copy[PATH_MAX]{};
        if (!test_sysroot_.empty() && test_sysroot_.size() < sizeof(root_copy)) {
            memcpy(root_copy, test_sysroot_.data(), test_sysroot_.size() + 1U);
        }
#endif
        pthread_mutex_unlock(&mtx_);

        if (nlfd < 0 && uevent_reopen_pending_) {
            const int64_t real_now = MonotonicNowMs();
            if (ElapsedOrRewoundMs(uevent_closed_mono_ms_, real_now, kUeventReopenBackoffMs)) {
                int new_nlfd = OpenOptionalUeventSocket();
                if (new_nlfd >= 0) {
                    pthread_mutex_lock(&mtx_);
                    if (!stop_requested_ && uevent_fd_ < 0) {
                        uevent_fd_ = new_nlfd;
                        nlfd = new_nlfd;
                        uevent_reopen_pending_ = false;
                        uevent_closed_mono_ms_ = 0;
                    } else {
                        close(new_nlfd);
                        nlfd = uevent_fd_;
                    }
                    pthread_mutex_unlock(&mtx_);
                } else {
                    uevent_closed_mono_ms_ = real_now;
                }
            }
        }

        uint64_t sample_epoch = 0;
#ifdef DIJUN_HOST_TEST
        int32_t delay_ms = 0;
        bool use_fake_clock = false;
        bool use_real_cadence = false;
#endif
        pthread_mutex_lock(&snap_mtx_);
        sample_epoch = snap_epoch_;
        monitor_sampling_ = true;
#ifdef DIJUN_HOST_TEST
        delay_ms = test_sample_delay_ms_;
        use_fake_clock = test_use_fake_clock_;
        use_real_cadence = test_real_cadence_;
#endif
        pthread_mutex_unlock(&snap_mtx_);

#ifdef DIJUN_HOST_TEST
        if (delay_ms > 0) {
            usleep(static_cast<useconds_t>(delay_ms) * 1000u);
        }
#endif
        DijunBatteryRoSnapshot cur{};
        dijun_battery_ro_sample(&cur);
#ifdef DIJUN_HOST_TEST
        const bool screen_on = ReadScreenStateRo(root_copy);
#else
        const bool screen_on = ReadScreenStateRo(nullptr);
#endif

        const bool plug_edge = (cur.fg_unready == 0) &&
                               (((push_initial || !had_prev) && cur.plugged_type != 0) ||
                                (had_prev && (prev.plugged_type != cur.plugged_type)));
        int next_rapid_ticks = rapid_ticks_left;
        if (cur.fg_unready != 0) {
            if (next_rapid_ticks < 10)
                next_rapid_ticks = 10;
        } else if (plug_edge || (cur.plugged_type != 0 && cur.display_power_mw == 0)) {
            next_rapid_ticks = 20; /* 4s rapid window for plug edge or PD_PPS handshake */
        }
        const bool is_rapid = (next_rapid_ticks > 0);
        const int32_t eff_poll_ms = ComputePollCadenceMs(cur, screen_on, is_rapid);

        bool epoch_stale = false;
        const int64_t sample_done_real_ms = MonotonicNowMs();
        pthread_mutex_lock(&snap_mtx_);
        const int64_t sample_done_ms = NowMonoMsLocked();
        monitor_sampling_ = false;
#ifdef DIJUN_HOST_TEST
        test_sample_count_++;
#endif
        if (sample_epoch == snap_epoch_) {
            if (plug_edge) {
                /* Bump epoch on plug edge so any stale concurrent reader cannot overwrite cached_snap_ */
                snap_epoch_++;
            }
            cached_snap_ = cur;
            cached_snap_valid_ = true;
            cached_snap_mono_ms_ = sample_done_ms;
            eff_poll_ms_ = eff_poll_ms;
        } else {
            epoch_stale = true;
        }
        pthread_mutex_unlock(&snap_mtx_);

        if (epoch_stale) {
            if (push_initial) {
                pthread_mutex_lock(&mtx_);
                force_initial_push_ = true;
                pthread_mutex_unlock(&mtx_);
            }
            continue;
        }

        rapid_ticks_left = next_rapid_ticks;

        /* baseline-R7 (FINDING-W49D-LIVE-01 source guard):
         * Suppress pushing unready fuelgauge low-capacity transient frames to powermgr;
         * poll rapidly (200 ms) and preserve initial push until mca_fuelgauge becomes ready. */
        if (cur.fg_unready != 0) {
            if (push_initial || !had_prev) {
                pthread_mutex_lock(&mtx_);
                force_initial_push_ = true;
                pthread_mutex_unlock(&mtx_);
            }
        } else {
            bool low_freq_volt_push = had_prev &&
                                      had_last_push &&
                                      ElapsedOrRewoundMs(last_push_ms, sample_done_ms, kLowFreqTelemetryIntervalMs) &&
                                      AbsDiffI32(prev.voltage_uv, cur.voltage_uv) >= kLowFreqVoltDeltaUv;
            bool should_notify = push_initial || !had_prev || SnapshotChanged(prev, cur) || low_freq_volt_push;
            if (should_notify) {
                bool pushed = false;
                if (cb != nullptr) {
                    BatteryInfo info{};
                    FillBatteryInfo(cur, info);
                    cb->Update(info);
                    pushed = true;

                    bool ui_changed = (push_initial && cur.plugged_type != 0) ||
                                      (!had_prev && cur.plugged_type != 0) ||
                                      (had_prev && (prev.plugged_type != cur.plugged_type ||
                                                    prev.charge_type != cur.charge_type ||
                                                    prev.icon_type != cur.icon_type ||
                                                    prev.display_power_mw != cur.display_power_mw));
                    if (ui_changed) {
                        bool send_turbo = (cur.is_turbo != 0) && (!had_prev || prev.is_turbo == 0 || push_initial);
                        EmitFastChargeUiEvents(cb, cur, send_turbo);
                    }
                    bool prev_alert = had_prev && (prev.typec_lpd_active != 0 || prev.typec_antiburn_active != 0);
                    bool cur_alert = (cur.typec_lpd_active != 0 || cur.typec_antiburn_active != 0);
                    bool safety_edge = (!had_prev && cur_alert) ||
                                       (had_prev && (prev.typec_lpd_active != cur.typec_lpd_active ||
                                                     prev.typec_antiburn_active != cur.typec_antiburn_active)) ||
                                       (prev_alert && !cur_alert);
                    if (safety_edge) {
                        BatteryInfo sev{};
                        FillBatteryInfo(cur, sev);
                        sev.uevent = std::string("TYPEC_SAFETY_ALERT=") +
                                     FormatTypeCSafetyAlertToken(cur) + "$sendcommonevent";
                        cb->Update(sev);
                    }
                    bool wls_tx_edge = (!had_prev && cur.wireless_tx_status != 0) ||
                                       (had_prev && (prev.wireless_tx_status != cur.wireless_tx_status));
                    if (wls_tx_edge) {
                        BatteryInfo wtx{};
                        FillBatteryInfo(cur, wtx);
                        wtx.uevent = std::string("WIRELESS_TX_STATUS=") +
                                     std::to_string(cur.wireless_tx_status) + "$sendcommonevent";
                        cb->Update(wtx);
                    }
                }

                pthread_mutex_lock(&mtx_);
                last_snap_ = cur;
                has_last_snap_ = true;
                if (pushed) {
                    has_last_push_ = true;
                    last_push_mono_ms_ = sample_done_ms;
                }
                pthread_mutex_unlock(&mtx_);
            }
        }

        if (rapid_ticks_left > 0)
            rapid_ticks_left--;

#ifdef DIJUN_HOST_TEST
        int32_t wait_timeout_ms = use_real_cadence
                                      ? eff_poll_ms
                                      : (is_rapid ? kHostRapidTimeoutMs : kHostPollTimeoutMs);
#else
        int32_t wait_timeout_ms = eff_poll_ms;
#endif

        if (efd >= 0) {
            bool nl_cooldown_active = false;
            int64_t nl_cooldown_start_ms = 0;
            for (;;) {
                const int64_t real_now = MonotonicNowMs();
                int rem_ms = 0;
#ifdef DIJUN_HOST_TEST
                if (use_fake_clock) {
                    /* Under deterministic fake clock, wait on efd/nlfd in short slices so StopMonitor
                     * and fake-clock tests stay responsive without wall-clock expiry races. */
                    const int64_t fake_now = NowMonoMs();
                    if (ElapsedOrRewoundMs(sample_done_ms, fake_now, eff_poll_ms)) {
                        break;
                    }
                    rem_ms = 20;
                } else {
                    rem_ms = RemainingTimeoutMs(sample_done_real_ms, real_now, wait_timeout_ms);
                    if (rem_ms <= 0)
                        break;
                }
#else
                rem_ms = RemainingTimeoutMs(sample_done_real_ms, real_now, wait_timeout_ms);
                if (rem_ms <= 0)
                    break;
#endif

                int cd_rem = 0;
                if (nl_cooldown_active) {
                    cd_rem = RemainingTimeoutMs(nl_cooldown_start_ms, real_now,
                                                static_cast<int>(kUeventMinSampleIntervalMs));
                    if (cd_rem <= 0)
                        nl_cooldown_active = false;
                }
                const bool poll_nl = (nlfd >= 0 && !nl_cooldown_active);
                if (nlfd >= 0 && !poll_nl && cd_rem > 0 && cd_rem < rem_ms)
                    rem_ms = cd_rem;

                struct pollfd pfds[2]{};
                nfds_t nfds = 0;
                pfds[nfds].fd = efd;
                pfds[nfds].events = POLLIN;
                nfds++;
                if (poll_nl) {
                    pfds[nfds].fd = nlfd;
                    pfds[nfds].events = POLLIN;
                    nfds++;
                }
                int pr = poll(pfds, nfds, rem_ms);
                if (pr < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                if (pr == 0) {
#ifdef DIJUN_HOST_TEST
                    if (use_fake_clock) {
                        pthread_mutex_lock(&mtx_);
                        bool stopping = stop_requested_;
                        pthread_mutex_unlock(&mtx_);
                        if (stopping)
                            break;
                        continue;
                    }
#endif
                    if (nlfd >= 0 && !poll_nl &&
                        RemainingTimeoutMs(sample_done_real_ms, MonotonicNowMs(), wait_timeout_ms) > 0) {
                        continue;
                    }
                    break;
                }

                bool woke_by_efd = false;
                if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    woke_by_efd = true;
                } else if ((pfds[0].revents & POLLIN) != 0) {
                    DrainEventFd(efd);
                    woke_by_efd = true;
                }

                bool saw_batt_uevent = false;
                bool saw_plug_reset = false;
                bool saw_uev_force_refresh = false;
                if (poll_nl && nfds > 1 &&
                    (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    if ((pfds[1].revents & POLLNVAL) != 0) {
                        CloseUeventFdIfMatch(nlfd, true);
                        nlfd = -1;
                        uevent_reopen_pending_ = true;
                        uevent_closed_mono_ms_ = MonotonicNowMs();
                    } else {
                        UeventDrainResult dr = DrainUeventSocket(nlfd, true);
#ifdef DIJUN_HOST_TEST
                        pthread_mutex_lock(&snap_mtx_);
                        test_uevent_drained_ += dr.drained;
                        test_uevent_filtered_ += dr.filtered;
                        test_uevent_enobufs_ += dr.enobufs_cnt;
                        pthread_mutex_unlock(&snap_mtx_);
#endif
                        if (dr.saw_power)
                            saw_batt_uevent = true;
                        if (dr.saw_plug_reset)
                            saw_plug_reset = true;
                        if (dr.saw_enobufs || dr.saw_force_refresh)
                            saw_uev_force_refresh = true;
                        if (dr.fatal_err ||
                            ((pfds[1].revents & (POLLERR | POLLHUP)) != 0 &&
                             dr.drained == 0U && !dr.saw_enobufs)) {
                            CloseUeventFdIfMatch(nlfd, false);
                            nlfd = -1;
                            uevent_reopen_pending_ = true;
                            uevent_closed_mono_ms_ = MonotonicNowMs();
                        } else if (dr.hit_limit && !saw_batt_uevent) {
                            /* Pause re-polling flooded socket briefly to prevent busy spin */
                            nl_cooldown_active = true;
                            nl_cooldown_start_ms = MonotonicNowMs();
                        }
                    }
                }

                if (saw_plug_reset) {
                    dijun_battery_ro_invalidate_telem_cache(1);
                } else if (saw_uev_force_refresh) {
                    dijun_battery_ro_invalidate_telem_cache(0);
                }
                if (saw_batt_uevent) {
                    /* Immediately invalidate cached snapshot so concurrent IPC sees fresh post-uevent state */
                    InvalidateCachedSnapshot();
#ifdef DIJUN_HOST_TEST
                    pthread_mutex_lock(&snap_mtx_);
                    test_uevent_wakes_++;
                    pthread_mutex_unlock(&snap_mtx_);
#endif
                }

                if (woke_by_efd)
                    break;

                if (saw_batt_uevent) {
                    const int debounce_max_ms =
                        (wait_timeout_ms < static_cast<int32_t>(kUeventMinSampleIntervalMs))
                            ? static_cast<int>(wait_timeout_ms)
                            : static_cast<int>(kUeventMinSampleIntervalMs);
                    if (RemainingTimeoutMs(sample_done_real_ms, MonotonicNowMs(), debounce_max_ms) <= 0)
                        break;
                    /* Debounce uevent bursts: coalesce rapid storms until >=150ms since last sample */
                    bool db_nl_paused = false;
                    for (;;) {
                        const int drem =
                            RemainingTimeoutMs(sample_done_real_ms, MonotonicNowMs(), debounce_max_ms);
                        if (drem <= 0)
                            break;
                        const bool db_poll_nl = (nlfd >= 0 && !db_nl_paused);
                        struct pollfd dpfds[2]{};
                        nfds_t dnfds = 0;
                        dpfds[dnfds].fd = efd;
                        dpfds[dnfds].events = POLLIN;
                        dnfds++;
                        if (db_poll_nl) {
                            dpfds[dnfds].fd = nlfd;
                            dpfds[dnfds].events = POLLIN;
                            dnfds++;
                        }
                        int dpr = poll(dpfds, dnfds, drem);
                        if (dpr < 0) {
                            if (errno == EINTR)
                                continue;
                            break;
                        }
                        if (dpr == 0)
                            break;
                        bool db_woke_by_efd = false;
                        if ((dpfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                            db_woke_by_efd = true;
                        } else if ((dpfds[0].revents & POLLIN) != 0) {
                            DrainEventFd(efd);
                            db_woke_by_efd = true;
                        }
                        /* Always drain pending nlfd BEFORE breaking on efd so simultaneous ONLINE=0/typec
                         * uevents invalidate g_telem_cache ahead of the next sample. */
                        if (db_poll_nl && dnfds > 1 &&
                            (dpfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) {
                            if ((dpfds[1].revents & POLLNVAL) != 0) {
                                CloseUeventFdIfMatch(nlfd, true);
                                nlfd = -1;
                                uevent_reopen_pending_ = true;
                                uevent_closed_mono_ms_ = MonotonicNowMs();
                            } else {
                                UeventDrainResult ddr = DrainUeventSocket(nlfd, false);
#ifdef DIJUN_HOST_TEST
                                pthread_mutex_lock(&snap_mtx_);
                                test_uevent_drained_ += ddr.drained;
                                test_uevent_enobufs_ += ddr.enobufs_cnt;
                                pthread_mutex_unlock(&snap_mtx_);
#endif
                                if (ddr.saw_plug_reset) {
                                    dijun_battery_ro_invalidate_telem_cache(1);
                                    InvalidateCachedSnapshot();
                                } else if (ddr.saw_enobufs || ddr.saw_force_refresh) {
                                    dijun_battery_ro_invalidate_telem_cache(0);
                                    InvalidateCachedSnapshot();
                                }
                                if (ddr.fatal_err ||
                                    ((dpfds[1].revents & (POLLERR | POLLHUP)) != 0 &&
                                     ddr.drained == 0U && !ddr.saw_enobufs)) {
                                    CloseUeventFdIfMatch(nlfd, false);
                                    nlfd = -1;
                                    uevent_reopen_pending_ = true;
                                    uevent_closed_mono_ms_ = MonotonicNowMs();
                                } else if (ddr.hit_limit) {
                                    db_nl_paused = true;
                                }
                            }
                        }
                        if (db_woke_by_efd)
                            break;
                    }
                    break;
                }
            }
        } else {
            usleep(static_cast<useconds_t>(wait_timeout_ms) * 1000u);
        }
    }
}

int32_t BatteryInterfaceImpl::Register(const sptr<IBatteryCallback>& event)
{
    if (event == nullptr) {
        return HDF_ERR_INVALID_PARAM;
    }
    pthread_mutex_lock(&mtx_);
    if (worker_running_ && pthread_equal(pthread_self(), worker_thread_)) {
        if (worker_stopping_) {
            pthread_mutex_unlock(&mtx_);
            return HDF_ERR_DEVICE_BUSY;
        }
        callback_ = event;
        force_initial_push_ = true;
        stop_requested_ = false;
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
    while (worker_stopping_ || (worker_running_ && stop_requested_)) {
        if (worker_stopping_) {
            pthread_cond_wait(&stop_cv_, &mtx_);
            continue;
        }
        /* Reap exiting/exited self-unregistered worker before spawning a fresh one */
        worker_stopping_ = true;
        pthread_t old_tid = worker_thread_;
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        pthread_join(old_tid, nullptr);
        pthread_mutex_lock(&mtx_);
        CleanupStoppedWorkerLocked();
        worker_stopping_ = false;
        pthread_cond_broadcast(&stop_cv_);
    }
    callback_ = event;
    force_initial_push_ = true;
    const bool was_running = worker_running_;
    int32_t rc = StartMonitorLocked();
    if (rc == HDF_SUCCESS && was_running) {
        WakeMonitorLocked();
    }
    pthread_mutex_unlock(&mtx_);
    return rc;
}

int32_t BatteryInterfaceImpl::UnRegister()
{
    StopMonitor();
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::ChangePath(const std::string& path)
{
    DIJUN_LOGI(kLogTag, "%{public}s ChangePath path=%{public}s", kBuildId, path.c_str());
    dijun_battery_ro_set_battery_dir(path.c_str());
    InvalidateCachedSnapshot();
    pthread_mutex_lock(&mtx_);
    has_last_snap_ = false;
    has_last_push_ = false;
    last_push_mono_ms_ = 0;
    WakeMonitorLocked();
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCapacity(int32_t& capacity)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    capacity = snap.capacity;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetVoltage(int32_t& voltage)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    voltage = snap.voltage_uv;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTemperature(int32_t& temperature)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    temperature = snap.temperature_tenth_c;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetHealthState(BatteryHealthState& healthState)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    healthState = static_cast<BatteryHealthState>(snap.health_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPluggedType(BatteryPluggedType& pluggedType)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    pluggedType = static_cast<BatteryPluggedType>(snap.plugged_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeState(BatteryChargeState& chargeState)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    chargeState = static_cast<BatteryChargeState>(snap.charge_state);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetPresent(bool& present)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    present = (snap.present != 0);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTechnology(std::string& technology)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    technology = snap.technology[0] ? snap.technology : "Li-poly";
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetTotalEnergy(int32_t& totalEnergy)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    totalEnergy = snap.total_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentAverage(int32_t& curAverage)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    curAverage = snap.current_avg_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetCurrentNow(int32_t& curNow)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    curNow = snap.current_now_ua;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetRemainEnergy(int32_t& remainEnergy)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    remainEnergy = snap.remain_energy_uah;
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryInfo(BatteryInfo& info)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    FillBatteryInfo(snap, info);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetChargingLimit(const std::vector<ChargingLimit>& chargingLimit)
{
    if (chargingLimit.size() > 32) {
        return HDF_ERR_INVALID_PARAM;
    }
    /* Strict read-only mode: record advisory limits in memory only; never touch /sys charger nodes */
    pthread_mutex_lock(&mtx_);
    advisory_limits_ = chargingLimit;
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetChargeType(ChargeType& type)
{
    DijunBatteryRoSnapshot snap{};
    GetCachedSnapshot(snap);
    type = static_cast<ChargeType>(snap.charge_type);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::SetBatteryConfig(const std::string& sceneName, const std::string& value)
{
    if (sceneName.empty() || sceneName.size() > 128 || value.size() > 512 ||
        sceneName.find('\0') != std::string::npos ||
        value.find('\0') != std::string::npos) {
        return HDF_ERR_INVALID_PARAM;
    }
#ifdef DIJUN_HOST_TEST
    if (sceneName == "__dijun_test_sysroot") {
        pthread_mutex_lock(&mtx_);
        dijun_battery_ro_set_sysroot(value.c_str());
        const char* cur_sr = dijun_battery_ro_get_sysroot();
        test_sysroot_ = (cur_sr != nullptr && strcmp(cur_sr, "/") != 0) ? cur_sr : "";
        has_last_snap_ = false;
        has_last_push_ = false;
        last_push_mono_ms_ = 0;
        InvalidateCachedSnapshot();
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_sample_delay_ms") {
        long ms = strtol(value.c_str(), nullptr, 10);
        if (ms < 0)
            ms = 0;
        if (ms > 2000)
            ms = 2000;
        pthread_mutex_lock(&snap_mtx_);
        test_sample_delay_ms_ = static_cast<int32_t>(ms);
        pthread_mutex_unlock(&snap_mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_reset_stats") {
        pthread_mutex_lock(&snap_mtx_);
        test_sample_count_ = 0;
        test_cache_hits_ = 0;
        test_async_wakes_ = 0;
        test_uevent_wakes_ = 0;
        test_uevent_drained_ = 0;
        test_uevent_filtered_ = 0;
        test_uevent_enobufs_ = 0;
        test_uevent_closed_ = 0;
        pthread_mutex_unlock(&snap_mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_fake_mono_ms") {
        if (value == "off") {
            pthread_mutex_lock(&snap_mtx_);
            test_use_fake_clock_ = false;
            test_fake_mono_ms_ = 0;
            pthread_mutex_unlock(&snap_mtx_);
            dijun_battery_ro_test_set_mono_ms(0, 0);
        } else {
            long long ms = strtoll(value.c_str(), nullptr, 10);
            pthread_mutex_lock(&snap_mtx_);
            test_use_fake_clock_ = true;
            test_fake_mono_ms_ = static_cast<int64_t>(ms);
            pthread_mutex_unlock(&snap_mtx_);
            dijun_battery_ro_test_set_mono_ms(1, static_cast<int64_t>(ms));
        }
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_real_cadence") {
        pthread_mutex_lock(&snap_mtx_);
        test_real_cadence_ = (value == "1");
        pthread_mutex_unlock(&snap_mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_uevent_fd") {
        long raw_fd = strtol(value.c_str(), nullptr, 10);
        int dup_fd = -1;
        if (raw_fd >= 0 && raw_fd <= INT_MAX) {
            struct stat ust{};
            if (fstat(static_cast<int>(raw_fd), &ust) != 0 || !S_ISSOCK(ust.st_mode))
                return HDF_ERR_INVALID_PARAM;
            dup_fd = fcntl(static_cast<int>(raw_fd), F_DUPFD_CLOEXEC, 0);
            if (dup_fd < 0)
                return HDF_FAILURE;
            int fl = fcntl(dup_fd, F_GETFL, 0);
            if (fl >= 0)
                (void)fcntl(dup_fd, F_SETFL, fl | O_NONBLOCK);
        }
        pthread_mutex_lock(&mtx_);
        if (test_injected_uevent_fd_ >= 0) {
            close(test_injected_uevent_fd_);
            test_injected_uevent_fd_ = -1;
        }
        test_injected_uevent_fd_ = dup_fd;
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_wake") {
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return HDF_SUCCESS;
    }
#endif
    if (strcasecmp(sceneName.c_str(), "wireless_tx") == 0 ||
        strcasecmp(sceneName.c_str(), "wireless_tx_status") == 0) {
        const char* req = nullptr;
        const char* ok_tok = nullptr;
        if (value == "1") {
            req = "SET wireless_tx 1\n";
            ok_tok = "OK 1";
        } else if (value == "0") {
            req = "SET wireless_tx 0\n";
            ok_tok = "OK 0";
        } else {
            return HDF_ERR_INVALID_PARAM;
        }
        char sock_path[256]{};
        if (!ResolvePdJeitaSockPath(&mtx_,
#ifdef DIJUN_HOST_TEST
                                    &test_sysroot_,
#else
                                    nullptr,
#endif
                                    sock_path, sizeof(sock_path))) {
            return HDF_FAILURE;
        }
        int32_t drc = DelegateGuardRequest(sock_path, req, ok_tok);
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return drc;
    }
    if (strcasecmp(sceneName.c_str(), "usb_not_charging") == 0) {
        const char* req = nullptr;
        const char* ok_tok = nullptr;
        if (strcasecmp(value.c_str(), "stopsink") == 0 || value == "1") {
            req = "SET usb_not_charging stopsink\n";
            ok_tok = "OK STOP_SINK";
        } else if (strcasecmp(value.c_str(), "startsink") == 0 || value == "0") {
            req = "SET usb_not_charging startsink\n";
            ok_tok = "OK START_SINK";
        } else {
            return HDF_ERR_INVALID_PARAM;
        }
        char sock_path[256]{};
        if (!ResolvePdJeitaSockPath(&mtx_,
#ifdef DIJUN_HOST_TEST
                                    &test_sysroot_,
#else
                                    nullptr,
#endif
                                    sock_path, sizeof(sock_path))) {
            return HDF_FAILURE;
        }
        int32_t drc = DelegateGuardRequest(sock_path, req, ok_tok);
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return drc;
    }
    if (strcasecmp(sceneName.c_str(), "bypass_ctrl") == 0) {
        const char* req = nullptr;
        const char* ok_tok = nullptr;
        if (value == "1") {
            req = "SET bypass_ctrl 1\n";
            ok_tok = "OK 1";
        } else if (value == "0") {
            req = "SET bypass_ctrl 0\n";
            ok_tok = "OK 0";
        } else {
            return HDF_ERR_INVALID_PARAM;
        }
        char sock_path[256]{};
        if (!ResolvePdJeitaSockPath(&mtx_,
#ifdef DIJUN_HOST_TEST
                                    &test_sysroot_,
#else
                                    nullptr,
#endif
                                    sock_path, sizeof(sock_path))) {
            return HDF_FAILURE;
        }
        int32_t drc = DelegateGuardRequest(sock_path, req, ok_tok);
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return drc;
    }
    if (strcasecmp(sceneName.c_str(), "charge_temp_limit") == 0) {
        const char* req = nullptr;
        const char* ok_tok = nullptr;
        if (value == "1") {
            req = "SET charge_temp_limit 1\n";
            ok_tok = "OK 1";
        } else if (value == "0") {
            req = "SET charge_temp_limit 0\n";
            ok_tok = "OK 0";
        } else {
            return HDF_ERR_INVALID_PARAM;
        }
        char sock_path[256]{};
        if (!ResolvePdJeitaSockPath(&mtx_,
#ifdef DIJUN_HOST_TEST
                                    &test_sysroot_,
#else
                                    nullptr,
#endif
                                    sock_path, sizeof(sock_path))) {
            return HDF_FAILURE;
        }
        int32_t drc = DelegateGuardRequest(sock_path, req, ok_tok);
        InvalidateCachedSnapshot();
        pthread_mutex_lock(&mtx_);
        WakeMonitorLocked();
        pthread_mutex_unlock(&mtx_);
        return drc;
    }
    /* Memory-only configuration mirror; zero kernel sysfs writes */
    pthread_mutex_lock(&mtx_);
    bool updated = false;
    for (auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            kv.second = value;
            updated = true;
            break;
        }
    }
    if (!updated && config_kv_.size() < 32) {
        config_kv_.push_back(std::make_pair(sceneName, value));
    }
    pthread_mutex_unlock(&mtx_);
    InvalidateCachedSnapshot();
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::GetBatteryConfig(const std::string& sceneName, std::string& value)
{
    if (sceneName.empty() || sceneName.find('\0') != std::string::npos) {
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    if (strcasecmp(sc, "build_tag") == 0) {
        value = kBuildId;
        return HDF_SUCCESS;
    }
    if (strcasecmp(sc, "mode") == 0) {
        value = "read_only";
        return HDF_SUCCESS;
    }
#ifdef DIJUN_HOST_TEST
    if (sceneName == "__dijun_test_sample_count") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t cnt = test_sample_count_;
        pthread_mutex_unlock(&snap_mtx_);
        value = std::to_string(cnt);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_cache_hits") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t hits = test_cache_hits_;
        pthread_mutex_unlock(&snap_mtx_);
        value = std::to_string(hits);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_async_wakes") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t wakes = test_async_wakes_;
        pthread_mutex_unlock(&snap_mtx_);
        value = std::to_string(wakes);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_eff_poll_ms" ||
        sceneName == "__dijun_test_eff_fresh_ms" ||
        sceneName == "__dijun_test_eff_stale_ms") {
        pthread_mutex_lock(&snap_mtx_);
        int32_t pm = monitor_active_ ? eff_poll_ms_ : 0;
        pthread_mutex_unlock(&snap_mtx_);
        int64_t fm = 0, sm = 0;
        ComputeCacheWindowsMs(pm, fm, sm);
        if (sceneName == "__dijun_test_eff_poll_ms")
            value = std::to_string(pm);
        else if (sceneName == "__dijun_test_eff_fresh_ms")
            value = std::to_string(fm);
        else
            value = std::to_string(sm);
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_uevent_stats") {
        pthread_mutex_lock(&snap_mtx_);
        uint64_t w = test_uevent_wakes_;
        uint64_t d = test_uevent_drained_;
        uint64_t f = test_uevent_filtered_;
        uint64_t e = test_uevent_enobufs_;
        uint64_t c = test_uevent_closed_;
        pthread_mutex_unlock(&snap_mtx_);
        char sbuf[192]{};
        snprintf(sbuf, sizeof(sbuf),
                 "wakes=%llu drained=%llu filtered=%llu enobufs=%llu closed=%llu",
                 static_cast<unsigned long long>(w),
                 static_cast<unsigned long long>(d),
                 static_cast<unsigned long long>(f),
                 static_cast<unsigned long long>(e),
                 static_cast<unsigned long long>(c));
        value = sbuf;
        return HDF_SUCCESS;
    }
    if (sceneName == "__dijun_test_screen_on") {
        char root_copy[PATH_MAX]{};
        pthread_mutex_lock(&mtx_);
        if (!test_sysroot_.empty() && test_sysroot_.size() < sizeof(root_copy)) {
            memcpy(root_copy, test_sysroot_.data(), test_sysroot_.size() + 1U);
        }
        pthread_mutex_unlock(&mtx_);
        value = ReadScreenStateRo(root_copy) ? "1" : "0";
        return HDF_SUCCESS;
    }
#endif
    if (strcasecmp(sc, "charger_type") == 0 ||
        strcasecmp(sc, "icon_type") == 0 ||
        strcasecmp(sc, "max_power") == 0 ||
        strcasecmp(sc, "display_max_power") == 0 ||
        strcasecmp(sc, "inner_max_power") == 0 ||
        strcasecmp(sc, "soc_decimal") == 0 ||
        strcasecmp(sc, "turbo_status") == 0 ||
        strcasecmp(sc, "raw_capacity") == 0 ||
        strcasecmp(sc, "charge_limit_pct") == 0 ||
        strcasecmp(sc, "ui_normalized") == 0 ||
        strcasecmp(sc, "bypass_active") == 0 ||
        strcasecmp(sc, "wireless_revchg_state") == 0 ||
        strcasecmp(sc, "wireless_tx") == 0 ||
        strcasecmp(sc, "wireless_tx_status") == 0 ||
        strcasecmp(sc, "usb_not_charging") == 0 ||
        strcasecmp(sc, "bypass_ctrl") == 0 ||
        strcasecmp(sc, "charge_temp_limit") == 0 ||
        strcasecmp(sc, "typec_safety") == 0 ||
        strcasecmp(sc, "battery_health_pct") == 0 ||
        strcasecmp(sc, "cycle_count") == 0 ||
        strcasecmp(sc, "batt_cycle") == 0 ||
        strcasecmp(sc, "charge_full_mah") == 0 ||
        strcasecmp(sc, "charge_design_mah") == 0 ||
        strcasecmp(sc, "charged_mah") == 0) {
        DijunBatteryRoSnapshot snap{};
        GetCachedSnapshot(snap);
        if (strcasecmp(sc, "charger_type") == 0) {
            value = std::to_string(snap.charge_type);
        } else if (strcasecmp(sc, "icon_type") == 0) {
            value = std::to_string(snap.icon_type);
        } else if (strcasecmp(sc, "soc_decimal") == 0) {
            value = std::to_string(snap.soc_decimal);
        } else if (strcasecmp(sc, "turbo_status") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.is_turbo));
        } else if (strcasecmp(sc, "raw_capacity") == 0) {
            value = std::to_string(snap.raw_capacity);
        } else if (strcasecmp(sc, "charge_limit_pct") == 0) {
            value = std::to_string(snap.charge_limit_pct);
        } else if (strcasecmp(sc, "ui_normalized") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.ui_normalized));
        } else if (strcasecmp(sc, "bypass_active") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.bypass_active));
        } else if (strcasecmp(sc, "wireless_revchg_state") == 0 ||
                   strcasecmp(sc, "wireless_tx") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.wireless_revchg_active));
        } else if (strcasecmp(sc, "wireless_tx_status") == 0) {
            value = std::to_string(snap.wireless_tx_status);
        } else if (strcasecmp(sc, "usb_not_charging") == 0) {
            value = (snap.usb_not_charging_active != 0) ? "STOP_SINK" : "START_SINK";
        } else if (strcasecmp(sc, "bypass_ctrl") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.bypass_ctrl_active));
        } else if (strcasecmp(sc, "charge_temp_limit") == 0) {
            value = std::to_string(static_cast<int32_t>(snap.charge_temp_limit_active));
        } else if (strcasecmp(sc, "typec_safety") == 0) {
            value = FormatTypeCSafetyReason(snap);
        } else if (strcasecmp(sc, "battery_health_pct") == 0) {
            value = std::to_string(snap.battery_health_pct);
        } else if (strcasecmp(sc, "cycle_count") == 0 ||
                   strcasecmp(sc, "batt_cycle") == 0) {
            value = std::to_string(snap.cycle_count);
        } else if (strcasecmp(sc, "charge_full_mah") == 0) {
            value = std::to_string(snap.charge_full_mah);
        } else if (strcasecmp(sc, "charge_design_mah") == 0) {
            value = std::to_string(snap.charge_design_mah);
        } else if (strcasecmp(sc, "charged_mah") == 0) {
            value = std::to_string(snap.charged_mah);
        } else {
            value = std::to_string(snap.display_power_mw);
        }
        return HDF_SUCCESS;
    }
    pthread_mutex_lock(&mtx_);
    value.clear();
    for (const auto& kv : config_kv_) {
        if (kv.first == sceneName) {
            value = kv.second;
            break;
        }
    }
    pthread_mutex_unlock(&mtx_);
    return HDF_SUCCESS;
}

int32_t BatteryInterfaceImpl::IsBatteryConfigSupported(const std::string& sceneName, bool& value)
{
    if (sceneName.empty() || sceneName.find('\0') != std::string::npos) {
        value = false;
        return HDF_ERR_INVALID_PARAM;
    }
    const char* sc = sceneName.c_str();
    value = (strcasecmp(sc, "build_tag") == 0 ||
             strcasecmp(sc, "mode") == 0 ||
             strcasecmp(sc, "charger_type") == 0 ||
             strcasecmp(sc, "icon_type") == 0 ||
             strcasecmp(sc, "max_power") == 0 ||
             strcasecmp(sc, "display_max_power") == 0 ||
             strcasecmp(sc, "inner_max_power") == 0 ||
             strcasecmp(sc, "soc_decimal") == 0 ||
             strcasecmp(sc, "turbo_status") == 0 ||
             strcasecmp(sc, "raw_capacity") == 0 ||
             strcasecmp(sc, "charge_limit_pct") == 0 ||
             strcasecmp(sc, "ui_normalized") == 0 ||
             strcasecmp(sc, "bypass_active") == 0 ||
             strcasecmp(sc, "wireless_revchg_state") == 0 ||
             strcasecmp(sc, "wireless_tx") == 0 ||
             strcasecmp(sc, "wireless_tx_status") == 0 ||
             strcasecmp(sc, "usb_not_charging") == 0 ||
             strcasecmp(sc, "bypass_ctrl") == 0 ||
             strcasecmp(sc, "charge_temp_limit") == 0 ||
             strcasecmp(sc, "typec_safety") == 0 ||
             strcasecmp(sc, "battery_health_pct") == 0 ||
             strcasecmp(sc, "cycle_count") == 0 ||
             strcasecmp(sc, "batt_cycle") == 0 ||
             strcasecmp(sc, "charge_full_mah") == 0 ||
             strcasecmp(sc, "charge_design_mah") == 0 ||
             strcasecmp(sc, "charged_mah") == 0);
    return HDF_SUCCESS;
}

extern "C" IBatteryInterface* BatteryInterfaceImplGetInstance(void)
{
    auto* impl = new BatteryInterfaceImpl();
    if (impl != nullptr) {
        impl->Init();
    }
    return impl;
}

} // namespace V2_0
} // namespace Battery
} // namespace HDI
} // namespace OHOS
