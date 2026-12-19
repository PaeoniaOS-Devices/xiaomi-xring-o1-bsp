/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_sidecar_runner.c - P1-2 Bionic PIE Sidecar GNSS Supervisor & MTK MNL Bridge
 *
 * Restores full gnss_daemon + agnss_proxy child supervision (which was dropped in the reference baseline,
 * leaving 0 gnss_daemon processes running on live boots) AND cleanly integrates AGPS
 * injection forwarding + unified dijun_gnss_proto.h wire frames:
 *   1. Supervises /vendor/bin/gnss_daemon (ANDROID_SOCKET_gnss_daemon) and optional
 *      /vendor/bin/agnss_proxy (ANDROID_SOCKET_agpsd2, agpsd3) with SIGTERM/SIGCHLD self-pipe,
 *      zombie-free waitpid reaping, exponential backoff, and automatic mpe.conf (mpe_enable=0) +
 *      MNL_Config.xml / mnl.prop seeding.
 *   2. Speaks exact OS4.0.5.0 MTK abstract UDP protocol (\0mtk_hal2mnl / \0mtk_mnl2hal, addrlen=110),
 *      including SET_POSITION_MODE (108: MS_BASED vs STANDALONE) prior to GPS_START (102),
 *      SET_GPS_MEASUREMENT (601), MNLD_REBOOT (1) state replay, REQUEST_UTC_TIME (301) -> INJECT_TIME
 *      (105, CLOCK_BOOTTIME), AGPS (105/106/107/301/302[5x32b]/303), and NET_STATE/AVAIL (501/502).
 *   3. Emits canonical dijun_gnss_proto.h frames (DijunGnssWireLocation, DijunGnssWireSvHdr+Items,
 *      DijunGnssWireNmeaHdr+bytes, DijunGnssWireStatus) to dijun_gnss_bridge.
 *   4. Writes bounded privacy-safe rotating logs (<= 64 KiB, zero raw coords/MACs) to
 *      <data_dir>/gnss_sidecar_runner.log.
 *   5. ZERO fchmod(), ZERO abort(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dijun_mtk_mnl_proto.h"

#define RUNNER_BUILD_ID          "fix-r3p1-h1-sidecar-20261207"
#define RUNNER_DEFAULT_SOCK      DIJUN_GNSS_DEFAULT_SIDECAR_SOCK
#define RUNNER_DEFAULT_GNSSD     "/vendor/bin/gnss_daemon"
#define RUNNER_DEFAULT_AGNSS     "/vendor/bin/agnss_proxy"
#define RUNNER_DEFAULT_DEV_DIR   "/dev"
#define RUNNER_DEFAULT_CFG_DIR   "/vendor/etc"
#define RUNNER_FALLBACK_CFG_DIR  "/vendor/firmware/gnss"
#define RUNNER_DEFAULT_DATA_DIR  "/data/vendor/gnss"
#define RUNNER_DEFAULT_CTRL_DIR  "/dev/socket"
#define RUNNER_LOG_MAX_BYTES     65536U
#define RUNNER_MAX_RESTARTS_DEF  8

typedef struct {
    const char *sock_path;
    const char *gnssd_bin;
    const char *agnss_bin;
    const char *dev_dir;
    const char *cfg_dir;
    const char *data_dir;
    const char *ctrl_sock_dir;
    const char *hal2mnl_name;
    const char *mnl2hal_name;
    int         enable_agnss;
    int         no_spawn;
    int         ignore_dev_gate;
    int         allow_self_uid;
    int         max_restarts;
    int         base_backoff_ms;
    int         offline_privacy_mode;
    int         show_version;
} RunnerCfg;

typedef struct {
    const char *name;
    const char *bin_path;
    int         is_gnssd;
    const char *gate_dev_rel;
    pid_t       pid;
    int         restarts;
    int         max_restarts;
    uint64_t    last_start_ms;
    uint64_t    next_allowed_ms;
    int         last_exit_code;
    int         last_exit_sig;
    int         gave_up_logged;
    int         missing_logged;
} ManagedChild;

static volatile sig_atomic_t g_stop = 0;
static int    g_sig_pipe[2] = { -1, -1 };
static char   g_log_path[384] = "/data/vendor/gnss/gnss_sidecar_runner.log";
static size_t g_log_bytes = 0;
static int    g_log_inited = 0;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0LL;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int64_t realtime_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 1763942400000LL;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sig_handler(int sig)
{
    if (sig == SIGTERM || sig == SIGINT) {
        g_stop = 1;
    }
    if (g_sig_pipe[1] >= 0) {
        char b = (sig == SIGCHLD) ? 'C' : 'T';
        ssize_t ignored = write(g_sig_pipe[1], &b, 1);
        (void)ignored;
    }
}

static int mkdir_p(const char *path, mode_t mode)
{
    char tmp[384];
    size_t len = strlen(path);
    if (len == 0U || len >= sizeof(tmp)) {
        return -ENAMETOOLONG;
    }
    memcpy(tmp, path, len + 1U);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -errno;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -errno;
    }
    return 0;
}

static void rlog(const char *fmt, ...)
{
    char buf[512];
    uint64_t ms = monotonic_ms();
    int pfx = snprintf(buf, sizeof(buf), "[%llu.%03llu] ",
                       (unsigned long long)(ms / 1000ULL),
                       (unsigned long long)(ms % 1000ULL));
    if (pfx < 0) pfx = 0;
    size_t pos = (size_t)pfx;
    if (pos >= sizeof(buf) - 2U) pos = sizeof(buf) - 2U;

    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + pos, sizeof(buf) - pos - 2U, fmt, ap);
    va_end(ap);
    if (n < 0) return;

    size_t total = pos + (size_t)n;
    if (total > sizeof(buf) - 2U) total = sizeof(buf) - 2U;
    buf[total++] = '\n';
    buf[total] = '\0';

    if (g_log_bytes >= RUNNER_LOG_MAX_BYTES) {
        return;
    }
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (g_log_inited ? O_APPEND : O_TRUNC);
    int fd = open(g_log_path, flags, 0644);
    if (fd >= 0) {
        g_log_inited = 1;
        size_t rem = RUNNER_LOG_MAX_BYTES - g_log_bytes;
        size_t wlen = total < rem ? total : rem;
        ssize_t wn = write(fd, buf, wlen);
        if (wn > 0) g_log_bytes += (size_t)wn;
        close(fd);
    }
}

static int file_exists_at(const char *dir, const char *rel)
{
    char p[384];
    int n = snprintf(p, sizeof(p), "%s/%s", dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(p)) return 0;
    return access(p, F_OK) == 0 ? 1 : 0;
}

static void copy_file_if_missing(const char *src, const char *dst)
{
    if (access(dst, F_OK) == 0 || access(src, R_OK) != 0) {
        return;
    }
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return;
    int dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (dfd < 0) {
        close(sfd);
        return;
    }
    char buf[1024];
    ssize_t rn;
    while ((rn = read(sfd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < rn) {
            ssize_t wn = write(dfd, buf + off, (size_t)(rn - off));
            if (wn <= 0) break;
            off += wn;
        }
    }
    close(dfd);
    close(sfd);
}

static void seed_mpe_disable_if_missing(const char *data_dir)
{
    char p[384];
    int n = snprintf(p, sizeof(p), "%s/mpe.conf", data_dir);
    if (n <= 0 || (size_t)n >= sizeof(p)) return;
    if (access(p, F_OK) == 0) return;
    int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        static const char kMpeOff[] = "mpe_enable=0\n";
        ssize_t ignored = write(fd, kMpeOff, sizeof(kMpeOff) - 1U);
        (void)ignored;
        close(fd);
    }
}

static void prepare_runtime_dirs_and_audit(const RunnerCfg *cfg)
{
    (void)mkdir_p(cfg->data_dir, 0770);
    if (strcmp(cfg->data_dir, RUNNER_DEFAULT_DATA_DIR) == 0) {
        (void)mkdir_p("/data/vendor/gps", 0770);
        (void)mkdir_p("/data/vendor/log/gps", 0770);
        (void)mkdir_p("/data/vendor/agps_supl", 0770);
    }

    static const char *const kCfgFiles[] = { "mpe.conf", "mnl.prop", "MNL_Config.xml" };
    for (size_t i = 0; i < sizeof(kCfgFiles) / sizeof(kCfgFiles[0]); ++i) {
        char sp[384], sp2[384], dp[384];
        snprintf(sp,  sizeof(sp),  "%s/%s", cfg->cfg_dir, kCfgFiles[i]);
        snprintf(sp2, sizeof(sp2), "%s/%s", RUNNER_FALLBACK_CFG_DIR, kCfgFiles[i]);
        snprintf(dp,  sizeof(dp),  "%s/%s", cfg->data_dir, kCfgFiles[i]);
        copy_file_if_missing(sp, dp);
        copy_file_if_missing(sp2, dp);
    }
    seed_mpe_disable_if_missing(cfg->data_dir);

    int gcci0 = file_exists_at(cfg->dev_dir, "wwanD0GCCI0");
    int gcci1 = file_exists_at(cfg->dev_dir, "wwanD0GCCI1");
    int gcci2 = file_exists_at(cfg->dev_dir, "wwanD0GCCI2");
    int gnss  = file_exists_at(cfg->dev_dir, "wwanD0GNSS");
    int agnss = file_exists_at(cfg->dev_dir, "wwanD0AGNSS");
    int scp   = file_exists_at(cfg->dev_dir, "gps2scp");
    int stp   = file_exists_at(cfg->dev_dir, "stpgps");

    rlog("vdi-build=%s pid=%d uid=%u gid=%u sock=%s",
         RUNNER_BUILD_ID, (int)getpid(), (unsigned)getuid(), (unsigned)getgid(), cfg->sock_path);
    rlog("preflight devs(gcci0=%d gcci1=%d gcci2=%d gnss=%d agnss=%d gps2scp=%d stpgps=%d) bins(gnssd=%d agnss=%d)",
         gcci0, gcci1, gcci2, gnss, agnss, scp, stp,
         access(cfg->gnssd_bin, X_OK) == 0 ? 1 : 0,
         access(cfg->agnss_bin, X_OK) == 0 ? 1 : 0);
}

static int bind_abstract_dgram(const char *abs_name)
{
    struct sockaddr_un addr;
    size_t nlen = strlen(abs_name);
    if (nlen == 0U || nlen >= sizeof(addr.sun_path) - 2U) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int rcvbuf = 262144;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, (socklen_t)sizeof(rcvbuf));

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, abs_name, nlen);

    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

static int sendto_abstract_dgram(const char *abs_name, const uint8_t *buf, size_t len)
{
    struct sockaddr_un addr;
    size_t nlen = strlen(abs_name);
    if (nlen == 0U || nlen >= sizeof(addr.sun_path) - 2U) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, abs_name, nlen);

    int rc = 0;
    for (int tries = 0; tries < 5; ++tries) {
        ssize_t n = sendto(fd, buf, len, MSG_NOSIGNAL,
                           (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
        if (n == (ssize_t)len) {
            rc = 0;
            break;
        }
        int err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            usleep(10000);
            rc = -err;
            continue;
        }
        rc = -err;
        break;
    }
    close(fd);
    return rc;
}

static int send_hal2mnl_simple(const char *hal2mnl_name, int32_t cmd_id)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, cmd_id) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_gps_start(const char *hal2mnl_name)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, MTK_HAL2MNL_GPS_START) != 0 ||
        mtk_put_float(pkt, sizeof(pkt), &off, MTK_MNL_GPS_START_VER_FLOAT) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_set_pos_mode(const char *hal2mnl_name, int32_t mode, int32_t min_interval_ms)
{
    uint8_t pkt[64];
    size_t off = 0;
    if (mtk_encode_set_pos_mode(pkt, sizeof(pkt), &off,
                                mode, 0, min_interval_ms, 0, 0, 0u) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_set_meas(const char *hal2mnl_name, int enable)
{
    uint8_t pkt[32];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, MTK_HAL2MNL_SET_GPS_MEASUREMENT) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, enable ? 1 : 0) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, 0) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, 0) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_inject_time(const char *hal2mnl_name, const DijunGnssWireAgpsTime *t)
{
    uint8_t pkt[48];
    size_t off = 0;
    if (mtk_encode_inject_time(pkt, sizeof(pkt), &off,
                               t->time_ms, t->time_ref_ms, t->uncertainty_ms) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_inject_location(const char *hal2mnl_name, const DijunGnssWireAgpsLoc *l)
{
    uint8_t pkt[48];
    size_t off = 0;
    if (mtk_encode_inject_location(pkt, sizeof(pkt), &off,
                                   l->latitude, l->longitude, l->accuracy_m) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_delete_aiding(const char *hal2mnl_name, uint16_t flags)
{
    uint8_t pkt[24];
    size_t off = 0;
    if (mtk_put_int(pkt, sizeof(pkt), &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, MTK_HAL2MNL_DELETE_AIDING) != 0 ||
        mtk_put_int(pkt, sizeof(pkt), &off, (int32_t)flags) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_agps_server(const char *hal2mnl_name, const DijunGnssWireAgnssServer *srv)
{
    uint8_t pkt[256];
    size_t off = 0;
    char host_safe[128];
    memcpy(host_safe, srv->host, sizeof(host_safe));
    host_safe[sizeof(host_safe) - 1U] = '\0';
    if (mtk_encode_set_server(pkt, sizeof(pkt), &off,
                              (int32_t)srv->agnss_type, host_safe, srv->port) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_ref_loc(const char *hal2mnl_name, const DijunGnssWireRefLoc *ref)
{
    uint8_t pkt[48];
    size_t off = 0;
    /* P0-C: OS4 gps.default.so @ 0xd358 strictly encodes 5 x 32-bit int (28 B total) */
    if (mtk_encode_set_ref_location(pkt, sizeof(pkt), &off,
                                    (int32_t)ref->cell_type,
                                    (int32_t)ref->mcc,
                                    (int32_t)ref->mnc,
                                    (int32_t)ref->lac,
                                    (int32_t)(ref->cid & 0xFFFFFFFFULL)) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_set_id(const char *hal2mnl_name, const DijunGnssWireSetId *sid)
{
    uint8_t pkt[160];
    size_t off = 0;
    char id_safe[64];
    memcpy(id_safe, sid->setid, sizeof(id_safe));
    id_safe[sizeof(id_safe) - 1U] = '\0';
    if (mtk_encode_set_id(pkt, sizeof(pkt), &off, (int32_t)sid->setid_type, id_safe) != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_update_net_state(const char *hal2mnl_name,
                                         uint64_t net_handle,
                                         uint8_t is_connected,
                                         uint16_t caps,
                                         const char *apn)
{
    uint8_t pkt[160];
    size_t off = 0;
    if (mtk_encode_update_network_state(pkt, sizeof(pkt), &off,
                                        net_handle, is_connected, caps,
                                        apn ? apn : "") != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int send_hal2mnl_update_net_avail(const char *hal2mnl_name,
                                         int32_t available,
                                         const char *apn)
{
    uint8_t pkt[160];
    size_t off = 0;
    if (mtk_encode_update_network_avail(pkt, sizeof(pkt), &off,
                                        available, apn ? apn : "") != 0) {
        return -EINVAL;
    }
    return sendto_abstract_dgram(hal2mnl_name, pkt, off);
}

static int create_ctrl_stream_socket(const char *ctrl_dir, const char *sock_name)
{
    if (!ctrl_dir || !*ctrl_dir || !sock_name || !*sock_name) return -1;
    struct sockaddr_un addr;
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", ctrl_dir, sock_name);
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) return -1;

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -1;
        (void)unlink(path);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, (size_t)n + 1U);
    mode_t old_mask = umask(0117);
    int brc = bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_mask);
    if (brc != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static const char *resolve_active_gnss_dev_rel(const RunnerCfg *cfg)
{
    static const char *const kOrder[4] = {
        "wwanD0GCCI0",
        "wwanD0GNSS",
        "gps2scp",
        "stpgps",
    };
    for (size_t i = 0; i < 4U; ++i) {
        if (file_exists_at(cfg->dev_dir, kOrder[i])) {
            return kOrder[i];
        }
    }
    return NULL;
}

static int child_dev_gate_ready(const RunnerCfg *cfg, const ManagedChild *ch)
{
    if (cfg->ignore_dev_gate) return 1;
    if (ch->is_gnssd) {
        /* Launch gnss_daemon if ANY T800/MT6639 GNSS transport node exists (wwanD0GCCI0 primary) */
        return resolve_active_gnss_dev_rel(cfg) != NULL ? 1 : 0;
    }
    if (ch->gate_dev_rel && !file_exists_at(cfg->dev_dir, ch->gate_dev_rel)) {
        return 0;
    }
    return 1;
}

static void maybe_spawn_child(const RunnerCfg *cfg, ManagedChild *ch, uint64_t now_ms,
                              const char *ctrl1, const char *ctrl2)
{
    if (cfg->no_spawn || !ch->bin_path || !*ch->bin_path) return;
    if (ch->pid > 0) return;
    if (ch->restarts >= ch->max_restarts) {
        if (!ch->gave_up_logged) {
            ch->gave_up_logged = 1;
            rlog("child=%s reached max_restarts=%d (last_exit=%d sig=%d), staying idle",
                 ch->name, ch->max_restarts, ch->last_exit_code, ch->last_exit_sig);
        }
        return;
    }
    if (now_ms < ch->next_allowed_ms) return;
    if (access(ch->bin_path, X_OK) != 0) {
        if (!ch->missing_logged) {
            ch->missing_logged = 1;
            rlog("child=%s binary absent/non-exec: %s", ch->name, ch->bin_path);
        }
        return;
    }
    if (!child_dev_gate_ready(cfg, ch)) return;

    int cfd1 = ctrl1 ? create_ctrl_stream_socket(cfg->ctrl_sock_dir, ctrl1) : -1;
    int cfd2 = ctrl2 ? create_ctrl_stream_socket(cfg->ctrl_sock_dir, ctrl2) : -1;

    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        if (cfd1 >= 0) close(cfd1);
        if (cfd2 >= 0) close(cfd2);
        ch->next_allowed_ms = now_ms + 2000ULL;
        rlog("child=%s fork failed errno=%d", ch->name, err);
        return;
    }
    if (pid == 0) {
        if (cfd1 >= 0 && ctrl1) {
            int fl = fcntl(cfd1, F_GETFD);
            if (fl >= 0) (void)fcntl(cfd1, F_SETFD, fl & ~FD_CLOEXEC);
            char envk[128], envv[32];
            snprintf(envk, sizeof(envk), "ANDROID_SOCKET_%s", ctrl1);
            snprintf(envv, sizeof(envv), "%d", cfd1);
            setenv(envk, envv, 1);
        }
        if (cfd2 >= 0 && ctrl2) {
            int fl = fcntl(cfd2, F_GETFD);
            if (fl >= 0) (void)fcntl(cfd2, F_SETFD, fl & ~FD_CLOEXEC);
            char envk[128], envv[32];
            snprintf(envk, sizeof(envk), "ANDROID_SOCKET_%s", ctrl2);
            snprintf(envv, sizeof(envv), "%d", cfd2);
            setenv(envk, envv, 1);
        }
        if (ch->is_gnssd) {
            const char *dev_rel = resolve_active_gnss_dev_rel(cfg);
            if (dev_rel != NULL) {
                char dev_full[384];
                snprintf(dev_full, sizeof(dev_full), "%s/%s", cfg->dev_dir, dev_rel);
                setenv("DIJUN_GNSS_DEV_NODE", dev_full, 1);
            }
        }
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);

        char *const argv_child[] = { (char *)ch->bin_path, NULL };
        execv(ch->bin_path, argv_child);
        (void)syscall(SYS_exit_group, 127);
        for (;;) {
            pause();
        }
    }

    if (cfd1 >= 0) close(cfd1);
    if (cfd2 >= 0) close(cfd2);
    ch->pid = pid;
    ch->last_start_ms = now_ms;
    rlog("child=%s spawned pid=%d attempt=%d/%d bin=%s",
         ch->name, (int)pid, ch->restarts + 1, ch->max_restarts, ch->bin_path);
}

static uint64_t calc_backoff_ms(int restarts, int base_ms)
{
    uint64_t mult = 1ULL;
    for (int i = 1; i < restarts && mult < 15ULL; ++i) mult *= 2ULL;
    if (mult > 15ULL) mult = 15ULL;
    uint64_t b = (base_ms > 0) ? (uint64_t)base_ms : 1000ULL;
    uint64_t res = mult * b;
    return res > 15000ULL ? 15000ULL : res;
}

static void reap_managed_children(const RunnerCfg *cfg, ManagedChild *gnssd, ManagedChild *agnss, int *gnssd_reaped)
{
    int status = 0;
    pid_t pid;
    uint64_t now_ms = monotonic_ms();
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        ManagedChild *hit = NULL;
        if (gnssd && gnssd->pid == pid) {
            hit = gnssd;
            if (gnssd_reaped) *gnssd_reaped = 1;
        } else if (agnss && agnss->pid == pid) {
            hit = agnss;
        }
        int ecode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        int esig  = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        if (hit) {
            hit->pid = -1;
            hit->last_exit_code = ecode;
            hit->last_exit_sig  = esig;
            if (now_ms >= hit->last_start_ms && (now_ms - hit->last_start_ms) >= 60000ULL) {
                hit->restarts = 1;
            } else {
                hit->restarts++;
            }
            uint64_t delay_ms = calc_backoff_ms(hit->restarts, cfg->base_backoff_ms);
            hit->next_allowed_ms = now_ms + delay_ms;
            rlog("child=%s exited pid=%d code=%d sig=%d restarts=%d/%d backoff_ms=%llu",
                 hit->name, (int)pid, ecode, esig, hit->restarts, hit->max_restarts,
                 (unsigned long long)delay_ms);
        }
    }
}

static void stop_managed_children(ManagedChild *gnssd, ManagedChild *agnss)
{
    if (gnssd && gnssd->pid > 0) (void)kill(gnssd->pid, SIGTERM);
    if (agnss && agnss->pid > 0) (void)kill(agnss->pid, SIGTERM);
    for (int i = 0; i < 30; ++i) {
        int st = 0;
        pid_t r;
        while ((r = waitpid(-1, &st, WNOHANG)) > 0) {
            if (gnssd && gnssd->pid == r) gnssd->pid = -1;
            if (agnss && agnss->pid == r) agnss->pid = -1;
        }
        if ((!gnssd || gnssd->pid <= 0) && (!agnss || agnss->pid <= 0)) return;
        usleep(50000);
    }
    if (gnssd && gnssd->pid > 0) {
        (void)kill(gnssd->pid, SIGKILL);
        (void)waitpid(gnssd->pid, NULL, 0);
        gnssd->pid = -1;
    }
    if (agnss && agnss->pid > 0) {
        (void)kill(agnss->pid, SIGKILL);
        (void)waitpid(agnss->pid, NULL, 0);
        agnss->pid = -1;
    }
}

static int send_all_nonblock(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int eagain_tries = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && eagain_tries < 50) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                (void)poll(&pfd, 1, 20);
                eagain_tries++;
                continue;
            }
            return -errno;
        }
        if (n == 0) return -EPIPE;
        off += (size_t)n;
        eagain_tries = 0;
    }
    return 0;
}

static int send_wire_frame(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    if (fd < 0) return -ENOTCONN;
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all_nonblock(fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0U && payload) {
        rc = send_all_nonblock(fd, payload, plen);
    }
    return rc;
}

static int setup_stream_listener(const char *sock_path)
{
    struct sockaddr_un addr;
    size_t plen = strlen(sock_path);
    if (plen == 0U || plen >= sizeof(addr.sun_path)) return -EINVAL;
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) return -EEXIST;
        (void)unlink(sock_path);
    }
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1U);

    mode_t old_mask = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_mask);
    if (brc != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    if (listen(lfd, 4) != 0) {
        int err = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return err;
    }
    return lfd;
}

static int check_peer_cred(int cfd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return -errno;
    if (cred.uid == 0U ||
        cred.uid == DIJUN_UID_SYSTEM ||
        cred.uid == DIJUN_UID_GPS ||
        cred.uid == DIJUN_UID_LOCATION_HOST ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    rlog("SEC reject unauthorized peer uid=%u gid=%u", (unsigned)cred.uid, (unsigned)cred.gid);
    return -EACCES;
}

typedef struct {
    int               client_fd;
    int               enabled;
    int               started;
    int               meas_enabled;
    int               need_sync_to_mnl;
    int               offline_privacy_mode;
    uint64_t          net_handle;
    uint8_t           net_connected;
    uint8_t           net_available;
    uint16_t          net_caps;
    char              net_apn[64];
    uint64_t          last_sync_try_ms;

    uint8_t           hdr_buf[sizeof(DijunGnssFrameHdr)];
    size_t            hdr_off;
    int               have_hdr;
    DijunGnssFrameHdr cur_hdr;
    uint8_t          *pay_buf;
    size_t            pay_off;

    uint64_t          rx_loc_cnt;
    uint64_t          rx_sv_cnt;
    uint64_t          rx_nmea_cnt;
    uint64_t          rx_status_cnt;
    uint64_t          tx_cmd_cnt;
    uint32_t          mnl2hal_301_utc_req_cnt;
    uint32_t          mnl2hal_1_reboot_cnt;
    uint32_t          hal2mnl_501_502_cnt;
    int32_t           last_pos_mode;
} BridgeState;

static void emit_sidecar_diag(BridgeState *bs)
{
    if (!bs || bs->client_fd < 0) return;
    DijunGnssWireSidecarDiag dg;
    memset(&dg, 0, sizeof(dg));
    dg.mnl2hal_301_utc_req_cnt = bs->mnl2hal_301_utc_req_cnt;
    dg.mnl2hal_1_reboot_cnt    = bs->mnl2hal_1_reboot_cnt;
    dg.hal2mnl_501_502_cnt     = bs->hal2mnl_501_502_cnt;
    dg.last_pos_mode           = (uint32_t)bs->last_pos_mode;
    (void)send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_SIDECAR_DIAG, &dg, (uint32_t)sizeof(dg));
}

static int push_network_state_to_mnl(BridgeState *bs, const RunnerCfg *cfg)
{
    uint8_t conn  = bs->offline_privacy_mode ? 0u : (bs->net_connected ? 1u : 0u);
    int32_t avail = bs->offline_privacy_mode ? 0 : (bs->net_available ? 1 : 0);
    uint64_t nh   = (bs->net_handle != 0ULL) ? bs->net_handle : 1ULL;
    uint16_t caps = (bs->net_caps != 0u) ? bs->net_caps
                                         : (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    int rc501 = send_hal2mnl_update_net_state(cfg->hal2mnl_name, nh, conn, caps, bs->net_apn);
    if (rc501 == 0) bs->hal2mnl_501_502_cnt++;
    int rc502 = send_hal2mnl_update_net_avail(cfg->hal2mnl_name, avail, bs->net_apn);
    if (rc502 == 0) bs->hal2mnl_501_502_cnt++;
    rlog("hal2mnl net_state(501)=%d net_avail(502)=%d conn=%u avail=%d priv=%d cnt=%u",
         rc501, rc502, (unsigned)conn, avail, bs->offline_privacy_mode, bs->hal2mnl_501_502_cnt);
    return (rc501 == 0 && rc502 == 0) ? 0 : (rc501 != 0 ? rc501 : rc502);
}

static void sync_state_to_mnl(BridgeState *bs, const RunnerCfg *cfg)
{
    int rc = 0;
    if (bs->enabled) {
        rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
        if (rc == 0) {
            (void)push_network_state_to_mnl(bs, cfg);
        }
    }
    if (rc == 0 && bs->meas_enabled) {
        rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 1);
    }
    if (rc == 0 && bs->started) {
        int32_t mode = bs->offline_privacy_mode ? MTK_GPS_POSITION_MODE_STANDALONE
                                                : MTK_GPS_POSITION_MODE_MS_BASED;
        bs->last_pos_mode = mode;
        rc = send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000);
        if (rc == 0) {
            rc = send_hal2mnl_gps_start(cfg->hal2mnl_name);
        }
    }
    if (rc == 0) {
        bs->need_sync_to_mnl = 0;
        rlog("hal2mnl sync ok (enabled=%d started=%d meas=%d mode=%d)",
             bs->enabled, bs->started, bs->meas_enabled, bs->last_pos_mode);
        emit_sidecar_diag(bs);
    } else {
        bs->need_sync_to_mnl = 1;
    }
}

static void close_client(BridgeState *bs, const char *hal2mnl_name)
{
    if (bs->client_fd >= 0) {
        close(bs->client_fd);
        bs->client_fd = -1;
    }
    if (bs->started) {
        (void)send_hal2mnl_simple(hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
        bs->started = 0;
    }
    if (bs->meas_enabled) {
        (void)send_hal2mnl_set_meas(hal2mnl_name, 0);
        bs->meas_enabled = 0;
    }
    if (bs->enabled) {
        (void)send_hal2mnl_simple(hal2mnl_name, MTK_HAL2MNL_GPS_CLEANUP);
        bs->enabled = 0;
    }
    bs->need_sync_to_mnl = 0;
    bs->hdr_off  = 0;
    bs->have_hdr = 0;
    bs->pay_off  = 0;
}

static void handle_client_cmd(BridgeState *bs, const RunnerCfg *cfg,
                              uint16_t msg_type, const uint8_t *payload, uint32_t plen)
{
    bs->tx_cmd_cnt++;
    if (msg_type == DIJUN_GNSS_CMD_ENABLE) {
        bs->enabled = 1;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
        if (rc == 0) {
            (void)push_network_state_to_mnl(bs, cfg);
        } else {
            bs->need_sync_to_mnl = 1;
        }
        rlog("cmd=ENABLE hal2mnl_init_rc=%d priv=%d", rc, bs->offline_privacy_mode);
        emit_sidecar_diag(bs);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_ENGINE_ON, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_START) {
        int rc_init = 0;
        if (!bs->enabled) {
            bs->enabled = 1;
            rc_init = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_INIT);
            if (rc_init == 0) {
                (void)push_network_state_to_mnl(bs, cfg);
            }
        }
        bs->started = 1;
        int32_t mode = bs->offline_privacy_mode ? MTK_GPS_POSITION_MODE_STANDALONE
                                                : MTK_GPS_POSITION_MODE_MS_BASED;
        bs->last_pos_mode = mode;
        int rc_pm = (rc_init == 0) ? send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000) : rc_init;
        int rc_st = (rc_pm == 0) ? send_hal2mnl_gps_start(cfg->hal2mnl_name) : rc_pm;
        bs->need_sync_to_mnl = (rc_init != 0 || rc_pm != 0 || rc_st != 0) ? 1 : 0;
        rlog("cmd=START mode=%d init_rc=%d set_pos_mode_rc=%d gps_start_rc=%d",
             mode, rc_init, rc_pm, rc_st);
        emit_sidecar_diag(bs);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_STOP) {
        bs->started = 0;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
        rlog("cmd=STOP gps_stop_rc=%d stats(loc=%llu sv=%llu nmea=%llu)",
             rc, (unsigned long long)bs->rx_loc_cnt,
             (unsigned long long)bs->rx_sv_cnt, (unsigned long long)bs->rx_nmea_cnt);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_END, .reserved = 0u };
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_DISABLE) {
        if (bs->started) {
            (void)send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_STOP);
            bs->started = 0;
        }
        bs->enabled = 0;
        bs->need_sync_to_mnl = 0;
        int rc = send_hal2mnl_simple(cfg->hal2mnl_name, MTK_HAL2MNL_GPS_CLEANUP);
        rlog("cmd=DISABLE gps_cleanup_rc=%d", rc);
        DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_ENGINE_OFF, .reserved = 0u };
        (void)send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws));
    } else if (msg_type == DIJUN_GNSS_CMD_MEAS_ENABLE) {
        bs->meas_enabled = 1;
        int rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 1);
        if (rc != 0) bs->need_sync_to_mnl = 1;
        rlog("cmd=MEAS_ENABLE rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_MEAS_DISABLE) {
        bs->meas_enabled = 0;
        int rc = send_hal2mnl_set_meas(cfg->hal2mnl_name, 0);
        rlog("cmd=MEAS_DISABLE rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_INJECT_TIME && plen >= sizeof(DijunGnssWireAgpsTime)) {
        DijunGnssWireAgpsTime t;
        memcpy(&t, payload, sizeof(t));
        int rc = send_hal2mnl_inject_time(cfg->hal2mnl_name, &t);
        rlog("cmd=INJECT_TIME rc=%d", rc);
    } else if (msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION && plen >= sizeof(DijunGnssWireAgpsLoc)) {
        DijunGnssWireAgpsLoc l;
        memcpy(&l, payload, sizeof(l));
        int rc = send_hal2mnl_inject_location(cfg->hal2mnl_name, &l);
        rlog("cmd=INJECT_LOCATION rc=%d acc=%.1fm", rc, (double)l.accuracy_m);
    } else if (msg_type == DIJUN_GNSS_CMD_DELETE_AIDING && plen >= sizeof(DijunGnssWireDeleteAiding)) {
        DijunGnssWireDeleteAiding d;
        memcpy(&d, payload, sizeof(d));
        int rc = send_hal2mnl_delete_aiding(cfg->hal2mnl_name, d.flags);
        rlog("cmd=DELETE_AIDING flags=0x%x rc=%d", (unsigned)d.flags, rc);
    } else if (msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER && plen >= sizeof(DijunGnssWireAgnssServer)) {
        DijunGnssWireAgnssServer srv;
        memcpy(&srv, payload, sizeof(srv));
        int rc = send_hal2mnl_agps_server(cfg->hal2mnl_name, &srv);
        rlog("cmd=SET_AGNSS_SERVER type=%u port=%d rc=%d", (unsigned)srv.agnss_type, srv.port, rc);
    } else if (msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION && plen >= sizeof(DijunGnssWireRefLoc)) {
        DijunGnssWireRefLoc ref;
        memcpy(&ref, payload, sizeof(ref));
        int rc = send_hal2mnl_ref_loc(cfg->hal2mnl_name, &ref);
        rlog("cmd=SET_REF_LOCATION mcc=%u rc=%d", (unsigned)ref.mcc, rc);
    } else if (msg_type == DIJUN_GNSS_CMD_SET_SET_ID && plen >= sizeof(DijunGnssWireSetId)) {
        DijunGnssWireSetId sid;
        memcpy(&sid, payload, sizeof(sid));
        int rc = send_hal2mnl_set_id(cfg->hal2mnl_name, &sid);
        rlog("cmd=SET_SET_ID type=%u rc=%d", (unsigned)sid.setid_type, rc);
    } else if (msg_type == DIJUN_GNSS_CMD_SET_PRIVACY_MODE && plen >= sizeof(DijunGnssWirePrivacyMode)) {
        DijunGnssWirePrivacyMode pm;
        memcpy(&pm, payload, sizeof(pm));
        int new_priv = pm.offline_privacy_mode ? 1 : 0;
        int changed = (new_priv != bs->offline_privacy_mode) ? 1 : 0;
        bs->offline_privacy_mode = new_priv;
        /* R2-6: Preserve underlying bs->net_connected / bs->net_available across privacy toggles;
         * push_network_state_to_mnl() masks them to 0 whenever offline_privacy_mode != 0. */
        rlog("cmd=SET_PRIVACY_MODE offline=%d changed=%d", new_priv, changed);
        if (changed) {
            if (bs->enabled || bs->started) {
                (void)push_network_state_to_mnl(bs, cfg);
            }
            if (bs->started) {
                int32_t mode = new_priv ? MTK_GPS_POSITION_MODE_STANDALONE
                                        : MTK_GPS_POSITION_MODE_MS_BASED;
                bs->last_pos_mode = mode;
                (void)send_hal2mnl_set_pos_mode(cfg->hal2mnl_name, mode, 1000);
            }
            emit_sidecar_diag(bs);
        }
    } else if (msg_type == DIJUN_GNSS_CMD_UPDATE_NET_STATE && plen >= sizeof(DijunGnssWireNetState)) {
        DijunGnssWireNetState ns;
        memcpy(&ns, payload, sizeof(ns));
        bs->net_handle    = (ns.network_handle != 0ULL) ? ns.network_handle : 1ULL;
        bs->net_connected = ns.is_connected ? 1u : 0u;
        bs->net_available = ns.available ? 1u : 0u;
        bs->net_caps      = ns.capabilities;
        memcpy(bs->net_apn, ns.apn, sizeof(bs->net_apn));
        bs->net_apn[sizeof(bs->net_apn) - 1U] = '\0';
        (void)push_network_state_to_mnl(bs, cfg);
        emit_sidecar_diag(bs);
    }
}

static void pump_client_rx(BridgeState *bs, const RunnerCfg *cfg)
{
    if (bs->client_fd < 0) return;
    for (int iter = 0; iter < 16 && bs->client_fd >= 0; ++iter) {
        if (!bs->have_hdr) {
            ssize_t n = recv(bs->client_fd, bs->hdr_buf + bs->hdr_off,
                             sizeof(bs->hdr_buf) - bs->hdr_off, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            if (n == 0) {
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            bs->hdr_off += (size_t)n;
            if (bs->hdr_off < sizeof(bs->hdr_buf)) continue;

            memcpy(&bs->cur_hdr, bs->hdr_buf, sizeof(bs->cur_hdr));
            bs->hdr_off = 0;
            if (bs->cur_hdr.magic != DIJUN_GNSS_WIRE_MAGIC ||
                bs->cur_hdr.version != DIJUN_GNSS_WIRE_VERSION ||
                bs->cur_hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                rlog("client bad frame magic=0x%x ver=%u len=%u -> closing",
                     bs->cur_hdr.magic, (unsigned)bs->cur_hdr.version, bs->cur_hdr.payload_len);
                close_client(bs, cfg->hal2mnl_name);
                return;
            }
            bs->have_hdr = 1;
            bs->pay_off  = 0;
        }

        if (bs->have_hdr) {
            if (bs->pay_off < bs->cur_hdr.payload_len) {
                ssize_t n = recv(bs->client_fd, bs->pay_buf + bs->pay_off,
                                 (size_t)bs->cur_hdr.payload_len - bs->pay_off, MSG_DONTWAIT);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
                    close_client(bs, cfg->hal2mnl_name);
                    return;
                }
                if (n == 0) {
                    close_client(bs, cfg->hal2mnl_name);
                    return;
                }
                bs->pay_off += (size_t)n;
                if (bs->pay_off < bs->cur_hdr.payload_len) continue;
            }
            uint16_t mtype = bs->cur_hdr.msg_type;
            uint32_t plen  = bs->cur_hdr.payload_len;
            bs->have_hdr = 0;
            bs->pay_off  = 0;
            handle_client_cmd(bs, cfg, mtype, plen > 0U ? bs->pay_buf : NULL, plen);
        }
    }
}

static void handle_mnl2hal_dgram(BridgeState *bs, const RunnerCfg *cfg,
                                 const uint8_t *dgram, size_t dlen,
                                 MtkGnssSvInfoWire *sv_scratch,
                                 uint8_t *wire_sv_buf)
{
    size_t off = 0;
    int32_t ver = 0, evt = 0;
    if (mtk_get_int(dgram, dlen, &off, &ver) != 0 ||
        mtk_get_int(dgram, dlen, &off, &evt) != 0) {
        return;
    }

    switch (evt) {
    case MTK_MNL2HAL_LOCATION: {
        MtkGpsLocationWire mloc;
        size_t copied = 0;
        memset(&mloc, 0, sizeof(mloc));
        if (mtk_get_binary(dgram, dlen, &off, &mloc, sizeof(mloc), &copied) != 0 ||
            copied < offsetof(MtkGpsLocationWire, elapsed_realtime_flags)) {
            return;
        }
        bs->rx_loc_cnt++;
        if (bs->rx_loc_cnt == 1ULL || (bs->rx_loc_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal LOCATION#%llu flags=0x%x alt_valid=%u hAcc=%.1f vAcc=%.1f",
                 (unsigned long long)bs->rx_loc_cnt, mloc.flags,
                 (unsigned)((mloc.flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u),
                 (double)mloc.h_accuracy, (double)mloc.v_accuracy);
        }
        if (bs->client_fd < 0) return;
        DijunGnssWireLocation wl;
        memset(&wl, 0, sizeof(wl));
        wl.field_flags         = mloc.flags & 0xffU;
        wl.latitude            = mloc.lat;
        wl.longitude           = mloc.lng;
        wl.altitude            = mloc.alt;
        wl.horizontal_accuracy = mloc.h_accuracy;
        wl.vertical_accuracy   = mloc.v_accuracy;
        wl.speed               = mloc.speed;
        wl.bearing             = mloc.bearing;
        wl.speed_accuracy      = mloc.s_accuracy;
        wl.bearing_accuracy    = mloc.b_accuracy;
        wl.time_for_fix        = mloc.timestamp;
        wl.time_since_boot     = (mloc.elapsed_realtime_ns != 0ULL)
                                     ? (int64_t)mloc.elapsed_realtime_ns
                                     : monotonic_ns();
        wl.time_uncertainty    = (mloc.elapsed_realtime_unc_ns != 0ULL)
                                     ? mloc.elapsed_realtime_unc_ns
                                     : 5000000ULL;
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_LOCATION, &wl, (uint32_t)sizeof(wl)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
        break;
    }
    case MTK_MNL2HAL_GPS_STATUS: {
        uint32_t st_val = 0;
        size_t copied = 0;
        if (mtk_get_binary(dgram, dlen, &off, &st_val, sizeof(st_val), &copied) != 0 || copied < 4U) {
            return;
        }
        bs->rx_status_cnt++;
        if (bs->client_fd >= 0 && st_val >= 1U && st_val <= 4U) {
            DijunGnssWireStatus ws = { .status = (uint16_t)st_val, .reserved = 0u };
            if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_STATUS, &ws, (uint32_t)sizeof(ws)) != 0) {
                close_client(bs, cfg->hal2mnl_name);
            }
        }
        break;
    }
    case MTK_MNL2HAL_GPS_SV: {
        size_t copied = 0;
        memset(sv_scratch, 0, sizeof(*sv_scratch));
        if (mtk_get_binary(dgram, dlen, &off, sv_scratch, sizeof(*sv_scratch), &copied) != 0 ||
            copied < 8U) {
            return;
        }
        int32_t raw_cnt = sv_scratch->num_svs;
        if (raw_cnt < 0) raw_cnt = 0;
        uint32_t max_from_bytes = (uint32_t)((copied - 8U) / sizeof(MtkGnssSvItemWire));
        uint32_t count = (uint32_t)raw_cnt;
        if (count > max_from_bytes) count = max_from_bytes;
        if (count > OHOS_GNSS_MAX_SVS) count = OHOS_GNSS_MAX_SVS;
        bs->rx_sv_cnt++;
        if (bs->rx_sv_cnt == 1ULL || (bs->rx_sv_cnt % 60ULL) == 0ULL) {
            rlog("mnl2hal SV#%llu num_svs=%u", (unsigned long long)bs->rx_sv_cnt, count);
        }
        if (bs->client_fd < 0) return;

        DijunGnssWireSvHdr sh = { .count = count, .reserved = 0u };
        memcpy(wire_sv_buf, &sh, sizeof(sh));
        for (uint32_t i = 0; i < count; ++i) {
            const MtkGnssSvItemWire *src = &sv_scratch->sv_list[i];
            DijunGnssWireSvItem dst;
            memset(&dst, 0, sizeof(dst));
            dst.satellite_id       = src->svid;
            dst.constellation_type = src->constellation;
            dst.reserved           = 0u;
            dst.cn0                = src->c_n0_dbhz;
            dst.elevation          = src->elevation;
            dst.azimuth            = src->azimuth;
            dst.carrier_frequency  = src->carrier_frequency;
            dst.additional_info    = src->flags & 0x0fU;
            if (dst.carrier_frequency > 1.0e8f) {
                dst.additional_info |= OHOS_SV_INFO_CARRIER_FREQ_EXIST;
            }
            memcpy(wire_sv_buf + sizeof(sh) + (size_t)i * sizeof(dst), &dst, sizeof(dst));
        }
        uint32_t plen = (uint32_t)(sizeof(sh) + (size_t)count * sizeof(DijunGnssWireSvItem));
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_SV_STATUS, wire_sv_buf, plen) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
        break;
    }
    case MTK_MNL2HAL_NMEA: {
        int64_t ts_ms = 0;
        char nmea_str[512];
        size_t slen = 0;
        int32_t wire_len = 0;
        if (mtk_get_long(dgram, dlen, &off, &ts_ms) != 0 ||
            mtk_get_string(dgram, dlen, &off, nmea_str, sizeof(nmea_str), &slen) != 0) {
            return;
        }
        if (mtk_get_int(dgram, dlen, &off, &wire_len) == 0 && wire_len > 0 && (size_t)wire_len < slen) {
            slen = (size_t)wire_len;
            nmea_str[slen] = '\0';
        }
        if (slen == 0U || slen >= 512U) return;
        bs->rx_nmea_cnt++;
        if (bs->client_fd < 0) return;

        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 512U];
        DijunGnssWireNmeaHdr nh = {
            .timestamp_ms = ts_ms,
            .length       = (uint32_t)slen,
            .reserved     = 0u,
        };
        memcpy(nbuf, &nh, sizeof(nh));
        memcpy(nbuf + sizeof(nh), nmea_str, slen);
        if (send_wire_frame(bs->client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + slen)) != 0) {
            close_client(bs, cfg->hal2mnl_name);
        }
        break;
    }
    case MTK_MNL2HAL_GPS_CAPABILITIES: {
        uint32_t caps = 0;
        size_t copied = 0;
        if (mtk_get_binary(dgram, dlen, &off, &caps, sizeof(caps), &copied) == 0 && copied >= 4U) {
            rlog("mnl2hal CAPABILITIES=0x%x", caps);
        }
        break;
    }
    case MTK_MNL2HAL_MNLD_REBOOT: {
        bs->mnl2hal_1_reboot_cnt++;
        rlog("mnl2hal MNLD_REBOOT(1) detected cnt=%u (enabled=%d started=%d meas=%d)",
             bs->mnl2hal_1_reboot_cnt, bs->enabled, bs->started, bs->meas_enabled);
        sync_state_to_mnl(bs, cfg);
        /* R2-6: sync_state_to_mnl() already emits diag on success; emit once here only on failure. */
        if (bs->need_sync_to_mnl) {
            emit_sidecar_diag(bs);
        }
        break;
    }
    case MTK_MNL2HAL_REQUEST_UTC_TIME: {
        /* P0-B: OS4 gps.default.so @ 0xefac confirms case 301 is REQUEST_UTC_TIME.
         * NEVER call sync_state_to_mnl() here (that aborted acquisition in a loop!);
         * immediately reply with hal2mnl 105 (INJECT_TIME) anchored on CLOCK_BOOTTIME. */
        bs->mnl2hal_301_utc_req_cnt++;
        DijunGnssWireAgpsTime itime;
        itime.time_ms        = realtime_ms();
        itime.time_ref_ms    = (int64_t)monotonic_ms();
        itime.uncertainty_ms = 500;
        itime.reserved       = 0u;
        int rc = send_hal2mnl_inject_time(cfg->hal2mnl_name, &itime);
        rlog("mnl2hal REQUEST_UTC_TIME(301) cnt=%u -> hal2mnl INJECT_TIME(105) rc=%d",
             bs->mnl2hal_301_utc_req_cnt, rc);
        emit_sidecar_diag(bs);
        break;
    }
    default:
        break;
    }
}

static int parse_args(int argc, char **argv, RunnerCfg *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->sock_path       = RUNNER_DEFAULT_SOCK;
    cfg->gnssd_bin       = RUNNER_DEFAULT_GNSSD;
    cfg->agnss_bin       = RUNNER_DEFAULT_AGNSS;
    cfg->dev_dir         = RUNNER_DEFAULT_DEV_DIR;
    cfg->cfg_dir         = RUNNER_DEFAULT_CFG_DIR;
    cfg->data_dir        = RUNNER_DEFAULT_DATA_DIR;
    cfg->ctrl_sock_dir   = RUNNER_DEFAULT_CTRL_DIR;
    cfg->hal2mnl_name    = MTK_MNL_HAL2MNL_SOCK_DEFAULT;
    cfg->mnl2hal_name    = MTK_MNL_MNL2HAL_SOCK_DEFAULT;
    cfg->enable_agnss    = 1;
    cfg->max_restarts    = RUNNER_MAX_RESTARTS_DEF;
    cfg->base_backoff_ms = 1000;

    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "--socket") == 0 || strcmp(argv[i], "--sock") == 0) && i + 1 < argc) {
            cfg->sock_path = argv[++i];
        } else if (strcmp(argv[i], "--gnss-daemon") == 0 && i + 1 < argc) {
            cfg->gnssd_bin = argv[++i];
        } else if (strcmp(argv[i], "--agnss-proxy") == 0 && i + 1 < argc) {
            cfg->agnss_bin = argv[++i];
        } else if (strcmp(argv[i], "--dev-dir") == 0 && i + 1 < argc) {
            cfg->dev_dir = argv[++i];
        } else if (strcmp(argv[i], "--cfg-dir") == 0 && i + 1 < argc) {
            cfg->cfg_dir = argv[++i];
        } else if (strcmp(argv[i], "--data-dir") == 0 && i + 1 < argc) {
            cfg->data_dir = argv[++i];
        } else if (strcmp(argv[i], "--ctrl-sock-dir") == 0 && i + 1 < argc) {
            cfg->ctrl_sock_dir = argv[++i];
        } else if (strcmp(argv[i], "--hal2mnl") == 0 && i + 1 < argc) {
            cfg->hal2mnl_name = argv[++i];
        } else if (strcmp(argv[i], "--mnl2hal") == 0 && i + 1 < argc) {
            cfg->mnl2hal_name = argv[++i];
        } else if (strcmp(argv[i], "--no-agnss") == 0) {
            cfg->enable_agnss = 0;
        } else if (strcmp(argv[i], "--no-spawn") == 0) {
            cfg->no_spawn = 1;
        } else if (strcmp(argv[i], "--ignore-dev-gate") == 0) {
            cfg->ignore_dev_gate = 1;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg->allow_self_uid = 1;
        } else if (strcmp(argv[i], "--offline-privacy") == 0) {
            cfg->offline_privacy_mode = 1;
        } else if (strcmp(argv[i], "--max-restarts") == 0 && i + 1 < argc) {
            cfg->max_restarts = atoi(argv[++i]);
            if (cfg->max_restarts < 1) cfg->max_restarts = 1;
            if (cfg->max_restarts > 64) cfg->max_restarts = 64;
        } else if (strcmp(argv[i], "--backoff-ms") == 0 && i + 1 < argc) {
            cfg->base_backoff_ms = atoi(argv[++i]);
            if (cfg->base_backoff_ms < 20) cfg->base_backoff_ms = 20;
            if (cfg->base_backoff_ms > 15000) cfg->base_backoff_ms = 15000;
        } else if (strcmp(argv[i], "--version") == 0) {
            cfg->show_version = 1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int merge_deadline_ms(int cur_timeout_ms, uint64_t now_ms, uint64_t deadline_ms)
{
    int rem_ms = 0;
    if (deadline_ms > now_ms) {
        uint64_t diff = deadline_ms - now_ms;
        rem_ms = (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
    }
    if (cur_timeout_ms < 0 || rem_ms < cur_timeout_ms) {
        return rem_ms;
    }
    return cur_timeout_ms;
}

static int compute_runner_poll_timeout_ms(const RunnerCfg *cfg, const BridgeState *bs,
                                          const ManagedChild *gnssd, const ManagedChild *agnss,
                                          uint64_t now_ms)
{
    /* P1 (#10B): Default to -1 (0 Hz idle sleep); wake only for exact pending deadlines. */
    int timeout_ms = -1;
    if (bs->need_sync_to_mnl && (bs->enabled || bs->started)) {
        timeout_ms = merge_deadline_ms(timeout_ms, now_ms, bs->last_sync_try_ms + 250ULL);
    }
    const ManagedChild *children[2] = { gnssd, agnss };
    for (size_t i = 0; i < 2u; ++i) {
        const ManagedChild *ch = children[i];
        if (!ch || cfg->no_spawn || !ch->bin_path || !*ch->bin_path) continue;
        if (ch->pid > 0 || ch->restarts >= ch->max_restarts || ch->missing_logged) continue;
        if (child_dev_gate_ready(cfg, ch)) {
            if (ch->next_allowed_ms > now_ms) {
                timeout_ms = merge_deadline_ms(timeout_ms, now_ms, ch->next_allowed_ms);
            } else {
                timeout_ms = 0;
            }
        } else if (bs->enabled || bs->started) {
            timeout_ms = merge_deadline_ms(timeout_ms, now_ms, now_ms + 5000ULL);
        }
    }
    return timeout_ms;
}

int main(int argc, char **argv)
{
    RunnerCfg cfg;
    if (parse_args(argc, argv, &cfg) != 0) return 2;
    if (cfg.show_version) {
        printf("dijun_gnss_sidecar_runner %s\n", RUNNER_BUILD_ID);
        return 0;
    }

    snprintf(g_log_path, sizeof(g_log_path), "%s/gnss_sidecar_runner.log", cfg.data_dir);
    prepare_runtime_dirs_and_audit(&cfg);

    if (pipe2(g_sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        rlog("FATAL pipe2 failed errno=%d", errno);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sig_handler;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGCHLD, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int mnl2hal_fd = bind_abstract_dgram(cfg.mnl2hal_name);
    if (mnl2hal_fd < 0) {
        rlog("FATAL bind abstract mnl2hal(%s) failed rc=%d", cfg.mnl2hal_name, mnl2hal_fd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        return 1;
    }

    int listen_fd = setup_stream_listener(cfg.sock_path);
    if (listen_fd < 0) {
        rlog("FATAL listen(%s) failed rc=%d", cfg.sock_path, listen_fd);
        close(mnl2hal_fd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        return 1;
    }

    uint8_t *dgram_buf  = (uint8_t *)malloc(MTK_MNL_MAX_DGRAM_BYTES);
    uint8_t *pay_buf    = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    MtkGnssSvInfoWire *sv_scratch = (MtkGnssSvInfoWire *)calloc(1, sizeof(MtkGnssSvInfoWire));
    size_t wire_sv_cap  = sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem);
    uint8_t *wire_sv_buf = (uint8_t *)malloc(wire_sv_cap);
    if (!dgram_buf || !pay_buf || !sv_scratch || !wire_sv_buf) {
        rlog("FATAL malloc scratch buffers failed");
        free(dgram_buf); free(pay_buf); free(sv_scratch); free(wire_sv_buf);
        close(listen_fd); (void)unlink(cfg.sock_path); close(mnl2hal_fd);
        close(g_sig_pipe[0]); close(g_sig_pipe[1]);
        return 1;
    }

    ManagedChild gnssd;
    memset(&gnssd, 0, sizeof(gnssd));
    gnssd.name         = "gnss_daemon";
    gnssd.bin_path     = cfg.gnssd_bin;
    gnssd.is_gnssd     = 1;
    gnssd.gate_dev_rel = "wwanD0GCCI0";
    gnssd.pid          = -1;
    gnssd.max_restarts = cfg.max_restarts;

    ManagedChild agnss;
    memset(&agnss, 0, sizeof(agnss));
    agnss.name         = "agnss_proxy";
    agnss.bin_path     = cfg.enable_agnss ? cfg.agnss_bin : NULL;
    agnss.is_gnssd     = 0;
    agnss.gate_dev_rel = "wwanD0AGNSS";
    agnss.pid          = -1;
    agnss.max_restarts = cfg.max_restarts;

    BridgeState bs;
    memset(&bs, 0, sizeof(bs));
    bs.client_fd            = -1;
    bs.pay_buf              = pay_buf;
    bs.offline_privacy_mode = cfg.offline_privacy_mode ? 1 : 0;
    bs.net_handle           = 1ULL;
    bs.net_connected        = 1u;
    bs.net_available        = 1u;
    bs.net_caps             = (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    bs.last_pos_mode        = bs.offline_privacy_mode ? MTK_GPS_POSITION_MODE_STANDALONE
                                                      : MTK_GPS_POSITION_MODE_MS_BASED;

    uint64_t now_ms = monotonic_ms();
    maybe_spawn_child(&cfg, &gnssd, now_ms, "gnss_daemon", NULL);
    maybe_spawn_child(&cfg, &agnss, now_ms, "agpsd2", "agpsd3");
    rlog("READY mnl2hal=@%s hal2mnl=@%s listen=%s gnssd_pid=%d agnss_pid=%d priv=%d",
         cfg.mnl2hal_name, cfg.hal2mnl_name, cfg.sock_path, (int)gnssd.pid, (int)agnss.pid,
         bs.offline_privacy_mode);

    while (!g_stop) {
        now_ms = monotonic_ms();
        int poll_tmo = compute_runner_poll_timeout_ms(&cfg, &bs, &gnssd, &agnss, now_ms);

        struct pollfd pfds[4];
        nfds_t nfds = 3;
        pfds[0].fd = g_sig_pipe[0]; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = mnl2hal_fd;    pfds[1].events = POLLIN; pfds[1].revents = 0;
        pfds[2].fd = listen_fd;     pfds[2].events = POLLIN; pfds[2].revents = 0;
        if (bs.client_fd >= 0) {
            pfds[3].fd = bs.client_fd; pfds[3].events = POLLIN; pfds[3].revents = 0;
            nfds = 4;
        }

        int pr = poll(pfds, nfds, poll_tmo);
        if (pr < 0 && errno != EINTR) break;

        if (pr > 0 && (pfds[0].revents & POLLIN)) {
            char drain[64];
            while (read(g_sig_pipe[0], drain, sizeof(drain)) > 0) {}
            int gnssd_reaped = 0;
            reap_managed_children(&cfg, &gnssd, &agnss, &gnssd_reaped);
            if (gnssd_reaped && (bs.enabled || bs.started)) bs.need_sync_to_mnl = 1;
        }
        if (g_stop) break;

        if (pr > 0 && (pfds[1].revents & POLLIN)) {
            for (int k = 0; k < 32; ++k) {
                ssize_t dn = recv(mnl2hal_fd, dgram_buf, MTK_MNL_MAX_DGRAM_BYTES, MSG_DONTWAIT);
                if (dn <= 0) break;
                handle_mnl2hal_dgram(&bs, &cfg, dgram_buf, (size_t)dn, sv_scratch, wire_sv_buf);
            }
        }

        if (pr > 0 && (pfds[2].revents & POLLIN)) {
            int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd >= 0) {
                if (check_peer_cred(cfd, cfg.allow_self_uid) == 0) {
                    if (bs.client_fd >= 0) {
                        close_client(&bs, cfg.hal2mnl_name);
                    }
                    bs.client_fd = cfd;
                    rlog("accepted gnss.v1 client fd=%d", cfd);
                    emit_sidecar_diag(&bs);
                } else {
                    close(cfd);
                }
            }
        }

        if (nfds == 4 && (pfds[3].revents & (POLLIN | POLLHUP | POLLERR))) {
            pump_client_rx(&bs, &cfg);
        }

        int gnssd_reaped2 = 0;
        reap_managed_children(&cfg, &gnssd, &agnss, &gnssd_reaped2);
        if (gnssd_reaped2 && (bs.enabled || bs.started)) bs.need_sync_to_mnl = 1;

        now_ms = monotonic_ms();
        pid_t prev_gnssd_pid = gnssd.pid;
        maybe_spawn_child(&cfg, &gnssd, now_ms, "gnss_daemon", NULL);
        if (prev_gnssd_pid <= 0 && gnssd.pid > 0 && (bs.enabled || bs.started)) {
            bs.need_sync_to_mnl = 1;
        }
        maybe_spawn_child(&cfg, &agnss, now_ms, "agpsd2", "agpsd3");
        if (bs.need_sync_to_mnl && (bs.enabled || bs.started) &&
            now_ms >= bs.last_sync_try_ms && (now_ms - bs.last_sync_try_ms) >= 250ULL) {
            bs.last_sync_try_ms = now_ms;
            sync_state_to_mnl(&bs, &cfg);
        }
    }

    rlog("shutting down (stats loc=%llu sv=%llu nmea=%llu status=%llu cmds=%llu)",
         (unsigned long long)bs.rx_loc_cnt, (unsigned long long)bs.rx_sv_cnt,
         (unsigned long long)bs.rx_nmea_cnt, (unsigned long long)bs.rx_status_cnt,
         (unsigned long long)bs.tx_cmd_cnt);

    close_client(&bs, cfg.hal2mnl_name);
    stop_managed_children(&gnssd, &agnss);
    free(dgram_buf);
    free(pay_buf);
    free(sv_scratch);
    free(wire_sv_buf);
    close(listen_fd);
    (void)unlink(cfg.sock_path);
    close(mnl2hal_fd);
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);
    return 0;
}
