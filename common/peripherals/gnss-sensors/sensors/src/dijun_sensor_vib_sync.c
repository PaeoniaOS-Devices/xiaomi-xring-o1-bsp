/* SPDX-License-Identifier: Apache-2.0
 * dijun_sensor_vib_sync.c - Bounded One-Shot Readiness Barrier for Sensors & Vibrator
 *
 * Eliminates two cold-boot startup races observed on ALPHA-PREVIEW-OS4050:
 *   1. sensors SA (PID ~1939) starts ~15.5s before sensor_host on bootevent.dijun.sidecar.ready,
 *      permanently leaving reportDataCb_==nullptr unless sensors SA is reset AFTER sensor.v1 +
 *      sensor_host are online.
 *   2. apply_cs40l26_calibration.sh ran at early boot 1s before xring_audio_hw_third.ko probed
 *      cs40l26 (7-0043), leaving /dev/input/event6 as root:input 0660 instead of root:3080 0660.
 *
 * Launched once on bootevent.dijun.sidecar.ready=true; when it exits 0, OpenHarmony init sets
 * startup.service.ctl.dijun_sensor_vib_sync=5 and runs "reset vibrator_host" + "reset sensors".
 * Strictly zero procfs scanning, zero fchmod, zero abort, zero __emutls, bounded timeouts.
 */
#define _GNU_SOURCE
#include "dijun_sensor_wire.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_SVSYNC_BUILD_TAG "fix-r1-sensor-vib-sync-20261206"

static uint64_t mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms_bounded(uint32_t ms)
{
    if (ms == 0u) {
        return;
    }
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static bool has_dotdot_segment(const char *p)
{
    if (!p) {
        return false;
    }
    const char *cur = p;
    while (*cur != '\0') {
        while (*cur == '/') {
            ++cur;
        }
        if (*cur == '\0') {
            break;
        }
        const char *seg = cur;
        while (*cur != '\0' && *cur != '/') {
            ++cur;
        }
        if ((size_t)(cur - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

#ifndef DIJUN_SVSYNC_NO_MAIN
static bool parse_u32_bounded(const char *s, uint32_t min_v, uint32_t max_v, uint32_t *out)
{
    if (!s || !s[0] || !out) {
        return false;
    }
    if (s[0] < '0' || s[0] > '9') {
        return false;
    }
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v < (unsigned long)min_v || v > (unsigned long)max_v) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}
#endif

static int probe_sensor_bridge_once(const char *sock_path, uint32_t io_timeout_ms,
                                    uint32_t *out_backend)
{
    if (out_backend) {
        *out_backend = 0u;
    }
    if (!sock_path || !sock_path[0] || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -EINVAL;
    }
    struct stat st;
    if (lstat(sock_path, &st) != 0 || !S_ISSOCK(st.st_mode)) {
        return -ENOENT;
    }

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct dijun_sc_hdr24 req;
    memset(&req, 0, sizeof(req));
    req.magic = DIJUN_SC_WIRE_MAGIC;
    req.version = DIJUN_SC_WIRE_VERSION;
    req.subsys = DIJUN_SC_SUBSYS_SENSOR;
    req.opcode = DIJUN_SENSOR_OP_HELLO;
    req.flags = DIJUN_SC_FLAG_REQ;
    req.seq_id = 1u;
    req.payload_len = 0u;
    req.status = 0;

    ssize_t wn = send(fd, &req, sizeof(req), MSG_NOSIGNAL);
    if (wn != (ssize_t)sizeof(req)) {
        int err = (wn < 0) ? -errno : -EIO;
        close(fd);
        return err;
    }

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int prc = poll(&pfd, 1, (int)io_timeout_ms);
    if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
        int err = (prc == 0) ? -ETIMEDOUT : ((prc < 0) ? -errno : -ECONNRESET);
        close(fd);
        return err;
    }

    uint8_t rx[sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_sensor_hello_rsp) + 64u];
    ssize_t rn = recv(fd, rx, sizeof(rx), 0);
    close(fd);
    if (rn < (ssize_t)sizeof(struct dijun_sc_hdr24)) {
        return -EIO;
    }
    struct dijun_sc_hdr24 rsp;
    memcpy(&rsp, rx, sizeof(rsp));
    if (rsp.magic != DIJUN_SC_WIRE_MAGIC || rsp.subsys != DIJUN_SC_SUBSYS_SENSOR ||
        rsp.opcode != DIJUN_SENSOR_OP_HELLO || rsp.status != 0) {
        return -EPROTO;
    }
    if (out_backend &&
        (size_t)rn >= sizeof(struct dijun_sc_hdr24) + sizeof(struct dijun_sensor_hello_rsp) &&
        rsp.payload_len >= sizeof(struct dijun_sensor_hello_rsp)) {
        struct dijun_sensor_hello_rsp hrsp;
        memcpy(&hrsp, rx + sizeof(struct dijun_sc_hdr24), sizeof(hrsp));
        *out_backend = hrsp.backend_kind;
    }
    return 0;
}

static int run_calib_script_bounded(const char *script_path, const char *sysroot, uint32_t wait_ms)
{
    if (!script_path || !script_path[0]) {
        return 0;
    }
    struct stat st;
    if (lstat(script_path, &st) != 0 || !S_ISREG(st.st_mode) || access(script_path, X_OK) != 0) {
        return -ENOENT;
    }

    char wait_buf[24];
    snprintf(wait_buf, sizeof(wait_buf), "%u", (unsigned)wait_ms);

    pid_t pid = fork();
    if (pid < 0) {
        return -errno;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (devnull > 2) {
                close(devnull);
            }
        }
        if (sysroot && sysroot[0]) {
            char *const argv_sr[] = {
                (char *)script_path,
                (char *)"--sysroot",
                (char *)sysroot,
                (char *)"--wait-ms",
                wait_buf,
                NULL
            };
            execv(script_path, argv_sr);
        } else {
            char *const argv_live[] = {
                (char *)script_path,
                (char *)"--wait-ms",
                wait_buf,
                NULL
            };
            execv(script_path, argv_live);
        }
        _exit(127);
    }
    (void)setpgid(pid, pid);

    uint64_t deadline = mono_ms_now() + (uint64_t)wait_ms + 2500ULL;
    int wst = 0;
    bool reaped = false;
    for (;;) {
        pid_t w = waitpid(pid, &wst, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            break;
        }
        if (mono_ms_now() >= deadline) {
            break;
        }
        sleep_ms_bounded(25u);
    }
    if (!reaped) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {
        }
        return -ETIMEDOUT;
    }
    (void)kill(-pid, SIGKILL);
    if (WIFEXITED(wst)) {
        return WEXITSTATUS(wst);
    }
    return -EIO;
}

struct svsync_cfg {
    const char *sysroot;
    const char *sock_path;
    const char *calib_script;
    const char *status_file;
    uint32_t    sensor_wait_ms;
    uint32_t    vib_wait_ms;
    uint32_t    poll_ms;
    uint32_t    settle_ms;
    bool        skip_calib;
    bool        skip_sensor;
    bool        require_subhal;
};

static void write_status_atomic(const char *path, const char *line)
{
    if (!path || !path[0] || !line || has_dotdot_segment(path)) {
        return;
    }
    const char *slash = strrchr(path, '/');
    char dir_path[256];
    const char *base = path;
    if (slash) {
        size_t dlen = (size_t)(slash - path);
        if (dlen == 0u || dlen >= sizeof(dir_path)) {
            return;
        }
        memcpy(dir_path, path, dlen);
        dir_path[dlen] = '\0';
        base = slash + 1;
    } else {
        snprintf(dir_path, sizeof(dir_path), ".");
    }
    if (!base[0] || strchr(base, '/') != NULL) {
        return;
    }
    int dfd = open(dir_path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return;
    }
    struct stat st;
    if (fstatat(dfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(st.st_mode)) {
        close(dfd);
        return;
    }
    char tmp_name[128];
    snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%ld", base, (long)getpid());
    (void)unlinkat(dfd, tmp_name, 0);
    int fd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(line);
        size_t off = 0u;
        bool ok = true;
        while (off < len) {
            ssize_t wr = write(fd, line + off, len - off);
            if (wr < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            off += (size_t)wr;
        }
        if (close(fd) != 0) {
            ok = false;
        }
        if (!ok || renameat(dfd, tmp_name, dfd, base) != 0) {
            (void)unlinkat(dfd, tmp_name, 0);
        }
    }
    close(dfd);
}

int dijun_sensor_vib_sync_run(const struct svsync_cfg *cfg)
{
    if (!cfg) {
        return 2;
    }
    uint64_t t0 = mono_ms_now();
    int vib_rc = 0;
    if (!cfg->skip_calib) {
        vib_rc = run_calib_script_bounded(cfg->calib_script, cfg->sysroot, cfg->vib_wait_ms);
    }

    int sensor_rc = 0;
    uint32_t backend_kind = 0u;
    if (!cfg->skip_sensor) {
        sensor_rc = -ENOENT;
        uint64_t s_deadline = mono_ms_now() + (uint64_t)cfg->sensor_wait_ms;
        for (;;) {
            uint32_t bk = 0u;
            sensor_rc = probe_sensor_bridge_once(cfg->sock_path, 250u, &bk);
            if (sensor_rc == 0) {
                backend_kind = bk;
                if (!cfg->require_subhal || bk == DIJUN_SENSOR_BACKEND_SUBHAL) {
                    break;
                }
                /* Bridge is alive in SIM mode while SubHAL loads asynchronously; keep waiting until
                 * SubHAL activates or deadline expires so sensors SA resets after real SubHAL is ready. */
            }
            uint64_t now = mono_ms_now();
            if (now >= s_deadline) {
                if (sensor_rc == 0 && cfg->require_subhal && backend_kind != DIJUN_SENSOR_BACKEND_SUBHAL) {
                    sensor_rc = -EAGAIN;
                }
                break;
            }
            uint64_t rem = s_deadline - now;
            uint32_t nap = (rem < (uint64_t)cfg->poll_ms) ? (uint32_t)rem : cfg->poll_ms;
            sleep_ms_bounded(nap);
        }
    }

    if (cfg->settle_ms > 0u) {
        /* Unconditionally allow vibrator_host + sensor_host HDF driver registration to settle
         * before init resets sensors SA (even if sensor.v1 timed out, sensor_host serves its
         * 22-sensor offline fallback catalog and vibrator_host needs registration headroom). */
        sleep_ms_bounded(cfg->settle_ms);
    }

    uint64_t elapsed_ms = mono_ms_now() - t0;
    char line[256];
    snprintf(line, sizeof(line),
             "status=%s vib_rc=%d sensor_rc=%d backend=%u elapsed_ms=%llu build=%s\n",
             (vib_rc == 0 && sensor_rc == 0) ? "OK" : "DEGRADED",
             vib_rc, sensor_rc, (unsigned)backend_kind, (unsigned long long)elapsed_ms, DIJUN_SVSYNC_BUILD_TAG);
    write_status_atomic(cfg->status_file, line);
    printf("DIJUN_SENSOR_VIB_SYNC %s", line);
    return 0; /* Always exit 0 so init triggers reset vibrator_host + reset sensors cleanly */
}

#ifndef DIJUN_SVSYNC_NO_MAIN
int main(int argc, char **argv)
{
    (void)umask(0022);
    signal(SIGPIPE, SIG_IGN);

    struct svsync_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sysroot        = NULL;
    cfg.sock_path      = DIJUN_SENSOR_SOCK_DEFAULT;
    cfg.calib_script   = "/vendor/bin/apply_cs40l26_calibration.sh";
    cfg.status_file    = "/data/vendor/dijun/sensor_vib_sync.status";
    cfg.sensor_wait_ms = 12000u;
    cfg.vib_wait_ms    = 4000u;
    cfg.poll_ms        = 50u;
    cfg.settle_ms      = 800u;
    cfg.skip_calib     = false;
    cfg.skip_sensor    = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_sensor_vib_sync %s\n", DIJUN_SVSYNC_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            cfg.sysroot = argv[++i];
            if (has_dotdot_segment(cfg.sysroot)) return 2;
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
            if (has_dotdot_segment(cfg.sock_path)) return 2;
        } else if (strcmp(argv[i], "--calib-script") == 0 && i + 1 < argc) {
            cfg.calib_script = argv[++i];
            if (has_dotdot_segment(cfg.calib_script)) return 2;
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            cfg.status_file = argv[++i];
            if (has_dotdot_segment(cfg.status_file)) return 2;
        } else if (strcmp(argv[i], "--sensor-wait-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_bounded(argv[++i], 0u, 45000u, &cfg.sensor_wait_ms)) return 2;
        } else if (strcmp(argv[i], "--vib-wait-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_bounded(argv[++i], 0u, 15000u, &cfg.vib_wait_ms)) return 2;
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_bounded(argv[++i], 10u, 1000u, &cfg.poll_ms)) return 2;
        } else if (strcmp(argv[i], "--settle-ms") == 0 && i + 1 < argc) {
            if (!parse_u32_bounded(argv[++i], 0u, 3000u, &cfg.settle_ms)) return 2;
        } else if (strcmp(argv[i], "--skip-calib") == 0) {
            cfg.skip_calib = true;
        } else if (strcmp(argv[i], "--skip-sensor") == 0) {
            cfg.skip_sensor = true;
        } else if (strcmp(argv[i], "--require-subhal") == 0) {
            cfg.require_subhal = true;
        } else {
            return 2;
        }
    }
    return dijun_sensor_vib_sync_run(&cfg);
}
#endif
