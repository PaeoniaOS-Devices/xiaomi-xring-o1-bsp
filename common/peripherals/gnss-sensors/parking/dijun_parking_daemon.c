/* SPDX-License-Identifier: Apache-2.0
 * dijun_parking_daemon.c - Event-driven AF_UNIX IPC Server for Offline Parking Memory
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_parking_daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

struct dijun_park_server {
    dijun_park_daemon_cfg_t cfg;
    dijun_park_engine_t     eng;
    pthread_mutex_t         mu;
    int                     listen_fd;
    int                     owns_fd;
    int                     wake_pipe[2];
    atomic_int              stop_flag;
};

static int64_t now_epoch_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

void dijun_park_daemon_cfg_defaults(dijun_park_daemon_cfg_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    dijun_park_config_defaults(&cfg->core_cfg);
    snprintf(cfg->sock_path, sizeof(cfg->sock_path), "%s", DIJUN_PARKING_DEFAULT_SOCK);
    cfg->require_privileged_writer = 1;
    cfg->io_timeout_ms = 5000U;
}

static bool parse_kv_double(const char *s, const char *key, double *out) {
    char pat[48];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(s, pat);
    if (!p) return false;
    p += strlen(pat);
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p || !isfinite(v)) return false;
    *out = v;
    return true;
}

static bool parse_kv_str(const char *s, const char *key, char *out, size_t cap) {
    char pat[48];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(s, pat);
    if (!p) return false;
    p += strlen(pat);
    size_t oi = 0U;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && oi + 1U < cap) {
        out[oi++] = *p++;
    }
    out[oi] = '\0';
    return oi > 0U;
}

/* Parse semicolon-delimited AP list: "AA:BB:CC:DD:EE:01,-62,5180;AA:BB:CC:DD:EE:02,-74,2412" */
static uint32_t parse_ap_list(const char *spec, dijun_park_ap_t *out, uint32_t max_n) {
    if (!spec || !out || max_n == 0U) return 0U;
    uint32_t cnt = 0U;
    const char *p = spec;
    while (*p && cnt < max_n) {
        const char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        if (len > 0U && len < 64U) {
            char tok[64];
            memcpy(tok, p, len);
            tok[len] = '\0';
            char *c1 = strchr(tok, ',');
            if (c1) {
                *c1 = '\0';
                char *c2 = strchr(c1 + 1, ',');
                int rssi = atoi(c1 + 1);
                int freq = c2 ? atoi(c2 + 1) : 0;
                dijun_park_sanitize_id(tok, out[cnt].bssid, sizeof(out[cnt].bssid));
                if (out[cnt].bssid[0] != '\0') {
                    out[cnt].rssi_dbm = rssi;
                    out[cnt].freq_mhz = freq;
                    cnt++;
                }
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    return cnt;
}

int dijun_park_handle_command(dijun_park_engine_t *eng, const char *req_line,
                              int64_t now_ms, bool allow_write,
                              char *rsp_out, size_t rsp_cap) {
    if (!eng || !req_line || !rsp_out || rsp_cap < 128U) return -EINVAL;

    while (*req_line == ' ' || *req_line == '\t') req_line++;

    if (strncmp(req_line, "PING", 4) == 0 &&
        (req_line[4] == '\0' || req_line[4] == '\n' || req_line[4] == '\r' || req_line[4] == ' ')) {
        return snprintf(rsp_out, rsp_cap,
                        "{\"ok\":true,\"service\":\"dijun_parking_detector\",\"version\":\"1.0.0\"}\n");
    }

    if (strncmp(req_line, "STATUS", 6) == 0) {
        dijun_park_on_tick(eng, now_ms);
        char body[4096];
        int n = dijun_park_status_to_json(eng, now_ms, body, sizeof(body));
        if (n < 0) return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":%d}\n", n);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"data\":%s}\n", body);
    }

    if (strncmp(req_line, "NAV_URI", 7) == 0) {
        char body[1024];
        int n = dijun_park_format_nav_uris(&eng->spot, body, sizeof(body));
        if (n < 0) return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"no_active_spot\"}\n");
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"uris\":%s}\n", body);
    }

    if (strncmp(req_line, "FIND_MATCH", 10) == 0) {
        char aps_raw[1024];
        aps_raw[0] = '\0';
        (void)parse_kv_str(req_line + 10, "aps", aps_raw, sizeof(aps_raw));
        dijun_park_ap_t aps[DIJUN_PARK_MAX_APS];
        uint32_t cnt = parse_ap_list(aps_raw, aps, DIJUN_PARK_MAX_APS);
        double hpa = 0.0;
        bool has_hpa = parse_kv_double(req_line + 10, "hpa", &hpa);
        dijun_park_match_t m;
        int rc = dijun_park_match_current(eng, aps, cnt, (float)hpa, has_hpa, &m);
        if (rc != 0) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"no_active_spot\"}\n");
        }
        return snprintf(rsp_out, rsp_cap,
            "{\"ok\":true,\"match_score\":%.3f,\"rf_score\":%.3f,"
            "\"matched_aps\":%d,\"floor_delta\":%d,\"current_floor\":\"%s\","
            "\"guidance\":\"%s\"}\n",
            (double)m.match_score, (double)m.rf_score, m.matched_aps,
            m.floor_delta, m.current_floor, m.guidance);
    }

    if (!allow_write) {
        return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"eacces\"}\n");
    }

    if (strncmp(req_line, "EVENT_GNSS", 10) == 0) {
        dijun_park_gnss_t g;
        memset(&g, 0, sizeof(g));
        double lat = 0, lon = 0, alt = 0, spd = 0, acc = 10, ts = (double)now_ms;
        if (!parse_kv_double(req_line + 10, "lat", &lat) ||
            !parse_kv_double(req_line + 10, "lon", &lon)) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_double(req_line + 10, "alt", &alt);
        (void)parse_kv_double(req_line + 10, "spd", &spd);
        (void)parse_kv_double(req_line + 10, "acc", &acc);
        (void)parse_kv_double(req_line + 10, "ts", &ts);
        g.lat_wgs84 = lat; g.lon_wgs84 = lon; g.alt_m = alt;
        g.speed_mps = (float)spd; g.h_acc_m = (float)acc;
        g.ts_ms = (int64_t)ts; g.valid = true;
        dijun_park_state_t prev = eng->state;
        dijun_park_on_gnss(eng, &g);
        if (eng->state != prev && eng->state == DIJUN_PARK_STATE_PARKED) {
            (void)dijun_park_save_atomic(eng);
        }
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"state\":\"%s\"}\n",
                        dijun_park_state_name(eng->state));
    }

    if (strncmp(req_line, "EVENT_BARO", 10) == 0) {
        double hpa = 0.0, ts = (double)now_ms;
        if (!parse_kv_double(req_line + 10, "hpa", &hpa)) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_double(req_line + 10, "ts", &ts);
        dijun_park_on_barometer(eng, (float)hpa, (int64_t)ts);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"state\":\"%s\",\"floor\":\"%s\"}\n",
                        dijun_park_state_name(eng->state),
                        eng->spot.floor_label[0] ? eng->spot.floor_label : "G");
    }

    if (strncmp(req_line, "EVENT_STEPS", 11) == 0) {
        double steps = 0.0, ts = (double)now_ms;
        if (!parse_kv_double(req_line + 11, "n", &steps)) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_double(req_line + 11, "ts", &ts);
        dijun_park_on_steps(eng, (int32_t)steps, (int64_t)ts);
        if (eng->spot.active) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"state\":\"%s\"}\n",
                        dijun_park_state_name(eng->state));
    }

    if (strncmp(req_line, "EVENT_BT", 8) == 0) {
        char op[16] = {0}, cid[DIJUN_PARK_BSSID_LEN] = {0}, cname[DIJUN_PARK_NAME_LEN] = {0};
        double ts = (double)now_ms;
        if (!parse_kv_str(req_line + 8, "op", op, sizeof(op)) ||
            !parse_kv_str(req_line + 8, "id", cid, sizeof(cid))) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_str(req_line + 8, "name", cname, sizeof(cname));
        (void)parse_kv_double(req_line + 8, "ts", &ts);
        bool conn = (strcmp(op, "connect") == 0);
        dijun_park_on_bt_event(eng, conn, cid, cname[0] ? cname : NULL, (int64_t)ts);
        if (eng->spot.active) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"state\":\"%s\"}\n",
                        dijun_park_state_name(eng->state));
    }

    if (strncmp(req_line, "EVENT_WIFI", 10) == 0) {
        char aps_raw[1024] = {0};
        double ts = (double)now_ms;
        if (!parse_kv_str(req_line + 10, "aps", aps_raw, sizeof(aps_raw))) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_double(req_line + 10, "ts", &ts);
        dijun_park_ap_t aps[DIJUN_PARK_MAX_APS];
        uint32_t cnt = parse_ap_list(aps_raw, aps, DIJUN_PARK_MAX_APS);
        dijun_park_on_wifi_scan(eng, aps, cnt, (int64_t)ts);
        if (eng->spot.active) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"ap_count\":%u}\n", cnt);
    }

    if (strncmp(req_line, "ADD_CAR_BT", 10) == 0) {
        char cid[DIJUN_PARK_BSSID_LEN] = {0}, cname[DIJUN_PARK_NAME_LEN] = {0};
        if (!parse_kv_str(req_line + 10, "id", cid, sizeof(cid))) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_str(req_line + 10, "name", cname, sizeof(cname));
        int rc = dijun_park_add_car(eng, cid, cname[0] ? cname : "Car");
        if (rc == 0) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":%s,\"known_cars\":%u}\n",
                        rc == 0 ? "true" : "false", eng->car_count);
    }

    if (strncmp(req_line, "REMOVE_CAR_BT", 13) == 0) {
        char cid[DIJUN_PARK_BSSID_LEN] = {0};
        if (!parse_kv_str(req_line + 13, "id", cid, sizeof(cid))) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        int rc = dijun_park_remove_car(eng, cid);
        if (rc == 0) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":%s,\"known_cars\":%u}\n",
                        rc == 0 ? "true" : "false", eng->car_count);
    }

    if (strncmp(req_line, "MANUAL_PARK", 11) == 0) {
        double lat = 0, lon = 0, fl = 0;
        char note[DIJUN_PARK_NOTE_LEN] = {0};
        if (!parse_kv_double(req_line + 11, "lat", &lat) ||
            !parse_kv_double(req_line + 11, "lon", &lon)) {
            return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"einval\"}\n");
        }
        (void)parse_kv_double(req_line + 11, "floor", &fl);
        (void)parse_kv_str(req_line + 11, "note", note, sizeof(note));
        int rc = dijun_park_manual_pin(eng, lat, lon, (int32_t)fl, note, now_ms);
        if (rc == 0) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":%s,\"floor\":\"%s\"}\n",
                        rc == 0 ? "true" : "false",
                        eng->spot.floor_label[0] ? eng->spot.floor_label : "G");
    }

    if (strncmp(req_line, "UPDATE_NOTE", 11) == 0) {
        const char *note = req_line + 11;
        while (*note == ' ' || *note == '\t') note++;
        int rc = dijun_park_update_note(eng, note, now_ms);
        if (rc == 0) (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":%s}\n", rc == 0 ? "true" : "false");
    }

    if (strncmp(req_line, "CLEAR_PARK", 10) == 0) {
        dijun_park_clear(eng, now_ms);
        (void)dijun_park_save_atomic(eng);
        return snprintf(rsp_out, rsp_cap, "{\"ok\":true,\"active\":false}\n");
    }

    return snprintf(rsp_out, rsp_cap, "{\"ok\":false,\"err\":\"unknown_cmd\"}\n");
}

int dijun_park_bind_unix_socket(const char *sock_path, mode_t mode) {
    if (!sock_path || sock_path[0] == '\0') return -EINVAL;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) return -ENAMETOOLONG;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -errno;

    (void)unlink(sock_path);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    mode_t old_mask = umask((mode_t)(0777 & ~mode));
    int rc = bind(fd, (const struct sockaddr *)&addr, sizeof(addr));
    int saved_err = errno;
    umask(old_mask);
    if (rc < 0) {
        close(fd);
        return -saved_err;
    }
    if (listen(fd, 16) < 0) {
        int e = errno;
        close(fd);
        (void)unlink(sock_path);
        return -e;
    }
    return fd;
}

dijun_park_server_t *dijun_park_server_create(const dijun_park_daemon_cfg_t *cfg,
                                              int listen_fd, int owns_fd) {
    if (listen_fd < 0) return NULL;
    dijun_park_server_t *srv = (dijun_park_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    if (cfg) {
        srv->cfg = *cfg;
    } else {
        dijun_park_daemon_cfg_defaults(&srv->cfg);
    }
    dijun_park_engine_init(&srv->eng, &srv->cfg.core_cfg);
    (void)dijun_park_load_state(&srv->eng);
    pthread_mutex_init(&srv->mu, NULL);
    srv->listen_fd = listen_fd;
    srv->owns_fd = owns_fd;
    atomic_init(&srv->stop_flag, 0);
    if (pipe(srv->wake_pipe) != 0) {
        pthread_mutex_destroy(&srv->mu);
        free(srv);
        return NULL;
    }
    (void)fcntl(srv->wake_pipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(srv->wake_pipe[1], F_SETFD, FD_CLOEXEC);
    (void)fcntl(srv->wake_pipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(srv->wake_pipe[1], F_SETFL, O_NONBLOCK);
    return srv;
}

static bool peer_can_write(int client_fd, int require_priv) {
    if (!require_priv) return true;
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return false;
    }
    if (cred.uid == 0 || cred.uid == 1000 || cred.uid == 1021 || cred.uid == 1022) {
        return true;
    }
    /* Allow same UID as daemon (for non-root host tests) or OHOS app UIDs >= 10000 */
    if (cred.uid == geteuid() || cred.uid >= 10000) {
        return true;
    }
    return false;
}

static void handle_client_fd(dijun_park_server_t *srv, int cfd) {
    struct pollfd pfd;
    pfd.fd = cfd;
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1, (int)srv->cfg.io_timeout_ms);
    if (pr <= 0) return;

    char req[DIJUN_PARKING_MAX_REQ_LEN];
    size_t got = 0U;
    while (got + 1U < sizeof(req)) {
        ssize_t r = recv(cfd, req + got, sizeof(req) - 1U - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
        if (memchr(req, '\n', got) != NULL) break;
    }
    if (got == 0U) return;
    req[got] = '\0';
    char *nl = strpbrk(req, "\r\n");
    if (nl) *nl = '\0';

    bool allow_w = peer_can_write(cfd, srv->cfg.require_privileged_writer);
    char rsp[DIJUN_PARKING_MAX_RSP_LEN];
    pthread_mutex_lock(&srv->mu);
    int n = dijun_park_handle_command(&srv->eng, req, now_epoch_ms(), allow_w,
                                      rsp, sizeof(rsp));
    pthread_mutex_unlock(&srv->mu);
    if (n > 0) {
        size_t sent = 0U;
        size_t total = (size_t)n;
        while (sent < total) {
            ssize_t w = send(cfd, rsp + sent, total - sent, MSG_NOSIGNAL);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            sent += (size_t)w;
        }
    }
}

int dijun_park_server_run(dijun_park_server_t *srv) {
    if (!srv) return -EINVAL;
    while (!atomic_load(&srv->stop_flag)) {
        struct pollfd pfds[2];
        pfds[0].fd = srv->listen_fd;
        pfds[0].events = POLLIN;
        pfds[1].fd = srv->wake_pipe[0];
        pfds[1].events = POLLIN;

        /* Idle tick only when active post-parking window needs timeout; otherwise infinite sleep */
        pthread_mutex_lock(&srv->mu);
        int timeout_ms = (srv->eng.state == DIJUN_PARK_STATE_LEAVE_CAR_PENDING ||
                          srv->eng.state == DIJUN_PARK_STATE_DRIVING) ? 2000 : -1;
        pthread_mutex_unlock(&srv->mu);

        int pr = poll(pfds, 2, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr == 0) {
            pthread_mutex_lock(&srv->mu);
            dijun_park_state_t prev = srv->eng.state;
            dijun_park_on_tick(&srv->eng, now_epoch_ms());
            if (srv->eng.state != prev && srv->eng.state == DIJUN_PARK_STATE_PARKED) {
                (void)dijun_park_save_atomic(&srv->eng);
            }
            pthread_mutex_unlock(&srv->mu);
            continue;
        }
        if (pfds[1].revents & POLLIN) {
            char drain[32];
            while (read(srv->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            if (atomic_load(&srv->stop_flag)) break;
        }
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cfd = accept(srv->listen_fd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                    break;
                }
                (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
                handle_client_fd(srv, cfd);
                close(cfd);
            }
        }
    }
    return 0;
}

void dijun_park_server_stop(dijun_park_server_t *srv) {
    if (!srv) return;
    atomic_store(&srv->stop_flag, 1);
    char b = 'Q';
    ssize_t unused = write(srv->wake_pipe[1], &b, 1);
    (void)unused;
}

void dijun_park_server_destroy(dijun_park_server_t *srv) {
    if (!srv) return;
    dijun_park_server_stop(srv);
    if (srv->owns_fd && srv->listen_fd >= 0) close(srv->listen_fd);
    if (srv->wake_pipe[0] >= 0) close(srv->wake_pipe[0]);
    if (srv->wake_pipe[1] >= 0) close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->mu);
    free(srv);
}
