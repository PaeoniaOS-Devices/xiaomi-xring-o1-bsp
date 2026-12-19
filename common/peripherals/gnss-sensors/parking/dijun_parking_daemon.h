/* SPDX-License-Identifier: Apache-2.0
 * dijun_parking_daemon.h - Event-driven AF_UNIX IPC server for Offline Parking Memory
 */
#ifndef DIJUN_PARKING_DAEMON_H
#define DIJUN_PARKING_DAEMON_H

#include "dijun_parking_core.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_PARKING_DEFAULT_SOCK "/dev/unix/socket/dijun_parking.v1"
#define DIJUN_PARKING_MAX_REQ_LEN  8192U
#define DIJUN_PARKING_MAX_RSP_LEN  8192U

typedef struct dijun_park_server dijun_park_server_t;

typedef struct {
    dijun_park_config_t core_cfg;
    char                sock_path[256];
    int                 require_privileged_writer; /* 1=only uid 0/1000/1021/1022/app can write */
    uint32_t            io_timeout_ms;             /* Default 5000 ms */
} dijun_park_daemon_cfg_t;

void dijun_park_daemon_cfg_defaults(dijun_park_daemon_cfg_t *cfg);

/* Handle one text/JSON command line (reusable directly in unit tests & IPC server).
 * Returns response length (>0) or negative errno. */
int dijun_park_handle_command(dijun_park_engine_t *eng, const char *req_line,
                              int64_t now_ms, bool allow_write,
                              char *rsp_out, size_t rsp_cap);

/* Bind flat AF_UNIX SOCK_STREAM via umask (ZERO chmod/fchmod). */
int dijun_park_bind_unix_socket(const char *sock_path, mode_t mode);

dijun_park_server_t *dijun_park_server_create(const dijun_park_daemon_cfg_t *cfg,
                                              int listen_fd, int owns_fd);
int  dijun_park_server_run(dijun_park_server_t *srv);
void dijun_park_server_stop(dijun_park_server_t *srv);
void dijun_park_server_destroy(dijun_park_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_PARKING_DAEMON_H */
