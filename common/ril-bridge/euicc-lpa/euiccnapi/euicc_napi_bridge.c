/* SPDX-License-Identifier: Apache-2.0
 * euicc_napi_bridge.c - Safe OHOS N-API Backend for libeuiccnapi.so (com.dijun.euicclpa)
 *
 * Links ONLY libc.so + libace_napi.z.so (100% .115 donor symbol closure).
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO fork/exec/system.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_napi_bridge.h"
#include "euicc_crypto.h"
#include "euicc_ril_ext_proto.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void json_esc(const char *src, char *dst, size_t cap)
{
    size_t o = 0u;
    if (!src) {
        if (cap > 0u) dst[0] = '\0';
        return;
    }
    for (const char *p = src; *p != '\0' && o + 2u < cap; ++p) {
        if (*p == '"' || *p == '\\') {
            if (o + 3u >= cap) break;
            dst[o++] = '\\';
            dst[o++] = *p;
        } else if ((unsigned char)*p >= 0x20u) {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
}

static bool has_forbidden_ctrl(const char *s)
{
    if (!s) return true;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p == '\r' || *p == '\n') return true;
    }
    return false;
}

int euicc_napi_rpc(const char *sock_path, const char *req_json, char *out_json, size_t out_cap)
{
    if (!out_json || out_cap < 64u) return -EINVAL;
    if (!req_json || req_json[0] != '{' || has_forbidden_ctrl(req_json)) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"invalid_request\"}");
        return -EINVAL;
    }
    const char *path = (sock_path && sock_path[0]) ? sock_path : DIJUN_EUICC_NAPI_DEFAULT_SOCK;
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"sock_path_too_long\"}");
        return -ENAMETOOLONG;
    }

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"socket_failed\"}");
        return -errno;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"build\":\"%s\",\"err\":\"bridge_offline\"}",
                 DIJUN_EUICC_NAPI_BUILD_TAG);
        return err;
    }

    size_t rlen = strlen(req_json);
    if (send(fd, req_json, rlen, MSG_NOSIGNAL) != (ssize_t)rlen) {
        close(fd);
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"send_failed\"}");
        return -EIO;
    }

    int timeout_ms = (strstr(req_json, "\"download\"") != NULL) ? 12000 : 1200;
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, timeout_ms) <= 0) {
        close(fd);
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"timeout\"}");
        return -ETIMEDOUT;
    }

    ssize_t n = recv(fd, out_json, out_cap - 1u, 0);
    close(fd);
    if (n <= 0) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"live\":false,\"err\":\"empty_reply\"}");
        return -EIO;
    }
    out_json[(size_t)n] = '\0';
    return 0;
}

int euicc_napi_parse_ac_json(const char *ac_str, char *out_json, size_t out_cap)
{
    if (!out_json || out_cap < 64u) return -EINVAL;
    if (!ac_str) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"err\":\"empty\"}");
        return -EINVAL;
    }
    while (*ac_str == ' ' || *ac_str == '\t' || *ac_str == '\r' || *ac_str == '\n') ac_str++;
    if (strncmp(ac_str, "LPA:1$", 6) != 0) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"err\":\"prefix_must_be_LPA:1$\"}");
        return -EINVAL;
    }

    char buf[512];
    size_t len = strlen(ac_str + 6);
    if (len == 0u || len >= sizeof(buf)) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"err\":\"length_invalid\"}");
        return -EINVAL;
    }
    memcpy(buf, ac_str + 6, len + 1u);
    while (len > 0u && (buf[len - 1u] == ' ' || buf[len - 1u] == '\t' ||
                        buf[len - 1u] == '\r' || buf[len - 1u] == '\n')) {
        buf[--len] = '\0';
    }

    char *parts[5] = { NULL, NULL, NULL, NULL, NULL };
    int pcnt = 0;
    char *cur = buf;
    while (pcnt < 5) {
        parts[pcnt++] = cur;
        char *sep = strchr(cur, '$');
        if (!sep) break;
        *sep = '\0';
        cur = sep + 1;
    }

    if (pcnt < 2 || !parts[0] || !parts[0][0] || !parts[1] || !parts[1][0]) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"err\":\"missing_smdp_or_matching_id\"}");
        return -EINVAL;
    }

    const char *smdp = parts[0];
    if (strncmp(smdp, "https://", 8) == 0) smdp += 8;
    else if (strncmp(smdp, "http://", 7) == 0) smdp += 7;
    if (!smdp[0]) {
        snprintf(out_json, out_cap, "{\"ok\":false,\"err\":\"empty_smdp\"}");
        return -EINVAL;
    }

    char host[256] = "";
    int port = 443;
    const char *colon = strrchr(smdp, ':');
    if (colon && colon > smdp) {
        long pval = strtol(colon + 1, NULL, 10);
        if (pval > 0 && pval <= 65535) {
            port = (int)pval;
            size_t hlen = (size_t)(colon - smdp);
            if (hlen >= sizeof(host)) hlen = sizeof(host) - 1u;
            memcpy(host, smdp, hlen);
            host[hlen] = '\0';
        } else {
            snprintf(host, sizeof(host), "%s", smdp);
        }
    } else {
        snprintf(host, sizeof(host), "%s", smdp);
    }

    const char *mid = parts[1];
    const char *oid = (pcnt >= 3 && parts[2]) ? parts[2] : "";
    bool cc_req     = (pcnt >= 4 && parts[3] && strcmp(parts[3], "1") == 0);

    char e_smdp[300], e_host[300], e_mid[200], e_oid[128];
    json_esc(smdp, e_smdp, sizeof(e_smdp));
    json_esc(host, e_host, sizeof(e_host));
    json_esc(mid, e_mid, sizeof(e_mid));
    json_esc(oid, e_oid, sizeof(e_oid));

    snprintf(out_json, out_cap,
             "{\"ok\":true,\"smdp\":\"%s\",\"host\":\"%s\",\"port\":%d,"
             "\"matching_id\":\"%s\",\"oid\":\"%s\",\"confirm_required\":%s}",
             e_smdp, e_host, port, e_mid, e_oid, cc_req ? "true" : "false");
    return 0;
}

int euicc_napi_hash_cc_hex(const char *cc_str, const char *tx_id, char *out_hex, size_t out_cap)
{
    if (!out_hex || out_cap < 65u) return -EINVAL;
    uint8_t digest[32];
    int rc = euicc_sgp22_hash_cc(cc_str, tx_id, digest);
    if (rc != 0) {
        out_hex[0] = '\0';
        return rc;
    }
    static const char kHex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 32u; ++i) {
        out_hex[i * 2u]      = kHex[(digest[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
    }
    out_hex[64] = '\0';
    return 0;
}

int euicc_napi_get_dual_sim_status(const char *sock_path, char *out_json, size_t out_cap)
{
    return euicc_napi_rpc(sock_path, "{\"cmd\":\"dual_sim_status\"}", out_json, out_cap);
}
