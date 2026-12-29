/* SPDX-License-Identifier: Apache-2.0
 * euicc_es9plus.c - GSMA SGP.22 v2.x ES9+ HTTPS JSON/TLS Client & RSP Download Engine
 *
 * Uses runtime dlopen() for libssl/libcrypto (Android BoringSSL / OHOS OpenSSL / Linux OpenSSL)
 * to support real TLS 1.2/1.3 without inflating DT_NEEDED beyond libc.so + libdl.so.
 * ZERO abort(), ZERO fchmod(), ZERO emutls, thread-safe under TSan.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_es9plus.h"
#include "euicc_crypto.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* ================= Activation Code Parser ================= */
int euicc_parse_activation_code(const char *ac_str, struct euicc_activation_code *out)
{
    if (!ac_str || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    while (*ac_str == ' ' || *ac_str == '\t' || *ac_str == '\r' || *ac_str == '\n') ac_str++;
    if (strncmp(ac_str, "LPA:1$", 6) != 0) return -EINVAL;

    char buf[512];
    size_t len = strlen(ac_str + 6);
    if (len == 0u || len >= sizeof(buf)) return -EINVAL;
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

    if (pcnt < 2 || !parts[0] || parts[0][0] == '\0' || !parts[1] || parts[1][0] == '\0') {
        return -EINVAL;
    }

    /* Strip optional https:// or http:// scheme if pasted */
    const char *smdp = parts[0];
    if (strncmp(smdp, "https://", 8) == 0) smdp += 8;
    else if (strncmp(smdp, "http://", 7) == 0) smdp += 7;
    if (smdp[0] == '\0') return -EINVAL;

    snprintf(out->smdp_address, sizeof(out->smdp_address), "%s", smdp);
    snprintf(out->matching_id, sizeof(out->matching_id), "%s", parts[1]);
    if (pcnt >= 3 && parts[2]) {
        snprintf(out->smdp_oid, sizeof(out->smdp_oid), "%s", parts[2]);
    }
    if (pcnt >= 4 && parts[3] && strcmp(parts[3], "1") == 0) {
        out->confirm_code_required = true;
    }

    /* Split host and optional :port */
    const char *colon = strrchr(smdp, ':');
    out->port = 443u;
    if (colon && colon > smdp) {
        long pval = strtol(colon + 1, NULL, 10);
        if (pval > 0 && pval <= 65535) {
            out->port = (uint16_t)pval;
            size_t hlen = (size_t)(colon - smdp);
            if (hlen >= sizeof(out->host)) hlen = sizeof(out->host) - 1u;
            memcpy(out->host, smdp, hlen);
            out->host[hlen] = '\0';
        } else {
            snprintf(out->host, sizeof(out->host), "%s", smdp);
        }
    } else {
        snprintf(out->host, sizeof(out->host), "%s", smdp);
    }
    return 0;
}

/* ================= Minimal JSON String Extractor ================= */
static int json_extract_string(const char *json, const char *key, char *out, size_t out_cap)
{
    if (!json || !key || !out || out_cap == 0u) return -EINVAL;
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return -EINVAL;

    const char *p = strstr(json, pat);
    if (!p) return -ENOENT;
    p += pn;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return -EPROTO;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return -EPROTO;
    p++;

    size_t o = 0u;
    while (*p != '\0' && *p != '"') {
        char c = *p++;
        if (c == '\\' && *p != '\0') {
            char e = *p++;
            if (e == 'n') c = '\n';
            else if (e == 'r') c = '\r';
            else if (e == 't') c = '\t';
            else c = e;
        }
        if (o + 1u >= out_cap) return -ENOSPC;
        out[o++] = c;
    }
    if (*p != '"') return -EPROTO;
    out[o] = '\0';
    return 0;
}

/* ================= Runtime dlopen TLS 1.2/1.3 Loader ================= */
struct tls_api {
    bool  loaded;
    void *dl_ssl;
    void *dl_crypto;
    const void *(*TLS_client_method)(void);
    void *(*SSL_CTX_new)(const void *meth);
    void  (*SSL_CTX_free)(void *ctx);
    void  (*SSL_CTX_set_verify)(void *ctx, int mode, void *cb);
    int   (*SSL_CTX_load_verify_locations)(void *ctx, const char *cafile, const char *capath);
    int   (*SSL_CTX_set_default_verify_paths)(void *ctx);
    void *(*SSL_new)(void *ctx);
    void  (*SSL_free)(void *ssl);
    int   (*SSL_set_fd)(void *ssl, int fd);
    long  (*SSL_ctrl)(void *ssl, int cmd, long larg, void *parg);
    int   (*SSL_connect)(void *ssl);
    int   (*SSL_write)(void *ssl, const void *buf, int num);
    int   (*SSL_read)(void *ssl, void *buf, int num);
    int   (*SSL_shutdown)(void *ssl);
};

static pthread_mutex_t g_tls_mu = PTHREAD_MUTEX_INITIALIZER;
static struct tls_api  g_tls_api;
static bool            g_tls_probed = false;

#ifndef DIJUN_EUICC_NO_DLOPEN
static void *dl_sym_load(void *h1, void *h2, const char *name)
{
    void *s = h1 ? dlsym(h1, name) : NULL;
    if (!s && h2) s = dlsym(h2, name);
    return s;
}
#endif

static bool load_tls_api_locked(void)
{
    if (g_tls_probed) return g_tls_api.loaded;
    g_tls_probed = true;

#ifdef DIJUN_EUICC_NO_DLOPEN
    return false;
#else
    static const char *kCryptoNames[] = {
        "libcrypto.so.3", "libcrypto.so", "/vendor/lib64/libcrypto.so", "libcrypto_openssl.z.so", NULL
    };
    static const char *kSslNames[] = {
        "libssl.so.3", "libssl.so", "/vendor/lib64/libssl.so", "libssl_openssl.z.so", NULL
    };

    for (int i = 0; kCryptoNames[i] && !g_tls_api.dl_crypto; ++i) {
        g_tls_api.dl_crypto = dlopen(kCryptoNames[i], RTLD_LAZY | RTLD_LOCAL);
    }
    for (int i = 0; kSslNames[i] && !g_tls_api.dl_ssl; ++i) {
        g_tls_api.dl_ssl = dlopen(kSslNames[i], RTLD_LAZY | RTLD_LOCAL);
    }
    if (!g_tls_api.dl_ssl) {
        return false;
    }

    void *s = NULL;
    s = dl_sym_load(g_tls_api.dl_ssl, g_tls_api.dl_crypto, "TLS_client_method");
    if (!s) s = dl_sym_load(g_tls_api.dl_ssl, g_tls_api.dl_crypto, "SSLv23_client_method");
    memcpy(&g_tls_api.TLS_client_method, &s, sizeof(s));

    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_CTX_new");
    memcpy(&g_tls_api.SSL_CTX_new, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_CTX_free");
    memcpy(&g_tls_api.SSL_CTX_free, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_CTX_set_verify");
    memcpy(&g_tls_api.SSL_CTX_set_verify, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_CTX_load_verify_locations");
    memcpy(&g_tls_api.SSL_CTX_load_verify_locations, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_CTX_set_default_verify_paths");
    memcpy(&g_tls_api.SSL_CTX_set_default_verify_paths, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_new");
    memcpy(&g_tls_api.SSL_new, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_free");
    memcpy(&g_tls_api.SSL_free, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_set_fd");
    memcpy(&g_tls_api.SSL_set_fd, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_ctrl");
    memcpy(&g_tls_api.SSL_ctrl, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_connect");
    memcpy(&g_tls_api.SSL_connect, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_write");
    memcpy(&g_tls_api.SSL_write, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_read");
    memcpy(&g_tls_api.SSL_read, &s, sizeof(s));
    s = dl_sym_load(g_tls_api.dl_ssl, NULL, "SSL_shutdown");
    memcpy(&g_tls_api.SSL_shutdown, &s, sizeof(s));

    g_tls_api.loaded = (g_tls_api.TLS_client_method && g_tls_api.SSL_CTX_new &&
                        g_tls_api.SSL_CTX_free && g_tls_api.SSL_new && g_tls_api.SSL_free &&
                        g_tls_api.SSL_set_fd && g_tls_api.SSL_connect &&
                        g_tls_api.SSL_write && g_tls_api.SSL_read);
    return g_tls_api.loaded;
#endif
}

static int tcp_connect_timeout(const char *host, uint16_t port, int timeout_ms)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -EHOSTUNREACH;
    }

    int fd = -1;
    int last_err = -ECONNREFUSED;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
        if (fd < 0) {
            last_err = -errno;
            continue;
        }
        int c = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (c == 0) {
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 10000);
            if (pr > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    break;
                }
                last_err = so_err ? -so_err : -ECONNREFUSED;
            } else {
                last_err = -ETIMEDOUT;
            }
        } else {
            last_err = -errno;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd >= 0) {
        /* Switch back to blocking with SO_RCVTIMEO/SO_SNDTIMEO for clean TLS/HTTP I/O */
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        struct timeval tv;
        int to = (timeout_ms > 0) ? timeout_ms : 10000;
        tv.tv_sec  = to / 1000;
        tv.tv_usec = (to % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        return fd;
    }
    return last_err;
}

static int parse_http_response(const char *raw, size_t raw_len,
                               int *out_status, char *body_out, size_t body_cap)
{
    const char *sep = strstr(raw, "\r\n\r\n");
    size_t hdr_len = 0u;
    if (sep) {
        hdr_len = (size_t)(sep - raw) + 4u;
    } else {
        sep = strstr(raw, "\n\n");
        if (!sep) return -EPROTO;
        hdr_len = (size_t)(sep - raw) + 2u;
    }

    int status = 0;
    const char *sp = strchr(raw, ' ');
    if (sp && (size_t)(sp - raw) < hdr_len) {
        status = atoi(sp + 1);
    }
    if (out_status) *out_status = status;

    const char *bptr = raw + hdr_len;
    size_t blen = (raw_len > hdr_len) ? (raw_len - hdr_len) : 0u;

    /* Check Transfer-Encoding: chunked */
    bool chunked = false;
    for (const char *p = raw; p + 18 < raw + hdr_len; ++p) {
        if (strncasecmp(p, "Transfer-Encoding:", 18) == 0) {
            const char *eol = strchr(p, '\n');
            if (eol && strstr(p, "chunked") && strstr(p, "chunked") < eol) {
                chunked = true;
            }
            break;
        }
    }

    if (!chunked) {
        if (blen >= body_cap) blen = body_cap - 1u;
        if (blen > 0u) memcpy(body_out, bptr, blen);
        body_out[blen] = '\0';
        return 0;
    }

    /* Decode HTTP/1.1 chunked body */
    size_t pos = 0u, out_pos = 0u;
    while (pos < blen) {
        const char *crlf = strstr(bptr + pos, "\r\n");
        if (!crlf) break;
        unsigned long csz = strtoul(bptr + pos, NULL, 16);
        pos = (size_t)(crlf - bptr) + 2u;
        if (csz == 0ul) break;
        if (pos + csz > blen) csz = blen - pos;
        if (out_pos + csz >= body_cap) return -ENOSPC;
        memcpy(body_out + out_pos, bptr + pos, csz);
        out_pos += csz;
        pos += csz;
        if (pos + 2u <= blen && bptr[pos] == '\r' && bptr[pos + 1u] == '\n') pos += 2u;
    }
    body_out[out_pos] = '\0';
    return 0;
}

int euicc_es9_post_json(const struct euicc_es9_config *cfg,
                        const char *host, uint16_t port,
                        const char *path,
                        const char *req_json,
                        int *out_http_status,
                        char *resp_json, size_t resp_cap)
{
    if (!host || !path || !req_json || !resp_json || resp_cap < 16u) return -EINVAL;
    bool use_tls     = cfg ? cfg->use_tls : true;
    bool verify_peer = cfg ? cfg->verify_peer : true;
    int  timeout_ms  = (cfg && cfg->timeout_ms > 0) ? cfg->timeout_ms : 10000;
    const char *conn_host = (cfg && cfg->override_host && cfg->override_host[0]) ? cfg->override_host : host;
    uint16_t    conn_port = (cfg && cfg->override_port > 0u) ? cfg->override_port : (port ? port : (use_tls ? 443u : 80u));

    int fd = tcp_connect_timeout(conn_host, conn_port, timeout_ms);
    if (fd < 0) return fd;

    size_t body_len = strlen(req_json);
    size_t req_cap = body_len + 512u;
    char *http_req = (char *)malloc(req_cap);
    char *raw_resp = (char *)malloc(EUICC_MAX_DER_LEN + 4096u);
    if (!http_req || !raw_resp) {
        free(http_req); free(raw_resp);
        close(fd);
        return -ENOMEM;
    }

    int hlen = snprintf(http_req, req_cap,
                        "POST %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "User-Agent: gsma-rsp-lpad\r\n"
                        "X-Admin-Protocol: gsma/rsp/v2.2.0\r\n"
                        "Content-Type: application/json\r\n"
                        "Accept: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n"
                        "%s",
                        path, host, body_len, req_json);
    if (hlen <= 0 || (size_t)hlen >= req_cap) {
        free(http_req); free(raw_resp);
        close(fd);
        return -ENOSPC;
    }

    int rc = 0;
    size_t total_rx = 0u;
    size_t rx_cap = EUICC_MAX_DER_LEN + 4095u;

    if (use_tls) {
        struct tls_api api;
        pthread_mutex_lock(&g_tls_mu);
        bool ok = load_tls_api_locked();
        api = g_tls_api;
        pthread_mutex_unlock(&g_tls_mu);
        if (!ok) {
            rc = -ENOTSUP;
            goto cleanup;
        }
        const void *meth = api.TLS_client_method();
        void *ctx = meth ? api.SSL_CTX_new(meth) : NULL;
        if (!ctx) { rc = -EIO; goto cleanup; }

        if (api.SSL_CTX_set_verify) {
            api.SSL_CTX_set_verify(ctx, verify_peer ? 1 : 0, NULL);
        }
        if (verify_peer) {
            if (cfg && cfg->ca_file && cfg->ca_file[0] && api.SSL_CTX_load_verify_locations) {
                (void)api.SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL);
            } else if (api.SSL_CTX_set_default_verify_paths) {
                (void)api.SSL_CTX_set_default_verify_paths(ctx);
            }
        }
        void *ssl = api.SSL_new(ctx);
        if (!ssl) {
            api.SSL_CTX_free(ctx);
            rc = -ENOMEM;
            goto cleanup;
        }
        api.SSL_set_fd(ssl, fd);
        if (api.SSL_ctrl) {
            /* SSL_CTRL_SET_TLSEXT_HOSTNAME = 55, TLSEXT_NAMETYPE_host_name = 0 */
            (void)api.SSL_ctrl(ssl, 55, 0, (void *)(uintptr_t)host);
        }
        if (api.SSL_connect(ssl) != 1) {
            api.SSL_free(ssl);
            api.SSL_CTX_free(ctx);
            rc = -EPROTO;
            goto cleanup;
        }
        size_t sent = 0u;
        while (sent < (size_t)hlen) {
            int w = api.SSL_write(ssl, http_req + sent, (int)((size_t)hlen - sent));
            if (w <= 0) { rc = -EIO; break; }
            sent += (size_t)w;
        }
        while (rc == 0 && total_rx < rx_cap) {
            int r = api.SSL_read(ssl, raw_resp + total_rx, (int)(rx_cap - total_rx));
            if (r <= 0) break;
            total_rx += (size_t)r;
        }
        if (api.SSL_shutdown) (void)api.SSL_shutdown(ssl);
        api.SSL_free(ssl);
        api.SSL_CTX_free(ctx);
    } else {
        size_t sent = 0u;
        while (sent < (size_t)hlen) {
            ssize_t w = send(fd, http_req + sent, (size_t)hlen - sent, MSG_NOSIGNAL);
            if (w <= 0) { rc = -EIO; break; }
            sent += (size_t)w;
        }
        while (rc == 0 && total_rx < rx_cap) {
            ssize_t r = recv(fd, raw_resp + total_rx, rx_cap - total_rx, 0);
            if (r <= 0) break;
            total_rx += (size_t)r;
        }
    }

    if (rc == 0) {
        raw_resp[total_rx] = '\0';
        rc = parse_http_response(raw_resp, total_rx, out_http_status, resp_json, resp_cap);
    }

cleanup:
    free(http_req);
    free(raw_resp);
    close(fd);
    return rc;
}

int euicc_es9_handle_notification(const struct euicc_es9_config *cfg,
                                  const char *smdp_address,
                                  const uint8_t *pending_notif_der, size_t der_len)
{
    if (!smdp_address || !pending_notif_der || der_len == 0u) return -EINVAL;
    char *b64 = (char *)malloc(der_len * 2u + 32u);
    char *req = (char *)malloc(der_len * 2u + 128u);
    char  rsp[512];
    if (!b64 || !req) {
        free(b64); free(req);
        return -ENOMEM;
    }
    int rc = euicc_b64_encode(pending_notif_der, der_len, b64, der_len * 2u + 32u, NULL);
    if (rc == 0) {
        snprintf(req, der_len * 2u + 128u, "{\"pendingNotification\":\"%s\"}", b64);
        int http_st = 0;
        rc = euicc_es9_post_json(cfg, smdp_address, 443u,
                                 "/gsma/rsp2/es9plus/handleNotification",
                                 req, &http_st, rsp, sizeof(rsp));
        if (rc == 0 && http_st != 200 && http_st != 204) rc = -EIO;
    }
    free(b64);
    free(req);
    return rc;
}

static void emit_progress(euicc_progress_cb cb, void *ud, int step, int pct, const char *msg)
{
    if (cb) cb(ud, step, pct, msg);
}

/* ================= Full GSMA SGP.22 4-Stage Download Orchestrator ================= */
int euicc_lpa_download_profile(struct euicc_apdu_transport *tr,
                               uint16_t slot_id,
                               const char *activation_code_str,
                               const char *confirmation_code,
                               const struct euicc_es9_config *es9_cfg,
                               bool auto_enable,
                               euicc_progress_cb progress_cb,
                               void *progress_ud,
                               struct euicc_download_result *out_res)
{
    if (!tr || !activation_code_str || !out_res) return -EINVAL;
    memset(out_res, 0, sizeof(*out_res));

    struct euicc_activation_code ac;
    int rc = euicc_parse_activation_code(activation_code_str, &ac);
    if (rc != 0) {
        out_res->rc = rc;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "激活码格式无效，需以 LPA:1$ 开头");
        return rc;
    }
    if (ac.confirm_code_required && (!confirmation_code || confirmation_code[0] == '\0')) {
        out_res->rc = -EINVAL;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "该运营商配置需要填写确认码");
        return -EINVAL;
    }

    int ch = -1;
    char *jreq = (char *)malloc(EUICC_MAX_DER_LEN + 4096u);
    char *jrsp = (char *)malloc(EUICC_MAX_DER_LEN + 4096u);
    uint8_t *der1 = (uint8_t *)malloc(EUICC_MAX_DER_LEN);
    uint8_t *der2 = (uint8_t *)malloc(EUICC_MAX_DER_LEN);
    char *b64_a = (char *)malloc(EUICC_MAX_DER_LEN);
    char *b64_b = (char *)malloc(4096u);
    if (!jreq || !jrsp || !der1 || !der2 || !b64_a || !b64_b) {
        rc = -ENOMEM;
        goto cleanup;
    }

    /* Stage 1: Connect SM-DP+ & InitiateAuthentication */
    out_res->final_step = 1;
    emit_progress(progress_cb, progress_ud, 1, 15, "连接服务器");

    rc = tr->open_channel(tr->ctx, slot_id, DIJUN_EUICC_ISDR_AID_HEX, &ch);
    if (rc != 0) {
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "打开 ISD-R 逻辑通道失败 (rc=%d)", rc);
        goto cleanup;
    }

    uint8_t challenge[16];
    rc = euicc_es10b_get_challenge(tr, slot_id, ch, challenge);
    if (rc != 0) {
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "ES10b GetEUICCChallenge 失败");
        goto cleanup;
    }
    size_t info1_len = 0u;
    rc = euicc_es10b_get_euicc_info1(tr, slot_id, ch, der1, 4096u, &info1_len);
    if (rc != 0) {
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "ES10b GetEUICCInfo1 失败");
        goto cleanup;
    }

    (void)euicc_b64_encode(challenge, 16u, b64_b, 4096u, NULL);
    (void)euicc_b64_encode(der1, info1_len, b64_a, EUICC_MAX_DER_LEN, NULL);
    snprintf(jreq, EUICC_MAX_DER_LEN + 4096u,
             "{\"euiccChallenge\":\"%s\",\"euiccInfo1\":\"%s\",\"smdpAddress\":\"%s\"}",
             b64_b, b64_a, ac.host);

    int http_st = 0;
    rc = euicc_es9_post_json(es9_cfg, ac.host, ac.port,
                             "/gsma/rsp2/es9plus/initiateAuthentication",
                             jreq, &http_st, jrsp, EUICC_MAX_DER_LEN + 4096u);
    if (rc != 0 || http_st != 200) {
        rc = (rc != 0) ? rc : -EIO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "SM-DP+ InitiateAuthentication 失败 (HTTP %d)", http_st);
        goto cleanup;
    }

    /* Stage 2: Mutual Authentication (ES10b AuthenticateServer -> ES9+ AuthenticateClient -> ES10b PrepareDownload) */
    out_res->final_step = 2;
    emit_progress(progress_cb, progress_ud, 2, 45, "双向认证");

    if (json_extract_string(jrsp, "transactionId", out_res->transaction_id, sizeof(out_res->transaction_id)) != 0) {
        rc = -EPROTO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "缺少 transactionId");
        goto cleanup;
    }

    uint8_t ss1[1024], sig1[512], ci_pkid[128], scert[2048];
    size_t ss1_len = 0u, sig1_len = 0u, ci_len = 0u, scert_len = 0u;
    if (json_extract_string(jrsp, "serverSigned1", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, ss1, sizeof(ss1), &ss1_len) != 0 ||
        json_extract_string(jrsp, "serverSignature1", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, sig1, sizeof(sig1), &sig1_len) != 0 ||
        json_extract_string(jrsp, "euiccCiPKIdToBeUsed", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, ci_pkid, sizeof(ci_pkid), &ci_len) != 0 ||
        json_extract_string(jrsp, "serverCertificate", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, scert, sizeof(scert), &scert_len) != 0) {
        rc = -EPROTO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "SM-DP+ 认证字段解析失败");
        goto cleanup;
    }

    size_t auth_resp_len = 0u;
    rc = euicc_es10b_authenticate_server(tr, slot_id, ch,
                                         ss1, ss1_len, sig1, sig1_len,
                                         ci_pkid, ci_len, scert, scert_len,
                                         ac.matching_id,
                                         der1, 8192u, &auth_resp_len);
    if (rc != 0) {
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "ES10b AuthenticateServer 失败");
        goto cleanup;
    }

    (void)euicc_b64_encode(der1, auth_resp_len, b64_a, EUICC_MAX_DER_LEN, NULL);
    snprintf(jreq, EUICC_MAX_DER_LEN + 4096u,
             "{\"transactionId\":\"%s\",\"authenticateServerResponse\":\"%s\"}",
             out_res->transaction_id, b64_a);

    http_st = 0;
    rc = euicc_es9_post_json(es9_cfg, ac.host, ac.port,
                             "/gsma/rsp2/es9plus/authenticateClient",
                             jreq, &http_st, jrsp, EUICC_MAX_DER_LEN + 4096u);
    if (rc != 0 || http_st != 200) {
        rc = (rc != 0) ? rc : -EIO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "SM-DP+ AuthenticateClient 失败 (HTTP %d)", http_st);
        goto cleanup;
    }

    uint8_t ss2[1024], sig2[512], dpcert[2048];
    size_t ss2_len = 0u, sig2_len = 0u, dpcert_len = 0u;
    if (json_extract_string(jrsp, "smdpSigned2", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, ss2, sizeof(ss2), &ss2_len) != 0 ||
        json_extract_string(jrsp, "smdpSignature2", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, sig2, sizeof(sig2), &sig2_len) != 0 ||
        json_extract_string(jrsp, "smdpCertificate", b64_b, 4096u) != 0 ||
        euicc_b64_decode(b64_b, dpcert, sizeof(dpcert), &dpcert_len) != 0) {
        rc = -EPROTO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "SM-DP+ 客户端认证应答解析失败");
        goto cleanup;
    }

    /* Optional profileMetadata SPN/Name preview */
    if (json_extract_string(jrsp, "profileMetadata", b64_b, 4096u) == 0) {
        uint8_t pmeta[512];
        size_t pmlen = 0u;
        if (euicc_b64_decode(b64_b, pmeta, sizeof(pmeta), &pmlen) == 0) {
            size_t moff = 0u;
            struct euicc_ber_tlv mo, mf;
            if (euicc_ber_next(pmeta, pmlen, &moff, &mo) == 1 && mo.tag == 0xBF25u) {
                size_t fioff = 0u;
                while (euicc_ber_next(mo.val, mo.len, &fioff, &mf) == 1) {
                    if (mf.tag == 0x91u) {
                        size_t n = mf.len < sizeof(out_res->spn) - 1u ? mf.len : sizeof(out_res->spn) - 1u;
                        memcpy(out_res->spn, mf.val, n); out_res->spn[n] = '\0';
                    } else if (mf.tag == 0x92u) {
                        size_t n = mf.len < sizeof(out_res->profile_name) - 1u ? mf.len : sizeof(out_res->profile_name) - 1u;
                        memcpy(out_res->profile_name, mf.val, n); out_res->profile_name[n] = '\0';
                    }
                }
            }
        }
    }

    uint8_t hash_cc[32];
    const uint8_t *hash_cc_ptr = NULL;
    if (confirmation_code && confirmation_code[0] != '\0') {
        rc = euicc_sgp22_hash_cc(confirmation_code, out_res->transaction_id, hash_cc);
        if (rc != 0) goto cleanup;
        hash_cc_ptr = hash_cc;
    }

    size_t prep_len = 0u;
    rc = euicc_es10b_prepare_download(tr, slot_id, ch,
                                      ss2, ss2_len, sig2, sig2_len,
                                      hash_cc_ptr, dpcert, dpcert_len,
                                      der1, 8192u, &prep_len);
    if (rc != 0) {
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "ES10b PrepareDownload 失败");
        goto cleanup;
    }
    /* Check prepareDownloadResponse for error (0xBF21 -> 0xA1) */
    {
        size_t poff = 0u;
        struct euicc_ber_tlv po, pi;
        if (euicc_ber_next(der1, prep_len, &poff, &po) == 1 && po.tag == 0xBF21u) {
            size_t pioff = 0u;
            if (euicc_ber_next(po.val, po.len, &pioff, &pi) == 1 && pi.tag == 0xA1u) {
                rc = -EACCES;
                snprintf(out_res->error_detail, sizeof(out_res->error_detail), "确认码校验被芯片拒绝 (PrepareDownload error)");
                goto cleanup;
            }
        }
    }

    /* Stage 3: Fetch Bound Profile Package & LoadBoundProfilePackage (0xE2 segmented) */
    out_res->final_step = 3;
    emit_progress(progress_cb, progress_ud, 3, 75, "写入芯片");

    (void)euicc_b64_encode(der1, prep_len, b64_a, EUICC_MAX_DER_LEN, NULL);
    snprintf(jreq, EUICC_MAX_DER_LEN + 4096u,
             "{\"transactionId\":\"%s\",\"prepareDownloadResponse\":\"%s\"}",
             out_res->transaction_id, b64_a);

    http_st = 0;
    rc = euicc_es9_post_json(es9_cfg, ac.host, ac.port,
                             "/gsma/rsp2/es9plus/getBoundProfilePackage",
                             jreq, &http_st, jrsp, EUICC_MAX_DER_LEN + 4096u);
    if (rc != 0 || http_st != 200) {
        rc = (rc != 0) ? rc : -EIO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "获取 BPP 失败 (HTTP %d)", http_st);
        goto cleanup;
    }

    if (json_extract_string(jrsp, "boundProfilePackage", b64_a, EUICC_MAX_DER_LEN) != 0) {
        rc = -EPROTO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "缺少 boundProfilePackage");
        goto cleanup;
    }
    size_t bpp_len = 0u;
    rc = euicc_b64_decode(b64_a, der2, EUICC_MAX_DER_LEN, &bpp_len);
    if (rc != 0 || bpp_len == 0u) {
        rc = -EPROTO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail), "BPP Base64 解码失败");
        goto cleanup;
    }

    struct euicc_bpp_install_result bres;
    rc = euicc_es10b_load_bpp(tr, slot_id, ch, der2, bpp_len, 240u, &bres);
    if (rc != 0 || bres.final_result != 0) {
        rc = (rc != 0) ? rc : -EIO;
        snprintf(out_res->error_detail, sizeof(out_res->error_detail),
                 "写入芯片失败 (cmd=%d reason=%d)", bres.bpp_command_id, bres.error_reason);
        goto cleanup;
    }
    snprintf(out_res->installed_iccid, sizeof(out_res->installed_iccid), "%s", bres.iccid);

    /* Stage 4: Notification Sync & Optional Auto-Enable */
    out_res->final_step = 4;
    emit_progress(progress_cb, progress_ud, 4, 100, "激活就绪");

    if (bres.seq_number > 0u) {
        size_t nlen = 0u;
        if (euicc_es10b_retrieve_notification(tr, slot_id, ch, bres.seq_number, der1, 2048u, &nlen) == 0) {
            if (euicc_es9_handle_notification(es9_cfg, ac.host, der1, nlen) == 0) {
                int rm_rc = -1;
                (void)euicc_es10b_remove_notification(tr, slot_id, ch, bres.seq_number, &rm_rc);
                out_res->notification_sent = true;
            }
        }
    }

    if (auto_enable && out_res->installed_iccid[0] != '\0') {
        int en_rc = -1;
        if (euicc_es10c_enable_profile(tr, slot_id, ch, out_res->installed_iccid, true, &en_rc) == 0 && en_rc == 0) {
            out_res->auto_enabled = true;
        }
    }

    rc = 0;

cleanup:
    if (ch > 0) {
        (void)tr->close_channel(tr->ctx, slot_id, ch);
    }
    free(jreq);
    free(jrsp);
    free(der1);
    free(der2);
    free(b64_a);
    free(b64_b);
    out_res->rc = rc;
    return rc;
}

int euicc_lpa_process_notifications(struct euicc_apdu_transport *tr,
                                    uint16_t slot_id,
                                    const struct euicc_es9_config *es9_cfg,
                                    int *out_processed)
{
    if (!tr || !out_processed) return -EINVAL;
    *out_processed = 0;
    int ch = -1;
    int rc = tr->open_channel(tr->ctx, slot_id, DIJUN_EUICC_ISDR_AID_HEX, &ch);
    if (rc != 0) return rc;

    struct euicc_notification_meta list[EUICC_MAX_NOTIFICATIONS];
    size_t cnt = 0u;
    rc = euicc_es10b_list_notifications(tr, slot_id, ch, list, EUICC_MAX_NOTIFICATIONS, &cnt);
    if (rc == 0) {
        uint8_t der[2048];
        for (size_t i = 0; i < cnt; ++i) {
            size_t dlen = 0u;
            if (euicc_es10b_retrieve_notification(tr, slot_id, ch, list[i].seq_number, der, sizeof(der), &dlen) == 0) {
                if (euicc_es9_handle_notification(es9_cfg, list[i].notification_address, der, dlen) == 0) {
                    int rm_rc = -1;
                    if (euicc_es10b_remove_notification(tr, slot_id, ch, list[i].seq_number, &rm_rc) == 0 && rm_rc == 0) {
                        (*out_processed)++;
                    }
                }
            }
        }
    }
    (void)tr->close_channel(tr->ctx, slot_id, ch);
    return rc;
}
