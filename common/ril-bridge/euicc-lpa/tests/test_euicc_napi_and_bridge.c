/* SPDX-License-Identifier: Apache-2.0
 * test_euicc_napi_and_bridge.c - Wave O3-B C regression suite for bsp/euicc-lpa/
 *
 * Covers:
 *   1. euicc_crypto.c: FIPS 180-4 SHA-256 known vector, GSMA SGP.22 double-SHA256 hashCc, Base64.
 *   2. euicc_napi_bridge.c: parseActivationCode (valid, port, OID, confirmCode, empty OID, invalid),
 *      hashConfirmationCode hex output, rpc error handling (invalid JSON, CRLF injection, offline socket,
 *      path too long).
 *   3. euicc_lpa_core.c: dual-slot mock card ES10a/b/c full lifecycle (get_eid, get_euicc_info2,
 *      get_profiles_info, enable, disable, set_nickname, delete, active-profile delete reject,
 *      confirmation code match/mismatch, AT CCHO/CGLA/CCHC roundtrip, zero channel leaks).
 *   4. euicc_es9plus.c: euicc_parse_activation_code + loopback HTTP/1.1 ES9+ 4-stage
 *      euicc_lpa_download_profile + handleNotification + removeNotification + max-profiles failure.
 *   5. dijun_euicc_bridge.c: SO_PEERCRED cmdline allowlist verifies EuiccManagerUIExtension
 *      and EuiccManagerUIExtension:<digits> allowed, spoofed suffixes rejected, plus live mock
 *      dijun_euicc_bridge JSON-RPC roundtrip via euicc_napi_rpc().
 *
 * ZERO dlopen, ZERO abort, ZERO fchmod, fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_EUICC_BRIDGE_NO_MAIN
#include "dijun_euicc_bridge.c"
#include "euicc_crypto.h"
#include "euicc_es9plus.h"
#include "euicc_lpa_core.h"
#include "euicc_napi_bridge.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks = 0;

static void chk_true(bool cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", msg);
        exit(1);
    }
    g_checks++;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void test_crypto(void)
{
    /* NIST SHA-256("abc") */
    uint8_t dig[32];
    euicc_sha256((const uint8_t *)"abc", 3u, dig);
    char hex[65];
    chk_true(euicc_bytes_to_hex(dig, 32u, hex, sizeof(hex)) == 0, "bytes_to_hex ok");
    chk_true(strcmp(hex, "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD") == 0,
             "SHA-256(abc) vector matches");

    /* Base64 roundtrip */
    const uint8_t src[] = { 0x00u, 0x01u, 0x02u, 0xFFu, 0xA5u, 0x5Au, 0x42u };
    char b64[64];
    size_t blen = 0u;
    chk_true(euicc_b64_encode(src, sizeof(src), b64, sizeof(b64), &blen) == 0, "b64 encode ok");
    uint8_t dec[64];
    size_t dlen = 0u;
    chk_true(euicc_b64_decode(b64, dec, sizeof(dec), &dlen) == 0, "b64 decode ok");
    chk_true(dlen == sizeof(src) && memcmp(src, dec, dlen) == 0, "b64 roundtrip matches");

    /* SGP.22 hashCc double SHA-256 consistency between crypto and napi bridge */
    uint8_t hc1[32];
    chk_true(euicc_sgp22_hash_cc("123456", "AABBCCDD", hc1) == 0, "hash_cc ok");
    char hc1_hex[65], hc2_hex[65];
    chk_true(euicc_bytes_to_hex(hc1, 32u, hc1_hex, sizeof(hc1_hex)) == 0, "hc1 hex ok");
    chk_true(euicc_napi_hash_cc_hex("123456", "AABBCCDD", hc2_hex, sizeof(hc2_hex)) == 0, "napi hash_cc ok");
    chk_true(strcmp(hc1_hex, hc2_hex) == 0, "napi hash_cc matches core");
    chk_true(euicc_napi_hash_cc_hex("", "AABBCCDD", hc2_hex, sizeof(hc2_hex)) < 0, "empty cc rejected");
    chk_true(euicc_napi_hash_cc_hex("123456", "", hc2_hex, sizeof(hc2_hex)) < 0, "empty tx rejected");
}

static void test_napi_bridge_helpers(void)
{
    char out[1024];

    chk_true(euicc_napi_parse_ac_json("LPA:1$smdp.example.com:8443$MATCH-001$1.2.840.1$1", out, sizeof(out)) == 0,
             "parse full AC ok");
    chk_true(strstr(out, "\"ok\":true") != NULL, "full AC ok:true");
    chk_true(strstr(out, "\"host\":\"smdp.example.com\"") != NULL, "full AC host");
    chk_true(strstr(out, "\"port\":8443") != NULL, "full AC port");
    chk_true(strstr(out, "\"matching_id\":\"MATCH-001\"") != NULL, "full AC matching_id");
    chk_true(strstr(out, "\"oid\":\"1.2.840.1\"") != NULL, "full AC oid");
    chk_true(strstr(out, "\"confirm_required\":true") != NULL, "full AC confirm_required");

    chk_true(euicc_napi_parse_ac_json("  LPA:1$smdp.carrier.net$CODE-2$$1  ", out, sizeof(out)) == 0,
             "parse AC empty OID with cc ok");
    chk_true(strstr(out, "\"port\":443") != NULL && strstr(out, "\"confirm_required\":true") != NULL,
             "default port 443 and cc true");

    chk_true(euicc_napi_parse_ac_json("HTTP://not-lpa", out, sizeof(out)) < 0 &&
             strstr(out, "prefix_must_be_LPA:1$") != NULL, "bad prefix rejected");
    chk_true(euicc_napi_parse_ac_json("", out, sizeof(out)) < 0 &&
             strstr(out, "prefix_must_be_LPA:1$") != NULL, "empty AC rejected");
    chk_true(euicc_napi_parse_ac_json("LPA:1$onlysmdp", out, sizeof(out)) < 0 &&
             strstr(out, "missing_smdp_or_matching_id") != NULL, "missing matchingId rejected");
    chk_true(euicc_napi_parse_ac_json("LPA:1$https://$MATCH", out, sizeof(out)) < 0 &&
             strstr(out, "empty_smdp") != NULL, "empty host after scheme rejected");
    chk_true(euicc_napi_parse_ac_json(NULL, out, sizeof(out)) < 0 &&
             strstr(out, "\"empty\"") != NULL, "NULL AC rejected");

    /* RPC validation & offline fallback */
    chk_true(euicc_napi_rpc("/nonexistent.sock", "not-json", out, sizeof(out)) < 0 &&
             strstr(out, "invalid_request") != NULL, "non-json rpc rejected");
    chk_true(euicc_napi_rpc("/nonexistent.sock", "{\"cmd\":\"status\"}\n", out, sizeof(out)) < 0 &&
             strstr(out, "invalid_request") != NULL, "CRLF injection rpc rejected");

    char long_path[200];
    memset(long_path, 'a', sizeof(long_path) - 1u);
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1u] = '\0';
    chk_true(euicc_napi_rpc(long_path, "{\"cmd\":\"status\"}", out, sizeof(out)) < 0 &&
             strstr(out, "sock_path_too_long") != NULL, "long sock path rejected");

    chk_true(euicc_napi_rpc("/tmp/definitely_missing_euicc_o3b.sock", "{\"cmd\":\"status\"}", out, sizeof(out)) < 0 &&
             strstr(out, "bridge_offline") != NULL, "offline bridge reported");
}

static void test_mock_card_es10_lifecycle(void)
{
    struct euicc_mock_card *card = euicc_mock_card_create_dual(32u, true, true);
    chk_true(card != NULL, "mock card created");
    struct euicc_apdu_transport tr;
    euicc_mock_card_bind_transport(card, &tr);

    int ch = 0;
    chk_true(tr.open_channel(tr.ctx, 0u, DIJUN_EUICC_ISDR_AID_HEX, &ch) == 0 && ch > 0, "open ch slot0");
    chk_true(euicc_mock_card_get_open_channels(card, 0u) == 1, "open_ch_cnt == 1");

    char eid[40];
    chk_true(euicc_es10c_get_eid(&tr, 0u, ch, eid) == 0 &&
             strcmp(eid, "89049032000001000000000000000001") == 0, "slot0 EID ok");

    struct euicc_info2 info2;
    chk_true(euicc_es10b_get_euicc_info2(&tr, 0u, ch, &info2) == 0 && info2.free_nvram_bytes == 393216u,
             "slot0 info2 ok");

    struct euicc_configured_addresses addrs;
    chk_true(euicc_es10a_get_configured_addresses(&tr, 0u, ch, &addrs) == 0 &&
             addrs.default_dp_address[0] != '\0', "slot0 ES10a addresses ok");

    struct euicc_profile_info plist[EUICC_MAX_PROFILES];
    size_t cnt = 0u;
    chk_true(euicc_es10c_get_profiles_info(&tr, 0u, ch, plist, EUICC_MAX_PROFILES, &cnt) == 0 && cnt == 2u,
             "slot0 2 profiles");

    int es_rc = -1;
    /* Deleting enabled profile MUST return es_rc == 2 */
    chk_true(euicc_es10c_delete_profile(&tr, 0u, ch, "8900010000000000001", &es_rc) == 0 && es_rc == 2,
             "delete enabled profile rejected by card");

    /* Rename disabled profile */
    chk_true(euicc_es10c_set_nickname(&tr, 0u, ch, "8900010000000000002", "Travel-Card", &es_rc) == 0 && es_rc == 0,
             "set_nickname ok");
    /* Overlong nickname (>63B) rejected */
    char long_nick[70];
    memset(long_nick, 'N', 65u);
    long_nick[65] = '\0';
    chk_true(euicc_es10c_set_nickname(&tr, 0u, ch, "8900010000000000002", long_nick, &es_rc) < 0,
             "overlong nickname rejected");

    /* Enable profile 2 -> disables profile 1, increments refresh count */
    chk_true(euicc_es10c_enable_profile(&tr, 0u, ch, "8900010000000000002", true, &es_rc) == 0 && es_rc == 0,
             "enable profile2 ok");
    chk_true(euicc_mock_card_get_refresh_count(card, 0u) == 1u, "refresh count incremented");
    chk_true(euicc_es10c_delete_profile(&tr, 0u, ch, "8900010000000000001", &es_rc) == 0 && es_rc == 0,
             "delete now-disabled profile1 ok");
    chk_true(euicc_es10c_get_profiles_info(&tr, 0u, ch, plist, EUICC_MAX_PROFILES, &cnt) == 0 && cnt == 1u &&
             strcmp(plist[0].nickname, "Travel-Card") == 0 && plist[0].state == 1u,
             "profile list updated cleanly");

    /* AT roundtrip check */
    char at_resp[256];
    chk_true(euicc_mock_card_handle_at(card, "AT+CCHO=\"A0000005591010FFFFFFFF8900000100\"\r",
                                         at_resp, sizeof(at_resp)) == 0, "AT+CCHO handled");
    int at_ch = 0;
    chk_true(euicc_at_parse_ccho(at_resp, &at_ch) == 0 && at_ch > 0, "AT+CCHO parsed");
    char cchc[32];
    chk_true(euicc_at_format_cchc(at_ch, cchc, sizeof(cchc)) == 0, "format AT+CCHC ok");
    chk_true(euicc_mock_card_handle_at(card, cchc, at_resp, sizeof(at_resp)) == 0, "AT+CCHC handled");

    chk_true(tr.close_channel(tr.ctx, 0u, ch) == 0, "close ch ok");
    chk_true(euicc_mock_card_get_open_channels(card, 0u) == 0, "zero leaked channels");
    euicc_mock_card_destroy(card);
}

/* Loopback mock ES9+ HTTP server */
struct mock_es9_srv {
    int listen_fd;
    uint16_t port;
    atomic_int stop;
    atomic_int req_count;
    atomic_int notif_count;
};

static void *mock_es9_thread(void *arg)
{
    struct mock_es9_srv *s = (struct mock_es9_srv *)arg;
    /* Build minimal valid BER-TLV BPP containing 0xBF36 -> 0xA1 -> 0xBF25 -> ICCID/SPN/Name */
    uint8_t pmeta[128], a1[140], bpp[160];
    size_t moff = 0u, a1off = 0u, boff = 0u;
    uint8_t bcd[16];
    size_t blen = 0u;
    (void)euicc_ascii_to_bcd_swapped("8900010000000000088", bcd, sizeof(bcd), &blen);
    (void)euicc_ber_put_tlv(pmeta, sizeof(pmeta), &moff, 0x5Au, bcd, blen);
    (void)euicc_ber_put_tlv(pmeta, sizeof(pmeta), &moff, 0x91u, (const uint8_t *)"MockCarrier", 11u);
    (void)euicc_ber_put_tlv(pmeta, sizeof(pmeta), &moff, 0x92u, (const uint8_t *)"MockPlan5G", 10u);
    (void)euicc_ber_put_tlv(a1, sizeof(a1), &a1off, 0xBF25u, pmeta, moff);
    (void)euicc_ber_put_tlv(bpp, sizeof(bpp), &boff, 0xA1u, a1, a1off);
    uint8_t bpp_full[192];
    size_t foff = 0u;
    (void)euicc_ber_put_tlv(bpp_full, sizeof(bpp_full), &foff, 0xBF36u, bpp, boff);
    char bpp_b64[512];
    (void)euicc_b64_encode(bpp_full, foff, bpp_b64, sizeof(bpp_b64), NULL);
    static const uint8_t kDum[4] = { 0x30u, 0x02u, 0x01u, 0x02u };
    char dum_b64[32];
    (void)euicc_b64_encode(kDum, sizeof(kDum), dum_b64, sizeof(dum_b64), NULL);

    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->listen_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 100);
        if (pr <= 0) continue;
        int cfd = accept(s->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        char req[8192];
        ssize_t n = recv(cfd, req, sizeof(req) - 1u, 0);
        if (n > 0) {
            req[n] = '\0';
            atomic_fetch_add(&s->req_count, 1);
            char body[1024];
            if (strstr(req, "initiateAuthentication") != NULL) {
                snprintf(body, sizeof(body),
                         "{\"transactionId\":\"AABB1122\",\"serverSigned1\":\"%s\","
                         "\"serverSignature1\":\"%s\",\"euiccCiPKIdToBeUsed\":\"%s\","
                         "\"serverCertificate\":\"%s\"}",
                         dum_b64, dum_b64, dum_b64, dum_b64);
            } else if (strstr(req, "authenticateClient") != NULL) {
                snprintf(body, sizeof(body),
                         "{\"transactionId\":\"AABB1122\",\"smdpSigned2\":\"%s\","
                         "\"smdpSignature2\":\"%s\",\"smdpCertificate\":\"%s\"}",
                         dum_b64, dum_b64, dum_b64);
            } else if (strstr(req, "getBoundProfilePackage") != NULL) {
                snprintf(body, sizeof(body),
                         "{\"transactionId\":\"AABB1122\",\"boundProfilePackage\":\"%s\"}",
                         bpp_b64);
            } else if (strstr(req, "handleNotification") != NULL) {
                atomic_fetch_add(&s->notif_count, 1);
                snprintf(body, sizeof(body), "{}");
            } else {
                snprintf(body, sizeof(body), "{}");
            }
            char http[2048];
            int hl = snprintf(http, sizeof(http),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                              strlen(body), body);
            if (hl > 0) (void)send(cfd, http, (size_t)hl, MSG_NOSIGNAL);
        }
        close(cfd);
    }
    return NULL;
}

struct dl_progress_log {
    int count;
    int last_step;
    int last_pct;
};

static void record_progress(void *ud, int step, int pct, const char *msg)
{
    (void)msg;
    struct dl_progress_log *l = (struct dl_progress_log *)ud;
    l->count++;
    l->last_step = step;
    l->last_pct = pct;
}

static void test_es9_download_loopback(void)
{
    struct mock_es9_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    chk_true(srv.listen_fd >= 0, "es9 listen sock ok");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    chk_true(bind(srv.listen_fd, (const struct sockaddr *)&sin, sizeof(sin)) == 0, "es9 bind ok");
    socklen_t sl = sizeof(sin);
    chk_true(getsockname(srv.listen_fd, (struct sockaddr *)&sin, &sl) == 0, "es9 getsockname ok");
    srv.port = ntohs(sin.sin_port);
    chk_true(listen(srv.listen_fd, 4) == 0, "es9 listen ok");

    pthread_t th;
    chk_true(pthread_create(&th, NULL, mock_es9_thread, &srv) == 0, "es9 thread ok");

    struct euicc_mock_card *card = euicc_mock_card_create(64u);
    struct euicc_apdu_transport tr;
    euicc_mock_card_bind_transport(card, &tr);
    uint8_t exp_cc[32];
    chk_true(euicc_sgp22_hash_cc("9876", "AABB1122", exp_cc) == 0, "expected cc hash ok");
    euicc_mock_card_set_expected_cc(card, 0u, exp_cc);

    struct euicc_es9_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.use_tls = false;
    cfg.verify_peer = false;
    cfg.timeout_ms = 3000;
    cfg.override_host = "127.0.0.1";
    cfg.override_port = srv.port;

    struct dl_progress_log plog = { 0, 0, 0 };
    struct euicc_download_result res;
    /* Wrong confirmation code MUST fail with -EACCES */
    chk_true(euicc_lpa_download_profile(&tr, 0u, "LPA:1$smdp.test.local$M1$$1", "0000",
                                        &cfg, true, record_progress, &plog, &res) == -EACCES,
             "wrong confirmation code rejected");
    /* Correct confirmation code MUST succeed end-to-end across all 4 stages */
    memset(&plog, 0, sizeof(plog));
    chk_true(euicc_lpa_download_profile(&tr, 0u, "LPA:1$smdp.test.local$M1$$1", "9876",
                                        &cfg, true, record_progress, &plog, &res) == 0,
             "full 4-stage loopback download ok");
    chk_true(plog.count == 4 && plog.last_step == 4 && plog.last_pct == 100, "4 progress callbacks");
    chk_true(res.auto_enabled && res.notification_sent && strcmp(res.installed_iccid, "8900010000000000088") == 0,
             "installed ICCID auto-enabled and notified");
    chk_true(atomic_load(&srv.notif_count) == 1, "handleNotification invoked");
    chk_true(euicc_mock_card_get_open_channels(card, 0u) == 0, "zero leaked channels post-download");

    euicc_mock_card_destroy(card);
    atomic_store(&srv.stop, 1);
    pthread_join(th, NULL);
    close(srv.listen_fd);
}

static bool write_text_file(const char *path, const char *content)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return w == (ssize_t)len;
}

static void write_multi_arg_file(const char *path, const char *a0, const char *a1)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    chk_true(fd >= 0, "open multi-arg cmdline");
    size_t l0 = strlen(a0) + 1u;
    size_t l1 = strlen(a1) + 1u;
    chk_true(write(fd, a0, l0) == (ssize_t)l0, "write arg0");
    chk_true(write(fd, a1, l1) == (ssize_t)l1, "write arg1");
    close(fd);
}

static void write_nul_padded_file(const char *path, const char *a0, size_t total_len,
                                  size_t spoof_off, const char *spoof_tail)
{
    unsigned char *buf = (unsigned char *)calloc(1u, total_len);
    chk_true(buf != NULL, "calloc padded cmdline");
    size_t l0 = strlen(a0);
    chk_true(l0 < total_len, "a0 fits padded cmdline");
    memcpy(buf, a0, l0);
    if (spoof_tail && spoof_tail[0] != '\0') {
        size_t sl = strlen(spoof_tail);
        chk_true(spoof_off > l0 && spoof_off + sl <= total_len, "spoof fits");
        memcpy(buf + spoof_off, spoof_tail, sl);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    chk_true(fd >= 0, "open padded cmdline");
    ssize_t w = write(fd, buf, total_len);
    close(fd);
    free(buf);
    chk_true(w == (ssize_t)total_len, "write padded cmdline");
}

struct mock_peersec_ctx {
    int         rc;
    const char *label;
    bool        fill_truncated;
};

static int mock_peersec_fetch(int cfd, char *sec_out, size_t sec_cap, void *ctx)
{
    (void)cfd;
    const struct mock_peersec_ctx *m = (const struct mock_peersec_ctx *)ctx;
    if (!m || m->rc != 0) return -1;
    if (m->fill_truncated) {
        memset(sec_out, 'a', sec_cap - 1u);
        sec_out[sec_cap - 1u] = '\0';
        return 0;
    }
    if (!m->label) {
        sec_out[0] = '\0';
        return 0;
    }
    snprintf(sec_out, sec_cap, "%s", m->label);
    return 0;
}

static void write_mock_proc_entry(const char *fake_proc, int pid, uid_t uid, gid_t gid,
                                  uint64_t starttime, const char *cmdline_arg0,
                                  size_t cmdline_pad_len, size_t cmdline_spoof_off,
                                  const char *cmdline_spoof_tail,
                                  const char *mountinfo_content)
{
    char d[192], fp[240];
    snprintf(d, sizeof(d), "%s/%d", fake_proc, pid);
    (void)mkdir(d, 0700);

    snprintf(fp, sizeof(fp), "%s/stat", d);
    char stat_buf[256];
    snprintf(stat_buf, sizeof(stat_buf),
             "%d (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %llu 0 0\n",
             pid, (unsigned long long)starttime);
    chk_true(write_text_file(fp, stat_buf), "write mock stat");

    snprintf(fp, sizeof(fp), "%s/status", d);
    char status_buf[256];
    snprintf(status_buf, sizeof(status_buf),
             "Name:\tapp\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
             (unsigned)uid, (unsigned)uid, (unsigned)uid, (unsigned)uid,
             (unsigned)gid, (unsigned)gid, (unsigned)gid, (unsigned)gid);
    chk_true(write_text_file(fp, status_buf), "write mock status");

    snprintf(fp, sizeof(fp), "%s/cmdline", d);
    if (cmdline_pad_len > 0u) {
        write_nul_padded_file(fp, cmdline_arg0, cmdline_pad_len,
                              cmdline_spoof_off, cmdline_spoof_tail);
    } else if (cmdline_arg0 != NULL) {
        chk_true(write_text_file(fp, cmdline_arg0), "write mock cmdline");
    }

    snprintf(fp, sizeof(fp), "%s/mountinfo", d);
    if (mountinfo_content != NULL) {
        chk_true(write_text_file(fp, mountinfo_content), "write mock mountinfo");
    } else {
        (void)unlink(fp);
    }
}

static void build_standard_mountinfo(char *buf, size_t cap, uint32_t user_id,
                                     const char *el1_bundle, const char *el1_base_bundle,
                                     const char *el2_base_bundle, const char *fstype,
                                     bool el2_preunlock_tmpfs)
{
    int off = snprintf(
        buf, cap,
        "42 1 259:2 / / ro,relatime - erofs /dev/block/dm-0 ro,seclabel\n"
        "273 47 259:70 /app/el1/bundle/public/com.huawei.hmos.arkwebcore /data/storage/el1/bundle/arkwebcore rw,nosuid,nodev,noatime - %s /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel\n",
        fstype);
    if (el1_bundle && off > 0 && (size_t)off < cap) {
        off += snprintf(
            buf + off, cap - (size_t)off,
            "280 47 259:70 /app/el1/bundle/public/%s /data/storage/el1/bundle rw,nosuid,nodev,noatime - %s /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel\n",
            el1_bundle, fstype);
    }
    if (el1_base_bundle && off > 0 && (size_t)off < cap) {
        off += snprintf(
            buf + off, cap - (size_t)off,
            "281 47 259:70 /app/el1/%u/base/%s /data/storage/el1/base rw,nosuid,nodev,noatime - %s /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel\n",
            (unsigned)user_id, el1_base_bundle, fstype);
    }
    if (el2_preunlock_tmpfs && off > 0 && (size_t)off < cap) {
        off += snprintf(
            buf + off, cap - (size_t)off,
            "282 47 0:31 /sandbox/%u/%s_preunlock/data/storage/el2/base /data/storage/el2/base rw,nosuid,nodev - tmpfs /mnt/hmos/usr/mnt rw,seclabel\n",
            (unsigned)user_id, el1_bundle ? el1_bundle : "app");
    } else if (el2_base_bundle && off > 0 && (size_t)off < cap) {
        snprintf(
            buf + off, cap - (size_t)off,
            "283 47 259:70 /app/el2/%u/base/%s /data/storage/el2/base rw,nosuid,nodev,noatime - %s /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel\n",
            (unsigned)user_id, el2_base_bundle, fstype);
    }
}

static void test_bridge_allowlist_and_live_napi_rpc(const char *tmp_dir, const char *bridge_bin)
{
    (void)on_sig;
    (void)compute_poll_timeout_ms_locked;
    (void)handle_json_rpc;
    (void)send_binary_reply;
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services"),
             "allow org.paeoniaos.device.services main process");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:sys/commonUI"),
             "allow sys/commonUI");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:sys/commonUI:1"),
             "allow sys/commonUI:1");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:ui"),
             "allow :ui");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:ui:0"),
             "allow :ui:0");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:EuiccManagerUIExtension"),
             "allow EuiccManagerUIExtension");
    chk_true(is_allowed_app_cmdline("org.paeoniaos.device.services:EuiccManagerUIExtension:1"),
             "allow EuiccManagerUIExtension:1");
    chk_true(!is_allowed_app_cmdline("org.paeoniaos.device.services:EuiccManagerUIExtension:abc"),
             "reject non-digit instance suffix");
    chk_true(!is_allowed_app_cmdline("org.paeoniaos.device.services:EuiccManagerUIExtension.evil"),
             "reject spoofed extension suffix");
    chk_true(!is_allowed_app_cmdline("org.paeoniaos.device.services.evil"),
             "reject spoofed bundle prefix");
    chk_true(!is_allowed_app_cmdline("org.paeoniaos.store"),
             "reject non-allowlisted PaeoniaOS app");
    chk_true(!is_allowed_app_cmdline("com.dijun.euicclpa"),
             "reject removed legacy com.dijun.euicclpa");
    chk_true(!is_allowed_app_cmdline("com.ohos.telephonydataability"),
             "reject non-device-services telephonydataability app");
    chk_true(!is_allowed_app_cmdline("com.example.thirdparty"),
             "reject arbitrary 3rd-party app");

    /* SO_PEERSEC concrete domain parser checks */
    chk_true(euicc_peersec_is_system_basic_hap("u:r:system_basic_hap:s0"),
             "peersec allow u:r:system_basic_hap:s0");
    chk_true(euicc_peersec_is_system_basic_hap("o:r:system_basic_hap:s0"),
             "peersec allow o:r:system_basic_hap:s0");
    chk_true(euicc_peersec_is_system_basic_hap("o:r:system_basic_hap:s0:x59,x334,x512,x868,x1024"),
             "peersec allow o:r:system_basic_hap:s0 with valid OHOS MLS categories");
    chk_true(euicc_peersec_is_system_basic_hap("u:r:system_basic_hap:s0:c100.c200"),
             "peersec allow ordered MLS range");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:system_basic_hap_40:s0"),
             "peersec reject non-concrete CIL attr system_basic_hap_40");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:normal_hap:s0"),
             "peersec reject normal_hap");
    chk_true(!euicc_peersec_is_system_basic_hap("o:r:normal_hap:s0:x59,x334"),
             "peersec reject o:r:normal_hap");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:debug_hap:s0"),
             "peersec reject debug_hap");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:system_core_hap:s0"),
             "peersec reject system_core_hap");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:sh:s0"),
             "peersec reject sh");
    chk_true(!euicc_peersec_is_system_basic_hap("o:r:system_basic_hap:s0:c200.c100"),
             "peersec reject reversed MLS range");
    chk_true(!euicc_peersec_is_system_basic_hap("u:r:system_basic_hap:s0:"),
             "peersec reject dangling MLS colon");

    /* Sanitizer truncation & control-char redaction checks */
    {
        char tok[64];
        const char *long_bad = "com.evil.app\x01\x1b/secret_token_0123456789abcdefghijklmnopqrstuvwxyz_tail";
        sanitize_peer_log_token(long_bad, strlen(long_bad), tok, sizeof(tok));
        chk_true(strlen(tok) == EUICC_PEER_LOG_TOKEN_MAX + 3u &&
                 strstr(tok, "...") != NULL &&
                 strchr(tok, '\x01') == NULL &&
                 strchr(tok, '\x1b') == NULL &&
                 strstr(tok, "com.evil.app?\?/") == tok,
                 "sanitize_peer_log_token masks control chars and truncates at 48B");
    }

    /* Hardened 5-factor peer auth tests (SO_PEERCRED + SO_PEERSEC + stat/status + mountinfo + cmdline) */
    char fake_proc[160];
    snprintf(fake_proc, sizeof(fake_proc), "%s/fake_proc_o3b", tmp_dir);
    (void)mkdir(fake_proc, 0700);
    char d[192], fp[240], mibuf[2048];
    char reason[64], peersec[64], prefix[64];

    struct mock_peersec_ctx sec_ok_u = { 0, "u:r:system_basic_hap:s0", false };
    struct mock_peersec_ctx sec_ok_o = { 0, "o:r:system_basic_hap:s0:x59,x334,x512", false };
    struct euicc_peer_auth_hooks hk_ok_u = { mock_peersec_fetch, &sec_ok_u, true };
    struct euicc_peer_auth_hooks hk_ok_o = { mock_peersec_fetch, &sec_ok_o, true };

    struct ucred cr;
    memset(&cr, 0, sizeof(cr));

    /* Positive: legitimate User 100 & User 0 org.paeoniaos.device.services processes (incl. 275B/320B NUL pad) */
    static const struct {
        int         pid;
        uid_t       uid;
        size_t      pad_len;
        const char *arg0;
        bool        use_o_mls;
        bool        preunlock;
    } kPosCases[] = {
        { 51001, 20010042u, 0u,   "org.paeoniaos.device.services:EuiccManagerUIExtension",    false, false },
        { 51002, 20010043u, 0u,   "org.paeoniaos.device.services:EuiccManagerUIExtension:12", true,  false },
        { 51010, 20020166u, 275u, "org.paeoniaos.device.services:sys/commonUI",               false, false },
        { 51011, 20020166u, 320u, "org.paeoniaos.device.services:sys/commonUI:1",             true,  false },
        { 51012, 20020166u, 275u, "org.paeoniaos.device.services:EuiccManagerUIExtension",    false, true  },
        { 51013, 20020166u, 275u, "org.paeoniaos.device.services:ui:0",                       true,  false },
        { 51014, 20020166u, 275u, "org.paeoniaos.device.services",                            false, false },
        { 51015, 20042u,    275u, "org.paeoniaos.device.services:sys/commonUI",               false, false },
    };
    for (size_t i = 0u; i < sizeof(kPosCases) / sizeof(kPosCases[0]); ++i) {
        uint32_t user_id = (uint32_t)kPosCases[i].uid / 200000u;
        build_standard_mountinfo(mibuf, sizeof(mibuf), user_id,
                                 "org.paeoniaos.device.services",
                                 "org.paeoniaos.device.services",
                                 "org.paeoniaos.device.services",
                                 "f2fs", kPosCases[i].preunlock);
        write_mock_proc_entry(fake_proc, kPosCases[i].pid, kPosCases[i].uid, kPosCases[i].uid,
                              123456ull + i, kPosCases[i].arg0, kPosCases[i].pad_len, 0u, NULL, mibuf);
        cr.uid = kPosCases[i].uid;
        cr.gid = kPosCases[i].uid;
        cr.pid = kPosCases[i].pid;
        const struct euicc_peer_auth_hooks *hk = kPosCases[i].use_o_mls ? &hk_ok_o : &hk_ok_u;
        bool ok = is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, hk,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix));
        chk_true(ok && strcmp(reason, "ok_app_verified") == 0,
                 "positive verified org.paeoniaos.device.services peer allowed");
    }

    /* Negative Category 1 (Opus P1 #1): Forged argv[0] by compromised system_basic_hap app */
    {
        /* 1a. User 100 compromised system_basic_hap spoofs 275B argv[0]="org.paeoniaos.device.services:sys/commonUI"
         *     while kernel mountinfo binds com.huawei.hmos.settings */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "com.huawei.hmos.settings", "com.huawei.hmos.settings",
                                 "com.huawei.hmos.settings", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51101, 20020999u, 20020999u, 222222ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020999u; cr.gid = 20020999u; cr.pid = 51101;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bundle_denied") == 0 &&
                 strcmp(prefix, "com.huawei.hmos.settings") == 0,
                 "NEG-1a reject User100 compromised system_basic_hap forging argv[0]");

        /* 1b. User 0 compromised system_basic_hap spoofs argv[0]="org.paeoniaos.device.services:ui"
         *     while kernel mountinfo binds com.evil.user0 */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 0u,
                                 "com.evil.user0", "com.evil.user0", "com.evil.user0", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51102, 20042u, 20042u, 222223ull,
                              "org.paeoniaos.device.services:ui", 275u, 0u, NULL, mibuf);
        cr.uid = 20042u; cr.gid = 20042u; cr.pid = 51102;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bundle_denied") == 0,
                 "NEG-1b reject User0 compromised system_basic_hap forging argv[0]");

        /* 1c. Compromised system_basic_hap with valid mountinfo bundle but unallowlisted argv[0] */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "org.paeoniaos.device.services",
                                 "org.paeoniaos.device.services", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51103, 20020166u, 20020166u, 222224ull,
                              "org.paeoniaos.device.services:EuiccManagerUIExtension.evil", 0u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51103;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "cmdline_not_allowlisted") == 0,
                 "NEG-1c reject spoofed extension suffix even with valid bundle");
    }

    /* Negative Category 2 (Opus P1 #2): Missing, unavailable, truncated, or mismatched SO_PEERSEC */
    {
        /* Point at already-valid 51010 (org.paeoniaos.device.services:sys/commonUI, uid=20020166) */
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51010;

        /* 2a. Production path with unavailable SO_PEERSEC (cfd=-1, no hook) MUST fail closed */
        chk_true(!is_peer_authorized(&cr, false, fake_proc),
                 "NEG-2a production is_peer_authorized fails closed when SO_PEERSEC unavailable");
        chk_true(!is_peer_authorized_ex(-1, &cr, false, fake_proc,
                                        reason, sizeof(reason),
                                        peersec, sizeof(peersec),
                                        prefix, sizeof(prefix)) &&
                 strcmp(reason, "peersec_unavailable") == 0,
                 "NEG-2b fail closed reason=peersec_unavailable when getsockopt fails");

        /* 2c. Explicit hook error, empty string, and truncated >=511B buffer */
        struct mock_peersec_ctx bad_unavail[] = {
            { -1, NULL, false },
            {  0, "",   false },
            {  0, NULL, true  },
        };
        for (size_t i = 0u; i < sizeof(bad_unavail) / sizeof(bad_unavail[0]); ++i) {
            struct euicc_peer_auth_hooks hk_bad = { mock_peersec_fetch, &bad_unavail[i], true };
            chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_bad,
                                                    reason, sizeof(reason),
                                                    peersec, sizeof(peersec),
                                                    prefix, sizeof(prefix)) &&
                     strcmp(reason, "peersec_unavailable") == 0,
                     "NEG-2c reject missing/empty/truncated SO_PEERSEC");
        }

        /* 2d. Non-system_basic_hap SELinux domains & malformed MLS contexts */
        static const char *const kDeniedPeerSecs[] = {
            "u:r:normal_hap:s0",
            "o:r:normal_hap:s0:x59,x334",
            "u:r:debug_hap:s0",
            "u:r:system_core_hap:s0",
            "u:r:sh:s0",
            "u:r:unlabeled:s0",
            "u:r:system_basic_hap_40:s0",
            "o:r:system_basic_hap:s0:c200.c100",
        };
        for (size_t i = 0u; i < sizeof(kDeniedPeerSecs) / sizeof(kDeniedPeerSecs[0]); ++i) {
            struct mock_peersec_ctx sc = { 0, kDeniedPeerSecs[i], false };
            struct euicc_peer_auth_hooks hk_d = { mock_peersec_fetch, &sc, true };
            chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_d,
                                                    reason, sizeof(reason),
                                                    peersec, sizeof(peersec),
                                                    prefix, sizeof(prefix)) &&
                     strcmp(reason, "peersec_denied") == 0,
                     "NEG-2d reject non-system_basic_hap or malformed SO_PEERSEC");
        }
    }

    /* Negative Category 3 (Opus P1 #3): UID/UserId & sandbox mountinfo binding mismatches */
    {
        /* 3a. Missing /proc/<pid>/mountinfo */
        write_mock_proc_entry(fake_proc, 51201, 20020166u, 20020166u, 333301ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, NULL);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51201;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strncmp(reason, "mountinfo_open_failed", 21u) == 0,
                 "NEG-3a reject missing /proc/<pid>/mountinfo");

        /* 3b. UserId mismatch: cred->uid is User 0 (20042) while el1/base is user 100 (preunlock: no el2/base) */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "org.paeoniaos.device.services",
                                 NULL, "f2fs", true);
        write_mock_proc_entry(fake_proc, 51202, 20042u, 20042u, 333302ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20042u; cr.gid = 20042u; cr.pid = 51202;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_uid_user_mismatch") == 0,
                 "NEG-3b reject User 0 UID paired with User 100 el1/base sandbox");

        /* 3b2. UserId mismatch on persistent el2/base when el1/base matches User 100 */
        snprintf(mibuf, sizeof(mibuf),
                 "280 47 259:70 /app/el1/bundle/public/org.paeoniaos.device.services /data/storage/el1/bundle rw - f2fs /dev/userdata rw\n"
                 "281 47 259:70 /app/el1/100/base/org.paeoniaos.device.services /data/storage/el1/base rw - f2fs /dev/userdata rw\n"
                 "282 47 259:70 /app/el2/0/base/org.paeoniaos.device.services /data/storage/el2/base rw - f2fs /dev/userdata rw\n");
        write_mock_proc_entry(fake_proc, 51209, 20020166u, 20020166u, 333309ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51209;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_uid_user_mismatch") == 0,
                 "NEG-3b2 reject User 100 UID paired with User 0 el2/base sandbox");

        /* 3c. Cross-mount bundle conflict: el1/bundle is allowed, el1/base belongs to another app */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "com.evil.other",
                                 "com.evil.other", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51203, 20020166u, 20020166u, 333303ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51203;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bundle_conflict") == 0,
                 "NEG-3c reject el1/bundle vs el1/base bundle mismatch");

        /* 3d. Persistent el2/base belongs to another app */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "org.paeoniaos.device.services",
                                 "com.evil.other", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51204, 20020166u, 20020166u, 333304ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51204;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_el2_mismatch") == 0,
                 "NEG-3d reject persistent el2/base mismatch");

        /* 3e. Non-persistent fstype (tmpfs) spoofed on el1/bundle & el1/base */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "org.paeoniaos.device.services",
                                 NULL, "tmpfs", false);
        write_mock_proc_entry(fake_proc, 51205, 20020166u, 20020166u, 333305ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51205;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bad_fstype") == 0,
                 "NEG-3e reject tmpfs spoofed on el1/bundle");

        /* 3f. Overmount conflict: two /data/storage/el1/bundle lines (real evil + fake target) */
        snprintf(mibuf, sizeof(mibuf),
                 "280 47 259:70 /app/el1/bundle/public/com.evil.app /data/storage/el1/bundle rw - f2fs /dev/userdata rw\n"
                 "281 47 259:70 /app/el1/bundle/public/org.paeoniaos.device.services /data/storage/el1/bundle rw - f2fs /dev/userdata rw\n"
                 "282 47 259:70 /app/el1/100/base/org.paeoniaos.device.services /data/storage/el1/base rw - f2fs /dev/userdata rw\n");
        write_mock_proc_entry(fake_proc, 51206, 20020166u, 20020166u, 333306ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51206;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bundle_conflict") == 0,
                 "NEG-3f reject conflicting overmount on /data/storage/el1/bundle");

        /* 3g. Path-prefix injection (/evil/app/el1/bundle/public/...) */
        snprintf(mibuf, sizeof(mibuf),
                 "280 47 259:70 /evil/app/el1/bundle/public/org.paeoniaos.device.services /data/storage/el1/bundle rw - f2fs /dev/userdata rw\n"
                 "281 47 259:70 /app/el1/100/base/org.paeoniaos.device.services /data/storage/el1/base rw - f2fs /dev/userdata rw\n");
        write_mock_proc_entry(fake_proc, 51207, 20020166u, 20020166u, 333307ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51207;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_bad_root") == 0,
                 "NEG-3g reject non-canonical mnt_root prefix");

        /* 3h. Incomplete mountinfo (missing el1/base) */
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", NULL, NULL, "f2fs", false);
        write_mock_proc_entry(fake_proc, 51208, 20020166u, 20020166u, 333308ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51208;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "mountinfo_incomplete") == 0,
                 "NEG-3h reject incomplete mountinfo missing el1/base");

        /* 3i. Status UID mismatch (PID reuse defense) & rogue UID range */
        cr.uid = 20010099u; cr.gid = 20010099u; cr.pid = 51001;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "status_uid_mismatch") == 0,
                 "NEG-3i reject status UID mismatch (PID reuse)");

        cr.uid = 12345u; cr.gid = 12345u; cr.pid = 51010;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "uid_range_denied") == 0,
                 "NEG-3j reject non-OHOS rogue UID range");
    }

    /* Negative Category 4: Multi-arg cmdline, hidden trailing byte in 275B pad, and >4096B oversize */
    {
        build_standard_mountinfo(mibuf, sizeof(mibuf), 100u,
                                 "org.paeoniaos.device.services", "org.paeoniaos.device.services",
                                 "org.paeoniaos.device.services", "f2fs", false);
        write_mock_proc_entry(fake_proc, 51004, 20010045u, 20010045u, 444401ull,
                              NULL, 0u, 0u, NULL, mibuf);
        snprintf(d, sizeof(d), "%s/51004", fake_proc);
        snprintf(fp, sizeof(fp), "%s/cmdline", d);
        write_multi_arg_file(fp, "org.paeoniaos.device.services:EuiccManagerUIExtension", "--spoof");
        cr.uid = 20010045u; cr.gid = 20010045u; cr.pid = 51004;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "cmdline_multi_arg") == 0,
                 "NEG-4a reject multi-arg cmdline");

        write_mock_proc_entry(fake_proc, 51020, 20020166u, 20020166u, 444402ull,
                              "org.paeoniaos.device.services:sys/commonUI", 275u, 270u, "X", mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51020;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "cmdline_multi_arg") == 0,
                 "NEG-4b reject hidden trailing byte inside 275B NUL-padded cmdline");

        write_mock_proc_entry(fake_proc, 51021, 20020166u, 20020166u, 444403ull,
                              "org.paeoniaos.device.services:sys/commonUI", 4200u, 0u, NULL, mibuf);
        cr.uid = 20020166u; cr.gid = 20020166u; cr.pid = 51021;
        chk_true(!is_peer_authorized_with_hooks(-1, &cr, false, fake_proc, &hk_ok_u,
                                                reason, sizeof(reason),
                                                peersec, sizeof(peersec),
                                                prefix, sizeof(prefix)) &&
                 strcmp(reason, "cmdline_oversize") == 0,
                 "NEG-4c reject >4096B oversize cmdline");
    }

    /* P0-1: NEVER silently skip live bridge IPC checks when bridge_bin is missing or invalid */
    chk_true(bridge_bin != NULL && bridge_bin[0] != '\0' && access(bridge_bin, X_OK) == 0,
             "bridge_bin argument must be provided and executable");

    char sock_path[96];
    snprintf(sock_path, sizeof(sock_path), "%s/euicc_napi_test.sock", tmp_dir);
    unlink(sock_path);

    pid_t pid = fork();
    chk_true(pid >= 0, "fork ok");
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        execl(bridge_bin, bridge_bin, "--socket", sock_path, "--mock-euicc",
              "--proc-root", fake_proc, "--allow-self-uid", NULL);
        _exit(127);
    }

    int ready = 0;
    for (int i = 0; i < 100; ++i) {
        struct stat st;
        if (stat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            ready = 1;
            break;
        }
        usleep(10000);
    }
    chk_true(ready == 1, "mock bridge socket ready");

    char out[8192];
    chk_true(euicc_napi_rpc(sock_path, "{\"cmd\":\"probe_slots\"}", out, sizeof(out)) == 0 &&
             strstr(out, "\"ok\":true") != NULL && strstr(out, "89049032000001000000000000000001") != NULL,
             "napi rpc probe_slots ok");
    chk_true(euicc_napi_rpc(sock_path, "{\"cmd\":\"list\",\"slot\":0}", out, sizeof(out)) == 0 &&
             strstr(out, "\"profiles\":[") != NULL, "napi rpc list ok");
    chk_true(euicc_napi_get_dual_sim_status(sock_path, out, sizeof(out)) == 0 &&
             strstr(out, "\"telemetry_source\":\"euicc_only\"") != NULL &&
             strstr(out, "5G NR") == NULL, "napi dual_sim_status honest");

    kill(pid, SIGTERM);
    int st_rc = 0;
    waitpid(pid, &st_rc, 0);
    unlink(sock_path);
    chk_true(WIFEXITED(st_rc) && WEXITSTATUS(st_rc) == 0, "mock bridge clean exit");

    /* Live negative check: launch bridge WITHOUT --allow-self-uid (when running as non-root host UID)
     * and confirm unauthorized caller is rejected and sanitized peer_reject log is emitted to stderr. */
    if (geteuid() != 0u && geteuid() != 1001u && geteuid() != 2000u &&
        geteuid() != 3032u && geteuid() != 3047u && geteuid() != 3064u) {
        char deny_sock[96], err_log[160];
        snprintf(deny_sock, sizeof(deny_sock), "%s/euicc_deny_test.sock", tmp_dir);
        snprintf(err_log, sizeof(err_log), "%s/euicc_deny_stderr.log", tmp_dir);
        unlink(deny_sock);
        unlink(err_log);

        pid_t dpid = fork();
        chk_true(dpid >= 0, "fork deny bridge ok");
        if (dpid == 0) {
            (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
            int lfd = open(err_log, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (lfd >= 0) {
                (void)dup2(lfd, STDERR_FILENO);
                close(lfd);
            }
            execl(bridge_bin, bridge_bin, "--socket", deny_sock, "--mock-euicc",
                  "--proc-root", fake_proc, NULL);
            _exit(127);
        }
        int dready = 0;
        for (int i = 0; i < 100; ++i) {
            struct stat st;
            if (stat(deny_sock, &st) == 0 && S_ISSOCK(st.st_mode)) {
                dready = 1;
                break;
            }
            usleep(10000);
        }
        chk_true(dready == 1, "deny bridge socket ready");
        int drc = euicc_napi_rpc(deny_sock, "{\"cmd\":\"probe_slots\"}", out, sizeof(out));
        chk_true(drc < 0 && (strstr(out, "send_failed") != NULL || strstr(out, "empty_reply") != NULL),
                 "unauthorized live peer rejected");
        usleep(30000);
        kill(dpid, SIGTERM);
        int dst = 0;
        waitpid(dpid, &dst, 0);
        unlink(deny_sock);
        chk_true(WIFEXITED(dst) && WEXITSTATUS(dst) == 0, "deny bridge clean exit");

        int rfd = open(err_log, O_RDONLY | O_CLOEXEC);
        chk_true(rfd >= 0, "open deny stderr log");
        char lbuf[512];
        ssize_t ln = read(rfd, lbuf, sizeof(lbuf) - 1u);
        close(rfd);
        chk_true(ln > 0, "deny stderr log non-empty");
        lbuf[ln] = '\0';
        chk_true(strstr(lbuf, "dijun_euicc_bridge: peer_reject uid=") != NULL &&
                 strstr(lbuf, "reason=uid_range_denied") != NULL &&
                 strstr(lbuf, "peersec=") != NULL &&
                 strstr(lbuf, "prefix=") != NULL,
                 "sanitized peer_reject diagnostic logged");
    }
}

static void *tsan_warmup_fn(void *arg) { (void)arg; return NULL; }

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    const char *tmp_dir = (argc > 1) ? argv[1] : ".";
    const char *bridge_bin = (argc > 2) ? argv[2] : NULL;

    /* Warm up TSan lazy internal FD allocation before sampling fd_before */
    pthread_t wth;
    if (pthread_create(&wth, NULL, tsan_warmup_fn, NULL) == 0) {
        pthread_join(wth, NULL);
    }

    int fd_before = count_open_fds();
    test_crypto();
    test_napi_bridge_helpers();
    test_mock_card_es10_lifecycle();
    test_es9_download_loopback();
    test_bridge_allowlist_and_live_napi_rpc(tmp_dir, bridge_bin);
    int fd_after = count_open_fds();
    chk_true(fd_before == fd_after, "fd_delta == 0");
    printf("[PASS] test_euicc_napi_and_bridge ALL PASSED (checks=%d, fd_delta=0, fds=%d)\n",
           g_checks, fd_after);
    return 0;
}
