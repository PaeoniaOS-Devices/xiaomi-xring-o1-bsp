/* SPDX-License-Identifier: Apache-2.0
 * test_r8r5_nlp_rat_epo.c - Regression suite for R8-r5 GNSS/NLP fixes:
 *   1. cell_info.txt RAT parsing (7-col RIL format + legacy 6-col PCI/RSSI compat)
 *   2. BeaconDB cellTowers radioType mapping (dijun_ril_cell_info_msg + HRilRadioTech)
 *   3. Pure cell-only 15 km accuracy threshold (vs 5 km Wi-Fi and explicit fallback:"ipf")
 *   4. Independent EPO diagnostics (epo_last_curl_rc, epo_last_http_code, epo_fail_stage)
 *      across net/align/write/privacy_block/canceled/none without clobbering NLP fields
 *   5. Optional host dijun_gnss_bridge startup status mirror check
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_nlp_resolver.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define NCHECK(cond, msg)                                                            \
    do {                                                                             \
        if (cond) {                                                                  \
            atomic_fetch_add(&g_pass, 1);                                            \
        } else {                                                                     \
            atomic_fetch_add(&g_fail, 1);                                            \
            fprintf(stderr, "[R8R5_NLP_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        }                                                                            \
    } while (0)

static void remove_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[512];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        remove_tree(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static int write_txt(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    close(fd);
    return (w == (ssize_t)n) ? 0 : -1;
}

typedef struct {
    int hrc;
    int http_code;
    const uint8_t *body;
    size_t body_len;
    const char *json_body;
    const char *only_host;
    atomic_int calls;
    atomic_int fail_non_beacondb;
} MockHttp;

static int mock_http_fn(const char *url, const char *method, const char *ct,
                        const void *req_body, size_t req_len, uint32_t timeout_ms,
                        uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                        int *out_status, void *user)
{
    (void)method; (void)ct; (void)req_body; (void)req_len; (void)timeout_ms;
    MockHttp *m = (MockHttp *)user;
    atomic_fetch_add(&m->calls, 1);
    if (m->only_host && (!url || strstr(url, m->only_host) == NULL)) {
        *out_status = 503;
        *out_len = 0u;
        return 0;
    }
    if (atomic_load(&m->fail_non_beacondb) && url && strstr(url, "beacondb.invalid") == NULL) {
        *out_status = 503;
        *out_len = 0u;
        return 0;
    }
    *out_status = m->http_code;
    if (m->body && m->body_len > 0u) {
        size_t cp = (m->body_len < resp_cap) ? m->body_len : resp_cap;
        memcpy(resp_buf, m->body, cp);
        *out_len = cp;
    } else if (m->json_body) {
        size_t jl = strlen(m->json_body);
        size_t cp = (jl < resp_cap) ? jl : resp_cap;
        memcpy(resp_buf, m->json_body, cp);
        *out_len = cp;
    } else {
        *out_len = 0u;
    }
    return m->hrc;
}

static void test_rat_parsing_and_beacondb_json(void)
{
    const char *line_nr6 = "460,0,12345,67890123,-95,6,1797453000000000000\n";
    DijunNlpCellInfo cells[4];
    memset(cells, 0xA5, sizeof(cells));
    uint32_t n = dijun_nlp_parse_cells_text(line_nr6, strlen(line_nr6), 0, cells, 4u);
    NCHECK(n == 1u, "parse 7-col NR6 returns 1");
    NCHECK(cells[0].mcc == 460 && cells[0].mnc == 0 && cells[0].lac == 12345 &&
           cells[0].cid == 67890123LL && cells[0].signal_dbm == -95 && cells[0].rat == 6u,
           "parse 7-col NR6 fields & rat=6");

    char body[1024];
    int bl = dijun_nlp_build_beacondb_body(NULL, 0u, cells, 1u, body, sizeof(body));
    NCHECK(bl > 0, "build beacondb body NR6");
    NCHECK(strstr(body, "\"considerIp\":false") != NULL, "beacondb considerIp=false");
    NCHECK(strstr(body, "\"radioType\":\"nr\"") != NULL, "beacondb NR6 radioType=nr");
    NCHECK(strstr(body, "\"cellId\":67890123") != NULL, "beacondb NR6 cellId");

    /* Strict canonical dijun_ril_cell_info_msg.rat_type only (HRilRadioTech 9/10/12 omitted) */
    struct { int rat; const char *expect; } cases[] = {
        { 1, "\"radioType\":\"gsm\"" },
        { 3, "\"radioType\":\"wcdma\"" },
        { 4, "\"radioType\":\"wcdma\"" },
        { 5, "\"radioType\":\"lte\"" },
        { 6, "\"radioType\":\"nr\"" },
        { 0, NULL },
        { 2, NULL },
        { 9, NULL },
        { 10, NULL },
        { 12, NULL },
        { 15, NULL },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char txt[128];
        snprintf(txt, sizeof(txt), "460,1,200,%zu,-90,%d,1797453000000000000\n", 1000 + i, cases[i].rat);
        memset(cells, 0, sizeof(cells));
        n = dijun_nlp_parse_cells_text(txt, strlen(txt), 0, cells, 4u);
        NCHECK(n == 1u && cells[0].rat == (uint8_t)cases[i].rat, "rat enum parsed");
        bl = dijun_nlp_build_beacondb_body(NULL, 0u, cells, 1u, body, sizeof(body));
        NCHECK(bl > 0, "beacondb body built");
        if (cases[i].expect) {
            NCHECK(strstr(body, cases[i].expect) != NULL, "beacondb expected radioType present");
        } else {
            NCHECK(strstr(body, "\"radioType\"") == NULL, "beacondb unknown rat omits radioType");
        }
    }

    /* Out-of-range rat (>63 or negative non-RSSI) -> rat=0 */
    const char *bad_rat = "460,0,1,100,-95,64\n460,0,1,101,-95,-1\n";
    memset(cells, 0, sizeof(cells));
    n = dijun_nlp_parse_cells_text(bad_rat, strlen(bad_rat), 0, cells, 4u);
    NCHECK(n == 2u && cells[0].rat == 0u && cells[1].rat == 0u, "out-of-range rat defaults to 0");

    /* Legacy 6-col format: mcc,mnc,lac,cid,pci,rssi */
    const char *legacy = "460,0,12345,67890124,312,-92\n";
    memset(cells, 0, sizeof(cells));
    n = dijun_nlp_parse_cells_text(legacy, strlen(legacy), 0, cells, 4u);
    NCHECK(n == 1u && cells[0].signal_dbm == -92 && cells[0].rat == 0u, "legacy 6-col PCI+RSSI preserved");
    bl = dijun_nlp_build_beacondb_body(NULL, 0u, cells, 1u, body, sizeof(body));
    NCHECK(bl > 0 && strstr(body, "\"radioType\"") == NULL, "legacy 6-col omits radioType");
}

static DijunNlpResolver *make_resolver(const char *td, const char *tag, MockHttp *mh)
{
    char cfg_p[220], cell_p[220], wifi_p[220], cache_p[220], priv_p[220], epo_p[220];
    snprintf(cfg_p, sizeof(cfg_p), "%s/%s_cfg.json", td, tag);
    snprintf(cell_p, sizeof(cell_p), "%s/%s_cells.txt", td, tag);
    snprintf(wifi_p, sizeof(wifi_p), "%s/%s_wifi.txt", td, tag);
    snprintf(cache_p, sizeof(cache_p), "%s/%s_cache.json", td, tag);
    snprintf(priv_p, sizeof(priv_p), "%s/%s_priv.conf", td, tag);
    snprintf(epo_p, sizeof(epo_p), "%s/%s_EPO.DAT", td, tag);

    char cfg[2048];
    snprintf(cfg, sizeof(cfg),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":true,\"qepo_enabled\":true,\"active_scan_enabled\":false,"
             "\"min_query_interval_ms\":1000,"
             "\"geolocate_provider\":\"beacondb\",\"geolocate_scheme\":\"https\","
             "\"geolocate_host\":\"beacondb.invalid\",\"geolocate_port\":443,"
             "\"geolocate_path\":\"/v1/geolocate\","
             "\"fallback_scheme\":\"https\",\"fallback_host\":\"fallback.invalid\",\"fallback_port\":443,"
             "\"fallback_path\":\"/ip\","
             "\"qepo_primary_url\":\"https://epo.invalid/EPO.DAT\","
             "\"qepo_fallback_url\":\"https://epo.invalid/EPO.DAT\","
             "\"cell_info_path\":\"%s\",\"wifi_scan_path\":\"%s\","
             "\"cache_path\":\"%s\",\"privacy_conf_path\":\"%s\","
             "\"epo_output_path\":\"%s\",\"epo_mirror_path\":\"\"}\n",
             cell_p, wifi_p, cache_p, priv_p, epo_p);
    NCHECK(write_txt(cfg_p, cfg) == 0, "write nlp cfg");
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    NCHECK(res != NULL && dijun_nlp_init(res, cfg_p) == 0, "dijun_nlp_init");
    if (res) {
        res->http_transport_hook = mock_http_fn;
        res->http_transport_user = mh;
        NCHECK(strcmp(res->epo_fail_stage, "none") == 0, "init epo_fail_stage == none");
    }
    return res;
}

static void test_single_cell_threshold(const char *td)
{
    MockHttp mh;
    memset(&mh, 0, sizeof(mh));
    mh.hrc = 0;
    mh.http_code = 200;
    atomic_store(&mh.fail_non_beacondb, 1);

    char cell_p[220], wifi_p[220];
    DijunNlpFix fix;

    /* 1. Pure single cell, acc=8000, no fallback -> DIJUN_NLP_SRC_API */
    DijunNlpResolver *r1 = make_resolver(td, "sc1", &mh);
    snprintf(cell_p, sizeof(cell_p), "%s/sc1_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,12,1797453000000000000\n") == 0, "write sc1 cell");
    mh.json_body = "{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":8000}";
    NCHECK(dijun_nlp_resolve(r1, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_API && fix.accuracy_m == 8000.0f,
           "cell-only acc=8000 accepted as API");
    free(r1);

    /* 2. Pure single cell, acc=15000 boundary -> DIJUN_NLP_SRC_API */
    DijunNlpResolver *r2 = make_resolver(td, "sc2", &mh);
    snprintf(cell_p, sizeof(cell_p), "%s/sc2_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,6,1797453000000000000\n") == 0, "write sc2 cell");
    mh.json_body = "{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":15000}";
    NCHECK(dijun_nlp_resolve(r2, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_API,
           "cell-only acc=15000 boundary accepted as API");
    free(r2);

    /* 3. Pure single cell, acc=8000 WITH fallback:"ipf" -> DIJUN_NLP_SRC_IP */
    DijunNlpResolver *r3 = make_resolver(td, "sc3", &mh);
    snprintf(cell_p, sizeof(cell_p), "%s/sc3_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,12,1797453000000000000\n") == 0, "write sc3 cell");
    mh.json_body = "{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":8000,\"fallback\":\"ipf\"}";
    NCHECK(dijun_nlp_resolve(r3, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_IP,
           "cell-only acc=8000 with fallback=ipf stays IP");
    free(r3);

    /* 4. Pure single cell, acc=20000 -> DIJUN_NLP_SRC_IP */
    DijunNlpResolver *r4 = make_resolver(td, "sc4", &mh);
    snprintf(cell_p, sizeof(cell_p), "%s/sc4_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,12,1797453000000000000\n") == 0, "write sc4 cell");
    mh.json_body = "{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":20000}";
    NCHECK(dijun_nlp_resolve(r4, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_IP,
           "cell-only acc=20000 rejected to IP");
    free(r4);

    /* 5. Wi-Fi + cell, acc=8000 -> stays 5 km cap -> DIJUN_NLP_SRC_IP */
    DijunNlpResolver *r5 = make_resolver(td, "sc5", &mh);
    snprintf(cell_p, sizeof(cell_p), "%s/sc5_cells.txt", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/sc5_wifi.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,6,1797453000000000000\n") == 0, "write sc5 cell");
    NCHECK(write_txt(wifi_p, "00:11:22:33:44:55,-60,5180\n") == 0, "write sc5 wifi");
    mh.json_body = "{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":8000}";
    NCHECK(dijun_nlp_resolve(r5, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_IP,
           "wifi+cell acc=8000 keeps 5km cap -> IP");
    free(r5);

    /* 6. R8-r6 P2: L2-B Amap & Tencent sync 15 km cell-only cap (vs 5 km with Wi-Fi) */
    atomic_store(&mh.fail_non_beacondb, 0);
    mh.only_host = "apilocate.amap.com";
    mh.json_body = "{\"status\":\"1\",\"result\":{\"location\":\"108.5678,35.1234\",\"radius\":\"12000\"}}";
    DijunNlpResolver *r6 = make_resolver(td, "sc6", &mh);
    snprintf(r6->cfg.amap_network_api_key, sizeof(r6->cfg.amap_network_api_key), "PLACEHOLDER_AMAP_KEY");
    snprintf(cell_p, sizeof(cell_p), "%s/sc6_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,6,1797453000000000000\n") == 0, "write sc6 cell");
    NCHECK(dijun_nlp_resolve(r6, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_API && fix.accuracy_m == 12000.0f &&
           strcmp(r6->last_err_stage, "l2b_amap_ok") == 0,
           "l2b amap cell-only acc=12000 accepted");
    free(r6);

    DijunNlpResolver *r7 = make_resolver(td, "sc7", &mh);
    snprintf(r7->cfg.amap_network_api_key, sizeof(r7->cfg.amap_network_api_key), "PLACEHOLDER_AMAP_KEY");
    snprintf(cell_p, sizeof(cell_p), "%s/sc7_cells.txt", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/sc7_wifi.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,6,1797453000000000000\n") == 0, "write sc7 cell");
    NCHECK(write_txt(wifi_p, "00:11:22:33:44:55,-60,5180\n") == 0, "write sc7 wifi");
    NCHECK(dijun_nlp_resolve(r7, 10000ULL, 1797453000000LL, &fix) != 0 ||
           fix.source != DIJUN_NLP_SRC_API,
           "l2b amap wifi+cell acc=12000 rejected by 5km cap");
    free(r7);

    mh.only_host = "apis.map.qq.com";
    mh.json_body = "{\"status\":0,\"result\":{\"location\":{\"lat\":35.1234,\"lng\":108.5678},\"accuracy\":14000}}";
    DijunNlpResolver *r8 = make_resolver(td, "sc8", &mh);
    snprintf(r8->cfg.tencent_network_api_key, sizeof(r8->cfg.tencent_network_api_key), "PLACEHOLDER_TX_KEY");
    snprintf(cell_p, sizeof(cell_p), "%s/sc8_cells.txt", td);
    NCHECK(write_txt(cell_p, "460,0,12345,67890123,-95,6,1797453000000000000\n") == 0, "write sc8 cell");
    NCHECK(dijun_nlp_resolve(r8, 10000ULL, 1797453000000LL, &fix) == 0 &&
           fix.source == DIJUN_NLP_SRC_API && fix.accuracy_m == 14000.0f &&
           strcmp(r8->last_err_stage, "l2b_tencent_ok") == 0,
           "l2b tencent cell-only acc=14000 accepted");
    free(r8);
    mh.only_host = NULL;
}

static int always_cancel(void *user) { (void)user; return 1; }

static void test_epo_diag_split(const char *td)
{
    MockHttp mh;
    memset(&mh, 0, sizeof(mh));
    DijunNlpResolver *res = make_resolver(td, "epo", &mh);

    /* Pre-seed NLP transport diagnostics that EPO MUST NOT clobber */
    res->last_curl_rc = 28;
    res->last_http_code = 502;
    snprintf(res->last_curl_lib, sizeof(res->last_curl_lib), "nlp_sentinel_lib");

    uint64_t t = 100000ULL;
    int64_t utc = 1797453000000LL;

    /* 1. HTTP 404 -> net */
    mh.hrc = 0; mh.http_code = 404; mh.body = NULL; mh.body_len = 0u;
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -EIO, "epo 404 rc=-EIO");
    NCHECK(res->epo_last_curl_rc == 0 && res->epo_last_http_code == 404 &&
           strcmp(res->epo_fail_stage, "net") == 0,
           "epo 404 -> curl=0 http=404 stage=net");
    NCHECK(res->last_curl_rc == 28 && res->last_http_code == 502 &&
           strcmp(res->last_curl_lib, "nlp_sentinel_lib") == 0,
           "epo 404 preserves NLP diag");

    /* Rate-limited retry preserves prior EPO diagnostics */
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t + 1000ULL, utc + 1000LL) == -EAGAIN, "epo rate-limited");
    NCHECK(res->epo_last_http_code == 404 && strcmp(res->epo_fail_stage, "net") == 0,
           "epo rate-limit preserves prior diag");

    /* 2. Curl DNS error -> net */
    t += 70000ULL; utc += 70000LL;
    mh.hrc = 6; mh.http_code = 0;
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -EIO, "epo curl6 rc=-EIO");
    NCHECK(res->epo_last_curl_rc == 6 && res->epo_last_http_code == 0 &&
           strcmp(res->epo_fail_stage, "net") == 0,
           "epo curl6 -> curl=6 http=0 stage=net");
    NCHECK(res->last_curl_rc == 28 && res->last_http_code == 502, "epo curl6 preserves NLP diag");

    /* 3. Non-72B aligned -> align */
    t += 70000ULL; utc += 70000LL;
    uint8_t bad_buf[100];
    memset(bad_buf, 0x5A, sizeof(bad_buf));
    mh.hrc = 0; mh.http_code = 200; mh.body = bad_buf; mh.body_len = sizeof(bad_buf);
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -EIO, "epo align rc=-EIO");
    NCHECK(res->epo_last_curl_rc == 0 && res->epo_last_http_code == 200 &&
           strcmp(res->epo_fail_stage, "align") == 0,
           "epo align -> curl=0 http=200 stage=align");
    NCHECK(res->last_curl_rc == 28 && res->last_http_code == 502, "epo align preserves NLP diag");

    /* 4. Write failure (target path is a directory) -> write */
    t += 70000ULL; utc += 70000LL;
    uint8_t good_buf[144];
    memset(good_buf, 0xA5, sizeof(good_buf));
    mh.hrc = 0; mh.http_code = 200; mh.body = good_buf; mh.body_len = sizeof(good_buf);
    char orig_epo[DIJUN_NLP_PATH_MAX];
    snprintf(orig_epo, sizeof(orig_epo), "%s", res->cfg.epo_output_path);
    char dir_epo[220];
    snprintf(dir_epo, sizeof(dir_epo), "%s/epo_isdir", td);
    NCHECK(mkdir(dir_epo, 0755) == 0, "mkdir epo_isdir");
    snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s", dir_epo);
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -EIO, "epo write rc=-EIO");
    NCHECK(res->epo_last_curl_rc == 0 && res->epo_last_http_code == 200 &&
           strcmp(res->epo_fail_stage, "write") == 0,
           "epo write -> curl=0 http=200 stage=write");
    NCHECK(res->last_curl_rc == 28 && res->last_http_code == 502, "epo write preserves NLP diag");

    /* 5. Canceled -> canceled */
    t += 70000ULL; utc += 70000LL;
    res->cancel_fn = always_cancel;
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -ECANCELED &&
           strcmp(res->epo_fail_stage, "canceled") == 0,
           "epo canceled stage");
    res->cancel_fn = NULL;

    /* 6. Privacy block -> privacy_block */
    dijun_nlp_set_offline_privacy(res, 1);
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == -EPERM &&
           strcmp(res->epo_fail_stage, "privacy_block") == 0 &&
           res->epo_last_curl_rc == -EPERM,
           "epo privacy_block stage");
    dijun_nlp_set_offline_privacy(res, 0);

    /* 7. Success -> none */
    t += 70000ULL; utc += 70000LL;
    snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s", orig_epo);
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t, utc) == 0, "epo ok rc=0");
    NCHECK(res->epo_last_curl_rc == 0 && res->epo_last_http_code == 200 &&
           strcmp(res->epo_fail_stage, "none") == 0 && res->last_epo_bytes == 144u,
           "epo ok -> curl=0 http=200 stage=none bytes=144");
    NCHECK(res->last_curl_rc == 28 && res->last_http_code == 502 &&
           strcmp(res->last_curl_lib, "nlp_sentinel_lib") == 0,
           "epo ok preserves NLP diag");

    /* 8. Fresh cache hit (in-session) resets stage AND stale curl/http diagnostics */
    res->epo_last_curl_rc = 28;
    res->epo_last_http_code = 503;
    snprintf(res->epo_fail_stage, sizeof(res->epo_fail_stage), "net");
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t + 1000ULL, utc + 1000LL) == 0 &&
           res->epo_last_curl_rc == 0 && res->epo_last_http_code == 0 &&
           strcmp(res->epo_fail_stage, "none") == 0,
           "epo in-session fresh cache clears stale curl/http and resets stage");

    /* 9. Fresh cache hit (on-disk mtime, last_qepo_ok_utc_ms=0) also clears stale curl/http */
    struct stat est;
    NCHECK(stat(orig_epo, &est) == 0, "stat orig_epo");
    int64_t disk_utc = (int64_t)est.st_mtime * 1000LL + 1000LL;
    res->last_qepo_ok_utc_ms = 0ULL;
    res->epo_last_curl_rc = 6;
    res->epo_last_http_code = 404;
    snprintf(res->epo_fail_stage, sizeof(res->epo_fail_stage), "net");
    NCHECK(dijun_nlp_maybe_refresh_epo(res, t + 2000ULL, disk_utc) == 0 &&
           res->epo_last_curl_rc == 0 && res->epo_last_http_code == 0 &&
           strcmp(res->epo_fail_stage, "none") == 0,
           "epo on-disk fresh cache clears stale curl/http and resets stage");

    free(res);
}

int main(void)
{
    setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
    signal(SIGPIPE, SIG_IGN);

    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    if (!base || !base[0]) base = ".";
    char tmpl[200];
    snprintf(tmpl, sizeof(tmpl), "%s/nlp_r8r5_XXXXXX", base);
    char *td = mkdtemp(tmpl);
    NCHECK(td != NULL, "mkdtemp");
    if (!td) return 1;

    test_rat_parsing_and_beacondb_json();
    test_single_cell_threshold(td);
    test_epo_diag_split(td);

    remove_tree(td);
    printf("R8R5_NLP_RAT_EPO_SUMMARY pass=%d fail=%d\n",
           atomic_load(&g_pass), atomic_load(&g_fail));
    return (atomic_load(&g_fail) == 0) ? 0 : 1;
}
