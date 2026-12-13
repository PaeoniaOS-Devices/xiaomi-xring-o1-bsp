/* SPDX-License-Identifier: Apache-2.0
 * euicc_es9plus.h - GSMA SGP.22 v2.x ES9+ HTTPS JSON/TLS Client & RSP Download Orchestrator
 *
 * Implements:
 *   - LPA:1$<smdp>$<matchingId>[$<oid>][$<confirmCodeReq>] parser
 *   - Confirmation Code double-SHA256 (hashCc)
 *   - ES9+ REST over HTTPS (runtime dlopen libssl/libcrypto TLS 1.2/1.3) + HTTP/1.1 loopback
 *   - InitiateAuthentication / AuthenticateClient / GetBoundProfilePackage / HandleNotification / CancelSession
 *   - 4-stage RSP download progress orchestration
 */
#ifndef DIJUN_EUICC_ES9PLUS_H
#define DIJUN_EUICC_ES9PLUS_H

#include "euicc_lpa_core.h"

#ifdef __cplusplus
extern "C" {
#endif

struct euicc_activation_code {
    char     smdp_address[256]; /* host[:port] */
    char     matching_id[128];
    char     smdp_oid[64];
    bool     confirm_code_required;
    uint16_t port;              /* default 443 for https, overridden if host:port */
    char     host[256];
};

struct euicc_es9_config {
    bool        use_tls;           /* true = HTTPS (default), false = plain HTTP (loopback test) */
    bool        verify_peer;       /* true in production; false allowed for loopback self-signed test */
    const char *ca_file;           /* optional custom CA PEM file for TLS verification */
    int         timeout_ms;        /* default 10000 */
    const char *override_host;     /* optional loopback host override (e.g. "127.0.0.1") */
    uint16_t    override_port;     /* optional loopback port override */
};

typedef void (*euicc_progress_cb)(void *user_data, int step, int pct, const char *stage_msg);

struct euicc_download_result {
    int      rc;
    int      final_step;
    char     transaction_id[64];
    char     installed_iccid[24];
    char     spn[64];
    char     profile_name[64];
    bool     auto_enabled;
    bool     notification_sent;
    char     error_detail[160];
};

/* Parse LPA:1$<smdp>$<matchingId>[$<oid>][$<confirmCodeReq>] */
int euicc_parse_activation_code(const char *ac_str, struct euicc_activation_code *out);

/* Low-level ES9+ HTTP/HTTPS JSON POST */
int euicc_es9_post_json(const struct euicc_es9_config *cfg,
                        const char *host, uint16_t port,
                        const char *path,
                        const char *req_json,
                        int *out_http_status,
                        char *resp_json, size_t resp_cap);

/* ES9+ HandleNotification */
int euicc_es9_handle_notification(const struct euicc_es9_config *cfg,
                                  const char *smdp_address,
                                  const uint8_t *pending_notif_der, size_t der_len);

/* Full GSMA SGP.22 RSP Download Orchestrator (ES10b <-> ES9+ 4 stages) */
int euicc_lpa_download_profile(struct euicc_apdu_transport *tr,
                               uint16_t slot_id,
                               const char *activation_code_str,
                               const char *confirmation_code, /* NULL or "" if none */
                               const struct euicc_es9_config *es9_cfg,
                               bool auto_enable,
                               euicc_progress_cb progress_cb,
                               void *progress_ud,
                               struct euicc_download_result *out_res);

/* Sync & remove all pending ES10b notifications on a slot */
int euicc_lpa_process_notifications(struct euicc_apdu_transport *tr,
                                    uint16_t slot_id,
                                    const struct euicc_es9_config *es9_cfg,
                                    int *out_processed);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EUICC_ES9PLUS_H */
