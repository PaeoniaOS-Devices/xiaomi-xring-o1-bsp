/* SPDX-License-Identifier: Apache-2.0
 * euicc_napi_bridge.h - Safe OHOS N-API Backend for libeuiccnapi.so (com.dijun.euicclpa)
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO fork/exec/system.
 */
#ifndef DIJUN_EUICC_NAPI_BRIDGE_H
#define DIJUN_EUICC_NAPI_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_EUICC_NAPI_DEFAULT_SOCK "/dev/unix/socket/dijun/euicc.v1"

/* Execute bounded JSON-RPC against dijun_euicc_bridge */
int euicc_napi_rpc(const char *sock_path, const char *req_json, char *out_json, size_t out_cap);

/* Parse LPA:1$<smdp>$<matchingId>[$<oid>][$<confirmCodeReq>] -> JSON */
int euicc_napi_parse_ac_json(const char *ac_str, char *out_json, size_t out_cap);

/* Compute GSMA SGP.22 confirmation code double SHA-256 -> hex string */
int euicc_napi_hash_cc_hex(const char *cc_str, const char *tx_id, char *out_hex, size_t out_cap);

/* Query dual-SIM 5G NR / VoLTE status from dijun_euicc_bridge */
int euicc_napi_get_dual_sim_status(const char *sock_path, char *out_json, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EUICC_NAPI_BRIDGE_H */
