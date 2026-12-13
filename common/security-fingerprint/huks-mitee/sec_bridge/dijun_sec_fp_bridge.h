/* SPDX-License-Identifier: Apache-2.0
 * dijun_sec_fp_bridge.h — Sidecar W1+W5 SOCK_SEQPACKET + SO_PEERCRED Bridge Server API
 */
#ifndef DIJUN_SEC_FP_BRIDGE_H
#define DIJUN_SEC_FP_BRIDGE_H

#include <stdint.h>
#include <stdbool.h>
#include "dijun_sec_fp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

struct dijun_sec_bridge_cfg {
    const char *sock_dir;
    const char *state_dir;
    bool        disable_fp;
#ifdef DIJUN_HOST_TEST_BUILD
    bool        has_test_allow_uid;
    uint32_t    test_allow_uid;
#endif
};

struct dijun_sec_bridge_stats {
    uint64_t accepted_clients;
    uint64_t rejected_uids;
    uint64_t total_requests;
    uint64_t reaped_sessions;
};

struct dijun_sec_bridge;

int  dijun_sec_bridge_create(const struct dijun_sec_bridge_cfg *cfg, struct dijun_sec_bridge **out);
int  dijun_sec_bridge_run(struct dijun_sec_bridge *br);
void dijun_sec_bridge_request_stop(struct dijun_sec_bridge *br);
void dijun_sec_bridge_get_stats(struct dijun_sec_bridge *br, struct dijun_sec_bridge_stats *out);
void dijun_sec_bridge_destroy(struct dijun_sec_bridge *br);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SEC_FP_BRIDGE_H */
