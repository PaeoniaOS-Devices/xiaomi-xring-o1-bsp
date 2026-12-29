/* SPDX-License-Identifier: Apache-2.0
 * dijun_ble_wake.h - User-configurable BLE Car-Key Wake Whitelist Library & Daemon
 * for PaeoniaFusion (pfusiond) and Re-Kernel coordination on dijun (XRING O1).
 *
 * Architectural & Security Invariants:
 *   1. Strict MOD11-W6 single-consumer law: NEVER opens /dev/dijun_rekernel_hmos;
 *      coordinates solely via monotonic atomic lease file
 *      (/data/virt_service/anco_thaw_until_ms.state), optional UDS wake control
 *      socket (anco_freezer / pfusiond), and in-process wake callback.
 *   2. User-editable JSON or KV whitelist replacing hardcoded 33-app vendor lists.
 *   3. Full Bluetooth Base UUID canonicalization (16-bit 0xFCD0/0xFCD1/0xFFF5 and
 *      128-bit CCC 5810bbc0-b499-11e9-a2a3-2a2ae2dbcce4).
 *   4. Per-rule cooldown + exponential backoff + global sliding-window rate limit
 *      to prevent BLE advertisement flood / wakeup storm battery drain.
 *   5. Strict config injection & symlink guards (O_NOFOLLOW, size cap, charset check).
 *   6. Pure C11, DT_NEEDED=['libc.so'], zero TLS (TPREL/TLSDESC=0), zero
 *      chmod/fchmod/system/popen/abort/bcmp.
 */
#ifndef DIJUN_BLE_WAKE_H
#define DIJUN_BLE_WAKE_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BLE_WAKE_VERSION          "1.0.0-wavea-w4"

/* Verified car-key UUIDs (OS4 digitalkey.apk & HarmonyOS WalletService.hap audits) */
#define BLE_WAKE_UUID_ICCOA2_ADV_16     0xFCD0u
#define BLE_WAKE_UUID_ICCOA2_GATT_16    0xFCD1u
#define BLE_WAKE_UUID_CCC3_GATT_16      0xFFF5u
#define BLE_WAKE_UUID_CCC3_ADV_STR      "5810bbc0-b499-11e9-a2a3-2a2ae2dbcce4"

/* Canonical host integration paths (matching anco_freezer.h) */
#define BLE_WAKE_DEFAULT_CONFIG_PATH    "/vendor/etc/uwb/ble_wake_whitelist.json"
#define BLE_WAKE_DEFAULT_USER_CFG_PATH  "/data/vendor/dijun/uwb_ble_wake_whitelist.json"
#define BLE_WAKE_DEFAULT_LEASE_FILE     "/data/virt_service/anco_thaw_until_ms.state"
#define BLE_WAKE_DEFAULT_BOOT_ID_FILE   "/proc/sys/kernel/random/boot_id"
#define BLE_WAKE_DEFAULT_WAKE_SOCK      "/data/vendor/dijun/anco_freezer.sock"
#define BLE_WAKE_DEFAULT_EVENT_SOCK     "/dev/unix/socket/dijun/ble_wake.v1"

/* Hard security & anti-storm bounds */
#define BLE_WAKE_BOOT_ID_MAX            64u
#define BLE_WAKE_DAEMON_MAX_LINE        384u
#define BLE_WAKE_DAEMON_POLL_TIMEOUT_MS 200
#define BLE_WAKE_MAX_RULES              64u
#define BLE_WAKE_MAX_CONFIG_BYTES       65536u
#define BLE_WAKE_MAX_PKG_LEN            127u
#define BLE_WAKE_MAX_LABEL_LEN          47u
#define BLE_WAKE_DEFAULT_LEASE_MS       5000u
#define BLE_WAKE_MIN_LEASE_MS           200u
#define BLE_WAKE_MAX_LEASE_MS           60000u
#define BLE_WAKE_DEFAULT_COOLDOWN_MS    2000u
#define BLE_WAKE_MAX_COOLDOWN_MS        300000u
#define BLE_WAKE_DEFAULT_BACKOFF_BASE   2000u
#define BLE_WAKE_DEFAULT_MAX_BACKOFF_MS 60000u
#define BLE_WAKE_DEFAULT_BURST_ALLOW    3u
#define BLE_WAKE_DEFAULT_GLOBAL_PER_MIN 20u
#define BLE_WAKE_MAX_GLOBAL_PER_MIN     120u
#define BLE_WAKE_MAX_EVENTS_RING        128u

/* Error codes (negative POSIX errno values) */
#define BLE_WAKE_OK                     0
#define BLE_WAKE_ERR_NOENT              (-2)
#define BLE_WAKE_ERR_IO                 (-5)
#define BLE_WAKE_ERR_AGAIN              (-11)
#define BLE_WAKE_ERR_NOMEM              (-12)
#define BLE_WAKE_ERR_ACCES              (-13)
#define BLE_WAKE_ERR_EINVAL             (-22)
#define BLE_WAKE_ERR_ENOSPC             (-28)
#define BLE_WAKE_ERR_NAMETOOLONG        (-36)
#define BLE_WAKE_ERR_LOOP               (-40)
#define BLE_WAKE_ERR_BADMSG             (-74)
#define BLE_WAKE_ERR_EOVERFLOW          (-75)
#define BLE_WAKE_ERR_ETIMEDOUT          (-110)

typedef enum {
    BLE_WAKE_DECISION_NONE          = 0,
    BLE_WAKE_DECISION_WAKE          = 1,
    BLE_WAKE_DECISION_NO_MATCH      = 2,
    BLE_WAKE_DECISION_COOLDOWN      = 3,
    BLE_WAKE_DECISION_BACKOFF       = 4,
    BLE_WAKE_DECISION_GLOBAL_LIMIT  = 5,
    BLE_WAKE_DECISION_RULE_DISABLED = 6
} ble_wake_decision_t;

typedef struct {
    uint8_t bytes[16]; /* Canonical 128-bit big-endian UUID */
} ble_wake_uuid_t;

typedef struct {
    char            pkg_name[BLE_WAKE_MAX_PKG_LEN + 1u];
    char            label[BLE_WAKE_MAX_LABEL_LEN + 1u];
    ble_wake_uuid_t uuid;
    bool            has_uuid;
    bool            has_pkg;
    bool            enabled;
    uint32_t        lease_ms;
    uint32_t        cooldown_ms;
    uint32_t        burst_allow;
    uint32_t        max_backoff_ms;
} ble_wake_rule_t;

typedef struct {
    ble_wake_uuid_t service_uuid;
    bool            has_uuid;
    char            pkg_name[BLE_WAKE_MAX_PKG_LEN + 1u];
    bool            has_pkg;
    int8_t          rssi_dbm;
    uint64_t        timestamp_ms; /* 0 -> query CLOCK_MONOTONIC */
} ble_wake_adv_event_t;

typedef struct {
    char            matched_pkg[BLE_WAKE_MAX_PKG_LEN + 1u];
    char            matched_label[BLE_WAKE_MAX_LABEL_LEN + 1u];
    ble_wake_uuid_t matched_uuid;
    uint32_t        rule_index;
    uint32_t        lease_ms;
    uint64_t        lease_until_ms;
    char            reason[64];
} ble_wake_action_t;

typedef int (*ble_wake_notify_cb_t)(const ble_wake_action_t *action, void *ud);

typedef struct {
    char                 lease_file[256];
    char                 boot_id_file[256];
    char                 wake_sock[256];
    uint32_t             global_max_per_min;
    uint32_t             backoff_base_ms;
    uint32_t             default_lease_ms;
    int8_t               min_rssi_dbm; /* e.g. -100, -128 disables filter */
    bool                 enable_lease_file; /* Default false in prod: delegate via anco_freezer UDS */
    bool                 enable_wake_sock;
    ble_wake_notify_cb_t wake_cb;
    void                *wake_cb_ud;
} ble_wake_cfg_t;

typedef struct {
    uint64_t last_wake_ms;
    uint64_t backoff_until_ms;
    uint32_t burst_count;
    uint32_t backoff_level;
    uint64_t total_matches;
    uint64_t total_wakes;
    uint64_t total_suppressed;
} ble_wake_rule_state_t;

typedef struct {
    uint64_t events_seen;
    uint64_t matches;
    uint64_t wakes_triggered;
    uint64_t suppressed_cooldown;
    uint64_t suppressed_backoff;
    uint64_t suppressed_global;
    uint64_t suppressed_rssi;
    uint64_t lease_writes_ok;
    uint64_t lease_writes_err;
    uint64_t sock_notifies_ok;
    uint64_t sock_notifies_err;
    uint64_t cb_ok;
    uint64_t cb_err;
    uint32_t rule_count;
    uint64_t last_lease_until_ms;
} ble_wake_stats_t;

typedef struct {
    pthread_mutex_t       mu;
    bool                  mu_inited;
    ble_wake_cfg_t        cfg;
    uint32_t              rule_count;
    ble_wake_rule_t       rules[BLE_WAKE_MAX_RULES];
    ble_wake_rule_state_t rstate[BLE_WAKE_MAX_RULES];
    uint64_t              global_hist_ms[BLE_WAKE_MAX_EVENTS_RING];
    uint32_t              global_hist_head;
    uint32_t              global_hist_len;
    uint64_t              mono_floor_ms;
    char                  boot_id[BLE_WAKE_BOOT_ID_MAX];
    uint64_t              tmp_seq;
    ble_wake_stats_t      stats;
} ble_wake_ctx_t;

void ble_wake_cfg_defaults(ble_wake_cfg_t *cfg);
const char *ble_wake_decision_name(ble_wake_decision_t d);

int ble_wake_parse_uuid(const char *str, ble_wake_uuid_t *out);
void ble_wake_format_uuid(const ble_wake_uuid_t *uuid, char *out, size_t cap);
bool ble_wake_uuid_equal(const ble_wake_uuid_t *a, const ble_wake_uuid_t *b);
bool ble_wake_validate_pkg_name(const char *pkg);
bool ble_wake_validate_label(const char *label);

/* Config loading: auto-detects JSON ('{') vs KV lines, rejects injection/symlinks. */
int ble_wake_parse_config_buf(const char *buf, size_t len,
                              ble_wake_rule_t *out_rules, uint32_t max_rules,
                              uint32_t *out_count, char *err_buf, size_t err_cap);
int ble_wake_load_config_file(ble_wake_ctx_t *ctx, const char *path,
                              char *err_buf, size_t err_cap);

/* Engine lifecycle */
int  ble_wake_init(ble_wake_ctx_t *ctx, const ble_wake_cfg_t *cfg);
void ble_wake_destroy(ble_wake_ctx_t *ctx);
int  ble_wake_set_rules(ble_wake_ctx_t *ctx, const ble_wake_rule_t *rules, uint32_t count);

/* Event evaluation & wakeup dispatch (thread-safe) */
ble_wake_decision_t ble_wake_process_event(ble_wake_ctx_t *ctx,
                                           const ble_wake_adv_event_t *ev,
                                           ble_wake_action_t *out_action);

/* Helper: read and validate Linux kernel boot_id token (P1-06) */
int ble_wake_read_boot_id_file(const char *path, char *out, size_t cap);

/* Helper: extend monotonic P1-06 boot_id-bound lease file with mutex+flock serialization */
int ble_wake_extend_lease_file_ex(const char *path, const char *boot_id,
                                  uint64_t new_deadline_ms, uint64_t seq,
                                  uint64_t *out_effective_ms);
int ble_wake_extend_lease_file(const char *path, uint64_t new_deadline_ms,
                               uint64_t seq, uint64_t *out_effective_ms);

/* Helper: send "THAW reason=<r> lease_ms=<ms>\n" to pfusiond / anco_freezer UDS */
int ble_wake_notify_uds(const char *sock_path, const ble_wake_action_t *action);

void ble_wake_get_stats(ble_wake_ctx_t *ctx, ble_wake_stats_t *out);
int  ble_wake_format_status_json(const ble_wake_stats_t *st, char *buf, size_t cap);

/* Event-driven Unix SOCK_STREAM daemon listening on event_sock for lines
 * (SO_PEERCRED restricted to uid 0, 1000, or geteuid(); strict newline framing):
 *   ADV uuid=<uuid> pkg=<pkg> rssi=<dbm>
 *   RELOAD
 *   STATUS
 */
int ble_wake_run_daemon(ble_wake_ctx_t *ctx, const char *event_sock,
                        const char *cfg_path, atomic_int *stop_flag);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BLE_WAKE_H */
