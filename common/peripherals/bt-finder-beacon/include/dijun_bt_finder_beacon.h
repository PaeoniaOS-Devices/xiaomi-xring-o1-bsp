/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_beacon.h - Wave H2-B B-8 MT6639 Powered-Off BLE Finder Beacon Controller
 *
 * Stage 3B (bsp/mitee-find Route 1) Phase-2 hardware increment.
 * Strictly native HarmonyOS Layer-1 (pure musl, zero AnCo container, zero Sidecar ALSA coupling).
 *
 * Hardware & Security Invariants:
 *   - Default disabled (enabled=false), zero resident background wakeups.
 *   - Permanent Unlocked-BL guardrail: ANY attempt to touch persist / frp / rpmb / tee /
 *     bootloader partition paths fails closed immediately with DIJUN_BTF_ERR_PERM (-EPERM).
 *   - MT6639 vendor HCI opcodes are NOT fabricated: the default profile has
 *     verified_from_binary=0 and opcode=0x0000, refusing live controller emit with
 *     DIJUN_BTF_ERR_BACKEND_UNCFG (-ENOTSUP) until populated from real disassembly of
 *     android.hardware.bluetooth.finder-service-mediatek.
 *   - Pre-computed EID payloads require non-empty sealed SHA-256 digest envelopes, live only
 *     in RAM while staged, are never logged or persisted in plaintext, and are securely wiped
 *     (volatile byte erase + compiler barrier) on commit, clear, revoke, fault, or destroy.
 *   - Control IPC enforces SO_PEERCRED UID allowlist (default: root=0, system=1000 only) and
 *     rejects spoofed claimed_uid mismatch with -EPERM.
 */
#ifndef DIJUN_BT_FINDER_BEACON_H
#define DIJUN_BT_FINDER_BEACON_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_BTF_BUILD_TAG            "wavew3-b8-mt6639-bt-finder-v1.1.0-20261225"
#define DIJUN_BTF_DEFAULT_SOCK         "/dev/unix/socket/dijun_bt_finder_beacon.v1"
#define DIJUN_BTF_DEFAULT_POLICY_PATH  "/vendor/etc/dijun/bt_finder_beacon_policy.json"
#define DIJUN_BTF_DEFAULT_STPBT_DEV    "/dev/stpbt"

/* Verified OS4 MT6639 powered-off BLE finder constants (dual-source disassembly) */
#define DIJUN_BTF_MT6639_OPCODE            0xfd64U
#define DIJUN_BTF_BLE_EXT_ADV_EN_OPCODE    0x2039U
#define DIJUN_BTF_MT6639_SUB_SET_MODE      0x01U
#define DIJUN_BTF_MT6639_SUB_SET_PARAM     0x04U
#define DIJUN_BTF_MT6639_SUB_SET_EIDS      0x05U
#define DIJUN_BTF_MT6639_SUB_SET_HEADER    0x06U
#define DIJUN_BTF_MT6639_IOCTL_INTTRX      0x4008b005UL
#define DIJUN_BTF_MT6639_IOCTL_FINDER_MODE 0x4008b006UL
#define DIJUN_BTF_MT6639_INTTRX_BUF_LEN    256U
#define DIJUN_BTF_MT6639_MAX_EID_SEG_BYTES 240U
#define DIJUN_BTF_MT6639_EID_LEN           20U
#define DIJUN_BTF_MT6639_EIDS_PER_SEG      12U
#define DIJUN_BTF_MT6639_DEFAULT_PARAM_B15 0x0eU
#define DIJUN_BTF_MT6639_ADV_HDR_MAX_LEN   12U

#define DIJUN_BTF_XPORT_LEGACY_H4          0U
#define DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL 1U

/* Bounded capacities & protocol limits */
#define DIJUN_BTF_MAX_SLOTS            32U
#define DIJUN_BTF_EID_MIN_LEN          20U
#define DIJUN_BTF_EID_MAX_LEN          32U
#define DIJUN_BTF_DIGEST_LEN           32U
#define DIJUN_BTF_AUDIT_CAP            32U
#define DIJUN_BTF_MAX_POLICY_BYTES     8192U
#define DIJUN_BTF_MAX_SLOT_FILE_BYTES  16384U
#define DIJUN_BTF_IPC_MAX_MSG_BYTES    16384U
#define DIJUN_BTF_MAX_PATH_BYTES       256U
#define DIJUN_BTF_MAX_PROVENANCE_BYTES 128U
#define DIJUN_BTF_MAX_ALLOWED_UIDS     8U
#define DIJUN_BTF_MAX_HCI_FRAME_LEN    259U /* 1B H4 type + 2B opcode + 1B plen + 255B payload */

/* Policy bounds */
#define DIJUN_BTF_ROTATION_DEFAULT_SEC 900U
#define DIJUN_BTF_ROTATION_MIN_SEC     60U
#define DIJUN_BTF_ROTATION_MAX_SEC     86400U
#define DIJUN_BTF_TX_POWER_DEFAULT_DBM (-4)
#define DIJUN_BTF_TX_POWER_MIN_DBM     (-20)
#define DIJUN_BTF_TX_POWER_MAX_DBM     10
#define DIJUN_BTF_ADV_INTV_DEFAULT_MS  2000U
#define DIJUN_BTF_ADV_INTV_MIN_MS      100U
#define DIJUN_BTF_ADV_INTV_MAX_MS      10000U
#define DIJUN_BTF_BATT_RES_DEFAULT_PCT 3U
#define DIJUN_BTF_BATT_RES_MIN_PCT     1U
#define DIJUN_BTF_BATT_RES_MAX_PCT     15U
#define DIJUN_BTF_MAX_ARMED_DEFAULT_S  86400U
#define DIJUN_BTF_MAX_ARMED_MIN_S      300U
#define DIJUN_BTF_MAX_ARMED_MAX_S      604800U
#define DIJUN_BTF_IPC_TIMEOUT_DEF_MS   1500U
#define DIJUN_BTF_IPC_TIMEOUT_MIN_MS   50U
#define DIJUN_BTF_IPC_TIMEOUT_MAX_MS   5000U

/* Authorized system control UIDs matching bsp/mitee-find */
#define DIJUN_BTF_UID_ROOT             0U
#define DIJUN_BTF_UID_SYSTEM           1000U

/* Return codes (POSIX negative errno semantics) */
#define DIJUN_BTF_OK                   0
#define DIJUN_BTF_ERR_INVAL            (-EINVAL)
#define DIJUN_BTF_ERR_RANGE            (-ERANGE)
#define DIJUN_BTF_ERR_PERM             (-EPERM)
#define DIJUN_BTF_ERR_ACCES            (-EACCES)
#define DIJUN_BTF_ERR_NOMEM            (-ENOMEM)
#define DIJUN_BTF_ERR_NOENT            (-ENOENT)
#define DIJUN_BTF_ERR_IO               (-EIO)
#define DIJUN_BTF_ERR_AGAIN            (-EAGAIN)
#define DIJUN_BTF_ERR_BUSY             (-EBUSY)
#define DIJUN_BTF_ERR_NAMETOOLONG      (-ENAMETOOLONG)
#define DIJUN_BTF_ERR_BADMSG           (-EBADMSG)
#define DIJUN_BTF_ERR_TIMEDOUT         (-ETIMEDOUT)
#define DIJUN_BTF_ERR_CONNREFUSED      (-ECONNREFUSED)
#define DIJUN_BTF_ERR_BACKEND_UNCFG    (-ENOTSUP)
#define DIJUN_BTF_ERR_STATE            (-EPROTO)
#define DIJUN_BTF_ERR_CLOCK            (-EILSEQ)
#define DIJUN_BTF_ERR_OVERFLOW         (-EOVERFLOW)

/* Beacon state machine */
typedef enum {
    DIJUN_BTF_STATE_DISABLED          = 0,
    DIJUN_BTF_STATE_IDLE_CONFIGURED   = 1,
    DIJUN_BTF_STATE_EIDS_LOADED       = 2,
    DIJUN_BTF_STATE_ARMED_SHUTDOWN    = 3,
    DIJUN_BTF_STATE_REVOKED           = 4,
    DIJUN_BTF_STATE_FAULT_FAIL_CLOSED = 5,
} dijun_btf_state_t;

/* HCI finder vendor subcommand abstraction (populated ONLY from verified binary disassembly) */
typedef enum {
    DIJUN_BTF_HCI_OP_SET_PARAMS = 1,
    DIJUN_BTF_HCI_OP_LOAD_EID   = 2,
    DIJUN_BTF_HCI_OP_COMMIT     = 3,
    DIJUN_BTF_HCI_OP_CLEAR      = 4,
    DIJUN_BTF_HCI_OP_QUERY      = 5,
} dijun_btf_hci_op_t;

typedef struct {
    uint16_t opcode;
    uint16_t adv_disable_opcode;
    uint8_t  transport_mode;       /* DIJUN_BTF_XPORT_LEGACY_H4 or DIJUN_BTF_XPORT_MT6639_STPBT_IOCTL */
    uint8_t  subcmd_set_params;
    uint8_t  subcmd_load_eid;
    uint8_t  subcmd_set_header;
    uint8_t  subcmd_commit;
    uint8_t  subcmd_clear;         /* Must be 0 for MT6639 (no verified clear sub-op) */
    uint8_t  subcmd_query;         /* Must be 0 for MT6639 (no verified query sub-op) */
    uint8_t  verified_from_binary; /* 0 = unset/unverified (Fail-Closed -ENOTSUP) */
    uint8_t  adv_header_len;
    uint8_t  adv_header[DIJUN_BTF_MT6639_ADV_HDR_MAX_LEN];
    char     provenance[DIJUN_BTF_MAX_PROVENANCE_BYTES];
} dijun_btf_hci_profile_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  forbid_anco;
    uint8_t  forbid_persist_frp;
    uint8_t  unlocked_bl_fail_closed;
    uint32_t rotation_period_sec;
    int32_t  tx_power_dbm;
    uint32_t adv_interval_ms;
    uint32_t battery_reserve_pct;
    uint32_t max_armed_duration_sec;
    uint32_t allowed_uid_count;
    uid_t    allowed_uids[DIJUN_BTF_MAX_ALLOWED_UIDS];
    dijun_btf_hci_profile_t hci_profile;
} dijun_btf_policy_t;

/* Sealed pre-computed EID slot (never persisted in plaintext, never logged) */
typedef struct {
    uint32_t seq_index;
    uint8_t  sealed; /* Must be 1 to confirm ciphertext/digest envelope backing */
    uint8_t  payload_len;
    uint8_t  digest_len;
    uint8_t  reserved;
    uint8_t  payload[DIJUN_BTF_EID_MAX_LEN];
    uint8_t  digest[DIJUN_BTF_DIGEST_LEN]; /* SHA-256 over framed slot header + payload */
} dijun_btf_slot_t;

/* Non-sensitive status snapshot (contains zero EID or key material) */
typedef struct {
    dijun_btf_state_t state;
    uint8_t           enabled;
    uint8_t           hci_profile_verified;
    uint8_t           clock_rollback_detected;
    uint8_t           persist_frp_blocked_cnt;
    uint32_t          staged_slot_count;
    uint32_t          committed_slot_count;
    uint32_t          rotation_period_sec;
    int32_t           tx_power_dbm;
    uint32_t          adv_interval_ms;
    uint32_t          battery_reserve_pct;
    uint32_t          max_armed_duration_sec;
    uint64_t          commit_seq;
    uint64_t          revoke_seq;
    uint64_t          hwm_mono_ms;
    uint64_t          armed_at_mono_ms;
    uint64_t          expires_at_mono_ms;
    int32_t           last_error;
    uint32_t          audit_count;
} dijun_btf_status_t;

typedef struct {
    uint64_t mono_ms;
    uint32_t uid;
    int32_t  rc;
    uint8_t  state;
    char     event[32]; /* Strictly non-secret event tokens */
} dijun_btf_audit_entry_t;

/* Injectable hardware HCI H4 transport (NULL -> unattached Fail-Closed backend) */
typedef struct {
    int (*exchange_cmd)(void *user_ctx,
                        const uint8_t *cmd_frame,
                        size_t cmd_len,
                        uint8_t *evt_buf,
                        size_t evt_cap,
                        size_t *evt_len_out,
                        uint32_t timeout_ms);
    void *user_ctx;
} dijun_btf_hci_ops_t;

/* Injectable /dev/stpbt character device ops (NULL -> POSIX open/ioctl/close) */
typedef struct {
    int (*open_dev)(void *user_ctx, const char *dev_path, int flags);
    int (*ioctl_dev)(void *user_ctx, int fd, unsigned long req, void *arg);
    int (*close_dev)(void *user_ctx, int fd);
    void *user_ctx;
} dijun_btf_stpbt_ops_t;

typedef struct {
    uint64_t (*now_ms)(void *user_ctx);
    void *user_ctx;
} dijun_btf_clock_ops_t;

typedef void (*dijun_btf_log_fn)(void *user_ctx, const char *non_secret_line);

typedef struct {
    pid_t pid;
    uid_t uid;
    gid_t gid;
} dijun_btf_peer_cred_t;

#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
typedef struct {
    int (*get_peercred)(void *user_ctx, int client_fd, dijun_btf_peer_cred_t *out);
    void *user_ctx;
} dijun_btf_peer_auth_ops_t;
#endif

typedef struct {
    char sock_path[DIJUN_BTF_MAX_PATH_BYTES];
    char stpbt_dev_path[DIJUN_BTF_MAX_PATH_BYTES];
    uint8_t allow_same_uid; /* Disabled by default; explicit opt-in for isolated host tests */
    uid_t extra_allowed_uid;
    uint8_t has_extra_allowed_uid;
    const dijun_btf_hci_ops_t   *hci_ops;
    const dijun_btf_stpbt_ops_t *stpbt_ops;
    const dijun_btf_clock_ops_t *clock_ops;
    dijun_btf_log_fn             log_fn;
    void                        *log_ctx;
#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
    const dijun_btf_peer_auth_ops_t *peer_auth_ops;
#endif
} dijun_btf_cfg_t;

typedef struct dijun_btf_ctx dijun_btf_ctx_t;

/* Pure utility & safety primitives */
void dijun_btf_secure_zero(void *ptr, size_t len);
void dijun_btf_zero_slot(dijun_btf_slot_t *slot);
uint64_t dijun_btf_sat_add_u64(uint64_t a, uint64_t b);
uint64_t dijun_btf_sat_mul_u64(uint64_t a, uint64_t b);
int dijun_btf_strnlen_checked(const char *s, size_t max_len, size_t *out_len);
void dijun_btf_sha256(const uint8_t *data, size_t len, uint8_t out[DIJUN_BTF_DIGEST_LEN]);
int dijun_btf_compute_slot_digest(uint32_t seq_index,
                                  uint8_t sealed,
                                  const uint8_t *payload,
                                  size_t payload_len,
                                  uint8_t digest_out[DIJUN_BTF_DIGEST_LEN]);
int dijun_btf_validate_safe_path(const char *path, int for_write);
int dijun_btf_validate_hci_profile(const dijun_btf_hci_profile_t *prof);
int dijun_btf_validate_policy(const dijun_btf_policy_t *policy);
int dijun_btf_read_regular_file_strict(const char *path,
                                       size_t max_bytes,
                                       int require_owner_only,
                                       uint8_t *out_buf,
                                       size_t out_cap,
                                       size_t *out_len);

/* Policy & defaults */
void dijun_btf_hci_profile_init_unverified(dijun_btf_hci_profile_t *prof);
void dijun_btf_policy_init_default(dijun_btf_policy_t *policy);
int dijun_btf_parse_policy_json(const char *json, size_t len, dijun_btf_policy_t *out);
int dijun_btf_load_policy_file(const char *path, dijun_btf_policy_t *out);
int dijun_btf_parse_slot_file(const char *buf,
                              size_t len,
                              dijun_btf_slot_t *slots_out,
                              size_t max_slots,
                              size_t *count_out);
int dijun_btf_load_slot_file(const char *path,
                             dijun_btf_slot_t *slots_out,
                             size_t max_slots,
                             size_t *count_out);

/* HCI H4 encoding & Command Complete/Status parsing */
int dijun_btf_build_hci_cmd(const dijun_btf_hci_profile_t *prof,
                            dijun_btf_hci_op_t op,
                            const uint8_t *param,
                            size_t param_len,
                            uint8_t out_frame[DIJUN_BTF_MAX_HCI_FRAME_LEN],
                            size_t *out_len);
int dijun_btf_parse_hci_ack(const uint8_t *evt_frame,
                            size_t evt_len,
                            uint16_t expected_opcode,
                            uint8_t *status_out);

/* State machine lifecycle */
dijun_btf_ctx_t *dijun_btf_create(const dijun_btf_cfg_t *cfg, const dijun_btf_policy_t *policy);
void dijun_btf_destroy(dijun_btf_ctx_t *ctx);
const char *dijun_btf_state_name(dijun_btf_state_t st);
const char *dijun_btf_strerror(int rc);

int dijun_btf_configure(dijun_btf_ctx_t *ctx, const dijun_btf_policy_t *policy, uint32_t caller_uid);
int dijun_btf_load_slots(dijun_btf_ctx_t *ctx,
                         const dijun_btf_slot_t *slots,
                         size_t slot_count,
                         uint32_t caller_uid);
int dijun_btf_commit_pre_shutdown(dijun_btf_ctx_t *ctx, uint32_t battery_pct, uint32_t caller_uid);
int dijun_btf_boot_clear(dijun_btf_ctx_t *ctx, uint32_t caller_uid);
int dijun_btf_revoke(dijun_btf_ctx_t *ctx, uint32_t caller_uid);
int dijun_btf_get_status(dijun_btf_ctx_t *ctx, dijun_btf_status_t *out);
int dijun_btf_get_audit(dijun_btf_ctx_t *ctx,
                        dijun_btf_audit_entry_t *entries,
                        size_t max_entries,
                        size_t *count_out);
int dijun_btf_is_uid_allowed(dijun_btf_ctx_t *ctx, uid_t uid);

/* JSON RPC dispatcher (zero secret logging / zero secret echo) */
int dijun_btf_handle_json(dijun_btf_ctx_t *ctx,
                          const char *req_json,
                          size_t req_len,
                          uid_t peer_uid,
                          pid_t peer_pid,
                          char *rsp_buf,
                          size_t rsp_cap,
                          size_t *rsp_len_out,
                          int *stop_requested_out);

/* Framed non-blocking AF_UNIX server & client */
int dijun_btf_server_open(dijun_btf_ctx_t *ctx);
void dijun_btf_server_request_stop(dijun_btf_ctx_t *ctx);
int dijun_btf_server_run(dijun_btf_ctx_t *ctx);
void dijun_btf_server_close(dijun_btf_ctx_t *ctx);

/* rsp_len_out may be NULL when caller does not need byte length returned. */
int dijun_btf_ipc_call(const char *sock_path,
                       const char *req_json,
                       size_t req_len,
                       char *rsp_buf,
                       size_t rsp_cap,
                       size_t *rsp_len_out,
                       uint32_t timeout_ms);

#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
size_t dijun_btf_test_peek_secret_nonzero_bytes(dijun_btf_ctx_t *ctx);
void dijun_btf_test_set_idle_timeout_ms(dijun_btf_ctx_t *ctx, int idle_ms);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BT_FINDER_BEACON_H */
