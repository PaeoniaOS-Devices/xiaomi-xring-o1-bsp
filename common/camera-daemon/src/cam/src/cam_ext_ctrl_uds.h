/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_CAM_EXT_CTRL_UDS_H
#define DIJUN_CAM_EXT_CTRL_UDS_H

/* ============================================================================
 * Wave C1 Fallback Control-Plane Channel: Least-Privilege UDS `cam_ext_ctrl.v1`
 *
 * Pure `-nostdlib++` C++17 (zero STL, zero abort/assert, fd_delta == 0):
 *   - Endpoint: /dev/unix/socket/dijun/cam_ext_ctrl.v1 (AF_UNIX, SOCK_SEQPACKET, 0660)
 *   - Mandatory SO_PEERCRED UID + GID + PID verification on every accepted client.
 *   - Strict frame length, magic/version, and parameter bounds validation (anti-DoS,
 *     zero privilege escalation, immediate close of any unexpected SCM_RIGHTS fds).
 *   - Controls ONLY verified Wave C1 camera feature knobs (Hald8Color 4-Style, Master Lens
 *     35/50/75/90mm, SpatialDap Vision video, HFR/SLMT slow-motion, 14-bit UltraRAW,
 *     120x SDSR, two-stage DPS, Hald8Color watermark). NEVER touches torch/sysfs/process exec.
 * ============================================================================ */

#include "cam_wire_protocol.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_CAM_EXT_MAGIC               0x44434531u /* "DCE1" */
#define DIJUN_CAM_EXT_VERSION             1u
#define DIJUN_CAM_EXT_MAX_PAYLOAD         256u
#define DIJUN_CAM_EXT_MAX_ALLOWLIST       8u
#define DIJUN_CAM_EXT_MAX_CLIENTS         8u
#define DIJUN_CAM_EXT_REQUIRED_SOCK_MODE  0660u
#define DIJUN_CAM_EXT_DEFAULT_IDLE_MS     30000u

enum dijun_cam_ext_opcode : uint16_t {
    DIJUN_CAM_EXT_OP_PING            = 0x0001u,
    DIJUN_CAM_EXT_OP_GET_STATE       = 0x0002u,
    DIJUN_CAM_EXT_OP_SET_HALD8_COLOR_STYLE = 0x0010u,
    DIJUN_CAM_EXT_OP_SET_MASTER_LENS = 0x0011u,
    DIJUN_CAM_EXT_OP_SET_SPATIAL_DAP       = 0x0012u,
    DIJUN_CAM_EXT_OP_SET_HFR_SLMT    = 0x0013u,
    DIJUN_CAM_EXT_OP_SET_ULTRARAW    = 0x0014u,
    DIJUN_CAM_EXT_OP_SET_SDSR        = 0x0015u,
    DIJUN_CAM_EXT_OP_SET_DPS_MODE    = 0x0016u,
    DIJUN_CAM_EXT_OP_SET_WATERMARK   = 0x0017u,
    DIJUN_CAM_EXT_OP_APPLY_BATCH     = 0x0020u,
};

enum dijun_cam_ext_flags : uint16_t {
    DIJUN_CAM_EXT_FLAG_REQ  = 1u << 0,
    DIJUN_CAM_EXT_FLAG_RESP = 1u << 1,
};

/* 24-byte fixed binary framing header */
struct dijun_cam_ext_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t opcode;
    uint16_t flags;
    uint16_t reserved;
    uint32_t seq_id;
    int32_t  status;
    uint32_t payload_len;
};

/* Verified Wave C1 extended control state payload (32 bytes, zero pointers) */
struct dijun_cam_ext_state {
    uint8_t  hald8_color_style;          /* 0=Authentic/Classic, 1=Vibrant/Vivid, 2=MonoNat, 3=MonoHC, 0xFF=Off */
    uint8_t  master_lens_mm;       /* 0=Off, 35, 50, 75, 90 */
    uint8_t  spatial_dap_vision_mode;    /* 0=Off, 1=HLG_P84, 2=PQ_P81 */
    uint8_t  hfr_slmt_mode;        /* 0=Off, 1=Native120, 2=Native240, 3=AI4x960_Interpolated */
    uint8_t  ultraraw_mode;        /* 0=Off, 1=12MP_14bit, 2=50MP_14bit */
    uint8_t  sdsr_mode;            /* 0=Auto, 1=Enable, 2=Disable */
    uint8_t  dps_stage_mode;       /* 0=Auto, 1=TwoStageDps, 2=SyncSingle */
    uint8_t  watermark_mode;       /* 0=Off, 1=Hald8ColorClassicBar, 2=Hald8ColorFourSide */
    uint8_t  ai_interpolated_flag; /* Read-only invariant: 1 iff hfr_slmt_mode == 3 */
    uint8_t  ext_mask;             /* Bitmask of enum dijun_wave_c1_ext_flags */
    uint8_t  reserved[2];
    uint32_t generation;           /* Monotonic state update counter */
    uint32_t native_fps_hint;      /* Physical sensor readout FPS (0/120/240; NEVER >240) */
    uint32_t output_fps_hint;      /* Output stream FPS (960 ONLY when ai_interpolated_flag==1) */
    uint64_t last_update_us;       /* CLOCK_MONOTONIC timestamp of last accepted update */
};

/* Single scalar setter payload (8 bytes) */
struct dijun_cam_ext_set_u32 {
    uint32_t value;
    uint32_t reserved;
};

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_cam_ext_hdr) == 24u, "dijun_cam_ext_hdr must be 24B");
static_assert(sizeof(struct dijun_cam_ext_state) == 32u, "dijun_cam_ext_state must be 32B");
static_assert(sizeof(struct dijun_cam_ext_set_u32) == 8u, "dijun_cam_ext_set_u32 must be 8B");
#endif

/* Optional peer identity resolver for dual-factor Camera.hap sandbox auth (P0-2).
 * In production (NULL), reads kernel SO_PEERSEC + /proc/<pid>/cmdline.
 * In unit tests, allows deterministic testing of valid/invalid SELinux domains & cmdlines
 * without resorting to allow_self_cred shortcuts. */
typedef int (*dijun_cam_ext_peer_identity_fn)(
    int client_fd,
    uid_t uid,
    gid_t gid,
    pid_t pid,
    char *selinux_ctx_out,
    size_t selinux_ctx_cap,
    char *cmdline_out,
    size_t cmdline_cap,
    void *ctx);

#define DIJUN_CAM_EXT_DEFAULT_APP_UID_MIN   20000000u
#define DIJUN_CAM_EXT_CAMERA_HAP_SELINUX    "u:r:com_huawei_hmos_camera_hap:s0"
#define DIJUN_CAM_EXT_CAMERA_HAP_CMDLINE    "com.huawei.hmos.camera"
#define DIJUN_CAM_EXT_CTRL_ABSTRACT_NAME    "@dijun_cam_ext_ctrl_v1"

struct dijun_cam_ext_server_cfg {
    const char *socket_path;
    /* P0-1 abstract namespace UDS ("@...") bypassing VFS 0660 DAC for Camera.hap sandbox
     * while enforcing kernel SELinux unix_stream_socket:connectto + SO_PEERCRED/SO_PEERSEC.
     * NULL auto-enables DIJUN_CAM_EXT_CTRL_ABSTRACT_NAME iff socket_path == DIJUN_CAM_EXT_CTRL_SOCKET_PATH. */
    const char *abstract_socket_name;
    uid_t       allowed_uids[DIJUN_CAM_EXT_MAX_ALLOWLIST];
    size_t      allowed_uid_count;
    gid_t       allowed_gids[DIJUN_CAM_EXT_MAX_ALLOWLIST];
    size_t      allowed_gid_count;
    bool        allow_self_cred;    /* false in production; MUST stay false in security tests */
    bool        require_0660_mode;  /* true by default; NEVER open 0666 */
    /* P0-2 least-privilege sandbox Camera.hap dual-factor auth (SO_PEERSEC + cmdline) */
    bool        allow_camera_hap_peersec;
    uid_t       camera_hap_uid_min;
    const char *camera_hap_selinux_ctx;
    const char *camera_hap_cmdline;
    dijun_cam_ext_peer_identity_fn peer_identity_fn;
    void       *peer_identity_ctx;
    uint32_t    max_clients;        /* clamped [1..DIJUN_CAM_EXT_MAX_CLIENTS] */
    uint32_t    max_reqs_per_tick;  /* DoS bound per client poll tick (default 16) */
    uint32_t    client_idle_timeout_ms; /* Slow-client DoS eviction timeout (default 30000ms) */
    void (*on_state_changed)(const struct dijun_cam_ext_state *state, void *ctx);
    void       *on_state_changed_ctx;
};

struct dijun_cam_ext_server_stats {
    bool     running;
    uint32_t active_clients;
    uint32_t total_accepts;
    uint32_t peercred_rejects;
    uint32_t clients_full_rejects;
    uint32_t idle_clients_evicted;
    uint32_t malformed_frame_rejects;
    uint32_t invalid_param_rejects;
    uint32_t unexpected_fds_closed;
    uint32_t requests_ok;
    uint32_t state_generation;
};

void dijun_cam_ext_server_cfg_init(struct dijun_cam_ext_server_cfg *cfg);
void dijun_cam_ext_state_init_default(struct dijun_cam_ext_state *st);
bool dijun_cam_ext_validate_state(const struct dijun_cam_ext_state *st);
bool dijun_cam_ext_validate_abs_path(const char *path, size_t max_len);
bool dijun_cam_ext_validate_abstract_name(const char *name, size_t max_len);
bool dijun_cam_ext_eval_peer_auth(
    const struct dijun_cam_ext_server_cfg *cfg,
    int client_fd,
    uid_t uid,
    gid_t gid,
    pid_t pid);
void dijun_cam_ext_apply_to_settings(
    const struct dijun_cam_ext_state *st,
    struct dijun_cam_settings *io_settings);

#ifdef __cplusplus
} /* extern "C" */

class DijunCamExtCtrlServer {
public:
    DijunCamExtCtrlServer();
    ~DijunCamExtCtrlServer();

    DijunCamExtCtrlServer(const DijunCamExtCtrlServer &) = delete;
    DijunCamExtCtrlServer &operator=(const DijunCamExtCtrlServer &) = delete;

    int Start(const struct dijun_cam_ext_server_cfg *cfg);
    void Stop();

    void GetState(struct dijun_cam_ext_state *out) const;
    int  SetStateLocal(const struct dijun_cam_ext_state *st);
    void GetStats(struct dijun_cam_ext_server_stats *out) const;

private:
    struct ClientSlot {
        int      fd;
        uid_t    uid;
        gid_t    gid;
        pid_t    pid;
        uint32_t reqs_in_tick;
        uint64_t last_active_us;
    };

    static void *ThreadEntry(void *arg);
    void RunLoop();
    bool IsCredAllowedLocked(int cfd, uid_t uid, gid_t gid, pid_t pid) const;
    uint32_t EvictIdleClientsLocked(uint64_t now_us);
    void AcceptPendingClients(int lfd);
    void CloseClientSlotLocked(size_t idx);
    void HandleClientFrame(size_t idx);
    int  ProcessRequest(
        const struct dijun_cam_ext_hdr &req_hdr,
        const uint8_t *payload,
        struct dijun_cam_ext_state *resp_state_out,
        bool *state_changed_out,
        struct dijun_cam_ext_state *cb_snapshot_out);

    mutable pthread_mutex_t mu_;
    pthread_t               thread_;
    bool                    thread_started_;
    int                     stop_flag_;
    int                     listen_fd_;
    int                     abstract_listen_fd_;
    int                     wake_efd_;
    char                    sock_path_[108];

    uid_t    allowed_uids_[DIJUN_CAM_EXT_MAX_ALLOWLIST];
    size_t   allowed_uid_count_;
    gid_t    allowed_gids_[DIJUN_CAM_EXT_MAX_ALLOWLIST];
    size_t   allowed_gid_count_;
    bool     allow_self_cred_;
    bool     require_0660_mode_;
    bool     allow_camera_hap_peersec_;
    uid_t    camera_hap_uid_min_;
    char     camera_hap_selinux_ctx_[96];
    char     camera_hap_cmdline_[96];
    dijun_cam_ext_peer_identity_fn peer_identity_fn_;
    void    *peer_identity_ctx_;
    uint32_t max_clients_;
    uint32_t max_reqs_per_tick_;
    uint32_t client_idle_timeout_ms_;

    void (*on_state_changed_)(const struct dijun_cam_ext_state *state, void *ctx);
    void  *on_state_changed_ctx_;

    ClientSlot                     clients_[DIJUN_CAM_EXT_MAX_CLIENTS];
    struct dijun_cam_ext_state     state_;
    struct dijun_cam_ext_server_stats stats_;
};

class DijunCamExtCtrlClient {
public:
    DijunCamExtCtrlClient();
    ~DijunCamExtCtrlClient();

    DijunCamExtCtrlClient(const DijunCamExtCtrlClient &) = delete;
    DijunCamExtCtrlClient &operator=(const DijunCamExtCtrlClient &) = delete;

    int Connect(
        const char *socket_path,
        const struct dijun_cam_ext_server_cfg *cred_cfg = nullptr,
        uint32_t timeout_ms = 500u);
    void Disconnect();
    bool IsConnected() const noexcept { return fd_ >= 0; }

    int Ping(uint32_t timeout_ms = 500u);
    int GetState(struct dijun_cam_ext_state *out, uint32_t timeout_ms = 500u);
    int SetParam(uint16_t opcode, uint32_t value, struct dijun_cam_ext_state *out_state = nullptr, uint32_t timeout_ms = 500u);
    int ApplyBatch(const struct dijun_cam_ext_state *in_state, struct dijun_cam_ext_state *out_state = nullptr, uint32_t timeout_ms = 500u);

private:
    int Transact(
        uint16_t opcode,
        const void *req_payload,
        uint32_t req_len,
        struct dijun_cam_ext_state *out_state,
        uint32_t timeout_ms);

    int      fd_;
    uint32_t seq_;
};

#endif /* __cplusplus */

#endif /* DIJUN_CAM_EXT_CTRL_UDS_H */
