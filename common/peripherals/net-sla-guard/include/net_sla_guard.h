/* SPDX-License-Identifier: Apache-2.0 */
/*
 * net_sla_guard.h - Public API and exact kernel UAPI contracts for WaveH4-B9
 * dijun 5G+Wi-Fi dual-link acceleration, low-latency game tracking, and
 * screen-off ICMP unreachable wake-guard daemon/library/CLI.
 *
 * Kernel UAPI provenance (read-only audit against xiaomi-xring-o1-kernel-modules):
 *   - xiaomi-modules/mi_net/miicmpfilter/{miicmpfilter_nl.h,miicmpfilter_nl.c,miicmpfilter_core.c}
 *   - xiaomi-modules/mi_net/minet/{minet_nl.h,minet_nl.c,minet_core.c}
 *   - xiaomi-modules/mi_net/miwillp/include/{miwill_netlink.h,miwill_proto.h,if_miwill.h}
 *   - xiaomi-modules/mi_net/miwillp/{miwill_netlink.c,miwill_core.c,miwill_mode_redudancy.c,miwill_mode_random.c}
 *   - xiaomi-modules/mi_net/slm/{sla_stats.h,stats.c}
 *
 * Honesty & Fail-Closed contracts:
 *   1. miicmpfilter.ko only exposes OPEN/CLOSE netfilter hook toggle + multicast
 *      ICMP_DEST_UNREACH notification on wlan0/wlan1 (hook always returns NF_ACCEPT);
 *      it has NO per-port/per-IP kernel drop table.
 *   2. minet.ko only tracks per-UID TCP/UDP flows and notifies userspace every 5*HZ;
 *      it does NOT alter DSCP/qdisc scheduling by itself.
 *   3. slm (sla.ko) exposes /proc/sla/{config,<iface>_mmap,<iface>_stats,sla_voip_state}
 *      (NOT a Netlink family).
 *   4. miwill.ko registers Generic Netlink family "miwill_genl" with upstream mode
 *      name "redudancy" (exact kernel spelling in miwill_mode_redudancy.c:189) and
 *      "random" (optional module, commented out in miwillp/Kbuild). In addition,
 *      miwill_options_set() at miwill_core.c:547-550 invokes gw_addr setter
 *      (miwill_core.c:458-463, no NULL check!) whenever port_5g is non-NULL;
 *      encoder and FSM therefore enforce bidirectional binding between
 *      port_5g and a valid unicast non-zero 6-byte gw_addr.
 */
#ifndef DIJUN_NET_SLA_GUARD_H
#define DIJUN_NET_SLA_GUARD_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. Exact Kernel UAPI: miicmpfilter (Generic Netlink)
 *    Source: mi_net/miicmpfilter/miicmpfilter_nl.h
 * ========================================================================= */
#define DIJUN_MIICMP_GENL_NAME            "icmp_unreach"
#define DIJUN_MIICMP_GENL_VERSION         1U
#define DIJUN_MIICMP_MCGRP_EVENT          "events"
#define DIJUN_MIICMP_IP_MAX_LEN           16U
#define DIJUN_MIICMP_IFACE_MAX_LEN        16U

enum dijun_miicmp_cmd {
    DIJUN_MIICMP_CMD_UNSPEC = 0,
    DIJUN_MIICMP_EVENT_OPEN = 1,          /* GENL_ADMIN_PERM: register NF hook */
    DIJUN_MIICMP_EVENT_CLOSE = 2,         /* GENL_ADMIN_PERM: unregister NF hook */
    DIJUN_MIICMP_EVENT_ICMP_UNREACH = 3,  /* kernel -> userspace multicast event */
    DIJUN_MIICMP_CMD_MAX = 3
};

enum dijun_miicmp_attr {
    DIJUN_MIICMP_ATTR_UNSPEC = 0,
    DIJUN_MIICMP_ATTR_PORT = 1,           /* NLA_U16 */
    DIJUN_MIICMP_ATTR_IP = 2,             /* <= 16B, kernel omits trailing NUL */
    DIJUN_MIICMP_ATTR_INTERFACE = 3,      /* <= 16B, kernel omits trailing NUL */
    DIJUN_MIICMP_ATTR_MAX = 3
};

/* =========================================================================
 * 2. Exact Kernel UAPI: minet (Generic Netlink)
 *    Source: mi_net/minet/minet_nl.h, minet_core.c (LP64 ARM64 / x86_64)
 * ========================================================================= */
#define DIJUN_MINET_GENL_NAME             "minet_genl"
#define DIJUN_MINET_GENL_VERSION          1U
#define DIJUN_MINET_MCGRP_EVENT           "minet_event"

enum dijun_minet_attr {
    DIJUN_MINET_ATTR_UNSPEC = 0,
    DIJUN_MINET_ATTR_COMMON = 1,          /* NLA_UNSPEC */
    DIJUN_MINET_ATTR_MAX = 1
};

enum dijun_minet_cmd {
    DIJUN_MINET_CMD_UNSPEC = 0,
    DIJUN_MINET_CMD_SET = 1,              /* GENL_ADMIN_PERM */
    DIJUN_MINET_CMD_NOTIFY = 2,           /* kernel -> userspace */
    DIJUN_MINET_CMD_MAX = 2
};

#define DIJUN_MINET_NL_SET_APP            1U
#define DIJUN_MINET_NL_NOTIFY_APP_FLOW    1U

enum dijun_minet_set_opt {
    DIJUN_MINET_OPT_ADD = 1,
    DIJUN_MINET_OPT_DEL = 2,
    DIJUN_MINET_OPT_CLEAR = 3
};

typedef struct dijun_minet_flow_id {
    uint8_t protocol;
    uint16_t family;
    uint16_t dest_port;
    uint16_t src_port;
    union {
        struct in6_addr ip6_addr;
        uint32_t ip4_addr;
    } dest_addr;
    union {
        struct in6_addr ip6_addr;
        uint32_t ip4_addr;
    } src_addr;
} dijun_minet_flow_id_t;

typedef struct dijun_minet_flow_stat {
    uint32_t in_pkt;
    uint32_t in_len;
    uint32_t out_pkt;
    uint32_t out_len;
} dijun_minet_flow_stat_t;

typedef struct dijun_minet_app_flow_info {
    dijun_minet_flow_id_t id;
    dijun_minet_flow_stat_t stat;
} dijun_minet_app_flow_info_t;

typedef struct dijun_minet_set_app_hdr {
    uint16_t type;
    uint16_t opt;
    uint32_t cnt;
} dijun_minet_set_app_hdr_t;

typedef struct dijun_minet_notify_flow_hdr {
    uint16_t type;
    uint32_t uid;
    uint16_t cnt;
} dijun_minet_notify_flow_hdr_t;

_Static_assert(sizeof(dijun_minet_flow_id_t) == 40, "minet flow_id size mismatch");
_Static_assert(offsetof(dijun_minet_flow_id_t, protocol) == 0, "flow_id.protocol offset");
_Static_assert(offsetof(dijun_minet_flow_id_t, family) == 2, "flow_id.family offset");
_Static_assert(offsetof(dijun_minet_flow_id_t, dest_port) == 4, "flow_id.dest_port offset");
_Static_assert(offsetof(dijun_minet_flow_id_t, src_port) == 6, "flow_id.src_port offset");
_Static_assert(offsetof(dijun_minet_flow_id_t, dest_addr) == 8, "flow_id.dest_addr offset");
_Static_assert(offsetof(dijun_minet_flow_id_t, src_addr) == 24, "flow_id.src_addr offset");
_Static_assert(sizeof(dijun_minet_flow_stat_t) == 16, "minet flow_stat size mismatch");
_Static_assert(offsetof(dijun_minet_flow_stat_t, in_pkt) == 0, "flow_stat.in_pkt offset");
_Static_assert(offsetof(dijun_minet_flow_stat_t, in_len) == 4, "flow_stat.in_len offset");
_Static_assert(offsetof(dijun_minet_flow_stat_t, out_pkt) == 8, "flow_stat.out_pkt offset");
_Static_assert(offsetof(dijun_minet_flow_stat_t, out_len) == 12, "flow_stat.out_len offset");
_Static_assert(sizeof(dijun_minet_app_flow_info_t) == 56, "minet app_flow_info size mismatch");
_Static_assert(offsetof(dijun_minet_app_flow_info_t, stat) == 40, "app_flow_info.stat offset");
_Static_assert(sizeof(dijun_minet_set_app_hdr_t) == 8, "minet set_app hdr size mismatch");
_Static_assert(offsetof(dijun_minet_set_app_hdr_t, type) == 0, "set_app.type offset");
_Static_assert(offsetof(dijun_minet_set_app_hdr_t, opt) == 2, "set_app.opt offset");
_Static_assert(offsetof(dijun_minet_set_app_hdr_t, cnt) == 4, "set_app.cnt offset");
_Static_assert(sizeof(dijun_minet_notify_flow_hdr_t) == 12, "minet notify_flow hdr size mismatch");
_Static_assert(offsetof(dijun_minet_notify_flow_hdr_t, type) == 0, "notify_flow.type offset");
_Static_assert(offsetof(dijun_minet_notify_flow_hdr_t, uid) == 4, "notify_flow.uid offset");
_Static_assert(offsetof(dijun_minet_notify_flow_hdr_t, cnt) == 8, "notify_flow.cnt offset");

/* =========================================================================
 * 3. Exact Kernel UAPI: miwillp (Generic Netlink + L2 header)
 *    Source: mi_net/miwillp/include/{miwill_netlink.h,miwill_proto.h}
 * ========================================================================= */
#define DIJUN_MIWILL_GENL_NAME            "miwill_genl"
#define DIJUN_MIWILL_GENL_VERSION         1U
#define DIJUN_MIWILL_MCGRP_EVENT          "miwill_event"
#define DIJUN_MIWILL_ETH_ALEN             6U
#define DIJUN_MIWILL_ETH_P                0xeee1U
#define DIJUN_MIWILL_PROTO_VERSION        1U
#define DIJUN_MIWILL_OPT_LEN              3U
#define DIJUN_MIWILL_SRC_ID_LEN           2U
#define DIJUN_MIWILL_HEAD_LEN             8U
#define DIJUN_MIWILL_MODE_REDUDANCY       "redudancy"  /* exact kernel spelling */
#define DIJUN_MIWILL_MODE_RANDOM          "random"
#define DIJUN_MIWILL_ENABLE_UNSET         0xFFU

enum dijun_miwill_attr {
    DIJUN_MIWILL_ATTR_UNSPEC = 0,
    DIJUN_MIWILL_ATTR_OPTION_MIW = 1,     /* NLA_STRING */
    DIJUN_MIWILL_ATTR_OPTION_ENABLE = 2,  /* NLA_U8 */
    DIJUN_MIWILL_ATTR_OPTION_MODE = 3,    /* NLA_STRING */
    DIJUN_MIWILL_ATTR_OPTION_GW_ADDR = 4, /* NLA_BINARY (6B) */
    DIJUN_MIWILL_ATTR_OPTION_PORT_5G = 5, /* NLA_STRING */
    DIJUN_MIWILL_ATTR_OPTION_PORT_24G = 6,/* NLA_STRING */
    DIJUN_MIWILL_ATTR_IP = 7,             /* NLA_U32 */
    DIJUN_MIWILL_ATTR_RESET = 8,          /* NLA_U8 */
    DIJUN_MIWILL_ATTR_MINET_COMMON = 9,   /* NLA_UNSPEC */
    DIJUN_MIWILL_ATTR_MAX = 9
};

enum dijun_miwill_cmd {
    DIJUN_MIWILL_CMD_UNSPEC = 0,
    DIJUN_MIWILL_CMD_OPTIONS_SET = 1,     /* GENL_ADMIN_PERM */
    DIJUN_MIWILL_CMD_OPTIONS_GET = 2,     /* GENL_ADMIN_PERM (kernel stub returns 0) */
    DIJUN_MIWILL_CMD_NOTIFY = 3,          /* kernel -> userspace */
    DIJUN_MIWILL_CMD_MINET_SET = 4,       /* GENL_ADMIN_PERM (embedded minet) */
    DIJUN_MIWILL_CMD_MAX = 4
};

enum dijun_miwill_reset_reason {
    DIJUN_MIWILL_RESET_TIMEOUT = 1,
    DIJUN_MIWILL_RESET_PEER = 2
};

enum dijun_miwill_l2_mode {
    DIJUN_MIWILL_L2_RAW_MODE = 0,
    DIJUN_MIWILL_L2_REDUD_MODE = 1,
    DIJUN_MIWILL_L2_PASS_MODE = 0xE,
    DIJUN_MIWILL_L2_CMD_MODE = 0xF
};

typedef struct __attribute__((packed)) dijun_miwill_header {
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    uint8_t version : 4;
    uint8_t mode : 4;
#else
    uint8_t mode : 4;
    uint8_t version : 4;
#endif
    uint8_t option[DIJUN_MIWILL_OPT_LEN];
    uint8_t src_id[DIJUN_MIWILL_SRC_ID_LEN];
    uint16_t encap_proto_be;
} dijun_miwill_header_t;

typedef struct __attribute__((packed)) dijun_miwill_ethhdr {
    uint8_t h_dest[DIJUN_MIWILL_ETH_ALEN];
    uint8_t h_source[DIJUN_MIWILL_ETH_ALEN];
    uint16_t h_miwill_proto_be;
    dijun_miwill_header_t header;
} dijun_miwill_ethhdr_t;

_Static_assert(sizeof(dijun_miwill_header_t) == 8, "MIWILL_header size mismatch");
_Static_assert(sizeof(dijun_miwill_ethhdr_t) == 22, "MIWILL_ethhdr size mismatch");
_Static_assert(offsetof(dijun_miwill_ethhdr_t, header) == 14, "MIWILL_ethhdr.header offset");

/* =========================================================================
 * 4. Exact Kernel UAPI: slm / sla (/proc/sla entries)
 *    Source: mi_net/slm/sla_stats.h, stats.c
 * ========================================================================= */
#define DIJUN_SLA_DEFAULT_PROC_DIR        "/proc/sla"
#define DIJUN_SLA_STATS_MAGIC             0x686A7379U
#define DIJUN_SLA_ENTRY_TOTAL             1279U
#define DIJUN_SLA_PORTS_MAX               127U
#define DIJUN_SLA_CONFIG_CMD_MAX          (DIJUN_SLA_PORTS_MAX * 6U + 18U)
#define DIJUN_SLA_IF_NAME_LEN             16U
#define DIJUN_SLA_VOIP_STATE_MAX          21U
#define DIJUN_SLA_MAX_SIZE_DEFAULT        4096U
#define DIJUN_SLA_LIMIT_TIME_DEFAULT      5U

#define DIJUN_SLA_LT_INVALID              0U
#define DIJUN_SLA_LT_UPLINK               1U
#define DIJUN_SLA_LT_DOWNLINK             2U

typedef struct dijun_sla_stats_entry {
    uint64_t timestamp;
    uint32_t size;
    uint16_t port;
    uint8_t link_type;
    uint8_t discard;
} dijun_sla_stats_entry_t;

typedef struct dijun_sla_interface_stats {
    uint32_t magic_num;
    uint32_t total;
    uint32_t cur_idx;
    uint32_t reserve;
    dijun_sla_stats_entry_t entries[DIJUN_SLA_ENTRY_TOTAL];
} dijun_sla_interface_stats_t;

typedef struct dijun_sla_voip_state {
    uint32_t address_be;
    uint16_t port_be;
} dijun_sla_voip_state_t;

_Static_assert(DIJUN_SLA_CONFIG_CMD_MAX == 780U, "sla CONFIG_CMD_MAX mismatch");
_Static_assert(sizeof(dijun_sla_stats_entry_t) == 16, "sla_stats_entry size mismatch");
_Static_assert(offsetof(dijun_sla_stats_entry_t, timestamp) == 0, "sla_stats_entry.timestamp");
_Static_assert(offsetof(dijun_sla_stats_entry_t, size) == 8, "sla_stats_entry.size");
_Static_assert(offsetof(dijun_sla_stats_entry_t, port) == 12, "sla_stats_entry.port");
_Static_assert(offsetof(dijun_sla_stats_entry_t, link_type) == 14, "sla_stats_entry.link_type");
_Static_assert(offsetof(dijun_sla_stats_entry_t, discard) == 15, "sla_stats_entry.discard");
_Static_assert(sizeof(dijun_sla_interface_stats_t) == 20480, "sla_interface_stats size mismatch");
_Static_assert(offsetof(dijun_sla_interface_stats_t, entries) == 16, "sla_interface_stats.entries");
_Static_assert(sizeof(dijun_sla_voip_state_t) == 8, "sla_voip_state size mismatch");
_Static_assert(offsetof(dijun_sla_voip_state_t, port_be) == 4, "sla_voip_state.port");

/* =========================================================================
 * 5. Daemon / Policy / UDS Control Plane Contracts
 * ========================================================================= */
#define DIJUN_NET_SLA_DEFAULT_SOCK        "/dev/unix/socket/dijun/net_sla.v1"
#define DIJUN_NET_SLA_DEFAULT_POLICY      "/vendor/etc/dijun/net_sla_policy.json"
#define DIJUN_NET_SLA_MAX_GAME_UIDS       32U
#define DIJUN_NET_SLA_MAX_SLA_PORTS       32U
#define DIJUN_NET_SLA_MAX_PATH            256U
#define DIJUN_NET_SLA_MAX_CLIENTS         16U
#define DIJUN_NET_SLA_UDS_MAGIC           0x4E534C41U /* "NSLA" */
#define DIJUN_NET_SLA_UDS_VERSION         1U
#define DIJUN_NET_SLA_UDS_MAX_PAYLOAD     4096U
#define DIJUN_NET_SLA_MAX_IFNAME          16U
#define DIJUN_NET_SLA_MAX_MODE            16U

/* UDS fixed 24-byte wire header (little-endian) */
typedef struct dijun_sla_uds_hdr {
    uint32_t magic;
    uint16_t version;
    uint16_t cmd;
    int32_t status;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t reserved;
} dijun_sla_uds_hdr_t;

_Static_assert(sizeof(dijun_sla_uds_hdr_t) == 24, "UDS header size mismatch");

enum dijun_sla_uds_cmd {
    DIJUN_SLA_CMD_PING = 1,          /* unprivileged */
    DIJUN_SLA_CMD_STATUS = 2,        /* unprivileged (read-only) */
    DIJUN_SLA_CMD_SET_SCREEN = 3,    /* privileged: payload u8 screen_on (1B) */
    DIJUN_SLA_CMD_GAME_ADD = 4,      /* privileged: payload u32 target_uid (4B) */
    DIJUN_SLA_CMD_GAME_DEL = 5,      /* privileged: payload u32 target_uid (4B) */
    DIJUN_SLA_CMD_GAME_CLEAR = 6,    /* privileged: empty */
    DIJUN_SLA_CMD_SET_DUAL_LINK = 7, /* privileged: payload u8 enable (1B) */
    DIJUN_SLA_CMD_RESET = 8,         /* privileged: empty */
    DIJUN_SLA_CMD_SHUTDOWN = 9       /* privileged: empty */
};

enum dijun_sla_fsm_state {
    DIJUN_SLA_STATE_IDLE = 0,
    DIJUN_SLA_STATE_GAME_BOOST = 1,
    DIJUN_SLA_STATE_SCREEN_OFF_SLEEP = 2,
    DIJUN_SLA_STATE_DEGRADED = 3
};

typedef struct dijun_sla_miicmp_event {
    uint16_t port;
    char ip[DIJUN_MIICMP_IP_MAX_LEN];
    char iface[DIJUN_MIICMP_IFACE_MAX_LEN];
} dijun_sla_miicmp_event_t;

typedef struct dijun_sla_minet_event {
    uint32_t uid;
    uint16_t cnt;
    uint32_t total_in_pkt;
    uint32_t total_out_pkt;
    uint64_t total_in_bytes;
    uint64_t total_out_bytes;
} dijun_sla_minet_event_t;

typedef struct dijun_sla_miwill_options {
    char miw_iface[DIJUN_NET_SLA_MAX_IFNAME];
    uint8_t enable; /* 0, 1, or DIJUN_MIWILL_ENABLE_UNSET (0xFF) */
    char mode[DIJUN_NET_SLA_MAX_MODE];
    uint8_t has_gw_addr;
    uint8_t gw_addr[DIJUN_MIWILL_ETH_ALEN];
    char port_5g[DIJUN_NET_SLA_MAX_IFNAME];
    char port_24g[DIJUN_NET_SLA_MAX_IFNAME];
} dijun_sla_miwill_options_t;

typedef struct dijun_sla_miwill_event {
    uint8_t has_ip;
    uint8_t has_reset;
    uint32_t gw_ipv4_be;
    uint8_t reset_reason;
} dijun_sla_miwill_event_t;

/* Injectable Netlink / procfs transport for 100% deterministic host testing */
typedef struct dijun_sla_nl_transport {
    void *ctx;
    int (*genl_resolve)(void *ctx, const char *family_name, uint16_t *family_id_out);
    int (*genl_transact)(void *ctx, uint16_t family_id,
                         const uint8_t *req_buf, size_t req_len,
                         uint8_t *resp_buf, size_t resp_cap, size_t *resp_len_out);
    int (*sla_write)(void *ctx, const char *proc_dir, const char *cmd, size_t cmd_len);
    int (*sla_read_u64)(void *ctx, const char *proc_dir, const char *leaf, uint64_t *val_out);
} dijun_sla_nl_transport_t;

typedef struct dijun_sla_policy {
    uint8_t enabled;
    uint8_t screen_off_icmp_guard;
    uint8_t dual_link_allowed;
    uint8_t use_embedded_minet; /* 0: minet_genl, 1: miwill_genl MINET_CMD_SET */
    uint8_t has_gw_addr;
    uint8_t gw_addr[DIJUN_MIWILL_ETH_ALEN];
    char miwill_iface[DIJUN_NET_SLA_MAX_IFNAME];
    char miwill_mode[DIJUN_NET_SLA_MAX_MODE];
    char port_5g[DIJUN_NET_SLA_MAX_IFNAME];
    char port_24g[DIJUN_NET_SLA_MAX_IFNAME];
    char sla_proc_dir[DIJUN_NET_SLA_MAX_PATH];
    uint32_t game_uid_cnt;
    uint32_t game_uids[DIJUN_NET_SLA_MAX_GAME_UIDS];
    uint32_t sla_port_cnt;
    uint16_t sla_ports[DIJUN_NET_SLA_MAX_SLA_PORTS];
    uint32_t min_sleep_guard_ms;
    uint32_t max_wake_events_window;
} dijun_sla_policy_t;

typedef struct dijun_sla_status_snapshot {
    uint32_t state;
    uint8_t screen_on;
    uint8_t dual_link_requested;
    uint8_t dual_link_active;
    uint8_t icmp_guard_active;
    uint32_t active_game_uid_cnt;
    uint32_t active_game_uids[DIJUN_NET_SLA_MAX_GAME_UIDS];
    int32_t last_miicmp_err;
    int32_t last_minet_err;
    int32_t last_miwill_err;
    int32_t last_sla_err;
    uint64_t monotonic_high_water_ns;
    uint64_t last_transition_ns;
    uint64_t screen_off_duration_ns;
    uint64_t transitions;
    uint64_t clock_rollbacks;
    uint64_t icmp_unreach_events;
    uint64_t minet_notify_events;
    uint64_t miwill_reset_events;
    uint64_t sleep_wake_alerts;
    uint64_t early_wake_events;
    uint64_t sla_total_bytes;
} dijun_sla_status_snapshot_t;

_Static_assert(sizeof(dijun_sla_status_snapshot_t) <= DIJUN_NET_SLA_UDS_MAX_PAYLOAD,
               "status snapshot exceeds UDS payload limit");

typedef struct dijun_sla_fsm dijun_sla_fsm_t;
typedef struct dijun_sla_uds_server dijun_sla_uds_server_t;

typedef struct dijun_sla_uds_cfg {
    char sock_path[DIJUN_NET_SLA_MAX_PATH];
    mode_t sock_mode;                   /* strictly 0600, 0660, or 0666 */
    uid_t admin_uid;                    /* authorized caller UID (0 is always allowed) */
    uint32_t client_idle_timeout_ms;    /* per-I/O idle limit, default 1000 */
    uint32_t max_request_lifetime_ms;   /* hard total deadline, default 2000 */
    uint32_t max_clients_per_unpriv_uid;/* per non-priv UID cap, default 4 */
    uint32_t max_poll_wait_ms;          /* capped poll interval, default 50 */
} dijun_sla_uds_cfg_t;

enum dijun_sla_nl_listener_kind {
    DIJUN_SLA_NL_LISTEN_MIICMP = 1,
    DIJUN_SLA_NL_LISTEN_MINET = 2,
    DIJUN_SLA_NL_LISTEN_MIWILL = 3
};

/* ---- Path & safe file helpers (net_sla_path.c) ---- */
int dijun_sla_close_fd(int *fd_ptr);
int dijun_sla_validate_path(const char *path, bool allow_proc_sla);
int dijun_sla_validate_ifname(const char *ifname);
int dijun_sla_validate_gw_mac(const uint8_t mac[DIJUN_MIWILL_ETH_ALEN]);
int dijun_sla_open_parent_dirfd(const char *path, bool allow_proc_sla,
                                char *leaf_out, size_t leaf_cap);
int dijun_sla_verify_parent_unchanged(const char *path, bool allow_proc_sla,
                                      int expected_parent_dirfd);
int dijun_sla_read_file_safe(const char *path, bool allow_proc_sla,
                             uint8_t *buf, size_t buf_cap, size_t *out_len);
int dijun_sla_write_file_safe(const char *path, bool allow_proc_sla,
                              const uint8_t *buf, size_t len);
int dijun_sla_chmod_socket_safe(int parent_dirfd, const char *leaf,
                                const char *full_path, mode_t mode);
int dijun_sla_policy_init_default(dijun_sla_policy_t *policy);
int dijun_sla_policy_parse_json(const char *json, size_t json_len,
                                dijun_sla_policy_t *out_policy);
int dijun_sla_policy_load_file(const char *path, dijun_sla_policy_t *out_policy);

/* ---- Real Netlink codec & kernel adapter (net_sla_nl.c) ---- */
int dijun_sla_nl_default_transport(dijun_sla_nl_transport_t *out_tp);
int dijun_sla_nl_open_mcgrp_listener(const char *family_name, const char *mcgrp_name);
int dijun_sla_encode_genl_getfamily(uint32_t seq, uint32_t pid,
                                    const char *family_name,
                                    uint8_t *buf, size_t cap, size_t *len_out);
int dijun_sla_decode_genl_getfamily_resp(const uint8_t *buf, size_t len,
                                         uint16_t *family_id_out);
int dijun_sla_encode_miicmp_toggle(uint16_t family_id, uint32_t seq, uint32_t pid,
                                   bool enable,
                                   uint8_t *buf, size_t cap, size_t *len_out);
int dijun_sla_decode_miicmp_event(const uint8_t *buf, size_t len,
                                  dijun_sla_miicmp_event_t *evt_out);
int dijun_sla_encode_minet_set_app(uint16_t family_id, uint32_t seq, uint32_t pid,
                                   bool embedded_in_miwill, uint16_t opt,
                                   const uint32_t *uids, uint32_t uid_cnt,
                                   uint8_t *buf, size_t cap, size_t *len_out);
int dijun_sla_decode_minet_notify(const uint8_t *buf, size_t len,
                                  dijun_sla_minet_event_t *evt_out);
int dijun_sla_encode_miwill_options_set(uint16_t family_id, uint32_t seq, uint32_t pid,
                                        const dijun_sla_miwill_options_t *opts,
                                        uint8_t *buf, size_t cap, size_t *len_out);
int dijun_sla_decode_miwill_event(const uint8_t *buf, size_t len,
                                  dijun_sla_miwill_event_t *evt_out);
int dijun_sla_encode_sla_config_cmd(const char *key, const char *val,
                                    char *out, size_t cap, size_t *len_out);
int dijun_sla_parse_sla_stats_header(const uint8_t *buf, size_t len,
                                     uint32_t *total_out, uint32_t *cur_idx_out);
int dijun_sla_send_miicmp_toggle(const dijun_sla_nl_transport_t *tp, bool enable);
int dijun_sla_send_minet_set_app(const dijun_sla_nl_transport_t *tp,
                                 bool embedded_in_miwill, uint16_t opt,
                                 const uint32_t *uids, uint32_t uid_cnt);
int dijun_sla_send_miwill_options(const dijun_sla_nl_transport_t *tp,
                                  const dijun_sla_miwill_options_t *opts);
int dijun_sla_send_sla_cmd(const dijun_sla_nl_transport_t *tp,
                           const char *proc_dir, const char *cmd);
int dijun_sla_read_sla_total_bytes(const dijun_sla_nl_transport_t *tp,
                                   const char *proc_dir, const char *iface,
                                   uint64_t *bytes_out);

/* ---- FSM policy controller (net_sla_fsm.c) ---- */
uint64_t dijun_sla_sat_add_u64(uint64_t a, uint64_t b);
uint64_t dijun_sla_sat_sub_u64(uint64_t a, uint64_t b);
uint64_t dijun_sla_now_monotonic_ns(void);
dijun_sla_fsm_t *dijun_sla_fsm_create(const dijun_sla_policy_t *policy,
                                      const dijun_sla_nl_transport_t *tp,
                                      uint64_t initial_now_ns);
void dijun_sla_fsm_destroy(dijun_sla_fsm_t *fsm);
int dijun_sla_fsm_set_screen(dijun_sla_fsm_t *fsm, bool screen_on, uint64_t now_ns);
int dijun_sla_fsm_game_add(dijun_sla_fsm_t *fsm, uint32_t target_uid, uint64_t now_ns);
int dijun_sla_fsm_game_del(dijun_sla_fsm_t *fsm, uint32_t target_uid, uint64_t now_ns);
int dijun_sla_fsm_game_clear(dijun_sla_fsm_t *fsm, uint64_t now_ns);
int dijun_sla_fsm_set_dual_link(dijun_sla_fsm_t *fsm, bool enable, uint64_t now_ns);
int dijun_sla_fsm_set_miwill_gw_addr(dijun_sla_fsm_t *fsm,
                                     const uint8_t gw_addr[DIJUN_MIWILL_ETH_ALEN],
                                     uint64_t now_ns);
int dijun_sla_fsm_reset(dijun_sla_fsm_t *fsm, uint64_t now_ns);
int dijun_sla_fsm_record_miicmp_event(dijun_sla_fsm_t *fsm,
                                      const dijun_sla_miicmp_event_t *evt,
                                      uint64_t now_ns);
int dijun_sla_fsm_record_minet_event(dijun_sla_fsm_t *fsm,
                                     const dijun_sla_minet_event_t *evt,
                                     uint64_t now_ns);
int dijun_sla_fsm_record_miwill_event(dijun_sla_fsm_t *fsm,
                                      const dijun_sla_miwill_event_t *evt,
                                      uint64_t now_ns);
int dijun_sla_fsm_get_status(dijun_sla_fsm_t *fsm, uint64_t now_ns,
                             dijun_sla_status_snapshot_t *out);

/* ---- Non-blocking UDS server & client (net_sla_uds.c) ---- */
int dijun_sla_uds_encode_frame(uint16_t cmd, int32_t status, uint32_t seq,
                               const uint8_t *payload, uint32_t payload_len,
                               uint8_t *out_buf, size_t out_cap, size_t *out_len);
int dijun_sla_uds_decode_hdr(const uint8_t *buf, size_t len,
                             dijun_sla_uds_hdr_t *hdr_out);
dijun_sla_uds_server_t *dijun_sla_uds_create(const dijun_sla_uds_cfg_t *cfg,
                                             dijun_sla_fsm_t *fsm);
uint32_t dijun_sla_clamp_timeout_ms(uint32_t timeout_ms);
int dijun_sla_uds_attach_nl_fd(dijun_sla_uds_server_t *srv, int fd, int kind);
int dijun_sla_uds_request_stop(dijun_sla_uds_server_t *srv);
int dijun_sla_uds_get_stop_fd(const dijun_sla_uds_server_t *srv);
int dijun_sla_uds_run(dijun_sla_uds_server_t *srv);
void dijun_sla_uds_destroy(dijun_sla_uds_server_t *srv);
int dijun_sla_uds_client_call(const char *sock_path, uint16_t cmd,
                              const uint8_t *req_payload, uint32_t req_len,
                              uint32_t timeout_ms, int32_t *status_out,
                              uint8_t *resp_payload, size_t resp_cap,
                              size_t *resp_len_out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NET_SLA_GUARD_H */
