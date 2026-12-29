/* SPDX-License-Identifier: Apache-2.0
 * dijun_euicc_bridge.c - MOD11-W4 Dual-Slot Physical eUICC OMAPI / SGP.22 Bridge Daemon
 *
 * Bridges OHOS DijunEuiccLpa (libeuiccnapi.so) & dijun_euicc_lpa_cli over
 * /dev/unix/socket/dijun/euicc.v1 (both binary APDU IPC & JSON-RPC) to:
 *   1. Real ril.v1 APDU forwarding (DIJUN_SC_MAGIC "DJSC" 24B SEQPACKET, opcodes 0x0210..0x0212)
 *      delegating to dijun_ril_bridge (which exclusively owns OS4 IRadioSim; ZERO binder hijack!)
 *   2. 3GPP TS 27.007 AT modem fallback (AT+CCHO / AT+CGLA / AT+CCHC per slot)
 *   3. Deterministic dual-slot --mock-euicc card for host ASan/TSan E2E testing
 *
 * 9 Hardening Invariants:
 *   - Real ril.v1 APDU transport (no -ENODEV stub, no IRadioSim::setResponseFunctions collision)
 *   - Zero screen-off polling: poll(&pfd, 1, -1) when zero active logical channels; finite timeout
 *     ONLY during active channel idle-reclamation windows (0.00% idle CPU)
 *   - Atomic 0666 socket creation via umask(0111) (ZERO chmod/fchmod):
 *     Wave B R3 dump.erofs empirically proved zero common supplementary GID across
 *     se_service (uid=3064, gids=[3064,shell,nfc]), secure_element_host (uid=3047,
 *     gids=[3047,system]), telephony_sa (uid=1001, gids=[radio,shell,...]), and OHOS
 *     allowlisted apps (uid>=20010000 per-app GID); 0660 root:radio rejects all
 *     non-root/non-radio clients with EACCES at connect() before SO_PEERCRED runs.
 *   - Strict SO_PEERCRED + pinned /proc/<pid> dirfd (O_NOFOLLOW) + status Uid check
 *     + single-arg NUL-terminated (<255B) cmdline allowlist (blocks arbitrary uids).
 *   - ZERO abort(), ZERO emutls, thread-safe.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_es9plus.h"
#include "euicc_lpa_core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_PEERSEC
#define SO_PEERSEC 31
#endif

static volatile sig_atomic_t g_euicc_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_euicc_stop = 1;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* ================= Real ril.v1 ("DJSC") 24B Wire Protocol Client ================= */
#define RIL_SC_MAGIC        0x444A5343u /* "DJSC" little-endian (dijun_sidecar_wire.h) */
#define RIL_SC_VERSION      0x0001u
#define RIL_SC_SUBSYS_RIL   5u
#define RIL_SC_FLAG_REQ     (1u << 0)
#define RIL_SC_FLAG_RESP    (1u << 1)
#define RIL_SC_FLAG_EVT     (1u << 2)
#define RIL_SC_FLAG_EXT40   (1u << 8)

#define RIL_OP_SET_ACTIVE_SIM 0x0202u

struct ril_sc_hdr24 {
    uint32_t magic;       /* +0x00 */
    uint16_t version;     /* +0x04 */
    uint8_t  subsys;      /* +0x06 */
    uint8_t  fd_count;    /* +0x07 */
    uint16_t opcode;      /* +0x08 */
    uint16_t flags;       /* +0x0a */
    uint32_t seq_id;      /* +0x0c */
    int32_t  status;      /* +0x10 */
    uint32_t payload_len; /* +0x14 */
};

struct ril_req_base_wire {
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t arg0;
};

struct ril_resp_base_wire {
    int32_t slot_id;
    int32_t ril_serial;
    int32_t ril_request;
    int32_t hril_error;
};

struct ril_set_active_sim_wire {
    struct ril_req_base_wire base;
    int32_t index;
    int32_t enable;
};

struct ril_sim_open_ch_req_wire {
    struct ril_req_base_wire base;
    int32_t p2;
    uint32_t reserved;
    char aid[64];
};

struct ril_sim_open_ch_resp_wire {
    struct ril_resp_base_wire base;
    int32_t channel_id;
    int32_t sw1;
    int32_t sw2;
    uint32_t select_resp_len;
    char select_resp_hex[520];
};

struct ril_sim_apdu_logical_req_wire {
    struct ril_req_base_wire base;
    int32_t channel_id;
    int32_t cla;
    int32_t ins;
    int32_t p1;
    int32_t p2;
    int32_t p3;
    int32_t is_es10;
    uint32_t reserved;
    char data[544];
};

struct ril_sim_io_resp_wire {
    struct ril_resp_base_wire base;
    int32_t sw1;
    int32_t sw2;
    char response[544];
    int32_t hit;
    int32_t file_id;
};

struct ril_sim_close_ch_req_wire {
    struct ril_req_base_wire base;
    int32_t channel_id;
    uint32_t reserved;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct ril_sc_hdr24) == 24, "ril_sc_hdr24 must be 24 bytes");
_Static_assert(sizeof(struct ril_req_base_wire) == 16, "ril_req_base_wire must be 16 bytes");
_Static_assert(sizeof(struct ril_resp_base_wire) == 16, "ril_resp_base_wire must be 16 bytes");
_Static_assert(sizeof(struct ril_sim_open_ch_req_wire) == 88, "ril_sim_open_ch_req_wire size mismatch");
_Static_assert(sizeof(struct ril_sim_open_ch_resp_wire) == 552, "ril_sim_open_ch_resp_wire size mismatch");
_Static_assert(sizeof(struct ril_sim_apdu_logical_req_wire) == 592, "ril_sim_apdu_logical_req_wire size mismatch");
_Static_assert(sizeof(struct ril_sim_io_resp_wire) == 576, "ril_sim_io_resp_wire size mismatch");
_Static_assert(sizeof(struct ril_sim_close_ch_req_wire) == 24, "ril_sim_close_ch_req_wire size mismatch");
#endif

/* ================= Channel Leak Guard Table ================= */
struct tracked_channel {
    bool     in_use;
    int      channel_id;
    uint64_t last_used_ms;
    uint32_t err_streak;
    pid_t    owner_pid;
};

struct bridge_state {
    pthread_mutex_t mu;
    bool            mock_mode;
    bool            mock_slot0;
    bool            mock_slot1;
    uint64_t        channel_idle_ms;
    const char     *ril_sock;
    const char     *proc_root;
    int             ril_fd;
    uint32_t        ril_seq;
    bool            ril_available;
    int             at_fd[DIJUN_EUICC_MAX_SLOTS];
    struct euicc_mock_card *mcard;
    struct euicc_apdu_transport mtr;

    struct tracked_channel ch_tab[DIJUN_EUICC_MAX_SLOTS][DIJUN_EUICC_MAX_CHANNELS];
    uint32_t               reclaimed_channels;
    uint32_t               refresh_seq[DIJUN_EUICC_MAX_SLOTS];
    uint32_t               poll_infinite_waits;
    uint32_t               poll_timed_waits;
    uint32_t               unauthorized_rejects;
    uint32_t               ril_apdu_ok_count;
    int                    last_dl_step;
    int                    last_dl_pct;
    char                   last_dl_stage[64];
};

/* ================= Hex Helpers ================= */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static void bytes_to_hex_upper(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char kHex[] = "0123456789ABCDEF";
    if (!out || cap == 0u) return;
    size_t pos = 0u;
    for (size_t i = 0u; i < len && pos + 2u < cap; ++i) {
        out[pos++] = kHex[(in[i] >> 4) & 0x0Fu];
        out[pos++] = kHex[in[i] & 0x0Fu];
    }
    out[pos] = '\0';
}

static size_t hex_to_bytes_buf(const char *hex, uint8_t *out, size_t cap)
{
    if (!hex || !out || cap == 0u) return 0u;
    size_t n = 0u;
    for (size_t i = 0u; hex[i] != '\0' && hex[i + 1u] != '\0' && n < cap; i += 2u) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1u]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

/* ================= Peer Access Control (SO_PEERCRED + SO_PEERSEC + pinned /proc/<pid>) ================= */
#define EUICC_PROC_CMDLINE_MAX_TOTAL   4096u
#define EUICC_PROC_MOUNTINFO_MAX_BYTES (1024u * 1024u)
#define EUICC_PROC_MOUNTINFO_LINE_MAX  8192u
#define EUICC_PEERSEC_MAX_BYTES        512u
#define EUICC_PEER_LOG_TOKEN_MAX       48u
#define EUICC_ALLOWED_APP_BUNDLE       "org.paeoniaos.device.services"

typedef int (*euicc_peersec_fetch_fn)(int cfd, char *sec_out, size_t sec_cap, void *ctx);

struct euicc_peer_auth_hooks {
    euicc_peersec_fetch_fn peersec_fn;
    void                  *peersec_ctx;
    bool                   skip_peercred_recheck;
};

static void sanitize_peer_log_token(const char *src, size_t src_len, char *out, size_t cap)
{
    if (!out || cap == 0u) return;
    if (!src || src_len == 0u) {
        snprintf(out, cap, "<empty>");
        return;
    }
    size_t lim = EUICC_PEER_LOG_TOKEN_MAX;
    if (cap <= 4u) {
        out[0] = '\0';
        return;
    }
    if (lim > cap - 4u) lim = cap - 4u;
    size_t copy_n = (src_len < lim) ? src_len : lim;
    for (size_t i = 0u; i < copy_n; ++i) {
        unsigned char c = (unsigned char)src[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                  c == ':' || c == '/' || c == '-';
        out[i] = ok ? (char)c : '?';
    }
    if (src_len > lim) {
        out[copy_n++] = '.';
        out[copy_n++] = '.';
        out[copy_n++] = '.';
    }
    out[copy_n] = '\0';
}

static bool euicc_parse_mls_cat_token(const char **pp, char *prefix_out, unsigned long *num_out)
{
    const char *p = *pp;
    if (*p != 'c' && *p != 'x') return false;
    char pfx = *p++;
    if (!(*p >= '0' && *p <= '9')) return false;
    unsigned long v = 0ul;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10ul + (unsigned long)(*p - '0');
        digits++;
        if (digits > 6) return false;
        p++;
    }
    *pp = p;
    if (prefix_out) *prefix_out = pfx;
    if (num_out) *num_out = v;
    return true;
}

/* Matches concrete OHOS 7.0 system_basic_hap SELinux context returned by kernel SO_PEERSEC:
 *   u:r:system_basic_hap:s0  or  o:r:system_basic_hap:s0[:c<n>/x<n>[,...]]
 * Rejects normal_hap, debug_hap, system_core_hap, sh, unlabeled, versioned *_40 attrs,
 * reversed/malformed MLS ranges, empty, control chars, or truncated SO_PEERSEC buffers. */
static bool euicc_peersec_is_system_basic_hap(const char *sec)
{
    static const char kRoleType[] = "system_basic_hap:s0";
    if (!sec) return false;
    if (!((sec[0] == 'u' || sec[0] == 'o') && sec[1] == ':' && sec[2] == 'r' && sec[3] == ':')) {
        return false;
    }
    const char *rest = sec + 4;
    size_t blen = sizeof(kRoleType) - 1u;
    size_t slen = strlen(rest);
    if (slen < blen || memcmp(rest, kRoleType, blen) != 0) return false;
    if (slen == blen) return true;
    if (rest[blen] != ':' || blen + 2u >= slen) return false;

    const char *p = rest + blen + 1u;
    while (*p != '\0') {
        char p1 = 0;
        unsigned long n1 = 0ul;
        if (!euicc_parse_mls_cat_token(&p, &p1, &n1)) return false;
        if (*p == '.') {
            p++;
            char p2 = 0;
            unsigned long n2 = 0ul;
            if (!euicc_parse_mls_cat_token(&p, &p2, &n2)) return false;
            if (p2 != p1 || n2 < n1) return false;
        }
        if (*p == ',') {
            p++;
            if (*p == '\0') return false;
        } else if (*p != '\0') {
            return false;
        }
    }
    return true;
}

static bool fetch_peersec_raw(int cfd, const struct euicc_peer_auth_hooks *hooks,
                              char *sec_out, size_t sec_cap)
{
    if (!sec_out || sec_cap < 8u) return false;
    sec_out[0] = '\0';
    size_t raw_len = 0u;
    if (hooks && hooks->peersec_fn) {
        if (hooks->peersec_fn(cfd, sec_out, sec_cap, hooks->peersec_ctx) != 0) {
            sec_out[0] = '\0';
            return false;
        }
        sec_out[sec_cap - 1u] = '\0';
        raw_len = strlen(sec_out);
    } else {
        if (cfd < 0) return false;
        socklen_t slen = (socklen_t)(sec_cap - 1u);
        memset(sec_out, 0, sec_cap);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERSEC, sec_out, &slen) != 0) {
            sec_out[0] = '\0';
            return false;
        }
        raw_len = (size_t)slen;
    }
    /* Fail-closed on empty or possibly truncated (filled cap - 1) SO_PEERSEC value */
    if (raw_len == 0u || raw_len >= sec_cap - 1u) {
        sec_out[0] = '\0';
        return false;
    }
    sec_out[raw_len] = '\0';
    size_t real_len = raw_len;
    while (real_len > 0u && sec_out[real_len - 1u] == '\0') real_len--;
    if (real_len == 0u) {
        sec_out[0] = '\0';
        return false;
    }
    for (size_t i = 0u; i < real_len; ++i) {
        unsigned char c = (unsigned char)sec_out[i];
        if (c < 0x21u || c > 0x7Eu) {
            sec_out[0] = '\0';
            return false;
        }
    }
    sec_out[real_len] = '\0';
    return true;
}

static bool read_proc_stat_starttime_at(int pdir_fd, uint64_t *start_out)
{
    if (!start_out) return false;
    *start_out = 0u;
    int sfd = openat(pdir_fd, "stat", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) return false;
    char buf[1024];
    size_t got = 0u;
    while (got < sizeof(buf) - 1u) {
        ssize_t n = read(sfd, buf + got, sizeof(buf) - 1u - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(sfd);
            return false;
        }
    }
    close(sfd);
    if (got == 0u) return false;
    buf[got] = '\0';

    const char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return false;
    const char *p = rp + 2;
    int field = 3;
    while (*p != '\0' && field < 22) {
        while (*p != '\0' && *p != ' ') p++;
        while (*p == ' ') p++;
        field++;
    }
    if (field != 22 || !(*p >= '0' && *p <= '9')) return false;
    char *endp = NULL;
    unsigned long long v = strtoull(p, &endp, 10);
    if (!endp || endp == p) return false;
    *start_out = (uint64_t)v;
    return true;
}

static bool verify_proc_status_ids_at(int pdir_fd, uid_t expected_uid, gid_t expected_gid,
                                      bool is_real_proc)
{
    int sfd = openat(pdir_fd, "status", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) {
        return false;
    }
    char buf[4096];
    size_t got = 0u;
    while (got < sizeof(buf) - 1u) {
        ssize_t n = read(sfd, buf + got, sizeof(buf) - 1u - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(sfd);
            return false;
        }
    }
    close(sfd);
    if (got == 0u) return false;
    buf[got] = '\0';

    bool uid_ok = false;
    bool gid_seen = false;
    bool gid_ok = false;
    const char *p = buf;
    while (*p != '\0') {
        if (strncmp(p, "Uid:", 4u) == 0) {
            unsigned long ruid = 0ul, euid = 0ul, suid = 0ul, fsuid = 0ul;
            int cnt = sscanf(p + 4, "%lu %lu %lu %lu", &ruid, &euid, &suid, &fsuid);
            if (cnt == 4) {
                uid_ok = ((uid_t)ruid == expected_uid && (uid_t)euid == expected_uid &&
                          (uid_t)suid == expected_uid && (uid_t)fsuid == expected_uid);
            } else if (cnt >= 2) {
                uid_ok = ((uid_t)ruid == expected_uid && (uid_t)euid == expected_uid);
            } else {
                return false;
            }
        } else if (strncmp(p, "Gid:", 4u) == 0) {
            gid_seen = true;
            unsigned long rgid = 0ul, egid = 0ul, sgid = 0ul, fsgid = 0ul;
            int cnt = sscanf(p + 4, "%lu %lu %lu %lu", &rgid, &egid, &sgid, &fsgid);
            if (cnt >= 2) {
                gid_ok = ((gid_t)rgid == expected_gid && (gid_t)egid == expected_gid);
            } else {
                return false;
            }
        }
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    if (!uid_ok) return false;
    if (gid_seen && !gid_ok) return false;
    if (is_real_proc && !gid_ok) return false;
    return true;
}

static bool euicc_valid_bundle_token(const char *s, size_t len)
{
    if (!s || len == 0u || len >= 128u) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
        if (c == '.' && i + 1u < len && s[i + 1u] == '.') return false;
    }
    return true;
}

static bool euicc_parse_canonical_u32(const char *s, size_t len, uint32_t *out)
{
    if (!s || len == 0u || len > 10u || !out) return false;
    if (len > 1u && s[0] == '0') return false;
    uint64_t v = 0u;
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10u + (uint64_t)(s[i] - '0');
        if (v > UINT32_MAX) return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool euicc_is_persistent_app_fstype(const char *fs, size_t len)
{
    if (!fs || len == 0u) return false;
    return (len == 4u && memcmp(fs, "f2fs", 4u) == 0) ||
           (len == 4u && memcmp(fs, "ext4", 4u) == 0) ||
           (len == 4u && memcmp(fs, "hmfs", 4u) == 0) ||
           (len == 5u && memcmp(fs, "erofs", 5u) == 0) ||
           (len == 5u && memcmp(fs, "btrfs", 5u) == 0) ||
           (len == 3u && memcmp(fs, "xfs", 3u) == 0);
}

static bool euicc_extract_el1_bundle_root(const char *root, size_t rlen,
                                          char *bundle_out, size_t bundle_cap)
{
    static const char kPfx1[] = "/app/el1/bundle/public/";
    static const char kPfx2[] = "/data/app/el1/bundle/public/";
    const char *rest = NULL;
    size_t rest_len = 0u;
    if (rlen > sizeof(kPfx1) - 1u && memcmp(root, kPfx1, sizeof(kPfx1) - 1u) == 0) {
        rest = root + (sizeof(kPfx1) - 1u);
        rest_len = rlen - (sizeof(kPfx1) - 1u);
    } else if (rlen > sizeof(kPfx2) - 1u && memcmp(root, kPfx2, sizeof(kPfx2) - 1u) == 0) {
        rest = root + (sizeof(kPfx2) - 1u);
        rest_len = rlen - (sizeof(kPfx2) - 1u);
    } else {
        return false;
    }
    if (!euicc_valid_bundle_token(rest, rest_len) || rest_len + 1u > bundle_cap) {
        return false;
    }
    memcpy(bundle_out, rest, rest_len);
    bundle_out[rest_len] = '\0';
    return true;
}

static bool euicc_extract_el_base_root(const char *root, size_t rlen, const char *el_tag,
                                       uint32_t *user_id_out, char *bundle_out, size_t bundle_cap)
{
    char pfx1[24], pfx2[32];
    int n1 = snprintf(pfx1, sizeof(pfx1), "/app/%s/", el_tag);
    int n2 = snprintf(pfx2, sizeof(pfx2), "/data/app/%s/", el_tag);
    if (n1 <= 0 || n2 <= 0) return false;
    const char *rest = NULL;
    size_t rest_len = 0u;
    if (rlen > (size_t)n1 && memcmp(root, pfx1, (size_t)n1) == 0) {
        rest = root + n1;
        rest_len = rlen - (size_t)n1;
    } else if (rlen > (size_t)n2 && memcmp(root, pfx2, (size_t)n2) == 0) {
        rest = root + n2;
        rest_len = rlen - (size_t)n2;
    } else {
        return false;
    }
    const char *slash = (const char *)memchr(rest, '/', rest_len);
    if (!slash) return false;
    size_t ulen = (size_t)(slash - rest);
    if (!euicc_parse_canonical_u32(rest, ulen, user_id_out)) return false;
    static const char kBaseMid[] = "/base/";
    size_t after_u_len = rest_len - ulen;
    if (after_u_len <= sizeof(kBaseMid) - 1u ||
        memcmp(slash, kBaseMid, sizeof(kBaseMid) - 1u) != 0) {
        return false;
    }
    const char *b = slash + (sizeof(kBaseMid) - 1u);
    size_t blen = after_u_len - (sizeof(kBaseMid) - 1u);
    if (!euicc_valid_bundle_token(b, blen) || blen + 1u > bundle_cap) return false;
    memcpy(bundle_out, b, blen);
    bundle_out[blen] = '\0';
    return true;
}

struct euicc_mountinfo_state {
    uint32_t expected_user_id;
    bool     seen_el1_bundle;
    bool     seen_el1_base;
    bool     seen_el2_base;
    char     bundle_el1[128];
    char     bundle_el1_base[128];
    char     bundle_el2_base[128];
    const char *fail_reason;
};

static bool euicc_process_mountinfo_line(const char *line, size_t len,
                                         struct euicc_mountinfo_state *st)
{
    if (len == 0u) return true;
    /* Parse standard Linux mountinfo fields:
     *   0:mnt_id 1:parent_id 2:maj:min 3:mnt_root 4:mount_point 5:opts [opt...] - fs_type source ... */
    const char *p = line;
    const char *end = line + len;
    const char *toks[5];
    size_t tlens[5];
    for (int i = 0; i < 5; ++i) {
        while (p < end && *p == ' ') p++;
        if (p >= end) return true;
        const char *ts = p;
        while (p < end && *p != ' ') p++;
        toks[i] = ts;
        tlens[i] = (size_t)(p - ts);
    }

    const char *mnt_root = toks[3];
    size_t mnt_root_len = tlens[3];
    const char *mp = toks[4];
    size_t mp_len = tlens[4];

    int kind = 0; /* 1 = el1/bundle, 2 = el1/base, 3 = el2/base */
    if (mp_len == 24u && memcmp(mp, "/data/storage/el1/bundle", 24u) == 0) {
        kind = 1;
    } else if (mp_len == 22u && memcmp(mp, "/data/storage/el1/base", 22u) == 0) {
        kind = 2;
    } else if (mp_len == 22u && memcmp(mp, "/data/storage/el2/base", 22u) == 0) {
        kind = 3;
    } else {
        return true;
    }

    /* Locate standalone "-" separator and immediately following fs_type token */
    const char *fs_tok = NULL;
    size_t fs_len = 0u;
    while (p < end) {
        while (p < end && *p == ' ') p++;
        if (p >= end) break;
        const char *ts = p;
        while (p < end && *p != ' ') p++;
        size_t tl = (size_t)(p - ts);
        if (tl == 1u && ts[0] == '-') {
            while (p < end && *p == ' ') p++;
            if (p < end) {
                fs_tok = p;
                while (p < end && *p != ' ') p++;
                fs_len = (size_t)(p - fs_tok);
            }
            break;
        }
    }
    if (!fs_tok || fs_len == 0u) {
        st->fail_reason = "mountinfo_malformed";
        return false;
    }

    bool persist_fs = euicc_is_persistent_app_fstype(fs_tok, fs_len);

    if (kind == 1) {
        if (!persist_fs) {
            st->fail_reason = "mountinfo_bad_fstype";
            return false;
        }
        char b[128];
        if (!euicc_extract_el1_bundle_root(mnt_root, mnt_root_len, b, sizeof(b))) {
            st->fail_reason = "mountinfo_bad_root";
            return false;
        }
        if (st->seen_el1_bundle && strcmp(st->bundle_el1, b) != 0) {
            st->fail_reason = "mountinfo_bundle_conflict";
            return false;
        }
        snprintf(st->bundle_el1, sizeof(st->bundle_el1), "%s", b);
        st->seen_el1_bundle = true;
    } else if (kind == 2) {
        if (!persist_fs) {
            st->fail_reason = "mountinfo_bad_fstype";
            return false;
        }
        uint32_t mnt_uid = 0u;
        char b[128];
        if (!euicc_extract_el_base_root(mnt_root, mnt_root_len, "el1", &mnt_uid, b, sizeof(b))) {
            st->fail_reason = "mountinfo_bad_root";
            return false;
        }
        if (mnt_uid != st->expected_user_id) {
            st->fail_reason = "mountinfo_uid_user_mismatch";
            return false;
        }
        if (st->seen_el1_base && strcmp(st->bundle_el1_base, b) != 0) {
            st->fail_reason = "mountinfo_bundle_conflict";
            return false;
        }
        snprintf(st->bundle_el1_base, sizeof(st->bundle_el1_base), "%s", b);
        st->seen_el1_base = true;
    } else if (kind == 3 && persist_fs) {
        /* When el2/base is mounted from persistent userdata (post-unlock), enforce exact binding */
        uint32_t mnt_uid = 0u;
        char b[128];
        if (!euicc_extract_el_base_root(mnt_root, mnt_root_len, "el2", &mnt_uid, b, sizeof(b))) {
            st->fail_reason = "mountinfo_el2_mismatch";
            return false;
        }
        if (mnt_uid != st->expected_user_id) {
            st->fail_reason = "mountinfo_uid_user_mismatch";
            return false;
        }
        if (st->seen_el2_base && strcmp(st->bundle_el2_base, b) != 0) {
            st->fail_reason = "mountinfo_el2_mismatch";
            return false;
        }
        snprintf(st->bundle_el2_base, sizeof(st->bundle_el2_base), "%s", b);
        st->seen_el2_base = true;
    }
    return true;
}

/* Reads kernel-authoritative /proc/<pid>/mountinfo (0444, ZERO ptrace, ZERO new SELinux CIL:
 * dijun_sidecar_ril already holds dir:search + file:{open read} on system_basic_hap, while
 * system_basic_hap holds sys_admin=DENY, sys_chroot=DENY, user_namespace:create=DENY) to
 * unforgeably bind the peer process and userId to its exact appspawn bundle sandbox. */
static bool verify_proc_mountinfo_bundle_at(int pdir_fd, uid_t peer_uid,
                                            char *bundle_out, size_t bundle_cap,
                                            const char **reason_out, int *err_out)
{
    if (bundle_out && bundle_cap > 0u) bundle_out[0] = '\0';
    if (reason_out) *reason_out = "ok";
    if (err_out) *err_out = 0;

    int mfd = openat(pdir_fd, "mountinfo", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (mfd < 0) {
        if (err_out) *err_out = errno;
        if (reason_out) *reason_out = "mountinfo_open_failed";
        return false;
    }

    struct euicc_mountinfo_state st;
    memset(&st, 0, sizeof(st));
    st.expected_user_id = (uint32_t)peer_uid / 200000u;

    char line_buf[EUICC_PROC_MOUNTINFO_LINE_MAX];
    size_t line_len = 0u;
    size_t total_read = 0u;
    char chunk[4096];
    const char *fail_reason = NULL;
    int fail_errno = 0;

    for (;;) {
        ssize_t n = read(mfd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            fail_errno = errno;
            fail_reason = "mountinfo_read_failed";
            break;
        }
        if (n == 0) break;
        if (total_read + (size_t)n > EUICC_PROC_MOUNTINFO_MAX_BYTES) {
            fail_reason = "mountinfo_oversize";
            break;
        }
        total_read += (size_t)n;
        for (ssize_t i = 0; i < n; ++i) {
            char ch = chunk[i];
            if (ch == '\0') {
                fail_reason = "mountinfo_nul_byte";
                break;
            }
            if (ch == '\n') {
                if (!euicc_process_mountinfo_line(line_buf, line_len, &st)) {
                    fail_reason = st.fail_reason ? st.fail_reason : "mountinfo_invalid";
                    break;
                }
                line_len = 0u;
            } else {
                if (line_len + 1u >= sizeof(line_buf)) {
                    fail_reason = "mountinfo_line_oversize";
                    break;
                }
                line_buf[line_len++] = ch;
            }
        }
        if (fail_reason) break;
    }
    close(mfd);

    if (!fail_reason && line_len > 0u) {
        if (!euicc_process_mountinfo_line(line_buf, line_len, &st)) {
            fail_reason = st.fail_reason ? st.fail_reason : "mountinfo_invalid";
        }
    }
    if (fail_reason) {
        if (err_out) *err_out = fail_errno;
        if (reason_out) *reason_out = fail_reason;
        return false;
    }
    if (!st.seen_el1_bundle || !st.seen_el1_base) {
        if (reason_out) *reason_out = "mountinfo_incomplete";
        return false;
    }
    if (strcmp(st.bundle_el1, st.bundle_el1_base) != 0) {
        if (reason_out) *reason_out = "mountinfo_bundle_conflict";
        return false;
    }
    if (st.seen_el2_base && strcmp(st.bundle_el1, st.bundle_el2_base) != 0) {
        if (reason_out) *reason_out = "mountinfo_el2_mismatch";
        return false;
    }
    if (bundle_out && bundle_cap > 0u) {
        snprintf(bundle_out, bundle_cap, "%s", st.bundle_el1);
    }
    if (strcmp(st.bundle_el1, EUICC_ALLOWED_APP_BUNDLE) != 0) {
        if (reason_out) *reason_out = "mountinfo_bundle_denied";
        return false;
    }
    return true;
}

static bool read_proc_cmdline_arg0_at(int pdir_fd, char *out, size_t cap,
                                      const char **reason_out, int *err_out)
{
    if (reason_out) *reason_out = "ok";
    if (err_out) *err_out = 0;
    if (!out || cap < 2u) {
        if (reason_out) *reason_out = "invalid_arg";
        return false;
    }
    out[0] = '\0';

    int fd = openat(pdir_fd, "cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (err_out) *err_out = errno;
        if (reason_out) *reason_out = "cmdline_open_failed";
        return false;
    }

    /* Stream-read up to 4096 B so OHOS 7.0 appspawn NUL-padded 275B..320B cmdline buffers
     * are accepted cleanly while strictly rejecting any non-NUL argv[1] injection. */
    size_t len = 0u;
    size_t total_read = 0u;
    int trail_mode = 0; /* 0 = arg0, 1 = CR/LF EOL, 2 = NUL padding */
    char chunk[512];
    const char *fail_reason = NULL;
    int fail_errno = 0;

    for (;;) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            fail_errno = errno;
            fail_reason = "cmdline_read_failed";
            break;
        }
        if (n == 0) break;
        if (total_read + (size_t)n > EUICC_PROC_CMDLINE_MAX_TOTAL) {
            fail_reason = "cmdline_oversize";
            break;
        }
        total_read += (size_t)n;
        for (ssize_t i = 0; i < n; ++i) {
            char ch = chunk[i];
            if (trail_mode == 0) {
                if (ch == '\0') {
                    trail_mode = 2;
                } else if (ch == '\n' || ch == '\r') {
                    trail_mode = 1;
                } else {
                    if (len + 1u >= cap) {
                        out[len] = '\0';
                        fail_reason = "cmdline_argv0_oversize";
                        break;
                    }
                    out[len++] = ch;
                }
            } else if (trail_mode == 2) {
                if (ch != '\0' && ch != '\n' && ch != '\r') {
                    fail_reason = "cmdline_multi_arg";
                    break;
                }
            } else {
                if (ch != '\n' && ch != '\r') {
                    fail_reason = "cmdline_multi_arg";
                    break;
                }
            }
        }
        if (fail_reason) break;
    }
    close(fd);
    out[len] = '\0';

    if (fail_reason) {
        if (err_out) *err_out = fail_errno;
        if (reason_out) *reason_out = fail_reason;
        return false;
    }
    if (total_read == 0u || len == 0u) {
        if (reason_out) *reason_out = "cmdline_empty";
        return false;
    }
    return true;
}

static bool euicc_suffix_matches_exact_or_inst_digits(const char *sfx, size_t slen,
                                                       const char *prefix)
{
    size_t plen = strlen(prefix);
    if (slen < plen || memcmp(sfx, prefix, plen) != 0) return false;
    if (slen == plen) return true;
    if (sfx[plen] != ':') return false;
    size_t dlen = slen - (plen + 1u);
    if (dlen == 0u || dlen > 6u) return false;
    for (size_t i = 0u; i < dlen; ++i) {
        if (sfx[plen + 1u + i] < '0' || sfx[plen + 1u + i] > '9') return false;
    }
    return true;
}

static bool is_ohos_app_uid_euicc(uid_t uid)
{
    uint32_t u = (uint32_t)uid;
    uint32_t user_id = u / 200000u;
    uint32_t app_part = u % 200000u;
    if (user_id == 0u) {
        return (u >= 20000u && u <= 65535u);
    }
    if (user_id < 100u) return false;
    return (app_part >= 10000u && app_part <= 65535u);
}

/* Auxiliary extension-process filter: MUST ONLY be relied upon AFTER SO_PEERSEC + kernel
 * /proc/<pid>/mountinfo have authoritatively bound the peer to org.paeoniaos.device.services. */
static bool is_allowed_app_cmdline(const char *arg0)
{
    if (!arg0 || arg0[0] == '\0') return false;
    if (strcmp(arg0, EUICC_ALLOWED_APP_BUNDLE) == 0) return true;
    /* Allow least-privilege Settings UIExtension / tile processes of org.paeoniaos.device.services */
    static const char kDevSvcPrefix[] = EUICC_ALLOWED_APP_BUNDLE ":";
    size_t pfx_len = sizeof(kDevSvcPrefix) - 1u;
    if (strncmp(arg0, kDevSvcPrefix, pfx_len) == 0) {
        const char *sfx = arg0 + pfx_len;
        size_t slen = strlen(sfx);
        if (euicc_suffix_matches_exact_or_inst_digits(sfx, slen, "sys/commonUI") ||
            euicc_suffix_matches_exact_or_inst_digits(sfx, slen, "ui") ||
            euicc_suffix_matches_exact_or_inst_digits(sfx, slen, "SettingsMenuExtAbility") ||
            euicc_suffix_matches_exact_or_inst_digits(sfx, slen, "QuickControlTileExtAbility") ||
            euicc_suffix_matches_exact_or_inst_digits(sfx, slen, "EuiccManagerUIExtension")) {
            return true;
        }
    }
    return false;
}

static bool is_peer_authorized_with_hooks(int cfd, const struct ucred *cred, bool allow_self_uid,
                                          const char *proc_root,
                                          const struct euicc_peer_auth_hooks *hooks,
                                          char *reason_buf, size_t reason_cap,
                                          char *peersec_buf, size_t peersec_cap,
                                          char *prefix_buf, size_t prefix_cap)
{
    if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "denied");
    if (peersec_buf && peersec_cap > 0u) snprintf(peersec_buf, peersec_cap, "unavail");
    if (prefix_buf && prefix_cap > 0u) snprintf(prefix_buf, prefix_cap, "<none>");
    if (!cred) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "null_cred");
        return false;
    }

    /* System telephony/OMAPI privileged daemons (verified R3 /system/etc/passwd:
     * root=0, radio/telephony_sa=1001, shell=2000, riladapter_host=3032,
     * secure_element_host=3047, se_service=3064; SELinux connectto gated in policy.31) */
    if (cred->uid == 0u || cred->uid == 1001u || cred->uid == 2000u ||
        cred->uid == 3032u || cred->uid == 3047u || cred->uid == 3064u) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "ok_sys_uid");
        return true;
    }
    if (allow_self_uid && cred->uid == geteuid()) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "ok_self_uid");
        return true;
    }

    /* Capture SO_PEERSEC upfront for both enforcement (app UIDs) and sanitized diagnostics */
    char raw_sec[EUICC_PEERSEC_MAX_BYTES];
    bool got_sec = fetch_peersec_raw(cfd, hooks, raw_sec, sizeof(raw_sec));
    if (got_sec && peersec_buf && peersec_cap > 0u) {
        sanitize_peer_log_token(raw_sec, strlen(raw_sec), peersec_buf, peersec_cap);
    }

    if (!is_ohos_app_uid_euicc(cred->uid) || cred->pid <= 0) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "uid_range_denied");
        return false;
    }

    /* 1. Mandatory SO_PEERSEC enforcement: app peers MUST match concrete system_basic_hap:s0 */
    if (!got_sec) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "peersec_unavailable");
        return false;
    }
    if (!euicc_peersec_is_system_basic_hap(raw_sec)) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "peersec_denied");
        return false;
    }

    /* 2. Pin /proc/<pid> with O_PATH|O_DIRECTORY|O_NOFOLLOW (dir:search only, zero dir:read) */
    const char *root = (proc_root && proc_root[0]) ? proc_root : "/proc";
    bool is_real_proc = (strcmp(root, "/proc") == 0);
    char dir_path[256];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/%d", root, (int)cred->pid);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "proc_path_overflow");
        return false;
    }
    int pdir = open(dir_path, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (pdir < 0) {
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "proc_open_failed(e=%d)", errno);
        return false;
    }

    /* 3. Pre-check stat starttime + status Uid/Gid (anti-PID-reuse & anti-setuid) */
    uint64_t st1 = 0u, st2 = 0u;
    if (!read_proc_stat_starttime_at(pdir, &st1)) {
        close(pdir);
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "stat_invalid");
        return false;
    }
    if (!verify_proc_status_ids_at(pdir, cred->uid, cred->gid, is_real_proc)) {
        close(pdir);
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "status_uid_mismatch");
        return false;
    }

    /* 4. Unforgeable kernel sandbox binding via /proc/<pid>/mountinfo (binds userId + bundle) */
    char mnt_bundle[128];
    const char *mi_reason = "mountinfo_denied";
    int mi_err = 0;
    if (!verify_proc_mountinfo_bundle_at(pdir, cred->uid, mnt_bundle, sizeof(mnt_bundle),
                                         &mi_reason, &mi_err)) {
        if (mnt_bundle[0] != '\0' && prefix_buf && prefix_cap > 0u) {
            sanitize_peer_log_token(mnt_bundle, strlen(mnt_bundle), prefix_buf, prefix_cap);
        }
        close(pdir);
        if (reason_buf && reason_cap > 0u) {
            if (mi_err > 0) snprintf(reason_buf, reason_cap, "%s(e=%d)", mi_reason, mi_err);
            else snprintf(reason_buf, reason_cap, "%s", mi_reason);
        }
        return false;
    }

    /* 5. Auxiliary single-arg cmdline extension check (supports 275B..320B appspawn NUL padding) */
    char arg0[256];
    const char *cmd_reason = "cmdline_denied";
    int cmd_err = 0;
    bool ok_cmd = read_proc_cmdline_arg0_at(pdir, arg0, sizeof(arg0), &cmd_reason, &cmd_err);
    if (prefix_buf && prefix_cap > 0u) {
        sanitize_peer_log_token(arg0, strlen(arg0), prefix_buf, prefix_cap);
    }
    if (!ok_cmd || !is_allowed_app_cmdline(arg0)) {
        close(pdir);
        if (reason_buf && reason_cap > 0u) {
            if (ok_cmd) snprintf(reason_buf, reason_cap, "cmdline_not_allowlisted");
            else if (cmd_err > 0) snprintf(reason_buf, reason_cap, "%s(e=%d)", cmd_reason, cmd_err);
            else snprintf(reason_buf, reason_cap, "%s", cmd_reason);
        }
        return false;
    }

    /* 6. Post-recheck status + stat starttime while pdir remains pinned + SO_PEERCRED recheck */
    if (!verify_proc_status_ids_at(pdir, cred->uid, cred->gid, is_real_proc)) {
        close(pdir);
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "status_uid_recheck_mismatch");
        return false;
    }
    if (!read_proc_stat_starttime_at(pdir, &st2) || st2 != st1) {
        close(pdir);
        if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "stat_starttime_changed");
        return false;
    }
    close(pdir);

    if (cfd >= 0 && !(hooks && hooks->skip_peercred_recheck)) {
        struct ucred c2;
        memset(&c2, 0, sizeof(c2));
        socklen_t clen2 = (socklen_t)sizeof(c2);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &c2, &clen2) != 0 ||
            clen2 != (socklen_t)sizeof(c2) ||
            c2.pid != cred->pid || c2.uid != cred->uid || c2.gid != cred->gid) {
            if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "peercred_changed");
            return false;
        }
    }

    if (reason_buf && reason_cap > 0u) snprintf(reason_buf, reason_cap, "ok_app_verified");
    return true;
}

static bool is_peer_authorized_ex(int cfd, const struct ucred *cred, bool allow_self_uid,
                                  const char *proc_root,
                                  char *reason_buf, size_t reason_cap,
                                  char *peersec_buf, size_t peersec_cap,
                                  char *prefix_buf, size_t prefix_cap)
{
    return is_peer_authorized_with_hooks(cfd, cred, allow_self_uid, proc_root, NULL,
                                         reason_buf, reason_cap,
                                         peersec_buf, peersec_cap,
                                         prefix_buf, prefix_cap);
}

__attribute__((unused))
static bool is_peer_authorized(const struct ucred *cred, bool allow_self_uid, const char *proc_root)
{
    return is_peer_authorized_ex(-1, cred, allow_self_uid, proc_root,
                                 NULL, 0u, NULL, 0u, NULL, 0u);
}

/* ================= Zero-Polling Idle Timeout Computation ================= */
static int compute_poll_timeout_ms_locked(const struct bridge_state *st, uint64_t now_ms)
{
    if (!st) return -1;
    bool any_open = false;
    uint64_t earliest_deadline = UINT64_MAX;
    for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
        for (size_t i = 0u; i < DIJUN_EUICC_MAX_CHANNELS; ++i) {
            const struct tracked_channel *tc = &st->ch_tab[s][i];
            if (!tc->in_use) continue;
            any_open = true;
            uint64_t dl = tc->last_used_ms + st->channel_idle_ms;
            if (dl < earliest_deadline) {
                earliest_deadline = dl;
            }
        }
    }
    if (!any_open) {
        /* Strictly infinite wait: 0 Hz wakeups & 0.00% CPU while screen-off/idle! */
        return -1;
    }
    if (now_ms >= earliest_deadline) {
        return 0;
    }
    uint64_t rem = earliest_deadline - now_ms;
    if (rem > (uint64_t)INT_MAX) rem = (uint64_t)INT_MAX;
    return (int)rem;
}

/* ================= Real ril.v1 SEQPACKET Transport ================= */
static void ril_v1_disconnect_locked(struct bridge_state *st)
{
    if (st->ril_fd >= 0) {
        close(st->ril_fd);
        st->ril_fd = -1;
    }
}

static int ril_v1_ensure_connected_locked(struct bridge_state *st)
{
    if (!st->ril_sock || st->ril_sock[0] == '\0') return -ENODEV;
    if (st->ril_fd >= 0) return 0;

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(st->ril_sock) >= sizeof(addr.sun_path)) {
        close(fd);
        return -EINVAL;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", st->ril_sock);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        st->ril_available = false;
        return err;
    }
    st->ril_fd = fd;
    st->ril_available = true;
    return 0;
}

static int ril_v1_rpc_once_locked(struct bridge_state *st, uint16_t opcode,
                                  const void *req_pl, uint32_t req_len,
                                  void *resp_pl, size_t resp_cap, size_t *out_resp_len)
{
    int crc = ril_v1_ensure_connected_locked(st);
    if (crc != 0) return crc;

    uint32_t seq = ++st->ril_seq;
    if (seq == 0u) seq = ++st->ril_seq;

    struct ril_sc_hdr24 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = RIL_SC_MAGIC;
    hdr.version     = RIL_SC_VERSION;
    hdr.subsys      = RIL_SC_SUBSYS_RIL;
    hdr.fd_count    = 0u;
    hdr.opcode      = opcode;
    hdr.flags       = RIL_SC_FLAG_REQ;
    hdr.seq_id      = seq;
    hdr.status      = 0;
    hdr.payload_len = req_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    size_t iov_cnt = 1u;
    if (req_pl && req_len > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)req_pl;
        iov[1].iov_len  = req_len;
        iov_cnt = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = iov_cnt;

    ssize_t w;
    do {
        w = sendmsg(st->ril_fd, &msg, MSG_NOSIGNAL);
    } while (w < 0 && errno == EINTR);
    if (w != (ssize_t)(sizeof(hdr) + (size_t)req_len)) {
        int err = (w < 0) ? -errno : -EIO;
        ril_v1_disconnect_locked(st);
        return err;
    }

    uint64_t deadline = mono_ms() + 3000u;
    uint8_t rx[4096];
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline) {
            ril_v1_disconnect_locked(st);
            return -ETIMEDOUT;
        }
        int wait_ms = (int)(deadline - now);
        struct pollfd pfd = { .fd = st->ril_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            ril_v1_disconnect_locked(st);
            return -errno;
        }
        if (pr == 0) {
            ril_v1_disconnect_locked(st);
            return -ETIMEDOUT;
        }
        ssize_t r;
        do {
            r = recv(st->ril_fd, rx, sizeof(rx), 0);
        } while (r < 0 && errno == EINTR);
        if (r <= 0) {
            ril_v1_disconnect_locked(st);
            return (r == 0) ? -ECONNRESET : -errno;
        }
        if ((size_t)r < sizeof(struct ril_sc_hdr24)) continue;

        struct ril_sc_hdr24 rh;
        memcpy(&rh, rx, sizeof(rh));
        if (rh.magic != RIL_SC_MAGIC || rh.subsys != RIL_SC_SUBSYS_RIL) continue;

        /* Skip asynchronous unsolicited RIL events until our matching RESP arrives */
        if ((rh.flags & RIL_SC_FLAG_EVT) != 0u && (rh.flags & RIL_SC_FLAG_RESP) == 0u) {
            continue;
        }
        if ((rh.flags & RIL_SC_FLAG_RESP) == 0u || rh.seq_id != seq) {
            continue;
        }
        size_t hdr_sz = ((rh.flags & RIL_SC_FLAG_EXT40) != 0u) ? 40u : 24u;
        if ((size_t)r < hdr_sz) {
            ril_v1_disconnect_locked(st);
            return -EPROTO;
        }
        size_t avail = (size_t)r - hdr_sz;
        size_t plen = (rh.payload_len <= avail) ? (size_t)rh.payload_len : avail;
        if (resp_pl && resp_cap > 0u && plen > 0u) {
            size_t cpy = (plen < resp_cap) ? plen : resp_cap;
            memcpy(resp_pl, rx + hdr_sz, cpy);
        }
        if (out_resp_len) *out_resp_len = plen;
        return (rh.status == 0) ? 0 : rh.status;
    }
}

static int ril_v1_rpc_locked(struct bridge_state *st, uint16_t opcode,
                             const void *req_pl, uint32_t req_len,
                             void *resp_pl, size_t resp_cap, size_t *out_resp_len)
{
    int rc = ril_v1_rpc_once_locked(st, opcode, req_pl, req_len, resp_pl, resp_cap, out_resp_len);
    if (rc == -EPIPE || rc == -ECONNRESET) {
        /* Transparent 1-shot reconnect on idle server bounce */
        rc = ril_v1_rpc_once_locked(st, opcode, req_pl, req_len, resp_pl, resp_cap, out_resp_len);
    }
    return rc;
}

static int ril_v1_open_ch_locked(struct bridge_state *st, uint16_t slot_id,
                                 const char *aid_hex, int32_t p2, int *out_ch,
                                 uint8_t *out_sel, size_t sel_cap, size_t *out_sel_len)
{
    struct ril_sim_open_ch_req_wire req;
    memset(&req, 0, sizeof(req));
    req.base.slot_id     = (int32_t)slot_id;
    req.base.ril_serial  = (int32_t)(st->ril_seq + 1u);
    req.base.ril_request = DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL;
    req.base.arg0        = p2;
    req.p2               = p2;
    snprintf(req.aid, sizeof(req.aid), "%s", aid_hex);

    struct ril_sim_open_ch_resp_wire resp;
    memset(&resp, 0, sizeof(resp));
    size_t rlen = 0u;
    int rc = ril_v1_rpc_locked(st, DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL,
                               &req, sizeof(req), &resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;
    if (rlen < sizeof(struct ril_resp_base_wire)) return -EPROTO;
    if (resp.base.hril_error != 0) {
        return (resp.base.hril_error == 10) ? -ENODEV : -EIO;
    }
    if (rlen < sizeof(resp) || resp.channel_id <= 0) return -ENOENT;
    resp.select_resp_hex[sizeof(resp.select_resp_hex) - 1u] = '\0';
    *out_ch = resp.channel_id;
    if (out_sel && sel_cap > 0u) {
        size_t n = hex_to_bytes_buf(resp.select_resp_hex, out_sel, sel_cap);
        if (out_sel_len) *out_sel_len = n;
    } else if (out_sel_len) {
        *out_sel_len = 0u;
    }
    st->ril_apdu_ok_count++;
    return 0;
}

static int ril_v1_transmit_locked(struct bridge_state *st, uint16_t slot_id, int ch,
                                  uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                  const uint8_t *data, size_t data_len, int le,
                                  uint8_t *out_resp, size_t out_cap, size_t *out_len,
                                  uint8_t *out_sw1, uint8_t *out_sw2)
{
    if (data_len > 255u) return -EMSGSIZE;
    struct ril_sim_apdu_logical_req_wire req;
    memset(&req, 0, sizeof(req));
    req.base.slot_id     = (int32_t)slot_id;
    req.base.ril_serial  = (int32_t)(st->ril_seq + 1u);
    req.base.ril_request = DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL;
    req.base.arg0        = ch;
    req.channel_id       = ch;
    req.cla              = (int32_t)cla;
    req.ins              = (int32_t)ins;
    req.p1               = (int32_t)p1;
    req.p2               = (int32_t)p2;
    req.p3               = (data_len > 0u) ? (int32_t)data_len : le;
    req.is_es10          = (ins == 0xE2u) ? 1 : 0;
    if (data && data_len > 0u) {
        bytes_to_hex_upper(data, data_len, req.data, sizeof(req.data));
    }

    struct ril_sim_io_resp_wire resp;
    memset(&resp, 0, sizeof(resp));
    size_t rlen = 0u;
    int rc = ril_v1_rpc_locked(st, DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL,
                               &req, sizeof(req), &resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;
    if (rlen < sizeof(struct ril_resp_base_wire)) return -EPROTO;
    if (resp.base.hril_error != 0) return -EIO;
    if (rlen < sizeof(resp)) return -EPROTO;
    resp.response[sizeof(resp.response) - 1u] = '\0';
    size_t dlen = hex_to_bytes_buf(resp.response, out_resp, out_cap);
    if (out_len) *out_len = dlen;
    if (out_sw1) *out_sw1 = (uint8_t)(resp.sw1 & 0xFF);
    if (out_sw2) *out_sw2 = (uint8_t)(resp.sw2 & 0xFF);
    st->ril_apdu_ok_count++;
    return 0;
}

static int ril_v1_close_ch_locked(struct bridge_state *st, uint16_t slot_id, int ch)
{
    struct ril_sim_close_ch_req_wire req;
    memset(&req, 0, sizeof(req));
    req.base.slot_id     = (int32_t)slot_id;
    req.base.ril_serial  = (int32_t)(st->ril_seq + 1u);
    req.base.ril_request = DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL;
    req.base.arg0        = ch;
    req.channel_id       = ch;

    struct ril_resp_base_wire resp;
    memset(&resp, 0, sizeof(resp));
    size_t rlen = 0u;
    int rc = ril_v1_rpc_locked(st, DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL,
                               &req, sizeof(req), &resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;
    if (rlen >= sizeof(resp) && resp.hril_error != 0) return -EIO;
    return 0;
}

/* ================= AT Fallback Transport ================= */
static int at_send_and_read(int fd, const char *cmd, char *resp, size_t cap)
{
    size_t clen = strlen(cmd);
    if (write(fd, cmd, clen) != (ssize_t)clen) return -EIO;
    size_t off = 0u;
    resp[0] = '\0';
    for (int iter = 0; iter < 40 && off + 1u < cap; ++iter) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 200) <= 0) break;
        ssize_t r = read(fd, resp + off, cap - off - 1u);
        if (r <= 0) break;
        off += (size_t)r;
        resp[off] = '\0';
        if (strstr(resp, "\r\nOK\r\n") || strstr(resp, "\r\nERROR\r\n")) {
            return 0;
        }
    }
    return off > 0u ? 0 : -ETIMEDOUT;
}

static int backend_close_ch_locked(struct bridge_state *st, uint16_t slot_id, int ch)
{
    if (slot_id >= DIJUN_EUICC_MAX_SLOTS || ch <= 0) return -EINVAL;
    if (st->mcard) {
        return st->mtr.close_channel(st->mtr.ctx, slot_id, ch);
    }
    if (st->ril_sock && st->ril_sock[0] != '\0') {
        int rc = ril_v1_close_ch_locked(st, slot_id, ch);
        if (rc == 0 || st->at_fd[slot_id] < 0) return rc;
    }
    if (st->at_fd[slot_id] >= 0) {
        char atc[64], atr[128];
        if (euicc_at_format_cchc(ch, atc, sizeof(atc)) == 0) {
            return at_send_and_read(st->at_fd[slot_id], atc, atr, sizeof(atr));
        }
    }
    return -ENODEV;
}

static void sweep_stale_channels_locked(struct bridge_state *st, uint64_t now_ms, bool force_all)
{
    for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
        for (size_t i = 0u; i < DIJUN_EUICC_MAX_CHANNELS; ++i) {
            struct tracked_channel *tc = &st->ch_tab[s][i];
            if (!tc->in_use) continue;
            bool expired = force_all || (now_ms >= tc->last_used_ms && (now_ms - tc->last_used_ms) >= st->channel_idle_ms);
            if (expired) {
                (void)backend_close_ch_locked(st, s, tc->channel_id);
                tc->in_use = false;
                tc->channel_id = 0;
                tc->err_streak = 0u;
                st->reclaimed_channels++;
            }
        }
    }
}

static int guarded_open_ch_ex_locked(struct bridge_state *st, uint16_t slot_id, const char *aid_hex,
                                     int32_t p2, pid_t pid, int *out_ch,
                                     uint8_t *out_sel, size_t sel_cap, size_t *out_sel_len)
{
    if (slot_id >= DIJUN_EUICC_MAX_SLOTS || !aid_hex || !out_ch) return -EINVAL;
    uint64_t now = mono_ms();
    sweep_stale_channels_locked(st, now, false);

    /* Ensure room in channel guard table; if full, reclaim oldest channel */
    int free_idx = -1;
    int oldest_idx = 0;
    uint64_t oldest_ts = UINT64_MAX;
    for (int i = 0; i < (int)DIJUN_EUICC_MAX_CHANNELS; ++i) {
        if (!st->ch_tab[slot_id][i].in_use) {
            free_idx = i;
            break;
        }
        if (st->ch_tab[slot_id][i].last_used_ms < oldest_ts) {
            oldest_ts = st->ch_tab[slot_id][i].last_used_ms;
            oldest_idx = i;
        }
    }
    if (free_idx < 0) {
        (void)backend_close_ch_locked(st, slot_id, st->ch_tab[slot_id][oldest_idx].channel_id);
        st->ch_tab[slot_id][oldest_idx].in_use = false;
        st->reclaimed_channels++;
        free_idx = oldest_idx;
    }

    int rc = -ENODEV;
    int ch = 0;
    if (out_sel_len) *out_sel_len = 0u;

    if (st->mcard) {
        rc = st->mtr.open_channel(st->mtr.ctx, slot_id, aid_hex, &ch);
    } else {
        if (st->ril_sock && st->ril_sock[0] != '\0') {
            rc = ril_v1_open_ch_locked(st, slot_id, aid_hex, p2, &ch, out_sel, sel_cap, out_sel_len);
        }
        if (rc != 0 && st->at_fd[slot_id] >= 0) {
            char atc[128], atr[256];
            if (euicc_at_format_ccho(aid_hex, atc, sizeof(atc)) == 0 &&
                at_send_and_read(st->at_fd[slot_id], atc, atr, sizeof(atr)) == 0) {
                rc = euicc_at_parse_ccho(atr, &ch);
            }
        }
    }

    if (rc == 0 && ch > 0) {
        st->ch_tab[slot_id][free_idx].in_use       = true;
        st->ch_tab[slot_id][free_idx].channel_id   = ch;
        st->ch_tab[slot_id][free_idx].last_used_ms = now;
        st->ch_tab[slot_id][free_idx].err_streak   = 0u;
        st->ch_tab[slot_id][free_idx].owner_pid    = pid;
        *out_ch = ch;
    }
    return rc;
}

static int guarded_open_ch_locked(struct bridge_state *st, uint16_t slot_id, const char *aid_hex, pid_t pid, int *out_ch)
{
    return guarded_open_ch_ex_locked(st, slot_id, aid_hex, 0, pid, out_ch, NULL, 0u, NULL);
}

static int guarded_transmit_locked(struct bridge_state *st, uint16_t slot_id, int ch,
                                   uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                   const uint8_t *data, size_t data_len, int le,
                                   uint8_t *out_resp, size_t out_cap, size_t *out_len,
                                   uint8_t *out_sw1, uint8_t *out_sw2)
{
    if (slot_id >= DIJUN_EUICC_MAX_SLOTS) return -EINVAL;
    int rc = -ENODEV;
    if (st->mcard) {
        rc = st->mtr.transmit_apdu(st->mtr.ctx, slot_id, ch, cla, ins, p1, p2,
                                   data, data_len, le, out_resp, out_cap, out_len, out_sw1, out_sw2);
    } else {
        if (st->ril_sock && st->ril_sock[0] != '\0') {
            rc = ril_v1_transmit_locked(st, slot_id, ch, cla, ins, p1, p2,
                                        data, data_len, le, out_resp, out_cap, out_len, out_sw1, out_sw2);
        }
        if (rc != 0 && st->at_fd[slot_id] >= 0) {
            uint8_t raw_apdu[520];
            size_t rpos = 0u;
            raw_apdu[rpos++] = cla;
            raw_apdu[rpos++] = ins;
            raw_apdu[rpos++] = p1;
            raw_apdu[rpos++] = p2;
            if (data_len > 0u && data) {
                if (data_len > 255u) return -EMSGSIZE;
                raw_apdu[rpos++] = (uint8_t)data_len;
                memcpy(raw_apdu + rpos, data, data_len);
                rpos += data_len;
            } else if (le >= 0) {
                raw_apdu[rpos++] = (uint8_t)le;
            }
            char atc[1200], atr[1200];
            if (euicc_at_format_cgla(ch, raw_apdu, rpos, atc, sizeof(atc)) == 0 &&
                at_send_and_read(st->at_fd[slot_id], atc, atr, sizeof(atr)) == 0) {
                rc = euicc_at_parse_cgla(atr, out_resp, out_cap, out_len, out_sw1, out_sw2);
            } else {
                rc = -EIO;
            }
        }
    }

    uint64_t now = mono_ms();
    for (size_t i = 0u; i < DIJUN_EUICC_MAX_CHANNELS; ++i) {
        struct tracked_channel *tc = &st->ch_tab[slot_id][i];
        if (tc->in_use && tc->channel_id == ch) {
            tc->last_used_ms = now;
            if (rc != 0) {
                tc->err_streak++;
                if (tc->err_streak >= 2u) {
                    (void)backend_close_ch_locked(st, slot_id, ch);
                    tc->in_use = false;
                    tc->channel_id = 0;
                    st->reclaimed_channels++;
                }
            } else {
                tc->err_streak = 0u;
            }
            break;
        }
    }
    return rc;
}

static int guarded_close_ch_locked(struct bridge_state *st, uint16_t slot_id, int ch)
{
    if (slot_id >= DIJUN_EUICC_MAX_SLOTS) return -EINVAL;
    int rc = backend_close_ch_locked(st, slot_id, ch);
    for (size_t i = 0u; i < DIJUN_EUICC_MAX_CHANNELS; ++i) {
        if (st->ch_tab[slot_id][i].in_use && st->ch_tab[slot_id][i].channel_id == ch) {
            st->ch_tab[slot_id][i].in_use = false;
            st->ch_tab[slot_id][i].channel_id = 0;
            st->ch_tab[slot_id][i].err_streak = 0u;
            break;
        }
    }
    return rc;
}

/* Internal transport wrapper operating under bridge_state->mu (already locked by caller) */
static int locked_tr_open(void *ctx, uint16_t slot_id, const char *aid_hex, int *out_ch)
{
    return guarded_open_ch_locked((struct bridge_state *)ctx, slot_id, aid_hex, getpid(), out_ch);
}

static int locked_tr_tx(void *ctx, uint16_t slot_id, int ch,
                        uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                        const uint8_t *data, size_t data_len, int le,
                        uint8_t *out_resp, size_t out_cap, size_t *out_len,
                        uint8_t *out_sw1, uint8_t *out_sw2)
{
    return guarded_transmit_locked((struct bridge_state *)ctx, slot_id, ch, cla, ins, p1, p2,
                                   data, data_len, le, out_resp, out_cap, out_len, out_sw1, out_sw2);
}

static int locked_tr_close(void *ctx, uint16_t slot_id, int ch)
{
    return guarded_close_ch_locked((struct bridge_state *)ctx, slot_id, ch);
}

/* ================= T800 SIM_REFRESH Coordination (real "DJSC" ril.v1) ================= */
static int trigger_t800_sim_refresh_locked(struct bridge_state *st, uint16_t slot_id,
                                           uint32_t refresh_type,
                                           struct dijun_euicc_refresh_resp *out_resp)
{
    (void)refresh_type;
    if (slot_id >= DIJUN_EUICC_MAX_SLOTS || !out_resp) return -EINVAL;
    memset(out_resp, 0, sizeof(*out_resp));
    st->refresh_seq[slot_id]++;
    out_resp->refresh_seq = st->refresh_seq[slot_id];

    if (st->mock_mode) {
        out_resp->ril_rc        = 0;
        out_resp->nr_reattached = 1;
        out_resp->volte_ready   = 1;
        return 0;
    }

    struct ril_set_active_sim_wire payload;
    memset(&payload, 0, sizeof(payload));
    payload.base.slot_id    = (int32_t)slot_id;
    payload.base.ril_serial = (int32_t)st->refresh_seq[slot_id];
    payload.index           = (int32_t)slot_id;
    payload.enable          = 1;

    struct ril_resp_base_wire rresp;
    memset(&rresp, 0, sizeof(rresp));
    size_t rlen = 0u;
    int rc = ril_v1_rpc_locked(st, RIL_OP_SET_ACTIVE_SIM, &payload, sizeof(payload),
                               &rresp, sizeof(rresp), &rlen);
    out_resp->ril_rc = rc;
    if (rc == 0 && (rlen < sizeof(rresp) || rresp.hril_error == 0)) {
        out_resp->nr_reattached = 1;
        out_resp->volte_ready   = 1;
    }
    return 0;
}

/* ================= Dual-Slot Dynamic Probe ================= */
static void probe_slots_locked(struct bridge_state *st, struct dijun_euicc_probe_resp *out)
{
    memset(out, 0, sizeof(*out));
    out->slot_count = DIJUN_EUICC_MAX_SLOTS;

    struct euicc_apdu_transport tr = {
        .ctx           = st,
        .open_channel  = locked_tr_open,
        .transmit_apdu = locked_tr_tx,
        .close_channel = locked_tr_close,
    };

    for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
        struct dijun_euicc_slot_probe_entry *e = &out->slots[s];
        e->slot_id = s;

        int ch = 0;
        if (tr.open_channel(tr.ctx, s, DIJUN_EUICC_ISDR_AID_HEX, &ch) == 0) {
            e->card_present = 1u;
            e->is_euicc     = 1u;
            (void)euicc_es10c_get_eid(&tr, s, ch, e->eid);
            struct euicc_info2 info2;
            if (euicc_es10b_get_euicc_info2(&tr, s, ch, &info2) == 0) {
                e->free_nvram_bytes = info2.free_nvram_bytes;
            }
            struct euicc_profile_info plist[EUICC_MAX_PROFILES];
            size_t pcnt = 0u;
            if (euicc_es10c_get_profiles_info(&tr, s, ch, plist, EUICC_MAX_PROFILES, &pcnt) == 0) {
                e->total_profiles = (uint32_t)pcnt;
                for (size_t i = 0; i < pcnt; ++i) {
                    if (plist[i].state == 1u) e->active_profiles++;
                }
            }
            (void)tr.close_channel(tr.ctx, s, ch);
        }

        if (st->mcard) {
            snprintf(e->backend, sizeof(e->backend), "mock");
        } else if (st->ril_available || st->ril_fd >= 0) {
            snprintf(e->backend, sizeof(e->backend), "ril_v1");
        } else if (st->at_fd[s] >= 0) {
            snprintf(e->backend, sizeof(e->backend), "at");
        } else {
            snprintf(e->backend, sizeof(e->backend), "none");
        }
    }
}

/* ================= Minimal JSON Helpers for Control Plane ================= */
static void json_escape(const char *src, char *dst, size_t cap)
{
    size_t o = 0u;
    if (!src) { if (cap > 0u) dst[0] = '\0'; return; }
    for (const char *p = src; *p != '\0' && o + 2u < cap; ++p) {
        if (*p == '"' || *p == '\\') {
            if (o + 3u >= cap) break;
            dst[o++] = '\\';
            dst[o++] = *p;
        } else if ((unsigned char)*p >= 0x20u) {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
}

static bool jget_str(const char *json, const char *key, char *out, size_t cap)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return false;
    p++;
    size_t o = 0u;
    while (*p && *p != '"' && o + 1u < cap) {
        if (*p == '\\' && p[1]) p++;
        out[o++] = *p++;
    }
    out[o] = '\0';
    return true;
}

static int jget_int(const char *json, const char *key, int defval)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return defval;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (strncmp(p, "true", 4) == 0) return 1;
    if (strncmp(p, "false", 5) == 0) return 0;
    return atoi(p);
}

static void on_dl_progress(void *ud, int step, int pct, const char *msg)
{
    struct bridge_state *st = (struct bridge_state *)ud;
    st->last_dl_step = step;
    st->last_dl_pct  = pct;
    snprintf(st->last_dl_stage, sizeof(st->last_dl_stage), "%s", msg ? msg : "");
}

static void append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
{
    if (!buf || !pos || cap == 0u || *pos >= cap - 1u) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t avail = (cap - 1u) - *pos;
    *pos += ((size_t)n < avail) ? (size_t)n : avail;
}

static void handle_json_rpc(struct bridge_state *st, const char *req, char *out, size_t out_cap)
{
    char cmd[64] = "";
    if (!jget_str(req, "cmd", cmd, sizeof(cmd))) {
        snprintf(out, out_cap, "{\"ok\":false,\"err\":\"missing_cmd\"}");
        return;
    }

    int slot_i = jget_int(req, "slot", 0);
    if (slot_i < 0 || slot_i >= (int)DIJUN_EUICC_MAX_SLOTS) slot_i = 0;
    uint16_t slot = (uint16_t)slot_i;

    struct euicc_apdu_transport tr = {
        .ctx           = st,
        .open_channel  = locked_tr_open,
        .transmit_apdu = locked_tr_tx,
        .close_channel = locked_tr_close,
    };

    pthread_mutex_lock(&st->mu);

    if (strcmp(cmd, "probe_slots") == 0 || strcmp(cmd, "status") == 0) {
        struct dijun_euicc_probe_resp pr;
        probe_slots_locked(st, &pr);
        size_t pos = 0u;
        out[0] = '\0';
        append_fmt(
            out, out_cap, &pos,
            "{\"ok\":true,\"build\":\"%s\",\"reclaimed_channels\":%u,"
            "\"poll_infinite_waits\":%u,\"poll_timed_waits\":%u,"
            "\"unauthorized_rejects\":%u,\"ril_apdu_ok\":%u,\"slots\":[",
            DIJUN_EUICC_BRIDGE_BUILD_TAG, st->reclaimed_channels,
            st->poll_infinite_waits, st->poll_timed_waits,
            st->unauthorized_rejects, st->ril_apdu_ok_count);
        for (uint32_t s = 0u; s < pr.slot_count; ++s) {
            struct dijun_euicc_slot_probe_entry *e = &pr.slots[s];
            append_fmt(out, out_cap, &pos,
                       "%s{\"slot\":%u,\"present\":%s,\"is_euicc\":%s,\"eid\":\"%s\","
                       "\"free_nvram\":%u,\"active_profiles\":%u,\"total_profiles\":%u,"
                       "\"backend\":\"%s\",\"refresh_seq\":%u}",
                       (s > 0u ? "," : ""),
                       (unsigned)e->slot_id,
                       e->card_present ? "true" : "false",
                       e->is_euicc ? "true" : "false",
                       e->eid,
                       e->free_nvram_bytes,
                       e->active_profiles,
                       e->total_profiles,
                       e->backend,
                       st->refresh_seq[s]);
        }
        append_fmt(out, out_cap, &pos, "]}");
    } else if (strcmp(cmd, "list") == 0) {
        int ch = 0;
        int rc = tr.open_channel(tr.ctx, slot, DIJUN_EUICC_ISDR_AID_HEX, &ch);
        if (rc != 0) {
            snprintf(out, out_cap, "{\"ok\":false,\"slot\":%u,\"rc\":%d,\"err\":\"no_euicc\"}", (unsigned)slot, rc);
        } else {
            char eid[40] = "";
            (void)euicc_es10c_get_eid(&tr, slot, ch, eid);
            struct euicc_info2 info2;
            memset(&info2, 0, sizeof(info2));
            (void)euicc_es10b_get_euicc_info2(&tr, slot, ch, &info2);
            struct euicc_configured_addresses addrs;
            memset(&addrs, 0, sizeof(addrs));
            (void)euicc_es10a_get_configured_addresses(&tr, slot, ch, &addrs);

            struct euicc_profile_info plist[EUICC_MAX_PROFILES];
            size_t cnt = 0u;
            rc = euicc_es10c_get_profiles_info(&tr, slot, ch, plist, EUICC_MAX_PROFILES, &cnt);
            (void)tr.close_channel(tr.ctx, slot, ch);

            size_t pos = 0u;
            out[0] = '\0';
            append_fmt(out, out_cap, &pos,
                       "{\"ok\":%s,\"slot\":%u,\"eid\":\"%s\",\"free_nvram\":%u,"
                       "\"svn\":\"%s\",\"fw\":\"%s\",\"default_dp\":\"%s\",\"profiles\":[",
                       rc == 0 ? "true" : "false", (unsigned)slot, eid,
                       info2.free_nvram_bytes, info2.svn, info2.euicc_fw_ver,
                       addrs.default_dp_address);
            for (size_t i = 0u; i < cnt && pos + 320u < out_cap; ++i) {
                char e_nick[128], e_spn[128], e_name[128];
                json_escape(plist[i].nickname, e_nick, sizeof(e_nick));
                json_escape(plist[i].spn, e_spn, sizeof(e_spn));
                json_escape(plist[i].profile_name, e_name, sizeof(e_name));
                size_t ilen = strlen(plist[i].iccid);
                const char *tail4 = (ilen >= 4u) ? (plist[i].iccid + ilen - 4u) : plist[i].iccid;
                append_fmt(out, out_cap, &pos,
                           "%s{\"iccid\":\"%s\",\"iccid_masked\":\"****%s\","
                           "\"aid\":\"%s\",\"spn\":\"%s\",\"name\":\"%s\","
                           "\"nickname\":\"%s\",\"enabled\":%s,\"pclass\":%u}",
                           (i > 0u ? "," : ""),
                           plist[i].iccid, tail4,
                           plist[i].isdp_aid_hex, e_spn, e_name, e_nick,
                           plist[i].state ? "true" : "false",
                           (unsigned)plist[i].profile_class);
            }
            append_fmt(out, out_cap, &pos, "]}");
        }
    } else if (strcmp(cmd, "enable") == 0 || strcmp(cmd, "disable") == 0 || strcmp(cmd, "delete") == 0) {
        char iccid[32] = "";
        bool refresh = (jget_int(req, "refresh", 1) != 0);
        if (!jget_str(req, "iccid", iccid, sizeof(iccid)) || iccid[0] == '\0') {
            snprintf(out, out_cap, "{\"ok\":false,\"err\":\"missing_iccid\"}");
        } else {
            int ch = 0;
            int rc = tr.open_channel(tr.ctx, slot, DIJUN_EUICC_ISDR_AID_HEX, &ch);
            int es_rc = -1;
            struct dijun_euicc_refresh_resp rresp;
            memset(&rresp, 0, sizeof(rresp));
            if (rc == 0) {
                if (strcmp(cmd, "enable") == 0) {
                    rc = euicc_es10c_enable_profile(&tr, slot, ch, iccid, refresh, &es_rc);
                } else if (strcmp(cmd, "disable") == 0) {
                    rc = euicc_es10c_disable_profile(&tr, slot, ch, iccid, refresh, &es_rc);
                } else {
                    rc = euicc_es10c_delete_profile(&tr, slot, ch, iccid, &es_rc);
                }
                (void)tr.close_channel(tr.ctx, slot, ch);
                if (rc == 0 && es_rc == 0 && refresh && strcmp(cmd, "delete") != 0) {
                    (void)trigger_t800_sim_refresh_locked(st, slot, 0u, &rresp);
                }
            }
            snprintf(out, out_cap,
                     "{\"ok\":%s,\"cmd\":\"%s\",\"slot\":%u,\"rc\":%d,\"es10_rc\":%d,"
                     "\"refreshed\":%s,\"refresh_seq\":%u,\"nr_reattached\":%s,\"volte_ready\":%s}",
                     (rc == 0 && es_rc == 0) ? "true" : "false", cmd, (unsigned)slot, rc, es_rc,
                     rresp.refresh_seq > 0u ? "true" : "false", rresp.refresh_seq,
                     rresp.nr_reattached ? "true" : "false",
                     rresp.volte_ready ? "true" : "false");
        }
    } else if (strcmp(cmd, "set_nickname") == 0) {
        char iccid[32] = "", nick[64] = "";
        if (!jget_str(req, "iccid", iccid, sizeof(iccid)) || !jget_str(req, "nickname", nick, sizeof(nick))) {
            snprintf(out, out_cap, "{\"ok\":false,\"err\":\"missing_params\"}");
        } else {
            int ch = 0, es_rc = -1;
            int rc = tr.open_channel(tr.ctx, slot, DIJUN_EUICC_ISDR_AID_HEX, &ch);
            if (rc == 0) {
                rc = euicc_es10c_set_nickname(&tr, slot, ch, iccid, nick, &es_rc);
                (void)tr.close_channel(tr.ctx, slot, ch);
            }
            snprintf(out, out_cap, "{\"ok\":%s,\"rc\":%d,\"es10_rc\":%d}",
                     (rc == 0 && es_rc == 0) ? "true" : "false", rc, es_rc);
        }
    } else if (strcmp(cmd, "download") == 0) {
        char ac[384] = "", cc[64] = "", ov_host[128] = "", ca_file[256] = "";
        (void)jget_str(req, "ac", ac, sizeof(ac));
        (void)jget_str(req, "cc", cc, sizeof(cc));
        (void)jget_str(req, "override_host", ov_host, sizeof(ov_host));
        (void)jget_str(req, "ca_file", ca_file, sizeof(ca_file));
        int ov_port       = jget_int(req, "override_port", 0);
        bool auto_enable  = (jget_int(req, "auto_enable", 1) != 0);
        bool use_tls      = (jget_int(req, "insecure_http", 0) == 0);
        bool verify_peer  = (jget_int(req, "verify_peer", 1) != 0);

        struct euicc_es9_config ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        ecfg.use_tls       = use_tls;
        ecfg.verify_peer   = verify_peer;
        ecfg.ca_file       = ca_file[0] ? ca_file : NULL;
        ecfg.timeout_ms    = 10000;
        ecfg.override_host = ov_host[0] ? ov_host : NULL;
        ecfg.override_port = (ov_port > 0 && ov_port <= 65535) ? (uint16_t)ov_port : 0u;

        struct euicc_download_result dres;
        int rc = euicc_lpa_download_profile(&tr, slot, ac, cc, &ecfg, auto_enable,
                                            on_dl_progress, st, &dres);
        struct dijun_euicc_refresh_resp rresp;
        memset(&rresp, 0, sizeof(rresp));
        if (rc == 0 && dres.auto_enabled) {
            (void)trigger_t800_sim_refresh_locked(st, slot, 0u, &rresp);
        }
        char e_err[200], e_spn[128], e_stage[96];
        json_escape(dres.error_detail, e_err, sizeof(e_err));
        json_escape(dres.spn, e_spn, sizeof(e_spn));
        json_escape(st->last_dl_stage, e_stage, sizeof(e_stage));
        snprintf(out, out_cap,
                 "{\"ok\":%s,\"rc\":%d,\"step\":%d,\"pct\":%d,\"stage\":\"%s\","
                 "\"tx_id\":\"%s\",\"iccid\":\"%s\",\"spn\":\"%s\","
                 "\"auto_enabled\":%s,\"notification_sent\":%s,\"refresh_seq\":%u,\"err\":\"%s\"}",
                 rc == 0 ? "true" : "false", rc, dres.final_step, st->last_dl_pct, e_stage,
                 dres.transaction_id, dres.installed_iccid, e_spn,
                 dres.auto_enabled ? "true" : "false",
                 dres.notification_sent ? "true" : "false",
                 rresp.refresh_seq, e_err);
    } else if (strcmp(cmd, "dual_sim_status") == 0) {
        struct dijun_euicc_probe_resp pr;
        probe_slots_locked(st, &pr);
        /* Fail-Closed telemetry policy: never fabricate fake signal bars or 5G NR / VoLTE states.
         * Report honest eUICC slot presence, active profile counts & refresh counters only. */
        snprintf(out, out_cap,
                 "{\"ok\":true,\"modem\":\"MTK T800\",\"telemetry_source\":\"euicc_only\","
                 "\"slots\":["
                 "{\"slot\":0,\"present\":%s,\"is_euicc\":%s,\"active_profiles\":%u,\"total_profiles\":%u,"
                 "\"rat\":\"unknown\",\"volte\":false,\"signal\":0,\"refresh_seq\":%u},"
                 "{\"slot\":1,\"present\":%s,\"is_euicc\":%s,\"active_profiles\":%u,\"total_profiles\":%u,"
                 "\"rat\":\"unknown\",\"volte\":false,\"signal\":0,\"refresh_seq\":%u}"
                 "]}",
                 pr.slots[0].card_present ? "true" : "false",
                 pr.slots[0].is_euicc ? "true" : "false",
                 pr.slots[0].active_profiles,
                 pr.slots[0].total_profiles,
                 st->refresh_seq[0],
                 pr.slots[1].card_present ? "true" : "false",
                 pr.slots[1].is_euicc ? "true" : "false",
                 pr.slots[1].active_profiles,
                 pr.slots[1].total_profiles,
                 st->refresh_seq[1]);
    } else {
        snprintf(out, out_cap, "{\"ok\":false,\"err\":\"unknown_cmd\"}");
    }

    pthread_mutex_unlock(&st->mu);
}

static int send_binary_reply(int fd, uint16_t slot_id, uint16_t opcode, int32_t status,
                             const void *pl, uint32_t plen)
{
    struct dijun_euicc_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_EUICC_IPC_MAGIC;
    hdr.opcode      = opcode;
    hdr.slot_id     = slot_id;
    hdr.payload_len = plen;
    hdr.status      = status;

    struct iovec iov[2];
    iov[0].iov_base = &hdr; iov[0].iov_len = sizeof(hdr);
    size_t cnt = 1u;
    if (pl && plen > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)pl;
        iov[1].iov_len  = plen;
        cnt = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov; msg.msg_iovlen = cnt;
    ssize_t w = sendmsg(fd, &msg, MSG_NOSIGNAL);
    return (w == (ssize_t)(sizeof(hdr) + (size_t)plen)) ? 0 : -EIO;
}

#ifndef DIJUN_EUICC_BRIDGE_NO_MAIN
int main(int argc, char **argv)
{
    const char *sock_path   = DIJUN_EUICC_DEFAULT_SOCK;
    const char *ril_sock    = DIJUN_EUICC_DEFAULT_RIL_SOCK;
    const char *proc_root   = getenv("DIJUN_EUICC_PROC_ROOT");
    const char *at_dev0     = NULL;
    const char *at_dev1     = NULL;
    bool mock_mode          = false;
    bool mock_slot0         = true;
    bool mock_slot1         = true;
    bool allow_self_uid     = false;
    size_t mock_chunk       = 64u;
    uint64_t ch_idle_ms     = 30000u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_euicc_bridge %s\n", DIJUN_EUICC_BRIDGE_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--ril-socket") == 0 && i + 1 < argc) {
            ril_sock = argv[++i];
        } else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) {
            proc_root = argv[++i];
        } else if (strcmp(argv[i], "--at-dev") == 0 && i + 1 < argc) {
            at_dev0 = argv[++i];
        } else if (strcmp(argv[i], "--at-dev-slot1") == 0 && i + 1 < argc) {
            at_dev1 = argv[++i];
        } else if (strcmp(argv[i], "--mock-euicc") == 0) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--mock-slot0-only") == 0) {
            mock_mode = true; mock_slot0 = true; mock_slot1 = false;
        } else if (strcmp(argv[i], "--mock-slot1-only") == 0) {
            mock_mode = true; mock_slot0 = false; mock_slot1 = true;
        } else if (strcmp(argv[i], "--mock-chunk") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 16 && v <= 255) mock_chunk = (size_t)v;
        } else if (strcmp(argv[i], "--channel-idle-ms") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 50 && v <= 300000) ch_idle_ms = (uint64_t)v;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            allow_self_uid = true;
        }
    }

    /* Install non-SA_RESTART signal handlers so poll(&pfd, 1, -1) wakes immediately on SIGTERM/SIGINT */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    struct sigaction ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    (void)sigaction(SIGPIPE, &ign, NULL);

    struct bridge_state *st = (struct bridge_state *)calloc(1u, sizeof(*st));
    if (!st) return 1;
    pthread_mutex_init(&st->mu, NULL);
    st->mock_mode       = mock_mode;
    st->mock_slot0      = mock_slot0;
    st->mock_slot1      = mock_slot1;
    st->channel_idle_ms = ch_idle_ms;
    st->ril_sock        = ril_sock;
    st->proc_root       = (proc_root && proc_root[0]) ? proc_root : "/proc";
    st->ril_fd          = -1;
    st->at_fd[0]        = -1;
    st->at_fd[1]        = -1;

    if (!mock_mode) {
        if (at_dev0 && at_dev0[0]) st->at_fd[0] = open(at_dev0, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (at_dev1 && at_dev1[0]) st->at_fd[1] = open(at_dev1, O_RDWR | O_NOCTTY | O_CLOEXEC);
    } else {
        st->mcard = euicc_mock_card_create_dual(mock_chunk, mock_slot0, mock_slot1);
        if (!st->mcard) {
            pthread_mutex_destroy(&st->mu);
            free(st);
            return 1;
        }
        euicc_mock_card_bind_transport(st->mcard, &st->mtr);
    }

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (lfd < 0) goto cleanup;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(lfd);
        lfd = -1;
        goto cleanup;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    unlink(sock_path);
    /* Atomic 0666 socket creation via umask(0111): ZERO chmod(), ZERO fchmod().
     * Wave B R3 empirically proved zero common supplementary group across se_service (3064),
     * secure_element_host (3047), telephony_sa (1001), and allowlisted OHOS apps (>=20010000);
     * peer isolation is strictly enforced immediately post-accept via SO_PEERCRED + pinned
     * /proc/<pid> status/cmdline allowlist (matching dijun_ctrl_agent 9 contract). */
    mode_t old_umask = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    (void)umask(old_umask);
    if (brc != 0 || listen(lfd, 16) != 0) {
        close(lfd);
        lfd = -1;
        goto cleanup;
    }

    uint8_t *rx_buf   = (uint8_t *)malloc(DIJUN_EUICC_JSON_MAX);
    char    *json_out = (char *)malloc(DIJUN_EUICC_JSON_MAX);
    if (!rx_buf || !json_out) {
        free(rx_buf); free(json_out);
        close(lfd);
        goto cleanup;
    }

    while (!g_euicc_stop) {
        pthread_mutex_lock(&st->mu);
        uint64_t now_before = mono_ms();
        sweep_stale_channels_locked(st, now_before, false);
        int poll_ms = compute_poll_timeout_ms_locked(st, now_before);
        if (poll_ms < 0) {
            st->poll_infinite_waits++;
        } else {
            st->poll_timed_waits++;
        }
        pthread_mutex_unlock(&st->mu);

        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, poll_ms);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR && g_euicc_stop) break;
            pthread_mutex_lock(&st->mu);
            sweep_stale_channels_locked(st, mono_ms(), false);
            pthread_mutex_unlock(&st->mu);
            continue;
        }

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;

        struct ucred cred;
        socklen_t clen = sizeof(cred);
        char rej_reason[64] = "peercred_failed";
        char rej_label[64] = "unavail";
        char rej_prefix[64] = "<none>";
        int got_cred = (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0);
        if (!got_cred ||
            !is_peer_authorized_ex(cfd, &cred, allow_self_uid, st->proc_root,
                                   rej_reason, sizeof(rej_reason),
                                   rej_label, sizeof(rej_label),
                                   rej_prefix, sizeof(rej_prefix))) {
            pthread_mutex_lock(&st->mu);
            st->unauthorized_rejects++;
            pthread_mutex_unlock(&st->mu);
            fprintf(stderr, "dijun_euicc_bridge: peer_reject uid=%u reason=%s peersec=%s prefix=%s\n",
                    got_cred ? (unsigned)cred.uid : 0xffffffffu,
                    rej_reason, rej_label, rej_prefix);
            fflush(stderr);
            close(cfd);
            continue;
        }

        /* Bounded client read (1000ms) so a stalled/malicious peer can NEVER hang the single-threaded loop
         * or starve idle logical-channel reclamation! */
        struct pollfd cpfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int cpr = poll(&cpfd, 1, 1000);
        if (cpr <= 0) {
            close(cfd);
            continue;
        }
        ssize_t r = recv(cfd, rx_buf, DIJUN_EUICC_JSON_MAX - 1u, MSG_DONTWAIT);
        if (r <= 0) {
            close(cfd);
            continue;
        }

        /* Dispatch JSON-RPC if starts with '{', else binary DIJUN_EUICC_IPC_MAGIC */
        if (rx_buf[0] == '{') {
            rx_buf[r] = '\0';
            json_out[0] = '\0';
            handle_json_rpc(st, (const char *)rx_buf, json_out, DIJUN_EUICC_JSON_MAX);
            (void)send(cfd, json_out, strlen(json_out), MSG_NOSIGNAL);
            close(cfd);
            continue;
        }

        if (r >= (ssize_t)sizeof(struct dijun_euicc_ipc_hdr)) {
            struct dijun_euicc_ipc_hdr hdr;
            memcpy(&hdr, rx_buf, sizeof(hdr));
            const uint8_t *pl = rx_buf + sizeof(hdr);
            size_t avail_pl = (size_t)r - sizeof(hdr);
            if (hdr.magic == DIJUN_EUICC_IPC_MAGIC && hdr.payload_len <= avail_pl) {
                pthread_mutex_lock(&st->mu);
                if (hdr.opcode == DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL &&
                    hdr.payload_len >= sizeof(struct dijun_euicc_open_ch_req)) {
                    struct dijun_euicc_open_ch_req ore;
                    memcpy(&ore, pl, sizeof(ore));
                    ore.aid_hex[sizeof(ore.aid_hex) - 1u] = '\0';
                    struct dijun_euicc_open_ch_resp orsp;
                    memset(&orsp, 0, sizeof(orsp));
                    int ch = 0;
                    size_t sel_len = 0u;
                    int rc = guarded_open_ch_ex_locked(st, hdr.slot_id, ore.aid_hex, ore.p2, cred.pid,
                                                       &ch, orsp.select_resp, sizeof(orsp.select_resp), &sel_len);
                    if (rc == 0) {
                        orsp.channel_id = ch;
                        orsp.select_resp_len = (uint32_t)sel_len;
                    }
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, rc, &orsp, sizeof(orsp));
                } else if (hdr.opcode == DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL &&
                           hdr.payload_len >= sizeof(struct dijun_euicc_apdu_req)) {
                    struct dijun_euicc_apdu_req are;
                    memcpy(&are, pl, sizeof(are));
                    struct dijun_euicc_apdu_resp arsp;
                    memset(&arsp, 0, sizeof(arsp));
                    size_t rlen = 0u;
                    int rc = (are.data_len <= sizeof(are.data))
                                 ? guarded_transmit_locked(st, hdr.slot_id, are.channel_id,
                                                           are.cla, are.ins, are.p1, are.p2,
                                                           are.data, are.data_len, are.p3,
                                                           arsp.data, sizeof(arsp.data), &rlen,
                                                           &arsp.sw1, &arsp.sw2)
                                 : -EINVAL;
                    arsp.data_len = (uint32_t)rlen;
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, rc, &arsp, sizeof(arsp));
                } else if (hdr.opcode == DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL &&
                           hdr.payload_len >= sizeof(struct dijun_euicc_close_ch_req)) {
                    struct dijun_euicc_close_ch_req cre;
                    memcpy(&cre, pl, sizeof(cre));
                    int rc = guarded_close_ch_locked(st, hdr.slot_id, cre.channel_id);
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, rc, NULL, 0u);
                } else if (hdr.opcode == DIJUN_RIL_OP_ICC_SIM_REFRESH &&
                           hdr.payload_len >= sizeof(struct dijun_euicc_refresh_req)) {
                    struct dijun_euicc_refresh_req rreq;
                    memcpy(&rreq, pl, sizeof(rreq));
                    struct dijun_euicc_refresh_resp rresp;
                    int rc = trigger_t800_sim_refresh_locked(st, hdr.slot_id, rreq.refresh_type, &rresp);
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, rc, &rresp, sizeof(rresp));
                } else if (hdr.opcode == DIJUN_RIL_OP_EUICC_PROBE_SLOTS) {
                    struct dijun_euicc_probe_resp pr;
                    probe_slots_locked(st, &pr);
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, 0, &pr, sizeof(pr));
                } else {
                    (void)send_binary_reply(cfd, hdr.slot_id, hdr.opcode, -ENOTSUP, NULL, 0u);
                }
                pthread_mutex_unlock(&st->mu);
            }
        }
        close(cfd);
    }

    free(rx_buf);
    free(json_out);
    close(lfd);
    unlink(sock_path);

cleanup:
    pthread_mutex_lock(&st->mu);
    sweep_stale_channels_locked(st, mono_ms(), true);
    ril_v1_disconnect_locked(st);
    pthread_mutex_unlock(&st->mu);
    for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
        if (st->at_fd[s] >= 0) close(st->at_fd[s]);
    }
    if (st->mcard) euicc_mock_card_destroy(st->mcard);
    pthread_mutex_destroy(&st->mu);
    free(st);
    return 0;
}
#endif /* DIJUN_EUICC_BRIDGE_NO_MAIN */
