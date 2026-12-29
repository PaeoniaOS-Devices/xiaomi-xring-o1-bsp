/* SPDX-License-Identifier: Apache-2.0 */
/*
 * net_sla_path.c - Strict path validation, openat(O_DIRECTORY|O_NOFOLLOW)
 * parent anchoring, non-blocking regular-file I/O, atomic socket chmod helper,
 * and zero-dependency bounded JSON policy loader.
 */
#define _GNU_SOURCE

#include "net_sla_guard.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif

int dijun_sla_close_fd(int *fd_ptr)
{
    if (!fd_ptr || *fd_ptr < 0) {
        return 0;
    }
    int fd = *fd_ptr;
    *fd_ptr = -1;
    if (close(fd) < 0) {
        return -errno;
    }
    return 0;
}

static bool is_all_digits(const char *s, size_t len)
{
    if (len == 0) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

int dijun_sla_validate_ifname(const char *ifname)
{
    if (!ifname) {
        return -EINVAL;
    }
    size_t len = strnlen(ifname, DIJUN_NET_SLA_MAX_IFNAME);
    if (len == 0 || len >= DIJUN_NET_SLA_MAX_IFNAME) {
        return -EINVAL;
    }
    if ((len == 1 && ifname[0] == '.') ||
        (len == 2 && ifname[0] == '.' && ifname[1] == '.')) {
        return -EINVAL;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)ifname[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) {
            return -EINVAL;
        }
    }
    return 0;
}

int dijun_sla_validate_gw_mac(const uint8_t mac[DIJUN_MIWILL_ETH_ALEN])
{
    if (!mac) {
        return -EINVAL;
    }
    bool all_zero = true;
    bool all_ff = true;
    for (size_t i = 0; i < DIJUN_MIWILL_ETH_ALEN; i++) {
        if (mac[i] != 0x00U) all_zero = false;
        if (mac[i] != 0xFFU) all_ff = false;
    }
    if (all_zero || all_ff || (mac[0] & 0x01U) != 0U) {
        return -EINVAL;
    }
    return 0;
}

static int parse_mac_str(const char *s, uint8_t out[DIJUN_MIWILL_ETH_ALEN])
{
    if (!s || !out || strnlen(s, 32) != 17U) {
        return -EINVAL;
    }
    for (size_t i = 0; i < 6; i++) {
        if (i > 0 && s[i * 3 - 1] != ':') {
            return -EINVAL;
        }
        char hi = s[i * 3];
        char lo = s[i * 3 + 1];
        int hv = (hi >= '0' && hi <= '9') ? (hi - '0')
               : (hi >= 'a' && hi <= 'f') ? (hi - 'a' + 10)
               : (hi >= 'A' && hi <= 'F') ? (hi - 'A' + 10) : -1;
        int lv = (lo >= '0' && lo <= '9') ? (lo - '0')
               : (lo >= 'a' && lo <= 'f') ? (lo - 'a' + 10)
               : (lo >= 'A' && lo <= 'F') ? (lo - 'A' + 10) : -1;
        if (hv < 0 || lv < 0) {
            return -EINVAL;
        }
        out[i] = (uint8_t)((hv << 4) | lv);
    }
    return dijun_sla_validate_gw_mac(out);
}

int dijun_sla_validate_path(const char *path, bool allow_proc_sla)
{
    if (!path) {
        return -EINVAL;
    }
    size_t len = strnlen(path, DIJUN_NET_SLA_MAX_PATH);
    if (len < 2 || len >= DIJUN_NET_SLA_MAX_PATH) {
        return -EINVAL;
    }
    if (path[0] != '/' || path[len - 1] == '/') {
        return -EINVAL;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7FU) {
            return -EINVAL;
        }
    }

    size_t comp_idx = 0;
    size_t p = 1;
    bool in_proc = false;
    bool proc_sla_ok = false;

    while (p < len) {
        size_t start = p;
        while (p < len && path[p] != '/') {
            p++;
        }
        size_t clen = p - start;
        if (clen == 0) {
            return -EINVAL;
        }
        if (clen == 1 && path[start] == '.') {
            return -EINVAL;
        }
        if (clen == 2 && path[start] == '.' && path[start + 1] == '.') {
            return -EINVAL;
        }
        if (comp_idx == 0 && clen == 4 && memcmp(path + start, "proc", 4) == 0) {
            if (!allow_proc_sla) {
                return -EPERM;
            }
            in_proc = true;
        } else if (in_proc) {
            if (comp_idx == 1) {
                if (clen == 3 && memcmp(path + start, "sla", 3) == 0) {
                    proc_sla_ok = true;
                } else {
                    return -EPERM;
                }
            }
            if ((clen == 2 && memcmp(path + start, "fd", 2) == 0) ||
                (clen == 4 && memcmp(path + start, "self", 4) == 0) ||
                (clen == 11 && memcmp(path + start, "thread-self", 11) == 0) ||
                is_all_digits(path + start, clen)) {
                return -EPERM;
            }
        }
        comp_idx++;
        if (p < len) {
            p++;
        }
    }

    if (in_proc && !proc_sla_ok) {
        return -EPERM;
    }
    return 0;
}

static int walk_parent_dirfd(const char *path, bool allow_proc_sla,
                             char *leaf_out, size_t leaf_cap)
{
    int vrc = dijun_sla_validate_path(path, allow_proc_sla);
    if (vrc < 0) {
        return vrc;
    }
    size_t len = strnlen(path, DIJUN_NET_SLA_MAX_PATH);
    const char *last_slash = strrchr(path, '/');
    if (!last_slash || last_slash[1] == '\0') {
        return -EINVAL;
    }
    size_t leaf_len = len - (size_t)(last_slash + 1 - path);
    if (leaf_out) {
        if (leaf_cap <= leaf_len) {
            return -ENAMETOOLONG;
        }
        memcpy(leaf_out, last_slash + 1, leaf_len);
        leaf_out[leaf_len] = '\0';
    }

    int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        return -errno;
    }

    const char *p = path + 1;
    while (p < last_slash) {
        const char *slash = memchr(p, '/', (size_t)(last_slash - p));
        size_t clen = slash ? (size_t)(slash - p) : (size_t)(last_slash - p);
        if (clen == 0 || clen >= NAME_MAX) {
            dijun_sla_close_fd(&dirfd);
            return -EINVAL;
        }
        char comp[NAME_MAX + 1];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        int next_fd = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_errno = errno;
        dijun_sla_close_fd(&dirfd);
        if (next_fd < 0) {
            return -saved_errno;
        }
        dirfd = next_fd;
        if (!slash) {
            break;
        }
        p = slash + 1;
    }

    return dirfd;
}

int dijun_sla_open_parent_dirfd(const char *path, bool allow_proc_sla,
                                char *leaf_out, size_t leaf_cap)
{
    if (!path || !leaf_out || leaf_cap == 0) {
        return -EINVAL;
    }
    return walk_parent_dirfd(path, allow_proc_sla, leaf_out, leaf_cap);
}

int dijun_sla_verify_parent_unchanged(const char *path, bool allow_proc_sla,
                                      int expected_parent_dirfd)
{
    if (!path || expected_parent_dirfd < 0) {
        return -EINVAL;
    }
    struct stat st_exp;
    if (fstat(expected_parent_dirfd, &st_exp) < 0) {
        return -errno;
    }
    int rewalk_fd = walk_parent_dirfd(path, allow_proc_sla, NULL, 0);
    if (rewalk_fd < 0) {
        return rewalk_fd;
    }
    struct stat st_now;
    int rc = 0;
    if (fstat(rewalk_fd, &st_now) < 0) {
        rc = -errno;
    } else if (st_exp.st_dev != st_now.st_dev || st_exp.st_ino != st_now.st_ino) {
        rc = -ELOOP;
    }
    dijun_sla_close_fd(&rewalk_fd);
    return rc;
}

int dijun_sla_read_file_safe(const char *path, bool allow_proc_sla,
                             uint8_t *buf, size_t buf_cap, size_t *out_len)
{
    if (!path || !out_len || (buf_cap > 0 && !buf)) {
        return -EINVAL;
    }
    *out_len = 0;

    char leaf[DIJUN_NET_SLA_MAX_PATH];
    int dirfd = dijun_sla_open_parent_dirfd(path, allow_proc_sla, leaf, sizeof(leaf));
    if (dirfd < 0) {
        return dirfd;
    }

    int fd = openat(dirfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = -errno;
        dijun_sla_close_fd(&dirfd);
        return err;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        int err = S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return err;
    }

    size_t total = 0;
    int rc = 0;
    for (;;) {
        if (total == buf_cap) {
            uint8_t probe = 0;
            ssize_t pr = read(fd, &probe, 1);
            if (pr > 0) {
                rc = -EFBIG;
                break;
            }
            if (pr == 0) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            break;
        }
        ssize_t n = read(fd, buf + total, buf_cap - total);
        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN) {
            rc = -EAGAIN;
            break;
        } else {
            rc = -errno;
            break;
        }
    }

    dijun_sla_close_fd(&fd);
    dijun_sla_close_fd(&dirfd);
    if (rc == 0) {
        *out_len = total;
    }
    return rc;
}

int dijun_sla_write_file_safe(const char *path, bool allow_proc_sla,
                              const uint8_t *buf, size_t len)
{
    if (!path || (len > 0 && !buf)) {
        return -EINVAL;
    }
    char leaf[DIJUN_NET_SLA_MAX_PATH];
    int dirfd = dijun_sla_open_parent_dirfd(path, allow_proc_sla, leaf, sizeof(leaf));
    if (dirfd < 0) {
        return dirfd;
    }

    int fd = openat(dirfd, leaf, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = -errno;
        dijun_sla_close_fd(&dirfd);
        return err;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int err = -errno;
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        int err = S_ISDIR(st.st_mode) ? -EISDIR : -EINVAL;
        dijun_sla_close_fd(&fd);
        dijun_sla_close_fd(&dirfd);
        return err;
    }

    size_t written = 0;
    int retries = 0;
    int rc = 0;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n > 0) {
            written += (size_t)n;
            retries = 0;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && errno == EAGAIN && retries < 8) {
            retries++;
            continue;
        } else {
            rc = (n < 0) ? -errno : -EIO;
            break;
        }
    }

    dijun_sla_close_fd(&fd);
    dijun_sla_close_fd(&dirfd);
    return rc;
}

int dijun_sla_chmod_socket_safe(int parent_dirfd, const char *leaf,
                                const char *full_path, mode_t mode)
{
    if (parent_dirfd < 0 || !leaf || !full_path) {
        return -EINVAL;
    }
    if (mode != 0600 && mode != 0660 && mode != 0666) {
        return -EINVAL;
    }
    int vrc = dijun_sla_verify_parent_unchanged(full_path, false, parent_dirfd);
    if (vrc < 0) {
        return vrc;
    }

    struct stat st;
    if (fstatat(parent_dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        return -errno;
    }
    if (!S_ISSOCK(st.st_mode)) {
        return S_ISLNK(st.st_mode) ? -ELOOP : -EINVAL;
    }
    if (st.st_uid != geteuid() && geteuid() != 0) {
        return -EPERM;
    }
    if ((st.st_mode & 0777) == mode) {
        return 0;
    }

#ifdef SYS_fchmodat2
    if (syscall(SYS_fchmodat2, parent_dirfd, leaf, mode, AT_SYMLINK_NOFOLLOW) == 0) {
        return 0;
    }
    if (errno != ENOSYS && errno != EOPNOTSUPP && errno != EINVAL) {
        return -errno;
    }
#endif
    /*
     * Fallback when fchmodat2 is unavailable: parent chain identity and
     * AT_SYMLINK_NOFOLLOW S_ISSOCK + ownership were just verified above.
     * Callers already pre-restricted the socket inode via fchmod(sock_fd, 0600)
     * before bind(), avoiding process-global umask mutation.
     */
    if (fchmodat(parent_dirfd, leaf, mode, 0) < 0) {
        return -errno;
    }
    return 0;
}

int dijun_sla_policy_init_default(dijun_sla_policy_t *policy)
{
    if (!policy) {
        return -EINVAL;
    }
    memset(policy, 0, sizeof(*policy));
    policy->enabled = 0;
    policy->screen_off_icmp_guard = 1;
    policy->dual_link_allowed = 1;
    policy->use_embedded_minet = 0;
    snprintf(policy->miwill_iface, sizeof(policy->miwill_iface), "%s", "miw0");
    snprintf(policy->miwill_mode, sizeof(policy->miwill_mode), "%s",
             DIJUN_MIWILL_MODE_REDUDANCY);
    snprintf(policy->port_5g, sizeof(policy->port_5g), "%s", "wlan0");
    snprintf(policy->port_24g, sizeof(policy->port_24g), "%s", "wlan1");
    snprintf(policy->sla_proc_dir, sizeof(policy->sla_proc_dir), "%s",
             DIJUN_SLA_DEFAULT_PROC_DIR);
    policy->sla_ports[0] = 80;
    policy->sla_ports[1] = 443;
    policy->sla_port_cnt = 2;
    policy->min_sleep_guard_ms = 500;
    policy->max_wake_events_window = 64;
    return 0;
}

static void skip_ws(const char *s, size_t len, size_t *pos)
{
    while (*pos < len) {
        char c = s[*pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            (*pos)++;
        } else {
            break;
        }
    }
}

static int parse_json_string(const char *s, size_t len, size_t *pos,
                             char *out, size_t out_cap)
{
    skip_ws(s, len, pos);
    if (*pos >= len || s[*pos] != '"') {
        return -EINVAL;
    }
    (*pos)++;
    size_t w = 0;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        if (c == '"') {
            (*pos)++;
            if (w >= out_cap) {
                return -ENAMETOOLONG;
            }
            out[w] = '\0';
            return 0;
        }
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return -EINVAL;
        }
        if (w + 1 >= out_cap) {
            return -ENAMETOOLONG;
        }
        out[w++] = (char)c;
        (*pos)++;
    }
    return -EINVAL;
}

static int parse_json_bool(const char *s, size_t len, size_t *pos, uint8_t *out)
{
    skip_ws(s, len, pos);
    if (len - *pos >= 4 && memcmp(s + *pos, "true", 4) == 0) {
        *out = 1;
        *pos += 4;
        return 0;
    }
    if (len - *pos >= 5 && memcmp(s + *pos, "false", 5) == 0) {
        *out = 0;
        *pos += 5;
        return 0;
    }
    return -EINVAL;
}

static int parse_json_u32(const char *s, size_t len, size_t *pos, uint32_t *out)
{
    skip_ws(s, len, pos);
    if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') {
        return -EINVAL;
    }
    uint64_t acc = 0;
    while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
        acc = acc * 10ULL + (uint64_t)(s[*pos] - '0');
        if (acc > UINT32_MAX) {
            return -ERANGE;
        }
        (*pos)++;
    }
    *out = (uint32_t)acc;
    return 0;
}

static int parse_json_u32_array(const char *s, size_t len, size_t *pos,
                                uint32_t *arr, uint32_t cap, uint32_t *cnt_out)
{
    skip_ws(s, len, pos);
    if (*pos >= len || s[*pos] != '[') {
        return -EINVAL;
    }
    (*pos)++;
    skip_ws(s, len, pos);
    uint32_t cnt = 0;
    if (*pos < len && s[*pos] == ']') {
        (*pos)++;
        *cnt_out = 0;
        return 0;
    }
    for (;;) {
        if (cnt >= cap) {
            return -E2BIG;
        }
        uint32_t v = 0;
        int rc = parse_json_u32(s, len, pos, &v);
        if (rc < 0) {
            return rc;
        }
        arr[cnt++] = v;
        skip_ws(s, len, pos);
        if (*pos >= len) {
            return -EINVAL;
        }
        if (s[*pos] == ']') {
            (*pos)++;
            *cnt_out = cnt;
            return 0;
        }
        if (s[*pos] != ',') {
            return -EINVAL;
        }
        (*pos)++;
    }
}

int dijun_sla_policy_parse_json(const char *json, size_t json_len,
                                dijun_sla_policy_t *out_policy)
{
    if (!json || !out_policy || json_len == 0 || json_len > 16384U) {
        return -EINVAL;
    }
    if (memchr(json, '\0', json_len) != NULL) {
        return -EINVAL;
    }

    dijun_sla_policy_t p;
    dijun_sla_policy_init_default(&p);

    size_t pos = 0;
    skip_ws(json, json_len, &pos);
    if (pos >= json_len || json[pos] != '{') {
        return -EINVAL;
    }
    pos++;
    skip_ws(json, json_len, &pos);
    uint32_t seen_mask = 0;
    if (pos < json_len && json[pos] == '}') {
        pos++;
        skip_ws(json, json_len, &pos);
        if (pos != json_len) {
            return -EINVAL;
        }
        *out_policy = p;
        return 0;
    }

    for (;;) {
        char key[64];
        int rc = parse_json_string(json, json_len, &pos, key, sizeof(key));
        if (rc < 0) {
            return rc;
        }
        skip_ws(json, json_len, &pos);
        if (pos >= json_len || json[pos] != ':') {
            return -EINVAL;
        }
        pos++;

        if (strcmp(key, "enabled") == 0) {
            if (seen_mask & (1U << 0)) return -EINVAL;
            seen_mask |= (1U << 0);
            rc = parse_json_bool(json, json_len, &pos, &p.enabled);
        } else if (strcmp(key, "screen_off_icmp_guard") == 0) {
            if (seen_mask & (1U << 1)) return -EINVAL;
            seen_mask |= (1U << 1);
            rc = parse_json_bool(json, json_len, &pos, &p.screen_off_icmp_guard);
        } else if (strcmp(key, "dual_link_allowed") == 0) {
            if (seen_mask & (1U << 2)) return -EINVAL;
            seen_mask |= (1U << 2);
            rc = parse_json_bool(json, json_len, &pos, &p.dual_link_allowed);
        } else if (strcmp(key, "use_embedded_minet") == 0) {
            if (seen_mask & (1U << 3)) return -EINVAL;
            seen_mask |= (1U << 3);
            rc = parse_json_bool(json, json_len, &pos, &p.use_embedded_minet);
        } else if (strcmp(key, "miwill_iface") == 0) {
            if (seen_mask & (1U << 4)) return -EINVAL;
            seen_mask |= (1U << 4);
            rc = parse_json_string(json, json_len, &pos,
                                   p.miwill_iface, sizeof(p.miwill_iface));
            if (rc == 0) rc = dijun_sla_validate_ifname(p.miwill_iface);
        } else if (strcmp(key, "miwill_mode") == 0) {
            if (seen_mask & (1U << 5)) return -EINVAL;
            seen_mask |= (1U << 5);
            rc = parse_json_string(json, json_len, &pos,
                                   p.miwill_mode, sizeof(p.miwill_mode));
            if (rc == 0 &&
                strcmp(p.miwill_mode, DIJUN_MIWILL_MODE_REDUDANCY) != 0 &&
                strcmp(p.miwill_mode, DIJUN_MIWILL_MODE_RANDOM) != 0) {
                rc = -EINVAL;
            }
        } else if (strcmp(key, "port_5g") == 0) {
            if (seen_mask & (1U << 6)) return -EINVAL;
            seen_mask |= (1U << 6);
            rc = parse_json_string(json, json_len, &pos,
                                   p.port_5g, sizeof(p.port_5g));
            if (rc == 0) rc = dijun_sla_validate_ifname(p.port_5g);
        } else if (strcmp(key, "port_24g") == 0) {
            if (seen_mask & (1U << 7)) return -EINVAL;
            seen_mask |= (1U << 7);
            rc = parse_json_string(json, json_len, &pos,
                                   p.port_24g, sizeof(p.port_24g));
            if (rc == 0) rc = dijun_sla_validate_ifname(p.port_24g);
        } else if (strcmp(key, "sla_proc_dir") == 0) {
            if (seen_mask & (1U << 8)) return -EINVAL;
            seen_mask |= (1U << 8);
            rc = parse_json_string(json, json_len, &pos,
                                   p.sla_proc_dir, sizeof(p.sla_proc_dir));
            if (rc == 0 && strcmp(p.sla_proc_dir, DIJUN_SLA_DEFAULT_PROC_DIR) != 0) {
                rc = -EPERM;
            }
        } else if (strcmp(key, "gw_addr") == 0) {
            if (seen_mask & (1U << 13)) return -EINVAL;
            seen_mask |= (1U << 13);
            char mac_str[32];
            rc = parse_json_string(json, json_len, &pos, mac_str, sizeof(mac_str));
            if (rc == 0) rc = parse_mac_str(mac_str, p.gw_addr);
            if (rc == 0) p.has_gw_addr = 1U;
        } else if (strcmp(key, "game_uids") == 0) {
            if (seen_mask & (1U << 9)) return -EINVAL;
            seen_mask |= (1U << 9);
            rc = parse_json_u32_array(json, json_len, &pos,
                                      p.game_uids, DIJUN_NET_SLA_MAX_GAME_UIDS,
                                      &p.game_uid_cnt);
            if (rc == 0) {
                for (uint32_t i = 0; i < p.game_uid_cnt; i++) {
                    if (p.game_uids[i] == 0 || p.game_uids[i] == UINT32_MAX) {
                        rc = -EINVAL;
                        break;
                    }
                }
            }
        } else if (strcmp(key, "sla_ports") == 0) {
            if (seen_mask & (1U << 10)) return -EINVAL;
            seen_mask |= (1U << 10);
            uint32_t tmp_ports[DIJUN_NET_SLA_MAX_SLA_PORTS];
            uint32_t tmp_cnt = 0;
            rc = parse_json_u32_array(json, json_len, &pos,
                                      tmp_ports, DIJUN_NET_SLA_MAX_SLA_PORTS,
                                      &tmp_cnt);
            if (rc == 0) {
                p.sla_port_cnt = tmp_cnt;
                for (uint32_t i = 0; i < tmp_cnt; i++) {
                    if (tmp_ports[i] == 0 || tmp_ports[i] > 65535U) {
                        rc = -EINVAL;
                        break;
                    }
                    p.sla_ports[i] = (uint16_t)tmp_ports[i];
                }
            }
        } else if (strcmp(key, "min_sleep_guard_ms") == 0) {
            if (seen_mask & (1U << 11)) return -EINVAL;
            seen_mask |= (1U << 11);
            rc = parse_json_u32(json, json_len, &pos, &p.min_sleep_guard_ms);
        } else if (strcmp(key, "max_wake_events_window") == 0) {
            if (seen_mask & (1U << 12)) return -EINVAL;
            seen_mask |= (1U << 12);
            rc = parse_json_u32(json, json_len, &pos, &p.max_wake_events_window);
        } else {
            return -EINVAL;
        }

        if (rc < 0) {
            return rc;
        }
        skip_ws(json, json_len, &pos);
        if (pos >= json_len) {
            return -EINVAL;
        }
        if (json[pos] == '}') {
            pos++;
            break;
        }
        if (json[pos] != ',') {
            return -EINVAL;
        }
        pos++;
    }

    skip_ws(json, json_len, &pos);
    if (pos != json_len) {
        return -EINVAL;
    }
    *out_policy = p;
    return 0;
}

int dijun_sla_policy_load_file(const char *path, dijun_sla_policy_t *out_policy)
{
    if (!path || !out_policy) {
        return -EINVAL;
    }
    uint8_t buf[16384];
    size_t len = 0;
    int rc = dijun_sla_read_file_safe(path, false, buf, sizeof(buf), &len);
    if (rc < 0) {
        return rc;
    }
    return dijun_sla_policy_parse_json((const char *)buf, len, out_policy);
}
