/* SPDX-License-Identifier: Apache-2.0
 * dijun_ble_wake_core.c - Pure C11 BLE Car-Key Wake Whitelist Engine.
 * Zero external deps (DT_NEEDED=['libc.so']), zero TLS, zero chmod/fchmod/
 * system/popen/abort/bcmp, zero direct kernel freezer device opens.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_ble_wake.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t g_lease_mu = PTHREAD_MUTEX_INITIALIZER;

static uint64_t bw_sat_add_u64(uint64_t a, uint64_t b)
{
    return (b > UINT64_MAX - a) ? UINT64_MAX : (a + b);
}

static bool bw_boot_id_valid(const char *s, size_t len)
{
    if (!s || len < 4u || len >= BLE_WAKE_BOOT_ID_MAX) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

/* Bluetooth SIG Base UUID: 00000000-0000-1000-8000-00805F9B34FB */
static const uint8_t k_bt_base_uuid[16] = {
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x80u, 0x5Fu, 0x9Bu, 0x34u, 0xFBu
};

static uint64_t bw_mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void bw_strlcpy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    if (n > 0u) memcpy(dst, src, n);
    dst[n] = '\0';
}

static void bw_set_err(char *err_buf, size_t err_cap, const char *msg)
{
    if (err_buf && err_cap > 0u) {
        bw_strlcpy(err_buf, err_cap, msg);
    }
}

static int bw_hex_val(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return 10 + (int)(c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (int)(c - 'A');
    return -1;
}

static bool bw_safe_file_path(const char *path)
{
    if (!path || path[0] != '/') return false;
    size_t len = strlen(path);
    if (len == 0u || len >= 240u) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu || c == ';' || c == '|' || c == '`' || c == '$') {
            return false;
        }
    }
    if (strstr(path, "/../") != NULL || strcmp(path + (len >= 3u ? len - 3u : 0u), "/..") == 0) {
        return false;
    }
    return true;
}

void ble_wake_cfg_defaults(ble_wake_cfg_t *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    bw_strlcpy(cfg->lease_file, sizeof(cfg->lease_file), BLE_WAKE_DEFAULT_LEASE_FILE);
    bw_strlcpy(cfg->boot_id_file, sizeof(cfg->boot_id_file), BLE_WAKE_DEFAULT_BOOT_ID_FILE);
    bw_strlcpy(cfg->wake_sock, sizeof(cfg->wake_sock), BLE_WAKE_DEFAULT_WAKE_SOCK);
    cfg->global_max_per_min = BLE_WAKE_DEFAULT_GLOBAL_PER_MIN;
    cfg->backoff_base_ms    = BLE_WAKE_DEFAULT_BACKOFF_BASE;
    cfg->default_lease_ms   = BLE_WAKE_DEFAULT_LEASE_MS;
    cfg->min_rssi_dbm       = -128;
    cfg->enable_lease_file  = false;
    cfg->enable_wake_sock   = true;
}

const char *ble_wake_decision_name(ble_wake_decision_t d)
{
    switch (d) {
    case BLE_WAKE_DECISION_WAKE:          return "WAKE";
    case BLE_WAKE_DECISION_NO_MATCH:      return "NO_MATCH";
    case BLE_WAKE_DECISION_COOLDOWN:      return "COOLDOWN";
    case BLE_WAKE_DECISION_BACKOFF:       return "BACKOFF";
    case BLE_WAKE_DECISION_GLOBAL_LIMIT:  return "GLOBAL_LIMIT";
    case BLE_WAKE_DECISION_RULE_DISABLED: return "RULE_DISABLED";
    default:                              return "NONE";
    }
}

int ble_wake_parse_uuid(const char *str, ble_wake_uuid_t *out)
{
    if (!str || !out) return BLE_WAKE_ERR_EINVAL;
    size_t len = strlen(str);
    if (len == 0u) return BLE_WAKE_ERR_EINVAL;

    const char *p = str;
    if (len >= 2u && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        len -= 2u;
    }

    if (len == 4u) {
        int h0 = bw_hex_val(p[0]);
        int h1 = bw_hex_val(p[1]);
        int h2 = bw_hex_val(p[2]);
        int h3 = bw_hex_val(p[3]);
        if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return BLE_WAKE_ERR_EINVAL;
        memcpy(out->bytes, k_bt_base_uuid, 16u);
        out->bytes[2] = (uint8_t)((h0 << 4) | h1);
        out->bytes[3] = (uint8_t)((h2 << 4) | h3);
        return BLE_WAKE_OK;
    }

    if (len == 8u) {
        uint8_t tmp[4];
        for (size_t i = 0u; i < 4u; ++i) {
            int hi = bw_hex_val(p[i * 2u]);
            int lo = bw_hex_val(p[i * 2u + 1u]);
            if (hi < 0 || lo < 0) return BLE_WAKE_ERR_EINVAL;
            tmp[i] = (uint8_t)((hi << 4) | lo);
        }
        memcpy(out->bytes, k_bt_base_uuid, 16u);
        memcpy(out->bytes, tmp, 4u);
        return BLE_WAKE_OK;
    }

    if (len == 36u && p[8] == '-' && p[13] == '-' && p[18] == '-' && p[23] == '-') {
        size_t bi = 0u;
        for (size_t i = 0u; i < 36u; ) {
            if (p[i] == '-') {
                ++i;
                continue;
            }
            if (i + 1u >= 36u || bi >= 16u) return BLE_WAKE_ERR_EINVAL;
            int hi = bw_hex_val(p[i]);
            int lo = bw_hex_val(p[i + 1u]);
            if (hi < 0 || lo < 0) return BLE_WAKE_ERR_EINVAL;
            out->bytes[bi++] = (uint8_t)((hi << 4) | lo);
            i += 2u;
        }
        return (bi == 16u) ? BLE_WAKE_OK : BLE_WAKE_ERR_EINVAL;
    }

    return BLE_WAKE_ERR_EINVAL;
}

void ble_wake_format_uuid(const ble_wake_uuid_t *uuid, char *out, size_t cap)
{
    if (!uuid || !out || cap < 37u) {
        if (out && cap > 0u) out[0] = '\0';
        return;
    }
    const uint8_t *b = uuid->bytes;
    snprintf(out, cap,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

bool ble_wake_uuid_equal(const ble_wake_uuid_t *a, const ble_wake_uuid_t *b)
{
    if (!a || !b) return false;
    return memcmp(a->bytes, b->bytes, 16u) == 0;
}

bool ble_wake_validate_pkg_name(const char *pkg)
{
    if (!pkg || pkg[0] == '\0') return false;
    size_t len = strlen(pkg);
    if (len > BLE_WAKE_MAX_PKG_LEN) return false;
    if (pkg[0] == '.' || pkg[len - 1u] == '.' || pkg[0] == '-') return false;
    bool prev_dot = false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    return true;
}

bool ble_wake_validate_label(const char *label)
{
    if (!label || label[0] == '\0') return false;
    size_t len = strlen(label);
    if (len > BLE_WAKE_MAX_LABEL_LEN) return false;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char c = (unsigned char)label[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static void bw_rule_defaults(ble_wake_rule_t *r)
{
    memset(r, 0, sizeof(*r));
    r->enabled        = true;
    r->lease_ms       = BLE_WAKE_DEFAULT_LEASE_MS;
    r->cooldown_ms    = BLE_WAKE_DEFAULT_COOLDOWN_MS;
    r->burst_allow    = BLE_WAKE_DEFAULT_BURST_ALLOW;
    r->max_backoff_ms = BLE_WAKE_DEFAULT_MAX_BACKOFF_MS;
}

static int bw_finalize_rule(ble_wake_rule_t *r, char *err_buf, size_t err_cap)
{
    if (!r->has_uuid && !r->has_pkg) {
        bw_set_err(err_buf, err_cap, "rule requires at least uuid or pkg");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (r->lease_ms < BLE_WAKE_MIN_LEASE_MS || r->lease_ms > BLE_WAKE_MAX_LEASE_MS) {
        bw_set_err(err_buf, err_cap, "lease_ms out of [200, 60000]");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (r->cooldown_ms > BLE_WAKE_MAX_COOLDOWN_MS) {
        bw_set_err(err_buf, err_cap, "cooldown_ms exceeds 300000");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (r->burst_allow == 0u || r->burst_allow > 32u) {
        bw_set_err(err_buf, err_cap, "burst_allow out of [1, 32]");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (r->max_backoff_ms < r->cooldown_ms || r->max_backoff_ms > 600000u) {
        bw_set_err(err_buf, err_cap, "max_backoff_ms invalid");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (r->label[0] == '\0') {
        if (r->has_pkg) {
            bw_strlcpy(r->label, sizeof(r->label), "rule_pkg");
        } else {
            bw_strlcpy(r->label, sizeof(r->label), "rule_uuid");
        }
    }
    return BLE_WAKE_OK;
}

static int bw_apply_rule_kv(ble_wake_rule_t *r, const char *key, const char *val,
                            char *err_buf, size_t err_cap)
{
    if (strcmp(key, "uuid") == 0) {
        if (ble_wake_parse_uuid(val, &r->uuid) != BLE_WAKE_OK) {
            bw_set_err(err_buf, err_cap, "invalid uuid");
            return BLE_WAKE_ERR_EINVAL;
        }
        r->has_uuid = true;
        return BLE_WAKE_OK;
    }
    if (strcmp(key, "pkg") == 0) {
        if (!ble_wake_validate_pkg_name(val)) {
            bw_set_err(err_buf, err_cap, "invalid pkg name");
            return BLE_WAKE_ERR_EINVAL;
        }
        bw_strlcpy(r->pkg_name, sizeof(r->pkg_name), val);
        r->has_pkg = true;
        return BLE_WAKE_OK;
    }
    if (strcmp(key, "label") == 0) {
        if (!ble_wake_validate_label(val)) {
            bw_set_err(err_buf, err_cap, "invalid label");
            return BLE_WAKE_ERR_EINVAL;
        }
        bw_strlcpy(r->label, sizeof(r->label), val);
        return BLE_WAKE_OK;
    }
    if (strcmp(key, "enabled") == 0) {
        if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0) {
            r->enabled = true;
        } else if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0) {
            r->enabled = false;
        } else {
            bw_set_err(err_buf, err_cap, "invalid enabled boolean");
            return BLE_WAKE_ERR_EINVAL;
        }
        return BLE_WAKE_OK;
    }
    if (strcmp(key, "lease_ms") == 0 || strcmp(key, "cooldown_ms") == 0 ||
        strcmp(key, "burst_allow") == 0 || strcmp(key, "max_backoff_ms") == 0) {
        if (val[0] == '\0' || !isdigit((unsigned char)val[0])) {
            bw_set_err(err_buf, err_cap, "numeric value must be unsigned decimal");
            return BLE_WAKE_ERR_EINVAL;
        }
        char *endp = NULL;
        errno = 0;
        unsigned long v = strtoul(val, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0' || v > 600000UL) {
            bw_set_err(err_buf, err_cap, "numeric value out of range");
            return BLE_WAKE_ERR_EINVAL;
        }
        if (strcmp(key, "lease_ms") == 0) r->lease_ms = (uint32_t)v;
        else if (strcmp(key, "cooldown_ms") == 0) r->cooldown_ms = (uint32_t)v;
        else if (strcmp(key, "burst_allow") == 0) r->burst_allow = (uint32_t)v;
        else r->max_backoff_ms = (uint32_t)v;
        return BLE_WAKE_OK;
    }
    bw_set_err(err_buf, err_cap, "unknown config key");
    return BLE_WAKE_ERR_EINVAL;
}

/* Minimal strict bounded JSON parser (no escapes with control bytes, no extra types) */
struct json_cur {
    const char *s;
    size_t      len;
    size_t      pos;
};

static void js_skip_ws(struct json_cur *c)
{
    while (c->pos < c->len) {
        char ch = c->s[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
            c->pos++;
        } else {
            break;
        }
    }
}

static int js_read_string(struct json_cur *c, char *out, size_t cap)
{
    js_skip_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '"') return BLE_WAKE_ERR_BADMSG;
    c->pos++;
    size_t oi = 0u;
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->s[c->pos++];
        if (ch == '"') {
            out[oi] = '\0';
            return BLE_WAKE_OK;
        }
        /* Reject raw control characters and backslash escapes (prevents injection tricks). */
        if (ch < 0x20u || ch == 0x7Fu || ch == '\\') {
            return BLE_WAKE_ERR_BADMSG;
        }
        if (oi + 1u >= cap) return BLE_WAKE_ERR_NAMETOOLONG;
        out[oi++] = (char)ch;
    }
    return BLE_WAKE_ERR_BADMSG;
}

static int js_read_uint_str(struct json_cur *c, char *out, size_t cap)
{
    js_skip_ws(c);
    size_t oi = 0u;
    while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) {
        if (oi + 1u >= cap) return BLE_WAKE_ERR_BADMSG;
        out[oi++] = c->s[c->pos++];
    }
    if (oi == 0u) return BLE_WAKE_ERR_BADMSG;
    out[oi] = '\0';
    return BLE_WAKE_OK;
}

static int js_read_bool_str(struct json_cur *c, char *out, size_t cap)
{
    js_skip_ws(c);
    if (c->pos + 4u <= c->len && memcmp(c->s + c->pos, "true", 4u) == 0) {
        c->pos += 4u;
        bw_strlcpy(out, cap, "true");
        return BLE_WAKE_OK;
    }
    if (c->pos + 5u <= c->len && memcmp(c->s + c->pos, "false", 5u) == 0) {
        c->pos += 5u;
        bw_strlcpy(out, cap, "false");
        return BLE_WAKE_OK;
    }
    return BLE_WAKE_ERR_BADMSG;
}

static int js_skip_value(struct json_cur *c, int depth)
{
    if (depth > 4) return BLE_WAKE_ERR_BADMSG;
    js_skip_ws(c);
    if (c->pos >= c->len) return BLE_WAKE_ERR_BADMSG;
    char ch = c->s[c->pos];
    if (ch == '"') {
        c->pos++;
        size_t slen = 0u;
        while (c->pos < c->len) {
            unsigned char u = (unsigned char)c->s[c->pos++];
            if (u == '"') return BLE_WAKE_OK;
            if (u < 0x20u || u == 0x7Fu || u == '\\') return BLE_WAKE_ERR_BADMSG;
            slen++;
            if (slen > 4096u) return BLE_WAKE_ERR_NAMETOOLONG;
        }
        return BLE_WAKE_ERR_BADMSG;
    }
    if (isdigit((unsigned char)ch) || ch == '-') {
        if (ch == '-') c->pos++;
        size_t int_digits = 0u;
        while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) {
            int_digits++;
            c->pos++;
        }
        if (int_digits == 0u) return BLE_WAKE_ERR_BADMSG;
        if (c->pos < c->len && c->s[c->pos] == '.') {
            c->pos++;
            size_t frac_digits = 0u;
            while (c->pos < c->len && isdigit((unsigned char)c->s[c->pos])) {
                frac_digits++;
                c->pos++;
            }
            if (frac_digits == 0u) return BLE_WAKE_ERR_BADMSG;
        }
        if (c->pos < c->len && (c->s[c->pos] == '.' || isalpha((unsigned char)c->s[c->pos]))) {
            return BLE_WAKE_ERR_BADMSG;
        }
        return BLE_WAKE_OK;
    }
    if (c->pos + 4u <= c->len && memcmp(c->s + c->pos, "true", 4u) == 0) { c->pos += 4u; return BLE_WAKE_OK; }
    if (c->pos + 5u <= c->len && memcmp(c->s + c->pos, "false", 5u) == 0) { c->pos += 5u; return BLE_WAKE_OK; }
    if (c->pos + 4u <= c->len && memcmp(c->s + c->pos, "null", 4u) == 0) { c->pos += 4u; return BLE_WAKE_OK; }
    if (ch == '[') {
        c->pos++;
        js_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; return BLE_WAKE_OK; }
        for (;;) {
            int rc = js_skip_value(c, depth + 1);
            if (rc != BLE_WAKE_OK) return rc;
            js_skip_ws(c);
            if (c->pos >= c->len) return BLE_WAKE_ERR_BADMSG;
            if (c->s[c->pos] == ',') { c->pos++; continue; }
            if (c->s[c->pos] == ']') { c->pos++; return BLE_WAKE_OK; }
            return BLE_WAKE_ERR_BADMSG;
        }
    }
    if (ch == '{') {
        c->pos++;
        js_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; return BLE_WAKE_OK; }
        for (;;) {
            char key[64];
            int rc = js_read_string(c, key, sizeof(key));
            if (rc != BLE_WAKE_OK) return rc;
            js_skip_ws(c);
            if (c->pos >= c->len || c->s[c->pos] != ':') return BLE_WAKE_ERR_BADMSG;
            c->pos++;
            rc = js_skip_value(c, depth + 1);
            if (rc != BLE_WAKE_OK) return rc;
            js_skip_ws(c);
            if (c->pos >= c->len) return BLE_WAKE_ERR_BADMSG;
            if (c->s[c->pos] == ',') { c->pos++; continue; }
            if (c->s[c->pos] == '}') { c->pos++; return BLE_WAKE_OK; }
            return BLE_WAKE_ERR_BADMSG;
        }
    }
    return BLE_WAKE_ERR_BADMSG;
}

static int bw_parse_json(const char *buf, size_t len,
                         ble_wake_rule_t *out_rules, uint32_t max_rules,
                         uint32_t *out_count, char *err_buf, size_t err_cap)
{
    struct json_cur c = { .s = buf, .len = len, .pos = 0u };
    bool saw_rules = false;
    uint32_t cnt = 0u;

    js_skip_ws(&c);
    if (c.pos >= c.len || c.s[c.pos] != '{') {
        bw_set_err(err_buf, err_cap, "JSON must start with '{'");
        return BLE_WAKE_ERR_BADMSG;
    }
    c.pos++;
    js_skip_ws(&c);
    if (c.pos < c.len && c.s[c.pos] == '}') {
        bw_set_err(err_buf, err_cap, "JSON missing rules array");
        return BLE_WAKE_ERR_BADMSG;
    }

    for (;;) {
        char top_key[32];
        int rc = js_read_string(&c, top_key, sizeof(top_key));
        if (rc != BLE_WAKE_OK) {
            bw_set_err(err_buf, err_cap, "invalid JSON top-level key");
            return rc;
        }
        js_skip_ws(&c);
        if (c.pos >= c.len || c.s[c.pos] != ':') {
            bw_set_err(err_buf, err_cap, "expected ':'");
            return BLE_WAKE_ERR_BADMSG;
        }
        c.pos++;
        js_skip_ws(&c);

        if (strcmp(top_key, "rules") == 0) {
            if (saw_rules) {
                bw_set_err(err_buf, err_cap, "duplicate rules key");
                return BLE_WAKE_ERR_BADMSG;
            }
            saw_rules = true;
            if (c.pos >= c.len || c.s[c.pos] != '[') {
                bw_set_err(err_buf, err_cap, "rules must be an array");
                return BLE_WAKE_ERR_BADMSG;
            }
            c.pos++;
            js_skip_ws(&c);
            if (c.pos < c.len && c.s[c.pos] == ']') {
                c.pos++;
            } else {
                for (;;) {
                    if (cnt >= max_rules) {
                        bw_set_err(err_buf, err_cap, "too many rules");
                        return BLE_WAKE_ERR_ENOSPC;
                    }
                    js_skip_ws(&c);
                    if (c.pos >= c.len || c.s[c.pos] != '{') {
                        bw_set_err(err_buf, err_cap, "rule entry must be object");
                        return BLE_WAKE_ERR_BADMSG;
                    }
                    c.pos++;
                    ble_wake_rule_t r;
                    bw_rule_defaults(&r);
                    uint32_t seen_mask = 0u;
                    js_skip_ws(&c);
                    if (c.pos < c.len && c.s[c.pos] == '}') {
                        bw_set_err(err_buf, err_cap, "empty rule object");
                        return BLE_WAKE_ERR_EINVAL;
                    }
                    for (;;) {
                        char rkey[32];
                        char rval[160];
                        rc = js_read_string(&c, rkey, sizeof(rkey));
                        if (rc != BLE_WAKE_OK) {
                            bw_set_err(err_buf, err_cap, "invalid rule key");
                            return rc;
                        }
                        js_skip_ws(&c);
                        if (c.pos >= c.len || c.s[c.pos] != ':') {
                            bw_set_err(err_buf, err_cap, "expected ':' in rule");
                            return BLE_WAKE_ERR_BADMSG;
                        }
                        c.pos++;
                        uint32_t bit = 0u;
                        if (strcmp(rkey, "uuid") == 0) {
                            bit = 1u << 0;
                            rc = js_read_string(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "pkg") == 0) {
                            bit = 1u << 1;
                            rc = js_read_string(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "label") == 0) {
                            bit = 1u << 2;
                            rc = js_read_string(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "enabled") == 0) {
                            bit = 1u << 3;
                            rc = js_read_bool_str(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "lease_ms") == 0) {
                            bit = 1u << 4;
                            rc = js_read_uint_str(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "cooldown_ms") == 0) {
                            bit = 1u << 5;
                            rc = js_read_uint_str(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "burst_allow") == 0) {
                            bit = 1u << 6;
                            rc = js_read_uint_str(&c, rval, sizeof(rval));
                        } else if (strcmp(rkey, "max_backoff_ms") == 0) {
                            bit = 1u << 7;
                            rc = js_read_uint_str(&c, rval, sizeof(rval));
                        } else {
                            bw_set_err(err_buf, err_cap, "unknown rule key");
                            return BLE_WAKE_ERR_EINVAL;
                        }
                        if (rc != BLE_WAKE_OK) {
                            bw_set_err(err_buf, err_cap, "invalid rule field value");
                            return rc;
                        }
                        if ((seen_mask & bit) != 0u) {
                            bw_set_err(err_buf, err_cap, "duplicate rule field");
                            return BLE_WAKE_ERR_EINVAL;
                        }
                        seen_mask |= bit;
                        rc = bw_apply_rule_kv(&r, rkey, rval, err_buf, err_cap);
                        if (rc != BLE_WAKE_OK) return rc;
                        js_skip_ws(&c);
                        if (c.pos >= c.len) {
                            bw_set_err(err_buf, err_cap, "unterminated rule object");
                            return BLE_WAKE_ERR_BADMSG;
                        }
                        if (c.s[c.pos] == ',') { c.pos++; continue; }
                        if (c.s[c.pos] == '}') { c.pos++; break; }
                        bw_set_err(err_buf, err_cap, "expected ',' or '}' in rule");
                        return BLE_WAKE_ERR_BADMSG;
                    }
                    rc = bw_finalize_rule(&r, err_buf, err_cap);
                    if (rc != BLE_WAKE_OK) return rc;
                    out_rules[cnt++] = r;
                    js_skip_ws(&c);
                    if (c.pos >= c.len) {
                        bw_set_err(err_buf, err_cap, "unterminated rules array");
                        return BLE_WAKE_ERR_BADMSG;
                    }
                    if (c.s[c.pos] == ',') { c.pos++; continue; }
                    if (c.s[c.pos] == ']') { c.pos++; break; }
                    bw_set_err(err_buf, err_cap, "expected ',' or ']' in rules");
                    return BLE_WAKE_ERR_BADMSG;
                }
            }
        } else if (strcmp(top_key, "version") == 0 || strcmp(top_key, "description") == 0) {
            rc = js_skip_value(&c, 0);
            if (rc != BLE_WAKE_OK) {
                bw_set_err(err_buf, err_cap, "invalid metadata value");
                return rc;
            }
        } else {
            bw_set_err(err_buf, err_cap, "unknown top-level key");
            return BLE_WAKE_ERR_EINVAL;
        }

        js_skip_ws(&c);
        if (c.pos >= c.len) {
            bw_set_err(err_buf, err_cap, "unterminated JSON object");
            return BLE_WAKE_ERR_BADMSG;
        }
        if (c.s[c.pos] == ',') { c.pos++; continue; }
        if (c.s[c.pos] == '}') { c.pos++; break; }
        bw_set_err(err_buf, err_cap, "expected ',' or '}'");
        return BLE_WAKE_ERR_BADMSG;
    }

    js_skip_ws(&c);
    if (c.pos != c.len) {
        bw_set_err(err_buf, err_cap, "trailing data after JSON");
        return BLE_WAKE_ERR_BADMSG;
    }
    if (!saw_rules) {
        bw_set_err(err_buf, err_cap, "JSON missing rules array");
        return BLE_WAKE_ERR_BADMSG;
    }
    *out_count = cnt;
    return BLE_WAKE_OK;
}

static int bw_parse_kv_lines(const char *buf, size_t len,
                             ble_wake_rule_t *out_rules, uint32_t max_rules,
                             uint32_t *out_count, char *err_buf, size_t err_cap)
{
    uint32_t cnt = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && buf[eol] != '\n') ++eol;
        size_t line_len = eol - pos;
        if (line_len > 0u && buf[pos + line_len - 1u] == '\r') line_len--;
        if (line_len > 512u) {
            bw_set_err(err_buf, err_cap, "KV line too long");
            return BLE_WAKE_ERR_EINVAL;
        }
        char line[513];
        if (line_len > 0u) memcpy(line, buf + pos, line_len);
        line[line_len] = '\0';
        pos = (eol < len) ? (eol + 1u) : len;

        char *s = line;
        while (*s == ' ' || *s == '\t') ++s;
        if (*s == '\0' || *s == '#') continue;
        if (cnt >= max_rules) {
            bw_set_err(err_buf, err_cap, "too many KV rules");
            return BLE_WAKE_ERR_ENOSPC;
        }
        ble_wake_rule_t r;
        bw_rule_defaults(&r);
        uint32_t seen_keys = 0u;
        while (*s != '\0') {
            while (*s == ' ' || *s == '\t') ++s;
            if (*s == '\0') break;
            char *eq = strchr(s, '=');
            if (!eq) {
                bw_set_err(err_buf, err_cap, "KV token missing '='");
                return BLE_WAKE_ERR_EINVAL;
            }
            *eq = '\0';
            char *val = eq + 1;
            char *sp = val;
            while (*sp != '\0' && *sp != ' ' && *sp != '\t') ++sp;
            if (*sp != '\0') {
                *sp = '\0';
                sp++;
            }
            uint32_t bit = 0u;
            if (strcmp(s, "uuid") == 0) bit = 1u << 0;
            else if (strcmp(s, "pkg") == 0) bit = 1u << 1;
            else if (strcmp(s, "label") == 0) bit = 1u << 2;
            else if (strcmp(s, "enabled") == 0) bit = 1u << 3;
            else if (strcmp(s, "lease_ms") == 0) bit = 1u << 4;
            else if (strcmp(s, "cooldown_ms") == 0) bit = 1u << 5;
            else if (strcmp(s, "burst_allow") == 0) bit = 1u << 6;
            else if (strcmp(s, "max_backoff_ms") == 0) bit = 1u << 7;
            else {
                bw_set_err(err_buf, err_cap, "unknown KV key");
                return BLE_WAKE_ERR_EINVAL;
            }
            if ((seen_keys & bit) != 0u) {
                bw_set_err(err_buf, err_cap, "duplicate KV key");
                return BLE_WAKE_ERR_EINVAL;
            }
            seen_keys |= bit;
            int rc = bw_apply_rule_kv(&r, s, val, err_buf, err_cap);
            if (rc != BLE_WAKE_OK) return rc;
            s = sp;
        }
        int rc = bw_finalize_rule(&r, err_buf, err_cap);
        if (rc != BLE_WAKE_OK) return rc;
        out_rules[cnt++] = r;
    }
    *out_count = cnt;
    return BLE_WAKE_OK;
}

int ble_wake_parse_config_buf(const char *buf, size_t len,
                              ble_wake_rule_t *out_rules, uint32_t max_rules,
                              uint32_t *out_count, char *err_buf, size_t err_cap)
{
    if (!buf || !out_rules || !out_count || max_rules == 0u) {
        bw_set_err(err_buf, err_cap, "null argument");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (len > BLE_WAKE_MAX_CONFIG_BYTES) {
        bw_set_err(err_buf, err_cap, "config exceeds 64 KiB cap");
        return BLE_WAKE_ERR_EOVERFLOW;
    }
    for (size_t i = 0u; i < len; ++i) {
        if (buf[i] == '\0') {
            bw_set_err(err_buf, err_cap, "embedded NUL byte rejected");
            return BLE_WAKE_ERR_BADMSG;
        }
    }
    size_t i = 0u;
    while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\n' || buf[i] == '\r')) {
        ++i;
    }
    if (i < len && buf[i] == '{') {
        return bw_parse_json(buf, len, out_rules, max_rules, out_count, err_buf, err_cap);
    }
    return bw_parse_kv_lines(buf, len, out_rules, max_rules, out_count, err_buf, err_cap);
}

int ble_wake_init(ble_wake_ctx_t *ctx, const ble_wake_cfg_t *cfg)
{
    if (!ctx) return BLE_WAKE_ERR_EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        ble_wake_cfg_defaults(&ctx->cfg);
    }
    if (ctx->cfg.global_max_per_min == 0u || ctx->cfg.global_max_per_min > BLE_WAKE_MAX_GLOBAL_PER_MIN) {
        ctx->cfg.global_max_per_min = BLE_WAKE_DEFAULT_GLOBAL_PER_MIN;
    }
    if (ctx->cfg.backoff_base_ms == 0u || ctx->cfg.backoff_base_ms > 60000u) {
        ctx->cfg.backoff_base_ms = BLE_WAKE_DEFAULT_BACKOFF_BASE;
    }
    if (ctx->cfg.default_lease_ms < BLE_WAKE_MIN_LEASE_MS || ctx->cfg.default_lease_ms > BLE_WAKE_MAX_LEASE_MS) {
        ctx->cfg.default_lease_ms = BLE_WAKE_DEFAULT_LEASE_MS;
    }
    if (ctx->cfg.boot_id_file[0] == '\0') {
        bw_strlcpy(ctx->cfg.boot_id_file, sizeof(ctx->cfg.boot_id_file), BLE_WAKE_DEFAULT_BOOT_ID_FILE);
    }
    if (pthread_mutex_init(&ctx->mu, NULL) != 0) {
        return BLE_WAKE_ERR_IO;
    }
    ctx->mu_inited = true;
    (void)ble_wake_read_boot_id_file(ctx->cfg.boot_id_file, ctx->boot_id, sizeof(ctx->boot_id));
    return BLE_WAKE_OK;
}

void ble_wake_destroy(ble_wake_ctx_t *ctx)
{
    if (!ctx) return;
    if (ctx->mu_inited) {
        pthread_mutex_destroy(&ctx->mu);
        ctx->mu_inited = false;
    }
}

int ble_wake_set_rules(ble_wake_ctx_t *ctx, const ble_wake_rule_t *rules, uint32_t count)
{
    if (!ctx || !ctx->mu_inited) return BLE_WAKE_ERR_EINVAL;
    if (count > BLE_WAKE_MAX_RULES) return BLE_WAKE_ERR_ENOSPC;
    if (count > 0u && !rules) return BLE_WAKE_ERR_EINVAL;

    pthread_mutex_lock(&ctx->mu);
    memset(ctx->rules, 0, sizeof(ctx->rules));
    memset(ctx->rstate, 0, sizeof(ctx->rstate));
    if (count > 0u) {
        memcpy(ctx->rules, rules, count * sizeof(ble_wake_rule_t));
    }
    ctx->rule_count = count;
    ctx->stats.rule_count = count;
    pthread_mutex_unlock(&ctx->mu);
    return BLE_WAKE_OK;
}

int ble_wake_load_config_file(ble_wake_ctx_t *ctx, const char *path,
                              char *err_buf, size_t err_cap)
{
    if (!ctx || !path) return BLE_WAKE_ERR_EINVAL;
    if (!bw_safe_file_path(path)) {
        bw_set_err(err_buf, err_cap, "unsafe config path");
        return BLE_WAKE_ERR_EINVAL;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        bw_set_err(err_buf, err_cap, (e == ELOOP) ? "config symlink rejected" : "cannot open config");
        return -e;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        bw_set_err(err_buf, err_cap, "config must be regular file");
        return BLE_WAKE_ERR_EINVAL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > BLE_WAKE_MAX_CONFIG_BYTES) {
        close(fd);
        bw_set_err(err_buf, err_cap, "config exceeds 64 KiB cap");
        return BLE_WAKE_ERR_EOVERFLOW;
    }

    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return BLE_WAKE_ERR_NOMEM;
    }
    size_t off = 0u;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            free(buf);
            close(fd);
            return -e;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';

    ble_wake_rule_t *tmp = (ble_wake_rule_t *)calloc(BLE_WAKE_MAX_RULES, sizeof(*tmp));
    if (!tmp) {
        free(buf);
        return BLE_WAKE_ERR_NOMEM;
    }
    uint32_t cnt = 0u;
    int rc = ble_wake_parse_config_buf(buf, off, tmp, BLE_WAKE_MAX_RULES, &cnt, err_buf, err_cap);
    free(buf);
    if (rc == BLE_WAKE_OK) {
        if (cnt == 0u) {
            bw_set_err(err_buf, err_cap, "empty rules rejected");
            free(tmp);
            return BLE_WAKE_ERR_EINVAL;
        }
        rc = ble_wake_set_rules(ctx, tmp, cnt);
    }
    free(tmp);
    return rc;
}

int ble_wake_read_boot_id_file(const char *path, char *out, size_t cap)
{
    if (!out || cap < 2u) return BLE_WAKE_ERR_EINVAL;
    out[0] = '\0';
    if (!bw_safe_file_path(path)) return BLE_WAKE_ERR_EINVAL;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return BLE_WAKE_ERR_EINVAL;
    }

    char raw[128];
    ssize_t n = read(fd, raw, sizeof(raw) - 1u);
    int rerr = (n < 0) ? errno : 0;
    close(fd);
    if (n <= 0) return (n < 0) ? -rerr : BLE_WAKE_ERR_BADMSG;
    raw[n] = '\0';
    if (memchr(raw, '\0', (size_t)n) != NULL) return BLE_WAKE_ERR_BADMSG;

    const char *p = raw;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    size_t blen = 0u;
    while (p[blen] != '\0' && p[blen] != ' ' && p[blen] != '\t' &&
           p[blen] != '\r' && p[blen] != '\n') {
        blen++;
    }
    if (!bw_boot_id_valid(p, blen) || blen >= cap) {
        return BLE_WAKE_ERR_BADMSG;
    }
    memcpy(out, p, blen);
    out[blen] = '\0';
    return BLE_WAKE_OK;
}

static uint64_t bw_read_existing_lease_for_boot(const char *path,
                                                const char *cur_boot_id,
                                                char *out_gen, size_t gen_cap)
{
    if (out_gen && gen_cap > 0u) out_gen[0] = '\0';
    if (!cur_boot_id || !bw_boot_id_valid(cur_boot_id, strlen(cur_boot_id))) {
        return 0u;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0u;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0u;
    }
    char buf[192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0u;
    buf[n] = '\0';
    if (memchr(buf, '\0', (size_t)n) != NULL) return 0u;

    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (!isdigit((unsigned char)*p)) return 0u;

    char *endp = NULL;
    errno = 0;
    unsigned long long val = strtoull(p, &endp, 10);
    if (errno != 0 || endp == p || val == 0ULL) return 0u;

    /* P1-06 strict boot_id= token match (reject bare numeric or cross-reboot leases) */
    const char *bid_tok = strstr(buf, "boot_id=");
    if (!bid_tok || (bid_tok != buf && bid_tok[-1] != ' ' && bid_tok[-1] != '\t' &&
                     bid_tok[-1] != '\r' && bid_tok[-1] != '\n')) {
        return 0u;
    }
    const char *bv = bid_tok + 8;
    size_t blen = 0u;
    while (bv[blen] != '\0' && bv[blen] != ' ' && bv[blen] != '\t' &&
           bv[blen] != '\r' && bv[blen] != '\n') {
        blen++;
    }
    size_t cur_len = strlen(cur_boot_id);
    if (!bw_boot_id_valid(bv, blen) || blen != cur_len ||
        memcmp(bv, cur_boot_id, cur_len) != 0) {
        return 0u;
    }

    if (out_gen && gen_cap > 1u) {
        const char *gen_tok = strstr(buf, "instance_gen=");
        if (gen_tok && (gen_tok == buf || gen_tok[-1] == ' ' || gen_tok[-1] == '\t' ||
                        gen_tok[-1] == '\r' || gen_tok[-1] == '\n')) {
            const char *gv = gen_tok + 13;
            size_t glen = 0u;
            bool ok_digits = true;
            while (gv[glen] != '\0' && gv[glen] != ' ' && gv[glen] != '\t' &&
                   gv[glen] != '\r' && gv[glen] != '\n') {
                if (!isdigit((unsigned char)gv[glen])) {
                    ok_digits = false;
                    break;
                }
                glen++;
            }
            if (ok_digits && glen > 0u && glen < gen_cap) {
                memcpy(out_gen, gv, glen);
                out_gen[glen] = '\0';
            }
        }
    }
    return (uint64_t)val;
}

int ble_wake_extend_lease_file_ex(const char *path, const char *boot_id,
                                  uint64_t new_deadline_ms, uint64_t seq,
                                  uint64_t *out_effective_ms)
{
    if (!bw_safe_file_path(path)) return BLE_WAKE_ERR_EINVAL;
    if (!boot_id || !bw_boot_id_valid(boot_id, strlen(boot_id))) {
        return BLE_WAKE_ERR_EINVAL;
    }

    char lock_path[280];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.bw.lock", path);
    if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) return BLE_WAKE_ERR_NAMETOOLONG;

    pthread_mutex_lock(&g_lease_mu);

    int lock_fd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock_fd < 0) {
        int e = errno;
        pthread_mutex_unlock(&g_lease_mu);
        return -e;
    }
    struct stat lst;
    if (fstat(lock_fd, &lst) != 0 || !S_ISREG(lst.st_mode)) {
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return BLE_WAKE_ERR_EINVAL;
    }
    while (flock(lock_fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            int e = errno;
            close(lock_fd);
            pthread_mutex_unlock(&g_lease_mu);
            return -e;
        }
    }

    /* Fail-closed if existing target is a FIFO, symlink, device, or directory */
    struct stat pst;
    if (lstat(path, &pst) == 0 && !S_ISREG(pst.st_mode)) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return BLE_WAKE_ERR_EINVAL;
    }

    char saved_gen[32];
    uint64_t existing = bw_read_existing_lease_for_boot(path, boot_id, saved_gen, sizeof(saved_gen));
    uint64_t effective = (new_deadline_ms > existing) ? new_deadline_ms : existing;
    if (effective == existing && existing > 0u) {
        if (out_effective_ms) *out_effective_ms = existing;
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return BLE_WAKE_OK;
    }

    char tmp_path[300];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.bw.%d.%llu",
                     path, (int)getpid(), (unsigned long long)seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return BLE_WAKE_ERR_NAMETOOLONG;
    }

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        int e = errno;
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return -e;
    }

    char line[192];
    int l;
    if (saved_gen[0] != '\0') {
        l = snprintf(line, sizeof(line), "%llu boot_id=%s instance_gen=%s\n",
                     (unsigned long long)effective, boot_id, saved_gen);
    } else {
        l = snprintf(line, sizeof(line), "%llu boot_id=%s\n",
                     (unsigned long long)effective, boot_id);
    }
    if (l <= 0 || (size_t)l >= sizeof(line)) {
        close(fd);
        (void)unlink(tmp_path);
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return BLE_WAKE_ERR_IO;
    }
    size_t off = 0u;
    while (off < (size_t)l) {
        ssize_t w = write(fd, line + off, (size_t)l - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            (void)unlink(tmp_path);
            (void)flock(lock_fd, LOCK_UN);
            close(lock_fd);
            pthread_mutex_unlock(&g_lease_mu);
            return -e;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    if (rename(tmp_path, path) != 0) {
        int e = errno;
        (void)unlink(tmp_path);
        (void)flock(lock_fd, LOCK_UN);
        close(lock_fd);
        pthread_mutex_unlock(&g_lease_mu);
        return -e;
    }
    if (out_effective_ms) *out_effective_ms = effective;
    (void)flock(lock_fd, LOCK_UN);
    close(lock_fd);
    pthread_mutex_unlock(&g_lease_mu);
    return BLE_WAKE_OK;
}

int ble_wake_extend_lease_file(const char *path, uint64_t new_deadline_ms,
                               uint64_t seq, uint64_t *out_effective_ms)
{
    char boot_id[BLE_WAKE_BOOT_ID_MAX];
    int brc = ble_wake_read_boot_id_file(BLE_WAKE_DEFAULT_BOOT_ID_FILE, boot_id, sizeof(boot_id));
    if (brc != BLE_WAKE_OK) return brc;
    return ble_wake_extend_lease_file_ex(path, boot_id, new_deadline_ms, seq, out_effective_ms);
}

int ble_wake_notify_uds(const char *sock_path, const ble_wake_action_t *action)
{
    if (!bw_safe_file_path(sock_path) || !action) return BLE_WAKE_ERR_EINVAL;
    struct sockaddr_un sun;
    if (strlen(sock_path) >= sizeof(sun.sun_path)) return BLE_WAKE_ERR_NAMETOOLONG;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    bw_strlcpy(sun.sun_path, sizeof(sun.sun_path), sock_path);

    int crc = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (crc != 0 && errno != EINPROGRESS) {
        int e = errno;
        close(fd);
        return -e;
    }
    if (crc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) {
            close(fd);
            return (pr == 0) ? BLE_WAKE_ERR_ETIMEDOUT : -errno;
        }
        int so_err = 0;
        socklen_t so_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
            int e = errno;
            close(fd);
            return -e;
        }
        if (so_err != 0) {
            close(fd);
            return -so_err;
        }
    }

    char msg[192];
    int ml = snprintf(msg, sizeof(msg), "THAW reason=%s lease_ms=%u\n", action->reason, action->lease_ms);
    if (ml <= 0 || (size_t)ml >= sizeof(msg)) {
        close(fd);
        return BLE_WAKE_ERR_EINVAL;
    }
    ssize_t w = send(fd, msg, (size_t)ml, MSG_NOSIGNAL | MSG_DONTWAIT);
    int ret = (w == (ssize_t)ml) ? BLE_WAKE_OK : ((w < 0) ? -errno : BLE_WAKE_ERR_IO);
    close(fd);
    return ret;
}

static bool bw_rule_matches(const ble_wake_rule_t *r, const ble_wake_adv_event_t *ev)
{
    if (r->has_uuid) {
        if (!ev->has_uuid || !ble_wake_uuid_equal(&r->uuid, &ev->service_uuid)) {
            return false;
        }
    }
    if (r->has_pkg) {
        if (!ev->has_pkg || strcmp(r->pkg_name, ev->pkg_name) != 0) {
            return false;
        }
    }
    return true;
}

static uint32_t bw_count_global_recent(const ble_wake_ctx_t *ctx, uint64_t now_ms)
{
    uint32_t recent = 0u;
    for (uint32_t i = 0u; i < ctx->global_hist_len; ++i) {
        uint64_t ts = ctx->global_hist_ms[i];
        if (now_ms >= ts && (now_ms - ts) < 60000ULL) {
            recent++;
        }
    }
    return recent;
}

static void bw_record_global_wake(ble_wake_ctx_t *ctx, uint64_t now_ms)
{
    ctx->global_hist_ms[ctx->global_hist_head] = now_ms;
    ctx->global_hist_head = (ctx->global_hist_head + 1u) % BLE_WAKE_MAX_EVENTS_RING;
    if (ctx->global_hist_len < BLE_WAKE_MAX_EVENTS_RING) {
        ctx->global_hist_len++;
    }
}

ble_wake_decision_t ble_wake_process_event(ble_wake_ctx_t *ctx,
                                           const ble_wake_adv_event_t *ev,
                                           ble_wake_action_t *out_action)
{
    if (!ctx || !ctx->mu_inited || !ev) return BLE_WAKE_DECISION_NONE;
    if (ev->has_pkg && !ble_wake_validate_pkg_name(ev->pkg_name)) {
        return BLE_WAKE_DECISION_NO_MATCH;
    }

    uint64_t now = (ev->timestamp_ms > 0u) ? ev->timestamp_ms : bw_mono_ms();
    ble_wake_action_t act;
    memset(&act, 0, sizeof(act));

    ble_wake_notify_cb_t cb = NULL;
    void *cb_ud = NULL;
    char lease_file[256];
    char boot_id_file[256];
    char boot_id[BLE_WAKE_BOOT_ID_MAX];
    char wake_sock[256];
    bool do_lease = false;
    bool do_sock = false;
    uint64_t seq = 0u;

    pthread_mutex_lock(&ctx->mu);
    /* Enforce monotonic high-water mark clock against rollback attacks */
    if (now < ctx->mono_floor_ms) {
        now = ctx->mono_floor_ms;
    } else {
        ctx->mono_floor_ms = now;
    }
    ctx->stats.events_seen++;

    if (ctx->cfg.min_rssi_dbm > -128 && ev->rssi_dbm < ctx->cfg.min_rssi_dbm) {
        ctx->stats.suppressed_rssi++;
        pthread_mutex_unlock(&ctx->mu);
        return BLE_WAKE_DECISION_NO_MATCH;
    }

    int match_idx = -1;
    bool saw_disabled = false;
    for (uint32_t i = 0u; i < ctx->rule_count; ++i) {
        if (bw_rule_matches(&ctx->rules[i], ev)) {
            if (!ctx->rules[i].enabled) {
                saw_disabled = true;
                continue;
            }
            match_idx = (int)i;
            break;
        }
    }
    if (match_idx < 0) {
        pthread_mutex_unlock(&ctx->mu);
        return saw_disabled ? BLE_WAKE_DECISION_RULE_DISABLED : BLE_WAKE_DECISION_NO_MATCH;
    }

    ble_wake_rule_t *r = &ctx->rules[match_idx];
    ble_wake_rule_state_t *rs = &ctx->rstate[match_idx];
    ctx->stats.matches++;
    rs->total_matches++;

    if (rs->backoff_until_ms > 0u && now < rs->backoff_until_ms) {
        ctx->stats.suppressed_backoff++;
        rs->total_suppressed++;
        pthread_mutex_unlock(&ctx->mu);
        return BLE_WAKE_DECISION_BACKOFF;
    }

    if (rs->last_wake_ms > 0u && (now - rs->last_wake_ms) < (uint64_t)r->cooldown_ms) {
        rs->burst_count++;
        if (rs->burst_count >= r->burst_allow) {
            uint64_t shift = (rs->backoff_level < 10u) ? rs->backoff_level : 10u;
            uint64_t bo = (uint64_t)ctx->cfg.backoff_base_ms << shift;
            if (bo > (uint64_t)r->max_backoff_ms) bo = (uint64_t)r->max_backoff_ms;
            rs->backoff_until_ms = bw_sat_add_u64(now, bo);
            if (rs->backoff_level < 10u) rs->backoff_level++;
            rs->burst_count = 0u;
            ctx->stats.suppressed_backoff++;
            rs->total_suppressed++;
            pthread_mutex_unlock(&ctx->mu);
            return BLE_WAKE_DECISION_BACKOFF;
        }
        ctx->stats.suppressed_cooldown++;
        rs->total_suppressed++;
        pthread_mutex_unlock(&ctx->mu);
        return BLE_WAKE_DECISION_COOLDOWN;
    }

    if (bw_count_global_recent(ctx, now) >= ctx->cfg.global_max_per_min) {
        ctx->stats.suppressed_global++;
        rs->total_suppressed++;
        pthread_mutex_unlock(&ctx->mu);
        return BLE_WAKE_DECISION_GLOBAL_LIMIT;
    }

    /* Reset backoff cleanly once a wake passes after quiet period */
    if (rs->last_wake_ms > 0u && (now - rs->last_wake_ms) >= (uint64_t)r->max_backoff_ms) {
        rs->backoff_level = 0u;
        rs->burst_count = 0u;
    }

    rs->last_wake_ms = now;
    rs->backoff_until_ms = 0u;
    rs->total_wakes++;
    bw_record_global_wake(ctx, now);
    ctx->stats.wakes_triggered++;

    act.rule_index     = (uint32_t)match_idx;
    act.lease_ms       = r->lease_ms;
    act.lease_until_ms = bw_sat_add_u64(now, (uint64_t)r->lease_ms);
    act.matched_uuid   = r->has_uuid ? r->uuid : ev->service_uuid;
    bw_strlcpy(act.matched_label, sizeof(act.matched_label), r->label);
    bw_strlcpy(act.matched_pkg, sizeof(act.matched_pkg),
               r->has_pkg ? r->pkg_name : (ev->has_pkg ? ev->pkg_name : "ble_car_key"));
    snprintf(act.reason, sizeof(act.reason), "ble_carkey_%s", r->label);

    cb = ctx->cfg.wake_cb;
    cb_ud = ctx->cfg.wake_cb_ud;
    do_lease = ctx->cfg.enable_lease_file && ctx->cfg.lease_file[0] != '\0';
    do_sock  = ctx->cfg.enable_wake_sock && ctx->cfg.wake_sock[0] != '\0';
    if (do_lease) {
        bw_strlcpy(lease_file, sizeof(lease_file), ctx->cfg.lease_file);
        bw_strlcpy(boot_id_file, sizeof(boot_id_file), ctx->cfg.boot_id_file);
        bw_strlcpy(boot_id, sizeof(boot_id), ctx->boot_id);
    }
    if (do_sock)  bw_strlcpy(wake_sock, sizeof(wake_sock), ctx->cfg.wake_sock);
    seq = ++ctx->tmp_seq;
    if (act.lease_until_ms > ctx->stats.last_lease_until_ms) {
        ctx->stats.last_lease_until_ms = act.lease_until_ms;
    }
    pthread_mutex_unlock(&ctx->mu);

    if (do_lease) {
        int lrc = BLE_WAKE_OK;
        if (boot_id[0] == '\0') {
            lrc = ble_wake_read_boot_id_file(boot_id_file, boot_id, sizeof(boot_id));
            if (lrc == BLE_WAKE_OK) {
                pthread_mutex_lock(&ctx->mu);
                bw_strlcpy(ctx->boot_id, sizeof(ctx->boot_id), boot_id);
                pthread_mutex_unlock(&ctx->mu);
            }
        }
        uint64_t eff = 0u;
        if (lrc == BLE_WAKE_OK) {
            lrc = ble_wake_extend_lease_file_ex(lease_file, boot_id, act.lease_until_ms, seq, &eff);
        }
        pthread_mutex_lock(&ctx->mu);
        if (lrc == BLE_WAKE_OK) {
            ctx->stats.lease_writes_ok++;
            if (eff > ctx->stats.last_lease_until_ms) ctx->stats.last_lease_until_ms = eff;
            act.lease_until_ms = eff;
        } else {
            ctx->stats.lease_writes_err++;
        }
        pthread_mutex_unlock(&ctx->mu);
    }

    if (do_sock) {
        int src = ble_wake_notify_uds(wake_sock, &act);
        pthread_mutex_lock(&ctx->mu);
        if (src == BLE_WAKE_OK) ctx->stats.sock_notifies_ok++;
        else ctx->stats.sock_notifies_err++;
        pthread_mutex_unlock(&ctx->mu);
    }

    if (cb) {
        int crc = cb(&act, cb_ud);
        pthread_mutex_lock(&ctx->mu);
        if (crc == 0) ctx->stats.cb_ok++;
        else ctx->stats.cb_err++;
        pthread_mutex_unlock(&ctx->mu);
    }

    if (out_action) *out_action = act;
    return BLE_WAKE_DECISION_WAKE;
}

void ble_wake_get_stats(ble_wake_ctx_t *ctx, ble_wake_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->mu_inited) return;
    pthread_mutex_lock(&ctx->mu);
    *out = ctx->stats;
    pthread_mutex_unlock(&ctx->mu);
}

int ble_wake_format_status_json(const ble_wake_stats_t *st, char *buf, size_t cap)
{
    if (!st || !buf || cap == 0u) return BLE_WAKE_ERR_EINVAL;
    int n = snprintf(buf, cap,
                     "{\"version\":\"%s\",\"rules\":%u,\"events\":%llu,\"matches\":%llu,"
                     "\"wakes\":%llu,\"sup_cd\":%llu,\"sup_bo\":%llu,\"sup_global\":%llu,"
                     "\"lease_ok\":%llu,\"sock_ok\":%llu,\"cb_ok\":%llu}\n",
                     DIJUN_BLE_WAKE_VERSION, st->rule_count,
                     (unsigned long long)st->events_seen,
                     (unsigned long long)st->matches,
                     (unsigned long long)st->wakes_triggered,
                     (unsigned long long)st->suppressed_cooldown,
                     (unsigned long long)st->suppressed_backoff,
                     (unsigned long long)st->suppressed_global,
                     (unsigned long long)st->lease_writes_ok,
                     (unsigned long long)st->sock_notifies_ok,
                     (unsigned long long)st->cb_ok);
    return (n > 0 && (size_t)n < cap) ? n : BLE_WAKE_ERR_ENOSPC;
}

static bool bw_parse_rssi_strict(const char *val, int8_t *out)
{
    if (!val || !out || val[0] == '\0') return false;
    const char *p = val;
    if (*p == '-') p++;
    if (*p == '\0') return false;
    for (const char *q = p; *q != '\0'; ++q) {
        if (*q < '0' || *q > '9') return false;
    }
    char *endp = NULL;
    errno = 0;
    long r = strtol(val, &endp, 10);
    if (errno != 0 || endp == val || !endp || *endp != '\0' || r < -127L || r > 20L) {
        return false;
    }
    *out = (int8_t)r;
    return true;
}

static int bw_handle_daemon_line(ble_wake_ctx_t *ctx, const char *cfg_path,
                                 const char *line, size_t line_len,
                                 char *resp, size_t resp_cap)
{
    if (line_len >= BLE_WAKE_DAEMON_MAX_LINE) {
        snprintf(resp, resp_cap, "ERR line_too_long\n");
        return BLE_WAKE_OK;
    }
    if (strcmp(line, "STATUS") == 0) {
        ble_wake_stats_t st;
        ble_wake_get_stats(ctx, &st);
        int n = ble_wake_format_status_json(&st, resp, resp_cap);
        return (n > 0) ? BLE_WAKE_OK : n;
    }
    if (strncmp(line, "RELOAD", 6u) == 0) {
        const char *p = line + 6;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p != '\0') {
            snprintf(resp, resp_cap, "ERR reload_path_forbidden\n");
            return BLE_WAKE_OK;
        }
        if (!cfg_path || cfg_path[0] == '\0') {
            snprintf(resp, resp_cap, "ERR no_cfg_path\n");
            return BLE_WAKE_OK;
        }
        char err[96];
        err[0] = '\0';
        int rc = ble_wake_load_config_file(ctx, cfg_path, err, sizeof(err));
        if (rc == BLE_WAKE_OK) {
            snprintf(resp, resp_cap, "OK RELOADED\n");
        } else {
            snprintf(resp, resp_cap, "ERR %d %s\n", rc, err[0] ? err : "reload_failed");
        }
        return BLE_WAKE_OK;
    }
    if (strncmp(line, "ADV ", 4u) == 0) {
        char copy[BLE_WAKE_DAEMON_MAX_LINE];
        size_t payload_len = line_len - 4u;
        if (payload_len >= sizeof(copy)) {
            snprintf(resp, resp_cap, "ERR line_too_long\n");
            return BLE_WAKE_OK;
        }
        if (payload_len > 0u) memcpy(copy, line + 4u, payload_len);
        copy[payload_len] = '\0';

        ble_wake_adv_event_t ev;
        memset(&ev, 0, sizeof(ev));
        uint32_t seen_keys = 0u;
        char *s = copy;
        while (*s != '\0') {
            while (*s == ' ' || *s == '\t') ++s;
            if (*s == '\0') break;
            char *eq = strchr(s, '=');
            if (!eq) {
                snprintf(resp, resp_cap, "ERR bad_token\n");
                return BLE_WAKE_OK;
            }
            *eq = '\0';
            char *val = eq + 1;
            char *sp = val;
            while (*sp != '\0' && *sp != ' ' && *sp != '\t') ++sp;
            if (*sp != '\0') { *sp = '\0'; sp++; }
            if (strcmp(s, "uuid") == 0) {
                if ((seen_keys & 1u) != 0u) {
                    snprintf(resp, resp_cap, "ERR dup_key\n");
                    return BLE_WAKE_OK;
                }
                seen_keys |= 1u;
                if (ble_wake_parse_uuid(val, &ev.service_uuid) != BLE_WAKE_OK) {
                    snprintf(resp, resp_cap, "ERR bad_uuid\n");
                    return BLE_WAKE_OK;
                }
                ev.has_uuid = true;
            } else if (strcmp(s, "pkg") == 0) {
                if ((seen_keys & 2u) != 0u) {
                    snprintf(resp, resp_cap, "ERR dup_key\n");
                    return BLE_WAKE_OK;
                }
                seen_keys |= 2u;
                if (!ble_wake_validate_pkg_name(val)) {
                    snprintf(resp, resp_cap, "ERR bad_pkg\n");
                    return BLE_WAKE_OK;
                }
                bw_strlcpy(ev.pkg_name, sizeof(ev.pkg_name), val);
                ev.has_pkg = true;
            } else if (strcmp(s, "rssi") == 0) {
                if ((seen_keys & 4u) != 0u) {
                    snprintf(resp, resp_cap, "ERR dup_key\n");
                    return BLE_WAKE_OK;
                }
                seen_keys |= 4u;
                if (!bw_parse_rssi_strict(val, &ev.rssi_dbm)) {
                    snprintf(resp, resp_cap, "ERR bad_rssi\n");
                    return BLE_WAKE_OK;
                }
            } else if (strcmp(s, "ts") == 0) {
                snprintf(resp, resp_cap, "ERR ts_forbidden\n");
                return BLE_WAKE_OK;
            } else {
                snprintf(resp, resp_cap, "ERR unknown_key\n");
                return BLE_WAKE_OK;
            }
            s = sp;
        }
        /* Always use CLOCK_MONOTONIC for UDS events; never trust caller timestamps */
        ev.timestamp_ms = 0u;
        ble_wake_action_t act;
        ble_wake_decision_t d = ble_wake_process_event(ctx, &ev, &act);
        snprintf(resp, resp_cap, "%s %s %u\n",
                 ble_wake_decision_name(d),
                 (d == BLE_WAKE_DECISION_WAKE) ? act.reason : "-",
                 (d == BLE_WAKE_DECISION_WAKE) ? act.lease_ms : 0u);
        return BLE_WAKE_OK;
    }
    snprintf(resp, resp_cap, "ERR unknown_cmd\n");
    return BLE_WAKE_OK;
}

static void bw_send_nonblock(int cfd, const char *msg, size_t len)
{
    size_t off = 0u;
    uint64_t deadline = bw_sat_add_u64(bw_mono_ms(), (uint64_t)BLE_WAKE_DAEMON_POLL_TIMEOUT_MS);
    while (off < len) {
        ssize_t s = send(cfd, msg + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (s > 0) {
            off += (size_t)s;
            continue;
        }
        if (s < 0 && errno == EINTR) continue;
        if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = bw_mono_ms();
            if (now >= deadline) break;
            int wait_ms = (int)((deadline - now) > 50u ? 50u : (deadline - now));
            struct pollfd pfd = { .fd = cfd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, wait_ms) <= 0) break;
            continue;
        }
        break;
    }
}

static int bw_recv_line_bounded(int cfd, char *buf, size_t cap,
                                atomic_int *stop_flag, size_t *out_len,
                                const char **out_err)
{
    size_t total = 0u;
    uint64_t deadline = bw_sat_add_u64(bw_mono_ms(), (uint64_t)BLE_WAKE_DAEMON_POLL_TIMEOUT_MS);
    while (!stop_flag || !atomic_load(stop_flag)) {
        uint64_t now = bw_mono_ms();
        if (now >= deadline) {
            *out_err = "ERR timeout\n";
            return -1;
        }
        int rem = (int)(deadline - now);
        if (rem > 50) rem = 50;
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, rem);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            *out_err = "ERR io\n";
            return -1;
        }
        if (total >= cap - 1u) {
            *out_err = "ERR line_too_long\n";
            return -1;
        }
        ssize_t r = recv(cfd, buf + total, (cap - 1u) - total, MSG_DONTWAIT);
        if (r > 0) {
            if (memchr(buf + total, '\0', (size_t)r) != NULL) {
                *out_err = "ERR embedded_nul\n";
                return -1;
            }
            total += (size_t)r;
            char *nl = (char *)memchr(buf, '\n', total);
            if (nl) {
                size_t line_end = (size_t)(nl - buf);
                if (line_end > 0u && buf[line_end - 1u] == '\r') line_end--;
                buf[line_end] = '\0';
                *out_len = line_end;
                return 0;
            }
            if (total >= cap - 1u) {
                *out_err = "ERR line_too_long\n";
                return -1;
            }
            continue;
        }
        if (r == 0) {
            *out_err = (total == 0u) ? "" : "ERR missing_newline\n";
            return -1;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
        *out_err = "ERR io\n";
        return -1;
    }
    *out_err = "";
    return -1;
}

int ble_wake_run_daemon(ble_wake_ctx_t *ctx, const char *event_sock,
                        const char *cfg_path, atomic_int *stop_flag)
{
    if (!ctx || !event_sock || !bw_safe_file_path(event_sock)) return BLE_WAKE_ERR_EINVAL;
    struct sockaddr_un addr;
    if (strlen(event_sock) >= sizeof(addr.sun_path)) return BLE_WAKE_ERR_NAMETOOLONG;

    /* P2-3: Refuse to unlink any pre-existing non-socket file */
    struct stat est;
    if (lstat(event_sock, &est) == 0) {
        if (!S_ISSOCK(est.st_mode)) {
            return BLE_WAKE_ERR_EINVAL;
        }
        if (unlink(event_sock) != 0) {
            return -errno;
        }
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -errno;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    bw_strlcpy(addr.sun_path, sizeof(addr.sun_path), event_sock);

    /* P1-4: Never mutate process-global umask() in concurrent library code;
     * socket directory ownership/mode is enforced by init / caller umask. */
    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(lfd, 8) != 0) {
        int e = errno;
        close(lfd);
        (void)unlink(event_sock);
        return -e;
    }

    uid_t self_uid = geteuid();
    while (!stop_flag || !atomic_load(stop_flag)) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) {
            if (pr < 0 && errno != EINTR) break;
            continue;
        }
        int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) continue;

        /* P0-4: Strict SO_PEERCRED gate (root, system uid 1000, or self uid) */
        struct ucred cred;
        socklen_t clen = (socklen_t)sizeof(cred);
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            (cred.uid != 0u && cred.uid != 1000u && cred.uid != self_uid)) {
            const char *deny = "ERR unauthorized\n";
            bw_send_nonblock(cfd, deny, strlen(deny));
            close(cfd);
            continue;
        }

        char inbuf[BLE_WAKE_DAEMON_MAX_LINE];
        size_t line_len = 0u;
        const char *perr = "";
        if (bw_recv_line_bounded(cfd, inbuf, sizeof(inbuf), stop_flag, &line_len, &perr) == 0) {
            char resp[512];
            resp[0] = '\0';
            (void)bw_handle_daemon_line(ctx, cfg_path, inbuf, line_len, resp, sizeof(resp));
            size_t rlen = strlen(resp);
            if (rlen > 0u) {
                bw_send_nonblock(cfd, resp, rlen);
            }
        } else if (perr && perr[0] != '\0') {
            bw_send_nonblock(cfd, perr, strlen(perr));
        }
        close(cfd);
    }

    close(lfd);
    (void)unlink(event_sock);
    return BLE_WAKE_OK;
}
