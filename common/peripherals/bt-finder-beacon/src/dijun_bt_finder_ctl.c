/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_ctl.c - CLI control client for dijun_bt_finder_beacond.
 *
 * Strictly zero secret logging; immediately zeroizes loaded slot buffers & serialized JSON.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bt_finder_beacon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_u32_strict(const char *s, uint32_t *out)
{
    size_t len = 0U;
    if (dijun_btf_strnlen_checked(s, 16U, &len) != 0 || len == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return DIJUN_BTF_ERR_INVAL;
        acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        if (acc > 0xffffffffULL) return DIJUN_BTF_ERR_RANGE;
    }
    *out = (uint32_t)acc;
    return DIJUN_BTF_OK;
}

static int parse_i32_strict(const char *s, int32_t *out)
{
    size_t len = 0U;
    if (dijun_btf_strnlen_checked(s, 16U, &len) != 0 || len == 0U) {
        return DIJUN_BTF_ERR_INVAL;
    }
    size_t i = 0U;
    int neg = 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1U;
        if (i >= len) return DIJUN_BTF_ERR_INVAL;
    }
    uint64_t acc = 0U;
    for (; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return DIJUN_BTF_ERR_INVAL;
        acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        if (acc > 2147483648ULL) return DIJUN_BTF_ERR_RANGE;
    }
    if (neg) {
        if (acc == 0U) return DIJUN_BTF_ERR_INVAL;
        *out = (acc == 2147483648ULL) ? (-2147483647 - 1) : -(int32_t)acc;
    } else {
        if (acc > 2147483647ULL) return DIJUN_BTF_ERR_RANGE;
        *out = (int32_t)acc;
    }
    return DIJUN_BTF_OK;
}

static int append_hex(char *dst, size_t cap, size_t *pos, const uint8_t *src, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    if (*pos + len * 2U + 1U > cap) {
        return DIJUN_BTF_ERR_NAMETOOLONG;
    }
    for (size_t i = 0U; i < len; ++i) {
        dst[(*pos)++] = kHex[(src[i] >> 4) & 0x0fU];
        dst[(*pos)++] = kHex[src[i] & 0x0fU];
    }
    dst[*pos] = '\0';
    return DIJUN_BTF_OK;
}

int main(int argc, char **argv)
{
    const char *sock_path = DIJUN_BTF_DEFAULT_SOCK;
    uint32_t timeout_ms = DIJUN_BTF_IPC_TIMEOUT_DEF_MS;
    int idx = 1;

    while (idx < argc) {
        if (strcmp(argv[idx], "--socket") == 0 && idx + 1 < argc) {
            sock_path = argv[idx + 1];
            idx += 2;
        } else if (strcmp(argv[idx], "--timeout-ms") == 0 && idx + 1 < argc) {
            if (parse_u32_strict(argv[idx + 1], &timeout_ms) != 0) {
                fprintf(stderr, "bt_finder_ctl err=invalid_timeout\n");
                return 2;
            }
            idx += 2;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        fprintf(stderr, "usage: dijun_bt_finder_ctl [--socket <path>] <status|audit|configure|load-file|commit-shutdown|boot-clear|revoke|check-path|stop-daemon>\n");
        return 2;
    }

    const char *cmd = argv[idx++];
    char req[DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U];
    char rsp[DIJUN_BTF_IPC_MAX_MSG_BYTES + 1U];
    memset(req, 0, sizeof(req));
    memset(rsp, 0, sizeof(rsp));
    size_t req_len = 0U;

    if (strcmp(cmd, "status") == 0 || strcmp(cmd, "audit") == 0 ||
        strcmp(cmd, "boot-clear") == 0 || strcmp(cmd, "revoke") == 0 ||
        strcmp(cmd, "stop-daemon") == 0) {
        const char *op = cmd;
        if (strcmp(cmd, "boot-clear") == 0) op = "boot_clear";
        if (strcmp(cmd, "stop-daemon") == 0) op = "stop_daemon";
        int n = snprintf(req, sizeof(req), "{\"op\":\"%s\"}", op);
        if (n < 0 || (size_t)n >= sizeof(req)) return 2;
        req_len = (size_t)n;
    } else if (strcmp(cmd, "configure") == 0) {
        int has_en = 0, has_rot = 0, has_tx = 0, has_adv = 0;
        uint32_t en = 0U, rot = DIJUN_BTF_ROTATION_DEFAULT_SEC, adv = DIJUN_BTF_ADV_INTV_DEFAULT_MS;
        int32_t tx = DIJUN_BTF_TX_POWER_DEFAULT_DBM;
        while (idx < argc) {
            if (strcmp(argv[idx], "--enabled") == 0 && idx + 1 < argc) {
                if (parse_u32_strict(argv[idx + 1], &en) != 0 || en > 1U) return 2;
                has_en = 1; idx += 2;
            } else if (strcmp(argv[idx], "--rotation") == 0 && idx + 1 < argc) {
                if (parse_u32_strict(argv[idx + 1], &rot) != 0) return 2;
                has_rot = 1; idx += 2;
            } else if (strcmp(argv[idx], "--tx-power") == 0 && idx + 1 < argc) {
                if (parse_i32_strict(argv[idx + 1], &tx) != 0) return 2;
                has_tx = 1; idx += 2;
            } else if (strcmp(argv[idx], "--adv-interval") == 0 && idx + 1 < argc) {
                if (parse_u32_strict(argv[idx + 1], &adv) != 0) return 2;
                has_adv = 1; idx += 2;
            } else {
                return 2;
            }
        }
        if (!has_en && !has_rot && !has_tx && !has_adv) return 2;
        size_t pos = 0U;
        int n = snprintf(req, sizeof(req), "{\"op\":\"configure\"");
        if (n < 0 || (size_t)n >= sizeof(req)) return 2;
        pos = (size_t)n;
        if (has_en) {
            n = snprintf(req + pos, sizeof(req) - pos, ",\"enabled\":%s", en ? "true" : "false");
            if (n < 0 || (size_t)n >= sizeof(req) - pos) return 2;
            pos += (size_t)n;
        }
        if (has_rot) {
            n = snprintf(req + pos, sizeof(req) - pos, ",\"rotation_period_sec\":%u", rot);
            if (n < 0 || (size_t)n >= sizeof(req) - pos) return 2;
            pos += (size_t)n;
        }
        if (has_tx) {
            n = snprintf(req + pos, sizeof(req) - pos, ",\"tx_power_dbm\":%d", tx);
            if (n < 0 || (size_t)n >= sizeof(req) - pos) return 2;
            pos += (size_t)n;
        }
        if (has_adv) {
            n = snprintf(req + pos, sizeof(req) - pos, ",\"adv_interval_ms\":%u", adv);
            if (n < 0 || (size_t)n >= sizeof(req) - pos) return 2;
            pos += (size_t)n;
        }
        if (pos + 2U >= sizeof(req)) return 2;
        req[pos++] = '}';
        req[pos] = '\0';
        req_len = pos;
    } else if (strcmp(cmd, "commit-shutdown") == 0) {
        uint32_t batt = 100U;
        if (idx < argc) {
            if (strcmp(argv[idx], "--battery-pct") == 0 && idx + 1 < argc) {
                if (parse_u32_strict(argv[idx + 1], &batt) != 0) return 2;
                idx += 2;
            } else {
                return 2;
            }
        }
        int n = snprintf(req, sizeof(req), "{\"op\":\"commit_shutdown\",\"battery_pct\":%u}", batt);
        if (n < 0 || (size_t)n >= sizeof(req)) return 2;
        req_len = (size_t)n;
    } else if (strcmp(cmd, "check-path") == 0 && idx < argc) {
        const char *p = argv[idx];
        size_t plen = 0U;
        if (dijun_btf_strnlen_checked(p, DIJUN_BTF_MAX_PATH_BYTES, &plen) != 0) {
            fprintf(stderr, "bt_finder_ctl err=path_too_long\n");
            return 2;
        }
        /* Reject quotes/backslashes/control chars directly without silent escaping */
        for (size_t i = 0U; i < plen; ++i) {
            unsigned char c = (unsigned char)p[i];
            if (c < 0x20U || c == 0x7fU || c == '"' || c == '\\') {
                fprintf(stderr, "bt_finder_ctl err=invalid_path_char\n");
                return 3;
            }
        }
        int n = snprintf(req, sizeof(req), "{\"op\":\"check_path\",\"path\":\"%s\"}", p);
        if (n < 0 || (size_t)n >= sizeof(req)) return 2;
        req_len = (size_t)n;
    } else if (strcmp(cmd, "load-file") == 0 && idx < argc) {
        dijun_btf_slot_t *slots = (dijun_btf_slot_t *)calloc(DIJUN_BTF_MAX_SLOTS, sizeof(*slots));
        if (!slots) return 5;
        size_t cnt = 0U;
        int lrc = dijun_btf_load_slot_file(argv[idx], slots, DIJUN_BTF_MAX_SLOTS, &cnt);
        if (lrc != 0) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
            fprintf(stderr, "{\"ok\":false,\"rc\":%d,\"err\":\"%s\"}\n", lrc, dijun_btf_strerror(lrc));
            return 3;
        }
        size_t pos = 0U;
        int n = snprintf(req, sizeof(req), "{\"op\":\"load_slots\",\"slots\":[");
        if (n < 0 || (size_t)n >= sizeof(req)) {
            dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
            free(slots);
            return 2;
        }
        pos = (size_t)n;
        for (size_t i = 0U; i < cnt; ++i) {
            n = snprintf(req + pos, sizeof(req) - pos,
                         "%s{\"seq\":%u,\"sealed\":%u,\"eid_hex\":\"",
                         (i == 0U) ? "" : ",", slots[i].seq_index, (unsigned int)slots[i].sealed);
            if (n < 0 || (size_t)n >= sizeof(req) - pos) {
                dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
                dijun_btf_secure_zero(req, sizeof(req));
                free(slots);
                return 2;
            }
            pos += (size_t)n;
            if (append_hex(req, sizeof(req), &pos, slots[i].payload, slots[i].payload_len) != 0) {
                dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
                dijun_btf_secure_zero(req, sizeof(req));
                free(slots);
                return 2;
            }
            n = snprintf(req + pos, sizeof(req) - pos, "\",\"digest_hex\":\"");
            if (n < 0 || (size_t)n >= sizeof(req) - pos) {
                dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
                dijun_btf_secure_zero(req, sizeof(req));
                free(slots);
                return 2;
            }
            pos += (size_t)n;
            if (append_hex(req, sizeof(req), &pos, slots[i].digest, slots[i].digest_len) != 0) {
                dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
                dijun_btf_secure_zero(req, sizeof(req));
                free(slots);
                return 2;
            }
            if (pos + 3U >= sizeof(req)) {
                dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
                dijun_btf_secure_zero(req, sizeof(req));
                free(slots);
                return 2;
            }
            req[pos++] = '"';
            req[pos++] = '}';
        }
        dijun_btf_secure_zero(slots, DIJUN_BTF_MAX_SLOTS * sizeof(*slots));
        free(slots);
        if (pos + 3U >= sizeof(req)) {
            dijun_btf_secure_zero(req, sizeof(req));
            return 2;
        }
        req[pos++] = ']';
        req[pos++] = '}';
        req[pos] = '\0';
        req_len = pos;
    } else {
        fprintf(stderr, "bt_finder_ctl err=invalid_cmd\n");
        return 2;
    }

    size_t rsp_len = 0U;
    int rc = dijun_btf_ipc_call(sock_path, req, req_len, rsp, sizeof(rsp), &rsp_len, timeout_ms);
    /* Always wipe serialized request buffer (may contain pre-computed EID payloads) */
    dijun_btf_secure_zero(req, sizeof(req));
    if (rc != 0) {
        dijun_btf_secure_zero(rsp, sizeof(rsp));
        fprintf(stderr, "{\"ok\":false,\"rc\":%d,\"err\":\"%s\"}\n", rc, dijun_btf_strerror(rc));
        return 1;
    }
    printf("%s\n", rsp);
    int ok = (strstr(rsp, "\"ok\":true") != NULL);
    dijun_btf_secure_zero(rsp, sizeof(rsp));
    return ok ? 0 : 1;
}
