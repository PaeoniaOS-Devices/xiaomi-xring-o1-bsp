/* SPDX-License-Identifier: Apache-2.0
 * privacy_apply_core.c - Pure C11 zero-resident dual-stack IPv4/IPv6 privacy executor.
 *
 * Strictly zero pthread, zero chmod/fchmod, zero abort/__assert_fail,
 * zero system/popen, zero AF_INET/AF_INET6 sockets.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "privacy_apply_core.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t pa_mono_ms_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *const kModuleNames[PA_MAX_MODULES] = {
    "hiview_telemetry",
    "oaid_zero_lock",
    "security_guard_cloud",
    "install_cloud_scan",
    "browser_url_check",
    "ad_bidding_sink"
};

typedef struct {
    const char *cidr;
    const char *reason;
} pa_exempt_entry_t;

static const pa_exempt_entry_t kExemptV4[] = {
    { "127.0.0.0/8",    "loopback_v4" },
    { "10.0.0.0/8",     "rfc1918_10" },
    { "172.16.0.0/12",  "rfc1918_172" },
    { "192.168.0.0/16", "rfc1918_192" },
    { "100.64.0.0/10",  "cgnat_100" }
};

static const pa_exempt_entry_t kExemptV6[] = {
    { "::1/128",  "loopback_v6" },
    { "fc00::/7", "ula_v6" },
    { "fe80::/10","linklocal_v6" }
};

static void pa_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0U) return;
    if (!msg) {
        buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= cap) n = cap - 1U;
    memcpy(buf, msg, n);
    buf[n] = '\0';
}

static void pa_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int pa_ascii_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0') {
            unsigned char a = (unsigned char)p[i];
            unsigned char b = (unsigned char)needle[i];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 32U);
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32U);
            if (a != b) break;
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int pa_validate_token(const char *s) {
    if (!s || s[0] == '\0') return -1;
    for (const char *p = s; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == ':')) {
            return -1;
        }
    }
    return 0;
}

int pa_find_module(const char *name) {
    if (!name) return -1;
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        if (strcmp(name, kModuleNames[i]) == 0) return i;
    }
    return -1;
}

int pa_is_protected_uid(uint32_t uid) {
    switch (uid) {
        case PA_UID_ROOT:
        case PA_UID_FAULTLOGGERD:
        case PA_UID_INSTALLS:
        case PA_UID_SECURITY_PRIVACY_SERVER:
        case PA_UID_CCCS:
        case PA_UID_CLOUD_DEVELOP_PROXY:
        case PA_UID_CLIENT_CLOUD_ACCELERATE:
            return 1;
        default:
            return 0;
    }
}

static int parse_v4_cidr_parts(const char *cidr, uint32_t *ip_out, uint32_t *plen_out) {
    if (!cidr || !cidr[0]) return -1;
    unsigned int a = 0, b = 0, c = 0, d = 0, p = 0;
    char extra = '\0';
    if (sscanf(cidr, "%u.%u.%u.%u/%u%c", &a, &b, &c, &d, &p, &extra) != 5) return -1;
    if (a > 255U || b > 255U || c > 255U || d > 255U || p > 32U) return -1;
    if (ip_out) *ip_out = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
    if (plen_out) *plen_out = (uint32_t)p;
    return 0;
}

int pa_validate_v4_cidr(const char *cidr) {
    return parse_v4_cidr_parts(cidr, NULL, NULL);
}

int pa_is_private_or_loopback_v4(const char *cidr) {
    uint32_t ip = 0U, plen = 0U;
    if (parse_v4_cidr_parts(cidr, &ip, &plen) != 0) return 0;
    if (plen == 0U && ip == 0U) return 0; /* 0.0.0.0/0 is global default */
    uint8_t a = (uint8_t)((ip >> 24) & 0xFFU);
    uint8_t b = (uint8_t)((ip >> 16) & 0xFFU);
    if (a == 127U) return 1;
    if (a == 10U) return 1;
    if (a == 172U && b >= 16U && b <= 31U) return 1;
    if (a == 192U && b == 168U) return 1;
    if (a == 100U && b >= 64U && b <= 127U) return 1;
    if (a == 169U && b == 254U) return 1;
    return 0;
}

static int parse_v6_cidr_head(const char *cidr, uint8_t bytes_out[16], uint32_t *plen_out) {
    if (!cidr || !cidr[0]) return -1;
    const char *sl = strchr(cidr, '/');
    if (!sl || sl == cidr || sl[1] == '\0') return -1;
    char *endp = NULL;
    unsigned long p = strtoul(sl + 1, &endp, 10);
    if (!endp || *endp != '\0' || p > 128UL) return -1;

    char addr[64];
    size_t alen = (size_t)(sl - cidr);
    if (alen == 0U || alen >= sizeof(addr)) return -1;
    memcpy(addr, cidr, alen);
    addr[alen] = '\0';

    /* Strict minimal IPv6 parser (zero socket/arpa/inet dependency issues) */
    uint16_t words[8];
    memset(words, 0, sizeof(words));
    int dcolon_idx = -1;
    int left_cnt = 0;
    uint16_t right_words[8];
    int right_cnt = 0;

    const char *cur = addr;
    if (cur[0] == ':' && cur[1] == ':') {
        dcolon_idx = 0;
        cur += 2;
    } else if (cur[0] == ':') {
        return -1;
    }

    while (*cur != '\0') {
        if (*cur == ':') return -1;
        unsigned long val = 0UL;
        int digits = 0;
        while (*cur && *cur != ':') {
            unsigned char ch = (unsigned char)*cur;
            unsigned int nib = 0U;
            if (ch >= '0' && ch <= '9') nib = (unsigned int)(ch - '0');
            else if (ch >= 'a' && ch <= 'f') nib = (unsigned int)(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') nib = (unsigned int)(ch - 'A' + 10);
            else return -1;
            val = (val << 4) | nib;
            digits++;
            if (digits > 4) return -1;
            cur++;
        }
        if (digits == 0) return -1;
        if (dcolon_idx < 0) {
            if (left_cnt >= 8) return -1;
            words[left_cnt++] = (uint16_t)val;
        } else {
            if (right_cnt >= 8) return -1;
            right_words[right_cnt++] = (uint16_t)val;
        }
        if (*cur == ':') {
            if (cur[1] == ':') {
                if (dcolon_idx >= 0) return -1;
                dcolon_idx = left_cnt;
                cur += 2;
            } else if (cur[1] == '\0') {
                return -1;
            } else {
                cur += 1;
            }
        }
    }

    if (dcolon_idx < 0) {
        if (left_cnt != 8) return -1;
    } else {
        if (left_cnt + right_cnt > 7) return -1;
        int rstart = 8 - right_cnt;
        for (int i = 0; i < right_cnt; ++i) {
            words[rstart + i] = right_words[i];
        }
    }

    if (bytes_out) {
        for (int i = 0; i < 8; ++i) {
            bytes_out[i * 2] = (uint8_t)((words[i] >> 8) & 0xFFU);
            bytes_out[i * 2 + 1] = (uint8_t)(words[i] & 0xFFU);
        }
    }
    if (plen_out) *plen_out = (uint32_t)p;
    return 0;
}

int pa_validate_v6_cidr(const char *cidr) {
    return parse_v6_cidr_head(cidr, NULL, NULL);
}

int pa_is_private_or_loopback_v6(const char *cidr) {
    uint8_t b[16];
    uint32_t plen = 0U;
    if (parse_v6_cidr_head(cidr, b, &plen) != 0) return 0;
    int all_zero = 1;
    for (int i = 0; i < 16; ++i) {
        if (b[i] != 0U) { all_zero = 0; break; }
    }
    if (plen == 0U && all_zero) return 0; /* ::/0 is global default */
    /* ::1/128 loopback */
    int is_lo = 1;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0U) { is_lo = 0; break; }
    }
    if (is_lo && b[15] == 1U) return 1;
    /* fc00::/7 ULA */
    if ((b[0] & 0xFEU) == 0xFCU) return 1;
    /* fe80::/10 link-local */
    if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) return 1;
    return 0;
}

void pa_config_defaults(pa_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    pa_copy(cfg->rules_path, sizeof(cfg->rules_path), "/vendor/etc/dijun/privacy_rules_130.conf");
    pa_copy(cfg->state_path, sizeof(cfg->state_path), "/data/vendor/dijun_privacy/privacy_state.conf");
    /* P1-19: Never blindly trust nonexistent Android /data/system/packages.list;
     * use OHOS .130 authoritative BMS manifest + user 100 app directory owner + optional explicit map. */
    pa_copy(cfg->packages_list_path, sizeof(cfg->packages_list_path), "/data/vendor/dijun_privacy/bms_uid_map.conf");
    pa_copy(cfg->bms_manifest_path, sizeof(cfg->bms_manifest_path),
            "/data/service/el1/public/bms/bundle_manager_service/bundle_uid_map.json");
    pa_copy(cfg->ohos_app_el2_dir, sizeof(cfg->ohos_app_el2_dir), "/data/app/el2/100/base");
    pa_copy(cfg->lock_path, sizeof(cfg->lock_path), "/data/vendor/dijun_privacy/privacy_apply.lock");
    pa_copy(cfg->iptables_bin, sizeof(cfg->iptables_bin), "/system/bin/iptables");
    pa_copy(cfg->ip6tables_bin, sizeof(cfg->ip6tables_bin), "/system/bin/ip6tables");
    pa_copy(cfg->param_bin, sizeof(cfg->param_bin), "/system/bin/param");
    cfg->cmd_timeout_ms = 5000U;
    cfg->lock_timeout_ms = 5000U;
    cfg->rollback_budget_ms = 5000U;
    cfg->dry_run = 0;
    cfg->skip_params = 0;
}

static int parse_module_params(pa_module_t *mod, const char *csv, char *err_out, size_t err_cap) {
    mod->param_count = 0U;
    if (!csv || strcmp(csv, "-") == 0) return 0;

    char buf[384];
    pa_copy(buf, sizeof(buf), csv);
    char *cur = buf;
    while (cur && *cur) {
        char *comma = strchr(cur, ',');
        if (comma) *comma = '\0';
        char *eq = strchr(cur, '=');
        if (!eq || eq == cur || eq[1] == '\0') {
            pa_set_err(err_out, err_cap, "MODULE 参数格式无效");
            return -EINVAL;
        }
        *eq = '\0';
        const char *k = cur;
        const char *v = eq + 1;
        /* Hard R4P9 Class-C contract key redline: NEVER mutate const.* keys */
        if (strncmp(k, "const.", 6U) == 0) {
            pa_set_err(err_out, err_cap, "BLOCKED: 严禁修改 const.* 系统契约键 (R4P9 红线)");
            return -EACCES;
        }
        if (pa_validate_token(k) != 0 || pa_validate_token(v) != 0) {
            pa_set_err(err_out, err_cap, "MODULE 参数包含非法字符");
            return -EINVAL;
        }
        if (mod->param_count >= PA_MAX_PARAMS_PER_MOD) {
            pa_set_err(err_out, err_cap, "MODULE 参数数量超出上限");
            return -E2BIG;
        }
        pa_sysparam_t *sp = &mod->params[mod->param_count++];
        pa_copy(sp->key, sizeof(sp->key), k);
        pa_copy(sp->on_val, sizeof(sp->on_val), v);
        if (strcmp(v, "false") == 0) pa_copy(sp->off_val, sizeof(sp->off_val), "true");
        else if (strcmp(v, "true") == 0) pa_copy(sp->off_val, sizeof(sp->off_val), "false");
        else if (strcmp(v, "1") == 0) pa_copy(sp->off_val, sizeof(sp->off_val), "0");
        else if (strcmp(v, "0") == 0) pa_copy(sp->off_val, sizeof(sp->off_val), "1");
        else pa_copy(sp->off_val, sizeof(sp->off_val), "0");

        cur = comma ? (comma + 1) : NULL;
    }
    return 0;
}

static void init_builtin_130_modules(pa_context_t *ctx) {
    memset(ctx->modules, 0, sizeof(ctx->modules));
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        pa_copy(ctx->modules[i].name, sizeof(ctx->modules[i].name), kModuleNames[i]);
        int def_on = ((PA_DEFAULT_SAFE_MASK & (1U << (unsigned)i)) != 0U) ? 1 : 0;
        ctx->modules[i].default_enabled = def_on;
        ctx->modules[i].enabled = def_on;
    }
}

static const char kBuiltinDefaultRules130[] =
    "# Built-in .130 SP10 dual-stack privacy guard rules (0 B resident, safe mask 0x07)\n"
    "EXEMPT_HSP com.huawei.hmos.adshsp keep_stub_for_3p_apps\n"
    "MODULE hiview_telemetry 1 persist.hiviewdfx.hiview.ue.enable=false,persist.hiview.cloud_upload=0,persist.hiviewdfx.logservice.remotelog.on=false\n"
    "MODULE oaid_zero_lock 1 persist.dijun.oaid.zero_lock=1,persist.sys.oaid.disable=1\n"
    "MODULE security_guard_cloud 1 persist.dijun.secguard.cloud=0,persist.security.guard.upload=0\n"
    "MODULE install_cloud_scan 0 persist.dijun.install.cloud_scan=0\n"
    "MODULE browser_url_check 0 persist.dijun.browser.url_cloud=0,persist.dijun.ime.cloud_sync=0\n"
    "MODULE ad_bidding_sink 0 persist.dijun.ads.null_sink=1,persist.dijun.promo.disable=1\n"
    "RULE hiview_telemetry tcp 1201 0.0.0.0/0 ::/0 any tcp-reset hiview_cloud\n"
    "RULE hiview_telemetry udp 1201 0.0.0.0/0 ::/0 any icmp-port-unreachable hiview_cloud_udp\n"
    "RULE hiview_telemetry tcp 7234 0.0.0.0/0 ::/0 any tcp-reset hiview_upload\n"
    "RULE hiview_telemetry udp 7234 0.0.0.0/0 ::/0 any icmp-port-unreachable hiview_upload_udp\n"
    "RULE hiview_telemetry tcp 7444 0.0.0.0/0 ::/0 any tcp-reset hiviewcare_diag\n"
    "RULE hiview_telemetry udp 7444 0.0.0.0/0 ::/0 any icmp-port-unreachable hiviewcare_diag_udp\n"
    "RULE hiview_telemetry tcp 7508 0.0.0.0/0 ::/0 any tcp-reset hianalytics_130\n"
    "RULE hiview_telemetry udp 7508 0.0.0.0/0 ::/0 any icmp-port-unreachable hianalytics_130_udp\n"
    "RULE oaid_zero_lock tcp 6101 0.0.0.0/0 ::/0 any tcp-reset oaid_service\n"
    "RULE oaid_zero_lock udp 6101 0.0.0.0/0 ::/0 any icmp-port-unreachable oaid_service_udp\n"
    "RULE security_guard_cloud tcp 3520 0.0.0.0/0 ::/0 any tcp-reset secguard\n"
    "RULE security_guard_cloud udp 3520 0.0.0.0/0 ::/0 any icmp-port-unreachable secguard_udp\n"
    "RULE security_guard_cloud tcp 3521 0.0.0.0/0 ::/0 any tcp-reset seccollector\n"
    "RULE security_guard_cloud udp 3521 0.0.0.0/0 ::/0 any icmp-port-unreachable seccollector_udp\n"
    "RULE security_guard_cloud tcp 3508 0.0.0.0/0 ::/0 any tcp-reset secaudit\n"
    "RULE security_guard_cloud udp 3508 0.0.0.0/0 ::/0 any icmp-port-unreachable secaudit_udp\n"
    "RULE browser_url_check tcp 7032 0.0.0.0/0 ::/0 any tcp-reset safe_browsing\n"
    "RULE browser_url_check udp 7032 0.0.0.0/0 ::/0 any icmp-port-unreachable safe_browsing_udp\n"
    "RULE ad_bidding_sink tcp dynamic:com.huawei.hms.adsservice 0.0.0.0/0 ::/0 any tcp-reset adsservice_dyn\n"
    "RULE ad_bidding_sink udp dynamic:com.huawei.hms.adsservice 0.0.0.0/0 ::/0 any icmp-port-unreachable adsservice_dyn_udp\n"
    "RULE ad_bidding_sink tcp dynamic:com.huawei.hms.analyticsservice 0.0.0.0/0 ::/0 any tcp-reset analytics_dyn\n"
    "RULE ad_bidding_sink udp dynamic:com.huawei.hms.analyticsservice 0.0.0.0/0 ::/0 any icmp-port-unreachable analytics_dyn_udp\n";

int pa_init(pa_context_t *ctx, const pa_config_t *cfg) {
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        pa_config_defaults(&ctx->cfg);
    }
    init_builtin_130_modules(ctx);
    return pa_load_rules_text(ctx, kBuiltinDefaultRules130);
}

static int pa_parse_strict_u32(const char *s, uint32_t *out) {
    if (!s || !s[0] || !out) return -1;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '9') return -1;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v > 0xFFFFFFFFUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int read_reg_fd_bounded_nonul(int fd, struct stat *st_out, char *buf, size_t cap) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -errno;
    if (!S_ISREG(st.st_mode)) return -ELOOP;
    if (st.st_size < 0 || (uint64_t)st.st_size >= (uint64_t)cap) return -EFBIG;
    size_t got = 0U;
    while (got < cap - 1U) {
        ssize_t n = read(fd, buf + got, cap - 1U - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0) break;
        else if (errno == EINTR) continue;
        else return -errno;
    }
    if (got == cap - 1U) {
        char probe = '\0';
        ssize_t pn = read(fd, &probe, 1U);
        if (pn > 0) return -EFBIG;
        if (pn < 0 && errno != EINTR) return -errno;
    }
    if (got > 0U && memchr(buf, '\0', got) != NULL) return -EINVAL;
    buf[got] = '\0';
    if (st_out) *st_out = st;
    return (int)got;
}

static int read_reg_file_bounded(const char *path, char *buf, size_t cap) {
    if (!path || !path[0] || !buf || cap < 2U) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    int r = read_reg_fd_bounded_nonul(fd, NULL, buf, cap);
    close(fd);
    if (r < 0) buf[0] = '\0';
    return r;
}

int pa_load_rules_text(pa_context_t *ctx, const char *text) {
    if (!ctx || !text) return -EINVAL;

    pa_module_t tmp_mods[PA_MAX_MODULES];
    pa_rule_t *tmp_rules = (pa_rule_t *)calloc(PA_MAX_RULES, sizeof(pa_rule_t));
    if (!tmp_rules) return -ENOMEM;
    size_t tmp_rcnt = 0U;

    memset(tmp_mods, 0, sizeof(tmp_mods));
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        pa_copy(tmp_mods[i].name, sizeof(tmp_mods[i].name), kModuleNames[i]);
        int def_on = ((PA_DEFAULT_SAFE_MASK & (1U << (unsigned)i)) != 0U) ? 1 : 0;
        tmp_mods[i].default_enabled = def_on;
        tmp_mods[i].enabled = def_on;
    }

    int fail_rc = 0;
    const char *cur = text;
    while (*cur) {
        const char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur) : strlen(cur);
        if (llen >= 512U) {
            pa_set_err(ctx->last_error, sizeof(ctx->last_error), "规则行超长");
            fail_rc = -EINVAL;
            break;
        }
        char line[512];
        memcpy(line, cur, llen);
        line[llen] = '\0';
        cur = nl ? (nl + 1) : (cur + llen);

        while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ' || line[llen - 1U] == '\t')) {
            line[--llen] = '\0';
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '#') continue;

        /* HARD INVARIANT: DROP is strictly forbidden anywhere in active rules */
        if (pa_ascii_contains_ci(p, "DROP")) {
            pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                       "BLOCKED: 隐私规则严禁包含 DROP，仅允许毫秒级快速失败 REJECT");
            fail_rc = -EPERM;
            break;
        }

        char cmd[32] = "";
        if (sscanf(p, "%31s", cmd) != 1) continue;

        if (strcmp(cmd, "MODULE") == 0) {
            char mname[40] = "", pcsv[384] = "-";
            int def_en = 0;
            if (sscanf(p, "%*31s %39s %d %383s", mname, &def_en, pcsv) < 2) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "MODULE 指令字段不完整");
                fail_rc = -EINVAL;
                break;
            }
            int idx = pa_find_module(mname);
            if (idx < 0) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "未知隐私模块名");
                fail_rc = -EINVAL;
                break;
            }
            tmp_mods[idx].default_enabled = def_en ? 1 : 0;
            tmp_mods[idx].enabled = def_en ? 1 : 0;
            int prc = parse_module_params(&tmp_mods[idx], pcsv, ctx->last_error, sizeof(ctx->last_error));
            if (prc != 0) {
                fail_rc = prc;
                break;
            }
        } else if (strcmp(cmd, "RULE") == 0) {
            char mname[40] = "", proto[8] = "", uid_s[112] = "";
            char c4[40] = "", c6[64] = "", dp_s[24] = "", rej[32] = "", tag[48] = "";
            int matched = sscanf(p, "%*31s %39s %7s %111s %39s %63s %23s %31s %47s",
                                 mname, proto, uid_s, c4, c6, dp_s, rej, tag);
            if (matched != 8) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE 指令格式无效(需要 8 参双栈字段)");
                fail_rc = -EINVAL;
                break;
            }
            int idx = pa_find_module(mname);
            if (idx < 0) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE 引用未知模块");
                fail_rc = -EINVAL;
                break;
            }
            if (strcmp(proto, "tcp") != 0 && strcmp(proto, "udp") != 0) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE 协议仅支持 tcp 或 udp");
                fail_rc = -EINVAL;
                break;
            }
            if (pa_validate_v4_cidr(c4) != 0 || pa_validate_v6_cidr(c6) != 0) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE 目标 IPv4/IPv6 CIDR 格式无效");
                fail_rc = -EINVAL;
                break;
            }
            if (pa_is_private_or_loopback_v4(c4) || pa_is_private_or_loopback_v6(c6)) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                           "BLOCKED: 严禁对环回或私网段配置阻断规则");
                fail_rc = -EACCES;
                break;
            }
            if (pa_validate_token(tag) != 0) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE tag 包含非法字符");
                fail_rc = -EINVAL;
                break;
            }

            char rej_v4[32] = "", rej_v6[32] = "";
            if (strcmp(proto, "tcp") == 0) {
                if (strcmp(rej, "tcp-reset") != 0) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                               "BLOCKED: TCP 规则必须使用 --reject-with tcp-reset");
                    fail_rc = -EINVAL;
                    break;
                }
                pa_copy(rej_v4, sizeof(rej_v4), "tcp-reset");
                pa_copy(rej_v6, sizeof(rej_v6), "tcp-reset");
            } else {
                if (strcmp(rej, "icmp-port-unreachable") != 0 &&
                    strcmp(rej, "icmp6-port-unreachable") != 0) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                               "BLOCKED: UDP 规则必须使用 icmp-port-unreachable / icmp6-port-unreachable");
                    fail_rc = -EINVAL;
                    break;
                }
                pa_copy(rej_v4, sizeof(rej_v4), "icmp-port-unreachable");
                pa_copy(rej_v6, sizeof(rej_v6), "icmp6-port-unreachable");
            }

            if (tmp_rcnt >= PA_MAX_RULES) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error), "规则总数超过上限");
                fail_rc = -E2BIG;
                break;
            }
            pa_rule_t *r = &tmp_rules[tmp_rcnt];
            memset(r, 0, sizeof(*r));
            r->module_idx = idx;
            pa_copy(r->proto, sizeof(r->proto), proto);
            pa_copy(r->dst_cidr_v4, sizeof(r->dst_cidr_v4), c4);
            pa_copy(r->dst_cidr_v6, sizeof(r->dst_cidr_v6), c6);
            pa_copy(r->reject_v4, sizeof(r->reject_v4), rej_v4);
            pa_copy(r->reject_v6, sizeof(r->reject_v6), rej_v6);
            pa_copy(r->tag, sizeof(r->tag), tag);

            if (strncmp(uid_s, "dynamic:", 8U) == 0) {
                const char *pkg = uid_s + 8;
                if (pkg[0] == '\0' || strlen(pkg) >= sizeof(r->package_name) || pa_validate_token(pkg) != 0) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error), "动态包名无效");
                    fail_rc = -EINVAL;
                    break;
                }
                r->is_dynamic_pkg = 1;
                pa_copy(r->package_name, sizeof(r->package_name), pkg);
            } else {
                uint32_t u = 0U;
                if (pa_parse_strict_u32(uid_s, &u) != 0) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error), "静态 UID 格式无效");
                    fail_rc = -EINVAL;
                    break;
                }
                if (pa_is_protected_uid(u)) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                               "BLOCKED: 硬编码白名单禁止阻断受保护 UID (0/1202/3060/7788/7995/7996/7997)");
                    fail_rc = -EACCES;
                    break;
                }
                r->is_dynamic_pkg = 0;
                r->uid_owner = u;
            }

            if (strcmp(dp_s, "any") == 0) {
                r->has_dport = 0;
            } else {
                char *endp = NULL;
                unsigned long dp = strtoul(dp_s, &endp, 10);
                if (!endp || *endp != '\0' || dp == 0UL || dp > 65535UL) {
                    pa_set_err(ctx->last_error, sizeof(ctx->last_error), "RULE 端口范围无效");
                    fail_rc = -EINVAL;
                    break;
                }
                r->has_dport = 1;
                r->dport = (uint16_t)dp;
            }
            tmp_rcnt++;
        } else if (strcmp(cmd, "EXEMPT_CIDR") == 0 || strcmp(cmd, "EXEMPT_HSP") == 0) {
            /* Built-in private exemptions are always enforced; accept comments/declarations safely */
            continue;
        } else {
            pa_set_err(ctx->last_error, sizeof(ctx->last_error), "未知规则指令");
            fail_rc = -EINVAL;
            break;
        }
    }

    if (fail_rc != 0) {
        free(tmp_rules);
        return fail_rc;
    }

    memcpy(ctx->modules, tmp_mods, sizeof(tmp_mods));
    memcpy(ctx->rules, tmp_rules, tmp_rcnt * sizeof(pa_rule_t));
    if (tmp_rcnt < PA_MAX_RULES) {
        memset(&ctx->rules[tmp_rcnt], 0, (PA_MAX_RULES - tmp_rcnt) * sizeof(pa_rule_t));
    }
    free(tmp_rules);
    ctx->rule_count = tmp_rcnt;
    pa_set_err(ctx->last_error, sizeof(ctx->last_error), "");
    return 0;
}

int pa_load_rules_file(pa_context_t *ctx, const char *path) {
    if (!ctx || !path || !path[0]) return -EINVAL;
    char *buf = (char *)malloc(65536U);
    if (!buf) return -ENOMEM;
    int r = read_reg_file_bounded(path, buf, 65536U);
    if (r < 0) {
        free(buf);
        pa_set_err(ctx->last_error, sizeof(ctx->last_error), "读取隐私规则文件失败");
        return r;
    }
    int rc = pa_load_rules_text(ctx, buf);
    free(buf);
    return rc;
}

static const char kCanonicalSafe0x07PrivacyState[] =
    "# SPDX-License-Identifier: Apache-2.0\n"
    "# HarmonyOS NEXT 7.0 (.130 SP10) Safe Default Privacy State (mask=0x07)\n"
    "# Target path: /data/vendor/dijun/privacy_state.conf (mirrored to /data/vendor/dijun_privacy/privacy_state.conf)\n"
    "hiview_telemetry=1\n"
    "oaid_zero_lock=1\n"
    "security_guard_cloud=1\n"
    "install_cloud_scan=0\n"
    "browser_url_check=0\n"
    "ad_bidding_sink=0\n";

/* Exact 298-byte legacy all-ON factory template shipped in R4P8..R4P10-r5
 * (SHA-256: f2f1e0f41f6027df3898c371d6f53ba7c795b7dbb707fc28393a2db9fcbc783f). */
static const char kLegacyW48FactoryPrivacyState[] =
    "# Default-All-ON Privacy & Zero-Ad Purification State\n"
    "# Target path: /data/vendor/dijun/privacy_state.conf (seeded from /vendor/etc/dijun/privacy_state.conf.default)\n"
    "hiview_telemetry=1\n"
    "oaid_zero_lock=1\n"
    "security_guard_cloud=1\n"
    "install_cloud_scan=1\n"
    "browser_url_check=1\n"
    "ad_bidding_sink=1\n";

static const uint8_t kLegacyW48FactorySha256[32] = {
    0xf2, 0xf1, 0xe0, 0xf4, 0x1f, 0x60, 0x27, 0xdf,
    0x38, 0x98, 0xc3, 0x71, 0xd6, 0xf5, 0x3b, 0xa7,
    0xc7, 0x95, 0xb7, 0xdb, 0xb7, 0x07, 0xfc, 0x28,
    0x39, 0x3a, 0x2d, 0xb9, 0xfc, 0xbc, 0x78, 0x3f,
};

static uint32_t pa_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static void pa_sha256_transform(uint32_t state[8], const uint8_t blk[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = pa_rotr32(w[i - 15], 7U) ^ pa_rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = pa_rotr32(w[i - 2], 17U) ^ pa_rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = pa_rotr32(e, 6U) ^ pa_rotr32(e, 11U) ^ pa_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = pa_rotr32(a, 2U) ^ pa_rotr32(a, 13U) ^ pa_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void pa_sha256_compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    uint8_t blk[64];
    size_t pos = 0U;
    while (len - pos >= 64U) {
        pa_sha256_transform(state, data + pos);
        pos += 64U;
    }
    size_t rem = len - pos;
    memset(blk, 0, sizeof(blk));
    if (rem > 0U) memcpy(blk, data + pos, rem);
    blk[rem] = 0x80U;
    if (rem >= 56U) {
        pa_sha256_transform(state, blk);
        memset(blk, 0, sizeof(blk));
    }
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        blk[63 - i] = (uint8_t)((bits >> (unsigned)(i * 8)) & 0xFFULL);
    }
    pa_sha256_transform(state, blk);
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)((state[i] >> 24) & 0xFFU);
        out[i * 4 + 1] = (uint8_t)((state[i] >> 16) & 0xFFU);
        out[i * 4 + 2] = (uint8_t)((state[i] >> 8) & 0xFFU);
        out[i * 4 + 3] = (uint8_t)(state[i] & 0xFFU);
    }
}

static const char *pa_skip_utf8_bom(const char *s) {
    if (!s) return "";
    const unsigned char *u = (const unsigned char *)s;
    if (u[0] == 0xEFU && u[1] == 0xBBU && u[2] == 0xBFU) return s + 3;
    return s;
}

static int pa_parse_state_mask_strict(const char *text, uint32_t *mask_out) {
    if (!text || !text[0] || !mask_out) return 0;
    int seen[PA_MAX_MODULES] = { 0, 0, 0, 0, 0, 0 };
    uint32_t mask = 0U;
    const char *p = pa_skip_utf8_bom(text);
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *s = p;
        while (s < eol && (*s == ' ' || *s == '\t')) s++;
        const char *e = eol;
        while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
        if (s < e && *s != '#') {
            const char *eq = NULL;
            for (const char *q = s; q < e; ++q) {
                if (*q == '=') { eq = q; break; }
            }
            if (!eq || eq == s || eq + 1 >= e) return 0;
            const char *ke = eq;
            while (ke > s && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
            const char *vs = eq + 1;
            while (vs < e && (*vs == ' ' || *vs == '\t')) vs++;
            size_t kl = (size_t)(ke - s);
            size_t vl = (size_t)(e - vs);
            if (vl != 1U || (*vs != '0' && *vs != '1')) return 0;
            char kbuf[48];
            if (kl == 0U || kl >= sizeof(kbuf)) return 0;
            memcpy(kbuf, s, kl);
            kbuf[kl] = '\0';
            int idx = pa_find_module(kbuf);
            if (idx < 0 || seen[idx]) return 0;
            seen[idx] = 1;
            if (*vs == '1') mask |= (1U << (unsigned)idx);
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        if (!seen[i]) return 0;
    }
    *mask_out = mask;
    return 1;
}

int pa_is_legacy_w48_factory_state(const char *text) {
    if (!text || !text[0]) return 0;
    const char *p = pa_skip_utf8_bom(text);
    char norm[512];
    size_t nlen = 0U;
    while (*p) {
        if (*p == '\r' && p[1] == '\n') {
            p++;
            continue;
        }
        if (nlen + 1U >= sizeof(norm)) return 0;
        norm[nlen++] = *p++;
    }
    norm[nlen] = '\0';

    const size_t exp_len = sizeof(kLegacyW48FactoryPrivacyState) - 1U;
    if (nlen != exp_len) return 0;
    if (memcmp(norm, kLegacyW48FactoryPrivacyState, exp_len) != 0) return 0;

    uint8_t digest[32];
    pa_sha256_compute((const uint8_t *)norm, nlen, digest);
    if (memcmp(digest, kLegacyW48FactorySha256, 32U) != 0) return 0;

    uint32_t mask = 0U;
    return (pa_parse_state_mask_strict(norm, &mask) && mask == PA_ALL_MODULES_MASK) ? 1 : 0;
}

static int pa_write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return -errno;
    }
    return 0;
}

static int open_parent_dir_nosymlink(const char *path, char *base_out, size_t base_cap, int *dirfd_out) {
    if (!path || !path[0] || !base_out || base_cap < 2U || !dirfd_out) return -EINVAL;
    *dirfd_out = -1;
    size_t plen = strlen(path);
    if (plen == 0U || path[plen - 1U] == '/') return -EINVAL;
    const char *sl = strrchr(path, '/');
    char dir_buf[384];
    const char *base = NULL;
    if (!sl) {
        pa_copy(dir_buf, sizeof(dir_buf), ".");
        base = path;
    } else if (sl == path) {
        pa_copy(dir_buf, sizeof(dir_buf), "/");
        base = sl + 1;
    } else {
        size_t dlen = (size_t)(sl - path);
        if (dlen >= sizeof(dir_buf)) return -ENAMETOOLONG;
        memcpy(dir_buf, path, dlen);
        dir_buf[dlen] = '\0';
        base = sl + 1;
    }
    if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0 ||
        strlen(base) >= base_cap) {
        return -EINVAL;
    }
    int dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int e = errno;
        if (e == ENOTDIR) {
            struct stat lst;
            if (lstat(dir_buf, &lst) == 0 && S_ISLNK(lst.st_mode)) return -ELOOP;
        }
        return -e;
    }
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        int e = errno ? -errno : -ENOTDIR;
        close(dfd);
        return e;
    }
    pa_copy(base_out, base_cap, base);
    *dirfd_out = dfd;
    return 0;
}

static int pa_fsync_dir_strict(int dfd) {
    if (fsync(dfd) != 0) {
        if (errno == EINVAL) return 0;
        return -errno;
    }
    return 0;
}

int pa_migrate_legacy_state_file_locked(pa_context_t *ctx, const char *state_path,
                                        const char *backup_path, int *migrated_out) {
    if (migrated_out) *migrated_out = 0;
    if (!state_path || !state_path[0]) return -EINVAL;

    char sbase[160];
    int sdirfd = -1;
    int drc = open_parent_dir_nosymlink(state_path, sbase, sizeof(sbase), &sdirfd);
    if (drc == -ENOENT) return 0;
    if (drc != 0) {
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "打开状态文件父目录失败或命中符号链接");
        return drc;
    }

    int sfd = openat(sdirfd, sbase, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        int e = -errno;
        close(sdirfd);
        return (e == -ENOENT) ? 0 : e;
    }
    char buf[2048];
    struct stat src_st;
    int r = read_reg_fd_bounded_nonul(sfd, &src_st, buf, sizeof(buf));
    close(sfd);
    if (r < 0) {
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "读取待迁移状态文件失败(含非普通文件或NUL截断)");
        return r;
    }
    if (!pa_is_legacy_w48_factory_state(buf)) {
        close(sdirfd);
        /* User-modified or already-migrated file: preserve 100% untouched. */
        return 0;
    }

    if (backup_path && backup_path[0]) {
        char bbase[192];
        int bdirfd = -1;
        int bdrc = open_parent_dir_nosymlink(backup_path, bbase, sizeof(bbase), &bdirfd);
        if (bdrc != 0) {
            close(sdirfd);
            if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "打开备份父目录失败或命中符号链接");
            return bdrc;
        }
        int bfd = openat(bdirfd, bbase, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (bfd >= 0) {
            int bw = pa_write_all_fd(bfd, buf, (size_t)r);
            if (bw == 0 && fsync(bfd) != 0) bw = -errno;
            if (close(bfd) != 0 && bw == 0) bw = -errno;
            if (bw == 0) bw = pa_fsync_dir_strict(bdirfd);
            if (bw != 0) {
                (void)unlinkat(bdirfd, bbase, 0);
                close(bdirfd);
                close(sdirfd);
                if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "写入旧模板备份失败");
                return bw;
            }
        } else if (errno == EEXIST) {
            struct stat bst;
            if (fstatat(bdirfd, bbase, &bst, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(bst.st_mode)) {
                close(bdirfd);
                close(sdirfd);
                if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "备份目标已存在且非普通文件(拒绝符号链接)");
                return -ELOOP;
            }
        } else {
            int e = -errno;
            close(bdirfd);
            close(sdirfd);
            if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "创建旧模板备份失败");
            return e;
        }
        close(bdirfd);
    }

    char tmp_base[224];
    int tn = snprintf(tmp_base, sizeof(tmp_base), ".%s.tmp.%ld.%llu",
                      sbase, (long)getpid(), (unsigned long long)pa_mono_ms_now());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_base)) {
        close(sdirfd);
        return -ENAMETOOLONG;
    }

    int tfd = openat(sdirfd, tmp_base, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tfd < 0) {
        int e = -errno;
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "创建迁移临时文件失败");
        return e;
    }

    size_t canon_len = sizeof(kCanonicalSafe0x07PrivacyState) - 1U;
    int wrc = pa_write_all_fd(tfd, kCanonicalSafe0x07PrivacyState, canon_len);
    if (wrc == 0 && fsync(tfd) != 0) wrc = -errno;
    if (close(tfd) != 0 && wrc == 0) wrc = -errno;
    if (wrc != 0) {
        (void)unlinkat(sdirfd, tmp_base, 0);
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "写入安全 0x07 临时文件失败");
        return wrc;
    }

    /* Pre-rename TOCTOU re-verification: confirm inode/dev/size and exact legacy template unchanged */
    int rfd = openat(sdirfd, sbase, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (rfd < 0) {
        int e = -errno;
        (void)unlinkat(sdirfd, tmp_base, 0);
        close(sdirfd);
        return e;
    }
    char recheck[2048];
    struct stat st2;
    int rr = read_reg_fd_bounded_nonul(rfd, &st2, recheck, sizeof(recheck));
    close(rfd);
    if (rr < 0 || st2.st_dev != src_st.st_dev || st2.st_ino != src_st.st_ino ||
        st2.st_size != src_st.st_size || !pa_is_legacy_w48_factory_state(recheck)) {
        (void)unlinkat(sdirfd, tmp_base, 0);
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "迁移前源文件发生并发变更，已中止覆盖");
        return -EAGAIN;
    }

    if (renameat(sdirfd, tmp_base, sdirfd, sbase) != 0) {
        int e = -errno;
        (void)unlinkat(sdirfd, tmp_base, 0);
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "原子替换隐私状态文件失败");
        return e;
    }
    int dsync_rc = pa_fsync_dir_strict(sdirfd);
    if (dsync_rc != 0) {
        close(sdirfd);
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "同步状态文件父目录失败");
        return dsync_rc;
    }

    int vfd = openat(sdirfd, sbase, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (vfd < 0) {
        int e = -errno;
        close(sdirfd);
        return e;
    }
    char verify_buf[2048];
    int vr = read_reg_fd_bounded_nonul(vfd, NULL, verify_buf, sizeof(verify_buf));
    close(vfd);
    close(sdirfd);
    uint32_t vmask = 0U;
    if (vr <= 0 || !pa_parse_state_mask_strict(verify_buf, &vmask) || vmask != PA_DEFAULT_SAFE_MASK) {
        if (ctx) pa_set_err(ctx->last_error, sizeof(ctx->last_error), "迁移回读校验失败");
        return -EIO;
    }
    if (ctx) ctx->legacy_state_migrated = 1;
    if (migrated_out) *migrated_out = 1;
    return 0;
}

int pa_migrate_legacy_state_file(pa_context_t *ctx, const char *state_path,
                                 const char *backup_path, int *migrated_out) {
    int lfd = -1;
    if (ctx && ctx->cfg.lock_path[0]) {
        int lrc = pa_lock_acquire(&ctx->cfg, &lfd);
        if (lrc != 0) return lrc;
    }
    int rc = pa_migrate_legacy_state_file_locked(ctx, state_path, backup_path, migrated_out);
    if (lfd >= 0) pa_lock_release(lfd);
    return rc;
}

int pa_load_state_file(pa_context_t *ctx, const char *path) {
    if (!ctx || !path || !path[0]) return -EINVAL;
    ctx->legacy_state_detected = 0;
    char buf[2048];
    int r = read_reg_file_bounded(path, buf, sizeof(buf));
    if (r == -ENOENT) {
        /* Keep rule defaults (0x07) when state file has not yet been written */
        return 0;
    }
    if (r < 0) {
        pa_set_err(ctx->last_error, sizeof(ctx->last_error), "读取隐私状态文件失败");
        return r;
    }

    /* Dirty-upgrade safety: exact untouched 298B all-ON (0x3F) factory template
     * resolves to safe rule defaults (0x07) in memory; user-modified files are honored 100%. */
    if (pa_is_legacy_w48_factory_state(buf)) {
        ctx->legacy_state_detected = 1;
        for (int i = 0; i < PA_MAX_MODULES; ++i) {
            ctx->modules[i].enabled = ctx->modules[i].default_enabled;
        }
        return 0;
    }

    const char *cur = pa_skip_utf8_bom(buf);
    while (*cur) {
        const char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur) : strlen(cur);
        char line[128];
        if (llen < sizeof(line)) {
            memcpy(line, cur, llen);
            line[llen] = '\0';
            while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ' || line[llen - 1U] == '\t')) {
                line[--llen] = '\0';
            }
            char *eq = strchr(line, '=');
            if (eq && eq != line) {
                *eq = '\0';
                int idx = pa_find_module(line);
                if (idx >= 0) {
                    const char *v = eq + 1;
                    if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0) {
                        ctx->modules[idx].enabled = 0;
                    } else if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0) {
                        ctx->modules[idx].enabled = 1;
                    }
                }
            }
        }
        cur = nl ? (nl + 1) : (cur + llen);
    }
    return 0;
}

void pa_set_module_mask(pa_context_t *ctx, uint32_t mask6) {
    if (!ctx) return;
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        ctx->modules[i].enabled = ((mask6 & (1U << (unsigned)i)) != 0U) ? 1 : 0;
    }
}

uint32_t pa_get_module_mask(const pa_context_t *ctx) {
    if (!ctx) return 0U;
    uint32_t m = 0U;
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        if (ctx->modules[i].enabled) m |= (1U << (unsigned)i);
    }
    return m;
}

static int apply_dynamic_pkg_uid(pa_context_t *ctx, const char *pkg, uint32_t uid) {
    if (!ctx || !pkg || !pkg[0]) return 0;
    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        if (ctx->rules[i].is_dynamic_pkg &&
            strcmp(ctx->rules[i].package_name, pkg) == 0) {
            if (pa_is_protected_uid(uid)) {
                pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                           "BLOCKED: 动态包解析命中受保护系统 UID (0/1202/3060/7788/7995/7996/7997)");
                return -EACCES;
            }
            ctx->rules[i].has_resolved_uid = 1;
            ctx->rules[i].resolved_uid = uid;
        }
    }
    return 0;
}

static void refresh_dynamic_resolution_stats(pa_context_t *ctx) {
    if (!ctx) return;
    ctx->dynamic_rules_enabled = 0U;
    ctx->dynamic_rules_resolved = 0U;
    ctx->dynamic_rules_unresolved = 0U;
    ctx->unresolved_pkgs[0] = '\0';
    size_t uoff = 0U;

    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        const pa_rule_t *r = &ctx->rules[i];
        if (!r->is_dynamic_pkg) continue;
        if (!ctx->modules[r->module_idx].enabled) continue;
        ctx->dynamic_rules_enabled++;
        if (r->has_resolved_uid) {
            ctx->dynamic_rules_resolved++;
        } else {
            ctx->dynamic_rules_unresolved++;
            if (strstr(ctx->unresolved_pkgs, r->package_name) == NULL) {
                int w = snprintf(ctx->unresolved_pkgs + uoff,
                                 sizeof(ctx->unresolved_pkgs) - uoff,
                                 "%s%s", (uoff > 0U) ? "," : "", r->package_name);
                if (w > 0 && uoff + (size_t)w < sizeof(ctx->unresolved_pkgs)) {
                    uoff += (size_t)w;
                }
            }
        }
    }
}

static int pa_parse_json_strict_uint(const char *key_end, const char *obj_end, uint32_t *out) {
    if (!key_end || !out) return -1;
    const char *q = key_end;
    while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
    if (obj_end && q >= obj_end) return -1;
    if (*q != ':') return -1;
    q++;
    while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
    int quoted = 0;
    if (*q == '"') {
        quoted = 1;
        q++;
    }
    if (*q < '0' || *q > '9') return -1;
    uint64_t val = 0ULL;
    while (*q >= '0' && *q <= '9') {
        val = val * 10ULL + (uint64_t)(*q - '0');
        if (val > 0xFFFFFFFFULL) return -1;
        q++;
    }
    if (quoted) {
        if (*q != '"') return -1;
        q++;
    }
    while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
    if (*q != ',' && *q != '}' && *q != ']' && *q != '\0') return -1;
    if (obj_end && q > obj_end) return -1;
    *out = (uint32_t)val;
    return 0;
}

/* Parse BMS JSON entries like {"bundleName":"com.foo","userId":100,"uid":20010077} */
static int merge_dynamic_uids_json(pa_context_t *ctx, const char *text) {
    if (!ctx || !text) return 0;
    const char *p = text;
    while (*p) {
        const char *bk = strstr(p, "\"bundleName\"");
        size_t klen = 12U;
        if (!bk) {
            bk = strstr(p, "\"bundle\"");
            klen = 8U;
        }
        if (!bk) break;

        /* Locate enclosing JSON object bounds { ... } */
        const char *obj_start = bk;
        while (obj_start > text && *obj_start != '{') obj_start--;
        const char *obj_end = strchr(bk, '}');

        const char *q = bk + klen;
        while (*q == ' ' || *q == '\t' || *q == ':' || *q == '\r' || *q == '\n') q++;
        if (*q != '"') { p = bk + klen; continue; }
        q++;
        char pkg[128] = "";
        size_t pi = 0U;
        while (*q && *q != '"' && pi + 1U < sizeof(pkg)) {
            pkg[pi++] = *q++;
        }
        pkg[pi] = '\0';
        if (*q != '"' || pi == 0U) { p = q; continue; }
        q++;

        /* Enforce userId == 100 filter strictly when explicit "userId" field is present */
        int user_ok = 1;
        const char *usk = strstr(obj_start, "\"userId\"");
        if (usk && (!obj_end || usk < obj_end)) {
            uint32_t user_id = 0U;
            if (pa_parse_json_strict_uint(usk + 8, obj_end, &user_id) != 0 || user_id != 100U) {
                user_ok = 0;
            }
        }

        if (user_ok) {
            /* Strictly parse "uid" within the same JSON object (rejects trailing garbage/sign/overflow) */
            const char *uk = strstr(obj_start, "\"uid\"");
            if (uk && (!obj_end || uk < obj_end)) {
                uint32_t u = 0U;
                if (pa_parse_json_strict_uint(uk + 5, obj_end, &u) == 0) {
                    int arc = apply_dynamic_pkg_uid(ctx, pkg, u);
                    if (arc != 0) return arc;
                }
            }
        }
        p = obj_end ? (obj_end + 1) : q;
    }
    return 0;
}

/* Merge dynamic package UIDs from text (supports "pkg uid", "pkg=uid", and BMS JSON). */
static int merge_dynamic_uids_text(pa_context_t *ctx, const char *text) {
    if (!ctx || !text || !text[0]) return 0;
    if (strchr(text, '{') != NULL &&
        (strstr(text, "\"bundleName\"") != NULL || strstr(text, "\"bundle\"") != NULL)) {
        int jrc = merge_dynamic_uids_json(ctx, text);
        if (jrc != 0) return jrc;
    }

    const char *cur = text;
    while (*cur) {
        const char *nl = strchr(cur, '\n');
        size_t llen = nl ? (size_t)(nl - cur) : strlen(cur);
        if (llen > 0U && llen < 512U) {
            char line[512];
            memcpy(line, cur, llen);
            line[llen] = '\0';
            while (llen > 0U && (line[llen - 1U] == '\r' || line[llen - 1U] == ' ' || line[llen - 1U] == '\t')) {
                line[--llen] = '\0';
            }
            char *s = line;
            while (*s == ' ' || *s == '\t') s++;
            if (*s != '\0' && *s != '#' && *s != '{' && *s != '}' && *s != '[' && *s != ']') {
                char pkg[128] = "";
                char uid_tok[32] = "";
                char *eq = strchr(s, '=');
                int parsed = 0;
                if (eq && eq != s && strchr(s, ' ') == NULL) {
                    size_t klen = (size_t)(eq - s);
                    if (klen < sizeof(pkg)) {
                        memcpy(pkg, s, klen);
                        pkg[klen] = '\0';
                        pa_copy(uid_tok, sizeof(uid_tok), eq + 1);
                        parsed = 1;
                    }
                } else if (sscanf(s, "%127s %31s", pkg, uid_tok) == 2) {
                    parsed = 1;
                }
                if (parsed) {
                    uint32_t u = 0U;
                    if (pa_parse_strict_u32(uid_tok, &u) == 0) {
                        int arc = apply_dynamic_pkg_uid(ctx, pkg, u);
                        if (arc != 0) return arc;
                    }
                }
            }
        }
        cur = nl ? (nl + 1) : (cur + llen);
    }
    return 0;
}

int pa_resolve_dynamic_uids_text(pa_context_t *ctx, const char *text) {
    if (!ctx) return -EINVAL;
    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        ctx->rules[i].has_resolved_uid = 0;
        ctx->rules[i].resolved_uid = 0U;
    }
    int rc = merge_dynamic_uids_text(ctx, text);
    refresh_dynamic_resolution_stats(ctx);
    return rc;
}

static int merge_dynamic_uids_file_ex(pa_context_t *ctx, const char *path, int tolerate_read_eacces) {
    if (!ctx || !path || !path[0]) return 0;
    char *buf = (char *)malloc(131072U);
    if (!buf) return -ENOMEM;
    int r = read_reg_file_bounded(path, buf, 131072U);
    if (r == -ENOENT) {
        free(buf);
        return 0;
    }
    if (tolerate_read_eacces && (r == -EACCES || r == -EPERM)) {
        free(buf);
        ctx->dynamic_probe_skipped_eacces++;
        return 0;
    }
    if (r < 0) {
        free(buf);
        return r;
    }
    int rc = merge_dynamic_uids_text(ctx, buf);
    free(buf);
    return rc;
}

static int merge_dynamic_uids_file(pa_context_t *ctx, const char *path) {
    return merge_dynamic_uids_file_ex(ctx, path, 0);
}

int pa_resolve_dynamic_uids_file(pa_context_t *ctx, const char *path) {
    if (!ctx) return -EINVAL;
    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        ctx->rules[i].has_resolved_uid = 0;
        ctx->rules[i].resolved_uid = 0U;
    }
    int rc = merge_dynamic_uids_file(ctx, path);
    refresh_dynamic_resolution_stats(ctx);
    return rc;
}

/* P1-19: Authoritative OHOS .130 dynamic package identity resolver.
 * Priority:
 *   1. User 100 authoritative app directory owner stat().st_uid (/data/app/el2/100/base/<bundle>)
 *   2. Authoritative BMS JSON/KV manifest (cfg.bms_manifest_path)
 *   3. Explicit UID map override (cfg.packages_list_path, e.g. --uid-map / bms_uid_map.conf)
 * Reflects user 100 UIDs, shared UIDs, uninstalled missing bundles, and reinstall UID changes. */
int pa_resolve_dynamic_uids_authoritative(pa_context_t *ctx) {
    if (!ctx) return -EINVAL;
    ctx->dynamic_probe_skipped_eacces = 0U;
    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        ctx->rules[i].has_resolved_uid = 0;
        ctx->rules[i].resolved_uid = 0U;
    }

    /* Source 1: Authoritative OHOS user 100 app base dir st_uid (strictly non-symlink S_ISDIR).
     * Tolerate EACCES/ENOENT on optional per-bundle probes (e.g. analytics_service_hap_data_file
     * dir:getattr DENY under Enforcing=1) so neither 0x07 nor high-risk toggles fail with exit 1. */
    if (ctx->cfg.ohos_app_el2_dir[0]) {
        int dfd = open(ctx->cfg.ohos_app_el2_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) {
            if (errno == EACCES || errno == EPERM) {
                ctx->dynamic_probe_skipped_eacces++;
            }
        } else {
            for (size_t i = 0U; i < ctx->rule_count; ++i) {
                pa_rule_t *r = &ctx->rules[i];
                if (!r->is_dynamic_pkg || r->package_name[0] == '\0') continue;
                struct stat st;
                if (fstatat(dfd, r->package_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (S_ISDIR(st.st_mode)) {
                        uint32_t owner_uid = (uint32_t)st.st_uid;
                        if (pa_is_protected_uid(owner_uid)) {
                            close(dfd);
                            pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                                       "BLOCKED: 应用目录属主命中受保护系统 UID (0/1202/3060/7788/7995/7996/7997)");
                            return -EACCES;
                        }
                        r->has_resolved_uid = 1;
                        r->resolved_uid = owner_uid;
                    }
                } else if (errno == EACCES || errno == EPERM) {
                    ctx->dynamic_probe_skipped_eacces++;
                }
            }
            close(dfd);
        }
    }

    /* Source 2: Authoritative BMS manifest (JSON or KV); tolerate read EACCES on optional source,
     * while protected-UID hits inside parsed content still Fail-Closed with -EACCES. */
    if (ctx->cfg.bms_manifest_path[0]) {
        int rc = merge_dynamic_uids_file_ex(ctx, ctx->cfg.bms_manifest_path, 1);
        if (rc != 0) {
            refresh_dynamic_resolution_stats(ctx);
            return rc;
        }
    }

    /* Source 3: Explicit UID map file (overrides/supplements when supplied) */
    if (ctx->cfg.packages_list_path[0]) {
        int rc = merge_dynamic_uids_file_ex(ctx, ctx->cfg.packages_list_path, 1);
        if (rc != 0) {
            refresh_dynamic_resolution_stats(ctx);
            return rc;
        }
    }

    refresh_dynamic_resolution_stats(ctx);
    return 0;
}

static int plan_push_cmd_ex(pa_plan_t *plan, pa_cmd_stage_t stage, int ignore_rc,
                            int argc, const char *const argv[]) {
    if (!plan || argc <= 0 || argc >= PA_MAX_ARGV || plan->count >= PA_MAX_CMDS) {
        return -ENOSPC;
    }
    pa_cmd_t *c = &plan->cmds[plan->count++];
    memset(c, 0, sizeof(*c));
    c->argc = argc;
    c->ignore_rc = ignore_rc ? 1 : 0;
    c->stage = stage;
    for (int i = 0; i < argc; ++i) {
        if (!argv[i] || strlen(argv[i]) >= sizeof(c->argv_storage[0])) return -ENAMETOOLONG;
        pa_copy(c->argv_storage[i], sizeof(c->argv_storage[i]), argv[i]);
    }
    return 0;
}

/* Check if an identical rule tuple (proto + uid + cidr + dport) was already emitted (shared UID dedup) */
static int is_duplicate_shared_uid_rule(const pa_context_t *ctx, size_t cur_idx,
                                        uint32_t cur_uid, int is_v6) {
    const pa_rule_t *cur = &ctx->rules[cur_idx];
    const char *cur_cidr = is_v6 ? cur->dst_cidr_v6 : cur->dst_cidr_v4;
    for (size_t j = 0U; j < cur_idx; ++j) {
        const pa_rule_t *prev = &ctx->rules[j];
        if (!ctx->modules[prev->module_idx].enabled) continue;
        uint32_t puid = 0U;
        if (prev->is_dynamic_pkg) {
            if (!prev->has_resolved_uid) continue;
            puid = prev->resolved_uid;
        } else {
            puid = prev->uid_owner;
        }
        if (puid != cur_uid) continue;
        if (strcmp(prev->proto, cur->proto) != 0) continue;
        if (prev->has_dport != cur->has_dport) continue;
        if (prev->has_dport && prev->dport != cur->dport) continue;
        const char *pcidr = is_v6 ? prev->dst_cidr_v6 : prev->dst_cidr_v4;
        if (strcmp(pcidr, cur_cidr) == 0) return 1;
    }
    return 0;
}

static int append_family_stage_prep(const pa_context_t *ctx, pa_plan_t *plan, int is_v6) {
    const char *bin = is_v6 ? ctx->cfg.ip6tables_bin : ctx->cfg.iptables_bin;
    pa_cmd_stage_t stg = is_v6 ? PA_STAGE_PREP_V6 : PA_STAGE_PREP_V4;
    int rc = 0;

    /* Clean any stale staging chain first (never touches live DIJUN_PRIVACY_GUARD!) */
    const char *a_del_s[] = { bin, "-D", "OUTPUT", "-j", PA_STAGE_CHAIN_NAME };
    const char *a_fl_s[]  = { bin, "-F", PA_STAGE_CHAIN_NAME };
    const char *a_x_s[]   = { bin, "-X", PA_STAGE_CHAIN_NAME };
    const char *a_new_s[] = { bin, "-N", PA_STAGE_CHAIN_NAME };
    if ((rc = plan_push_cmd_ex(plan, stg, 1, 5, a_del_s)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, stg, 1, 3, a_fl_s)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, stg, 1, 3, a_x_s)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, stg, 0, 3, a_new_s)) != 0) return rc;

    /* Mandatory hard-coded private/loopback exemptions at head of staging chain */
    const pa_exempt_entry_t *ex = is_v6 ? kExemptV6 : kExemptV4;
    size_t ex_cnt = is_v6 ? (sizeof(kExemptV6) / sizeof(kExemptV6[0]))
                          : (sizeof(kExemptV4) / sizeof(kExemptV4[0]));
    for (size_t i = 0U; i < ex_cnt; ++i) {
        char cmt[64];
        snprintf(cmt, sizeof(cmt), "dijun:exempt:%s", ex[i].reason);
        const char *argv[] = {
            bin, "-A", PA_STAGE_CHAIN_NAME,
            "-d", ex[i].cidr,
            "-m", "comment", "--comment", cmt,
            "-j", "RETURN"
        };
        if ((rc = plan_push_cmd_ex(plan, stg, 0, 11, argv)) != 0) return rc;
        if (is_v6) plan->v6_exempt_rules++;
        else plan->v4_exempt_rules++;
    }

    /* Emit active module REJECT rules into staging chain (with shared UID deduplication) */
    for (size_t i = 0U; i < ctx->rule_count; ++i) {
        const pa_rule_t *r = &ctx->rules[i];
        if (!ctx->modules[r->module_idx].enabled) continue;

        uint32_t target_uid = 0U;
        if (r->is_dynamic_pkg) {
            if (!r->has_resolved_uid) continue;
            target_uid = r->resolved_uid;
        } else {
            target_uid = r->uid_owner;
        }
        if (pa_is_protected_uid(target_uid)) return -EACCES;
        if (is_duplicate_shared_uid_rule(ctx, i, target_uid, is_v6)) continue;

        char uid_s[16], dp_s[16], cmt[88];
        snprintf(uid_s, sizeof(uid_s), "%u", target_uid);
        snprintf(cmt, sizeof(cmt), "dijun:%s:%s", ctx->modules[r->module_idx].name, r->tag);
        const char *cidr = is_v6 ? r->dst_cidr_v6 : r->dst_cidr_v4;
        const char *rej  = is_v6 ? r->reject_v6 : r->reject_v4;

        const char *argv[PA_MAX_ARGV];
        int k = 0;
        argv[k++] = bin;
        argv[k++] = "-A";
        argv[k++] = PA_STAGE_CHAIN_NAME;
        argv[k++] = "-p";
        argv[k++] = r->proto;
        argv[k++] = "-d";
        argv[k++] = cidr;
        if (r->has_dport) {
            snprintf(dp_s, sizeof(dp_s), "%u", (unsigned)r->dport);
            argv[k++] = "--dport";
            argv[k++] = dp_s;
        }
        argv[k++] = "-m";
        argv[k++] = "owner";
        argv[k++] = "--uid-owner";
        argv[k++] = uid_s;
        argv[k++] = "-m";
        argv[k++] = "comment";
        argv[k++] = "--comment";
        argv[k++] = cmt;
        argv[k++] = "-j";
        argv[k++] = "REJECT";
        argv[k++] = "--reject-with";
        argv[k++] = rej;

        if ((rc = plan_push_cmd_ex(plan, stg, 0, k, argv)) != 0) return rc;
        if (is_v6) plan->v6_reject_rules++;
        else plan->v4_reject_rules++;
    }
    return 0;
}

static int append_family_reset(const pa_context_t *ctx, pa_plan_t *plan, int is_v6) {
    const char *bin = is_v6 ? ctx->cfg.ip6tables_bin : ctx->cfg.iptables_bin;
    int rc = 0;
    const char *a_del[]   = { bin, "-D", "OUTPUT", "-j", PA_CHAIN_NAME };
    const char *a_fl[]    = { bin, "-F", PA_CHAIN_NAME };
    const char *a_x[]     = { bin, "-X", PA_CHAIN_NAME };
    const char *a_del_s[] = { bin, "-D", "OUTPUT", "-j", PA_STAGE_CHAIN_NAME };
    const char *a_fl_s[]  = { bin, "-F", PA_STAGE_CHAIN_NAME };
    const char *a_x_s[]   = { bin, "-X", PA_STAGE_CHAIN_NAME };
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 5, a_del)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 3, a_fl)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 3, a_x)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 5, a_del_s)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 3, a_fl_s)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_RESET, 1, 3, a_x_s)) != 0) return rc;
    return 0;
}

static int append_dualstack_atomic_commit(const pa_context_t *ctx, pa_plan_t *plan) {
    const char *b4 = ctx->cfg.iptables_bin;
    const char *b6 = ctx->cfg.ip6tables_bin;
    int rc = 0;

    /* Commit step 1: hook both v4 & v6 staging chains at OUTPUT #1 BEFORE retiring old chains */
    const char *v4_ins[] = { b4, "-I", "OUTPUT", "1", "-j", PA_STAGE_CHAIN_NAME };
    const char *v6_ins[] = { b6, "-I", "OUTPUT", "1", "-j", PA_STAGE_CHAIN_NAME };
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_COMMIT_V4, 0, 6, v4_ins)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_COMMIT_V6, 0, 6, v6_ins)) != 0) return rc;

    /* Commit step 2: preserve old live chains as _BAK, promote _NEXT -> live, then clean _BAK */
    const char *v4_fbak[] = { b4, "-F", PA_BACKUP_CHAIN_NAME };
    const char *v4_xbak[] = { b4, "-X", PA_BACKUP_CHAIN_NAME };
    const char *v4_ebak[] = { b4, "-E", PA_CHAIN_NAME, PA_BACKUP_CHAIN_NAME };
    const char *v6_fbak[] = { b6, "-F", PA_BACKUP_CHAIN_NAME };
    const char *v6_xbak[] = { b6, "-X", PA_BACKUP_CHAIN_NAME };
    const char *v6_ebak[] = { b6, "-E", PA_CHAIN_NAME, PA_BACKUP_CHAIN_NAME };
    const char *v4_prom[] = { b4, "-E", PA_STAGE_CHAIN_NAME, PA_CHAIN_NAME };
    const char *v6_prom[] = { b6, "-E", PA_STAGE_CHAIN_NAME, PA_CHAIN_NAME };
    const char *v4_dbak[] = { b4, "-D", "OUTPUT", "-j", PA_BACKUP_CHAIN_NAME };
    const char *v6_dbak[] = { b6, "-D", "OUTPUT", "-j", PA_BACKUP_CHAIN_NAME };

    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v4_fbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v4_xbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 4, v4_ebak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v6_fbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v6_xbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 4, v6_ebak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_COMMIT_V4, 0, 4, v4_prom)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_COMMIT_V6, 0, 4, v6_prom)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 5, v4_dbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v4_fbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v4_xbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 5, v6_dbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v6_fbak)) != 0) return rc;
    if ((rc = plan_push_cmd_ex(plan, PA_STAGE_CLEANUP, 1, 3, v6_xbak)) != 0) return rc;
    return 0;
}

int pa_audit_plan(const pa_plan_t *plan, char *err_out, size_t err_cap) {
    if (!plan) return -EINVAL;
    for (size_t i = 0U; i < plan->count; ++i) {
        const pa_cmd_t *c = &plan->cmds[i];
        if (c->argc <= 0 || c->argc >= PA_MAX_ARGV) {
            pa_set_err(err_out, err_cap, "审计失败: 无效命令参数数量");
            return -EINVAL;
        }
        const char *bin = c->argv_storage[0];
        int is_v6 = (strstr(bin, "ip6tables") != NULL) ? 1 : 0;
        int is_fw = (strstr(bin, "iptables") != NULL || is_v6) ? 1 : 0;
        int is_param = (strstr(bin, "param") != NULL && !is_fw) ? 1 : 0;

        if (is_param) {
            if (c->argc >= 3 && strncmp(c->argv_storage[2], "const.", 6U) == 0) {
                pa_set_err(err_out, err_cap, "审计拒绝: 禁止改写 const.* 系统键");
                return -EACCES;
            }
            continue;
        }

        const char *proto = NULL;
        const char *target = NULL;
        const char *rej_with = NULL;
        const char *dst_cidr = NULL;

        for (int j = 0; j < c->argc; ++j) {
            const char *tok = c->argv_storage[j];
            if (pa_ascii_contains_ci(tok, "DROP")) {
                pa_set_err(err_out, err_cap, "审计拒绝: 严禁出现 DROP 目标");
                return -EPERM;
            }
            if (strcmp(tok, "-p") == 0 && j + 1 < c->argc) proto = c->argv_storage[j + 1];
            if (strcmp(tok, "-d") == 0 && j + 1 < c->argc) dst_cidr = c->argv_storage[j + 1];
            if ((strcmp(tok, "-j") == 0 || strcmp(tok, "--jump") == 0) && j + 1 < c->argc) {
                target = c->argv_storage[j + 1];
            }
            if (strcmp(tok, "--reject-with") == 0 && j + 1 < c->argc) {
                rej_with = c->argv_storage[j + 1];
            }
            if (strcmp(tok, "--uid-owner") == 0) {
                if (j + 1 >= c->argc) {
                    pa_set_err(err_out, err_cap, "审计拒绝: --uid-owner 缺少参数值");
                    return -EINVAL;
                }
                uint32_t u = 0U;
                if (pa_parse_strict_u32(c->argv_storage[j + 1], &u) != 0 ||
                    pa_is_protected_uid(u)) {
                    pa_set_err(err_out, err_cap,
                               "审计拒绝: 禁止阻断受保护或非法 UID (0/1202/3060/7788/7995/7996/7997)");
                    return -EACCES;
                }
                j++;
            } else if (strncmp(tok, "--uid-owner=", 12U) == 0) {
                uint32_t u = 0U;
                if (pa_parse_strict_u32(tok + 12, &u) != 0 ||
                    pa_is_protected_uid(u)) {
                    pa_set_err(err_out, err_cap,
                               "审计拒绝: 禁止阻断受保护或非法 UID (0/1202/3060/7788/7995/7996/7997)");
                    return -EACCES;
                }
            }
        }

        if (is_fw && target && strcmp(target, "REJECT") == 0) {
            if (!proto || !rej_with) {
                pa_set_err(err_out, err_cap, "审计拒绝: REJECT 规则缺少协议或 --reject-with");
                return -EINVAL;
            }
            if (strcmp(proto, "tcp") == 0 && strcmp(rej_with, "tcp-reset") != 0) {
                pa_set_err(err_out, err_cap, "审计拒绝: TCP REJECT 必须使用 tcp-reset");
                return -EINVAL;
            }
            if (strcmp(proto, "udp") == 0) {
                const char *want = is_v6 ? "icmp6-port-unreachable" : "icmp-port-unreachable";
                if (strcmp(rej_with, want) != 0) {
                    pa_set_err(err_out, err_cap, "审计拒绝: UDP REJECT 响应类型与协议栈不匹配");
                    return -EINVAL;
                }
            }
            if (dst_cidr) {
                if ((!is_v6 && pa_is_private_or_loopback_v4(dst_cidr)) ||
                    (is_v6 && pa_is_private_or_loopback_v6(dst_cidr))) {
                    pa_set_err(err_out, err_cap, "审计拒绝: 禁止 REJECT 私网或环回网段");
                    return -EACCES;
                }
            }
        }
    }
    pa_set_err(err_out, err_cap, "");
    return 0;
}

int pa_build_and_audit_plan(pa_context_t *ctx, pa_plan_t *plan) {
    if (!ctx || !plan) return -EINVAL;
    memset(plan, 0, sizeof(*plan));
    refresh_dynamic_resolution_stats(ctx);

    int any_enabled = 0;
    for (int i = 0; i < PA_MAX_MODULES; ++i) {
        if (ctx->modules[i].enabled) any_enabled = 1;
    }
    plan->any_enabled = any_enabled;
    plan->dynamic_enabled = ctx->dynamic_rules_enabled;
    plan->dynamic_resolved = ctx->dynamic_rules_resolved;
    plan->dynamic_unresolved = ctx->dynamic_rules_unresolved;
    plan->degraded = (ctx->dynamic_rules_unresolved > 0U) ? 1 : 0;

    int rc = 0;
    if (!any_enabled) {
        if ((rc = append_family_reset(ctx, plan, 0)) != 0) return rc;
        if ((rc = append_family_reset(ctx, plan, 1)) != 0) return rc;
    } else {
        /* Staged atomic dual-stack plan: build v4 & v6 staging chains FIRST, then swap atomically */
        if ((rc = append_family_stage_prep(ctx, plan, 0)) != 0) return rc;
        if ((rc = append_family_stage_prep(ctx, plan, 1)) != 0) return rc;
        if ((rc = append_dualstack_atomic_commit(ctx, plan)) != 0) return rc;
    }

    if (!ctx->cfg.skip_params) {
        for (int i = 0; i < PA_MAX_MODULES; ++i) {
            const pa_module_t *m = &ctx->modules[i];
            for (size_t j = 0U; j < m->param_count; ++j) {
                const char *val = m->enabled ? m->params[j].on_val : m->params[j].off_val;
                const char *argv[] = { ctx->cfg.param_bin, "set", m->params[j].key, val };
                rc = plan_push_cmd_ex(plan, PA_STAGE_PARAM, 0, 4, argv);
                if (rc != 0) return rc;
                plan->param_cmds++;
            }
        }
    }

    return pa_audit_plan(plan, ctx->last_error, sizeof(ctx->last_error));
}

int pa_format_plan_text(const pa_plan_t *plan, char *out, size_t cap) {
    if (!plan || !out || cap < 64U) return -EINVAL;
    size_t off = 0U;
    out[0] = '\0';
    for (size_t i = 0U; i < plan->count; ++i) {
        const pa_cmd_t *c = &plan->cmds[i];
        for (int j = 0; j < c->argc; ++j) {
            int w = snprintf(out + off, cap - off, "%s%s", (j == 0) ? "" : " ", c->argv_storage[j]);
            if (w < 0 || off + (size_t)w >= cap) return -ENOSPC;
            off += (size_t)w;
        }
        int w = snprintf(out + off, cap - off, "\n");
        if (w < 0 || off + (size_t)w >= cap) return -ENOSPC;
        off += (size_t)w;
    }
    return 0;
}

static int pa_stderr_indicates_eperm(const char *err_buf) {
    if (!err_buf || !err_buf[0]) return 0;
    return (pa_ascii_contains_ci(err_buf, "permission denied") ||
            pa_ascii_contains_ci(err_buf, "operation not permitted") ||
            pa_ascii_contains_ci(err_buf, "must be root") ||
            pa_ascii_contains_ci(err_buf, "cap_net_admin") ||
            pa_ascii_contains_ci(err_buf, "eperm")) ? 1 : 0;
}

static int run_argv_bounded(const char *const argv[], uint32_t timeout_ms) {
    if (!argv || !argv[0]) return -EINVAL;
    uint32_t limit_ms = timeout_ms ? timeout_ms : 5000U;

    int err_pipe[2] = { -1, -1 };
    if (pipe(err_pipe) == 0) {
        (void)fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(err_pipe[1], F_SETFD, FD_CLOEXEC);
        int fl = fcntl(err_pipe[0], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(err_pipe[0], F_SETFL, fl | O_NONBLOCK);
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = -errno;
        if (err_pipe[0] >= 0) close(err_pipe[0]);
        if (err_pipe[1] >= 0) close(err_pipe[1]);
        return e;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (err_pipe[0] >= 0) close(err_pipe[0]);
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            if (err_pipe[1] >= 0) {
                (void)dup2(err_pipe[1], STDERR_FILENO);
            } else {
                (void)dup2(dn, STDERR_FILENO);
            }
            if (dn > STDERR_FILENO) close(dn);
        } else if (err_pipe[1] >= 0) {
            (void)dup2(err_pipe[1], STDERR_FILENO);
        }
        if (err_pipe[1] > STDERR_FILENO) close(err_pipe[1]);
        execv(argv[0], (char *const *)argv);
        _exit((errno == EACCES || errno == EPERM) ? 126 : 127);
    }
    if (err_pipe[1] >= 0) close(err_pipe[1]);
    (void)setpgid(pid, pid);

    char err_buf[512];
    size_t err_len = 0U;
    err_buf[0] = '\0';

    uint64_t deadline = pa_mono_ms_now() + (uint64_t)limit_ms;
    int status = 0;
    for (;;) {
        if (err_pipe[0] >= 0 && err_len + 1U < sizeof(err_buf)) {
            ssize_t nr = read(err_pipe[0], err_buf + err_len, sizeof(err_buf) - 1U - err_len);
            if (nr > 0) {
                err_len += (size_t)nr;
                err_buf[err_len] = '\0';
            }
        }
        pid_t wr = waitpid(pid, &status, WNOHANG);
        if (wr == pid) break;
        if (wr < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            if (err_pipe[0] >= 0) close(err_pipe[0]);
            return e;
        }
        if (pa_mono_ms_now() >= deadline) {
            (void)kill(-pid, SIGKILL);
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            if (err_pipe[0] >= 0) close(err_pipe[0]);
            return -ETIMEDOUT;
        }
        struct timespec ts = { 0, 10000000L }; /* 10 ms */
        (void)nanosleep(&ts, NULL);
    }
    if (err_pipe[0] >= 0) {
        while (err_len + 1U < sizeof(err_buf)) {
            ssize_t nr = read(err_pipe[0], err_buf + err_len, sizeof(err_buf) - 1U - err_len);
            if (nr > 0) {
                err_len += (size_t)nr;
                err_buf[err_len] = '\0';
            } else {
                break;
            }
        }
        close(err_pipe[0]);
    }
    if (WIFEXITED(status)) {
        int ec = WEXITSTATUS(status);
        if (ec == 0) return 0;
        if (ec == 126) return -EACCES;
        if (ec == 127) return -ENOENT;
        /* iptables/ip6tables exits 3 on table init EPERM (missing CAP_NET_ADMIN),
         * or prints permission-denied / operation-not-permitted on stderr. */
        if (ec == 3 || pa_stderr_indicates_eperm(err_buf)) return -EPERM;
    }
    return -EIO;
}

static int run_cmd_execv_bounded(const pa_cmd_t *c, uint32_t timeout_ms) {
    const char *argv[PA_MAX_ARGV + 1];
    for (int i = 0; i < c->argc; ++i) {
        argv[i] = c->argv_storage[i];
    }
    argv[c->argc] = NULL;
    return run_argv_bounded(argv, timeout_ms);
}

static int acquire_privacy_flock_bounded(const pa_config_t *cfg, int *out_fd) {
    if (!out_fd) return -EINVAL;
    *out_fd = -1;
    if (!cfg || !cfg->lock_path[0]) return 0;

    int fd = open(cfg->lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0660);
    if (fd < 0) {
        if (errno == ENOENT || errno == EROFS) return 0; /* Allow isolated host tests without /data/vendor */
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -ELOOP;
    }
    uint32_t wait_ms = cfg->lock_timeout_ms ? cfg->lock_timeout_ms : 5000U;
    uint64_t deadline = pa_mono_ms_now() + (uint64_t)wait_ms;
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
            *out_fd = fd;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            int e = -errno;
            close(fd);
            return e;
        }
        if (pa_mono_ms_now() >= deadline) {
            close(fd);
            return -EBUSY;
        }
        struct timespec ts = { 0, 10000000L };
        (void)nanosleep(&ts, NULL);
    }
}

static void release_privacy_flock(int lfd) {
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
}

static int run_rollback_step_bounded(const char *const argv[],
                                     uint64_t rb_deadline_ms,
                                     uint32_t per_cmd_cap_ms) {
    uint64_t now = pa_mono_ms_now();
    if (now >= rb_deadline_ms) return -ETIMEDOUT;
    uint64_t rem = rb_deadline_ms - now;
    uint32_t step_tmo = (rem < (uint64_t)per_cmd_cap_ms) ? (uint32_t)rem : per_cmd_cap_ms;
    if (step_tmo < 50U) step_tmo = 50U;
    return run_argv_bounded(argv, step_tmo);
}

/* Roll back partial dual-stack staging/commit back to previous intact DIJUN_PRIVACY_GUARD chains.
 * Strictly tracks per-stack return codes and NEVER claims full rollback when any required
 * restore or unhook/cleanup step fails or exceeds the reserved rollback time budget. */
static int rollback_dualstack_tx(pa_context_t *ctx,
                                 int v4_stage_created, int v6_stage_created,
                                 int v4_hooked, int v6_hooked,
                                 int v4_promoted, int v6_promoted,
                                 int v4_had_bak, int v6_had_bak) {
    const char *b4 = ctx->cfg.iptables_bin;
    const char *b6 = ctx->cfg.ip6tables_bin;
    uint32_t cmd_cap = ctx->cfg.cmd_timeout_ms ? ctx->cfg.cmd_timeout_ms : 5000U;
    uint32_t rb_budget = ctx->cfg.rollback_budget_ms ? ctx->cfg.rollback_budget_ms : 5000U;
    if (rb_budget < cmd_cap) rb_budget = cmd_cap;
    uint64_t rb_deadline = pa_mono_ms_now() + (uint64_t)rb_budget;

    int v4_err = 0;
    int v6_err = 0;
    int req_ok = 0;
    int req_fail = 0;

    if (v4_promoted) {
        const char *rev4[] = { b4, "-E", PA_CHAIN_NAME, PA_STAGE_CHAIN_NAME, NULL };
        int rc = run_rollback_step_bounded(rev4, rb_deadline, cmd_cap);
        if (rc != 0) { if (v4_err == 0) v4_err = rc; req_fail++; }
        else { req_ok++; }
    }
    if (v6_promoted) {
        const char *rev6[] = { b6, "-E", PA_CHAIN_NAME, PA_STAGE_CHAIN_NAME, NULL };
        int rc = run_rollback_step_bounded(rev6, rb_deadline, cmd_cap);
        if (rc != 0) { if (v6_err == 0) v6_err = rc; req_fail++; }
        else { req_ok++; }
    }
    if (v4_had_bak) {
        const char *rest4[] = { b4, "-E", PA_BACKUP_CHAIN_NAME, PA_CHAIN_NAME, NULL };
        int rc = run_rollback_step_bounded(rest4, rb_deadline, cmd_cap);
        if (rc != 0) { if (v4_err == 0) v4_err = rc; req_fail++; }
        else { req_ok++; }
    }
    if (v6_had_bak) {
        const char *rest6[] = { b6, "-E", PA_BACKUP_CHAIN_NAME, PA_CHAIN_NAME, NULL };
        int rc = run_rollback_step_bounded(rest6, rb_deadline, cmd_cap);
        if (rc != 0) { if (v6_err == 0) v6_err = rc; req_fail++; }
        else { req_ok++; }
    }

    const char *del4[] = { b4, "-D", "OUTPUT", "-j", PA_STAGE_CHAIN_NAME, NULL };
    const char *fl4[]  = { b4, "-F", PA_STAGE_CHAIN_NAME, NULL };
    const char *x4[]   = { b4, "-X", PA_STAGE_CHAIN_NAME, NULL };
    const char *del6[] = { b6, "-D", "OUTPUT", "-j", PA_STAGE_CHAIN_NAME, NULL };
    const char *fl6[]  = { b6, "-F", PA_STAGE_CHAIN_NAME, NULL };
    const char *x6[]   = { b6, "-X", PA_STAGE_CHAIN_NAME, NULL };

    {
        int rc = run_rollback_step_bounded(del4, rb_deadline, cmd_cap);
        if (v4_hooked) {
            if (rc != 0) { if (v4_err == 0) v4_err = rc; req_fail++; }
            else { req_ok++; }
        }
    }
    {
        int rc1 = run_rollback_step_bounded(fl4, rb_deadline, cmd_cap);
        int rc2 = run_rollback_step_bounded(x4, rb_deadline, cmd_cap);
        if (v4_stage_created || v4_promoted) {
            if (rc1 != 0) { if (v4_err == 0) v4_err = rc1; req_fail++; } else { req_ok++; }
            if (rc2 != 0) { if (v4_err == 0) v4_err = rc2; req_fail++; } else { req_ok++; }
        }
    }
    {
        int rc = run_rollback_step_bounded(del6, rb_deadline, cmd_cap);
        if (v6_hooked) {
            if (rc != 0) { if (v6_err == 0) v6_err = rc; req_fail++; }
            else { req_ok++; }
        }
    }
    {
        int rc1 = run_rollback_step_bounded(fl6, rb_deadline, cmd_cap);
        int rc2 = run_rollback_step_bounded(x6, rb_deadline, cmd_cap);
        if (v6_stage_created || v6_promoted) {
            if (rc1 != 0) { if (v6_err == 0) v6_err = rc1; req_fail++; } else { req_ok++; }
            if (rc2 != 0) { if (v6_err == 0) v6_err = rc2; req_fail++; } else { req_ok++; }
        }
    }

    ctx->last_v4_rollback_rc = v4_err;
    ctx->last_v6_rollback_rc = v6_err;
    if (req_fail == 0 && v4_err == 0 && v6_err == 0) {
        ctx->last_rolled_back = 1;
        ctx->last_rollback_failed = 0;
        ctx->last_rollback_status = PA_ROLLBACK_FULL_OK;
        return 0;
    }
    ctx->last_rolled_back = 0;
    ctx->last_rollback_failed = 1;
    ctx->last_rollback_status = (req_ok > 0) ? PA_ROLLBACK_PARTIAL_FAILED : PA_ROLLBACK_FAILED;
    return (v4_err != 0) ? v4_err : v6_err;
}

int pa_lock_acquire(const pa_config_t *cfg, int *out_fd) {
    return acquire_privacy_flock_bounded(cfg, out_fd);
}

void pa_lock_release(int lfd) {
    release_privacy_flock(lfd);
}

int pa_execute_plan_locked(pa_context_t *ctx, const pa_plan_t *plan) {
    if (!ctx || !plan) return -EINVAL;
    ctx->last_rolled_back = 0;
    ctx->last_rollback_failed = 0;
    ctx->last_rollback_status = PA_ROLLBACK_NONE;
    ctx->last_v4_rollback_rc = 0;
    ctx->last_v6_rollback_rc = 0;
    int arc = pa_audit_plan(plan, ctx->last_error, sizeof(ctx->last_error));
    if (arc != 0) return arc;
    if (ctx->cfg.dry_run) return 0;

    uint32_t tmo = ctx->cfg.cmd_timeout_ms ? ctx->cfg.cmd_timeout_ms : 5000U;
    int first_err = 0;
    int v4_stage_created = 0, v6_stage_created = 0;
    int v4_hooked = 0, v6_hooked = 0;
    int v4_had_bak = 0, v6_had_bak = 0;
    int v4_promoted = 0, v6_promoted = 0;
    int need_rollback = 0;

    for (size_t i = 0U; i < plan->count; ++i) {
        const pa_cmd_t *c = &plan->cmds[i];
        int rc = run_cmd_execv_bounded(c, tmo);

        /* Track staging, hook, backup & promotion state for exact transactional rollback */
        if (rc == 0) {
            int is_v6 = (strstr(c->argv_storage[0], "ip6tables") != NULL);
            if (c->argc == 3 && strcmp(c->argv_storage[1], "-N") == 0 &&
                strcmp(c->argv_storage[2], PA_STAGE_CHAIN_NAME) == 0) {
                if (is_v6) v6_stage_created = 1;
                else v4_stage_created = 1;
            } else if (c->argc == 6 && strcmp(c->argv_storage[1], "-I") == 0 &&
                       strcmp(c->argv_storage[2], "OUTPUT") == 0 &&
                       strcmp(c->argv_storage[5], PA_STAGE_CHAIN_NAME) == 0) {
                if (is_v6) v6_hooked = 1;
                else v4_hooked = 1;
            } else if (c->argc == 4 && strcmp(c->argv_storage[1], "-E") == 0) {
                if (strcmp(c->argv_storage[2], PA_CHAIN_NAME) == 0 &&
                    strcmp(c->argv_storage[3], PA_BACKUP_CHAIN_NAME) == 0) {
                    if (is_v6) v6_had_bak = 1;
                    else v4_had_bak = 1;
                } else if (strcmp(c->argv_storage[2], PA_STAGE_CHAIN_NAME) == 0 &&
                           strcmp(c->argv_storage[3], PA_CHAIN_NAME) == 0) {
                    if (is_v6) v6_promoted = 1;
                    else v4_promoted = 1;
                }
            }
        }

        /* b000029 T5 P0-1: NEVER swallow EPERM/EACCES/ETIMEDOUT/ENOENT even when ignore_rc=1
         * (e.g. 6-module all-OFF reset without CAP_NET_ADMIN MUST fail loudly instead of fake OK). */
        int fatal_even_if_ignored = (rc == -EPERM || rc == -EACCES || rc == -ETIMEDOUT || rc == -ENOENT);
        if (rc != 0 && (!c->ignore_rc || fatal_even_if_ignored)) {
            if (first_err == 0) first_err = rc;
            if (plan->any_enabled &&
                (c->stage == PA_STAGE_PREP_V4 || c->stage == PA_STAGE_PREP_V6 ||
                 c->stage == PA_STAGE_COMMIT_V4 || c->stage == PA_STAGE_COMMIT_V6)) {
                need_rollback = 1;
                break;
            }
            if (fatal_even_if_ignored && c->stage == PA_STAGE_RESET) {
                break;
            }
        }
    }

    if (need_rollback) {
        int rb_rc = rollback_dualstack_tx(ctx,
                                          v4_stage_created, v6_stage_created,
                                          v4_hooked, v6_hooked,
                                          v4_promoted, v6_promoted,
                                          v4_had_bak, v6_had_bak);
        if (rb_rc == 0) {
            pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                       (first_err == -ETIMEDOUT)
                           ? "双栈规则提交超时，已完整回滚至原有规则链"
                           : "双栈规则提交中途失败，已完整回滚至原有规则链");
        } else {
            snprintf(ctx->last_error, sizeof(ctx->last_error),
                     "双栈规则提交失败且回滚未完全恢复 (v4_rb=%d, v6_rb=%d)，需重试清理修复",
                     ctx->last_v4_rollback_rc, ctx->last_v6_rollback_rc);
        }
    } else if (first_err == -EPERM || first_err == -EACCES) {
        pa_set_err(ctx->last_error, sizeof(ctx->last_error),
                   "缺少 CAP_NET_ADMIN 权限，拒绝吞错假成功");
    } else if (first_err != 0) {
        pa_set_err(ctx->last_error, sizeof(ctx->last_error), "部分双栈规则或参数下发失败");
    }

    return first_err;
}

int pa_execute_plan(pa_context_t *ctx, const pa_plan_t *plan) {
    if (!ctx || !plan) return -EINVAL;
    if (ctx->cfg.dry_run) {
        return pa_execute_plan_locked(ctx, plan);
    }
    int lfd = -1;
    int lrc = pa_lock_acquire(&ctx->cfg, &lfd);
    if (lrc != 0) {
        pa_set_err(ctx->last_error, sizeof(ctx->last_error), "获取隐私执行器串行锁失败");
        return lrc;
    }
    int rc = pa_execute_plan_locked(ctx, plan);
    pa_lock_release(lfd);
    return rc;
}

int pa_run_oneshot(pa_context_t *ctx, int reset_all, pa_plan_t *plan_out) {
    if (!ctx) return -EINVAL;
    if (ctx->cfg.rules_path[0]) {
        int rrc = pa_load_rules_file(ctx, ctx->cfg.rules_path);
        if (rrc != 0 && rrc != -ENOENT) return rrc;
    }
    int lfd = -1;
    int lock_held = 0;
    if (!ctx->cfg.dry_run) {
        int lrc = pa_lock_acquire(&ctx->cfg, &lfd);
        if (lrc != 0) {
            pa_set_err(ctx->last_error, sizeof(ctx->last_error), "获取隐私执行器串行锁失败");
            return lrc;
        }
        lock_held = 1;
    }
    int rc = 0;
    if (reset_all) {
        pa_set_module_mask(ctx, 0U);
    } else if (ctx->cfg.state_path[0]) {
        int src = pa_load_state_file(ctx, ctx->cfg.state_path);
        if (src != 0) {
            rc = src;
            goto out_unlock;
        }
        if (!ctx->cfg.dry_run && ctx->legacy_state_detected) {
            char bak_path[320];
            int migrated = 0;
            int bn = snprintf(bak_path, sizeof(bak_path), "%s.pre_mig.bak", ctx->cfg.state_path);
            if (bn <= 0 || (size_t)bn >= sizeof(bak_path)) {
                rc = -ENAMETOOLONG;
                goto out_unlock;
            }
            int mrc = pa_migrate_legacy_state_file_locked(ctx, ctx->cfg.state_path, bak_path, &migrated);
            if (mrc != 0) {
                rc = mrc;
                goto out_unlock;
            }
        }
    }
    rc = pa_resolve_dynamic_uids_authoritative(ctx);
    if (rc != 0) goto out_unlock;

    {
        pa_plan_t *heap_plan = NULL;
        pa_plan_t *plan = plan_out;
        if (!plan) {
            heap_plan = (pa_plan_t *)calloc(1U, sizeof(*heap_plan));
            if (!heap_plan) {
                rc = -ENOMEM;
                goto out_unlock;
            }
            plan = heap_plan;
        }
        rc = pa_build_and_audit_plan(ctx, plan);
        if (rc == 0) {
            rc = pa_execute_plan_locked(ctx, plan);
        }
        free(heap_plan);
    }
out_unlock:
    if (lock_held) pa_lock_release(lfd);
    return rc;
}

int pa_run_builtin_selftest(void) {
    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    pa_plan_t *plan = (pa_plan_t *)calloc(1U, sizeof(*plan));
    if (!ctx || !plan) {
        free(ctx);
        free(plan);
        return -ENOMEM;
    }
    int rc = 0;
    pa_config_t cfg;
    pa_config_defaults(&cfg);
    cfg.dry_run = 1;
    if (pa_init(ctx, &cfg) != 0) { rc = -1; goto done; }
    /* Safe default baseline 0x07: 16 v4 + 16 v6 rules, 12 params, degraded=0 with 0 dynamic maps */
    if (pa_get_module_mask(ctx) != PA_DEFAULT_SAFE_MASK) { rc = -12; goto done; }
    if (pa_build_and_audit_plan(ctx, plan) != 0) { rc = -3; goto done; }
    if (plan->v4_exempt_rules != 5U || plan->v6_exempt_rules != 3U) { rc = -4; goto done; }
    if (plan->v4_reject_rules != 16U || plan->v6_reject_rules != 16U) { rc = -5; goto done; }
    if (plan->param_cmds != 12U) { rc = -13; goto done; }
    if (plan->degraded != 0 || plan->dynamic_unresolved != 0U) { rc = -11; goto done; }

    /* Full 0x3F toggle with real dynamic packages resolved: 22 v4 + 22 v6 rules */
    pa_set_module_mask(ctx, PA_ALL_MODULES_MASK);
    if (pa_resolve_dynamic_uids_text(ctx,
            "com.huawei.hms.adsservice 20010123\n"
            "com.huawei.hms.analyticsservice 20010124\n") != 0) {
        rc = -2; goto done;
    }
    if (pa_build_and_audit_plan(ctx, plan) != 0) { rc = -14; goto done; }
    if (plan->v4_reject_rules != 22U || plan->v6_reject_rules != 22U) { rc = -15; goto done; }
    if (plan->degraded != 0 || plan->dynamic_unresolved != 0U) { rc = -16; goto done; }

    /* Negative 1: DROP must be rejected Fail-Closed */
    if (pa_load_rules_text(ctx, "RULE hiview_telemetry tcp 7508 0.0.0.0/0 ::/0 any DROP bad_drop\n") != -EPERM) {
        rc = -6; goto done;
    }
    /* Negative 2: All 7 protected UIDs (0/1202/3060/7788/7995/7996/7997) rejected Fail-Closed */
    {
        static const uint32_t kProt[] = { 0U, 1202U, 3060U, 7788U, 7995U, 7996U, 7997U };
        for (size_t i = 0U; i < sizeof(kProt) / sizeof(kProt[0]); ++i) {
            char rline[128];
            snprintf(rline, sizeof(rline),
                     "RULE hiview_telemetry tcp %u 0.0.0.0/0 ::/0 any tcp-reset bad_prot\n", kProt[i]);
            if (pa_load_rules_text(ctx, rline) != -EACCES) {
                rc = -(20 + (int)i); goto done;
            }
        }
    }
    /* Negative 3: const.* sysparam must be rejected Fail-Closed */
    if (pa_load_rules_text(ctx, "MODULE hiview_telemetry 1 const.product.device_authentication=NONE\n") != -EACCES) {
        rc = -9; goto done;
    }
    /* Negative 4: private/loopback block rule must be rejected Fail-Closed */
    if (pa_load_rules_text(ctx, "RULE hiview_telemetry tcp 7508 127.0.0.0/8 ::/0 any tcp-reset bad_lo\n") != -EACCES) {
        rc = -10; goto done;
    }
    /* Negative 5: Legacy untouched template MUST match; user-saved 0x3F MUST NOT */
    if (!pa_is_legacy_w48_factory_state(kLegacyW48FactoryPrivacyState)) { rc = -17; goto done; }
    if (pa_is_legacy_w48_factory_state(
            "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
            "install_cloud_scan=1\nbrowser_url_check=1\nad_bidding_sink=1\n")) {
        rc = -18; goto done;
    }
done:
    free(plan);
    free(ctx);
    return rc;
}
