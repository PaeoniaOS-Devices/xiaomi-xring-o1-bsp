/* SPDX-License-Identifier: Apache-2.0
 * dp_ws_v2_core.c - Wave L1 Plan 1A (R3 hardened) Type-C DP-1 hardware companion core:
 *   1. ZERO open/close on /dev/dri/card0 (read-only /sys/class/drm/card0-DP-1/{status,edid,modes}).
 *   2. EDID 1.3/1.4 + CTA-861 (VIC 97/107/118 4K60 + HDR10 ST2084) parser with strict
 *      5-bit PNP 1..26 check + bounded 11-column TSV monitor DB persisting last_seen_ms.
 *   3. Real runtime consumer of all 4 keys in /data/vendor/dijun/dp_pc_mode.conf
 *      (fallback /vendor/etc/dijun/dp_pc_mode.conf.default), invoking SetParameter via
 *      real dlopen("libbegetutil.z.so") multi-path fallback with honest rc==0 / fail counts
 *      (zero dead dp_pc_effective.para, zero boot-only const.* pseudo-switches).
 *   4. 80% bypass charging linkage via /data/vendor/dijun_smart_chg.mode ("dp\n" <-> saved).
 *   5. Single Type-C wireless escape hatch alert-only (zero backlight/BRI=0, zero sovereign.sock).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dp_ws_v2.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef int (*dp2_ohos_set_param_fn)(const char *key, const char *val);

static pthread_mutex_t g_rtld_param_mtx = PTHREAD_MUTEX_INITIALIZER;
static void *g_rtld_beget_dl = NULL;
static dp2_ohos_set_param_fn g_rtld_set_param = NULL;
static int g_rtld_probed = 0;

#ifndef __OHOS__
void dp2_reset_rtld_param_cache_for_test(void) {
    pthread_mutex_lock(&g_rtld_param_mtx);
    if (g_rtld_beget_dl != NULL) {
        dlclose(g_rtld_beget_dl);
        g_rtld_beget_dl = NULL;
    }
    g_rtld_set_param = NULL;
    g_rtld_probed = 0;
    pthread_mutex_unlock(&g_rtld_param_mtx);
}
#endif

static int default_set_param_rtld(const char *key, const char *val, void *ctx) {
    (void)ctx;
    dp2_ohos_set_param_fn fn = NULL;
    pthread_mutex_lock(&g_rtld_param_mtx);
    if (!g_rtld_probed) {
        static const char *const k_beget_paths[] = {
            "libbegetutil.z.so",
            "/system/lib64/chipset-pub-sdk/libbegetutil.z.so",
            "/system/lib64/chipset-sdk-sp/libbegetutil.z.so",
            "/system/lib64/platformsdk/libbegetutil.z.so",
        };
        void *sym = NULL;
#ifndef __OHOS__
        const char *env_so = getenv("DIJUN_DP_WS_BEGETUTIL_SO");
        if (env_so && env_so[0] != '\0') {
            void *h = dlopen(env_so, RTLD_LAZY | RTLD_LOCAL);
            if (h != NULL) {
                void *s = dlsym(h, "SetParameter");
                if (s != NULL) {
                    g_rtld_beget_dl = h;
                    sym = s;
                } else {
                    dlclose(h);
                }
            }
        } else
#endif
        {
            for (size_t i = 0U; i < sizeof(k_beget_paths) / sizeof(k_beget_paths[0]); ++i) {
                void *h = dlopen(k_beget_paths[i], RTLD_LAZY | RTLD_LOCAL);
                if (h != NULL) {
                    void *s = dlsym(h, "SetParameter");
                    if (s != NULL) {
                        g_rtld_beget_dl = h;
                        sym = s;
                        break;
                    }
                    dlclose(h);
                }
            }
            if (sym == NULL) {
                sym = dlsym(RTLD_DEFAULT, "SetParameter");
            }
        }
        if (sym != NULL) {
            memcpy(&g_rtld_set_param, &sym, sizeof(sym));
        }
        g_rtld_probed = 1;
    }
    fn = g_rtld_set_param;
    pthread_mutex_unlock(&g_rtld_param_mtx);
    if (!fn) return -ENOSYS;
    return fn(key, val);
}

const char *dp2_monitor_mode_name(dp2_monitor_mode_t mode) {
    switch (mode) {
        case DP2_MON_MODE_MIRROR: return "mirror";
        case DP2_MON_MODE_EXTEND: return "extend";
        case DP2_MON_MODE_PC:     return "pc";
    }
    return "extend";
}

static bool parse_monitor_mode_str(const char *s, dp2_monitor_mode_t *out) {
    if (!s || !out) return false;
    if (strcmp(s, "mirror") == 0) { *out = DP2_MON_MODE_MIRROR; return true; }
    if (strcmp(s, "extend") == 0) { *out = DP2_MON_MODE_EXTEND; return true; }
    if (strcmp(s, "pc") == 0)     { *out = DP2_MON_MODE_PC;     return true; }
    return false;
}

static void sanitize_token(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0U) return;
    size_t di = 0U;
    if (src) {
        for (size_t i = 0U; src[i] != '\0' && di + 1U < cap; ++i) {
            unsigned char c = (unsigned char)src[i];
            if (c >= 0x20U && c < 0x7FU && c != '\t') {
                dst[di++] = (char)c;
            }
        }
    }
    while (di > 0U && dst[di - 1U] == ' ') --di;
    dst[di] = '\0';
}

static bool is_valid_pnp_str(const char *s) {
    return (s && s[0] >= 'A' && s[0] <= 'Z' &&
            s[1] >= 'A' && s[1] <= 'Z' &&
            s[2] >= 'A' && s[2] <= 'Z' &&
            s[3] == '\0');
}

static bool is_valid_smart_chg_mode(const char *s) {
    if (!s || s[0] == '\0') return false;
    size_t len = strlen(s);
    if (len >= 32U) return false;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return false;
    }
    return true;
}

static bool parse_strict_bit(const char *val, bool *out) {
    if (!val || !out || val[0] == '\0' || val[1] != '\0') return false;
    if (val[0] == '0') { *out = false; return true; }
    if (val[0] == '1') { *out = true;  return true; }
    return false;
}

static bool parse_strict_uint_range(const char *val, uint32_t max_v, uint32_t *out) {
    if (!val || !out || val[0] == '\0') return false;
    size_t len = strlen(val);
    if (len > 1U && val[0] == '0') return false;
    uint64_t acc = 0ULL;
    for (size_t i = 0U; i < len; ++i) {
        if (val[i] < '0' || val[i] > '9') return false;
        acc = acc * 10ULL + (uint64_t)(val[i] - '0');
        if (acc > max_v) return false;
    }
    *out = (uint32_t)acc;
    return true;
}

static void pc_mode_policy_defaults(dp2_pc_mode_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->loaded = false;
    p->enabled = false;
    p->expand_enabled = true;
    p->auto_pc_mode = false;
    p->external_default_mode = DP2_MON_MODE_EXTEND;
}

static bool load_pc_mode_conf_from_file(const char *path, dp2_pc_mode_policy_t *out) {
    char buf[4096];
    if (w41r5_read_text(path, buf, sizeof(buf), NULL) != W41R5_OK) {
        return false;
    }
    dp2_pc_mode_policy_t next;
    pc_mode_policy_defaults(&next);
    size_t applied = 0U;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U && llen < 256U && p[0] != '#') {
            char line[256];
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *eq = strchr(line, '=');
            if (!eq || eq == line) {
                if (!nl) break;
                p = nl + 1;
                continue;
            }
            *eq = '\0';
            const char *k = line;
            const char *v = eq + 1;
            bool bv = false;
            uint32_t uv = 0U;
            if (strcmp(k, "enabled") == 0 && parse_strict_bit(v, &bv)) {
                next.enabled = bv; applied++;
            } else if (strcmp(k, "expand_enabled") == 0 && parse_strict_bit(v, &bv)) {
                next.expand_enabled = bv; applied++;
            } else if (strcmp(k, "auto_pc_mode") == 0 && parse_strict_bit(v, &bv)) {
                next.auto_pc_mode = bv; applied++;
            } else if (strcmp(k, "external_default_mode") == 0 && parse_strict_uint_range(v, 2U, &uv)) {
                next.external_default_mode = (dp2_monitor_mode_t)uv; applied++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (applied == 0U) {
        return false;
    }
    next.loaded = true;
    w41r5_str_copy(next.source_path, sizeof(next.source_path), path);
    *out = next;
    return true;
}

static void load_pc_mode_conf_locked(dp2_workstation_t *ws) {
    dp2_pc_mode_policy_t pol;
    pc_mode_policy_defaults(&pol);
    if (load_pc_mode_conf_from_file(ws->pc_mode_conf_path, &pol) ||
        load_pc_mode_conf_from_file(ws->pc_mode_default_path, &pol)) {
        ws->pc_policy = pol;
    } else {
        ws->pc_policy = pol;
    }
}

static void apply_one_param_locked(dp2_workstation_t *ws, dp2_param_apply_fn hook,
                                   const char *key, const char *val) {
    int rc = hook(key, val, ws->param_apply_ctx);
    if (rc == 0) {
        ws->pc_param_sync_count++;
    } else {
        ws->pc_param_sync_fail_count++;
        fprintf(stderr, "[DP_WS][ERR] SetParameter(%s=%s) failed rc=%d\n", key, val, rc);
    }
}

static void sync_pc_mode_params_locked(dp2_workstation_t *ws, bool dp_active) {
    const dp2_pc_mode_policy_t *p = &ws->pc_policy;
    bool pc_active = (dp_active && p->enabled &&
                      (p->auto_pc_mode || ws->active_monitor_mode == DP2_MON_MODE_PC));

    dp2_param_apply_fn hook = ws->param_apply_fn ? ws->param_apply_fn : default_set_param_rtld;
    apply_one_param_locked(ws, hook, "persist.dijun.pc_desktop.active",
                           (dp_active && p->enabled) ? "1" : "0");
    apply_one_param_locked(ws, hook, "persist.sceneboard.ispcmode",
                           pc_active ? "true" : "false");
    apply_one_param_locked(ws, hook, "persist.dijun.dp_external_mode",
                           dp2_monitor_mode_name(ws->active_monitor_mode));
    if (p->enabled) {
        apply_one_param_locked(ws, hook, "persist.display.expand.enabled",
                               p->expand_enabled ? "1" : "0");
    }
}

uint32_t dp2_audit_self_card0_fds(void) {
    uint32_t hits = 0U;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char p[300], tgt[W41R5_PATH_MAX];
        snprintf(p, sizeof(p), "/proc/self/fd/%s", de->d_name);
        ssize_t n = readlink(p, tgt, sizeof(tgt) - 1U);
        if (n > 0) {
            tgt[n] = '\0';
            if (strstr(tgt, "card0") != NULL) {
                hits++;
            }
        }
    }
    closedir(d);
    return hits;
}

int dp2_parse_edid_bytes(const uint8_t *raw, size_t len, dp2_edid_info_t *out_info) {
    if (!out_info) return W41R5_ERR_ARG;
    memset(out_info, 0, sizeof(*out_info));
    if (!raw || len < 128U) return W41R5_ERR_IO;

    out_info->raw_bytes = (uint32_t)((len > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : len);
    static const uint8_t kEdidMagic[8] = { 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00 };
    if (memcmp(raw, kEdidMagic, 8U) != 0) {
        return W41R5_ERR_IO;
    }
    out_info->valid_header = true;

    uint8_t sum = 0U;
    for (size_t i = 0U; i < 128U; ++i) sum = (uint8_t)(sum + raw[i]);
    out_info->checksum_ok = (sum == 0U);
    out_info->ext_checksum_ok = true;

    /* P2-2: Strict 5-bit PNP code range validation (1..26 -> 'A'..'Z') */
    uint16_t mfg = (uint16_t)(((uint16_t)raw[8] << 8) | raw[9]);
    uint8_t c0 = (uint8_t)((mfg >> 10) & 0x1FU);
    uint8_t c1 = (uint8_t)((mfg >> 5) & 0x1FU);
    uint8_t c2 = (uint8_t)(mfg & 0x1FU);
    if (c0 >= 1U && c0 <= 26U && c1 >= 1U && c1 <= 26U && c2 >= 1U && c2 <= 26U) {
        out_info->vendor_pnp[0] = (char)('@' + c0);
        out_info->vendor_pnp[1] = (char)('@' + c1);
        out_info->vendor_pnp[2] = (char)('@' + c2);
        out_info->vendor_pnp[3] = '\0';
    } else {
        w41r5_str_copy(out_info->vendor_pnp, sizeof(out_info->vendor_pnp), "UNK");
    }

    out_info->product_code = (uint16_t)((uint16_t)raw[10] | ((uint16_t)raw[11] << 8));
    out_info->serial_num =
        ((uint32_t)raw[12]) |
        ((uint32_t)raw[13] << 8) |
        ((uint32_t)raw[14] << 16) |
        ((uint32_t)raw[15] << 24);

    for (size_t d = 0U; d < 4U; ++d) {
        const uint8_t *blk = raw + 54U + d * 18U;
        uint16_t pclk_10khz = (uint16_t)(blk[0] | ((uint16_t)blk[1] << 8));
        if (pclk_10khz != 0U) {
            uint32_t hactive = (uint32_t)blk[2] | (((uint32_t)(blk[4] >> 4) & 0xFU) << 8);
            uint32_t hblank  = (uint32_t)blk[3] | (((uint32_t)blk[4] & 0xFU) << 8);
            uint32_t vactive = (uint32_t)blk[5] | (((uint32_t)(blk[7] >> 4) & 0xFU) << 8);
            uint32_t vblank  = (uint32_t)blk[6] | (((uint32_t)blk[7] & 0xFU) << 8);
            uint32_t htotal = hactive + hblank;
            uint32_t vtotal = vactive + vblank;
            uint32_t vhz = 60U;
            if (htotal > 0U && vtotal > 0U) {
                uint64_t denom = (uint64_t)htotal * (uint64_t)vtotal;
                uint64_t hz_num = (uint64_t)pclk_10khz * 10000ULL + (denom / 2ULL);
                vhz = (uint32_t)(hz_num / denom);
            }
            if (out_info->pref_width == 0U && hactive >= 640U && vactive >= 480U) {
                out_info->pref_width = hactive;
                out_info->pref_height = vactive;
                out_info->pref_vrefresh_hz = vhz;
            }
            if (hactive >= 3840U && vactive >= 2160U && vhz >= 59U) {
                out_info->supports_4k60 = true;
            }
        } else if (blk[2] == 0U && blk[3] == 0xFCU) {
            size_t ni = 0U;
            for (size_t k = 5U; k < 18U && ni + 1U < sizeof(out_info->monitor_name); ++k) {
                uint8_t ch = blk[k];
                if (ch == 0x0AU || ch == 0x00U) break;
                if (ch >= 0x20U && ch < 0x7FU && ch != '\t') {
                    out_info->monitor_name[ni++] = (char)ch;
                }
            }
            while (ni > 0U && out_info->monitor_name[ni - 1U] == ' ') --ni;
            out_info->monitor_name[ni] = '\0';
        }
    }

    uint8_t num_ext = raw[126];
    for (uint8_t e = 0U; e < num_ext && (size_t)(e + 2U) * 128U <= len; ++e) {
        const uint8_t *ext = raw + (size_t)(e + 1U) * 128U;
        if (ext[0] != 0x02U) continue;
        uint8_t esum = 0U;
        for (size_t i = 0U; i < 128U; ++i) esum = (uint8_t)(esum + ext[i]);
        if (esum != 0U) {
            out_info->ext_checksum_ok = false;
            continue;
        }
        uint8_t dtd_off = ext[2];
        if (dtd_off < 4U || dtd_off > 127U) continue;
        size_t pos = 4U;
        while (pos < dtd_off) {
            uint8_t hdr = ext[pos++];
            uint8_t btag = (uint8_t)((hdr >> 5) & 0x7U);
            uint8_t blen = (uint8_t)(hdr & 0x1FU);
            if (blen > (size_t)(dtd_off - pos)) break;
            if (btag == 2U) {
                for (uint8_t k = 0U; k < blen; ++k) {
                    uint8_t vic = (uint8_t)(ext[pos + k] & 0x7FU);
                    if (vic == 97U || vic == 107U || vic == 118U) {
                        out_info->supports_4k60 = true;
                        if (out_info->pref_width < 3840U) {
                            out_info->pref_width = 3840U;
                            out_info->pref_height = 2160U;
                            out_info->pref_vrefresh_hz = 60U;
                        }
                    }
                }
            } else if (btag == 7U && blen >= 3U && ext[pos] == 0x06U) {
                uint8_t eotf = ext[pos + 1U];
                if ((eotf & 0x04U) != 0U) {
                    out_info->supports_hdr10_pq = true;
                }
            }
            pos += blen;
        }
    }

    return out_info->checksum_ok ? W41R5_OK : W41R5_ERR_IO;
}

static void load_monitor_profiles_locked(dp2_workstation_t *ws) {
    ws->profile_count = 0U;
    char buf[4096];
    if (w41r5_read_text(ws->monitor_db_path, buf, sizeof(buf), NULL) != W41R5_OK) {
        return;
    }
    const char *p = buf;
    while (*p && ws->profile_count < DP2_MAX_MONITOR_PROFILES) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U && llen < 260U && p[0] != '#') {
            char line[260];
            memcpy(line, p, llen);
            line[llen] = '\0';

            char *cols[11];
            size_t nc = 0U;
            char *cur = line;
            cols[nc++] = cur;
            while (*cur && nc < 11U) {
                if (*cur == '\t') {
                    *cur = '\0';
                    cols[nc++] = cur + 1;
                }
                ++cur;
            }
            if (nc == 10U || nc == 11U) {
                char pnp_clean[4];
                sanitize_token(cols[0], pnp_clean, sizeof(pnp_clean));
                /* P1-3: sanitize first, then validate exact 3-letter uppercase PNP */
                if (is_valid_pnp_str(pnp_clean)) {
                    dp2_monitor_profile_t *pr = &ws->profiles[ws->profile_count];
                    memset(pr, 0, sizeof(*pr));
                    w41r5_str_copy(pr->vendor_pnp, sizeof(pr->vendor_pnp), pnp_clean);
                    pr->product_code = (uint16_t)strtoul(cols[1], NULL, 16);
                    pr->serial_num = (uint32_t)strtoul(cols[2], NULL, 16);
                    sanitize_token(cols[3], pr->monitor_name, sizeof(pr->monitor_name));
                    pr->pref_width = (uint32_t)strtoul(cols[4], NULL, 10);
                    pr->pref_height = (uint32_t)strtoul(cols[5], NULL, 10);
                    pr->pref_vrefresh_hz = (uint32_t)strtoul(cols[6], NULL, 10);
                    pr->supports_4k60 = (cols[7][0] == '1');
                    pr->supports_hdr10_pq = (cols[8][0] == '1');
                    if (!parse_monitor_mode_str(cols[9], &pr->preferred_mode)) {
                        pr->preferred_mode = DP2_MON_MODE_EXTEND;
                    }
                    pr->last_seen_ms = (nc == 11U) ? strtoull(cols[10], NULL, 10) : 0ULL;
                    if (pr->pref_width >= 640U && pr->pref_width <= 8192U &&
                        pr->pref_height >= 480U && pr->pref_height <= 8192U) {
                        ws->profile_count++;
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static void save_monitor_profiles_locked(const dp2_workstation_t *ws) {
    char buf[4096];
    size_t off = 0U;
    int hdr = snprintf(buf, sizeof(buf),
                       "# vendor\tproduct\tserial\tname\tw\th\thz\t4k60\thdr10\tmode\tlast_seen_ms\n");
    if (hdr <= 0 || (size_t)hdr >= sizeof(buf)) return;
    off = (size_t)hdr;

    for (size_t i = 0U; i < ws->profile_count; ++i) {
        const dp2_monitor_profile_t *pr = &ws->profiles[i];
        char name_clean[32];
        sanitize_token(pr->monitor_name[0] ? pr->monitor_name : "Generic-DP",
                       name_clean, sizeof(name_clean));
        int n = snprintf(buf + off, sizeof(buf) - off,
                         "%s\t%04x\t%08x\t%s\t%u\t%u\t%u\t%u\t%u\t%s\t%llu\n",
                         is_valid_pnp_str(pr->vendor_pnp) ? pr->vendor_pnp : "UNK",
                         (unsigned)pr->product_code,
                         (unsigned)pr->serial_num,
                         name_clean[0] ? name_clean : "Generic-DP",
                         pr->pref_width, pr->pref_height, pr->pref_vrefresh_hz,
                         pr->supports_4k60 ? 1U : 0U,
                         pr->supports_hdr10_pq ? 1U : 0U,
                         dp2_monitor_mode_name(pr->preferred_mode),
                         (unsigned long long)pr->last_seen_ms);
        if (n <= 0 || (size_t)n >= sizeof(buf) - off) break;
        off += (size_t)n;
    }
    (void)w41r5_write_text_atomic(ws->monitor_db_path, buf, off);
}

static int find_monitor_profile_locked(const dp2_workstation_t *ws, const dp2_edid_info_t *edid) {
    const char *pnp = is_valid_pnp_str(edid->vendor_pnp) ? edid->vendor_pnp : "UNK";
    for (size_t i = 0U; i < ws->profile_count; ++i) {
        if (strcmp(ws->profiles[i].vendor_pnp, pnp) == 0 &&
            ws->profiles[i].product_code == edid->product_code &&
            ws->profiles[i].serial_num == edid->serial_num) {
            return (int)i;
        }
    }
    return -1;
}

static dp2_monitor_mode_t upsert_monitor_profile_locked(dp2_workstation_t *ws,
                                                        uint32_t w, uint32_t h, uint32_t hz,
                                                        uint64_t now_ms) {
    int idx = find_monitor_profile_locked(ws, &ws->edid);
    if (idx < 0) {
        if (ws->profile_count < DP2_MAX_MONITOR_PROFILES) {
            idx = (int)ws->profile_count++;
        } else {
            size_t oldest = 0U;
            for (size_t i = 1U; i < ws->profile_count; ++i) {
                if (ws->profiles[i].last_seen_ms < ws->profiles[oldest].last_seen_ms) {
                    oldest = i;
                }
            }
            idx = (int)oldest;
        }
        memset(&ws->profiles[idx], 0, sizeof(ws->profiles[idx]));
        ws->profiles[idx].preferred_mode = ws->pc_policy.external_default_mode;
    }
    dp2_monitor_profile_t *pr = &ws->profiles[idx];
    w41r5_str_copy(pr->vendor_pnp, sizeof(pr->vendor_pnp),
                   is_valid_pnp_str(ws->edid.vendor_pnp) ? ws->edid.vendor_pnp : "UNK");
    pr->product_code = ws->edid.product_code;
    pr->serial_num = ws->edid.serial_num;
    sanitize_token(ws->edid.monitor_name[0] ? ws->edid.monitor_name : "Generic-DP-4K",
                   pr->monitor_name, sizeof(pr->monitor_name));
    pr->pref_width = w;
    pr->pref_height = h;
    pr->pref_vrefresh_hz = hz;
    pr->supports_4k60 = ws->edid.supports_4k60;
    pr->supports_hdr10_pq = ws->edid.supports_hdr10_pq;
    pr->last_seen_ms = now_ms;
    save_monitor_profiles_locked(ws);
    return pr->preferred_mode;
}

static void parse_dp_modes_and_edid_locked(dp2_workstation_t *ws,
                                           uint32_t *out_w, uint32_t *out_h, uint32_t *out_hz) {
    *out_w = DP2_DEFAULT_EXT_WIDTH;
    *out_h = DP2_DEFAULT_EXT_HEIGHT;
    *out_hz = 60U;
    memset(&ws->edid, 0, sizeof(ws->edid));

    uint8_t edid_raw[512];
    size_t edid_len = 0U;
    if (w41r5_read_file(ws->dp_edid_path, edid_raw, sizeof(edid_raw), &edid_len) == W41R5_OK &&
        edid_len >= 128U) {
        if (dp2_parse_edid_bytes(edid_raw, edid_len, &ws->edid) == W41R5_OK) {
            if (ws->edid.supports_4k60) {
                *out_w = 3840U;
                *out_h = 2160U;
                *out_hz = 60U;
                return;
            }
            if (ws->edid.pref_width >= 640U && ws->edid.pref_height >= 480U) {
                *out_w = ws->edid.pref_width;
                *out_h = ws->edid.pref_height;
                *out_hz = ws->edid.pref_vrefresh_hz ? ws->edid.pref_vrefresh_hz : 60U;
            }
        }
    }

    char modes_buf[1024];
    if (w41r5_read_text(ws->dp_modes_path, modes_buf, sizeof(modes_buf), NULL) == W41R5_OK) {
        if (strstr(modes_buf, "3840x2160") != NULL) {
            *out_w = 3840U; *out_h = 2160U; *out_hz = 60U;
        } else if (strstr(modes_buf, "2560x1440") != NULL) {
            *out_w = 2560U; *out_h = 1440U; *out_hz = 60U;
        } else {
            unsigned int mw = 0U, mh = 0U;
            if (sscanf(modes_buf, "%ux%u", &mw, &mh) == 2 &&
                mw >= 640U && mh >= 480U && mw <= 8192U && mh <= 8192U) {
                *out_w = mw;
                *out_h = mh;
            }
        }
    }
}

static bool has_debug_tcp_listener(const char *proc_tcp_txt) {
    if (!proc_tcp_txt || !proc_tcp_txt[0]) return false;
    static const char *const kDebugPorts[] = { ":15B3 ", ":2206 ", ":0016 ", ":1F56 ", ":46A8 " };
    const char *p = proc_tcp_txt;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0U && llen < 512U) {
            char line[512];
            memcpy(line, p, llen);
            line[llen] = '\0';
            if (strstr(line, " 0A ") != NULL) {
                for (size_t i = 0U; i < sizeof(kDebugPorts) / sizeof(kDebugPorts[0]); ++i) {
                    if (strstr(line, kDebugPorts[i]) != NULL) return true;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static bool check_escape_hatch_unlocked(const dp2_workstation_t *ws) {
    struct stat st;
    if (stat(ws->escape_override_path, &st) == 0 && S_ISREG(st.st_mode)) {
        return true;
    }
    char oper[32] = {0};
    if (w41r5_read_text(ws->wlan_oper_path, oper, sizeof(oper), NULL) != W41R5_OK) {
        return false;
    }
    if (strstr(oper, "up") == NULL) {
        return false;
    }
    char tcp_buf[16384];
    if (w41r5_read_text(ws->proc_tcp_path, tcp_buf, sizeof(tcp_buf), NULL) == W41R5_OK &&
        has_debug_tcp_listener(tcp_buf)) {
        return true;
    }
    if (w41r5_read_text(ws->proc_tcp6_path, tcp_buf, sizeof(tcp_buf), NULL) == W41R5_OK &&
        has_debug_tcp_listener(tcp_buf)) {
        return true;
    }
    return false;
}

bool dp2_check_wireless_escape_hatch(dp2_workstation_t *ws) {
    if (!ws) return false;
    bool ok = check_escape_hatch_unlocked(ws);
    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = ok;
    if (ws->dp_connected) {
        ws->wireless_escape_alert = !ok;
    }
    pthread_mutex_unlock(&ws->lock);
    return ok;
}

static const char *escape_state_name(dp2_escape_state_t s) {
    switch (s) {
        case DP2_ESC_STANDBY:           return "STANDBY";
        case DP2_ESC_WIRELESS_ALIVE:    return "WIRELESS_ALIVE";
        case DP2_ESC_ALERT_NO_WIRELESS: return "ALERT_NO_WIRELESS_ESCAPE";
        case DP2_ESC_ALERT_TIMEOUT:     return "ALERT_WIRELESS_ESCAPE_TIMEOUT";
    }
    return "UNKNOWN";
}

static void emit_escape_alert_locked(dp2_workstation_t *ws, const char *reason) {
    ws->wireless_escape_alert = true;
    if (!ws->last_alert_logged) {
        ws->last_alert_logged = true;
        ws->escape_alert_count++;
        fprintf(stderr,
                "[DP_WS][WARN] %s: single Type-C port occupied by DP-1 without active "
                "wlan0+5555/8710/22 listener (alert-only; internal backlight untouched)\n",
                reason);
    }
}

static int format_status_locked(dp2_workstation_t *ws, char *out_json, size_t cap, bool trailing_nl) {
    ws->card0_fd_violations = dp2_audit_self_card0_fds();
    char esc_sc[64], esc_mon[64], esc_pnp[16];
    w41r5_json_escape(ws->saved_smart_chg_mode, esc_sc, sizeof(esc_sc));
    w41r5_json_escape(ws->edid.monitor_name[0] ? ws->edid.monitor_name : "Generic-DP-4K", esc_mon, sizeof(esc_mon));
    w41r5_json_escape(is_valid_pnp_str(ws->edid.vendor_pnp) ? ws->edid.vendor_pnp : "UNK", esc_pnp, sizeof(esc_pnp));

    int n = snprintf(
        out_json, cap,
        "{\"ok\":true,\"version\":\"2.3-wave-l1-r3\",\"dp_connected\":%s,"
        "\"bypass80_active\":%s,\"idle_resident\":%d,"
        "\"bri_zero_write_disabled\":true,\"sovereign_sock_removed\":true,"
        "\"touch_240hz_removed\":true,\"ext_width\":%u,\"ext_height\":%u,"
        "\"ext_refresh_hz\":%u,\"edid_4k60\":%s,\"edid_hdr10\":%s,"
        "\"edid_vendor\":\"%s\",\"edid_product\":\"%04x\",\"edid_name\":\"%s\","
        "\"preferred_mode\":\"%s\",\"monitor_profiles_count\":%zu,"
        "\"pc_policy_loaded\":%s,\"pc_enabled\":%s,\"pc_expand_enabled\":%s,"
        "\"pc_auto_pc_mode\":%s,\"pc_ext_default_mode\":\"%s\","
        "\"pc_param_sync_cnt\":%llu,\"pc_param_sync_fail_cnt\":%llu,"
        "\"wireless_escape_alive\":%s,\"wireless_escape_alert\":%s,"
        "\"escape_state\":\"%s\",\"escape_alert_cnt\":%llu,"
        "\"card0_fd_violations\":%u,\"saved_smart_chg\":\"%s\","
        "\"connect_cnt\":%llu,\"disconnect_cnt\":%llu}%s",
        ws->dp_connected ? "true" : "false",
        ws->bypass80_active ? "true" : "false",
        ws->idle_resident ? 1 : 0,
        ws->ext_width, ws->ext_height, ws->ext_refresh_hz,
        ws->edid.supports_4k60 ? "true" : "false",
        ws->edid.supports_hdr10_pq ? "true" : "false",
        esc_pnp, (unsigned)ws->edid.product_code, esc_mon,
        dp2_monitor_mode_name(ws->active_monitor_mode),
        ws->profile_count,
        ws->pc_policy.loaded ? "true" : "false",
        ws->pc_policy.enabled ? "true" : "false",
        ws->pc_policy.expand_enabled ? "true" : "false",
        ws->pc_policy.auto_pc_mode ? "true" : "false",
        dp2_monitor_mode_name(ws->pc_policy.external_default_mode),
        (unsigned long long)ws->pc_param_sync_count,
        (unsigned long long)ws->pc_param_sync_fail_count,
        ws->wireless_escape_alive ? "true" : "false",
        ws->wireless_escape_alert ? "true" : "false",
        escape_state_name(ws->escape_state),
        (unsigned long long)ws->escape_alert_count,
        ws->card0_fd_violations, esc_sc,
        (unsigned long long)ws->hotplug_connect_count,
        (unsigned long long)ws->hotplug_disconnect_count,
        trailing_nl ? "\n" : "");
    return (n > 0 && (size_t)n < cap) ? W41R5_OK : W41R5_ERR_NAMETOOLONG;
}

static void persist_state_locked(dp2_workstation_t *ws) {
    char json[2048];
    if (format_status_locked(ws, json, sizeof(json), true) != W41R5_OK) {
        return;
    }
    if (strcmp(ws->last_persisted_json, json) == 0) {
        return;
    }
    if (w41r5_write_text_direct(ws->state_json_path, json, strlen(json)) == W41R5_OK) {
        w41r5_str_copy(ws->last_persisted_json, sizeof(ws->last_persisted_json), json);
    }
}

static void restore_smart_chg_locked(dp2_workstation_t *ws) {
    if (!ws->bypass80_active) return;
    ws->bypass80_active = false;
    const char *mode = is_valid_smart_chg_mode(ws->saved_smart_chg_mode)
        ? ws->saved_smart_chg_mode : "auto";
    char sc_buf[40];
    int sn = snprintf(sc_buf, sizeof(sc_buf), "%s\n", mode);
    if (sn > 0 && (size_t)sn < sizeof(sc_buf)) {
        (void)w41r5_write_text_direct(ws->smart_chg_mode_path, sc_buf, (size_t)sn);
    }
}

int dp2_workstation_init(dp2_workstation_t *ws, const char *sysroot,
                         uint64_t escape_timeout_ms) {
    if (!ws) return W41R5_ERR_ARG;
    memset(ws, 0, sizeof(*ws));
    pthread_mutex_init(&ws->lock, NULL);

    ws->escape_timeout_ms = (escape_timeout_ms > 0ULL) ? escape_timeout_ms : DP2_DEFAULT_ESCAPE_TIMEOUT_MS;
    ws->active_monitor_mode = DP2_MON_MODE_EXTEND;
    pc_mode_policy_defaults(&ws->pc_policy);
    w41r5_str_copy(ws->saved_smart_chg_mode, sizeof(ws->saved_smart_chg_mode), "auto");
    ws->ext_width = DP2_DEFAULT_EXT_WIDTH;
    ws->ext_height = DP2_DEFAULT_EXT_HEIGHT;
    ws->ext_refresh_hz = 60U;

    w41r5_str_copy(ws->sysroot, sizeof(ws->sysroot), (sysroot && sysroot[0]) ? sysroot : "/");

    if (w41r5_join_root(ws->dp_status_path, sizeof(ws->dp_status_path), ws->sysroot, "/sys/class/drm/card0-DP-1/status") != W41R5_OK ||
        w41r5_join_root(ws->dp_edid_path, sizeof(ws->dp_edid_path), ws->sysroot, "/sys/class/drm/card0-DP-1/edid") != W41R5_OK ||
        w41r5_join_root(ws->dp_modes_path, sizeof(ws->dp_modes_path), ws->sysroot, "/sys/class/drm/card0-DP-1/modes") != W41R5_OK ||
        w41r5_join_root(ws->smart_chg_mode_path, sizeof(ws->smart_chg_mode_path), ws->sysroot, "/data/vendor/dijun_smart_chg.mode") != W41R5_OK ||
        w41r5_join_root(ws->wlan_oper_path, sizeof(ws->wlan_oper_path), ws->sysroot, "/sys/class/net/wlan0/operstate") != W41R5_OK ||
        w41r5_join_root(ws->proc_tcp_path, sizeof(ws->proc_tcp_path), ws->sysroot, "/proc/net/tcp") != W41R5_OK ||
        w41r5_join_root(ws->proc_tcp6_path, sizeof(ws->proc_tcp6_path), ws->sysroot, "/proc/net/tcp6") != W41R5_OK ||
        w41r5_join_root(ws->escape_override_path, sizeof(ws->escape_override_path), ws->sysroot, "/data/vendor/dijun/fusion/dp_escape_override") != W41R5_OK ||
        w41r5_join_root(ws->pc_mode_conf_path, sizeof(ws->pc_mode_conf_path), ws->sysroot, "/data/vendor/dijun/dp_pc_mode.conf") != W41R5_OK ||
        w41r5_join_root(ws->pc_mode_default_path, sizeof(ws->pc_mode_default_path), ws->sysroot, "/vendor/etc/dijun/dp_pc_mode.conf.default") != W41R5_OK ||
        w41r5_join_root(ws->monitor_db_path, sizeof(ws->monitor_db_path), ws->sysroot, "/data/vendor/dijun/fusion/dp_monitors.tsv") != W41R5_OK ||
        w41r5_join_root(ws->state_json_path, sizeof(ws->state_json_path), ws->sysroot, "/data/vendor/dijun/fusion/dp_workstation.status") != W41R5_OK) {
        pthread_mutex_destroy(&ws->lock);
        return W41R5_ERR_NAMETOOLONG;
    }

    load_pc_mode_conf_locked(ws);
    ws->active_monitor_mode = ws->pc_policy.external_default_mode;
    load_monitor_profiles_locked(ws);
    ws->wireless_escape_alive = check_escape_hatch_unlocked(ws);
    persist_state_locked(ws);
    return W41R5_OK;
}

void dp2_workstation_set_param_hook(dp2_workstation_t *ws,
                                    dp2_param_apply_fn fn, void *ctx) {
    if (!ws) return;
    pthread_mutex_lock(&ws->lock);
    ws->param_apply_fn = fn;
    ws->param_apply_ctx = ctx;
    pthread_mutex_unlock(&ws->lock);
}

int dp2_workstation_reload_pc_mode_conf(dp2_workstation_t *ws) {
    if (!ws) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    load_pc_mode_conf_locked(ws);
    if (ws->dp_connected) {
        sync_pc_mode_params_locked(ws, true);
    }
    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

void dp2_workstation_set_idle_resident(dp2_workstation_t *ws, bool resident) {
    if (!ws) return;
    pthread_mutex_lock(&ws->lock);
    ws->idle_resident = resident;
    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
}

void dp2_workstation_destroy(dp2_workstation_t *ws) {
    if (!ws) return;
    pthread_mutex_lock(&ws->lock);
    ws->idle_resident = false;
    if (ws->dp_connected || ws->bypass80_active) {
        ws->dp_connected = false;
        ws->wireless_escape_alert = false;
        ws->escape_state = DP2_ESC_STANDBY;
        sync_pc_mode_params_locked(ws, false);
        restore_smart_chg_locked(ws);
    }
    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    pthread_mutex_destroy(&ws->lock);
}

int dp2_workstation_set_connected(dp2_workstation_t *ws, bool connected,
                                  uint32_t ext_w, uint32_t ext_h, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;

    pthread_mutex_lock(&ws->lock);
    if (!connected && !ws->dp_connected) {
        pthread_mutex_unlock(&ws->lock);
        return W41R5_OK;
    }
    pthread_mutex_unlock(&ws->lock);

    bool esc_ok = check_escape_hatch_unlocked(ws);

    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = esc_ok;

    if (connected && !ws->dp_connected) {
        load_pc_mode_conf_locked(ws);
        uint32_t parsed_w = 0U, parsed_h = 0U, parsed_hz = 60U;
        parse_dp_modes_and_edid_locked(ws, &parsed_w, &parsed_h, &parsed_hz);
        ws->ext_width = (ext_w >= 640U) ? ext_w : parsed_w;
        ws->ext_height = (ext_h >= 480U) ? ext_h : parsed_h;
        ws->ext_refresh_hz = parsed_hz;
        ws->active_monitor_mode = upsert_monitor_profile_locked(
            ws, ws->ext_width, ws->ext_height, ws->ext_refresh_hz, now_ms);

        char prev_mode[32] = {0};
        if (w41r5_read_text(ws->smart_chg_mode_path, prev_mode, sizeof(prev_mode), NULL) == W41R5_OK) {
            size_t ml = strlen(prev_mode);
            while (ml > 0U && (prev_mode[ml - 1U] == '\n' || prev_mode[ml - 1U] == '\r' || prev_mode[ml - 1U] == ' ')) {
                prev_mode[--ml] = '\0';
            }
            if (is_valid_smart_chg_mode(prev_mode) &&
                strcmp(prev_mode, "dp") != 0 && strcmp(prev_mode, "bypass80") != 0) {
                w41r5_str_copy(ws->saved_smart_chg_mode, sizeof(ws->saved_smart_chg_mode), prev_mode);
            }
        }
        (void)w41r5_write_text_direct(ws->smart_chg_mode_path, "dp\n", 3U);
        ws->bypass80_active = true;

        ws->dp_connected = true;
        ws->hotplug_connect_count++;
        sync_pc_mode_params_locked(ws, true);
        if (esc_ok) {
            ws->wireless_escape_alert = false;
            ws->last_alert_logged = false;
            ws->escape_state = DP2_ESC_WIRELESS_ALIVE;
            ws->escape_lost_since_ms = 0ULL;
        } else {
            ws->escape_state = DP2_ESC_ALERT_NO_WIRELESS;
            ws->escape_lost_since_ms = now_ms;
            emit_escape_alert_locked(ws, "wireless_escape_hatch_missing");
        }
    } else if (!connected && ws->dp_connected) {
        ws->dp_connected = false;
        ws->wireless_escape_alert = false;
        ws->last_alert_logged = false;
        ws->escape_state = DP2_ESC_STANDBY;
        ws->escape_lost_since_ms = 0ULL;
        sync_pc_mode_params_locked(ws, false);
        restore_smart_chg_locked(ws);
        ws->hotplug_disconnect_count++;
    }

    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_set_monitor_mode(dp2_workstation_t *ws, dp2_monitor_mode_t mode,
                                     uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    /* P1-3: Reject when disconnected or no valid EDID to prevent ghost profile entries */
    if (!ws->dp_connected || !ws->edid.valid_header) {
        pthread_mutex_unlock(&ws->lock);
        return W41R5_ERR_NOENT;
    }
    ws->active_monitor_mode = mode;
    int idx = find_monitor_profile_locked(ws, &ws->edid);
    if (idx >= 0) {
        ws->profiles[idx].preferred_mode = mode;
        ws->profiles[idx].last_seen_ms = now_ms;
        save_monitor_profiles_locked(ws);
    } else {
        (void)upsert_monitor_profile_locked(ws, ws->ext_width, ws->ext_height, ws->ext_refresh_hz, now_ms);
        idx = find_monitor_profile_locked(ws, &ws->edid);
        if (idx >= 0) {
            ws->profiles[idx].preferred_mode = mode;
            save_monitor_profiles_locked(ws);
        }
    }
    sync_pc_mode_params_locked(ws, true);
    persist_state_locked(ws);
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_watchdog_tick(dp2_workstation_t *ws, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;

    pthread_mutex_lock(&ws->lock);
    bool active_dp = ws->dp_connected;
    pthread_mutex_unlock(&ws->lock);
    if (!active_dp) {
        return W41R5_OK;
    }

    bool esc_ok = check_escape_hatch_unlocked(ws);
    pthread_mutex_lock(&ws->lock);
    ws->wireless_escape_alive = esc_ok;

    if (ws->dp_connected) {
        if (esc_ok) {
            ws->escape_lost_since_ms = 0ULL;
            ws->wireless_escape_alert = false;
            ws->last_alert_logged = false;
            ws->escape_state = DP2_ESC_WIRELESS_ALIVE;
        } else {
            if (ws->escape_lost_since_ms == 0ULL) {
                ws->escape_lost_since_ms = now_ms;
                ws->escape_state = DP2_ESC_ALERT_NO_WIRELESS;
                emit_escape_alert_locked(ws, "wireless_escape_hatch_lost");
            } else if (now_ms >= ws->escape_lost_since_ms &&
                       (now_ms - ws->escape_lost_since_ms) >= ws->escape_timeout_ms) {
                ws->escape_state = DP2_ESC_ALERT_TIMEOUT;
                emit_escape_alert_locked(ws, "wireless_escape_hatch_timeout");
            }
        }
        persist_state_locked(ws);
    }
    pthread_mutex_unlock(&ws->lock);
    return W41R5_OK;
}

int dp2_workstation_poll_hotplug(dp2_workstation_t *ws, uint64_t now_ms) {
    if (!ws) return W41R5_ERR_ARG;
    char status_buf[64];
    if (w41r5_read_text(ws->dp_status_path, status_buf, sizeof(status_buf), NULL) == W41R5_OK) {
        bool is_conn = false;
        if (strstr(status_buf, "disconnected") != NULL) {
            is_conn = false;
        } else if (strstr(status_buf, "connected") != NULL) {
            is_conn = true;
        }
        (void)dp2_workstation_set_connected(ws, is_conn, 0U, 0U, now_ms);
    }
    return dp2_workstation_watchdog_tick(ws, now_ms);
}

int dp2_workstation_format_status(dp2_workstation_t *ws, char *out_json, size_t cap) {
    if (!ws || !out_json || cap < 256U) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    int rc = format_status_locked(ws, out_json, cap, false);
    pthread_mutex_unlock(&ws->lock);
    return rc;
}

int dp2_workstation_format_monitors(dp2_workstation_t *ws, char *out_json, size_t cap) {
    if (!ws || !out_json || cap < 128U) return W41R5_ERR_ARG;
    pthread_mutex_lock(&ws->lock);
    size_t off = 0U;
    int h = snprintf(out_json, cap, "{\"ok\":true,\"count\":%zu,\"monitors\":[", ws->profile_count);
    if (h <= 0 || (size_t)h >= cap) {
        pthread_mutex_unlock(&ws->lock);
        return W41R5_ERR_NAMETOOLONG;
    }
    off = (size_t)h;
    for (size_t i = 0U; i < ws->profile_count; ++i) {
        const dp2_monitor_profile_t *pr = &ws->profiles[i];
        char esc_mon[64], esc_pnp[16];
        w41r5_json_escape(pr->monitor_name[0] ? pr->monitor_name : "Generic-DP", esc_mon, sizeof(esc_mon));
        w41r5_json_escape(is_valid_pnp_str(pr->vendor_pnp) ? pr->vendor_pnp : "UNK", esc_pnp, sizeof(esc_pnp));
        int n = snprintf(out_json + off, cap - off,
                         "%s{\"vendor\":\"%s\",\"product\":\"%04x\",\"serial\":\"%08x\","
                         "\"name\":\"%s\",\"w\":%u,\"h\":%u,\"hz\":%u,"
                         "\"4k60\":%s,\"hdr10\":%s,\"mode\":\"%s\",\"last_seen_ms\":%llu}",
                         (i > 0U) ? "," : "",
                         esc_pnp, (unsigned)pr->product_code, (unsigned)pr->serial_num,
                         esc_mon, pr->pref_width, pr->pref_height, pr->pref_vrefresh_hz,
                         pr->supports_4k60 ? "true" : "false",
                         pr->supports_hdr10_pq ? "true" : "false",
                         dp2_monitor_mode_name(pr->preferred_mode),
                         (unsigned long long)pr->last_seen_ms);
        if (n <= 0 || (size_t)n >= cap - off) {
            pthread_mutex_unlock(&ws->lock);
            return W41R5_ERR_NAMETOOLONG;
        }
        off += (size_t)n;
    }
    int tail = snprintf(out_json + off, cap - off, "]}");
    pthread_mutex_unlock(&ws->lock);
    return (tail > 0 && (size_t)tail < cap - off) ? W41R5_OK : W41R5_ERR_NAMETOOLONG;
}

int dp2_workstation_handle_ipc_line(dp2_workstation_t *ws, const char *cmd_line,
                                    uint64_t now_ms, char *reply, size_t reply_cap,
                                    bool *out_request_exit) {
    if (out_request_exit) *out_request_exit = false;
    if (!ws || !cmd_line || !reply || reply_cap < 256U) return W41R5_ERR_ARG;
    if (strcmp(cmd_line, "STATUS") == 0 || strcmp(cmd_line, "EDID") == 0) {
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "MONITORS") == 0) {
        return dp2_workstation_format_monitors(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "RELOAD_CONF") == 0) {
        (void)dp2_workstation_reload_pc_mode_conf(ws);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "POLL") == 0 || strcmp(cmd_line, "ESCAPE_CHECK") == 0) {
        (void)dp2_workstation_poll_hotplug(ws, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "SIM_PLUG_4K") == 0) {
        (void)dp2_workstation_set_connected(ws, true, 3840U, 2160U, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "SIM_UNPLUG") == 0) {
        (void)dp2_workstation_set_connected(ws, false, 0U, 0U, now_ms);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strncmp(cmd_line, "SET_MONITOR_MODE ", 17U) == 0) {
        dp2_monitor_mode_t m = DP2_MON_MODE_EXTEND;
        if (!parse_monitor_mode_str(cmd_line + 17U, &m)) {
            snprintf(reply, reply_cap, "{\"ok\":false,\"err\":\"invalid_mode\"}");
            return W41R5_ERR_ARG;
        }
        int mrc = dp2_workstation_set_monitor_mode(ws, m, now_ms);
        if (mrc != W41R5_OK) {
            snprintf(reply, reply_cap, "{\"ok\":false,\"err\":\"no_connected_monitor\"}");
            return mrc;
        }
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    if (strcmp(cmd_line, "SHUTDOWN") == 0) {
        if (out_request_exit) *out_request_exit = true;
        dp2_workstation_set_idle_resident(ws, false);
        return dp2_workstation_format_status(ws, reply, reply_cap);
    }
    snprintf(reply, reply_cap, "{\"ok\":false,\"err\":\"unknown_cmd\"}");
    return W41R5_ERR_ARG;
}
