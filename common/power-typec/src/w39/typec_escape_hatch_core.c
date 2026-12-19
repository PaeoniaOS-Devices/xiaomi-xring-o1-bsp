/* SPDX-License-Identifier: Apache-2.0
 * typec_escape_hatch_core.c - Chapter 7 Guardrail #3 Gate 1 & Gate 2 Engine:
 *   - Gate 1: Cold-boot first 15s (uptime < 15,000 ms) unconditionally locks DWC3/xr_usb
 *             into peripheral mode (force_role=2 "device") keeping ttyACM0 100% online,
 *             and latches maintenance mode if operator rescue trigger is present.
 *             Also guards early initramfs PD preload against UDC=="configured" (-32 risk).
 *   - Gate 2: Mandatory verification of wlan0 link UP + LAN IP + encrypted TCP listener
 *             (SSH/TLS) + fresh authenticated encrypted heartbeat before switching to
 *             DRP / Host OTG / 90W PD / Type-C DP Alt-Mode.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static bool file_exists_rel(const char *sysroot, const char *rel)
{
    return w39_rel_exists(sysroot, rel);
}

static bool is_rescue_hold_present(const char *sysroot)
{
    return w39_is_rescue_hold_present(sysroot);
}

static bool is_killswitch_present(const char *sysroot)
{
    return w39_is_killswitch_present(sysroot);
}

static bool is_approved_cipher(const char *cipher)
{
    if (!cipher || !cipher[0]) {
        return false;
    }
    return (strcmp(cipher, "chacha20-poly1305") == 0 ||
            strcmp(cipher, "aes-256-gcm") == 0 ||
            strcmp(cipher, "ssh-ed25519") == 0 ||
            strcmp(cipher, "tls13-aes256gcm") == 0);
}

static bool find_encrypted_listener_port(const char *proc_tcp_txt, uint16_t *out_port)
{
    if (!proc_tcp_txt || !proc_tcp_txt[0]) {
        return false;
    }
    /* Strictly encrypted LAN escape ports in /proc/net/tcp{,6} LISTEN (" 0A ") state:
     *   :0016 = 22 (SSH), :1F56 = 8022 (SSH alt), :2206 = 8710 (TLS HDC/escape), :46A9 = 18089 (TLS guard)
     * Note: unencrypted plaintext telnet/raw debug ports are intentionally NOT accepted! */
    static const struct {
        const char *hex_tok;
        uint16_t port;
    } kEncPorts[] = {
        { ":0016 ", 22U    },
        { ":1F56 ", 8022U  },
        { ":2206 ", 8710U  },
        { ":46A9 ", 18089U },
    };

    const char *p = proc_tcp_txt;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0 && llen < 512) {
            char line[512];
            memcpy(line, p, llen);
            line[llen] = '\0';
            if (strstr(line, " 0A ") != NULL) {
                /* Reject loopback-only 127.0.0.1 ("0100007F:") listeners: escape hatch MUST reach LAN! */
                if (strstr(line, "0100007F:") == NULL) {
                    for (size_t i = 0; i < sizeof(kEncPorts) / sizeof(kEncPorts[0]); ++i) {
                        if (strstr(line, kEncPorts[i].hex_tok) != NULL) {
                            if (out_port) {
                                *out_port = kEncPorts[i].port;
                            }
                            return true;
                        }
                    }
                }
            }
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return false;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t out_sz)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (*p == '"');
}

static bool extract_json_u64(const char *json, const char *key, uint64_t *out_val)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(p, &endp, 10);
    if (errno != 0 || endp == p) {
        return false;
    }
    *out_val = (uint64_t)v;
    return true;
}

static void persist_escape_state(const char *sysroot, const w39_escape_result_t *res)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), sysroot,
                      "/data/vendor/dijun/escape_hatch/escape_state.json") != W39_OK) {
        return;
    }
    char esc_ip[96];
    char esc_cip[64];
    w39_json_escape(res->liveness.lan_ip, esc_ip, sizeof(esc_ip));
    w39_json_escape(res->liveness.cipher, esc_cip, sizeof(esc_cip));

    char json[1024];
    int n = snprintf(
        json, sizeof(json),
        "{\"decision\":\"%s\",\"effective_mode\":\"%s\",\"xr_force_role\":%d,"
        "\"boot_uptime_ms\":%llu,\"udc_bound\":%s,\"tty_acm_present\":%s,"
        "\"rescue_hold_latched\":%s,\"escape_online\":%s,\"wlan_up\":%s,"
        "\"enc_port\":%u,\"hb_fresh\":%s,\"hb_age_ms\":%llu,"
        "\"cipher\":\"%s\",\"lan_ip\":\"%s\",\"batt_temp_dc\":%d,\"vbat_mv\":%d}\n",
        w39_decision_name(res->decision),
        w39_port_mode_name(res->effective_mode),
        res->xr_force_role_written,
        (unsigned long long)res->boot_uptime_ms,
        res->udc_bound ? "true" : "false",
        res->tty_acm_present ? "true" : "false",
        res->rescue_hold_latched ? "true" : "false",
        res->liveness.escape_online ? "true" : "false",
        res->liveness.wlan_up ? "true" : "false",
        (unsigned int)res->liveness.matched_port,
        res->liveness.hb_fresh ? "true" : "false",
        (unsigned long long)res->liveness.hb_age_ms,
        esc_cip, esc_ip,
        res->batt_temp_dc, res->vbat_mv);
    if (n > 0 && (size_t)n < sizeof(json)) {
        (void)w39_write_text_atomic(path, json, (size_t)n);
    }
}

int w39_escape_enforce_peripheral_lock(const char *sysroot, const char *voter,
                                       bool latch_rescue_hold)
{
    const char *vname = (voter && voter[0]) ? voter : W39_VOTER_ESCAPE;
    /* Safety invariant: NEVER allow voter names containing "shell" or "mtbf" */
    if (strstr(vname, "shell") != NULL || strstr(vname, "mtbf") != NULL || strstr(vname, "MTBF") != NULL) {
        vname = W39_VOTER_ESCAPE;
    }

    /* 1. Clamp charging back to 5V/500mA safe baseline & disable reverse TX */
    int clamp_rc = W39_OK;
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                          "%s buck %d\n", vname, W39_SAFE_FALLBACK_MA) != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                          "%s buck %d\n", vname, W39_SAFE_FALLBACK_MA) != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                          "%d\n", W39_SAFE_FALLBACK_UA) != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                          "%d\n", W39_CTRL_LIMIT_FLOOR_500MA) != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                          "%d\n", W39_CTRL_LIMIT_FLOOR_500MA) != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                          "0\n") != W39_OK) {
        clamp_rc = W39_ERR_IO;
    }

    /* 2. Force XRING USB & DWC3 role switch to peripheral/device (dual-path e1ac0000 -> e1890000) */
    (void)w39_write_xr_force_role(sysroot, 2);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role", "device\n");
    (void)w39_write_rel_fmt(sysroot, "/sys/class/typec/port0/data_role", "device\n");

    /* 3. Ensure ConfigFS gadget symlink compatibility (acm.usb0/f1 & ffs.dijunhdc/f2) & UDC bind */
    w39_gadget_ensure_acm_link(sysroot);
    bool has_acm = false;
    bool has_ffs = false;
    w39_gadget_probe_links(sysroot, &has_acm, &has_ffs);
    (void)has_acm;
    (void)has_ffs;
    char udc_path[W39_PATH_MAX];
    char cur_udc[128] = {0};
    if (w39_join_root(udc_path, sizeof(udc_path), sysroot, "/config/usb_gadget/dijun/UDC") == W39_OK) {
        if (w39_read_text(udc_path, cur_udc, sizeof(cur_udc), NULL) == W39_OK) {
            if (strcmp(cur_udc, W39_UDC_NAME) != 0) {
                (void)w39_write_text_direct(udc_path, W39_UDC_NAME "\n", strlen(W39_UDC_NAME) + 1);
            }
        }
    }

    if (latch_rescue_hold) {
        (void)w39_write_rel_fmt(sysroot, "/data/vendor/dijun/escape_hatch/rescue_hold", "1\n");
    }
    (void)w39_write_rel_fmt(sysroot, "/data/vendor/dijun/escape_hatch/active_port_mode", "peripheral\n");
    return clamp_rc;
}

int w39_escape_early_preload_gate(const char *sysroot, int64_t override_uptime_ms,
                                  w39_escape_result_t *out_res)
{
    w39_escape_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));
    (void)w39_read_boot_uptime_ms(sysroot, override_uptime_ms, &local_res.boot_uptime_ms);

    if (is_killswitch_present(sysroot)) {
        local_res.decision = W39_DECISION_DENY_KILLSWITCH;
        local_res.effective_mode = W39_PORT_PERIPHERAL;
        local_res.xr_force_role_written = 2;
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        persist_escape_state(sysroot, &local_res);
        if (out_res) {
            *out_res = local_res;
        }
        return W39_ERR_KILLSWITCH_ACTIVE;
    }

    /* Safety Redline (module-closures-os4.0.5.0.md §1.1):
     * Refuse late PD module preload if e1ac0000.dwc3 UDC is ALREADY configured! */
    char udc_st_path[W39_PATH_MAX];
    char udc_st[64] = {0};
    if (w39_join_root(udc_st_path, sizeof(udc_st_path), sysroot,
                      "/sys/class/udc/e1ac0000.dwc3/state") == W39_OK &&
        w39_read_text(udc_st_path, udc_st, sizeof(udc_st), NULL) == W39_OK) {
        if (strcmp(udc_st, "configured") == 0) {
            local_res.decision = W39_DECISION_DENY_GATE1_15S_WINDOW;
            local_res.effective_mode = W39_PORT_PERIPHERAL;
            local_res.xr_force_role_written = 2;
            local_res.udc_bound = true;
            if (out_res) {
                *out_res = local_res;
            }
            return W39_ERR_UDC_CONFIGURED;
        }
    }

    /* Pre-Gadget initramfs is safe to preload 78/77 modules, AND immediately locks peripheral
     * for the first 15s Golden Rescue Window so ttyACM0 enumerates reliably! */
    bool rescue = is_rescue_hold_present(sysroot);
    (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, rescue);
    local_res.decision = W39_DECISION_ALLOW_PERIPHERAL;
    local_res.effective_mode = W39_PORT_PERIPHERAL;
    local_res.xr_force_role_written = 2;
    local_res.rescue_hold_latched = rescue;
    local_res.tty_acm_present = file_exists_rel(sysroot, "/sys/class/tty/ttyGS0/dev");
    persist_escape_state(sysroot, &local_res);
    if (out_res) {
        *out_res = local_res;
    }
    return W39_OK;
}

int w39_escape_emit_heartbeat(const char *sysroot, const char *boot_nonce,
                              uint64_t hb_mono_ms, const char *cipher, const char *lan_ip)
{
    if (!boot_nonce || !boot_nonce[0] || !is_approved_cipher(cipher) || !lan_ip || !lan_ip[0]) {
        return W39_ERR_ARG;
    }
    /* Reject loopback IP in wireless LAN escape hatch */
    if (strncmp(lan_ip, "127.", 4) == 0 || strcmp(lan_ip, "::1") == 0) {
        return W39_ERR_ARG;
    }

    char nonce_path[W39_PATH_MAX];
    char hb_path[W39_PATH_MAX];
    char ip_path[W39_PATH_MAX];
    if (w39_join_root(nonce_path, sizeof(nonce_path), sysroot,
                      "/data/vendor/dijun/escape_hatch/boot_nonce") != W39_OK ||
        w39_join_root(hb_path, sizeof(hb_path), sysroot,
                      "/data/vendor/dijun/escape_hatch/heartbeat.json") != W39_OK ||
        w39_join_root(ip_path, sizeof(ip_path), sysroot,
                      "/data/vendor/dijun/escape_hatch/wlan0.addr") != W39_OK) {
        return W39_ERR_NAMETOOLONG;
    }

    (void)w39_write_text_atomic(nonce_path, boot_nonce, strlen(boot_nonce));
    (void)w39_write_text_atomic(ip_path, lan_ip, strlen(lan_ip));

    uint64_t mac = w39_compute_hb_mac64(boot_nonce, hb_mono_ms, cipher, lan_ip);
    char esc_cip[64];
    char esc_ip[64];
    w39_json_escape(cipher, esc_cip, sizeof(esc_cip));
    w39_json_escape(lan_ip, esc_ip, sizeof(esc_ip));

    char json[512];
    int n = snprintf(json, sizeof(json),
                     "{\"encrypted\":1,\"hb_mono_ms\":%llu,\"cipher\":\"%s\","
                     "\"lan_ip\":\"%s\",\"mac_hex\":\"%016llx\"}\n",
                     (unsigned long long)hb_mono_ms, esc_cip, esc_ip,
                     (unsigned long long)mac);
    if (n <= 0 || (size_t)n >= sizeof(json)) {
        return W39_ERR_NAMETOOLONG;
    }
    return w39_write_text_atomic(hb_path, json, (size_t)n);
}

int w39_escape_probe_liveness(const char *sysroot, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_liveness_t *out_live)
{
    if (!out_live) {
        return W39_ERR_ARG;
    }
    memset(out_live, 0, sizeof(*out_live));
    uint64_t max_age = (max_hb_age_ms > 0) ? max_hb_age_ms : W39_DEFAULT_HB_MAX_AGE_MS;

    /* 1. Check wlan0 operstate == "up" and optional carrier == "1" */
    char p_oper[W39_PATH_MAX];
    char p_carr[W39_PATH_MAX];
    char buf[256];
    if (w39_join_root(p_oper, sizeof(p_oper), sysroot, "/sys/class/net/wlan0/operstate") == W39_OK &&
        w39_read_text(p_oper, buf, sizeof(buf), NULL) == W39_OK &&
        strcmp(buf, "up") == 0) {
        bool carr_ok = true;
        if (w39_join_root(p_carr, sizeof(p_carr), sysroot, "/sys/class/net/wlan0/carrier") == W39_OK &&
            w39_read_text(p_carr, buf, sizeof(buf), NULL) == W39_OK) {
            carr_ok = (strcmp(buf, "1") == 0);
        }
        out_live->wlan_up = carr_ok;
    }

    /* 2. Check assigned LAN IP */
    char p_ip[W39_PATH_MAX];
    if (w39_join_root(p_ip, sizeof(p_ip), sysroot, "/data/vendor/dijun/escape_hatch/wlan0.addr") == W39_OK &&
        w39_read_text(p_ip, out_live->lan_ip, sizeof(out_live->lan_ip), NULL) == W39_OK) {
        if (out_live->lan_ip[0] != '\0' &&
            strncmp(out_live->lan_ip, "127.", 4) != 0 &&
            strcmp(out_live->lan_ip, "0.0.0.0") != 0 &&
            strcmp(out_live->lan_ip, "::1") != 0) {
            out_live->wlan_has_ip = true;
        }
    }

    /* 3. Check encrypted TCP listener in /proc/net/tcp or /proc/net/tcp6 */
    char p_tcp[W39_PATH_MAX];
    char tcp_buf[16384];
    if (w39_join_root(p_tcp, sizeof(p_tcp), sysroot, "/proc/net/tcp") == W39_OK &&
        w39_read_text(p_tcp, tcp_buf, sizeof(tcp_buf), NULL) == W39_OK &&
        find_encrypted_listener_port(tcp_buf, &out_live->matched_port)) {
        out_live->encrypted_port_listening = true;
    } else if (w39_join_root(p_tcp, sizeof(p_tcp), sysroot, "/proc/net/tcp6") == W39_OK &&
               w39_read_text(p_tcp, tcp_buf, sizeof(tcp_buf), NULL) == W39_OK &&
               find_encrypted_listener_port(tcp_buf, &out_live->matched_port)) {
        out_live->encrypted_port_listening = true;
    }

    /* 4. Check authenticated encrypted heartbeat.json */
    char p_nonce[W39_PATH_MAX];
    char p_hb[W39_PATH_MAX];
    char nonce[128] = {0};
    char hb_txt[512] = {0};
    if (w39_join_root(p_nonce, sizeof(p_nonce), sysroot,
                      "/data/vendor/dijun/escape_hatch/boot_nonce") == W39_OK &&
        w39_join_root(p_hb, sizeof(p_hb), sysroot,
                      "/data/vendor/dijun/escape_hatch/heartbeat.json") == W39_OK &&
        w39_read_text(p_nonce, nonce, sizeof(nonce), NULL) == W39_OK &&
        w39_read_text(p_hb, hb_txt, sizeof(hb_txt), NULL) == W39_OK) {
        uint64_t enc_flag = 0;
        uint64_t hb_ms = 0;
        char mac_hex[32] = {0};
        char hb_ip[64] = {0};
        if (extract_json_u64(hb_txt, "encrypted", &enc_flag) && enc_flag == 1ULL &&
            extract_json_u64(hb_txt, "hb_mono_ms", &hb_ms) &&
            extract_json_str(hb_txt, "cipher", out_live->cipher, sizeof(out_live->cipher)) &&
            extract_json_str(hb_txt, "lan_ip", hb_ip, sizeof(hb_ip)) &&
            extract_json_str(hb_txt, "mac_hex", mac_hex, sizeof(mac_hex)) &&
            is_approved_cipher(out_live->cipher)) {
            out_live->hb_present = true;
            out_live->hb_mono_ms = hb_ms;
            if (!out_live->wlan_has_ip && hb_ip[0] != '\0' && strncmp(hb_ip, "127.", 4) != 0) {
                snprintf(out_live->lan_ip, sizeof(out_live->lan_ip), "%s", hb_ip);
                out_live->wlan_has_ip = true;
            }
            uint64_t expected_mac = w39_compute_hb_mac64(nonce, hb_ms, out_live->cipher, hb_ip);
            char exp_hex[32];
            snprintf(exp_hex, sizeof(exp_hex), "%016llx", (unsigned long long)expected_mac);
            if (strcmp(mac_hex, exp_hex) == 0) {
                out_live->hb_mac_valid = true;
                if (now_mono_ms >= hb_ms) {
                    out_live->hb_age_ms = now_mono_ms - hb_ms;
                    if (out_live->hb_age_ms <= max_age) {
                        out_live->hb_fresh = true;
                    }
                }
            }
        }
    }

    out_live->escape_online = (out_live->wlan_up &&
                               out_live->wlan_has_ip &&
                               out_live->encrypted_port_listening &&
                               out_live->hb_present &&
                               out_live->hb_mac_valid &&
                               out_live->hb_fresh);
    return W39_OK;
}

static void read_basic_batt_safety(const char *sysroot, int *out_temp_dc, int *out_vbat_mv)
{
    int t = 250;
    int uv = 3900000;
    (void)w39_read_int_rel(sysroot, "/sys/class/power_supply/battery/temp", &t);
    if (w39_read_int_rel(sysroot, "/sys/class/power_supply/battery/voltage_now", &uv) == W39_OK) {
        *out_vbat_mv = (uv > 20000) ? (uv / 1000) : uv;
    } else {
        *out_vbat_mv = 3900;
    }
    *out_temp_dc = t;
}

int w39_escape_request_switch(const char *sysroot, w39_port_mode_t target_mode,
                              int64_t override_uptime_ms, uint64_t now_mono_ms,
                              uint64_t max_hb_age_ms, w39_escape_result_t *out_res)
{
    w39_escape_result_t res;
    memset(&res, 0, sizeof(res));

    uint64_t eff_now = (now_mono_ms > 0) ? now_mono_ms : w39_now_mono_ms();
    (void)w39_read_boot_uptime_ms(sysroot, override_uptime_ms, &res.boot_uptime_ms);
    read_basic_batt_safety(sysroot, &res.batt_temp_dc, &res.vbat_mv);
    (void)w39_escape_probe_liveness(sysroot, eff_now, max_hb_age_ms, &res.liveness);

    bool rescue = is_rescue_hold_present(sysroot);
    res.rescue_hold_latched = rescue;

    /* Switching back to peripheral is ALWAYS allowed unconditionally */
    if (target_mode == W39_PORT_PERIPHERAL) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, rescue);
        res.decision = W39_DECISION_ALLOW_PERIPHERAL;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        res.tty_acm_present = file_exists_rel(sysroot, "/sys/class/tty/ttyGS0/dev");
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return W39_OK;
    }

    /* Kill-switch check */
    if (is_killswitch_present(sysroot)) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, rescue);
        res.decision = W39_DECISION_DENY_KILLSWITCH;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -EPERM;
    }

    /* Gate 1a: Operator maintenance rescue hold */
    if (rescue) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, true);
        res.decision = W39_DECISION_DENY_RESCUE_HOLD;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        res.tty_acm_present = file_exists_rel(sysroot, "/sys/class/tty/ttyGS0/dev");
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -EBUSY;
    }

    /* Gate 1b: First 15s (15,000 ms) Golden Rescue Window hard-locks peripheral! */
    if (res.boot_uptime_ms < W39_GOLDEN_WINDOW_MS) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        res.decision = W39_DECISION_DENY_GATE1_15S_WINDOW;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        res.tty_acm_present = file_exists_rel(sysroot, "/sys/class/tty/ttyGS0/dev");
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -EBUSY;
    }

    /* Gate 2: Mandatory Wireless Encrypted Escape Hatch Online Verification */
    if (!res.liveness.wlan_up || !res.liveness.wlan_has_ip) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        res.decision = W39_DECISION_DENY_GATE2_WIRELESS_DOWN;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -ENETUNREACH;
    }
    if (!res.liveness.encrypted_port_listening) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        res.decision = W39_DECISION_DENY_GATE2_NO_ENC_PORT;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -ENETUNREACH;
    }
    if (!res.liveness.hb_present || !res.liveness.hb_mac_valid || !res.liveness.hb_fresh) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        res.decision = W39_DECISION_DENY_GATE2_HB_STALE_BAD;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -ETIMEDOUT;
    }

    /* Pre-Switch Thermal & JEITA Sanity Check */
    if (res.batt_temp_dc >= W39_TEMP_THROTTLE_500MA_DC ||
        res.batt_temp_dc <= W39_TEMP_JEITA_COLD_DC ||
        res.vbat_mv >= W39_VBAT_OVP_ALARM_MV) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_ESCAPE, false);
        res.decision = W39_DECISION_DENY_THERMAL_JEITA;
        res.effective_mode = W39_PORT_PERIPHERAL;
        res.xr_force_role_written = 2;
        res.udc_bound = true;
        persist_escape_state(sysroot, &res);
        if (out_res) {
            *out_res = res;
        }
        return -EAGAIN;
    }

    /* All 3 pre-gates passed! Apply requested Type-C / USB / FastChg role */
    int xr_role = (target_mode == W39_PORT_HOST_OTG) ? 1 : 0; /* 1=host, 0=none(DRP/PD/DP) */
    const char *role_str = (target_mode == W39_PORT_HOST_OTG) ? "host" : "none";
    (void)w39_write_xr_force_role(sysroot, xr_role);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role",
                            "%s\n", role_str);
    if (target_mode == W39_PORT_HOST_OTG) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/typec/port0/data_role", "host\n");
    }

    if (target_mode == W39_PORT_PD_FASTCHG) {
        /* Release 500mA clamp so sc8585 90W / 50W wireless can ramp under pd_jeita_guard supervision */
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                                "%s buck %d\n", W39_VOTER_ESCAPE, 4500);
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                                "%s buck %d\n", W39_VOTER_ESCAPE, W39_MAX_FASTCHG_MA);
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                "%d\n", W39_MAX_FASTCHG_UA);
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                                "%d\n", W39_CTRL_LIMIT_UNTHROTTLED);
    }

    (void)w39_write_rel_fmt(sysroot, "/data/vendor/dijun/escape_hatch/active_port_mode",
                            "%s\n", w39_port_mode_name(target_mode));

    res.decision = W39_DECISION_ALLOW_SWITCH;
    res.effective_mode = target_mode;
    res.xr_force_role_written = xr_role;
    res.udc_bound = (target_mode != W39_PORT_HOST_OTG);
    res.tty_acm_present = file_exists_rel(sysroot, "/sys/class/tty/ttyGS0/dev");
    persist_escape_state(sysroot, &res);
    if (out_res) {
        *out_res = res;
    }
    return W39_OK;
}
