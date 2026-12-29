/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static void set_node(DijunImNodeSpec *node, const char *path, bool verified)
{
    if (!node) {
        return;
    }
    memset(node, 0, sizeof(*node));
    if (path && path[0] != '\0') {
        (void)im_copy_bounded(node->path, sizeof(node->path), path,
                              sizeof(node->path) - 1u);
    }
    node->verified_from_device = verified;
}

void dijun_im_config_defaults(DijunImConfig *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->abi_version = DIJUN_IM_ABI_VERSION;
    cfg->min_screen_off_sec = DIJUN_IM_DEF_MIN_SCREEN_OFF_SEC;
    cfg->min_battery_pct = DIJUN_IM_DEF_MIN_BATTERY_PCT;
    cfg->max_batt_temp_tenth_c = DIJUN_IM_DEF_MAX_BATT_TEMP_TC;
    cfg->max_board_temp_tenth_c = DIJUN_IM_DEF_MAX_BOARD_TEMP_TC;
    cfg->max_load_x100 = DIJUN_IM_DEF_MAX_LOAD_X100;
    cfg->cooldown_sec = DIJUN_IM_DEF_COOLDOWN_SEC;
    cfg->abort_backoff_sec = DIJUN_IM_DEF_ABORT_BACKOFF_SEC;
    cfg->max_stage_run_sec = DIJUN_IM_DEF_MAX_STAGE_RUN_SEC;
    cfg->poll_interval_ms = 5000u;

    cfg->fbo_min_frag_pct = DIJUN_IM_DEF_FBO_MIN_FRAG_PCT;
    cfg->fbo_max_life_used_pct = DIJUN_IM_DEF_FBO_MAX_LIFE_USED_PCT;
    cfg->prefetch_max_bytes = DIJUN_IM_DEF_PREFETCH_MAX_BYTES;
    cfg->prefetch_max_file_bytes = DIJUN_IM_DEF_PREFETCH_FILE_BYTES;

    /* Strict least privilege: only root (UID 0) may run privileged control ops by default */
    cfg->privileged_uid = 0u;
    cfg->allow_unprivileged_status = true;

    cfg->enable_fbo = true;
    cfg->enable_cld = true;
    cfg->enable_antiaging_model = true;
    cfg->enable_antiaging_hw_trigger = false;
    cfg->enable_prefetch = true;

    (void)im_copy_bounded(cfg->socket_path, sizeof(cfg->socket_path),
                          DIJUN_IM_DEFAULT_SOCK_PATH, sizeof(cfg->socket_path) - 1u);
    (void)im_copy_bounded(cfg->state_path, sizeof(cfg->state_path),
                          DIJUN_IM_DEFAULT_STATE_PATH, sizeof(cfg->state_path) - 1u);

    /* Read-only probe paths confirmed in dijun_soc_10s_bench.sh, ufs-xring-fbo.c & OS4 xr_ufs.ko */
    set_node(&cfg->fbo_support_node, DIJUN_IM_UFS_FBO_SUPPORT_PATH, true);
    set_node(&cfg->fbo_version_node, DIJUN_IM_UFS_FBO_VERSION_PATH, true);
    set_node(&cfg->fbo_prog_node, DIJUN_IM_UFS_FBO_PROG_STATE_PATH, true);
    set_node(&cfg->fbo_exe_thresh_node, DIJUN_IM_UFS_FBO_EXE_THRESH_PATH, true);

    /*
     * Verified trigger paths (guarded at runtime by node existence, S_ISREG,
     * O_NOFOLLOW, fbo_support==1, and idle prog/status check before any write):
     *   - FBO: confirmed in both 6.18.67-4k ufs-xring-fbo.c and OS4 xr_ufs.ko
     *   - CLD: confirmed in OS4 xr_ufs.ko (absent on 6.18.67-4k -> runtime -ENOENT skip)
     * Battery anti-aging hardware trigger remains Fail-Closed: OS4 IBatteryAntiAging
     * writes vendor_sysfs_xm_power/power_supply, outside idle_maintd SSOT write boundary.
     */
    set_node(&cfg->fbo_trigger_node, DIJUN_IM_UFS_FBO_OP_CTRL_PATH, true);
    set_node(&cfg->fbo_lr_list_node, DIJUN_IM_UFS_FBO_LR_LIST_PATH, true);
    cfg->fbo_require_lr_list_ready = true;
    set_node(&cfg->fbo_frag_node, "", false);
    set_node(&cfg->fbo_life_node, "", false);
    set_node(&cfg->cld_trigger_node, DIJUN_IM_UFS_CLD_TRIGGER_PATH, true);
    set_node(&cfg->cld_status_node, DIJUN_IM_UFS_CLD_OP_STATUS_PATH, true);
    set_node(&cfg->cld_req_stat_node, DIJUN_IM_UFS_CLD_REQ_STAT_PATH, true);
    set_node(&cfg->antiaging_trigger_node, "", false);

    (void)im_copy_bounded(cfg->prefetch_root, sizeof(cfg->prefetch_root),
                          "/data/app", sizeof(cfg->prefetch_root) - 1u);
    cfg->prefetch_path_count = 0u;
}

static int validate_opt_node(const DijunImNodeSpec *node, const char *name,
                             char *err, size_t err_cap)
{
    if (node->path[0] == '\0') {
        if (node->verified_from_device) {
            im_set_diag(err, err_cap, "verified node cannot have empty path");
            (void)name;
            return -EINVAL;
        }
        return 0;
    }
    int rc = im_validate_safe_path(node->path, sizeof(node->path) - 1u, true);
    if (rc != 0) {
        im_set_diag(err, err_cap, name);
        return rc;
    }
    return 0;
}

int dijun_im_config_validate(const DijunImConfig *cfg, char *err, size_t err_cap)
{
    if (!cfg) {
        im_set_diag(err, err_cap, "null config");
        return -EINVAL;
    }
    if (cfg->abi_version != DIJUN_IM_ABI_VERSION) {
        im_set_diag(err, err_cap, "abi_version mismatch");
        return -EINVAL;
    }
    if (cfg->min_screen_off_sec == 0u || cfg->min_screen_off_sec > 86400u) {
        im_set_diag(err, err_cap, "min_screen_off_sec out of [1,86400]");
        return -EINVAL;
    }
    if (cfg->min_battery_pct < 20 || cfg->min_battery_pct > 100) {
        im_set_diag(err, err_cap, "min_battery_pct out of [20,100]");
        return -EINVAL;
    }
    if (cfg->max_batt_temp_tenth_c < 200 || cfg->max_batt_temp_tenth_c > 480) {
        im_set_diag(err, err_cap, "max_batt_temp_tenth_c out of [200,480]");
        return -EINVAL;
    }
    if (cfg->max_board_temp_tenth_c < 250 || cfg->max_board_temp_tenth_c > 550) {
        im_set_diag(err, err_cap, "max_board_temp_tenth_c out of [250,550]");
        return -EINVAL;
    }
    if (cfg->max_load_x100 == 0u || cfg->max_load_x100 > 3200u) {
        im_set_diag(err, err_cap, "max_load_x100 out of [1,3200]");
        return -EINVAL;
    }
    if (cfg->cooldown_sec > 604800u || cfg->abort_backoff_sec > 86400u) {
        im_set_diag(err, err_cap, "cooldown/backoff out of bounds");
        return -EINVAL;
    }
    if (cfg->max_stage_run_sec == 0u || cfg->max_stage_run_sec > 3600u) {
        im_set_diag(err, err_cap, "max_stage_run_sec out of [1,3600]");
        return -EINVAL;
    }
    if (cfg->poll_interval_ms < 10u || cfg->poll_interval_ms > 60000u) {
        im_set_diag(err, err_cap, "poll_interval_ms out of [10,60000]");
        return -EINVAL;
    }
    if (cfg->fbo_min_frag_pct > 100u || cfg->fbo_max_life_used_pct > 100u) {
        im_set_diag(err, err_cap, "fbo health pct out of [0,100]");
        return -EINVAL;
    }
    if (cfg->prefetch_max_bytes > (256u * 1024u * 1024u) ||
        cfg->prefetch_max_file_bytes > cfg->prefetch_max_bytes) {
        im_set_diag(err, err_cap, "prefetch budget invalid");
        return -EINVAL;
    }
    if (cfg->sysroot[0] != '\0') {
        int rc = im_validate_safe_path(cfg->sysroot, sizeof(cfg->sysroot) - 1u, true);
        if (rc != 0) {
            im_set_diag(err, err_cap, "invalid sysroot");
            return rc;
        }
    }
    int rc = im_validate_socket_path(cfg->socket_path);
    if (rc != 0) {
        im_set_diag(err, err_cap, "invalid socket_path");
        return rc;
    }
    rc = im_validate_safe_path(cfg->state_path, sizeof(cfg->state_path) - 1u, true);
    if (rc != 0) {
        im_set_diag(err, err_cap, "invalid state_path");
        return rc;
    }
    if ((rc = validate_opt_node(&cfg->fbo_support_node, "invalid fbo_support_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_version_node, "invalid fbo_version_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_prog_node, "invalid fbo_prog_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_exe_thresh_node, "invalid fbo_exe_thresh_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_lr_list_node, "invalid fbo_lr_list_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_trigger_node, "invalid fbo_trigger_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_frag_node, "invalid fbo_frag_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->fbo_life_node, "invalid fbo_life_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->cld_trigger_node, "invalid cld_trigger_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->cld_status_node, "invalid cld_status_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->cld_req_stat_node, "invalid cld_req_stat_path", err, err_cap)) != 0 ||
        (rc = validate_opt_node(&cfg->antiaging_trigger_node, "invalid antiaging_trigger_path", err, err_cap)) != 0) {
        return rc;
    }
    /* P1-2: unconditionally reject perf/thermal/charger forbidden domains and enforce UFS write allowlist */
    if (im_is_forbidden_write_path(cfg->state_path)) {
        im_set_diag(err, err_cap, "state_path in forbidden domain");
        return -EACCES;
    }
    if (cfg->fbo_trigger_node.path[0] != '\0' &&
        !im_is_allowed_ufs_write_path(cfg->fbo_trigger_node.path)) {
        im_set_diag(err, err_cap, "fbo_trigger_path outside UFS allowlist");
        return -EACCES;
    }
    if (cfg->cld_trigger_node.path[0] != '\0' &&
        !im_is_allowed_ufs_write_path(cfg->cld_trigger_node.path)) {
        im_set_diag(err, err_cap, "cld_trigger_path outside UFS allowlist");
        return -EACCES;
    }
    if (cfg->antiaging_trigger_node.path[0] != '\0' &&
        im_is_forbidden_write_path(cfg->antiaging_trigger_node.path)) {
        im_set_diag(err, err_cap, "antiaging_trigger_path in forbidden domain");
        return -EACCES;
    }
    if (cfg->prefetch_path_count > DIJUN_IM_MAX_PREFETCH_PATHS) {
        im_set_diag(err, err_cap, "prefetch_path_count exceeded");
        return -EINVAL;
    }
    if (cfg->prefetch_path_count > 0u) {
        rc = im_validate_safe_path(cfg->prefetch_root, sizeof(cfg->prefetch_root) - 1u, true);
        if (rc != 0) {
            im_set_diag(err, err_cap, "invalid prefetch_root");
            return rc;
        }
        for (uint32_t i = 0u; i < cfg->prefetch_path_count; ++i) {
            rc = im_validate_safe_path(cfg->prefetch_paths[i],
                                       sizeof(cfg->prefetch_paths[i]) - 1u, false);
            if (rc != 0) {
                im_set_diag(err, err_cap, "invalid prefetch_allow entry");
                return rc;
            }
        }
    }
    return 0;
}

static void trim_ws(const char *src, size_t len, const char **out_s, size_t *out_len)
{
    size_t s = 0u;
    size_t e = len;
    while (s < e && (src[s] == ' ' || src[s] == '\t')) {
        ++s;
    }
    while (e > s && (src[e - 1u] == ' ' || src[e - 1u] == '\t')) {
        --e;
    }
    *out_s = src + s;
    *out_len = e - s;
}

static int apply_kv(DijunImConfig *cfg, const char *k, size_t klen,
                    const char *v, size_t vlen, char *err, size_t err_cap)
{
    uint64_t uv = 0u;
    int64_t iv = 0;
    bool bv = false;
    int rc = 0;

    if (klen == 0u) {
        im_set_diag(err, err_cap, "empty key");
        return -EINVAL;
    }
    if (im_has_ctrl_chars(k, klen) || im_has_ctrl_chars(v, vlen)) {
        im_set_diag(err, err_cap, "control char in config entry");
        return -EINVAL;
    }

#define KEY_EQ(lit) (klen == (sizeof(lit) - 1u) && memcmp(k, (lit), sizeof(lit) - 1u) == 0)

    if (KEY_EQ("min_screen_off_sec") || KEY_EQ("dijun.idle_maintd.min_screen_off_sec")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad min_screen_off_sec"); return -EINVAL; }
        cfg->min_screen_off_sec = (uint32_t)uv;
    } else if (KEY_EQ("min_battery_pct") || KEY_EQ("dijun.idle_maintd.min_battery_pct")) {
        rc = im_parse_i64_strict(v, vlen, &iv);
        if (rc != 0 || iv < 0 || iv > 100) { im_set_diag(err, err_cap, "bad min_battery_pct"); return -EINVAL; }
        cfg->min_battery_pct = (int32_t)iv;
    } else if (KEY_EQ("max_batt_temp_tenth_c") || KEY_EQ("dijun.idle_maintd.max_batt_temp_tc")) {
        rc = im_parse_i64_strict(v, vlen, &iv);
        if (rc != 0 || iv < 0 || iv > 1000) { im_set_diag(err, err_cap, "bad max_batt_temp_tenth_c"); return -EINVAL; }
        cfg->max_batt_temp_tenth_c = (int32_t)iv;
    } else if (KEY_EQ("max_board_temp_tenth_c") || KEY_EQ("dijun.idle_maintd.max_board_temp_tc")) {
        rc = im_parse_i64_strict(v, vlen, &iv);
        if (rc != 0 || iv < 0 || iv > 1000) { im_set_diag(err, err_cap, "bad max_board_temp_tenth_c"); return -EINVAL; }
        cfg->max_board_temp_tenth_c = (int32_t)iv;
    } else if (KEY_EQ("max_load_x100") || KEY_EQ("dijun.idle_maintd.max_load_x100")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad max_load_x100"); return -EINVAL; }
        cfg->max_load_x100 = (uint32_t)uv;
    } else if (KEY_EQ("cooldown_sec") || KEY_EQ("dijun.idle_maintd.cooldown_sec")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad cooldown_sec"); return -EINVAL; }
        cfg->cooldown_sec = (uint32_t)uv;
    } else if (KEY_EQ("abort_backoff_sec") || KEY_EQ("dijun.idle_maintd.abort_backoff_sec")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad abort_backoff_sec"); return -EINVAL; }
        cfg->abort_backoff_sec = (uint32_t)uv;
    } else if (KEY_EQ("max_stage_run_sec")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad max_stage_run_sec"); return -EINVAL; }
        cfg->max_stage_run_sec = (uint32_t)uv;
    } else if (KEY_EQ("poll_interval_ms")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad poll_interval_ms"); return -EINVAL; }
        cfg->poll_interval_ms = (uint32_t)uv;
    } else if (KEY_EQ("fbo_min_frag_pct")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > 100u) { im_set_diag(err, err_cap, "bad fbo_min_frag_pct"); return -EINVAL; }
        cfg->fbo_min_frag_pct = (uint32_t)uv;
    } else if (KEY_EQ("fbo_max_life_used_pct")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > 100u) { im_set_diag(err, err_cap, "bad fbo_max_life_used_pct"); return -EINVAL; }
        cfg->fbo_max_life_used_pct = (uint32_t)uv;
    } else if (KEY_EQ("prefetch_max_bytes") || KEY_EQ("dijun.idle_maintd.prefetch_max_bytes")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad prefetch_max_bytes"); return -EINVAL; }
        cfg->prefetch_max_bytes = (uint32_t)uv;
    } else if (KEY_EQ("prefetch_max_file_bytes")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad prefetch_max_file_bytes"); return -EINVAL; }
        cfg->prefetch_max_file_bytes = (uint32_t)uv;
    } else if (KEY_EQ("privileged_uid")) {
        rc = im_parse_u64_strict(v, vlen, &uv);
        if (rc != 0 || uv > UINT32_MAX) { im_set_diag(err, err_cap, "bad privileged_uid"); return -EINVAL; }
        cfg->privileged_uid = (uint32_t)uv;
    } else if (KEY_EQ("allow_unprivileged_status")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad allow_unprivileged_status"); return -EINVAL; }
        cfg->allow_unprivileged_status = bv;
    } else if (KEY_EQ("enable_fbo") || KEY_EQ("persist.dijun.idle_maintd.enable_fbo")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad enable_fbo"); return -EINVAL; }
        cfg->enable_fbo = bv;
    } else if (KEY_EQ("enable_cld") || KEY_EQ("persist.dijun.idle_maintd.enable_cld")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad enable_cld"); return -EINVAL; }
        cfg->enable_cld = bv;
    } else if (KEY_EQ("enable_antiaging_model") || KEY_EQ("persist.dijun.idle_maintd.enable_antiaging")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad enable_antiaging_model"); return -EINVAL; }
        cfg->enable_antiaging_model = bv;
    } else if (KEY_EQ("enable_antiaging_hw_trigger")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad enable_antiaging_hw_trigger"); return -EINVAL; }
        cfg->enable_antiaging_hw_trigger = bv;
    } else if (KEY_EQ("enable_prefetch") || KEY_EQ("persist.dijun.idle_maintd.enable_prefetch")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad enable_prefetch"); return -EINVAL; }
        cfg->enable_prefetch = bv;
    } else if (KEY_EQ("persist.dijun.idle_maintd.enable") || KEY_EQ("dijun.idle_maintd.trigger")) {
        /* Valid init.para control keys; ignored by core policy parser */
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad init control param"); return -EINVAL; }
    } else if (KEY_EQ("sysroot")) {
        rc = im_copy_slice(cfg->sysroot, sizeof(cfg->sysroot), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "sysroot too long"); return rc; }
    } else if (KEY_EQ("socket_path")) {
        rc = im_copy_slice(cfg->socket_path, sizeof(cfg->socket_path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "socket_path too long"); return rc; }
    } else if (KEY_EQ("state_path")) {
        rc = im_copy_slice(cfg->state_path, sizeof(cfg->state_path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "state_path too long"); return rc; }
    } else if (KEY_EQ("fbo_support_path")) {
        rc = im_copy_slice(cfg->fbo_support_node.path, sizeof(cfg->fbo_support_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_support_path too long"); return rc; }
    } else if (KEY_EQ("fbo_version_path")) {
        rc = im_copy_slice(cfg->fbo_version_node.path, sizeof(cfg->fbo_version_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_version_path too long"); return rc; }
    } else if (KEY_EQ("fbo_trigger_path")) {
        rc = im_copy_slice(cfg->fbo_trigger_node.path, sizeof(cfg->fbo_trigger_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_trigger_path too long"); return rc; }
    } else if (KEY_EQ("fbo_verified_from_device") || KEY_EQ("dijun.idle_maintd.fbo_verified")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad fbo_verified_from_device"); return -EINVAL; }
        cfg->fbo_trigger_node.verified_from_device = bv;
    } else if (KEY_EQ("fbo_frag_path")) {
        rc = im_copy_slice(cfg->fbo_frag_node.path, sizeof(cfg->fbo_frag_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_frag_path too long"); return rc; }
    } else if (KEY_EQ("fbo_frag_verified")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad fbo_frag_verified"); return -EINVAL; }
        cfg->fbo_frag_node.verified_from_device = bv;
    } else if (KEY_EQ("fbo_life_path")) {
        rc = im_copy_slice(cfg->fbo_life_node.path, sizeof(cfg->fbo_life_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_life_path too long"); return rc; }
    } else if (KEY_EQ("fbo_life_verified")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad fbo_life_verified"); return -EINVAL; }
        cfg->fbo_life_node.verified_from_device = bv;
    } else if (KEY_EQ("cld_trigger_path")) {
        rc = im_copy_slice(cfg->cld_trigger_node.path, sizeof(cfg->cld_trigger_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "cld_trigger_path too long"); return rc; }
    } else if (KEY_EQ("cld_verified_from_device") || KEY_EQ("dijun.idle_maintd.cld_verified")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad cld_verified_from_device"); return -EINVAL; }
        cfg->cld_trigger_node.verified_from_device = bv;
    } else if (KEY_EQ("cld_status_path")) {
        rc = im_copy_slice(cfg->cld_status_node.path, sizeof(cfg->cld_status_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "cld_status_path too long"); return rc; }
    } else if (KEY_EQ("cld_req_stat_path")) {
        rc = im_copy_slice(cfg->cld_req_stat_node.path, sizeof(cfg->cld_req_stat_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "cld_req_stat_path too long"); return rc; }
    } else if (KEY_EQ("fbo_prog_path")) {
        rc = im_copy_slice(cfg->fbo_prog_node.path, sizeof(cfg->fbo_prog_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_prog_path too long"); return rc; }
    } else if (KEY_EQ("fbo_exe_thresh_path")) {
        rc = im_copy_slice(cfg->fbo_exe_thresh_node.path, sizeof(cfg->fbo_exe_thresh_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_exe_thresh_path too long"); return rc; }
    } else if (KEY_EQ("fbo_lr_list_path")) {
        rc = im_copy_slice(cfg->fbo_lr_list_node.path, sizeof(cfg->fbo_lr_list_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "fbo_lr_list_path too long"); return rc; }
    } else if (KEY_EQ("fbo_require_lr_list_ready")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad fbo_require_lr_list_ready"); return -EINVAL; }
        cfg->fbo_require_lr_list_ready = bv;
    } else if (KEY_EQ("antiaging_trigger_path")) {
        rc = im_copy_slice(cfg->antiaging_trigger_node.path, sizeof(cfg->antiaging_trigger_node.path), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "antiaging_trigger_path too long"); return rc; }
    } else if (KEY_EQ("antiaging_verified_from_device") || KEY_EQ("dijun.idle_maintd.antiaging_verified")) {
        rc = im_parse_bool_strict(v, vlen, &bv);
        if (rc != 0) { im_set_diag(err, err_cap, "bad antiaging_verified_from_device"); return -EINVAL; }
        cfg->antiaging_trigger_node.verified_from_device = bv;
    } else if (KEY_EQ("prefetch_root")) {
        rc = im_copy_slice(cfg->prefetch_root, sizeof(cfg->prefetch_root), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "prefetch_root too long"); return rc; }
    } else if (KEY_EQ("prefetch_allow")) {
        if (cfg->prefetch_path_count >= DIJUN_IM_MAX_PREFETCH_PATHS) {
            im_set_diag(err, err_cap, "too many prefetch_allow entries");
            return -E2BIG;
        }
        uint32_t idx = cfg->prefetch_path_count;
        rc = im_copy_slice(cfg->prefetch_paths[idx], sizeof(cfg->prefetch_paths[idx]), v, vlen);
        if (rc != 0) { im_set_diag(err, err_cap, "prefetch_allow too long"); return rc; }
        cfg->prefetch_path_count++;
    } else {
        im_set_diag(err, err_cap, "unknown config key");
        return -EINVAL;
    }
#undef KEY_EQ
    return 0;
}

int dijun_im_config_parse_buf(const char *buf, size_t len,
                              DijunImConfig *cfg, char *err, size_t err_cap)
{
    if (!buf || !cfg) {
        im_set_diag(err, err_cap, "null argument");
        return -EINVAL;
    }
    if (len > DIJUN_IM_MAX_CONFIG_BYTES) {
        im_set_diag(err, err_cap, "config buffer exceeds max size");
        return -EFBIG;
    }
    if (memchr(buf, '\0', len) != NULL) {
        im_set_diag(err, err_cap, "embedded NUL in config");
        return -EINVAL;
    }

    DijunImConfig tmp = *cfg;
    size_t pos = 0u;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len && buf[nl] != '\n') {
            ++nl;
        }
        size_t line_len = nl - pos;
        if (line_len >= DIJUN_IM_MAX_CONFIG_LINE) {
            im_set_diag(err, err_cap, "config line exceeds max length");
            return -E2BIG;
        }
        const char *line = buf + pos;
        if (memchr(line, '\r', line_len) != NULL) {
            im_set_diag(err, err_cap, "CR char rejected in config");
            return -EINVAL;
        }
        const char *ts = NULL;
        size_t tlen = 0u;
        trim_ws(line, line_len, &ts, &tlen);
        if (tlen > 0u && ts[0] != '#') {
            const char *eq = memchr(ts, '=', tlen);
            if (!eq) {
                im_set_diag(err, err_cap, "missing '=' in config line");
                return -EINVAL;
            }
            const char *ks = NULL;
            size_t klen = 0u;
            const char *vs = NULL;
            size_t vlen = 0u;
            trim_ws(ts, (size_t)(eq - ts), &ks, &klen);
            trim_ws(eq + 1, tlen - (size_t)(eq - ts) - 1u, &vs, &vlen);
            int rc = apply_kv(&tmp, ks, klen, vs, vlen, err, err_cap);
            if (rc != 0) {
                return rc;
            }
        }
        pos = (nl < len) ? (nl + 1u) : len;
    }

    int rc = dijun_im_config_validate(&tmp, err, err_cap);
    if (rc != 0) {
        return rc;
    }
    *cfg = tmp;
    return 0;
}

int dijun_im_config_load_file(const char *path, DijunImConfig *cfg,
                              char *err, size_t err_cap)
{
    if (!path || !cfg) {
        im_set_diag(err, err_cap, "null argument");
        return -EINVAL;
    }
    char buf[DIJUN_IM_MAX_CONFIG_BYTES + 1u];
    size_t n = 0u;
    int rc = im_read_file_exact_no_symlink(path, buf, sizeof(buf), &n);
    if (rc != 0) {
        im_set_diag(err, err_cap, (rc == -EFBIG) ? "config file too large" : "config file open/read failed");
        return rc;
    }
    return dijun_im_config_parse_buf(buf, n, cfg, err, err_cap);
}
