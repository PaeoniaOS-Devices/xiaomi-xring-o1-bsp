/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define IM_PREFETCH_CHUNK_BYTES (16u * 1024u)

static bool fbo_prog_state_is_valid(uint32_t state)
{
    return state <= DIJUN_IM_FBO_PROG_MAX_VALID || state == DIJUN_IM_FBO_PROG_DONE_ALT;
}

static bool fbo_prog_state_is_idle(uint32_t state)
{
    /* JEDEC UFS 4.0 JESD220F bFBOProgressState: 0=idle, 2=analysis done, 4=opt done, 0xFF=done alt */
    return state == DIJUN_IM_FBO_PROG_IDLE ||
           state == DIJUN_IM_FBO_PROG_ANALYSIS_DONE ||
           state == DIJUN_IM_FBO_PROG_OPT_DONE ||
           state == DIJUN_IM_FBO_PROG_DONE_ALT;
}

static int check_trigger_preflight(const char *full, const char *missing_diag,
                                   const char *perm_diag, char *diag, size_t diag_cap)
{
    struct stat st;
    if (lstat(full, &st) != 0) {
        int err = errno;
        if (err == ENOENT) {
            im_set_diag(diag, diag_cap, missing_diag);
            return -ENOENT;
        }
        im_set_diag(diag, diag_cap, perm_diag);
        return -err;
    }
    if (S_ISLNK(st.st_mode)) {
        im_set_diag(diag, diag_cap, "trigger_symlink_rejected");
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        im_set_diag(diag, diag_cap, "trigger_not_regular_file");
        return -EINVAL;
    }
    if (access(full, W_OK) != 0) {
        int err = errno;
        im_set_diag(diag, diag_cap, perm_diag);
        return -err;
    }
    return 0;
}

static bool probe_fbo_lr_list_prepared(const char *sysroot)
{
    char frag_full[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(sysroot, DIJUN_IM_UFS_FBO_FRAG_PATH,
                             frag_full, sizeof(frag_full)) != 0) {
        return false;
    }
    int fd = -1;
    if (im_open_reg_leaf_ro(frag_full, &fd) != 0) {
        return false;
    }
    char buf[64];
    ssize_t n = -1;
    do {
        n = read(fd, buf, sizeof(buf));
    } while (n < 0 && errno == EINTR);
    im_close_fd(&fd);
    if (n <= 0) {
        return false;
    }
    for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\r' && buf[i] != '\n') {
            return true;
        }
    }
    return false;
}

int dijun_im_adapter_run_fbo(const DijunImConfig *cfg,
                             const DijunImTelemetry *tel,
                             char *diag, size_t diag_cap)
{
    if (!cfg || !tel) {
        im_set_diag(diag, diag_cap, "fbo:null_arg");
        return -EINVAL;
    }
    if (!cfg->enable_fbo) {
        im_set_diag(diag, diag_cap, "fbo:disabled");
        return 0;
    }
    if (!cfg->fbo_trigger_node.verified_from_device ||
        cfg->fbo_trigger_node.path[0] == '\0') {
        im_set_diag(diag, diag_cap,
                    "fbo:unverified_node fail_closed; set fbo_trigger_path and fbo_verified_from_device=true");
        return -ENOTSUP;
    }
    if (!tel->fbo_supported) {
        im_set_diag(diag, diag_cap, "fbo:hardware_unsupported");
        return -ENOTSUP;
    }
    if (tel->ufs_life_valid && tel->ufs_life_used_pct > cfg->fbo_max_life_used_pct) {
        im_set_diag(diag, diag_cap, "fbo:skipped_life_used_over_threshold");
        return -EDQUOT;
    }
    if (tel->ufs_frag_valid && tel->ufs_frag_pct < cfg->fbo_min_frag_pct) {
        im_set_diag(diag, diag_cap, "fbo:skipped_frag_below_threshold");
        return 0;
    }

    if (!im_is_allowed_ufs_write_path(cfg->fbo_trigger_node.path)) {
        im_set_diag(diag, diag_cap, "fbo:trigger_path_forbidden_or_outside_ufs_allowlist");
        return -EACCES;
    }

    char full[DIJUN_IM_PATH_MAX * 2u];
    int rc = im_join_sysroot_path(cfg->sysroot, cfg->fbo_trigger_node.path,
                                  full, sizeof(full));
    if (rc != 0) {
        im_set_diag(diag, diag_cap, "fbo:invalid_trigger_path");
        return rc;
    }
    /* Existence + symlink + 0200 owner writability preflight (never escalate uid/caps) */
    rc = check_trigger_preflight(full, "fbo:node_missing_runtime_guard",
                                 "fbo:trigger_not_writable_check_owner_0200", diag, diag_cap);
    if (rc != 0) {
        return rc;
    }

    /* Fail-Closed runtime progress-state guard: never blind-write on read error or illegal attr */
    uint32_t prog_val = tel->fbo_prog_state;
    if (!tel->fbo_prog_valid) {
        if (cfg->fbo_prog_node.path[0] == '\0') {
            im_set_diag(diag, diag_cap, "fbo:prog_state_node_missing_fail_closed");
            return -EPROTO;
        }
        char prog_full[DIJUN_IM_PATH_MAX * 2u];
        int64_t pv = -1;
        int jrc = im_join_sysroot_path(cfg->sysroot, cfg->fbo_prog_node.path,
                                       prog_full, sizeof(prog_full));
        if (jrc != 0) {
            im_set_diag(diag, diag_cap, "fbo:prog_state_path_invalid_fail_closed");
            return -EPROTO;
        }
        int prc = im_read_first_line_i64(prog_full, &pv);
        if (prc != 0) {
            im_set_diag(diag, diag_cap, "fbo:prog_state_read_failed_fail_closed");
            return (prc == -EINVAL || prc == -ENOENT) ? -EPROTO : prc;
        }
        if (pv < 0 || pv > 0xFF) {
            im_set_diag(diag, diag_cap, "fbo:prog_state_protocol_error");
            return -EPROTO;
        }
        prog_val = (uint32_t)pv;
    }
    if (!fbo_prog_state_is_valid(prog_val)) {
        im_set_diag(diag, diag_cap, "fbo:prog_state_illegal_value");
        return -EPROTO;
    }
    if (!fbo_prog_state_is_idle(prog_val)) {
        im_set_diag(diag, diag_cap, "fbo:busy_already_running");
        return -EBUSY;
    }

    /* fbo_send_lr_list readiness precondition (xr_fbo_read_frag_level requires last_lr_count > 0) */
    if (cfg->fbo_require_lr_list_ready && !tel->fbo_lr_list_ready) {
        if (cfg->fbo_lr_list_node.path[0] == '\0' || !probe_fbo_lr_list_prepared(cfg->sysroot)) {
            im_set_diag(diag, diag_cap, "fbo:lr_list_not_prepared_run_fbo_send_lr_list_first");
            return -EAGAIN;
        }
    }

    /* Runtime existence + O_NOFOLLOW + S_ISREG write guard (zero blind writes) */
    rc = im_write_node_exact(full, "1\n", 2u);
    if (rc == -ENOENT) {
        im_set_diag(diag, diag_cap, "fbo:node_missing_runtime_guard");
        return rc;
    }
    if (rc != 0) {
        im_set_diag(diag, diag_cap, "fbo:trigger_write_failed");
        return rc;
    }
    im_set_diag(diag, diag_cap, "fbo:triggered_ok");
    return 0;
}

void dijun_im_adapter_rollback_fbo(const DijunImConfig *cfg)
{
    if (!cfg || !cfg->fbo_trigger_node.verified_from_device ||
        cfg->fbo_trigger_node.path[0] == '\0') {
        return;
    }
    if (cfg->fbo_trigger_node.path[0] == '\0' ||
        !im_is_allowed_ufs_write_path(cfg->fbo_trigger_node.path)) {
        return;
    }
    char full[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(cfg->sysroot, cfg->fbo_trigger_node.path,
                             full, sizeof(full)) == 0) {
        (void)im_write_node_exact(full, "0\n", 2u);
    }
}

int dijun_im_adapter_run_cld(const DijunImConfig *cfg,
                             const DijunImTelemetry *tel,
                             char *diag, size_t diag_cap)
{
    if (!cfg || !tel) {
        im_set_diag(diag, diag_cap, "cld:null_arg");
        return -EINVAL;
    }
    if (!cfg->enable_cld) {
        im_set_diag(diag, diag_cap, "cld:disabled");
        return 0;
    }
    if (!cfg->cld_trigger_node.verified_from_device ||
        cfg->cld_trigger_node.path[0] == '\0') {
        im_set_diag(diag, diag_cap,
                    "cld:unverified_node fail_closed; verify cld_aidl-service backing sysfs/ioctl on device before setting cld_verified_from_device=true");
        return -ENOTSUP;
    }
    if (tel->ufs_life_valid && tel->ufs_life_used_pct > cfg->fbo_max_life_used_pct) {
        im_set_diag(diag, diag_cap, "cld:skipped_life_used_over_threshold");
        return -EDQUOT;
    }

    if (!im_is_allowed_ufs_write_path(cfg->cld_trigger_node.path)) {
        im_set_diag(diag, diag_cap, "cld:trigger_path_forbidden_or_outside_ufs_allowlist");
        return -EACCES;
    }
    char full[DIJUN_IM_PATH_MAX * 2u];
    int rc = im_join_sysroot_path(cfg->sysroot, cfg->cld_trigger_node.path,
                                  full, sizeof(full));
    if (rc != 0) {
        im_set_diag(diag, diag_cap, "cld:invalid_trigger_path");
        return rc;
    }
    /* Existence check first: 6.18.67-4k xr_ufs.ko lacks ufscld -> clean -ENOENT skip */
    rc = check_trigger_preflight(full, "cld:node_absent_in_618_xr_ufs awaiting_ufscld_port",
                                 "cld:trigger_not_writable_check_owner", diag, diag_cap);
    if (rc != 0) {
        return rc;
    }

    /* Fail-Closed runtime CLD status guard: never blind-write on read error/non-numeric/fatal */
    uint32_t cld_st = tel->cld_op_status;
    if (!tel->cld_op_valid) {
        if (cfg->cld_status_node.path[0] == '\0') {
            im_set_diag(diag, diag_cap, "cld:status_node_missing_fail_closed");
            return -EPROTO;
        }
        char st_full[DIJUN_IM_PATH_MAX * 2u];
        int64_t sv = -1;
        int jrc = im_join_sysroot_path(cfg->sysroot, cfg->cld_status_node.path,
                                       st_full, sizeof(st_full));
        if (jrc != 0) {
            im_set_diag(diag, diag_cap, "cld:status_path_invalid_fail_closed");
            return -EPROTO;
        }
        int src = im_read_first_line_i64(st_full, &sv);
        if (src != 0) {
            im_set_diag(diag, diag_cap, "cld:status_read_failed_fail_closed");
            return (src == -EINVAL || src == -ENOENT) ? -EPROTO : src;
        }
        if (sv < 0 || sv > (int64_t)DIJUN_IM_CLD_OPER_FATAL_ERR) {
            im_set_diag(diag, diag_cap, "cld:status_out_of_range_fail_closed");
            return -EPROTO;
        }
        cld_st = (uint32_t)sv;
    }
    if (cld_st > DIJUN_IM_CLD_OPER_FATAL_ERR) {
        im_set_diag(diag, diag_cap, "cld:status_out_of_range_fail_closed");
        return -EPROTO;
    }
    if (cld_st == DIJUN_IM_CLD_OPER_NOT_SUPPORTED) {
        im_set_diag(diag, diag_cap, "cld:status_not_supported");
        return -ENOTSUP;
    }
    if (cld_st == DIJUN_IM_CLD_OPER_PROCESSING) {
        im_set_diag(diag, diag_cap, "cld:busy_already_processing");
        return -EBUSY;
    }
    if (cld_st == DIJUN_IM_CLD_OPER_FATAL_ERR) {
        im_set_diag(diag, diag_cap, "cld:status_fatal_err_fail_closed");
        return -EPROTO;
    }

    rc = im_write_node_exact(full, "1\n", 2u);
    if (rc == -ENOENT) {
        im_set_diag(diag, diag_cap, "cld:node_absent_in_618_xr_ufs awaiting_ufscld_port");
        return rc;
    }
    if (rc != 0) {
        im_set_diag(diag, diag_cap, "cld:trigger_write_failed");
        return rc;
    }
    im_set_diag(diag, diag_cap, "cld:triggered_ok");
    return 0;
}

void dijun_im_adapter_rollback_cld(const DijunImConfig *cfg)
{
    if (!cfg || !cfg->cld_trigger_node.verified_from_device ||
        cfg->cld_trigger_node.path[0] == '\0') {
        return;
    }
    if (cfg->cld_trigger_node.path[0] == '\0' ||
        !im_is_allowed_ufs_write_path(cfg->cld_trigger_node.path)) {
        return;
    }
    char full[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(cfg->sysroot, cfg->cld_trigger_node.path,
                             full, sizeof(full)) == 0) {
        (void)im_write_node_exact(full, "0\n", 2u);
    }
}

void im_adapter_rollback_antiaging_internal(const DijunImConfig *cfg)
{
    if (!cfg || !cfg->enable_antiaging_hw_trigger ||
        !cfg->antiaging_trigger_node.verified_from_device ||
        cfg->antiaging_trigger_node.path[0] == '\0') {
        return;
    }
    char full[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(cfg->sysroot, cfg->antiaging_trigger_node.path,
                             full, sizeof(full)) == 0) {
        (void)im_write_node_exact(full, "0\n", 2u);
    }
}

int dijun_im_adapter_run_antiaging(const DijunImConfig *cfg,
                                   const DijunImTelemetry *tel,
                                   DijunImAntiAgingModel *model,
                                   char *diag, size_t diag_cap)
{
    if (!cfg || !tel || !model) {
        im_set_diag(diag, diag_cap, "antiaging:null_arg");
        return -EINVAL;
    }
    if (!cfg->enable_antiaging_model && !cfg->enable_antiaging_hw_trigger) {
        im_set_diag(diag, diag_cap, "antiaging:disabled");
        return 0;
    }

    /* Strictly read-only modeling: computes advisory cap without touching charger/thermal sysfs */
    if (tel->soh_pct > 0) {
        model->soh_pct = tel->soh_pct;
    }
    if (tel->cycle_count_valid) {
        model->cycle_count = tel->cycle_count;
    }
    if (tel->batt_temp_valid && tel->batt_temp_tenth_c >= 360) {
        if (model->high_temp_samples < UINT32_MAX) {
            model->high_temp_samples++;
        }
    }
    if (tel->battery_pct >= 85 && tel->charging) {
        if (model->high_soc_samples < UINT32_MAX) {
            model->high_soc_samples++;
        }
    }

    int32_t rec = 100;
    if ((model->soh_pct > 0 && model->soh_pct <= 80) || model->cycle_count >= 1000) {
        rec = 80;
    } else if ((model->soh_pct > 0 && model->soh_pct <= 85) || model->cycle_count >= 600 ||
               model->high_temp_samples >= 10u) {
        rec = 85;
    } else if ((model->soh_pct > 0 && model->soh_pct <= 92) || model->cycle_count >= 300 ||
               model->high_soc_samples >= 20u) {
        rec = 90;
    }
    model->recommended_charge_cap_pct = rec;
    model->hw_trigger_attempted = false;
    model->hw_trigger_rc = 0;

    if (cfg->enable_antiaging_hw_trigger) {
        model->hw_trigger_attempted = true;
        if (!cfg->antiaging_trigger_node.verified_from_device ||
            cfg->antiaging_trigger_node.path[0] == '\0') {
            model->hw_trigger_rc = -ENOTSUP;
            im_set_diag(diag, diag_cap,
                        "antiaging:model_ok hw_trigger_ro_ssot fail_closed; OS4 IBatteryAntiAging CMD_SET_SMART_FV writes xm_power owned by thermd/battery-hdi");
            return -ENOTSUP;
        }
        if (im_is_forbidden_write_path(cfg->antiaging_trigger_node.path)) {
            model->hw_trigger_rc = -EACCES;
            im_set_diag(diag, diag_cap, "antiaging:trigger_path_forbidden");
            return -EACCES;
        }
        char full[DIJUN_IM_PATH_MAX * 2u];
        int rc = im_join_sysroot_path(cfg->sysroot, cfg->antiaging_trigger_node.path,
                                      full, sizeof(full));
        if (rc != 0) {
            model->hw_trigger_rc = rc;
            im_set_diag(diag, diag_cap, "antiaging:invalid_trigger_path");
            return rc;
        }
        char payload[16];
        int plen = snprintf(payload, sizeof(payload), "%d\n", (int)rec);
        if (plen <= 0 || plen >= (int)sizeof(payload)) {
            model->hw_trigger_rc = -EINVAL;
            return -EINVAL;
        }
        rc = im_write_node_exact(full, payload, (size_t)plen);
        model->hw_trigger_rc = rc;
        if (rc != 0) {
            im_set_diag(diag, diag_cap, "antiaging:trigger_write_failed");
            return rc;
        }
    }

    char msg[128];
    (void)snprintf(msg, sizeof(msg),
                   "antiaging:model_ro_ok soh=%d cycle=%d rec_cap=%d",
                   (int)model->soh_pct, (int)model->cycle_count, (int)rec);
    im_set_diag(diag, diag_cap, msg);
    return 0;
}

int dijun_im_adapter_run_prefetch(const DijunImConfig *cfg,
                                  bool (*should_abort)(void *abort_ctx),
                                  void *abort_ctx,
                                  uint64_t *out_bytes,
                                  char *diag, size_t diag_cap)
{
    if (!cfg) {
        im_set_diag(diag, diag_cap, "prefetch:null_cfg");
        return -EINVAL;
    }
    if (out_bytes) {
        *out_bytes = 0u;
    }
    if (!cfg->enable_prefetch) {
        im_set_diag(diag, diag_cap, "prefetch:disabled");
        return 0;
    }
    if (cfg->prefetch_path_count > DIJUN_IM_MAX_PREFETCH_PATHS) {
        im_set_diag(diag, diag_cap, "prefetch:path_count_out_of_bounds");
        return -EINVAL;
    }
    if (cfg->prefetch_max_bytes > (256u * 1024u * 1024u) ||
        cfg->prefetch_max_file_bytes > cfg->prefetch_max_bytes) {
        im_set_diag(diag, diag_cap, "prefetch:budget_invalid");
        return -EINVAL;
    }
    if (cfg->prefetch_path_count == 0u) {
        im_set_diag(diag, diag_cap, "prefetch:allowlist_empty_skip");
        return 0;
    }

    uint8_t *chunk = (uint8_t *)malloc(IM_PREFETCH_CHUNK_BYTES);
    if (!chunk) {
        im_set_diag(diag, diag_cap, "prefetch:oom");
        return -ENOMEM;
    }
    uint64_t total_read = 0u;
    int first_err = 0;

    for (uint32_t i = 0u; i < cfg->prefetch_path_count; ++i) {
        if (should_abort && should_abort(abort_ctx)) {
            free(chunk);
            if (out_bytes) {
                *out_bytes = total_read;
            }
            im_set_diag(diag, diag_cap, "prefetch:aborted_preempted");
            return -ECANCELED;
        }
        if (total_read >= (uint64_t)cfg->prefetch_max_bytes) {
            break;
        }

        int fd = -1;
        uint64_t fsize = 0u;
        int rc = im_open_reg_no_symlink_chain_ro(cfg->prefetch_root,
                                                 cfg->prefetch_paths[i],
                                                 &fd, &fsize);
        if (rc != 0) {
            if (first_err == 0) {
                first_err = rc;
            }
            if (rc == -ELOOP || rc == -ENOTDIR || rc == -EISDIR || rc == -EINVAL || rc == -ENAMETOOLONG) {
                free(chunk);
                im_set_diag(diag, diag_cap, "prefetch:rejected_unsafe_path");
                if (out_bytes) {
                    *out_bytes = total_read;
                }
                return rc;
            }
            continue;
        }

        uint64_t budget_left = (uint64_t)cfg->prefetch_max_bytes - total_read;
        uint64_t file_cap = (uint64_t)cfg->prefetch_max_file_bytes;
        uint64_t target = (fsize < file_cap) ? fsize : file_cap;
        if (budget_left < target) {
            target = budget_left;
        }

#if defined(POSIX_FADV_WILLNEED)
        if (target > 0u) {
            (void)posix_fadvise(fd, 0, (off_t)target, POSIX_FADV_WILLNEED);
        }
#endif

        uint64_t file_read = 0u;
        while (file_read < target) {
            if (should_abort && should_abort(abort_ctx)) {
                im_close_fd(&fd);
                free(chunk);
                if (out_bytes) {
                    *out_bytes = total_read;
                }
                im_set_diag(diag, diag_cap, "prefetch:aborted_mid_file");
                return -ECANCELED;
            }
            uint64_t rem = target - file_read;
            size_t want = (rem < IM_PREFETCH_CHUNK_BYTES) ? (size_t)rem : IM_PREFETCH_CHUNK_BYTES;
            ssize_t n = read(fd, chunk, want);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (first_err == 0) {
                    first_err = -errno;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            file_read += (uint64_t)n;
            total_read = im_sat_add_u64(total_read, (uint64_t)n);
        }
        im_close_fd(&fd);
    }

    free(chunk);

    if (out_bytes) {
        *out_bytes = total_read;
    }
    if (first_err != 0 && total_read == 0u) {
        im_set_diag(diag, diag_cap, "prefetch:entry_error");
        return first_err;
    }
    im_set_diag(diag, diag_cap, "prefetch:ok");
    return 0;
}
