/* SPDX-License-Identifier: Apache-2.0 */
#include "cam_backend_router.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

void r_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

char *r_trim(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') ++s;
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t' || s[n - 1u] == '\r' || s[n - 1u] == '\n')) {
        s[--n] = '\0';
    }
    return s;
}

bool r_path_safe(const char *p)
{
    if (!p || p[0] != '/') return false;
    size_t n = strlen(p);
    if (n == 0u || n >= 256u) return false;
    if (strstr(p, "..") != nullptr) return false;
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = static_cast<unsigned char>(p[i]);
        if (c < 0x20u || c == 0x7fu) return false;
    }
    return true;
}

bool r_parse_bool(const char *v, bool *out)
{
    if (!v || !out) return false;
    if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0) {
        *out = false;
        return true;
    }
    return false;
}

bool r_parse_u32(const char *v, uint32_t lo, uint32_t hi, uint32_t *out)
{
    if (!v || !v[0] || !out) return false;
    for (const char *p = v; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
    }
    errno = 0;
    char *end = nullptr;
    unsigned long n = strtoul(v, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    if (n < static_cast<unsigned long>(lo) || n > static_cast<unsigned long>(hi)) return false;
    *out = static_cast<uint32_t>(n);
    return true;
}

bool is_known_provider_conf_key(const char *k)
{
    static const char *const kAllowed[] = {
        "enable",
        "backend_mode",
        "binderfs_mount_dir",
        "isolate_mount_ns",
        "control_sock_path",
        "provider_bin",
        "servicemanager_bin",
        "vndservicemanager_bin",
        "allocator_bin",
        "gcb_bin",
        "aidlbgservice_bin",
        "postprocservice_bin",
        "hal_core_so",
        "mialgo_so",
        "mivi_plugins_dir",
        "mivi_suite_dir",
        "require_mivi_plugins",
        "require_bgservice_probe",
        "require_postproc_probe",
        "require_gcb_probe",
        "min_mivi_plugin_count",
        "min_suite_count",
        "idle_timeout_ms",
        "idle_peer_timeout_ms",
        "start_timeout_ms",
        "stop_grace_ms",
        "probe_interval_ms",
        "backoff_base_ms",
        "backoff_max_ms",
    };
    for (size_t i = 0u; i < sizeof(kAllowed) / sizeof(kAllowed[0]); ++i) {
        if (strcmp(k, kAllowed[i]) == 0) return true;
    }
    return false;
}

} // namespace

CamBackendRouter::CamBackendRouter()
    : decision_(DIJUN_CAM_ROUTE_DECISION_UNSET),
      config_loaded_(false),
      config_err_(0),
      fail_closed_reject_count_(0u),
      highres_gpm_upscale_supported_(false)
{
    pthread_mutex_init(&status_mu_, nullptr);
    memset(&cfg_, 0, sizeof(cfg_));
    cfg_.enable = true;
    cfg_.backend_mode = DIJUN_CAM_CONF_MODE_AIDL_DUAL;
    cfg_.isolate_mount_ns = true;
    r_copy_str(cfg_.binderfs_mount_dir, sizeof(cfg_.binderfs_mount_dir), "/dev/cam_binderfs");
    r_copy_str(cfg_.control_sock_path, sizeof(cfg_.control_sock_path), DIJUN_AIDL_DEFAULT_PROV_SOCK);
    cfg_.start_timeout_ms = 12000u;
    r_copy_str(reason_, sizeof(reason_), "router_uninitialized");
    r_copy_str(truth_override_path_, sizeof(truth_override_path_), DIJUN_AIDL_OVERRIDE_TRUTH_CONF);
    r_copy_str(truth_default_path_, sizeof(truth_default_path_), DIJUN_AIDL_DEFAULT_TRUTH_CONF);
}

CamBackendRouter::~CamBackendRouter()
{
    Shutdown();
    pthread_mutex_destroy(&status_mu_);
}

const char *CamBackendRouter::DecisionName(uint32_t decision) noexcept
{
    switch (decision) {
        case DIJUN_CAM_ROUTE_DECISION_UNSET:       return "UNSET";
        case DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE: return "AIDL_ACTIVE";
        case DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED: return "AIDL_FAILED";
        default:                                   return "UNKNOWN";
    }
}

const char *CamBackendRouter::ConfModeName(uint32_t mode) noexcept
{
    switch (mode) {
        case DIJUN_CAM_CONF_MODE_AIDL_DUAL:  return "aidl_dual";
        case DIJUN_CAM_CONF_MODE_AIDL_ONLY:  return "aidl_only";
        default:                             return "unknown";
    }
}

int CamBackendRouter::LoadConfigFile(const char *conf_path)
{
    if (!conf_path || !conf_path[0] || !r_path_safe(conf_path)) {
        config_err_ = -EINVAL;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), "invalid_conf_path");
        return -EINVAL;
    }

    int fd = open(conf_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int e = -errno;
        config_err_ = e;
        if (e != -ENOENT) {
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
            ++fail_closed_reject_count_;
            r_copy_str(reason_, sizeof(reason_), "conf_open_failed_or_symlink");
        }
        return e;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 65536) {
        close(fd);
        config_err_ = -EINVAL;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), "conf_not_regular_file");
        return -EINVAL;
    }

    char *buf = static_cast<char *>(malloc(static_cast<size_t>(st.st_size) + 1u));
    if (!buf) {
        close(fd);
        config_err_ = -ENOMEM;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        return -ENOMEM;
    }
    size_t got = 0u;
    while (got < static_cast<size_t>(st.st_size)) {
        ssize_t n = read(fd, buf + got, static_cast<size_t>(st.st_size) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            free(buf);
            close(fd);
            config_err_ = e;
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
            return e;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    buf[got] = '\0';

    if (memchr(buf, '\0', got) != nullptr) {
        free(buf);
        config_err_ = -EINVAL;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), "conf_embedded_nul_rejected");
        return -EINVAL;
    }

    struct dijun_cam_router_config tmp{};
    tmp.enable = true;
    tmp.backend_mode = DIJUN_CAM_CONF_MODE_AIDL_DUAL;
    tmp.isolate_mount_ns = true;
    r_copy_str(tmp.binderfs_mount_dir, sizeof(tmp.binderfs_mount_dir), "/dev/cam_binderfs");
    r_copy_str(tmp.control_sock_path, sizeof(tmp.control_sock_path), DIJUN_AIDL_DEFAULT_PROV_SOCK);
    tmp.start_timeout_ms = 12000u;
    r_copy_str(tmp.loaded_path, sizeof(tmp.loaded_path), conf_path);

    auto reject_conf = [&](const char *rsn) -> int {
        free(buf);
        config_err_ = -EINVAL;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), rsn);
        return -EINVAL;
    };

    char *p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *line = r_trim(p);
        if (line[0] && line[0] != '#') {
            char *eq = strchr(line, '=');
            if (!eq) return reject_conf("conf_malformed_line");
            *eq = '\0';
            char *k = r_trim(line);
            char *v = r_trim(eq + 1);
            if (!is_known_provider_conf_key(k)) {
                return reject_conf("conf_unknown_key_fail_closed");
            }
            if (strcmp(k, "enable") == 0) {
                if (!r_parse_bool(v, &tmp.enable)) return reject_conf("conf_invalid_enable");
            } else if (strcmp(k, "isolate_mount_ns") == 0) {
                if (!r_parse_bool(v, &tmp.isolate_mount_ns)) return reject_conf("conf_invalid_isolate_mount_ns");
            } else if (strcmp(k, "backend_mode") == 0) {
                if (strcmp(v, "aidl_dual") == 0) tmp.backend_mode = DIJUN_CAM_CONF_MODE_AIDL_DUAL;
                else if (strcmp(v, "aidl_only") == 0) tmp.backend_mode = DIJUN_CAM_CONF_MODE_AIDL_ONLY;
                else return reject_conf("conf_invalid_backend_mode");
            } else if (strcmp(k, "binderfs_mount_dir") == 0) {
                if (!r_path_safe(v)) return reject_conf("conf_invalid_binderfs_dir");
                r_copy_str(tmp.binderfs_mount_dir, sizeof(tmp.binderfs_mount_dir), v);
            } else if (strcmp(k, "control_sock_path") == 0) {
                if (!r_path_safe(v)) return reject_conf("conf_invalid_control_sock");
                r_copy_str(tmp.control_sock_path, sizeof(tmp.control_sock_path), v);
            } else if (strcmp(k, "start_timeout_ms") == 0) {
                if (!r_parse_u32(v, 50u, 60000u, &tmp.start_timeout_ms)) return reject_conf("conf_invalid_start_timeout");
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(buf);

    cfg_ = tmp;
    config_loaded_ = true;
    if (!cfg_.enable) {
        config_err_ = -ECANCELED;
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), "aidl_disabled_fail_closed");
        return -ECANCELED;
    }

    config_err_ = 0;
    decision_ = DIJUN_CAM_ROUTE_DECISION_UNSET;
    r_copy_str(reason_, sizeof(reason_), "aidl_cutover_selected_pending_init");
    return 0;
}

int CamBackendRouter::LoadConfig(const char *override_path, const char *default_path)
{
    const char *ov = override_path ? override_path : DIJUN_CAM_PROV_CONF_OVERRIDE;
    const char *df = default_path ? default_path : DIJUN_CAM_PROV_CONF_DEFAULT;

    if (ov && ov[0]) {
        int rc = LoadConfigFile(ov);
        if (rc == 0) return 0;
        if (rc != -ENOENT) {
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
            if (config_err_ == 0) config_err_ = rc;
            r_copy_str(reason_, sizeof(reason_),
                       (rc == -ECANCELED) ? "override_conf_disabled_fail_closed"
                                          : "override_conf_corrupt_fail_closed");
            return rc;
        }
    }
    int rc = LoadConfigFile(df);
    if (rc != 0) {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_),
                   (rc == -ENOENT) ? "conf_absent_fail_closed"
                                   : ((rc == -ECANCELED) ? "default_conf_disabled_fail_closed"
                                                         : "default_conf_corrupt_fail_closed"));
    }
    return rc;
}

bool CamBackendRouter::ShouldUseAidl() const noexcept
{
    return true;
}

void CamBackendRouter::SetTruthDictPaths(const char *truth_override_path, const char *truth_default_path)
{
    if (truth_override_path && truth_override_path[0]) {
        r_copy_str(truth_override_path_, sizeof(truth_override_path_), truth_override_path);
    }
    if (truth_default_path && truth_default_path[0]) {
        r_copy_str(truth_default_path_, sizeof(truth_default_path_), truth_default_path);
    }
}

int CamBackendRouter::InitAidlStandby(const char *truth_override_path, const char *truth_default_path)
{
    if (config_err_ != 0 || !cfg_.enable) {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        (void)WriteDiagFile();
        return config_err_ ? config_err_ : -ECANCELED;
    }

    if (truth_override_path && truth_override_path[0]) {
        r_copy_str(truth_override_path_, sizeof(truth_override_path_), truth_override_path);
    }
    if (truth_default_path && truth_default_path[0]) {
        r_copy_str(truth_default_path_, sizeof(truth_default_path_), truth_default_path);
    }

    struct dijun_aidl_backend_cfg bcfg{};
    Os4AidlHalBackend::InitDefaultConfig(&bcfg);
    r_copy_str(bcfg.control_sock_path, sizeof(bcfg.control_sock_path), cfg_.control_sock_path);
    snprintf(bcfg.binder_dev_path, sizeof(bcfg.binder_dev_path), "%s/binder", cfg_.binderfs_mount_dir);
    r_copy_str(bcfg.truth_dict_override_path, sizeof(bcfg.truth_dict_override_path), truth_override_path_);
    r_copy_str(bcfg.truth_dict_path, sizeof(bcfg.truth_dict_path), truth_default_path_);
    {
        const uint32_t base_start_ms = cfg_.start_timeout_ms ? cfg_.start_timeout_ms : 12000u;
        bcfg.lease_timeout_ms = base_start_ms + 1000u;
    }
    bcfg.allow_sat_0x9002 = true;
    bcfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported_;

    int rc = aidl_.ConfigureStandby(&bcfg);
    pthread_mutex_lock(&status_mu_);
    if (rc == 0) {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
        r_copy_str(reason_, sizeof(reason_), "aidl_dual_standby_0_resident");
    } else {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        r_copy_str(reason_, sizeof(reason_), "aidl_standby_failed_fail_closed");
    }
    pthread_mutex_unlock(&status_mu_);
    (void)WriteDiagFile();
    return rc;
}

int CamBackendRouter::EnsureAidlReady()
{
    pthread_mutex_lock(&status_mu_);
    const int32_t cerr = config_err_;
    const bool en = cfg_.enable;
    if (cerr != 0 || !en) {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        pthread_mutex_unlock(&status_mu_);
        (void)WriteDiagFile();
        return cerr ? cerr : -ECANCELED;
    }
    pthread_mutex_unlock(&status_mu_);
    struct dijun_aidl_backend_diag before{};
    aidl_.GetDiag(&before);
    int rc = 0;
    if (before.state == DIJUN_AIDL_STATE_UNINIT) {
        rc = InitAidlBackend();
    } else {
        rc = aidl_.EnsureReady();
        if (rc == 0) {
            pthread_mutex_lock(&status_mu_);
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
            r_copy_str(reason_, sizeof(reason_), "aidl_dual_active_sat_0x9002_ready");
            pthread_mutex_unlock(&status_mu_);
        } else if (rc == -ECANCELED) {
            pthread_mutex_lock(&status_mu_);
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
            r_copy_str(reason_, sizeof(reason_), "aidl_dual_standby_0_resident");
            pthread_mutex_unlock(&status_mu_);
        } else {
            struct dijun_aidl_backend_diag ad{};
            aidl_.GetDiag(&ad);
            pthread_mutex_lock(&status_mu_);
            decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
            ++fail_closed_reject_count_;
            snprintf(reason_, sizeof(reason_), "aidl_ensure_ready_failed_fail_closed:%s:%s",
                     dijun_aidl_stage_name(ad.fail_stage),
                     ad.reason[0] ? ad.reason : "unknown");
            pthread_mutex_unlock(&status_mu_);
        }
        (void)WriteDiagFile();
    }
    return rc;
}

int CamBackendRouter::ReleaseIdleLease()
{
    int rc = aidl_.ReleaseIdleLease();
    pthread_mutex_lock(&status_mu_);
    if (rc == 0 && decision_ != DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED) {
        r_copy_str(reason_, sizeof(reason_), "aidl_idle_lease_released_0_resident");
    } else if (rc == -EBUSY && decision_ != DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED) {
        r_copy_str(reason_, sizeof(reason_), "aidl_idle_reclaim_deferred_active_dps");
    }
    pthread_mutex_unlock(&status_mu_);
    (void)WriteDiagFile();
    return rc;
}

uint32_t CamBackendRouter::ActiveDpsJobCount()
{
    return aidl_.ActiveDpsJobCount();
}

int CamBackendRouter::InitAidlBackend(const char *truth_override_path, const char *truth_default_path)
{
    if (config_err_ != 0 || !cfg_.enable) {
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        (void)WriteDiagFile();
        return config_err_ ? config_err_ : -ECANCELED;
    }

    if (truth_override_path && truth_override_path[0]) {
        r_copy_str(truth_override_path_, sizeof(truth_override_path_), truth_override_path);
    }
    if (truth_default_path && truth_default_path[0]) {
        r_copy_str(truth_default_path_, sizeof(truth_default_path_), truth_default_path);
    }

    struct dijun_aidl_backend_cfg bcfg{};
    Os4AidlHalBackend::InitDefaultConfig(&bcfg);
    r_copy_str(bcfg.control_sock_path, sizeof(bcfg.control_sock_path), cfg_.control_sock_path);
    snprintf(bcfg.binder_dev_path, sizeof(bcfg.binder_dev_path), "%s/binder", cfg_.binderfs_mount_dir);
    r_copy_str(bcfg.truth_dict_override_path, sizeof(bcfg.truth_dict_override_path), truth_override_path_);
    r_copy_str(bcfg.truth_dict_path, sizeof(bcfg.truth_dict_path), truth_default_path_);
    {
        const uint32_t base_start_ms = cfg_.start_timeout_ms ? cfg_.start_timeout_ms : 12000u;
        bcfg.lease_timeout_ms = base_start_ms + 1000u;
    }
    bcfg.allow_sat_0x9002 = true;
    bcfg.highres_gpm_upscale_supported = highres_gpm_upscale_supported_;

    int rc = aidl_.Init(&bcfg);
    if (rc == -ECANCELED) {
        pthread_mutex_lock(&status_mu_);
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
        r_copy_str(reason_, sizeof(reason_), "aidl_dual_standby_0_resident");
        pthread_mutex_unlock(&status_mu_);
        (void)WriteDiagFile();
        return rc;
    }
    if (rc != 0) {
        struct dijun_aidl_backend_diag ad{};
        aidl_.GetDiag(&ad);
        pthread_mutex_lock(&status_mu_);
        decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++fail_closed_reject_count_;
        snprintf(reason_, sizeof(reason_), "aidl_init_failed_fail_closed:%s:%s",
                 dijun_aidl_stage_name(ad.fail_stage),
                 ad.reason[0] ? ad.reason : "unknown");
        pthread_mutex_unlock(&status_mu_);
        (void)WriteDiagFile();
        return rc;
    }

    pthread_mutex_lock(&status_mu_);
    decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
    r_copy_str(reason_, sizeof(reason_), "aidl_dual_active_sat_0x9002_ready");
    pthread_mutex_unlock(&status_mu_);
    (void)WriteDiagFile();
    return 0;
}

void CamBackendRouter::Shutdown()
{
    aidl_.Shutdown();
}

int CamBackendRouter::SubmitHfrFrameBatch(
    uint32_t base_frame_number,
    int32_t stream_id,
    const int *dmabuf_fds,
    uint32_t batch_count,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    int32_t hal_format,
    uint32_t target_fps,
    const struct dijun_cam_settings *settings,
    uint32_t *out_num_processed,
    uint32_t wait_timeout_ms)
{
    int rc = aidl_.SubmitConstrainedHighSpeedBatch(
        base_frame_number, stream_id, dmabuf_fds, batch_count,
        width, height, stride, hal_format, target_fps, settings,
        out_num_processed, wait_timeout_ms);
    (void)WriteDiagFile();
    return rc;
}

void CamBackendRouter::GetStatus(struct dijun_cam_router_status *out) const
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&status_mu_);
    out->decision = decision_;
    out->config_loaded = config_loaded_;
    out->config_err = config_err_;
    out->config_enable = cfg_.enable;
    out->config_backend_mode = cfg_.backend_mode;
    out->silent_fallback_allowed = false;
    out->fail_closed_reject_count = fail_closed_reject_count_;
    r_copy_str(out->config_path, sizeof(out->config_path), cfg_.loaded_path);
    r_copy_str(out->reason, sizeof(out->reason), reason_);
    pthread_mutex_unlock(&status_mu_);
    aidl_.GetDiag(&out->aidl_diag);
}

size_t CamBackendRouter::FormatStatusText(char *buf, size_t cap) const
{
    if (!buf || cap == 0u) return 0u;
    struct dijun_cam_router_status st{};
    GetStatus(&st);
    int n = snprintf(
        buf, cap,
        "router_decision=%s\n"
        "config_path=%s\n"
        "config_enable=%u\n"
        "config_backend_mode=%s\n"
        "config_err=%d\n"
        "silent_fallback_allowed=0\n"
        "fail_closed_reject_count=%u\n"
        "router_reason=%s\n",
        DecisionName(st.decision),
        st.config_path[0] ? st.config_path : "none",
        st.config_enable ? 1u : 0u,
        ConfModeName(st.config_backend_mode),
        st.config_err,
        st.fail_closed_reject_count,
        st.reason[0] ? st.reason : "none");
    if (n <= 0) return 0u;
    size_t pos = (static_cast<size_t>(n) < cap) ? static_cast<size_t>(n) : (cap - 1u);
    if (pos + 1u < cap) {
        pos += aidl_.FormatDiagSummary(buf + pos, cap - pos);
    }
    return pos;
}

bool CamBackendRouter::WriteDiagFile(const char *path) const
{
    const char *dst = path;
    if (!dst || !dst[0]) {
        const char *env_p = getenv("DIJUN_CAM_AIDL_DIAG_PATH");
        dst = (env_p && env_p[0]) ? env_p : DIJUN_CAM_AIDL_DIAG_PATH;
    }
    char text[2048];
    const size_t len = FormatStatusText(text, sizeof(text));
    if (len == 0u) return false;
    return dijun_cam_atomic_write_ro_0644(dst, text, len, nullptr);
}

/* ==================== DijunCamServerCore C-Style Ops Bridge ==================== */

int CamBackendRouter::OpsInit(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    return self ? self->InitAidlBackend() : -EINVAL;
}

int CamBackendRouter::OpsInitStandby(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    return self ? self->InitAidlStandby() : -EINVAL;
}

int CamBackendRouter::OpsEnsureReady(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    return self ? self->EnsureAidlReady() : -EINVAL;
}

int CamBackendRouter::OpsReleaseIdleLease(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    return self ? self->ReleaseIdleLease() : -EINVAL;
}

void CamBackendRouter::OpsShutdown(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (self) self->Shutdown();
}

uint32_t CamBackendRouter::OpsEnumSensors(
    void *ctx,
    struct dijun_cam_sensor_desc *out_descs,
    uint32_t max_descs)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return 0u;
    return self->aidl_.PopulateSensorDescs(out_descs, max_descs);
}

void CamBackendRouter::OpsFillHalStatus(void *ctx, struct dijun_os4_hal_status *out)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self || !out) return;
    self->aidl_.FillHalStatus(out);
    pthread_mutex_lock(&self->status_mu_);
    if (self->decision_ == DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED) {
        out->backend = DIJUN_CAM_BACKEND_DEGRADED_SW;
        out->provider_loaded = 0u;
        r_copy_str(out->reason, sizeof(out->reason), self->reason_);
    }
    pthread_mutex_unlock(&self->status_mu_);
}

int CamBackendRouter::OpsConfigureStream(
    void *ctx,
    uint32_t sensor_id,
    uint32_t preview_w,
    uint32_t preview_h,
    uint32_t preview_wire_fmt,
    uint32_t capture_w,
    uint32_t capture_h,
    const struct dijun_cam_settings *settings)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    const bool is_video = settings && (settings->operation_mode == 2u || settings->operation_mode == 6u ||
                                       settings->operation_mode == 9u || settings->operation_mode == 12u ||
                                       settings->operation_mode == 13u || settings->operation_mode == 20u ||
                                       settings->operation_mode == 24u || settings->capture_intent == 3u ||
                                       settings->hfr_slmt_mode >= 1u);
    const bool hdr_p010 = (preview_wire_fmt == DIJUN_CAM_WIRE_FMT_P010) ||
                          (settings && (settings->hdr_vivid_enable != 0u || settings->spatial_dap_vision_mode != 0u));
    const int32_t ohos_fmt = hdr_p010 ? 35 : 24;
    uint32_t eff_op_mode = settings ? settings->operation_mode : 0u;
    int32_t eff_fmin = settings ? settings->fps_min : 0;
    int32_t eff_fmax = settings ? settings->fps_max : 0;
    if (settings && settings->hfr_slmt_mode >= 1u) {
        const int32_t hfr_fps = (settings->hfr_slmt_mode >= 2u) ? 240 : 120;
        if (eff_op_mode != 6u && eff_op_mode != 13u) {
            eff_op_mode = 13u; /* OHOS_OP_MODE_HIGH_FRAME_RATE */
        }
        if (eff_fmax < hfr_fps) {
            eff_fmin = hfr_fps;
            eff_fmax = hfr_fps;
        }
    }
    const uint8_t eff_ultraraw = settings ? settings->ultraraw_mode : 0u;
    const bool eff_raw16 = settings && (settings->raw_dng_requested != 0u || eff_ultraraw != 0u);
    struct dijun_aidl_hal_stream_info hinfo[DIJUN_AIDL_MAX_STREAMS];
    size_t hcnt = 0u;
    int rc = self->aidl_.ConfigureStreams(
        sensor_id,
        preview_w,
        preview_h,
        ohos_fmt,
        is_video ? preview_w : 0u,
        is_video ? preview_h : 0u,
        is_video ? ohos_fmt : 0,
        capture_w,
        capture_h,
        eff_op_mode,
        hdr_p010,
        hinfo,
        DIJUN_AIDL_MAX_STREAMS,
        &hcnt,
        eff_raw16,
        eff_fmin,
        eff_fmax,
        eff_ultraraw);
    (void)self->WriteDiagFile();
    return rc;
}

int CamBackendRouter::OpsStopStream(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    int rc = self->aidl_.FlushAndCloseSession();
    (void)self->WriteDiagFile();
    return rc;
}

int CamBackendRouter::OpsRouteZoom(
    void *ctx,
    uint32_t logical_zoom_x100,
    uint32_t op_mode,
    uint32_t *out_physical_sid,
    uint32_t *out_rel_zoom_x100)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    return self->aidl_.RouteZoom(logical_zoom_x100, op_mode, out_physical_sid, out_rel_zoom_x100);
}

int CamBackendRouter::OpsRouteZoomForSensor(
    void *ctx,
    uint32_t base_sensor_id,
    uint32_t logical_zoom_x100,
    uint32_t op_mode,
    uint32_t *out_physical_sid,
    uint32_t *out_rel_zoom_x100)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    return self->aidl_.RouteZoomForSensor(
        base_sensor_id, logical_zoom_x100, op_mode, out_physical_sid, out_rel_zoom_x100);
}

int CamBackendRouter::OpsUpdateSettings(void *ctx, const struct dijun_cam_settings *settings)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    return self->aidl_.UpdateSettings(settings);
}

int CamBackendRouter::OpsSubmitFrame(
    void *ctx,
    int32_t stream_id,
    const struct dijun_isp_render_params *params,
    int dmabuf_fd,
    const struct dijun_cam_settings *settings)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    const uint32_t fn = params ? params->frame_number : 0u;
    const uint32_t w = params ? params->width : 0u;
    const uint32_t h = params ? params->height : 0u;
    const uint32_t stride = params ? params->stride : 0u;
    const int32_t hal_fmt = (params && params->want_p010 != 0u)
                                ? DIJUN_HAL_PIXEL_FMT_YCBCR_P010
                                : DIJUN_HAL_PIXEL_FMT_YCBCR_420_888;
    const int32_t eff_sid = (stream_id > 0) ? stream_id : DIJUN_AIDL_STREAM_PREVIEW;
    uint32_t processed = 0u;
    int rc = 0;
    const bool is_hfr_video_req =
        (eff_sid == DIJUN_AIDL_STREAM_VIDEO) &&
        self->aidl_.IsConstrainedHighSpeedActive() &&
        settings &&
        (settings->operation_mode == 6u || settings->operation_mode == 13u || settings->hfr_slmt_mode >= 1u);
    const uint32_t diag_stride =
        (eff_sid == DIJUN_AIDL_STREAM_VIDEO && settings && settings->fps_max >= 50) ? 180u : 30u;
    if (is_hfr_video_req) {
        /* b000046-r3 P0-B: Default SlowMo HFR to 120fps whenever 0x0001 is active (never
         * drop to 0 when upstream settings carried stale Photo fps_max=30), and enable
         * overlapping double-buffered 4-frame batch pipelining to eliminate the 4-frame stall. */
        const uint32_t target_fps =
            (settings->hfr_slmt_mode >= 2u || settings->fps_max >= 240) ? 240u : 120u;
        rc = self->aidl_.SubmitConstrainedHighSpeedFrame(
            fn, eff_sid, dmabuf_fd, w, h, stride, hal_fmt,
            target_fps, settings, &processed, DIJUN_AIDL_DEFAULT_FRAME_WAIT_MS,
            /*allow_pipeline_overlap=*/true);
        if (rc != 0 || fn <= 2u || (fn % diag_stride) == 0u) {
            (void)self->WriteDiagFile();
        }
        return rc;
    }
    rc = self->aidl_.SubmitCaptureRequestEx(
        fn, eff_sid, dmabuf_fd, w, h, stride, hal_fmt, settings, 0u, &processed);
    if (rc != 0 || fn <= 2u || (fn % diag_stride) == 0u) {
        (void)self->WriteDiagFile();
    }
    return rc;
}

int CamBackendRouter::OpsCaptureStillV2(
    void *ctx,
    uint32_t still_kind,
    const struct dijun_isp_render_params *params,
    int dmabuf_fd,
    uint8_t *mapped_buf,
    size_t buf_bytes,
    uint32_t flash_flags,
    const struct dijun_cam_settings *settings,
    uint32_t *out_raw_w,
    uint32_t *out_raw_h,
    uint8_t *out_raw_cfa,
    float out_cc_gains[4],
    uint8_t *out_cc_valid,
    struct dijun_flash_converge_stats *out_fstats,
    size_t *out_blob_jpeg_len)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    int rc = self->aidl_.CaptureStill(
        still_kind, params, dmabuf_fd, mapped_buf, buf_bytes, flash_flags, settings,
        out_raw_w, out_raw_h, out_raw_cfa, out_cc_gains, out_cc_valid, out_fstats, out_blob_jpeg_len);
    (void)self->WriteDiagFile();
    return rc;
}

int CamBackendRouter::OpsCaptureStill(
    void *ctx,
    uint32_t still_kind,
    const struct dijun_isp_render_params *params,
    int dmabuf_fd,
    uint8_t *mapped_buf,
    size_t buf_bytes,
    uint32_t flash_flags,
    const struct dijun_cam_settings *settings,
    uint32_t *out_raw_w,
    uint32_t *out_raw_h,
    uint8_t *out_raw_cfa,
    float out_cc_gains[4],
    uint8_t *out_cc_valid,
    struct dijun_flash_converge_stats *out_fstats)
{
    return OpsCaptureStillV2(
        ctx, still_kind, params, dmabuf_fd, mapped_buf, buf_bytes, flash_flags, settings,
        out_raw_w, out_raw_h, out_raw_cfa, out_cc_gains, out_cc_valid, out_fstats, nullptr);
}

void CamBackendRouter::OpsGetLatestHwMeta(void *ctx, struct dijun_hw_result_meta *out)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self || !out) return;
    self->aidl_.GetLatestHwMeta(out);
}

void CamBackendRouter::OpsFillHwDiag(void *ctx, struct dijun_os4_hw_diag *out)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self || !out) return;
    self->aidl_.FillHwDiag(out);
}

int CamBackendRouter::OpsYieldForRouteB(void *ctx, uint32_t max_budget_ms, uint64_t *out_elapsed_us)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    int rc = self->aidl_.YieldForRouteB(max_budget_ms, out_elapsed_us);
    (void)self->WriteDiagFile();
    return rc;
}

int CamBackendRouter::OpsReacquireAfterRouteB(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    int rc = self->aidl_.ReacquireAfterRouteB();
    pthread_mutex_lock(&self->status_mu_);
    if (rc == 0) {
        self->decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
        r_copy_str(self->reason_, sizeof(self->reason_), "aidl_reacquired_after_route_b");
    } else if (rc == -ECANCELED) {
        self->decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_ACTIVE;
        r_copy_str(self->reason_, sizeof(self->reason_), "aidl_dual_standby_0_resident");
    } else {
        self->decision_ = DIJUN_CAM_ROUTE_DECISION_AIDL_FAILED;
        ++self->fail_closed_reject_count_;
        r_copy_str(self->reason_, sizeof(self->reason_), "aidl_reacquire_failed_fail_closed");
    }
    pthread_mutex_unlock(&self->status_mu_);
    (void)self->WriteDiagFile();
    return rc;
}

size_t CamBackendRouter::OpsFormatSummary(void *ctx, char *buf, size_t cap)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return 0u;
    return self->FormatStatusText(buf, cap);
}

bool CamBackendRouter::OpsIsTransportDead(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return false;
    return self->aidl_.IsTransportDeadFast();
}

uint32_t CamBackendRouter::OpsActiveDpsJobs(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return 0u;
    return self->ActiveDpsJobCount();
}

void CamBackendRouter::OpsCancelWarmup(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (self) self->aidl_.CancelPendingAcquire();
}

void CamBackendRouter::OpsClearCancelWarmup(void *ctx)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (self) self->aidl_.ClearCancelPendingAcquire();
}

int CamBackendRouter::OpsPrewarmProvider(
    void *ctx,
    uint32_t ttl_ms,
    const char *tag,
    uint32_t *out_clamped_ttl_ms,
    uint32_t *out_state_code,
    uint32_t *out_prewarm_flag)
{
    auto *self = static_cast<CamBackendRouter *>(ctx);
    if (!self) return -EINVAL;
    return self->aidl_.PrewarmProvider(ttl_ms, tag, out_clamped_ttl_ms, out_state_code, out_prewarm_flag);
}

const struct DijunCamAidlOps *CamBackendRouter::ServerOps() noexcept
{
    static const struct DijunCamAidlOps kOps = {
        &CamBackendRouter::OpsInit,
        &CamBackendRouter::OpsInitStandby,
        &CamBackendRouter::OpsEnsureReady,
        &CamBackendRouter::OpsReleaseIdleLease,
        &CamBackendRouter::OpsShutdown,
        &CamBackendRouter::OpsEnumSensors,
        &CamBackendRouter::OpsFillHalStatus,
        &CamBackendRouter::OpsConfigureStream,
        &CamBackendRouter::OpsStopStream,
        &CamBackendRouter::OpsRouteZoom,
        &CamBackendRouter::OpsSubmitFrame,
        &CamBackendRouter::OpsCaptureStill,
        &CamBackendRouter::OpsGetLatestHwMeta,
        &CamBackendRouter::OpsFillHwDiag,
        &CamBackendRouter::OpsYieldForRouteB,
        &CamBackendRouter::OpsReacquireAfterRouteB,
        &CamBackendRouter::OpsFormatSummary,
        &CamBackendRouter::OpsRouteZoomForSensor,
        &CamBackendRouter::OpsUpdateSettings,
        &CamBackendRouter::OpsCaptureStillV2,
        &CamBackendRouter::OpsIsTransportDead,
        &CamBackendRouter::OpsActiveDpsJobs,
        &CamBackendRouter::OpsCancelWarmup,
        &CamBackendRouter::OpsClearCancelWarmup,
        &CamBackendRouter::OpsPrewarmProvider,
    };
    return &kOps;
}
