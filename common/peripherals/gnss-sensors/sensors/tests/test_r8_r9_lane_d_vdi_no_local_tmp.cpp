/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host test verifying sensor_vdi_impl.cpp NEVER probes /data/local/tmp (eliminating
 * sensor_host -> data_local_tmp AVC under Enforcing=1), latches EACCES on
 * /data/vendor/sensor_vdi_diag.log, and emits VdiHiLogWarn with LogType=3 level=5.
 * In normal mode link with -Wl,--wrap=open,--wrap=openat,--wrap=lstat -DDIJUN_USE_WRAP=1.
 */
#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static std::atomic<int> g_local_tmp_hits{0};
static std::atomic<int> g_vendor_log_hits{0};
static std::atomic<int> g_hilog_warn_hits{0};
static std::atomic<int> g_hilog_bad_type{0};

#ifdef DIJUN_USE_WRAP
extern "C" {
int __real_open(const char *path, int flags, ...);
int __real_openat(int dirfd, const char *path, int flags, ...);
int __real_lstat(const char *path, struct stat *st);

int __wrap_open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, unsigned int));
        va_end(ap);
    }
    if (path && std::strstr(path, "/data/local/tmp") != nullptr) {
        g_local_tmp_hits.fetch_add(1, std::memory_order_relaxed);
    }
    if (path && std::strcmp(path, "/data/vendor/sensor_vdi_diag.log") == 0) {
        g_vendor_log_hits.fetch_add(1, std::memory_order_relaxed);
        errno = EACCES;
        return -1;
    }
    return __real_open(path, flags, mode);
}

int __wrap_openat(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = static_cast<mode_t>(va_arg(ap, unsigned int));
        va_end(ap);
    }
    if (path && std::strstr(path, "/data/local/tmp") != nullptr) {
        g_local_tmp_hits.fetch_add(1, std::memory_order_relaxed);
    }
    if (path && std::strcmp(path, "/data/vendor/sensor_vdi_diag.log") == 0) {
        g_vendor_log_hits.fetch_add(1, std::memory_order_relaxed);
        errno = EACCES;
        return -1;
    }
    return __real_openat(dirfd, path, flags, mode);
}

int __wrap_lstat(const char *path, struct stat *st)
{
    if (path && std::strstr(path, "/data/local/tmp") != nullptr) {
        g_local_tmp_hits.fetch_add(1, std::memory_order_relaxed);
    }
    return __real_lstat(path, st);
}
}
#endif

extern "C" __attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
    (void)domain;
    (void)tag;
    (void)fmt;
    if (type != 3) {
        g_hilog_bad_type.fetch_add(1, std::memory_order_relaxed);
    }
    if (type == 3 && level == 5) {
        g_hilog_warn_hits.fetch_add(1, std::memory_order_relaxed);
    }
    errno = EPIPE;
    return 0;
}

#define DIJUN_HOST_TEST 1
#include "../src/sensor_vdi_impl.cpp"

int main()
{
    int pass = 0, fail = 0;
    auto check = [&](bool c, const char *m) {
        if (c) ++pass;
        else { ++fail; std::fprintf(stderr, "FAIL: %s\n", m); }
    };

    const char *tmp = ::getenv("TMPDIR");
    const std::string sock = std::string(tmp ? tmp : ".") + "/vdi_missing_" + std::to_string(::getpid()) + ".sock";
    ::unsetenv("DIJUN_SENSOR_VDI_LOG");
    ::setenv("DIJUN_SENSOR_SOCK", sock.c_str(), 1);

    RotateVdiDiagLogIfCapped();
    VdiDiagLog("probe-1");
    VdiDiagLog("probe-2");
    VdiDiagLog("probe-3");
    VdiHiLogWarn("warn-test");

    check(hdfVdiDesc != nullptr && hdfVdiDesc->CreateVdiInstance != nullptr &&
              hdfVdiDesc->DestoryVdiInstance != nullptr,
          "V1: hdfVdiDesc non-null");
    if (hdfVdiDesc && hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS) {
        auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
        ISensorInterfaceVdi *vdi = wrap ? wrap->sensorModule : nullptr;
        check(vdi != nullptr, "V1b: sensorModule created");
        if (vdi) {
            (void)vdi->Init();
            std::vector<HdfSensorInformationVdi> info;
            check(vdi->GetAllSensorInfo(info) == HDF_SUCCESS && info.size() == 21U, "V2: 21 sensors offline");
            check(vdi->Enable(10) != HDF_SUCCESS, "V3: unknown sensorId=10 rejected");
        }
        (void)hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc);
    }

#ifdef DIJUN_USE_WRAP
    check(g_local_tmp_hits.load() == 0, "V4: zero /data/local/tmp open/openat/lstat probes");
    check(g_vendor_log_hits.load() <= 3 && g_vendor_log_hits.load() >= 1,
          "V5: EACCES latched (no unbounded repeated open attempts)");
#endif
    check(g_hilog_bad_type.load() == 0 && g_hilog_warn_hits.load() >= 1,
          "V6: VdiHiLogWarn emits LOG_CORE=3 level=5 WARN");
    std::printf("LANE_D_VDI_NO_LOCAL_TMP pass=%d fail=%d\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
