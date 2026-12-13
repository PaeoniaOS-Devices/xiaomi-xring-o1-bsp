/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod11_w3_uwb.cpp - MOD11-W3 (#11.5 uwb_host -i 44 + dijun_uwb_bridge Hardening)
 * 3-Mode Host Verification Suite (Normal / ASan+UBSan+LSan / TSan):
 *   - Socket uwb.v1 created strictly with mode 0660 ((st_mode & 0777) == 0660, zero world access)
 *   - Pure blocking poll(-1) idle invariant: 150ms idle consumes < 25ms thread CPU time
 *   - Live UCI Open / GetSupportedUciVersion / SessionInit / SendUciMessage / Close
 *   - uwb_host.cfg uses exact ["-i", "44", "-n", "uwb_host"], ondemand=true, disabled=1, once=1,
 *     zero DAC_OVERRIDE, zero legacy positional "100"
 *   - Strict fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

extern "C" {
#include "../common/dijun_uwb_uci.h"
}
#include "../ohos/iuwb_v1_0.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <pthread.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
    g_checks.fetch_add(1, std::memory_order_relaxed);
    if (!cond) {
        g_fails.fetch_add(1, std::memory_order_relaxed);
        std::fprintf(stderr, "FAIL: %s\n", what);
    }
}

int CountOpenFds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

class MockUwbCb final : public OHOS::HDI::Uwb::V1_0::IUwbCallback {
public:
    std::atomic<int> events{0};
    std::atomic<int> msgs{0};
    int32_t OnUciMessage(const std::vector<uint8_t> &data) override
    {
        (void)data;
        msgs.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    int32_t OnEvent(OHOS::HDI::Uwb::V1_0::UwbEvent ev, OHOS::HDI::Uwb::V1_0::UwbStatus st) override
    {
        (void)ev;
        (void)st;
        events.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
};

struct UwbSrvThreadCtx {
    struct dijun_uwb_server *srv = nullptr;
    std::atomic<int64_t> cpu_ns_after_idle{-1};
    std::atomic<bool> ready{false};
};

void *UwbSrvRunner(void *arg)
{
    auto *ctx = static_cast<UwbSrvThreadCtx *>(arg);
    struct timespec c0{}, c1{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c0);
    ctx->ready.store(true, std::memory_order_release);
    (void)dijun_uwb_server_run(ctx->srv);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
    int64_t diff = (static_cast<int64_t>(c1.tv_sec) - static_cast<int64_t>(c0.tv_sec)) * 1000000000LL +
                   (static_cast<int64_t>(c1.tv_nsec) - static_cast<int64_t>(c0.tv_nsec));
    ctx->cpu_ns_after_idle.store(diff, std::memory_order_release);
    return nullptr;
}

std::string ReadWholeFile(const char *path)
{
    std::ifstream ifs(path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <uwb_host_cfg>\n", argv[0]);
        return 2;
    }
    int fd0 = CountOpenFds();

    const char *env_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    if (!env_tmp || env_tmp[0] != '/') env_tmp = std::getenv("TMPDIR");
    char sock_path[108];
    if (env_tmp && env_tmp[0] == '/') {
        std::snprintf(sock_path, sizeof(sock_path), "%s/u%d.s", env_tmp, static_cast<int>(getpid()));
    } else {
        std::snprintf(sock_path, sizeof(sock_path), "./u%d.s", static_cast<int>(getpid()));
    }
    (void)unlink(sock_path);

    struct dijun_uwb_server_cfg ucfg{};
    ucfg.sock_path = sock_path;
    ucfg.mock_mode = true;
    ucfg.allow_self_uid = true;
    ucfg.failsafe_timeout_ms = 50;

    struct dijun_uwb_server *us = dijun_uwb_server_create(&ucfg);
    check(us != nullptr, "dijun_uwb_server_create");
    if (us) {
        struct stat st{};
        check(stat(sock_path, &st) == 0 && (st.st_mode & 0777) == 0660,
              "uwb.v1 socket strictly mode 0660 (no world access, zero fchmod)");

        UwbSrvThreadCtx sctx;
        sctx.srv = us;
        pthread_t sthr{};
        check(pthread_create(&sthr, nullptr, UwbSrvRunner, &sctx) == 0, "spawn uwb server thread");
        while (!sctx.ready.load(std::memory_order_acquire)) {
            usleep(1000);
        }

        /* 150ms pure idle period to prove poll(-1) zero-CPU spin */
        usleep(150000);

        /* Run full OHOS IUwbInterface HDI round-trip against live uwb.v1 */
        setenv("DIJUN_UWB_SOCK_PATH", sock_path, 1);
        auto *uwb = UwbInterfaceImplGetInstance();
        check(uwb != nullptr, "UwbInterfaceImplGetInstance");
        if (uwb) {
            OHOS::sptr<MockUwbCb> cb = new MockUwbCb();
            check(uwb->Open(cb) == 0, "IUwbInterface::Open");
            int32_t ver = 0;
            check(uwb->GetSupportedUciVersion(ver) == 0 && ver == DIJUN_UWB_UCI_VER_2_0,
                  "IUwbInterface::GetSupportedUciVersion == 0x0200");
            check(uwb->SessionInit(0x11223344) == 0, "IUwbInterface::SessionInit");
            std::vector<uint8_t> cmd = { 0x20, 0x02, 0x00, 0x00 }; /* CORE_GET_DEVICE_INFO */
            check(uwb->SendUciMessage(cmd, static_cast<int32_t>(cmd.size())) == 0,
                  "IUwbInterface::SendUciMessage");
            check(uwb->Close() == 0, "IUwbInterface::Close");
            UwbInterfaceImplRelease(uwb);
        }
        unsetenv("DIJUN_UWB_SOCK_PATH");

        dijun_uwb_server_request_stop(us);
        pthread_join(sthr, nullptr);

        int64_t cpu_ms = sctx.cpu_ns_after_idle.load() / 1000000LL;
        check(cpu_ms < 25, "uwb bridge poll(-1) zero-idle CPU < 25ms");

        dijun_uwb_server_destroy(us);
    }
    (void)unlink(sock_path);

    std::string uwb_cfg_txt = ReadWholeFile(argv[1]);
    check(uwb_cfg_txt.find("\"/vendor/bin/hdf_devhost\", \"-i\", \"44\", \"-n\", \"uwb_host\"") != std::string::npos,
          "uwb_host.cfg uses standard [-i, 44, -n, uwb_host]");
    check(uwb_cfg_txt.find("\"100\"") == std::string::npos &&
          uwb_cfg_txt.find("DAC_OVERRIDE") == std::string::npos,
          "uwb_host.cfg has zero legacy '100' and zero DAC_OVERRIDE");
    check(uwb_cfg_txt.find("\"ondemand\" : true") != std::string::npos &&
          uwb_cfg_txt.find("\"disabled\" : 1") != std::string::npos &&
          uwb_cfg_txt.find("\"once\" : 1") != std::string::npos,
          "uwb_host.cfg enforces zero-resident ondemand+disabled+once");

    int fd1 = CountOpenFds();
    check(fd1 == fd0, "global fd_delta == 0 across MOD11-W3 UWB suite");
    std::printf("SUMMARY suite=mod11_w3_uwb checks=%d fails=%d fd_delta=%d status=%s\n",
        g_checks.load(), g_fails.load(), fd1 - fd0, g_fails.load() == 0 ? "PASS" : "FAIL");
    return g_fails.load() == 0 ? 0 : 1;
}
