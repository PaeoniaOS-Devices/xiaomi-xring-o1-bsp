/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod11_w3_drm.cpp - MOD11-W3 (#11.5 ClearKey 1.1 Triple-Interlock)
 * 3-Mode Host Verification Suite (Normal / ASan+UBSan+LSan / TSan):
 *   - Cold-boot GetMediaKeySystemDescription() BEFORE any IsSupported() call returns
 *     ("org.w3.clearkey", "e2719d58-a985-b3c9-781a-b030af78d30e")
 *   - Cold-boot CreateMediaKeySystem() succeeds without prior thread-local match
 *   - com.wiseplay.drm returns false in < 0.05ms and NEVER poisons ClearKey creation
 *   - 16-thread concurrent cross-query stress (WisePlay + ClearKey + Description + Create)
 *     with 0 data race and fd_delta == 0
 *   - drm_plugin_lazyloding.cfg restores ["wiseplay_service"].
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../include/dijun_drm_hdi_v1_1.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace DrmV10 = OHOS::HDI::Drm::V1_0;
namespace DrmV11 = OHOS::HDI::Drm::V1_1;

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
    if (argc < 3) {
        std::fprintf(stderr, "Usage: %s <wiseplay_router_dso> <lazyloding_cfg>\n", argv[0]);
        return 2;
    }
    int fd0 = CountOpenFds();

    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    check(h != nullptr, "dlopen wiseplay_router_dso");
    if (h) {
        {
            using GetFn = void *(*)();
            auto get_fn = reinterpret_cast<GetFn>(dlsym(h, "MediaKeySystemFactoryImplGetInstance"));
            check(get_fn != nullptr, "dlsym MediaKeySystemFactoryImplGetInstance");
            OHOS::sptr<DrmV11::IMediaKeySystemFactory> fac(
                reinterpret_cast<DrmV11::IMediaKeySystemFactory *>(get_fn()));
            check(fac.GetRefPtr() != nullptr, "factory instance non-null");

            /* Cold-boot check BEFORE any IsMediaKeySystemSupported call */
            std::string dname, duuid;
            check(fac->GetMediaKeySystemDescription(dname, duuid) == 0 &&
                  dname == "org.w3.clearkey" &&
                  duuid == "e2719d58-a985-b3c9-781a-b030af78d30e",
                  "cold-boot GetMediaKeySystemDescription == org.w3.clearkey");

            OHOS::sptr<DrmV10::IMediaKeySystem> cold_mks;
            check(fac->CreateMediaKeySystem(cold_mks) == 0 && cold_mks.GetRefPtr() != nullptr,
                  "cold-boot CreateMediaKeySystem succeeds immediately");
            cold_mks->Destroy();

            /* WisePlay fast-reject < 0.05ms AND does not poison ClearKey */
            bool sup = true;
            auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < 4000; ++i) {
                int32_t rc = fac->IsMediaKeySystemSupported("com.wiseplay.drm", "video/hevc",
                    DrmV10::CONTENT_PROTECTION_LEVEL_UNKNOWN, sup);
                if (rc != 0 || sup) { check(false, "wiseplay must return false"); break; }
            }
            auto t1 = std::chrono::steady_clock::now();
            double avg_ms = std::chrono::duration<double, std::milli>(t1 - t0).count() / 4000.0;
            check(avg_ms < 0.05, "WisePlay fast-reject avg < 0.05ms");

            check(fac->GetMediaKeySystemDescription(dname, duuid) == 0 &&
                  dname == "org.w3.clearkey",
                  "Description still org.w3.clearkey after WisePlay query");
            OHOS::sptr<DrmV10::IMediaKeySystem> post_wp_mks;
            check(fac->CreateMediaKeySystemWithBundleName("com.test.streaming", post_wp_mks) == 0 &&
                  post_wp_mks.GetRefPtr() != nullptr,
                  "CreateMediaKeySystemWithBundleName unaffected by prior WisePlay query");
            post_wp_mks->Destroy();

            /* 16-thread cross-query concurrency stress */
            std::atomic<int> thr_errs{0};
            std::vector<std::thread> threads;
            for (int t = 0; t < 16; ++t) {
                threads.emplace_back([&, t]() {
                    for (int i = 0; i < 150; ++i) {
                        bool s = false;
                        if ((t & 1) == 0) {
                            if (fac->IsMediaKeySystemSupported("com.wiseplay.drm", "video/hevc",
                                DrmV10::CONTENT_PROTECTION_LEVEL_UNKNOWN, s) != 0 || s) {
                                thr_errs.fetch_add(1);
                            }
                        } else {
                            if (fac->IsMediaKeySystemSupported("org.w3.clearkey", "video/mp4",
                                DrmV10::CONTENT_PROTECTION_LEVEL_SW_CRYPTO, s) != 0 || !s) {
                                thr_errs.fetch_add(1);
                            }
                        }
                        std::string n, u;
                        if (fac->GetMediaKeySystemDescription(n, u) != 0 || n != "org.w3.clearkey") {
                            thr_errs.fetch_add(1);
                        }
                        if ((i % 25) == 0) {
                            OHOS::sptr<DrmV10::IMediaKeySystem> m;
                            if (fac->CreateMediaKeySystemWithBundleName("com.stress", m) != 0 || m == nullptr) {
                                thr_errs.fetch_add(1);
                            } else {
                                m->Destroy();
                            }
                        }
                    }
                });
            }
            for (auto &th : threads) th.join();
            check(thr_errs.load() == 0, "16-thread ClearKey+WisePlay concurrent stress zero errors");
        }
        dlclose(h);
    }

    std::string lazy_txt = ReadWholeFile(argv[2]);
    check(lazy_txt.find("\"wiseplay_service\"") != std::string::npos,
          "drm_plugin_lazyloding.cfg restores wiseplay_service");

    int fd1 = CountOpenFds();
    check(fd1 == fd0, "global fd_delta == 0 across MOD11-W3 DRM suite");
    std::printf("SUMMARY suite=mod11_w3_drm checks=%d fails=%d fd_delta=%d status=%s\n",
        g_checks.load(), g_fails.load(), fd1 - fd0, g_fails.load() == 0 ? "PASS" : "FAIL");
    return g_fails.load() == 0 ? 0 : 1;
}
