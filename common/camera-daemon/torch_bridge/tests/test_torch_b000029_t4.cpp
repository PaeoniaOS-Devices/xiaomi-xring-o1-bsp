/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) regression tests for b000029 Track 4 Item 1:
 *   - DIJUN_TORCH_MIN_SAFE_MA lowered from 45u to 6u (smooth linear 1%-100% => 6-250 mA/ch)
 *   - Hard single-channel ceiling <= 250 mA (never 500u single-channel)
 *   - Zero flat plateau below 42% (level 0.01..0.42 produces strictly monotonic 6..105 mA/ch)
 *   - Sysfs writeback (xrisp_flash_power, xrisp_flash_torch_curr, xrisp_flash_torch_en) +
 *     concurrent TSan safety + zero FD leak.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "../include/dijun_torch_bridge.h"
#include "../src/dijun_torch_core.hpp"

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        std::fprintf(stderr, "[TORCH_T4_FAIL] %s\n", msg);
    }
}

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) return -1;
    int n = 0;
    while (::readdir(d) != nullptr) n++;
    ::closedir(d);
    return n - 3;
}

bool WriteText(const std::string &path, const std::string &text)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t n = ::write(fd, text.data(), text.size());
    ::close(fd);
    return n == static_cast<ssize_t>(text.size());
}

std::string ReadText(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[512] {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1U);
    ::close(fd);
    if (n <= 0) return "";
    return std::string(buf, static_cast<size_t>(n));
}

struct ThreadCtx {
    std::atomic<int> failures { 0 };
};

void *ConcurrentTorchWorker(void *arg)
{
    auto *ctx = static_cast<ThreadCtx *>(arg);
    for (int i = 0; i < 40; ++i) {
        float lvl = static_cast<float>((i * 7) % 100 + 1) / 100.0f;
        uint32_t out_ma = 0U;
        if (dijun_torch_set_level(lvl, &out_ma) != 0) {
            ctx->failures.fetch_add(1, std::memory_order_relaxed);
        }
        if (out_ma < DIJUN_TORCH_MIN_SAFE_MA || out_ma > DIJUN_TORCH_MAX_MA) {
            ctx->failures.fetch_add(1, std::memory_order_relaxed);
        }
        struct dijun_torch_status st {};
        if (dijun_torch_get_status(&st) != 0) {
            ctx->failures.fetch_add(1, std::memory_order_relaxed);
        }
        if (st.current_ma > DIJUN_TORCH_MAX_MA) {
            ctx->failures.fetch_add(1, std::memory_order_relaxed);
        }
        if ((i % 10) == 0) {
            if (dijun_torch_set(0, 0U) != 0) {
                ctx->failures.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    return nullptr;
}

} // namespace

int main()
{
    const char *base_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    std::string tmpl_str = (base_tmp != nullptr && base_tmp[0] == '/')
                               ? (std::string(base_tmp) + "/dijun_torch_t4_XXXXXX")
                               : std::string("./.dijun_torch_t4_XXXXXX");
    std::vector<char> tmpl(tmpl_str.begin(), tmpl_str.end());
    tmpl.push_back('\0');
    char *root_c = ::mkdtemp(tmpl.data());
    Check(root_c != nullptr, "T0: mkdtemp sandbox ok");
    if (root_c == nullptr) return 1;
    const std::string root(root_c);
    const std::string sysfs_dir = root + "/sysfs";
    const std::string lock_path = root + "/torch.lock";
    const std::string log_path = root + "/torch_diag.log";
    (void)::mkdir(sysfs_dir.c_str(), 0755);
    WriteText(sysfs_dir + "/xrisp_flash_power", "0\n");
    WriteText(sysfs_dir + "/xrisp_flash_torch_curr", "0\n");
    WriteText(sysfs_dir + "/xrisp_flash_torch_en", "0\n");

    ::setenv("DIJUN_TORCH_SYSFS_DIR", sysfs_dir.c_str(), 1);
    ::setenv("DIJUN_TORCH_LOCK_PATH", lock_path.c_str(), 1);
    ::setenv("DIJUN_TORCH_DIAG_LOG", log_path.c_str(), 1);

    const int fd_start = CountOpenFds();

    /* 1. Constants & hard single-channel safety invariants */
    Check(DIJUN_TORCH_MIN_SAFE_MA == 6U, "T1a: DIJUN_TORCH_MIN_SAFE_MA == 6u (lowered from 45u)");
    Check(DIJUN_TORCH_MAX_MA == 250U, "T1b: DIJUN_TORCH_MAX_MA == 250u (never 500u single-ch)");
    Check(DIJUN_TORCH_DEFAULT_MA == 59U, "T1c: DIJUN_TORCH_DEFAULT_MA == 59u");
    Check(std::strcmp(dijun_torch_build_tag(), "b000029-t4-torch6-250") == 0, "T1c2: build tag matches");
    Check(dijun_torch::clamp_ma(0U) == DIJUN_TORCH_DEFAULT_MA, "T1d: clamp_ma(0) -> default 59");
    Check(dijun_torch::clamp_ma(1U) == 6U, "T1e: clamp_ma(1) -> 6");
    Check(dijun_torch::clamp_ma(6U) == 6U, "T1f: clamp_ma(6) -> 6");
    Check(dijun_torch::clamp_ma(25U) == 25U, "T1g: clamp_ma(25) -> 25 (no 45mA clamp!)");
    Check(dijun_torch::clamp_ma(41U) == 41U, "T1h: clamp_ma(41) -> 41 (42% not clamped to 45mA!)");
    Check(dijun_torch::clamp_ma(250U) == 250U, "T1i: clamp_ma(250) -> 250");
    Check(dijun_torch::clamp_ma(500U) == 250U, "T1j: clamp_ma(500) hard-clamped to 250");
    Check(dijun_torch::clamp_ma(9999U) == 250U, "T1k: clamp_ma(9999) hard-clamped to 250");

    /* 2. Full 1%..100% smooth linear mapping & zero <=42% flat plateau */
    Check(dijun_torch::level_to_ma(0.0f) == 0U, "T2a: level_to_ma(0.0) == 0");
    Check(dijun_torch::level_to_ma(0.01f) == 6U, "T2b: level_to_ma(0.01) == 6");
    Check(dijun_torch::level_to_ma(1.0f) == 250U, "T2c: level_to_ma(1.0) == 250");
    uint32_t prev_ma = 0U;
    bool mono_ok = true;
    bool step_ok = true;
    int distinct_below_42 = 0;
    for (int pct = 1; pct <= 100; ++pct) {
        uint32_t ma = dijun_torch::level_to_ma(static_cast<float>(pct) / 100.0f);
        if (ma < 6U || ma > 250U) mono_ok = false;
        if (pct > 1 && ma < prev_ma) mono_ok = false;
        if (pct > 1 && (ma - prev_ma) > 3U) step_ok = false;
        if (pct <= 42 && (pct == 1 || ma > prev_ma)) distinct_below_42++;
        prev_ma = ma;
    }
    Check(mono_ok, "T2d: level_to_ma(1%..100%) strictly non-decreasing within [6, 250]");
    Check(step_ok, "T2e: level_to_ma adjacent 1% step <= 3 mA (smooth, no sudden jumps)");
    Check(distinct_below_42 >= 38, "T2f: <=42% (1%..42%) has >=38 distinct mA steps (zero 45mA flat plateau)");

    /* 2. Power/dual-curr order & camera occupancy & explicit off sequence */
    Check(dijun_torch_init() == 0, "T3-init: dijun_torch_init ok");
    const uint32_t test_ma[] = { 6U, 12U, 24U, 36U, 41U, 45U, 120U, 250U };
    for (uint32_t req : test_ma) {
        Check(dijun_torch_set(1, req) == 0, "T3a: dijun_torch_set(1, req) rc==0");
        std::string curr_s = ReadText(sysfs_dir + "/xrisp_flash_torch_curr");
        std::string en_s = ReadText(sysfs_dir + "/xrisp_flash_torch_en");
        std::string exp_curr = std::to_string(req) + "\n";
        Check(curr_s == exp_curr || curr_s == std::to_string(req),
              "T3b: xrisp_flash_torch_curr receives exact un-clamped per-ch mA");
        Check(en_s == "1 1 2 1\n", "T3c: xrisp_flash_torch_en == \"1 1 2 1\" (dual-LED ON)");
        struct dijun_torch_status st {};
        Check(dijun_torch_get_status(&st) == 0 && st.enabled == 1U && st.current_ma == req,
              "T3d: dijun_torch_get_status matches exact req mA");
    }

    /* 4. Over-ceiling request 500 mA clamped to 250 mA */
    Check(dijun_torch_set(1, 500U) == 0, "T4a: dijun_torch_set(1, 500) succeeds with clamp");
    {
        std::string c500 = ReadText(sysfs_dir + "/xrisp_flash_torch_curr");
        Check(c500 == "250\n" || c500 == "250",
              "T4b: 500 mA single-ch request strictly clamped to 250 mA");
    }
    Check(dijun_torch_set(0, 0U) == 0, "T4c: dijun_torch_set(0, 0) turns torch off");
    {
        std::string en0 = ReadText(sysfs_dir + "/xrisp_flash_torch_en");
        std::string pw0 = ReadText(sysfs_dir + "/xrisp_flash_power");
        Check(en0 == "1 0 2 0\n", "T4d: torch_en == \"1 0 2 0\" (dual-LED OFF) after off");
        Check(pw0 == "0\n" || pw0 == "0", "T4e: flash_power == 0 after off");
    }

    /* 5. 5 gears strictly monotonic and <= 250 mA */
    uint32_t prev_g = 0U;
    for (uint32_t g = 1U; g <= DIJUN_TORCH_GEAR_COUNT; ++g) {
        uint32_t gma = dijun_torch::gear_to_ma(g);
        Check(gma >= 6U && gma <= 250U && gma > prev_g, "T5a: gear_to_ma strictly monotonic <= 250 mA");
        prev_g = gma;
    }

    /* 6. Concurrent TSan stress test (4 threads x 40 iterations) */
    ThreadCtx tctx;
    pthread_t th[4] {};
    for (int i = 0; i < 4; ++i) {
        Check(::pthread_create(&th[i], nullptr, ConcurrentTorchWorker, &tctx) == 0, "T6a: pthread_create ok");
    }
    for (int i = 0; i < 4; ++i) {
        (void)::pthread_join(th[i], nullptr);
    }
    Check(tctx.failures.load() == 0, "T6b: 4-thread concurrent torch set/status zero failures");
    Check(dijun_torch_set(0, 0U) == 0, "T6c: final off ok");

    /* 7. Wave A4 dual-channel CCT write path (xrisp_flash_torch_dual_curr) */
    const std::string dual_path = sysfs_dir + "/xrisp_flash_torch_dual_curr";
    Check(dijun_torch_set_dual(251U, 0U) == -EINVAL, "T8a: dual rejects led1=251");
    Check(dijun_torch_set_dual(0U, 251U) == -EINVAL, "T8a: dual rejects led2=251");
    Check(dijun_torch_set_dual(300U, 200U) == -EINVAL, "T8a: dual rejects 300/200");
    Check(dijun_torch_set_dual(500U, 0U) == -EINVAL, "T8a: dual rejects 500/0");
    Check(dijun_torch_set_dual(UINT32_MAX, 1U) == -EINVAL, "T8a: dual rejects overflow");

    /* Without dual node: symmetric >=6 falls back cleanly; asymmetric fails -ENOTSUP */
    Check(dijun_torch_set_dual(120U, 80U) == -ENOTSUP, "T8b: asymmetric dual without node -> -ENOTSUP");
    Check(dijun_torch_set_dual(100U, 100U) == 0, "T8b: symmetric dual without node falls back to single curr");
    Check(ReadText(sysfs_dir + "/xrisp_flash_torch_curr") == "100\n", "T8b: fallback writes 100");
    Check(dijun_torch_set_dual(0U, 0U) == 0, "T8b: dual(0,0) turns off");

    /* With dual node present: exact per-channel current + enable mask + balanced power_cnt */
    WriteText(dual_path, "0 0\n");
    struct dijun_torch_status st_before {};
    (void)dijun_torch_get_status(&st_before);
    Check(dijun_torch_set_dual(20U, 0U) == 0, "T8c: LED1-only 20/0 ok");
    Check(ReadText(dual_path) == "20 0\n", "T8c: dual node got '20 0'");
    Check(ReadText(sysfs_dir + "/xrisp_flash_torch_en") == "1 1 2 0\n", "T8c: en='1 1 2 0'");
    Check(dijun_torch_set_dual(0U, 20U) == 0, "T8c: LED2-only 0/20 ok");
    Check(ReadText(dual_path) == "0 20\n", "T8c: dual node got '0 20'");
    Check(ReadText(sysfs_dir + "/xrisp_flash_torch_en") == "1 0 2 1\n", "T8c: en='1 0 2 1'");
    Check(dijun_torch_set_dual(250U, 250U) == 0, "T8c: dual max 250/250 ok");
    Check(ReadText(dual_path) == "250 250\n", "T8c: dual node got '250 250'");
    Check(ReadText(sysfs_dir + "/xrisp_flash_torch_en") == "1 1 2 1\n", "T8c: en='1 1 2 1'");
    Check(dijun_torch_set_dual(0U, 0U) == 0, "T8c: dual off ok");
    /* Regular mock files preserve trailing bytes on shorter O_WRONLY writes (sysfs replaces atomically) */
    Check(ReadText(dual_path).rfind("0 0\n", 0) == 0, "T8c: dual node reset to '0 0'");
    Check(ReadText(sysfs_dir + "/xrisp_flash_torch_en") == "1 0 2 0\n", "T8c: en='1 0 2 0'");
    Check(ReadText(sysfs_dir + "/xrisp_flash_power") == "0\n", "T8c: power='0'");
    struct dijun_torch_status st_after {};
    (void)dijun_torch_get_status(&st_after);
    Check(st_after.power_up_writes == st_before.power_up_writes + 1ULL &&
          st_after.power_down_writes == st_before.power_down_writes + 1ULL &&
          st_after.powered == 0U && st_after.enabled == 0U,
          "T8d: dual power_up/power_down strictly balanced (1/1)");

    /* Camera busy rejects dual ON */
    Check(dijun_torch_set_camera_busy(1) == 0, "T8e: camera busy on");
    Check(dijun_torch_set_dual(60U, 40U) == -EBUSY, "T8e: dual rejected while camera busy");
    Check(dijun_torch_set_camera_busy(0) == 0, "T8e: camera busy off");

    /* Error rollback when dual_curr write fails (dir fails open(O_WRONLY) with EISDIR) */
    (void)::unlink(dual_path.c_str());
    (void)::mkdir(dual_path.c_str(), 0755);
    struct dijun_torch_status st_rb0 {};
    (void)dijun_torch_get_status(&st_rb0);
    int rb_rc = dijun_torch_set_dual(60U, 40U);
    struct dijun_torch_status st_rb1 {};
    (void)dijun_torch_get_status(&st_rb1);
    Check(rb_rc == -EISDIR && st_rb1.powered == 0U &&
          st_rb1.power_up_writes == st_rb0.power_up_writes + 1ULL &&
          st_rb1.power_down_writes == st_rb0.power_down_writes + 1ULL,
          "T8f: dual write failure rolls back power_cnt cleanly");

    /* P1-1: Already-powered failure MUST also drop power_cnt cleanly (never leak powered=1) */
    Check(dijun_torch_set(1, 50U) == 0, "T8g: pre-power single-ch on ok");
    struct dijun_torch_status st_ap0 {};
    (void)dijun_torch_get_status(&st_ap0);
    Check(st_ap0.powered == 1U, "T8g: st.powered == 1 before dual failure");
    int ap_rc = dijun_torch_set_dual(60U, 40U);
    struct dijun_torch_status st_ap1 {};
    (void)dijun_torch_get_status(&st_ap1);
    Check(ap_rc == -EISDIR && st_ap1.powered == 0U && st_ap1.enabled == 0U &&
          st_ap1.power_down_writes == st_ap0.power_down_writes + 1ULL,
          "T8g: already-powered dual write failure drops power_cnt cleanly (zero leak)");
    (void)::rmdir(dual_path.c_str());

    dijun_torch_shutdown();

    const int fd_end = CountOpenFds();
    Check(fd_end == fd_start, "T7: zero FD leak across all torch bridge operations");

    /* Cleanup sandbox files (no recursive-remove) */
    (void)::unlink((sysfs_dir + "/xrisp_flash_power").c_str());
    (void)::unlink((sysfs_dir + "/xrisp_flash_torch_curr").c_str());
    (void)::unlink((sysfs_dir + "/xrisp_flash_torch_en").c_str());
    (void)::rmdir(sysfs_dir.c_str());
    (void)::unlink(lock_path.c_str());
    (void)::unlink(log_path.c_str());
    (void)::rmdir(root.c_str());

    std::printf("TORCH_B000029_T4_TESTS pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
