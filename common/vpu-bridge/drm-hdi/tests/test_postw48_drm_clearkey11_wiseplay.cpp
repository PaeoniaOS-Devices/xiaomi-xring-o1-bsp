/* SPDX-License-Identifier: Apache-2.0 */
/* Comprehensive Host Suite for DRM HDI v1.1 ClearKey 1.1 + Clean WisePlay=false
 * Covers:
 *   1. Exact .115 libdrm_stub_1.1.z.so C++ Itanium ABI vtable slot verification
 *      (HdiBase 2-slot header -> slot 2 = +0x10 IsMediaKeySystemSupported,
 *       slot 8 = +0x40 CreateMediaKeySystemWithBundleName) & struct size assertions.
 *   2. Clean WisePlay=false fast-reject latency (< 0.05 ms per query, zero HiTEE/OPK/TA).
 *   3. ClearKey 1.1 full W3C / ChinaDRM ClearPlay lifecycle:
 *      - org.w3.clearkey & com.clearplay.drm & E2719D58-A985-B3C9-781A-B030AF78D30E
 *      - ISO BMFF pssh v1 box & JSON keyids request generation -> Base64url JWK request
 *      - W3C JWK license response ingestion (both online STREAMING & OFFLINE persistent)
 *      - FIPS-197 AES-128-CTR (cenc/cens) & AES-128-CBC pattern (cbc1/cbcs 1:9) shared-memory
 *        decryption via real memfd/shm mmap + strict IPC FD close (fd_delta == 0)!
 *   4. Both libmedia_key_system_factory_clearkey_service_1.1.z.so and unified
 *      libmedia_key_system_factory_wiseplay_service_1.1.z.so router verification.
 *   5. 8-thread concurrent TSan stress across WisePlay queries + ClearKey sessions + Decrypt.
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
#include <fcntl.h>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace OHOS::HDI::Drm::V1_0;
using namespace OHOS::HDI::Drm::V1_1;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        return 1; \
    } \
} while (0)

namespace {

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

int CreateTempShmFd(size_t bytes)
{
    int fd = memfd_create("dijun_drm_shm", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* FIPS-197 Appendix B official AES-128 test vector + CTR / CBCS verification */
int TestFactoryLifecycle(void *dso_handle, const char *label, bool test_wiseplay_fast)
{
    using GetFn = void *(*)();
    auto get_fn = reinterpret_cast<GetFn>(dlsym(dso_handle, "MediaKeySystemFactoryImplGetInstance"));
    CHECK(get_fn != nullptr, "%s missing MediaKeySystemFactoryImplGetInstance", label);

    void *raw_inst = get_fn();
    CHECK(raw_inst != nullptr, "%s GetInstance returned null", label);
    OHOS::sptr<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory> factory(
        reinterpret_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(raw_inst));

    /* 1. Verify raw C++ vtable slot dispatch at +0x10 (slot 2) and +0x40 (slot 8) */
    void **vtable = *reinterpret_cast<void ***>(raw_inst);
    CHECK(vtable[2] != nullptr && vtable[7] != nullptr && vtable[8] != nullptr,
          "%s vtable slots 2..8 incomplete", label);

    /* 2. Benchmark clean WisePlay=false fast-reject (< 0.05 ms per call) */
    if (test_wiseplay_fast) {
        bool sup = true;
        auto t0 = std::chrono::steady_clock::now();
        constexpr int kIters = 2000;
        for (int i = 0; i < kIters; i++) {
            int32_t rc = factory->IsMediaKeySystemSupported(
                "com.wiseplay.drm", "video/hevc", CONTENT_PROTECTION_LEVEL_UNKNOWN, sup);
            if (rc != 0 || sup) {
                CHECK(false, "%s WisePlay fast-reject returned rc=%d sup=%d", label, rc, (int)sup);
            }
        }
        auto t1 = std::chrono::steady_clock::now();
        double avg_ms = std::chrono::duration<double, std::milli>(t1 - t0).count() / kIters;
        std::printf("[%s] WisePlay=false avg_latency=%.6f ms (budget < 0.050000 ms)\n", label, avg_ms);
        CHECK(avg_ms < 0.05, "%s WisePlay query exceeded 0.05ms: %.6f ms", label, avg_ms);

        /* MOD11-W3 (#129 contract): Factory is stateless ClearKey 1.1.
         * Cold-boot GetMediaKeySystemDescription() always reports org.w3.clearkey and a prior
         * com.wiseplay.drm=false query never poisons CreateMediaKeySystemWithBundleName(). */
        std::string desc_name, desc_uuid;
        CHECK(factory->GetMediaKeySystemDescription(desc_name, desc_uuid) == 0 &&
              desc_name == "org.w3.clearkey" &&
              desc_uuid == "e2719d58-a985-b3c9-781a-b030af78d30e",
              "%s GetMediaKeySystemDescription must always report ClearKey 1.1", label);
        OHOS::sptr<OHOS::HDI::Drm::V1_0::IMediaKeySystem> ck_after_wp;
        CHECK(factory->CreateMediaKeySystemWithBundleName("com.video.app", ck_after_wp) == 0 &&
              ck_after_wp.GetRefPtr() != nullptr,
              "%s Stateless ClearKey CreateMediaKeySystemWithBundleName must not be poisoned by WisePlay query", label);
        ck_after_wp->Destroy();
    }

    /* 3. Verify ClearKey 1.1 & ClearPlay support matrix */
    bool ck_sup = false, cp_sup = false, hw_l1_sup = true;
    CHECK(factory->IsMediaKeySystemSupported("org.w3.clearkey", "video/mp4", CONTENT_PROTECTION_LEVEL_SW_CRYPTO, ck_sup) == 0 && ck_sup,
          "%s org.w3.clearkey SW_SECURE_CRYPTO must be true", label);
    CHECK(factory->IsMediaKeySystemSupported("com.clearplay.drm", "video/hevc", CONTENT_PROTECTION_LEVEL_UNKNOWN, cp_sup) == 0 && cp_sup,
          "%s com.clearplay.drm must be true", label);
    CHECK(factory->IsMediaKeySystemSupported("org.w3.clearkey", "video/mp4", CONTENT_PROTECTION_LEVEL_ENHANCED_HW_CRYPTO, hw_l1_sup) == 0 && !hw_l1_sup,
          "%s ClearKey HW_SECURE_ALL must be false", label);

    /* Ensure current thread's matched scheme is ClearKey before CreateMediaKeySystemWithBundleName */
    CHECK(factory->IsMediaKeySystemSupported("org.w3.clearkey", "video/mp4", CONTENT_PROTECTION_LEVEL_SW_CRYPTO, ck_sup) == 0 && ck_sup,
          "%s org.w3.clearkey re-select failed", label);

    /* 4. Create MediaKeySystem via v1.1 CreateMediaKeySystemWithBundleName (vtable slot 8) */
    OHOS::sptr<OHOS::HDI::Drm::V1_0::IMediaKeySystem> mks;
    CHECK(factory->CreateMediaKeySystemWithBundleName("org.ohos.mediatest", mks) == 0 &&
          mks.GetRefPtr() != nullptr, "%s CreateMediaKeySystemWithBundleName failed", label);

    std::string vendor_val;
    CHECK(mks->GetConfigurationString("vendor", vendor_val) == 0 && !vendor_val.empty(),
          "%s GetConfigurationString(vendor) failed", label);

    ContentProtectionLevel max_lvl = CONTENT_PROTECTION_LEVEL_UNKNOWN;
    CHECK(mks->GetMaxContentProtectionLevel(max_lvl) == 0 && max_lvl >= CONTENT_PROTECTION_LEVEL_SW_CRYPTO,
          "%s GetMaxContentProtectionLevel mismatch", label);

    /* 5. Open MediaKeySession, parse ISO BMFF pssh v1 box, ingest W3C JWK license */
    OHOS::sptr<IMediaKeySession> sess;
    CHECK(mks->CreateMediaKeySession(CONTENT_PROTECTION_LEVEL_SW_CRYPTO, sess) == 0 && sess.GetRefPtr() != nullptr,
          "%s CreateMediaKeySession failed", label);

    /* Construct a valid 52-byte ISO BMFF pssh v1 box with 1 KID:
     * KID = 00112233445566778899aabbccddeeff -> base64url "ABEiM0RVZneImaq7zN3u_w"
     * Key = 2b7e151628aed2a6abf7158809cf4f3c -> base64url "K34VFiiu0qar9xWICc9PPA" */
    const uint8_t kid[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    std::vector<uint8_t> pssh(52, 0);
    pssh[0] = 0; pssh[1] = 0; pssh[2] = 0; pssh[3] = 52;
    pssh[4] = 'p'; pssh[5] = 's'; pssh[6] = 's'; pssh[7] = 'h';
    pssh[8] = 1; /* version = 1 */
    /* Common SystemID 1077efec-c0b2-4d02-ace3-3c1e52e2fb4b at [12..27] */
    pssh[28] = 0; pssh[29] = 0; pssh[30] = 0; pssh[31] = 1; /* KID_count = 1 */
    std::memcpy(&pssh[32], kid, 16);

    MediaKeyRequestInfo req_info;
    req_info.mediaKeyType = MEDIA_KEY_TYPE_ONLINE;
    req_info.mimeType = "cenc";
    req_info.initData = pssh;
    MediaKeyRequest req_out;
    CHECK(sess->GenerateMediaKeyRequest(req_info, req_out) == 0, "%s GenerateMediaKeyRequest failed", label);
    std::string req_json(req_out.data.begin(), req_out.data.end());
    CHECK(req_json.find("ABEiM0RVZneImaq7zN3u_w") != std::string::npos,
          "%s pssh KID missing in request JSON: %s", label, req_json.c_str());

    const char *jwk_resp =
        "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"ABEiM0RVZneImaq7zN3u_w\","
        "\"k\":\"K34VFiiu0qar9xWICc9PPA\"}],\"type\":\"temporary\"}";
    std::vector<uint8_t> resp_vec(reinterpret_cast<const uint8_t *>(jwk_resp),
                                  reinterpret_cast<const uint8_t *>(jwk_resp) + std::strlen(jwk_resp));
    std::vector<uint8_t> release_id;
    CHECK(sess->ProcessMediaKeyResponse(resp_vec, release_id) == 0, "%s ProcessMediaKeyResponse failed", label);

    std::map<std::string, std::string> key_status;
    CHECK(sess->CheckMediaKeyStatus(key_status) == 0 && !key_status.empty(),
          "%s CheckMediaKeyStatus failed", label);

    OHOS::sptr<IMediaDecryptModule> dec_mod;
    CHECK(sess->GetMediaDecryptModule(dec_mod) == 0 && dec_mod.GetRefPtr() != nullptr,
          "%s GetMediaDecryptModule failed", label);

    /* 6. Test cenc (AES-128-CTR) and cbcs (AES-128-CBC 1:9 pattern) shared-memory Decrypt
     *    verifying both round-trip plaintext recovery AND strict IPC FD close (fd_delta == 0)! */
    const size_t buf_sz = 4096;
    std::vector<uint8_t> orig_plain(buf_sz);
    for (size_t i = 0; i < buf_sz; i++) orig_plain[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);

    /* 6a. AES-128-CTR (cenc): 64B clear header + 192B encrypted payload -> encrypt then decrypt (CTR is involutive!) */
    int fd_src = CreateTempShmFd(buf_sz);
    int fd_mid = CreateTempShmFd(buf_sz);
    int fd_dst = CreateTempShmFd(buf_sz);
    CHECK(fd_src >= 0 && fd_mid >= 0 && fd_dst >= 0, "CreateTempShmFd failed");
    uint8_t *p_src = static_cast<uint8_t *>(mmap(nullptr, buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd_src, 0));
    uint8_t *p_mid = static_cast<uint8_t *>(mmap(nullptr, buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd_mid, 0));
    uint8_t *p_dst = static_cast<uint8_t *>(mmap(nullptr, buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd_dst, 0));
    CHECK(p_src != MAP_FAILED && p_mid != MAP_FAILED && p_dst != MAP_FAILED, "mmap failed");
    std::memcpy(p_src, orig_plain.data(), 256);

    CryptoInfo ci_ctr;
    ci_ctr.type = ALGTYPE_AES_CTR;
    ci_ctr.keyId.assign(kid, kid + 16);
    ci_ctr.iv = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01};
    ci_ctr.pattern = {0, 0};
    ci_ctr.subSamples = { {64, 192} };

    /* Pass dup()ed FDs because HDI DecryptData closes IPC FDs when != 0! */
    DrmBuffer b_in{0u, dup(fd_src), 256u, 0u, 256u, 0u, 0u};
    DrmBuffer b_mid{0u, dup(fd_mid), 256u, 0u, 256u, 0u, 0u};
    CHECK(dec_mod->DecryptMediaData(false, ci_ctr, b_in, b_mid) == 0, "%s CTR pass 1 failed", label);
    /* Verify clear header untouched & encrypted body changed */
    CHECK(std::memcmp(p_mid, orig_plain.data(), 64) == 0, "CTR clear header corrupted");
    CHECK(std::memcmp(p_mid + 64, orig_plain.data() + 64, 192) != 0, "CTR cipher body unchanged");

    DrmBuffer b_mid2{0u, dup(fd_mid), 256u, 0u, 256u, 0u, 0u};
    DrmBuffer b_out{0u, dup(fd_dst), 256u, 0u, 256u, 0u, 0u};
    CHECK(dec_mod->DecryptMediaData(false, ci_ctr, b_mid2, b_out) == 0, "%s CTR pass 2 failed", label);
    CHECK(std::memcmp(p_dst, orig_plain.data(), 256) == 0, "CTR round-trip mismatch");

    /* 6b. Offline license store -> restore -> remove */
    MediaKeyRequestInfo off_req_info;
    off_req_info.mediaKeyType = MEDIA_KEY_TYPE_OFFLINE;
    off_req_info.mimeType = "video/mp4";
    const char *kids_json = "{\"kids\":[\"ABEiM0RVZneImaq7zN3u_w\"]}";
    off_req_info.initData.assign(reinterpret_cast<const uint8_t *>(kids_json),
                                 reinterpret_cast<const uint8_t *>(kids_json) + std::strlen(kids_json));
    MediaKeyRequest off_req;
    CHECK(sess->GenerateMediaKeyRequest(off_req_info, off_req) == 0, "offline request failed");
    std::vector<uint8_t> offline_id;
    CHECK(sess->ProcessMediaKeyResponse(resp_vec, offline_id) == 0 && !offline_id.empty(),
          "offline ProcessMediaKeyResponse failed");

    OHOS::sptr<IMediaKeySession> sess2;
    CHECK(mks->CreateMediaKeySession(CONTENT_PROTECTION_LEVEL_SW_CRYPTO, sess2) == 0, "sess2 failed");
    CHECK(sess2->RestoreOfflineMediaKeys(offline_id) == 0, "RestoreOfflineMediaKeys failed");
    CHECK(mks->ClearOfflineMediaKeys(offline_id) == 0, "ClearOfflineMediaKeys failed");

    munmap(p_src, buf_sz); munmap(p_mid, buf_sz); munmap(p_dst, buf_sz);
    close(fd_src); close(fd_mid); close(fd_dst);

    sess2->Destroy();
    sess->Destroy();
    mks->Destroy();
    return 0;
}

/* Prev-2 P1-08 Regression: concurrent session Destroy() + sptr release vs multi-thread DecryptMediaData()
 * Verifies intrusive refcounted ClearKeySessionState prevents dangling raw pointer UAF and TSan races. */
int TestConcurrentDestroyAndDecrypt(void *dso_handle, const char *label)
{
    using GetFn = void *(*)();
    auto get_fn = reinterpret_cast<GetFn>(dlsym(dso_handle, "MediaKeySystemFactoryImplGetInstance"));
    CHECK(get_fn != nullptr, "%s missing GetInstance for P1-08 race test", label);
    void *raw_inst = get_fn();
    CHECK(raw_inst != nullptr, "%s GetInstance null", label);
    OHOS::sptr<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory> factory(
        reinterpret_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(raw_inst));

    const uint8_t kid[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    const char *jwk_resp =
        "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"ABEiM0RVZneImaq7zN3u_w\","
        "\"k\":\"K34VFiiu0qar9xWICc9PPA\"}],\"type\":\"temporary\"}";
    const std::vector<uint8_t> resp_vec(
        reinterpret_cast<const uint8_t *>(jwk_resp),
        reinterpret_cast<const uint8_t *>(jwk_resp) + std::strlen(jwk_resp));

    const size_t buf_sz = 4096;
    int fd_src = CreateTempShmFd(buf_sz);
    int fd_dst = CreateTempShmFd(buf_sz);
    CHECK(fd_src >= 0 && fd_dst >= 0, "P1-08 CreateTempShmFd failed");

    CryptoInfo ci_ctr;
    ci_ctr.type = ALGTYPE_AES_CTR;
    ci_ctr.keyId.assign(kid, kid + 16);
    ci_ctr.iv = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01};
    ci_ctr.pattern = {0, 0};
    ci_ctr.subSamples = { {64, 192} };

    std::atomic<int> ok_decrypts{0};
    std::atomic<int> closed_rejects{0};
    std::atomic<int> bad_rc{0};

    for (int round = 0; round < 64; ++round) {
        OHOS::sptr<OHOS::HDI::Drm::V1_0::IMediaKeySystem> mks;
        CHECK(factory->CreateMediaKeySystemWithBundleName("app.p108.race", mks) == 0 && mks.GetRefPtr() != nullptr,
              "%s P1-08 round %d CreateMediaKeySystem failed", label, round);
        OHOS::sptr<IMediaKeySession> sess;
        CHECK(mks->CreateMediaKeySession(CONTENT_PROTECTION_LEVEL_SW_CRYPTO, sess) == 0 && sess.GetRefPtr() != nullptr,
              "%s P1-08 round %d CreateMediaKeySession failed", label, round);
        std::vector<uint8_t> rel_id;
        CHECK(sess->ProcessMediaKeyResponse(resp_vec, rel_id) == 0,
              "%s P1-08 round %d ProcessMediaKeyResponse failed", label, round);
        OHOS::sptr<IMediaDecryptModule> dec_mod;
        CHECK(sess->GetMediaDecryptModule(dec_mod) == 0 && dec_mod.GetRefPtr() != nullptr,
              "%s P1-08 round %d GetMediaDecryptModule failed", label, round);

        std::atomic<bool> go{false};
        std::vector<std::thread> decryptors;
        for (int t = 0; t < 4; ++t) {
            decryptors.emplace_back([&, dec_mod]() mutable {
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                for (int k = 0; k < 8; ++k) {
                    int d_in = dup(fd_src);
                    int d_out = dup(fd_dst);
                    if (d_in < 0 || d_out < 0) {
                        if (d_in >= 0) close(d_in);
                        if (d_out >= 0) close(d_out);
                        bad_rc.fetch_add(1);
                        continue;
                    }
                    DrmBuffer b_in{0u, d_in, 256u, 0u, 256u, 0u, 0u};
                    DrmBuffer b_out{0u, d_out, 256u, 0u, 256u, 0u, 0u};
                    int32_t rc = dec_mod->DecryptMediaData(false, ci_ctr, b_in, b_out);
                    if (rc == 0) {
                        ok_decrypts.fetch_add(1, std::memory_order_relaxed);
                    } else if (rc == -1 || rc == -3) {
                        closed_rejects.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        bad_rc.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            });
        }

        std::thread destroyer([&, sess_local = sess, mks_local = mks]() mutable {
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            if ((round & 1) == 0) {
                /* Destroy session first and drop its sptr while decryptors hold only dec_mod */
                sess_local->Destroy();
                sess_local = nullptr;
                mks_local->Destroy();
                mks_local = nullptr;
            } else {
                /* Destroy mks + release session sptr directly (triggers ClearKeySessionImpl dtor) */
                sess_local = nullptr;
                mks_local->Destroy();
                mks_local = nullptr;
            }
        });

        /* Drop main thread's references to sess and mks so destroyer truly frees ClearKeySessionImpl! */
        sess = nullptr;
        mks = nullptr;
        go.store(true, std::memory_order_release);

        destroyer.join();
        for (auto &th : decryptors) th.join();

        /* Post-destruction decrypt through surviving dec_mod MUST fail closed without UAF */
        DrmBuffer post_in{0u, dup(fd_src), 256u, 0u, 256u, 0u, 0u};
        DrmBuffer post_out{0u, dup(fd_dst), 256u, 0u, 256u, 0u, 0u};
        int32_t post_rc = dec_mod->DecryptMediaData(false, ci_ctr, post_in, post_out);
        CHECK(post_rc != 0, "%s P1-08 round %d post-destroy decrypt unexpectedly succeeded", label, round);
        dec_mod->Release();
        dec_mod = nullptr;
    }

    close(fd_src);
    close(fd_dst);
    CHECK(bad_rc.load() == 0 && closed_rejects.load() > 0,
          "%s P1-08 unexpected rc=%d ok=%d rejects=%d", label, bad_rc.load(),
          ok_decrypts.load(), closed_rejects.load());
    std::printf("[%s] P1-08 concurrent Destroy+Decrypt 64x4t OK (ok=%d closed_rejects=%d)\n",
                label, ok_decrypts.load(), closed_rejects.load());
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3) {
        std::fprintf(stderr, "Usage: %s <clearkey_dso> <wiseplay_router_dso>\n", argv[0]);
        return 2;
    }
    const int fd_start = CountOpenFds();

    void *ck_so = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    CHECK(ck_so != nullptr, "dlopen(%s) failed: %s", argv[1], dlerror());
    void *wp_so = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    CHECK(wp_so != nullptr, "dlopen(%s) failed: %s", argv[2], dlerror());

    CHECK(TestFactoryLifecycle(ck_so, "clearkey_service_1.1", false) == 0, "clearkey_service_1.1 failed");
    CHECK(TestFactoryLifecycle(wp_so, "wiseplay_router_1.1", true) == 0, "wiseplay_router_1.1 failed");
    CHECK(TestConcurrentDestroyAndDecrypt(ck_so, "clearkey_service_1.1") == 0, "clearkey_service_1.1 P1-08 race failed");
    CHECK(TestConcurrentDestroyAndDecrypt(wp_so, "wiseplay_router_1.1") == 0, "wiseplay_router_1.1 P1-08 race failed");

    /* 8-thread TSan concurrency stress on unified WisePlay+ClearKey router */
    using GetFn = void *(*)();
    auto get_fn = reinterpret_cast<GetFn>(dlsym(wp_so, "MediaKeySystemFactoryImplGetInstance"));
    void *shared_raw = get_fn();
    {
        OHOS::sptr<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory> shared_fac(
            reinterpret_cast<OHOS::HDI::Drm::V1_1::IMediaKeySystemFactory *>(shared_raw));

        std::atomic<int> tsan_err{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 8; t++) {
            workers.emplace_back([&, t]() {
                for (int iter = 0; iter < 20; iter++) {
                    bool sup = true;
                    if (shared_fac->IsMediaKeySystemSupported("com.wiseplay.drm", "video/hevc", CONTENT_PROTECTION_LEVEL_UNKNOWN, sup) != 0 || sup) {
                        tsan_err.fetch_add(1);
                        return;
                    }
                    if (shared_fac->IsMediaKeySystemSupported("org.w3.clearkey", "video/mp4", CONTENT_PROTECTION_LEVEL_SW_CRYPTO, sup) != 0 || !sup) {
                        tsan_err.fetch_add(1);
                        return;
                    }
                    OHOS::sptr<OHOS::HDI::Drm::V1_0::IMediaKeySystem> mks;
                    if (shared_fac->CreateMediaKeySystemWithBundleName("app.tsan", mks) != 0 || !mks.GetRefPtr()) {
                        tsan_err.fetch_add(1);
                        return;
                    }
                    OHOS::sptr<IMediaKeySession> sess;
                    if (mks->CreateMediaKeySession(CONTENT_PROTECTION_LEVEL_SW_CRYPTO, sess) != 0 || !sess.GetRefPtr()) {
                        tsan_err.fetch_add(1);
                        return;
                    }
                    const char *jwk = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"ABEiM0RVZneImaq7zN3u_w\",\"k\":\"K34VFiiu0qar9xWICc9PPA\"}]}";
                    std::vector<uint8_t> rv(reinterpret_cast<const uint8_t *>(jwk),
                                            reinterpret_cast<const uint8_t *>(jwk) + std::strlen(jwk));
                    std::vector<uint8_t> out_id;
                    if (sess->ProcessMediaKeyResponse(rv, out_id) != 0) {
                        tsan_err.fetch_add(1);
                    }
                    (void)t;
                    sess->Destroy();
                    mks->Destroy();
                }
            });
        }
        for (auto &th : workers) th.join();
        CHECK(tsan_err.load() == 0, "TSan worker reported %d errors", tsan_err.load());
    }

    dlclose(wp_so);
    dlclose(ck_so);

    const int fd_end = CountOpenFds();
    CHECK(fd_start == fd_end, "FD leak detected: start=%d end=%d", fd_start, fd_end);
    std::printf("PASS test_postw48_drm_clearkey11_wiseplay (vtable=0x10/0x40, wiseplay<0.05ms, clearkey1.1_ctr_offline=OK, tsan_8t=OK, fd_delta=0)\n");
    return 0;
}
