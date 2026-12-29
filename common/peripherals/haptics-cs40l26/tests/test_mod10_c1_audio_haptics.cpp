// SPDX-License-Identifier: Apache-2.0
// test_mod10_c1_audio_haptics.cpp - Offline 3-mode (Normal / ASan+UBSan+LSan / TSan)
// adversarial & functional verification suite for MOD10-WS-C1:
//   1. bsp/sidecar-init/xr_audio_backend.c (#10.2 4-mic 16/24/32-bit UB-free pack,
//      mixed-width shared capture fanout, pause/resume prepare + VOICE_COMM, -EPIPE
//      recovery, memfd ring tamper guard, 0111/0711 O_PATH traversal, FIFO/symlink/
//      double-slash/dot/dotdot hardening, F-1 audio_csdsp_preset default/whitelist,
//      CS35L43 0.0 dB protection gate, TSan profile/route concurrency)
//   2. bsp/audio-bt-dac/src/typec_audio/dijun_typec_audio_router.c (NUL-separated
//      netlink uevent matching, 0111 O_PATH + FIFO/symlink/dotdot guards, atomic
//      renameat PnP publish, strict integer parse, JSON escape, truncated IPC resp,
//      live --watch process zero-polling deep-sleep check)
//   3. bsp/audio-bt-dac/src/audio_pnp/audio_hdi_pnp_server.c (0111 O_PATH + FIFO/
//      symlink/dotdot guards, overflow parse rejection, Init->Release->Init reuse,
//      ADD switch on has_mic/dev_idx/card_idx, deleted watch-dir backoff & recovery)
//   4. bsp/peripherals/haptics-cs40l26/cs40l26_evdev.cpp (EBADF/ENODEV zero spurious
//      EVIOCRMFF, EIO slot reclaim, EVIOCSFF ENODEV -> leds fallback zero ioctl(-1),
//      0111 O_PATH + FIFO/symlink/dotdot guards, INT32_MAX/MIN UB fuzz, 3.9 kHz knock
//      DFT 0.00% regression across 5 presets, multi-thread TSan concurrency + Shutdown)
//
// All scratch files are created strictly under getenv("DIJUN_TEST_TMPDIR") (NVMe).
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "cs40l26_evdev.h"
#include "dijun_vibrator_sys.h"
#include "dijun_vibrator_vdi.h"
#include "xr_audio_backend.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

// ============================================================================
// C ABI declarations matching audio_hdi_pnp_server.c & dijun_typec_audio_router.c
// ============================================================================
extern "C" {

struct HdfObject {
    int32_t objectId;
};
struct HdfDeviceObject;
struct HdfSBuf;
struct HdfDeviceIoClient {
    struct HdfDeviceObject *device;
    void *priv;
};
struct IDeviceIoService {
    struct HdfObject object;
    int32_t (*Open)(struct HdfDeviceIoClient *client);
    int32_t (*Dispatch)(struct HdfDeviceIoClient *client, int cmdId,
                        struct HdfSBuf *data, struct HdfSBuf *reply);
    void (*Release)(struct HdfDeviceIoClient *client);
};
struct HdfDeviceObject {
    struct IDeviceIoService *service;
    const void *property;
    uint16_t deviceClass;
    void *priv;
};
struct HdfDriverEntry {
    int32_t moduleVersion;
    const char *moduleName;
    int32_t (*Bind)(struct HdfDeviceObject *deviceObject);
    int32_t (*Init)(struct HdfDeviceObject *deviceObject);
    void (*Release)(struct HdfDeviceObject *deviceObject);
};
struct dijun_pnp_parsed_state {
    int      event_type;
    int      pnp_device_type;
    int      ohos_device_type;
    int      has_mic;
    int      card_idx;
    int      dev_idx;
    uint32_t route_id;
    uint32_t in_route_id;
    uint64_t seq;
    char     device_name[64];
};
typedef int (*fn_hdf_set_serv_info_t)(struct HdfDeviceObject *dev, const char *info);
typedef int (*fn_hdf_update_dev_t)(struct HdfDeviceObject *dev);

extern struct HdfDriverEntry driverDesc;
int dijun_audio_pnp_parse_state_file(const char *path, struct dijun_pnp_parsed_state *out);
int dijun_audio_pnp_format_servinfo_role(const struct dijun_pnp_parsed_state *st, int role,
                                         char *buf, size_t cap);
int dijun_audio_pnp_poll_state_once(const char *state_path,
                                    struct HdfDeviceObject *dev,
                                    fn_hdf_set_serv_info_t set_fn,
                                    fn_hdf_update_dev_t upd_fn,
                                    char *out_info, size_t out_cap);

struct typec_audio_routing_config {
    int      loaded_from;
    uint32_t valid_fields;
    uint32_t rejected_fields;
    uint8_t  priority[4];
    uint32_t out_id[4];
    uint32_t in_id[4];
    char     audio_bridge_sock[108];
    char     analog_switch_sysfs[128];
    char     analog_switch_i2c_dev[32];
    bool     has_sock_override;
    bool     has_exact_i2c_dev;
};

struct typec_audio_probe_result {
    int      usb_card_idx;
    int      usb_has_playback;
    int      usb_has_capture;
    int      usb_dev_node_ready;
    uint32_t usb_dac_max_rate_hz;
    int      usb_dac_bit_perfect_ready;
    int      usb_dac_supports_dsd;
    char     usb_card_name[64];

    int      fsa_switch_mode;
    int      pole_standard;
    char     fsa_sysfs_path[PATH_MAX];

    int      extcon_headphone;
    int      extcon_microphone;
    int      h2w_state;

    int      dp_connected;
    int      dp_audio_sink;
    int      dp_sad_count;
    int      dp_max_channels;
    uint32_t dp_sample_rates_mask;
    int      dp_policy;
    int      dp_bit_exact_lpcm;
    uint32_t dp_hpd_debounce_ms;

    uint32_t pre_mute_sent;
    uint32_t selected_out_route;
    uint32_t selected_in_route;
    char     reason[64];

    int      typec_accessory_audio;
    int      typec_host_active;
    struct typec_audio_routing_config routing_cfg;
};

struct typec_dp_debouncer {
    bool     initialized;
    bool     committed_ready;
    bool     pending_active;
    bool     pending_target;
    uint64_t pending_since_ms;
    uint32_t debounce_ms;
};

int  typec_headset_open_evdev(const char *sysroot);
int  typec_headset_open_uinput(const char *sysroot);
int  typec_audio_probe(const char *sysroot, struct typec_audio_probe_result *res);
int  typec_audio_publish_pnp_state(const char *sysroot,
                                   const struct typec_audio_probe_result *res,
                                   uint32_t prev_out_route,
                                   uint32_t prev_in_route,
                                   int prev_usb_card,
                                   uint64_t seq);
bool typec_audio_uevent_is_input(const char *buf, size_t len);
bool typec_audio_uevent_is_relevant(const char *buf, size_t len);
int  typec_dp_debouncer_next_timeout_ms(const struct typec_dp_debouncer *db,
                                        uint64_t now_ms, int default_ms);
int  typec_audio_send_route(const char *sock_path, uint32_t route_id,
                            uint32_t call_mode, uint32_t req_id);
int  typec_audio_send_pre_mute(const char *sock_path, uint32_t next_route_id,
                               uint32_t ramp_ms, uint32_t req_id);
int  typec_audio_apply_auto(const char *sysroot, const char *sock_path, uint32_t call_mode,
                            struct typec_audio_probe_result *out_res);

} // extern "C"

// Exported HDF hook symbols discovered via dlsym(RTLD_DEFAULT, ...) in audio_hdi_pnp_server.c
static pthread_mutex_t g_hdf_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::string> g_hdf_events;
static std::string g_hdf_pending_info;
static int g_hdf_fail_update = 0;
static int g_hdf_set_call_seq = 0;
static int g_hdf_fail_set_on_call = 0;

extern "C" __attribute__((visibility("default")))
int HdfDeviceObjectSetServInfo(struct HdfDeviceObject *dev, const char *info)
{
    (void)dev;
    ::pthread_mutex_lock(&g_hdf_mu);
    ++g_hdf_set_call_seq;
    if (g_hdf_fail_set_on_call > 0 && g_hdf_set_call_seq == g_hdf_fail_set_on_call) {
        ::pthread_mutex_unlock(&g_hdf_mu);
        return -1;
    }
    g_hdf_pending_info = info ? info : "";
    ::pthread_mutex_unlock(&g_hdf_mu);
    return 0;
}

extern "C" __attribute__((visibility("default")))
int HdfDeviceObjectUpdate(struct HdfDeviceObject *dev)
{
    (void)dev;
    ::pthread_mutex_lock(&g_hdf_mu);
    int rc = g_hdf_fail_update ? -1 : 0;
    if (rc == 0) {
        g_hdf_events.push_back(g_hdf_pending_info);
    }
    ::pthread_mutex_unlock(&g_hdf_mu);
    return rc;
}

namespace {

using namespace dijun_vib;
using namespace OHOS::HDI::Vibrator::V1_1;

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

#define CHECK(cond, msg) do { \
    g_checks.fetch_add(1, std::memory_order_relaxed); \
    if (!(cond)) { \
        g_fails.fetch_add(1, std::memory_order_relaxed); \
        std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

uint64_t NowMs()
{
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (struct dirent *de = ::readdir(d)) {
        if (de->d_name[0] != '.') ++cnt;
    }
    ::closedir(d);
    return cnt;
}

bool MkdirP(const std::string &dir, mode_t mode = 0755)
{
    if (dir.empty()) return false;
    std::string cur;
    size_t i = 0;
    if (dir[0] == '/') {
        cur = "/";
        i = 1;
    }
    while (i <= dir.size()) {
        size_t pos = dir.find('/', i);
        if (pos == std::string::npos) pos = dir.size();
        if (pos > i) {
            if (cur.size() > 1) cur.push_back('/');
            cur.append(dir.substr(i, pos - i));
            if (::mkdir(cur.c_str(), mode) != 0 && errno != EEXIST) {
                return false;
            }
        }
        i = pos + 1;
    }
    return true;
}

bool WriteBytes(const std::string &path, const void *data, size_t len)
{
    size_t sl = path.rfind('/');
    if (sl != std::string::npos && sl > 0) {
        (void)MkdirP(path.substr(0, sl));
    }
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t off = 0;
    while (off < len) {
        ssize_t w = ::write(fd, p + off, len - off);
        if (w > 0) off += static_cast<size_t>(w);
        else if (w < 0 && errno == EINTR) continue;
        else { ::close(fd); return false; }
    }
    ::close(fd);
    return true;
}

bool WriteText(const std::string &path, const std::string &s)
{
    return WriteBytes(path, s.data(), s.size());
}

std::string ReadText(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return "";
    std::string out;
    char buf[1024];
    for (;;) {
        ssize_t r = ::read(fd, buf, sizeof(buf));
        if (r > 0) out.append(buf, static_cast<size_t>(r));
        else if (r == 0) break;
        else if (errno == EINTR) continue;
        else break;
    }
    ::close(fd);
    return out;
}

// ============================================================================
// PART 1: xr_audio_backend.c tests
// ============================================================================
struct MockTinyPcm {
    unsigned int card;
    unsigned int dev;
    unsigned int ch;
    int          prepare_calls;
    int          readi_calls;
    int          inject_epipe_once;
    uint32_t     seq;
};

static pthread_mutex_t g_tiny_mu = PTHREAD_MUTEX_INITIALIZER;
static MockTinyPcm g_tiny_pcms[4];
static int g_tiny_next = 0;
static std::vector<std::string> g_ar_applied;

static void ResetMockTiny()
{
    ::pthread_mutex_lock(&g_tiny_mu);
    std::memset(g_tiny_pcms, 0, sizeof(g_tiny_pcms));
    g_tiny_next = 0;
    g_ar_applied.clear();
    ::pthread_mutex_unlock(&g_tiny_mu);
}

static void *MockPcmOpen(unsigned int card, unsigned int device, unsigned int flags, const void *cfg)
{
    (void)flags;
    const auto *pc = static_cast<const struct tinyalsa_pcm_config *>(cfg);
    ::pthread_mutex_lock(&g_tiny_mu);
    if (g_tiny_next >= 4) {
        ::pthread_mutex_unlock(&g_tiny_mu);
        return nullptr;
    }
    MockTinyPcm *m = &g_tiny_pcms[g_tiny_next++];
    m->card = card;
    m->dev = device;
    m->ch = pc ? pc->channels : 2u;
    m->prepare_calls = 0;
    m->readi_calls = 0;
    m->inject_epipe_once = 0;
    m->seq = 1u;
    ::pthread_mutex_unlock(&g_tiny_mu);
    return m;
}

static int MockPcmIsReady(const void *pcm) { return pcm ? 1 : 0; }
static int MockPcmClose(void *pcm) { (void)pcm; return 0; }
static int MockPcmPrepare(void *pcm)
{
    auto *m = static_cast<MockTinyPcm *>(pcm);
    if (!m) return -EINVAL;
    ::pthread_mutex_lock(&g_tiny_mu);
    m->prepare_calls++;
    ::pthread_mutex_unlock(&g_tiny_mu);
    return 0;
}
static int MockPcmReadi(void *pcm, void *data, unsigned int frame_count)
{
    auto *m = static_cast<MockTinyPcm *>(pcm);
    if (!m || !data) return -EINVAL;
    ::pthread_mutex_lock(&g_tiny_mu);
    m->readi_calls++;
    if (m->inject_epipe_once) {
        m->inject_epipe_once = 0;
        ::pthread_mutex_unlock(&g_tiny_mu);
        errno = EPIPE;
        return -EPIPE;
    }
    unsigned int ch = m->ch;
    int16_t *dst = static_cast<int16_t *>(data);
    for (unsigned int f = 0; f < frame_count; ++f) {
        for (unsigned int c = 0; c < ch; ++c) {
            // Distinct signed samples per channel including full-scale negative -32768
            int32_t v = (c == 0) ? -32768
                      : (c == 1) ? 16384
                      : (c == 2) ? -12345
                                 : 23456;
            if (f & 1u) v = (c == 0) ? -1 : (c == 1) ? 32767 : (c == 2) ? -22222 : 11111;
            dst[f * ch + c] = static_cast<int16_t>(v);
        }
    }
    ::pthread_mutex_unlock(&g_tiny_mu);
    return static_cast<int>(frame_count);
}
static int MockArApply(void *ar, const char *name)
{
    (void)ar;
    ::pthread_mutex_lock(&g_tiny_mu);
    g_ar_applied.push_back(name ? name : "");
    ::pthread_mutex_unlock(&g_tiny_mu);
    return 0;
}
static int MockArReset(void *ar, const char *name)
{
    (void)ar; (void)name;
    return 0;
}

static int32_t UnpackS24_3LE(const uint8_t *p)
{
    uint32_t u = (static_cast<uint32_t>(p[0]) << 8u) |
                 (static_cast<uint32_t>(p[1]) << 16u) |
                 (static_cast<uint32_t>(p[2]) << 24u);
    int32_t s = 0;
    std::memcpy(&s, &u, sizeof(s));
    return s >> 8;
}

static int32_t UnpackS32LE(const uint8_t *p)
{
    uint32_t u = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8u) |
                 (static_cast<uint32_t>(p[2]) << 16u) |
                 (static_cast<uint32_t>(p[3]) << 24u);
    int32_t s = 0;
    std::memcpy(&s, &u, sizeof(s));
    return s;
}

static void TestXrAudioBackend(const std::string &root)
{
    std::printf("[TEST 1] xr_audio_backend.c ...\n");
    std::string dir = root + "/xr";
    MkdirP(dir);

    std::string diag_p = dir + "/diag.log";
    std::string prof_p = dir + "/audio_profile.conf";
    std::string dp_p = dir + "/dp_audio_policy.conf";
    std::string state_p = dir + "/audio_runtime.state";
    std::string csdsp_p = dir + "/audio_csdsp_preset";
    std::string calr_p = dir + "/crus_calr.txt";
    std::string usb_root = dir + "/usbsys";
    MkdirP(usb_root + "/dev/snd");
    MkdirP(usb_root + "/proc/asound/card2");

    ::setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_p.c_str(), 1);
    ::setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p.c_str(), 1);
    ::setenv("DIJUN_DP_AUDIO_POLICY_PATH", dp_p.c_str(), 1);
    ::setenv("DIJUN_AUDIO_RUNTIME_STATE", state_p.c_str(), 1);
    ::setenv("DIJUN_AUDIO_CSDSP_PRESET_PATH", csdsp_p.c_str(), 1);
    ::setenv("DIJUN_SMARTPA_CALR_PATH", calr_p.c_str(), 1);
    ::unsetenv("DIJUN_USB_DAC_SYSROOT");

    // 1A: 1..4 mic channels + 16/24/32-bit open_stream; reject 3/4ch on render & incall_rec
    struct xr_audio_ctx ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    CHECK(xr_audio_init(&ctx, true) == 0, "xr_audio_init mock");

    for (uint32_t ch : {1u, 2u, 3u, 4u}) {
        for (uint32_t bits : {0u, 16u, 24u, 32u}) {
            struct dijun_audio_open_req req {};
            req.sample_rate = 48000u;
            req.channels = ch;
            req.bit_width = bits;
            req.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
            req.ring_frames = 512u;
            struct dijun_audio_open_resp resp {};
            int sfd = -1, efd = -1;
            int rc = xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd);
            CHECK(rc == 0 && sfd >= 0 && efd >= 0, "open capture 1..4ch 16/24/32b");
            if (rc == 0) {
                uint32_t eb = (bits == 0u) ? 16u : bits;
                uint32_t expect_bpf = ch * (eb / 8u);
                CHECK(resp.ring_bytes == DIJUN_AUDIO_SHM_HEADER_BYTES + 512u * expect_bpf,
                      "capture ring_bytes exact");
                CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0) == 0,
                      "start mock capture");
                struct dijun_audio_xfer_resp xfer {};
                CHECK(xr_audio_pull_capture(&ctx, resp.stream_id, 64u, &xfer) == 0,
                      "pull mock capture");
                CHECK(xfer.processed_frames == 64u, "pull mock capture processed 64");
                if (ch == 4u && eb == 16u) {
                    void *mp = ::mmap(nullptr, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
                    CHECK(mp != MAP_FAILED, "mmap 4ch mock capture");
                    if (mp != MAP_FAILED) {
                        const int16_t *pcm = reinterpret_cast<const int16_t *>(
                            static_cast<const uint8_t *>(mp) + DIJUN_AUDIO_SHM_HEADER_BYTES);
                        bool ch2_distinct = false, ch3_distinct = false;
                        for (int f = 0; f < 16; ++f) {
                            if (pcm[f * 4 + 2] != pcm[f * 4 + 0]) ch2_distinct = true;
                            if (pcm[f * 4 + 3] != pcm[f * 4 + 1]) ch3_distinct = true;
                        }
                        CHECK(ch2_distinct && ch3_distinct, "mock 4ch ch2/ch3 distinct phase (not {l,r,l,r})");
                        ::munmap(mp, resp.ring_bytes);
                    }
                }
                CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, "close capture");
                ::close(sfd);
                ::close(efd);
            }
        }
    }
    // Reject 3/4ch render & incall_rec & 5ch capture & invalid 20-bit capture
    {
        struct dijun_audio_open_req req {};
        req.sample_rate = 48000u; req.channels = 4u; req.bit_width = 16u; req.ring_frames = 512u;
        struct dijun_audio_open_resp resp {};
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &req, &resp, &sfd, &efd) < 0, "reject 4ch render");
        req.stream_flags = DIJUN_AUDIO_FLAG_INCALL_REC;
        CHECK(xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd) < 0, "reject 4ch incall_rec");
        req.stream_flags = 0u; req.channels = 5u;
        CHECK(xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd) < 0, "reject 5ch capture");
        req.channels = 2u; req.bit_width = 20u;
        CHECK(xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd) < 0, "reject 20bit capture");
    }

    // 1B: S16/S24_3LE/S32 full-scale negative packing without C11 UB + missing channel zero-fill
    {
        std::vector<uint8_t> raw24(8u * 4u * 3u, 0u);
        const int32_t vals[4] = {-8388608 /* 0x800000 */, -1 /* 0xFFFFFF */, 8388607 /* 0x7FFFFF */, -1234567};
        for (size_t f = 0; f < 8u; ++f) {
            for (size_t c = 0; c < 4u; ++c) {
                uint32_t u = static_cast<uint32_t>(vals[c]) & 0xFFFFFFu;
                uint8_t *dp = &raw24[(f * 4u + c) * 3u];
                dp[0] = static_cast<uint8_t>(u & 0xFFu);
                dp[1] = static_cast<uint8_t>((u >> 8u) & 0xFFu);
                dp[2] = static_cast<uint8_t>((u >> 16u) & 0xFFu);
            }
        }
        std::string pcm24_p = dir + "/raw24_4ch.pcm";
        CHECK(WriteBytes(pcm24_p, raw24.data(), raw24.size()), "write raw24_4ch.pcm");

        // Test S24_3LE -> S24_3LE (4ch), S24_3LE -> S32_LE (4ch), S24_3LE -> S16_LE (4ch),
        // and hw_ch=2 -> dst_ch=4 zero fill (no fake {l,r,l,r})
        for (uint32_t dst_bits : {16u, 24u, 32u}) {
            struct dijun_audio_open_req req {};
            req.sample_rate = 48000u; req.channels = 4u; req.bit_width = dst_bits;
            req.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC; req.ring_frames = 512u;
            struct dijun_audio_open_resp resp {};
            int sfd = -1, efd = -1;
            CHECK(xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd) == 0, "open 4ch pack test");
            // Attach regular PCM file to stream's usb_adc_fd directly to drive xr_pack_capture_frames
            struct xr_audio_stream *st = &ctx.streams[0];
            for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
                if (ctx.streams[i].in_use && ctx.streams[i].stream_id == resp.stream_id) {
                    st = &ctx.streams[i];
                    break;
                }
            }
            st->usb_adc_fd = ::open(pcm24_p.c_str(), O_RDONLY | O_CLOEXEC);
            st->usb_adc_hw_ch = 4u;
            st->usb_adc_hw_bits = 24u;
            st->usb_adc_hw_rate = 48000u;
            CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0) == 0, "start pack");
            struct dijun_audio_xfer_resp xfer {};
            CHECK(xr_audio_pull_capture(&ctx, resp.stream_id, 8u, &xfer) == 0, "pull pack 24b");
            void *mp = ::mmap(nullptr, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
            CHECK(mp != MAP_FAILED, "mmap pack");
            const uint8_t *base = static_cast<const uint8_t *>(mp) + DIJUN_AUDIO_SHM_HEADER_BYTES;
            if (dst_bits == 24u) {
                for (int c = 0; c < 4; ++c) {
                    CHECK(UnpackS24_3LE(base + c * 3) == vals[c], "S24_3LE exact roundtrip incl -8388608");
                }
            } else if (dst_bits == 32u) {
                CHECK(UnpackS32LE(base + 0) == INT32_MIN, "S24_3LE -8388608 -> S32 INT32_MIN");
                CHECK(UnpackS32LE(base + 4) == -256, "S24_3LE -1 -> S32 -256");
                CHECK(UnpackS32LE(base + 8) == 0x7FFFFF00, "S24_3LE +max -> S32");
                CHECK(UnpackS32LE(base + 12) == (-1234567 * 256), "S24_3LE -1234567 -> S32");
            } else {
                const int16_t *s16 = reinterpret_cast<const int16_t *>(base);
                CHECK(s16[0] == -32768 && s16[1] == -1 && s16[2] == 32767, "S24_3LE -> S16 exact");
            }
            ::munmap(mp, resp.ring_bytes);
            CHECK(xr_audio_close_stream(&ctx, resp.stream_id) == 0, "close pack");
            ::close(sfd);
            ::close(efd);
        }

        // hw_ch=2 S32 (INT32_MIN, -1) -> dst_ch=4 S32: ch2/ch3 MUST be 0 (never duplicated)
        int32_t raw32[4 * 2] = {INT32_MIN, -1, 0x7FFFFFFF, -987654321, INT32_MIN, 0, 12345, -12345};
        std::string pcm32_p = dir + "/raw32_2ch.pcm";
        CHECK(WriteBytes(pcm32_p, raw32, sizeof(raw32)), "write raw32_2ch.pcm");
        struct dijun_audio_open_req req {};
        req.sample_rate = 48000u; req.channels = 4u; req.bit_width = 32u;
        req.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC; req.ring_frames = 512u;
        struct dijun_audio_open_resp resp {};
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, true, &req, &resp, &sfd, &efd) == 0, "open hw2->dst4");
        struct xr_audio_stream *st = nullptr;
        for (size_t i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (ctx.streams[i].in_use && ctx.streams[i].stream_id == resp.stream_id) st = &ctx.streams[i];
        }
        CHECK(st != nullptr, "find stream");
        st->usb_adc_fd = ::open(pcm32_p.c_str(), O_RDONLY | O_CLOEXEC);
        st->usb_adc_hw_ch = 2u;
        st->usb_adc_hw_bits = 32u;
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0) == 0, "start hw2->dst4");
        struct dijun_audio_xfer_resp xfer {};
        CHECK(xr_audio_pull_capture(&ctx, resp.stream_id, 4u, &xfer) == 0, "pull hw2->dst4");
        void *mp = ::mmap(nullptr, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        const uint8_t *base = static_cast<const uint8_t *>(mp) + DIJUN_AUDIO_SHM_HEADER_BYTES;
        CHECK(UnpackS32LE(base + 0) == INT32_MIN && UnpackS32LE(base + 4) == -1 &&
              UnpackS32LE(base + 8) == 0 && UnpackS32LE(base + 12) == 0,
              "hw_ch=2 -> dst_ch=4 zero-fills missing ch2/ch3");

        // 1C: Memfd ring tamper guard -> must return -EPROTO (no OOB write)
        auto *hdr = static_cast<struct dijun_audio_shm_ring *>(mp);
        uint32_t orig_cap = hdr->capacity_frames;
        hdr->capacity_frames = 65536u;
        CHECK(xr_audio_pull_capture(&ctx, resp.stream_id, 4u, &xfer) == -EPROTO,
              "reject tampered ring capacity_frames with -EPROTO");
        hdr->capacity_frames = orig_cap;
        ::munmap(mp, resp.ring_bytes);
        xr_audio_close_stream(&ctx, resp.stream_id);
        ::close(sfd);
        ::close(efd);

        // Also verify render commit ring tamper rejection
        struct dijun_audio_open_req rreq {};
        rreq.sample_rate = 48000u; rreq.channels = 2u; rreq.bit_width = 16u; rreq.ring_frames = 512u;
        CHECK(xr_audio_open_stream(&ctx, false, &rreq, &resp, &sfd, &efd) == 0, "open render tamper");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, resp.stream_id, 0) == 0,
              "start render tamper");
        void *rmp = ::mmap(nullptr, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        auto *rhdr = static_cast<struct dijun_audio_shm_ring *>(rmp);
        rhdr->capacity_frames = 1024u;
        CHECK(xr_audio_commit_render(&ctx, resp.stream_id, 16u, &xfer) == -EPROTO,
              "reject tampered render ring capacity_frames with -EPROTO");
        ::munmap(rmp, resp.ring_bytes);
        xr_audio_close_stream(&ctx, resp.stream_id);
        ::close(sfd);
        ::close(efd);
    }

    // 1D: Non-mock mock-tinyalsa pause/resume + VOICE_COMM route retention + -EPIPE recovery
    //     + mixed bit-width (16-bit + 24-bit) shared_cap_pcm fanout
    {
        ResetMockTiny();
        struct xr_audio_ctx hw;
        std::memset(&hw, 0, sizeof(hw));
        CHECK(xr_audio_init(&hw, true) == 0, "init hw ctx");
        hw.mock_mode = false;
        hw.fn_pcm_open = MockPcmOpen;
        hw.fn_pcm_is_ready = MockPcmIsReady;
        hw.fn_pcm_close = MockPcmClose;
        hw.fn_pcm_prepare = MockPcmPrepare;
        hw.fn_pcm_readi = MockPcmReadi;
        hw.fn_ar_apply_and_update = MockArApply;
        hw.fn_ar_reset_and_update = MockArReset;
        hw.ar_handle = reinterpret_cast<void *>(0x1);

        struct dijun_audio_open_req q1 {};
        q1.sample_rate = 48000u; q1.channels = 4u; q1.bit_width = 16u;
        q1.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_VOICE_COMM;
        q1.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        q1.ring_frames = 512u;
        struct dijun_audio_open_resp r1 {};
        int sfd1 = -1, efd1 = -1;
        CHECK(xr_audio_open_stream(&hw, true, &q1, &r1, &sfd1, &efd1) == 0, "open shared 4ch 16b");

        // Second concurrent capture stream on same pcmC0D2c with 24-bit width!
        struct dijun_audio_open_req q2 = q1;
        q2.bit_width = 24u;
        struct dijun_audio_open_resp r2 {};
        int sfd2 = -1, efd2 = -1;
        CHECK(xr_audio_open_stream(&hw, true, &q2, &r2, &sfd2, &efd2) == 0, "open shared 4ch 24b");
        CHECK(g_tiny_next == 1 && hw.shared_cap_refs == 2u, "shared_cap_pcm multiplexed");

        CHECK(xr_audio_stream_ctl(&hw, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0) == 0, "start s1");
        CHECK(xr_audio_stream_ctl(&hw, DIJUN_AUDIO_OP_START_CAPTURE, r2.stream_id, 0) == 0, "start s2");
        int prep_before = g_tiny_pcms[0].prepare_calls;

        // Inject -EPIPE overrun once and pull s1 -> must prepare + retry + fanout to 24-bit s2!
        g_tiny_pcms[0].inject_epipe_once = 1;
        struct dijun_audio_xfer_resp x1 {};
        CHECK(xr_audio_pull_capture(&hw, r1.stream_id, 16u, &x1) == 0 && x1.processed_frames == 16u,
              "pull s1 recovers from -EPIPE");
        CHECK(g_tiny_pcms[0].prepare_calls == prep_before + 1, "-EPIPE triggered fn_pcm_prepare");

        // Verify 24-bit peer s2 received exact fanout samples including -32768 -> -8388608
        void *mp2 = ::mmap(nullptr, r2.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, sfd2, 0);
        auto *hdr2 = static_cast<struct dijun_audio_shm_ring *>(mp2);
        CHECK(hdr2->write_frames == 16u, "mixed bit-width 24-bit peer received 16 fanout frames");
        const uint8_t *b2 = static_cast<const uint8_t *>(mp2) + DIJUN_AUDIO_SHM_HEADER_BYTES;
        CHECK(UnpackS24_3LE(b2 + 0) == -8388608, "fanout s2 ch0 == -8388608");
        CHECK(UnpackS24_3LE(b2 + 3) == (16384 * 256), "fanout s2 ch1 == 16384<<8");
        CHECK(UnpackS24_3LE(b2 + 6) == (-12345 * 256), "fanout s2 ch2 == -12345<<8");
        CHECK(UnpackS24_3LE(b2 + 9) == (23456 * 256), "fanout s2 ch3 == 23456<<8");
        ::munmap(mp2, r2.ring_bytes);

        // Pause both streams -> resume s1 -> must call fn_pcm_prepare AND keep VOICE_COMM route
        CHECK(xr_audio_stream_ctl(&hw, DIJUN_AUDIO_OP_STOP_CAPTURE, r2.stream_id, 0) == 0, "stop s2");
        CHECK(xr_audio_stream_ctl(&hw, DIJUN_AUDIO_OP_STOP_CAPTURE, r1.stream_id, 0) == 0, "stop s1");
        int prep_paused = g_tiny_pcms[0].prepare_calls;
        g_ar_applied.clear();
        CHECK(xr_audio_stream_ctl(&hw, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0) == 0, "resume s1");
        CHECK(g_tiny_pcms[0].prepare_calls == prep_paused + 1, "resume from pause calls fn_pcm_prepare");
        CHECK(std::strstr(hw.active_voice_path_in, "voice") != nullptr ||
              std::strstr(hw.active_voice_path_in, "voip") != nullptr ||
              std::strstr(hw.active_path_in, "voice") != nullptr ||
              std::strstr(hw.active_path_in, "record") != nullptr,
              "resume preserves valid voice capture route");

        xr_audio_close_stream(&hw, r2.stream_id);
        xr_audio_close_stream(&hw, r1.stream_id);
        ::close(sfd1); ::close(efd1);
        ::close(sfd2); ::close(efd2);
        hw.ar_handle = nullptr;
        xr_audio_deinit(&hw);
    }

    // 1E: F-1 cirrus-csdsp optional read-only tag (default stock + whitelist + reject traversal)
    {
        ::unlink(csdsp_p.c_str());
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(state_p).find("csdsp_preset=stock\n") != std::string::npos, "csdsp default stock");

        WriteText(csdsp_p, "0\n");
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(state_p).find("csdsp_preset=stock\n") != std::string::npos, "csdsp '0' -> stock");

        WriteText(csdsp_p, "off\n");
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(state_p).find("csdsp_preset=stock\n") != std::string::npos, "csdsp 'off' -> stock");

        WriteText(csdsp_p, "cs35l43_safe_flat\n");
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(state_p).find("csdsp_preset=cs35l43_safe_flat\n") != std::string::npos,
              "csdsp valid preset accepted");

        for (const char *bad : {"../evil", "a/b", "a;rm", "bad space",
                                "abcdefghijklmnopqrstuvwxyz0123456789_0123456789_extra"}) {
            WriteText(csdsp_p, std::string(bad) + "\n");
            xr_audio_write_runtime_state(&ctx);
            CHECK(ReadText(state_p).find("csdsp_preset=stock\n") != std::string::npos,
                  "csdsp invalid preset falls back to stock");
        }
    }

    // 1F: 0111 (+x only, no +r) ancestor directory traversal + FIFO hang defense + //, /./, symlink, ..
    {
        std::string xonly = dir + "/xonly";
        std::string xsub = xonly + "/sub";
        MkdirP(xsub);
        std::string xprof = xsub + "/prof.conf";
        WriteText(xprof, "outdoor_boost_200=1\nheadset_mute_ramp_ms=33\n");
        CHECK(::chmod(xonly.c_str(), 0111) == 0, "chmod 0111 xonly");

        // Confirm O_RDONLY|O_DIRECTORY truly fails EACCES on non-root hosts
        if (::geteuid() != 0) {
            int test_rd = ::open(xonly.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHECK(test_rd < 0 && errno == EACCES, "sanity: O_RDONLY|O_DIRECTORY fails EACCES on 0111");
            if (test_rd >= 0) ::close(test_rd);
        }

        // Valid path with collapsed '//' and interior '/./' inside 0111 parent MUST succeed
        std::string norm_p = xonly + "//./sub//prof.conf";
        ::setenv("DIJUN_AUDIO_PROFILE_CONF", norm_p.c_str(), 1);
        xr_audio_reload_profile_conf(&ctx, true);
        struct dijun_audio_profile_cfg got {};
        xr_audio_get_profile(&ctx, &got);
        CHECK(got.outdoor_boost_200 == 1u && got.headset_mute_ramp_ms == 33u,
              "xr_audio O_PATH traverses 0111 parent with // and /./");

        // Restore mode for cleanup later
        ::chmod(xonly.c_str(), 0755);

        // Reject symlinked ancestor, leaf symlink, '..' traversal, trailing '/', and FIFO (no hang)
        std::string real_f = dir + "/real_prof.conf";
        WriteText(real_f, "headset_mute_ramp_ms=77\n");
        std::string sym_f = dir + "/sym_prof.conf";
        ::unlink(sym_f.c_str());
        CHECK(::symlink(real_f.c_str(), sym_f.c_str()) == 0, "symlink leaf");
        std::string sym_dir = dir + "/sym_dir";
        ::unlink(sym_dir.c_str());
        CHECK(::symlink(xsub.c_str(), sym_dir.c_str()) == 0, "symlink dir");
        std::string fifo_f = dir + "/fifo_prof.conf";
        ::unlink(fifo_f.c_str());
        CHECK(::mkfifo(fifo_f.c_str(), 0644) == 0, "mkfifo prof");

        for (const std::string &bad_p : {
                 sym_f,
                 sym_dir + "/prof.conf",
                 xonly + "/sub/../sub/prof.conf",
                 real_f + "/",
                 fifo_f}) {
            uint64_t t0 = NowMs();
            ::setenv("DIJUN_AUDIO_PROFILE_CONF", bad_p.c_str(), 1);
            xr_audio_reload_profile_conf(&ctx, true);
            uint64_t dt = NowMs() - t0;
            CHECK(dt < 200ULL, "xr_audio bad/FIFO profile returns immediately (<200ms)");
            xr_audio_get_profile(&ctx, &got);
            CHECK(got.headset_mute_ramp_ms != 77u, "xr_audio refused unsafe profile path");
        }

        // Write runtime state to FIFO (both no-reader AND with open reader) -> must not hang or write
        std::string fifo_st = dir + "/fifo_state";
        ::unlink(fifo_st.c_str());
        CHECK(::mkfifo(fifo_st.c_str(), 0644) == 0, "mkfifo state");
        ::setenv("DIJUN_AUDIO_RUNTIME_STATE", fifo_st.c_str(), 1);
        uint64_t t0 = NowMs();
        xr_audio_write_runtime_state(&ctx);
        CHECK(NowMs() - t0 < 200ULL, "write_runtime_state no-reader FIFO returns immediately");
        int rfd = ::open(fifo_st.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        CHECK(rfd >= 0, "open fifo reader");
        t0 = NowMs();
        xr_audio_write_runtime_state(&ctx);
        CHECK(NowMs() - t0 < 200ULL, "write_runtime_state with-reader FIFO returns immediately");
        char probe_b[16];
        ssize_t pr = ::read(rfd, probe_b, sizeof(probe_b));
        CHECK(pr <= 0, "zero bytes leaked into state FIFO");
        ::close(rfd);
        ::setenv("DIJUN_AUDIO_PROFILE_CONF", prof_p.c_str(), 1);
        ::setenv("DIJUN_AUDIO_RUNTIME_STATE", state_p.c_str(), 1);
    }

    // 1G: CS35L43 6-point protection gate & b000030 post-DSP1 Digital PCM Volume balance (397/389)
    {
        struct xr_cs35l43_dsp_probe p {};
        p.preload_b = 1; p.preload_t = 1;
        p.dsp_mode_b = 1; p.dsp_mode_t = 1;
        p.fw_prot_b = true; p.fw_prot_t = true;
        p.pcm_src_dsp_b = true; p.pcm_src_dsp_t = true;
        p.live_calr_b = 8500; p.live_calr_t = 9100;
        p.persist_calr_ok = true;
        char reason[64] = {};
        CHECK(xr_audio_eval_cs35l43_protection(&p, reason, sizeof(reason)), "CS35L43 full 6-pt pass");
        ctx.dsp_hw_verified = true;
        ctx.smartpa_protected = true;
        ctx.calr_b = 8500;
        ctx.calr_t = 9100;
        ctx.calr_valid = true;
        ctx.profile.speaker_full_power = 1u;
        xr_audio_compute_speaker_hw_gains(&ctx);
        CHECK(ctx.eff_b_amp_gain == 18u && ctx.eff_t_amp_gain == 18u &&
              ctx.eff_b_dig_vol == 397u && ctx.eff_t_dig_vol == 389u,
              "CS35L43 protected 18/18 dB, 397/389 (-3.00/-5.00 dB)");

        // Drop one factor -> fail-closed
        p.pcm_src_dsp_t = false;
        CHECK(!xr_audio_eval_cs35l43_protection(&p, reason, sizeof(reason)),
              "CS35L43 drops if T PCM Source != DSP");
        ctx.dsp_hw_verified = false;
        xr_audio_compute_speaker_hw_gains(&ctx);
        CHECK(ctx.eff_b_amp_gain <= 10u && ctx.eff_b_dig_vol <= 401u && ctx.eff_t_dig_vol <= 397u,
              "CS35L43 unprotected fail-safe redline");
    }

    // 1H: TSan concurrent reload_profile_conf / set_profile / get_profile / pre_route_mute
    {
        WriteText(prof_p, "outdoor_boost_200=0\nheadset_mute_ramp_ms=15\n");
        std::atomic<bool> stop_flag{false};
        struct ThrArg { struct xr_audio_ctx *c; std::atomic<bool> *stop; int id; };
        auto worker = [](void *a) -> void * {
            auto *ta = static_cast<ThrArg *>(a);
            for (int i = 0; i < 60 && !ta->stop->load(std::memory_order_relaxed); ++i) {
                if (ta->id == 0) {
                    xr_audio_reload_profile_conf(ta->c, true);
                } else if (ta->id == 1) {
                    struct dijun_audio_profile_cfg cfg {};
                    xr_audio_get_profile(ta->c, &cfg);
                    cfg.headset_mute_ramp_ms = static_cast<uint32_t>(10 + (i % 20));
                    cfg.outdoor_boost_200 = static_cast<uint32_t>(i & 1);
                    (void)xr_audio_set_profile(ta->c, &cfg);
                } else {
                    struct dijun_audio_preroute_mute_req mr {};
                    mr.ramp_ms = 0u;
                    mr.next_route_id = DIJUN_AUDIO_ROUTE_SPEAKER;
                    mr.flags = static_cast<uint32_t>(i & 1);
                    (void)xr_audio_pre_route_mute(ta->c, &mr);
                }
            }
            return nullptr;
        };
        pthread_t th[3];
        ThrArg args[3] = {{&ctx, &stop_flag, 0}, {&ctx, &stop_flag, 1}, {&ctx, &stop_flag, 2}};
        for (int i = 0; i < 3; ++i) CHECK(::pthread_create(&th[i], nullptr, worker, &args[i]) == 0, "spawn xr thr");
        for (int i = 0; i < 3; ++i) ::pthread_join(th[i], nullptr);
    }

    xr_audio_deinit(&ctx);
}

// ============================================================================
// PART 2: dijun_typec_audio_router.c tests
// ============================================================================
static void *TruncatedSockServer(void *arg)
{
    int lfd = *static_cast<int *>(arg);
    struct pollfd pfd { lfd, POLLIN, 0 };
    if (::poll(&pfd, 1, 2000) <= 0 || (pfd.revents & POLLIN) == 0) {
        return nullptr;
    }
    int cfd = ::accept(lfd, nullptr, nullptr);
    if (cfd >= 0) {
        char req[128];
        (void)::recv(cfd, req, sizeof(req), 0);
        // Send truncated 12-byte response (< 24-byte header + 32-byte status resp)
        char junk[12] = {1, 2, 3, 4};
        (void)::send(cfd, junk, sizeof(junk), 0);
        ::close(cfd);
    }
    return nullptr;
}

static void TestTypecAudioRouter(const std::string &root, const char *router_bin)
{
    std::printf("[TEST 2] dijun_typec_audio_router.c ...\n");
    std::string dir = root + "/typec";
    std::string sys = dir + "/sysroot";
    MkdirP(sys + "/data/vendor/dijun");
    MkdirP(sys + "/dev/input");

    // 2A: Real NUL-separated kernel Netlink uevent packet (was broken by strstr stopping at first '\0')
    {
        const char pkt[] =
            "add@/devices/platform/soc/headset/input/input9/event9\0"
            "ACTION=add\0"
            "DEVPATH=/devices/platform/soc/headset/input/input9/event9\0"
            "SUBSYSTEM=input\0"
            "DEVNAME=input/event9\0";
        CHECK(typec_audio_uevent_is_input(pkt, sizeof(pkt) - 1u),
              "NUL-separated SUBSYSTEM=input detected (fixed strstr bug)");
        const char pkt_snd[] = "add@/devices/sound/card2\0ACTION=add\0SUBSYSTEM=sound\0";
        CHECK(typec_audio_uevent_is_relevant(pkt_snd, sizeof(pkt_snd) - 1u),
              "NUL-separated sound uevent marked relevant");

        const char pkt_other[] = "change@/devices/power\0ACTION=change\0SUBSYSTEM=power_supply\0";
        CHECK(!typec_audio_uevent_is_input(pkt_other, sizeof(pkt_other) - 1u),
              "non-input uevent rejected");
        const char pkt_prefix[] = "add@/x\0SUBSYSTEM=input_foo\0";
        CHECK(!typec_audio_uevent_is_input(pkt_prefix, sizeof(pkt_prefix) - 1u),
              "SUBSYSTEM=input_foo exact token match");
    }

    // 2B: 0111 ancestor directory + atomic PnP publish + FIFO / symlink / dotdot defense
    {
        struct typec_audio_probe_result res {};
        res.usb_card_idx = 2;
        res.usb_has_playback = 1;
        res.usb_has_capture = 1;
        res.selected_out_route = DIJUN_AUDIO_ROUTE_USB_HEADSET;
        res.selected_in_route = DIJUN_AUDIO_ROUTE_USB_MIC;
        std::snprintf(res.usb_card_name, sizeof(res.usb_card_name), "DAC \"Pro\" \\HiRes");

        std::string dv = sys + "/data/vendor";
        CHECK(::chmod(dv.c_str(), 0111) == 0, "chmod 0111 data/vendor");
        int prc = typec_audio_publish_pnp_state(sys.c_str(), &res,
                                                DIJUN_AUDIO_ROUTE_SPEAKER,
                                                DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
                                                -1, 42ULL);
        CHECK(prc == 0, "publish_pnp_state succeeds through 0111 parent via O_PATH");

        // Verify audio_pnp.state created and .tmp removed
        std::string st_txt = ReadText(sys + "/data/vendor/dijun/audio_pnp.state");
        CHECK(st_txt.find("seq=42\n") != std::string::npos &&
              st_txt.find("card_idx=2\n") != std::string::npos &&
              st_txt.find("has_mic=1\n") != std::string::npos,
              "published PnP state contains seq/card_idx/has_mic");

        // Also test dp_audio_policy.conf with extreme overflow integer & 0111 parent
        WriteText(sys + "/data/vendor/dijun/dp_audio_policy.conf",
                  "policy=dp_sink\nbit_exact_lpcm=1\nhpd_debounce_ms=9999999999999999999999\n");
        WriteText(sys + "/data/vendor/dijun/dp_audio.state",
                  "connected=1\naudio_sink=1\nsad_count=99999999999999999\nmax_channels=2\n");
        struct typec_audio_probe_result probed {};
        CHECK(typec_audio_probe(sys.c_str(), &probed) == 0, "typec_audio_probe through 0111 parent");
        CHECK(probed.dp_connected == 1 && probed.dp_audio_sink == 1 &&
              probed.dp_policy == 1 && probed.dp_hpd_debounce_ms <= 5000u,
              "overflow dp_hpd_debounce_ms safely bounded/fallback");
        ::chmod(dv.c_str(), 0755);

        // Replace audio_pnp.state.tmp with FIFO -> publish MUST fail immediately (<200ms)
        std::string tmp_fifo = sys + "/data/vendor/dijun/audio_pnp.state.tmp";
        ::unlink(tmp_fifo.c_str());
        CHECK(::mkfifo(tmp_fifo.c_str(), 0644) == 0, "mkfifo pnp.state.tmp");
        uint64_t t0 = NowMs();
        int frc = typec_audio_publish_pnp_state(sys.c_str(), &res,
                                                DIJUN_AUDIO_ROUTE_SPEAKER,
                                                DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
                                                -1, 43ULL);
        CHECK(frc < 0 && (NowMs() - t0) < 200ULL, "publish_pnp_state rejects FIFO tmp without hang");
        ::unlink(tmp_fifo.c_str());

        // Replace dp_audio.state with FIFO -> probe MUST NOT hang and dp_connected==0
        std::string dp_fifo = sys + "/data/vendor/dijun/dp_audio.state";
        ::unlink(dp_fifo.c_str());
        CHECK(::mkfifo(dp_fifo.c_str(), 0644) == 0, "mkfifo dp_audio.state");
        t0 = NowMs();
        std::memset(&probed, 0, sizeof(probed));
        CHECK(typec_audio_probe(sys.c_str(), &probed) == 0, "probe with FIFO dp_audio.state returns 0");
        CHECK((NowMs() - t0) < 200ULL && probed.dp_connected == 0, "FIFO dp_audio.state skipped safely");
        ::unlink(dp_fifo.c_str());

        // Replace /dev/uinput with FIFO & symlink -> typec_headset_open_uinput rejects immediately
        std::string ui_p = sys + "/dev/uinput";
        ::unlink(ui_p.c_str());
        CHECK(::mkfifo(ui_p.c_str(), 0644) == 0, "mkfifo uinput");
        t0 = NowMs();
        CHECK(typec_headset_open_uinput(sys.c_str()) < 0 && (NowMs() - t0) < 200ULL,
              "open_uinput rejects FIFO without hang");
        ::unlink(ui_p.c_str());
        std::string dummy_r = dir + "/dummy_reg";
        WriteText(dummy_r, "x");
        CHECK(::symlink(dummy_r.c_str(), ui_p.c_str()) == 0, "symlink uinput");
        CHECK(typec_headset_open_uinput(sys.c_str()) < 0, "open_uinput rejects symlink");
        ::unlink(ui_p.c_str());

        // Reject sysroot with '..'
        std::string bad_root = sys + "/../sysroot";
        CHECK(typec_audio_publish_pnp_state(bad_root.c_str(), &res, 1u, 101u, -1, 44ULL) < 0,
              "publish_pnp_state rejects '..' sysroot");
    }

    // 2C: Debouncer negative default_ms preserved (blocking poll(-1))
    {
        struct typec_dp_debouncer db {};
        db.initialized = true;
        db.pending_active = false;
        CHECK(typec_dp_debouncer_next_timeout_ms(&db, 1000ULL, -1) == -1,
              "debouncer idle returns -1 for deep-sleep blocking poll");
        db.pending_active = true;
        db.pending_since_ms = 1000ULL;
        db.debounce_ms = 250u;
        CHECK(typec_dp_debouncer_next_timeout_ms(&db, 1100ULL, -1) == 150,
              "debouncer pending returns remaining 150ms when default_ms==-1");
    }

    // 2D: Truncated status response over SOCK_SEQPACKET rejected cleanly
    {
        std::string sock_p = root + "/a.sock";
        CHECK(sock_p.size() < sizeof(sockaddr_un::sun_path), "unix socket path fits sun_path (<108B)");
        ::unlink(sock_p.c_str());
        int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        CHECK(lfd >= 0, "create seqpacket sock");
        struct sockaddr_un su {};
        su.sun_family = AF_UNIX;
        std::snprintf(su.sun_path, sizeof(su.sun_path), "%s", sock_p.c_str());
        bool bound = (lfd >= 0 && ::bind(lfd, reinterpret_cast<struct sockaddr *>(&su), sizeof(su)) == 0 &&
                      ::listen(lfd, 2) == 0);
        CHECK(bound, "bind+listen sock");
        if (bound) {
            pthread_t sthr;
            if (::pthread_create(&sthr, nullptr, TruncatedSockServer, &lfd) == 0) {
                int rc = typec_audio_send_route(sock_p.c_str(), DIJUN_AUDIO_ROUTE_SPEAKER, 0u, 1u);
                ::pthread_join(sthr, nullptr);
                CHECK(rc < 0, "send_route rejects truncated server response");
            }
        }
        if (lfd >= 0) ::close(lfd);
        ::unlink(sock_p.c_str());
    }

    // 2E: Live --watch subprocess deep-sleep verification (zero high-freq polling)
    if (router_bin && router_bin[0] != '\0') {
        std::string metrics_p = dir + "/watch_metrics.txt";
        ::unlink(metrics_p.c_str());
        std::string fake_sock = dir + "/nonexistent.sock";
        pid_t pid = ::fork();
        if (pid == 0) {
            int dn = ::open("/dev/null", O_WRONLY);
            if (dn >= 0) {
                ::dup2(dn, STDOUT_FILENO);
                ::dup2(dn, STDERR_FILENO);
                ::close(dn);
            }
            ::execl(router_bin, router_bin,
                    "--sysroot", sys.c_str(),
                    "--sock", fake_sock.c_str(),
                    "--watch",
                    "--metrics-out", metrics_p.c_str(),
                    static_cast<char *>(nullptr));
            ::_exit(127);
        }
        CHECK(pid > 0, "fork router --watch");
        if (pid > 0) {
            struct timespec sl {0, 450000000L}; // 450 ms idle window
            ::nanosleep(&sl, nullptr);
            ::kill(pid, SIGTERM);
            int status = 0;
            ::waitpid(pid, &status, 0);
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "router --watch exits cleanly on SIGTERM");
            std::string m = ReadText(metrics_p);
            const char *lp = std::strstr(m.c_str(), "loop_iterations=");
            unsigned long long iters = lp ? std::strtoull(lp + 16, nullptr, 10) : 9999ULL;
            CHECK(lp != nullptr && iters <= 3ULL,
                  "router --watch idle 450ms loop_iterations <= 3 (#10B deep-sleep friendly)");
        }

        // Also verify --probe --json escapes quotes/backslashes in card name
        std::string card_id = sys + "/proc/asound/cards";
        WriteText(card_id, " 2 [DAC2           ]: USB-Audio - Acme \"HiFi\" \\DAC\n");
        MkdirP(sys + "/proc/asound/card2");
        WriteText(sys + "/proc/asound/card2/stream0", "Playback:\n  Status: Stop\n  Rates: 48000\n");
        WriteText(sys + "/proc/asound/card2/pcm0p/info", "card: 2\n");
        int pfd[2] = {-1, -1};
        if (::pipe(pfd) == 0) {
            pid_t jpid = ::fork();
            if (jpid == 0) {
                ::close(pfd[0]);
                ::dup2(pfd[1], STDOUT_FILENO);
                ::close(pfd[1]);
                ::execl(router_bin, router_bin, "--sysroot", sys.c_str(),
                        "--probe", "--json", static_cast<char *>(nullptr));
                ::_exit(127);
            }
            ::close(pfd[1]);
            std::string jout;
            char jb[512];
            ssize_t jr;
            while ((jr = ::read(pfd[0], jb, sizeof(jb))) > 0) jout.append(jb, static_cast<size_t>(jr));
            ::close(pfd[0]);
            int st2 = 0;
            ::waitpid(jpid, &st2, 0);
            CHECK(WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "router --probe --json rc==0");
            CHECK(jout.find("\\\"HiFi\\\"") != std::string::npos &&
                  jout.find("\\\\DAC") != std::string::npos,
                  "JSON escapes quote and backslash in usb_card_name");
        }
    }
}

// ============================================================================
// PART 3: audio_hdi_pnp_server.c tests
// ============================================================================
static size_t HdfEventCount()
{
    ::pthread_mutex_lock(&g_hdf_mu);
    size_t n = g_hdf_events.size();
    ::pthread_mutex_unlock(&g_hdf_mu);
    return n;
}

static void WaitForHdfEvents(size_t target, uint64_t timeout_ms)
{
    uint64_t end = NowMs() + timeout_ms;
    while (NowMs() < end) {
        if (HdfEventCount() >= target) return;
        struct timespec sl {0, 10000000L}; // 10 ms
        ::nanosleep(&sl, nullptr);
    }
}

static void TestAudioPnpServer(const std::string &root)
{
    std::printf("[TEST 3] audio_hdi_pnp_server.c ...\n");
    std::string dir = root + "/pnp";
    std::string xonly = dir + "/xonly";
    std::string sub = xonly + "/sub";
    MkdirP(sub);
    std::string st_path = sub + "/audio_pnp.state";

    // 3A: 0111 parent traversal + // & /./ normalization
    WriteText(st_path,
              "event_type=1\npnp_device_type=8\nohos_device_type=22\n"
              "has_mic=1\ncard_idx=2\ndev_idx=0\nroute_id=5\nin_route_id=104\n"
              "seq=10\ndevice_name=usb_headset\n");
    CHECK(::chmod(xonly.c_str(), 0111) == 0, "chmod 0111 pnp xonly");
    struct dijun_pnp_parsed_state parsed {};
    std::string norm_st = xonly + "//./sub//audio_pnp.state";
    CHECK(dijun_audio_pnp_parse_state_file(norm_st.c_str(), &parsed) == 0,
          "pnp parse succeeds through 0111 parent with // and /./");
    CHECK(parsed.event_type == 1 && parsed.pnp_device_type == 8 &&
          parsed.has_mic == 1 && parsed.card_idx == 2 && parsed.seq == 10ULL,
          "pnp parsed fields exact");
    ::chmod(xonly.c_str(), 0755);

    // 3B: FIFO, symlink ancestor, symlink leaf, '..', trailing '/' rejection
    std::string fifo_p = dir + "/pnp.fifo";
    ::unlink(fifo_p.c_str());
    CHECK(::mkfifo(fifo_p.c_str(), 0644) == 0, "mkfifo pnp.fifo");
    std::string sym_f = dir + "/pnp.sym";
    ::unlink(sym_f.c_str());
    CHECK(::symlink(st_path.c_str(), sym_f.c_str()) == 0, "symlink pnp leaf");
    std::string sym_d = dir + "/pnp_dir.sym";
    ::unlink(sym_d.c_str());
    CHECK(::symlink(sub.c_str(), sym_d.c_str()) == 0, "symlink pnp dir");

    for (const std::string &bad : {fifo_p, sym_f, sym_d + "/audio_pnp.state",
                                   sub + "/../sub/audio_pnp.state", st_path + "/"}) {
        uint64_t t0 = NowMs();
        int rc = dijun_audio_pnp_parse_state_file(bad.c_str(), &parsed);
        CHECK(rc < 0 && (NowMs() - t0) < 200ULL, "pnp rejects unsafe/FIFO path without hang");
    }

    // 3C: Overflow / malformed integer rejection
    std::string bad_int = dir + "/bad_int.state";
    WriteText(bad_int, "event_type=1\npnp_device_type=8\nseq=99999999999999999999999999\ncard_idx=99999999999\n");
    int brc = dijun_audio_pnp_parse_state_file(bad_int.c_str(), &parsed);
    CHECK(brc == 0 ? (parsed.seq == 0ULL && parsed.card_idx == 1) : true,
          "pnp rejects overflow integers safely (seq=0, USB default card_idx=1)");

    // 3D: Live watcher Init -> ADD (has_mic=1) -> ADD switch (has_mic=0, dev_idx=1) emits REMOVE+ADD
    //     -> Release -> re-Init with SAME seq=10 does NOT drop event!
    std::string watch_dir = dir + "/watch";
    MkdirP(watch_dir);
    std::string watch_st = watch_dir + "/audio_pnp.state";
    ::unlink(watch_st.c_str());
    ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", watch_st.c_str(), 1);

    ::pthread_mutex_lock(&g_hdf_mu);
    g_hdf_events.clear();
    g_hdf_fail_update = 0;
    ::pthread_mutex_unlock(&g_hdf_mu);

    struct HdfDeviceObject dev {};
    CHECK(driverDesc.Bind(&dev) == 0 && driverDesc.Init(&dev) == 0, "pnp driver Bind+Init #1");

    // Initial ADD with has_mic=1 -> emits output (role=2) + input (role=1) = 2 events
    WriteText(watch_st,
              "event_type=1\npnp_device_type=8\nohos_device_type=22\n"
              "has_mic=1\ncard_idx=1\ndev_idx=0\nseq=10\ndevice_name=usb1\n");
    WaitForHdfEvents(2u, 1000ULL);
    CHECK(HdfEventCount() == 2u, "pnp ADD with mic emitted 2 events (out+in)");

    // Switch dev_idx=1, has_mic=0 on same pnp_device_type=8 -> MUST first REMOVE old (2) then ADD new (1) = 5 total
    WriteText(watch_st,
              "event_type=1\npnp_device_type=8\nohos_device_type=22\n"
              "has_mic=0\ncard_idx=1\ndev_idx=1\nseq=11\ndevice_name=usb1_nomic\n");
    WaitForHdfEvents(5u, 1000ULL);
    CHECK(HdfEventCount() == 5u, "pnp ADD dev_idx/has_mic change emits REMOVE(2)+ADD(1)");

    // Delete watch dir -> worker enters backoff (does NOT spin 100% CPU), then recreate & verify recovery
    ::unlink(watch_st.c_str());
    CHECK(::rmdir(watch_dir.c_str()) == 0, "rmdir watch_dir to trigger IN_DELETE_SELF backoff");
    struct timespec sl_short {0, 80000000L}; // 80 ms
    ::nanosleep(&sl_short, nullptr);
    MkdirP(watch_dir);
    WriteText(watch_st,
              "event_type=2\npnp_device_type=8\nohos_device_type=22\n"
              "has_mic=0\ncard_idx=1\ndev_idx=1\nseq=12\ndevice_name=usb1_nomic\n");
    WaitForHdfEvents(6u, 1500ULL);
    CHECK(HdfEventCount() >= 6u, "pnp worker recovered watch after dir delete+recreate");

    // Release must wake up cleanly and reset last_seq so re-Init with seq=10 dispatches again
    driverDesc.Release(&dev);
    ::pthread_mutex_lock(&g_hdf_mu);
    g_hdf_events.clear();
    ::pthread_mutex_unlock(&g_hdf_mu);

    WriteText(watch_st,
              "event_type=1\npnp_device_type=1024\nohos_device_type=27\n"
              "has_mic=0\ncard_idx=0\ndev_idx=0\nseq=10\ndevice_name=dp_sink\n");
    CHECK(driverDesc.Init(&dev) == 0, "pnp driver re-Init #2");
    WaitForHdfEvents(1u, 1000ULL);
    CHECK(HdfEventCount() >= 1u, "pnp re-Init cleared last_seq and dispatched seq=10 DP ADD");
    driverDesc.Release(&dev);
}

// ============================================================================
// PART 4: cs40l26_evdev.cpp tests
// ============================================================================
struct MockVibState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool present = true;
    int  next_fd = 100;
    int  open_fd = -1;
    int  next_eid = 1;
    int  last_open_flags = 0;

    int  fail_stop_errno = 0;
    int  fail_gain_errno = 0;
    int  fail_play_errno = 0;
    int  fail_sff_errno  = 0;
    bool drop_present_after_sff_fail = false;

    int  cnt_open = 0;
    int  cnt_close = 0;
    int  cnt_sff = 0;
    int  cnt_sff_neg_fd = 0;
    int  cnt_rmff = 0;
    int  cnt_rmff_neg_fd = 0;
    int  cnt_write_play = 0;
    int  cnt_write_stop = 0;
    int  cnt_write_gain = 0;
};

static MockVibState g_mv;

static void ResetMockVib()
{
    ::pthread_mutex_lock(&g_mv.mu);
    g_mv.present = true;
    g_mv.next_fd = 100;
    g_mv.open_fd = -1;
    g_mv.next_eid = 1;
    g_mv.last_open_flags = 0;
    g_mv.fail_stop_errno = 0;
    g_mv.fail_gain_errno = 0;
    g_mv.fail_play_errno = 0;
    g_mv.fail_sff_errno = 0;
    g_mv.drop_present_after_sff_fail = false;
    g_mv.cnt_open = 0;
    g_mv.cnt_close = 0;
    g_mv.cnt_sff = 0;
    g_mv.cnt_sff_neg_fd = 0;
    g_mv.cnt_rmff = 0;
    g_mv.cnt_rmff_neg_fd = 0;
    g_mv.cnt_write_play = 0;
    g_mv.cnt_write_stop = 0;
    g_mv.cnt_write_gain = 0;
    ::pthread_mutex_unlock(&g_mv.mu);
}

static size_t MVListNodes(char paths[kMaxInputEventNodes][kMaxInputPathLen]) noexcept
{
    ::pthread_mutex_lock(&g_mv.mu);
    bool p = g_mv.present;
    ::pthread_mutex_unlock(&g_mv.mu);
    if (!p) return 0U;
    std::snprintf(paths[0], kMaxInputPathLen, "/dev/input/event8");
    return 1U;
}

static int MVOpen(const char *path, int flags) noexcept
{
    (void)path;
    ::pthread_mutex_lock(&g_mv.mu);
    if (!g_mv.present) {
        ::pthread_mutex_unlock(&g_mv.mu);
        errno = ENODEV;
        return -1;
    }
    g_mv.last_open_flags = flags;
    int fd = g_mv.next_fd++;
    g_mv.open_fd = fd;
    g_mv.cnt_open++;
    ::pthread_mutex_unlock(&g_mv.mu);
    return fd;
}

static int MVClose(int fd) noexcept
{
    ::pthread_mutex_lock(&g_mv.mu);
    g_mv.cnt_close++;
    if (g_mv.open_fd == fd) g_mv.open_fd = -1;
    ::pthread_mutex_unlock(&g_mv.mu);
    return 0;
}

static int MVIoctlPtr(int fd, unsigned long req, void *arg) noexcept
{
    if (req == static_cast<unsigned long>(EVIOCGNAME(127U))) {
        std::snprintf(static_cast<char *>(arg), 127U, "cs40l26_input");
        return 14;
    }
    if (req == static_cast<unsigned long>(EVIOCGSND(8U))) {
        std::memset(arg, 0, 8U);
        return 8;
    }
    if (req == static_cast<unsigned long>(EVIOCSFF)) {
        ::pthread_mutex_lock(&g_mv.mu);
        g_mv.cnt_sff++;
        if (fd < 0) g_mv.cnt_sff_neg_fd++;
        int fe = g_mv.fail_sff_errno;
        if (fe != 0) {
            g_mv.fail_sff_errno = 0;
            if (g_mv.drop_present_after_sff_fail) g_mv.present = false;
            ::pthread_mutex_unlock(&g_mv.mu);
            errno = fe;
            return -1;
        }
        auto *eff = static_cast<struct ff_effect *>(arg);
        eff->id = static_cast<int16_t>((g_mv.next_eid++ % 30) + 1);
        ::pthread_mutex_unlock(&g_mv.mu);
        return 0;
    }
    return 0;
}

static int MVIoctlInt(int fd, unsigned long req, int arg) noexcept
{
    (void)arg;
    if (req == static_cast<unsigned long>(EVIOCRMFF)) {
        ::pthread_mutex_lock(&g_mv.mu);
        g_mv.cnt_rmff++;
        if (fd < 0) g_mv.cnt_rmff_neg_fd++;
        ::pthread_mutex_unlock(&g_mv.mu);
        return 0;
    }
    return 0;
}

static ssize_t MVWrite(int fd, const void *buf, size_t len) noexcept
{
    (void)fd;
    if (len != sizeof(struct input_event)) {
        errno = EINVAL;
        return -1;
    }
    const auto *ev = static_cast<const struct input_event *>(buf);
    ::pthread_mutex_lock(&g_mv.mu);
    if (ev->type == EV_FF && ev->code == FF_GAIN) {
        g_mv.cnt_write_gain++;
        int fe = g_mv.fail_gain_errno;
        if (fe != 0) {
            g_mv.fail_gain_errno = 0;
            ::pthread_mutex_unlock(&g_mv.mu);
            errno = fe;
            return -1;
        }
    } else if (ev->type == EV_FF && ev->value == 0) {
        g_mv.cnt_write_stop++;
        int fe = g_mv.fail_stop_errno;
        if (fe != 0) {
            g_mv.fail_stop_errno = 0;
            ::pthread_mutex_unlock(&g_mv.mu);
            errno = fe;
            return -1;
        }
    } else if (ev->type == EV_FF && ev->value == 1) {
        g_mv.cnt_write_play++;
        int fe = g_mv.fail_play_errno;
        if (fe != 0) {
            g_mv.fail_play_errno = 0;
            ::pthread_mutex_unlock(&g_mv.mu);
            errno = fe;
            return -1;
        }
    }
    ::pthread_mutex_unlock(&g_mv.mu);
    return static_cast<ssize_t>(len);
}

static const DijunVibSysOps kMockVibOps = {
    MVListNodes, MVOpen, MVClose, MVIoctlPtr, MVIoctlInt, MVWrite
};

static double Compute39kHzKnockEnergyRatio(const PwleProfileSpec &sp)
{
    // 48 kHz 2nd-order LRA transfer simulation (f0=129.85 Hz, Q=12.292) with active CLAB brake
    constexpr double fs = 48000.0;
    constexpr double f0 = 129.85;
    constexpr double Q = 12.292;
    const double wn = 2.0 * 3.141592653589793 * f0;
    const double zeta = 1.0 / (2.0 * Q);
    const double dt = 1.0 / fs;

    int n_atk = static_cast<int>(sp.atk_qms * 0.00025 * fs);
    int n_tap = static_cast<int>(sp.taper_qms * 0.00025 * fs);
    int n_brk = static_cast<int>(sp.brake_qms * 0.00025 * fs);
    int n_tot = n_atk + n_tap + n_brk + 480; // +10 ms tail
    std::vector<double> acc(static_cast<size_t>(n_tot), 0.0);

    double x = 0.0, v = 0.0, phase = 0.0;
    for (int i = 0; i < n_tot; ++i) {
        double amp = 0.0, freq = f0, z = zeta;
        if (i < n_atk) {
            double t = (n_atk > 0) ? (static_cast<double>(i) / n_atk) : 1.0;
            amp = (sp.peak_pct / 100.0);
            freq = sp.atk_freq_hz + (sp.settle_freq_hz - sp.atk_freq_hz) * t * 0.5;
        } else if (i < n_atk + n_tap) {
            double t = (n_tap > 0) ? (static_cast<double>(i - n_atk) / n_tap) : 1.0;
            amp = ((sp.peak_pct + (sp.taper_pct - sp.peak_pct) * t) / 100.0);
            freq = sp.settle_freq_hz;
        } else if (i < n_atk + n_tap + n_brk) {
            amp = 0.0;
            z = 0.85; // active CLAB brake damping
        }
        phase += 2.0 * 3.141592653589793 * freq * dt;
        double drive = amp * std::sin(phase);
        double a = drive * wn * wn - 2.0 * z * wn * v - wn * wn * x;
        v += a * dt;
        x += v * dt;
        acc[static_cast<size_t>(i)] = a;
    }

    auto dft_mag2 = [&](double target_hz) -> double {
        double re = 0.0, im = 0.0;
        double w = 2.0 * 3.141592653589793 * target_hz / fs;
        for (int i = 0; i < n_tot; ++i) {
            re += acc[static_cast<size_t>(i)] * std::cos(w * i);
            im -= acc[static_cast<size_t>(i)] * std::sin(w * i);
        }
        return re * re + im * im;
    };
    double e_fund = dft_mag2(f0) + dft_mag2(sp.atk_freq_hz);
    double e_3k9 = dft_mag2(3900.0);
    return (e_fund > 1e-12) ? (e_3k9 / e_fund) : 0.0;
}

static void TestCs40l26Haptics(const std::string &root)
{
    std::printf("[TEST 4] cs40l26_evdev.cpp ...\n");
    std::string dir = root + "/vib";
    MkdirP(dir);
    std::string prof_p = dir + "/haptics_profile.conf";
    std::string ov_p = dir + "/haptics_cs40l26.conf";
    std::string bri_p = dir + "/brightness";
    std::string leds_d = dir + "/leds_vib";
    ::unsetenv("DIJUN_VIB_LEDS_DIR");
    ::unsetenv("DIJUN_VIB_PERSIST_DIR");
    ::unsetenv("DIJUN_VIB_CAL_DIR");

    SetVibSysOpsForTest(&kMockVibOps);
    Cs40l26EvdevEngine::SetProfilePathsForTest(prof_p.c_str(), bri_p.c_str(), 0ULL);
    Cs40l26EvdevEngine::SetControlOverlayPathForTest(ov_p.c_str());

    // 4A: Verify open flags include O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    {
        ResetMockVib();
        Cs40l26EvdevEngine eng;
        CHECK(eng.Init() == HDF_SUCCESS, "vib Init ok");
        CHECK((g_mv.last_open_flags & (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)) ==
              (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC),
              "evdev open uses O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC");

        // Play effect -> inject EBADF on stop_ev write -> StopMode MUST NOT call EVIOCRMFF!
        CHECK(eng.StartOnce(100U) == HDF_SUCCESS, "StartOnce(100) ok");
        g_mv.cnt_rmff = 0;
        g_mv.fail_stop_errno = EBADF;
        CHECK(eng.StopMode(HDF_VIBRATOR_MODE_ALL) == HDF_SUCCESS, "StopMode after EBADF ok");
        CHECK(g_mv.cnt_rmff == 0 && g_mv.open_fd == -1,
              "EBADF on stop_ev skips EVIOCRMFF and closes dev_fd_");

        // Use StartOnce(5000U) (direct single FF_SINE UploadAndTriggerLocked, no PWLE->SINE retry)
        // to strictly verify zero spurious EVIOCRMFF on ENODEV/EBADF and exact 1 reclaim on EIO.
        g_mv.cnt_rmff = 0;
        g_mv.cnt_write_play = 0;
        g_mv.fail_gain_errno = ENODEV;
        CHECK(eng.StartOnce(5000U) == HDF_FAILURE, "StartOnce fails on FF_GAIN ENODEV");
        CHECK(g_mv.cnt_write_play == 0 && g_mv.cnt_rmff == 0 && g_mv.open_fd == -1,
              "ENODEV on FF_GAIN skips play & EVIOCRMFF and closes fd");

        // Inject EBADF on play_ev write -> zero spurious EVIOCRMFF & closes fd
        g_mv.cnt_rmff = 0;
        g_mv.fail_play_errno = EBADF;
        CHECK(eng.StartOnce(5000U) == HDF_FAILURE, "StartOnce fails on play EBADF");
        CHECK(g_mv.cnt_rmff == 0 && g_mv.open_fd == -1,
              "EBADF on play_ev triggers ZERO EVIOCRMFF and closes fd");

        // Inject transient EIO on play_ev write -> MUST reclaim slot via EVIOCRMFF!
        g_mv.cnt_rmff = 0;
        g_mv.fail_play_errno = EIO;
        CHECK(eng.StartOnce(5000U) == HDF_FAILURE, "StartOnce fails on play EIO");
        CHECK(g_mv.cnt_rmff == 1 && g_mv.open_fd >= 0,
              "transient EIO on play_ev properly calls EVIOCRMFF to reclaim slot");

        // EVIOCSFF returns ENODEV -> evdev disappears -> fallback to leds sysfs -> ZERO ioctl(-1)!
        MkdirP(leds_d);
        WriteText(leds_d + "/activate", "0\n");
        WriteText(leds_d + "/gain", "0\n");
        WriteText(leds_d + "/duration", "0\n");
        WriteText(leds_d + "/index", "0\n");
        ::setenv("DIJUN_VIB_LEDS_DIR", leds_d.c_str(), 1);
        g_mv.fail_sff_errno = ENODEV;
        g_mv.drop_present_after_sff_fail = true;
        g_mv.cnt_sff_neg_fd = 0;
        g_mv.cnt_rmff_neg_fd = 0;
        CHECK(eng.StartOnce(80U) == HDF_SUCCESS, "EVIOCSFF ENODEV falls back cleanly to leds sysfs");
        CHECK(g_mv.cnt_sff_neg_fd == 0 && g_mv.cnt_rmff_neg_fd == 0,
              "ZERO ioctl(-1, EVIOCSFF/EVIOCRMFF) during leds fallback");
        CHECK(ReadText(leds_d + "/activate") == "1\n", "leds fallback wrote activate=1");

        // Replace leds activate with FIFO -> write fails cleanly without hang
        ::unlink((leds_d + "/activate").c_str());
        CHECK(::mkfifo((leds_d + "/activate").c_str(), 0644) == 0, "mkfifo leds/activate");
        uint64_t t0 = NowMs();
        CHECK(eng.StartOnce(80U) == HDF_FAILURE && (NowMs() - t0) < 200ULL,
              "leds FIFO activate fails immediately without hang");
        ::unlink((leds_d + "/activate").c_str());
        ::unsetenv("DIJUN_VIB_LEDS_DIR");
        eng.Shutdown();
        CHECK(g_mv.cnt_open == g_mv.cnt_close, "vib mock open/close balanced");
    }

    // 4B: 0111 parent traversal + FIFO / symlink / // / /./ / .. / trailing slash hardening
    {
        ResetMockVib();
        std::string xonly = dir + "/xonly";
        std::string xsub = xonly + "/sub";
        MkdirP(xsub);
        std::string xp = xsub + "/haptics_profile.conf";
        std::string xb = xsub + "/bri";
        WriteText(xp, "style=1\nmaster_gain_pct=88\nsilent_when_bri0=1\n");
        WriteText(xb, "0\n");
        CHECK(::chmod(xonly.c_str(), 0111) == 0, "chmod 0111 vib xonly");

        std::string xp_norm = xonly + "//./sub//haptics_profile.conf";
        std::string xb_norm = xonly + "//./sub//bri";
        Cs40l26EvdevEngine::SetProfilePathsForTest(xp_norm.c_str(), xb_norm.c_str(), 0ULL);
        Cs40l26EvdevEngine::SetControlOverlayPathForTest("");

        Cs40l26EvdevEngine eng;
        eng.Init();
        HapticsRuntimeProfile ap = eng.GetActiveProfile();
        CHECK(ap.style == STYLE_BLUE_SWITCH && ap.master_gain_pct == 88u && ap.silent_when_bri0,
              "vib O_PATH traverses 0111 parent with // and /./");
        // Backlight == 0 through 0111 parent suppresses vibration cleanly
        g_mv.cnt_sff = 0;
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_mv.cnt_sff == 0,
              "silent_when_bri0 reads brightness=0 through 0111 parent");
        ::chmod(xonly.c_str(), 0755);

        // Symlink / FIFO / '..' / trailing '/' must be rejected without hang
        std::string fifo_p = dir + "/prof.fifo";
        std::string fifo_b = dir + "/bri.fifo";
        ::unlink(fifo_p.c_str()); ::unlink(fifo_b.c_str());
        CHECK(::mkfifo(fifo_p.c_str(), 0644) == 0 && ::mkfifo(fifo_b.c_str(), 0644) == 0,
              "mkfifo vib prof & bri");
        std::string sym_p = dir + "/prof.sym";
        ::unlink(sym_p.c_str());
        CHECK(::symlink(xp.c_str(), sym_p.c_str()) == 0, "symlink vib prof");

        for (const std::string &bad : {fifo_p, sym_p, xsub + "/../sub/haptics_profile.conf", xp + "/"}) {
            uint64_t t0 = NowMs();
            Cs40l26EvdevEngine::SetProfilePathsForTest(bad.c_str(), fifo_b.c_str(), 0ULL);
            ap = eng.GetActiveProfile();
            CHECK((NowMs() - t0) < 200ULL && ap.style == STYLE_TAPTIC_HEAVY,
                  "vib bad/FIFO profile reverts to safe default without hang");
        }

        // Persist calibration symlink/FIFO guard
        std::string pdir = dir + "/persist";
        std::string cdir = dir + "/cal";
        MkdirP(pdir); MkdirP(cdir);
        WriteText(cdir + "/redc_stored", "0\n");
        WriteText(cdir + "/f0_stored", "0\n");
        WriteText(cdir + "/q_stored", "0\n");
        std::string real_z = dir + "/real_z";
        WriteText(real_z, "044F25\n");
        ::unlink((pdir + "/vib_cal_z").c_str());
        CHECK(::symlink(real_z.c_str(), (pdir + "/vib_cal_z").c_str()) == 0, "symlink vib_cal_z");
        ::unlink((pdir + "/vib_cal_f0").c_str());
        CHECK(::mkfifo((pdir + "/vib_cal_f0").c_str(), 0644) == 0, "mkfifo vib_cal_f0");
        uint64_t t0 = NowMs();
        CHECK(Cs40l26EvdevEngine::SyncCalibrationFromPersist(pdir.c_str(), cdir.c_str()) == HDF_FAILURE &&
              (NowMs() - t0) < 200ULL,
              "persist cal rejects symlink & FIFO without hang");

        eng.Shutdown();
    }

    // 4C: Extreme signed overflow / truncation UB fuzzing (verified clean under UBSan)
    {
        ResetMockVib();
        Cs40l26EvdevEngine::SetProfilePathsForTest(prof_p.c_str(), bri_p.c_str(), 0ULL);
        ::unlink(prof_p.c_str()); ::unlink(ov_p.c_str()); ::unlink(bri_p.c_str());
        Cs40l26EvdevEngine eng;
        eng.Init();

        int16_t s16[96] = {};
        uint32_t slen = 0U;
        CHECK(Cs40l26EvdevEngine::EncodeCrispResonantPwle(255U, 255U, INT32_MAX, 255U, s16, 96U, slen),
              "EncodeCrispResonantPwle INT32_MAX freq zero UB");
        CHECK(Cs40l26EvdevEngine::EncodeCrispResonantPwle(0U, 0U, INT32_MIN, 0U, s16, 96U, slen),
              "EncodeCrispResonantPwle INT32_MIN freq zero UB");

        // Malformed w2 > 1024 guard in ValidateDispatchSafetyGuard (big-endian unpacked 24-bit words)
        int16_t bad_w[16] = {};
        uint8_t *rb = reinterpret_cast<uint8_t *>(bad_w);
        rb[0] = 0x00; rb[1] = 0x02; rb[2] = 0x00; rb[3] = 0x0C; // w0 = 0x02000C (cdata[1]==0x0C00)
        rb[4] = 0x00; rb[5] = 0x00; rb[6] = 0x00; rb[7] = 0x03; // w1 = 3
        rb[8] = 0x00; rb[9] = 0x3F; rb[10] = 0xFF; rb[11] = 0xFF; // huge w2 = 0x3FFFFF > 1024
        struct ff_effect beff {};
        beff.type = FF_PERIODIC;
        beff.u.periodic.waveform = FF_CUSTOM;
        beff.u.periodic.custom_len = 16U;
        beff.u.periodic.custom_data = bad_w;
        uint8_t bgain = 100U;
        CHECK(!Cs40l26EvdevEngine::ValidateDispatchSafetyGuard(beff, bgain),
              "firewall rejects huge w2");

        // Continuous HDHaptic with INT32_MAX intensity, time, duration, frequency & curve points
        HapticPaketVdi pkg {};
        HapticEventVdi ev {};
        ev.type = CONTINUOUS;
        ev.time = INT32_MAX;
        ev.duration = INT32_MAX;
        ev.intensity = INT32_MAX;
        ev.frequency = INT32_MAX;
        CurvePointVdi p0 {INT32_MIN, INT32_MAX, INT32_MIN};
        CurvePointVdi p1 {INT32_MAX, INT32_MAX, INT32_MAX};
        ev.points.push_back(p0);
        ev.points.push_back(p1);
        pkg.events.push_back(ev);
        CHECK(eng.PlayHapticPattern(pkg, 1U, true) == HDF_SUCCESS,
              "PlayHapticPattern INT32_MAX/MIN continuous PWLE zero UB");

        // PlayPackageBySession with pat.time == INT32_MAX && ev.time == INT32_MAX
        VibratorPackageVdi vpkg {};
        HapticPaketVdi pa {};
        pa.time = INT32_MAX;
        HapticEventVdi ea {};
        ea.type = TRANSIENT; ea.time = 100; ea.intensity = INT32_MAX; ea.frequency = INT32_MIN; ea.index = 0;
        pa.events.push_back(ea);
        HapticPaketVdi pb {};
        pb.time = INT32_MAX;
        HapticEventVdi eb {};
        eb.type = CONTINUOUS; eb.time = INT32_MAX; eb.duration = INT32_MAX;
        eb.intensity = INT32_MAX; eb.frequency = INT32_MAX;
        pb.events.push_back(eb);
        vpkg.patterns.push_back(pa);
        vpkg.patterns.push_back(pb);
        CHECK(eng.PlayPackageBySession(2U, vpkg) == HDF_SUCCESS,
              "PlayPackageBySession INT32_MAX+INT32_MAX zero signed overflow UB");
        eng.StopMode(HDF_VIBRATOR_MODE_ALL);

        // 4D: 3.9 kHz knock DFT regression across all 5 active PWLE presets x 8 profiles
        for (uint8_t st = STYLE_TAPTIC_HEAVY; st <= STYLE_HEAVY_CANNON; ++st) {
            for (int8_t pid = 0; pid < PWLE_PROFILE_COUNT; ++pid) {
                PwleProfileSpec sp {};
                CHECK(Cs40l26EvdevEngine::GetPwleProfileSpecForStyle(
                          static_cast<HapticsStyleTrack>(st), pid, sp),
                      "get pwle spec");
                CHECK(sp.peak_pct <= 64U && (sp.atk_qms + sp.taper_qms) <= 11U && sp.brake_qms >= 18U,
                      "pwle spec obeys <=64% VBST, <=11 qms drv, >=18 qms CLAB");
                double r3k9 = Compute39kHzKnockEnergyRatio(sp);
                CHECK(r3k9 < 0.001, "3.9 kHz knock ratio < 0.1% (0.00% knock regression)");
            }
        }

        eng.Shutdown();
        CHECK(g_mv.cnt_open == g_mv.cnt_close, "vib open/close balanced after fuzz");
    }

    // 4E: Multi-threaded TSan stress (play / stop / cancel / reload / evdev disconnect / Shutdown)
    {
        ResetMockVib();
        WriteText(prof_p, "style=0\nmaster_gain_pct=95\n");
        Cs40l26EvdevEngine::SetProfilePathsForTest(prof_p.c_str(), bri_p.c_str(), 0ULL);
        Cs40l26EvdevEngine eng;
        eng.Init();

        struct VArg { Cs40l26EvdevEngine *e; int id; std::string pp; };
        auto vwork = [](void *a) -> void * {
            auto *va = static_cast<VArg *>(a);
            for (int i = 0; i < 40; ++i) {
                if (va->id == 0) {
                    (void)va->e->StartOnce(static_cast<uint32_t>(5 + (i % 30)));
                } else if (va->id == 1) {
                    (void)va->e->StartEffect("haptic.clock.timer", 80U);
                } else if (va->id == 2) {
                    if (i % 5 == 0) {
                        ::pthread_mutex_lock(&g_mv.mu);
                        g_mv.fail_play_errno = (i % 10 == 0) ? EBADF : ENODEV;
                        ::pthread_mutex_unlock(&g_mv.mu);
                    }
                    (void)va->e->StopMode(HDF_VIBRATOR_MODE_ALL);
                } else if (va->id == 3) {
                    (void)va->e->GetActiveProfile();
                    (void)va->e->StopBySessionId(static_cast<uint32_t>(i & 3));
                }
            }
            return nullptr;
        };
        pthread_t th[4];
        VArg va[4] = {{&eng, 0, prof_p}, {&eng, 1, prof_p}, {&eng, 2, prof_p}, {&eng, 3, prof_p}};
        for (int i = 0; i < 4; ++i) CHECK(::pthread_create(&th[i], nullptr, vwork, &va[i]) == 0, "spawn vib thr");
        struct timespec mid {0, 2000000L};
        ::nanosleep(&mid, nullptr);
        eng.Shutdown(); // concurrent Shutdown while threads call Start/Stop!
        for (int i = 0; i < 4; ++i) ::pthread_join(th[i], nullptr);

        // Post-Shutdown calls MUST fail and MUST NOT resurrect dev_fd_ or worker thread!
        CHECK(eng.StartOnce(20U) == HDF_FAILURE, "post-Shutdown StartOnce returns HDF_FAILURE");
        CHECK(g_mv.open_fd == -1 && g_mv.cnt_open == g_mv.cnt_close,
              "no leaked or resurrected evdev fd after concurrent Shutdown");
        CHECK(g_mv.cnt_sff_neg_fd == 0 && g_mv.cnt_rmff_neg_fd == 0,
              "zero ioctl(-1) under concurrent stress");
    }

    SetVibSysOpsForTest(nullptr);
}

// ============================================================================
// PART 5: Adversarial Regression Suite (Round-2 Review Hardening)
// ============================================================================
struct AdvVibMock {
    int open_seq = 0;
    bool fail_stop_enodev_once = false;
    int fail_play_eintr_left = 0;
    int play_cnt = 0;
    int stop_cnt = 0;
};
static AdvVibMock g_adv_vib;

size_t AdvVibList(char paths[kMaxInputEventNodes][kMaxInputPathLen]) noexcept
{
    std::snprintf(paths[0], kMaxInputPathLen, "/dev/input/event7");
    return 1U;
}
int AdvVibOpen(const char *, int) noexcept { return 200 + (++g_adv_vib.open_seq); }
int AdvVibClose(int) noexcept { return 0; }
int AdvVibIoctlPtr(int, unsigned long req, void *arg) noexcept
{
    if (_IOC_TYPE(req) == 'E' && _IOC_NR(req) == 0x06) {
        std::strcpy(static_cast<char *>(arg), "cs40l26_input");
        return 13;
    }
    if (req == static_cast<unsigned long>(EVIOCSFF)) {
        auto *e = static_cast<struct ff_effect *>(arg);
        e->id = 3;
        return 0;
    }
    return 0;
}
int AdvVibIoctlInt(int, unsigned long, int) noexcept { return 0; }
ssize_t AdvVibWrite(int fd, const void *buf, size_t len) noexcept
{
    const auto *ev = static_cast<const struct input_event *>(buf);
    if (ev->type == EV_FF && ev->code != FF_GAIN && ev->value == 0) {
        if (g_adv_vib.fail_stop_enodev_once && fd == 201) {
            g_adv_vib.fail_stop_enodev_once = false;
            errno = ENODEV;
            return -1;
        }
        ++g_adv_vib.stop_cnt;
    } else if (ev->type == EV_FF && ev->code != FF_GAIN && ev->value == 1) {
        if (g_adv_vib.fail_play_eintr_left > 0) {
            --g_adv_vib.fail_play_eintr_left;
            errno = EINTR;
            return -1;
        }
        ++g_adv_vib.play_cnt;
    }
    return static_cast<ssize_t>(len);
}

void WriteRawBytes(const std::string &path, const void *data, size_t len)
{
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "WriteRawBytes open");
    if (fd >= 0) {
        ssize_t w = ::write(fd, data, len);
        CHECK(w == static_cast<ssize_t>(len), "WriteRawBytes write");
        ::close(fd);
    }
}

void TestAdversarialRegressions(const std::string &root, const char *router_bin)
{
    std::string dir = root + "/adv_r2";
    CHECK(MkdirP(dir), "mkdir adv_r2");

    // 5A: Non-NUL-terminated heap uevent buffers (was ASan heap-buffer-overflow in strncmp)
    //     + exact token matching (no spurious usbmisc / add_foo deep-sleep wakeups)
    {
        char *h1 = static_cast<char *>(std::malloc(10u));
        std::memcpy(h1, "SUBSYSTEM=", 10u);
        CHECK(!typec_audio_uevent_is_relevant(h1, 10u), "non-NUL 10B 'SUBSYSTEM=' no OOB");
        CHECK(!typec_audio_uevent_is_input(h1, 10u), "non-NUL 10B is_input no OOB");
        std::free(h1);

        const char exact_nonul[] = "ACTION=add\0SUBSYSTEM=usb";
        size_t nlen = sizeof(exact_nonul) - 1u;
        char *h2 = static_cast<char *>(std::malloc(nlen));
        std::memcpy(h2, exact_nonul, nlen);
        CHECK(typec_audio_uevent_is_relevant(h2, nlen), "non-NUL exact ACTION=add+SUBSYSTEM=usb accepted");
        std::free(h2);

        const char spurious1[] = "ACTION=add_foo\0SUBSYSTEM=usb\0";
        const char spurious2[] = "ACTION=add\0SUBSYSTEM=usbmisc\0";
        const char spurious3[] = "ACTION=change\0SUBSYSTEM=drm_dp_aux_dev\0";
        CHECK(!typec_audio_uevent_is_relevant(spurious1, sizeof(spurious1) - 1u), "reject ACTION=add_foo");
        CHECK(!typec_audio_uevent_is_relevant(spurious2, sizeof(spurious2) - 1u), "reject SUBSYSTEM=usbmisc");
        CHECK(!typec_audio_uevent_is_relevant(spurious3, sizeof(spurious3) - 1u), "reject SUBSYSTEM=drm_dp_aux_dev");
    }

    // 5B: F-1 csdsp_preset bypass defenses (leading spaces + >48 chars, >255B overflow, embedded NUL, single dot)
    {
        std::string pre = dir + "/csdsp_preset";
        std::string st = dir + "/audio_rt.state";
        ::setenv("DIJUN_AUDIO_CSDSP_PRESET_PATH", pre.c_str(), 1);
        ::setenv("DIJUN_AUDIO_RUNTIME_STATE", st.c_str(), 1);
        struct xr_audio_ctx ctx {};
        CHECK(xr_audio_init(&ctx, true) == 0, "adv xr_audio_init");

        std::string padded = std::string(20u, ' ') + std::string(55u, 'a');
        WriteRawBytes(pre, padded.data(), padded.size());
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(st).find("csdsp_preset=stock\n") != std::string::npos,
              "csdsp rejects 20sp+55a truncation bypass");

        std::string huge = std::string(240u, ' ') + "safe_preset_name_overflow";
        WriteRawBytes(pre, huge.data(), huge.size());
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(st).find("csdsp_preset=stock\n") != std::string::npos,
              "csdsp rejects >255B padded file");

        const char nul_blob[] = "good\0/../../evil";
        WriteRawBytes(pre, nul_blob, sizeof(nul_blob) - 1u);
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(st).find("csdsp_preset=stock\n") != std::string::npos,
              "csdsp rejects embedded NUL");

        WriteRawBytes(pre, ".\n", 2u);
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(st).find("csdsp_preset=stock\n") != std::string::npos,
              "csdsp rejects single dot");

        std::string max48(48u, 'z');
        WriteRawBytes(pre, ("  " + max48 + "\n").c_str(), max48.size() + 3u);
        xr_audio_write_runtime_state(&ctx);
        CHECK(ReadText(st).find("csdsp_preset=" + max48 + "\n") != std::string::npos,
              "csdsp accepts exact 48-char padded token");

        xr_audio_deinit(&ctx);
        ::unsetenv("DIJUN_AUDIO_CSDSP_PRESET_PATH");
        ::unsetenv("DIJUN_AUDIO_RUNTIME_STATE");
    }

    // 5C: xr_audio_backend TSan: concurrent shared_cap pull_capture vs sibling STOP/START/MUTE + ring tamper
    {
        struct xr_audio_ctx ctx {};
        CHECK(xr_audio_init(&ctx, true) == 0, "adv tsan xr_audio_init");
        struct dijun_audio_open_req req {};
        req.sample_rate = 48000u; req.channels = 4u; req.bit_width = 24u; req.ring_frames = 512u;
        struct dijun_audio_open_resp r1 {}, r2 {};
        int f1[2] = {-1, -1}, f2[2] = {-1, -1};
        CHECK(xr_audio_open_stream(&ctx, true, &req, &r1, &f1[0], &f1[1]) == 0, "open shared cap s1");
        req.bit_width = 16u;
        CHECK(xr_audio_open_stream(&ctx, true, &req, &r2, &f2[0], &f2[1]) == 0, "open shared cap s2");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0u) == 0, "start s1");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r2.stream_id, 0u) == 0, "start s2");

        struct SArg { struct xr_audio_ctx *c; uint32_t s1, s2; };
        SArg sa {&ctx, r1.stream_id, r2.stream_id};
        auto puller = [](void *vp) -> void * {
            auto *a = static_cast<SArg *>(vp);
            for (int i = 0; i < 200; ++i) {
                struct dijun_audio_xfer_resp xr {};
                (void)xr_audio_pull_capture(a->c, a->s1, 64u, &xr);
                for (size_t k = 0u; k < 2u; ++k) {
                    if (a->c->streams[k].ring) {
                        uint64_t w = __atomic_load_n(&a->c->streams[k].ring->write_frames, __ATOMIC_ACQUIRE);
                        __atomic_store_n(&a->c->streams[k].ring->read_frames, w, __ATOMIC_RELEASE);
                    }
                }
            }
            return nullptr;
        };
        auto toggler = [](void *vp) -> void * {
            auto *a = static_cast<SArg *>(vp);
            for (int i = 0; i < 200; ++i) {
                (void)xr_audio_stream_ctl(a->c, DIJUN_AUDIO_OP_STOP_CAPTURE, a->s2, 0u);
                (void)xr_audio_stream_ctl(a->c, DIJUN_AUDIO_OP_SET_MUTE, a->s2, static_cast<uint32_t>(i & 1));
                (void)xr_audio_stream_ctl(a->c, DIJUN_AUDIO_OP_SET_MIC_MUTE, 0u, static_cast<uint32_t>((i >> 1) & 1));
                (void)xr_audio_stream_ctl(a->c, DIJUN_AUDIO_OP_START_CAPTURE, a->s2, 0u);
            }
            (void)xr_audio_stream_ctl(a->c, DIJUN_AUDIO_OP_SET_MIC_MUTE, 0u, 0u);
            return nullptr;
        };
        pthread_t t1, t2;
        CHECK(::pthread_create(&t1, nullptr, puller, &sa) == 0, "spawn puller");
        CHECK(::pthread_create(&t2, nullptr, toggler, &sa) == 0, "spawn toggler");
        ::pthread_join(t1, nullptr);
        ::pthread_join(t2, nullptr);
        ::close(f1[0]); ::close(f1[1]); ::close(f2[0]); ::close(f2[1]);
        CHECK(xr_audio_close_stream(&ctx, r1.stream_id) == 0, "close s1");
        CHECK(xr_audio_close_stream(&ctx, r2.stream_id) == 0, "close s2");
        xr_audio_deinit(&ctx);
    }

    // 5D: audio_pnp cold-boot missing dir backoff, symlink fail-closed, router-restart seq=1 card1->card2,
    //     switch ADD-fail no duplicate REMOVE, embedded NUL -EPROTO, >260B path support
    {
        // Embedded NUL rejected
        std::string nul_st = dir + "/pnp_nul.state";
        const char nblob[] = "event_type=1\npnp_device_type=4\n\0corrupt";
        WriteRawBytes(nul_st, nblob, sizeof(nblob) - 1u);
        struct dijun_pnp_parsed_state ps {};
        CHECK(dijun_audio_pnp_parse_state_file(nul_st.c_str(), &ps) == -EPROTO,
              "pnp rejects embedded NUL with -EPROTO");

        // >260B long state path supported without silent truncation
        std::string deep = dir;
        for (int k = 0; k < 6; ++k) deep += "/subdir_long_segment_0123456789_abcd";
        CHECK(deep.size() > 260u && MkdirP(deep), "mkdir >260B deep path");
        std::string deep_st = deep + "/audio_pnp.state";
        WriteText(deep_st, "event_type=1\npnp_device_type=2\nhas_mic=0\ncard_idx=0\ndev_idx=0\nseq=5\nname=hp\n");
        ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", deep_st.c_str(), 1);
        ::pthread_mutex_lock(&g_hdf_mu);
        g_hdf_events.clear(); g_hdf_set_call_seq = 0; g_hdf_fail_set_on_call = 0;
        ::pthread_mutex_unlock(&g_hdf_mu);
        struct HdfDeviceObject dev {};
        CHECK(driverDesc.Init(&dev) == 0, "pnp Init on >260B path");
        WaitForHdfEvents(1u, 1000ULL);
        CHECK(HdfEventCount() == 1u, "pnp initial sync works on >260B path");
        driverDesc.Release(&dev);

        // Cold-boot missing dir (-ENOENT): worker starts in bounded backoff & catches late dir creation
        std::string late_dir = dir + "/late_pnp_coldboot";
        std::string late_st = late_dir + "/audio_pnp.state";
        ::unlink(late_st.c_str()); ::rmdir(late_dir.c_str());
        ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", late_st.c_str(), 1);
        ::pthread_mutex_lock(&g_hdf_mu);
        g_hdf_events.clear(); g_hdf_set_call_seq = 0; g_hdf_fail_set_on_call = 0;
        ::pthread_mutex_unlock(&g_hdf_mu);
        CHECK(driverDesc.Init(&dev) == 0, "pnp Init before dir exists");
        CHECK(MkdirP(late_dir), "create late_pnp_coldboot");
        WriteText(late_st, "event_type=1\npnp_device_type=8\nhas_mic=1\ncard_idx=1\ndev_idx=0\nseq=1\nname=dac1\n");
        WaitForHdfEvents(2u, 1500ULL);
        CHECK(HdfEventCount() == 2u, "pnp cold-boot late dir recovered and dispatched ADD(out+in)");

        // Router restart: seq resets to 1 with card_idx 1 -> 2 hot-swap MUST NOT be dropped by dedup!
        WriteText(late_st, "event_type=1\npnp_device_type=8\nhas_mic=0\ncard_idx=2\ndev_idx=0\nseq=1\nname=dac2\n");
        WaitForHdfEvents(5u, 1000ULL);
        CHECK(HdfEventCount() == 5u, "pnp seq=1 router-restart card1->card2 emitted REMOVE(2)+ADD(1)");
        driverDesc.Release(&dev);

        // Cold-boot missing dir with initial REMOVE must NOT emit spurious unplug event
        std::string late_rm_dir = dir + "/late_pnp_rm";
        std::string late_rm_st = late_rm_dir + "/audio_pnp.state";
        ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", late_rm_st.c_str(), 1);
        ::pthread_mutex_lock(&g_hdf_mu);
        g_hdf_events.clear(); g_hdf_set_call_seq = 0; g_hdf_fail_set_on_call = 0;
        ::pthread_mutex_unlock(&g_hdf_mu);
        CHECK(driverDesc.Init(&dev) == 0, "pnp Init late_rm");
        CHECK(MkdirP(late_rm_dir), "mkdir late_rm");
        WriteText(late_rm_st, "event_type=2\npnp_device_type=4\nhas_mic=0\ncard_idx=0\ndev_idx=0\nseq=1\nname=headset\n");
        struct timespec sl650 {0, 650000000L};
        ::nanosleep(&sl650, nullptr);
        CHECK(HdfEventCount() == 0u, "pnp cold-boot recovery ignores initial REMOVE when unplugged");
        driverDesc.Release(&dev);

        // Switch ADD failure after old REMOVE succeeds must clear active_plugged (no duplicate REMOVE)
        std::string sw_dir = dir + "/pnp_swfail";
        CHECK(MkdirP(sw_dir), "mkdir sw_dir");
        std::string sw_st = sw_dir + "/audio_pnp.state";
        ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", sw_st.c_str(), 1);
        ::pthread_mutex_lock(&g_hdf_mu);
        g_hdf_events.clear(); g_hdf_set_call_seq = 0; g_hdf_fail_set_on_call = 3;
        ::pthread_mutex_unlock(&g_hdf_mu);
        CHECK(driverDesc.Init(&dev) == 0, "pnp Init swfail");
        WriteText(sw_st, "event_type=1\npnp_device_type=8\nhas_mic=0\ncard_idx=1\ndev_idx=0\nseq=1\nname=d1\n");
        WaitForHdfEvents(1u, 1000ULL);
        WriteText(sw_st, "event_type=1\npnp_device_type=8\nhas_mic=0\ncard_idx=2\ndev_idx=0\nseq=2\nname=d2\n");
        WaitForHdfEvents(2u, 1000ULL); // call #2=REMOVE d1 ok, call #3=ADD d2 fails
        struct timespec sl40 {0, 40000000L};
        ::nanosleep(&sl40, nullptr);
        WriteText(sw_st, "event_type=1\npnp_device_type=8\nhas_mic=0\ncard_idx=2\ndev_idx=0\nseq=3\nname=d2\n");
        WaitForHdfEvents(3u, 1000ULL); // call #4=ADD d2 ok, NO duplicate REMOVE!
        ::pthread_mutex_lock(&g_hdf_mu);
        size_t rm_events = 0u;
        for (const auto &ev : g_hdf_events) {
            if (ev.find("EVENT_TYPE=2;") != std::string::npos) ++rm_events;
        }
        size_t tot_events = g_hdf_events.size();
        g_hdf_fail_set_on_call = 0;
        ::pthread_mutex_unlock(&g_hdf_mu);
        CHECK(tot_events == 3u && rm_events == 1u, "pnp switch ADD-fail retry emits exactly 1 REMOVE");
        driverDesc.Release(&dev);

        // Symlink ancestor stays Fail-Closed (does NOT spin/dispatch)
        std::string sym_dir = dir + "/pnp_sym_parent";
        CHECK(::symlink(sw_dir.c_str(), sym_dir.c_str()) == 0, "symlink pnp_sym_parent");
        std::string sym_st = sym_dir + "/audio_pnp.state";
        ::setenv("DIJUN_AUDIO_PNP_STATE_PATH", sym_st.c_str(), 1);
        ::pthread_mutex_lock(&g_hdf_mu);
        g_hdf_events.clear();
        ::pthread_mutex_unlock(&g_hdf_mu);
        CHECK(driverDesc.Init(&dev) == 0, "pnp Init symlink parent fail-closed");
        CHECK(HdfEventCount() == 0u, "pnp symlink parent emits 0 events");
        driverDesc.Release(&dev);
        ::unsetenv("DIJUN_AUDIO_PNP_STATE_PATH");
    }

    // 5E: cs40l26 ReadBacklightZero strict parse, ReadPersistHexWord strict parse,
    //     force=true same-mtime reload, ENODEV reconnect session preservation,
    //     non-/sys/ symlink ancestor rejection, EINTR write retry
    {
        std::string bri = dir + "/bri";
        std::string prof = dir + "/hprof";
        WriteText(bri, "100\n");
        WriteText(prof, "style=0\nsilent_when_bri0=1\nmaster_gain_pct=100\n");
        Cs40l26EvdevEngine::SetProfilePathsForTest(prof.c_str(), bri.c_str(), 0ULL);
        g_adv_vib = AdvVibMock{};
        DijunVibSysOps aops {AdvVibList, AdvVibOpen, AdvVibClose, AdvVibIoctlPtr, AdvVibIoctlInt, AdvVibWrite};
        SetVibSysOpsForTest(&aops);

        Cs40l26EvdevEngine eng;
        CHECK(eng.Init() == HDF_SUCCESS, "adv vib Init");
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_adv_vib.play_cnt == 1, "bri=100 plays");
        WriteText(bri, "0x64\n");
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_adv_vib.play_cnt == 2, "bri='0x64' NOT misread as 0");
        WriteText(bri, "0abc\n");
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_adv_vib.play_cnt == 3, "bri='0abc' NOT misread as 0");
        WriteText(bri, "0\n");
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_adv_vib.play_cnt == 3, "bri='0' properly suppressed");

        // EINTR retry on EV_FF play write
        WriteText(bri, "100\n");
        g_adv_vib.fail_play_eintr_left = 2;
        CHECK(eng.StartOnce(10U) == HDF_SUCCESS && g_adv_vib.play_cnt == 4 &&
              g_adv_vib.fail_play_eintr_left == 0, "EV_FF write retries EINTR cleanly");

        // ENODEV reconnect during UploadAndTriggerLocked MUST preserve session ownership
        HapticPaketVdi p1 {};
        HapticEventVdi ev {};
        ev.type = TRANSIENT; ev.time = 0; ev.duration = 200; ev.intensity = 80; ev.index = 5;
        p1.events.push_back(ev);
        CHECK(eng.PlayHapticPattern(p1, 42U, true) == HDF_SUCCESS, "session 42 plays on fd 201");
        g_adv_vib.fail_stop_enodev_once = true;
        g_adv_vib.stop_cnt = 0;
        CHECK(eng.PlayHapticPattern(p1, 77U, true) == HDF_SUCCESS, "session 77 reconnects on ENODEV -> fd 202");
        CHECK(eng.StopBySessionId(999U) == HDF_SUCCESS && g_adv_vib.stop_cnt == 0,
              "wrong session 999 cannot cancel reconnected session 77");
        CHECK(eng.StopBySessionId(77U) == HDF_SUCCESS && g_adv_vib.stop_cnt == 1,
              "owning session 77 stops cleanly");
        eng.Shutdown();
        SetVibSysOpsForTest(nullptr);

        // force=true same-mtime profile reload
        std::string sm_prof = dir + "/same_mtime.conf";
        WriteText(sm_prof, "style=1\nmaster_gain_pct=80\n");
        struct stat st0 {};
        CHECK(::stat(sm_prof.c_str(), &st0) == 0, "stat sm_prof");
        Cs40l26EvdevEngine::SetProfilePathsForTest(sm_prof.c_str(), "", 0ULL);
        Cs40l26EvdevEngine eng2;
        eng2.Init();
        CHECK(eng2.GetActiveProfile().style == STYLE_BLUE_SWITCH &&
              eng2.GetActiveProfile().master_gain_pct == 80U, "initial style=1 gain=80");
        WriteText(sm_prof, "style=3\nmaster_gain_pct=50\n");
        struct timespec ts[2] = {st0.st_atim, st0.st_mtim};
        CHECK(::utimensat(AT_FDCWD, sm_prof.c_str(), ts, 0) == 0, "restore identical mtime");
        eng2.Init();
        CHECK(eng2.GetActiveProfile().style == STYLE_PEBBLE_NIGHT &&
              eng2.GetActiveProfile().master_gain_pct == 50U, "force=true reloads same-mtime profile");
        eng2.Shutdown();

        // WriteSysfsSmall rejects non-/sys/ symlinked ancestor + ReadPersistHexWord rejects garbage/sign
        std::string rcal = dir + "/real_cal";
        std::string lcal = dir + "/link_cal";
        std::string pdir = dir + "/pers_cal";
        CHECK(MkdirP(rcal) && MkdirP(pdir), "mkdir cal dirs");
        CHECK(::symlink(rcal.c_str(), lcal.c_str()) == 0, "symlink lcal");
        WriteText(pdir + "/vib_cal_f0", "0x207670\n");
        WriteText(rcal + "/f0_stored", "INIT\n");
        (void)Cs40l26EvdevEngine::SyncCalibrationFromPersist(pdir.c_str(), lcal.c_str());
        CHECK(ReadText(rcal + "/f0_stored") == "INIT\n",
              "WriteSysfsSmall blocks non-/sys/ symlinked ancestor dir");

        WriteText(pdir + "/vib_cal_f0", "0x207670xyz\n");
        (void)Cs40l26EvdevEngine::SyncCalibrationFromPersist(pdir.c_str(), rcal.c_str());
        CHECK(ReadText(rcal + "/f0_stored") == "INIT\n",
              "ReadPersistHexWord rejects trailing garbage");

        WriteText(pdir + "/vib_cal_f0", "-0x207670\n");
        (void)Cs40l26EvdevEngine::SyncCalibrationFromPersist(pdir.c_str(), rcal.c_str());
        CHECK(ReadText(rcal + "/f0_stored") == "INIT\n",
              "ReadPersistHexWord rejects leading minus");

        // TryResolveLedsFallbackLocked rejects non-/sys/ symlinked activate leaf
        std::string leds_real = dir + "/leds_real";
        CHECK(MkdirP(leds_real), "mkdir leds_real");
        WriteText(leds_real + "/target_act", "0\n");
        CHECK(::symlink((leds_real + "/target_act").c_str(), (leds_real + "/activate").c_str()) == 0,
              "symlink leds activate");
        ::setenv("DIJUN_VIB_LEDS_DIR", leds_real.c_str(), 1);
        Cs40l26EvdevEngine eng3;
        eng3.Init();
        CHECK(eng3.StartOnce(10U) == HDF_FAILURE && ReadText(leds_real + "/target_act") == "0\n",
              "leds fallback rejects symlinked activate leaf");
        eng3.Shutdown();
        ::unsetenv("DIJUN_VIB_LEDS_DIR");
    }

    // 5F: Live dijun_typec_audio_router --watch recovers inotify watch after /data/vendor/dijun delete+recreate
    if (router_bin && router_bin[0] != '\0') {
        std::string sr = dir + "/rtr_sr";
        std::string dd = sr + "/data/vendor/dijun";
        std::string met = dir + "/rtr_metrics.txt";
        CHECK(MkdirP(dd) && MkdirP(sr + "/proc/asound"), "mkdir router sysroot");
        WriteText(sr + "/proc/asound/cards", " 0 [xring]: xring - xring-audio\n");
        pid_t pid = ::fork();
        if (pid == 0) {
            int dn = ::open("/dev/null", O_RDWR);
            if (dn >= 0) {
                ::dup2(dn, STDOUT_FILENO);
                ::dup2(dn, STDERR_FILENO);
                if (dn > 2) ::close(dn);
            }
            ::execl(router_bin, router_bin, "--sysroot", sr.c_str(), "--sock", (dir + "/no.sock").c_str(),
                    "--watch", "--metrics-out", met.c_str(), static_cast<char *>(nullptr));
            ::_exit(127);
        }
        CHECK(pid > 0, "fork router --watch for inotify recovery");
        if (pid > 0) {
            struct timespec s120 {0, 120000000L};
            ::nanosleep(&s120, nullptr);
            ::unlink((dd + "/audio_pnp.state").c_str());
            ::unlink((dd + "/typec_audio_router.lock").c_str());
            (void)::rmdir(dd.c_str());
            ::nanosleep(&s120, nullptr);
            // Recreate after brief gap -> backoff re-attaches within ~500ms without spinning
            MkdirP(dd);
            WriteText(dd + "/dp_audio.state", "connected=1\naudio_sink=1\nsad_count=1\nmax_channels=2\n");
            struct timespec s700 {0, 700000000L};
            ::nanosleep(&s700, nullptr);
            ::kill(pid, SIGTERM);
            int wst = 0;
            ::waitpid(pid, &wst, 0);
            std::string mtxt = ReadText(met);
            auto lp = mtxt.find("loop_iterations=");
            unsigned long long iters = (lp != std::string::npos)
                                           ? std::strtoull(mtxt.c_str() + lp + 16u, nullptr, 10)
                                           : 999999ULL;
            CHECK(iters >= 1ULL && iters <= 12ULL,
                  "router --watch bounded backoff after dir delete+recreate (no busy-spin)");
        }
    }
}

} // namespace

int main(int argc, char **argv)
{
    ::signal(SIGPIPE, SIG_IGN);
    const char *env_tmp = ::getenv("DIJUN_TEST_TMPDIR");
    if (!env_tmp || env_tmp[0] != '/') {
        std::fprintf(stderr, "ERROR: DIJUN_TEST_TMPDIR must be set to an absolute NVMe path\n");
        return 2;
    }
    const char *router_bin = (argc > 1) ? argv[1] : ::getenv("DIJUN_ROUTER_HOST_BIN");
    std::string root = std::string(env_tmp) + "/s" + std::to_string(::getpid());
    if (!MkdirP(root)) {
        std::fprintf(stderr, "ERROR: cannot mkdir %s (errno=%d)\n", root.c_str(), errno);
        return 2;
    }

    int fd_before = CountOpenFds();
    TestXrAudioBackend(root);
    TestTypecAudioRouter(root, router_bin);
    TestAudioPnpServer(root);
    TestCs40l26Haptics(root);
    TestAdversarialRegressions(root, router_bin);
    int fd_after = CountOpenFds();

    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "process fd_delta == 0");

    int checks = g_checks.load();
    int fails = g_fails.load();
    std::printf("SUMMARY: checks=%d fails=%d fd_before=%d fd_after=%d fd_delta=%d\n",
                checks, fails, fd_before, fd_after, fd_delta);
    return (fails == 0) ? 0 : 1;
}
