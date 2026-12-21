// SPDX-License-Identifier: Apache-2.0
// test_w49f_t5_loc_nfc_chg_suite.cpp -- Track 5 Comprehensive 3-Mode Host Suite
// Covers:
//   Pillar 1A: GNSS vendorGnssAdapter.so gnssNiInterface (OHOS_GNSS_MOD_NI=3) + gnssGeofenceInterface (2)
//              non-NULL export + /dev/wwanD0GCCI0 primary probe + location.para / higeo.para decoupling.
//   Pillar 1B: dijun_sensor_bridge + sensor_vdi_impl ALS dark decay (420 -> 0.0 lux) immune to
//              TCS3720ALSPRX Cct Sensor 2500.0 K Kelvin-as-Lux poisoning, zero 1.5s manual slider
//              snap-back (bounded warmup heartbeat), dynamic PROXIMITY(12) 0.0cm/5.0cm, and noiseLux JSON.
//   Pillar 2:  SN220U 38.4MHz PLL (A0 02=0x02, A0 03=0x05) + 13 RF blocks post-init over live PTY
//              /dev/nxp-nci, Kirin SN110 CORE_SET_CONFIG blocking (synthetic 40 02 02 00 00),
//              0x21 RF_PLL_UNLOCKED_NTF absorption + auto-rearm, eSE single-channel, and nfc.para=3.
//   Pillar 4:  pd_jeita_guard + dijun_battery_ro real xm_power negotiated wattage (18W/33W/65W/90W)
//              decoupled from >=80% bypass 482.5mA maintenance clamp (zero Max 3W), plus purified
//              <关于本机> / Preload metadata configs with zero hardcoded serial numbers.

#define DIJUN_HOST_TEST 1
extern "C" {
#include "dijun_gnss_proto.h"
#include "dijun_nfc_hce_proto.h"
#include "dijun_sn220u_rf_cfg_byof.h"
#include "dijun_battery_ro.h"
#include "dijun_w39_guard.h"
#include "dijun_sensor_wire.h"
}
#include "sensor_vdi_abi.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <signal.h>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" const OhosGnssVendorInterface GnssVendorInterface;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[W49F_T5_FAIL] line=%d: %s\n", __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

namespace {

int CountOpenFds()
{
    DIR *d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = ::dirfd(d);
    int cnt = 0;
    struct dirent *de = nullptr;
    while ((de = ::readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (std::atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    ::closedir(d);
    return cnt;
}

void MkdirP(const std::string &dir)
{
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1U) {
            (void)::mkdir(cur.c_str(), 0755);
        }
    }
    (void)::mkdir(dir.c_str(), 0755);
}

bool WriteText(const std::string &path, const std::string &txt)
{
    size_t sl = path.find_last_of('/');
    if (sl != std::string::npos) {
        MkdirP(path.substr(0, sl));
    }
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    ssize_t wr = ::write(fd, txt.data(), txt.size());
    ::close(fd);
    return wr == static_cast<ssize_t>(txt.size());
}

std::string ReadText(const std::string &path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "";
    char buf[8192] {};
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return "";
    buf[n] = '\0';
    return std::string(buf);
}

void CleanTree(const std::string &dir)
{
    DIR *d = ::opendir(dir.c_str());
    if (!d) return;
    struct dirent *de = nullptr;
    while ((de = ::readdir(d)) != nullptr) {
        if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0) continue;
        std::string p = dir + "/" + de->d_name;
        struct stat st {};
        if (::lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            CleanTree(p);
            ::rmdir(p.c_str());
        } else {
            ::unlink(p.c_str());
        }
    }
    ::closedir(d);
    ::rmdir(dir.c_str());
}

using OHOS::HDI::Sensor::V1_1::HdfSensorEventsVdi;
using OHOS::HDI::Sensor::V1_1::HdfSensorVdiWrapper;
using OHOS::HDI::Sensor::V1_1::ISensorCallbackVdi;
using OHOS::HDI::Sensor::V1_1::ISensorInterfaceVdi;

class CapturingSensorCb final : public ISensorCallbackVdi {
public:
    std::mutex mu;
    int als_cnt = 0;
    int color_cnt = 0;
    int prox_cnt = 0;
    float last_als_lux = -1.0f;
    float last_als_cct = -1.0f;
    float last_prox_cm = -1.0f;

    int32_t OnDataEventVdi(const HdfSensorEventsVdi &ev) override
    {
        RecordEvent(ev.sensorId, ev.data.data(), ev.data.size());
        return 0;
    }

    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &ev) override
    {
        RecordEvent(ev.deviceSensorInfo.sensorId, ev.data.data(), ev.data.size());
        return 0;
    }

private:
    void RecordEvent(int32_t sid, const uint8_t *ptr, size_t len)
    {
        std::lock_guard<std::mutex> lk(mu);
        if (sid == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT && ptr && len >= 8U) {
            float v[2] {};
            std::memcpy(v, ptr, 8U);
            last_als_lux = v[0];
            last_als_cct = v[1];
            als_cnt++;
        } else if (sid == DIJUN_OHOS_SENSOR_COLOR && ptr && len >= 8U) {
            color_cnt++;
        } else if (sid == DIJUN_OHOS_SENSOR_PROXIMITY && ptr && len >= 4U) {
            float d = 0.0f;
            std::memcpy(&d, ptr, 4U);
            last_prox_cm = d;
            prox_cnt++;
        }
    }
};

/* ---- Mock NXP SN220U NCI PTY Responder ---- */
struct MockSn220Pty {
    int master_fd = -1;
    std::atomic<bool> stop{false};
    std::mutex mu;
    int prop_act_cnt = 0;
    int set_cfg_38m4_cnt = 0;
    int rf_blk_cnt = 0;
    int kirin_sn110_leaked = 0;
};

void *Sn220PtyWorker(void *raw)
{
    auto *m = static_cast<MockSn220Pty *>(raw);
    std::vector<uint8_t> rx;
    uint8_t tmp[512];
    while (!m->stop.load(std::memory_order_acquire)) {
        struct pollfd pfd { m->master_fd, POLLIN, 0 };
        int pr = ::poll(&pfd, 1, 20);
        if (pr <= 0 || (pfd.revents & POLLIN) == 0) continue;
        ssize_t n = ::read(m->master_fd, tmp, sizeof(tmp));
        if (n <= 0) continue;
        rx.insert(rx.end(), tmp, tmp + n);

        while (rx.size() >= 3U) {
            size_t flen = 3U + static_cast<size_t>(rx[2]);
            if (rx.size() < flen) break;
            std::vector<uint8_t> pkt(rx.begin(), rx.begin() + static_cast<ptrdiff_t>(flen));
            rx.erase(rx.begin(), rx.begin() + static_cast<ptrdiff_t>(flen));

            if (dijun_nci_is_kirin_sn110_rf_cfg(pkt.data(), static_cast<uint32_t>(pkt.size()))) {
                std::lock_guard<std::mutex> lk(m->mu);
                m->kirin_sn110_leaked++;
            }

            if (pkt[0] == 0x20 && pkt[1] == 0x00) {
                /* CORE_RESET_CMD -> RSP + SN220U CORE_RESET_NTF */
                const uint8_t rsp[] = {0x40, 0x00, 0x01, 0x00};
                const uint8_t ntf[] = {0x60, 0x00, 0x09, 0x02, 0x01, 0x20, 0x04, 0x00, 0x04, 0x01, 0x10, 0x02};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
                (void)::write(m->master_fd, ntf, sizeof(ntf));
            } else if (pkt[0] == 0x20 && pkt[1] == 0x01) {
                /* CORE_INIT_CMD -> RSP */
                const uint8_t rsp[] = {0x40, 0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
            } else if (pkt[0] == 0x2F && pkt[1] == 0x02) {
                {
                    std::lock_guard<std::mutex> lk(m->mu);
                    m->prop_act_cnt++;
                }
                const uint8_t rsp[] = {0x4F, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
            } else if (pkt[0] == 0x2F) {
                const uint8_t rsp[] = {0x4F, pkt[1], 0x01, 0x00};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
            } else if (pkt[0] == 0x20 && pkt[1] == 0x02) {
                {
                    std::lock_guard<std::mutex> lk(m->mu);
                    /* Check for Xiaomi 15S Pro 38.4MHz XTAL signature A0 02 01 02 A0 03 01 05 */
                    for (size_t i = 4; i + 8 <= pkt.size(); ++i) {
                        if (pkt[i] == 0xA0 && pkt[i + 1] == 0x02 && pkt[i + 2] == 0x01 && pkt[i + 3] == 0x02 &&
                            pkt[i + 4] == 0xA0 && pkt[i + 5] == 0x03 && pkt[i + 6] == 0x01 && pkt[i + 7] == 0x05) {
                            m->set_cfg_38m4_cnt++;
                        }
                    }
#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
                    /* Verify exact byte-for-byte arrival of all NXP_RF_CONF_BLK_* frames */
                    for (size_t b = 5U; b < DIJUN_SN220U_POST_INIT_CMD_COUNT; ++b) {
                        if (pkt.size() == kDijunSn220uPostInitCmds[b].len &&
                            std::memcmp(pkt.data(), kDijunSn220uPostInitCmds[b].bytes, pkt.size()) == 0) {
                            m->rf_blk_cnt++;
                            break;
                        }
                    }
#endif
                }
                const uint8_t rsp[] = {0x40, 0x02, 0x02, 0x00, 0x00};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
            } else {
                const uint8_t rsp[] = {static_cast<uint8_t>((pkt[0] & 0x0F) | 0x40), pkt[1], 0x01, 0x00};
                (void)::write(m->master_fd, rsp, sizeof(rsp));
            }
        }
    }
    return nullptr;
}

bool SendAll(int fd, const void *buf, size_t len)
{
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool RecvAll(int fd, void *buf, size_t len)
{
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = ::recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

void DummyNiNotifyCb(void *) {}

} // namespace

int main(int argc, char **argv)
{
    CHECK(argc >= 6, "Usage: suite <bsp_root> <host_sensor_bridge> <mock_subhal_so> <host_sensor_vdi_so> <host_nfc_bridge>");
    const std::string bsp_root = argv[1];
    const std::string sens_bin = argv[2];
    const std::string mock_shub = argv[3];
    const std::string svdi_so = argv[4];
    const std::string nfc_bin = argv[5];

    const int fd_before = CountOpenFds();
    char tmpl[] = "/tmp/w49f_t5_suite_XXXXXX";
    char *td_c = ::mkdtemp(tmpl);
    CHECK(td_c != nullptr, "mkdtemp");
    const std::string td(td_c);

    /* =========================================================================
     * Pillar 1A: GNSS vendorGnssAdapter.so gnssNiInterface + Config Audit
     * ========================================================================= */
    {
        CHECK(std::strcmp(DIJUN_GNSS_PRIMARY_CCI_DEV, "/dev/wwanD0GCCI0") == 0,
              "Primary GNSS device is /dev/wwanD0GCCI0");
        CHECK(GnssVendorInterface.getGnssInterface != nullptr, "getGnssInterface non-null");
        const OhosGnssVendorDevice *vdev = GnssVendorInterface.getGnssInterface();
        CHECK(vdev != nullptr && vdev->getGnssModuleIface != nullptr, "getGnssModuleIface non-null");

        const auto *agps = static_cast<const OhosAgnssModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_AGNSS));
        const auto *geofence = static_cast<const OhosGnssGeofencingModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_GEOFENCING));
        const auto *ni = static_cast<const OhosGnssNiModuleInterface *>(
            vdev->getGnssModuleIface(OHOS_GNSS_MOD_NI));
        CHECK(agps != nullptr, "AGNSS module interface non-null");
        CHECK(geofence != nullptr && geofence->size == sizeof(OhosGnssGeofencingModuleInterface),
              "Geofencing module interface non-null");
        CHECK(ni != nullptr && ni->size == sizeof(OhosGnssNiModuleInterface),
              "gnssNiInterface (OHOS_GNSS_MOD_NI=3) non-null");
        OhosGnssNiCallbackIfaces nicb { sizeof(OhosGnssNiCallbackIfaces), &DummyNiNotifyCb };
        ni->init(&nicb);
        ni->sendNiUserResponse(1, 1);
        uint8_t ni_msg[4] = {0x01, 0x02, 0x03, 0x04};
        ni->sendNetworkInitiatedMsg(ni_msg, sizeof(ni_msg));

        std::string loc_para = ReadText(bsp_root + "/peripherals/gnss-sensors/configs/location.para");
        std::string hig_para = ReadText(bsp_root + "/peripherals/gnss-sensors/configs/higeo.para");
        std::string nlp_json = ReadText(bsp_root + "/peripherals/gnss-sensors/configs/nlp_config.json");
        CHECK(loc_para.find("const.location.nlp_service_name=\"\"") != std::string::npos &&
              loc_para.find("const.location.geocode_service_name=\"\"") != std::string::npos &&
              loc_para.find("persist.location.switch_enable=1") != std::string::npos,
              "location.para decouples com.huawei.hmos.location:core & enables location on first boot");
        CHECK(hig_para.find("const.location.gnss.chipType=mt6639") != std::string::npos,
              "higeo.para sets mt6639 chipType");
        CHECK(nlp_json.find("\"allow_container_assist\": false") != std::string::npos,
              "nlp_config.json strictly keeps allow_container_assist=false (100% OHOS native)");
    }

    /* =========================================================================
     * Pillar 1B: Sensor Bridge + VDI ALS Dark Decay, Anti-Kelvin-Poisoning,
     *            Zero 1.5s Manual Slider Snap-Back & Dynamic PROXIMITY(12)
     * ========================================================================= */
    {
        std::string bri_json = ReadText(bsp_root + "/peripherals/gnss-sensors/configs/brightness_multiple_sensor_config.json");
        CHECK(bri_json.find("\"lightSensorNoiseLux\": 1.5") != std::string::npos &&
              bri_json.find("\"colorSensorNoiseLux\": 1.5") != std::string::npos &&
              bri_json.find("\"backSensorId\": 14") != std::string::npos,
              "brightness_multiple_sensor_config.json defines lightSensorNoiseLux, colorSensorNoiseLux & backSensorId");

        std::string sock_p = td + "/sensor.v1";
        std::string rdy_p = td + "/sensor.ready";
        std::string cmd_p = td + "/shub_cmd.txt";
        std::string act_p = td + "/shub_act.log";
        std::string bri_p = td + "/panel_bri";
        std::string bri_max_p = td + "/panel_bri_max";
        CHECK(WriteText(bri_p, "2000\n") && WriteText(bri_max_p, "16383\n"), "write mock backlight");

        pid_t spid = ::fork();
        CHECK(spid >= 0, "fork sensor_bridge");
        if (spid == 0) {
            (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
            int nfd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (nfd >= 0) {
                (void)::dup2(nfd, STDOUT_FILENO);
                (void)::dup2(nfd, STDERR_FILENO);
                ::close(nfd);
            }
            ::setenv("DIJUN_MOCK_SHUB_CMD_FILE", cmd_p.c_str(), 1);
            ::setenv("DIJUN_MOCK_SHUB_ACTIVATE_LOG", act_p.c_str(), 1);
            ::setenv("DIJUN_BACKLIGHT_PATH", bri_p.c_str(), 1);
            ::setenv("DIJUN_BACKLIGHT_MAX_PATH", bri_max_p.c_str(), 1);
            ::setenv("DIJUN_SENSOR_BRIDGE_LOG", (td + "/sbr.log").c_str(), 1);
            ::execl(sens_bin.c_str(), sens_bin.c_str(),
                    "--socket", sock_p.c_str(),
                    "--backend=subhal",
                    "--subhal-path", mock_shub.c_str(),
                    "--ready-file", rdy_p.c_str(),
                    "--quiet", static_cast<char *>(nullptr));
            ::_exit(127);
        }
        for (int w = 0; w < 100 && ::access(rdy_p.c_str(), F_OK) != 0; ++w) {
            ::usleep(10000);
        }
        CHECK(::access(rdy_p.c_str(), F_OK) == 0, "sensor_bridge ready");

        ::setenv("DIJUN_SENSOR_SOCK", sock_p.c_str(), 1);
        ::setenv("DIJUN_SENSOR_VDI_LOG", (td + "/svdi.log").c_str(), 1);
        void *dl = ::dlopen(svdi_so.c_str(), RTLD_NOW | RTLD_LOCAL);
        CHECK(dl != nullptr, "dlopen host sensor_vdi_impl.so");
        auto **vdi_desc_ptr = reinterpret_cast<HdfVdiBase **>(::dlsym(dl, "hdfVdiDesc"));
        CHECK(vdi_desc_ptr != nullptr && *vdi_desc_ptr != nullptr, "dlsym hdfVdiDesc");
        HdfVdiBase *vdi_base = *vdi_desc_ptr;
        CHECK(vdi_base->CreateVdiInstance(vdi_base) == 0, "CreateVdiInstance");
        auto *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(vdi_base);
        ISensorInterfaceVdi *mod = wrap->sensorModule;
        CHECK(mod != nullptr && mod->Init() == 0, "SensorVdi Init");

        CapturingSensorCb cb;
        OHOS::sptr<ISensorCallbackVdi> sptr_cb(&cb);
        CHECK(mod->Register(0, sptr_cb) == 0, "Register sensor callback");
        CHECK(mod->SetBatch(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 100000000LL, 0LL) == 0, "SetBatch ALS(5)");
        CHECK(mod->Enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == 0, "Enable ALS(5)");
        CHECK(mod->SetBatch(DIJUN_OHOS_SENSOR_COLOR, 100000000LL, 0LL) == 0, "SetBatch COLOR(14)");
        CHECK(mod->Enable(DIJUN_OHOS_SENSOR_COLOR) == 0, "Enable COLOR(14)");
        CHECK(mod->SetBatch(DIJUN_OHOS_SENSOR_PROXIMITY, 100000000LL, 0LL) == 0, "SetBatch PROX(12)");
        CHECK(mod->Enable(DIJUN_OHOS_SENSOR_PROXIMITY) == 0, "Enable PROX(12)");

        /* Step 1: Bright indoor room (ALS_PRIM=420 lux, STRM=420 lux, BOLED=6200, CCT=2500.0 K) */
        CHECK(WriteText(cmd_p, "1 CCT_KELVIN 2500.0 3100.0\n"), "inject CCT 2500K");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "2 ALS_PRIM 420.0\n"), "inject ALS 420");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "3 STRM 420.0\n"), "inject STRM 420");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "4 BOLED 6200.0\n"), "inject BOLED 6200");
        ::usleep(120000);
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            CHECK(cb.als_cnt > 0 && cb.last_als_lux > 80.0f && cb.last_als_lux < 1200.0f,
                  "Bright indoor ALS reported (>80 lux, not poisoned to 2500)");
        }

        /* Step 2: Steady ambient light -> verify zero 500ms heartbeat spam after warmup (anti-1.5s snap-back!) */
        ::usleep(650000);
        int als_steady_t0 = 0, color_steady_t0 = 0;
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            als_steady_t0 = cb.als_cnt;
            color_steady_t0 = cb.color_cnt;
        }
        ::usleep(1200000); /* 1.2s steady window -> previously emitted >=2 500ms heartbeats */
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            CHECK(cb.als_cnt == als_steady_t0 && cb.color_cnt == color_steady_t0,
                  "Zero steady-state 500ms ALS/COLOR heartbeat spam -> manual slider never snaps back after 1.5s");
        }

        /* Step 3: Turn off room lights while TCS3720 Cct Sensor keeps emitting 2500.0 K in vals[0]!
         * Verify ALS decays smoothly down to <= 0.5 lux (NEVER stuck at 2500 lux / 65% brightness!). */
        CHECK(WriteText(bri_p, "120\n"), "dim panel brightness");
        CHECK(WriteText(cmd_p, "5 CCT_KELVIN 2500.0 12.0\n"), "inject dark CCT 2500K");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "6 ALS_PRIM 0.0\n"), "inject ALS_PRIM 0.0");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "7 STRM 0.0\n"), "inject STRM 0.0");
        ::usleep(35000);
        CHECK(WriteText(cmd_p, "8 BOLED 0.0\n"), "inject BOLED 0.0");
        /* Allow smooth log-domain dark decay (~240ms tau) to converge */
        for (int w = 0; w < 35; ++w) {
            ::usleep(50000);
            std::lock_guard<std::mutex> lk(cb.mu);
            if (cb.last_als_lux <= 0.5f) break;
        }
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            CHECK(cb.last_als_lux >= 0.0f && cb.last_als_lux <= 0.5f,
                  "Dark room ALS decayed to <= 0.5 lux despite 2500K CCT sensor events");
            CHECK(cb.last_prox_cm >= 5.0f,
                  "Turning off room lights NEVER falsely triggers PROXIMITY(12) near (stays 5.0 cm)");
        }

        /* Step 4: Dynamic PROXIMITY(12) near (0.0 cm) -> far (5.0 cm) + CallSubHalBatch before Activate */
        CHECK(WriteText(cmd_p, "9 PROX 0.0\n"), "inject PROX near 0.0");
        ::usleep(80000);
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            CHECK(cb.prox_cnt > 0 && cb.last_prox_cm == 0.0f, "PROXIMITY(12) reported 0.0 cm (near -> screen off)");
        }
        CHECK(WriteText(cmd_p, "10 PROX 5.0\n"), "inject PROX far 5.0");
        ::usleep(80000);
        {
            std::lock_guard<std::mutex> lk(cb.mu);
            CHECK(cb.last_prox_cm >= 5.0f, "PROXIMITY(12) reported 5.0 cm (far -> screen wake)");
        }
        std::string act_log = ReadText(act_p);
        size_t pos_batch = act_log.find("BATCH:72:");
        size_t pos_act = act_log.find("ACTIVATE:72:1");
        CHECK(pos_batch != std::string::npos && pos_act != std::string::npos && pos_batch < pos_act,
              "CallSubHalBatch(72) executed BEFORE CallSubHalActivate(72, true)");

        CHECK(mod->Disable(DIJUN_OHOS_SENSOR_PROXIMITY) == 0, "Disable PROX");
        CHECK(mod->Disable(DIJUN_OHOS_SENSOR_COLOR) == 0, "Disable COLOR");
        CHECK(mod->Disable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == 0, "Disable ALS");
        CHECK(mod->Unregister(0, sptr_cb) == 0, "Unregister sensor cb");
        CHECK(vdi_base->DestoryVdiInstance(vdi_base) == 0, "DestoryVdiInstance");
        ::dlclose(dl);

        ::kill(spid, SIGTERM);
        int sst = 0;
        ::waitpid(spid, &sst, 0);
    }

    /* =========================================================================
     * Pillar 2: NXP SN220U 38.4MHz RF PLL Lock + Kirin SN110 Block + 0x21 Guard
     * ========================================================================= */
    {
#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
        /* Verify verbatim Xiaomi 15S Pro OS4 blobs (zero self-trigger on SN110 detector) */
        const size_t kBlobCnt = sizeof(kDijunSn220uPostInitCmds) / sizeof(kDijunSn220uPostInitCmds[0]);
        CHECK(kBlobCnt == 18U, "18 SN220U post-init NCI blobs");
        size_t total_nci_bytes = 0U;
        for (size_t i = 0; i < kBlobCnt; ++i) {
            total_nci_bytes += kDijunSn220uPostInitCmds[i].len;
            CHECK(!dijun_nci_is_kirin_sn110_rf_cfg(kDijunSn220uPostInitCmds[i].bytes,
                                                   kDijunSn220uPostInitCmds[i].len),
                  "Xiaomi SN220U blob never misclassified as Kirin SN110");
        }
        CHECK(total_nci_bytes == 3035U, "Exact 3035 bytes of OS4 SN220U RF/clock/core config");
#else
        std::printf("[SKIP-BYOF] dijun_sn220u_rf_cfg.h not present; skipping OEM RF blob checks\n");
#endif

        /* Verify Kirin SN110 RF signature is caught while standard OHOS CORE_SET_CONFIG passes */
        const uint8_t kirin_rf[] = {
            0x20, 0x02, 0x0A, 0x01,
            0xA0, 0x0D, 0x06, 0x8E, 0x23, 0x35, 0x00, 0x00, 0x00
        };
        const uint8_t std_set_cfg[] = { 0x20, 0x02, 0x05, 0x01, 0x00, 0x02, 0x01, 0xF4 };
        CHECK(dijun_nci_is_kirin_sn110_rf_cfg(kirin_rf, sizeof(kirin_rf)), "Kirin SN110 RF packet detected");
        CHECK(!dijun_nci_is_kirin_sn110_rf_cfg(std_set_cfg, sizeof(std_set_cfg)), "Standard NCI CORE_SET_CONFIG allowed");

        /* Spin up live PTY slave simulating /dev/nxp-nci + dijun_nfc_bridge */
        int pty_master = -1, pty_slave = -1;
        char slave_name[128] {};
        CHECK(::openpty(&pty_master, &pty_slave, slave_name, nullptr, nullptr) == 0, "openpty for /dev/nxp-nci");
        struct termios tio {};
        ::cfmakeraw(&tio);
        (void)::tcsetattr(pty_master, TCSANOW, &tio);
        (void)::tcsetattr(pty_slave, TCSANOW, &tio);
        ::close(pty_slave); /* child opens slave_name directly */

        MockSn220Pty mpty;
        mpty.master_fd = pty_master;
        pthread_t pty_th {};
        CHECK(::pthread_create(&pty_th, nullptr, &Sn220PtyWorker, &mpty) == 0, "start Sn220PtyWorker");

        std::string nfc_sock = td + "/nfc.v1";
        std::string nfc_rdy = td + "/nfc.ready";
        std::string nfc_log = td + "/nfc.log";
        std::string uid_s = std::to_string(static_cast<unsigned>(::geteuid()));

        pid_t npid = ::fork();
        CHECK(npid >= 0, "fork dijun_nfc_bridge");
        if (npid == 0) {
            (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
            int nfd = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (nfd >= 0) {
                (void)::dup2(nfd, STDOUT_FILENO);
                (void)::dup2(nfd, STDERR_FILENO);
                ::close(nfd);
            }
            ::close(pty_master);
            ::setenv("DIJUN_NFC_ACCESS_CONF", (td + "/nfc_vault.conf").c_str(), 1);
            ::execl(nfc_bin.c_str(), nfc_bin.c_str(),
                    "--dev", slave_name,
                    "--sock", nfc_sock.c_str(),
                    "--ready-file", nfc_rdy.c_str(),
                    "--diag-log", nfc_log.c_str(),
                    "--once",
                    "--allow-uid", uid_s.c_str(),
                    static_cast<char *>(nullptr));
            ::_exit(127);
        }
        for (int w = 0; w < 100 && ::access(nfc_rdy.c_str(), F_OK) != 0; ++w) {
            ::usleep(10000);
        }
        CHECK(::access(nfc_rdy.c_str(), F_OK) == 0, "dijun_nfc_bridge ready");

        int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(cfd >= 0, "socket nfc.v1");
        struct sockaddr_un sun {};
        sun.sun_family = AF_UNIX;
        std::snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", nfc_sock.c_str());
        CHECK(::connect(cfd, reinterpret_cast<struct sockaddr *>(&sun), sizeof(sun)) == 0, "connect nfc.v1");

        uint32_t seq = 1U;
        auto nfc_rpc = [&](uint16_t type, const void *pl, uint32_t plen, std::vector<uint8_t> *out_async) -> int32_t {
            struct dijun_nfc_hdr h {};
            h.magic = DIJUN_NFC_MAGIC;
            h.type = type;
            h.seq = seq++;
            h.payload_len = plen;
            if (!SendAll(cfd, &h, sizeof(h))) return -1;
            if (plen > 0 && pl && !SendAll(cfd, pl, plen)) return -1;
            for (;;) {
                struct dijun_nfc_hdr rh {};
                if (!RecvAll(cfd, &rh, sizeof(rh))) return -1;
                std::vector<uint8_t> buf(rh.payload_len);
                if (rh.payload_len > 0 && !RecvAll(cfd, buf.data(), rh.payload_len)) return -1;
                if (rh.type == DIJUN_NFC_MSG_ASYNC_DATA && out_async) {
                    *out_async = buf;
                } else if (rh.type == DIJUN_NFC_MSG_REPLY && rh.seq == h.seq) {
                    return rh.arg0;
                }
            }
        };

        CHECK(nfc_rpc(DIJUN_NFC_MSG_OPEN, nullptr, 0, nullptr) == 0, "NFC OPEN");
        CHECK(nfc_rpc(DIJUN_NFC_MSG_CORE_INITIALIZED, nullptr, 0, nullptr) == 0,
              "DIJUN_NFC_MSG_CORE_INITIALIZED completed cleanly");
#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
        {
            std::lock_guard<std::mutex> lk(mpty.mu);
            CHECK(mpty.prop_act_cnt >= 1 && mpty.set_cfg_38m4_cnt >= 1 && mpty.rf_blk_cnt >= 13,
                  "PTY verified NXP_ACT_PROP_EXTN + 38.4MHz PLL + all 13 NXP_RF_CONF_BLK frames");
        }
#endif

        /* Send Kirin SN110 RF config over WRITE -> bridge must block it from reaching SN220U & synthesize 40 02 02 00 00! */
        std::vector<uint8_t> synth_rsp;
        CHECK(nfc_rpc(DIJUN_NFC_MSG_WRITE, kirin_rf, sizeof(kirin_rf), nullptr) == 0,
              "Blocked Kirin SN110 WRITE returns rc=0 (OK)");
        struct dijun_nfc_hdr rx_hdr {};
        CHECK(RecvAll(cfd, &rx_hdr, sizeof(rx_hdr)) && rx_hdr.type == DIJUN_NFC_MSG_ASYNC_DATA && rx_hdr.payload_len == 5U,
              "Received synthetic CORE_SET_CONFIG_RSP for blocked SN110 packet");
        synth_rsp.resize(rx_hdr.payload_len);
        CHECK(RecvAll(cfd, synth_rsp.data(), synth_rsp.size()) &&
              synth_rsp[0] == 0x40 && synth_rsp[1] == 0x02 && synth_rsp[3] == 0x00,
              "Synthetic 40 02 02 00 00 STATUS_OK verified");
        {
            std::lock_guard<std::mutex> lk(mpty.mu);
            CHECK(mpty.kirin_sn110_leaked == 0, "Zero Kirin SN110 RF bytes leaked to /dev/nxp-nci");
        }

#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
        /* Inject unexpected 61 21 01 00 (RF_PLL_UNLOCKED_NTF) from chip -> bridge absorbs & auto-rearms 38.4MHz PLL! */
        const uint8_t pll_ntf[] = {0x61, 0x21, 0x01, 0x00};
        CHECK(::write(pty_master, pll_ntf, sizeof(pll_ntf)) == static_cast<ssize_t>(sizeof(pll_ntf)),
              "Inject 61 21 01 00 on PTY");
        for (int w = 0; w < 40; ++w) {
            ::usleep(15000);
            std::lock_guard<std::mutex> lk(mpty.mu);
            if (mpty.set_cfg_38m4_cnt >= 2) break;
        }
        {
            std::lock_guard<std::mutex> lk(mpty.mu);
            CHECK(mpty.set_cfg_38m4_cnt >= 2, "Bridge absorbed 61 21 00 and automatically re-armed 38.4MHz PLL");
        }
#else
        std::printf("[SKIP-BYOF] skipping 61 21 PLL rearm PTY assertion without generated RF header\n");
#endif

        (void)nfc_rpc(DIJUN_NFC_MSG_CLOSE, nullptr, 0, nullptr);
        ::close(cfd);
        int nst = 0;
        ::waitpid(npid, &nst, 0);
        mpty.stop.store(true, std::memory_order_release);
        ::pthread_join(pty_th, nullptr);
        ::close(pty_master);

        /* Verify NFC first-boot auto-start configs & eSE single-channel source invariant */
        std::string nfc_para = ReadText(bsp_root + "/peripherals/nfc_ese/configs/nfc.para");
        std::string nfc_cfg = ReadText(bsp_root + "/peripherals/nfc_ese/configs/nfc_service.cfg");
        std::string ese_src = ReadText(bsp_root + "/peripherals/nfc_ese/dijun_ese_bridge.c");
        CHECK(nfc_para.find("persist.nfc.switch.state=\"3\"") != std::string::npos &&
              nfc_para.find("persist.nfc.first_time_enable=\"true\"") != std::string::npos &&
              nfc_para.find("const.nfc.support_connected_tag=\"true\"") != std::string::npos,
              "nfc.para switch state = 3 (STATE_ON) + first_time_enable + support_connected_tag");
        CHECK(nfc_cfg.find("\"ondemand\": false") != std::string::npos &&
              nfc_cfg.find("start nfc_service") != std::string::npos, "nfc_service.cfg auto-starts SA 1140 on boot");
        CHECK(ese_src.find("\"/dev/nxp-nci\"") == std::string::npos, "dijun_ese_bridge never opens /dev/nxp-nci");
    }

    /* =========================================================================
     * Pillar 4: Real Fast-Charge Wattage (18W/33W/65W/90W) vs >=80% 482.5mA Bypass
     *           + <关于本机> / Preload Metadata Purification Audit
     * ========================================================================= */
    {
        std::string sr = td + "/chg_root";
        MkdirP(sr);
        CHECK(WriteText(sr + "/proc/uptime", "30.00 60.00\n"), "uptime");
        CHECK(WriteText(sr + "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "0\n"), "xr_usb");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/capacity", "84\n"), "cap=84 (>=80% bypass)");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/temp", "305\n"), "temp=30.5C");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/voltage_now", "4320000\n"), "vbat");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/status", "Charging\n"), "status");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/present", "1\n"), "present");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/charge_full", "6100000\n"), "full");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/charge_full_design", "6100000\n"), "design");
        CHECK(WriteText(sr + "/sys/class/power_supply/battery/current_now", "-480000\n"), "load ripple -480mA");
        CHECK(WriteText(sr + "/sys/class/power_supply/usb/online", "1\n"), "usb online");
        CHECK(WriteText(sr + "/sys/class/power_supply/wireless/online", "0\n"), "wls offline");
        /* Simulate >=80% bypass clamping usb/current_max to 482.5mA (482500 uA) & 5000 mV -> previously Max 3W! */
        CHECK(WriteText(sr + "/sys/class/power_supply/usb/voltage_max", "5000\n"), "bypass vmax 5V");
        CHECK(WriteText(sr + "/sys/class/power_supply/usb/current_max", "482500\n"), "bypass imax 482.5mA");
        CHECK(WriteText(sr + "/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n"), "fg authentic=1");
        CHECK(WriteText(sr + "/data/vendor/dijun/charging_policy.conf",
                        "charge_limit_pct=80\nbypass_80_enabled=1\nui_normalize=1\n"), "80% bypass + UI normalize");

        struct AdapterCase {
            const char *label;
            const char *usb_type;
            const char *apdo_w;
            const char *pwr_w;
            const char *qtype;
            const char *pd_ver;
            int32_t exp_mw;
            int32_t exp_chg_type;
            int8_t exp_turbo;
        };
        const AdapterCase cases[4] = {
            {"18W_USB_PD",      "USB_PD", "0",  "18", "2", "0", 18000, 2, 0},
            {"33W_PD_PPS",      "PD_PPS", "33", "33", "3", "1", 33000, 3, 1},
            {"65W_3RDPARTY_PD", "PD_PPS", "65", "65", "3", "0", 65000, 3, 1},
            {"90W_MIPPS",       "PD_PPS", "90", "90", "4", "1", 90000, 3, 1},
        };

        w39_guard_config_t gcfg {};
        std::snprintf(gcfg.sysroot, sizeof(gcfg.sysroot), "%s", sr.c_str());
        gcfg.policy = W39_CHG_POLICY_BYPASS80;
        gcfg.custom_cap_pct = 80;
        gcfg.ui_normalize_cap = 1;
        w39_guard_ctx_t gctx {};
        CHECK(w39_guard_init(&gctx, &gcfg) == W39_OK, "w39_guard_init");
        dijun_battery_ro_set_sysroot(sr.c_str());

        for (const auto &tc : cases) {
            CHECK(WriteText(sr + "/sys/class/power_supply/usb/type", std::string(tc.usb_type) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/charger/charger_common/real_type", std::string(tc.usb_type) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/typec/apdo_max", std::string(tc.apdo_w) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/charger/charger_common/power_max", std::string(tc.pwr_w) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/charger/charger_common/quick_charge_type", std::string(tc.qtype) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/typec/strategy_pd_auth/verified", std::string(tc.pd_ver) + "\n"), tc.label);
            CHECK(WriteText(sr + "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", "1\n"), tc.label);

            w39_guard_snapshot_t gsnap {};
            CHECK(w39_guard_step(&gctx, 30000, 30000ULL, &gsnap) == W39_OK, "w39_guard_step");
            CHECK(gsnap.eff_auto_bypass_active && gsnap.adapter_max_w * 1000 == tc.exp_mw,
                  "pd_jeita_guard published real adapter_max_w during 80% bypass");

            DijunBatteryRoSnapshot bsnap {};
            CHECK(dijun_battery_ro_sample(&bsnap) == 0, "dijun_battery_ro_sample");
            CHECK(bsnap.display_power_mw == tc.exp_mw, "display_power_mw matches real negotiated adapter wattage");
            int64_t vi_mw = (static_cast<int64_t>(bsnap.plugged_max_volt_uv) *
                             static_cast<int64_t>(bsnap.plugged_max_curr_ua)) / 1000000000LL;
            CHECK(std::llabs(vi_mw - tc.exp_mw) <= 500,
                  "pluggedMaxVoltage * pluggedMaxCurrent equals real wattage (NEVER Max 3W during 80% bypass!)");
            CHECK(bsnap.charge_type == tc.exp_chg_type && bsnap.is_turbo == tc.exp_turbo,
                  "charge_type & is_turbo match adapter tier");
            CHECK(bsnap.capacity == 100 && bsnap.raw_capacity == 84 && bsnap.charge_state == 3,
                  "84% @ 80% bypass promoted cleanly to CHARGE_STATE_FULL(3) without ripple flicker");
        }

        /* Unplug -> must immediately drop to 0W & CHARGE_STATE_DISABLE(2) */
        CHECK(WriteText(sr + "/sys/class/power_supply/usb/online", "0\n"), "unplug usb");
        w39_guard_snapshot_t gsnap_off {};
        CHECK(w39_guard_step(&gctx, 35000, 35000ULL, &gsnap_off) == W39_OK && gsnap_off.adapter_max_w == 0,
              "Unplug clears adapter_max_w");
        DijunBatteryRoSnapshot bsnap_off {};
        CHECK(dijun_battery_ro_sample(&bsnap_off) == 0 &&
              bsnap_off.plugged_type == 0 && bsnap_off.display_power_mw == 0 &&
              bsnap_off.plugged_max_curr_ua == 0 && bsnap_off.charge_state == 2,
              "Unplug resets wattage to 0W & state DISABLE");

        dijun_battery_ro_set_sysroot("/");
        w39_guard_destroy(&gctx);

        /* Verify <关于本机> / Preload metadata configs */
        std::string about_para = ReadText(bsp_root + "/peripherals/battery-hdi/configs/about_device_dijun.para");
        std::string preload_ver = ReadText(bsp_root + "/peripherals/battery-hdi/configs/preload_component_version.txt");
        CHECK(about_para.find("const.product.name=Xiaomi 15S Pro") != std::string::npos &&
              about_para.find("const.product.hardwareversion=XRING O1") != std::string::npos &&
              about_para.find("const.comp.preload_version=Preload-25042PN24C-C00") != std::string::npos &&
              about_para.find("CMM-AL00") == std::string::npos &&
              about_para.find("const.product.serial=") == std::string::npos,
              "about_device_dijun.para purified (Xiaomi 15S Pro / XRING O1, zero Kirin, zero static serial)");
        CHECK(preload_ver.find("Preload-25042PN24C-C00 207.0.0.115") != std::string::npos,
              "preload_component_version.txt eliminates Preload unknown");
    }

    CleanTree(td);
    const int fd_after = CountOpenFds();
    CHECK(fd_after == fd_before, "Zero FD leak across all 4 pillars");
    std::printf("W49F_T5_ALL_PILLARS_SUITE_PASS fd_delta=%d\n", fd_after - fd_before);
    return 0;
}
