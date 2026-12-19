/* SPDX-License-Identifier: Apache-2.0
 * test_r4_a3_sensor_vdi.cpp - Host 3-mode verification for sensor_vdi_impl.cpp:
 *   - Offline fallback catalog contains exactly 21 real sensors with ZERO Hall/SIP2326 stub
 *   - sensorId=277 (Geomagnetic Rotation Vector) and all 21 real sensors retained
 *   - Enable / Disable / SetBatch / SetMode / SetOption for sensorId=10 (HALL) strictly rejected
 *   - Even if a legacy bridge injects sensorId=10 over wire, VDI filters it out (zero Hall leak)
 *   - fd_delta == 0
 */
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <pthread.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#define DIJUN_HOST_TEST 1
#include "../src/sensor_vdi_impl.cpp"

namespace {

int g_pass = 0;
int g_fail = 0;

#define TCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
            return;                                                                    \
        }                                                                              \
    } while (0)

int CountOpenFds() noexcept
{
    DIR *d = ::opendir("/proc/self/fd");
    if (d == nullptr) return -1;
    int n = 0;
    while (struct dirent *ent = ::readdir(d)) {
        if (ent->d_name[0] != '.') ++n;
    }
    ::closedir(d);
    return n;
}

bool ContainsNoCase(const std::string &hay, const char *needle)
{
    const size_t nlen = std::strlen(needle);
    if (nlen == 0U || hay.size() < nlen) return false;
    for (size_t i = 0U; i + nlen <= hay.size(); ++i) {
        bool ok = true;
        for (size_t j = 0U; j < nlen; ++j) {
            if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

void RunVdiChecks()
{
    const char *base = ::getenv("TMPDIR");
    if (base == nullptr || base[0] == '\0') base = ".";
    std::string logp = std::string(base) + "/r4a3_vdi_test.log";
    std::string missing_sock = std::string(base) + "/no_such_sensor.v1";
    ::unlink(logp.c_str());
    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_SOCK", missing_sock.c_str(), 1);

    TCHECK(DIJUN_SENSOR_CATALOG_COUNT == 21U, "VDI DIJUN_SENSOR_CATALOG_COUNT == 21");
    TCHECK(kCatalogCount == 21U, "VDI kCatalogCount == 21");

    TCHECK(hdfVdiDesc != nullptr && hdfVdiDesc->CreateVdiInstance != nullptr &&
               hdfVdiDesc->DestoryVdiInstance != nullptr,
           "VDI hdfVdiDesc valid");
    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "VDI CreateVdiInstance ok");
    HdfSensorVdiWrapper *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    TCHECK(wrap != nullptr && wrap->sensorModule != nullptr, "VDI hdfVdiDesc exports valid sensorModule");
    ISensorInterfaceVdi *vdi = wrap->sensorModule;

    TCHECK(vdi->Init() == HDF_SUCCESS, "VDI Init returns HDF_SUCCESS");
    std::vector<HdfSensorInformationVdi> info;
    TCHECK(vdi->GetAllSensorInfo(info) == HDF_SUCCESS, "VDI GetAllSensorInfo returns HDF_SUCCESS");
    TCHECK(info.size() == 21U, "VDI offline catalog size == 21");

    std::set<int32_t> ids;
    bool has_277 = false;
    bool has_als = false;
    for (const auto &item : info) {
        TCHECK(!item.sensorName.empty(), "VDI non-empty sensorName");
        TCHECK(item.sensorId != DIJUN_OHOS_SENSOR_HALL && item.sensorTypeId != DIJUN_OHOS_SENSOR_HALL,
               "VDI zero sensorId=10 (HALL)");
        TCHECK(!ContainsNoCase(item.sensorName, "hall"), "VDI zero 'Hall' in sensorName");
        TCHECK(!ContainsNoCase(item.sensorName, "sip2326"), "VDI zero 'SIP2326' in sensorName");
        TCHECK(ids.insert(item.sensorId).second, "VDI unique sensorId");
        if (item.sensorId == DIJUN_OHOS_SENSOR_GEOMAGNETIC_ROTATION_VECTOR) has_277 = true;
        if (item.sensorId == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) has_als = true;
    }
    TCHECK(ids.size() == 21U && has_277 && has_als, "VDI 21 unique real sensors with ALS(5) & 277 retained");

    /* Hall subscription MUST be strictly rejected */
    TCHECK(vdi->Enable(DIJUN_OHOS_SENSOR_HALL) == HDF_ERR_INVALID_PARAM, "VDI Enable(10) rejected");
    TCHECK(vdi->Disable(DIJUN_OHOS_SENSOR_HALL) == HDF_ERR_INVALID_PARAM, "VDI Disable(10) rejected");
    TCHECK(vdi->SetBatch(DIJUN_OHOS_SENSOR_HALL, 10000000LL, 0LL) == HDF_ERR_INVALID_PARAM,
           "VDI SetBatch(10, 100Hz) rejected");
    TCHECK(vdi->SetMode(DIJUN_OHOS_SENSOR_HALL, 1) == HDF_ERR_INVALID_PARAM, "VDI SetMode(10) rejected");
    TCHECK(vdi->SetOption(DIJUN_OHOS_SENSOR_HALL, 0U) == HDF_ERR_INVALID_PARAM, "VDI SetOption(10) rejected");

    /* Valid sensors work cleanly */
    TCHECK(vdi->SetBatch(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT, 50000000LL, 0LL) == HDF_SUCCESS, "VDI SetBatch(ALS) ok");
    TCHECK(vdi->Enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == HDF_SUCCESS, "VDI Enable(ALS) ok");
    TCHECK(vdi->Disable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == HDF_SUCCESS, "VDI Disable(ALS) ok");

    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "VDI DestoryVdiInstance ok");
    TCHECK(wrap->sensorModule == nullptr, "VDI sensorModule cleanly destroyed (zero leak)");
    ::unlink(logp.c_str());
}

struct MockCb final : public ISensorCallbackVdi {
    std::atomic<int> als_events {0};
    std::atomic<int> hall_events {0};
    int32_t OnDataEventVdi(const HdfSensorEventsVdi &event) override
    {
        if (event.sensorId == DIJUN_OHOS_SENSOR_HALL) {
            hall_events.fetch_add(1, std::memory_order_relaxed);
        } else if (event.sensorId == DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) {
            als_events.fetch_add(1, std::memory_order_relaxed);
        }
        return HDF_SUCCESS;
    }
    int32_t OnDataEvent(const OHOS::HDI::Sensor::V3_0::HdfSensorEvents &) override
    {
        return HDF_SUCCESS;
    }
};

struct LegacyBridgeCtx {
    int listen_fd = -1;
    std::atomic<bool> stop {false};
    std::atomic<bool> subscribed {false};
};

void *LegacyBridgeThread(void *arg)
{
    auto *ctx = static_cast<LegacyBridgeCtx *>(arg);
    std::vector<int> clients;
    int stream_cfd = -1;
    while (!ctx->stop.load(std::memory_order_acquire)) {
        struct pollfd pfd {};
        pfd.fd = ctx->listen_fd;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 10);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            int cfd = ::accept4(ctx->listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
            if (cfd >= 0) {
                clients.push_back(cfd);
            }
        }
        for (size_t i = 0; i < clients.size();) {
            int cfd = clients[i];
            struct pollfd cp {};
            cp.fd = cfd;
            cp.events = POLLIN;
            if (::poll(&cp, 1, 1) > 0) {
                if ((cp.revents & (POLLHUP | POLLERR)) && !(cp.revents & POLLIN)) {
                    if (stream_cfd == cfd) stream_cfd = -1;
                    ::close(cfd);
                    clients.erase(clients.begin() + static_cast<ptrdiff_t>(i));
                    continue;
                }
                uint8_t rx[512] {};
                ssize_t n = ::recv(cfd, rx, sizeof(rx), MSG_DONTWAIT);
                if (n <= 0) {
                    if (stream_cfd == cfd) stream_cfd = -1;
                    ::close(cfd);
                    clients.erase(clients.begin() + static_cast<ptrdiff_t>(i));
                    continue;
                }
                if (static_cast<size_t>(n) >= sizeof(dijun_sc_hdr24)) {
                    dijun_sc_hdr24 hdr {};
                    std::memcpy(&hdr, rx, sizeof(hdr));
                    if (hdr.opcode == DIJUN_SENSOR_OP_GET_SENSORS) {
                        /* Deliberately inject 22 entries (21 real + 1 legacy fake Hall=10) */
                        std::vector<dijun_sensor_meta_wire> list;
                        list.reserve(kCatalogCount + 1U);
                        for (size_t k = 0; k < kCatalogCount; ++k) {
                            dijun_sensor_meta_wire w {};
                            std::snprintf(w.sensor_name, sizeof(w.sensor_name), "%s", kDijunSensors[k].name);
                            std::snprintf(w.vendor_name, sizeof(w.vendor_name), "%s", kDijunSensors[k].vendor);
                            w.sensor_type_id = kDijunSensors[k].sensor_id;
                            w.sensor_id = kDijunSensors[k].sensor_id;
                            w.min_delay_ns = kDijunSensors[k].min_delay_ns;
                            w.max_delay_ns = kDijunSensors[k].max_delay_ns;
                            list.push_back(w);
                        }
                        dijun_sensor_meta_wire hall {};
                        std::snprintf(hall.sensor_name, sizeof(hall.sensor_name), "SIP2326 Hall Sensor");
                        std::snprintf(hall.vendor_name, sizeof(hall.vendor_name), "LegacyMock");
                        hall.sensor_type_id = DIJUN_OHOS_SENSOR_HALL;
                        hall.sensor_id = DIJUN_OHOS_SENSOR_HALL;
                        list.push_back(hall);

                        dijun_sc_hdr24 rsp = hdr;
                        rsp.flags = DIJUN_SC_FLAG_RSP;
                        rsp.status = 0;
                        rsp.payload_len = static_cast<uint32_t>(list.size() * sizeof(dijun_sensor_meta_wire));
                        std::vector<uint8_t> pkt(sizeof(rsp) + rsp.payload_len);
                        std::memcpy(pkt.data(), &rsp, sizeof(rsp));
                        std::memcpy(pkt.data() + sizeof(rsp), list.data(), rsp.payload_len);
                        (void)::send(cfd, pkt.data(), pkt.size(), MSG_NOSIGNAL);
                    } else if (hdr.opcode == DIJUN_SENSOR_OP_SUBSCRIBE) {
                        stream_cfd = cfd;
                        dijun_sc_hdr24 rsp = hdr;
                        rsp.flags = DIJUN_SC_FLAG_RSP;
                        rsp.status = 0;
                        rsp.payload_len = 0U;
                        (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        ctx->subscribed.store(true, std::memory_order_release);
                    } else if (hdr.opcode == DIJUN_SENSOR_OP_ENABLE) {
                        dijun_sc_hdr24 rsp = hdr;
                        rsp.flags = DIJUN_SC_FLAG_RSP;
                        rsp.status = 0;
                        rsp.payload_len = 0U;
                        (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                        if (stream_cfd >= 0) {
                            /* Push an injected HALL(10) event followed by a valid ALS(5) event */
                            for (int32_t sid : {DIJUN_OHOS_SENSOR_HALL, DIJUN_OHOS_SENSOR_AMBIENT_LIGHT}) {
                                dijun_sensor_event_wire ev {};
                                ev.sensor_id = sid;
                                ev.version = 1;
                                ev.timestamp_ns = 123456789LL;
                                ev.data_len = sizeof(float);
                                ev.values[0] = (sid == DIJUN_OHOS_SENSOR_HALL) ? 1.0f : 88.0f;
                                dijun_sc_hdr24 eh {};
                                eh.magic = DIJUN_SC_WIRE_MAGIC;
                                eh.version = DIJUN_SC_WIRE_VERSION;
                                eh.subsys = DIJUN_SC_SUBSYS_SENSOR;
                                eh.opcode = DIJUN_SENSOR_OP_EVENT;
                                eh.flags = DIJUN_SC_FLAG_EVENT;
                                eh.payload_len = sizeof(ev);
                                uint8_t epkt[sizeof(eh) + sizeof(ev)] {};
                                std::memcpy(epkt, &eh, sizeof(eh));
                                std::memcpy(epkt + sizeof(eh), &ev, sizeof(ev));
                                (void)::send(stream_cfd, epkt, sizeof(epkt), MSG_NOSIGNAL);
                            }
                        }
                    } else {
                        dijun_sc_hdr24 rsp = hdr;
                        rsp.flags = DIJUN_SC_FLAG_RSP;
                        rsp.status = 0;
                        rsp.payload_len = 0U;
                        (void)::send(cfd, &rsp, sizeof(rsp), MSG_NOSIGNAL);
                    }
                }
            }
            ++i;
        }
    }
    for (int cfd : clients) {
        ::close(cfd);
    }
    return nullptr;
}

void RunLegacyBridgeFilterCheck()
{
    const char *base = ::getenv("TMPDIR");
    if (base == nullptr || base[0] == '\0') base = ".";
    std::string logp = std::string(base) + "/vdi_w.log";
    std::string sockp = std::string(base) + "/vdi_m.v1";
    ::unlink(logp.c_str());
    ::unlink(sockp.c_str());

    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    if (sockp.size() >= sizeof(sa.sun_path)) {
        TCHECK(false, "VDI wire mock sock path exceeds sun_path");
    }
    int lfd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    TCHECK(lfd >= 0, "VDI wire mock listen socket");
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sockp.c_str());
    if (::bind(lfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0 || ::listen(lfd, 4) != 0) {
        ::close(lfd);
        TCHECK(false, "VDI wire mock bind/listen");
    }

    LegacyBridgeCtx ctx;
    ctx.listen_fd = lfd;
    pthread_t th {};
    if (::pthread_create(&th, nullptr, LegacyBridgeThread, &ctx) != 0) {
        ::close(lfd);
        ::unlink(sockp.c_str());
        TCHECK(false, "VDI wire mock thread start");
    }

    ::setenv("DIJUN_SENSOR_VDI_LOG", logp.c_str(), 1);
    ::setenv("DIJUN_SENSOR_SOCK", sockp.c_str(), 1);

    TCHECK(hdfVdiDesc->CreateVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "VDI wire CreateVdiInstance ok");
    HdfSensorVdiWrapper *wrap = reinterpret_cast<HdfSensorVdiWrapper *>(hdfVdiDesc);
    ISensorInterfaceVdi *vdi = wrap->sensorModule;
    TCHECK(vdi != nullptr && vdi->Init() == HDF_SUCCESS, "VDI wire Init ok");

    /* 1. Legacy bridge returns 22 entries (including Hall=10); VDI must filter down to 21 and log count=21 */
    std::vector<HdfSensorInformationVdi> info;
    TCHECK(vdi->GetAllSensorInfo(info) == HDF_SUCCESS, "VDI wire GetAllSensorInfo ok");
    TCHECK(info.size() == 21U, "VDI filters injected Hall(10) from legacy 22-entry bridge -> 21");
    for (const auto &item : info) {
        TCHECK(item.sensorId != DIJUN_OHOS_SENSOR_HALL && !ContainsNoCase(item.sensorName, "hall"),
               "VDI wire catalog has zero leaked Hall");
    }

    /* 2. Register cb (starts EventThread -> SUBSCRIBE), wait for subscribe, then ENABLE(5) -> mock pushes HALL(10) + ALS(5) */
    MockCb cb;
    TCHECK(vdi->Register(0, sptr<ISensorCallbackVdi>(&cb)) == HDF_SUCCESS, "VDI wire Register cb ok");
    for (int w = 0; w < 80 && !ctx.subscribed.load(std::memory_order_acquire); ++w) {
        ::usleep(10000);
    }
    TCHECK(ctx.subscribed.load(std::memory_order_acquire), "VDI wire event thread subscribed");
    TCHECK(vdi->Enable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == HDF_SUCCESS, "VDI wire Enable(ALS) ok");
    for (int w = 0; w < 80 && cb.als_events.load(std::memory_order_relaxed) == 0; ++w) {
        ::usleep(10000);
    }
    TCHECK(cb.als_events.load(std::memory_order_relaxed) >= 1, "VDI wire delivered valid ALS(5) event");
    TCHECK(cb.hall_events.load(std::memory_order_relaxed) == 0, "VDI wire strictly dropped injected HALL(10) event");
    TCHECK(vdi->Disable(DIJUN_OHOS_SENSOR_AMBIENT_LIGHT) == HDF_SUCCESS, "VDI wire Disable(ALS) ok");
    TCHECK(vdi->Unregister(0, sptr<ISensorCallbackVdi>(&cb)) == HDF_SUCCESS, "VDI wire Unregister cb ok");

    TCHECK(hdfVdiDesc->DestoryVdiInstance(hdfVdiDesc) == HDF_SUCCESS, "VDI wire DestoryVdiInstance ok");

    /* Verify diagnostic log reports post-filter count=21 (not pre-filter 22) */
    FILE *fp = std::fopen(logp.c_str(), "r");
    TCHECK(fp != nullptr, "VDI wire diag log exists");
    char lbuf[4096] {};
    size_t nr = std::fread(lbuf, 1, sizeof(lbuf) - 1, fp);
    std::fclose(fp);
    lbuf[nr] = '\0';
    TCHECK(std::strstr(lbuf, "source=bridge count=21") != nullptr,
           "VDI diag log reports filtered count=21 (not raw 22)");

    ctx.stop.store(true, std::memory_order_release);
    (void)::pthread_join(th, nullptr);
    ::close(lfd);
    ::unlink(sockp.c_str());
    ::unlink(logp.c_str());
}

} // namespace

int main()
{
    const int fd0 = CountOpenFds();
    RunVdiChecks();
    RunLegacyBridgeFilterCheck();
    const int fd1 = CountOpenFds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    if (fd_delta != 0) {
        std::fprintf(stderr, "[FAIL] VDI fd leak: before=%d after=%d\n", fd0, fd1);
        return 1;
    }
    if (g_fail != 0) {
        std::fprintf(stderr, "TEST_R4_A3_SENSOR_VDI=FAIL pass=%d fail=%d fd_delta=%d\n",
                     g_pass, g_fail, fd_delta);
        return 1;
    }
    std::printf("TEST_R4_A3_SENSOR_VDI=PASS checks=%d fd_delta=%d\n", g_pass, fd_delta);
    return 0;
}
