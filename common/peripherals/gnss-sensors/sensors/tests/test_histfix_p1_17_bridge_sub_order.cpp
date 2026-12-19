// SPDX-License-Identifier: Apache-2.0
/*
 * HistFix-3-BSP Batch 3 Adversarial Suite: P1-17 Bridge SUBSCRIBE RSP-before-EVENT Ordering
 *
 * Verifies against real dijun_sensor_bridge.cpp that when an active sensor is already streaming,
 * sending DIJUN_SENSOR_OP_SUBSCRIBE on a newly connected stream client ALWAYS returns the exact
 * SUBSCRIBE RSP (flags=DIJUN_SC_FLAG_RSP, opcode=SUBSCRIBE, seq_id=req_seq) as the VERY FIRST
 * frame BEFORE any DIJUN_SENSOR_OP_EVENT frame arrives (20/20 iterations).
 */

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_SENSOR_BRIDGE_NO_MAIN 1
#define private public
#include "../src/dijun_sensor_bridge.cpp"
#undef private

namespace {

int g_pass = 0;
int g_fail = 0;

#define SCHECK(cond, msg)                                                              \
    do {                                                                               \
        if (cond) {                                                                    \
            ++g_pass;                                                                  \
        } else {                                                                       \
            ++g_fail;                                                                  \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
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

bool SendReq(int fd, uint16_t op, uint32_t seq, const void *pl, uint32_t plen) noexcept
{
    dijun_sc_hdr24 h {};
    h.magic = DIJUN_SC_WIRE_MAGIC;
    h.version = DIJUN_SC_WIRE_VERSION;
    h.subsys = DIJUN_SC_SUBSYS_SENSOR;
    h.opcode = op;
    h.flags = DIJUN_SC_FLAG_REQ;
    h.seq_id = seq;
    h.payload_len = plen;
    uint8_t buf[sizeof(h) + 256] {};
    if (plen > 256U) return false;
    std::memcpy(buf, &h, sizeof(h));
    if (plen > 0U && pl != nullptr) std::memcpy(buf + sizeof(h), pl, plen);
    return ::send(fd, buf, sizeof(h) + plen, MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(h) + plen);
}

bool RecvFrame(int fd, int tmo_ms, dijun_sc_hdr24 *out_h) noexcept
{
    struct pollfd pfd { fd, POLLIN, 0 };
    if (::poll(&pfd, 1, tmo_ms) <= 0 || !(pfd.revents & POLLIN)) return false;
    uint8_t buf[sizeof(dijun_sc_hdr24) + DIJUN_SENSOR_MAX_PAYLOAD] {};
    ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n < static_cast<ssize_t>(sizeof(dijun_sc_hdr24))) return false;
    std::memcpy(out_h, buf, sizeof(*out_h));
    return true;
}

int ConnectSock(const std::string &path) noexcept
{
    int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path.c_str());
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

struct ServerRunner {
    SensorBridgeServer *srv = nullptr;
};

void *RunServerThread(void *arg)
{
    auto *r = static_cast<ServerRunner *>(arg);
    (void)r->srv->RunLoop();
    return nullptr;
}

} // namespace

int main()
{
    int fds0 = CountOpenFds();
    const char *base = ::getenv("TMPDIR");
    if (base == nullptr || base[0] == '\0') base = ".";
    std::string sockp = std::string(base) + "/hf_sub_order_" + std::to_string(::getpid()) + ".v1";
    ::unlink(sockp.c_str());
    ::setenv("DIJUN_SENSOR_DIAG_DISABLE", "1", 1);

    BridgeConfig cfg {};
    cfg.sock_path = sockp.c_str();
    cfg.requested_backend = 1; /* sim */
    cfg.quiet = true;
    SensorBridgeServer srv(cfg);
    SCHECK(srv.Init(), "bridge server Init ok");
    ServerRunner runner { &srv };
    pthread_t sth {};
    SCHECK(::pthread_create(&sth, nullptr, RunServerThread, &runner) == 0, "bridge server thread started");

    int ctrl_fd = -1;
    for (int w = 0; w < 100 && ctrl_fd < 0; ++w) {
        ctrl_fd = ConnectSock(sockp);
        if (ctrl_fd < 0) ::usleep(10000);
    }
    SCHECK(ctrl_fd >= 0, "connected ctrl_fd to real SensorBridgeServer");

    /* Enable fast 5ms Accelerometer stream so SimThread is actively pumping events */
    dijun_sensor_batch_req breq { DIJUN_OHOS_SENSOR_ACCELEROMETER, 0, 5000000LL, 0LL };
    dijun_sensor_enable_req ereq { DIJUN_OHOS_SENSOR_ACCELEROMETER, 1 };
    dijun_sc_hdr24 rsp {};
    SCHECK(SendReq(ctrl_fd, DIJUN_SENSOR_OP_SET_BATCH, 10U, &breq, sizeof(breq)) &&
           RecvFrame(ctrl_fd, 500, &rsp) && rsp.opcode == DIJUN_SENSOR_OP_SET_BATCH && rsp.seq_id == 10U,
           "SET_BATCH accel 5ms ok");
    SCHECK(SendReq(ctrl_fd, DIJUN_SENSOR_OP_ENABLE, 11U, &ereq, sizeof(ereq)) &&
           RecvFrame(ctrl_fd, 500, &rsp) && rsp.opcode == DIJUN_SENSOR_OP_ENABLE && rsp.seq_id == 11U,
           "ENABLE accel ok");

    /* 20 rapid SUBSCRIBE cycles: VERY FIRST packet MUST ALWAYS be SUBSCRIBE RSP, never an EVENT */
    int ordered_ok = 0;
    for (uint32_t iter = 0; iter < 20U; ++iter) {
        int sfd = ConnectSock(sockp);
        if (sfd < 0) continue;
        dijun_sensor_subscribe_req sreq { 1, 0 };
        uint32_t seq = 100U + iter;
        dijun_sc_hdr24 first {};
        if (SendReq(sfd, DIJUN_SENSOR_OP_SUBSCRIBE, seq, &sreq, sizeof(sreq)) &&
            RecvFrame(sfd, 500, &first) &&
            (first.flags & DIJUN_SC_FLAG_RSP) != 0U &&
            first.opcode == DIJUN_SENSOR_OP_SUBSCRIBE &&
            first.seq_id == seq &&
            first.status == 0) {
            ++ordered_ok;
        }
        ::close(sfd);
    }
    SCHECK(ordered_ok == 20, "20/20 SUBSCRIBE calls received SUBSCRIBE RSP strictly before any EVENT");

    ::close(ctrl_fd);
    srv.RequestStop();
    ::pthread_join(sth, nullptr);
    srv.Shutdown();
    ::unlink(sockp.c_str());

    int fds1 = CountOpenFds();
    int fd_delta = (fds0 >= 0 && fds1 >= 0) ? (fds1 - fds0) : 0;
    SCHECK(fd_delta == 0, "fd_delta == 0");

    std::printf("TEST_HISTFIX_P1_17_BRIDGE_SUB_ORDER=%s pass=%d fail=%d fd_delta=%d\n",
                g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
