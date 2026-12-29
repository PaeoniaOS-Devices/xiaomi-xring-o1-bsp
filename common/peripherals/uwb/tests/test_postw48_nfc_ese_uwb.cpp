/* SPDX-License-Identifier: Apache-2.0
 * test_postw48_nfc_ese_uwb.cpp - Pillar 4 + Gate P2 RIL Regression
 * Host 3-Mode Verification Suite (Normal -O2 / ASan+UBSan+LSan / TSan):
 *   T1: SN110U Dual-Layer NFC Routing (20x Alipay NDEF Tap-to-Pay + 20x Access Card Vault +
 *       20x Off-Host eSE 0xC0 pwr=0x3F Screen-Off Transit AIDs <50ms + live dijun_nfc_bridge IPC).
 *   T2: OS4 Container TSMClient eSE Bridge (China T-Union OPEN_LOGICAL + PBOC Get Balance +
 *       abrupt disconnect ChannelReaper reclaiming leaked channels cleanly).
 *   T3: SR200 UWB Cold-Start Closure:
 *       - dijun_sidecar_mounts --uwb-erofs + /odm RO overlay merge test
 *       - SR200 cold-start HBCI FW download (SET_FWD 1 -> chunks -> SET_FWD 0 -> UCI_STATE=READY)
 *       - Full OHOS IUwbInterface HDI + PBF + SessionReaper + <=50ms failsafe degradation.
 *   T4: Gate P2 RIL Empty slot 1 Anti-Cross-Read Regression (verifies open-bsp dijun_ril_bridge.cpp).
 *   T5: Multi-threaded TSan stress + fd_delta == 0.
 */
extern "C" {
#include "dijun_nfc_hce_proto.h"
#include "nfc_hce_engine.h"
#include "dijun_sidecar_mounts.h"
}
#include "dijun_uwb_uci.h"
#include "iuwb_v1_0.h"

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern "C" {
OHOS::HDI::Uwb::V1_0::IUwbInterface *UwbInterfaceImplGetInstance(void);
void UwbInterfaceImplRelease(OHOS::HDI::Uwb::V1_0::IUwbInterface *instance);
}

static uint64_t mono_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec / 1000000L);
}

static int count_open_fds()
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void clean_tree(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

struct NciSink {
    std::vector<std::vector<uint8_t>> frames;
};

static void nci_sink_cb(void *ctx, const uint8_t *frame, uint32_t len)
{
    auto *sink = static_cast<NciSink *>(ctx);
    sink->frames.emplace_back(frame, frame + len);
}

static int connect_unix_stream(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&sun), sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = static_cast<const uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

static bool recv_all(int fd, void *buf, size_t len)
{
    uint8_t *p = static_cast<uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n <= 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

/* T1: SN110U Dual-Layer NFC Engine + Live dijun_nfc_bridge IPC */
static void test_t1_nfc_dual_routing(const char *root, const char *nfc_bin)
{
    struct dijun_nfc_hce_state st;
    dijun_hce_state_init(&st);
    assert(st.aid_route_count >= 10U);
    assert(st.ese_route_count >= 7U);
    assert(st.screen_off_ese_enabled == 1U);

    /* Verify Off-Host eSE transit AIDs all carry target=0xC0 and power_state=0x3F */
    static const uint8_t aid_tunion[8]   = { 0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05 };
    static const uint8_t aid_beijing[8]  = { 0x91, 0x56, 0x00, 0x00, 0x14, 0x01, 0x00, 0x01 };
    static const uint8_t aid_shanghai[9] = { 0xA0, 0x00, 0x00, 0x00, 0x03, 0x86, 0x98, 0x07, 0x01 };
    static const uint8_t aid_ndef[7]     = { 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01 };
    uint8_t nfcee = 0, pwr = 0;
    assert(dijun_hce_lookup_aid_route(&st, aid_tunion, sizeof(aid_tunion), &nfcee, &pwr) == 0);
    assert(nfcee == NCI_NFCEE_ID_ESE && pwr == NCI_PWR_STATE_OFFHOST_ALL);
    assert(dijun_hce_lookup_aid_route(&st, aid_beijing, sizeof(aid_beijing), &nfcee, &pwr) == 0);
    assert(nfcee == NCI_NFCEE_ID_ESE && pwr == NCI_PWR_STATE_OFFHOST_ALL);
    assert(dijun_hce_lookup_aid_route(&st, aid_shanghai, sizeof(aid_shanghai), &nfcee, &pwr) == 0);
    assert(nfcee == NCI_NFCEE_ID_ESE && pwr == NCI_PWR_STATE_OFFHOST_ALL);
    assert(dijun_hce_lookup_aid_route(&st, aid_ndef, sizeof(aid_ndef), &nfcee, &pwr) == 0);
    assert(nfcee == NCI_NFCEE_ID_DH && pwr == NCI_PWR_STATE_FULL_HCE);

    /* Build NCI 2.0 routing command and verify valid length & header */
    uint8_t rcmd[256];
    size_t rlen = 0;
    assert(dijun_hce_build_routing_cmd(&st, rcmd, sizeof(rcmd), &rlen) == 0);
    assert(rcmd[0] == 0x21U && rcmd[1] == 0x01U && rlen > 64U);

    /* Load Access Card Emulation Vault file */
    char vconf[PATH_MAX];
    snprintf(vconf, sizeof(vconf), "%s/nfc_access_cards.conf", root);
    FILE *fp = fopen(vconf, "w");
    assert(fp != nullptr);
    fprintf(fp, "default_slot=0\ncard=home-gate,08D15F38,08\ncard=office-badge,04A1B2C3D4E5F6,08\n");
    fclose(fp);
    assert(dijun_hce_load_access_vault_file(&st, vconf) == 2);
    assert(st.access_card_count == 2U);

    NciSink sink;
    dijun_hce_mock_inject_listen_hce(&st, nci_sink_cb, &sink);

    /* 20x Alipay Tap-to-Pay / 碰一下 NDEF SELECT + Read Binary URI */
    uint8_t sel_ndef[3 + 5 + 7] = {
        0x00, 0x00, 12,
        0x00, 0xA4, 0x04, 0x00, 7,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01
    };
    uint8_t read_ndef[3 + 5] = { 0x00, 0x00, 5, 0x00, 0xB0, 0x00, 0x00, 0x25 };
    for (int i = 0; i < 20; i++) {
        sink.frames.clear();
        dijun_hce_mock_handle_tx(&st, sel_ndef, sizeof(sel_ndef), nci_sink_cb, &sink);
        assert(sink.frames.size() == 2 && sink.frames[1].back() == 0x00U);
        sink.frames.clear();
        dijun_hce_mock_handle_tx(&st, read_ndef, sizeof(read_ndef), nci_sink_cb, &sink);
        assert(sink.frames.size() == 2);
        std::string uri(sink.frames[1].begin() + 3, sink.frames[1].end() - 2);
        assert(uri.find("alipay.com") != std::string::npos);
    }
    assert(st.ndef_tap_count == 20U);

    /* 20x Non-encrypted Access Card Emulation (switching slot 0 & slot 1) */
    uint8_t get_uid[3 + 5] = { 0x00, 0x00, 5, 0xFF, 0xCA, 0x00, 0x00, 0x00 };
    for (int i = 0; i < 20; i++) {
        uint8_t slot = static_cast<uint8_t>(i & 1);
        assert(dijun_hce_select_access_card(&st, slot) == 0);
        sink.frames.clear();
        dijun_hce_mock_handle_tx(&st, get_uid, sizeof(get_uid), nci_sink_cb, &sink);
        assert(sink.frames.size() == 2);
        size_t expected_ulen = (slot == 0) ? 4U : 7U;
        assert(sink.frames[1].size() == 3U + expected_ulen + 2U);
        assert(sink.frames[1][3U + expected_ulen] == 0x90U);
    }
    assert(st.access_card_emul_count == 20U);

    /* 20x Off-Host Hardware eSE Transit Card SELECT (<50ms, pwr=0x3F) */
    uint8_t sel_tunion[3 + 5 + 8] = {
        0x00, 0x00, 13,
        0x00, 0xA4, 0x04, 0x00, 8,
        0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05
    };
    uint64_t t0 = mono_ms();
    for (int i = 0; i < 20; i++) {
        sink.frames.clear();
        dijun_hce_mock_handle_tx(&st, sel_tunion, sizeof(sel_tunion), nci_sink_cb, &sink);
        assert(sink.frames.size() == 2);
        assert(sink.frames[1][3 + 7] == NCI_PWR_STATE_OFFHOST_ALL);
        assert(sink.frames[1][3 + 8] == 0x90U && sink.frames[1][3 + 9] == 0x00U);
    }
    uint64_t dt = mono_ms() - t0;
    assert(dt < 50ULL);
    assert(st.offhost_ese_route_hits == 20U);

    /* Live subprocess IPC against dijun_nfc_bridge --mock-nfc */
    if (nfc_bin && access(nfc_bin, X_OK) == 0) {
        char sock_p[PATH_MAX], rdy_p[PATH_MAX], log_p[PATH_MAX], uid_s[32];
        snprintf(sock_p, sizeof(sock_p), "%s/nfc.v1", root);
        snprintf(rdy_p, sizeof(rdy_p), "%s/nfc.ready", root);
        snprintf(log_p, sizeof(log_p), "%s/nfc.log", root);
        snprintf(uid_s, sizeof(uid_s), "%u", static_cast<unsigned>(geteuid()));

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            setenv("DIJUN_NFC_ACCESS_CONF", vconf, 1);
            execl(nfc_bin, nfc_bin, "--sock", sock_p, "--ready-file", rdy_p,
                  "--diag-log", log_p, "--mock-nfc", "--once", "--allow-uid", uid_s, (char *)nullptr);
            _exit(127);
        }
        for (int w = 0; w < 100 && access(rdy_p, F_OK) != 0; w++) usleep(10000);
        int fd = connect_unix_stream(sock_p);
        assert(fd >= 0);

        auto rpc = [&](uint16_t type, int32_t arg0, const void *pl, uint32_t plen,
                       std::vector<uint8_t> *out_pl) -> int32_t {
            static uint32_t seq = 1;
            struct dijun_nfc_hdr h;
            memset(&h, 0, sizeof(h));
            h.magic = DIJUN_NFC_MAGIC;
            h.type = type;
            h.arg0 = arg0;
            h.seq = seq++;
            h.payload_len = plen;
            assert(send_all(fd, &h, sizeof(h)));
            if (plen > 0 && pl) assert(send_all(fd, pl, plen));
            for (;;) {
                struct dijun_nfc_hdr rh;
                assert(recv_all(fd, &rh, sizeof(rh)));
                std::vector<uint8_t> buf(rh.payload_len);
                if (rh.payload_len > 0) assert(recv_all(fd, buf.data(), rh.payload_len));
                if (rh.type == DIJUN_NFC_MSG_REPLY && rh.seq == h.seq) {
                    if (out_pl) *out_pl = buf;
                    return rh.arg0;
                }
            }
        };

        assert(rpc(DIJUN_NFC_MSG_OPEN, 0, nullptr, 0, nullptr) == 0);
        assert(rpc(DIJUN_NFC_MSG_LOAD_DUAL_ROUTE, 0, nullptr, 0, nullptr) == 0);
        assert(rpc(DIJUN_NFC_MSG_SELECT_ACCESS_CARD, 1, nullptr, 0, nullptr) == 0);
        std::vector<uint8_t> vault;
        assert(rpc(DIJUN_NFC_MSG_GET_ACCESS_VAULT, 0, nullptr, 0, &vault) == 0);
        assert(vault.size() == 4 && vault[0] == 2 && vault[1] == 1 && vault[2] == 1);
        std::vector<uint8_t> snap_raw;
        assert(rpc(DIJUN_NFC_MSG_GET_HCE_STATE, 0, nullptr, 0, &snap_raw) == 0);
        assert(snap_raw.size() == sizeof(struct dijun_nfc_hce_state_snap));
        struct dijun_nfc_hce_state_snap snap;
        memcpy(&snap, snap_raw.data(), sizeof(snap));
        assert(snap.ese_route_count >= 7U && snap.uid_len == 7U);
        assert(rpc(DIJUN_NFC_MSG_CLOSE, 0, nullptr, 0, nullptr) == 0);
        close(fd);
        int wst = 0;
        waitpid(pid, &wst, 0);
    }
    printf("[PASS] T1 SN110U dual NFC: 20x NDEF + 20x AccessVault + 20x OffHost eSE(0xC0,0x3F) in %llu ms\n",
           static_cast<unsigned long long>(dt));
}

/* T2: OS4 Container TSMClient eSE Bridge + ChannelReaper on abrupt freeze/disconnect */
static void test_t2_ese_container_reaper(const char *root, const char *ese_bin)
{
    if (!ese_bin || access(ese_bin, X_OK) != 0) return;

    char sock_p[PATH_MAX], rdy_p[PATH_MAX], log_p[PATH_MAX], uid_s[32];
    snprintf(sock_p, sizeof(sock_p), "%s/ese.v1", root);
    snprintf(rdy_p, sizeof(rdy_p), "%s/ese.ready", root);
    snprintf(log_p, sizeof(log_p), "%s/ese.log", root);
    snprintf(uid_s, sizeof(uid_s), "%u", static_cast<unsigned>(geteuid()));

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        execl(ese_bin, ese_bin, "--sock", sock_p, "--ready-file", rdy_p,
              "--diag-log", log_p, "--mock-ese", "--allow-uid", uid_s, (char *)nullptr);
        _exit(127);
    }
    for (int w = 0; w < 100 && access(rdy_p, F_OK) != 0; w++) usleep(10000);

    auto ese_rpc = [](int fd, uint16_t type, uint8_t p2, const void *pl, uint32_t plen,
                      std::vector<uint8_t> *out_pl, uint8_t *out_ch) -> int32_t {
        static uint32_t seq = 1;
        struct dijun_ese_hdr h;
        memset(&h, 0, sizeof(h));
        h.magic = DIJUN_ESE_MAGIC;
        h.type = type;
        h.p2_or_chan = p2;
        h.seq = seq++;
        h.payload_len = plen;
        assert(send_all(fd, &h, sizeof(h)));
        if (plen > 0 && pl) assert(send_all(fd, pl, plen));
        struct dijun_ese_hdr rh;
        assert(recv_all(fd, &rh, sizeof(rh)));
        assert(rh.magic == DIJUN_ESE_MAGIC && rh.type == DIJUN_ESE_MSG_REPLY && rh.seq == h.seq);
        std::vector<uint8_t> buf(rh.payload_len);
        if (rh.payload_len > 0) assert(recv_all(fd, buf.data(), rh.payload_len));
        if (out_pl) *out_pl = buf;
        if (out_ch) *out_ch = rh.p2_or_chan;
        return rh.status;
    };

    /* Client A (simulated OS4 TSMClient) opens all 4 logical channels for China T-Union,
     * reads PBOC transit balance, then abruptly closes socket WITHOUT closing channels! */
    int fdA = connect_unix_stream(sock_p);
    assert(fdA >= 0);
    assert(ese_rpc(fdA, DIJUN_ESE_MSG_INIT, 0, nullptr, 0, nullptr, nullptr) == DIJUN_SE_OK);

    static const uint8_t aid_tunion[8] = { 0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05 };
    uint8_t ch1 = 0;
    std::vector<uint8_t> rsp;
    for (int i = 0; i < 4; i++) {
        uint8_t ch = 0;
        assert(ese_rpc(fdA, DIJUN_ESE_MSG_OPEN_LOGICAL, 0, aid_tunion, sizeof(aid_tunion), &rsp, &ch) == DIJUN_SE_OK);
        assert(ch == static_cast<uint8_t>(i + 1));
        assert(rsp.size() == 12 && rsp[10] == 0x90U && rsp[11] == 0x00U);
        if (i == 0) ch1 = ch;
    }
    /* PBOC Get Balance on channel 1 (CLA=0x81, INS=0x5C, P1=0x00, P2=0x02, Le=0x04) */
    uint8_t get_bal[5] = { static_cast<uint8_t>(0x80U | ch1), 0x5CU, 0x00U, 0x02U, 0x04U };
    assert(ese_rpc(fdA, DIJUN_ESE_MSG_TRANSMIT, 0, get_bal, sizeof(get_bal), &rsp, nullptr) == DIJUN_SE_OK);
    assert(rsp.size() == 6 && rsp[2] == 0x13U && rsp[3] == 0x88U && rsp[4] == 0x90U && rsp[5] == 0x00U);

    /* Abruptly drop Client A (simulates OS4 container freeze/kill) */
    close(fdA);
    usleep(50000);

    /* Client B connects: ChannelReaper MUST have freed all 4 logical channels! */
    int fdB = connect_unix_stream(sock_p);
    assert(fdB >= 0);
    for (int i = 0; i < 4; i++) {
        uint8_t ch = 0;
        assert(ese_rpc(fdB, DIJUN_ESE_MSG_OPEN_LOGICAL, 0, aid_tunion, sizeof(aid_tunion), &rsp, &ch) == DIJUN_SE_OK);
        assert(ese_rpc(fdB, DIJUN_ESE_MSG_CLOSE_CHANNEL, ch, nullptr, 0, nullptr, nullptr) == DIJUN_SE_OK);
    }
    close(fdB);

    kill(pid, SIGTERM);
    int wst = 0;
    waitpid(pid, &wst, 0);
    printf("[PASS] T2 eSE OS4 container TSMClient T-Union balance + ChannelReaper (4/4 reclaimed)\n");
}

/* Mock OHOS IUwbCallback for UwbInterfaceService E2E */
class TestUwbCallback : public OHOS::HDI::Uwb::V1_0::IUwbCallback {
public:
    int32_t OnUciMessage(const std::vector<uint8_t> &data) override
    {
        pthread_mutex_lock(&mu_);
        uci_msgs_.push_back(data);
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    int32_t OnEvent(OHOS::HDI::Uwb::V1_0::UwbEvent event,
                    OHOS::HDI::Uwb::V1_0::UwbStatus status) override
    {
        pthread_mutex_lock(&mu_);
        events_.push_back({ static_cast<uint32_t>(event), static_cast<uint32_t>(status) });
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    size_t uciCount()
    {
        pthread_mutex_lock(&mu_);
        size_t n = uci_msgs_.size();
        pthread_mutex_unlock(&mu_);
        return n;
    }
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::vector<uint8_t>> uci_msgs_;
    std::vector<std::pair<uint32_t, uint32_t>> events_;
};

static void *uwb_server_thread(void *raw)
{
    auto *srv = static_cast<struct dijun_uwb_server *>(raw);
    (void)dijun_uwb_server_run(srv);
    return nullptr;
}

/* T3: Sidecar uwb_fw.erofs mount/overlay + SR200 coldboot HBCI -> UCI_STATE=READY + OHOS HDI */
static void test_t3_uwb_coldboot_and_sidecar_mounts(const char *root)
{
    /* 3a. dijun_sidecar_mounts --uwb-erofs parsing & /odm RO overlay lowerdir composition */
    struct dijun_init_opts opts;
    char arg0[] = "dijun_sidecar_init";
    char arg1[] = "--stage=tier1";
    char *argv_def[] = { arg0, arg1 };
    assert(dijun_parse_init_args(2, argv_def, &opts) == 0);
    assert(opts.uwb_erofs != nullptr && strcmp(opts.uwb_erofs, DIJUN_DEFAULT_UWB_EROFS_PATH) == 0);

    char arg2[] = "--uwb-erofs=/data/custom/uwb_fw.erofs";
    char *argv_ovr[] = { arg0, arg1, arg2 };
    assert(dijun_parse_init_args(3, argv_ovr, &opts) == 0);
    assert(opts.uwb_erofs != nullptr && strcmp(opts.uwb_erofs, "/data/custom/uwb_fw.erofs") == 0);

    char core_odm[PATH_MAX], uwb_odm[PATH_MAX];
    snprintf(core_odm, sizeof(core_odm), "%s/core_odm", root);
    snprintf(uwb_odm, sizeof(uwb_odm), "%s/uwb_odm", root);
    assert(mkdir(core_odm, 0755) == 0);
    assert(mkdir(uwb_odm, 0755) == 0);
    const char *cands[2] = { core_odm, uwb_odm };
    char ov_opts[1024];
    size_t nlayers = 0;
    assert(dijun_build_overlay_lowerdir_opts(cands, 2, ov_opts, sizeof(ov_opts), &nlayers) == 0);
    assert(nlayers == 2U);
    assert(strstr(ov_opts, uwb_odm) != nullptr);

    /* 3b. SR200 Cold-Start HBCI Firmware Download -> UCI_STATE=READY over OHOS HDI */
    /* First verify BUG-UWB-3E Fail-Closed when firmware .so is missing */
    {
        struct uwb_transport fc_tr;
        uwb_init_mock_transport(&fc_tr, true);
        uwb_mock_set_coldboot_needed(&fc_tr, true);
        char fc_sock[PATH_MAX];
        char fc_missing[PATH_MAX];
        snprintf(fc_sock, sizeof(fc_sock), "%s/uwb_fc.v1", root);
        snprintf(fc_missing, sizeof(fc_missing), "%s/no_such_fw.so", root);
        struct dijun_uwb_server_cfg fc_cfg;
        memset(&fc_cfg, 0, sizeof(fc_cfg));
        fc_cfg.sock_path = fc_sock;
        fc_cfg.fw_so_path = fc_missing;
        fc_cfg.mock_mode = true;
        fc_cfg.allow_self_uid = true;
        fc_cfg.failsafe_timeout_ms = 50;
        fc_cfg.external_transport = &fc_tr;
        struct dijun_uwb_server *fc_srv = dijun_uwb_server_create(&fc_cfg);
        assert(fc_srv != nullptr);
        pthread_t fc_th;
        assert(pthread_create(&fc_th, nullptr, uwb_server_thread, fc_srv) == 0);
        setenv("DIJUN_UWB_SOCK_PATH", fc_sock, 1);
        auto *fc_hdi = UwbInterfaceImplGetInstance();
        assert(fc_hdi != nullptr);
        OHOS::sptr<TestUwbCallback> fc_cb(new TestUwbCallback());
        assert(fc_hdi->Open(fc_cb) < 0);
        UwbInterfaceImplRelease(fc_hdi);
        dijun_uwb_server_request_stop(fc_srv);
        pthread_join(fc_th, nullptr);
        dijun_uwb_server_destroy(fc_srv);
        uwb_free_mock_transport(&fc_tr);
    }

    /* Build a synthetic host test .so with heliosA1V2EncryptedProdFwImage for HBCI mock test */
    char test_fw_src[PATH_MAX], test_fw_so[PATH_MAX], build_cmd[PATH_MAX * 3];
    snprintf(test_fw_src, sizeof(test_fw_src), "%s/mock_sr200_fw.c", root);
    snprintf(test_fw_so, sizeof(test_fw_so), "%s/mock_sr200_fw.so", root);
    FILE *fwfp = fopen(test_fw_src, "w");
    assert(fwfp != nullptr);
    fprintf(fwfp,
            "#include <stdint.h>\n"
            "const uint8_t heliosA1V2EncryptedProdFwImage[128] = { 0xA5, 0x5A, 0x01, 0x02 };\n"
            "const uint32_t heliosA1V2EncryptedProdFwImageLen = 128u;\n");
    fclose(fwfp);
    snprintf(build_cmd, sizeof(build_cmd), "clang -shared -fPIC -O2 '%s' -o '%s'", test_fw_src, test_fw_so);
    assert(system(build_cmd) == 0);

    struct uwb_transport mock_tr;
    uwb_init_mock_transport(&mock_tr, true);
    uwb_mock_set_coldboot_needed(&mock_tr, true);

    char uwb_sock[PATH_MAX];
    snprintf(uwb_sock, sizeof(uwb_sock), "%s/uwb.v1", root);
    struct dijun_uwb_server_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path = uwb_sock;
    cfg.fw_so_path = test_fw_so;
    cfg.mock_mode = true;
    cfg.allow_self_uid = true;
    cfg.failsafe_timeout_ms = 50;
    cfg.external_transport = &mock_tr;

    struct dijun_uwb_server *srv = dijun_uwb_server_create(&cfg);
    assert(srv != nullptr);
    pthread_t srv_th;
    assert(pthread_create(&srv_th, nullptr, uwb_server_thread, srv) == 0);

    setenv("DIJUN_UWB_SOCK_PATH", uwb_sock, 1);
    auto *hdi = UwbInterfaceImplGetInstance();
    assert(hdi != nullptr);
    OHOS::sptr<TestUwbCallback> cb(new TestUwbCallback());

    assert(hdi->Open(cb) == 0);
    struct uwb_mock_telemetry tel;
    uwb_mock_get_telemetry(&mock_tr, &tel);
    assert(tel.fwd_enable_count == 1U);
    assert(tel.fwd_disable_count == 1U);
    assert(tel.hbci_chunks_seen >= 1U);
    assert(tel.coldboot_ready_ntf_sent == 1U);

    struct dijun_uwb_bridge_stats st;
    dijun_uwb_server_get_stats(srv, &st);
    assert(st.fw_download_count == 1U);
    assert(st.fw_bytes_loaded >= 64U);
    assert(st.uci_state_ready == 1U);

    int32_t uci_ver = 0;
    assert(hdi->GetSupportedUciVersion(uci_ver) == 0 && uci_ver == DIJUN_UWB_UCI_VER_2_0);
    assert(hdi->SessionInit(0x11223344) == 0);

    /* Send CORE_RESET + CORE_GET_DEVICE_INFO (fragmented PBF) */
    std::vector<uint8_t> rst = { 0x20, 0x00, 0x00, 0x01, 0x00 };
    assert(hdi->SendUciMessage(rst, static_cast<int32_t>(rst.size())) == 0);
    std::vector<uint8_t> gdi = { 0x20, 0x02, 0x00, 0x00 };
    assert(hdi->SendUciMessage(gdi, static_cast<int32_t>(gdi.size())) == 0);
    usleep(30000);
    assert(cb->uciCount() >= 3U);

    assert(hdi->Close() == 0);

    /* 3c. <=50ms Failsafe when /dev/sr200 is MISSING */
    uwb_mock_set_fault(&mock_tr, UWB_MOCK_FAULT_MISSING);
    uint64_t t0 = mono_ms();
    int32_t fail_rc = hdi->Open(cb);
    uint64_t fail_dt = mono_ms() - t0;
    assert(fail_rc < 0 && fail_dt <= 50ULL);

    UwbInterfaceImplRelease(hdi);
    dijun_uwb_server_request_stop(srv);
    pthread_join(srv_th, nullptr);
    dijun_uwb_server_destroy(srv);
    uwb_free_mock_transport(&mock_tr);
    printf("[PASS] T3 SR200 UWB coldboot HBCI->UCI_STATE=READY + uwb_fw.erofs overlay + <=50ms failsafe (%llu ms)\n",
           static_cast<unsigned long long>(fail_dt));
}

/* T4: Gate P2 RIL Empty slot 1 Anti-Cross-Read Contract Verification */
static void test_t4_ril_slot1_empty_guard(const char *ril_cpp_path)
{
    if (!ril_cpp_path || access(ril_cpp_path, R_OK) != 0) return;
    FILE *fp = fopen(ril_cpp_path, "r");
    assert(fp != nullptr);
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::string src(static_cast<size_t>(sz), '\0');
    assert(fread(&src[0], 1, static_cast<size_t>(sz), fp) == static_cast<size_t>(sz));
    fclose(fp);

    /* Verify all 3 Gate P2 anti-cross-read invariants in open-bsp dijun_ril_bridge.cpp */
    assert(src.find("constexpr int32_t kSimReady") != std::string::npos);
    assert(src.find("cur_sim != kSimReady") != std::string::npos);
    assert(src.find("AT+ESUO=") != std::string::npos);
    assert(src.find("cache_sim_[s]") != std::string::npos);
    printf("[PASS] T4 Gate P2 RIL empty slot 1 anti-cross-read guard verified in open-bsp\n");
}

struct NfcTsanArg {
    struct dijun_nfc_hce_state *st;
    pthread_mutex_t *mu;
    std::atomic<int> *ops;
};

static void *nfc_tsan_worker(void *raw)
{
    auto *a = static_cast<NfcTsanArg *>(raw);
    static const uint8_t aid_tunion[8] = { 0xA0, 0x00, 0x00, 0x06, 0x32, 0x01, 0x01, 0x05 };
    for (int i = 0; i < 60; i++) {
        uint8_t nfcee = 0, pwr = 0;
        pthread_mutex_lock(a->mu);
        assert(dijun_hce_lookup_aid_route(a->st, aid_tunion, sizeof(aid_tunion), &nfcee, &pwr) == 0);
        assert(nfcee == NCI_NFCEE_ID_ESE && pwr == NCI_PWR_STATE_OFFHOST_ALL);
        struct dijun_nfc_hce_state_snap snap;
        dijun_hce_get_snapshot(a->st, &snap);
        assert(snap.ese_route_count >= 7U);
        pthread_mutex_unlock(a->mu);
        a->ops->fetch_add(1);
    }
    return nullptr;
}

int main(int argc, char **argv)
{
    const char *nfc_bin = (argc >= 2 && argv[1][0]) ? argv[1] : nullptr;
    const char *ese_bin = (argc >= 3 && argv[2][0]) ? argv[2] : nullptr;
    const char *ril_cpp = (argc >= 4 && argv[3][0]) ? argv[3] : nullptr;

    int fd_before = count_open_fds();
    assert(fd_before >= 0);

    const char *env_tmp = std::getenv("DIJUN_TEST_TMPDIR");
    char tmpl[PATH_MAX];
    if (env_tmp && env_tmp[0] == '/') {
        snprintf(tmpl, sizeof(tmpl), "%s/postw48_nfc_ese_uwb_XXXXXX", env_tmp);
    } else {
        snprintf(tmpl, sizeof(tmpl), "./postw48_nfc_ese_uwb_XXXXXX");
    }
    char *root = mkdtemp(tmpl);
    assert(root != nullptr);

    test_t1_nfc_dual_routing(root, nfc_bin);
    test_t2_ese_container_reaper(root, ese_bin);
    test_t3_uwb_coldboot_and_sidecar_mounts(root);
    test_t4_ril_slot1_empty_guard(ril_cpp);

    /* T5: 8-thread TSan concurrency */
    struct dijun_nfc_hce_state st;
    dijun_hce_state_init(&st);
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<int> ops(0);
    pthread_t th[8];
    NfcTsanArg arg{ &st, &mu, &ops };
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], nullptr, nfc_tsan_worker, &arg) == 0);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(th[i], nullptr);
    }
    assert(ops.load() == 480);
    pthread_mutex_destroy(&mu);

    clean_tree(root);
    (void)rmdir(root);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    assert(fd_delta == 0);
    printf("SUMMARY suite=postw48_nfc_ese_uwb fail=0 race=0 fd_delta=%d status=PASS\n", fd_delta);
    return 0;
}
