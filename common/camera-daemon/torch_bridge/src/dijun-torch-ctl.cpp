/* SPDX-License-Identifier: Apache-2.0 */
#include "dijun_torch_core.hpp"

#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

namespace {

volatile sig_atomic_t g_stop = 0;

void on_sig(int)
{
    g_stop = 1;
}

int bind_unix_server(const char *sock_path)
{
    if (!sock_path || !sock_path[0]) {
        return -EINVAL;
    }
    struct sockaddr_un addr{};
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    (void)unlink(sock_path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    addr.sun_family = AF_UNIX;
    dijun_torch::copy_str(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    (void)chmod(sock_path, 0666);
    if (listen(fd, 8) != 0) {
        int e = errno;
        close(fd);
        (void)unlink(sock_path);
        return -e;
    }
    return fd;
}

void format_status(const struct dijun_torch_status &st, char *buf, size_t sz)
{
    snprintf(buf, sz,
             "OK build=%s en=%u pow=%u ma=%u clamped=%u busy=%u sysfs_ok=%u to_ms=%u pup=%llu pdown=%llu wd=%llu reason=%s dir=%s\n",
             st.build_tag, st.enabled, st.powered, st.current_ma, st.clamped_ma,
             st.camera_busy, st.sysfs_ok, st.watchdog_timeout_ms,
             static_cast<unsigned long long>(st.power_up_writes),
             static_cast<unsigned long long>(st.power_down_writes),
             static_cast<unsigned long long>(st.watchdog_shutoffs),
             st.last_reason, st.sysfs_dir);
}

static int parse_strict_u32_decimal(const char *s, uint32_t *out)
{
    if (!s || !s[0] || !out) {
        return -EINVAL;
    }
    uint64_t val = 0ULL;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -EINVAL;
        }
        val = val * 10ULL + static_cast<uint64_t>(*p - '0');
        if (val > DIJUN_TORCH_MAX_MA) {
            return -ERANGE;
        }
    }
    *out = static_cast<uint32_t>(val);
    return 0;
}

static int parse_dual_args_line(const char *s, uint32_t *out_l1, uint32_t *out_l2)
{
    if (!s || !out_l1 || !out_l2) {
        return -EINVAL;
    }
    while (*s == ' ') {
        ++s;
    }
    const char *p1 = s;
    while (*s != '\0' && *s != ' ') {
        ++s;
    }
    size_t n1 = static_cast<size_t>(s - p1);
    if (n1 == 0u || n1 >= 16u) {
        return -EINVAL;
    }
    char t1[16];
    memcpy(t1, p1, n1);
    t1[n1] = '\0';

    while (*s == ' ') {
        ++s;
    }
    const char *p2 = s;
    while (*s != '\0' && *s != ' ') {
        ++s;
    }
    size_t n2 = static_cast<size_t>(s - p2);
    if (n2 == 0u || n2 >= 16u) {
        return -EINVAL;
    }
    char t2[16];
    memcpy(t2, p2, n2);
    t2[n2] = '\0';

    while (*s == ' ') {
        ++s;
    }
    if (*s != '\0') {
        return -EINVAL;
    }
    uint32_t v1 = 0u, v2 = 0u;
    if (parse_strict_u32_decimal(t1, &v1) != 0 ||
        parse_strict_u32_decimal(t2, &v2) != 0 ||
        (v1 + v2) > DIJUN_TORCH_MAX_TOTAL_MA) {
        return -EINVAL;
    }
    *out_l1 = v1;
    *out_l2 = v2;
    return 0;
}

void handle_daemon_cmd(int cfd)
{
    char req[256];
    ssize_t n = recv(cfd, req, sizeof(req) - 1u, 0);
    if (n <= 0) {
        return;
    }
    req[n] = '\0';
    for (ssize_t i = n - 1; i >= 0 && (req[i] == '\n' || req[i] == '\r' || req[i] == ' '); --i) {
        req[i] = '\0';
    }

    char rsp[512];
    rsp[0] = '\0';
    auto &eng = dijun_torch::TorchEngine::Instance();

    if (strncmp(req, "ON", 2) == 0 && (req[2] == '\0' || req[2] == ' ')) {
        uint32_t req_ma = DIJUN_TORCH_DEFAULT_MA;
        if (req[2] == ' ') {
            unsigned long v = strtoul(req + 3, nullptr, 10);
            req_ma = static_cast<uint32_t>(v);
        }
        int rc = eng.Set(1, req_ma);
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        if (rc == 0) {
            format_status(st, rsp, sizeof(rsp));
        } else {
            snprintf(rsp, sizeof(rsp), "ERR %d busy=%u sysfs_ok=%u\n", rc, st.camera_busy, st.sysfs_ok);
        }
    } else if (strncmp(req, "DUAL ", 5) == 0) {
        uint32_t l1 = 0u, l2 = 0u;
        if (parse_dual_args_line(req + 5, &l1, &l2) != 0) {
            snprintf(rsp, sizeof(rsp), "ERR -22 invalid_dual\n");
        } else {
            int rc = eng.SetDual(l1, l2);
            struct dijun_torch_status st{};
            (void)eng.GetStatus(&st);
            if (rc == 0) {
                format_status(st, rsp, sizeof(rsp));
            } else {
                snprintf(rsp, sizeof(rsp), "ERR %d busy=%u sysfs_ok=%u\n", rc, st.camera_busy, st.sysfs_ok);
            }
        }
    } else if (strcmp(req, "OFF") == 0) {
        int rc = eng.Set(0, 0u);
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        if (rc == 0) {
            format_status(st, rsp, sizeof(rsp));
        } else {
            snprintf(rsp, sizeof(rsp), "ERR %d\n", rc);
        }
    } else if (strncmp(req, "GEAR ", 5) == 0) {
        unsigned long g = strtoul(req + 5, nullptr, 10);
        uint32_t ma = dijun_torch::gear_to_ma(static_cast<uint32_t>(g));
        int rc = (ma == 0u) ? eng.Set(0, 0u) : eng.Set(1, ma);
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        if (rc == 0) {
            format_status(st, rsp, sizeof(rsp));
        } else {
            snprintf(rsp, sizeof(rsp), "ERR %d gear=%lu\n", rc, g);
        }
    } else if (strncmp(req, "LEVEL ", 6) == 0) {
        float lv = strtof(req + 6, nullptr);
        uint32_t eff = 0u;
        int rc = eng.SetLevel(lv, &eff);
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        if (rc == 0) {
            format_status(st, rsp, sizeof(rsp));
        } else {
            snprintf(rsp, sizeof(rsp), "ERR %d eff=%u\n", rc, eff);
        }
    } else if (strncmp(req, "CAM_BUSY ", 9) == 0) {
        int b = atoi(req + 9);
        int rc = eng.SetCameraBusy(b);
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        snprintf(rsp, sizeof(rsp), "OK rc=%d busy=%u en=%u\n", rc, st.camera_busy, st.enabled);
    } else if (strcmp(req, "STATUS") == 0 || strcmp(req, "PING") == 0) {
        struct dijun_torch_status st{};
        (void)eng.GetStatus(&st);
        format_status(st, rsp, sizeof(rsp));
    } else {
        snprintf(rsp, sizeof(rsp), "ERR -22 unknown_cmd\n");
    }

    (void)send(cfd, rsp, strlen(rsp), MSG_NOSIGNAL);
}

int run_daemon(const char *sock_path, const char *ready_file)
{
    struct sigaction sa{};
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGTERM, &sa, nullptr);

    auto &eng = dijun_torch::TorchEngine::Instance();
    if (eng.Init() != 0) {
        return 1;
    }
    int lfd = bind_unix_server(sock_path);
    if (lfd < 0) {
        eng.Shutdown();
        return 2;
    }
    if (ready_file && ready_file[0]) {
        int rfd = open(ready_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (rfd >= 0) {
            const char *msg = "ready\n";
            (void)write(rfd, msg, strlen(msg));
            close(rfd);
        }
    }

    while (!g_stop) {
        struct pollfd pfd{};
        pfd.fd = lfd;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, 200);
        if (pr <= 0) {
            continue;
        }
        int cfd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd >= 0) {
            handle_daemon_cmd(cfd);
            close(cfd);
        }
    }

    close(lfd);
    (void)unlink(sock_path);
    eng.Shutdown();
    return 0;
}

int run_client_cmd(const char *sock_path, const char *cmd_line)
{
    struct sockaddr_un addr{};
    if (!sock_path || strlen(sock_path) >= sizeof(addr.sun_path)) {
        return 2;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return 2;
    }
    addr.sun_family = AF_UNIX;
    dijun_torch::copy_str(addr.sun_path, sizeof(addr.sun_path), sock_path);
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return 3;
    }
    size_t clen = strlen(cmd_line);
    (void)send(fd, cmd_line, clen, MSG_NOSIGNAL);
    (void)send(fd, "\n", 1u, MSG_NOSIGNAL);
    char rsp[512];
    ssize_t n = recv(fd, rsp, sizeof(rsp) - 1u, 0);
    close(fd);
    if (n <= 0) {
        return 4;
    }
    rsp[n] = '\0';
    fputs(rsp, stdout);
    return (strncmp(rsp, "OK", 2) == 0) ? 0 : 1;
}

void print_usage()
{
    puts("Usage: dijun-torch-ctl [--sock <path>] [--on [ma]|--dual <l1> <l2>|--off|--level <0..1>|--gear <0..5>|--status|--self-test|--daemon]");
}

} // namespace

int main(int argc, char **argv)
{
    const char *sock_path = nullptr;
    const char *ready_file = nullptr;
    bool daemon_mode = false;
    bool self_test = false;
    bool want_status = false;
    bool want_off = false;
    bool want_on = false;
    bool want_dual = false;
    bool want_level = false;
    bool want_gear = false;
    uint32_t on_ma = DIJUN_TORCH_DEFAULT_MA;
    uint32_t dual_l1 = 0u;
    uint32_t dual_l2 = 0u;
    uint32_t gear = 0u;
    float level = 0.0f;

    for (int i = 1; i < argc; ++i) {
        if ((strcmp(argv[i], "--sock") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = true;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = true;
        } else if (strcmp(argv[i], "--status") == 0) {
            want_status = true;
        } else if (strcmp(argv[i], "--off") == 0) {
            want_off = true;
        } else if (strcmp(argv[i], "--on") == 0) {
            want_on = true;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') {
                on_ma = static_cast<uint32_t>(strtoul(argv[++i], nullptr, 10));
            }
        } else if (strcmp(argv[i], "--dual") == 0 && i + 2 < argc) {
            uint32_t v1 = 0u, v2 = 0u;
            if (parse_strict_u32_decimal(argv[i + 1], &v1) != 0 ||
                parse_strict_u32_decimal(argv[i + 2], &v2) != 0 ||
                (v1 + v2) > DIJUN_TORCH_MAX_TOTAL_MA) {
                print_usage();
                return 2;
            }
            want_dual = true;
            dual_l1 = v1;
            dual_l2 = v2;
            i += 2;
        } else if (strcmp(argv[i], "--level") == 0 && i + 1 < argc) {
            want_level = true;
            level = strtof(argv[++i], nullptr);
        } else if (strcmp(argv[i], "--gear") == 0 && i + 1 < argc) {
            want_gear = true;
            gear = static_cast<uint32_t>(strtoul(argv[++i], nullptr, 10));
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return 0;
        } else {
            print_usage();
            return 2;
        }
    }

    if (daemon_mode) {
        if (!sock_path) {
            sock_path = "/dev/unix/socket/dijun_torch";
        }
        return run_daemon(sock_path, ready_file);
    }

    if (self_test) {
        uint32_t c0 = dijun_torch::clamp_ma(0u);
        uint32_t c_lo = dijun_torch::clamp_ma(1u);
        uint32_t c_mid = dijun_torch::clamp_ma(12u);
        uint32_t c_42 = dijun_torch::clamp_ma(42u);
        uint32_t c1 = dijun_torch::clamp_ma(999u);
        uint32_t l0 = dijun_torch::level_to_ma(-0.5f);
        uint32_t l_min = dijun_torch::level_to_ma(0.024f);
        uint32_t l_20 = dijun_torch::level_to_ma(0.20f);
        uint32_t l_40 = dijun_torch::level_to_ma(0.40f);
        uint32_t l_60 = dijun_torch::level_to_ma(0.60f);
        uint32_t l_80 = dijun_torch::level_to_ma(0.80f);
        uint32_t l_100 = dijun_torch::level_to_ma(1.00f);
        uint32_t l_over = dijun_torch::level_to_ma(2.0f);
        if (c0 != DIJUN_TORCH_DEFAULT_MA || c_lo != DIJUN_TORCH_MIN_SAFE_MA ||
            c_mid != 12u || c_42 != 42u || c1 != DIJUN_TORCH_MAX_MA || l0 != 0u ||
            l_min != 6u || l_20 != 50u || l_40 != 100u || l_60 != 150u ||
            l_80 != 200u || l_100 != 250u || l_over != 250u) {
            puts("SELFTEST_FAIL clamp");
            return 1;
        }
        printf("SELFTEST_PASS build=%s min_ma=%u max_ma=%u clamp999=%u levels=%u/%u/%u/%u/%u/%u\n",
               DIJUN_TORCH_BUILD_TAG, DIJUN_TORCH_MIN_SAFE_MA, DIJUN_TORCH_MAX_MA, c1,
               l_min, l_20, l_40, l_60, l_80, l_100);
        return 0;
    }

    if (sock_path && sock_path[0]) {
        char cmd[128];
        if (want_dual) {
            snprintf(cmd, sizeof(cmd), "DUAL %u %u", dual_l1, dual_l2);
            return run_client_cmd(sock_path, cmd);
        }
        if (want_on) {
            snprintf(cmd, sizeof(cmd), "ON %u", on_ma);
            return run_client_cmd(sock_path, cmd);
        }
        if (want_off) {
            return run_client_cmd(sock_path, "OFF");
        }
        if (want_gear) {
            snprintf(cmd, sizeof(cmd), "GEAR %u", gear);
            return run_client_cmd(sock_path, cmd);
        }
        if (want_level) {
            snprintf(cmd, sizeof(cmd), "LEVEL %.4f", static_cast<double>(level));
            return run_client_cmd(sock_path, cmd);
        }
        if (want_status) {
            return run_client_cmd(sock_path, "STATUS");
        }
    }

    auto &eng = dijun_torch::TorchEngine::Instance();
    if (eng.Init() != 0) {
        return 1;
    }
    int rc = 0;
    if (want_dual) {
        rc = eng.SetDual(dual_l1, dual_l2);
    } else if (want_on) {
        rc = eng.Set(1, on_ma);
    } else if (want_off) {
        rc = eng.Set(0, 0u);
    } else if (want_gear) {
        uint32_t gma = dijun_torch::gear_to_ma(gear);
        rc = (gma == 0u) ? eng.Set(0, 0u) : eng.Set(1, gma);
    } else if (want_level) {
        rc = eng.SetLevel(level, nullptr);
    } else if (!want_status) {
        want_status = true;
    }
    struct dijun_torch_status st{};
    (void)eng.GetStatus(&st);
    char out[512];
    format_status(st, out, sizeof(out));
    fputs(out, stdout);
    eng.Shutdown();
    return (rc == 0) ? 0 : 1;
}
