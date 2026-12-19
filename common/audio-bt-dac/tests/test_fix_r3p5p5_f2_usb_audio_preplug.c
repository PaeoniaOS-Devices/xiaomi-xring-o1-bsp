/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5p5_f2_usb_audio_preplug.c - R3.5.5-F2 (2a) Type-C USB/DSD/Analog Headset
 * Pre-plug Playback Route Preservation & Priority Arbitration Verification Suite:
 *   S1: Plug USB/DSD DAC BEFORE playback -> CreateRender(SPEAKER) + SelectScene(SPEAKER)
 *       + UpdateAudioRoute(SPEAKER) + SetExtraParams("attr-route=2;") MUST stay on USB_HEADSET
 *       with DIJUN_AUDIO_FLAG_USB_BIT_PERFECT preserved (never clobbered to SPEAKER).
 *   S2: Mid-playback unplug -> immediately falls back to SPEAKER on next route/render.
 *   S3: Mid-playback replug -> immediately routes back to USB_HEADSET.
 *   S4: Explicit Bluetooth A2DP & SCO takeover while USB headset plugged -> BT strictly wins;
 *       BT disconnect back to SPEAKER -> cleanly returns to still-plugged USB_HEADSET.
 *   S5: Voice call earpiece & explicit speakerphone toggle while USB headset plugged ->
 *       explicit EARPIECE and explicit in-call SPEAKER override both work cleanly.
 *   S6: Analog 3.5mm Type-C headset (WIRED_HEADSET) -> preserves WIRED_HEADSET without
 *       USB_BIT_PERFECT flag; DSD USB DAC (384kHz FLOAT/S32) -> sets USB_BIT_PERFECT.
 *   S7: 4-thread TSan concurrent playback + PnP toggle stress with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_2A(cond, fmt, ...)                                                        \
    do {                                                                                \
        if (cond) {                                                                     \
            atomic_fetch_add(&g_pass, 1);                                               \
        } else {                                                                        \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            atomic_fetch_add(&g_fail, 1);                                               \
        }                                                                               \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9' && atoi(e->d_name) != dfd) cnt++;
    }
    closedir(d);
    return cnt;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) { (void)unlink(path); return; }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[512];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        rm_tree(c);
    }
    closedir(d);
    (void)rmdir(path);
}

static void write_pnp_state(const char *path, int event_type, uint32_t out_route,
                            int usb_dsd, int usb_bp, uint64_t seq) {
    char tmp[544];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[384];
    int n = snprintf(buf, sizeof(buf),
                     "event_type=%d\n"
                     "route_id=%u\n"
                     "in_route_id=%u\n"
                     "has_mic=0\n"
                     "usb_max_rate_hz=%u\n"
                     "usb_dsd=%d\n"
                     "usb_bit_perfect=%d\n"
                     "seq=%llu\n",
                     event_type, out_route, (unsigned)DIJUN_AUDIO_ROUTE_BUILTIN_MIC,
                     (out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET) ? 384000u : 48000u,
                     usb_dsd, usb_bp, (unsigned long long)seq);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
    (void)rename(tmp, path);
}

struct srv_ctx {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *srv_loop(void *arg) {
    struct srv_ctx *c = (struct srv_ctx *)arg;
    while (!atomic_load(&c->stop)) {
        (void)dijun_bridge_poll_once(c->srv, 5);
    }
    return NULL;
}

struct stress_ctx {
    struct IAudioAdapterVdi *adp;
    const char *pnp_path;
    int tid;
};

static void *stress_worker(void *arg) {
    struct stress_ctx *sc = (struct stress_ctx *)arg;
    struct AudioRouteNodeVdi spk_sink = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_SPEAKER, .desc = "" }
    };
    struct AudioRouteVdi spk_rt = { .sources = NULL, .sourcesLen = 0, .sinks = &spk_sink, .sinksLen = 1 };
    for (int i = 0; i < 12; ++i) {
        if (sc->tid == 0) {
            write_pnp_state(sc->pnp_path, (i % 2 == 0) ? 1 : 2,
                            (i % 2 == 0) ? DIJUN_AUDIO_ROUTE_USB_HEADSET : DIJUN_AUDIO_ROUTE_SPEAKER,
                            1, 1, 100ull + (uint64_t)i);
        }
        int32_t rh = 0;
        (void)sc->adp->UpdateAudioRoute(sc->adp, &spk_rt, &rh);
        (void)sc->adp->SetExtraParams(sc->adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "attr-route=1;");
    }
    return NULL;
}

int main(void) {
    const int fd0 = count_open_fds();
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char work[256];
    snprintf(work, sizeof(work), "%s/dijun_f2_2a_XXXXXX", base_tmp);
    CHECK_2A(mkdtemp(work) != NULL, "mkdtemp work");
    char sock_dir[64];
    snprintf(sock_dir, sizeof(sock_dir), "./s2a_%d", (int)getpid());
    (void)mkdir(sock_dir, 0755);
    char sock_path[96];
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    char pnp_path[320];
    snprintf(pnp_path, sizeof(pnp_path), "%s/audio_pnp.state", work);
    char diag_path[320];
    snprintf(diag_path, sizeof(diag_path), "%s/audio_vdi.diag", work);
    char br_diag_path[320];
    snprintf(br_diag_path, sizeof(br_diag_path), "%s/audio_br.diag", work);
    /* Mock 32-bit/384kHz DSD USB DAC sysroot so xr_audio_backend verifies real 16-bit <-> 32-bit reopen */
    char dac_root[320], dac_dir[360], dac_snd[360], dac_st[384], dac_dev[384];
    snprintf(dac_root, sizeof(dac_root), "%s/usb_dac", work);
    snprintf(dac_dir, sizeof(dac_dir), "%s/proc/asound/card1", dac_root);
    snprintf(dac_snd, sizeof(dac_snd), "%s/dev/snd", dac_root);
    (void)mkdir(dac_root, 0755);
    {
        char tmp_p[384];
        snprintf(tmp_p, sizeof(tmp_p), "%s/proc", dac_root); (void)mkdir(tmp_p, 0755);
        snprintf(tmp_p, sizeof(tmp_p), "%s/proc/asound", dac_root); (void)mkdir(tmp_p, 0755);
        (void)mkdir(dac_dir, 0755);
        snprintf(tmp_p, sizeof(tmp_p), "%s/dev", dac_root); (void)mkdir(tmp_p, 0755);
        (void)mkdir(dac_snd, 0755);
    }
    snprintf(dac_st, sizeof(dac_st), "%s/stream0", dac_dir);
    snprintf(dac_dev, sizeof(dac_dev), "%s/pcmC1D0p", dac_snd);
    {
        char cards_p[384], usbid_p[384];
        snprintf(cards_p, sizeof(cards_p), "%s/proc/asound/cards", dac_root);
        snprintf(usbid_p, sizeof(usbid_p), "%s/usbid", dac_dir);
        int cfd = open(cards_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (cfd >= 0) {
            const char *ctxt =
                " 0 [xring          ]: xring-o1 - xring-o1\n"
                "                      xring-o1\n"
                " 1 [KT_USB_AUDIO   ]: USB-Audio - KTMicro KT_USB_AUDIO\n"
                "                      KTMicro KT_USB_AUDIO at usb-0000:01:00.0-1, high speed\n";
            ssize_t w = write(cfd, ctxt, strlen(ctxt)); (void)w;
            close(cfd);
        }
        int ufd = open(usbid_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (ufd >= 0) {
            const char *utxt = "31b2:0011\n";
            ssize_t w = write(ufd, utxt, strlen(utxt)); (void)w;
            close(ufd);
        }
        int dfd = open(dac_st, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (dfd >= 0) {
            const char *txt =
                "KTMicro KT_USB_AUDIO at usb-0000:01:00.0-1, high speed : USB Audio\n\n"
                "Playback:\n  Status: Stop\n  Interface 1\n    Altset 1\n"
                "    Format: S32_LE\n    Channels: 2\n"
                "    Rates: 44100, 48000, 88200, 96000, 176400, 192000, 384000\n"
                "    Altset 2\n    Format: SPECIAL DSD_U32_BE\n    Channels: 2\n"
                "    Rates: 44100, 88200, 176400, 352800\n";
            ssize_t w = write(dfd, txt, strlen(txt)); (void)w;
            close(dfd);
        }
        int pfd = open(dac_dev, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (pfd >= 0) close(pfd);
    }

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_path, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", br_diag_path, 1);
    setenv("DIJUN_USB_DAC_SYSROOT", dac_root, 1);

    struct dijun_bridge_server srv;
    memset(&srv, 0, sizeof(srv));
    struct dijun_bridge_cfg bcfg = {
        .sock_dir = sock_dir,
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK_2A(dijun_bridge_init(&srv, &bcfg) == 0, "dijun_bridge_init");
    struct srv_ctx sc = { .srv = &srv, .stop = 0 };
    pthread_t sth;
    CHECK_2A(pthread_create(&sth, NULL, srv_loop, &sc) == 0, "start bridge thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_2A(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi adp_desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_2A(mgr->LoadAdapter(mgr, &adp_desc, &adp) == 0 && adp != NULL, "LoadAdapter primary");
    usleep(30000);

    /* Seed stale SPEAKER explicit route (simulates prior playback before plugging headset) */
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 1ull);
    struct AudioRouteNodeVdi spk_sink = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_SPEAKER, .desc = "" }
    };
    struct AudioRouteVdi spk_rt = { .sources = NULL, .sourcesLen = 0, .sinks = &spk_sink, .sinksLen = 1 };
    int32_t rh = 0;
    CHECK_2A(adp->UpdateAudioRoute(adp, &spk_rt, &rh) == 0, "seed prior SPEAKER route");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
             "baseline route is SPEAKER");

    /* S1: Pre-plug USB/DSD DAC BEFORE starting playback (2a core bug repro!) */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 2ull);
    struct AudioDeviceDescriptorVdi spk_dev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "Speaker" };
    struct AudioSampleAttributesVdi media_attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT,
        .sampleRate = 96000u, .channelCount = 2u, .frameSize = 8u
    };
    struct IAudioRenderVdi *ren = NULL;
    CHECK_2A(adp->CreateRender(adp, &spk_dev, &media_attr, &ren) == 0 && ren != NULL,
             "S1 CreateRender(pins=SPEAKER) with pre-plugged USB DSD DAC");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 CreateRender routes directly to USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    /* Check DSD/bit-perfect flag on opened stream */
    bool found_bp = false;
    for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
        if (srv.audio.streams[i].in_use &&
            (srv.audio.streams[i].stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) {
            found_bp = true;
            break;
        }
    }
    CHECK_2A(found_bp, "S1 pre-plugged USB DSD DAC sets DIJUN_AUDIO_FLAG_USB_BIT_PERFECT at CreateRender");

    /* Upper layer calls SelectScene(PIN_VDI_OUT_SPEAKER) + UpdateAudioRoute(SPEAKER) + SetExtraParams(route=1) */
    struct AudioSceneDescriptorVdi media_scene = {
        .scene = { .id = AUDIO_VDI_IN_MEDIA },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "Speaker" }
    };
    CHECK_2A(ren->SelectScene(ren, &media_scene) == 0, "S1 SelectScene(SPEAKER)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 SelectScene(SPEAKER) preserves USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));

    CHECK_2A(adp->UpdateAudioRoute(adp, &spk_rt, &rh) == 0, "S1 UpdateAudioRoute(SPEAKER)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 UpdateAudioRoute(SPEAKER) preserves USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));

    /* PIN_VDI_OUT_SPEAKER = 1 (1<<0); upper layer passing attr-route=1 must preserve USB_HEADSET */
    CHECK_2A(ren->SetExtraParams(ren, "attr-route=1;") == 0, "S1 RenderSetExtraParams(route=SPEAKER/1)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 RenderSetExtraParams(route=SPEAKER/1) preserves USB_HEADSET");

    CHECK_2A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "attr-route=1;") == 0,
             "S1 AdapterSetExtraParams(route=SPEAKER/1)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 AdapterSetExtraParams(route=SPEAKER/1) preserves USB_HEADSET");

    CHECK_2A(ren->Start(ren) == 0, "S1 Start");
    CHECK_2A(ren->TurnStandbyMode(ren) == 0, "S1 TurnStandbyMode");
    int8_t pcm[256];
    memset(pcm, 0, sizeof(pcm));
    uint64_t rbytes = 0;
    CHECK_2A(ren->RenderFrame(ren, pcm, sizeof(pcm), &rbytes) == 0 && rbytes == sizeof(pcm),
             "S1 RenderFrame after standby reopens on USB_HEADSET");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S1 standby resume stays on USB_HEADSET");

    /* S2: Unplug USB headset -> cleanly falls back to SPEAKER AND reopens SHM without USB_BIT_PERFECT! */
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 3ull);
    CHECK_2A(ren->SelectScene(ren, &media_scene) == 0, "S2 SelectScene after unplug");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
             "S2 unplug falls back to SPEAKER (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    {
        bool any_in_use = false, any_bp = false;
        for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (srv.audio.streams[i].in_use) {
                any_in_use = true;
                if ((srv.audio.streams[i].stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) any_bp = true;
            }
        }
        CHECK_2A(any_in_use && !any_bp, "S2b unplug reopens active SHM stream without stale USB_BIT_PERFECT");
    }

    /* S3: Replug USB headset mid-playback -> switches back to USB_HEADSET AND reopens SHM with USB_BIT_PERFECT! */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 4ull);
    CHECK_2A(ren->SelectScene(ren, &media_scene) == 0, "S3 SelectScene after replug");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S3 replug restores USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    {
        bool found_replug_bp = false;
        for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (srv.audio.streams[i].in_use &&
                (srv.audio.streams[i].stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) {
                found_replug_bp = true;
            }
        }
        CHECK_2A(found_replug_bp, "S3b replug mid-playback reopens active SHM stream WITH USB_BIT_PERFECT");
    }

    /* S4: Explicit Bluetooth A2DP & SCO takeover strictly overrides plugged USB headset */
    struct AudioRouteNodeVdi bt_sink = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_BLUETOOTH_A2DP, .desc = "" }
    };
    struct AudioRouteVdi bt_rt = { .sources = NULL, .sourcesLen = 0, .sinks = &bt_sink, .sinksLen = 1 };
    CHECK_2A(adp->UpdateAudioRoute(adp, &bt_rt, &rh) == 0, "S4 UpdateAudioRoute(BT_A2DP)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_BT_A2DP,
             "S4 BT_A2DP takeover strictly overrides plugged USB headset (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    /* Placeholder scene must keep BT_A2DP */
    struct AudioSceneDescriptorVdi ph_scene = {
        .scene = { .id = AUDIO_VDI_IN_MEDIA },
        .desc = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "placeholder" }
    };
    CHECK_2A(ren->SelectScene(ren, &ph_scene) == 0, "S4 placeholder keeps BT_A2DP");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_BT_A2DP,
             "S4 placeholder did not drop BT_A2DP");
    /* BT disconnects and OHOS falls back to SPEAKER -> returns to still-plugged USB headset */
    CHECK_2A(adp->UpdateAudioRoute(adp, &spk_rt, &rh) == 0, "S4 BT disconnect -> SPEAKER fallback");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S4 BT disconnect gracefully returns to still-plugged USB_HEADSET");
    CHECK_2A(ren->Stop(ren) == 0, "S4 Stop");
    CHECK_2A(adp->DestroyRender(adp, ren) == 0, "S4 DestroyRender");

    /* S5: Voice call earpiece & explicit speakerphone toggle while USB headset plugged */
    CHECK_2A(adp->SetPhoneCallScene(adp, 1) == 0, "S5 SetPhoneCallScene(1)");
    struct AudioDeviceDescriptorVdi ear_dev = { .portId = 0, .pins = PIN_VDI_OUT_EARPIECE, .desc = "Earpiece" };
    struct AudioSampleAttributesVdi call_attr = {
        .type = AUDIO_VDI_IN_CALL, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u, .channelCount = 2u, .frameSize = 4u
    };
    struct IAudioRenderVdi *cren = NULL;
    CHECK_2A(adp->CreateRender(adp, &ear_dev, &call_attr, &cren) == 0 && cren != NULL, "S5 CreateRender(EARPIECE)");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
             "S5 explicit EARPIECE call route respected even with USB plugged");
    CHECK_2A(adp->UpdateAudioRoute(adp, &spk_rt, &rh) == 0, "S5 explicit in-call SPEAKER toggle");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_SPEAKER,
             "S5 explicit in-call speakerphone toggle wins over USB headset (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    CHECK_2A(adp->SetPhoneCallScene(adp, 0) == 0, "S5 SetPhoneCallScene(0)");
    CHECK_2A(adp->DestroyRender(adp, cren) == 0, "S5 DestroyRender call");

    /* S6: Analog 3.5mm Type-C headset (WIRED_HEADSET) without USB_BIT_PERFECT */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_WIRED_HEADSET, 0, 0, 5ull);
    struct AudioSampleAttributesVdi an_attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u, .channelCount = 2u, .frameSize = 4u
    };
    struct IAudioRenderVdi *aren = NULL;
    CHECK_2A(adp->CreateRender(adp, &spk_dev, &an_attr, &aren) == 0 && aren != NULL,
             "S6 CreateRender with analog WIRED_HEADSET");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_WIRED_HEADSET,
             "S6 analog headset preserved on CreateRender(SPEAKER)");
    bool analog_bp = false;
    for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
        if (srv.audio.streams[i].in_use &&
            (srv.audio.streams[i].stream_flags & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u) {
            analog_bp = true;
        }
    }
    CHECK_2A(!analog_bp, "S6 analog WIRED_HEADSET does not spuriously set USB_BIT_PERFECT");
    CHECK_2A(adp->DestroyRender(adp, aren) == 0, "S6 DestroyRender analog");

    /* S6b (R2 P1-1): PCM_FLOAT active stream SPEAKER <-> USB_HEADSET reopens backend 16-bit <-> 32-bit + USB_BIT_PERFECT */
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 6ull);
    struct AudioSampleAttributesVdi flt_attr = {
        .type = AUDIO_VDI_IN_MEDIA, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT,
        .sampleRate = 96000u, .channelCount = 2u, .frameSize = 8u
    };
    struct IAudioRenderVdi *fren = NULL;
    CHECK_2A(adp->CreateRender(adp, &spk_dev, &flt_attr, &fren) == 0 && fren != NULL, "S6b CreateRender PCM_FLOAT on SPEAKER");
    CHECK_2A(fren->Start(fren) == 0, "S6b Start PCM_FLOAT on SPEAKER");
    uint32_t s6b_sid0 = 0u;
    {
        uint32_t bw = 0u, fl = 0u;
        for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (srv.audio.streams[i].in_use) {
                s6b_sid0 = srv.audio.streams[i].stream_id;
                bw = srv.audio.streams[i].bit_width;
                fl = srv.audio.streams[i].stream_flags;
            }
        }
        CHECK_2A(s6b_sid0 != 0u && bw == 16u && (fl & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) == 0u,
                 "S6b initial SPEAKER PCM_FLOAT opens as 16-bit without USB_BIT_PERFECT (sid=%u bw=%u fl=0x%x)", s6b_sid0, bw, fl);
    }
    /* Mid-playback plug USB DSD DAC -> SelectScene must reopen active stream to 32-bit + USB_BIT_PERFECT */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 7ull);
    CHECK_2A(fren->SelectScene(fren, &media_scene) == 0, "S6b SelectScene after mid-play USB plug");
    uint32_t s6b_sid1 = 0u;
    {
        uint32_t bw = 0u, fl = 0u;
        for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (srv.audio.streams[i].in_use) {
                s6b_sid1 = srv.audio.streams[i].stream_id;
                bw = srv.audio.streams[i].bit_width;
                fl = srv.audio.streams[i].stream_flags;
            }
        }
        CHECK_2A(s6b_sid1 != 0u && s6b_sid1 != s6b_sid0 &&
                 bw == 32u && (fl & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) != 0u,
                 "S6b mid-play USB plug reopens PCM_FLOAT to 32-bit + USB_BIT_PERFECT (sid=%u->%u bw=%u fl=0x%x)",
                 s6b_sid0, s6b_sid1, bw, fl);
    }
    float fbuf[64];
    memset(fbuf, 0, sizeof(fbuf));
    uint64_t fbytes = 0;
    CHECK_2A(fren->RenderFrame(fren, (const int8_t *)fbuf, sizeof(fbuf), &fbytes) == 0 && fbytes == sizeof(fbuf),
             "S6b PCM_FLOAT RenderFrame succeeds after USB 32-bit reopen");
    /* Mid-playback unplug -> RenderSetExtraParams("attr-route=1;") must ALSO reopen back to 16-bit SPEAKER */
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 8ull);
    CHECK_2A(fren->SetExtraParams(fren, "attr-route=1;") == 0, "S6b RenderSetExtraParams after USB unplug");
    {
        uint32_t sid2 = 0u, bw = 0u, fl = 0u;
        for (int i = 0; i < XR_MAX_AUDIO_STREAMS; ++i) {
            if (srv.audio.streams[i].in_use) {
                sid2 = srv.audio.streams[i].stream_id;
                bw = srv.audio.streams[i].bit_width;
                fl = srv.audio.streams[i].stream_flags;
            }
        }
        CHECK_2A(sid2 != 0u && sid2 != s6b_sid1 &&
                 bw == 16u && (fl & DIJUN_AUDIO_FLAG_USB_BIT_PERFECT) == 0u,
                 "S6b unplug via SetExtraParams reopens PCM_FLOAT back to 16-bit without USB_BIT_PERFECT (sid=%u->%u bw=%u fl=0x%x)",
                 s6b_sid1, sid2, bw, fl);
    }
    /* S6c (R2 P1-2): USB playback (SelectScene) -> unplug -> enter call must route EARPIECE (NEVER stale USB) */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 9ull);
    CHECK_2A(fren->SelectScene(fren, &media_scene) == 0, "S6c SelectScene while USB plugged");
    write_pnp_state(pnp_path, 2, DIJUN_AUDIO_ROUTE_SPEAKER, 0, 0, 10ull);
    char ep_buf[64] = {0};
    CHECK_2A(fren->GetExtraParams(fren, ep_buf, sizeof(ep_buf)) == 0 && strstr(ep_buf, "attr-route=1;") != NULL,
             "S6c GetExtraParams after USB unplug reports SPEAKER, not stale USB (%s)", ep_buf);
    CHECK_2A(adp->SetPhoneCallScene(adp, 1) == 0, "S6c SetPhoneCallScene(1) after USB unplug");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
             "S6c SetPhoneCallScene(1) after USB unplug lands on EARPIECE (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    CHECK_2A(adp->SetPhoneCallScene(adp, 0) == 0, "S6c SetPhoneCallScene(0)");
    CHECK_2A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_IN_COMMUNICATION") == 0,
             "S6c IN_COMMUNICATION after USB unplug");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_EARPIECE,
             "S6c IN_COMMUNICATION after USB unplug lands on EARPIECE (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    CHECK_2A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_NORMAL") == 0,
             "S6c back to AUDIO_MODE_NORMAL");
    /* Conversely: with USB plugged, SetPhoneCallScene(1) & IN_COMMUNICATION route to USB_HEADSET */
    write_pnp_state(pnp_path, 1, DIJUN_AUDIO_ROUTE_USB_HEADSET, 1, 1, 11ull);
    CHECK_2A(adp->SetPhoneCallScene(adp, 1) == 0, "S6c SetPhoneCallScene(1) with USB plugged");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S6c SetPhoneCallScene(1) with USB plugged routes to USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    CHECK_2A(adp->SetPhoneCallScene(adp, 0) == 0, "S6c SetPhoneCallScene(0) with USB plugged");
    CHECK_2A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_IN_COMMUNICATION") == 0,
             "S6c IN_COMMUNICATION with USB plugged");
    CHECK_2A(__atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_ROUTE_USB_HEADSET,
             "S6c IN_COMMUNICATION with USB plugged routes to USB_HEADSET (got=%u)",
             __atomic_load_n(&srv.audio.active_out_route, __ATOMIC_ACQUIRE));
    CHECK_2A(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_NORMAL") == 0,
             "S6c back to NORMAL after USB comm");
    CHECK_2A(fren->Stop(fren) == 0, "S6c Stop PCM_FLOAT");
    CHECK_2A(adp->DestroyRender(adp, fren) == 0, "S6c DestroyRender PCM_FLOAT");

    /* S7: 4-thread TSan concurrency stress */
    pthread_t ths[4];
    struct stress_ctx sctx[4];
    for (int i = 0; i < 4; ++i) {
        sctx[i].adp = adp;
        sctx[i].pnp_path = pnp_path;
        sctx[i].tid = i;
        CHECK_2A(pthread_create(&ths[i], NULL, stress_worker, &sctx[i]) == 0, "S7 spawn worker %d", i);
    }
    for (int i = 0; i < 4; ++i) (void)pthread_join(ths[i], NULL);

    CHECK_2A(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter primary");
    atomic_store(&sc.stop, 1);
    (void)pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    rm_tree(sock_dir);
    rm_tree(work);

    const int fd1 = count_open_fds();
    const int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_2A(fd_delta == 0, "zero fd leak (delta=%d)", fd_delta);
    const int p = atomic_load(&g_pass);
    const int f = atomic_load(&g_fail);
    printf("SUMMARY_R3P5P5_F2_2A_AUDIO_PREPLUG pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
