/* SPDX-License-Identifier: Apache-2.0
 * test_r3p3_b_usb_audio_and_call1.c - 5-mode host test suite for R3P3-B:
 *   - Layer C: Type-C analog 3.5mm headset detection (port0-partner/accessory_mode,
 *              xm_power/typec/typec_mode==8, typec_accessory_mode==1) -> fsa4480 "3",
 *              reliable unplug restore -> fsa4480 "2" (USB_MODE), digital DAC immunity
 *   - Layer B: USB/DSD DAC stream0 probe (44.1..384/768kHz + DSD_U32_BE), capture-only USB
 *              mic guard, audio_pnp.state metadata + audio_hdi_pnp_server ADD/REMOVE dispatch,
 *              "usb" adapter load + GetPortCapability (speaker <=48kHz vs USB DAC hires)
 *   - Target 2 (2B): Primary adapter one-shot call warmup (returns to NORMAL, zero leak),
 *              idempotent SET_ROUTE/SET_CALL_MODE deduplication, in-call TurnStandbyMode
 *              warm ring retention vs normal-mode full close, GetExtraParams zero -95 storm,
 *              and 4-thread TSan concurrent call/route/render/capture stress with fd_delta==0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"
#define DIJUN_TYPEC_AUDIO_LIB
#include "../src/typec_audio/dijun_typec_audio_router.c"

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

struct HdfDeviceObject;
typedef int32_t (*fn_hdf_set_serv_info_t)(struct HdfDeviceObject *, const char *);
typedef int32_t (*fn_hdf_update_dev_t)(struct HdfDeviceObject *);
struct dijun_pnp_parsed_state {
    int event_type;
    int pnp_device_type;
    int ohos_device_type;
    int has_mic;
    int card_idx;
    int dev_idx;
    uint32_t route_id;
    uint32_t in_route_id;
    uint64_t seq;
    char device_name[64];
};
extern int dijun_audio_pnp_parse_state_file(const char *path, struct dijun_pnp_parsed_state *out);
extern int dijun_audio_pnp_poll_state_once(const char *state_path,
                                           struct HdfDeviceObject *dev,
                                           fn_hdf_set_serv_info_t set_fn,
                                           fn_hdf_update_dev_t upd_fn,
                                           char *out_info, size_t out_cap);

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_A(cond, fmt, ...)                                                         \
    do {                                                                                \
        if (cond) {                                                                     \
            atomic_fetch_add(&g_pass, 1);                                               \
        } else {                                                                        \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            atomic_fetch_add(&g_fail, 1);                                               \
        }                                                                               \
    } while (0)

static void *tsan_warm_fn(void *p) { (void)p; return NULL; }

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

static void mk_dir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_rel(const char *root, const char *rel, const char *s) {
    char p[512];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    char *sl = strrchr(p, '/');
    if (sl) {
        *sl = '\0';
        mk_dir_p(p);
        *sl = '/';
    }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, s, strlen(s));
        (void)w;
        close(fd);
    }
}

static int read_rel(const char *root, const char *rel, char *buf, size_t cap) {
    char p[512];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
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

struct srv_arg {
    struct dijun_bridge_server *srv;
    atomic_int stop;
};

static void *srv_thread(void *arg) {
    struct srv_arg *a = (struct srv_arg *)arg;
    while (!atomic_load(&a->stop)) {
        (void)dijun_bridge_poll_once(a->srv, 5);
    }
    return NULL;
}

struct mock_pnp_dev {
    int calls;
    char infos[4][256];
};

static int32_t mock_set_serv_info(struct HdfDeviceObject *dev, const char *info) {
    struct mock_pnp_dev *m = (struct mock_pnp_dev *)dev;
    if (m && m->calls < 4) {
        snprintf(m->infos[m->calls++], 256, "%s", info);
    }
    return 0;
}

static int32_t mock_update_dev(struct HdfDeviceObject *dev) {
    (void)dev;
    return 0;
}

struct call_stress_arg {
    struct IAudioAdapterVdi *adp;
    int tid;
};

static void *call_stress_worker(void *arg) {
    struct call_stress_arg *w = (struct call_stress_arg *)arg;
    for (int i = 0; i < 15; ++i) {
        char val[128];
        if (w->adp->GetExtraParams(w->adp, AUDIO_VDI_EXT_PARAM_KEY_NONE,
                                   "record_algo_first_ts", val, sizeof(val)) != 0) {
            atomic_fetch_add(&g_fail, 1);
        }
        if (w->adp->SetPhoneCallScene(w->adp, (i % 2 == 0) ? 1 : 0) != 0) {
            atomic_fetch_add(&g_fail, 1);
        }
        struct AudioRouteNodeVdi sink = {
            .portId = 0,
            .role = AUDIO_VDI_PORT_SINK_ROLE,
            .type = AUDIO_VDI_PORT_DEVICE_TYPE,
            .ext.device = { .moduleId = 0, .type = (i % 2 == 0) ? PIN_VDI_OUT_EARPIECE : PIN_VDI_OUT_SPEAKER, .desc = "" }
        };
        struct AudioRouteVdi rt = { .sources = NULL, .sourcesLen = 0, .sinks = &sink, .sinksLen = 1 };
        int32_t h = 0;
        if (w->adp->UpdateAudioRoute(w->adp, &rt, &h) != 0) {
            atomic_fetch_add(&g_fail, 1);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t wth;
    if (pthread_create(&wth, NULL, tsan_warm_fn, NULL) == 0) (void)pthread_join(wth, NULL);
    int fd0 = count_open_fds();

    char cwd_buf[256];
    if (!getcwd(cwd_buf, sizeof(cwd_buf))) snprintf(cwd_buf, sizeof(cwd_buf), ".");
    char work[320], sock_dir[64], sock_path[96], diag_vdi[384], diag_br[384];
    snprintf(work, sizeof(work), "%s/r3au_%d", cwd_buf, (int)getpid());
    mk_dir_p(work);
    snprintf(sock_dir, sizeof(sock_dir), "./s_%d", (int)getpid());
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi.log", work);
    snprintf(diag_br, sizeof(diag_br), "%s/br.log", work);

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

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
    CHECK_A(dijun_bridge_init(&srv, &bcfg) == 0, "bridge init");
    struct srv_arg sa = { .srv = &srv };
    atomic_init(&sa.stop, 0);
    pthread_t sth;
    CHECK_A(pthread_create(&sth, NULL, srv_thread, &sa) == 0, "bridge thread");

    /* === T01: Layer C Analog Headset (Linux 6.18 path + xm_power/typec + unplug restore) === */
    char sr_c[384], fsa_buf[64];
    snprintf(sr_c, sizeof(sr_c), "%s/sr_c", work);
    write_rel(sr_c, "/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode", "USB_MODE: 2\n");
    write_rel(sr_c, "/sys/class/typec/port0-partner/accessory_mode", "audio\n");
    struct typec_audio_probe_result r_an;
    CHECK_A(typec_audio_probe(sr_c, &r_an) == 0, "probe analog partner");
    CHECK_A(r_an.typec_accessory_audio == 1 && r_an.fsa_switch_mode == 3 &&
            r_an.selected_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET,
            "partner accessory_mode=audio switches fsa4480 -> 3 & WIRED_HEADSET");
    CHECK_A(read_rel(sr_c, "/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode", fsa_buf, sizeof(fsa_buf)) > 0 &&
            fsa_buf[0] == '3', "fsa4480 sysfs written '3'");

    /* Unplug analog headset: partner switches to none (NO port0/accessory_mode exists!) -> MUST restore '2' */
    write_rel(sr_c, "/sys/class/typec/port0-partner/accessory_mode", "none\n");
    CHECK_A(typec_audio_probe(sr_c, &r_an) == 0, "probe analog unplug");
    CHECK_A(r_an.typec_accessory_audio == 0 && r_an.fsa_switch_mode == 2 &&
            r_an.selected_out_route == DIJUN_AUDIO_ROUTE_SPEAKER,
            "analog unplug reliably restores fsa4480 -> 2 & SPEAKER");
    CHECK_A(read_rel(sr_c, "/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode", fsa_buf, sizeof(fsa_buf)) > 0 &&
            fsa_buf[0] == '2', "fsa4480 sysfs restored '2'");

    /* xm_power/typec/typec_mode == 8 also triggers fsa4480 -> 3; digital USB DAC overrides back to 2 */
    write_rel(sr_c, "/sys/class/xm_power/typec/typec_mode", "8\n");
    CHECK_A(typec_audio_probe(sr_c, &r_an) == 0 && r_an.fsa_switch_mode == 3, "xm typec_mode=8 -> fsa4480=3");
    write_rel(sr_c, "/proc/asound/cards", " 0 [xring]: xring\n 1 [DSDDAC]: USB-Audio - DSD256 Dongle\n");
    write_rel(sr_c, "/proc/asound/card1/usbid", "262a:9023\n");
    write_rel(sr_c, "/proc/asound/card1/stream0",
              "Playback:\n  Format: S32_LE\n  Rates: 44100, 48000, 96000, 192000, 384000, 768000\n"
              "  Format: SPECIAL DSD_U32_BE\n");
    write_rel(sr_c, "/dev/snd/pcmC1D0p", "");
    CHECK_A(typec_audio_probe(sr_c, &r_an) == 0, "probe digital USB DSD DAC");
    CHECK_A(r_an.selected_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET &&
            r_an.usb_has_playback == 1 && r_an.usb_has_capture == 0 &&
            r_an.usb_dac_max_rate_hz == 768000u && r_an.usb_dac_supports_dsd == 1 &&
            r_an.fsa_switch_mode == 2,
            "USB DSD DAC routes USB_HEADSET, 768kHz+DSD, fsa4480 stays USB_MODE(2)");

    /* Capture-only USB mic MUST NOT falsely claim playback */
    char sr_mic[384];
    snprintf(sr_mic, sizeof(sr_mic), "%s/sr_mic", work);
    write_rel(sr_mic, "/proc/asound/cards", " 0 [xring]: xring\n 1 [USBMIC]: USB-Audio - Pure USB Mic\n");
    write_rel(sr_mic, "/proc/asound/card1/usbid", "0d8c:0014\n");
    write_rel(sr_mic, "/proc/asound/card1/stream0", "Capture:\n  Format: S16_LE\n  Rates: 48000\n");
    write_rel(sr_mic, "/dev/snd/pcmC1D0c", "");
    struct typec_audio_probe_result r_mic;
    CHECK_A(typec_audio_probe(sr_mic, &r_mic) == 0 &&
            r_mic.usb_has_playback == 0 && r_mic.usb_has_capture == 1 &&
            r_mic.selected_out_route == DIJUN_AUDIO_ROUTE_SPEAKER,
            "capture-only USB mic does not hijack speaker playback");

    /* === T02: Layer B audio_pnp.state metadata + audio_hdi_pnp_server ADD/REMOVE === */
    char pnp_path[448];
    snprintf(pnp_path, sizeof(pnp_path), "%s/data/vendor/dijun/audio_pnp.state", sr_c);
    CHECK_A(typec_audio_publish_pnp_state(sr_c, &r_an, DIJUN_AUDIO_ROUTE_SPEAKER,
                                          DIJUN_AUDIO_ROUTE_BUILTIN_MIC, -1, 2ull) == 0,
            "publish USB DAC pnp state");
    struct dijun_pnp_parsed_state pst;
    CHECK_A(dijun_audio_pnp_parse_state_file(pnp_path, &pst) == 0 &&
            pst.event_type == 1 && pst.pnp_device_type == 8 && pst.has_mic == 0 &&
            pst.card_idx == 1 && pst.seq == 2ull,
            "audio_hdi_pnp_server parses extended audio_pnp.state");
    struct mock_pnp_dev mdev = {0};
    char serv_info[256];
    CHECK_A(dijun_audio_pnp_poll_state_once(pnp_path, (struct HdfDeviceObject *)&mdev,
                                            mock_set_serv_info, mock_update_dev,
                                            serv_info, sizeof(serv_info)) == 0,
            "pnp poll_state_once ADD");
    CHECK_A(mdev.calls == 1 && strstr(mdev.infos[0], "EVENT_TYPE=1;DEVICE_TYPE=8;DEVICE_ROLE=2;") != NULL,
            "pure USB DAC emits OUTPUT ADD only (no phantom USB mic)");

    /* === T03 + T04: VDI Primary warmup, USB adapter, GetPortCapability, dedup, GetExtraParams === */
    setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK_A(mgr != NULL, "AudioManagerCreateIfInstance");

    struct AudioAdapterDescriptorVdi adp_desc = { .adapterName = "primary", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *adp = NULL;
    CHECK_A(mgr->LoadAdapter(mgr, &adp_desc, &adp) == 0 && adp != NULL, "LoadAdapter primary");
    if (!adp) {
        atomic_store(&sa.stop, 1);
        (void)pthread_join(sth, NULL);
        dijun_bridge_shutdown(&srv);
        rm_tree(work);
        rm_tree(sock_dir);
        return 1;
    }

    /* Wait briefly for one-shot warmup to complete and confirm call_mode back to NORMAL */
    usleep(30000);
    CHECK_A(__atomic_load_n(&srv.audio.call_mode, __ATOMIC_ACQUIRE) == DIJUN_AUDIO_MODE_NORMAL,
            "one-shot warmup completes and leaves call_mode=NORMAL");

    /* GetPortCapability: with active USB DAC in pnp_state -> advertises 64k/96k masks;
     * after USB unplug -> built-in speaker strictly <= 48kHz (BUG-AUD-1D)! */
    struct AudioPortVdi spk_port = { .dir = PORT_VDI_OUT, .portId = 0, .portName = "speaker" };
    struct AudioPortCapabilityVdi cap;
    CHECK_A(adp->GetPortCapability(adp, &spk_port, &cap) == 0, "GetPortCapability with USB DAC");
    CHECK_A((cap.sampleRateMasks & AUDIO_VDI_SAMPLE_RATE_MASK_96000) != 0u,
            "active USB DAC unlocks 96k+ mask");
    free(cap.formats); free(cap.subPorts[0].desc); free(cap.subPorts); free(cap.supportSampleFormats);

    /* Unplug USB DAC in pnp_state -> speaker strictly <=48kHz */
    struct typec_audio_probe_result r_spk;
    memset(&r_spk, 0, sizeof(r_spk));
    r_spk.usb_card_idx = -1;
    r_spk.selected_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
    r_spk.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    CHECK_A(typec_audio_publish_pnp_state(sr_c, &r_spk, DIJUN_AUDIO_ROUTE_USB_HEADSET,
                                          DIJUN_AUDIO_ROUTE_BUILTIN_MIC, 1, 3ull) == 0,
            "publish USB DAC REMOVE");
    CHECK_A(adp->GetPortCapability(adp, &spk_port, &cap) == 0, "GetPortCapability speaker-only");
    CHECK_A((cap.sampleRateMasks & AUDIO_VDI_SAMPLE_RATE_MASK_96000) == 0u &&
            (cap.sampleRateMasks & AUDIO_VDI_SAMPLE_RATE_MASK_48000) != 0u,
            "BUG-AUD-1D: built-in speaker strictly <= 48kHz");
    free(cap.formats); free(cap.subPorts[0].desc); free(cap.subPorts); free(cap.supportSampleFormats);

    /* "usb" adapter loads cleanly and creates 384kHz/S32 Bit-Perfect render stream */
    struct AudioAdapterDescriptorVdi usb_desc = { .adapterName = "usb", .ports = NULL, .portsLen = 0 };
    struct IAudioAdapterVdi *usb_adp = NULL;
    CHECK_A(mgr->LoadAdapter(mgr, &usb_desc, &usb_adp) == 0 && usb_adp != NULL, "LoadAdapter usb");
    struct AudioDeviceDescriptorVdi udev = { .portId = 0, .pins = PIN_VDI_OUT_USB_HEADSET, .desc = "Usb_Arm_Speaker_Out" };
    struct AudioSampleAttributesVdi uattr = {
        .type = AUDIO_VDI_DIRECT, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT,
        .sampleRate = 384000u, .channelCount = 2u, .frameSize = 8u
    };
    struct IAudioRenderVdi *uren = NULL;
    if (usb_adp) {
        CHECK_A(usb_adp->CreateRender(usb_adp, &udev, &uattr, &uren) == 0 && uren != NULL,
                "usb adapter CreateRender 384kHz S32LE");
    }
    if (uren) {
        CHECK_A(uren->Start(uren) == 0, "usb render Start");
        int8_t pcm384[768];
        memset(pcm384, 0, sizeof(pcm384));
        uint64_t rbytes = 0;
        CHECK_A(uren->RenderFrame(uren, pcm384, sizeof(pcm384), &rbytes) == 0 && rbytes == sizeof(pcm384),
                "usb render 384kHz RenderFrame");
        CHECK_A(uren->Stop(uren) == 0, "usb render Stop");
        CHECK_A(usb_adp->DestroyRender(usb_adp, uren) == 0, "usb DestroyRender");
    }
    if (usb_adp) {
        CHECK_A(mgr->UnloadAdapter(mgr, usb_adp) == 0, "UnloadAdapter usb");
    }

    /* Target 2 (2B): GetExtraParams zero -95 on all OHOS 7.0 queried keys + negative -ENOTSUP check */
    char kv[128];
    const char *ok_keys[] = {
        "record_algo_first_ts", "SMARTPA_LOWPOWER", "usb_dac",
        "is_support_offload", "call_status", "abs_vol"
    };
    for (size_t i = 0; i < sizeof(ok_keys) / sizeof(ok_keys[0]); ++i) {
        kv[0] = '\0';
        CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, ok_keys[i], kv, sizeof(kv)) == 0 &&
                kv[0] != '\0', "GetExtraParams '%s' succeeds (val='%s')", ok_keys[i], kv);
    }
    CHECK_A(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "totally_unknown_xyz", kv, sizeof(kv)) == -ENOTSUP,
            "unknown key still returns -ENOTSUP");

    /* R2-KILL #2 regression: UpdateAudioRoute(SPEAKER) -> CreateRender(EARPIECE) ->
     * UpdateAudioRoute(SPEAKER) MUST NOT be suppressed by stale route dedup cache! */
    struct AudioRouteNodeVdi spk_sink = {
        .portId = 0, .role = AUDIO_VDI_PORT_SINK_ROLE, .type = AUDIO_VDI_PORT_DEVICE_TYPE,
        .ext.device = { .moduleId = 0, .type = PIN_VDI_OUT_SPEAKER, .desc = "" }
    };
    struct AudioRouteVdi spk_rt = { .sources = NULL, .sourcesLen = 0, .sinks = &spk_sink, .sinksLen = 1 };
    int32_t rh_r2 = 0;
    CHECK_A(adp->UpdateAudioRoute(adp, &spk_rt, &rh_r2) == 0, "R2 seed SPEAKER route");
    CHECK_A(adp->SetPhoneCallScene(adp, 1) == 0, "SetPhoneCallScene(1) first");
    CHECK_A(adp->SetPhoneCallScene(adp, 1) == 0, "SetPhoneCallScene(1) dedup");
    struct AudioDeviceDescriptorVdi edev = { .portId = 0, .pins = PIN_VDI_OUT_EARPIECE, .desc = "Earpiece_Out" };
    struct AudioSampleAttributesVdi cattr = {
        .type = AUDIO_VDI_IN_CALL, .interleaved = true,
        .format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT,
        .sampleRate = 48000u, .channelCount = 2u, .frameSize = 4u
    };
    struct IAudioRenderVdi *cren = NULL;
    CHECK_A(adp->CreateRender(adp, &edev, &cattr, &cren) == 0 && cren != NULL, "CreateRender IN_CALL");
    if (cren) {
        CHECK_A(cren->Start(cren) == 0, "IN_CALL Start");
        CHECK_A(adp->UpdateAudioRoute(adp, &spk_rt, &rh_r2) == 0, "R2 switch EARPIECE->SPEAKER after CreateRender");
        CHECK_A(srv.audio.active_out_route == DIJUN_AUDIO_ROUTE_SPEAKER,
                "R2-KILL #2: sidecar actually switched to SPEAKER (got=%u)", srv.audio.active_out_route);
        CHECK_A(cren->TurnStandbyMode(cren) == 0, "IN_CALL TurnStandbyMode warm");
        int8_t vbuf[384];
        memset(vbuf, 0, sizeof(vbuf));
        uint64_t rb = 0;
        CHECK_A(cren->RenderFrame(cren, vbuf, sizeof(vbuf), &rb) == 0 && rb == sizeof(vbuf),
                "IN_CALL RenderFrame fast resume after standby");
        CHECK_A(adp->SetPhoneCallScene(adp, 0) == 0, "SetPhoneCallScene(0) exit call");
        CHECK_A(cren->TurnStandbyMode(cren) == 0, "NORMAL TurnStandbyMode closes backend");
        CHECK_A(adp->DestroyRender(adp, cren) == 0, "DestroyRender IN_CALL");
    }

    /* T05: 4-thread TSan concurrent call/route/GetExtraParams stress */
    pthread_t cths[4];
    struct call_stress_arg cargs[4];
    for (int i = 0; i < 4; ++i) {
        cargs[i].adp = adp;
        cargs[i].tid = i;
        CHECK_A(pthread_create(&cths[i], NULL, call_stress_worker, &cargs[i]) == 0, "spawn call stress");
    }
    for (int i = 0; i < 4; ++i) (void)pthread_join(cths[i], NULL);
    CHECK_A(adp->SetPhoneCallScene(adp, 0) == 0, "final SetPhoneCallScene(0)");

    CHECK_A(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter primary");
    atomic_store(&sa.stop, 1);
    (void)pthread_join(sth, NULL);
    dijun_bridge_shutdown(&srv);
    rm_tree(work);
    rm_tree(sock_dir);

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK_A(fd_delta == 0, "zero fd leak (delta=%d)", fd_delta);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY_R3P3_B_USB_AUDIO_CALL1 pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
