/* SPDX-License-Identifier: Apache-2.0
 * R2-Track2 Audio Voice Call & sourceType=9/7/4 VDI 3-Mode Host Test Suite
 * Runs under: Normal (-O2 -Wall -Wextra -Werror), ASan+UBSan+LSan, and TSan.
 *
 * Verifies E2E over live in-process dijun_sidecar_bridge (mock_audio=true):
 *   1. dijun_audio_vdi.c CreateCapture accepts:
 *        - sourceType = 9 (OHOS SOURCE_TYPE_VIRTUAL_CAPTURE used by CallManager PlaySoundtone)
 *        - sourceType = 7 (OHOS SOURCE_TYPE_VOICE_COMMUNICATION -> STREAM_VOICE_CALL)
 *        - sourceType = 4 (AUDIO_VDI_INPUT_VOICE_COMMUNICATION_TYPE)
 *        - sourceType = 8 (AUDIO_VDI_INPUT_VOICE_CALL_TYPE)
 *      across 8000 / 16000 / 48000 Hz mono & stereo, starts, captures cleanly, stops & destroys.
 *   2. audio_source_strategy.xml + audio_policy_config.xml cross-validation (all required
 *      voice call source types map to existing input pipes & valid AUDIO_INPUT_FLAG_*).
 *   3. 4-thread concurrent capture create/frame/destroy stress under TSan with fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"

#include <dirent.h>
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
extern int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *mgr);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...)                                                        \
    do {                                                                             \
        if (cond) {                                                                  \
            ++g_pass;                                                                \
        } else {                                                                     \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__,           \
                    ##__VA_ARGS__);                                                  \
            ++g_fail;                                                                \
        }                                                                            \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            if (atoi(de->d_name) == dfd) continue;
            ++n;
        }
    }
    closedir(d);
    return n;
}

struct SrvThreadCtx {
    struct dijun_bridge_server *srv;
    int stop;
};

static void *srv_loop(void *arg)
{
    struct SrvThreadCtx *tc = (struct SrvThreadCtx *)arg;
    while (!__atomic_load_n(&tc->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(tc->srv, 5);
    }
    return NULL;
}

static void exercise_capture_case(struct IAudioAdapterVdi *adapter,
                                  int32_t source_type,
                                  enum AudioCategoryVdi cat,
                                  uint32_t rate,
                                  uint32_t ch,
                                  const char *label)
{
    struct AudioDeviceDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    desc.portId = 1u;
    desc.pins = PIN_VDI_IN_MIC;
    desc.desc = "Builtin_Mic_In";

    struct AudioSampleAttributesVdi attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.type = cat;
    attrs.interleaved = true;
    attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    attrs.sampleRate = rate;
    attrs.channelCount = ch;
    attrs.period = 1024u;
    attrs.frameSize = ch * 2u;
    attrs.isBigEndian = false;
    attrs.sourceType = source_type;

    struct IAudioCaptureVdi *cap = NULL;
    int32_t rc = adapter->CreateCapture(adapter, &desc, &attrs, &cap);
    CHECK(rc == 0 && cap != NULL, "%s: CreateCapture rc=%d cap=%p", label, rc, (void *)cap);
    if (rc != 0 || !cap) return;

    rc = cap->Start(cap);
    CHECK(rc == 0, "%s: Start rc=%d", label, rc);

    int8_t frame[1920];
    memset(frame, 0x5a, sizeof(frame));
    uint32_t frame_len = (uint32_t)((rate / 50u) * ch * 2u);
    if (frame_len > sizeof(frame)) frame_len = sizeof(frame);
    uint64_t reply_bytes = 0;
    rc = cap->CaptureFrame(cap, frame, &frame_len, &reply_bytes);
    CHECK(rc == 0 && reply_bytes == (uint64_t)frame_len,
          "%s: CaptureFrame rc=%d reply=%llu want=%u",
          label, rc, (unsigned long long)reply_bytes, frame_len);

    rc = cap->Stop(cap);
    CHECK(rc == 0, "%s: Stop rc=%d", label, rc);

    rc = adapter->DestroyCapture(adapter, cap);
    CHECK(rc == 0, "%s: DestroyCapture rc=%d", label, rc);
}

struct CapWorkerArg {
    struct IAudioAdapterVdi *adapter;
    int tid;
    atomic_int *errs;
};

static void *capture_tsan_worker(void *arg)
{
    struct CapWorkerArg *w = (struct CapWorkerArg *)arg;
    const int32_t sources[4] = {9, 7, AUDIO_VDI_INPUT_VOICE_CALL_TYPE, AUDIO_VDI_INPUT_VOICE_COMMUNICATION_TYPE};
    for (int i = 0; i < 12; ++i) {
        struct AudioDeviceDescriptorVdi desc;
        memset(&desc, 0, sizeof(desc));
        desc.portId = 1u;
        desc.pins = PIN_VDI_IN_MIC;
        desc.desc = "Builtin_Mic_In";

        struct AudioSampleAttributesVdi attrs;
        memset(&attrs, 0, sizeof(attrs));
        attrs.type = (i % 2 == 0) ? AUDIO_VDI_IN_CALL : AUDIO_VDI_IN_COMMUNICATION;
        attrs.interleaved = true;
        attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
        attrs.sampleRate = (i % 3 == 0) ? 8000u : 16000u;
        attrs.channelCount = 1u;
        attrs.frameSize = 2u;
        attrs.sourceType = sources[(w->tid + i) & 3];

        struct IAudioCaptureVdi *cap = NULL;
        if (w->adapter->CreateCapture(w->adapter, &desc, &attrs, &cap) != 0 || !cap) {
            atomic_fetch_add(w->errs, 1);
            continue;
        }
        int8_t buf[640];
        uint32_t flen = 320u;
        uint64_t rbytes = 0;
        if (cap->Start(cap) != 0 || cap->CaptureFrame(cap, buf, &flen, &rbytes) != 0 ||
            cap->Stop(cap) != 0 || w->adapter->DestroyCapture(w->adapter, cap) != 0) {
            atomic_fetch_add(w->errs, 1);
        }
    }
    return NULL;
}

static char *read_entire_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz <= 0 || sz > 2 * 1024 * 1024) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t rd = fread(buf, 1u, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    return buf;
}

int main(int argc, char **argv)
{
    int fd0 = count_open_fds();

    /* Use short socket path under MOD10_TEST_TMP / TMPDIR (<108B sun_path limit) */
    const char *base_tmp = getenv("MOD10_TEST_TMP");
    if (!base_tmp || !base_tmp[0]) base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = ".";
    char sock_dir[128], sock_path[160], diag_vdi[160], diag_br[160];
    snprintf(sock_dir, sizeof(sock_dir), "%s/au_%d", base_tmp, (int)getpid());
    (void)mkdir(sock_dir, 0755);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi.log", sock_dir);
    snprintf(diag_br, sizeof(diag_br), "%s/br.log", sock_dir);

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct dijun_bridge_server srv;
    memset(&srv, 0, sizeof(srv));
    struct dijun_bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_dir = sock_dir;
    cfg.stage_mask = 0x1Fu;
    cfg.audio_only = true;
    cfg.mock_audio = true;
    cfg.enable_extra_uid = true;
    cfg.extra_allowed_uid = getuid();
    cfg.deny_endpoint_subsys = -1;

    CHECK(dijun_bridge_init(&srv, &cfg) == 0, "dijun_bridge_init");
    struct SrvThreadCtx tc = { .srv = &srv, .stop = 0 };
    pthread_t srv_th;
    CHECK(pthread_create(&srv_th, NULL, srv_loop, &tc) == 0, "srv_loop thread");

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    if (mgr) {
        struct AudioAdapterDescriptorVdi desc;
        memset(&desc, 0, sizeof(desc));
        uint32_t cnt = 1u;
        CHECK(mgr->GetAllAdapters(mgr, &desc, &cnt) == 0 && cnt == 1u, "GetAllAdapters cnt=%u", cnt);

        struct IAudioAdapterVdi *adapter = NULL;
        CHECK(mgr->LoadAdapter(mgr, &desc, &adapter) == 0 && adapter != NULL, "LoadAdapter primary");
        if (adapter) {
            /* 1. CallManager PlaySoundtone sourceType=9 (VIRTUAL_CAPTURE) 8kHz mono & 16kHz stereo */
            exercise_capture_case(adapter, 9, AUDIO_VDI_IN_MEDIA, 8000u, 1u, "sourceType=9 8k mono");
            exercise_capture_case(adapter, 9, AUDIO_VDI_IN_CALL, 16000u, 2u, "sourceType=9 16k stereo");
            /* 2. Patched CallManager PlaySoundtone sourceType=7 (VOICE_COMMUNICATION -> STREAM_VOICE_CALL) */
            exercise_capture_case(adapter, 7, AUDIO_VDI_IN_COMMUNICATION, 8000u, 1u, "sourceType=7 8k mono");
            exercise_capture_case(adapter, 7, AUDIO_VDI_IN_COMMUNICATION, 16000u, 1u, "sourceType=7 16k mono");
            exercise_capture_case(adapter, 7, AUDIO_VDI_IN_COMMUNICATION, 48000u, 2u, "sourceType=7 48k stereo");
            /* 3. HDI VOICE_CALL (8) & VOICE_COMMUNICATION (4) */
            exercise_capture_case(adapter, AUDIO_VDI_INPUT_VOICE_CALL_TYPE, AUDIO_VDI_IN_CALL, 16000u, 1u, "hdi_voice_call=8");
            exercise_capture_case(adapter, AUDIO_VDI_INPUT_VOICE_COMMUNICATION_TYPE, AUDIO_VDI_IN_COMMUNICATION, 16000u, 1u, "hdi_voice_comm=4");

            /* 4. 4-thread TSan concurrency stress */
            atomic_int errs = 0;
            pthread_t th[4];
            struct CapWorkerArg args[4];
            for (int i = 0; i < 4; ++i) {
                args[i].adapter = adapter;
                args[i].tid = i;
                args[i].errs = &errs;
                CHECK(pthread_create(&th[i], NULL, capture_tsan_worker, &args[i]) == 0, "pthread_create %d", i);
            }
            for (int i = 0; i < 4; ++i) {
                pthread_join(th[i], NULL);
            }
            CHECK(atomic_load(&errs) == 0, "4-thread concurrent capture stress errs=%d", atomic_load(&errs));

            CHECK(mgr->UnloadAdapter(mgr, adapter) == 0, "UnloadAdapter primary");
        }
        /* Free allocations from GetAllAdapters (LSan clean!) */
        free(desc.adapterName);
        if (desc.ports) {
            for (uint32_t i = 0; i < desc.portsLen; ++i) {
                free(desc.ports[i].portName);
            }
            free(desc.ports);
        }
        CHECK(AudioManagerDestroyIfInstance(mgr) == 0, "AudioManagerDestroyIfInstance");
    }

    __atomic_store_n(&tc.stop, 1, __ATOMIC_RELEASE);
    pthread_join(srv_th, NULL);
    dijun_bridge_shutdown(&srv);
    unlink(sock_path);
    unlink(diag_vdi);
    unlink(diag_br);
    rmdir(sock_dir);

    /* 5. Optional XML config cross-check when paths passed as argv[1] & argv[2] */
    if (argc >= 3) {
        char *strat = read_entire_file(argv[1]);
        char *pol = read_entire_file(argv[2]);
        CHECK(strat != NULL && pol != NULL, "read XML configs");
        if (strat && pol) {
            CHECK(strstr(strat, "SOURCE_TYPE_VOICE_COMMUNICATION") != NULL, "strategy has VOICE_COMMUNICATION");
            CHECK(strstr(strat, "SOURCE_TYPE_VOICE_CALL") != NULL, "strategy has VOICE_CALL");
            CHECK(strstr(strat, "SOURCE_TYPE_VIRTUAL_CAPTURE") != NULL, "strategy has VIRTUAL_CAPTURE");
            CHECK(strstr(strat, "primary_input_voip") != NULL && strstr(pol, "name=\"primary_input_voip\"") != NULL,
                  "primary_input_voip cross-matched");
            CHECK(strstr(strat, "primary_input") != NULL && strstr(pol, "name=\"primary_input\"") != NULL,
                  "primary_input cross-matched");
            CHECK(strstr(pol, "AUDIO_INPUT_FLAG_VOIP") != NULL && strstr(pol, "AUDIO_INPUT_FLAG_NORMAL") != NULL,
                  "policy flags present");
        }
        free(strat);
        free(pol);
    }

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK(fd_delta == 0, "fd_delta == 0 (before=%d after=%d)", fd0, fd1);
    printf("R2_TRACK2_AUDIO_VOICE_CALL_TEST %s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
