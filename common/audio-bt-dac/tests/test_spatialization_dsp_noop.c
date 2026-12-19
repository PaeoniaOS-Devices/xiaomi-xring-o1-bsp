/* SPDX-License-Identifier: Apache-2.0
 * test_spatialization_dsp_noop.c - Host 3-mode (normal / ASan+UBSan+LSan / TSan)
 * ABI, functional, NULL-safety, FD-leak, and concurrency test for
 * dijun_spatialization_dsp_noop.c (libspatialization_processing_dsp.z.so).
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/audio_hdi_effect/dijun_spatialization_dsp_noop.c"

static atomic_int g_checks = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
    atomic_fetch_add(&g_checks, 1); \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt;
}

static void *worker_thread(void *arg) {
    int tid = *(int *)arg;
    struct EffectFactory *fac = GetEffectoyFactoryLib();
    CHECK(fac != NULL);

    struct EffectInfo info = {
        .libName = (char *)"libspatialization_processing_dsp",
        .effectId = (char *)"aaaabbbb-8888-9999-6666-aabbccdd9966gg",
        .ioDirection = 0,
    };

    for (int iter = 0; iter < 64; ++iter) {
        struct EffectController *ctrl = NULL;
        CHECK(fac->CreateController(fac, &info, &ctrl) == 0);
        CHECK(ctrl != NULL);

        int8_t cmd_buf[20];
        memset(cmd_buf, (tid + iter) & 0x7F, sizeof(cmd_buf));
        int8_t reply_buf[16];
        memset(reply_buf, 0x5A, sizeof(reply_buf));
        uint32_t reply_len = 4U;

        /* Exact cmdId=6 (AUDIO_EFFECT_COMMAND_SET_PARAM, 20B) sent by AudioEffectHdiParam */
        CHECK(ctrl->SendCommand(ctrl, 6U, cmd_buf, (uint32_t)sizeof(cmd_buf), reply_buf, &reply_len) == 0);
        CHECK(reply_len == 4U);
        CHECK(reply_buf[0] == 0 && reply_buf[1] == 0 && reply_buf[2] == 0 && reply_buf[3] == 0);

        char b_id[64], b_name[64], b_lib[64], b_sup[64];
        struct EffectControllerDescriptor desc = { b_id, b_name, b_lib, b_sup };
        CHECK(ctrl->GetEffectDescriptor(ctrl, &desc) == 0);
        CHECK(strcmp(b_id, "aaaabbbb-8888-9999-6666-aabbccdd9966gg") == 0);
        CHECK(strcmp(b_lib, "libspatialization_processing_dsp") == 0);

        CHECK(fac->DestroyController(fac, ctrl) == 0);
    }
    return NULL;
}

int main(void) {
    int fd_before = count_open_fds();

    /* 1. Verify exact LP64 ABI layout against stock libeffect_model_service_1.0.z.so */
    CHECK(sizeof(struct EffectFactory) == 48U);
    CHECK(sizeof(struct EffectController) == 32U);
    CHECK(sizeof(struct EffectControllerDescriptor) == 32U);
    CHECK(offsetof(struct EffectFactory, version) == 0U);
    CHECK(offsetof(struct EffectFactory, effectLibName) == 8U);
    CHECK(offsetof(struct EffectFactory, supplier) == 16U);
    CHECK(offsetof(struct EffectFactory, CreateController) == 24U);
    CHECK(offsetof(struct EffectFactory, DestroyController) == 32U);
    CHECK(offsetof(struct EffectFactory, GetDescriptor) == 40U);
    CHECK(offsetof(struct EffectController, EffectProcess) == 0U);
    CHECK(offsetof(struct EffectController, SendCommand) == 8U);
    CHECK(offsetof(struct EffectController, GetEffectDescriptor) == 16U);
    CHECK(offsetof(struct EffectController, EffectReverse) == 24U);

    struct EffectFactory *fac = GetEffectoyFactoryLib();
    CHECK(fac != NULL);
    CHECK(fac->version == 1U);
    CHECK(strcmp(fac->effectLibName, "libspatialization_processing_dsp") == 0);
    CHECK(strcmp(fac->supplier, "dijun") == 0);
    CHECK(fac->CreateController != NULL);
    CHECK(fac->DestroyController != NULL);
    CHECK(fac->GetDescriptor != NULL);

    /* 2. Factory::GetDescriptor positive + negative controls */
    char b_id[64], b_name[64], b_lib[64], b_sup[64];
    struct EffectControllerDescriptor desc = { b_id, b_name, b_lib, b_sup };
    CHECK(fac->GetDescriptor(fac, "aaaabbbb-8888-9999-6666-aabbccdd9966gg", &desc) == 0);
    CHECK(strcmp(b_id, "aaaabbbb-8888-9999-6666-aabbccdd9966gg") == 0);
    CHECK(strcmp(b_name, "mock_effect") == 0);
    CHECK(strcmp(b_lib, "libspatialization_processing_dsp") == 0);
    CHECK(strcmp(b_sup, "dijun") == 0);
    CHECK(fac->GetDescriptor(fac, "aaaabbbb-8888-9999-6666-aabbccdd9966oo", &desc) == -1);
    CHECK(fac->GetDescriptor(NULL, "aaaabbbb-8888-9999-6666-aabbccdd9966gg", &desc) == -3);
    CHECK(fac->GetDescriptor(fac, NULL, &desc) == -3);
    CHECK(fac->GetDescriptor(fac, "aaaabbbb-8888-9999-6666-aabbccdd9966gg", NULL) == -3);
    struct EffectControllerDescriptor bad_desc = { NULL, b_name, b_lib, b_sup };
    CHECK(fac->GetDescriptor(fac, "aaaabbbb-8888-9999-6666-aabbccdd9966gg", &bad_desc) == -6);

    /* 3. Controller lifecycle, all cmdIds, EffectProcess/Reverse, NULL safety */
    struct EffectInfo info = {
        .libName = (char *)"libspatialization_processing_dsp",
        .effectId = (char *)"aaaabbbb-8888-9999-6666-aabbccdd9966gg",
        .ioDirection = 0,
    };
    struct EffectController *ctrl = NULL;
    CHECK(fac->CreateController(NULL, &info, &ctrl) == -3);
    CHECK(fac->CreateController(fac, NULL, &ctrl) == -3);
    CHECK(fac->CreateController(fac, &info, NULL) == -3);
    CHECK(fac->CreateController(fac, &info, &ctrl) == 0);
    CHECK(ctrl != NULL);

    int8_t cmd_data[20] = { 0 };
    int8_t reply_data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint32_t reply_len = 4U;
    for (uint32_t cid = 0U; cid <= 7U; ++cid) {
        CHECK(ctrl->SendCommand(ctrl, cid, cmd_data, 20U, reply_data, &reply_len) == 0);
    }
    CHECK(ctrl->SendCommand(ctrl, 99U, cmd_data, 20U, reply_data, &reply_len) == -3);
    CHECK(ctrl->SendCommand(NULL, 6U, cmd_data, 20U, reply_data, &reply_len) == -3);
    CHECK(ctrl->SendCommand(ctrl, 6U, NULL, 20U, reply_data, &reply_len) == -3);
    CHECK(ctrl->SendCommand(ctrl, 6U, cmd_data, 20U, NULL, &reply_len) == -3);
    CHECK(ctrl->SendCommand(ctrl, 6U, cmd_data, 20U, reply_data, NULL) == -3);

    /* 3b. Zero-length payload commands (INIT=0 / ENABLE=1 / DISABLE=2 / RESET=4) with NULL buffers */
    uint32_t zero_reply_len = 0U;
    const uint32_t zero_cmds[4] = { 0U, 1U, 2U, 4U };
    for (size_t i = 0U; i < 4U; ++i) {
        CHECK(ctrl->SendCommand(ctrl, zero_cmds[i], NULL, 0U, NULL, &zero_reply_len) == 0);
        CHECK(zero_reply_len == 0U);
        memset(reply_data, 0x3C, sizeof(reply_data));
        reply_len = 4U;
        CHECK(ctrl->SendCommand(ctrl, zero_cmds[i], NULL, 0U, reply_data, &reply_len) == 0);
        CHECK(reply_data[0] == 0 && reply_data[1] == 0 && reply_data[2] == 0 && reply_data[3] == 0);
        CHECK(reply_data[4] == 0x3C);
    }

    struct AudioEffectBuffer in_buf = { 480, 0, NULL, 0U };
    struct AudioEffectBuffer out_buf = { 480, 0, NULL, 0U };
    CHECK(ctrl->EffectProcess(ctrl, &in_buf, &out_buf) == 0);
    CHECK(ctrl->EffectProcess(ctrl, NULL, &out_buf) == -3);
    CHECK(ctrl->EffectReverse(ctrl, &in_buf, &out_buf) == 0);
    CHECK(ctrl->EffectReverse(ctrl, &in_buf, NULL) == -3);

    /* 3c. EffectProcess / EffectReverse transparent passthrough & capacity guard */
    int8_t pcm_in[32];
    int8_t pcm_out[48];
    for (size_t i = 0U; i < sizeof(pcm_in); ++i) pcm_in[i] = (int8_t)(i * 7U - 40U);
    memset(pcm_out, 0x5A, sizeof(pcm_out));
    struct AudioEffectBuffer p_in = { 8, 0x1234, pcm_in, (uint32_t)sizeof(pcm_in) };
    struct AudioEffectBuffer p_out = { 0, 0, pcm_out, (uint32_t)sizeof(pcm_out) };
    CHECK(ctrl->EffectProcess(ctrl, &p_in, &p_out) == 0);
    CHECK(p_out.dataLen == sizeof(pcm_in) && p_out.frameCount == 8 && p_out.datatag == 0x1234);
    CHECK(memcmp(pcm_out, pcm_in, sizeof(pcm_in)) == 0);
    CHECK(pcm_out[sizeof(pcm_in)] == 0x5A);

    /* Reverse passthrough */
    memset(pcm_out, 0x2B, sizeof(pcm_out));
    p_out.dataLen = (uint32_t)sizeof(pcm_out);
    p_out.frameCount = 0;
    p_out.datatag = 0;
    CHECK(ctrl->EffectReverse(ctrl, &p_in, &p_out) == 0);
    CHECK(p_out.dataLen == sizeof(pcm_in) && p_out.frameCount == 8 && p_out.datatag == 0x1234);
    CHECK(memcmp(pcm_out, pcm_in, sizeof(pcm_in)) == 0);
    CHECK(pcm_out[sizeof(pcm_in)] == 0x2B);

    /* In-place buffer (input == output) stays intact */
    int8_t pcm_inplace[32];
    memcpy(pcm_inplace, pcm_in, sizeof(pcm_in));
    struct AudioEffectBuffer p_same_in = { 8, 0, pcm_inplace, (uint32_t)sizeof(pcm_inplace) };
    struct AudioEffectBuffer p_same_out = { 0, 0, pcm_inplace, (uint32_t)sizeof(pcm_inplace) };
    CHECK(ctrl->EffectProcess(ctrl, &p_same_in, &p_same_out) == 0);
    CHECK(p_same_out.dataLen == sizeof(pcm_inplace) && memcmp(pcm_inplace, pcm_in, sizeof(pcm_in)) == 0);

    /* Undersized output buffer does not overflow or clobber guard bytes */
    int8_t pcm_small[16];
    memset(pcm_small, 0x77, sizeof(pcm_small));
    struct AudioEffectBuffer p_small_out = { 0, 0, pcm_small, (uint32_t)sizeof(pcm_small) };
    CHECK(ctrl->EffectProcess(ctrl, &p_in, &p_small_out) == 0);
    CHECK(p_small_out.dataLen == sizeof(pcm_small) && pcm_small[0] == 0x77 && pcm_small[15] == 0x77);

    CHECK(ctrl->GetEffectDescriptor(ctrl, NULL) == -3);
    CHECK(ctrl->GetEffectDescriptor(ctrl, &desc) == 0);

    CHECK(fac->DestroyController(NULL, ctrl) == -3);
    CHECK(fac->DestroyController(fac, NULL) == -3);
    CHECK(fac->DestroyController(fac, ctrl) == 0);

    /* 4. Multi-threaded TSan stress test (8 threads x 64 iterations) */
    pthread_t th[8];
    int tids[8];
    for (int i = 0; i < 8; ++i) {
        tids[i] = i;
        CHECK(pthread_create(&th[i], NULL, worker_thread, &tids[i]) == 0);
    }
    for (int i = 0; i < 8; ++i) {
        CHECK(pthread_join(th[i], NULL) == 0);
    }

    int fd_after = count_open_fds();
    CHECK(fd_before == fd_after);

    printf("SPATIAL_DSP_NOOP_TEST_PASS checks=%d fd_before=%d fd_after=%d\n",
           atomic_load(&g_checks), fd_before, fd_after);
    return 0;
}
