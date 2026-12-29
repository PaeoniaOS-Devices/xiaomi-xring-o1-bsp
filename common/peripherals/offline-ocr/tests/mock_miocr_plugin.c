/* SPDX-License-Identifier: Apache-2.0
 * mock_miocr_plugin.c - Test-only mock C-ABI OCR plugin simulating normal UTF-8
 * text recognition, JSON escaping edge chars, cooperative cancel timeout,
 * truly wedged backend for fork() SIGKILL test, and backend error return.
 * NEVER bundled into production or SEEDED images.
 */
#include "dijun_offline_ocr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct mock_ocr_ctx {
    int magic;
    uint32_t calls;
};

static const char *mock_get_version(void)
{
    return "MOCK-V0.1.40-TEST";
}

static void *mock_init(const char *cache_dir, const char *model_dir, int *out_rc)
{
    (void)cache_dir;
    (void)model_dir;
    struct mock_ocr_ctx *ctx = (struct mock_ocr_ctx *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        if (out_rc != NULL) *out_rc = -1;
        return NULL;
    }
    ctx->magic = 0x4d4f4352;
    if (out_rc != NULL) *out_rc = 0;
    return ctx;
}

static int mock_recognize(void *handle,
                          const struct dijun_ocr_image_view *img,
                          const volatile int *cancel_flag,
                          struct dijun_ocr_plugin_block *out_blocks,
                          size_t max_blocks,
                          size_t *out_count)
{
    struct mock_ocr_ctx *ctx = (struct mock_ocr_ctx *)handle;
    if (ctx == NULL || img == NULL || out_blocks == NULL || out_count == NULL || max_blocks < 2U) {
        return -1;
    }
    ctx->calls++;
    /* Trigger behaviors via first pixel marker bytes in synthetic test images */
    if (img->data[0] == 0xdeU) {
        /* Cooperative hang honoring cancel_flag */
        for (int i = 0; i < 400; ++i) {
            if (cancel_flag != NULL && __atomic_load_n(cancel_flag, __ATOMIC_ACQUIRE) != 0) {
                return -2;
            }
            usleep(10000);
        }
        return -2;
    }
    if (img->data[0] == 0xbaU) {
        /* Uncooperative hang for fork()-isolated SIGKILL timeout test */
        sleep(10);
        return -3;
    }
    if (img->data[0] == 0xeeU) {
        return -4;
    }

    memset(out_blocks, 0, 2U * sizeof(*out_blocks));
    snprintf(out_blocks[0].text, sizeof(out_blocks[0].text), "Paeonia \"OCR\" \\ %ux%u", img->width, img->height);
    out_blocks[0].confidence = 0.9850f;
    out_blocks[0].x = 4; out_blocks[0].y = 8; out_blocks[0].w = 120; out_blocks[0].h = 24;
    out_blocks[0].quad[0] = 4;   out_blocks[0].quad[1] = 8;
    out_blocks[0].quad[2] = 124; out_blocks[0].quad[3] = 8;
    out_blocks[0].quad[4] = 124; out_blocks[0].quad[5] = 32;
    out_blocks[0].quad[6] = 4;   out_blocks[0].quad[7] = 32;
    out_blocks[0].line_index = 0; out_blocks[0].paragraph_index = 0;

    snprintf(out_blocks[1].text, sizeof(out_blocks[1].text), "\xe7\xab\xaf\xe4\xbe\xa7\xe7\xa6\xbb\xe7\xba\xbf\nline2");
    out_blocks[1].confidence = 0.9325f;
    out_blocks[1].x = 4; out_blocks[1].y = 40; out_blocks[1].w = 100; out_blocks[1].h = 22;
    out_blocks[1].line_index = 1; out_blocks[1].paragraph_index = 0;
    *out_count = 2U;
    return 0;
}

static void mock_release(void *handle)
{
    free(handle);
}

static const struct dijun_ocr_plugin_api_v1 kMockApi = {
    .abi_version  = DIJUN_OCR_ABI_VERSION,
    .backend_name = "mock_miocr_capi",
    .get_version  = mock_get_version,
    .init         = mock_init,
    .recognize    = mock_recognize,
    .release      = mock_release,
};

__attribute__((visibility("default")))
const struct dijun_ocr_plugin_api_v1 *dijun_ocr_plugin_get_api_v1(void)
{
    return &kMockApi;
}
