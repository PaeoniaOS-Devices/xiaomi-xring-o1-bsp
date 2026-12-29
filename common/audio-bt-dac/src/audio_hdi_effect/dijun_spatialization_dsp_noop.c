/* SPDX-License-Identifier: Apache-2.0
 * dijun_spatialization_dsp_noop.c - Independent Audio Effect HDI v1.0 drop-in
 * replacement for vendor:/vendor/lib64/libspatialization_processing_dsp.z.so.
 *
 * Background (XRING O1 / dijun):
 *   HarmonyOS audio_server (libaudio_effect.z.so AudioEffectHdiParam) unconditionally
 *   creates and sends cmdId=6 (AUDIO_EFFECT_COMMAND_SET_PARAM, 20 B) to HDI effectId
 *   "aaaabbbb-8888-9999-6666-aabbccdd9966gg" ("libspatialization_processing_dsp")
 *   independently of audio_effect_config.xml. Stock Kirin libspatialization_processing_dsp.z.so
 *   invokes Kirin-only GetDspItef() and emits 354+ "soc hifi is not available" /
 *   "Set bypass fail" / "SendCommand failed, ret=-1" errors per boot because XRING O1
 *   implements BT spatial audio & head-tracking in userspace Sidecar (spatializer.v1 +
 *   headtracker.v1) and speaker SmartPA + SpatialDap spatial audio effect on separate libraries
 *   (libspeaker_processing_dsp.z.so / libswdapaidl.so).
 *
 * This independent C11 plugin implements the exact OpenHarmony EffectFactory /
 * EffectController C ABI (verified against libeffect_model_service_1.0.z.so,
 * libmock_effect_lib.z.so, and stock libspatialization_processing_dsp.z.so),
 * accepts HDI state commands cleanly with HDF_SUCCESS (0), zero Kirin DSP calls,
 * zero HiLog spam, and zero impact on SmartPA, SpatialDap spatial audio effect, or BT spatial/head-tracking.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DIJUN_HDF_SUCCESS            0
#define DIJUN_HDF_FAILURE          (-1)
#define DIJUN_HDF_ERR_INVALID_PARAM (-3)
#define DIJUN_HDF_ERR_MALLOC_FAIL  (-6)

#define DIJUN_EFFECT_DESC_STR_CAP  64U
#define DIJUN_EFFECT_REPLY_MAX_CLR 4096U
#define DIJUN_EFFECT_CMD_MAX       31U

#define DIJUN_SPATIAL_DSP_EFFECT_ID   "aaaabbbb-8888-9999-6666-aabbccdd9966gg"
#define DIJUN_SPATIAL_DSP_EFFECT_NAME "mock_effect"
#define DIJUN_SPATIAL_DSP_LIB_NAME    "libspatialization_processing_dsp"
#define DIJUN_SPATIAL_DSP_SUPPLIER    "dijun"

struct EffectInfo {
    char   *libName;
    char   *effectId;
    int32_t ioDirection;
};

struct AudioEffectBuffer {
    int32_t  frameCount;
    int32_t  datatag;
    int8_t  *rawData;
    uint32_t dataLen;
};

struct EffectControllerDescriptor {
    char *effectId;
    char *effectName;
    char *libName;
    char *supplier;
};

struct EffectController {
    int32_t (*EffectProcess)(struct EffectController *self,
                             const struct AudioEffectBuffer *input,
                             struct AudioEffectBuffer *output);
    int32_t (*SendCommand)(struct EffectController *self,
                           uint32_t cmdId,
                           int8_t *cmdData,
                           uint32_t cmdDataLen,
                           int8_t *replyData,
                           uint32_t *replyDataLen);
    int32_t (*GetEffectDescriptor)(struct EffectController *self,
                                   struct EffectControllerDescriptor *desc);
    int32_t (*EffectReverse)(struct EffectController *self,
                             const struct AudioEffectBuffer *input,
                             struct AudioEffectBuffer *output);
};

struct EffectFactory {
    uint32_t version;
    char    *effectLibName;
    char    *supplier;
    int32_t (*CreateController)(struct EffectFactory *self,
                                const struct EffectInfo *info,
                                struct EffectController **handle);
    int32_t (*DestroyController)(struct EffectFactory *self,
                                 struct EffectController *handle);
    int32_t (*GetDescriptor)(struct EffectFactory *self,
                             const char *effectId,
                             struct EffectControllerDescriptor *desc);
};

#if defined(__LP64__) || defined(__aarch64__) || defined(__x86_64__)
_Static_assert(sizeof(struct EffectControllerDescriptor) == 32U,
               "EffectControllerDescriptor ABI must be 32 bytes on LP64");
_Static_assert(sizeof(struct EffectController) == 32U,
               "EffectController ABI must be 32 bytes on LP64");
_Static_assert(sizeof(struct EffectFactory) == 48U,
               "EffectFactory ABI must be 48 bytes on LP64");
_Static_assert(offsetof(struct EffectFactory, effectLibName) == 8U,
               "EffectFactory.effectLibName offset mismatch");
_Static_assert(offsetof(struct EffectFactory, CreateController) == 24U,
               "EffectFactory.CreateController offset mismatch");
_Static_assert(offsetof(struct EffectFactory, DestroyController) == 32U,
               "EffectFactory.DestroyController offset mismatch");
_Static_assert(offsetof(struct EffectFactory, GetDescriptor) == 40U,
               "EffectFactory.GetDescriptor offset mismatch");
#endif

static int32_t copy_desc_field(char *dst, const char *src) {
    if (!dst) {
        return DIJUN_HDF_ERR_MALLOC_FAIL;
    }
    if (!src) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    size_t len = strlen(src);
    if (len >= DIJUN_EFFECT_DESC_STR_CAP) {
        return DIJUN_HDF_FAILURE;
    }
    memcpy(dst, src, len + 1U);
    return DIJUN_HDF_SUCCESS;
}

static int32_t fill_descriptor(struct EffectControllerDescriptor *desc) {
    if (!desc) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    int32_t rc = copy_desc_field(desc->effectId, DIJUN_SPATIAL_DSP_EFFECT_ID);
    if (rc != DIJUN_HDF_SUCCESS) {
        return rc;
    }
    rc = copy_desc_field(desc->effectName, DIJUN_SPATIAL_DSP_EFFECT_NAME);
    if (rc != DIJUN_HDF_SUCCESS) {
        return rc;
    }
    rc = copy_desc_field(desc->libName, DIJUN_SPATIAL_DSP_LIB_NAME);
    if (rc != DIJUN_HDF_SUCCESS) {
        return rc;
    }
    return copy_desc_field(desc->supplier, DIJUN_SPATIAL_DSP_SUPPLIER);
}

static int32_t dijun_noop_passthrough(struct EffectController *self,
                                      const struct AudioEffectBuffer *input,
                                      struct AudioEffectBuffer *output) {
    if (!self || !input || !output) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    if (input->rawData && output->rawData && input->dataLen > 0U &&
        output->dataLen >= input->dataLen) {
        if (output->rawData != input->rawData) {
            memmove(output->rawData, input->rawData, input->dataLen);
        }
        output->dataLen = input->dataLen;
        output->frameCount = input->frameCount;
        output->datatag = input->datatag;
    }
    return DIJUN_HDF_SUCCESS;
}

static int32_t dijun_noop_effect_process(struct EffectController *self,
                                         const struct AudioEffectBuffer *input,
                                         struct AudioEffectBuffer *output) {
    return dijun_noop_passthrough(self, input, output);
}

static int32_t dijun_noop_effect_reverse(struct EffectController *self,
                                         const struct AudioEffectBuffer *input,
                                         struct AudioEffectBuffer *output) {
    return dijun_noop_passthrough(self, input, output);
}

static int32_t dijun_noop_send_command(struct EffectController *self,
                                       uint32_t cmdId,
                                       int8_t *cmdData,
                                       uint32_t cmdDataLen,
                                       int8_t *replyData,
                                       uint32_t *replyDataLen) {
    if (!self || !replyDataLen) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    if (cmdId > DIJUN_EFFECT_CMD_MAX) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    if (cmdDataLen > 0U && !cmdData) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    uint32_t rlen = *replyDataLen;
    if (rlen > 0U && !replyData) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    if (replyData && rlen > 0U && rlen <= DIJUN_EFFECT_REPLY_MAX_CLR) {
        memset(replyData, 0, rlen);
    }
    return DIJUN_HDF_SUCCESS;
}

static int32_t dijun_noop_ctrl_get_descriptor(struct EffectController *self,
                                              struct EffectControllerDescriptor *desc) {
    if (!self || !desc) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    return fill_descriptor(desc);
}

static int32_t dijun_noop_create_controller(struct EffectFactory *self,
                                            const struct EffectInfo *info,
                                            struct EffectController **handle) {
    if (!self || !info || !handle) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    struct EffectController *ctrl = (struct EffectController *)calloc(1U, sizeof(*ctrl));
    if (!ctrl) {
        return DIJUN_HDF_ERR_MALLOC_FAIL;
    }
    ctrl->EffectProcess = dijun_noop_effect_process;
    ctrl->SendCommand = dijun_noop_send_command;
    ctrl->GetEffectDescriptor = dijun_noop_ctrl_get_descriptor;
    ctrl->EffectReverse = dijun_noop_effect_reverse;
    *handle = ctrl;
    return DIJUN_HDF_SUCCESS;
}

static int32_t dijun_noop_destroy_controller(struct EffectFactory *self,
                                             struct EffectController *handle) {
    if (!self || !handle) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    free(handle);
    return DIJUN_HDF_SUCCESS;
}

static int32_t dijun_noop_factory_get_descriptor(struct EffectFactory *self,
                                                 const char *effectId,
                                                 struct EffectControllerDescriptor *desc) {
    if (!self || !effectId || !desc) {
        return DIJUN_HDF_ERR_INVALID_PARAM;
    }
    if (strcmp(effectId, DIJUN_SPATIAL_DSP_EFFECT_ID) != 0) {
        return DIJUN_HDF_FAILURE;
    }
    return fill_descriptor(desc);
}

static char g_dijun_spatial_lib_name[] = DIJUN_SPATIAL_DSP_LIB_NAME;
static char g_dijun_spatial_supplier[] = DIJUN_SPATIAL_DSP_SUPPLIER;

static struct EffectFactory g_dijun_spatial_factory = {
    .version = 1U,
    .effectLibName = g_dijun_spatial_lib_name,
    .supplier = g_dijun_spatial_supplier,
    .CreateController = dijun_noop_create_controller,
    .DestroyController = dijun_noop_destroy_controller,
    .GetDescriptor = dijun_noop_factory_get_descriptor,
};

/* Exact OpenHarmony Audio Effect HDI loader symbol (libeffect_model_service_1.0.z.so dlsym). */
__attribute__((visibility("default")))
struct EffectFactory *GetEffectoyFactoryLib(void) {
    return &g_dijun_spatial_factory;
}
