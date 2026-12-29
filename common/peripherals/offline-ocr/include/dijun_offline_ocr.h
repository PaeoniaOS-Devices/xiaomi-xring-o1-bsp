/* SPDX-License-Identifier: Apache-2.0
 * dijun_offline_ocr.h - On-demand zero-resident offline OCR bridge & CLI ABI (B-13).
 *
 * Empirical inventory findings on dijun OS4.0.5.0 libmiocr.so:
 *   - ELF64 AArch64, Android API 29, NDK r25b (8937393), stripped, BIND_NOW
 *   - SHA-256: 7f28d5ee40472435056df3e95ef50f5c0dd78249b98934590f87abcf53eab44c
 *   - DT_NEEDED (9 Android Bionic libs): libxnn.so, liblog.so, libGLESv2.so,
 *     libEGL.so, libz.so, libdl.so, libm.so, libc++_shared.so, libc.so
 *   - Exports 12 JNI entrypoints (@@DOCDET_1.0) expecting JNIEnv* + Android
 *     Bitmap + com/xiaomi/ocr/sdk_ocr/OCRData$* classes.
 *   - Therefore OHOS musl cannot dlopen raw libmiocr.so directly; this module
 *     detects raw Android Bionic ELFs cleanly and fails closed with explicit
 *     DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED unless a SEEDED OHOS C-ABI plugin
 *     bridge (exporting dijun_ocr_plugin_get_api_v1) is deployed alongside models.
 */
#ifndef DIJUN_OFFLINE_OCR_H
#define DIJUN_OFFLINE_OCR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_OCR_ABI_VERSION          1U
#define DIJUN_OCR_PLUGIN_SYMBOL        "dijun_ocr_plugin_get_api_v1"
#define DIJUN_OCR_PLUGIN_CONFIG_SYMBOL "dijun_ocr_plugin_configure_v1"
#define DIJUN_OCR_PLUGIN_CAPS_SYMBOL   "dijun_ocr_plugin_get_caps_v1"
#define DIJUN_OCR_PLUGIN_CAP_REMOTE_MODEL (1U << 0)
#define DIJUN_OCR_MAX_DIM              4096U
#define DIJUN_OCR_MAX_PIXELS           (4096ULL * 4096ULL)
#define DIJUN_OCR_MAX_IMAGE_BYTES      (64U * 1024U * 1024U)
#define DIJUN_OCR_MAX_BLOCKS           4096U
#define DIJUN_OCR_MAX_TEXT_LEN         4096U
#define DIJUN_OCR_DEFAULT_TIMEOUT_MS   5000U
#define DIJUN_OCR_MIN_TIMEOUT_MS       50U
#define DIJUN_OCR_MAX_TIMEOUT_MS       30000U
#define DIJUN_OCR_DEFAULT_IDLE_MS      15000U
#define DIJUN_OCR_SHA256_HEX_LEN       64U
#define DIJUN_OCR_DEFAULT_LIB_PATH     "/vendor/lib64/dijun_ocr/libdijun_miocr_capi_bridge.so"
#define DIJUN_OCR_RAW_MIOCR_PATH       "/odm/lib64/libmiocr.so"
#define DIJUN_OCR_DEFAULT_MODEL_DIR    "/vendor/etc/dijun_ocr/models"
#define DIJUN_OCR_DEFAULT_CACHE_DIR    "/data/vendor/dijun/ocr_cache"
#define DIJUN_OCR_DEFAULT_SIDECAR_SOCK "/dev/unix/socket/dijun/ocr.v1"

enum dijun_ocr_err {
    DIJUN_OCR_OK                         = 0,
    DIJUN_OCR_ERR_BAD_INPUT              = -1001,
    DIJUN_OCR_ERR_DIM_LIMIT              = -1002,
    DIJUN_OCR_ERR_TIMEOUT                = -1003,
    DIJUN_OCR_ERR_MISSING_LIB            = -1004,
    DIJUN_OCR_ERR_MISSING_MODEL          = -1005,
    DIJUN_OCR_ERR_BIONIC_BRIDGE_REQUIRED = -1006,
    DIJUN_OCR_ERR_SYMBOL_MISSING         = -1007,
    DIJUN_OCR_ERR_LIB_CHECKSUM           = -1008,
    DIJUN_OCR_ERR_UNSAFE_PATH            = -1009,
    DIJUN_OCR_ERR_BACKEND_ERROR          = -1010,
    DIJUN_OCR_ERR_NOMEM                  = -1011,
    DIJUN_OCR_ERR_IO_ERROR               = -1012,
    DIJUN_OCR_ERR_BUSY                   = -1013,
};

enum dijun_ocr_pixel_format {
    DIJUN_OCR_FMT_AUTO     = 0U,
    DIJUN_OCR_FMT_RGB888   = 1U,
    DIJUN_OCR_FMT_RGBA8888 = 2U,
    DIJUN_OCR_FMT_GRAY8    = 3U,
    DIJUN_OCR_FMT_NV21     = 4U,
    DIJUN_OCR_FMT_PPM_P6   = 5U,
    DIJUN_OCR_FMT_PGM_P5   = 6U,
};

struct dijun_ocr_image_view {
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    enum dijun_ocr_pixel_format format;
    const uint8_t *data;
    size_t data_len;
};

struct dijun_ocr_text_block {
    char *text;             /* heap UTF-8 NUL-terminated */
    float confidence;       /* 0.0 .. 1.0 */
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
    int32_t quad[8];        /* x0,y0,x1,y1,x2,y2,x3,y3 */
    int32_t line_index;
    int32_t paragraph_index;
};

struct dijun_ocr_result {
    int32_t error_code;     /* enum dijun_ocr_err */
    uint32_t width;
    uint32_t height;
    enum dijun_ocr_pixel_format format;
    uint64_t elapsed_ms;
    char backend[64];
    char version[64];
    char error_detail[160];
    struct dijun_ocr_text_block *blocks;
    size_t block_count;
};

/* Clean C-ABI plugin interface implemented by a SEEDED OHOS bridge .so (or test mock) */
struct dijun_ocr_plugin_block {
    char text[256];
    float confidence;
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
    int32_t quad[8];
    int32_t line_index;
    int32_t paragraph_index;
};

struct dijun_ocr_plugin_api_v1 {
    uint32_t abi_version;   /* must equal DIJUN_OCR_ABI_VERSION */
    const char *backend_name;
    const char *(*get_version)(void);
    void *(*init)(const char *cache_dir, const char *model_dir, int *out_rc);
    int (*recognize)(void *handle,
                     const struct dijun_ocr_image_view *img,
                     const volatile int *cancel_flag,
                     struct dijun_ocr_plugin_block *out_blocks,
                     size_t max_blocks,
                     size_t *out_count);
    void (*release)(void *handle);
};

typedef const struct dijun_ocr_plugin_api_v1 *(*dijun_ocr_get_api_fn)(void);
typedef void (*dijun_ocr_plugin_configure_v1_fn)(void *handle,
                                                 uint32_t timeout_ms,
                                                 int in_isolated_pgroup);
typedef uint32_t (*dijun_ocr_plugin_get_caps_v1_fn)(void);

struct dijun_ocr_elf_probe {
    int exists;
    int is_elf64;
    int is_aarch64;
    int is_shared_obj;
    int is_android_bionic;
    int needs_libxnn;
    int needs_liblog;
    int needs_libcpp_shared;
    int has_docdet_jni;
    uint32_t needed_count;
    char sha256_hex[65];
};

struct dijun_ocr_config {
    const char *lib_path;
    const char *expected_sha256_hex; /* optional 64-hex pin */
    const char *model_dir;           /* optional; required when require_model_dir != 0 */
    const char *cache_dir;
    uint32_t timeout_ms;             /* 0 -> DIJUN_OCR_DEFAULT_TIMEOUT_MS */
    uint32_t idle_unload_ms;         /* 0 -> DIJUN_OCR_DEFAULT_IDLE_MS */
    int require_model_dir;           /* 1 = Fail-Closed if model_dir missing/empty */
    int isolate_fork;                /* 1 = run backend call in killable fork() child */
};

struct dijun_ocr_status {
    uint32_t abi_version;
    uint32_t lib_loaded;
    uint32_t unload_count;
    uint64_t request_count;
    uint64_t error_count;
    uint64_t timeout_count;
    uint64_t last_active_ms;
    uint32_t idle_unload_ms;
    uint32_t zero_cloud;
    uint32_t seeded_only;
};

struct dijun_ocr_engine;

uint32_t dijun_ocr_abi_version(void);
const char *dijun_ocr_err_name(int32_t err);
const char *dijun_ocr_fmt_name(enum dijun_ocr_pixel_format fmt);
int dijun_ocr_fmt_parse(const char *name, enum dijun_ocr_pixel_format *out_fmt);

/* Pure C11 SHA-256 helpers */
void dijun_ocr_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]);
void dijun_ocr_sha256_hex(const uint8_t digest[32], char out_hex[65]);

/* Path & image buffer validation + zero-dep PPM(P6)/PGM(P5) loader */
bool dijun_ocr_path_is_safe(const char *path);
int dijun_ocr_validate_image_view(const struct dijun_ocr_image_view *img);
int dijun_ocr_decode_pnm(const uint8_t *raw, size_t raw_len,
                         enum dijun_ocr_pixel_format hint,
                         uint8_t **out_pixels,
                         struct dijun_ocr_image_view *out_view);
int dijun_ocr_read_file_safe(const char *path, size_t max_bytes,
                             uint8_t **out_buf, size_t *out_len);

/* Read-only ELF inspector (detects raw Android Bionic libmiocr.so before dlopen) */
int dijun_ocr_probe_elf_buf(const uint8_t *buf, size_t len, struct dijun_ocr_elf_probe *out_probe);
int dijun_ocr_probe_elf(const char *lib_path, struct dijun_ocr_elf_probe *out_probe);
bool dijun_ocr_peer_uid_allowed(uint32_t uid);

/* On-demand lazy engine lifecycle (zero threads, zero boot residency, zero network) */
struct dijun_ocr_engine *dijun_ocr_engine_create(const struct dijun_ocr_config *cfg);
void dijun_ocr_engine_destroy(struct dijun_ocr_engine *eng);

int dijun_ocr_recognize_buffer(struct dijun_ocr_engine *eng,
                               const struct dijun_ocr_image_view *img,
                               struct dijun_ocr_result *out_res);
int dijun_ocr_recognize_file(struct dijun_ocr_engine *eng,
                             const char *image_path,
                             enum dijun_ocr_pixel_format fmt_hint,
                             uint32_t raw_width,
                             uint32_t raw_height,
                             struct dijun_ocr_result *out_res);

int dijun_ocr_idle_tick(struct dijun_ocr_engine *eng, uint64_t now_ms);
void dijun_ocr_force_unload(struct dijun_ocr_engine *eng);
int dijun_ocr_get_status(struct dijun_ocr_engine *eng, struct dijun_ocr_status *out_st);

/* Optional idle-exit AF_UNIX server (auto-unloads & exits 0 when idle >= idle_unload_ms) */
int dijun_ocr_serve_ondemand(struct dijun_ocr_engine *eng, const char *sock_path,
                             volatile int *stop_flag);

/* JSON serialization (RFC 8259 safe escaping) & cleanup */
char *dijun_ocr_result_to_json(const struct dijun_ocr_result *res);
void dijun_ocr_result_free(struct dijun_ocr_result *res);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_OFFLINE_OCR_H */
