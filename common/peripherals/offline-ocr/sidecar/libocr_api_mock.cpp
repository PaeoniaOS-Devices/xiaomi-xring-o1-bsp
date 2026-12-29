/* SPDX-License-Identifier: Apache-2.0
 * libocr_api_mock.cpp - Test-only C++ mock exporting the EXACT 4 Itanium mangled
 * symbols and byte-verified struct layouts (OCRLocation 48B, ResultStruct 72B,
 * std::__ndk1::string/vector 24B) of Xiaomi odm/lib64/libocr_api.so.
 *
 * NEVER bundled into production or SEEDED images.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_miocr_abi_v1.hpp"
#include "dijun_ocr_aio.h"

#include <cstdio>
#include <cstring>
#include <unistd.h>

using dijun_miocr_abi::AbiString;
using dijun_miocr_abi::AbiVector;

namespace {

struct MockMiOcrEngine {
    uint32_t magic;
    uint32_t calls;
    char model_sha[65];
};

void *mock_create_impl(const AbiString &cache_path, const AbiString &model_path) {
    if (cache_path.empty() || model_path.empty()) {
        return nullptr;
    }
    struct dijun_ocr_aio_info info;
    if (dijun_ocr_aio_validate_file(model_path.c_str(), &info) != DIJUN_OCR_OK) {
        return nullptr;
    }
    MockMiOcrEngine *eng = new (std::nothrow) MockMiOcrEngine();
    if (eng == nullptr) return nullptr;
    eng->magic = 0x4D4F4352U;
    eng->calls = 0U;
    std::memcpy(eng->model_sha, info.sha256_hex, sizeof(eng->model_sha));
    return eng;
}

int mock_destroy_impl(void *handle) {
    if (handle == nullptr) {
        return dijun_miocr_abi::kMiOcrRcNullHandle;
    }
    MockMiOcrEngine *eng = static_cast<MockMiOcrEngine *>(handle);
    if (eng->magic != 0x4D4F4352U) {
        return dijun_miocr_abi::kMiOcrRcNullHandle;
    }
    eng->magic = 0U;
    delete eng;
    return dijun_miocr_abi::kMiOcrRcOk;
}

int mock_detect_impl(void *handle, unsigned char *data, int width, int height, int fmt,
                     AbiVector<OCRLocation> &out_locs) {
    if (handle == nullptr) {
        return dijun_miocr_abi::kMiOcrRcNullHandle;
    }
    if (fmt != dijun_miocr_abi::kMiOcrFmtGray8 && fmt != dijun_miocr_abi::kMiOcrFmtRgb888) {
        return dijun_miocr_abi::kMiOcrRcBadImageOrFmt;
    }
    if (data == nullptr || width <= 0 || height <= 0) {
        return dijun_miocr_abi::kMiOcrRcBadImageOrFmt;
    }

    MockMiOcrEngine *eng = static_cast<MockMiOcrEngine *>(handle);
    eng->calls++;

    if (data[0] == 0xBAU) {
        /* Uncooperative hang for SIGKILL + waitpid reaping test */
        sleep(10);
        return -5;
    }
    if (data[0] == 0xDEU) {
        /* Moderate delay for deadline timeout test */
        usleep(500000);
        return -6;
    }
    if (data[0] == 0xEEU) {
        return -7;
    }

    out_locs.clear();
    if (data[0] == 0x00U && width == 1 && height == 1) {
        /* Valid blank image with zero detected text lines */
        return dijun_miocr_abi::kMiOcrRcOk;
    }

    OCRLocation l0;
    const float q0[8] = { 10.0f, 12.0f, 130.0f, 12.0f, 130.0f, 36.0f, 10.0f, 36.0f };
    for (int i = 0; i < 8; ++i) {
        l0.poly.push_back(q0[i]);
        l0.box.push_back(q0[i]);
    }

    OCRLocation l1;
    const float q1[8] = { 10.0f, 44.0f, 170.0f, 44.0f, 170.0f, 68.0f, 10.0f, 68.0f };
    for (int i = 0; i < 8; ++i) {
        l1.poly.push_back(q1[i]);
        l1.box.push_back(q1[i]);
    }

    out_locs.push_back(static_cast<OCRLocation &&>(l0));
    out_locs.push_back(static_cast<OCRLocation &&>(l1));
    return dijun_miocr_abi::kMiOcrRcOk;
}

int mock_recognize_impl(void *handle, unsigned char *data, int width, int height, int fmt,
                        const AbiVector<OCRLocation> &locs, ResultStruct &out_result,
                        bool do_orientation) {
    (void)do_orientation;
    if (handle == nullptr) {
        return dijun_miocr_abi::kMiOcrRcNullHandle;
    }
    if (fmt != dijun_miocr_abi::kMiOcrFmtGray8 && fmt != dijun_miocr_abi::kMiOcrFmtRgb888) {
        return dijun_miocr_abi::kMiOcrRcBadImageOrFmt;
    }
    if (data == nullptr || width <= 0 || height <= 0) {
        return dijun_miocr_abi::kMiOcrRcBadImageOrFmt;
    }

    out_result.boxes.clear();
    out_result.scores.clear();
    out_result.texts.clear();

    if (locs.empty()) {
        return dijun_miocr_abi::kMiOcrRcOk;
    }

    /* Emit short SSO string (<=22B) AND long heap string (>22B) with UTF-8 + JSON edge chars */
    char long_line[128];
    std::snprintf(long_line, sizeof(long_line),
                  "Plan1 \"ZeroJNI\" \\ fmt=%d %dx%d", fmt, width, height);

    out_result.boxes.push_back(locs[0].box);
    out_result.scores.push_back(0.9912f);
    out_result.texts.push_back(AbiString(long_line));

    if (locs.size() >= 2U) {
        out_result.boxes.push_back(locs[1].box);
        out_result.scores.push_back(0.9450f);
        /* 18-byte UTF-8 Chinese text (short SSO <= 22B): "端侧离线识别" */
        out_result.texts.push_back(
            AbiString("\xe7\xab\xaf\xe4\xbe\xa7\xe7\xa6\xbb\xe7\xba\xbf\xe8\xaf\x86\xe5\x88\xab"));
    }
    return dijun_miocr_abi::kMiOcrRcOk;
}

} /* namespace */

#if defined(__ANDROID__)

/* On Android NDK, natural C++ mangling proves exact symbol parity with odm/lib64/libocr_api.so */
__attribute__((visibility("default")))
void *MiOCREngineCreate(const std::string &cache_path, const std::string &model_path) {
    return mock_create_impl(cache_path, model_path);
}

__attribute__((visibility("default")))
int MiOCREngineDestroy(void *handle) {
    return mock_destroy_impl(handle);
}

__attribute__((visibility("default")))
int MiOCRLineDetect(void *handle, unsigned char *data, int width, int height, int fmt,
                    std::vector<OCRLocation> &out_locs) {
    return mock_detect_impl(handle, data, width, height, fmt, out_locs);
}

__attribute__((visibility("default")))
int MiOCRRecognize(void *handle, unsigned char *data, int width, int height, int fmt,
                   const std::vector<OCRLocation> &locs, ResultStruct &out_result,
                   bool do_orientation) {
    return mock_recognize_impl(handle, data, width, height, fmt, locs, out_result, do_orientation);
}

#else

/* On Linux host, export exact Android NDK Itanium mangled names with 24B ABI structs */
extern "C" {

__attribute__((visibility("default")))
void *dijun_mock_create(const AbiString &cache_path, const AbiString &model_path)
    asm("_Z17MiOCREngineCreateRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_");

__attribute__((visibility("default")))
int dijun_mock_destroy(void *handle)
    asm("_Z18MiOCREngineDestroyPv");

__attribute__((visibility("default")))
int dijun_mock_detect(void *handle, unsigned char *data, int width, int height, int fmt,
                      AbiVector<OCRLocation> &out_locs)
    asm("_Z15MiOCRLineDetectPvPhiiiRNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEE");

__attribute__((visibility("default")))
int dijun_mock_recognize(void *handle, unsigned char *data, int width, int height, int fmt,
                         const AbiVector<OCRLocation> &locs, ResultStruct &out_result,
                         bool do_orientation)
    asm("_Z14MiOCRRecognizePvPhiiiRKNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEER12ResultStructb");

void *dijun_mock_create(const AbiString &cache_path, const AbiString &model_path) {
    return mock_create_impl(cache_path, model_path);
}

int dijun_mock_destroy(void *handle) {
    return mock_destroy_impl(handle);
}

int dijun_mock_detect(void *handle, unsigned char *data, int width, int height, int fmt,
                      AbiVector<OCRLocation> &out_locs) {
    return mock_detect_impl(handle, data, width, height, fmt, out_locs);
}

int dijun_mock_recognize(void *handle, unsigned char *data, int width, int height, int fmt,
                         const AbiVector<OCRLocation> &locs, ResultStruct &out_result,
                         bool do_orientation) {
    return mock_recognize_impl(handle, data, width, height, fmt, locs, out_result, do_orientation);
}

} /* extern "C" */

#endif /* __ANDROID__ */
