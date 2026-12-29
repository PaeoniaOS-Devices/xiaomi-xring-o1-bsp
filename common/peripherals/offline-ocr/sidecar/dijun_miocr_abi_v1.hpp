/* SPDX-License-Identifier: Apache-2.0
 * dijun_miocr_abi_v1.hpp - Byte-verified pure C++ ABI for Xiaomi odm/lib64/libocr_api.so.
 *
 * Provenance (read-only static disassembly, zero closed binaries bundled):
 *   Artifact : OS4.0.5.0.XODCNXM odm.img:/lib64/libocr_api.so
 *   Size     : 6,149,864 bytes
 *   SHA-256  : 541cc986d06bc3b5e8fd7d93d67f6faeca5a48e7daae3c72cd1411947fa4b499
 *   Build ID : 084f309bdb33a83574c395803fede92b51fff792
 *   Target   : ELF64 AArch64, Android API 29, NDK r25b (8937393), libc++_shared.so (std::__ndk1)
 *   Version  : "V0.1.40-240607" (.rodata VA 0xed180, logged in MiOCREngineCreate @ 0x1ced00)
 *
 * Verified exported C++ entrypoints (.dynsym):
 *   1. 0x1ceca4  _Z17MiOCREngineCreateRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_
 *      void* MiOCREngineCreate(const std::__ndk1::string& cache_path,
 *                              const std::__ndk1::string& model_path);
 *   2. 0x1d0f6c  _Z18MiOCREngineDestroyPv
 *      int   MiOCREngineDestroy(void* handle);  // 0=OK, -11=null handle
 *   3. 0x1d10e4  _Z15MiOCRLineDetectPvPhiiiRNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEE
 *      int   MiOCRLineDetect(void* handle, unsigned char* data, int w, int h, int fmt,
 *                            std::__ndk1::vector<OCRLocation>& out_locs);
 *   4. 0x1d1e5c  _Z14MiOCRRecognizePvPhiiiRKNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEER12ResultStructb
 *      int   MiOCRRecognize(void* handle, unsigned char* data, int w, int h, int fmt,
 *                           const std::__ndk1::vector<OCRLocation>& locs,
 *                           ResultStruct& out_result, bool do_orientation);
 *      (w7 bool forwarded via [sp,#0xb4] -> ocr_engine::recognize @ 0x277dec ->
 *       ocr_orientation::do_orientation @ 0x2553e8; returns in x0/w0, zero x8 NRVO)
 *
 * Verified pixel fmt values (MiOCRLineDetect @ 0x1d1130..0x1d1238, MiOCRRecognize @ 0x1d1eb0..0x1d1fb0)
 * and qemu-aarch64 live execution on real libocr_api.so + real ocr_aio:
 *   fmt == 1  -> CV_8UC1 (accepted at top gate, BUT internal ocr_recognizer/ocr_orientation
 *                calls cv::cvtColor(COLOR_RGB2GRAY=7) expecting 3 channels and throws uncaught
 *                cv::Exception / SIGABRT! Worker MUST replicate GRAY8 -> RGB888 and pass fmt=3.)
 *   fmt == 3  -> CV_8UC3 (0x10, 3-channel RGB888; verified live via qemu-aarch64 recognizing
 *                both short-SSO and long-heap >22B strings with score > 0.994)
 *   otherwise -> returns -12 (-0xc) immediately without touching image data.
 *
 * Verified struct layouts (all 64-bit little-endian libc++ ABI v1):
 *   std::__ndk1::string (24B, align 8, LSB SSO flag):
 *     short ((byte[0] & 1) == 0): size = byte[0] >> 1, data = &byte[1] (max 22 bytes + NUL)
 *     long  ((byte[0] & 1) == 1): +0x00 cap_ (LSB=1), +0x08 size_, +0x10 data_
 *   std::__ndk1::vector<T> (24B, align 8): +0x00 begin_, +0x08 end_, +0x10 end_cap_
 *   OCRLocation  (48B, align 8): +0x00 vector<float> poly, +0x18 vector<float> box
 *   ResultStruct (72B, align 8): +0x00 vector<vector<float>> boxes,
 *                                +0x18 vector<float> scores,
 *                                +0x30 vector<string> texts
 */
#ifndef DIJUN_MIOCR_ABI_V1_HPP
#define DIJUN_MIOCR_ABI_V1_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>

#if defined(__ANDROID__)
#include <string>
#include <vector>
#endif

namespace dijun_miocr_abi {

inline constexpr const char *kLibOcrApiVersion = "V0.1.40-240607";
inline constexpr const char *kLibOcrApiExpectedSha256 =
    "541cc986d06bc3b5e8fd7d93d67f6faeca5a48e7daae3c72cd1411947fa4b499";
inline constexpr const char *kOcrAioExpectedSha256 =
    "45bd9fd06a6d6d9d9096efa0482e48891cf08a2e40428e22bb3ea65855c20d70";

inline constexpr const char *kSymMiOCREngineCreate =
    "_Z17MiOCREngineCreateRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_";
inline constexpr const char *kSymMiOCREngineDestroy =
    "_Z18MiOCREngineDestroyPv";
inline constexpr const char *kSymMiOCRLineDetect =
    "_Z15MiOCRLineDetectPvPhiiiRNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEE";
inline constexpr const char *kSymMiOCRRecognize =
    "_Z14MiOCRRecognizePvPhiiiRKNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEER12ResultStructb";

inline constexpr int kMiOcrFmtGray8 = 1;
inline constexpr int kMiOcrFmtRgb888 = 3;

inline constexpr int kMiOcrRcOk = 0;
inline constexpr int kMiOcrRcNullHandle = -11;
inline constexpr int kMiOcrRcBadImageOrFmt = -12;

#if defined(__ANDROID__)

using AbiString = std::string;
template <typename T>
using AbiVector = std::vector<T>;

#else /* Linux host 3-mode harness: byte-exact libc++ ABI v1 (std::__ndk1) 24B layout */

class AbiString {
public:
    AbiString() noexcept { std::memset(raw_, 0, sizeof(raw_)); }

    AbiString(const char *s, size_t n) {
        std::memset(raw_, 0, sizeof(raw_));
        assign_bytes(s, n);
    }

    explicit AbiString(const char *s) {
        std::memset(raw_, 0, sizeof(raw_));
        if (s != nullptr) {
            assign_bytes(s, std::strlen(s));
        }
    }

    AbiString(const AbiString &other) {
        std::memset(raw_, 0, sizeof(raw_));
        assign_bytes(other.c_str(), other.size());
    }

    AbiString(AbiString &&other) noexcept {
        std::memcpy(raw_, other.raw_, sizeof(raw_));
        std::memset(other.raw_, 0, sizeof(other.raw_));
    }

    AbiString &operator=(const AbiString &other) {
        if (this != &other) {
            destroy();
            assign_bytes(other.c_str(), other.size());
        }
        return *this;
    }

    AbiString &operator=(AbiString &&other) noexcept {
        if (this != &other) {
            destroy();
            std::memcpy(raw_, other.raw_, sizeof(raw_));
            std::memset(other.raw_, 0, sizeof(other.raw_));
        }
        return *this;
    }

    ~AbiString() noexcept { destroy(); }

    bool is_long() const noexcept { return (raw_[0] & 1U) != 0U; }

    size_t size() const noexcept {
        if (!is_long()) {
            return static_cast<size_t>(raw_[0] >> 1U);
        }
        size_t sz = 0U;
        std::memcpy(&sz, raw_ + 8U, sizeof(sz));
        return sz;
    }

    bool empty() const noexcept { return size() == 0U; }

    const char *c_str() const noexcept {
        if (!is_long()) {
            return reinterpret_cast<const char *>(raw_ + 1U);
        }
        const char *p = nullptr;
        std::memcpy(&p, raw_ + 16U, sizeof(p));
        return p ? p : "";
    }

    const char *data() const noexcept { return c_str(); }

private:
    void destroy() noexcept {
        if (is_long()) {
            char *p = nullptr;
            std::memcpy(&p, raw_ + 16U, sizeof(p));
            ::operator delete(p);
        }
        std::memset(raw_, 0, sizeof(raw_));
    }

    void assign_bytes(const char *s, size_t n) {
        if (s == nullptr || n == 0U) {
            std::memset(raw_, 0, sizeof(raw_));
            return;
        }
        if (n <= 22U) {
            raw_[0] = static_cast<uint8_t>(n << 1U);
            std::memcpy(raw_ + 1U, s, n);
            raw_[1U + n] = 0U;
        } else {
            size_t cap = ((n + 16U) & ~static_cast<size_t>(15U));
            if (cap <= n) cap = n + 16U;
            char *buf = static_cast<char *>(::operator new(cap));
            std::memcpy(buf, s, n);
            buf[n] = '\0';
            size_t tagged_cap = cap | 1U;
            std::memcpy(raw_ + 0U, &tagged_cap, sizeof(tagged_cap));
            std::memcpy(raw_ + 8U, &n, sizeof(n));
            std::memcpy(raw_ + 16U, &buf, sizeof(buf));
        }
    }

    alignas(8) uint8_t raw_[24];
};

template <typename T>
class AbiVector {
public:
    AbiVector() noexcept : begin_(nullptr), end_(nullptr), end_cap_(nullptr) {}

    AbiVector(const AbiVector &other) : begin_(nullptr), end_(nullptr), end_cap_(nullptr) {
        size_t n = other.size();
        if (n > 0U) {
            reserve(n);
            for (size_t i = 0U; i < n; ++i) {
                new (end_) T(other.begin_[i]);
                ++end_;
            }
        }
    }

    AbiVector(AbiVector &&other) noexcept
        : begin_(other.begin_), end_(other.end_), end_cap_(other.end_cap_) {
        other.begin_ = nullptr;
        other.end_ = nullptr;
        other.end_cap_ = nullptr;
    }

    AbiVector &operator=(const AbiVector &other) {
        if (this != &other) {
            clear();
            size_t n = other.size();
            if (n > 0U) {
                reserve(n);
                for (size_t i = 0U; i < n; ++i) {
                    new (end_) T(other.begin_[i]);
                    ++end_;
                }
            }
        }
        return *this;
    }

    AbiVector &operator=(AbiVector &&other) noexcept {
        if (this != &other) {
            destroy_all();
            begin_ = other.begin_;
            end_ = other.end_;
            end_cap_ = other.end_cap_;
            other.begin_ = nullptr;
            other.end_ = nullptr;
            other.end_cap_ = nullptr;
        }
        return *this;
    }

    ~AbiVector() noexcept { destroy_all(); }

    size_t size() const noexcept { return static_cast<size_t>(end_ - begin_); }
    size_t capacity() const noexcept { return static_cast<size_t>(end_cap_ - begin_); }
    bool empty() const noexcept { return begin_ == end_; }
    T *data() noexcept { return begin_; }
    const T *data() const noexcept { return begin_; }
    T &operator[](size_t i) noexcept { return begin_[i]; }
    const T &operator[](size_t i) const noexcept { return begin_[i]; }
    T *begin() noexcept { return begin_; }
    T *end() noexcept { return end_; }
    const T *begin() const noexcept { return begin_; }
    const T *end() const noexcept { return end_; }

    void clear() noexcept {
        while (end_ != begin_) {
            --end_;
            end_->~T();
        }
    }

    void reserve(size_t new_cap) {
        if (new_cap <= capacity()) return;
        T *nb = static_cast<T *>(::operator new(new_cap * sizeof(T)));
        size_t n = size();
        for (size_t i = 0U; i < n; ++i) {
            new (nb + i) T(static_cast<T &&>(begin_[i]));
            begin_[i].~T();
        }
        ::operator delete(begin_);
        begin_ = nb;
        end_ = nb + n;
        end_cap_ = nb + new_cap;
    }

    void push_back(const T &v) {
        if (end_ == end_cap_) {
            size_t cap = capacity();
            reserve(cap == 0U ? 4U : cap * 2U);
        }
        new (end_) T(v);
        ++end_;
    }

    void push_back(T &&v) {
        if (end_ == end_cap_) {
            size_t cap = capacity();
            reserve(cap == 0U ? 4U : cap * 2U);
        }
        new (end_) T(static_cast<T &&>(v));
        ++end_;
    }

    void resize(size_t n) {
        size_t cur = size();
        if (n < cur) {
            while (size() > n) {
                --end_;
                end_->~T();
            }
        } else if (n > cur) {
            reserve(n);
            while (size() < n) {
                new (end_) T();
                ++end_;
            }
        }
    }

private:
    void destroy_all() noexcept {
        clear();
        ::operator delete(begin_);
        begin_ = nullptr;
        end_ = nullptr;
        end_cap_ = nullptr;
    }

    T *begin_;
    T *end_;
    T *end_cap_;
};

#endif /* __ANDROID__ */

} /* namespace dijun_miocr_abi */

/* Global-scope structs matching Itanium mangled names 11OCRLocation & 12ResultStruct */
struct OCRLocation {
    dijun_miocr_abi::AbiVector<float> poly; /* +0x00: contour polygon [x0,y0,...] */
    dijun_miocr_abi::AbiVector<float> box;  /* +0x18: minAreaRect 4-corner quad [8 floats] */
};

struct ResultStruct {
    dijun_miocr_abi::AbiVector<dijun_miocr_abi::AbiVector<float>> boxes; /* +0x00 */
    dijun_miocr_abi::AbiVector<float> scores;                            /* +0x18 */
    dijun_miocr_abi::AbiVector<dijun_miocr_abi::AbiString> texts;        /* +0x30 */
};

namespace dijun_miocr_abi {

static_assert(sizeof(AbiString) == 24U && alignof(AbiString) == 8U,
              "std::__ndk1::string ABI must be 24B align 8");
static_assert(sizeof(AbiVector<float>) == 24U && alignof(AbiVector<float>) == 8U,
              "std::__ndk1::vector<float> ABI must be 24B align 8");
static_assert(sizeof(OCRLocation) == 48U && alignof(OCRLocation) == 8U,
              "OCRLocation must be 48B (0x30) align 8");
static_assert(sizeof(ResultStruct) == 72U && alignof(ResultStruct) == 8U,
              "ResultStruct must be 72B (0x48) align 8");

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winvalid-offsetof"
#endif
static_assert(offsetof(OCRLocation, poly) == 0x00U, "OCRLocation::poly offset must be 0x00");
static_assert(offsetof(OCRLocation, box) == 0x18U, "OCRLocation::box offset must be 0x18");
static_assert(offsetof(ResultStruct, boxes) == 0x00U, "ResultStruct::boxes offset must be 0x00");
static_assert(offsetof(ResultStruct, scores) == 0x18U, "ResultStruct::scores offset must be 0x18");
static_assert(offsetof(ResultStruct, texts) == 0x30U, "ResultStruct::texts offset must be 0x30");
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

/* Function pointer typedefs matching exact libocr_api.so C++ signatures */
using MiOCREngineCreateFn = void *(*)(const AbiString &cache_path, const AbiString &model_path);
using MiOCREngineDestroyFn = int (*)(void *handle);
using MiOCRLineDetectFn = int (*)(void *handle, unsigned char *data, int width, int height,
                                  int fmt, AbiVector<OCRLocation> &out_locs);
using MiOCRRecognizeFn = int (*)(void *handle, unsigned char *data, int width, int height,
                                 int fmt, const AbiVector<OCRLocation> &locs,
                                 ResultStruct &out_result, bool do_orientation);

/* Runtime LSB-SSO bit-layout self-check matching libocr_api.so 0x1ced64..0x1cedfc */
inline bool verify_ndk1_string_sso_runtime() noexcept {
    AbiString short_s("V0.1.40-240607"); /* 14 bytes <= 22 -> short SSO */
    uint8_t s_raw[24];
    std::memcpy(s_raw, &short_s, sizeof(s_raw));
    if ((s_raw[0] & 1U) != 0U) return false;
    if ((s_raw[0] >> 1U) != 14U) return false;
    if (std::memcmp(s_raw + 1U, "V0.1.40-240607", 14U) != 0) return false;

    AbiString long_s("/odm/etc/camera/ocr_aio_long_string_abi_check"); /* 45 bytes > 22 -> long */
    uint8_t l_raw[24];
    std::memcpy(l_raw, &long_s, sizeof(l_raw));
    if ((l_raw[0] & 1U) != 1U) return false;
    size_t l_size = 0U;
    const char *l_ptr = nullptr;
    std::memcpy(&l_size, l_raw + 8U, sizeof(l_size));
    std::memcpy(&l_ptr, l_raw + 16U, sizeof(l_ptr));
    if (l_size != 45U || l_ptr == nullptr) return false;
    if (std::memcmp(l_ptr, "/odm/etc/camera/ocr_aio_long_string_abi_check", 45U) != 0) {
        return false;
    }
    return true;
}

} /* namespace dijun_miocr_abi */

#endif /* DIJUN_MIOCR_ABI_V1_HPP */
