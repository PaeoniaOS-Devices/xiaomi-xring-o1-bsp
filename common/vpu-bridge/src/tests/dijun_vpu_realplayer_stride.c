/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_stride.c - Real-Player VPU Acceptance Case rp8
 * (--real-player, MOD03-VPU-R3P7-REALPLAYER-STRIDE-SUITE)
 *
 * Implements rp8_non128_stride_mali_oes:
 *   End-to-end non-128-aligned width hardware decode + Mali-G925 GLES OES
 *   full-frame shear/correlation + CPU mmap NV12 stride regression lock:
 *     - rp8a_aimax_1440x810:    AiMax intro H.264 NV12 (bh->stride == 1536 != 1472)
 *     - rp8b_portrait_1080x1920: Short-video portrait H.264 NV12 (bh->stride == 1152 != 1088)
 *
 * Pipeline on device:
 *   1. Allocates real BufferHandle via dijun_buffer_vdi (ConsumerSurface with
 *      USE_VIDEO_DECODER | USE_HW_TEXTURE | USE_CPU_READ | USE_MEM_DMA).
 *   2. Decodes via HW H.264 decoder (libhcodec -> OpenMAX -> dijun_vpu_bridge
 *      VC8000D zero-copy ext_pool, --strict-hw enforces vpu_irq_delta > 0).
 *   3. Wraps the exact acquired OHNativeWindowBuffer into Mali-G925 EGLImageKHR
 *      (EGL_NATIVE_BUFFER_OHOS) + GL_TEXTURE_EXTERNAL_OES -> full-resolution
 *      offscreen RGBA8888 FBO -> glReadPixels -> Pearson corr >= 0.9800 (full/
 *      top/mid/bot), vertical edge drift <= 2 px, bottom15 green == 0.000%.
 *   4. On the exact same BufferHandle, CPU-maps NV12 via OH_NativeBuffer_Map
 *      + DMA_BUF_SYNC at bh->stride and asserts Y + UV vertical edge drift <= 2 px
 *      and bottom15 zero == 0.000%.
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_realplayer_internal.h"
#include "dijun_vpu_realplayer_rp8_streams.h"

#include <dlfcn.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ============================================================================
 * Minimal Self-Contained EGL + EGLImageKHR + GLES OES Dynamic Loader
 * ============================================================================ */

typedef int32_t  RP8_EGLint;
typedef uint32_t RP8_EGLBoolean;
typedef uint32_t RP8_EGLenum;
typedef void    *RP8_EGLDisplay;
typedef void    *RP8_EGLConfig;
typedef void    *RP8_EGLSurface;
typedef void    *RP8_EGLContext;
typedef void    *RP8_EGLImageKHR;
typedef void    *RP8_EGLClientBuffer;
typedef void    *RP8_EGLNativeDisplayType;

typedef uint32_t RP8_GLenum;
typedef uint8_t  RP8_GLboolean;
typedef uint32_t RP8_GLbitfield;
typedef int32_t  RP8_GLint;
typedef int32_t  RP8_GLsizei;
typedef uint32_t RP8_GLuint;
typedef float    RP8_GLfloat;
typedef uint8_t  RP8_GLubyte;
typedef char     RP8_GLchar;

#define RP8_EGL_DEFAULT_DISPLAY        ((RP8_EGLNativeDisplayType)0)
#define RP8_EGL_NO_DISPLAY             ((RP8_EGLDisplay)0)
#define RP8_EGL_NO_CONTEXT             ((RP8_EGLContext)0)
#define RP8_EGL_NO_SURFACE             ((RP8_EGLSurface)0)
#define RP8_EGL_NO_IMAGE_KHR           ((RP8_EGLImageKHR)0)
#define RP8_EGL_NONE                   0x3038
#define RP8_EGL_RED_SIZE               0x3024
#define RP8_EGL_GREEN_SIZE             0x3023
#define RP8_EGL_BLUE_SIZE              0x3022
#define RP8_EGL_ALPHA_SIZE             0x3021
#define RP8_EGL_SURFACE_TYPE           0x3033
#define RP8_EGL_PBUFFER_BIT            0x0001
#define RP8_EGL_RENDERABLE_TYPE        0x3040
#define RP8_EGL_OPENGL_ES2_BIT         0x0004
#define RP8_EGL_OPENGL_ES3_BIT         0x0040
#define RP8_EGL_WIDTH                  0x3057
#define RP8_EGL_HEIGHT                 0x3056
#define RP8_EGL_CONTEXT_CLIENT_VERSION 0x3098
#define RP8_EGL_IMAGE_PRESERVED_KHR    0x30D2
#define RP8_EGL_NATIVE_BUFFER_OHOS     0x34E1u

#define RP8_GL_VENDOR                  0x1F00u
#define RP8_GL_RENDERER                0x1F01u
#define RP8_GL_VERSION                 0x1F02u
#define RP8_GL_COLOR_BUFFER_BIT        0x00004000u
#define RP8_GL_TRIANGLES               0x0004u
#define RP8_GL_UNSIGNED_BYTE           0x1401u
#define RP8_GL_FLOAT                   0x1406u
#define RP8_GL_RGBA                    0x1908u
#define RP8_GL_PACK_ALIGNMENT          0x0D05u
#define RP8_GL_TEXTURE_2D              0x0DE1u
#define RP8_GL_TEXTURE_EXTERNAL_OES    0x8D65u
#define RP8_GL_TEXTURE0                0x84C0u
#define RP8_GL_TEXTURE_MAG_FILTER      0x2800u
#define RP8_GL_TEXTURE_MIN_FILTER      0x2801u
#define RP8_GL_TEXTURE_WRAP_S          0x2802u
#define RP8_GL_TEXTURE_WRAP_T          0x2803u
#define RP8_GL_NEAREST                 0x2600
#define RP8_GL_CLAMP_TO_EDGE           0x812F
#define RP8_GL_ARRAY_BUFFER            0x8892u
#define RP8_GL_STATIC_DRAW             0x88E4u
#define RP8_GL_FRAGMENT_SHADER         0x8B30u
#define RP8_GL_VERTEX_SHADER           0x8B31u
#define RP8_GL_COMPILE_STATUS          0x8B81u
#define RP8_GL_LINK_STATUS             0x8B82u
#define RP8_GL_FRAMEBUFFER             0x8D40u
#define RP8_GL_COLOR_ATTACHMENT0       0x8CE0u
#define RP8_GL_FRAMEBUFFER_COMPLETE    0x8CD5u

struct rp8_egl_gles_api {
    void *dl_egl;
    void *dl_gles;
    int   ready;
    char  err[256];

    RP8_EGLDisplay  (*eglGetDisplay)(RP8_EGLNativeDisplayType);
    RP8_EGLBoolean  (*eglInitialize)(RP8_EGLDisplay, RP8_EGLint *, RP8_EGLint *);
    RP8_EGLBoolean  (*eglTerminate)(RP8_EGLDisplay);
    RP8_EGLBoolean  (*eglChooseConfig)(RP8_EGLDisplay, const RP8_EGLint *, RP8_EGLConfig *, RP8_EGLint, RP8_EGLint *);
    RP8_EGLSurface  (*eglCreatePbufferSurface)(RP8_EGLDisplay, RP8_EGLConfig, const RP8_EGLint *);
    RP8_EGLBoolean  (*eglDestroySurface)(RP8_EGLDisplay, RP8_EGLSurface);
    RP8_EGLContext  (*eglCreateContext)(RP8_EGLDisplay, RP8_EGLConfig, RP8_EGLContext, const RP8_EGLint *);
    RP8_EGLBoolean  (*eglDestroyContext)(RP8_EGLDisplay, RP8_EGLContext);
    RP8_EGLBoolean  (*eglMakeCurrent)(RP8_EGLDisplay, RP8_EGLSurface, RP8_EGLSurface, RP8_EGLContext);
    RP8_EGLBoolean  (*eglReleaseThread)(void);
    RP8_EGLint      (*eglGetError)(void);
    void           *(*eglGetProcAddress)(const char *);
    RP8_EGLImageKHR (*eglCreateImageKHR)(RP8_EGLDisplay, RP8_EGLContext, RP8_EGLenum,
                                         RP8_EGLClientBuffer, const RP8_EGLint *);
    RP8_EGLBoolean  (*eglDestroyImageKHR)(RP8_EGLDisplay, RP8_EGLImageKHR);

    const RP8_GLubyte *(*glGetString)(RP8_GLenum);
    RP8_GLenum (*glGetError)(void);
    void (*glViewport)(RP8_GLint, RP8_GLint, RP8_GLsizei, RP8_GLsizei);
    void (*glClearColor)(RP8_GLfloat, RP8_GLfloat, RP8_GLfloat, RP8_GLfloat);
    void (*glClear)(RP8_GLbitfield);
    void (*glFinish)(void);
    void (*glPixelStorei)(RP8_GLenum, RP8_GLint);
    void (*glGenTextures)(RP8_GLsizei, RP8_GLuint *);
    void (*glDeleteTextures)(RP8_GLsizei, const RP8_GLuint *);
    void (*glBindTexture)(RP8_GLenum, RP8_GLuint);
    void (*glTexParameteri)(RP8_GLenum, RP8_GLenum, RP8_GLint);
    void (*glTexImage2D)(RP8_GLenum, RP8_GLint, RP8_GLint, RP8_GLsizei, RP8_GLsizei,
                         RP8_GLint, RP8_GLenum, RP8_GLenum, const void *);
    void (*glActiveTexture)(RP8_GLenum);
    void (*glEGLImageTargetTexture2DOES)(RP8_GLenum, RP8_EGLImageKHR);
    void (*glGenFramebuffers)(RP8_GLsizei, RP8_GLuint *);
    void (*glDeleteFramebuffers)(RP8_GLsizei, const RP8_GLuint *);
    void (*glBindFramebuffer)(RP8_GLenum, RP8_GLuint);
    void (*glFramebufferTexture2D)(RP8_GLenum, RP8_GLenum, RP8_GLenum, RP8_GLuint, RP8_GLint);
    RP8_GLenum (*glCheckFramebufferStatus)(RP8_GLenum);
    void (*glReadPixels)(RP8_GLint, RP8_GLint, RP8_GLsizei, RP8_GLsizei, RP8_GLenum, RP8_GLenum, void *);
    RP8_GLuint (*glCreateShader)(RP8_GLenum);
    void (*glDeleteShader)(RP8_GLuint);
    void (*glShaderSource)(RP8_GLuint, RP8_GLsizei, const RP8_GLchar *const *, const RP8_GLint *);
    void (*glCompileShader)(RP8_GLuint);
    void (*glGetShaderiv)(RP8_GLuint, RP8_GLenum, RP8_GLint *);
    RP8_GLuint (*glCreateProgram)(void);
    void (*glDeleteProgram)(RP8_GLuint);
    void (*glAttachShader)(RP8_GLuint, RP8_GLuint);
    void (*glLinkProgram)(RP8_GLuint);
    void (*glGetProgramiv)(RP8_GLuint, RP8_GLenum, RP8_GLint *);
    void (*glUseProgram)(RP8_GLuint);
    RP8_GLint (*glGetAttribLocation)(RP8_GLuint, const RP8_GLchar *);
    RP8_GLint (*glGetUniformLocation)(RP8_GLuint, const RP8_GLchar *);
    void (*glEnableVertexAttribArray)(RP8_GLuint);
    void (*glDisableVertexAttribArray)(RP8_GLuint);
    void (*glVertexAttribPointer)(RP8_GLuint, RP8_GLint, RP8_GLenum, RP8_GLboolean, RP8_GLsizei, const void *);
    void (*glUniform1i)(RP8_GLint, RP8_GLint);
    void (*glUniformMatrix4fv)(RP8_GLint, RP8_GLsizei, RP8_GLboolean, const RP8_GLfloat *);
    void (*glDrawArrays)(RP8_GLenum, RP8_GLint, RP8_GLsizei);
    void (*glGenBuffers)(RP8_GLsizei, RP8_GLuint *);
    void (*glDeleteBuffers)(RP8_GLsizei, const RP8_GLuint *);
    void (*glBindBuffer)(RP8_GLenum, RP8_GLuint);
    void (*glBufferData)(RP8_GLenum, intptr_t, const void *, RP8_GLenum);
};

static int rp8_load_egl_gles_api(struct rp8_egl_gles_api *g)
{
    memset(g, 0, sizeof(*g));
    static const char *const k_egl[] = {
        "/system/lib64/libEGL.so",
        "/system/lib64/platformsdk/libEGL.so",
        "libEGL.so",
    };
    static const char *const k_gles[] = {
        "/system/lib64/libGLESv3.so",
        "/system/lib64/ndk/libGLESv2.so",
        "/system/lib64/libGLESv2.so",
        "libGLESv3.so",
        "libGLESv2.so",
    };

    g->dl_egl = dijun_ohos_dlopen_first(k_egl, 3u, RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE,
                                        g->err, sizeof(g->err));
    if (!g->dl_egl) return -1;

    g->dl_gles = dijun_ohos_dlopen_first(k_gles, 5u, RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE,
                                         g->err, sizeof(g->err));
    if (!g->dl_gles) return -1;

#define LOAD_E(f) do { *(void **)(&g->f) = dlsym(g->dl_egl, #f); } while (0)
    LOAD_E(eglGetDisplay);
    LOAD_E(eglInitialize);
    LOAD_E(eglTerminate);
    LOAD_E(eglChooseConfig);
    LOAD_E(eglCreatePbufferSurface);
    LOAD_E(eglDestroySurface);
    LOAD_E(eglCreateContext);
    LOAD_E(eglDestroyContext);
    LOAD_E(eglMakeCurrent);
    LOAD_E(eglReleaseThread);
    LOAD_E(eglGetError);
    LOAD_E(eglGetProcAddress);
    LOAD_E(eglCreateImageKHR);
    LOAD_E(eglDestroyImageKHR);
#undef LOAD_E

    if (!g->eglCreateImageKHR && g->eglGetProcAddress) {
        *(void **)(&g->eglCreateImageKHR) = g->eglGetProcAddress("eglCreateImageKHR");
    }
    if (!g->eglDestroyImageKHR && g->eglGetProcAddress) {
        *(void **)(&g->eglDestroyImageKHR) = g->eglGetProcAddress("eglDestroyImageKHR");
    }

    if (!g->eglGetDisplay || !g->eglInitialize || !g->eglChooseConfig ||
        !g->eglCreatePbufferSurface || !g->eglCreateContext || !g->eglMakeCurrent ||
        !g->eglCreateImageKHR || !g->eglDestroyImageKHR) {
        snprintf(g->err, sizeof(g->err), "missing_core_egl_or_eglImageKHR_symbols");
        return -1;
    }

#define LOAD_G(f) do { \
    *(void **)(&g->f) = dlsym(g->dl_gles, #f); \
    if (!g->f && g->eglGetProcAddress) *(void **)(&g->f) = g->eglGetProcAddress(#f); \
} while (0)
    LOAD_G(glGetString);
    LOAD_G(glGetError);
    LOAD_G(glViewport);
    LOAD_G(glClearColor);
    LOAD_G(glClear);
    LOAD_G(glFinish);
    LOAD_G(glPixelStorei);
    LOAD_G(glGenTextures);
    LOAD_G(glDeleteTextures);
    LOAD_G(glBindTexture);
    LOAD_G(glTexParameteri);
    LOAD_G(glTexImage2D);
    LOAD_G(glActiveTexture);
    LOAD_G(glEGLImageTargetTexture2DOES);
    LOAD_G(glGenFramebuffers);
    LOAD_G(glDeleteFramebuffers);
    LOAD_G(glBindFramebuffer);
    LOAD_G(glFramebufferTexture2D);
    LOAD_G(glCheckFramebufferStatus);
    LOAD_G(glReadPixels);
    LOAD_G(glCreateShader);
    LOAD_G(glDeleteShader);
    LOAD_G(glShaderSource);
    LOAD_G(glCompileShader);
    LOAD_G(glGetShaderiv);
    LOAD_G(glCreateProgram);
    LOAD_G(glDeleteProgram);
    LOAD_G(glAttachShader);
    LOAD_G(glLinkProgram);
    LOAD_G(glGetProgramiv);
    LOAD_G(glUseProgram);
    LOAD_G(glGetAttribLocation);
    LOAD_G(glGetUniformLocation);
    LOAD_G(glEnableVertexAttribArray);
    LOAD_G(glDisableVertexAttribArray);
    LOAD_G(glVertexAttribPointer);
    LOAD_G(glUniform1i);
    LOAD_G(glUniformMatrix4fv);
    LOAD_G(glDrawArrays);
    LOAD_G(glGenBuffers);
    LOAD_G(glDeleteBuffers);
    LOAD_G(glBindBuffer);
    LOAD_G(glBufferData);
#undef LOAD_G

    if (!g->glGenTextures || !g->glGenFramebuffers || !g->glReadPixels ||
        !g->glCreateProgram || !g->glDrawArrays || !g->glTexImage2D ||
        !g->glUniformMatrix4fv || !g->glGenBuffers ||
        !g->glEGLImageTargetTexture2DOES) {
        snprintf(g->err, sizeof(g->err), "missing_gles_or_eglImageTargetTexture2DOES_symbols");
        return -1;
    }

    g->ready = 1;
    return 0;
}

static RP8_GLuint rp8_compile_oes_program(const struct rp8_egl_gles_api *g, int es3)
{
    static const char *vs3 =
        "#version 300 es\n"
        "in vec2 aPos;\n"
        "in vec2 aTex;\n"
        "uniform mat4 uTexMatrix;\n"
        "out vec2 vUV;\n"
        "void main() {\n"
        "  vUV = (uTexMatrix * vec4(aTex, 0.0, 1.0)).xy;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs3 =
        "#version 300 es\n"
        "#extension GL_OES_EGL_image_external_essl3 : require\n"
        "precision mediump float;\n"
        "uniform samplerExternalOES uTex;\n"
        "in vec2 vUV;\n"
        "out vec4 fragColor;\n"
        "void main() {\n"
        "  fragColor = texture(uTex, vUV);\n"
        "}\n";
    static const char *vs1 =
        "attribute vec2 aPos;\n"
        "attribute vec2 aTex;\n"
        "uniform mat4 uTexMatrix;\n"
        "varying vec2 vUV;\n"
        "void main() {\n"
        "  vUV = (uTexMatrix * vec4(aTex, 0.0, 1.0)).xy;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs1 =
        "#extension GL_OES_EGL_image_external : require\n"
        "precision mediump float;\n"
        "uniform samplerExternalOES uTex;\n"
        "varying vec2 vUV;\n"
        "void main() {\n"
        "  gl_FragColor = texture2D(uTex, vUV);\n"
        "}\n";

    const char *vsrc = es3 ? vs3 : vs1;
    const char *fsrc = es3 ? fs3 : fs1;
    RP8_GLuint vs = g->glCreateShader(RP8_GL_VERTEX_SHADER);
    g->glShaderSource(vs, 1, &vsrc, NULL);
    g->glCompileShader(vs);
    RP8_GLint ok = 0;
    g->glGetShaderiv(vs, RP8_GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        return 0u;
    }

    RP8_GLuint fs = g->glCreateShader(RP8_GL_FRAGMENT_SHADER);
    g->glShaderSource(fs, 1, &fsrc, NULL);
    g->glCompileShader(fs);
    ok = 0;
    g->glGetShaderiv(fs, RP8_GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        g->glDeleteShader(fs);
        return 0u;
    }

    RP8_GLuint prog = g->glCreateProgram();
    g->glAttachShader(prog, vs);
    g->glAttachShader(prog, fs);
    g->glLinkProgram(prog);
    g->glDeleteShader(vs);
    g->glDeleteShader(fs);
    ok = 0;
    g->glGetProgramiv(prog, RP8_GL_LINK_STATUS, &ok);
    if (!ok) {
        g->glDeleteProgram(prog);
        return 0u;
    }
    return prog;
}

/* ============================================================================
 * Async OH_VideoDecoder Context for rp8
 * ============================================================================ */

static void rp8_make_rt_deadline(struct timespec *ts, uint32_t add_ms)
{
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

struct rp8_dec_ctx {
    const struct dijun_ohos_media_api *oh;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t     in_idx[DIJUN_RP_ASYNC_QCAP];
    OH_AVBuffer *in_buf[DIJUN_RP_ASYNC_QCAP];
    uint32_t     in_h, in_t, in_c;
    uint32_t     out_idx[DIJUN_RP_ASYNC_QCAP];
    OH_AVBuffer *out_buf[DIJUN_RP_ASYNC_QCAP];
    int64_t      out_pts[DIJUN_RP_ASYNC_QCAP];
    uint32_t     out_flags[DIJUN_RP_ASYNC_QCAP];
    int32_t      out_size[DIJUN_RP_ASYNC_QCAP];
    uint32_t     out_h, out_t, out_c;
    uint32_t     surf_avail;
    uint32_t     err_cnt;
    int32_t      last_err;
    int          has_err;
    int32_t      pic_w;
    int32_t      pic_h;
    int32_t      slice_h;
};

static void rp8_on_err(OH_AVCodec *c, int32_t err, void *ud)
{
    (void)c;
    struct rp8_dec_ctx *x = (struct rp8_dec_ctx *)ud;
    pthread_mutex_lock(&x->mu);
    x->has_err = 1;
    x->last_err = err;
    x->err_cnt++;
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp8_on_stream_chg(OH_AVCodec *c, OH_AVFormat *f, void *ud)
{
    (void)c;
    struct rp8_dec_ctx *x = (struct rp8_dec_ctx *)ud;
    if (!x || !f || !x->oh || !x->oh->format_get_int) return;
    int32_t v = 0;
    pthread_mutex_lock(&x->mu);
    if (x->oh->format_get_int(f, x->oh->key_video_pic_width, &v) && v > 0) x->pic_w = v;
    if (x->oh->format_get_int(f, x->oh->key_video_pic_height, &v) && v > 0) x->pic_h = v;
    if (x->oh->format_get_int(f, x->oh->key_video_slice_height, &v) && v > 0) x->slice_h = v;
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp8_on_need_in(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct rp8_dec_ctx *x = (struct rp8_dec_ctx *)ud;
    pthread_mutex_lock(&x->mu);
    if (x->in_c < DIJUN_RP_ASYNC_QCAP) {
        x->in_idx[x->in_t] = idx;
        x->in_buf[x->in_t] = b;
        x->in_t = (x->in_t + 1u) % DIJUN_RP_ASYNC_QCAP;
        x->in_c++;
    }
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp8_on_new_out(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct rp8_dec_ctx *x = (struct rp8_dec_ctx *)ud;
    OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
    if (b && x->oh && x->oh->buf_get_attr) (void)x->oh->buf_get_attr(b, &a);
    pthread_mutex_lock(&x->mu);
    if (x->out_c < DIJUN_RP_ASYNC_QCAP) {
        x->out_idx[x->out_t] = idx;
        x->out_buf[x->out_t] = b;
        x->out_pts[x->out_t] = a.pts;
        x->out_flags[x->out_t] = a.flags;
        x->out_size[x->out_t] = a.size;
        x->out_t = (x->out_t + 1u) % DIJUN_RP_ASYNC_QCAP;
        x->out_c++;
    }
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp8_on_frame_avail(void *ud)
{
    struct rp8_dec_ctx *x = (struct rp8_dec_ctx *)ud;
    pthread_mutex_lock(&x->mu);
    x->surf_avail++;
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

/* ============================================================================
 * Per-Subcase Non-128 Stride Runner (rp8a 1440x810 & rp8b 1080x1920)
 * ============================================================================ */

static void rp8_run_one_subcase(const struct dijun_rp_run_opts *opts,
                                const struct dijun_ohos_media_api *oh,
                                const struct rp8_egl_gles_api *g,
                                RP8_EGLDisplay dpy,
                                RP8_GLuint prog,
                                RP8_GLuint vbo,
                                const char *sub_id,
                                const char *file_name,
                                const uint8_t *embedded_bs,
                                size_t embedded_len,
                                uint32_t w, uint32_t h, uint32_t fps,
                                int32_t expected_bh_stride,
                                int32_t bad_align64_stride,
                                struct rp_subcase_result *sc)
{
    memset(sc, 0, sizeof(*sc));
    snprintf(sc->sub_id, sizeof(sc->sub_id), "%s", sub_id);
    snprintf(sc->file_name, sizeof(sc->file_name), "%s", file_name);
    sc->width = w;
    sc->height = h;
    sc->bit_depth = 8u;
    sc->stride_mode = 1;
    sc->expected_bh_stride = expected_bh_stride;
    sc->bad_align64_stride = bad_align64_stride;

    int fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_before, NULL);

    struct dijun_rp_diag_cursor dcur;
    dijun_rp_diag_cursor_begin(opts ? opts->diag_log_path : NULL, NULL, &dcur);

    OH_AVCapability *cap = oh->get_cap_by_cat(oh->mime_avc, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "no_hw_avc_decoder_cap");
        goto finish;
    }
    const char *cname = oh->cap_get_name(cap);

    /* Prefer external stream file in streams_dir; fall back to embedded identical Annex-B */
    uint8_t *file_raw = NULL;
    size_t file_len = 0u;
    const uint8_t *raw = NULL;
    size_t raw_len = 0u;
    if (opts && opts->streams_dir && opts->streams_dir[0]) {
        char bs_path[512];
        snprintf(bs_path, sizeof(bs_path), "%s/%s", opts->streams_dir, file_name);
        if (dijun_bench_read_entire_file(bs_path, &file_raw, &file_len) == 0 &&
            file_raw && file_len > 64u) {
            raw = file_raw;
            raw_len = file_len;
        }
    }
    if (!raw && embedded_bs && embedded_len > 64u) {
        raw = embedded_bs;
        raw_len = embedded_len;
    }

    struct dijun_bitstream_au_list aus;
    memset(&aus, 0, sizeof(aus));
    if (!raw || dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, fps, &aus) != 0 ||
        aus.count < 8u) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "load_or_parse_rp8_h264_failed");
        goto cleanup_mem;
    }

    /* Full-resolution offscreen RGBA8888 FBO + OES texture + readback buffer */
    RP8_GLuint fbo = 0u, fbo_tex = 0u, oes_tex = 0u;
    uint8_t *rgba_buf = (uint8_t *)calloc((size_t)w * (size_t)h * 4u, 1u);
    if (!rgba_buf) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "oom_rp8_rgba_buf");
        goto cleanup_mem;
    }

    g->glGenTextures(1, &fbo_tex);
    g->glBindTexture(RP8_GL_TEXTURE_2D, fbo_tex);
    g->glTexParameteri(RP8_GL_TEXTURE_2D, RP8_GL_TEXTURE_MIN_FILTER, RP8_GL_NEAREST);
    g->glTexParameteri(RP8_GL_TEXTURE_2D, RP8_GL_TEXTURE_MAG_FILTER, RP8_GL_NEAREST);
    g->glTexParameteri(RP8_GL_TEXTURE_2D, RP8_GL_TEXTURE_WRAP_S, RP8_GL_CLAMP_TO_EDGE);
    g->glTexParameteri(RP8_GL_TEXTURE_2D, RP8_GL_TEXTURE_WRAP_T, RP8_GL_CLAMP_TO_EDGE);
    g->glTexImage2D(RP8_GL_TEXTURE_2D, 0, (RP8_GLint)RP8_GL_RGBA, (RP8_GLsizei)w, (RP8_GLsizei)h,
                    0, RP8_GL_RGBA, RP8_GL_UNSIGNED_BYTE, NULL);
    g->glGenFramebuffers(1, &fbo);
    g->glBindFramebuffer(RP8_GL_FRAMEBUFFER, fbo);
    g->glFramebufferTexture2D(RP8_GL_FRAMEBUFFER, RP8_GL_COLOR_ATTACHMENT0,
                              RP8_GL_TEXTURE_2D, fbo_tex, 0);
    RP8_GLenum fb_st = g->glCheckFramebufferStatus(RP8_GL_FRAMEBUFFER);
    g->glBindFramebuffer(RP8_GL_FRAMEBUFFER, 0u);
    if (fb_st != RP8_GL_FRAMEBUFFER_COMPLETE) {
        char m[64];
        snprintf(m, sizeof(m), "rp8_fbo_incomplete(0x%x)", fb_st);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup_gl;
    }

    g->glGenTextures(1, &oes_tex);
    g->glActiveTexture(RP8_GL_TEXTURE0);
    g->glBindTexture(RP8_GL_TEXTURE_EXTERNAL_OES, oes_tex);
    g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_MIN_FILTER, RP8_GL_NEAREST);
    g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_MAG_FILTER, RP8_GL_NEAREST);
    g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_WRAP_S, RP8_GL_CLAMP_TO_EDGE);
    g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_WRAP_T, RP8_GL_CLAMP_TO_EDGE);
    g->glBindTexture(RP8_GL_TEXTURE_EXTERNAL_OES, 0u);

    /* Create real OH_ConsumerSurface backed by dijun_buffer_vdi with exact
     * USE_VIDEO_DECODER | USE_HW_TEXTURE | USE_CPU_READ | USE_MEM_DMA usage */
    OH_NativeImage *consumer = oh->cs_create();
    OHNativeWindow *win = NULL;
    OH_AVCodec *dec = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    struct rp8_dec_ctx x;
    memset(&x, 0, sizeof(x));
    x.oh = oh;
    pthread_mutex_init(&x.mu, NULL);
    pthread_cond_init(&x.cv, NULL);

    if (!consumer) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "cs_create_failed");
        goto cleanup_dec;
    }
    uint64_t surf_usage = DIJUN_BENCH_USAGE_VIDEO_DECODER |
                          DIJUN_BENCH_USAGE_HW_TEXTURE |
                          DIJUN_BENCH_USAGE_CPU_READ |
                          DIJUN_BENCH_USAGE_MEM_DMA;
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, (int32_t)w, (int32_t)h);
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &x, rp8_on_frame_avail };
        if (oh->ni_set_listener(consumer, l) == 0) surf_listener_ok = 1;
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, (int32_t)w, (int32_t)h);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_420_SP);
    }

    dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "vdec_create_by_name_failed");
        goto cleanup_dec;
    }
    OH_AVCodecCallback cb = { rp8_on_err, rp8_on_stream_chg, rp8_on_need_in, rp8_on_new_out };
    if (oh->vdec_register_cb(dec, cb, &x) != OH_AV_ERR_OK) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)w);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)h);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)fps);
    (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_configure_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup_dec;
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_set_surface_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup_dec;
    }
    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_start_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup_dec;
    }
    dec_started = 1;

    size_t target_frames = aus.count;
    size_t next_au = 0u;
    int eos_sent = 0, eos_received = 0;
    uint64_t dl = dijun_bench_now_ns() + 12000000000ULL;

    struct dijun_rp8_rgba_stride_metrics worst_rgba;
    struct dijun_rp8_nv12_stride_metrics worst_cpu;
    memset(&worst_rgba, 0, sizeof(worst_rgba));
    memset(&worst_cpu, 0, sizeof(worst_cpu));
    int have_rgba = 0, have_cpu = 0;
    uint32_t gl_errs = 0u;
    uint32_t egl_img_fails = 0u;

    while (!eos_received && dijun_bench_now_ns() < dl) {
        uint32_t idx = 0u, fl = 0u;
        int32_t sz = 0;
        int64_t pts_us = 0;
        OH_AVBuffer *b = NULL;
        int gi = 0, go = 0;

        pthread_mutex_lock(&x.mu);
        if (x.has_err) { pthread_mutex_unlock(&x.mu); break; }
        if (x.out_c > 0u) {
            idx = x.out_idx[x.out_h]; b = x.out_buf[x.out_h];
            pts_us = x.out_pts[x.out_h]; fl = x.out_flags[x.out_h]; sz = x.out_size[x.out_h];
            x.out_h = (x.out_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.out_c--; go = 1;
        } else if (x.in_c > 0u && !eos_sent) {
            idx = x.in_idx[x.in_h]; b = x.in_buf[x.in_h];
            x.in_h = (x.in_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.in_c--; gi = 1;
        } else {
            struct timespec ts; rp8_make_rt_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&x.cv, &x.mu, &ts);
        }
        pthread_mutex_unlock(&x.mu);

        if (gi) {
            if (next_au < target_frames) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                uint8_t *dst = oh->buf_get_addr(b);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(b) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    int64_t fpts = (int64_t)((next_au * 1000000ULL + fps / 2u) / fps);
                    OH_AVCodecBufferAttr a = {
                        fpts, (int32_t)au->length, 0,
                        au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
                    };
                    (void)oh->buf_set_attr(b, &a);
                    (void)oh->vdec_push_in_buf(dec, idx);
                    next_au++;
                }
            } else {
                OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                (void)oh->buf_set_attr(b, &a);
                (void)oh->vdec_push_in_buf(dec, idx);
                eos_sent = 1;
            }
        }

        if (go) {
            int is_eos = (fl & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
            enum dijun_oh_out_kind kind = dijun_bench_classify_oh_dec_output(
                fl, OH_AVCODEC_BUFFER_FLAGS_EOS, sz);
            if (!is_eos && kind == DIJUN_OH_OUT_FRAME) {
                if (oh->vdec_render_out_buf(dec, idx) == OH_AV_ERR_OK) {
                    sc->frames_rendered++;
                    OHNativeWindowBuffer *nwb = NULL;
                    int ffd = -1;
                    uint64_t adl = dijun_bench_now_ns() + 500000000ULL;
                    while (dijun_bench_now_ns() < adl) {
                        if (oh->ni_acquire_buf(consumer, &nwb, &ffd) == 0 && nwb) break;
                        if (ffd >= 0) {
                            if (oh->nf_close) oh->nf_close(ffd);
                            else close(ffd);
                            ffd = -1;
                        }
                        if (surf_listener_ok) {
                            pthread_mutex_lock(&x.mu);
                            if (x.surf_avail > 0u) x.surf_avail--;
                            else {
                                struct timespec ts; rp8_make_rt_deadline(&ts, 15u);
                                (void)pthread_cond_timedwait(&x.cv, &x.mu, &ts);
                            }
                            pthread_mutex_unlock(&x.mu);
                        } else {
                            struct timespec sl = { 0, 2000000L };
                            (void)nanosleep(&sl, NULL);
                        }
                    }

                    if (nwb) {
                        sc->frames_acquired++;
                        if (ffd >= 0) {
                            if (oh->nf_wait) (void)oh->nf_wait(ffd, 1000u);
                            if (oh->nf_close) oh->nf_close(ffd);
                            else close(ffd);
                        }

                        const OH_BufferHandle *bh = oh->nw_get_buf_handle ? oh->nw_get_buf_handle(nwb) : NULL;
                        OH_NativeBuffer *nb = NULL;
                        if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
                            if (!bh && oh->nb_get_buf_handle) bh = oh->nb_get_buf_handle(nb);
                        }
                        if (bh) {
                            sc->bh_width = bh->width;
                            sc->bh_height = bh->height;
                            sc->bh_stride = bh->stride;
                            sc->bh_size = bh->size;
                            sc->bh_format = bh->format;
                            sc->bh_usage = bh->usage;
                            uint64_t mod = 0ULL; uint32_t hb = 0u;
                            if (dijun_bench_extract_bh_modifier(bh, sizeof(*bh), bh->reserveFds,
                                                                bh->reserveInts, &mod, &hb) == 0) {
                                sc->bh_modifier = mod;
                            }
                        }

                        /* Analyze frames 0, 3, 6, and last frame (4 full GPU+CPU audits) */
                        uint32_t fidx = sc->frames_acquired - 1u;
                        uint32_t disp_fidx = (fps > 0u && pts_us >= 0)
                                                 ? (uint32_t)((pts_us * (int64_t)fps + 500000LL) / 1000000LL)
                                                 : fidx;
                        int should_analyze = (fidx == 0u || (fidx % 3u) == 0u ||
                                              sc->frames_acquired == target_frames) ? 1 : 0;

                        if (should_analyze && bh) {
                            /* Step A: Mali-G925 EGLImageKHR + GL_TEXTURE_EXTERNAL_OES -> Full-Res FBO */
                            RP8_EGLImageKHR eimg = g->eglCreateImageKHR(
                                dpy, RP8_EGL_NO_CONTEXT, RP8_EGL_NATIVE_BUFFER_OHOS,
                                (RP8_EGLClientBuffer)nwb, NULL);
                            if (eimg == RP8_EGL_NO_IMAGE_KHR) {
                                const RP8_EGLint iattrs[] = { RP8_EGL_IMAGE_PRESERVED_KHR, 1, RP8_EGL_NONE };
                                eimg = g->eglCreateImageKHR(
                                    dpy, RP8_EGL_NO_CONTEXT, RP8_EGL_NATIVE_BUFFER_OHOS,
                                    (RP8_EGLClientBuffer)nwb, iattrs);
                            }

                            if (eimg != RP8_EGL_NO_IMAGE_KHR) {
                                if (g->glGetError) {
                                    while (g->glGetError() != 0u) { }
                                }
                                g->glActiveTexture(RP8_GL_TEXTURE0);
                                g->glBindTexture(RP8_GL_TEXTURE_EXTERNAL_OES, oes_tex);
                                g->glEGLImageTargetTexture2DOES(RP8_GL_TEXTURE_EXTERNAL_OES, eimg);
                                g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_MIN_FILTER, RP8_GL_NEAREST);
                                g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_MAG_FILTER, RP8_GL_NEAREST);
                                g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_WRAP_S, RP8_GL_CLAMP_TO_EDGE);
                                g->glTexParameteri(RP8_GL_TEXTURE_EXTERNAL_OES, RP8_GL_TEXTURE_WRAP_T, RP8_GL_CLAMP_TO_EDGE);

                                float u_scale = (bh->width > 0 && (uint32_t)bh->width > w)
                                                    ? ((float)w / (float)bh->width) : 1.0f;
                                float v_scale = (bh->height > 0 && (uint32_t)bh->height > h)
                                                    ? ((float)h / (float)bh->height) : 1.0f;
                                float mtx[16] = {
                                    u_scale, 0.0f,    0.0f, 0.0f,
                                    0.0f,    v_scale, 0.0f, 0.0f,
                                    0.0f,    0.0f,    1.0f, 0.0f,
                                    0.0f,    0.0f,    0.0f, 1.0f
                                };

                                g->glBindFramebuffer(RP8_GL_FRAMEBUFFER, fbo);
                                g->glViewport(0, 0, (RP8_GLsizei)w, (RP8_GLsizei)h);
                                g->glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
                                g->glClear(RP8_GL_COLOR_BUFFER_BIT);
                                g->glUseProgram(prog);

                                RP8_GLint u_tex = g->glGetUniformLocation(prog, "uTex");
                                RP8_GLint u_mtx = g->glGetUniformLocation(prog, "uTexMatrix");
                                if (u_tex >= 0) g->glUniform1i(u_tex, 0);
                                if (u_mtx >= 0) g->glUniformMatrix4fv(u_mtx, 1, 0u, mtx);

                                g->glBindBuffer(RP8_GL_ARRAY_BUFFER, vbo);
                                RP8_GLint a_pos = g->glGetAttribLocation(prog, "aPos");
                                RP8_GLint a_tex = g->glGetAttribLocation(prog, "aTex");
                                if (a_pos >= 0) {
                                    g->glEnableVertexAttribArray((RP8_GLuint)a_pos);
                                    g->glVertexAttribPointer((RP8_GLuint)a_pos, 2, RP8_GL_FLOAT, 0u,
                                                             4 * (RP8_GLsizei)sizeof(float), (const void *)0);
                                }
                                if (a_tex >= 0) {
                                    g->glEnableVertexAttribArray((RP8_GLuint)a_tex);
                                    g->glVertexAttribPointer((RP8_GLuint)a_tex, 2, RP8_GL_FLOAT, 0u,
                                                             4 * (RP8_GLsizei)sizeof(float),
                                                             (const void *)(2u * sizeof(float)));
                                }
                                g->glDrawArrays(RP8_GL_TRIANGLES, 0, 6);
                                g->glFinish();
                                if (g->glPixelStorei) g->glPixelStorei(RP8_GL_PACK_ALIGNMENT, 4);
                                g->glReadPixels(0, 0, (RP8_GLsizei)w, (RP8_GLsizei)h,
                                                RP8_GL_RGBA, RP8_GL_UNSIGNED_BYTE, rgba_buf);
                                if (a_pos >= 0) g->glDisableVertexAttribArray((RP8_GLuint)a_pos);
                                if (a_tex >= 0) g->glDisableVertexAttribArray((RP8_GLuint)a_tex);
                                g->glBindBuffer(RP8_GL_ARRAY_BUFFER, 0u);
                                g->glBindFramebuffer(RP8_GL_FRAMEBUFFER, 0u);
                                g->glBindTexture(RP8_GL_TEXTURE_EXTERNAL_OES, 0u);
                                g->glFinish();
                                (void)g->eglDestroyImageKHR(dpy, eimg);

                                RP8_GLenum ge = g->glGetError ? g->glGetError() : 0u;
                                if (ge != 0u) gl_errs++;

                                struct dijun_rp8_rgba_stride_metrics rm;
                                if (dijun_rp8_analyze_rgba_stride(rgba_buf, w, h, w * 4u, 0,
                                                                  disp_fidx, &rm) == 0 && rm.valid) {
                                    if (!have_rgba) {
                                        worst_rgba = rm;
                                        have_rgba = 1;
                                    } else {
                                        if (rm.corr_full < worst_rgba.corr_full) worst_rgba.corr_full = rm.corr_full;
                                        if (rm.corr_top  < worst_rgba.corr_top)  worst_rgba.corr_top  = rm.corr_top;
                                        if (rm.corr_mid  < worst_rgba.corr_mid)  worst_rgba.corr_mid  = rm.corr_mid;
                                        if (rm.corr_bot  < worst_rgba.corr_bot)  worst_rgba.corr_bot  = rm.corr_bot;
                                        if (rm.missing_edges > worst_rgba.missing_edges)
                                            worst_rgba.missing_edges = rm.missing_edges;
                                        if (rm.max_row_drift_px > worst_rgba.max_row_drift_px)
                                            worst_rgba.max_row_drift_px = rm.max_row_drift_px;
                                        if (rm.max_exp_err_px > worst_rgba.max_exp_err_px)
                                            worst_rgba.max_exp_err_px = rm.max_exp_err_px;
                                        if (rm.bot15_green_px > worst_rgba.bot15_green_px)
                                            worst_rgba.bot15_green_px = rm.bot15_green_px;
                                        if (rm.bot15_green_pct > worst_rgba.bot15_green_pct)
                                            worst_rgba.bot15_green_pct = rm.bot15_green_pct;
                                        if (rm.bot15_black_pct > worst_rgba.bot15_black_pct)
                                            worst_rgba.bot15_black_pct = rm.bot15_black_pct;
                                    }
                                    sc->frames_analyzed++;
                                }
                            } else {
                                egl_img_fails++;
                            }

                            /* Step B: CPU mmap on the exact same BufferHandle at bh->stride */
                            if (nb && oh->nb_map) {
                                uint32_t stride_b = (bh->stride > 0) ? (uint32_t)bh->stride : w;
                                uint32_t slice_h = (bh->height > 0) ? (uint32_t)bh->height : h;
                                size_t map_len = (bh->size > 0)
                                                     ? (size_t)bh->size
                                                     : ((size_t)stride_b * (size_t)slice_h * 3u / 2u);
                                int sync_fd = rp_extract_nwb_dmabuf_fd(oh, nwb, nb);
                                void *va = NULL;
                                if (oh->nb_map(nb, &va) == 0 && va) {
                                    struct dijun_bench_lb_read_sync_guard rsg;
                                    dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, sync_fd);
                                    struct dijun_rp8_nv12_stride_metrics cm;
                                    if (dijun_rp8_analyze_nv12_cpu_stride((const uint8_t *)va, map_len,
                                                                          w, h, stride_b, slice_h,
                                                                          &cm) == 0 && cm.valid) {
                                        if (!have_cpu) {
                                            worst_cpu = cm;
                                            have_cpu = 1;
                                        } else {
                                            if (cm.y_missing_edges > worst_cpu.y_missing_edges)
                                                worst_cpu.y_missing_edges = cm.y_missing_edges;
                                            if (cm.uv_missing_edges > worst_cpu.uv_missing_edges)
                                                worst_cpu.uv_missing_edges = cm.uv_missing_edges;
                                            if (cm.y_max_row_drift_px > worst_cpu.y_max_row_drift_px)
                                                worst_cpu.y_max_row_drift_px = cm.y_max_row_drift_px;
                                            if (cm.y_max_exp_err_px > worst_cpu.y_max_exp_err_px)
                                                worst_cpu.y_max_exp_err_px = cm.y_max_exp_err_px;
                                            if (cm.uv_max_row_drift_px > worst_cpu.uv_max_row_drift_px)
                                                worst_cpu.uv_max_row_drift_px = cm.uv_max_row_drift_px;
                                            if (cm.uv_max_exp_err_px > worst_cpu.uv_max_exp_err_px)
                                                worst_cpu.uv_max_exp_err_px = cm.uv_max_exp_err_px;
                                            if (cm.uv_vert_shift_luma_px > worst_cpu.uv_vert_shift_luma_px)
                                                worst_cpu.uv_vert_shift_luma_px = cm.uv_vert_shift_luma_px;
                                            if (cm.uv_vert_edges_missing > worst_cpu.uv_vert_edges_missing)
                                                worst_cpu.uv_vert_edges_missing = cm.uv_vert_edges_missing;
                                            if (cm.uv_vert_edges_checked > worst_cpu.uv_vert_edges_checked)
                                                worst_cpu.uv_vert_edges_checked = cm.uv_vert_edges_checked;
                                            if (cm.bot15_zero_px > worst_cpu.bot15_zero_px)
                                                worst_cpu.bot15_zero_px = cm.bot15_zero_px;
                                            if (cm.bot15_zero_pct > worst_cpu.bot15_zero_pct)
                                                worst_cpu.bot15_zero_pct = cm.bot15_zero_pct;
                                        }
                                    }
                                    dijun_bench_lb_read_sync_end(&rsg);
                                    if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                                }
                            }
                            /* Borrowed OH_NativeBuffer from nb_from_nw_buf: NEVER call nb_unref */
                        }

                        (void)oh->ni_release_buf(consumer, nwb, -1);
                    }
                }
            } else {
                (void)oh->vdec_free_out_buf(dec, idx);
            }
            if (is_eos) eos_received = 1;
        }
    }

    pthread_mutex_lock(&x.mu);
    sc->async_err_count = x.err_cnt;
    sc->last_async_err = x.last_err;
    sc->desc_pic_width = x.pic_w;
    sc->desc_pic_height = x.pic_h;
    pthread_mutex_unlock(&x.mu);

    sc->gl_err_count = gl_errs + egl_img_fails;
    if (egl_img_fails > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "eglCreateImageKHR_failed=%u(err=0x%x)",
                 egl_img_fails, g->eglGetError ? g->eglGetError() : 0);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (have_rgba) {
        sc->rp8_rgba = worst_rgba;
        sc->color_corr = worst_rgba.corr_full;
        sc->bot15_green_pct = worst_rgba.bot15_green_pct;
        sc->bot15_black_pct = worst_rgba.bot15_black_pct;
    }
    if (have_cpu) {
        sc->rp8_cpu = worst_cpu;
        sc->max_bot15_zero_pct = worst_cpu.bot15_zero_pct;
    }

cleanup_dec:
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (dec && oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow: NEVER call nw_destroy */
    win = NULL;
    (void)win;
    if (consumer) {
        for (int i = 0; i < 32; i++) {
            OHNativeWindowBuffer *nwb = NULL; int ffd = -1;
            if (oh->ni_acquire_buf(consumer, &nwb, &ffd) != 0 || !nwb) {
                if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                break;
            }
            if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
            (void)oh->ni_release_buf(consumer, nwb, -1);
        }
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    pthread_cond_destroy(&x.cv);
    pthread_mutex_destroy(&x.mu);

cleanup_gl:
    if (oes_tex) g->glDeleteTextures(1, &oes_tex);
    if (fbo) g->glDeleteFramebuffers(1, &fbo);
    if (fbo_tex) g->glDeleteTextures(1, &fbo_tex);
    free(rgba_buf);

cleanup_mem:
    dijun_bench_free_au_list(&aus);
    free(file_raw);

finish:
    (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_after, NULL);
    sc->vpu_irq_delta = (sc->vpu_irq_after >= sc->vpu_irq_before)
                            ? (sc->vpu_irq_after - sc->vpu_irq_before) : 0ULL;
    struct dijun_rp_seek_diag_audit sdiag;
    dijun_rp_diag_cursor_finish_seek(&dcur, &sdiag);
    sc->diag_fatal_errors = sdiag.readable ? sdiag.fatal_error_total : 0u;
    sc->ext_pool_observed = (sdiag.readable && sdiag.hdrs_rdy_count > 0u) ? 1 : 0;

    int fd_after = dijun_bench_count_open_fds();
    sc->fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    if (sc->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "sub_fd_leak(%d)", sc->fd_delta);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }

    struct dijun_rp8_stride_gate_input gin;
    memset(&gin, 0, sizeof(gin));
    gin.width              = w;
    gin.height             = h;
    gin.expected_bh_stride = expected_bh_stride;
    gin.bad_align64_stride = bad_align64_stride;
    gin.actual_bh_stride   = sc->bh_stride;
    gin.actual_bh_height   = sc->bh_height;
    gin.actual_bh_format   = sc->bh_format;
    gin.actual_bh_modifier = sc->bh_modifier;
    gin.frames_rendered    = sc->frames_rendered;
    gin.frames_analyzed    = sc->frames_analyzed;
    gin.async_err_count    = sc->async_err_count;
    gin.gl_err_count       = sc->gl_err_count;
    gin.vpu_irq_delta      = sc->vpu_irq_delta;
    gin.diag_fatal_errors  = sc->diag_fatal_errors;
    gin.strict_hw          = (opts && opts->strict_hw) ? 1 : 0;
    gin.rgba               = sc->rp8_rgba;
    gin.cpu_nv12           = sc->rp8_cpu;

    (void)dijun_rp8_eval_stride_subcase(&gin, sc->fail_reason, sizeof(sc->fail_reason));
    sc->passed = (sc->fail_reason[0] == '\0') ? 1 : 0;
}

/* ============================================================================
 * Shared Multi-Subcase Non-128 Stride Case Runner (Case 8 & Case 9)
 * ============================================================================ */

struct rp_stride_subcase_spec {
    const char    *sub_id;
    const char    *file_name;
    const uint8_t *embedded_bs;
    size_t         embedded_len;
    uint32_t       w, h, fps;
    int32_t        exp_stride;
    int32_t        bad64_stride;
};

static void rp_run_stride_case_common(const struct dijun_rp_run_opts *opts,
                                      const struct dijun_ohos_media_api *oh,
                                      const char *case_id,
                                      const char *codec_tag,
                                      const struct rp_stride_subcase_spec *subs,
                                      uint32_t sub_count,
                                      struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->codec, sizeof(r->codec), "%s", codec_tag);
    r->stride_mode = 1;
    r->bit_depth = 8u;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);
    uint64_t t0 = dijun_bench_now_ns();

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    if (oh->get_cap_by_cat && oh->cap_get_name) {
        OH_AVCapability *avc_cap = oh->get_cap_by_cat(oh->mime_avc, false, OH_AVCODEC_CAT_HARDWARE);
        if (avc_cap) {
            const char *cname = oh->cap_get_name(avc_cap);
            if (cname) snprintf(r->component_name, sizeof(r->component_name), "%s", cname);
        }
    }

    struct rp8_egl_gles_api g;
    if (rp8_load_egl_gles_api(&g) != 0) {
        char m[192];
        snprintf(m, sizeof(m), "egl_gles_dlopen_failed(%s)", g.err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto finish;
    }

    RP8_EGLDisplay dpy = g.eglGetDisplay(RP8_EGL_DEFAULT_DISPLAY);
    RP8_EGLint maj = 0, min = 0;
    if (dpy == RP8_EGL_NO_DISPLAY || !g.eglInitialize(dpy, &maj, &min)) {
        char m[96];
        snprintf(m, sizeof(m), "eglInitialize_failed(err=0x%x)", g.eglGetError ? g.eglGetError() : 0);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        if (g.eglReleaseThread) (void)g.eglReleaseThread();
        goto finish;
    }

    int es_ver = 3;
    RP8_EGLConfig cfg = NULL;
    RP8_EGLint ncfg = 0;
    const RP8_EGLint cfg3[] = {
        RP8_EGL_SURFACE_TYPE, RP8_EGL_PBUFFER_BIT,
        RP8_EGL_RENDERABLE_TYPE, RP8_EGL_OPENGL_ES3_BIT,
        RP8_EGL_RED_SIZE, 8, RP8_EGL_GREEN_SIZE, 8, RP8_EGL_BLUE_SIZE, 8, RP8_EGL_ALPHA_SIZE, 8,
        RP8_EGL_NONE
    };
    const RP8_EGLint cfg2[] = {
        RP8_EGL_SURFACE_TYPE, RP8_EGL_PBUFFER_BIT,
        RP8_EGL_RENDERABLE_TYPE, RP8_EGL_OPENGL_ES2_BIT,
        RP8_EGL_RED_SIZE, 8, RP8_EGL_GREEN_SIZE, 8, RP8_EGL_BLUE_SIZE, 8, RP8_EGL_ALPHA_SIZE, 8,
        RP8_EGL_NONE
    };
    if (!g.eglChooseConfig(dpy, cfg3, &cfg, 1, &ncfg) || ncfg < 1) {
        es_ver = 2;
        if (!g.eglChooseConfig(dpy, cfg2, &cfg, 1, &ncfg) || ncfg < 1) {
            char m[96];
            snprintf(m, sizeof(m), "eglChooseConfig_failed(err=0x%x)", g.eglGetError ? g.eglGetError() : 0);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            if (g.eglTerminate) g.eglTerminate(dpy);
            if (g.eglReleaseThread) (void)g.eglReleaseThread();
            goto finish;
        }
    }

    const RP8_EGLint pbuf_al[] = { RP8_EGL_WIDTH, 16, RP8_EGL_HEIGHT, 16, RP8_EGL_NONE };
    RP8_EGLSurface pbuf = g.eglCreatePbufferSurface(dpy, cfg, pbuf_al);
    const RP8_EGLint ctx_al[] = { RP8_EGL_CONTEXT_CLIENT_VERSION, es_ver, RP8_EGL_NONE };
    RP8_EGLContext ctx = g.eglCreateContext(dpy, cfg, RP8_EGL_NO_CONTEXT, ctx_al);
    if (pbuf == RP8_EGL_NO_SURFACE || ctx == RP8_EGL_NO_CONTEXT ||
        !g.eglMakeCurrent(dpy, pbuf, pbuf, ctx)) {
        char m[96];
        snprintf(m, sizeof(m), "eglMakeCurrent_failed(err=0x%x)", g.eglGetError ? g.eglGetError() : 0);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        if (ctx != RP8_EGL_NO_CONTEXT && g.eglDestroyContext) g.eglDestroyContext(dpy, ctx);
        if (pbuf != RP8_EGL_NO_SURFACE && g.eglDestroySurface) g.eglDestroySurface(dpy, pbuf);
        if (g.eglTerminate) g.eglTerminate(dpy);
        if (g.eglReleaseThread) (void)g.eglReleaseThread();
        goto finish;
    }

    if (g.glGetString) {
        const char *ren = (const char *)g.glGetString(RP8_GL_RENDERER);
        const char *ven = (const char *)g.glGetString(RP8_GL_VENDOR);
        const char *ver = (const char *)g.glGetString(RP8_GL_VERSION);
        snprintf(r->gles_renderer, sizeof(r->gles_renderer), "%s", ren ? ren : "unknown");
        snprintf(r->gles_vendor, sizeof(r->gles_vendor), "%s", ven ? ven : "unknown");
        snprintf(r->gles_version, sizeof(r->gles_version), "%s", ver ? ver : "unknown");
    }

    RP8_GLuint prog = (es_ver >= 3) ? rp8_compile_oes_program(&g, 1) : 0u;
    if (!prog) prog = rp8_compile_oes_program(&g, 0);
    if (!prog) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "rp8_oes_shader_compile_failed");
        goto cleanup_egl;
    }

    const float quad_verts[24] = {
        -1.0f, -1.0f, 0.0f, 0.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
         1.0f,  1.0f, 1.0f, 1.0f
    };
    RP8_GLuint vbo = 0u;
    g.glGenBuffers(1, &vbo);
    g.glBindBuffer(RP8_GL_ARRAY_BUFFER, vbo);
    g.glBufferData(RP8_GL_ARRAY_BUFFER, (intptr_t)sizeof(quad_verts), quad_verts, RP8_GL_STATIC_DRAW);
    g.glBindBuffer(RP8_GL_ARRAY_BUFFER, 0u);

    if (sub_count > DIJUN_RP_MAX_SUBCASES) sub_count = DIJUN_RP_MAX_SUBCASES;
    r->subcase_count = sub_count;
    for (uint32_t i = 0u; i < sub_count; i++) {
        rp8_run_one_subcase(opts, oh, &g, dpy, prog, vbo,
                            subs[i].sub_id, subs[i].file_name,
                            subs[i].embedded_bs, subs[i].embedded_len,
                            subs[i].w, subs[i].h, subs[i].fps,
                            subs[i].exp_stride, subs[i].bad64_stride,
                            &r->subcases[i]);
        r->rendered_frames += r->subcases[i].frames_rendered;
        r->acquired_frames += r->subcases[i].frames_acquired;
        r->async_err_count += r->subcases[i].async_err_count;
        if (r->subcases[i].bot15_green_pct > r->max_bottom15_zero_pct) {
            r->max_bottom15_zero_pct = r->subcases[i].bot15_green_pct;
        }
        if (r->subcases[i].max_bot15_zero_pct > r->max_bottom15_zero_pct) {
            r->max_bottom15_zero_pct = r->subcases[i].max_bot15_zero_pct;
        }
        if (!r->subcases[i].passed) {
            char m[128];
            snprintf(m, sizeof(m), "%s:%s", subs[i].sub_id, r->subcases[i].fail_reason);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
    }

    g.glDeleteBuffers(1, &vbo);
    g.glDeleteProgram(prog);
cleanup_egl:
    g.eglMakeCurrent(dpy, RP8_EGL_NO_SURFACE, RP8_EGL_NO_SURFACE, RP8_EGL_NO_CONTEXT);
    if (g.eglDestroyContext) g.eglDestroyContext(dpy, ctx);
    if (g.eglDestroySurface) g.eglDestroySurface(dpy, pbuf);
    if (g.eglTerminate) g.eglTerminate(dpy);
    if (g.eglReleaseThread) (void)g.eglReleaseThread();

finish:
    r->wall_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before)
                           ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    if (opts && opts->strict_hw && r->vpu_irq_delta == 0ULL) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "strict_hw_no_vpu_irq");
    }
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;
    if (r->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
    rp_print_case_summary(r);
}

/* ============================================================================
 * Public Entrypoint: Case 8 - rp8_non128_stride_mali_oes
 * ============================================================================ */

void rp_run_case_8_non128_stride_mali_oes(const struct dijun_rp_run_opts *opts,
                                          const struct dijun_ohos_media_api *oh,
                                          struct rp_case_result *r)
{
    const struct rp_stride_subcase_spec subs[2] = {
        {
            "rp8a_aimax_1440x810",
            "rp8a_aimax_1440x810_h264.h264",
            k_dijun_rp8a_1440x810_h264,
            sizeof(k_dijun_rp8a_1440x810_h264),
            DIJUN_RP8A_WIDTH, DIJUN_RP8A_HEIGHT, DIJUN_RP8A_FPS,
            (int32_t)DIJUN_RP8A_STRIDE, (int32_t)DIJUN_RP8A_BAD64,
        },
        {
            "rp8b_portrait_1080x1920",
            "rp8b_portrait_1080x1920_h264.h264",
            k_dijun_rp8b_1080x1920_h264,
            sizeof(k_dijun_rp8b_1080x1920_h264),
            DIJUN_RP8B_WIDTH, DIJUN_RP8B_HEIGHT, DIJUN_RP8B_FPS,
            (int32_t)DIJUN_RP8B_STRIDE, (int32_t)DIJUN_RP8B_BAD64,
        },
    };
    rp_run_stride_case_common(opts, oh, "rp8_non128_stride_mali_oes", "h264_non128", subs, 2u, r);
}

/* ============================================================================
 * Public Entrypoint: Case 9 - rp9_ultrawide_lolm_3360x1440_1680x720 (NEW-P)
 * ============================================================================ */

void rp_run_case_9_ultrawide_lolm(const struct dijun_rp_run_opts *opts,
                                  const struct dijun_ohos_media_api *oh,
                                  struct rp_case_result *r)
{
    const struct rp_stride_subcase_spec subs[2] = {
        {
            "rp9a_lolm_3360x1440",
            "rp9a_lolm_3360x1440_h264.h264",
            NULL,
            0u,
            3360u, 1440u, 30u,
            3456, 3392,
        },
        {
            "rp9b_lolm_1680x720",
            "rp9b_lolm_1680x720_h264.h264",
            NULL,
            0u,
            1680u, 720u, 30u,
            1792, 1728,
        },
    };
    rp_run_stride_case_common(opts, oh, "rp9_ultrawide_lolm_3360x1440_1680x720",
                              "h264_ultrawide", subs, 2u, r);
}
