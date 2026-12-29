/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_gles_avp.c - Real-Player VPU Acceptance Cases rp4, rp5
 * & Suite Runner / JSON Reporter (--real-player, MOD03-VPU-R3P4-REALPLAYER-SUITE)
 *
 * Implements:
 *   - rp4_hw_gles_oes_visual_readback:
 *       Pure hardware Surface (CPU_READ=0) + dynamic dlopen(libEGL.so + libGLESv3/v2.so)
 *       + OH_NativeImage_Create / AttachContext / UpdateSurfaceImage
 *       + Mali-G925 GLES samplerExternalOES shader -> FBO -> glReadPixels RGBA8888
 *       + top/mid/bottom 15% pure-green & pure-black scan + mid_luma + 24-bin corr
 *   - rp5_avplayer_e2e_ts_and_mp4:
 *       Dynamic dlopen(/system/lib64/libavplayer.so) + OH_AVPlayer_SetFDSource +
 *       OH_AVPlayer_SetVideoSurface end-to-end playback of .ts (H264+AAC) and
 *       .mp4 (1280x536 H264, 1920x804 10-bit HEVC), verifying PREPARED -> PLAYING ->
 *       COMPLETED (>=25 frames), onError==0, and pixel/bottom15 green-band checks.
 *   - dijun_rp_run_suite():
 *       Runs all 6 cases (rp1, rp2, rp3a, rp3b, rp4, rp5), prints live PASS/FAIL
 *       summaries + table, and writes structured JSON report.
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_realplayer_internal.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RP_SUITE_VERSION_STR "mod03-vpu-realplayer-v1.2-r3p7-20261204"

/* ============================================================================
 * Minimal Self-Contained EGL / GLESv2-3 ABI Constants & Dynamic Loader
 * ============================================================================ */

typedef int32_t  RP_EGLint;
typedef uint32_t RP_EGLBoolean;
typedef uint32_t RP_EGLenum;
typedef void    *RP_EGLDisplay;
typedef void    *RP_EGLConfig;
typedef void    *RP_EGLSurface;
typedef void    *RP_EGLContext;
typedef void    *RP_EGLNativeDisplayType;

typedef uint32_t RP_GLenum;
typedef uint8_t  RP_GLboolean;
typedef uint32_t RP_GLbitfield;
typedef int32_t  RP_GLint;
typedef int32_t  RP_GLsizei;
typedef uint32_t RP_GLuint;
typedef float    RP_GLfloat;
typedef uint8_t  RP_GLubyte;
typedef char     RP_GLchar;

#define RP_EGL_DEFAULT_DISPLAY        ((RP_EGLNativeDisplayType)0)
#define RP_EGL_NO_DISPLAY             ((RP_EGLDisplay)0)
#define RP_EGL_NO_CONTEXT             ((RP_EGLContext)0)
#define RP_EGL_NO_SURFACE             ((RP_EGLSurface)0)
#define RP_EGL_NONE                   0x3038
#define RP_EGL_RED_SIZE               0x3024
#define RP_EGL_GREEN_SIZE             0x3023
#define RP_EGL_BLUE_SIZE              0x3022
#define RP_EGL_ALPHA_SIZE             0x3021
#define RP_EGL_SURFACE_TYPE           0x3033
#define RP_EGL_PBUFFER_BIT            0x0001
#define RP_EGL_RENDERABLE_TYPE        0x3040
#define RP_EGL_OPENGL_ES2_BIT         0x0004
#define RP_EGL_OPENGL_ES3_BIT         0x0040
#define RP_EGL_WIDTH                  0x3057
#define RP_EGL_HEIGHT                 0x3056
#define RP_EGL_CONTEXT_CLIENT_VERSION 0x3098

#define RP_GL_VENDOR                  0x1F00u
#define RP_GL_RENDERER                0x1F01u
#define RP_GL_VERSION                 0x1F02u
#define RP_GL_COLOR_BUFFER_BIT        0x00004000u
#define RP_GL_TRIANGLES               0x0004u
#define RP_GL_UNSIGNED_BYTE           0x1401u
#define RP_GL_FLOAT                   0x1406u
#define RP_GL_RGBA                    0x1908u
#define RP_GL_TEXTURE_2D              0x0DE1u
#define RP_GL_TEXTURE_EXTERNAL_OES    0x8D65u
#define RP_GL_TEXTURE0                0x84C0u
#define RP_GL_TEXTURE_MAG_FILTER      0x2800u
#define RP_GL_TEXTURE_MIN_FILTER      0x2801u
#define RP_GL_TEXTURE_WRAP_S          0x2802u
#define RP_GL_TEXTURE_WRAP_T          0x2803u
#define RP_GL_NEAREST                 0x2600
#define RP_GL_LINEAR                  0x2601
#define RP_GL_CLAMP_TO_EDGE           0x812F
#define RP_GL_ARRAY_BUFFER            0x8892u
#define RP_GL_STATIC_DRAW             0x88E4u
#define RP_GL_FRAGMENT_SHADER         0x8B30u
#define RP_GL_VERTEX_SHADER           0x8B31u
#define RP_GL_COMPILE_STATUS          0x8B81u
#define RP_GL_LINK_STATUS             0x8B82u
#define RP_GL_FRAMEBUFFER             0x8D40u
#define RP_GL_COLOR_ATTACHMENT0       0x8CE0u
#define RP_GL_FRAMEBUFFER_COMPLETE    0x8CD5u

struct rp_egl_gles_api {
    void *dl_egl;
    void *dl_gles;
    int   ready;
    char  err[256];

    RP_EGLDisplay (*eglGetDisplay)(RP_EGLNativeDisplayType);
    RP_EGLBoolean (*eglInitialize)(RP_EGLDisplay, RP_EGLint *, RP_EGLint *);
    RP_EGLBoolean (*eglTerminate)(RP_EGLDisplay);
    RP_EGLBoolean (*eglChooseConfig)(RP_EGLDisplay, const RP_EGLint *, RP_EGLConfig *, RP_EGLint, RP_EGLint *);
    RP_EGLSurface (*eglCreatePbufferSurface)(RP_EGLDisplay, RP_EGLConfig, const RP_EGLint *);
    RP_EGLBoolean (*eglDestroySurface)(RP_EGLDisplay, RP_EGLSurface);
    RP_EGLContext (*eglCreateContext)(RP_EGLDisplay, RP_EGLConfig, RP_EGLContext, const RP_EGLint *);
    RP_EGLBoolean (*eglDestroyContext)(RP_EGLDisplay, RP_EGLContext);
    RP_EGLBoolean (*eglMakeCurrent)(RP_EGLDisplay, RP_EGLSurface, RP_EGLSurface, RP_EGLContext);
    RP_EGLBoolean (*eglReleaseThread)(void);
    RP_EGLint     (*eglGetError)(void);
    void         *(*eglGetProcAddress)(const char *);

    const RP_GLubyte *(*glGetString)(RP_GLenum);
    RP_GLenum (*glGetError)(void);
    void (*glViewport)(RP_GLint, RP_GLint, RP_GLsizei, RP_GLsizei);
    void (*glClearColor)(RP_GLfloat, RP_GLfloat, RP_GLfloat, RP_GLfloat);
    void (*glClear)(RP_GLbitfield);
    void (*glFinish)(void);
    void (*glGenTextures)(RP_GLsizei, RP_GLuint *);
    void (*glDeleteTextures)(RP_GLsizei, const RP_GLuint *);
    void (*glBindTexture)(RP_GLenum, RP_GLuint);
    void (*glTexParameteri)(RP_GLenum, RP_GLenum, RP_GLint);
    void (*glTexImage2D)(RP_GLenum, RP_GLint, RP_GLint, RP_GLsizei, RP_GLsizei,
                         RP_GLint, RP_GLenum, RP_GLenum, const void *);
    void (*glActiveTexture)(RP_GLenum);
    void (*glGenFramebuffers)(RP_GLsizei, RP_GLuint *);
    void (*glDeleteFramebuffers)(RP_GLsizei, const RP_GLuint *);
    void (*glBindFramebuffer)(RP_GLenum, RP_GLuint);
    void (*glFramebufferTexture2D)(RP_GLenum, RP_GLenum, RP_GLenum, RP_GLuint, RP_GLint);
    RP_GLenum (*glCheckFramebufferStatus)(RP_GLenum);
    void (*glReadPixels)(RP_GLint, RP_GLint, RP_GLsizei, RP_GLsizei, RP_GLenum, RP_GLenum, void *);
    RP_GLuint (*glCreateShader)(RP_GLenum);
    void (*glDeleteShader)(RP_GLuint);
    void (*glShaderSource)(RP_GLuint, RP_GLsizei, const RP_GLchar *const *, const RP_GLint *);
    void (*glCompileShader)(RP_GLuint);
    void (*glGetShaderiv)(RP_GLuint, RP_GLenum, RP_GLint *);
    RP_GLuint (*glCreateProgram)(void);
    void (*glDeleteProgram)(RP_GLuint);
    void (*glAttachShader)(RP_GLuint, RP_GLuint);
    void (*glLinkProgram)(RP_GLuint);
    void (*glGetProgramiv)(RP_GLuint, RP_GLenum, RP_GLint *);
    void (*glUseProgram)(RP_GLuint);
    RP_GLint (*glGetAttribLocation)(RP_GLuint, const RP_GLchar *);
    RP_GLint (*glGetUniformLocation)(RP_GLuint, const RP_GLchar *);
    void (*glEnableVertexAttribArray)(RP_GLuint);
    void (*glDisableVertexAttribArray)(RP_GLuint);
    void (*glVertexAttribPointer)(RP_GLuint, RP_GLint, RP_GLenum, RP_GLboolean, RP_GLsizei, const void *);
    void (*glUniform1i)(RP_GLint, RP_GLint);
    void (*glUniformMatrix4fv)(RP_GLint, RP_GLsizei, RP_GLboolean, const RP_GLfloat *);
    void (*glDrawArrays)(RP_GLenum, RP_GLint, RP_GLsizei);
    void (*glGenBuffers)(RP_GLsizei, RP_GLuint *);
    void (*glDeleteBuffers)(RP_GLsizei, const RP_GLuint *);
    void (*glBindBuffer)(RP_GLenum, RP_GLuint);
    void (*glBufferData)(RP_GLenum, intptr_t, const void *, RP_GLenum);

    /* Extra OH_NativeImage GLES OES symbols from libnative_image.so */
    OH_NativeImage *(*ni_create)(uint32_t texture_id, uint32_t texture_target);
    int32_t (*ni_attach_ctx)(OH_NativeImage *img, uint32_t texture_id);
    int32_t (*ni_detach_ctx)(OH_NativeImage *img);
    int32_t (*ni_update_surf_img)(OH_NativeImage *img);
    int32_t (*ni_get_mtx_v2)(OH_NativeImage *img, float mtx[16]);
    int32_t (*ni_get_mtx)(OH_NativeImage *img, float mtx[16]);
};

static int rp_load_egl_gles_api(const struct dijun_ohos_media_api *oh, struct rp_egl_gles_api *g)
{
    memset(g, 0, sizeof(*g));
    if (!oh || !oh->dl_native_image) {
        snprintf(g->err, sizeof(g->err), "libnative_image.so_not_loaded");
        return -1;
    }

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
#undef LOAD_E

    if (!g->eglGetDisplay || !g->eglInitialize || !g->eglChooseConfig ||
        !g->eglCreatePbufferSurface || !g->eglCreateContext || !g->eglMakeCurrent) {
        snprintf(g->err, sizeof(g->err), "missing_core_egl_symbols");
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
    LOAD_G(glGenTextures);
    LOAD_G(glDeleteTextures);
    LOAD_G(glBindTexture);
    LOAD_G(glTexParameteri);
    LOAD_G(glTexImage2D);
    LOAD_G(glActiveTexture);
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

    *(void **)(&g->ni_create)          = dlsym(oh->dl_native_image, "OH_NativeImage_Create");
    *(void **)(&g->ni_attach_ctx)      = dlsym(oh->dl_native_image, "OH_NativeImage_AttachContext");
    *(void **)(&g->ni_detach_ctx)      = dlsym(oh->dl_native_image, "OH_NativeImage_DetachContext");
    *(void **)(&g->ni_update_surf_img) = dlsym(oh->dl_native_image, "OH_NativeImage_UpdateSurfaceImage");
    *(void **)(&g->ni_get_mtx_v2)      = dlsym(oh->dl_native_image, "OH_NativeImage_GetTransformMatrixV2");
    *(void **)(&g->ni_get_mtx)         = dlsym(oh->dl_native_image, "OH_NativeImage_GetTransformMatrix");

    if (!g->glGenTextures || !g->glGenFramebuffers || !g->glReadPixels ||
        !g->glCreateProgram || !g->glDrawArrays || !g->glTexImage2D ||
        !g->glUniformMatrix4fv || !g->glGenBuffers ||
        !g->ni_create || !g->ni_update_surf_img) {
        snprintf(g->err, sizeof(g->err), "missing_gles_or_native_image_oes_symbols");
        return -1;
    }

    g->ready = 1;
    return 0;
}

static RP_GLuint rp_compile_oes_program(const struct rp_egl_gles_api *g, int es3)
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
    RP_GLuint vs = g->glCreateShader(RP_GL_VERTEX_SHADER);
    g->glShaderSource(vs, 1, &vsrc, NULL);
    g->glCompileShader(vs);
    RP_GLint ok = 0;
    g->glGetShaderiv(vs, RP_GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        return 0u;
    }

    RP_GLuint fs = g->glCreateShader(RP_GL_FRAGMENT_SHADER);
    g->glShaderSource(fs, 1, &fsrc, NULL);
    g->glCompileShader(fs);
    ok = 0;
    g->glGetShaderiv(fs, RP_GL_COMPILE_STATUS, &ok);
    if (!ok) {
        g->glDeleteShader(vs);
        g->glDeleteShader(fs);
        return 0u;
    }

    RP_GLuint prog = g->glCreateProgram();
    g->glAttachShader(prog, vs);
    g->glAttachShader(prog, fs);
    g->glLinkProgram(prog);
    g->glDeleteShader(vs);
    g->glDeleteShader(fs);
    ok = 0;
    g->glGetProgramiv(prog, RP_GL_LINK_STATUS, &ok);
    if (!ok) {
        g->glDeleteProgram(prog);
        return 0u;
    }
    return prog;
}

/* ============================================================================
 * Minimal Self-Contained OH_AVPlayer ABI (Verified Against libavplayer.so)
 *   - AVPlayerState: 0=IDLE, 1=INITIALIZED, 2=PREPARED, 3=PLAYING, 4=PAUSED,
 *                    5=STOPPED, 6=COMPLETED, 7=RELEASED, 8=ERROR
 *   - AVPlayerOnInfoType: 3=AV_INFO_TYPE_EOS, 4=AV_INFO_TYPE_STATE_CHANGE
 *   - OH_PLAYER_STATE = "player_state_change"
 * ============================================================================ */

typedef struct OH_AVPlayer OH_AVPlayer;

#define RP_AVP_STATE_IDLE        0
#define RP_AVP_STATE_INITIALIZED 1
#define RP_AVP_STATE_PREPARED    2
#define RP_AVP_STATE_PLAYING     3
#define RP_AVP_STATE_PAUSED      4
#define RP_AVP_STATE_STOPPED     5
#define RP_AVP_STATE_COMPLETED   6
#define RP_AVP_STATE_RELEASED    7
#define RP_AVP_STATE_ERROR       8

#define RP_AVP_INFO_EOS          3
#define RP_AVP_INFO_STATE_CHANGE 4

typedef void (*rp_avp_on_info_fn)(OH_AVPlayer *player, int32_t type,
                                  OH_AVFormat *infoBody, void *userData);
typedef void (*rp_avp_on_err_fn)(OH_AVPlayer *player, int32_t errorCode,
                                 const char *errorMsg, void *userData);

struct rp_avplayer_api {
    void *dl;
    int   ready;
    char  err[256];
    const char *key_state;

    OH_AVPlayer *(*create)(void);
    OH_AVErrCode (*set_on_info_cb)(OH_AVPlayer *p, rp_avp_on_info_fn cb, void *ud);
    OH_AVErrCode (*set_on_err_cb)(OH_AVPlayer *p, rp_avp_on_err_fn cb, void *ud);
    OH_AVErrCode (*set_fd_source)(OH_AVPlayer *p, int32_t fd, int64_t offset, int64_t size);
    OH_AVErrCode (*set_video_surface)(OH_AVPlayer *p, OHNativeWindow *win);
    OH_AVErrCode (*prepare)(OH_AVPlayer *p);
    OH_AVErrCode (*play)(OH_AVPlayer *p);
    OH_AVErrCode (*stop)(OH_AVPlayer *p);
    OH_AVErrCode (*reset)(OH_AVPlayer *p);
    OH_AVErrCode (*release_sync)(OH_AVPlayer *p);
    OH_AVErrCode (*release)(OH_AVPlayer *p);
    OH_AVErrCode (*get_state)(OH_AVPlayer *p, int32_t *state);
    OH_AVErrCode (*get_video_w)(OH_AVPlayer *p, int32_t *w);
    OH_AVErrCode (*get_video_h)(OH_AVPlayer *p, int32_t *h);
    OH_AVErrCode (*set_volume)(OH_AVPlayer *p, float left, float right);
};

static int rp_load_avplayer_api(struct rp_avplayer_api *a)
{
    memset(a, 0, sizeof(*a));
    static const char *const k_avp[] = {
        "/system/lib64/libavplayer.so",
        "libavplayer.so",
    };
    a->dl = dijun_ohos_dlopen_first(k_avp, 2u, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE,
                                    a->err, sizeof(a->err));
    if (!a->dl) return -1;

    a->key_state = dijun_ohos_resolve_key_str(a->dl, "OH_PLAYER_STATE", "player_state_change");
#define LOAD_P(field, sym) do { *(void **)(&a->field) = dlsym(a->dl, (sym)); } while (0)
    LOAD_P(create,            "OH_AVPlayer_Create");
    LOAD_P(set_on_info_cb,    "OH_AVPlayer_SetOnInfoCallback");
    LOAD_P(set_on_err_cb,     "OH_AVPlayer_SetOnErrorCallback");
    LOAD_P(set_fd_source,     "OH_AVPlayer_SetFDSource");
    LOAD_P(set_video_surface, "OH_AVPlayer_SetVideoSurface");
    LOAD_P(prepare,           "OH_AVPlayer_Prepare");
    LOAD_P(play,              "OH_AVPlayer_Play");
    LOAD_P(stop,              "OH_AVPlayer_Stop");
    LOAD_P(reset,             "OH_AVPlayer_Reset");
    LOAD_P(release_sync,      "OH_AVPlayer_ReleaseSync");
    LOAD_P(release,           "OH_AVPlayer_Release");
    LOAD_P(get_state,         "OH_AVPlayer_GetState");
    LOAD_P(get_video_w,       "OH_AVPlayer_GetVideoWidth");
    LOAD_P(get_video_h,       "OH_AVPlayer_GetVideoHeight");
    LOAD_P(set_volume,        "OH_AVPlayer_SetVolume");
#undef LOAD_P

    if (!a->create || !a->set_fd_source || !a->set_video_surface ||
        !a->prepare || !a->play || !a->stop || !a->get_state ||
        (!a->release_sync && !a->release)) {
        snprintf(a->err, sizeof(a->err), "missing_required_OH_AVPlayer_symbols");
        return -1;
    }
    a->ready = 1;
    return 0;
}

/* ---- Local Async Wait Helpers ---- */

static void rp45_make_rt_deadline(struct timespec *ts, uint32_t add_ms)
{
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

struct rp4_dec_ctx {
    const struct dijun_ohos_media_api *oh;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t in_idx[DIJUN_RP_ASYNC_QCAP];
    OH_AVBuffer *in_buf[DIJUN_RP_ASYNC_QCAP];
    uint32_t in_h, in_t, in_c;
    uint32_t out_idx[DIJUN_RP_ASYNC_QCAP];
    OH_AVBuffer *out_buf[DIJUN_RP_ASYNC_QCAP];
    uint32_t out_flags[DIJUN_RP_ASYNC_QCAP];
    int32_t  out_size[DIJUN_RP_ASYNC_QCAP];
    uint32_t out_h, out_t, out_c;
    uint32_t surf_avail;
    uint32_t err_cnt;
    int32_t  last_err;
    int      has_err;
};

static void rp4_on_err(OH_AVCodec *c, int32_t e, void *ud)
{
    (void)c;
    struct rp4_dec_ctx *x = (struct rp4_dec_ctx *)ud;
    pthread_mutex_lock(&x->mu);
    x->has_err = 1;
    x->last_err = e;
    x->err_cnt++;
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp4_on_stream_chg(OH_AVCodec *c, OH_AVFormat *f, void *ud)
{
    (void)c; (void)f; (void)ud;
}

static void rp4_on_need_in(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct rp4_dec_ctx *x = (struct rp4_dec_ctx *)ud;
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

static void rp4_on_new_out(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct rp4_dec_ctx *x = (struct rp4_dec_ctx *)ud;
    OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
    if (b && x->oh && x->oh->buf_get_attr) (void)x->oh->buf_get_attr(b, &a);
    pthread_mutex_lock(&x->mu);
    if (x->out_c < DIJUN_RP_ASYNC_QCAP) {
        x->out_idx[x->out_t] = idx;
        x->out_buf[x->out_t] = b;
        x->out_flags[x->out_t] = a.flags;
        x->out_size[x->out_t] = a.size;
        x->out_t = (x->out_t + 1u) % DIJUN_RP_ASYNC_QCAP;
        x->out_c++;
    }
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

static void rp4_on_frame_avail(void *ud)
{
    struct rp4_dec_ctx *x = (struct rp4_dec_ctx *)ud;
    pthread_mutex_lock(&x->mu);
    x->surf_avail++;
    pthread_cond_broadcast(&x->cv);
    pthread_mutex_unlock(&x->mu);
}

/* Quick 2-frame pure-HW non-mapped ConsumerSurface BufferHandle probe to capture
 * authentic BufferHandle.modifier / format / usage when OH_NativeImage OES mode
 * consumes buffers internally inside UpdateSurfaceImage(). */
static void rp4_probe_hw_modifier(const struct dijun_ohos_media_api *oh,
                                  const char *cname,
                                  const uint8_t *raw,
                                  const struct dijun_bitstream_au_list *aus,
                                  uint32_t w, uint32_t h, uint32_t fps, int is_10bit,
                                  uint64_t hw_usage,
                                  struct rp_subcase_result *sc)
{
    if (!oh || !cname || !raw || !aus || aus->count == 0u || !sc) return;
    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) return;

    struct rp4_dec_ctx x;
    memset(&x, 0, sizeof(x));
    x.oh = oh;
    pthread_mutex_init(&x.mu, NULL);
    pthread_cond_init(&x.cv, NULL);

    OH_NativeImage *cs = NULL;
    OHNativeWindow *win = NULL;
    int started = 0;

    OH_AVCodecCallback cb = { rp4_on_err, rp4_on_stream_chg, rp4_on_need_in, rp4_on_new_out };
    if (oh->vdec_register_cb(dec, cb, &x) != OH_AV_ERR_OK) goto out;

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) goto out;
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)w);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)h);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)fps);
    if (is_10bit) (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) goto out;

    cs = oh->cs_create();
    if (!cs) goto out;
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(cs, (int32_t)w, (int32_t)h);
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(cs, hw_usage);
    OH_OnFrameAvailableListener l = { &x, rp4_on_frame_avail };
    if (oh->ni_set_listener) (void)oh->ni_set_listener(cs, l);
    win = oh->ni_acquire_win(cs);
    if (!win) goto out;
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, (int32_t)w, (int32_t)h);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, hw_usage);
        if (is_10bit) (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_P010);
    }
    if (oh->vdec_set_surface(dec, win) != OH_AV_ERR_OK) goto out;
    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    if (oh->vdec_start(dec) != OH_AV_ERR_OK) goto out;
    started = 1;

    uint64_t dl = dijun_bench_now_ns() + 2500000000ULL;
    size_t next_au = 0u, limit = (aus->count < 8u) ? aus->count : 8u;
    int eos_sent = 0, got_bh = 0;

    while (!got_bh && dijun_bench_now_ns() < dl) {
        uint32_t idx = 0u, fl = 0u;
        int32_t sz = 0;
        OH_AVBuffer *b = NULL;
        int gi = 0, go = 0;
        pthread_mutex_lock(&x.mu);
        if (x.has_err) { pthread_mutex_unlock(&x.mu); break; }
        if (x.out_c > 0u) {
            idx = x.out_idx[x.out_h]; b = x.out_buf[x.out_h];
            fl = x.out_flags[x.out_h]; sz = x.out_size[x.out_h];
            x.out_h = (x.out_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.out_c--; go = 1;
        } else if (x.in_c > 0u && !eos_sent) {
            idx = x.in_idx[x.in_h]; b = x.in_buf[x.in_h];
            x.in_h = (x.in_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.in_c--; gi = 1;
        } else {
            struct timespec ts; rp45_make_rt_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&x.cv, &x.mu, &ts);
        }
        pthread_mutex_unlock(&x.mu);

        if (gi) {
            if (next_au < limit) {
                const struct dijun_au_slice *au = &aus->items[next_au];
                uint8_t *dst = oh->buf_get_addr(b);
                if (dst) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = { au->pts_us, (int32_t)au->length, 0,
                                               au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u };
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
            if (!is_eos && sz >= 0) {
                (void)oh->vdec_render_out_buf(dec, idx);
                uint64_t adl = dijun_bench_now_ns() + 300000000ULL;
                while (dijun_bench_now_ns() < adl) {
                    OHNativeWindowBuffer *nwb = NULL;
                    int ffd = -1;
                    if (oh->ni_acquire_buf(cs, &nwb, &ffd) == 0 && nwb) {
                        if (ffd >= 0) {
                            if (oh->nf_close) oh->nf_close(ffd);
                            else close(ffd);
                        }
                        const OH_BufferHandle *bh = oh->nw_get_buf_handle ? oh->nw_get_buf_handle(nwb) : NULL;
                        if (bh) {
                            sc->bh_format = bh->format;
                            sc->bh_usage = bh->usage;
                            sc->bh_width = bh->width;
                            sc->bh_height = bh->height;
                            sc->bh_stride = bh->stride;
                            sc->bh_size = bh->size;
                            uint64_t mod = 0ULL; uint32_t hb = 0u;
                            if (dijun_bench_extract_bh_modifier(bh, sizeof(*bh), bh->reserveFds,
                                                                bh->reserveInts, &mod, &hb) == 0) {
                                sc->bh_modifier = mod;
                            }
                            got_bh = 1;
                        }
                        (void)oh->ni_release_buf(cs, nwb, -1);
                        break;
                    }
                    if (ffd >= 0) {
                        if (oh->nf_close) oh->nf_close(ffd);
                        else close(ffd);
                    }
                    struct timespec sl = { 0, 2000000L };
                    (void)nanosleep(&sl, NULL);
                }
            } else {
                (void)oh->vdec_free_out_buf(dec, idx);
                if (is_eos) break;
            }
        }
    }

out:
    if (started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow:
     * NEVER call nw_destroy; OH_NativeImage_Destroy frees it internally. */
    win = NULL;
    if (cs) {
        for (int i = 0; i < 16; i++) {
            OHNativeWindowBuffer *nwb = NULL; int ffd = -1;
            if (oh->ni_acquire_buf(cs, &nwb, &ffd) != 0 || !nwb) {
                if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                break;
            }
            if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
            (void)oh->ni_release_buf(cs, nwb, -1);
        }
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(cs);
        oh->ni_destroy(&cs);
    }
    pthread_cond_destroy(&x.cv);
    pthread_mutex_destroy(&x.mu);
}

/* ============================================================================
 * Case 4: rp4_hw_gles_oes_visual_readback
 * Pure HW Surface (CPU_READ=0) + Mali-G925 GLES samplerExternalOES visual readback
 * ============================================================================ */

static void rp4_run_one_subcase(const struct dijun_rp_run_opts *opts,
                                const struct dijun_ohos_media_api *oh,
                                const struct rp_egl_gles_api *g,
                                RP_GLuint prog, RP_GLuint vbo, RP_GLuint fbo,
                                uint32_t fbo_w, uint32_t fbo_h,
                                uint8_t *rgba_buf,
                                const char *sub_id,
                                const char *file_name,
                                const char *pts_name,
                                enum dijun_bench_codec bcodec,
                                uint32_t w, uint32_t h, uint32_t fps, int is_10bit,
                                const struct dijun_rp_visual_ref *vref,
                                struct rp_subcase_result *sc)
{
    memset(sc, 0, sizeof(*sc));
    snprintf(sc->sub_id, sizeof(sc->sub_id), "%s", sub_id);
    snprintf(sc->file_name, sizeof(sc->file_name), "%s", file_name);
    sc->width = w;
    sc->height = h;
    sc->bit_depth = is_10bit ? 10u : 8u;

    const char *mime = (bcodec == DIJUN_BENCH_CODEC_HEVC) ? oh->mime_hevc : oh->mime_avc;
    OH_AVCapability *cap = oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "no_hw_decoder_cap");
        return;
    }
    const char *cname = oh->cap_get_name(cap);

    char bs_path[512], pts_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/%s", opts->streams_dir, file_name);
    snprintf(pts_path, sizeof(pts_path), "%s/%s", opts->streams_dir, pts_name);

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_rp_pts_list pts_list;
    memset(&aus, 0, sizeof(aus));
    memset(&pts_list, 0, sizeof(pts_list));

    if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 ||
        dijun_bench_parse_annexb(raw, raw_len, bcodec, fps, &aus) != 0) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "load_or_parse_stream_failed");
        goto cleanup_mem;
    }
    (void)dijun_rp_load_pts_file(pts_path, &pts_list);

    /* Pure hardware usage: ZERO CPU_READ / CPU_WRITE bits! */
    uint64_t hw_usage = DIJUN_BENCH_USAGE_VIDEO_DECODER |
                        DIJUN_BENCH_USAGE_HW_COMPOSER |
                        DIJUN_BENCH_USAGE_HW_TEXTURE |
                        DIJUN_BENCH_USAGE_MEM_DMA;

    /* Create OES texture + OH_NativeImage attached to current Mali-G925 EGL context */
    RP_GLuint oes_tex = 0u;
    g->glGenTextures(1, &oes_tex);
    g->glActiveTexture(RP_GL_TEXTURE0);
    g->glBindTexture(RP_GL_TEXTURE_EXTERNAL_OES, oes_tex);
    g->glTexParameteri(RP_GL_TEXTURE_EXTERNAL_OES, RP_GL_TEXTURE_MIN_FILTER, RP_GL_LINEAR);
    g->glTexParameteri(RP_GL_TEXTURE_EXTERNAL_OES, RP_GL_TEXTURE_MAG_FILTER, RP_GL_LINEAR);
    g->glTexParameteri(RP_GL_TEXTURE_EXTERNAL_OES, RP_GL_TEXTURE_WRAP_S, RP_GL_CLAMP_TO_EDGE);
    g->glTexParameteri(RP_GL_TEXTURE_EXTERNAL_OES, RP_GL_TEXTURE_WRAP_T, RP_GL_CLAMP_TO_EDGE);

    OH_NativeImage *ni = g->ni_create(oes_tex, RP_GL_TEXTURE_EXTERNAL_OES);
    if (!ni) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "OH_NativeImage_Create_failed");
        g->glDeleteTextures(1, &oes_tex);
        goto cleanup_mem;
    }
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(ni, (int32_t)w, (int32_t)h);
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(ni, hw_usage);
    if (g->ni_attach_ctx) (void)g->ni_attach_ctx(ni, oes_tex);

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "vdec_create_by_name_failed");
        if (g->ni_detach_ctx) (void)g->ni_detach_ctx(ni);
        oh->ni_destroy(&ni);
        g->glDeleteTextures(1, &oes_tex);
        goto cleanup_mem;
    }

    struct rp4_dec_ctx x;
    memset(&x, 0, sizeof(x));
    x.oh = oh;
    pthread_mutex_init(&x.mu, NULL);
    pthread_cond_init(&x.cv, NULL);
    int dec_started = 0;
    OHNativeWindow *win = NULL;
    uint32_t gl_errs = 0u;
    int32_t update_fail = 0;

    OH_AVCodecCallback cb = { rp4_on_err, rp4_on_stream_chg, rp4_on_need_in, rp4_on_new_out };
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
    if (is_10bit) (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_configure_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup_dec;
    }

    int listener_ok = 0;
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &x, rp4_on_frame_avail };
        if (oh->ni_set_listener(ni, l) == 0) listener_ok = 1;
    }
    win = oh->ni_acquire_win(ni);
    if (!win) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, (int32_t)w, (int32_t)h);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, hw_usage);
        if (is_10bit) (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_P010);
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

    const size_t target_frames = (aus.count < 30u) ? aus.count : 30u;
    size_t next_au = 0u;
    int eos_sent = 0, eos_received = 0;
    uint64_t dl = dijun_bench_now_ns() + 12000000000ULL;

    double max_top_g = 0.0, max_mid_g = 0.0, max_bot_g = 0.0, max_bot_blk = 0.0;
    double sum_mid_luma = 0.0, sum_corr = 0.0;
    uint32_t analyzed = 0u;

    while (!eos_received && sc->frames_rendered < target_frames && dijun_bench_now_ns() < dl) {
        uint32_t idx = 0u, fl = 0u;
        int32_t sz = 0;
        OH_AVBuffer *b = NULL;
        int gi = 0, go = 0;

        pthread_mutex_lock(&x.mu);
        if (x.has_err) { pthread_mutex_unlock(&x.mu); break; }
        if (x.out_c > 0u) {
            idx = x.out_idx[x.out_h]; b = x.out_buf[x.out_h];
            fl = x.out_flags[x.out_h]; sz = x.out_size[x.out_h];
            x.out_h = (x.out_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.out_c--; go = 1;
        } else if (x.in_c > 0u && !eos_sent) {
            idx = x.in_idx[x.in_h]; b = x.in_buf[x.in_h];
            x.in_h = (x.in_h + 1u) % DIJUN_RP_ASYNC_QCAP; x.in_c--; gi = 1;
        } else {
            struct timespec ts; rp45_make_rt_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&x.cv, &x.mu, &ts);
        }
        pthread_mutex_unlock(&x.mu);

        if (gi) {
            if (next_au < target_frames) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                int64_t pts_us = (next_au < pts_list.count) ? pts_list.items[next_au].pts_us : au->pts_us;
                int is_key = (next_au < pts_list.count) ? pts_list.items[next_au].is_keyframe : au->is_keyframe;
                uint8_t *dst = oh->buf_get_addr(b);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(b) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = {
                        pts_us, (int32_t)au->length, 0,
                        is_key ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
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
                /* Try zero-overhead modifier capture via OH_AVBuffer_GetNativeBuffer */
                if (sc->bh_size == 0 && b && oh->buf_get_native_buffer && oh->nb_get_buf_handle) {
                    OH_NativeBuffer *nb = oh->buf_get_native_buffer(b);
                    if (nb) {
                        const OH_BufferHandle *bh = oh->nb_get_buf_handle(nb);
                        if (bh) {
                            sc->bh_format = bh->format;
                            sc->bh_usage = bh->usage;
                            sc->bh_width = bh->width;
                            sc->bh_height = bh->height;
                            sc->bh_stride = bh->stride;
                            sc->bh_size = bh->size;
                            uint64_t mod = 0ULL; uint32_t hb = 0u;
                            if (dijun_bench_extract_bh_modifier(bh, sizeof(*bh), bh->reserveFds,
                                                                bh->reserveInts, &mod, &hb) == 0) {
                                sc->bh_modifier = mod;
                            }
                        }
                        if (oh->nb_unref) (void)oh->nb_unref(nb);
                    }
                }

                if (oh->vdec_render_out_buf(dec, idx) == OH_AV_ERR_OK) {
                    sc->frames_rendered++;
                    /* Wait for onFrameAvailable before UpdateSurfaceImage */
                    if (listener_ok) {
                        uint64_t wdl = dijun_bench_now_ns() + 400000000ULL;
                        pthread_mutex_lock(&x.mu);
                        while (x.surf_avail == 0u && !x.has_err && dijun_bench_now_ns() < wdl) {
                            struct timespec ts; rp45_make_rt_deadline(&ts, 15u);
                            (void)pthread_cond_timedwait(&x.cv, &x.mu, &ts);
                        }
                        if (x.surf_avail > 0u) x.surf_avail--;
                        pthread_mutex_unlock(&x.mu);
                    } else {
                        struct timespec sl = { 0, 5000000L };
                        (void)nanosleep(&sl, NULL);
                    }

                    int32_t urc = g->ni_update_surf_img(ni);
                    if (urc == 0) {
                        sc->frames_acquired++;
                        float mtx[16] = {
                            1.0f, 0.0f, 0.0f, 0.0f,
                            0.0f,-1.0f, 0.0f, 0.0f,
                            0.0f, 0.0f, 1.0f, 0.0f,
                            0.0f, 1.0f, 0.0f, 1.0f
                        };
                        int got_mtx = 0;
                        if (g->ni_get_mtx_v2 && g->ni_get_mtx_v2(ni, mtx) == 0) got_mtx = 1;
                        else if (g->ni_get_mtx && g->ni_get_mtx(ni, mtx) == 0) got_mtx = 1;
                        if (!got_mtx || (fabsf(mtx[0]) < 1e-4f && fabsf(mtx[5]) < 1e-4f)) {
                            /* Safe default Y-flip texture matrix */
                            memset(mtx, 0, sizeof(mtx));
                            mtx[0] = 1.0f; mtx[5] = -1.0f; mtx[10] = 1.0f; mtx[13] = 1.0f; mtx[15] = 1.0f;
                        }
                        sc->tex_mtx_sy = (double)mtx[5];

                        /* Draw OES texture into RGBA8888 FBO and glReadPixels back */
                        g->glBindFramebuffer(RP_GL_FRAMEBUFFER, fbo);
                        g->glViewport(0, 0, (RP_GLsizei)fbo_w, (RP_GLsizei)fbo_h);
                        g->glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
                        g->glClear(RP_GL_COLOR_BUFFER_BIT);
                        g->glUseProgram(prog);

                        RP_GLint u_tex = g->glGetUniformLocation(prog, "uTex");
                        RP_GLint u_mtx = g->glGetUniformLocation(prog, "uTexMatrix");
                        if (u_tex >= 0) g->glUniform1i(u_tex, 0);
                        if (u_mtx >= 0) g->glUniformMatrix4fv(u_mtx, 1, 0u, mtx);

                        g->glActiveTexture(RP_GL_TEXTURE0);
                        g->glBindTexture(RP_GL_TEXTURE_EXTERNAL_OES, oes_tex);
                        g->glBindBuffer(RP_GL_ARRAY_BUFFER, vbo);

                        RP_GLint a_pos = g->glGetAttribLocation(prog, "aPos");
                        RP_GLint a_tex = g->glGetAttribLocation(prog, "aTex");
                        if (a_pos >= 0) {
                            g->glEnableVertexAttribArray((RP_GLuint)a_pos);
                            g->glVertexAttribPointer((RP_GLuint)a_pos, 2, RP_GL_FLOAT, 0u,
                                                     4 * (RP_GLsizei)sizeof(float), (const void *)0);
                        }
                        if (a_tex >= 0) {
                            g->glEnableVertexAttribArray((RP_GLuint)a_tex);
                            g->glVertexAttribPointer((RP_GLuint)a_tex, 2, RP_GL_FLOAT, 0u,
                                                     4 * (RP_GLsizei)sizeof(float),
                                                     (const void *)(2u * sizeof(float)));
                        }
                        g->glDrawArrays(RP_GL_TRIANGLES, 0, 6);
                        g->glFinish();
                        g->glReadPixels(0, 0, (RP_GLsizei)fbo_w, (RP_GLsizei)fbo_h,
                                        RP_GL_RGBA, RP_GL_UNSIGNED_BYTE, rgba_buf);
                        if (a_pos >= 0) g->glDisableVertexAttribArray((RP_GLuint)a_pos);
                        if (a_tex >= 0) g->glDisableVertexAttribArray((RP_GLuint)a_tex);
                        g->glBindBuffer(RP_GL_ARRAY_BUFFER, 0u);
                        g->glBindFramebuffer(RP_GL_FRAMEBUFFER, 0u);

                        RP_GLenum ge = g->glGetError ? g->glGetError() : 0u;
                        if (ge != 0u) gl_errs++;

                        /* Analyze visual regions: mtx[5] < 0 means GL row 0 is visual bottom */
                        int bottom_up = (mtx[5] < 0.0f) ? 1 : 0;
                        struct dijun_rp_rgba_metrics rm;
                        if (dijun_rp_analyze_rgba_frame(rgba_buf, fbo_w, fbo_h, fbo_w * 4u,
                                                        bottom_up, vref ? vref->hist24 : NULL, &rm) == 0) {
                            if (rm.top15_green_pct > max_top_g) max_top_g = rm.top15_green_pct;
                            if (rm.mid15_green_pct > max_mid_g) max_mid_g = rm.mid15_green_pct;
                            if (rm.bot15_green_pct > max_bot_g) max_bot_g = rm.bot15_green_pct;
                            if (rm.bot15_black_pct > max_bot_blk) max_bot_blk = rm.bot15_black_pct;
                            sum_mid_luma += rm.mid_luma_mean;
                            sum_corr += rm.color_corr;
                            analyzed++;
                        }
                    } else {
                        update_fail = urc;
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
    pthread_mutex_unlock(&x.mu);

    sc->top15_green_pct = max_top_g;
    sc->mid15_green_pct = max_mid_g;
    sc->bot15_green_pct = max_bot_g;
    sc->bot15_black_pct = max_bot_blk;
    if (analyzed > 0u) {
        sc->mid_luma_mean = sum_mid_luma / (double)analyzed;
        sc->color_corr = sum_corr / (double)analyzed;
    }

cleanup_dec:
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow:
     * NEVER call nw_destroy; OH_NativeImage_Destroy frees it internally. */
    win = NULL;
    (void)win;
    if (oh->ni_unset_listener) (void)oh->ni_unset_listener(ni);
    if (g->ni_detach_ctx) (void)g->ni_detach_ctx(ni);
    oh->ni_destroy(&ni);
    g->glDeleteTextures(1, &oes_tex);
    pthread_cond_destroy(&x.cv);
    pthread_mutex_destroy(&x.mu);

    /* If Surface OES mode did not expose BufferHandle on OH_AVBuffer, run fast 2-frame
     * non-mapped pure-HW probe to report authentic AFBC/linear modifier */
    if (sc->bh_size == 0) {
        rp4_probe_hw_modifier(oh, cname, raw, &aus, w, h, fps, is_10bit, hw_usage, sc);
    }

    /* Evaluate subcase acceptance */
    if (sc->async_err_count > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "async_err=%u(0x%08x)", sc->async_err_count, (unsigned int)sc->last_async_err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (update_fail != 0 && sc->frames_acquired < 28u) {
        char m[64];
        snprintf(m, sizeof(m), "UpdateSurfaceImage_err(%d)", update_fail);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (sc->frames_acquired < 28u) {
        char m[64];
        snprintf(m, sizeof(m), "acquired=%u<28", sc->frames_acquired);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (gl_errs > 0u) {
        char m[48];
        snprintf(m, sizeof(m), "gl_errors=%u", gl_errs);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (sc->bot15_green_pct >= 1.0) {
        char m[64];
        snprintf(m, sizeof(m), "bot15_green=%.2f%%>=1.0%%", sc->bot15_green_pct);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (sc->bot15_black_pct >= 5.0) {
        char m[64];
        snprintf(m, sizeof(m), "bot15_black=%.2f%%>=5.0%%", sc->bot15_black_pct);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (sc->mid_luma_mean < 30.0 || sc->mid_luma_mean > 235.0) {
        char m[64];
        snprintf(m, sizeof(m), "mid_luma=%.1f_out_of_range", sc->mid_luma_mean);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (vref && sc->color_corr < 0.70) {
        char m[64];
        snprintf(m, sizeof(m), "color_corr=%.3f<0.70", sc->color_corr);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    sc->passed = (sc->fail_reason[0] == '\0') ? 1 : 0;

cleanup_mem:
    dijun_rp_free_pts_list(&pts_list);
    dijun_bench_free_au_list(&aus);
    free(raw);
}

void rp_run_case_4_hw_gles_oes(const struct dijun_rp_run_opts *opts,
                               const struct dijun_ohos_media_api *oh,
                               struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "rp4_hw_gles_oes_visual_readback");
    snprintf(r->codec, sizeof(r->codec), "h264+hevc10");
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    uint64_t t0 = dijun_bench_now_ns();

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    struct rp_egl_gles_api g;
    if (rp_load_egl_gles_api(oh, &g) != 0) {
        /* Honestly report failure; NEVER skip as fake pass */
        char m[192];
        snprintf(m, sizeof(m), "egl_gles_dlopen_failed(%s)", g.err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto finish;
    }

    RP_EGLDisplay dpy = g.eglGetDisplay(RP_EGL_DEFAULT_DISPLAY);
    RP_EGLint maj = 0, min = 0;
    if (dpy == RP_EGL_NO_DISPLAY || !g.eglInitialize(dpy, &maj, &min)) {
        char m[96];
        snprintf(m, sizeof(m), "eglInitialize_failed(err=0x%x)", g.eglGetError ? g.eglGetError() : 0);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        if (g.eglReleaseThread) (void)g.eglReleaseThread();
        goto finish;
    }

    int es_ver = 3;
    RP_EGLConfig cfg = NULL;
    RP_EGLint ncfg = 0;
    const RP_EGLint cfg3[] = {
        RP_EGL_SURFACE_TYPE, RP_EGL_PBUFFER_BIT,
        RP_EGL_RENDERABLE_TYPE, RP_EGL_OPENGL_ES3_BIT,
        RP_EGL_RED_SIZE, 8, RP_EGL_GREEN_SIZE, 8, RP_EGL_BLUE_SIZE, 8, RP_EGL_ALPHA_SIZE, 8,
        RP_EGL_NONE
    };
    const RP_EGLint cfg2[] = {
        RP_EGL_SURFACE_TYPE, RP_EGL_PBUFFER_BIT,
        RP_EGL_RENDERABLE_TYPE, RP_EGL_OPENGL_ES2_BIT,
        RP_EGL_RED_SIZE, 8, RP_EGL_GREEN_SIZE, 8, RP_EGL_BLUE_SIZE, 8, RP_EGL_ALPHA_SIZE, 8,
        RP_EGL_NONE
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

    const RP_EGLint pbuf_al[] = { RP_EGL_WIDTH, 16, RP_EGL_HEIGHT, 16, RP_EGL_NONE };
    RP_EGLSurface pbuf = g.eglCreatePbufferSurface(dpy, cfg, pbuf_al);
    const RP_EGLint ctx_al[] = { RP_EGL_CONTEXT_CLIENT_VERSION, es_ver, RP_EGL_NONE };
    RP_EGLContext ctx = g.eglCreateContext(dpy, cfg, RP_EGL_NO_CONTEXT, ctx_al);
    if (pbuf == RP_EGL_NO_SURFACE || ctx == RP_EGL_NO_CONTEXT ||
        !g.eglMakeCurrent(dpy, pbuf, pbuf, ctx)) {
        char m[96];
        snprintf(m, sizeof(m), "eglMakeCurrent_failed(err=0x%x)", g.eglGetError ? g.eglGetError() : 0);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        if (ctx != RP_EGL_NO_CONTEXT && g.eglDestroyContext) g.eglDestroyContext(dpy, ctx);
        if (pbuf != RP_EGL_NO_SURFACE && g.eglDestroySurface) g.eglDestroySurface(dpy, pbuf);
        if (g.eglTerminate) g.eglTerminate(dpy);
        if (g.eglReleaseThread) (void)g.eglReleaseThread();
        goto finish;
    }

    if (g.glGetString) {
        const char *ren = (const char *)g.glGetString(RP_GL_RENDERER);
        const char *ven = (const char *)g.glGetString(RP_GL_VENDOR);
        const char *ver = (const char *)g.glGetString(RP_GL_VERSION);
        snprintf(r->gles_renderer, sizeof(r->gles_renderer), "%s", ren ? ren : "unknown");
        snprintf(r->gles_vendor, sizeof(r->gles_vendor), "%s", ven ? ven : "unknown");
        snprintf(r->gles_version, sizeof(r->gles_version), "%s", ver ? ver : "unknown");
    }

    RP_GLuint prog = (es_ver >= 3) ? rp_compile_oes_program(&g, 1) : 0u;
    if (!prog) prog = rp_compile_oes_program(&g, 0);
    if (!prog) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "oes_shader_compile_failed");
        goto cleanup_egl;
    }

    /* Fullscreen quad VBO: pos(x,y) + tex(u,v) */
    const float quad_verts[24] = {
        -1.0f, -1.0f, 0.0f, 0.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
        -1.0f,  1.0f, 0.0f, 1.0f,
         1.0f, -1.0f, 1.0f, 0.0f,
         1.0f,  1.0f, 1.0f, 1.0f
    };
    RP_GLuint vbo = 0u, fbo = 0u, fbo_tex = 0u;
    const uint32_t fbo_w = 320u, fbo_h = 180u;
    g.glGenBuffers(1, &vbo);
    g.glBindBuffer(RP_GL_ARRAY_BUFFER, vbo);
    g.glBufferData(RP_GL_ARRAY_BUFFER, (intptr_t)sizeof(quad_verts), quad_verts, RP_GL_STATIC_DRAW);
    g.glBindBuffer(RP_GL_ARRAY_BUFFER, 0u);

    g.glGenTextures(1, &fbo_tex);
    g.glBindTexture(RP_GL_TEXTURE_2D, fbo_tex);
    g.glTexParameteri(RP_GL_TEXTURE_2D, RP_GL_TEXTURE_MIN_FILTER, RP_GL_NEAREST);
    g.glTexParameteri(RP_GL_TEXTURE_2D, RP_GL_TEXTURE_MAG_FILTER, RP_GL_NEAREST);
    g.glTexImage2D(RP_GL_TEXTURE_2D, 0, (RP_GLint)RP_GL_RGBA, (RP_GLsizei)fbo_w, (RP_GLsizei)fbo_h,
                   0, RP_GL_RGBA, RP_GL_UNSIGNED_BYTE, NULL);
    g.glGenFramebuffers(1, &fbo);
    g.glBindFramebuffer(RP_GL_FRAMEBUFFER, fbo);
    g.glFramebufferTexture2D(RP_GL_FRAMEBUFFER, RP_GL_COLOR_ATTACHMENT0, RP_GL_TEXTURE_2D, fbo_tex, 0);
    RP_GLenum fb_st = g.glCheckFramebufferStatus(RP_GL_FRAMEBUFFER);
    g.glBindFramebuffer(RP_GL_FRAMEBUFFER, 0u);
    if (fb_st != RP_GL_FRAMEBUFFER_COMPLETE) {
        char m[64];
        snprintf(m, sizeof(m), "fbo_incomplete(0x%x)", fb_st);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_gl_objs;
    }

    uint8_t *rgba_buf = (uint8_t *)calloc((size_t)fbo_w * fbo_h * 4u, 1u);
    if (!rgba_buf) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "oom_rgba_buf");
        goto cleanup_gl_objs;
    }

    /* Load visual reference profiles for Pearson color correlation */
    struct dijun_rp_visual_ref vrefs[8];
    size_t vref_cnt = 0u;
    char vref_path[512];
    snprintf(vref_path, sizeof(vref_path), "%s/rp_visual_refs.txt", opts->streams_dir);
    (void)dijun_rp_load_visual_refs_file(vref_path, vrefs, 8u, &vref_cnt);

    const struct {
        const char *sub_id;
        const char *stream_id;
        const char *bs_file;
        const char *pts_file;
        enum dijun_bench_codec codec;
        uint32_t w, h, fps;
        int is_10bit;
    } subs[3] = {
        { "rp4a_720p_h264", "rp1_imgo_720p_h264_bframe",
          "rp1_imgo_720p_h264_bframe.h264", "rp1_imgo_720p_h264_bframe.pts",
          DIJUN_BENCH_CODEC_AVC, 1280u, 720u, 25u, 0 },
        { "rp4b_536_h264", "rp2_widescreen_1280x536_h264",
          "rp2_widescreen_1280x536_h264.h264", "rp2_widescreen_1280x536_h264.pts",
          DIJUN_BENCH_CODEC_AVC, 1280u, 536u, 25u, 0 },
        { "rp4c_804_hevc10", "rp3_aimax_1920x804_hevc10",
          "rp3_aimax_1920x804_hevc10.h265", "rp3_aimax_1920x804_hevc10.pts",
          DIJUN_BENCH_CODEC_HEVC, 1920u, 804u, 24u, 1 },
    };

    r->subcase_count = 3u;
    for (uint32_t i = 0u; i < 3u; i++) {
        const struct dijun_rp_visual_ref *vr = NULL;
        for (size_t k = 0u; k < vref_cnt; k++) {
            if (strcmp(vrefs[k].stream_id, subs[i].stream_id) == 0) {
                vr = &vrefs[k];
                break;
            }
        }
        rp4_run_one_subcase(opts, oh, &g, prog, vbo, fbo, fbo_w, fbo_h, rgba_buf,
                            subs[i].sub_id, subs[i].bs_file, subs[i].pts_file,
                            subs[i].codec, subs[i].w, subs[i].h, subs[i].fps,
                            subs[i].is_10bit, vr, &r->subcases[i]);
        r->rendered_frames += r->subcases[i].frames_rendered;
        r->acquired_frames += r->subcases[i].frames_acquired;
        r->async_err_count += r->subcases[i].async_err_count;
        if (r->subcases[i].bot15_green_pct > r->max_bottom15_zero_pct) {
            r->max_bottom15_zero_pct = r->subcases[i].bot15_green_pct;
        }
        if (!r->subcases[i].passed) {
            char m[128];
            snprintf(m, sizeof(m), "%s:%s", subs[i].sub_id, r->subcases[i].fail_reason);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
    }
    free(rgba_buf);

cleanup_gl_objs:
    g.glDeleteFramebuffers(1, &fbo);
    g.glDeleteTextures(1, &fbo_tex);
    g.glDeleteBuffers(1, &vbo);
    g.glDeleteProgram(prog);
cleanup_egl:
    g.eglMakeCurrent(dpy, RP_EGL_NO_SURFACE, RP_EGL_NO_SURFACE, RP_EGL_NO_CONTEXT);
    if (g.eglDestroyContext) g.eglDestroyContext(dpy, ctx);
    if (g.eglDestroySurface) g.eglDestroySurface(dpy, pbuf);
    if (g.eglTerminate) g.eglTerminate(dpy);
    if (g.eglReleaseThread) (void)g.eglReleaseThread();

finish:
    r->wall_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before) ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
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
 * Case 5: rp5_avplayer_e2e_ts_and_mp4
 * Real system OH_AVPlayer end-to-end playback (.ts H264+AAC, .mp4 536 H264,
 * .mp4 804 10-bit HEVC) into OH_NativeImage ConsumerSurface + pixel/green scan.
 * ============================================================================ */

struct rp5_player_ctx {
    const struct dijun_ohos_media_api *oh;
    const struct rp_avplayer_api *avp;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int32_t  state;
    int      seen_prepared;
    int      seen_playing;
    int      seen_completed;
    uint32_t err_count;
    int32_t  last_err;
    char     last_err_msg[128];
    uint32_t surf_avail;
};

static void rp5_on_info(OH_AVPlayer *p, int32_t type, OH_AVFormat *body, void *ud)
{
    (void)p;
    struct rp5_player_ctx *c = (struct rp5_player_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (type == RP_AVP_INFO_STATE_CHANGE && body && c->oh && c->oh->format_get_int) {
        int32_t st = -1;
        if (c->oh->format_get_int(body, c->avp->key_state, &st)) {
            c->state = st;
            if (st == RP_AVP_STATE_PREPARED) c->seen_prepared = 1;
            else if (st == RP_AVP_STATE_PLAYING) c->seen_playing = 1;
            else if (st == RP_AVP_STATE_COMPLETED) c->seen_completed = 1;
            else if (st == RP_AVP_STATE_ERROR) { c->err_count++; c->last_err = -8; }
        }
    } else if (type == RP_AVP_INFO_EOS) {
        c->seen_completed = 1;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp5_on_err(OH_AVPlayer *p, int32_t errCode, const char *errMsg, void *ud)
{
    (void)p;
    struct rp5_player_ctx *c = (struct rp5_player_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->err_count++;
    c->last_err = errCode;
    snprintf(c->last_err_msg, sizeof(c->last_err_msg), "%s", errMsg ? errMsg : "");
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp5_on_frame(void *ud)
{
    struct rp5_player_ctx *c = (struct rp5_player_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->surf_avail++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp5_run_one_container(const struct dijun_rp_run_opts *opts,
                                  const struct dijun_ohos_media_api *oh,
                                  const struct rp_avplayer_api *avp,
                                  const char *sub_id,
                                  const char *file_name,
                                  uint32_t expected_w, uint32_t expected_h,
                                  int is_10bit,
                                  struct rp_subcase_result *sc)
{
    memset(sc, 0, sizeof(*sc));
    snprintf(sc->sub_id, sizeof(sc->sub_id), "%s", sub_id);
    snprintf(sc->file_name, sizeof(sc->file_name), "%s", file_name);
    sc->width = expected_w;
    sc->height = expected_h;
    sc->bit_depth = is_10bit ? 10u : 8u;
    (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_before, NULL);

    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/%s", opts->streams_dir, file_name);
    int fd = open(fpath, O_RDONLY);
    if (fd < 0) {
        char m[96];
        snprintf(m, sizeof(m), "open_failed(%s,errno=%d)", file_name, errno);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_after, NULL);
        sc->vpu_irq_delta = (sc->vpu_irq_after >= sc->vpu_irq_before)
                                ? (sc->vpu_irq_after - sc->vpu_irq_before) : 0ULL;
        (void)dijun_rp_eval_strict_hw_vpu_irq(opts && opts->strict_hw, sc->vpu_irq_delta,
                                              sc->fail_reason, sizeof(sc->fail_reason));
        sc->passed = 0;
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "fstat_failed");
        (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_after, NULL);
        sc->vpu_irq_delta = (sc->vpu_irq_after >= sc->vpu_irq_before)
                                ? (sc->vpu_irq_after - sc->vpu_irq_before) : 0ULL;
        (void)dijun_rp_eval_strict_hw_vpu_irq(opts && opts->strict_hw, sc->vpu_irq_delta,
                                              sc->fail_reason, sizeof(sc->fail_reason));
        sc->passed = 0;
        return;
    }

    struct rp5_player_ctx pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.oh = oh;
    pctx.avp = avp;
    pthread_mutex_init(&pctx.mu, NULL);
    pthread_cond_init(&pctx.cv, NULL);

    OH_NativeImage *cs = oh->cs_create();
    OHNativeWindow *win = NULL;
    OH_AVPlayer *player = NULL;
    if (!cs) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "cs_create_failed");
        goto cleanup;
    }
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(cs, (int32_t)expected_w, (int32_t)expected_h);
    uint64_t surf_usage = OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA | OH_NB_USAGE_HW_RENDER;
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(cs, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &pctx, rp5_on_frame };
        (void)oh->ni_set_listener(cs, l);
    }
    win = oh->ni_acquire_win(cs);
    if (!win) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "ni_acquire_win_failed");
        goto cleanup;
    }

    player = avp->create();
    if (!player) {
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), "OH_AVPlayer_Create_failed");
        goto cleanup;
    }
    if (avp->set_on_info_cb) (void)avp->set_on_info_cb(player, rp5_on_info, &pctx);
    if (avp->set_on_err_cb) (void)avp->set_on_err_cb(player, rp5_on_err, &pctx);

    OH_AVErrCode err = avp->set_fd_source(player, fd, 0, (int64_t)st.st_size);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "SetFDSource_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup;
    }

    err = avp->set_video_surface(player, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "SetVideoSurface_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup;
    }

    err = avp->prepare(player);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "Prepare_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup;
    }

    /* Wait up to 4.0s for AV_PREPARED */
    uint64_t prep_dl = dijun_bench_now_ns() + 4000000000ULL;
    while (dijun_bench_now_ns() < prep_dl) {
        int32_t cur_st = -1;
        if (avp->get_state(player, &cur_st) == OH_AV_ERR_OK) {
            pthread_mutex_lock(&pctx.mu);
            pctx.state = cur_st;
            if (cur_st == RP_AVP_STATE_PREPARED) pctx.seen_prepared = 1;
            else if (cur_st == RP_AVP_STATE_ERROR) { pctx.err_count++; pctx.last_err = -8; }
            pthread_mutex_unlock(&pctx.mu);
        }
        pthread_mutex_lock(&pctx.mu);
        int done = (pctx.seen_prepared || pctx.err_count > 0u);
        if (!done) {
            struct timespec ts; rp45_make_rt_deadline(&ts, 20u);
            (void)pthread_cond_timedwait(&pctx.cv, &pctx.mu, &ts);
        }
        pthread_mutex_unlock(&pctx.mu);
        if (done) break;
    }

    if (!pctx.seen_prepared || pctx.err_count > 0u) {
        char m[96];
        snprintf(m, sizeof(m), "prepare_wait_failed(st=%d,err=%u:%d)",
                 pctx.state, pctx.err_count, pctx.last_err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup;
    }

    /* Mute audio output so playback test stays silent on device */
    if (avp->set_volume) (void)avp->set_volume(player, 0.0f, 0.0f);

    uint64_t play_t0 = dijun_bench_now_ns();
    err = avp->play(player);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "Play_failed(%d)", err);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
        goto cleanup;
    }

    /* Consume rendered frames while monitoring PLAYING -> COMPLETED (max 7.5s,
     * or stop cleanly after >=3.2s playback with >=25 acquired frames). */
    uint64_t play_dl = play_t0 + 7500000000ULL;
    uint64_t completed_ts = 0ULL;
    uint32_t frames_checked = 0u;

    while (dijun_bench_now_ns() < play_dl) {
        /* Drain any available Surface buffers */
        for (int burst = 0; burst < 16; burst++) {
            OHNativeWindowBuffer *nwb = NULL;
            int ffd = -1;
            if (oh->ni_acquire_buf(cs, &nwb, &ffd) != 0 || !nwb) {
                if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                break;
            }
            sc->frames_acquired++;
            if (ffd >= 0) {
                if (oh->nf_wait) (void)oh->nf_wait(ffd, 500u);
                if (oh->nf_close) oh->nf_close(ffd);
                else close(ffd);
            }

            /* Inspect every 5th frame + first frame */
            if (((sc->frames_acquired - 1u) % 5u) == 0u) {
                const OH_BufferHandle *bh = oh->nw_get_buf_handle ? oh->nw_get_buf_handle(nwb) : NULL;
                OH_NativeBuffer *nb = NULL;
                if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
                    if (!bh && oh->nb_get_buf_handle) bh = oh->nb_get_buf_handle(nb);
                    if (bh) {
                        sc->bh_format = bh->format;
                        sc->bh_usage = bh->usage;
                        sc->bh_width = bh->width;
                        sc->bh_height = bh->height;
                        sc->bh_stride = bh->stride;
                        sc->bh_size = bh->size;
                    }
                    OH_NativeBuffer_Config cfg;
                    memset(&cfg, 0, sizeof(cfg));
                    if (oh->nb_get_config) oh->nb_get_config(nb, &cfg);

                    int actual_10 = is_10bit;
                    if (bh && (bh->format == OH_NB_FMT_YCBCR_P010 || bh->format == OH_NB_FMT_YCRCB_P010)) {
                        actual_10 = 1;
                    } else if (bh && (bh->format == OH_NB_FMT_YCBCR_420_SP || bh->format == OH_NB_FMT_YCRCB_420_SP)) {
                        actual_10 = 0;
                    }
                    enum dijun_bench_pixfmt pfmt = actual_10 ? DIJUN_BENCH_FMT_P010 : DIJUN_BENCH_FMT_NV12;
                    uint32_t bpp = actual_10 ? 2u : 1u;
                    uint32_t stride = (cfg.stride > 0) ? (uint32_t)cfg.stride
                                      : ((bh && bh->stride > 0) ? (uint32_t)bh->stride : expected_w * bpp);
                    uint32_t slice_h = (cfg.height > 0) ? (uint32_t)cfg.height
                                       : ((bh && bh->height > 0) ? (uint32_t)bh->height : expected_h);
                    size_t mlen = (bh && bh->size > 0) ? (size_t)bh->size
                                  : ((size_t)stride * (size_t)slice_h * 3u / 2u);
                    int sync_fd = rp_extract_nwb_dmabuf_fd(oh, nwb, nb);
                    void *va = NULL;
                    if (oh->nb_map && oh->nb_map(nb, &va) == 0 && va) {
                        struct dijun_bench_lb_read_sync_guard rsg;
                        dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, sync_fd);

                        struct dijun_frame_quality fq;
                        if (dijun_bench_check_frame_quality((const uint8_t *)va, mlen,
                                                            expected_w, expected_h,
                                                            stride, slice_h, pfmt, &fq) == 0) {
                            if (sc->min_std_y <= 0.0 || fq.std_y < sc->min_std_y) {
                                sc->min_std_y = fq.std_y;
                            }
                            if (!fq.valid) sc->flat_or_green_frames++;
                        }
                        struct dijun_rp_bottom15_scan b15;
                        if (dijun_rp_scan_yuv_bottom15((const uint8_t *)va, mlen,
                                                       expected_w, expected_h,
                                                       stride, slice_h, pfmt, &b15) == 0 && b15.valid) {
                            if (b15.zero_pct > sc->max_bot15_zero_pct) {
                                sc->max_bot15_zero_pct = b15.zero_pct;
                            }
                            frames_checked++;
                        }
                        dijun_bench_lb_read_sync_end(&rsg);
                        if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                    }
                }
            }
            (void)oh->ni_release_buf(cs, nwb, -1);
        }

        int32_t cur_st = -1;
        if (avp->get_state(player, &cur_st) == OH_AV_ERR_OK) {
            pthread_mutex_lock(&pctx.mu);
            pctx.state = cur_st;
            if (cur_st == RP_AVP_STATE_PLAYING) pctx.seen_playing = 1;
            else if (cur_st == RP_AVP_STATE_COMPLETED) pctx.seen_completed = 1;
            else if (cur_st == RP_AVP_STATE_ERROR) { pctx.err_count++; pctx.last_err = -8; }
            pthread_mutex_unlock(&pctx.mu);
        }

        uint64_t now = dijun_bench_now_ns();
        pthread_mutex_lock(&pctx.mu);
        int has_e = (pctx.err_count > 0u);
        int comp = pctx.seen_completed;
        int playing = pctx.seen_playing;
        if (comp && completed_ts == 0ULL) completed_ts = now;
        int stop_now = 0;
        if (has_e) stop_now = 1;
        else if (comp && (now - completed_ts) >= 150000000ULL) stop_now = 1;
        else if (playing && (now - play_t0) >= 3200000000ULL && sc->frames_acquired >= 25u) stop_now = 1;
        if (!stop_now) {
            struct timespec ts; rp45_make_rt_deadline(&ts, 20u);
            (void)pthread_cond_timedwait(&pctx.cv, &pctx.mu, &ts);
        }
        pthread_mutex_unlock(&pctx.mu);
        if (stop_now) break;
    }

    sc->play_elapsed_ms = (double)(dijun_bench_now_ns() - play_t0) / 1e6;
    sc->frames_rendered = sc->frames_acquired;
    pthread_mutex_lock(&pctx.mu);
    sc->seen_prepared = pctx.seen_prepared;
    sc->seen_playing = pctx.seen_playing;
    sc->seen_completed = pctx.seen_completed;
    sc->final_state = pctx.state;
    sc->async_err_count = pctx.err_count;
    sc->last_async_err = pctx.last_err;
    pthread_mutex_unlock(&pctx.mu);

    if (sc->async_err_count > 0u) {
        char m[96];
        snprintf(m, sizeof(m), "avplayer_err=%u(%d:%s)",
                 sc->async_err_count, sc->last_async_err, pctx.last_err_msg);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (!sc->seen_prepared || !sc->seen_playing) {
        char m[64];
        snprintf(m, sizeof(m), "state_missing(prep=%d,play=%d,fin=%d)",
                 sc->seen_prepared, sc->seen_playing, sc->final_state);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (!sc->seen_completed && sc->frames_acquired < 25u) {
        char m[64];
        snprintf(m, sizeof(m), "not_completed_and_low_frames(%u<25)", sc->frames_acquired);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (frames_checked == 0u || sc->flat_or_green_frames > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "pixel_invalid(chk=%u,bad=%u,std=%.1f)",
                 frames_checked, sc->flat_or_green_frames, sc->min_std_y);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }
    if (sc->max_bot15_zero_pct >= 1.0) {
        char m[64];
        snprintf(m, sizeof(m), "bottom15_zero=%.2f%%>=1.0%%", sc->max_bot15_zero_pct);
        rp_append_reason(sc->fail_reason, sizeof(sc->fail_reason), m);
    }

cleanup:
    if (player) {
        (void)avp->stop(player);
        if (avp->release_sync) (void)avp->release_sync(player);
        else if (avp->release) (void)avp->release(player);
    }
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow:
     * NEVER call nw_destroy; OH_NativeImage_Destroy frees it internally. */
    win = NULL;
    (void)win;
    if (cs) {
        for (int i = 0; i < 32; i++) {
            OHNativeWindowBuffer *nwb = NULL; int ffd = -1;
            if (oh->ni_acquire_buf(cs, &nwb, &ffd) != 0 || !nwb) {
                if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                break;
            }
            if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
            (void)oh->ni_release_buf(cs, nwb, -1);
        }
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(cs);
        oh->ni_destroy(&cs);
    }
    close(fd);
    pthread_cond_destroy(&pctx.cv);
    pthread_mutex_destroy(&pctx.mu);

    (void)dijun_bench_read_vpu_irqs(&sc->vpu_irq_after, NULL);
    sc->vpu_irq_delta = (sc->vpu_irq_after >= sc->vpu_irq_before)
                            ? (sc->vpu_irq_after - sc->vpu_irq_before) : 0ULL;
    (void)dijun_rp_eval_strict_hw_vpu_irq(opts && opts->strict_hw, sc->vpu_irq_delta,
                                          sc->fail_reason, sizeof(sc->fail_reason));
    sc->passed = (sc->fail_reason[0] == '\0') ? 1 : 0;
}

void rp_run_case_5_avplayer_e2e(const struct dijun_rp_run_opts *opts,
                                const struct dijun_ohos_media_api *oh,
                                struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "rp5_avplayer_e2e_ts_and_mp4");
    snprintf(r->codec, sizeof(r->codec), "ts+mp4");
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);
    uint64_t t0 = dijun_bench_now_ns();

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    struct rp_avplayer_api avp;
    if (rp_load_avplayer_api(&avp) != 0) {
        char m[192];
        snprintf(m, sizeof(m), "libavplayer_dlopen_failed(%s)", avp.err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto finish;
    }

    const struct {
        const char *sub_id;
        const char *file_name;
        uint32_t w, h;
        int is_10bit;
    } containers[3] = {
        { "rp5a_ts_720p_h264_aac",   "rp1_imgo_720p_h264_bframe.ts",     1280u, 720u, 0 },
        { "rp5b_mp4_536_h264_aac",   "rp2_widescreen_1280x536_h264.mp4", 1280u, 536u, 0 },
        { "rp5c_mp4_804_hevc10_aac", "rp3_aimax_1920x804_hevc10.mp4",    1920u, 804u, 1 },
    };

    r->subcase_count = 3u;
    for (uint32_t i = 0u; i < 3u; i++) {
        rp5_run_one_container(opts, oh, &avp, containers[i].sub_id, containers[i].file_name,
                              containers[i].w, containers[i].h, containers[i].is_10bit,
                              &r->subcases[i]);
        r->acquired_frames += r->subcases[i].frames_acquired;
        r->rendered_frames += r->subcases[i].frames_rendered;
        r->async_err_count += r->subcases[i].async_err_count;
        if (r->subcases[i].max_bot15_zero_pct > r->max_bottom15_zero_pct) {
            r->max_bottom15_zero_pct = r->subcases[i].max_bot15_zero_pct;
        }
        if (!r->subcases[i].passed) {
            char m[128];
            snprintf(m, sizeof(m), "%s:%s", containers[i].sub_id, r->subcases[i].fail_reason);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
    }

finish:
    r->wall_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before) ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    {
        uint64_t sub_irqs[DIJUN_RP_MAX_SUBCASES] = { 0ULL };
        int sub_pass[DIJUN_RP_MAX_SUBCASES] = { 0 };
        uint32_t scnt = (r->subcase_count <= DIJUN_RP_MAX_SUBCASES) ? r->subcase_count : DIJUN_RP_MAX_SUBCASES;
        for (uint32_t si = 0u; si < scnt; si++) {
            sub_irqs[si] = r->subcases[si].vpu_irq_delta;
            sub_pass[si] = r->subcases[si].passed;
        }
        (void)dijun_rp_eval_rp5_case_strict_hw(opts && opts->strict_hw,
                                               sub_irqs, sub_pass, scnt,
                                               r->vpu_irq_delta,
                                               r->fail_reason, sizeof(r->fail_reason));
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
 * Per-Case Structured Console Summary, Suite Table & JSON Report Writer
 * ============================================================================ */

void rp_print_case_summary(const struct rp_case_result *r)
{
    if (!r) return;
    printf("[RP] %-4s %-34s rend=%u acq=%u err=%u wall=%.1fms fps=%.2f bot15=%.3f%% "
           "psnr=%.2fdB reconf=%u irq=%llu fd=%+d",
           r->passed ? "PASS" : "FAIL",
           r->case_id, r->rendered_frames, r->acquired_frames, r->async_err_count,
           r->wall_ms, r->steady_fps, r->max_bottom15_zero_pct,
           r->min_psnr_clean, r->reconfig_cnt,
           (unsigned long long)r->vpu_irq_delta, r->fd_delta);
    if (strcmp(r->case_id, "rp1_imgo_paced_720p_bframe_corrupt") == 0) {
        printf(" held=%u/%u corrupt=%u miss=%u(%.2f/s,lines=%u) pts_err=%.2fms(viol=%u)",
               r->max_held_fifo, r->max_held_total, r->corrupt_injected,
               r->diag_miss.miss_count, r->diag_miss.miss_per_sec, r->diag_miss.miss_lines,
               r->pts_max_err_ms, r->pts_monotonic_violations);
    } else if (strcmp(r->case_id, "rp2_widescreen_1280x536_surf") == 0) {
        printf(" bh=%dx%d(s=%d,sz=%d,fmt=%d) pic_h=%d res=[%d,%d,%d,%d,%d,%d]",
               r->bh_width, r->bh_height, r->bh_stride, r->bh_size, r->bh_format,
               r->desc_pic_height,
               r->bh_reserve[0], r->bh_reserve[1], r->bh_reserve[2],
               r->bh_reserve[3], r->bh_reserve[4], r->bh_reserve[5]);
    } else if (strncmp(r->case_id, "rp3", 3u) == 0) {
        printf(" bh_fmt=%d desc_nbfmt=%d std_y=%.1f hvcc=%d(0x%02x,%uB)",
               r->bh_format, r->desc_nb_format, r->min_std_y,
               r->hvcc_mode, r->hvcc_first_byte, r->hvcc_record_bytes);
    } else if (strcmp(r->case_id, "rp4_hw_gles_oes_visual_readback") == 0) {
        printf(" renderer=\"%s\"", r->gles_renderer);
    } else if (r->stride_mode) {
        printf(" renderer=\"%s\" subcases=%u", r->gles_renderer, r->subcase_count);
    } else if (r->seek_mode) {
        printf(" rounds=%u held=%u/%u pts_err=%.2fms(viol=%u) diag_err=%u hdrs_obs=%u(min_avail=%u)",
               r->seek_round_count, r->max_held_fifo, r->max_held_total,
               r->pts_max_err_ms, r->pts_monotonic_violations,
               r->seek_diag.fatal_error_total, r->seek_diag.hdrs_rdy_count,
               r->seek_diag.hdrs_rdy_avail_min);
    }
    if (r->fail_reason[0]) {
        printf(" reason=\"%s\"", r->fail_reason);
    }
    printf("\n");

    for (uint32_t k = 0u; k < r->seek_round_count; k++) {
        const struct dijun_rp_seek_round_metrics *rm = &r->seek_rounds[k];
        printf("     [RP6] %-4s %-28s au=%u strip=%d held=%u+pin%u(repl=%d) "
               "1st=%.1fms(fs=%.1fms) rend=%u/%u pts_err=%lldus(max=%.2fms,viol=%u) "
               "psnr=%.2fdB(n=%u) bot15=%.3f%% hdrs_avail=%d diag_err=%u%s%s\n",
               rm->passed ? "PASS" : "FAIL", rm->round_id, rm->target_au, rm->strip_param_sets,
               rm->held_fifo_before, rm->pinned_surf_before, rm->pinned_replaced,
               rm->first_frame_ms, rm->flush_start_ms,
               rm->rendered_frames, rm->acquired_frames,
               (long long)rm->first_pts_err_us, rm->pts_max_err_ms, rm->pts_monotonic_violations,
               rm->min_psnr_db, rm->psnr_samples, rm->max_bottom15_zero_pct,
               rm->hdrs_rdy_avail_obs, rm->diag_fatal_errors,
               rm->fail_reason[0] ? " err=" : "", rm->fail_reason);
    }

    for (uint32_t i = 0u; i < r->subcase_count; i++) {
        const struct rp_subcase_result *sc = &r->subcases[i];
        if (strcmp(r->case_id, "rp4_hw_gles_oes_visual_readback") == 0) {
            printf("     [RP4] %-4s %-18s acq=%u mod=0x%016llx fmt=%d topG=%.2f%% midG=%.2f%% "
                   "botG=%.2f%% botBlk=%.2f%% midLuma=%.1f corr=%.3f sy=%.1f%s%s\n",
                   sc->passed ? "PASS" : "FAIL", sc->sub_id, sc->frames_acquired,
                   (unsigned long long)sc->bh_modifier, sc->bh_format,
                   sc->top15_green_pct, sc->mid15_green_pct, sc->bot15_green_pct,
                   sc->bot15_black_pct, sc->mid_luma_mean, sc->color_corr, sc->tex_mtx_sy,
                   sc->fail_reason[0] ? " err=" : "", sc->fail_reason);
        } else if (sc->stride_mode) {
            printf("     [RP8] %-4s %-24s bh=%dx%d(s=%d,exp=%d,fmt=%d,mod=0x%llx) acq=%u an=%u "
                   "corr(all=%.4f,top=%.4f,mid=%.4f,bot=%.4f) "
                   "rgba_drift=%dpx(err=%d,miss=%u) "
                   "cpu_y_drift=%dpx(miss=%u) cpu_uv_drift=%dpx(miss=%u) "
                   "bot15G=%.3f%% cpuBot15=%.3f%% irq=%llu fd=%+d%s%s\n",
                   sc->passed ? "PASS" : "FAIL", sc->sub_id,
                   sc->bh_width, sc->bh_height, sc->bh_stride, sc->expected_bh_stride,
                   sc->bh_format, (unsigned long long)sc->bh_modifier,
                   sc->frames_acquired, sc->frames_analyzed,
                   sc->rp8_rgba.corr_full, sc->rp8_rgba.corr_top,
                   sc->rp8_rgba.corr_mid, sc->rp8_rgba.corr_bot,
                   sc->rp8_rgba.max_row_drift_px, sc->rp8_rgba.max_exp_err_px,
                   sc->rp8_rgba.missing_edges,
                   sc->rp8_cpu.y_max_row_drift_px, sc->rp8_cpu.y_missing_edges,
                   sc->rp8_cpu.uv_max_row_drift_px, sc->rp8_cpu.uv_missing_edges,
                   sc->rp8_rgba.bot15_green_pct, sc->rp8_cpu.bot15_zero_pct,
                   (unsigned long long)sc->vpu_irq_delta, sc->fd_delta,
                   sc->fail_reason[0] ? " err=" : "", sc->fail_reason);
        } else if (sc->seek_mode) {
            printf("     [RP7] %-4s %-30s res=%ux%u(pic=%dx%d) fmt=%d rounds=%u "
                   "max1st=%.1fms psnr=%.2fdB(n=%u) bot15=%.3f%% irq=%llu fd=%+d diag_err=%u%s%s\n",
                   sc->passed ? "PASS" : "FAIL", sc->sub_id,
                   sc->width, sc->height, sc->desc_pic_width, sc->desc_pic_height,
                   sc->bh_format, sc->seek_round_count, sc->max_first_frame_ms,
                   sc->min_psnr_db, sc->psnr_samples, sc->max_bot15_zero_pct,
                   (unsigned long long)sc->vpu_irq_delta, sc->fd_delta,
                   sc->seek_diag.fatal_error_total,
                   sc->fail_reason[0] ? " err=" : "", sc->fail_reason);
            for (uint32_t k = 0u; k < sc->seek_round_count; k++) {
                const struct dijun_rp_seek_round_metrics *rm = &sc->seek_rounds[k];
                printf("           -> %-4s %-28s au=%u strip=%d held=%u+pin%u(repl=%d) "
                       "1st=%.1fms rend=%u pts_err=%lldus(viol=%u) psnr=%.2fdB bot15=%.3f%% "
                       "hdrs_avail=%d%s%s\n",
                       rm->passed ? "PASS" : "FAIL", rm->round_id, rm->target_au, rm->strip_param_sets,
                       rm->held_fifo_before, rm->pinned_surf_before, rm->pinned_replaced,
                       rm->first_frame_ms, rm->rendered_frames,
                       (long long)rm->first_pts_err_us, rm->pts_monotonic_violations,
                       rm->min_psnr_db, rm->max_bottom15_zero_pct, rm->hdrs_rdy_avail_obs,
                       rm->fail_reason[0] ? " err=" : "", rm->fail_reason);
            }
        } else {
            printf("     [RP5] %-4s %-24s prep=%d play=%d comp=%d fin=%d acq=%u "
                   "irq=%llu bot15=%.2f%% stdY=%.1f t=%.0fms%s%s\n",
                   sc->passed ? "PASS" : "FAIL", sc->sub_id,
                   sc->seen_prepared, sc->seen_playing, sc->seen_completed, sc->final_state,
                   sc->frames_acquired, (unsigned long long)sc->vpu_irq_delta,
                   sc->max_bot15_zero_pct, sc->min_std_y,
                   sc->play_elapsed_ms,
                   sc->fail_reason[0] ? " err=" : "", sc->fail_reason);
        }
    }
    fflush(stdout);
}

static void rp_json_str(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"') fputs("\\\"", fp);
            else if (*p == '\\') fputs("\\\\", fp);
            else if (*p == '\n') fputs("\\n", fp);
            else if (*p == '\r') fputs("\\r", fp);
            else if (*p == '\t') fputs("\\t", fp);
            else if (*p < 0x20u) fprintf(fp, "\\u%04x", (unsigned int)*p);
            else fputc((int)*p, fp);
        }
    }
    fputc('"', fp);
}

static void rp_json_seek_diag_and_rounds(FILE *fp,
                                         const char *indent,
                                         const struct dijun_rp_seek_diag_audit *diag,
                                         const struct dijun_rp_seek_round_metrics *rounds,
                                         uint32_t round_count)
{
    fprintf(fp, "%s\"seek_diag\": {\"readable\": %s, \"rotated\": %s, \"lines_scanned\": %u, "
                "\"fatal_error_total\": %u, \"err_minus256\": %u, \"err_minus27\": %u, "
                "\"err_80001000\": %u, \"err_80001009\": %u, \"err_add_buf_fail\": %u, "
                "\"hdrs_rdy_count\": %u, \"hdrs_rdy_avail_min\": %u, \"hdrs_rdy_avail_last\": %d, "
                "\"hdrs_rdy_avail_obs\": [",
            indent,
            diag->readable ? "true" : "false",
            diag->rotated ? "true" : "false",
            diag->lines_scanned, diag->fatal_error_total,
            diag->err_minus256_cnt, diag->err_minus27_cnt,
            diag->err_80001000_cnt, diag->err_80001009_cnt, diag->err_add_buf_fail_cnt,
            diag->hdrs_rdy_count, diag->hdrs_rdy_avail_min, diag->hdrs_rdy_avail_last);
    uint32_t obs_n = (diag->hdrs_rdy_count < DIJUN_RP_MAX_HDRS_RDY_OBS)
                         ? diag->hdrs_rdy_count : DIJUN_RP_MAX_HDRS_RDY_OBS;
    for (uint32_t o = 0u; o < obs_n; o++) {
        fprintf(fp, "%u%s", diag->hdrs_rdy_avail_obs[o], (o + 1u < obs_n) ? ", " : "");
    }
    fprintf(fp, "]},\n");
    fprintf(fp, "%s\"seek_rounds\": [\n", indent);
    for (uint32_t k = 0u; k < round_count; k++) {
        const struct dijun_rp_seek_round_metrics *rm = &rounds[k];
        fprintf(fp, "%s  {\"round_id\": ", indent); rp_json_str(fp, rm->round_id);
        fprintf(fp, ", \"target_au\": %u, \"strip_param_sets\": %s, \"resend_codec_data\": %s, "
                    "\"held_fifo_before\": %u, \"pinned_surf_before\": %u, \"pinned_replaced\": %s, "
                    "\"pts_offset_us\": %lld, \"expected_first_pts_us\": %lld, \"actual_first_pts_us\": %lld, "
                    "\"first_pts_err_us\": %lld, \"flush_start_ms\": %.3f, \"first_frame_ms\": %.3f, "
                    "\"first_frame_from_start_ms\": %.3f, \"in_frames\": %u, \"out_frames\": %u, "
                    "\"rendered_frames\": %u, \"acquired_frames\": %u, \"pts_monotonic_violations\": %u, "
                    "\"pts_max_err_ms\": %.3f, \"min_psnr_db\": %.2f, \"psnr_samples\": %u, "
                    "\"max_bottom15_zero_pct\": %.4f, \"bottom15_zero_pixels_max\": %llu, "
                    "\"bottom15_frames_checked\": %u, \"hdrs_rdy_avail_obs\": %d, "
                    "\"hdrs_rdy_obs_count\": %u, \"diag_fatal_errors\": %u, \"reached_eos\": %s, "
                    "\"passed\": %s, \"fail_reason\": ",
                rm->target_au,
                rm->strip_param_sets ? "true" : "false",
                rm->resend_codec_data ? "true" : "false",
                rm->held_fifo_before, rm->pinned_surf_before,
                rm->pinned_replaced ? "true" : "false",
                (long long)rm->pts_offset_us,
                (long long)rm->expected_first_pts_us,
                (long long)rm->actual_first_pts_us,
                (long long)rm->first_pts_err_us,
                rm->flush_start_ms, rm->first_frame_ms, rm->first_frame_from_start_ms,
                rm->in_frames, rm->out_frames, rm->rendered_frames, rm->acquired_frames,
                rm->pts_monotonic_violations, rm->pts_max_err_ms,
                rm->min_psnr_db, rm->psnr_samples,
                rm->max_bottom15_zero_pct, (unsigned long long)rm->bottom15_zero_pixels_max,
                rm->bottom15_frames_checked, rm->hdrs_rdy_avail_obs,
                rm->hdrs_rdy_obs_count, rm->diag_fatal_errors,
                rm->reached_eos ? "true" : "false",
                rm->passed ? "true" : "false");
        rp_json_str(fp, rm->fail_reason);
        fprintf(fp, "}%s\n", (k + 1u < round_count) ? "," : "");
    }
    fprintf(fp, "%s]", indent);
}

static int rp_write_json_report(const char *path, const struct rp_suite_report *rep)
{
    if (!path || !path[0] || !rep) return -EINVAL;
    FILE *fp = fopen(path, "w");
    if (!fp) return -errno;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"suite_version\": "); rp_json_str(fp, rep->suite_version); fprintf(fp, ",\n");
    fprintf(fp, "  \"real_player_mode\": true,\n");
    fprintf(fp, "  \"streams_dir\": "); rp_json_str(fp, rep->streams_dir); fprintf(fp, ",\n");
    fprintf(fp, "  \"strict_hw\": %s,\n", rep->strict_hw ? "true" : "false");
    fprintf(fp, "  \"overall_pass\": %s,\n", rep->overall_pass ? "true" : "false");
    fprintf(fp, "  \"summary\": {\n");
    fprintf(fp, "    \"passed\": %u, \"failed\": %u, \"skipped\": %u,\n",
            rep->passed_count, rep->failed_count, rep->skipped_count);
    fprintf(fp, "    \"fd_start\": %d, \"fd_end\": %d, \"fd_delta\": %d, \"warmup_fds\": %d,\n",
            rep->fd_start, rep->fd_end, rep->fd_delta, rep->warmup_fds);
    fprintf(fp, "    \"vpu_irq_delta\": %llu\n",
            (unsigned long long)((rep->vpu_irq_after >= rep->vpu_irq_before)
                                     ? (rep->vpu_irq_after - rep->vpu_irq_before) : 0ULL));
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"cases\": [\n");
    for (uint32_t i = 0u; i < rep->case_count; i++) {
        const struct rp_case_result *r = &rep->cases[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"case_id\": "); rp_json_str(fp, r->case_id); fprintf(fp, ",\n");
        fprintf(fp, "      \"codec\": "); rp_json_str(fp, r->codec); fprintf(fp, ",\n");
        fprintf(fp, "      \"component_name\": "); rp_json_str(fp, r->component_name); fprintf(fp, ",\n");
        fprintf(fp, "      \"width\": %u, \"height\": %u, \"bit_depth\": %u,\n",
                r->width, r->height, r->bit_depth);
        fprintf(fp, "      \"in_frames\": %u, \"out_frames\": %u, \"rendered_frames\": %u, \"acquired_frames\": %u,\n",
                r->in_frames, r->out_frames, r->rendered_frames, r->acquired_frames);
        fprintf(fp, "      \"async_err_count\": %u, \"last_async_err\": %d, \"reconfig_cnt\": %u,\n",
                r->async_err_count, r->last_async_err, r->reconfig_cnt);
        fprintf(fp, "      \"wall_ms\": %.3f, \"steady_fps\": %.2f,\n", r->wall_ms, r->steady_fps);
        fprintf(fp, "      \"max_bottom15_zero_pct\": %.4f, \"bottom15_zero_pixels_max\": %llu, \"bottom15_frames_checked\": %u,\n",
                r->max_bottom15_zero_pct, (unsigned long long)r->bottom15_zero_pixels_max, r->bottom15_frames_checked);
        fprintf(fp, "      \"min_psnr_clean\": %.2f, \"avg_psnr_db\": %.2f, \"psnr_samples\": %u, \"min_std_y\": %.2f,\n",
                r->min_psnr_clean, r->avg_psnr_db, r->psnr_samples, r->min_std_y);
        fprintf(fp, "      \"imgo_pacing\": {\"max_held_fifo\": %u, \"max_held_total\": %u, \"corrupt_injected\": %u, "
                    "\"pts_monotonic_violations\": %u, \"pts_max_err_ms\": %.3f, "
                    "\"diag_readable\": %s, \"diag_rotated\": %s, \"ext_buf_miss_count\": %u, "
                    "\"ext_buf_miss_lines\": %u, \"ext_buf_miss_per_sec\": %.3f},\n",
                r->max_held_fifo, r->max_held_total, r->corrupt_injected,
                r->pts_monotonic_violations, r->pts_max_err_ms,
                r->diag_miss.readable ? "true" : "false",
                r->diag_miss.rotated ? "true" : "false",
                r->diag_miss.miss_count, r->diag_miss.miss_lines, r->diag_miss.miss_per_sec);
        fprintf(fp, "      \"buffer_handle\": {\"captured\": %s, \"width\": %d, \"height\": %d, \"stride\": %d, "
                    "\"size\": %d, \"format\": %d, \"usage_hex\": \"0x%llx\", \"modifier\": \"0x%016llx\", "
                    "\"reserve_fds\": %u, \"reserve_ints\": %u, \"reserve\": [%d, %d, %d, %d, %d, %d]},\n",
                r->bh_captured ? "true" : "false", r->bh_width, r->bh_height, r->bh_stride,
                r->bh_size, r->bh_format, (unsigned long long)r->bh_usage,
                (unsigned long long)r->bh_modifier, r->bh_reserve_fds, r->bh_reserve_ints,
                r->bh_reserve[0], r->bh_reserve[1], r->bh_reserve[2],
                r->bh_reserve[3], r->bh_reserve[4], r->bh_reserve[5]);
        fprintf(fp, "      \"output_desc\": {\"pic_width\": %d, \"pic_height\": %d, \"stride\": %d, "
                    "\"slice_height\": %d, \"nb_format\": %d},\n",
                r->desc_pic_width, r->desc_pic_height, r->desc_stride,
                r->desc_slice_height, r->desc_nb_format);
        if (r->hvcc_mode) {
            fprintf(fp, "      \"hvcc\": {\"first_byte\": \"0x%02x\", \"record_bytes\": %u},\n",
                    r->hvcc_first_byte, r->hvcc_record_bytes);
        }
        if (r->gles_renderer[0]) {
            fprintf(fp, "      \"gles_renderer\": "); rp_json_str(fp, r->gles_renderer); fprintf(fp, ",\n");
            fprintf(fp, "      \"gles_vendor\": "); rp_json_str(fp, r->gles_vendor); fprintf(fp, ",\n");
            fprintf(fp, "      \"gles_version\": "); rp_json_str(fp, r->gles_version); fprintf(fp, ",\n");
        }
        if (r->seek_mode) {
            fprintf(fp, "      \"seek_flush\": {\n");
            fprintf(fp, "        \"target_hold_fifo\": %u,\n", r->seek_target_hold_fifo);
            rp_json_seek_diag_and_rounds(fp, "        ", &r->seek_diag,
                                         r->seek_rounds, r->seek_round_count);
            fprintf(fp, "\n      },\n");
        }
        if (r->subcase_count > 0u) {
            fprintf(fp, "      \"subcases\": [\n");
            for (uint32_t j = 0u; j < r->subcase_count; j++) {
                const struct rp_subcase_result *sc = &r->subcases[j];
                fprintf(fp, "        {\"sub_id\": "); rp_json_str(fp, sc->sub_id);
                fprintf(fp, ", \"file\": "); rp_json_str(fp, sc->file_name);
                fprintf(fp, ", \"res\": \"%ux%u\", \"frames_rendered\": %u, \"frames_acquired\": %u, "
                            "\"async_err_count\": %u, \"vpu_irq_delta\": %llu, \"modifier\": \"0x%016llx\", \"bh_format\": %d, "
                            "\"top15_green_pct\": %.3f, \"mid15_green_pct\": %.3f, \"bottom15_green_pct\": %.3f, "
                            "\"bottom15_black_pct\": %.3f, \"mid_luma_mean\": %.2f, \"color_corr\": %.4f, "
                            "\"seen_prepared\": %s, \"seen_playing\": %s, \"seen_completed\": %s, "
                            "\"final_state\": %d, \"max_bot15_zero_pct\": %.3f, \"min_std_y\": %.2f, ",
                        sc->width, sc->height, sc->frames_rendered, sc->frames_acquired,
                        sc->async_err_count, (unsigned long long)sc->vpu_irq_delta,
                        (unsigned long long)sc->bh_modifier, sc->bh_format,
                        sc->top15_green_pct, sc->mid15_green_pct, sc->bot15_green_pct,
                        sc->bot15_black_pct, sc->mid_luma_mean, sc->color_corr,
                        sc->seen_prepared ? "true" : "false",
                        sc->seen_playing ? "true" : "false",
                        sc->seen_completed ? "true" : "false",
                        sc->final_state, sc->max_bot15_zero_pct, sc->min_std_y);
                if (sc->seek_mode) {
                    fprintf(fp, "\"bh_height\": %d, \"min_psnr_db\": %.2f, \"avg_psnr_db\": %.2f, \"psnr_samples\": %u, "
                                "\"max_first_frame_ms\": %.3f, \"pts_monotonic_violations\": %u, "
                                "\"pts_max_err_ms\": %.3f, \"desc_pic_width\": %d, \"desc_pic_height\": %d, "
                                "\"fd_delta\": %d,\n",
                            sc->bh_height, sc->min_psnr_db, sc->avg_psnr_db, sc->psnr_samples,
                            sc->max_first_frame_ms, sc->pts_monotonic_violations,
                            sc->pts_max_err_ms, sc->desc_pic_width, sc->desc_pic_height,
                            sc->fd_delta);
                    rp_json_seek_diag_and_rounds(fp, "          ", &sc->seek_diag,
                                                 sc->seek_rounds, sc->seek_round_count);
                    fprintf(fp, ",\n          ");
                }
                if (sc->stride_mode) {
                    fprintf(fp, "\"expected_bh_stride\": %d, \"bad_align64_stride\": %d, "
                                "\"bh_width\": %d, \"bh_height\": %d, \"bh_stride\": %d, \"bh_size\": %d, "
                                "\"bh_usage_hex\": \"0x%llx\", \"frames_analyzed\": %u, "
                                "\"gl_err_count\": %u, \"diag_fatal_errors\": %u, \"ext_pool_observed\": %s, "
                                "\"fd_delta\": %d, "
                                "\"rgba_stride\": {\"valid\": %s, \"corr_full\": %.4f, \"corr_top\": %.4f, "
                                "\"corr_mid\": %.4f, \"corr_bot\": %.4f, \"edges_expected\": %u, "
                                "\"rows_checked\": %u, \"missing_edges\": %u, \"max_row_drift_px\": %d, "
                                "\"max_exp_err_px\": %d, \"bot15_green_pct\": %.3f, \"bot15_green_px\": %llu, "
                                "\"bot15_black_pct\": %.3f}, "
                                "\"cpu_nv12_stride\": {\"valid\": %s, \"stride_bytes\": %u, \"slice_height\": %u, "
                                "\"edges_expected\": %u, \"y_rows_checked\": %u, \"uv_rows_checked\": %u, "
                                "\"y_missing_edges\": %u, \"uv_missing_edges\": %u, "
                                "\"y_max_row_drift_px\": %d, \"y_max_exp_err_px\": %d, "
                                "\"uv_max_row_drift_px\": %d, \"uv_max_exp_err_px\": %d, "
                                "\"uv_vert_shift_luma_px\": %d, \"uv_vert_edges_checked\": %u, \"uv_vert_edges_missing\": %u, "
                                "\"bot15_zero_pct\": %.3f, \"bot15_zero_px\": %llu}, ",
                            sc->expected_bh_stride, sc->bad_align64_stride,
                            sc->bh_width, sc->bh_height, sc->bh_stride, sc->bh_size,
                            (unsigned long long)sc->bh_usage, sc->frames_analyzed,
                            sc->gl_err_count, sc->diag_fatal_errors,
                            sc->ext_pool_observed ? "true" : "false",
                            sc->fd_delta,
                            sc->rp8_rgba.valid ? "true" : "false",
                            sc->rp8_rgba.corr_full, sc->rp8_rgba.corr_top,
                            sc->rp8_rgba.corr_mid, sc->rp8_rgba.corr_bot,
                            sc->rp8_rgba.edges_expected, sc->rp8_rgba.rows_checked,
                            sc->rp8_rgba.missing_edges, sc->rp8_rgba.max_row_drift_px,
                            sc->rp8_rgba.max_exp_err_px, sc->rp8_rgba.bot15_green_pct,
                            (unsigned long long)sc->rp8_rgba.bot15_green_px,
                            sc->rp8_rgba.bot15_black_pct,
                            sc->rp8_cpu.valid ? "true" : "false",
                            sc->rp8_cpu.stride_bytes, sc->rp8_cpu.slice_height,
                            sc->rp8_cpu.edges_expected, sc->rp8_cpu.y_rows_checked,
                            sc->rp8_cpu.uv_rows_checked, sc->rp8_cpu.y_missing_edges,
                            sc->rp8_cpu.uv_missing_edges, sc->rp8_cpu.y_max_row_drift_px,
                            sc->rp8_cpu.y_max_exp_err_px, sc->rp8_cpu.uv_max_row_drift_px,
                            sc->rp8_cpu.uv_max_exp_err_px, sc->rp8_cpu.uv_vert_shift_luma_px,
                            sc->rp8_cpu.uv_vert_edges_checked, sc->rp8_cpu.uv_vert_edges_missing,
                            sc->rp8_cpu.bot15_zero_pct,
                            (unsigned long long)sc->rp8_cpu.bot15_zero_px);
                }
                fprintf(fp, "\"passed\": %s, \"fail_reason\": ", sc->passed ? "true" : "false");
                rp_json_str(fp, sc->fail_reason);
                fprintf(fp, "}%s\n", (j + 1u < r->subcase_count) ? "," : "");
            }
            fprintf(fp, "      ],\n");
        }
        fprintf(fp, "      \"vpu_irq_delta\": %llu, \"fd_delta\": %d,\n",
                (unsigned long long)r->vpu_irq_delta, r->fd_delta);
        fprintf(fp, "      \"passed\": %s, \"fail_reason\": ", r->passed ? "true" : "false");
        rp_json_str(fp, r->fail_reason);
        fprintf(fp, "\n    }%s\n", (i + 1u < rep->case_count) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");

    int ferr = ferror(fp);
    fclose(fp);
    return ferr ? -EIO : 0;
}

static void rp_warmup_process_singletons(const struct dijun_rp_run_opts *opts,
                                         const struct dijun_ohos_media_api *oh)
{
    if (!oh) return;
    if (oh->get_cap) {
        (void)oh->get_cap(oh->mime_hevc, false);
        (void)oh->get_cap(oh->mime_avc, false);
    }

    /* 1. Trigger libdisplay_buffer_vdi_impl.z.so one-shot /dev/kmsg singleton FD cache
     *    via a paired OH_NativeBuffer Alloc -> Map -> Unmap -> Unreference cycle. */
    if (oh->nb_alloc && oh->nb_unref) {
        OH_NativeBuffer_Config wcfg;
        memset(&wcfg, 0, sizeof(wcfg));
        wcfg.width  = 64;
        wcfg.height = 64;
        wcfg.format = OH_NB_FMT_RGBA_8888;
        wcfg.usage  = (int32_t)(OH_NB_USAGE_CPU_READ | OH_NB_USAGE_CPU_WRITE | OH_NB_USAGE_MEM_DMA);
        wcfg.stride = 0;
        OH_NativeBuffer *wnb = oh->nb_alloc(&wcfg);
        if (wnb) {
            void *wva = NULL;
            if (oh->nb_map && oh->nb_map(wnb, &wva) == 0 && wva) {
                if (oh->nb_unmap) (void)oh->nb_unmap(wnb);
            }
            /* Owning OH_NativeBuffer from OH_NativeBuffer_Alloc: must pair with nb_unref. */
            (void)oh->nb_unref(wnb);
        }
    }

    /* 2. If rp4 or rp8 is selected, warm up /dev/mali0 and EGL process singletons without
     *    leaking any user surface or context. */
    if (rp_case_matches(opts, "rp4_hw_gles_oes_visual_readback") ||
        rp_case_matches(opts, "rp8_non128_stride_mali_oes") ||
        rp_case_matches(opts, "rp9_ultrawide_lolm_3360x1440_1680x720")) {
        struct rp_egl_gles_api wg;
        if (rp_load_egl_gles_api(oh, &wg) == 0) {
            RP_EGLDisplay wdpy = wg.eglGetDisplay(RP_EGL_DEFAULT_DISPLAY);
            if (wdpy != RP_EGL_NO_DISPLAY) {
                RP_EGLint wmaj = 0, wmin = 0;
                if (wg.eglInitialize(wdpy, &wmaj, &wmin)) {
                    if (wg.eglTerminate) (void)wg.eglTerminate(wdpy);
                }
            }
            if (wg.eglReleaseThread) (void)wg.eglReleaseThread();
        }
    }

    /* 3. If rp5 is selected, warm up media_service IPC singleton via a paired
     *    OH_AVPlayer_Create -> OH_AVPlayer_ReleaseSync/Release cycle. */
    if (rp_case_matches(opts, "rp5_avplayer_e2e_ts_and_mp4")) {
        struct rp_avplayer_api wavp;
        if (rp_load_avplayer_api(&wavp) == 0) {
            OH_AVPlayer *wp = wavp.create();
            if (wp) {
                if (wavp.release_sync) (void)wavp.release_sync(wp);
                else if (wavp.release) (void)wavp.release(wp);
            }
        }
    }
}

int dijun_rp_run_suite(const struct dijun_rp_run_opts *opts)
{
    if (!opts) return 2;
    struct rp_suite_report *rep = (struct rp_suite_report *)calloc(1u, sizeof(*rep));
    if (!rep) return 1;

    snprintf(rep->suite_version, sizeof(rep->suite_version), "%s", RP_SUITE_VERSION_STR);
    snprintf(rep->streams_dir, sizeof(rep->streams_dir), "%s",
             opts->streams_dir ? opts->streams_dir : "");
    rep->strict_hw = opts->strict_hw;
    (void)dijun_bench_read_vpu_irqs(&rep->vpu_irq_before, &rep->vpu_irq_lines);

    printf("[DIJUN-VPU-REALPLAYER] version=%s streams_dir=%s strict_hw=%d vpu_irq_lines=%u\n",
           rep->suite_version, rep->streams_dir, rep->strict_hw, rep->vpu_irq_lines);

    struct dijun_ohos_media_api oh;
    int fd_pre_warm = dijun_bench_count_open_fds();
    int oh_ok = (dijun_ohos_media_api_load(&oh) == 0);
    if (oh_ok) {
        rp_warmup_process_singletons(opts, &oh);
    }
    rep->fd_start = dijun_bench_count_open_fds();
    if (fd_pre_warm >= 0 && rep->fd_start > fd_pre_warm) {
        rep->warmup_fds = rep->fd_start - fd_pre_warm;
    }

    if (!oh_ok) {
        fprintf(stderr, "[DIJUN-VPU-REALPLAYER] OHOS media API dlopen failed: %s\n", oh.load_error);
    }

    if (rp_case_matches(opts, "rp1_imgo_paced_720p_bframe_corrupt")) {
        rp_run_case_1_imgo_paced(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp2_widescreen_1280x536_surf")) {
        rp_run_case_2_widescreen_536(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp3a_aimax_1920x804_10bit_annexb")) {
        rp_run_case_3_aimax_10bit(opts, oh_ok ? &oh : NULL, 0, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp3b_aimax_1920x804_10bit_hvcc")) {
        rp_run_case_3_aimax_10bit(opts, oh_ok ? &oh : NULL, 1, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp4_hw_gles_oes_visual_readback")) {
        rp_run_case_4_hw_gles_oes(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp5_avplayer_e2e_ts_and_mp4")) {
        rp_run_case_5_avplayer_e2e(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp6_seek_flush_h264_annexb_held_surf")) {
        rp_run_case_6_seek_flush_h264(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp7_seek_flush_hevc_10bit_hvcc_and_8bit_536")) {
        rp_run_case_7_seek_flush_hevc10_and_536(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp8_non128_stride_mali_oes")) {
        rp_run_case_8_non128_stride_mali_oes(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }
    if (rp_case_matches(opts, "rp9_ultrawide_lolm_3360x1440_1680x720")) {
        rp_run_case_9_ultrawide_lolm(opts, oh_ok ? &oh : NULL, &rep->cases[rep->case_count++]);
    }

    if (oh_ok) dijun_ohos_media_api_unload(&oh);
    (void)dijun_bench_read_vpu_irqs(&rep->vpu_irq_after, NULL);
    rep->fd_end = dijun_bench_count_open_fds();
    if (rep->fd_start >= 0 && rep->fd_end >= 0) {
        rep->fd_delta = rep->fd_end - rep->fd_start;
    }

    for (uint32_t i = 0u; i < rep->case_count; i++) {
        if (rep->cases[i].skipped) rep->skipped_count++;
        else if (rep->cases[i].passed) rep->passed_count++;
        else rep->failed_count++;
    }
    rep->overall_pass = (rep->failed_count == 0u && rep->passed_count > 0u && rep->fd_delta == 0) ? 1 : 0;

    printf("\n==================== DIJUN VPU --real-player SUMMARY ====================\n");
    printf("Cases: passed=%u failed=%u skipped=%u | overall=%s | fd_delta=%+d (warmup=%d)\n",
           rep->passed_count, rep->failed_count, rep->skipped_count,
           rep->overall_pass ? "PASS" : "FAIL", rep->fd_delta, rep->warmup_fds);
    printf("=========================================================================\n");

    if (opts->report_json && opts->report_json[0]) {
        int jrc = rp_write_json_report(opts->report_json, rep);
        if (jrc == 0) {
            printf("[DIJUN-VPU-REALPLAYER] JSON report written: %s\n", opts->report_json);
        } else {
            fprintf(stderr, "[DIJUN-VPU-REALPLAYER] Failed to write JSON report %s (%d)\n",
                    opts->report_json, jrc);
        }
    }

    int rc = rep->overall_pass ? 0 : 1;
    free(rep);
    return rc;
}
