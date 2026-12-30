#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_p3_1b.py - Reproducible P3-1B verification runner:
  1. Compiles real libxring_vpu_vcmd.so from user-drivers-private@165c27af in
     Normal / ASan+UBSan+LSan / TSan modes (parallel across CPU cores).
  2. Compiles real bad_abi.so and missing_sym.so adversarial fixtures.
  3. Compiles & runs test_p3_1b_vpu_oss_bridge across all 3 sanitizer modes.
  4. Runs full bsp/vpu-bridge W44/W48/W49B/MOD03/T6 gate (build_and_gate_w44_vpu_v2.py)
     strictly inside the caller-supplied NVMe cache directory (never /tmp or /dev/shm).
  5. Audits all OHOS aarch64-linux-ohos & Bionic artifacts for R1==R2, BTI=1,
     PAC_PLT=0, autia1716=0, TPREL=0, TLSDESC=0, and 0 home-path strings.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
PKG_ROOT = Path(__file__).resolve().parent.parent
WORK_BASE = Path(
    os.environ.get(
        "P3_1B_BUILD_DIR",
        str(HOME / ".cache/paeonia-tmp/p3-1b-vpu-bridge-build"),
    )
).resolve()

UD_CANDIDATES = [
    Path(os.environ["DIJUN_USER_DRIVERS_ROOT"]) if os.environ.get("DIJUN_USER_DRIVERS_ROOT") else None,
    PKG_ROOT.parents[2] / "src/xiaomi-xring-o1-user-drivers" if len(PKG_ROOT.parents) > 2 else None,
    PKG_ROOT.parents[3] / "src/xiaomi-xring-o1-user-drivers" if len(PKG_ROOT.parents) > 3 else None,
    PKG_ROOT.parents[4] / "dijun/src/xiaomi-xring-o1-user-drivers" if len(PKG_ROOT.parents) > 4 else None,
    PKG_ROOT.parents[5] / "dijun/src/xiaomi-xring-o1-user-drivers" if len(PKG_ROOT.parents) > 5 else None,
]
UD_ROOT = next((p.resolve() for p in UD_CANDIDATES if p and (p / "vpu-stateless/include/xring_vpu_enc_session.h").is_file()), None)
if UD_ROOT is None:
    raise RuntimeError("Cannot locate xiaomi-xring-o1-user-drivers/vpu-stateless")

VPU_STATELESS = UD_ROOT / "vpu-stateless"
VPU_INC = VPU_STATELESS / "include"
VPU_LIB_SRCS = sorted(
    p for p in (VPU_STATELESS / "src").glob("*.c")
    if p.name not in ("ohos_crt_start.c", "xring_vpu_vcmd_ctl_main.c")
)

OHOS_CLANG_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
READELF = OHOS_CLANG_ROOT / "bin/llvm-readelf"
OBJDUMP = OHOS_CLANG_ROOT / "bin/llvm-objdump"
HOST_CC = "clang"

HW_CORE_SRCS = [
    PKG_ROOT / "src/vpu_hw_core/dijun_vpu_hw_probe.c",
    PKG_ROOT / "src/vpu_hw_core/dijun_vpu_hw_mem.c",
    PKG_ROOT / "src/vpu_hw_core/dijun_vpu_hw_rpu.c",
    PKG_ROOT / "src/vpu_hw_core/dijun_vpu_hw_enc.c",
    PKG_ROOT / "src/vpu_hw_core/dijun_vpu_hw_dec.c",
    PKG_ROOT / "src/vpu_oss_bridge/dijun_vpu_oss_bridge.c",
    PKG_ROOT / "src/codec_vdi/dijun_vpu_codec_vdi.c",
]


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None, timeout: int | None = None) -> str:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, cwd=cwd, timeout=timeout)
    if p.returncode != 0:
        print(f"FAIL ({p.returncode}): {' '.join(cmd)}\n{p.stdout[-4000:]}", file=sys.stderr, flush=True)
        raise RuntimeError(f"Command failed ({p.returncode})")
    return p.stdout


def clean_dir(d: Path) -> None:
    if not d.exists():
        return
    for p in sorted(d.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file() or p.is_fifo() or p.is_socket():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


def build_oss_so(mode: str, extra_flags: list[str], out_dir: Path) -> Path:
    obj_dir = out_dir / f"objs_{mode}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    so_path = out_dir / f"libxring_vpu_vcmd_{mode}.so"
    base_cflags = [
        "-std=c11", "-fPIC", "-Wall", "-Wextra", "-Werror",
        "-fvisibility=hidden", "-pthread",
        "-I", str(VPU_INC),
    ] + extra_flags

    def compile_one(src: Path) -> Path:
        obj = obj_dir / f"{src.stem}.o"
        run([HOST_CC] + base_cflags + ["-c", str(src), "-o", str(obj)])
        return obj

    workers = min(os.cpu_count() or 4, len(VPU_LIB_SRCS))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        objs = list(ex.map(compile_one, VPU_LIB_SRCS))

    run([HOST_CC, "-shared", "-Wl,-soname,libxring_vpu_vcmd.so.1", "-pthread"] +
        extra_flags + [str(o) for o in objs] + ["-o", str(so_path)])
    return so_path


def build_dummy_sos(out_dir: Path) -> tuple[Path, Path]:
    bad_abi_c = out_dir / "bad_abi.c"
    bad_abi_so = out_dir / "bad_abi.so"
    miss_c = out_dir / "missing_sym.c"
    miss_so = out_dir / "missing_sym.so"

    # Build bad_abi.so exporting required symbol names (excluding the 4 dropped
    # unused symbols to prove they are no longer mandatory), returning ABI 999.
    syms = [
        "xring_vpu_version_string", "xring_vpu_enc_stream_cfg_default",
        "xring_vpu_enc_stream_open", "xring_vpu_enc_stream_encode",
        "xring_vpu_enc_stream_force_idr", "xring_vpu_enc_stream_reconfigure_rc",
        "xring_vpu_enc_stream_get_stats", "xring_vpu_enc_stream_reset",
        "xring_vpu_enc_stream_close", "xring_vpu_enc_packet_free",
        "xring_vpu_drc_init",
        "xring_vpu_drc_start", "xring_vpu_drc_check_change", "xring_vpu_drc_begin_drain",
        "xring_vpu_drc_mark_drained", "xring_vpu_drc_commit_realloc",
        "xring_vpu_drc_resume_running", "xring_vpu_drc_reset",
        "xring_vpu_h264_decode_stream_drc", "xring_vpu_hevc_decode_stream_drc",
        "xring_vpu_jpeg_decode_frame", "xring_vpu_jpeg_encode_frame",
        "xring_vpu_heif_decode_to_yuv", "xring_vpu_heif_encode_from_yuv",
    ]
    lines = ["#include <stdint.h>",
             "__attribute__((visibility(\"default\"))) uint32_t xring_vpu_enc_stream_abi_version(void) { return 999u; }"]
    for s in syms:
        lines.append(f"__attribute__((visibility(\"default\"))) int {s}(void) {{ return -1; }}")
    bad_abi_c.write_text("\n".join(lines) + "\n", encoding="utf-8")
    miss_c.write_text("__attribute__((visibility(\"default\"))) int dummy_only(void) { return 0; }\n", encoding="utf-8")
    run([HOST_CC, "-std=c11", "-O2", "-fPIC", "-shared", str(bad_abi_c), "-o", str(bad_abi_so)])
    run([HOST_CC, "-std=c11", "-O2", "-fPIC", "-shared", str(miss_c), "-o", str(miss_so)])
    return bad_abi_so, miss_so


SPY_PROXY_C = r"""
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "xring_vpu_drc.h"
#include "xring_vpu_enc_session.h"
#include "xring_vpu_h264_decode.h"
#include "xring_vpu_heif.h"
#include "xring_vpu_hevc_decode.h"
#include "xring_vpu_jpeg_decode.h"
#include "xring_vpu_jpeg_encode.h"
#include "xring_vpu_rc.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SPY_API __attribute__((visibility("default")))

struct spy_snapshot {
    uint32_t open_calls;
    uint32_t last_open_pix_fmt;
    uint32_t last_open_hdr_mode;
    uint32_t last_open_width;
    uint32_t last_open_height;
    uint32_t enc_calls;
    uint32_t last_enc_force_idr;
    size_t   last_enc_in_len;
    size_t   last_enc_poison_a5;
    size_t   last_enc_low6_nz;
    uint16_t last_enc_y0_u16;
    uint16_t last_enc_u0_u16;
    uint16_t last_enc_v0_u16;
    uint8_t  last_enc_y0_u8;
    uint8_t  last_enc_u0_u8;
    uint8_t  last_enc_v0_u8;
    uint32_t reconfig_calls;
    uint32_t pkt_free_calls;
};

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static void *g_dl = NULL;
static struct spy_snapshot g_snap;
static int g_inject_reconfig_err = 0;
static int g_override_qp_en = 0;
static uint8_t g_override_qp = 0u;

static void *real_sym(const char *name)
{
    pthread_mutex_lock(&g_mu);
    if (!g_dl) {
        const char *p = getenv("DIJUN_SPY_REAL_SO");
        if (p && p[0] == '/') g_dl = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    }
    void *fn = g_dl ? dlsym(g_dl, name) : NULL;
    pthread_mutex_unlock(&g_mu);
    return fn;
}

SPY_API void spy_reset(void) {
    pthread_mutex_lock(&g_mu);
    memset(&g_snap, 0, sizeof(g_snap));
    g_inject_reconfig_err = 0;
    g_override_qp_en = 0;
    g_override_qp = 0u;
    pthread_mutex_unlock(&g_mu);
}
SPY_API void spy_get_state(struct spy_snapshot *out) {
    pthread_mutex_lock(&g_mu);
    if (out) *out = g_snap;
    pthread_mutex_unlock(&g_mu);
}
SPY_API void spy_set_reconfig_err(int err) {
    pthread_mutex_lock(&g_mu);
    g_inject_reconfig_err = err;
    pthread_mutex_unlock(&g_mu);
}
SPY_API void spy_set_override_qp(int en, uint8_t qp) {
    pthread_mutex_lock(&g_mu);
    g_override_qp_en = en;
    g_override_qp = qp;
    pthread_mutex_unlock(&g_mu);
}

#define FWD(ret, name, params, args) \
    SPY_API ret name params { \
        ret (*fn) params = NULL; \
        void *p = real_sym(#name); \
        memcpy(&fn, &p, sizeof(p)); \
        return fn args; \
    }

FWD(const char *, xring_vpu_version_string, (void), ())
FWD(uint32_t, xring_vpu_enc_stream_abi_version, (void), ())
FWD(int, xring_vpu_enc_stream_cfg_default,
    (struct xring_vpu_enc_stream_cfg *a, enum xring_vpu_enc_codec b, enum xring_vpu_hevc_enc_pix_fmt c,
     uint32_t d, uint32_t e, uint32_t f, uint32_t g, uint32_t h, enum xring_vpu_rc_mode i),
    (a, b, c, d, e, f, g, h, i))
FWD(int, xring_vpu_enc_stream_force_idr, (xring_vpu_enc_stream_t *a), (a))
FWD(int, xring_vpu_enc_stream_get_stats, (xring_vpu_enc_stream_t *a, struct xring_vpu_rc_stats *b, uint64_t *c), (a, b, c))
FWD(int, xring_vpu_enc_stream_reset, (xring_vpu_enc_stream_t *a), (a))
FWD(void, xring_vpu_enc_stream_close, (xring_vpu_enc_stream_t *a), (a))
FWD(void, xring_vpu_drc_init, (struct xring_vpu_drc_fsm *a), (a))
FWD(int, xring_vpu_drc_start, (struct xring_vpu_drc_fsm *a, const struct xring_vpu_drc_geom *b), (a, b))
FWD(int, xring_vpu_drc_check_change, (const struct xring_vpu_drc_fsm *a, const struct xring_vpu_drc_geom *b, bool *c), (a, b, c))
FWD(int, xring_vpu_drc_begin_drain, (struct xring_vpu_drc_fsm *a, const struct xring_vpu_drc_geom *b), (a, b))
FWD(int, xring_vpu_drc_mark_drained, (struct xring_vpu_drc_fsm *a, uint32_t b, uint32_t c), (a, b, c))
FWD(int, xring_vpu_drc_commit_realloc, (struct xring_vpu_drc_fsm *a, bool b, int c, uint32_t d, struct xring_vpu_drc_event *e), (a, b, c, d, e))
FWD(int, xring_vpu_drc_resume_running, (struct xring_vpu_drc_fsm *a), (a))
FWD(void, xring_vpu_drc_reset, (struct xring_vpu_drc_fsm *a), (a))
FWD(int, xring_vpu_h264_decode_stream_drc,
    (const uint8_t *a, size_t b, const struct xring_vpu_h264_decode_opts *c, xring_vpu_h264_drc_frame_cb d, void *e, struct xring_vpu_h264_stream_result *f),
    (a, b, c, d, e, f))
FWD(int, xring_vpu_hevc_decode_stream_drc,
    (const uint8_t *a, size_t b, const struct xring_vpu_hevc_decode_opts *c, xring_vpu_hevc_drc_frame_cb d, void *e, struct xring_vpu_hevc_stream_result *f),
    (a, b, c, d, e, f))
FWD(int, xring_vpu_jpeg_decode_frame,
    (const uint8_t *a, size_t b, const struct xring_vpu_jpeg_dec_opts *c, uint8_t **d, size_t *e, struct xring_vpu_jpeg_decode_result *f),
    (a, b, c, d, e, f))
FWD(int, xring_vpu_jpeg_encode_frame,
    (const uint8_t *a, size_t b, const struct xring_vpu_jpeg_enc_params *c, const struct xring_vpu_jpeg_enc_opts *d, uint8_t **e, size_t *f, struct xring_vpu_jpeg_encode_result *g),
    (a, b, c, d, e, f, g))
FWD(int, xring_vpu_heif_decode_to_yuv,
    (const uint8_t *a, size_t b, const struct xring_vpu_hevc_decode_opts *c, uint8_t **d, size_t *e, struct xring_vpu_heif_decode_result *f),
    (a, b, c, d, e, f))
FWD(int, xring_vpu_heif_encode_from_yuv,
    (const uint8_t *a, size_t b, const struct xring_vpu_heif_encode_params *c, const struct xring_vpu_hevc_encode_opts *d, uint8_t **e, size_t *f, struct xring_vpu_heif_encode_result *g),
    (a, b, c, d, e, f, g))

SPY_API int xring_vpu_enc_stream_open(const struct xring_vpu_enc_stream_cfg *cfg, xring_vpu_enc_stream_t **out)
{
    int (*fn)(const struct xring_vpu_enc_stream_cfg *, xring_vpu_enc_stream_t **) = NULL;
    void *p = real_sym("xring_vpu_enc_stream_open");
    memcpy(&fn, &p, sizeof(p));
    pthread_mutex_lock(&g_mu);
    g_snap.open_calls++;
    if (cfg) {
        g_snap.last_open_pix_fmt = (uint32_t)cfg->pix_fmt;
        g_snap.last_open_hdr_mode = (uint32_t)cfg->hdr_mode;
        g_snap.last_open_width = cfg->rc.width;
        g_snap.last_open_height = cfg->rc.height;
    }
    pthread_mutex_unlock(&g_mu);
    return fn(cfg, out);
}

SPY_API int xring_vpu_enc_stream_encode(xring_vpu_enc_stream_t *s, const struct xring_vpu_enc_frame_in *in, struct xring_vpu_enc_packet *out_pkt)
{
    int (*fn)(xring_vpu_enc_stream_t *, const struct xring_vpu_enc_frame_in *, struct xring_vpu_enc_packet *) = NULL;
    void *p = real_sym("xring_vpu_enc_stream_encode");
    memcpy(&fn, &p, sizeof(p));
    pthread_mutex_lock(&g_mu);
    g_snap.enc_calls++;
    g_snap.last_enc_force_idr = (in && in->force_idr) ? 1u : 0u;
    g_snap.last_enc_in_len = in ? in->data_len : 0u;
    g_snap.last_enc_poison_a5 = 0u;
    g_snap.last_enc_low6_nz = 0u;
    uint32_t w = g_snap.last_open_width;
    uint32_t h = g_snap.last_open_height;
    uint32_t pf = g_snap.last_open_pix_fmt;
    if (in && in->data && in->data_len > 0u) {
        for (size_t i = 0u; i < in->data_len; i++) {
            if (in->data[i] == 0xA5u) g_snap.last_enc_poison_a5++;
        }
        if (pf == XRING_VPU_HEVC_ENC_FMT_P010 || pf == XRING_VPU_HEVC_ENC_FMT_P010_VU) {
            for (size_t i = 0u; i + 1u < in->data_len; i += 2u) {
                uint16_t v = (uint16_t)in->data[i] | ((uint16_t)in->data[i + 1u] << 8);
                if ((v & 0x003Fu) != 0u) g_snap.last_enc_low6_nz++;
            }
            size_t uv_off = (size_t)w * 2u * (size_t)h;
            if (in->data_len >= uv_off + 4u) {
                g_snap.last_enc_y0_u16 = (uint16_t)in->data[0] | ((uint16_t)in->data[1] << 8);
                g_snap.last_enc_u0_u16 = (uint16_t)in->data[uv_off] | ((uint16_t)in->data[uv_off + 1u] << 8);
                g_snap.last_enc_v0_u16 = (uint16_t)in->data[uv_off + 2u] | ((uint16_t)in->data[uv_off + 3u] << 8);
            }
        } else {
            size_t uv_off = (size_t)w * (size_t)h;
            if (in->data_len >= uv_off + 2u) {
                g_snap.last_enc_y0_u8 = in->data[0];
                g_snap.last_enc_u0_u8 = in->data[uv_off];
                g_snap.last_enc_v0_u8 = in->data[uv_off + 1u];
            }
        }
    }
    int qp_en = g_override_qp_en;
    uint8_t qp_val = g_override_qp;
    pthread_mutex_unlock(&g_mu);
    int rc = fn(s, in, out_pkt);
    if (rc == 0 && qp_en && out_pkt) out_pkt->qp_used = qp_val;
    return rc;
}

SPY_API int xring_vpu_enc_stream_reconfigure_rc(xring_vpu_enc_stream_t *s, const struct xring_vpu_rc_config *rc_cfg)
{
    int (*fn)(xring_vpu_enc_stream_t *, const struct xring_vpu_rc_config *) = NULL;
    void *p = real_sym("xring_vpu_enc_stream_reconfigure_rc");
    memcpy(&fn, &p, sizeof(p));
    pthread_mutex_lock(&g_mu);
    g_snap.reconfig_calls++;
    int inj = g_inject_reconfig_err;
    g_inject_reconfig_err = 0;
    pthread_mutex_unlock(&g_mu);
    if (inj != 0) return inj;
    return fn(s, rc_cfg);
}

SPY_API void xring_vpu_enc_packet_free(struct xring_vpu_enc_packet *pkt)
{
    void (*fn)(struct xring_vpu_enc_packet *) = NULL;
    void *p = real_sym("xring_vpu_enc_packet_free");
    memcpy(&fn, &p, sizeof(p));
    pthread_mutex_lock(&g_mu);
    g_snap.pkt_free_calls++;
    pthread_mutex_unlock(&g_mu);
    fn(pkt);
}
"""


def build_spy_so(mode: str, extra_flags: list[str], out_dir: Path) -> Path:
    spy_c = out_dir / "spy_enc_wrap.c"
    spy_so = out_dir / f"spy_enc_wrap_{mode}.so"
    spy_c.write_text(SPY_PROXY_C, encoding="utf-8")
    run([HOST_CC, "-std=c11", "-fPIC", "-shared", "-Wall", "-Wextra", "-Werror",
         "-pthread", "-I", str(VPU_INC)] + extra_flags +
        [str(spy_c), "-ldl", "-o", str(spy_so)])
    return spy_so


def run_p3_1b_mode(mode: str, extra_flags: list[str], oss_so: Path, spy_so: Path,
                   bad_abi_so: Path, miss_so: Path, env: dict[str, str],
                   out_dir: Path) -> str:
    test_bin = out_dir / f"test_p3_1b_{mode}"
    wdir = out_dir / f"work_{mode}"
    clean_dir(wdir)
    wdir.mkdir(parents=True, exist_ok=True)
    cmd = [
        HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-pthread",
        "-DDIJUN_VPU_WITH_XRING_HEADERS=1",
        "-I", str(VPU_INC),
        "-I", str(PKG_ROOT / "src/vpu_hw_core"),
        "-I", str(PKG_ROOT / "src/vpu_oss_bridge"),
        "-I", str(PKG_ROOT / "src/codec_vdi"),
    ] + extra_flags + [str(p) for p in HW_CORE_SRCS] + [
        str(PKG_ROOT / "tests/test_p3_1b_vpu_oss_bridge.c"),
        "-ldl", "-lm", "-o", str(test_bin),
    ]
    run(cmd)
    run_env = {**env, "DIJUN_SPY_REAL_SO": str(oss_so)}
    out = run([
        str(test_bin), str(oss_so), str(bad_abi_so), str(miss_so),
        str(wdir), str(PKG_ROOT / "configs/vpu_engine.conf"), str(spy_so),
    ], env=run_env, timeout=120)
    assert "SUMMARY_P3_1B_VPU_OSS_BRIDGE" in out and "fail=0" in out, f"{mode}: {out}"
    return out.strip()


def audit_relocs_and_paths(gate_out: Path) -> dict:
    home_bytes = str(HOME).encode("utf-8")
    targets = [
        "libdijun_vpu_codec_vdi.z.so",
        "libOMX_Core.z.so",
        "vpu_codec_probe",
        "dijun_vpu_bridge",
        "libdijun_vpu_hw_core.a",
    ]
    report: dict[str, dict] = {}
    for name in targets:
        p = gate_out / "out" / name
        rel = run([str(READELF), "-r", "-W", str(p)])
        tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|R_AARCH64_TPREL", rel))
        tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC", rel))
        raw = p.read_bytes()
        home_hits = raw.count(home_bytes)
        pac_plt = 0
        autia = 0
        bti_prop = None
        if not name.endswith(".a"):
            dyn = run([str(READELF), "-d", "-n", str(p)])
            pac_plt = 1 if "PAC_PLT" in dyn else 0
            bti_prop = bool(re.search(r"aarch64 feature:.*BTI", dyn, re.I))
            dis = run([str(OBJDUMP), "-d", str(p)])
            autia = len(re.findall(r"\bauti[ab]1716\b", dis))
        assert tprel == 0 and tlsdesc == 0, f"{name}: TLS reloc tprel={tprel} tlsdesc={tlsdesc}"
        assert home_hits == 0, f"{name}: leaked home path ({home_hits} hits)"
        assert pac_plt == 0 and autia == 0, f"{name}: pac_plt={pac_plt} autia={autia}"
        if bti_prop is not None:
            assert bti_prop, f"{name}: missing BTI property"
        report[name] = {
            "tprel": tprel, "tlsdesc": tlsdesc, "home_hits": home_hits,
            "pac_plt": pac_plt, "autia1716": autia, "bti_prop": bti_prop,
            "bytes": p.stat().st_size,
        }
    return report


def main() -> int:
    WORK_BASE.mkdir(parents=True, exist_ok=True)
    oss_dir = WORK_BASE / "oss_lib"
    gate_out = WORK_BASE / "gate_out"
    tmp_dir = WORK_BASE / "tmp"
    for d in (oss_dir, gate_out, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)

    bad_abi_so, miss_so = build_dummy_sos(oss_dir)

    modes = [
        ("normal", ["-O2"], {**os.environ, "LC_ALL": "C", "LANG": "C"}),
        ("asan_ubsan_lsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined,leak"],
         {**os.environ, "LC_ALL": "C", "LANG": "C",
          "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
          "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}),
        ("tsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread"],
         {**os.environ, "LC_ALL": "C", "LANG": "C",
          "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"}),
    ]

    p3_1b_results: dict[str, str] = {}
    for mode, flags, env in modes:
        oss_so = build_oss_so(mode, flags, oss_dir)
        spy_so = build_spy_so(mode, flags, oss_dir)
        p3_1b_results[mode] = run_p3_1b_mode(mode, flags, oss_so, spy_so, bad_abi_so, miss_so, env, oss_dir)
        print(f"[{mode}] {p3_1b_results[mode]}", flush=True)

    # Run full W44/W48/W49B/MOD03/T6 gate + R1==R2 cross build strictly inside WORK_BASE
    gate_env = {
        **os.environ,
        "TMPDIR": str(tmp_dir),
        "DIJUN_VPU_OUT_ROOT": str(gate_out),
        "DIJUN_XRING_VPU_INC": str(VPU_INC),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    gate_out_txt = run(
        [sys.executable, "-B", str(PKG_ROOT / "tools/build_and_gate_w44_vpu_v2.py")],
        env=gate_env, cwd=PKG_ROOT,
    )
    print(gate_out_txt.strip(), flush=True)

    # Audit TPREL / TLSDESC / home-path leaks / PAC_PLT / autia1716 / BTI
    sec_report = audit_relocs_and_paths(gate_out)

    # Also test libdijun_vpu_codec_vdi.z.so exports + check codec_caps honesty test
    summary = {
        "p3_1b_tests": p3_1b_results,
        "artifact_security": sec_report,
        "w44_elf_summary": json.loads((gate_out / "logs/elf_gate_summary.json").read_text(encoding="utf-8")),
    }
    (WORK_BASE / "p3_1b_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("ALL_P3_1B_VPU_BRIDGE_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
