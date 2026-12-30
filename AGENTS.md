# AGENTS.md (PaeoniaOS-Devices/xiaomi-xring-o1-bsp)

## 1. Identity & Real Status
- **Repository**: `PaeoniaOS-Devices/xiaomi-xring-o1-bsp` - Userspace hardware adaptation layer (BSP) for Xiaomi XRING O1 devices.
- **Real Status**: `Host-Tested-Only` (CI and clean-container host checks only; downstream hardware bring-up is out-of-band).
- **Scope**: Tooling and source components for porting; **not** a standalone operating system, with **zero** vendor closed-source images, firmware, or proprietary binaries committed.

## 2. Directory Ownership & Key Symbols
- `common/`: 12 subsystems (`display-vdi`, `gpu-hdr-opencl`, `vpu-bridge`, `npu-bridge`, `ril-bridge`, `camera-daemon`, `power-typec`, `peripherals`, `audio-bt-dac`, `security-fingerprint`, `perf-standby`, `recovery-platform`).
- `profiles/xiaomi/dijun/`: `board.conf`, `HARDWARE.md`, `android-container/`, `fs/`, `flasher/` (`flash_mainline_final_r3p5p1.{sh,bat}`).
- `Makefile` (`hygiene`, `host-tests`, `check`), `scripts/check_hygiene.py`.

## 3. Clean-Container Verified Commands & CI Boundary
```bash
python3 scripts/check_hygiene.py
make CC=gcc check
```
- **CI Verifies**: hygiene, shell/Python syntax checks, and bench-suite host C11 unit tests.
- **CI Does NOT Verify**: subsystem ARM64 cross-builds requiring external OHOS/NDK toolchains, flashing, or on-device hardware validation.

## 4. Hard Invariants
- **DCO 1.1**: Every commit requires `Signed-off-by: Name <email>` (`git commit -s`); preserve single-branch `main`.
- **License Boundary**: `Apache-2.0` (`LICENSE`, `NOTICE`, selected helper files `MIT`). Never mix `GPL-2.0-only` code into `Apache-2.0`/`MIT` directories or vice versa.
- **Zero Blobs & Zero Private URLs**: No vendor firmware/binaries/closed-source images, no workstation paths, and no uncreated/private repository 404 URLs.
- **No Middot Punctuation**: Keep docs, comments, and templates free of middot characters (`U+00B7` and `U+30FB`).
- **Cross-Repo Doc Sync**: On push/PR changes affecting layout, CLI, or status, sync this `README.md`/`README.zh-CN.md`, `PaeoniaOS/docs`, `PaeoniaOS/PaeoniaOS` (`manifests/devices.toml`), `PaeoniaOS/devices`, and org profile READMEs.

## 5. Anti-Hallucination & Known Limits
- Subsystem ARM64 cross-builds require external OHOS/NDK toolchains via `PAEONIA_LLVM_ROOT`, `PAEONIA_SYSROOT`, `PAEONIA_OHOS_DEPS`, `ANDROID_NDK_HOME`, and `PAEONIA_CORE_DIR`.
- Windows `profiles/xiaomi/dijun/flasher/*.bat` scripts must stay pure 7-bit ASCII with strict CRLF line endings.
- Historical one-off milestone/wave scripts and local workstation paths are excluded at export time.
- Do not invent unexported scripts, unverified commands, or synthetic device test results; cite exact paths and exit codes.

## 6. PR Discipline
- Keep PRs in **Draft** until local self-checks, DCO sign-off, and cross-repo doc updates are complete.
- Do not insert bare `@username` or `@org/team` mentions in PR text, templates, or code comments.
- Preserve Scheme 1 single-user `.github/CODEOWNERS` routing (no `@.../team-*` entries).
