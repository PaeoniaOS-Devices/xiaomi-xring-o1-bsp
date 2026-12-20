[English](README.md) | **简体中文**

# `bsp/npu-oss-adapter/` — U-3b2 纯开源 NPU 可逆双后端适配器与 Batch-2B 套件

本目录承载小米 15S Pro（`dijun` / XRING O1）`U-3b2` 纯开源零闭源 NPU 推理栈与主线 `dijun_npu_bridge` / OpenHarmony NNRT HDI v2.1 之间的纯 C11 可逆双后端适配器、Day-0 `Enforcing=1` 最小纯 allow SELinux 增量策略，以及 `Batch-2B` 四项可逆实硅实验脚本。

## 目录结构

- `include/dijun_npu_oss_backend.h`：纯 C11 双后端路由、可控开关解析、`#255` `ts_hw` 毛刺回退与 NNRT HDI v2.1 能力接口。
- `include/dijun_npu_dual_server.h`：与主线 `dijun_npu_proto.h` 线协议 100% 兼容的 `SOCK_SEQPACKET + SCM_RIGHTS` 服务接口（支持 OHOS `init` `ondemand` 套接字继承与 `poll(-1)` 零周期唤醒）。
- `src/dijun_npu_oss_backend.c`：双后端核心路由、DMA-BUF 越界/恶意 fd/W-W/R-W 重叠硬护栏与线程安全原子切换。
- `src/dijun_npu_oss_xring_binding.c`：直连 `#255 libxring_npu_nnrt`（VIP9000 洁净室独立开源链接器 + 4 阶段 `/dev/hpc-rpmsg` + `HDEV_DMA_BUFF_MAP(0x7)` + `ts_hw` 回退）的纯 C11 绑定层。
- `src/dijun_npu_dual_server.c` & `src/dijun_npu_bridge_dual_main.c`：可独立运行的 OHOS musl ARM64 PIE 双后端守护进程与诊断自检入口。
- `configs/init.dijun.npu_oss.cfg`：由 PID 1 `init` 托管的 `U-3b2` `L4` 可逆并线配置；通过持久化参数 `persist.dijun.npu.backend=stock|oss|oss-fallback`（默认严格 `stock`，`disabled=1`，零改变现役主力）在独立套接字 `/dev/unix/socket/dijun/npu_oss.v1` 按需启停纯开源 VIP9000 NPU 服务（`uid=root`, `gid=[system,root]`, `caps=[]`, `secon=u:r:dijun_sidecar_bridge:s0`），支持一键切回 `stock`。
- `selinux/`：`u3b2_npu_oss_hpc.cil`（18 条纯 `allow`，含 `init_40` 直接拉起与 `sigchld` 最小规则，0 新域、0 `base_typeattr_`、0 `sh_40` 放权）、`u1_open_batterysecret_enforcing.cil` 及配套 `file_contexts` 增量规则（注：合并主线 `vendor_common.cil` 时须同步移除 baseline 遗留 `(allow sh_40 dijun_npu_device ...)` 以达成 MAC + DAC 双层 Fail-Closed）。
- `scripts/`：`Batch-2B` 四项可逆实硅验证脚本与 `u3b2_hotbind_npu_oss_test.sh`（`MS_BIND` 免刷机真机热测方案）。
- `tests/`：宿主机 5 模（Normal / ASan+UBSan+LSan / TSan / Clang & GCC FORTIFY_SOURCE=3）单元测试套件。

## 核心安全不变量

1. **默认主力保底**：缺省开关严格为 `fallback_stock=1, oss_backend=0`（`STOCK_ONLY`），零主动扰动主力机 `dijun_npu_bridge`。
2. **纯开源直通与受控回退**：切至 `oss-strict`（`oss_backend=1, fallback_stock=0`）时 100% 绕过闭源 `npu_runtime`，遇不支持算子/模型严格 Fail-Closed 返回 `-ENOTSUP`；切至 `oss-fallback`（`oss_backend=1, fallback_stock=1`）时仅对 `-ENOTSUP/-EPROTONOSUPPORT` 受控回退，一切越界、恶意 fd、重叠与硬件错误始终 Fail-Closed。
3. **无权扩与零残留**：SELinux CIL 严格保持 `new_domains=0` 与 `secilc35 -v -O`（无 `-N`）`+0/+0`；全部 Batch-2B 实硅脚本均内置 `EXIT/INT/TERM` 回退陷阱与显式 stdout 哨兵。
