#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# 小米 15S Pro (dijun / XRING O1) HarmonyOS NEXT 7.0 主轨 R3.5.1 双槽 Bootloader 线刷脚本 (Linux / macOS)
# 版本标识: MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-ANCO-OPT1-S1S4B-FASTDEV-20261208
# 唯一底包基线: 小米 HyperOS OS4.0.5.0.XODCNXM
# 完整中文操作与回退手册请查阅同目录: FLASH-GUIDE.zh-CN.md
#
# 安全与物理顺序契约:
#   1. 刷前零接触设备完成 RELEASE-MANIFEST.json 全量体积与 64 位 SHA-256 核验 (拒软链/多级软链父目录/管道/目录/路径穿越)
#   2. 刷前单设备预检 + 双哨兵核验: fastboot devices 恰 1 台 + 连续两次 getvar product == dijun + unlocked == yes + is-userspace == no
#   3. 严格物理顺序: 先刷小物理分区 (boot/vendor_boot/init_boot/可选 recovery) -> 最后刷 super
#      -> 强制执行 fastboot reboot-bootloader + 等待重连 + 再次双哨兵复验 (防 XRING O1 引导固件异步吞写)
#   4. 仅在明确请求 --wipe-data 并完成双重确认后擦除 userdata (绝不默认擦除, 绝不触碰 metadata 或校准分区)
#   5. 仅允许写入安全分区白名单, 绝不回锁 Bootloader, 绝不触碰底层引导链或校准分区

set -euo pipefail

SCRIPT_DIR="$(CDPATH="" cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd)"
BUILD_VERSION="MAINLINE-FINAL-R3P5P1-OS4050-ENFORCING-ANCO-OPT1-S1S4B-FASTDEV-20261208"
MANIFEST_FILE="${SCRIPT_DIR}/RELEASE-MANIFEST.json"
IMAGES_DIR=""

REBOOT_SETTLE_SEC="${REBOOT_SETTLE_SEC:-3}"
REBOOT_WAIT_TIMEOUT_SEC="${REBOOT_WAIT_TIMEOUT_SEC:-90}"
REBOOT_POLL_INTERVAL_SEC="${REBOOT_POLL_INTERVAL_SEC:-2}"

SLOT=""
SLOT_EXPLICIT=0
SKIP_RECOVERY=0
SUPER_ONLY=0
WIPE_DATA=0
CONFIRM_WIPE_DATA=0
DRY_RUN=0
AUTO_YES=0
NO_REBOOT=0
SERIAL=""

die() {
  echo "[FATAL] $*" >&2
  exit 1
}

to_lower() {
  printf '%s' "$1" | tr 'A-Z' 'a-z'
}

trim_ws() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "${s}"
}

strip_trailing_slashes() {
  local p="$1"
  while [[ "${#p}" -gt 1 && "${p}" == */ ]]; do
    p="${p%/}"
  done
  printf '%s' "${p}"
}

is_system_root_dir() {
  case "$1" in
    "/"|"/tmp"|"/var"|"/etc"|"/bin"|"/sbin"|"/lib"|"/lib64"|"/private"|"/run"|"/home"|"/Users")
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# 逐级向上检查路径及其所有非系统父目录组件均非软链 (防多级父目录软链绕过, 兼容 macOS /var->/private/var)
assert_no_symlink_chain() {
  local raw_path="$1"
  local label="$2"
  local p
  p="$(strip_trailing_slashes "${raw_path}")"
  [[ -n "${p}" ]] || die "安全拦截: ${label} 路径为空"

  # 转为逻辑绝对路径但不解引用软链
  if [[ "${p}" != /* ]]; then
    p="${PWD%/}/${p}"
  fi

  local cur="${p}"
  while [[ -n "${cur}" && "${cur}" != "/" ]]; do
    if ! is_system_root_dir "${cur}"; then
      [[ ! -L "${cur}" ]] || die "安全拦截: ${label} 路径包含软链组件: ${cur}"
    fi
    local next="${cur%/*}"
    if [[ -z "${next}" ]]; then
      break
    fi
    if [[ "${next}" == "${cur}" ]]; then
      break
    fi
    cur="${next}"
  done
}

# 逐段检查从 base_dir 出发的相对路径 rel_path 中每个中间目录及目标文件均非软链
assert_no_symlink_rel_walk() {
  local base_dir="$1"
  local rel_path="$2"
  local label="$3"
  local cur
  cur="$(strip_trailing_slashes "${base_dir}")"
  local rem="${rel_path}"
  local seg=""

  while [[ -n "${rem}" ]]; do
    if [[ "${rem}" == */* ]]; then
      seg="${rem%%/*}"
      rem="${rem#*/}"
    else
      seg="${rem}"
      rem=""
    fi
    if [[ -z "${seg}" || "${seg}" == "." ]]; then
      continue
    fi
    if [[ "${seg}" == ".." ]]; then
      if [[ "${cur}" != "/" ]]; then
        cur="${cur%/*}"
        [[ -n "${cur}" ]] || cur="/"
      fi
      if ! is_system_root_dir "${cur}"; then
        [[ ! -L "${cur}" ]] || die "安全拦截: ${label} 相对路径父目录为软链: ${cur}"
      fi
      continue
    fi
    if [[ "${cur}" == "/" ]]; then
      cur="/${seg}"
    else
      cur="${cur}/${seg}"
    fi
    if ! is_system_root_dir "${cur}"; then
      [[ ! -L "${cur}" ]] || die "安全拦截: ${label} 相对路径包含软链组件: ${cur}"
    fi
  done
}

usage() {
  cat <<'EOF'
用法:
  bash flash_mainline_final_r3p5p1.sh [选项]

说明:
  小米 15S Pro (dijun / XRING O1) HarmonyOS NEXT 7.0 R3.5.1 双槽 Bootloader 线刷脚本。
  手机关机后长按「音量下 + 电源键」进入 Fastboot 界面 (is-userspace=no) 并连接 USB 后执行。

选项:
  --slot <a|b>           指定目标槽位 (仅允许精确 a 或 b; 交互模式未传参时将提示选择)
  --skip-recovery        跳过刷写 recovery_<slot>, 保留机内已有 Recovery
  --super-only           增量升级模式: 仅校验并单刷 super (跳过全部小物理分区)
  --wipe-data            显式请求擦除 userdata (绝不默认擦除; 必须二次确认, 绝不触碰 metadata)
  --confirm-wipe-data    与 --wipe-data --yes 配套的非交互式二次确认开关
  --images-dir <DIR>     指定存放待刷镜像的目录 (默认按 RELEASE-MANIFEST.json 自动定位)
  --manifest <FILE>      指定 RELEASE-MANIFEST.json 路径 (默认脚本同目录清单)
  --dry-run              仅离线校验全部待刷镜像并打印执行计划, 零设备操作
  -y, --yes              跳过普通交互确认 (仍强制 SHA-256 与双哨兵; 非 --super-only 须显式传 --slot)
  --no-reboot            刷完并完成同步复验与设槽后停留在 Bootloader, 不执行最终重启
  -s, --serial <ID>      多设备连接时指定 fastboot 设备序列号
  -h, --help             显示本帮助

环境变量 (可选调优):
  FASTBOOT_BIN             指定 fastboot 可执行文件路径
  REBOOT_SETTLE_SEC        reboot-bootloader 后初始退避秒数 (默认: 3)
  REBOOT_WAIT_TIMEOUT_SEC  等待设备重连回 Bootloader 超时秒数 (默认: 90)
  REBOOT_POLL_INTERVAL_SEC 轮询 fastboot devices 间隔秒数 (默认: 2)

示例:
  # 1. 离线零写入验证 _b 槽完整刷写计划
  bash flash_mainline_final_r3p5p1.sh --slot b --dry-run

  # 2. 全量刷入 _b 槽 (保留现网 /data)
  bash flash_mainline_final_r3p5p1.sh --slot b

  # 3. 全量刷入 _a 槽并跳过重刷 Recovery
  bash flash_mainline_final_r3p5p1.sh --slot a --skip-recovery

  # 4. 仅增量升级 super (跳过小物理分区, 保留当前槽位与 /data)
  bash flash_mainline_final_r3p5p1.sh --super-only
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --slot)
      [[ $# -ge 2 ]] || die "--slot 需要参数 (仅允许 a 或 b)"
      SLOT="$2"
      SLOT_EXPLICIT=1
      shift 2
      ;;
    --slot=*)
      SLOT="${1#*=}"
      SLOT_EXPLICIT=1
      shift
      ;;
    --skip-recovery)
      SKIP_RECOVERY=1
      shift
      ;;
    --super-only)
      SUPER_ONLY=1
      shift
      ;;
    --wipe-data)
      WIPE_DATA=1
      shift
      ;;
    --confirm-wipe-data)
      CONFIRM_WIPE_DATA=1
      shift
      ;;
    --images-dir)
      [[ $# -ge 2 && -n "$2" ]] || die "--images-dir 需要非空目录路径参数"
      IMAGES_DIR="$2"
      shift 2
      ;;
    --images-dir=*)
      IMAGES_DIR="${1#*=}"
      [[ -n "${IMAGES_DIR}" ]] || die "--images-dir= 需要非空目录路径参数"
      shift
      ;;
    --manifest)
      [[ $# -ge 2 && -n "$2" ]] || die "--manifest 需要非空清单文件路径参数"
      MANIFEST_FILE="$2"
      shift 2
      ;;
    --manifest=*)
      MANIFEST_FILE="${1#*=}"
      [[ -n "${MANIFEST_FILE}" ]] || die "--manifest= 需要非空清单文件路径参数"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -y|--yes)
      AUTO_YES=1
      shift
      ;;
    --no-reboot)
      NO_REBOOT=1
      shift
      ;;
    -s|--serial)
      [[ $# -ge 2 && -n "$2" ]] || die "$1 需要非空设备序列号参数"
      SERIAL="$2"
      shift 2
      ;;
    --serial=*)
      SERIAL="${1#*=}"
      [[ -n "${SERIAL}" ]] || die "--serial= 需要非空设备序列号参数"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "未知参数: $1 (运行 --help 查看完整用法)"
      ;;
  esac
done

# ---------------------------------------------------------------------------
# 参数互斥与格式校验
# ---------------------------------------------------------------------------
if [[ ${DRY_RUN} -eq 1 && ${AUTO_YES} -eq 1 ]]; then
  die "拒绝执行: --dry-run 与 --yes 互斥, 请勿同时传入"
fi

if [[ ${CONFIRM_WIPE_DATA} -eq 1 && ${WIPE_DATA} -ne 1 ]]; then
  die "拒绝执行: --confirm-wipe-data 仅可与 --wipe-data 同时使用"
fi

if [[ ${SLOT_EXPLICIT} -eq 1 ]]; then
  case "${SLOT}" in
    a|b) ;;
    *) die "非法 --slot 参数 '${SLOT}' (仅允许精确小写 a 或 b)" ;;
  esac
fi

if [[ -n "${SERIAL}" && ! "${SERIAL}" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$ ]]; then
  die "拒绝执行: 非法设备序列号格式 '${SERIAL}'"
fi

[[ "${REBOOT_SETTLE_SEC}" =~ ^(0|[1-9][0-9]*)$ ]] || die "非法 REBOOT_SETTLE_SEC: '${REBOOT_SETTLE_SEC}'"
[[ "${REBOOT_WAIT_TIMEOUT_SEC}" =~ ^[1-9][0-9]*$ ]] || die "非法 REBOOT_WAIT_TIMEOUT_SEC: '${REBOOT_WAIT_TIMEOUT_SEC}'"
[[ "${REBOOT_POLL_INTERVAL_SEC}" =~ ^(0|[1-9][0-9]*)$ ]] || die "非法 REBOOT_POLL_INTERVAL_SEC: '${REBOOT_POLL_INTERVAL_SEC}'"

if [[ ${AUTO_YES} -eq 1 && ${SUPER_ONLY} -eq 0 && ${SLOT_EXPLICIT} -eq 0 ]]; then
  die "安全拦截: 非交互 --yes 全量模式必须显式指定 --slot b 或 --slot a"
fi

if [[ ${AUTO_YES} -eq 1 && ${WIPE_DATA} -eq 1 && ${CONFIRM_WIPE_DATA} -ne 1 ]]; then
  die "安全拦截: --wipe-data 在 --yes 模式下必须同时传入 --confirm-wipe-data 完成二次确认"
fi

# ---------------------------------------------------------------------------
# 校验并解析 RELEASE-MANIFEST.json (支持 python3 / jq / 纯 POSIX awk 三层兜底)
# ---------------------------------------------------------------------------
MANIFEST_FILE="$(strip_trailing_slashes "${MANIFEST_FILE}")"
[[ -n "${MANIFEST_FILE}" ]] || die "清单文件路径不能为空"
assert_no_symlink_chain "${MANIFEST_FILE}" "清单文件"
[[ ! -p "${MANIFEST_FILE}" && -f "${MANIFEST_FILE}" ]] || die "缺少或非法清单文件: ${MANIFEST_FILE}"
MANIFEST_DIR="$(CDPATH="" cd -- "$(dirname -- "${MANIFEST_FILE}")" >/dev/null && pwd)"
MANIFEST_FILE="${MANIFEST_DIR}/$(basename -- "${MANIFEST_FILE}")"

if [[ -n "${IMAGES_DIR}" ]]; then
  IMAGES_DIR="$(strip_trailing_slashes "${IMAGES_DIR}")"
  assert_no_symlink_chain "${IMAGES_DIR}" "镜像目录"
  [[ -d "${IMAGES_DIR}" ]] || die "镜像目录不存在: ${IMAGES_DIR}"
  IMAGES_DIR="$(CDPATH="" cd -- "${IMAGES_DIR}" >/dev/null && pwd)"
fi

MANIFEST_BUILD_VERSION="${BUILD_VERSION}"
MANIFEST_PRODUCT=""
MANIFEST_SUPER_LAYOUT=""

BOOT_FILENAME=""; BOOT_KIT_REL=""; BOOT_BYTES=""; BOOT_SHA256=""
VBOOT_FILENAME=""; VBOOT_KIT_REL=""; VBOOT_BYTES=""; VBOOT_SHA256=""
IBOOT_FILENAME=""; IBOOT_KIT_REL=""; IBOOT_BYTES=""; IBOOT_SHA256=""
REC_FILENAME=""; REC_KIT_REL=""; REC_BYTES=""; REC_SHA256=""
SUPER_FILENAME=""; SUPER_KIT_REL=""; SUPER_BYTES=""; SUPER_SHA256=""

extract_manifest_records() {
  local mf="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$mf" <<'PY'
import json, sys

def clean_str(val, name):
    if not isinstance(val, str):
        sys.exit(f"manifest field {name} must be string")
    for bad in ("\r", "\n", "\t", "|", "\x00"):
        if bad in val:
            sys.exit(f"manifest field {name} contains forbidden control/delimiter character")
    return val

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    sys.exit("manifest root must be object")

prod = clean_str(data.get("device_product", ""), "device_product")
bver = clean_str(data.get("build_version", ""), "build_version")
sp = data.get("slot_policy", {})
if not isinstance(sp, dict):
    sys.exit("manifest slot_policy must be object")
layout = clean_str(sp.get("super_layout", ""), "super_layout")
print(f"META|device_product|{prod}")
print(f"META|build_version|{bver}")
print(f"META|super_layout|{layout}")

imgs = data.get("images")
if not isinstance(imgs, list):
    sys.exit("manifest images must be array")
for item in imgs:
    if not isinstance(item, dict):
        sys.exit("manifest image entry must be object")
    role = clean_str(item.get("role", ""), "role")
    fname = clean_str(item.get("filename", ""), "filename")
    krel = clean_str(item.get("kit_relpath", ""), "kit_relpath")
    b = item.get("bytes", None)
    if isinstance(b, bool) or not isinstance(b, int) or b <= 0:
        sys.exit(f"manifest invalid bytes for {role}")
    sha = clean_str(item.get("sha256", ""), "sha256")
    print(f"IMG|{role}|{fname}|{krel}|{b}|{sha}")
PY
    return $?
  fi

  if command -v jq >/dev/null 2>&1; then
    jq -er '
      def safe_str($v):
        if ($v | type) != "string" then error("expected string")
        elif (($v | contains("\r")) or ($v | contains("\n")) or ($v | contains("\t")) or ($v | contains("|")) or ($v | contains("\u0000"))) then error("forbidden char")
        else $v end;
      if type != "object" then error("root must be object") else . end |
      if (.images | type) != "array" then error("images must be array") else . end |
      (
        ["META", "device_product", safe_str(.device_product // "")],
        ["META", "build_version", safe_str(.build_version // "")],
        ["META", "super_layout", safe_str(.slot_policy.super_layout // "")],
        (.images[] |
          if type != "object" then error("image must be object") else . end |
          if ((.bytes | type) != "number") or ((.bytes | floor) != .bytes) or (.bytes <= 0) then error("invalid bytes") else . end |
          ["IMG", safe_str(.role // ""), safe_str(.filename // ""), safe_str(.kit_relpath // ""), (.bytes | tostring), safe_str(.sha256 // "")]
        )
      ) | join("|")
    ' "$mf"
    return $?
  fi

  # 纯 POSIX awk 严格逐行状态机兜底 (追踪花括号嵌套深度, 拦截截断 JSON、未闭合对象、转义控制符与非法分隔符)
  awk '
    function unquote(s) {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
      sub(/,$/, "", s)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
      if (substr(s, 1, 1) == "\"" && substr(s, length(s), 1) == "\"") {
        s = substr(s, 2, length(s) - 2)
      }
      if (index(s, "|") > 0 || index(s, "\t") > 0 || index(s, "\\n") > 0 || index(s, "\\r") > 0 || index(s, "\\t") > 0 || index(s, "\\u0000") > 0) {
        bad = 1
      }
      return s
    }
    BEGIN {
      started = 0; depth = 0; root_closed = 0; saw_imgs = 0; in_imgs = 0; in_obj = 0; bad = 0;
      role = ""; fname = ""; krel = ""; bytes = ""; sha = "";
    }
    {
      line = $0
      sub(/\r$/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (line == "") next
      if (!started) {
        if (line != "{") { bad = 1; exit 1 }
        started = 1
        depth = 1
        next
      }
      if (root_closed) {
        bad = 1; exit 1
      }
      if (!in_imgs) {
        if (line == "}" || line == "},") {
          depth--
          if (depth < 0) { bad = 1; exit 1 }
          if (depth == 0) root_closed = 1
          next
        }
        if (line == "{" || line ~ /:[[:space:]]*\{[[:space:]]*$/) {
          depth++
          next
        }
        if (line ~ /^"device_product"[[:space:]]*:/) {
          sub(/^"device_product"[[:space:]]*:[[:space:]]*/, "", line)
          printf "META|device_product|%s\n", unquote(line)
        } else if (line ~ /^"build_version"[[:space:]]*:/) {
          sub(/^"build_version"[[:space:]]*:[[:space:]]*/, "", line)
          printf "META|build_version|%s\n", unquote(line)
        } else if (line ~ /^"super_layout"[[:space:]]*:/) {
          sub(/^"super_layout"[[:space:]]*:[[:space:]]*/, "", line)
          printf "META|super_layout|%s\n", unquote(line)
        } else if (line ~ /^"images"[[:space:]]*:[[:space:]]*\[[[:space:]]*$/) {
          if (depth != 1 || saw_imgs) { bad = 1; exit 1 }
          saw_imgs = 1
          in_imgs = 1
        }
        next
      }
      if (line == "]" || line == "],") {
        if (in_obj) { bad = 1; exit 1 }
        in_imgs = 0
        next
      }
      if (line == "{") {
        if (in_obj) { bad = 1; exit 1 }
        in_obj = 1; role = ""; fname = ""; krel = ""; bytes = ""; sha = ""
        next
      }
      if (line == "}" || line == "},") {
        if (!in_obj) { bad = 1; exit 1 }
        printf "IMG|%s|%s|%s|%s|%s\n", role, fname, krel, bytes, sha
        in_obj = 0
        next
      }
      if (!in_obj) { bad = 1; exit 1 }
      if (line ~ /^"role"[[:space:]]*:/) {
        sub(/^"role"[[:space:]]*:[[:space:]]*/, "", line); role = unquote(line)
      } else if (line ~ /^"filename"[[:space:]]*:/) {
        sub(/^"filename"[[:space:]]*:[[:space:]]*/, "", line); fname = unquote(line)
      } else if (line ~ /^"kit_relpath"[[:space:]]*:/) {
        sub(/^"kit_relpath"[[:space:]]*:[[:space:]]*/, "", line); krel = unquote(line)
      } else if (line ~ /^"bytes"[[:space:]]*:/) {
        sub(/^"bytes"[[:space:]]*:[[:space:]]*/, "", line); bytes = unquote(line)
      } else if (line ~ /^"sha256"[[:space:]]*:/) {
        sub(/^"sha256"[[:space:]]*:[[:space:]]*/, "", line); sha = unquote(line)
      }
    }
    END {
      if (bad || !started || depth != 0 || !root_closed || !saw_imgs || in_imgs || in_obj) {
        exit 1
      }
    }
  ' "$mf"
}

MANIFEST_RECORDS="$(extract_manifest_records "${MANIFEST_FILE}")" || die "解析清单失败或 JSON 格式受损: ${MANIFEST_FILE}"

PARSED_COUNT=0
while IFS='|' read -r rec_kind f1 f2 f3 f4 f5 f_extra; do
  [[ -n "${rec_kind}" ]] || continue
  [[ -z "${f_extra:-}" ]] || die "清单解析异常: 字段溢出"
  if [[ "${rec_kind}" == "META" ]]; then
    case "${f1}" in
      device_product) MANIFEST_PRODUCT="${f2}" ;;
      build_version) [[ -n "${f2}" ]] && MANIFEST_BUILD_VERSION="${f2}" ;;
      super_layout) MANIFEST_SUPER_LAYOUT="${f2}" ;;
    esac
  elif [[ "${rec_kind}" == "IMG" ]]; then
    role="${f1}"
    fname="${f2}"
    krel="${f3}"
    bsz="${f4}"
    sha="$(to_lower "${f5}")"

    [[ "${fname}" =~ ^[A-Za-z0-9_.-]+$ && "${fname}" != *".."* && "${fname}" != -* ]] || die "清单非法文件名 (${role}): ${fname}"
    [[ "${krel}" =~ ^[A-Za-z0-9_./-]+$ && "${krel}" != /* && "${krel}" != -* ]] || die "清单非法相对路径 (${role}): ${krel}"
    [[ "${bsz}" =~ ^[1-9][0-9]*$ ]] || die "清单非法字节数 (${role}): ${bsz}"
    [[ "${sha}" =~ ^[0-9a-f]{64}$ ]] || die "清单非法 SHA-256 (${role}): ${sha}"

    case "${role}" in
      boot)
        [[ -z "${BOOT_SHA256}" ]] || die "清单存在重复 role: boot"
        BOOT_FILENAME="${fname}"; BOOT_KIT_REL="${krel}"; BOOT_BYTES="${bsz}"; BOOT_SHA256="${sha}"
        ;;
      vendor_boot)
        [[ -z "${VBOOT_SHA256}" ]] || die "清单存在重复 role: vendor_boot"
        VBOOT_FILENAME="${fname}"; VBOOT_KIT_REL="${krel}"; VBOOT_BYTES="${bsz}"; VBOOT_SHA256="${sha}"
        ;;
      init_boot)
        [[ -z "${IBOOT_SHA256}" ]] || die "清单存在重复 role: init_boot"
        IBOOT_FILENAME="${fname}"; IBOOT_KIT_REL="${krel}"; IBOOT_BYTES="${bsz}"; IBOOT_SHA256="${sha}"
        ;;
      recovery)
        [[ -z "${REC_SHA256}" ]] || die "清单存在重复 role: recovery"
        REC_FILENAME="${fname}"; REC_KIT_REL="${krel}"; REC_BYTES="${bsz}"; REC_SHA256="${sha}"
        ;;
      super)
        [[ -z "${SUPER_SHA256}" ]] || die "清单存在重复 role: super"
        SUPER_FILENAME="${fname}"; SUPER_KIT_REL="${krel}"; SUPER_BYTES="${bsz}"; SUPER_SHA256="${sha}"
        ;;
      *)
        die "安全拦截: 清单包含未授权镜像角色 '${role}'"
        ;;
    esac
    PARSED_COUNT=$((PARSED_COUNT + 1))
  else
    die "清单解析异常: 未知记录类型 '${rec_kind}'"
  fi
done <<< "${MANIFEST_RECORDS}"

[[ "${MANIFEST_PRODUCT}" == "dijun" ]] || die "清单机型校验失败: 预期 dijun, 实际 '${MANIFEST_PRODUCT}'"
[[ ${PARSED_COUNT} -eq 5 ]] || die "清单镜像条目不完整: 预期 5 枚, 实际 ${PARSED_COUNT}"
[[ -n "${BOOT_SHA256}" && -n "${VBOOT_SHA256}" && -n "${IBOOT_SHA256}" && -n "${REC_SHA256}" && -n "${SUPER_SHA256}" ]] || die "清单缺少必需角色条目"

# ---------------------------------------------------------------------------
# 交互式槽位选择与刷前安全摘要
# ---------------------------------------------------------------------------
if [[ ${SUPER_ONLY} -eq 0 && ${SLOT_EXPLICIT} -eq 0 ]]; then
  if [[ ${DRY_RUN} -eq 1 ]]; then
    SLOT="b"
    echo "[INFO] 未指定 --slot, 干跑模式默认预演目标槽位 _b (实机刷写请确认或显式传 --slot b / --slot a)。"
  else
    echo "========================================================================"
    echo " 小米 15S Pro (dijun) HarmonyOS NEXT 7.0 R3.5.1 双槽 Bootloader 线刷"
    echo " 版本标识 : ${MANIFEST_BUILD_VERSION}"
    echo "========================================================================"
    printf "请选择目标刷写槽位 [b 推荐 / a, 直接回车默认选 b]: "
    read -r slot_in || slot_in=""
    slot_in="$(trim_ws "${slot_in}")"
    case "${slot_in}" in
      ""|b) SLOT="b" ;;
      a) SLOT="a" ;;
      *) die "非法槽位输入 '${slot_in}' (仅允许输入 b 或 a)" ;;
    esac
  fi
fi

# ---------------------------------------------------------------------------
# 解析待刷镜像绝对路径并执行严密完整性校验 (拒软链/多级软链父目录/损坏软链/FIFO/目录/体积/哈希偏差)
# ---------------------------------------------------------------------------
file_size_bytes() {
  local f="$1"
  if stat -c '%s' -- "${f}" >/dev/null 2>&1; then
    stat -c '%s' -- "${f}"
  else
    stat -f '%z' -- "${f}"
  fi
}

file_sha256() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "${f}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "${f}" | awk '{print tolower($1)}'
  else
    die "缺少 sha256sum 或 shasum 工具, 无法校验镜像 SHA-256"
  fi
}

resolve_image_path() {
  local role="$1"
  local default_fname="$2"
  local kit_rel="$3"
  local search_dir=""

  if [[ -n "${IMAGES_DIR}" ]]; then
    search_dir="${IMAGES_DIR}"
  elif [[ -L "${MANIFEST_DIR}/images" ]]; then
    die "安全拦截: 拒绝套件内软链镜像目录 ${MANIFEST_DIR}/images"
  elif [[ -d "${MANIFEST_DIR}/images" ]]; then
    search_dir="${MANIFEST_DIR}/images"
  fi

  if [[ -n "${search_dir}" ]]; then
    local cand=""
    if [[ "${role}" == "super" ]]; then
      if [[ -e "${search_dir}/${default_fname}" || -L "${search_dir}/${default_fname}" ]]; then
        cand="${search_dir}/${default_fname}"
      elif [[ -e "${search_dir}/super.img" || -L "${search_dir}/super.img" ]]; then
        cand="${search_dir}/super.img"
      fi
    else
      if [[ -n "${SLOT}" ]] && [[ -e "${search_dir}/${role}_${SLOT}.img" || -L "${search_dir}/${role}_${SLOT}.img" ]]; then
        cand="${search_dir}/${role}_${SLOT}.img"
      elif [[ -e "${search_dir}/${default_fname}" || -L "${search_dir}/${default_fname}" ]]; then
        cand="${search_dir}/${default_fname}"
      elif [[ -e "${search_dir}/${role}.img" || -L "${search_dir}/${role}.img" ]]; then
        cand="${search_dir}/${role}.img"
      fi
    fi
    [[ -n "${cand}" ]] || die "在目录 '${search_dir}' 中未找到 ${role} 镜像 (期望 ${default_fname} 或 ${role}.img)"
    assert_no_symlink_chain "${cand}" "镜像(${role})"
    printf '%s' "${cand}"
    return 0
  fi

  # 零复制工作区模式: 直接按 RELEASE-MANIFEST.json 相对路径定位并逐段校验无软链
  assert_no_symlink_rel_walk "${MANIFEST_DIR}" "${kit_rel}" "镜像(${role})"
  local fallback="${MANIFEST_DIR}/${kit_rel}"
  [[ -e "${fallback}" || -L "${fallback}" ]] || die "未找到 ${role} 镜像: ${fallback} (如需自定义目录请传 --images-dir <DIR>)"
  assert_no_symlink_chain "${fallback}" "镜像(${role})"
  printf '%s' "${fallback}"
}

verify_image_file() {
  local role="$1"
  local path="$2"
  local exp_bytes="$3"
  local exp_sha="$4"

  assert_no_symlink_chain "${path}" "镜像(${role})"
  [[ ! -p "${path}" && -f "${path}" ]] || die "镜像不存在或非普通文件 (${role}): ${path}"

  local got_bytes
  got_bytes="$(file_size_bytes "${path}")"
  [[ "${got_bytes}" == "${exp_bytes}" ]] || die "镜像字节数不匹配 (${role}): 预期=${exp_bytes}, 实际=${got_bytes} (${path})"

  local got_sha
  got_sha="$(file_sha256 "${path}")"
  [[ "${got_sha}" == "${exp_sha}" ]] || die "镜像 SHA-256 校验失败 (${role}): 预期=${exp_sha}, 实际=${got_sha} (${path})"

  echo "[VERIFY OK] ${role} (${got_bytes} B, sha256=${got_sha:0:16}...)"
}

BOOT_PATH=""
VBOOT_PATH=""
IBOOT_PATH=""
REC_PATH=""
SUPER_PATH=""

if [[ ${SUPER_ONLY} -eq 0 ]]; then
  BOOT_PATH="$(resolve_image_path boot "${BOOT_FILENAME}" "${BOOT_KIT_REL}")"
  VBOOT_PATH="$(resolve_image_path vendor_boot "${VBOOT_FILENAME}" "${VBOOT_KIT_REL}")"
  IBOOT_PATH="$(resolve_image_path init_boot "${IBOOT_FILENAME}" "${IBOOT_KIT_REL}")"
  if [[ ${SKIP_RECOVERY} -eq 0 ]]; then
    REC_PATH="$(resolve_image_path recovery "${REC_FILENAME}" "${REC_KIT_REL}")"
  fi
fi
SUPER_PATH="$(resolve_image_path super "${SUPER_FILENAME}" "${SUPER_KIT_REL}")"

echo "========================================================================"
echo " 小米 15S Pro (dijun) HarmonyOS NEXT 7.0 R3.5.1 双槽 Bootloader 线刷"
echo " 版本标识 : ${MANIFEST_BUILD_VERSION}"
if [[ ${SUPER_ONLY} -eq 1 ]]; then
  echo " 刷写模式 : SUPER-ONLY 增量单刷 super (跳过全部小物理分区)"
else
  echo " 刷写模式 : FULL 全量双槽线刷 (skip_recovery=${SKIP_RECOVERY})"
fi
if [[ -n "${SLOT}" ]]; then
  echo " 目标槽位 : _${SLOT} (super_layout=${MANIFEST_SUPER_LAYOUT:-dual-ab})"
else
  echo " 目标槽位 : 保持当前活动槽位不变 (未传 --slot)"
fi
echo " 执行类型 : $( [[ ${DRY_RUN} -eq 1 ]] && echo 'DRY-RUN 离线干跑校验' || echo 'EXECUTE 真机 Bootloader 线刷' )"
echo " 数据策略 : $( [[ ${WIPE_DATA} -eq 1 ]] && echo 'WIPE (--wipe-data 显式擦除 userdata, 绝不触碰 metadata)' || echo 'KEEP (默认保留现网 /data)' )"
echo "------------------------------------------------------------------------"
echo " [安全与物理红线]"
echo "   1. 手机已官方解锁 Bootloader (unlocked=yes) 且底包为 OS4.0.5.0.XODCNXM。"
echo "   2. 手机当前处于 Bootloader Fastboot 界面 (is-userspace=no) 并已连接电脑。"
echo "   3. 严格顺序: 单设备预检与双哨兵 -> 小物理分区在前 -> super 置末 -> 强制 reboot-bootloader"
echo "      同步落盘 + 二次双哨兵复验 -> 按需擦除 userdata -> set_active -> reboot。"
echo "   4. 绝不回锁 Bootloader, 绝不触碰底层引导链、GPT、metadata 或校准分区。"
echo "========================================================================"

if [[ ${DRY_RUN} -ne 1 && ${AUTO_YES} -ne 1 ]]; then
  if [[ ${WIPE_DATA} -eq 1 ]]; then
    echo ""
    echo "[WARNING] 你已启用 --wipe-data: 将清空手机 /data 全部用户数据!"
    echo "[WARNING] 本脚本绝不擦除 metadata 或任何校准分区; 清空后建议进入自研 PaeoniaOS Recovery 执行「清除数据 -> 格式化 /data (输入 yes)」生成 UFS 几何对齐零压缩 F2FS。"
    printf "二次确认擦除 userdata, 请输入 WIPE_DATA [其他任意输入立即取消]: "
    read -r wipe_ack || wipe_ack=""
    [[ "${wipe_ack}" == "WIPE_DATA" ]] || die "用户已取消 --wipe-data (未输入 WIPE_DATA)"
  fi
  echo ""
  if [[ ${SUPER_ONLY} -eq 1 ]]; then
    printf "确认执行增量单刷 super, 请输入 YES [其他任意输入立即取消]: "
  else
    printf "确认刷入目标槽位 _%s 并执行 Bootloader 线刷, 请输入 YES [其他任意输入立即取消]: " "${SLOT}"
  fi
  read -r confirm_ack || confirm_ack=""
  [[ "${confirm_ack}" == "YES" ]] || die "用户已取消刷写 (未输入 YES)"
fi

echo ""
echo "[STEP 1] 正在按 RELEASE-MANIFEST.json 校验全部待刷镜像体积与 SHA-256 ..."
if [[ ${SUPER_ONLY} -eq 0 ]]; then
  verify_image_file boot "${BOOT_PATH}" "${BOOT_BYTES}" "${BOOT_SHA256}"
  verify_image_file vendor_boot "${VBOOT_PATH}" "${VBOOT_BYTES}" "${VBOOT_SHA256}"
  verify_image_file init_boot "${IBOOT_PATH}" "${IBOOT_BYTES}" "${IBOOT_SHA256}"
  if [[ ${SKIP_RECOVERY} -eq 0 ]]; then
    verify_image_file recovery "${REC_PATH}" "${REC_BYTES}" "${REC_SHA256}"
  fi
fi
verify_image_file super "${SUPER_PATH}" "${SUPER_BYTES}" "${SUPER_SHA256}"

if [[ ${DRY_RUN} -eq 1 ]]; then
  echo ""
  echo "[DRY-RUN PLAN] super_only=${SUPER_ONLY} slot=${SLOT:-keep} skip_recovery=${SKIP_RECOVERY} wipe_data=${WIPE_DATA} no_reboot=${NO_REBOOT}"
  echo "  1. pre-flash single-device check + dual sentinel check (getvar product == dijun x2, unlocked == yes, is-userspace == no)"
  if [[ ${SUPER_ONLY} -eq 0 ]]; then
    echo "  2. flash boot_${SLOT} ${BOOT_PATH}"
    echo "  3. flash vendor_boot_${SLOT} ${VBOOT_PATH}"
    echo "  4. flash init_boot_${SLOT} ${IBOOT_PATH}"
    if [[ ${SKIP_RECOVERY} -eq 0 ]]; then
      echo "  5. flash recovery_${SLOT} ${REC_PATH}"
    else
      echo "  5. [SKIP] recovery_${SLOT} (--skip-recovery)"
    fi
  else
    echo "  2-5. [SKIP] all small physical partitions (--super-only)"
  fi
  echo "  6. flash super ${SUPER_PATH}"
  echo "  7. reboot-bootloader + wait reconnect + post-super dual sentinel check (product == dijun x2, unlocked == yes, is-userspace == no)"
  if [[ ${WIPE_DATA} -eq 1 ]]; then
    echo "  8. erase userdata (--wipe-data confirmed; metadata untouched; format /data in PaeoniaOS Recovery recommended)"
  else
    echo "  8. [KEEP] userdata (preserved)"
  fi
  if [[ -n "${SLOT}" ]]; then
    echo "  9. set_active ${SLOT}"
  else
    echo "  9. [KEEP] active slot unchanged (--super-only without --slot)"
  fi
  if [[ ${NO_REBOOT} -eq 0 ]]; then
    echo "  10. reboot"
  else
    echo "  10. [STOP] stay in Bootloader (--no-reboot)"
  fi
  echo "[DRY-RUN PASS] 全部镜像完整性校验通过, 未向任何设备发送指令。"
  exit 0
fi

# ---------------------------------------------------------------------------
# Fastboot 工具定位与运行时白名单封装
# ---------------------------------------------------------------------------
if [[ -z "${FASTBOOT_BIN:-}" ]]; then
  if command -v fastboot >/dev/null 2>&1; then
    FASTBOOT_BIN="fastboot"
  elif [[ -f "${SCRIPT_DIR}/platform-tools/fastboot" && -x "${SCRIPT_DIR}/platform-tools/fastboot" ]]; then
    FASTBOOT_BIN="${SCRIPT_DIR}/platform-tools/fastboot"
  else
    FASTBOOT_BIN="fastboot"
  fi
fi

if [[ "${FASTBOOT_BIN}" == */* ]]; then
  [[ ! -d "${FASTBOOT_BIN}" ]] || die "非法 FASTBOOT_BIN 路径 (指向目录而非可执行文件): ${FASTBOOT_BIN}"
  [[ -f "${FASTBOOT_BIN}" && -x "${FASTBOOT_BIN}" ]] || die "未找到可执行 fastboot 工具: ${FASTBOOT_BIN}"
else
  command -v "${FASTBOOT_BIN}" >/dev/null 2>&1 || die "未找到 fastboot 工具: ${FASTBOOT_BIN}"
fi

assert_safe_flash_partition() {
  local part="$1"
  case "${part}" in
    super|boot_a|boot_b|vendor_boot_a|vendor_boot_b|init_boot_a|init_boot_b|recovery_a|recovery_b)
      return 0
      ;;
    *)
      die "安全拦截: 禁止向非白名单分区 '${part}' 执行写操作"
      ;;
  esac
}

assert_safe_erase_partition() {
  local part="$1"
  case "${part}" in
    userdata)
      return 0
      ;;
    *)
      die "安全拦截: 仅允许在 --wipe-data 下擦除 userdata, 禁止擦除 '${part}'"
      ;;
  esac
}

fb_cmd() {
  if [[ -n "${SERIAL}" ]]; then
    "${FASTBOOT_BIN}" -s "${SERIAL}" "$@"
  else
    "${FASTBOOT_BIN}" "$@"
  fi
}

fb_flash_guarded() {
  local part="$1"
  local img_path="$2"
  assert_safe_flash_partition "${part}"
  fb_cmd flash "${part}" "${img_path}"
}

fb_erase_guarded() {
  local part="$1"
  assert_safe_erase_partition "${part}"
  fb_cmd erase "${part}"
}

count_fastboot_devices() {
  local out="" line dev state hits=0
  out="$("${FASTBOOT_BIN}" devices 2>&1)" || return 2
  while IFS= read -r line; do
    line="${line%$'\r'}"
    [[ -n "${line}" ]] || continue
    read -r dev state _ <<< "${line}"
    [[ -n "${dev:-}" && -n "${state:-}" ]] || continue
    if [[ "$(to_lower "${state}")" != "fastboot" ]]; then
      continue
    fi
    if [[ -n "${SERIAL}" ]]; then
      if [[ "${dev}" == "${SERIAL}" ]]; then
        hits=$((hits + 1))
      fi
    else
      hits=$((hits + 1))
    fi
  done <<< "${out}"
  printf '%s' "${hits}"
  return 0
}

assert_single_fastboot_device() {
  local hits=""
  hits="$(count_fastboot_devices)" || die "fastboot devices 执行失败, 请检查 fastboot 工具与 USB 权限"
  if (( hits == 0 )); then
    if [[ -n "${SERIAL}" ]]; then
      die "未检测到指定序列号 '${SERIAL}' 的 Fastboot 设备! 请确认手机已进入 Fastboot 模式并连接 USB。"
    else
      die "未检测到任何 Fastboot 设备! 请确认手机已关机后长按「音量下 + 电源键」进入 Fastboot 界面并连接稳定 USB 线。"
    fi
  fi
  if (( hits > 1 )); then
    die "检测到 ${hits} 台 Fastboot 设备同时在线! 为防止刷错目标机, 请通过 -s <序列号> 明确指定唯一设备。"
  fi
}

getvar_value() {
  local var="$1"
  local raw
  raw="$(fb_cmd getvar "${var}" 2>&1)" || die "fastboot getvar ${var} 执行失败: ${raw}"
  if [[ "$(to_lower "${raw}")" == *"failed ("* ]]; then
    die "fastboot getvar ${var} 返回 FAILED 错误: ${raw}"
  fi
  local matched=0 val="" line cleaned cleaned_lc kpart vpart
  local var_lc
  var_lc="$(to_lower "${var}")"
  while IFS= read -r line; do
    cleaned="${line//$'\r'/}"
    cleaned_lc="$(to_lower "${cleaned}")"
    if [[ "${cleaned_lc}" == "(bootloader) "* ]]; then
      cleaned="${cleaned:13}"
    fi
    if [[ "${cleaned}" == *:* ]]; then
      kpart="$(trim_ws "${cleaned%%:*}")"
      vpart="$(trim_ws "${cleaned#*:}")"
      if [[ "$(to_lower "${kpart}")" == "${var_lc}" ]]; then
        matched=$((matched + 1))
        val="${vpart}"
      fi
    fi
  done <<< "${raw}"
  if [[ ${matched} -ne 1 || -z "${val}" ]]; then
    die "fastboot getvar ${var} 返回格式异常 (matched=${matched}): ${raw}"
  fi
  printf '%s' "${val}"
}

verify_bootloader_sentinels() {
  local phase="$1"
  local prod1 prod2 unlocked is_userspace
  prod1="$(getvar_value product)"
  prod2="$(getvar_value product)"
  echo "  [SENTINEL:${phase}] product #1   = '${prod1}', product #2 = '${prod2}'"
  [[ "${prod1}" == "dijun" && "${prod2}" == "dijun" ]] || die "${phase} 双哨兵机型校验失败! 预期连续两次返回 dijun, 实际: '${prod1}' / '${prod2}'"

  unlocked="$(getvar_value unlocked)"
  echo "  [SENTINEL:${phase}] unlocked     = '${unlocked}'"
  [[ "$(to_lower "${unlocked}")" == "yes" ]] || die "${phase} 锁态校验失败: Bootloader 未解锁 (unlocked='${unlocked}'), 拒绝继续!"

  is_userspace="$(getvar_value is-userspace)"
  echo "  [SENTINEL:${phase}] is-userspace = '${is_userspace}'"
  [[ "$(to_lower "${is_userspace}")" == "no" ]] || die "${phase} 模式校验失败: 必须处于 Bootloader 模式 (is-userspace=no), 当前 '${is_userspace}'"
}

wait_for_bootloader_reconnect() {
  echo "  [SYNC] 等待设备重启回到 Bootloader (退避=${REBOOT_SETTLE_SEC}s, 超时=${REBOOT_WAIT_TIMEOUT_SEC}s, 轮询=${REBOOT_POLL_INTERVAL_SEC}s) ..."
  if (( REBOOT_SETTLE_SEC > 0 )); then
    sleep "${REBOOT_SETTLE_SEC}"
  fi

  local start_sec="${SECONDS}"
  local attempt=0
  while true; do
    attempt=$((attempt + 1))
    local hits=""
    if hits="$(count_fastboot_devices)"; then
      if (( hits == 1 )); then
        echo "  [SYNC] 设备已重新回到 Bootloader (attempt=${attempt})。"
        return 0
      fi
      if (( hits > 1 )); then
        die "重连检测发现 ${hits} 台 Fastboot 设备, 请传入 -s <序列号> 指定目标手机!"
      fi
    fi

    if (( REBOOT_POLL_INTERVAL_SEC == 0 )); then
      if (( attempt >= REBOOT_WAIT_TIMEOUT_SEC )); then
        die "等待设备重启回到 Bootloader 超时 (已轮询 ${attempt} 次)"
      fi
    else
      local elapsed=$(( SECONDS - start_sec ))
      if (( elapsed >= REBOOT_WAIT_TIMEOUT_SEC )); then
        die "等待设备重启回到 Bootloader 超时 (${REBOOT_WAIT_TIMEOUT_SEC}s 内未检测到设备, 请检查 USB 线)"
      fi
      local remain=$(( REBOOT_WAIT_TIMEOUT_SEC - elapsed ))
      local step="${REBOOT_POLL_INTERVAL_SEC}"
      if (( step > remain )); then
        step="${remain}"
      fi
      sleep "${step}"
    fi
  done
}

# ---------------------------------------------------------------------------
# 严格按 XRING O1 物理红线执行刷写与落盘同步
# ---------------------------------------------------------------------------
echo ""
echo "[STEP 2] 执行刷前单设备预检与双哨兵机型/锁态核验 ..."
assert_single_fastboot_device
verify_bootloader_sentinels "pre-flash"

if [[ ${SUPER_ONLY} -eq 0 ]]; then
  echo ""
  echo "[STEP 3] 先刷写全部小物理分区至槽位 _${SLOT} (严格早于 super) ..."
  fb_flash_guarded "boot_${SLOT}" "${BOOT_PATH}"
  fb_flash_guarded "vendor_boot_${SLOT}" "${VBOOT_PATH}"
  fb_flash_guarded "init_boot_${SLOT}" "${IBOOT_PATH}"
  if [[ ${SKIP_RECOVERY} -eq 0 ]]; then
    fb_flash_guarded "recovery_${SLOT}" "${REC_PATH}"
  else
    echo "[SKIP] 已按 --skip-recovery 跳过刷写 recovery_${SLOT}。"
  fi
else
  echo ""
  echo "[STEP 3] 已启用 --super-only, 跳过全部小物理分区。"
fi

echo ""
echo "[STEP 4] 最后刷写动态分区集合 super ..."
fb_flash_guarded super "${SUPER_PATH}"

echo ""
echo "[STEP 5] 强制执行 fastboot reboot-bootloader 冲刷 UFS 写缓存并执行二次双哨兵复验 (请勿拔线) ..."
fb_cmd reboot-bootloader
wait_for_bootloader_reconnect
verify_bootloader_sentinels "post-super"

echo ""
echo "[STEP 6] 执行收尾步骤 (可选擦除 userdata / 切换槽位 / 重启) ..."
if [[ ${WIPE_DATA} -eq 1 ]]; then
  echo "  [WIPE] 正在擦除 userdata (绝不触碰 metadata 与校准分区) ..."
  fb_erase_guarded userdata
  echo "  [TIP] 建议首次开机前进入自研 PaeoniaOS Recovery 执行「清除数据 -> 格式化 /data (输入 yes)」生成 UFS 几何对齐零压缩 F2FS。"
fi

if [[ -n "${SLOT}" ]]; then
  echo "  [SLOT] 设置活动槽位为 _${SLOT} ..."
  fb_cmd set_active "${SLOT}"
fi

if [[ ${NO_REBOOT} -eq 0 ]]; then
  echo "  [BOOT] 正在重启设备 ..."
  fb_cmd reboot
else
  echo "  [STOP] 已按 --no-reboot 停留在 Bootloader 界面。"
fi

echo ""
echo "[SUCCESS] MAINLINE-FINAL-R3.5.1 Bootloader 线刷与落盘同步全部完成!"
