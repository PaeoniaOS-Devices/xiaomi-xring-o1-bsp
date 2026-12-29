#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Reversible zero-flash live hotbind & NPU/SELinux smoke harness for B-13 Plan 1
# (zero-JNI /odm/lib64/libocr_api.so + 3.69 MiB plaintext ocr_aio).
#
# Strict device safety rules:
#   - Strictly POSIX sh, set -eu, zero bashisms, zero tr, zero awk, zero recursive-remove
#   - Zero flash writes, zero /data wipes, zero resident daemon left running
#   - Valid .130 file_contexts labels (NO _40 CIL type suffixes in chcon!)
#   - NEVER mounts overlayfs over host PID 1 /vendor/bin (avoids EBUSY & ns mismatch)
#   - Enters dijun_sidecar_init mount namespace via nsenter -t <pid> -m for
#     controlled single-file bind mount onto /vendor/bin/dijun_ocr_bionic_worker
#     (aligned with Sidecar ld.config.txt dir.vendor = /vendor/bin/)
#   - Idempotent non-reentrant EXIT/INT/TERM rollback trap (_CLEANUP_DONE guard)
#   - revert cleanly unmounts Sidecar + host mounts and deletes ALL nested stage dirs
#   - --self-test runs under stripped PATH without tr/awk and verifies every branch
#
# Usage:
#   sh hotbind_b13_ocr_live.sh status
#   sh hotbind_b13_ocr_live.sh apply <PKG_DIR>
#   sh hotbind_b13_ocr_live.sh smoke [TEST_PPM]
#   sh hotbind_b13_ocr_live.sh revert
#   sh hotbind_b13_ocr_live.sh --self-test

set -eu

STAGE_DIR="${OCR_STAGE_DIR:-/data/vendor/dijun/ocr_hotbind}"
SHARED_MODEL_DIR="${OCR_SHARED_MODEL_DIR:-/data/vendor/dijun/ocr_models}"
CACHE_DIR="${OCR_CACHE_DIR:-/data/vendor/dijun/ocr_cache}"
TARGET_BRIDGE_SO="${OCR_TARGET_BRIDGE_SO:-/vendor/lib64/dijun_ocr/libdijun_miocr_capi_bridge.so}"
TARGET_CLI_BIN="${OCR_TARGET_CLI_BIN:-/vendor/bin/dijun_offline_ocr}"
TARGET_WORKER_BIN="${OCR_TARGET_WORKER_BIN:-/vendor/bin/dijun_ocr_bionic_worker}"
TARGET_SIDECAR_MODEL="${OCR_TARGET_SIDECAR_MODEL:-/odm/etc/camera/ocr_aio}"
SIDECAR_SOCK="${OCR_SIDECAR_SOCK:-/dev/unix/socket/dijun/ocr.v1}"
PROC_ROOT="${OCR_PROC_ROOT:-/proc}"
PROC_MOUNTS="${OCR_PROC_MOUNTS:-${PROC_ROOT}/mounts}"
NSENTER_BIN="${OCR_NSENTER_BIN:-nsenter}"
MOUNT_BIN="${OCR_MOUNT_BIN:-mount}"
UMOUNT_BIN="${OCR_UMOUNT_BIN:-umount}"
DMESG_BIN="${OCR_DMESG_BIN:-dmesg}"
DEV_HPC_CDEV="${OCR_DEV_HPC_CDEV:-/dev/hpc-cdev}"
API_LIB_IN_SIDECAR="${OCR_API_LIB_IN_SIDECAR:-/odm/lib64/libocr_api.so}"

MANIFEST_FILE="${STAGE_DIR}/hotbind_manifest.tsv"
STATE_FILE="${STAGE_DIR}/hotbind_state.txt"
ROLLBACK_ARMED=0
TMP_PPM_CREATED=""
_CLEANUP_DONE=0
_IN_CLEANUP=0

log_msg() {
    printf '[B13-OCR] %s\n' "$1"
}

is_safe_path() {
    p="$1"
    case "${p}" in
        "") return 1 ;;
        /*) ;;
        *) return 1 ;;
    esac
    case "${p}" in
        *"//"*|*"/./"*|*"/../"*|*"/."|*"/.."|*" "*|*"	"*|*"|"*|*";"*|*"&"*|*"$"*|*"\`"*)
            return 1
            ;;
    esac
    return 0
}

is_uint() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

reject_symlink() {
    if [ -L "$1" ]; then
        log_msg "ERROR: symlink path rejected: $1"
        return 1
    fi
    return 0
}

find_sidecar_pid() {
    if [ -n "${OCR_SIDECAR_PID:-}" ]; then
        if is_uint "${OCR_SIDECAR_PID}" && [ "${OCR_SIDECAR_PID}" -gt 1 ]; then
            printf '%s\n' "${OCR_SIDECAR_PID}"
            return 0
        fi
        return 1
    fi
    for pdir in "${PROC_ROOT}"/[0-9]*; do
        [ -r "${pdir}/comm" ] || continue
        read -r pcomm < "${pdir}/comm" 2>/dev/null || continue
        if [ "${pcomm}" = "dijun_sidecar_init" ] || [ "${pcomm}" = "dijun_sidecar_i" ]; then
            pid_num="${pdir##*/}"
            if is_uint "${pid_num}" && [ "${pid_num}" -gt 1 ]; then
                printf '%s\n' "${pid_num}"
                return 0
            fi
        fi
    done
    return 1
}

sidecar_mounts_file() {
    sc_pid="$1"
    if [ -n "${OCR_SC_PROC_MOUNTS:-}" ]; then
        printf '%s\n' "${OCR_SC_PROC_MOUNTS}"
    else
        printf '%s/%s/mounts\n' "${PROC_ROOT}" "${sc_pid}"
    fi
}

is_mounted_in() {
    mnt_target="$1"
    mnt_file="$2"
    [ -r "${mnt_file}" ] || return 1
    while IFS=' ' read -r _dev _mp _rest || [ -n "${_dev}" ]; do
        if [ "${_mp}" = "${mnt_target}" ]; then
            return 0
        fi
    done < "${mnt_file}"
    return 1
}

sc_ns_exec() {
    sc_pid="$1"
    shift
    "${NSENTER_BIN}" -t "${sc_pid}" -m -- "$@"
}

sc_ns_is_reg_nolink() {
    sc_pid="$1"
    target_p="$2"
    sc_ns_exec "${sc_pid}" sh -c '[ -f "$1" ] && [ ! -L "$1" ]' _ "${target_p}"
}

count_avc_lines() {
    avc_cnt=0
    if command -v "${DMESG_BIN}" >/dev/null 2>&1; then
        avc_tmp="${STAGE_DIR}/.dmesg_avc.tmp"
        if "${DMESG_BIN}" > "${avc_tmp}" 2>/dev/null; then
            while IFS= read -r ln || [ -n "${ln}" ]; do
                case "${ln}" in
                    *"avc:"*"denied"*)
                        case "${ln}" in
                            *dijun_sidecar*|*dijun_ocr*|*hpc-cdev*|*ocr_aio*|*ocr_cache*)
                                avc_cnt=$((avc_cnt + 1))
                                ;;
                        esac
                        ;;
                esac
            done < "${avc_tmp}"
        fi
        rm -f "${avc_tmp}" 2>/dev/null || true
    fi
    printf '%d\n' "${avc_cnt}"
}

reverse_file_posix() {
    src_f="$1"
    dst_f="$2"
    rev_buf=""
    while IFS= read -r line || [ -n "${line}" ]; do
        if [ -z "${rev_buf}" ]; then
            rev_buf="${line}"
        else
            rev_buf="${line}
${rev_buf}"
        fi
    done < "${src_f}"
    if [ -n "${rev_buf}" ]; then
        printf '%s\n' "${rev_buf}" > "${dst_f}"
    else
        : > "${dst_f}"
    fi
}

# Pure POSIX depth-first cleanup strictly confined to controlled staging dirs (zero recursive-remove)
clean_dir_bottom_up() {
    (
        dir_p="$1"
        if ! is_safe_path "${dir_p}" || [ "${dir_p}" = "/" ]; then
            exit 1
        fi
        if [ -L "${dir_p}" ]; then
            rm -f "${dir_p}"
            exit 0
        fi
        [ -d "${dir_p}" ] || exit 0
        for ent in "${dir_p}"/* "${dir_p}"/.[!.]* "${dir_p}"/..?*; do
            [ -e "${ent}" ] || [ -L "${ent}" ] || continue
            if [ -d "${ent}" ] && [ ! -L "${ent}" ]; then
                clean_dir_bottom_up "${ent}" || exit 1
            else
                rm -f "${ent}" || exit 1
            fi
        done
        rmdir "${dir_p}"
    )
}

cleanup_on_exit() {
    rc="$?"
    if [ "${_CLEANUP_DONE}" -ne 0 ] || [ "${_IN_CLEANUP}" -ne 0 ]; then
        return 0
    fi
    _IN_CLEANUP=1
    trap '' EXIT INT TERM
    if [ -n "${TMP_PPM_CREATED}" ] && [ -f "${TMP_PPM_CREATED}" ]; then
        rm -f "${TMP_PPM_CREATED}" || true
    fi
    if [ "${ROLLBACK_ARMED}" -eq 1 ] && [ "${rc}" -ne 0 ]; then
        log_msg "WARN: interrupted/failed (rc=${rc}); triggering idempotent automatic rollback"
        cmd_revert || true
    fi
    _CLEANUP_DONE=1
    _IN_CLEANUP=0
}

on_signal_int() {
    trap '' INT TERM
    exit 130
}

on_signal_term() {
    trap '' INT TERM
    exit 143
}

trap cleanup_on_exit EXIT
trap on_signal_int INT
trap on_signal_term TERM

record_manifest() {
    op="$1"
    arg1="$2"
    arg2="${3:-}"
    printf '%s|%s|%s\n' "${op}" "${arg1}" "${arg2}" >> "${MANIFEST_FILE}"
}

cmd_status() {
    log_msg "=== B-13 Plan 1 Device Nodes ==="
    for dev in "${DEV_HPC_CDEV}" /dev/hpc-heap /dev/hpc-rpmsg /dev/ocm-buf /dev/dma_heap/system; do
        if [ -e "${dev}" ]; then
            ls -ldZ "${dev}" 2>/dev/null || ls -ld "${dev}"
        else
            log_msg "MISSING_NODE: ${dev}"
        fi
    done

    log_msg "=== Sidecar Namespace & Staged Artifacts ==="
    sc_pid="$(find_sidecar_pid 2>/dev/null || true)"
    if [ -n "${sc_pid}" ]; then
        log_msg "SIDECAR_INIT_PID: ${sc_pid}"
        sc_mfile="$(sidecar_mounts_file "${sc_pid}")"
        if is_mounted_in "${TARGET_WORKER_BIN}" "${sc_mfile}"; then
            log_msg "SIDECAR_MOUNTED: ${TARGET_WORKER_BIN}"
        else
            log_msg "SIDECAR_UNMOUNTED: ${TARGET_WORKER_BIN}"
        fi
        if is_mounted_in "${TARGET_SIDECAR_MODEL}" "${sc_mfile}"; then
            log_msg "SIDECAR_MOUNTED: ${TARGET_SIDECAR_MODEL}"
        else
            log_msg "SIDECAR_UNMOUNTED: ${TARGET_SIDECAR_MODEL}"
        fi
    else
        log_msg "SIDECAR_INIT_ABSENT"
    fi
    [ -S "${SIDECAR_SOCK}" ] && log_msg "SIDECAR_SOCK_OK: ${SIDECAR_SOCK}" || log_msg "SIDECAR_SOCK_ABSENT: ${SIDECAR_SOCK}"
    [ -f "${SHARED_MODEL_DIR}/ocr_aio" ] && log_msg "MODEL_SHARED_OK: ${SHARED_MODEL_DIR}/ocr_aio" || log_msg "MODEL_SHARED_ABSENT"
    if is_mounted_in "${TARGET_BRIDGE_SO}" "${PROC_MOUNTS}"; then
        log_msg "HOST_MOUNTED: ${TARGET_BRIDGE_SO}"
    else
        log_msg "HOST_UNMOUNTED: ${TARGET_BRIDGE_SO}"
    fi
    if [ -f "${STATE_FILE}" ]; then
        cat "${STATE_FILE}"
    fi
    printf 'B13_OCR_STATUS_OK\n'
}

cmd_apply() {
    pkg_dir="${1:-}"
    if ! is_safe_path "${pkg_dir}" || ! reject_symlink "${pkg_dir}" || [ ! -d "${pkg_dir}" ]; then
        log_msg "ERROR: invalid or missing PKG_DIR: ${pkg_dir}"
        printf 'B13_OCR_APPLY_FAIL reason=bad_pkg_dir\n'
        return 1
    fi
    if ! is_safe_path "${STAGE_DIR}" || ! is_safe_path "${SHARED_MODEL_DIR}" || \
       ! is_safe_path "${CACHE_DIR}" || ! is_safe_path "${TARGET_WORKER_BIN}" || \
       ! is_safe_path "${TARGET_SIDECAR_MODEL}"; then
        log_msg "ERROR: unsafe staging or target path"
        printf 'B13_OCR_APPLY_FAIL reason=unsafe_stage_dir\n'
        return 1
    fi

    if ! command -v "${NSENTER_BIN}" >/dev/null 2>&1; then
        log_msg "ERROR: nsenter unavailable: ${NSENTER_BIN}"
        printf 'B13_OCR_APPLY_FAIL reason=nsenter_missing\n'
        return 1
    fi

    sc_pid="$(find_sidecar_pid 2>/dev/null || true)"
    if [ -z "${sc_pid}" ]; then
        log_msg "ERROR: dijun_sidecar_init process not found (refusing host /vendor/bin mount)"
        printf 'B13_OCR_APPLY_FAIL reason=sidecar_init_missing\n'
        return 1
    fi
    sc_mfile="$(sidecar_mounts_file "${sc_pid}")"

    for req in \
        "${pkg_dir}/ohos/dijun_offline_ocr" \
        "${pkg_dir}/ohos/libdijun_offline_ocr.so" \
        "${pkg_dir}/ohos/libdijun_miocr_capi_bridge.so" \
        "${pkg_dir}/sidecar/dijun_ocr_bionic_worker" \
        "${pkg_dir}/models/ocr_aio"; do
        if ! reject_symlink "${req}" || [ ! -f "${req}" ]; then
            log_msg "ERROR: required regular file missing or symlink: ${req}"
            printf 'B13_OCR_APPLY_FAIL reason=missing_req_file\n'
            return 1
        fi
    done

    # Sidecar /vendor/bin/dijun_ocr_bionic_worker slot MUST exist inside Sidecar mount ns
    # (NEVER overlay-mount host PID 1 /vendor/bin!)
    if ! sc_ns_is_reg_nolink "${sc_pid}" "${TARGET_WORKER_BIN}"; then
        log_msg "ERROR: Sidecar worker bind slot absent or symlink in mnt ns pid=${sc_pid}: ${TARGET_WORKER_BIN}"
        printf 'B13_OCR_APPLY_FAIL reason=sidecar_worker_slot_absent\n'
        return 1
    fi

    ROLLBACK_ARMED=1
    mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/lib64" "${SHARED_MODEL_DIR}" "${CACHE_DIR}"
    chmod 0700 "${CACHE_DIR}" 2>/dev/null || true
    : > "${MANIFEST_FILE}"

    cp "${pkg_dir}/ohos/dijun_offline_ocr" "${STAGE_DIR}/bin/dijun_offline_ocr"
    chmod 0755 "${STAGE_DIR}/bin/dijun_offline_ocr"
    record_manifest "REMOVE" "${STAGE_DIR}/bin/dijun_offline_ocr"

    cp "${pkg_dir}/ohos/libdijun_offline_ocr.so" "${STAGE_DIR}/lib64/libdijun_offline_ocr.so"
    chmod 0644 "${STAGE_DIR}/lib64/libdijun_offline_ocr.so"
    record_manifest "REMOVE" "${STAGE_DIR}/lib64/libdijun_offline_ocr.so"

    cp "${pkg_dir}/ohos/libdijun_miocr_capi_bridge.so" "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so"
    chmod 0644 "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so"
    record_manifest "REMOVE" "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so"

    cp "${pkg_dir}/sidecar/dijun_ocr_bionic_worker" "${STAGE_DIR}/bin/dijun_ocr_bionic_worker"
    chmod 0755 "${STAGE_DIR}/bin/dijun_ocr_bionic_worker"
    record_manifest "REMOVE" "${STAGE_DIR}/bin/dijun_ocr_bionic_worker"

    cp "${pkg_dir}/models/ocr_aio" "${SHARED_MODEL_DIR}/ocr_aio"
    chmod 0644 "${SHARED_MODEL_DIR}/ocr_aio"
    record_manifest "REMOVE" "${SHARED_MODEL_DIR}/ocr_aio"

    # Exact .130 file_contexts labels (NO _40 CIL suffixes!)
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:vendor_bin_file:s0 "${STAGE_DIR}/bin/dijun_offline_ocr" 2>/dev/null || true
        chcon u:object_r:vendor_bin_file:s0 "${STAGE_DIR}/bin/dijun_ocr_bionic_worker" 2>/dev/null || true
        chcon u:object_r:vendor_lib_file:s0 "${STAGE_DIR}/lib64/libdijun_offline_ocr.so" 2>/dev/null || true
        chcon u:object_r:vendor_lib_file:s0 "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so" 2>/dev/null || true
        chcon u:object_r:vendor_etc_file:s0 "${SHARED_MODEL_DIR}/ocr_aio" 2>/dev/null || true
        chcon u:object_r:dijun_sidecar_data_file:s0 "${CACHE_DIR}" 2>/dev/null || true
    fi

    # 1. Single-file bind mount Bionic worker strictly inside Sidecar mnt ns (/vendor/bin/)
    if is_mounted_in "${TARGET_WORKER_BIN}" "${sc_mfile}"; then
        sc_ns_exec "${sc_pid}" "${UMOUNT_BIN}" "${TARGET_WORKER_BIN}" || {
            log_msg "ERROR: failed unmounting prior Sidecar ${TARGET_WORKER_BIN}"
            printf 'B13_OCR_APPLY_FAIL reason=remount_sidecar_worker\n'
            return 1
        }
    fi
    sc_ns_exec "${sc_pid}" "${MOUNT_BIN}" -o bind \
        "${STAGE_DIR}/bin/dijun_ocr_bionic_worker" "${TARGET_WORKER_BIN}" || {
        log_msg "ERROR: failed bind-mounting ${TARGET_WORKER_BIN} in Sidecar mnt ns pid=${sc_pid}"
        printf 'B13_OCR_APPLY_FAIL reason=bind_sidecar_worker\n'
        return 1
    }
    record_manifest "SC_UMOUNT" "${sc_pid}" "${TARGET_WORKER_BIN}"

    # 2. If Sidecar /odm/etc/camera/ocr_aio regular slot exists, bind-mount updated model too;
    #    otherwise dijun_sidecar_init resolves shared /data/vendor/dijun/ocr_models/ocr_aio directly.
    model_mount_mode="shared_data"
    if sc_ns_is_reg_nolink "${sc_pid}" "${TARGET_SIDECAR_MODEL}"; then
        if is_mounted_in "${TARGET_SIDECAR_MODEL}" "${sc_mfile}"; then
            sc_ns_exec "${sc_pid}" "${UMOUNT_BIN}" "${TARGET_SIDECAR_MODEL}" || {
                log_msg "ERROR: failed unmounting prior Sidecar ${TARGET_SIDECAR_MODEL}"
                printf 'B13_OCR_APPLY_FAIL reason=remount_sidecar_model\n'
                return 1
            }
        fi
        sc_ns_exec "${sc_pid}" "${MOUNT_BIN}" -o bind \
            "${SHARED_MODEL_DIR}/ocr_aio" "${TARGET_SIDECAR_MODEL}" || {
            log_msg "ERROR: failed bind-mounting ${TARGET_SIDECAR_MODEL} in Sidecar mnt ns"
            printf 'B13_OCR_APPLY_FAIL reason=bind_sidecar_model\n'
            return 1
        }
        record_manifest "SC_UMOUNT" "${sc_pid}" "${TARGET_SIDECAR_MODEL}"
        model_mount_mode="sidecar_bind"
    fi

    # 3. Single-file bind-mount OHOS bridge & CLI on host if target slots exist
    if [ -f "${TARGET_BRIDGE_SO}" ] && reject_symlink "${TARGET_BRIDGE_SO}"; then
        if is_mounted_in "${TARGET_BRIDGE_SO}" "${PROC_MOUNTS}"; then
            "${UMOUNT_BIN}" "${TARGET_BRIDGE_SO}" || {
                log_msg "ERROR: failed unmounting prior ${TARGET_BRIDGE_SO}"
                printf 'B13_OCR_APPLY_FAIL reason=remount_bridge\n'
                return 1
            }
        fi
        "${MOUNT_BIN}" -o bind "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so" "${TARGET_BRIDGE_SO}" || {
            log_msg "ERROR: failed bind-mounting ${TARGET_BRIDGE_SO}"
            printf 'B13_OCR_APPLY_FAIL reason=bind_bridge\n'
            return 1
        }
        record_manifest "UMOUNT" "${TARGET_BRIDGE_SO}"
    fi

    if [ -f "${TARGET_CLI_BIN}" ] && reject_symlink "${TARGET_CLI_BIN}"; then
        if is_mounted_in "${TARGET_CLI_BIN}" "${PROC_MOUNTS}"; then
            "${UMOUNT_BIN}" "${TARGET_CLI_BIN}" || {
                log_msg "ERROR: failed unmounting prior ${TARGET_CLI_BIN}"
                printf 'B13_OCR_APPLY_FAIL reason=remount_cli\n'
                return 1
            }
        fi
        "${MOUNT_BIN}" -o bind "${STAGE_DIR}/bin/dijun_offline_ocr" "${TARGET_CLI_BIN}" || {
            log_msg "ERROR: failed bind-mounting ${TARGET_CLI_BIN}"
            printf 'B13_OCR_APPLY_FAIL reason=bind_cli\n'
            return 1
        }
        record_manifest "UMOUNT" "${TARGET_CLI_BIN}"
    fi

    printf 'state=APPLIED\nstage_dir=%s\nsidecar_pid=%s\nworker_mount=sidecar_single_bind\nmodel_mount=%s\nworker_bin=%s\n' \
        "${STAGE_DIR}" "${sc_pid}" "${model_mount_mode}" "${TARGET_WORKER_BIN}" > "${STATE_FILE}"
    ROLLBACK_ARMED=0
    printf 'B13_OCR_APPLY_OK stage_dir=%s sidecar_pid=%s worker_mount=sidecar_single_bind model_mount=%s\n' \
        "${STAGE_DIR}" "${sc_pid}" "${model_mount_mode}"
}

cmd_smoke() {
    test_ppm="${1:-}"
    if [ ! -x "${STAGE_DIR}/bin/dijun_offline_ocr" ] || \
       [ ! -f "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so" ] || \
       [ ! -f "${SHARED_MODEL_DIR}/ocr_aio" ]; then
        log_msg "ERROR: staged artifacts missing; run apply first"
        printf 'B13_OCR_SMOKE_FAIL reason=not_staged\n'
        return 1
    fi

    sc_pid="$(find_sidecar_pid 2>/dev/null || true)"
    if [ -z "${sc_pid}" ]; then
        log_msg "ERROR: dijun_sidecar_init absent during smoke"
        printf 'B13_OCR_SMOKE_FAIL reason=sidecar_init_missing\n'
        return 1
    fi
    sc_mfile="$(sidecar_mounts_file "${sc_pid}")"
    if ! is_mounted_in "${TARGET_WORKER_BIN}" "${sc_mfile}"; then
        log_msg "ERROR: Bionic worker not bind-mounted into Sidecar /vendor/bin/ (pid=${sc_pid})"
        printf 'B13_OCR_SMOKE_FAIL reason=worker_not_mounted_sidecar\n'
        return 1
    fi

    if [ ! -S "${SIDECAR_SOCK}" ]; then
        log_msg "ERROR: Layer-4 OCR socket absent: ${SIDECAR_SOCK}"
        printf 'B13_OCR_SMOKE_FAIL reason=sidecar_sock_missing\n'
        return 1
    fi

    if [ ! -e "${DEV_HPC_CDEV}" ]; then
        log_msg "ERROR: NPU device node absent: ${DEV_HPC_CDEV}"
        printf 'B13_OCR_SMOKE_FAIL reason=missing_hpc_cdev\n'
        return 1
    fi
    if [ ! -r "${DEV_HPC_CDEV}" ]; then
        log_msg "ERROR: NPU device node unreadable: ${DEV_HPC_CDEV}"
        printf 'B13_OCR_SMOKE_FAIL reason=hpc_cdev_perm\n'
        return 1
    fi

    if [ -z "${test_ppm}" ]; then
        test_ppm="${STAGE_DIR}/smoke_sample.ppm"
        TMP_PPM_CREATED="${test_ppm}"
        printf 'P6\n4 4\n255\n' > "${test_ppm}"
        printf '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF' >> "${test_ppm}"
    else
        if ! is_safe_path "${test_ppm}" || ! reject_symlink "${test_ppm}" || [ ! -f "${test_ppm}" ]; then
            log_msg "ERROR: invalid test image path: ${test_ppm}"
            printf 'B13_OCR_SMOKE_FAIL reason=bad_test_image\n'
            return 1
        fi
    fi

    avc_before="$(count_avc_lines)"

    # Strictly use Layer-4 SOCK_SEQPACKET (ocr.v1) with decoupled default model_dir
    out_json="$(
        LD_LIBRARY_PATH="${STAGE_DIR}/lib64:${LD_LIBRARY_PATH:-}" \
        DIJUN_OCR_SIDECAR_SOCK="${SIDECAR_SOCK}" \
        DIJUN_OCR_API_LIB="${API_LIB_IN_SIDECAR}" \
        "${STAGE_DIR}/bin/dijun_offline_ocr" \
            --input "${test_ppm}" \
            --lib "${STAGE_DIR}/lib64/libdijun_miocr_capi_bridge.so" \
            --cache-dir "${CACHE_DIR}" \
            --timeout-ms 5000
    )" || {
        log_msg "ERROR: dijun_offline_ocr recognition failed over ${SIDECAR_SOCK}"
        printf 'B13_OCR_SMOKE_FAIL reason=recognize_failed\n'
        return 1
    }

    case "${out_json}" in
        *'"ok":true'*) ;;
        *)
            log_msg "ERROR: unexpected OCR output: ${out_json}"
            printf 'B13_OCR_SMOKE_FAIL reason=json_not_ok\n'
            return 1
            ;;
    esac

    avc_after="$(count_avc_lines)"
    if [ "${avc_after}" -gt "${avc_before}" ]; then
        log_msg "ERROR: new SELinux AVC denial detected (${avc_before} -> ${avc_after})"
        printf 'B13_OCR_SMOKE_FAIL reason=new_avc_denied delta=%s\n' "$((avc_after - avc_before))"
        return 1
    fi

    printf 'B13_OCR_SMOKE_OK avc_delta=0 sock=%s\n' "${SIDECAR_SOCK}"
}

cmd_revert() {
    rev_err=0
    if [ -f "${MANIFEST_FILE}" ]; then
        rev_tmp="${STAGE_DIR}/.manifest_rev.tmp"
        : > "${rev_tmp}"
        reverse_file_posix "${MANIFEST_FILE}" "${rev_tmp}" || {
            log_msg "ERROR: failed reversing manifest"
            printf 'B13_OCR_REVERT_FAIL errors=1\n'
            return 1
        }
        while IFS='|' read -r op arg1 arg2 || [ -n "${op}" ]; do
            [ -n "${op}" ] || continue
            case "${op}" in
                SC_UMOUNT)
                    sc_pid="${arg1}"
                    dst="${arg2}"
                    if ! is_uint "${sc_pid}" || ! is_safe_path "${dst}"; then
                        log_msg "ERROR: unsafe SC_UMOUNT entry skipped: ${sc_pid} ${dst}"
                        rev_err=$((rev_err + 1))
                        continue
                    fi
                    sc_mfile="$(sidecar_mounts_file "${sc_pid}")"
                    if is_mounted_in "${dst}" "${sc_mfile}"; then
                        if ! sc_ns_exec "${sc_pid}" "${UMOUNT_BIN}" "${dst}" || \
                           is_mounted_in "${dst}" "${sc_mfile}"; then
                            log_msg "ERROR: Sidecar umount failed: pid=${sc_pid} ${dst}"
                            rev_err=$((rev_err + 1))
                        fi
                    fi
                    ;;
                UMOUNT)
                    dst="${arg1}"
                    if ! is_safe_path "${dst}"; then
                        log_msg "ERROR: unsafe UMOUNT path skipped: ${dst}"
                        rev_err=$((rev_err + 1))
                        continue
                    fi
                    if is_mounted_in "${dst}" "${PROC_MOUNTS}"; then
                        if ! "${UMOUNT_BIN}" "${dst}" || is_mounted_in "${dst}" "${PROC_MOUNTS}"; then
                            log_msg "ERROR: umount failed: ${dst}"
                            rev_err=$((rev_err + 1))
                        fi
                    fi
                    ;;
                REMOVE)
                    dst="${arg1}"
                    if ! is_safe_path "${dst}"; then
                        log_msg "ERROR: unsafe REMOVE path skipped: ${dst}"
                        rev_err=$((rev_err + 1))
                        continue
                    fi
                    if [ -e "${dst}" ] || [ -L "${dst}" ]; then
                        if ! rm -f "${dst}" || [ -e "${dst}" ]; then
                            log_msg "ERROR: remove failed: ${dst}"
                            rev_err=$((rev_err + 1))
                        fi
                    fi
                    ;;
                *)
                    log_msg "ERROR: unknown manifest op: ${op}"
                    rev_err=$((rev_err + 1))
                    ;;
            esac
        done < "${rev_tmp}"
        rm -f "${rev_tmp}"
        if [ "${rev_err}" -eq 0 ]; then
            rm -f "${MANIFEST_FILE}" "${STATE_FILE}"
            clean_dir_bottom_up "${STAGE_DIR}" || rev_err=$((rev_err + 1))
            if [ -d "${SHARED_MODEL_DIR}" ]; then
                rmdir "${SHARED_MODEL_DIR}" 2>/dev/null || true
            fi
        fi
    fi

    if [ "${rev_err}" -ne 0 ]; then
        printf 'B13_OCR_REVERT_FAIL errors=%d\n' "${rev_err}"
        return 1
    fi
    printf 'B13_OCR_REVERT_OK\n'
}

run_self_test() {
    st_root="$(mktemp -d "${TMPDIR:-/tmp}/b13_ocr_hotbind_st.XXXXXX")"
    st_cleanup() {
        clean_dir_bottom_up "${st_root}" 2>/dev/null || true
    }
    trap st_cleanup EXIT

    # Create a real AF_UNIX socket fixture BEFORE stripping PATH (for authentic -S check)
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); s.bind(sys.argv[1]); s.close()' "${st_root}/ocr.v1"
    else
        log_msg "SELF_TEST FAIL: python3 needed to create mock AF_UNIX socket fixture"
        return 1
    fi

    # Build stripped clean PATH with ZERO tr and ZERO awk (mirrors minimal device toybox)
    mkdir -p "${st_root}/clean_bin" "${st_root}/proc/4242" \
             "${st_root}/sc_root/vendor/bin" "${st_root}/sc_root/odm/etc/camera" \
             "${st_root}/pkg/ohos" "${st_root}/pkg/sidecar" "${st_root}/pkg/models" \
             "${st_root}/pkg_incomplete/ohos" "${st_root}/cache"
    for tool in sh mkdir rmdir cp mv rm chmod cat ls grep ln mktemp; do
        tpath="$(command -v "${tool}" 2>/dev/null || true)"
        if [ -z "${tpath}" ]; then
            log_msg "SELF_TEST FAIL: host missing ${tool}"
            return 1
        fi
        ln -s "${tpath}" "${st_root}/clean_bin/${tool}"
    done

    # Static self-checks on script body
    if grep -E '^[[:space:]]*chcon[[:space:]].*_40:' "$0" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: invalid _40 SELinux suffix in chcon"
        return 1
    fi

    printf 'dijun_sidecar_i\n' > "${st_root}/proc/4242/comm"
    : > "${st_root}/proc/mounts"
    : > "${st_root}/proc/4242/mounts"
    : > "${st_root}/dmesg_log"
    printf 'hpc\n' > "${st_root}/fake_hpc"
    printf 'orig_bridge\n' > "${st_root}/target_bridge.so"
    printf 'orig_cli\n' > "${st_root}/target_cli"
    printf 'orig_worker\n' > "${st_root}/sc_root/vendor/bin/dijun_ocr_bionic_worker"
    printf 'orig_model\n' > "${st_root}/sc_root/odm/etc/camera/ocr_aio"

    # Mock nsenter: validates -t <pid> -m -- and marks OCR_IN_SIDECAR_NS=1
    cat > "${st_root}/mock_nsenter" <<'EOF'
#!/bin/sh
set -eu
if [ "$1" != "-t" ] || [ "$3" != "-m" ] || [ "$4" != "--" ]; then
    exit 91
fi
pid="$2"
shift 4
OCR_IN_SIDECAR_NS="${pid}" exec "$@"
EOF
    cat > "${st_root}/mock_mount" <<'EOF'
#!/bin/sh
set -eu
cnt=0
if [ -f "${OCR_MOUNT_CALLS_FILE:-}" ]; then
    cnt="$(cat "${OCR_MOUNT_CALLS_FILE}")"
fi
cnt=$((cnt + 1))
if [ -n "${OCR_MOUNT_CALLS_FILE:-}" ]; then
    printf '%d\n' "${cnt}" > "${OCR_MOUNT_CALLS_FILE}"
fi
if [ -n "${OCR_MOUNT_FAIL_AT:-}" ] && [ "${cnt}" -eq "${OCR_MOUNT_FAIL_AT}" ]; then
    exit 1
fi
if [ "$1" != "-o" ] || [ "$2" != "bind" ]; then
    exit 92
fi
if [ -n "${OCR_IN_SIDECAR_NS:-}" ]; then
    mfile="${OCR_PROC_ROOT}/${OCR_IN_SIDECAR_NS}/mounts"
else
    mfile="${OCR_PROC_MOUNTS}"
fi
printf '%s %s none bind 0 0\n' "$3" "$4" >> "${mfile}"
EOF
    cat > "${st_root}/mock_umount" <<'EOF'
#!/bin/sh
set -eu
target="$1"
if [ -n "${OCR_IN_SIDECAR_NS:-}" ]; then
    mfile="${OCR_PROC_ROOT}/${OCR_IN_SIDECAR_NS}/mounts"
else
    mfile="${OCR_PROC_MOUNTS}"
fi
tmp="${mfile}.new"
: > "${tmp}"
while IFS=' ' read -r _dev _mp _rest || [ -n "${_dev}" ]; do
    if [ "${_mp}" != "${target}" ]; then
        printf '%s %s %s\n' "${_dev}" "${_mp}" "${_rest}" >> "${tmp}"
    fi
done < "${mfile}"
mv "${tmp}" "${mfile}"
EOF
    cat > "${st_root}/mock_dmesg" <<'EOF'
#!/bin/sh
if [ -n "${OCR_DMESG_INJECT_ON_SECOND:-}" ] && [ -f "${OCR_DMESG_INJECT_ON_SECOND}" ]; then
    cnt="$(cat "${OCR_DMESG_INJECT_ON_SECOND}")"
    if [ "${cnt}" -eq 0 ]; then
        printf '1\n' > "${OCR_DMESG_INJECT_ON_SECOND}"
    else
        printf 'avc: denied { read } for comm="dijun_ocr" scontext=u:r:dijun_sidecar_bridge:s0\n' >> "${OCR_DMESG_LOG}"
    fi
fi
cat "${OCR_DMESG_LOG}"
EOF
    cat > "${st_root}/pkg/ohos/dijun_offline_ocr" <<'EOF'
#!/bin/sh
if [ -n "${OCR_SMOKE_ENV_CHECK:-}" ]; then
    printf 'sock=%s args=%s\n' "${DIJUN_OCR_SIDECAR_SOCK:-}" "$*" > "${OCR_SMOKE_ENV_CHECK}"
fi
printf '{"schema_version":1,"ok":true,"error_code":0,"blocks":[{"text":"MOCK"}]}\n'
EOF
    printf 'so1\n' > "${st_root}/pkg/ohos/libdijun_offline_ocr.so"
    printf 'so2\n' > "${st_root}/pkg/ohos/libdijun_miocr_capi_bridge.so"
    printf '#!/bin/sh\nexit 0\n' > "${st_root}/pkg/sidecar/dijun_ocr_bionic_worker"
    printf 'V0.1.40-240607\n' > "${st_root}/pkg/models/ocr_aio"
    printf '#!/bin/sh\nexit 0\n' > "${st_root}/pkg_incomplete/ohos/dijun_offline_ocr"
    chmod 0755 "${st_root}/mock_nsenter" "${st_root}/mock_mount" "${st_root}/mock_umount" \
               "${st_root}/mock_dmesg" "${st_root}/pkg/ohos/dijun_offline_ocr" \
               "${st_root}/pkg/sidecar/dijun_ocr_bionic_worker" \
               "${st_root}/sc_root/vendor/bin/dijun_ocr_bionic_worker"
    ln -s "${st_root}/pkg" "${st_root}/sym_pkg"

    export PATH="${st_root}/clean_bin"
    if command -v tr >/dev/null 2>&1 || command -v awk >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: tr or awk unexpectedly present in stripped PATH"
        return 1
    fi

    export OCR_STAGE_DIR="${st_root}/stage"
    export OCR_SHARED_MODEL_DIR="${st_root}/shared_models"
    export OCR_CACHE_DIR="${st_root}/cache"
    export OCR_TARGET_BRIDGE_SO="${st_root}/target_bridge.so"
    export OCR_TARGET_CLI_BIN="${st_root}/target_cli"
    export OCR_TARGET_WORKER_BIN="${st_root}/sc_root/vendor/bin/dijun_ocr_bionic_worker"
    export OCR_TARGET_SIDECAR_MODEL="${st_root}/sc_root/odm/etc/camera/ocr_aio"
    export OCR_SIDECAR_SOCK="${st_root}/ocr.v1"
    export OCR_PROC_ROOT="${st_root}/proc"
    export OCR_PROC_MOUNTS="${st_root}/proc/mounts"
    export OCR_NSENTER_BIN="${st_root}/mock_nsenter"
    export OCR_MOUNT_BIN="${st_root}/mock_mount"
    export OCR_UMOUNT_BIN="${st_root}/mock_umount"
    export OCR_DMESG_BIN="${st_root}/mock_dmesg"
    export OCR_DMESG_LOG="${st_root}/dmesg_log"
    export OCR_DEV_HPC_CDEV="${st_root}/fake_hpc"
    export OCR_SMOKE_ENV_CHECK="${st_root}/smoke_env_check"

    # 1. Reject symlink, traversal, incomplete pkg, missing Sidecar worker slot (NO overlay!), missing Sidecar PID
    if sh "$0" apply "${st_root}/sym_pkg" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: symlink pkg accepted"
        return 1
    fi
    if sh "$0" apply "/tmp/../etc" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: traversal pkg accepted"
        return 1
    fi
    if sh "$0" apply "${st_root}/pkg_incomplete" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: incomplete pkg accepted"
        return 1
    fi
    if OCR_TARGET_WORKER_BIN="${st_root}/sc_root/vendor/bin/nonexistent_worker" \
       sh "$0" apply "${st_root}/pkg" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: missing Sidecar worker slot accepted"
        return 1
    fi
    if OCR_PROC_ROOT="${st_root}/empty_proc" \
       sh "$0" apply "${st_root}/pkg" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: missing dijun_sidecar_init PID accepted"
        return 1
    fi

    # 2. Mid-apply mount failure triggers non-reentrant idempotent EXIT rollback (zero residual mounts/dirs)
    printf '0\n' > "${st_root}/mount_calls"
    if OCR_MOUNT_CALLS_FILE="${st_root}/mount_calls" OCR_MOUNT_FAIL_AT="3" \
       sh "$0" apply "${st_root}/pkg" >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: mid-apply mount failure did not fail"
        return 1
    fi
    if grep -q "${OCR_TARGET_WORKER_BIN}" "${st_root}/proc/4242/mounts" || \
       grep -q "${OCR_TARGET_SIDECAR_MODEL}" "${st_root}/proc/4242/mounts"; then
        log_msg "SELF_TEST FAIL: auto-rollback left Sidecar mount behind"
        return 1
    fi
    if [ -d "${st_root}/stage" ] || [ -d "${st_root}/shared_models" ]; then
        log_msg "SELF_TEST FAIL: auto-rollback left stage/shared_models dir behind"
        return 1
    fi

    # 3. Normal status -> apply (nsenter Sidecar single-file bind) -> smoke (ocr.v1) -> AVC fail-closed -> revert
    sh "$0" status | grep -q "B13_OCR_STATUS_OK"
    sh "$0" apply "${st_root}/pkg" | grep -q "B13_OCR_APPLY_OK .*sidecar_pid=4242 worker_mount=sidecar_single_bind model_mount=sidecar_bind"
    grep -q "${OCR_TARGET_WORKER_BIN}" "${st_root}/proc/4242/mounts"
    grep -q "${OCR_TARGET_SIDECAR_MODEL}" "${st_root}/proc/4242/mounts"
    grep -q "${st_root}/target_bridge.so" "${st_root}/proc/mounts"
    # Verify host /proc/mounts NEVER got a host-ns /vendor/bin mount or overlay!
    if grep -q "${OCR_TARGET_WORKER_BIN}" "${st_root}/proc/mounts" || \
       grep -q "overlay" "${st_root}/proc/mounts"; then
        log_msg "SELF_TEST FAIL: host mounts polluted by worker or overlay"
        return 1
    fi

    sh "$0" smoke | grep -q "B13_OCR_SMOKE_OK avc_delta=0"
    smoke_chk="$(cat "${st_root}/smoke_env_check")"
    case "${smoke_chk}" in
        *"sock=${st_root}/ocr.v1"*) ;;
        *)
            log_msg "SELF_TEST FAIL: smoke did not pass DIJUN_OCR_SIDECAR_SOCK: ${smoke_chk}"
            return 1
            ;;
    esac
    case "${smoke_chk}" in
        *"--model-dir"*)
            log_msg "SELF_TEST FAIL: smoke should use decoupled default model_dir: ${smoke_chk}"
            return 1
            ;;
    esac

    # Missing socket MUST Fail-Closed
    if OCR_SIDECAR_SOCK="${st_root}/absent_ocr.v1" sh "$0" smoke >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: absent ocr.v1 socket did not fail closed"
        return 1
    fi

    # 4. New AVC denial during smoke MUST fail closed (without tr!)
    printf '0\n' > "${st_root}/dmesg_step"
    if OCR_DMESG_INJECT_ON_SECOND="${st_root}/dmesg_step" sh "$0" smoke >/dev/null 2>&1; then
        log_msg "SELF_TEST FAIL: new AVC denial did not fail closed"
        return 1
    fi
    rm -f "${st_root}/dmesg_step"
    : > "${st_root}/dmesg_log"

    # 5. Revert unmounts Sidecar + host mounts AND deletes nested dirs (zero residual dirs!)
    mkdir -p "${st_root}/stage/extra_nested/work/leaf"
    printf 'nested\n' > "${st_root}/stage/extra_nested/work/leaf/tmpfile"
    sh "$0" revert | grep -q "B13_OCR_REVERT_OK"
    if grep -q "${OCR_TARGET_WORKER_BIN}" "${st_root}/proc/4242/mounts" || \
       grep -q "${OCR_TARGET_SIDECAR_MODEL}" "${st_root}/proc/4242/mounts" || \
       grep -q "${st_root}/target_bridge.so" "${st_root}/proc/mounts"; then
        log_msg "SELF_TEST FAIL: residual mount after revert"
        return 1
    fi
    if [ -d "${st_root}/stage" ] || [ -d "${st_root}/shared_models" ]; then
        log_msg "SELF_TEST FAIL: residual stage/shared_models dir after revert"
        return 1
    fi

    printf 'B13_OCR_HOTBIND_SELF_TEST=PASS clean_path_no_tr_no_awk=true sidecar_nsenter=true\n'
}

case "${1:-status}" in
    status)      cmd_status ;;
    apply)       cmd_apply "${2:-}" ;;
    smoke)       cmd_smoke "${2:-}" ;;
    revert)      cmd_revert ;;
    --self-test) run_self_test ;;
    *)
        printf 'Usage: %s {status|apply <PKG_DIR>|smoke [TEST_PPM]|revert|--self-test}\n' "$0"
        exit 2
        ;;
esac
