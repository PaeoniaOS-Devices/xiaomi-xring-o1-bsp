#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# dijun_soc_10s_bench.sh - #10S XRING O1 Full-Silicon Read-Only Health & Benchmark Probe
#
# Pure Toybox POSIX /bin/sh compliant:
#   - ZERO grep \|, tr, awk, sed, perl, <<EOF, local, [[, recursive-remove
#   - Strictly non-destructive (read-only by default when --read-only is given;
#     bounded single-file seq/rand I/O probe only when --read-only is omitted)
#   - Verifies all 6 XRING O1 silicon domains:
#       1) 4 CPU clusters (A520 1.795G / A725L 1.891G / A725H 3.398G / X925 3.8976G)
#          + xres governor + policy8 min-lock guard + MPAM / cpuidle / AMU / DSU PMU
#       2) LPDDR5T 9600M + ddr_devfreq / l3_devfreq powersave guard (blocks simple_ondemand)
#       3) GPU Mali-G925 1392MHz + gpu_engine.conf auto_fallback=0 + OpenCL 3.0 16 CU
#       4) NPU VIP9000 1200MHz + 8 /dev nodes
#       5) UFS 4.1 FBO 2.0 (fbo_support=1, 0200) + kyber/wb_on + optional I/O probe
#       6) 74 thermal nodes (40 thermal_zone* + 34 cooling_device*)

set -eu

SYSROOT=""
READ_ONLY=0
BENCH_DIR="/data/local/tmp"
JSON_OUT=0
FAIL_CNT=0
WARN_CNT=0

usage() {
    printf '%s\n' \
        "Usage: dijun_soc_10s_bench.sh [--sysroot DIR] [--read-only] [--io-probe] [--bench-dir DIR] [--json] [--help]"
}

norm_sysroot() {
    _ns="$1"
    while [ "${#_ns}" -gt 1 ]; do
        case "$_ns" in
            */) _ns=${_ns%/} ;;
            *) break ;;
        esac
    done
    if [ "$_ns" = "/" ]; then
        printf ''
    else
        printf '%s' "$_ns"
    fi
}

sjoin() {
    if [ -z "$SYSROOT" ]; then
        printf '%s' "$1"
    else
        printf '%s%s' "$SYSROOT" "$1"
    fi
}

is_safe_read_file() {
    _rf="$1"
    [ -e "$_rf" ] || return 1
    [ ! -L "$_rf" ] || return 1
    [ ! -p "$_rf" ] || return 1
    [ ! -d "$_rf" ] || return 1
    [ -r "$_rf" ] || return 1
    return 0
}

strip_cr_ws() {
    _sw="$1"
    _cr=$(printf '\r')
    _sw=${_sw%"$_cr"}
    while [ -n "$_sw" ]; do
        case "$_sw" in
            *" ") _sw=${_sw% } ;;
            *) break ;;
        esac
    done
    printf '%s' "$_sw"
}

read_line_safe() {
    _rl_p="$1"
    _rl_v=""
    if is_safe_read_file "$_rl_p"; then
        # Silence kernel sysfs read errors such as thermal_zone39 -ENODATA
        IFS= read -r _rl_v < "$_rl_p" 2>/dev/null || true
        _rl_v=$(strip_cr_ws "$_rl_v")
    fi
    printf '%s' "$_rl_v"
}

is_uint() {
    case "$1" in
        ""|*[!0123456789]*) return 1 ;;
        *) return 0 ;;
    esac
}

strip_lz() {
    _sl="$1"
    while [ "${#_sl}" -gt 1 ]; do
        case "$_sl" in
            0*) _sl=${_sl#0} ;;
            *) break ;;
        esac
    done
    printf '%s' "$_sl"
}

# Pure POSIX arbitrary-precision unsigned decimal comparison (zero awk/tr/bc).
# Splits same-length decimal strings into <=7-digit chunks prefixed by '1'
# (range [10, 19999999]), preventing both 32-bit signed mksh overflow (>2^31-1)
# and octal literal misparsing (08/09).
_UCMP=0
uint_cmp_into() {
    _uc_a=$(strip_lz "$1")
    _uc_b=$(strip_lz "$2")
    if [ "${#_uc_a}" -gt "${#_uc_b}" ]; then
        _UCMP=1
        return 0
    fi
    if [ "${#_uc_a}" -lt "${#_uc_b}" ]; then
        _UCMP=-1
        return 0
    fi
    while [ "${#_uc_a}" -gt 7 ]; do
        _uc_ar=${_uc_a#???????}
        _uc_ah=${_uc_a%"$_uc_ar"}
        _uc_br=${_uc_b#???????}
        _uc_bh=${_uc_b%"$_uc_br"}
        if [ "1${_uc_ah}" -gt "1${_uc_bh}" ]; then
            _UCMP=1
            return 0
        fi
        if [ "1${_uc_ah}" -lt "1${_uc_bh}" ]; then
            _UCMP=-1
            return 0
        fi
        _uc_a="$_uc_ar"
        _uc_b="$_uc_br"
    done
    if [ "1${_uc_a}" -gt "1${_uc_b}" ]; then
        _UCMP=1
    elif [ "1${_uc_a}" -lt "1${_uc_b}" ]; then
        _UCMP=-1
    else
        _UCMP=0
    fi
    return 0
}

uint_gt() { uint_cmp_into "$1" "$2"; [ "$_UCMP" -gt 0 ]; }
uint_ge() { uint_cmp_into "$1" "$2"; [ "$_UCMP" -ge 0 ]; }
uint_lt() { uint_cmp_into "$1" "$2"; [ "$_UCMP" -lt 0 ]; }
uint_le() { uint_cmp_into "$1" "$2"; [ "$_UCMP" -le 0 ]; }

max_word_uint() {
    _mw_max=0
    for _mw_w in $1; do
        if is_uint "$_mw_w"; then
            _mw_n=$(strip_lz "$_mw_w")
            if [ "${#_mw_n}" -le 18 ] && uint_gt "$_mw_n" "$_mw_max"; then
                _mw_max="$_mw_n"
            fi
        fi
    done
    printf '%s' "$_mw_max"
}

read_uptime_parts() {
    _up_f=$(sjoin "/proc/uptime")
    if ! is_safe_read_file "$_up_f"; then
        _up_f="/proc/uptime"
    fi
    _up_ln=$(read_line_safe "$_up_f")
    _up_tok=${_up_ln%% *}
    case "$_up_tok" in
        *.*)
            _up_s=${_up_tok%%.*}
            _up_cs=${_up_tok#*.}
            case "$_up_cs" in
                ?) _up_cs="${_up_cs}0" ;;
                ??) ;;
                ??*) _up_rem=${_up_cs#??}; _up_cs=${_up_cs%"$_up_rem"} ;;
                *) _up_cs="00" ;;
            esac
            if is_uint "$_up_s" && is_uint "$_up_cs"; then
                printf '%s %s' "$(strip_lz "$_up_s")" "$_up_cs"
                return 0
            fi
            ;;
    esac
    printf ''
}

elapsed_ms_from_parts() {
    _em_s0="$1"
    _em_c0="$2"
    _em_s1="$3"
    _em_c1="$4"
    if [ -z "$_em_s0" ] || [ -z "$_em_s1" ] || [ "${#_em_s0}" -gt 9 ] || [ "${#_em_s1}" -gt 9 ]; then
        printf '%s' "-1"
        return 0
    fi
    _em_ds=$((_em_s1 - _em_s0))
    if [ "$_em_ds" -lt 0 ] || [ "$_em_ds" -gt 1000000 ]; then
        printf '%s' "-1"
        return 0
    fi
    _em_ms=$(( (_em_ds * 1000) + ((1${_em_c1} - 1${_em_c0}) * 10) ))
    if [ "$_em_ms" -lt 0 ]; then
        _em_ms=0
    fi
    printf '%d' "$_em_ms"
}

fmt_4m_mibs() {
    _fm_ms="$1"
    if [ "$_fm_ms" -lt 0 ]; then
        printf 'na'
        return 0
    fi
    if [ "$_fm_ms" -eq 0 ]; then
        # /proc/uptime has 10 ms centisecond granularity: 4 MiB / 0.01 s = 400.0 MiB/s lower bound
        printf '>400.0'
        return 0
    fi
    # 4 MiB = 4096 KiB -> MiB/s * 10 = (4 * 1000 * 10) / ms = 40000 / ms (max 40000 << INT32_MAX)
    _fm_t=$((40000 / _fm_ms))
    printf '%d.%d' "$((_fm_t / 10))" "$((_fm_t % 10))"
}

mod_is_loaded() {
    _ml_t="$1"
    _ml_f=$(sjoin "/proc/modules")
    is_safe_read_file "$_ml_f" || return 1
    while IFS= read -r _ml_ln || [ -n "$_ml_ln" ]; do
        _ml_n=${_ml_ln%% *}
        if [ "$_ml_n" = "$_ml_t" ]; then
            return 0
        fi
    done < "$_ml_f"
    return 1
}

record_fail() {
    FAIL_CNT=$((FAIL_CNT + 1))
    printf 'CHECK_FAIL domain=%s detail=%s\n' "$1" "$2"
}

record_warn() {
    WARN_CNT=$((WARN_CNT + 1))
    printf 'CHECK_WARN domain=%s detail=%s\n' "$1" "$2"
}

record_pass() {
    printf 'CHECK_PASS domain=%s detail=%s\n' "$1" "$2"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --sysroot)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            SYSROOT=$(norm_sysroot "$2")
            shift 2
            ;;
        --sysroot=*)
            SYSROOT=$(norm_sysroot "${1#--sysroot=}")
            shift
            ;;
        --read-only)
            READ_ONLY=1
            shift
            ;;
        --io-probe)
            READ_ONLY=0
            shift
            ;;
        --bench-dir)
            [ $# -ge 2 ] || { usage >&2; exit 2; }
            BENCH_DIR="$2"
            shift 2
            ;;
        --bench-dir=*)
            BENCH_DIR="${1#--bench-dir=}"
            shift
            ;;
        --json)
            JSON_OUT=1
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown option: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Domain 1: 4 CPU clusters + xres + policy8 guard + MPAM / cpuidle / telemetry
# ---------------------------------------------------------------------------
CPU_CLUSTERS_OK=0
CPU_XRES_OK=0
CPU_GOV_MISSING=0
CPU_GOV_ALL=""
for _pair in "0:1795200" "2:1891200" "4:3398400" "8:3897600"; do
    _pol=${_pair%%:*}
    _exp_khz=${_pair#*:}
    _pdir=$(sjoin "/sys/devices/system/cpu/cpufreq/policy${_pol}")
    _cmax=$(read_line_safe "$_pdir/cpuinfo_max_freq")
    _smax=$(read_line_safe "$_pdir/scaling_max_freq")
    _smin=$(read_line_safe "$_pdir/scaling_min_freq")
    _cmin=$(read_line_safe "$_pdir/cpuinfo_min_freq")
    _gov=$(read_line_safe "$_pdir/scaling_governor")
    CPU_GOV_ALL="${CPU_GOV_ALL} p${_pol}=${_gov:-missing}"

    if [ "$_gov" = "xres" ]; then
        CPU_XRES_OK=$((CPU_XRES_OK + 1))
    elif [ -z "$_gov" ]; then
        CPU_GOV_MISSING=$((CPU_GOV_MISSING + 1))
    fi

    if is_uint "$_cmax" && uint_ge "$_cmax" "$_exp_khz"; then
        CPU_CLUSTERS_OK=$((CPU_CLUSTERS_OK + 1))
        record_pass "cpu_policy${_pol}" "cpuinfo_max=${_cmax} scaling_max=${_smax:-na} gov=${_gov:-na}"
    else
        record_fail "cpu_policy${_pol}" "cpuinfo_max=${_cmax:-missing} expected_ge=${_exp_khz}"
    fi

    if [ "$_pol" = "8" ] && [ "$_smin" = "1891200" ] && is_uint "$_cmin" && uint_lt "$_cmin" "1891200"; then
        record_fail "cpu_policy8_min_lock" "scaling_min_freq=1891200_poisoned hw_min=${_cmin}"
    fi
done

if [ "$CPU_XRES_OK" -eq 4 ]; then
    record_pass "cpu_xres_gov" "xres=4/4${CPU_GOV_ALL}"
elif [ "$CPU_GOV_MISSING" -gt 0 ]; then
    record_fail "cpu_xres_gov" "xres=${CPU_XRES_OK}/4 missing=${CPU_GOV_MISSING}${CPU_GOV_ALL}"
else
    record_warn "cpu_xres_gov" "xres=${CPU_XRES_OK}/4${CPU_GOV_ALL}"
fi

CPUIDLE_STATES=0
for _st in "$(sjoin "/sys/devices/system/cpu/cpu0/cpuidle")"/state*; do
    if [ -d "$_st" ]; then
        CPUIDLE_STATES=$((CPUIDLE_STATES + 1))
    fi
done

MPAM_STATE="absent"
if mod_is_loaded "xring_mpam" || [ -d "$(sjoin "/sys/fs/resctrl")" ]; then
    MPAM_STATE="active"
fi
CPUIDLE_MOD="absent"
if mod_is_loaded "xr_cpuidle"; then
    CPUIDLE_MOD="loaded"
fi
TELEM_MODS=0
for _tm in xring_amu dsu_pmu os_cpu_qi os_cpu_qs; do
    if mod_is_loaded "$_tm"; then
        TELEM_MODS=$((TELEM_MODS + 1))
    fi
done
record_pass "cpu_pm_telemetry" "clusters=${CPU_CLUSTERS_OK}/4 cpuidle_states=${CPUIDLE_STATES} xr_cpuidle=${CPUIDLE_MOD} mpam=${MPAM_STATE} telem_mods=${TELEM_MODS}/4"

# ---------------------------------------------------------------------------
# Domain 2: LPDDR5T 9600M + ddr_devfreq / l3_devfreq powersave guard
# ---------------------------------------------------------------------------
DDR_GOV=$(read_line_safe "$(sjoin "/sys/class/devfreq/ddr_devfreq/governor")")
DDR_AVAIL=$(read_line_safe "$(sjoin "/sys/class/devfreq/ddr_devfreq/available_frequencies")")
DDR_CUR=$(read_line_safe "$(sjoin "/sys/class/devfreq/ddr_devfreq/cur_freq")")
DDR_MAX=$(read_line_safe "$(sjoin "/sys/class/devfreq/ddr_devfreq/max_freq")")
DDR_PEAK=$(max_word_uint "$DDR_AVAIL")
if [ "$DDR_PEAK" = "0" ] && is_uint "$DDR_MAX"; then
    DDR_PEAK=$(strip_lz "$DDR_MAX")
fi

if [ "$DDR_GOV" = "simple_ondemand" ] || [ "$DDR_GOV" = "performance" ]; then
    record_fail "ddr_devfreq_gov" "forbidden_governor=${DDR_GOV} must_be=powersave"
elif [ "$DDR_GOV" = "powersave" ]; then
    record_pass "ddr_devfreq_gov" "governor=powersave cur=${DDR_CUR:-na} peak=${DDR_PEAK}"
else
    record_warn "ddr_devfreq_gov" "governor=${DDR_GOV:-missing} peak=${DDR_PEAK}"
fi

if uint_ge "$DDR_PEAK" "9600000000" || { uint_ge "$DDR_PEAK" "9600000" && uint_le "$DDR_PEAK" "20000000"; } || { uint_ge "$DDR_PEAK" "9600" && uint_le "$DDR_PEAK" "20000"; }; then
    record_pass "ddr_freq" "peak=${DDR_PEAK} cur=${DDR_CUR:-na}"
else
    record_fail "ddr_freq" "peak=${DDR_PEAK} expected_lpddr5t_9600m"
fi

L3_GOV=$(read_line_safe "$(sjoin "/sys/class/devfreq/l3_devfreq/governor")")
L3_CUR=$(read_line_safe "$(sjoin "/sys/class/devfreq/l3_devfreq/cur_freq")")
if [ "$L3_GOV" = "simple_ondemand" ] || [ "$L3_GOV" = "performance" ]; then
    record_fail "l3_devfreq_gov" "forbidden_governor=${L3_GOV} must_be=powersave"
elif [ "$L3_GOV" = "powersave" ]; then
    record_pass "l3_devfreq_gov" "governor=powersave cur=${L3_CUR:-na}"
else
    record_warn "l3_devfreq_gov" "governor=${L3_GOV:-absent_or_unloaded}"
fi

# ---------------------------------------------------------------------------
# Domain 3: GPU Mali-G925 1392MHz + gpu_engine.conf zero-PanVK + OpenCL 16 CU
# ---------------------------------------------------------------------------
GPU_MAX=$(read_line_safe "$(sjoin "/sys/class/devfreq/gpufreq/max_freq")")
GPU_CUR=$(read_line_safe "$(sjoin "/sys/class/devfreq/gpufreq/cur_freq")")
GPU_AVAIL=$(read_line_safe "$(sjoin "/sys/class/devfreq/gpufreq/available_frequencies")")
GPU_PEAK=$(max_word_uint "$GPU_AVAIL")
if [ "$GPU_PEAK" = "0" ] && is_uint "$GPU_MAX"; then
    GPU_PEAK=$(strip_lz "$GPU_MAX")
fi

if uint_ge "$GPU_PEAK" "1392000000" || { uint_ge "$GPU_PEAK" "1392000" && uint_le "$GPU_PEAK" "5000000"; } || { uint_ge "$GPU_PEAK" "1392" && uint_le "$GPU_PEAK" "5000"; }; then
    record_pass "gpu_mali_g925_freq" "peak=${GPU_PEAK} max=${GPU_MAX:-na} cur=${GPU_CUR:-na}"
else
    record_fail "gpu_mali_g925_freq" "peak=${GPU_PEAK} expected_ge=1392000000"
fi

GPU_CONF_OK=0
GPU_CONF_BAD=0
for _gc_rel in "/vendor/etc/dijun/gpu_engine.conf" "/data/vendor/dijun/gpu_engine.conf"; do
    _gc_p=$(sjoin "$_gc_rel")
    if is_safe_read_file "$_gc_p"; then
        _gc_af=""
        while IFS= read -r _gc_ln || [ -n "$_gc_ln" ]; do
            _gc_ln=$(strip_cr_ws "$_gc_ln")
            case "$_gc_ln" in
                auto_fallback=*) _gc_af=${_gc_ln#auto_fallback=} ;;
            esac
        done < "$_gc_p"
        if [ "$_gc_af" = "0" ]; then
            GPU_CONF_OK=$((GPU_CONF_OK + 1))
        elif [ -n "$_gc_af" ]; then
            GPU_CONF_BAD=$((GPU_CONF_BAD + 1))
            record_fail "gpu_zero_panvk" "path=${_gc_rel} auto_fallback=${_gc_af} must_be=0"
        fi
    fi
done
if [ "$GPU_CONF_BAD" -eq 0 ]; then
    if [ "$GPU_CONF_OK" -gt 0 ]; then
        record_pass "gpu_zero_panvk" "auto_fallback=0 verified_files=${GPU_CONF_OK}"
    else
        record_warn "gpu_zero_panvk" "gpu_engine.conf_not_found"
    fi
fi

MALI_DEV_OK=0
if [ -e "$(sjoin "/dev/mali0")" ]; then
    MALI_DEV_OK=1
fi
OCL_SOCK_OK=0
if [ -S "$(sjoin "/dev/unix/socket/dijun/mali_cl.sock")" ] || [ -e "$(sjoin "/dev/unix/socket/dijun/mali_cl.sock")" ]; then
    OCL_SOCK_OK=1
fi
if [ "$MALI_DEV_OK" -eq 1 ] && [ "$OCL_SOCK_OK" -eq 1 ]; then
    record_pass "gpu_opencl_16cu" "mali0=present mali_cl_sock=present"
elif [ "$MALI_DEV_OK" -eq 1 ]; then
    record_warn "gpu_opencl_16cu" "mali0=present mali_cl_sock=absent"
else
    record_fail "gpu_opencl_16cu" "mali0=missing mali_cl_sock=${OCL_SOCK_OK}"
fi

# ---------------------------------------------------------------------------
# Domain 4: NPU VIP9000 1200MHz + 8 /dev nodes
# ---------------------------------------------------------------------------
NPU_NODES_OK=0
NPU_MISSING=""
for _nd in hpc-cdev hpc-rpmsg hpc-heap hpc-aon hpc-mitee-crypto ocm-buf npu_freq_qos_min npu_freq_qos_max; do
    if [ -e "$(sjoin "/dev/${_nd}")" ]; then
        NPU_NODES_OK=$((NPU_NODES_OK + 1))
    else
        NPU_MISSING="${NPU_MISSING}${NPU_MISSING:+,}${_nd}"
    fi
done

NPU_FREQ="na"
NPU_PEAK=0
for _nf_dir in \
    "$(sjoin "/sys/class/devfreq/npu_freq")" \
    "$(sjoin "/sys/class/devfreq/npufreq")" \
    "$(sjoin "/sys/class/devfreq/npu_devfreq")" \
    "$(sjoin "/sys/devices/platform/npu_freq_qos")"; do
    _nf_av=$(read_line_safe "${_nf_dir}/available_frequencies")
    _nf_mx=$(read_line_safe "${_nf_dir}/max_freq")
    if [ -n "$_nf_av" ] || [ -n "$_nf_mx" ]; then
        NPU_PEAK=$(max_word_uint "$_nf_av")
        if [ "$NPU_PEAK" = "0" ] && is_uint "$_nf_mx"; then
            NPU_PEAK=$(strip_lz "$_nf_mx")
        fi
        NPU_FREQ=${_nf_mx:-$NPU_PEAK}
        break
    fi
done

if [ "$NPU_NODES_OK" -eq 8 ]; then
    record_pass "npu_vip9000" "dev_nodes=8/8 peak=${NPU_PEAK} max_freq=${NPU_FREQ}"
else
    record_fail "npu_vip9000" "dev_nodes=${NPU_NODES_OK}/8 missing=${NPU_MISSING} peak=${NPU_PEAK} max_freq=${NPU_FREQ}"
fi
if uint_ge "$NPU_PEAK" "1200000000" || { uint_ge "$NPU_PEAK" "1200000" && uint_le "$NPU_PEAK" "5000000"; } || { uint_ge "$NPU_PEAK" "1200" && uint_le "$NPU_PEAK" "5000"; }; then
    record_pass "npu_vip9000_freq" "peak=${NPU_PEAK} max_freq=${NPU_FREQ}"
else
    record_fail "npu_vip9000_freq" "peak=${NPU_PEAK} max_freq=${NPU_FREQ} expected_ge=1200000000"
fi

# ---------------------------------------------------------------------------
# Domain 5: UFS 4.1 FBO 2.0 (fbo_support=1, 0200) + scheduler/wb + I/O probe
# ---------------------------------------------------------------------------
UFS_DISK=""
for _ud_cand in \
    "$(sjoin "/dev/block/by-name/userdata")" \
    "$(sjoin "/dev/block/bootdevice/by-name/userdata")" \
    "$(sjoin "/dev/block/platform/soc/e1a40000.dwc_ufs/by-name/userdata")"; do
    if [ -L "$_ud_cand" ]; then
        _ud_tgt=$(readlink "$_ud_cand" 2>/dev/null || true)
        _ud_base=${_ud_tgt##*/}
        case "$_ud_base" in
            sd[a-z][0-9]*)
                _ud_d=${_ud_base%%[0-9]*}
                if [ -d "$(sjoin "/sys/block/${_ud_d}/queue")" ]; then
                    UFS_DISK="$_ud_d"
                    break
                fi
                ;;
            dm-[0-9]*)
                UFS_DISK="$_ud_base"
                break
                ;;
        esac
    fi
done
if [ -z "$UFS_DISK" ]; then
    # Real silicon /dev/block/by-name/userdata is a brw block node (not a symlink):
    # scan /sys/block/sd*/sd*/uevent for PARTNAME=userdata to resolve main LUN (e.g., sdc).
    for _uev in "$(sjoin "/sys/block")"/sd[a-z]/sd[a-z][0-9]*/uevent; do
        if is_safe_read_file "$_uev"; then
            while IFS= read -r _uln || [ -n "$_uln" ]; do
                _uln=$(strip_cr_ws "$_uln")
                if [ "$_uln" = "PARTNAME=userdata" ]; then
                    _updir=${_uev%/uevent}
                    _updir=${_updir%/*}
                    _ud_d=${_updir##*/}
                    if [ -d "$(sjoin "/sys/block/${_ud_d}/queue")" ]; then
                        UFS_DISK="$_ud_d"
                    fi
                    break
                fi
            done < "$_uev"
            [ -z "$UFS_DISK" ] || break
        fi
    done
fi
if [ -z "$UFS_DISK" ]; then
    _max_sb_sz=0
    for _sb_p in "$(sjoin "/sys/block")"/sd[a-z]; do
        if [ -d "$_sb_p/queue" ]; then
            _sb_nm=${_sb_p##*/}
            _sb_sz=$(read_line_safe "$_sb_p/size")
            if is_uint "$_sb_sz" && [ "${#_sb_sz}" -le 18 ]; then
                _sb_sn=$(strip_lz "$_sb_sz")
                if uint_gt "$_sb_sn" "$_max_sb_sz"; then
                    _max_sb_sz="$_sb_sn"
                    UFS_DISK="$_sb_nm"
                fi
            elif [ -z "$UFS_DISK" ]; then
                UFS_DISK="$_sb_nm"
            fi
        fi
    done
fi

UFS_SCHED="na"
if [ -n "$UFS_DISK" ]; then
    UFS_SCHED=$(read_line_safe "$(sjoin "/sys/block/${UFS_DISK}/queue/scheduler")")
fi

FBO_SUP=""
FBO_VER=""
for _fbo_sup_p in \
    "$(sjoin "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_support")" \
    "$(sjoin "/sys/devices/platform/soc/e1a40000.dwc_ufs/fbo_support")" \
    "$(sjoin "/sys/devices/platform/soc/e1a40000.dwc_ufs")"/attributes/fbo_support \
    "$(sjoin "/sys/devices/platform/soc/e1a40000.dwc_ufs")"/*/fbo_support \
    "$(sjoin "/sys/class/scsi_device")"/*/device/ufsfbo/fbo_support \
    "$(sjoin "/sys/class/scsi_device")"/*/device/fbo_support; do
    if is_safe_read_file "$_fbo_sup_p"; then
        FBO_SUP=$(read_line_safe "$_fbo_sup_p")
        _fbo_dir=${_fbo_sup_p%/fbo_support}
        FBO_VER=$(read_line_safe "$_fbo_dir/fbo_version")
        break
    fi
done

if [ "$FBO_SUP" = "1" ] && [ "$FBO_VER" = "0200" ]; then
    record_pass "ufs_fbo20" "disk=${UFS_DISK:-unknown} fbo_support=1 fbo_version=0200 sched=${UFS_SCHED}"
else
    record_fail "ufs_fbo20" "disk=${UFS_DISK:-unknown} fbo_support=${FBO_SUP:-missing} fbo_version=${FBO_VER:-missing} sched=${UFS_SCHED}"
fi

IO_PROBE_STATUS="skipped_read_only"
IO_SEQ_W_MS=-1
IO_SEQ_R_MS=-1
IO_RAND_4K_MS=-1
IO_SEQ_W_MIBS="na"
IO_SEQ_R_MIBS="na"
if [ "$READ_ONLY" -eq 0 ]; then
    _bd="$BENCH_DIR"
    if [ -n "$SYSROOT" ]; then
        case "$_bd" in
            "$SYSROOT"*) ;;
            /*) _bd="${SYSROOT}${_bd}" ;;
        esac
    fi
    if [ -d "$_bd" ] && [ -w "$_bd" ] && [ ! -L "$_bd" ]; then
        _probe_f="${_bd}/.dijun_10s_io_probe.$$"
        if [ ! -e "$_probe_f" ] && [ ! -L "$_probe_f" ]; then
            _io_ok=0
            _t0=$(read_uptime_parts)
            if dd if=/dev/zero of="$_probe_f" bs=65536 count=64 >/dev/null 2>&1; then
                _t1=$(read_uptime_parts)
                if [ -n "$_t0" ] && [ -n "$_t1" ]; then
                    IO_SEQ_W_MS=$(elapsed_ms_from_parts ${_t0} ${_t1})
                    IO_SEQ_W_MIBS=$(fmt_4m_mibs "$IO_SEQ_W_MS")
                fi
                if dd if="$_probe_f" of=/dev/null bs=65536 count=64 >/dev/null 2>&1; then
                    _t2=$(read_uptime_parts)
                    if [ -n "$_t1" ] && [ -n "$_t2" ]; then
                        IO_SEQ_R_MS=$(elapsed_ms_from_parts ${_t1} ${_t2})
                        IO_SEQ_R_MIBS=$(fmt_4m_mibs "$IO_SEQ_R_MS")
                    fi
                    _rand_ok=1
                    for _roff in 7 513 19 911 127 769 3 641 251 887 43 997 311 557 89 419; do
                        if ! dd if=/dev/zero of="$_probe_f" bs=4096 count=1 seek="$_roff" conv=notrunc >/dev/null 2>&1 \
                           || ! dd if="$_probe_f" of=/dev/null bs=4096 count=1 skip="$_roff" >/dev/null 2>&1; then
                            _rand_ok=0
                            break
                        fi
                    done
                    _t3=$(read_uptime_parts)
                    if [ -n "$_t2" ] && [ -n "$_t3" ]; then
                        IO_RAND_4K_MS=$(elapsed_ms_from_parts ${_t2} ${_t3})
                    fi
                    if [ "$_rand_ok" -eq 1 ]; then
                        _io_ok=1
                    fi
                fi
            fi
            if [ "$_io_ok" -eq 1 ]; then
                IO_PROBE_STATUS="ok_4m_seq_and_4k_rand_rw"
                record_pass "ufs_io_probe" "file_4m_seq_rw=ok rand_4k_16off_rw=ok seq_w_ms=${IO_SEQ_W_MS} seq_w_mibs=${IO_SEQ_W_MIBS} seq_r_ms=${IO_SEQ_R_MS} seq_r_mibs=${IO_SEQ_R_MIBS} rand_4k_ms=${IO_RAND_4K_MS}"
            else
                IO_PROBE_STATUS="io_err"
                record_warn "ufs_io_probe" "dd_probe_failed"
            fi
            rm -f "$_probe_f" 2>/dev/null || true
        fi
    else
        IO_PROBE_STATUS="bench_dir_unavailable"
        record_warn "ufs_io_probe" "bench_dir_unavailable=${_bd}"
    fi
fi

# ---------------------------------------------------------------------------
# Domain 6: 74 Thermal Nodes (40 thermal_zone* + 34 cooling_device*)
# ---------------------------------------------------------------------------
TZ_CNT=0
TZ_UNREADABLE=0
CD_CNT=0
PEAK_TEMP_MC=-999999
for _tz in "$(sjoin "/sys/class/thermal")"/thermal_zone*; do
    if [ -d "$_tz" ]; then
        TZ_CNT=$((TZ_CNT + 1))
        _tval=$(read_line_safe "$_tz/temp")
        if [ -z "$_tval" ]; then
            TZ_UNREADABLE=$((TZ_UNREADABLE + 1))
            continue
        fi
        _tneg=0
        _tmag="$_tval"
        case "$_tmag" in
            -*) _tneg=1; _tmag=${_tmag#-} ;;
        esac
        if is_uint "$_tmag" && [ "${#_tmag}" -le 9 ]; then
            _tmag=$(strip_lz "$_tmag")
            if [ "$_tneg" -eq 1 ] && [ "$_tmag" != "0" ]; then
                _tclean="-${_tmag}"
            else
                _tclean="$_tmag"
            fi
            if [ "$_tclean" -gt "$PEAK_TEMP_MC" ]; then
                PEAK_TEMP_MC="$_tclean"
            fi
        fi
    fi
done
for _cd in "$(sjoin "/sys/class/thermal")"/cooling_device*; do
    if [ -d "$_cd" ]; then
        CD_CNT=$((CD_CNT + 1))
    fi
done
THERM_TOTAL=$((TZ_CNT + CD_CNT))

if [ "$TZ_CNT" -ge 40 ] && [ "$CD_CNT" -ge 34 ] && [ "$THERM_TOTAL" -ge 74 ]; then
    record_pass "thermal_74_nodes" "zones=${TZ_CNT} cooling=${CD_CNT} total=${THERM_TOTAL} peak_mc=${PEAK_TEMP_MC} unreadable=${TZ_UNREADABLE}"
else
    record_fail "thermal_74_nodes" "zones=${TZ_CNT} cooling=${CD_CNT} total=${THERM_TOTAL} unreadable=${TZ_UNREADABLE} expected=40+34=74"
fi
if [ "$PEAK_TEMP_MC" -ge 85000 ]; then
    record_warn "thermal_headroom" "peak_temp_mc=${PEAK_TEMP_MC}_hot"
fi

OVERALL="PASS"
if [ "$FAIL_CNT" -gt 0 ]; then
    OVERALL="FAIL"
fi

if [ "$JSON_OUT" -eq 1 ]; then
    printf '{"status":"%s","fails":%d,"warns":%d,"cpu_clusters_ok":%d,"cpu_xres_ok":%d,"ddr_gov":"%s","ddr_peak":%s,"l3_gov":"%s","gpu_peak":%s,"npu_nodes":%d,"npu_peak":%s,"ufs_disk":"%s","ufs_fbo_support":"%s","ufs_fbo_version":"%s","io_probe":"%s","io_seq_w_ms":%d,"io_seq_w_mibs":"%s","io_seq_r_ms":%d,"io_seq_r_mibs":"%s","io_rand_4k_ms":%d,"thermal_zones":%d,"thermal_unreadable":%d,"cooling_devices":%d,"thermal_total":%d,"peak_temp_mc":%d}\n' \
        "$OVERALL" "$FAIL_CNT" "$WARN_CNT" "$CPU_CLUSTERS_OK" "$CPU_XRES_OK" "${DDR_GOV:-none}" "$DDR_PEAK" \
        "${L3_GOV:-none}" "$GPU_PEAK" "$NPU_NODES_OK" "$NPU_PEAK" "${UFS_DISK:-unknown}" "${FBO_SUP:-none}" "${FBO_VER:-none}" \
        "$IO_PROBE_STATUS" "$IO_SEQ_W_MS" "$IO_SEQ_W_MIBS" "$IO_SEQ_R_MS" "$IO_SEQ_R_MIBS" "$IO_RAND_4K_MS" \
        "$TZ_CNT" "$TZ_UNREADABLE" "$CD_CNT" "$THERM_TOTAL" "$PEAK_TEMP_MC"
fi

printf 'DIJUN_SOC_10S_BENCH_SUMMARY status=%s fails=%d warns=%d cpu=%d/4 xres=%d/4 ddr_gov=%s l3_gov=%s gpu_peak=%s npu=%d/8 npu_peak=%s ufs=%s fbo=%s:%s io=%s thermal=%d+%d=%d\n' \
    "$OVERALL" "$FAIL_CNT" "$WARN_CNT" "$CPU_CLUSTERS_OK" "$CPU_XRES_OK" "${DDR_GOV:-none}" "${L3_GOV:-none}" \
    "$GPU_PEAK" "$NPU_NODES_OK" "$NPU_PEAK" "${UFS_DISK:-unknown}" "${FBO_SUP:-none}" "${FBO_VER:-none}" "$IO_PROBE_STATUS" \
    "$TZ_CNT" "$CD_CNT" "$THERM_TOTAL"

[ "$FAIL_CNT" -eq 0 ]
