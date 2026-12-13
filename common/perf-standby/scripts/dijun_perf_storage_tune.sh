#!/bin/sh
# SPDX-License-Identifier: MIT
# dijun_perf_storage_tune.sh (v2.2.0-w49h-00b - Deduplicated Compatibility Wrapper)
#
# #00-B3b: Eliminates multi-tuner write conflicts (`read_ahead_kb=512`,
# `dirty_ratio=20`, and `policy8/scaling_min_freq=1891200`). Delegates all runtime
# tuning idempotently to the single authoritative `dijun_opt4_v331_tune_ae.sh`.
# Strictly POSIX /bin/sh & Toybox compliant (zero tr / awk / sed -i / recursive-remove / grep \|).

set -eu

SYS_ROOT="${DIJUN_TUNE_ROOT:-${DIJUN_SYS_ROOT:-}}"
SCRIPT_DIR="${0%/*}"
AUTH_TUNER="${DIJUN_AUTH_TUNER_SH:-}"

if [ -z "$AUTH_TUNER" ]; then
    if [ -x "${SCRIPT_DIR}/dijun_opt4_v331_tune_ae.sh" ]; then
        AUTH_TUNER="${SCRIPT_DIR}/dijun_opt4_v331_tune_ae.sh"
    else
        AUTH_TUNER="/vendor/bin/dijun_opt4_v331_tune_ae.sh"
    fi
fi

if [ "${1:-}" = "--self-test" ] && [ $# -ge 2 ]; then
    exec /bin/sh "$AUTH_TUNER" --self-test "$2"
fi

if [ -r "$AUTH_TUNER" ]; then
    if [ -n "$SYS_ROOT" ]; then
        exec /bin/sh "$AUTH_TUNER" --apply --sys-root "$SYS_ROOT" --apply-boot
    fi
    exec /bin/sh "$AUTH_TUNER" --apply --apply-boot
fi

exit 0
