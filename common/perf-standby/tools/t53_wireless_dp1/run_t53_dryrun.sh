#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Safe operator wrapper for P0-8 (T53) wireless hdc DP-1 acceptance pack.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PY="${PYTHON3:-python3}"

if [ "${1:-}" = "--dry-run" ] || [ $# -eq 0 ]; then
    shift 2>/dev/null || true
    exec "$PY" -B "$SCRIPT_DIR/t53_wireless_dp1_verify.py" --dry-run "$@"
fi

exec "$PY" -B "$SCRIPT_DIR/t53_wireless_dp1_verify.py" "$@"
