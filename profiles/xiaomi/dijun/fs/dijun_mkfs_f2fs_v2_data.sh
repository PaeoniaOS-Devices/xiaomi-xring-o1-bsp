#!/bin/sh
# SPDX-License-Identifier: MIT
# Backwards-compatible wrapper for legacy name `dijun_mkfs_f2fs_v2_data.sh`.
# Canonical script (UFS geometry-aligned zero-compression F2FS):
#   dijun_mkfs_f2fs_ufs_nocomp_data.sh
# Strictly POSIX /bin/sh & Toybox compliant.

set -eu

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CANON_SCRIPT="${SELF_DIR}/dijun_mkfs_f2fs_ufs_nocomp_data.sh"
if [ ! -f "$CANON_SCRIPT" ]; then
    echo "ERROR: canonical formatter missing: $CANON_SCRIPT" >&2
    exit 1
fi
exec /bin/sh "$CANON_SCRIPT" "$@"
