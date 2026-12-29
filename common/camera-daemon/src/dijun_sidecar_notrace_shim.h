/* SPDX-License-Identifier: Apache-2.0
 * dijun_sidecar_notrace_shim.h - Wave R3 (P1-12) zero-CIL LD_PRELOAD shim
 * suppressing useless Android Sidecar startup/crash probes on debugfs,
 * tracefs, and write-mode /proc/pressure/memory (eliminates 15 R6 AVCs from
 * dijun_sidecar_cam and dijun_sidecar_sm without relaxing SELinux policy).
 */
#ifndef DIJUN_SIDECAR_NOTRACE_SHIM_H
#define DIJUN_SIDECAR_NOTRACE_SHIM_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SIDECAR_NOTRACE_SHIM_SYSTEM_PATH "/system/lib64/libdijun_sidecar_notrace_shim.so"
#define DIJUN_SIDECAR_NOTRACE_SHIM_VENDOR_PATH "/vendor/lib64/libdijun_sidecar_notrace_shim.so"

/* Pure path classifier with full //, ., and .. canonicalization: returns true
 * when target is a suppressed tracefs/debugfs/PSI-write probe. */
bool dijun_notrace_should_suppress_path(const char *path, int flags);
bool dijun_notrace_should_suppress_at(int dirfd, const char *path, int flags);

/* Lazy one-shot atrace disable (replaces early LD_PRELOAD constructor race). */
void dijun_notrace_try_disable_atrace_once(void);

/* Telemetry counters (process-local, atomic, lock-free). */
uint64_t dijun_notrace_get_suppressed_count(void);
void dijun_notrace_reset_suppressed_count(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SIDECAR_NOTRACE_SHIM_H */
