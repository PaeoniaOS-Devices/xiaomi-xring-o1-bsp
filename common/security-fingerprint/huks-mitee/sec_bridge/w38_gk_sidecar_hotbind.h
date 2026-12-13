/* SPDX-License-Identifier: Apache-2.0 */
#ifndef S6_SIDECAR_HOTBIND_H
#define S6_SIDECAR_HOTBIND_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define S6_BRIDGE_TARGET_PATH    "/vendor/bin/dijun_sec_fp_bridge"
#define S6_STATE_DIR_ARG_PREFIX  "--state-dir="
#define S6_STATE_DIR_DEFAULT_ARG "--state-dir=/data/vendor/sec_bridge"

/* Builds execve argv for dijun_sec_fp_bridge with validated --state-dir=... argument.
 * If state_dir_opt is NULL or empty, S6_STATE_DIR_DEFAULT_ARG is used.
 * If state_dir_opt starts with "--state-dir=", it must point to an absolute path
 * without whitespace or ".." traversal; raw absolute paths ("/data/...") are also accepted
 * and normalized into "--state-dir=/...".
 * Returns 0 on success (argv_out = {S6_BRIDGE_TARGET_PATH, arg_buf, NULL}), or -1 if invalid.
 */
int s6_build_bridge_exec_argv(const char *state_dir_opt,
                              char *argv_out[3],
                              char *arg_buf,
                              size_t arg_buf_cap);

#ifdef __cplusplus
}
#endif

#endif
