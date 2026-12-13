/* SPDX-License-Identifier: Apache-2.0
 * xring_log_export_glue.h - Platform UI & ACM/CLI Glue for
 * Pure-Local Auto-Sanitized Fault Bundle Export on XRING O1 (dijun).
 */
#ifndef XRING_LOG_EXPORT_GLUE_H
#define XRING_LOG_EXPORT_GLUE_H

#include "rec_ui.h"
#include <stddef.h>

/* Multi-call `/bin/export-fault-bundle` and `dijun-recovery --export-fault-bundle`
 * CLI handler (safe before PID 1 gate so ACM serial & HDC shell can trigger export).
 * Sets `*out_handled = 1` when matched and returns process exit code. */
int xring_parse_and_run_fault_export_cli(int argc, char **argv, int *out_handled);

/* Interactive UI fault bundle export with live `REC_VIEW_TASK_PROGRESS` updates,
 * watchdog petting, transient MS_RDONLY /data probe when unmounted, and optional
 * mirror copy to /data/media/0/Download only if already mounted RW & unencrypted. */
int xring_ui_run_fault_bundle_export(rec_ui_ctx_t *ui,
                                     int *wdt_fd,
                                     int data_already_mounted,
                                     const char *running_slot,
                                     const char *next_boot_slot,
                                     const char *rec_version,
                                     char *out_log_line,
                                     size_t log_cap);

/* Testable/configurable variant allowing custom root paths in offline LVGL unit tests. */
int xring_ui_run_fault_bundle_export_ex(rec_ui_ctx_t *ui,
                                        int *wdt_fd,
                                        int data_already_mounted,
                                        const char *running_slot,
                                        const char *next_boot_slot,
                                        const char *rec_version,
                                        const char *pstore_dir,
                                        const char *tmp_log_dir,
                                        const char *rec_log_path,
                                        const char *data_root,
                                        const char *out_dir,
                                        const char *mirror_dir,
                                        const char *dmesg_override,
                                        int disable_live_klog,
                                        char *out_log_line,
                                        size_t log_cap);

#endif
