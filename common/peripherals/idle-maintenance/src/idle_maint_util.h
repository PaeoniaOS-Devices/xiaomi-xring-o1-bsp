/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_IDLE_MAINT_UTIL_H
#define DIJUN_IDLE_MAINT_UTIL_H

#include "dijun_idle_maint.h"

#include <stddef.h>
#include <stdint.h>

/* Safe single-close helper: prevents double-close / EBADF */
void im_close_fd(int *fd_ptr);

/* Monotonic clock helpers with saturating arithmetic */
uint64_t im_mono_now_ms(void);
uint64_t im_sat_add_u64(uint64_t a, uint64_t b);
uint64_t im_sat_mul_u64(uint64_t a, uint64_t b);
void im_sleep_ms(uint32_t ms);

/* Bounded string & validation helpers (zero unbounded strlen/strcpy, zero truncation pass) */
size_t im_strnlen_s(const char *s, size_t max_len);
int im_copy_bounded(char *dst, size_t dst_cap, const char *src, size_t max_src);
int im_copy_slice(char *dst, size_t dst_cap, const char *src, size_t src_len);
void im_set_diag(char *diag, size_t diag_cap, const char *msg);
bool im_has_ctrl_chars(const char *s, size_t len);
bool im_has_dotdot_segment(const char *path, size_t len);
bool im_is_forbidden_write_path(const char *path);
bool im_is_allowed_ufs_write_path(const char *path);
int im_validate_safe_path(const char *path, size_t max_len, bool require_abs);
int im_validate_socket_path(const char *path);
int im_split_parent_leaf(const char *abs_path, char *parent, size_t parent_cap,
                         char *leaf, size_t leaf_cap);
int im_join_sysroot_path(const char *sysroot, const char *rel_or_abs,
                         char *out, size_t out_cap);

/* Strict numeric parsers */
int im_parse_u64_strict(const char *s, size_t len, uint64_t *out);
int im_parse_i64_strict(const char *s, size_t len, int64_t *out);
int im_parse_bool_strict(const char *s, size_t len, bool *out);

/* Hardened file I/O (O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC + fstat(S_ISREG)) */
int im_open_abs_dir_no_symlink_chain(const char *abs_dir, int *out_dirfd);
int im_open_abs_reg_no_symlink_chain(const char *abs_path, int flags_rw,
                                     int *out_fd, uint64_t *out_size);
int im_open_reg_leaf_ro(const char *path, int *out_fd);
int im_open_reg_no_symlink_chain_ro(const char *root_dir, const char *rel_path,
                                    int *out_fd, uint64_t *out_size);
int im_read_file_exact_bounded(const char *path, char *buf, size_t cap,
                               size_t *out_len);
int im_read_file_exact_no_symlink(const char *path, char *buf, size_t cap,
                                  size_t *out_len);
int im_read_first_line_i64(const char *path, int64_t *out);
int im_read_first_line_str(const char *path, char *out, size_t out_cap);
int im_write_node_exact(const char *path, const char *data, size_t len);
int im_write_state_atomic(const char *path, const char *data, size_t len);

/* Internal adapter/context helpers exposed across TU only */
void im_adapter_rollback_antiaging_internal(const DijunImConfig *cfg);
bool im_ctx_is_cancel_or_preempted(void *abort_ctx);
int im_ctx_check_peer_priv(const DijunImCtx *ctx, uid_t peer_uid, bool is_priv_cmd);
bool im_ctx_allow_unpriv_status(const DijunImCtx *ctx);

#endif /* DIJUN_IDLE_MAINT_UTIL_H */
