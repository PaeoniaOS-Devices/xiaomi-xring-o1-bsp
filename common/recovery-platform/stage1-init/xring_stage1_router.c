/* SPDX-License-Identifier: Apache-2.0
 * xring_stage1_router.c - Dual-slot (_a/_b) `init_boot` Stage-1 Router Core
 */
#define _GNU_SOURCE
#include "xring_stage1_router.h"
#include "rec_boot_ctrl.h"
#include "rec_lz4.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void s1_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0) return;
    snprintf(buf, cap, "%s", msg ? msg : "");
}

static uint32_t rd_le32_u(const uint8_t p[4]) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int ensure_dir_0755(const char *full_path) {
    if (mkdir(full_path, 0755) != 0 && errno != EEXIST) return -1;
    if (chmod(full_path, 0755) != 0) return -2;
    struct stat st;
    if (lstat(full_path, &st) != 0 || !S_ISDIR(st.st_mode)) return -3;
    if ((st.st_mode & 0777) != 0755) return -4;
    return 0;
}

int stage1_prepare_early_devfs(const char *root_prefix) {
    const char *pfx = (root_prefix && root_prefix[0] && strcmp(root_prefix, "/") != 0)
                          ? root_prefix
                          : "";
    static const char *const kDirs[] = {
        "/dev",
        "/dev/pts",
        "/dev/input",
        "/dev/block",
        "/dev/block/by-name",
        "/dev/block/mapper",
        "/dev/mapper",
        "/dev/usb-ffs",
        "/dev/usb-ffs/fastboot",
        "/dev/usb-ffs/hdc",
        "/run"
    };
    for (size_t i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]); ++i) {
        char p[512];
        snprintf(p, sizeof(p), "%s%s", pfx, kDirs[i]);
        if (ensure_dir_0755(p) != 0) return -1;
    }
    return 0;
}

static int is_bootconfig_val_delim(char c) {
    return (c == '\0' || c == '\n' || c == '\r' || c == ';' ||
            c == ',' || c == '#' || c == '}') ? 1 : 0;
}

/* Skip `#` comment to newline (exclusive of `\n`/`\r` so caller sees line break). */
static const char *skip_hash_comment_span(const char *p, const char *end) {
    while (p < end && *p != '\n' && *p != '\r') p++;
    return p;
}

/* Advance past a bootconfig statement (`;`, `\n`, `\r`, `#`, end) respecting quotes.
 * Per Linux `lib/bootconfig.c:559` & `lib/cmdline.c`, quotes have NO `\` escaping. */
static const char *skip_bc_statement_span(const char *p, const char *end) {
    char qch = 0;
    while (p < end) {
        if (qch != 0) {
            if (*p == '\n' || *p == '\r') {
                return p;
            }
            if (*p == qch) {
                qch = 0;
            }
            p++;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            qch = *p++;
            continue;
        }
        if (*p == ';' || *p == '\n' || *p == '\r') {
            return p + 1;
        }
        if (*p == '#') {
            return skip_hash_comment_span(p, end);
        }
        p++;
    }
    return p;
}

/* Advance past one whitespace/semicolon-delimited cmdline token or value,
 * respecting quotes without `\` escaping (matches Linux `lib/cmdline.c` `next_arg()`). */
static const char *skip_cmdline_value_span(const char *p, const char *end) {
    char qch = 0;
    while (p < end) {
        if (qch != 0) {
            if (*p == '\n' || *p == '\r') {
                return p;
            }
            if (*p == qch) {
                qch = 0;
            }
            p++;
            continue;
        }
        if (*p == '"' || *p == '\'') {
            qch = *p++;
            continue;
        }
        if (isspace((unsigned char)*p) || *p == ';') {
            break;
        }
        p++;
    }
    return p;
}

static size_t truncated_bootconfig_safe_len(const char *bc) {
    if (!bc || !bc[0]) return 0U;
    const char *last_nl = strrchr(bc, '\n');
    const char *last_cr = strrchr(bc, '\r');
    const char *last_eol = last_nl;
    if (last_cr != NULL && (last_eol == NULL || last_cr > last_eol)) {
        last_eol = last_cr;
    }
    return (last_eol != NULL) ? (size_t)(last_eol - bc + 1) : 0U;
}

static void parse_slot_in_text_span(const char *txt,
                                    size_t len,
                                    int is_bootconfig,
                                    int *out_seen_a,
                                    int *out_seen_b,
                                    int *out_invalid) {
    if (out_seen_a) *out_seen_a = 0;
    if (out_seen_b) *out_seen_b = 0;
    if (out_invalid) *out_invalid = 0;
    if (!txt || len == 0U) return;
    const char *key = "androidboot.slot_suffix";
    const size_t klen = strlen(key);
    int seen_a = 0, seen_b = 0, seen_inv = 0;

    const char *p = txt;
    const char *end = txt + len;
    while (p < end) {
        while (p < end && (isspace((unsigned char)*p) || *p == ';')) p++;
        if (p >= end) break;
        if (is_bootconfig && *p == '#') {
            p = skip_hash_comment_span(p, end);
            continue;
        }
        if (*p == '"' || *p == '\'') {
            p = is_bootconfig ? skip_bc_statement_span(p, end)
                              : skip_cmdline_value_span(p, end);
            continue;
        }

        const char *tok_start = p;
        while (p < end && !isspace((unsigned char)*p) && *p != '=' && *p != ';' &&
               *p != '"' && *p != '\'' && !(is_bootconfig && *p == '#')) {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *q = p;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }
        if (q >= end || *q != '=') {
            p = is_bootconfig ? skip_bc_statement_span(p, end)
                              : skip_cmdline_value_span(p, end);
            continue;
        }
        q++;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }

        if (tok_len == klen && memcmp(tok_start, key, klen) == 0) {
            const char *v = q;
            char quote_ch = 0;
            if (v < end && (*v == '"' || *v == '\'')) {
                quote_ch = *v++;
            }
            stage1_slot_t cur = STAGE1_SLOT_UNKNOWN;
            int valid_end = 0;
            if ((size_t)(end - v) >= 2U && v[0] == '_' && (v[1] == 'a' || v[1] == 'b')) {
                const char *after = v + 2;
                if (quote_ch != 0) {
                    if (after < end && *after == quote_ch) {
                        after++;
                        if (is_bootconfig) {
                            while (after < end && (*after == ' ' || *after == '\t')) after++;
                            valid_end = (after == end || *after == '\n' || *after == '\r' ||
                                         *after == ';' || *after == '#' || *after == '}');
                        } else {
                            valid_end = (after == end || isspace((unsigned char)*after) ||
                                         *after == ';');
                        }
                    }
                } else {
                    if (is_bootconfig) {
                        while (after < end && (*after == ' ' || *after == '\t')) after++;
                        valid_end = (after == end || *after == '\n' || *after == '\r' ||
                                     *after == ';' || *after == '#' || *after == '}');
                    } else {
                        valid_end = (after == end || isspace((unsigned char)*after) ||
                                     *after == ';');
                    }
                }
                if (valid_end) {
                    cur = (v[1] == 'a') ? STAGE1_SLOT_A : STAGE1_SLOT_B;
                }
            }
            if (cur == STAGE1_SLOT_A) {
                seen_a = 1;
            } else if (cur == STAGE1_SLOT_B) {
                seen_b = 1;
            } else {
                seen_inv = 1;
            }
        }
        p = is_bootconfig ? skip_bc_statement_span(q, end) : skip_cmdline_value_span(q, end);
    }
    if (out_seen_a) *out_seen_a = seen_a;
    if (out_seen_b) *out_seen_b = seen_b;
    if (out_invalid) *out_invalid = seen_inv;
}

static stage1_slot_t resolve_slot_suffix_span(const char *cmdline,
                                              size_t cmdline_len,
                                              const char *bootconfig,
                                              size_t bootconfig_len,
                                              char out_suffix[4],
                                              int *out_fallback_warn) {
    if (out_fallback_warn) *out_fallback_warn = 0;
    if (out_suffix) {
        memset(out_suffix, 0, 4U);
    }

    int cmd_a = 0, cmd_b = 0, cmd_inv = 0;
    int bc_a = 0, bc_b = 0, bc_inv = 0;
    parse_slot_in_text_span(cmdline, cmdline_len, 0, &cmd_a, &cmd_b, &cmd_inv);
    parse_slot_in_text_span(bootconfig, bootconfig_len, 1, &bc_a, &bc_b, &bc_inv);

    int any_a = (cmd_a || bc_a) ? 1 : 0;
    int any_b = (cmd_b || bc_b) ? 1 : 0;
    int any_inv = (cmd_inv || bc_inv) ? 1 : 0;

    /* Explicit split-brain between opposite valid slots or valid + malformed slot -> CONFLICT */
    if ((any_a && any_b) || ((any_a || any_b) && any_inv)) {
        if (out_fallback_warn) *out_fallback_warn = 1;
        return STAGE1_SLOT_CONFLICT;
    }
    if (!any_inv && (any_a || any_b)) {
        stage1_slot_t valid = any_a ? STAGE1_SLOT_A : STAGE1_SLOT_B;
        if (out_suffix) {
            out_suffix[0] = '_';
            out_suffix[1] = any_a ? 'a' : 'b';
            out_suffix[2] = '\0';
            out_suffix[3] = '\0';
        }
        return valid;
    }
    /* Missing or unparseable slot_suffix: fail closed as UNKNOWN (never default to _b) */
    if (out_fallback_warn) *out_fallback_warn = 1;
    return STAGE1_SLOT_UNKNOWN;
}

stage1_slot_t stage1_detect_active_slot(const char *cmdline, const char *bootconfig) {
    int warn = 0;
    return resolve_slot_suffix_span(cmdline, cmdline ? strlen(cmdline) : 0U,
                                    bootconfig, bootconfig ? strlen(bootconfig) : 0U,
                                    NULL, &warn);
}

stage1_slot_t stage1_resolve_slot_suffix(const char *cmdline,
                                         const char *bootconfig,
                                         char out_suffix[4],
                                         int *out_fallback_warn) {
    return resolve_slot_suffix_span(cmdline, cmdline ? strlen(cmdline) : 0U,
                                    bootconfig, bootconfig ? strlen(bootconfig) : 0U,
                                    out_suffix, out_fallback_warn);
}

stage1_slot_t stage1_resolve_slot_from_files(const char *cmdline_path,
                                             const char *bootconfig_path,
                                             char out_suffix[4],
                                             int *out_truncated_warn) {
    if (out_suffix) memset(out_suffix, 0, 4U);
    if (out_truncated_warn) *out_truncated_warn = 0;

    const char *cmdp = (cmdline_path && cmdline_path[0]) ? cmdline_path : "/proc/cmdline";
    const char *bcp  = (bootconfig_path && bootconfig_path[0]) ? bootconfig_path : "/proc/bootconfig";

    char *cmdline = (char *)malloc(STAGE1_CMDLINE_BUF_CAP);
    char *bootconfig = (char *)malloc(STAGE1_BOOTCONFIG_BUF_CAP);
    if (!cmdline || !bootconfig) {
        free(bootconfig);
        free(cmdline);
        return STAGE1_SLOT_UNKNOWN;
    }
    cmdline[0] = '\0';
    bootconfig[0] = '\0';

    int cl_trunc = 0;
    int bc_trunc = 0;
    (void)stage1_read_proc_text(cmdp, cmdline, STAGE1_CMDLINE_BUF_CAP, NULL, &cl_trunc);
    (void)stage1_read_proc_text(bcp, bootconfig, STAGE1_BOOTCONFIG_BUF_CAP, NULL, &bc_trunc);
    if (bc_trunc) {
        stage1_trim_truncated_bootconfig(bootconfig);
    }
    if (out_truncated_warn) *out_truncated_warn = (cl_trunc || bc_trunc) ? 1 : 0;

    const char *eff_cmd = cl_trunc ? "" : cmdline;
    int warn = 0;
    stage1_slot_t slot = resolve_slot_suffix_span(eff_cmd, strlen(eff_cmd),
                                                  bootconfig, strlen(bootconfig),
                                                  out_suffix, &warn);
    free(bootconfig);
    free(cmdline);
    return slot;
}

int stage1_format_slot_partition(const char *base_name,
                                 const char *slot_suffix,
                                 char *out_buf,
                                 size_t out_cap) {
    if (!base_name || !base_name[0] || !slot_suffix || !out_buf || out_cap == 0U) {
        return -1;
    }
    if (strcmp(slot_suffix, "_a") != 0 && strcmp(slot_suffix, "_b") != 0) {
        return -2;
    }
    size_t blen = strlen(base_name);
    if (blen > 48U) return -3;
    for (size_t i = 0; i < blen; ++i) {
        unsigned char c = (unsigned char)base_name[i];
        if (!(isalnum(c) || c == '_' || c == '-')) {
            return -4;
        }
    }
    int n = snprintf(out_buf, out_cap, "%s%s", base_name, slot_suffix);
    if (n <= 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -5;
    }
    return 0;
}

/* Match exact key=value token in cmdline (`is_bootconfig=0`) or `/proc/bootconfig`
 * (`is_bootconfig=1`).
 *   - Aligns strictly with Linux `lib/bootconfig.c:559,586`, `fs/proc/bootconfig.c:67`,
 *     and `lib/cmdline.c`: skips `#` comments and horizontal whitespace around `=`
 *     ONLY in bootconfig mode, uses NO `\` escaping inside quotes, requires valid
 *     delimiter after closing quote (rejecting `"recovery" "NA"` & `"recovery" garbage`
 *     in bootconfig), strictly matches ONLY the 1st element of a comma-separated list,
 *     and applies last-wins semantics when the same key is assigned multiple times. */
static int match_boot_kv_token_span(const char *txt, size_t len, const char *key,
                                    const char *val, int is_bootconfig) {
    if (!txt || len == 0U || !key || !key[0] || !val || !val[0]) return 0;
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    int matched = 0;

    const char *p = txt;
    const char *end = txt + len;
    while (p < end) {
        while (p < end && (isspace((unsigned char)*p) || *p == ';')) p++;
        if (p >= end) break;
        if (is_bootconfig && *p == '#') {
            p = skip_hash_comment_span(p, end);
            continue;
        }
        if (*p == '"' || *p == '\'') {
            p = is_bootconfig ? skip_bc_statement_span(p, end)
                              : skip_cmdline_value_span(p, end);
            continue;
        }

        const char *tok_start = p;
        while (p < end && !isspace((unsigned char)*p) && *p != '=' && *p != ';' &&
               *p != '"' && *p != '\'' && !(is_bootconfig && *p == '#')) {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *q = p;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }
        if (q >= end || *q != '=') {
            p = is_bootconfig ? skip_bc_statement_span(p, end)
                              : skip_cmdline_value_span(p, end);
            continue;
        }
        q++;
        if (is_bootconfig) {
            while (q < end && (*q == ' ' || *q == '\t')) q++;
        }

        if (tok_len == klen && memcmp(tok_start, key, klen) == 0) {
            int hit = 0;
            const char *v = q;
            char qch = 0;
            if (v < end && (*v == '"' || *v == '\'')) {
                qch = *v++;
            }
            if ((size_t)(end - v) >= vlen && memcmp(v, val, vlen) == 0) {
                const char *after = v + vlen;
                if (qch != 0) {
                    if (after < end && *after == qch) {
                        after++;
                        if (is_bootconfig) {
                            while (after < end && (*after == ' ' || *after == '\t')) after++;
                            if (after == end || is_bootconfig_val_delim(*after)) {
                                hit = 1;
                            }
                        } else {
                            if (after == end || *after == '\n' || *after == '\r' ||
                                *after == ';' || *after == ',') {
                                hit = 1;
                            } else if (*after == ' ' || *after == '\t') {
                                while (after < end && (*after == ' ' || *after == '\t')) after++;
                                if (after == end || (*after != '"' && *after != '\'')) {
                                    hit = 1;
                                }
                            }
                        }
                    }
                } else {
                    if (is_bootconfig) {
                        while (after < end && (*after == ' ' || *after == '\t')) after++;
                        if (after == end || is_bootconfig_val_delim(*after)) {
                            hit = 1;
                        }
                    } else if (after == end || isspace((unsigned char)*after) ||
                               *after == ';' || *after == ',') {
                        hit = 1;
                    }
                }
            }
            matched = hit;
        }
        p = is_bootconfig ? skip_bc_statement_span(q, end) : skip_cmdline_value_span(q, end);
    }
    return matched;
}

static int match_boot_kv_token_ex(const char *txt, const char *key, const char *val,
                                  int is_bootconfig) {
    return match_boot_kv_token_span(txt, txt ? strlen(txt) : 0U, key, val, is_bootconfig);
}

static int bootconfig_is_valid(const char *bc) {
    if (!bc || !bc[0]) return 0;
    const char *p = bc;
    const char *end = bc + strlen(bc);
    while (p < end) {
        while (p < end && (isspace((unsigned char)*p) || *p == ';')) p++;
        if (p >= end) break;
        if (*p == '#') {
            p = skip_hash_comment_span(p, end);
            continue;
        }
        if (*p == '"' || *p == '\'') {
            p = skip_bc_statement_span(p, end);
            continue;
        }
        const char *tok_start = p;
        while (p < end && !isspace((unsigned char)*p) && *p != '=' && *p != ';' &&
               *p != '#' && *p != '"' && *p != '\'') {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        const char *q = p;
        while (q < end && (*q == ' ' || *q == '\t')) q++;
        if (q < end && *q == '=' && tok_len > 12U && memcmp(tok_start, "androidboot.", 12U) == 0 &&
            (isalnum((unsigned char)tok_start[12]) || tok_start[12] == '_')) {
            int ok = 1;
            for (size_t i = 12U; i < tok_len; ++i) {
                unsigned char c = (unsigned char)tok_start[i];
                if (!(isalnum(c) || c == '_' || c == '.' || c == '-')) {
                    ok = 0;
                    break;
                }
            }
            if (ok) return 1;
        }
        p = skip_bc_statement_span(p, end);
    }
    return 0;
}

static int boot_text_requests_explicit_recovery_ex(const char *txt, int is_bootconfig) {
    if (!txt || !txt[0]) return 0;
    if (match_boot_kv_token_ex(txt, "androidboot.bootreason", "recovery", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "bootreason", "recovery", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "androidboot.mode", "recovery", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "bootmode", "recovery", is_bootconfig)) {
        return 1;
    }
    return 0;
}

int stage1_boot_text_requests_explicit_recovery(const char *txt) {
    return boot_text_requests_explicit_recovery_ex(txt, 0);
}

static int boot_text_mtdoops_recovery_ex(const char *txt, int is_bootconfig) {
    if (!txt || !txt[0]) return 0;
    return match_boot_kv_token_ex(txt, "mtdoops.bootmode", "recovery", is_bootconfig);
}

static int boot_text_force_normal_boot_one_ex(const char *txt, int is_bootconfig) {
    if (!txt || !txt[0]) return 0;
    return match_boot_kv_token_ex(txt, "androidboot.force_normal_boot", "1", is_bootconfig);
}

int stage1_boot_text_has_force_normal_boot_one(const char *txt) {
    return boot_text_force_normal_boot_one_ex(txt, 0);
}

static int boot_text_force_normal_boot_zero_ex(const char *txt, int is_bootconfig) {
    if (!txt || !txt[0]) return 0;
    return match_boot_kv_token_ex(txt, "androidboot.force_normal_boot", "0", is_bootconfig);
}

static int boot_text_requests_charger_ex(const char *txt, int is_bootconfig) {
    if (!txt || !txt[0]) return 0;
    if (match_boot_kv_token_ex(txt, "androidboot.mode", "charger", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "bootmode", "charger", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "androidboot.mode", "offmode_charging", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "bootmode", "offmode_charging", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "androidboot.bootreason", "usb_chg", is_bootconfig) ||
        match_boot_kv_token_ex(txt, "bootreason", "usb_chg", is_bootconfig)) {
        return 1;
    }
    return 0;
}

int stage1_boot_text_requests_charger(const char *txt) {
    return boot_text_requests_charger_ex(txt, 0);
}

int stage1_read_proc_text(const char *path,
                          char *out,
                          size_t cap,
                          size_t *out_len,
                          int *out_truncated) {
    if (out_len) *out_len = 0U;
    if (out_truncated) *out_truncated = 0;
    if (!path || !out || cap == 0U) {
        errno = EINVAL;
        return -1;
    }
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    size_t got = 0U;
    int truncated = 0;
    while (got < cap - 1U) {
        ssize_t n = read(fd, out + got, cap - 1U - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            out[0] = '\0';
            errno = e;
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    if (got == cap - 1U) {
        char extra = 0;
        for (;;) {
            ssize_t r = read(fd, &extra, 1U);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                int e = errno;
                close(fd);
                out[0] = '\0';
                errno = e;
                return -1;
            }
            if (r > 0) truncated = 1;
            break;
        }
    }
    close(fd);
    out[got] = '\0';
    if (out_len) *out_len = got;
    if (out_truncated) *out_truncated = truncated;
    return 0;
}

void stage1_trim_truncated_bootconfig(char *bootconfig) {
    if (!bootconfig || !bootconfig[0]) return;
    size_t keep = truncated_bootconfig_safe_len(bootconfig);
    bootconfig[keep] = '\0';
}

int stage1_decide_route_full(const char *misc_path,
                             int volup_pressed,
                             const char *cmdline,
                             const char *bootconfig,
                             int has_recovery_binary,
                             int bootconfig_truncated,
                             stage1_route_plan_t *out_plan) {
    if (!out_plan) return -1;
    memset(out_plan, 0, sizeof(*out_plan));

    /* Collect full cmdline + bootconfig signal state before unified arbitration.
     * When /proc/bootconfig is truncated (>36 KiB), fail closed:
     *   - defensively bound bootconfig scanning to the last complete line (`\n`/`\r`)
     *     even if the caller did not pre-trim, so half-cut trailing tokens can never
     *     poison slot resolution or `force_normal_boot`;
     *   - never infer missing force_normal_boot="1" or trust pre-cut bootconfig
     *     charger/recovery flags where trailing last-wins overrides may have been cut off. */
    int bc_trunc = bootconfig_truncated ? 1 : 0;
    size_t cl_len = cmdline ? strlen(cmdline) : 0U;
    size_t bc_len = 0U;
    if (bootconfig && bootconfig[0]) {
        bc_len = bc_trunc ? truncated_bootconfig_safe_len(bootconfig) : strlen(bootconfig);
    }

    out_plan->active_slot = resolve_slot_suffix_span(cmdline, cl_len,
                                                     bootconfig, bc_len,
                                                     out_plan->slot_suffix,
                                                     &out_plan->slot_fallback_warn);

    stage1_boot_signals_t sig;
    memset(&sig, 0, sizeof(sig));
    sig.bootconfig_truncated = bc_trunc;
    sig.bootconfig_valid = bc_trunc ? 0 : bootconfig_is_valid(bootconfig);
    sig.has_recovery_binary = has_recovery_binary ? 1 : 0;
    sig.has_force_normal_boot_one =
        (match_boot_kv_token_span(cmdline, cl_len, "androidboot.force_normal_boot", "1", 0) ||
         match_boot_kv_token_span(bootconfig, bc_len, "androidboot.force_normal_boot", "1", 1)) ? 1 : 0;
    sig.has_force_normal_boot_zero =
        (boot_text_force_normal_boot_zero_ex(cmdline, 0) ||
         (!bc_trunc && boot_text_force_normal_boot_zero_ex(bootconfig, 1))) ? 1 : 0;
    sig.explicit_charger =
        (boot_text_requests_charger_ex(cmdline, 0) ||
         (!bc_trunc && boot_text_requests_charger_ex(bootconfig, 1))) ? 1 : 0;
    sig.explicit_recovery =
        (boot_text_requests_explicit_recovery_ex(cmdline, 0) ||
         (!bc_trunc && boot_text_requests_explicit_recovery_ex(bootconfig, 1))) ? 1 : 0;
    sig.mtdoops_recovery =
        (boot_text_mtdoops_recovery_ex(cmdline, 0) ||
         (!bc_trunc && boot_text_mtdoops_recovery_ex(bootconfig, 1))) ? 1 : 0;
    sig.implicit_recovery =
        (!bc_trunc && !sig.has_force_normal_boot_one && !sig.explicit_charger &&
         (sig.has_force_normal_boot_zero ||
          (sig.bootconfig_valid && sig.has_recovery_binary))) ? 1 : 0;
    out_plan->signals = sig;

    if (out_plan->active_slot != STAGE1_SLOT_A && out_plan->active_slot != STAGE1_SLOT_B) {
        out_plan->route = STAGE1_ROUTE_FAIL_CLOSED_HOLD;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "%s",
                 out_plan->active_slot == STAGE1_SLOT_CONFLICT
                     ? "slot_conflict_fail_closed"
                     : "slot_unknown_fail_closed");
        return 0;
    }
    (void)stage1_format_slot_partition("recovery", out_plan->slot_suffix,
                                       out_plan->recovery_part, sizeof(out_plan->recovery_part));

    /* Priority 1: misc + 0x1000 `DJBC` one-shot command block */
    if (misc_path && misc_path[0]) {
        djbc_block_t cmd;
        if (djbc_consume_oneshot(misc_path, &cmd) == 1) {
            out_plan->djbc_consumed = 1;
            if (cmd.target_mode == DJBC_MODE_FASTBOOTD) {
                out_plan->route = STAGE1_ROUTE_FASTBOOTD;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_fastbootd");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_WIPE_DATA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_wipe_data");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_AUTO_OTA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_AUTO_OTA;
                snprintf(out_plan->ota_pkg_path, sizeof(out_plan->ota_pkg_path), "%s", cmd.ota_pkg_path);
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_auto_ota");
                return 0;
            }
            if (cmd.target_mode == DJBC_MODE_RECOVERY) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "djbc_oneshot_recovery_ui");
                return 0;
            }
        }

        /* Priority 2: Standard `bootloader_message` BCB at misc + 0x0000
         * (e.g. HarmonyOS Settings `boot-updater\nrecovery\n--user_wipe_data`).
         * Note: we do NOT clear BCB here; Recovery clears BCB ONLY AFTER `mkfs.f2fs`
         * or OTA completes so power-loss mid-wipe automatically resumes! */
        rec_bcb_msg_t bcb;
        rec_bcb_parsed_t parsed;
        if (rec_bcb_read(misc_path, &bcb) == 0 &&
            rec_bcb_parse(&bcb, &parsed) == 0 &&
            parsed.action != REC_BCB_ACTION_NONE) {
            out_plan->bcb_matched = 1;
            if (parsed.action == REC_BCB_ACTION_WIPE_DATA) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_WIPE_DATA;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_user_wipe_data");
                return 0;
            }
            if (parsed.action == REC_BCB_ACTION_FASTBOOTD) {
                out_plan->route = STAGE1_ROUTE_FASTBOOTD;
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_fastbootd");
                return 0;
            }
            if (parsed.action == REC_BCB_ACTION_UPDATE_PKG) {
                out_plan->route = STAGE1_ROUTE_RECOVERY_AUTO_OTA;
                snprintf(out_plan->ota_pkg_path, sizeof(out_plan->ota_pkg_path),
                         "%s", parsed.update_pkg_path);
                snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_update_package");
                return 0;
            }
            out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
            snprintf(out_plan->reason, sizeof(out_plan->reason), "bcb_boot_recovery");
            return 0;
        }
    }

    /* Priority 3: Physical `KEY_VOLUMEUP` held during `500ms` window */
    if (volup_pressed) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "key_volumeup_500ms");
        return 0;
    }

    /* Priority 4: Explicit offline charger mode (`androidboot.mode=charger|offmode_charging`,
     * `androidboot.bootreason="usb_chg"`). Strictly precedes recovery so off-mode charging
     * omitting `force_normal_boot="1"` or carrying `mtdoops.bootmode=recovery` is NEVER
     * hijacked into interactive Recovery UI. */
    if (sig.explicit_charger) {
        out_plan->route = STAGE1_ROUTE_CHARGER_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_charger_mode");
        return 0;
    }

    /* Priority 5: Explicit bootloader recovery flag (`androidboot.bootreason="recovery"`,
     * `androidboot.mode="recovery"`, `bootmode=recovery`) */
    if (sig.explicit_recovery) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_recovery_mode");
        return 0;
    }

    /* Priority 6: `mtdoops.bootmode=recovery` (strictly suppressed whenever
     * `androidboot.force_normal_boot = "1"` is present or bootconfig is truncated) */
    if (sig.mtdoops_recovery && !sig.has_force_normal_boot_one && !sig.bootconfig_truncated) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "cmdline_mtdoops_recovery_mode");
        return 0;
    }

    /* Priority 7: Implicit recovery (`force_normal_boot="0"` or XRING O1 77-node
     * bootconfig omitting `force_normal_boot="1"` with `/sbin/dijun-recovery` present;
     * strictly suppressed whenever `androidboot.force_normal_boot = "1"` is present
     * or bootconfig is truncated) */
    if (sig.implicit_recovery) {
        out_plan->route = STAGE1_ROUTE_RECOVERY_UI;
        snprintf(out_plan->reason, sizeof(out_plan->reason), "bootconfig_implicit_recovery");
        return 0;
    }

    out_plan->route = STAGE1_ROUTE_HMOS_MAIN;
    snprintf(out_plan->reason, sizeof(out_plan->reason), "normal_hmos_main");
    return 0;
}

int stage1_decide_route_ex(const char *misc_path,
                           int volup_pressed,
                           const char *cmdline,
                           const char *bootconfig,
                           int has_recovery_binary,
                           stage1_route_plan_t *out_plan) {
    return stage1_decide_route_full(misc_path, volup_pressed, cmdline, bootconfig,
                                    has_recovery_binary, 0, out_plan);
}

int stage1_decide_route_v22(const char *misc_path,
                            int volup_pressed,
                            const char *cmdline,
                            const char *bootconfig,
                            stage1_route_plan_t *out_plan) {
    int has_rec_bin = (access("/sbin/dijun-recovery", X_OK) == 0) ? 1 : 0;
    return stage1_decide_route_ex(misc_path, volup_pressed, cmdline, bootconfig,
                                  has_rec_bin, out_plan);
}

static uint32_t parse_hex8(const char s[8], int *ok) {
    uint32_t v = 0;
    for (int i = 0; i < 8; ++i) {
        char c = s[i];
        uint32_t nib = 0;
        if (c >= '0' && c <= '9') nib = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') nib = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nib = (uint32_t)(c - 'A' + 10);
        else { *ok = 0; return 0; }
        v = (v << 4) | nib;
    }
    *ok = 1;
    return v;
}

static size_t align4_up(size_t x) {
    return (x + 3U) & ~((size_t)3U);
}

static int mkdir_parents_0755(const char *full_file_path) {
    char tmp[512];
    size_t len = strlen(full_file_path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, full_file_path, len + 1U);
    for (size_t i = 1; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            (void)chmod(tmp, 0755);
            tmp[i] = '/';
        }
    }
    return 0;
}

static int unpack_newc_cpio(const uint8_t *cpio, size_t cpio_len,
                            const char *dest_root, uint32_t *out_count,
                            char *err_buf, size_t err_cap) {
    size_t pos = 0;
    uint32_t files = 0;

    while (pos + 110U <= cpio_len) {
        const char *hdr = (const char *)(cpio + pos);
        if (memcmp(hdr, "070701", 6U) != 0 && memcmp(hdr, "070702", 6U) != 0) {
            int all_z = 1;
            for (size_t k = pos; k < cpio_len; ++k) {
                if (cpio[k] != 0) { all_z = 0; break; }
            }
            if (all_z) break;
            s1_set_err(err_buf, err_cap, "corrupt newc cpio header magic");
            return -1;
        }

        int ok1 = 0, ok2 = 0, ok3 = 0;
        uint32_t mode     = parse_hex8(hdr + 14, &ok1);
        uint32_t filesize = parse_hex8(hdr + 54, &ok2);
        uint32_t namesize = parse_hex8(hdr + 94, &ok3);
        if (!ok1 || !ok2 || !ok3 || namesize == 0 || namesize > 256U) {
            s1_set_err(err_buf, err_cap, "invalid cpio hex field");
            return -2;
        }

        pos += 110U;
        if (namesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry name");
            return -3;
        }

        char rel_name[260];
        memcpy(rel_name, cpio + pos, namesize);
        rel_name[namesize - 1U] = '\0';
        pos = align4_up(pos + namesize);

        if (strcmp(rel_name, "TRAILER!!!") == 0) break;
        if (filesize > cpio_len - pos) {
            s1_set_err(err_buf, err_cap, "truncated cpio entry payload");
            return -4;
        }
        const uint8_t *payload = cpio + pos;
        pos = align4_up(pos + filesize);

        const char *clean = rel_name;
        while (clean[0] == '.' && clean[1] == '/') clean += 2;
        while (clean[0] == '/') clean++;
        if (clean[0] == '\0' || strcmp(clean, ".") == 0) continue;
        if (strstr(clean, "..") != NULL) {
            s1_set_err(err_buf, err_cap, "BLOCKED: path traversal in recovery cpio");
            return -5;
        }

        char full[512];
        int fn = snprintf(full, sizeof(full), "%s/%s", dest_root, clean);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) return -6;
        if (mkdir_parents_0755(full) != 0) return -7;

        uint32_t ftype = mode & S_IFMT;
        uint32_t perm  = mode & 0777U;
        if (ftype == S_IFDIR) {
            if (mkdir(full, 0755) != 0 && errno != EEXIST) return -8;
            (void)chmod(full, perm ? perm : 0755U);
        } else if (ftype == S_IFLNK) {
            char target[260];
            if (filesize >= sizeof(target)) return -9;
            memcpy(target, payload, filesize);
            target[filesize] = '\0';
            (void)unlink(full);
            if (symlink(target, full) != 0) return -9;
            files++;
        } else if (ftype == S_IFREG) {
            int ofd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (ofd < 0) return -10;
            size_t sent = 0;
            while (sent < filesize) {
                ssize_t w = write(ofd, payload + sent, filesize - sent);
                if (w <= 0) {
                    close(ofd);
                    return -10;
                }
                sent += (size_t)w;
            }
            close(ofd);
            /* Strictly path-based chmod() (NEVER fchmod()) per ELF gate */
            (void)chmod(full, perm ? perm : 0644U);
            files++;
        }
    }

    if (out_count) *out_count = files;
    return 0;
}

int stage1_unpack_recovery_bootimg(const char *recovery_img_path,
                                   const char *dest_root_dir,
                                   uint32_t *out_files_unpacked,
                                   char *err_buf, size_t err_cap) {
    if (!recovery_img_path || !dest_root_dir) return -1;
    int fd = open(recovery_img_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        s1_set_err(err_buf, err_cap, "cannot open recovery image");
        return -2;
    }

    uint8_t bhdr[4096];
    ssize_t hr = pread(fd, bhdr, sizeof(bhdr), 0);
    if (hr < 64 || memcmp(bhdr, "ANDROID!", 8U) != 0) {
        close(fd);
        s1_set_err(err_buf, err_cap, "invalid ANDROID! boot header magic");
        return -3;
    }

    uint32_t kernel_sz  = rd_le32_u(bhdr + 8);
    uint32_t ramdisk_sz = rd_le32_u(bhdr + 12);
    uint32_t hdr_ver    = rd_le32_u(bhdr + 40);
    if ((hdr_ver != 3U && hdr_ver != 4U) || ramdisk_sz < 16U ||
        ramdisk_sz > (96U * 1024U * 1024U)) {
        close(fd);
        s1_set_err(err_buf, err_cap, "unsupported boot header version or ramdisk_size");
        return -4;
    }

    const size_t page_sz = 4096U;
    size_t kpages = ((size_t)kernel_sz + page_sz - 1U) / page_sz;
    off_t rd_off = (off_t)((1U + kpages) * page_sz);

    uint8_t *comp = (uint8_t *)malloc(ramdisk_sz);
    if (!comp) {
        close(fd);
        return -5;
    }
    size_t got = 0;
    while (got < ramdisk_sz) {
        ssize_t r = pread(fd, comp + got, ramdisk_sz - got, rd_off + (off_t)got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != ramdisk_sz) {
        free(comp);
        s1_set_err(err_buf, err_cap, "short read on recovery ramdisk");
        return -6;
    }

    uint8_t *cpio_buf = NULL;
    size_t cpio_len = 0;
    int lrc = rec_lz4_legacy_decompress(comp, ramdisk_sz,
                                        192U * 1024U * 1024U,
                                        &cpio_buf, &cpio_len);
    free(comp);
    if (lrc != 0 || !cpio_buf || cpio_len < 110U) {
        free(cpio_buf);
        s1_set_err(err_buf, err_cap, "LZ4-legacy (02214c18) decompression failed");
        return -7;
    }

    if (mkdir(dest_root_dir, 0755) != 0 && errno != EEXIST) {
        free(cpio_buf);
        return -8;
    }
    (void)chmod(dest_root_dir, 0755);

    uint32_t unpacked = 0;
    int crc = unpack_newc_cpio(cpio_buf, cpio_len, dest_root_dir, &unpacked, err_buf, err_cap);
    free(cpio_buf);
    if (crc != 0) return -9;

    char init_path[512];
    snprintf(init_path, sizeof(init_path), "%s/init", dest_root_dir);
    struct stat ist;
    if (lstat(init_path, &ist) != 0) {
        s1_set_err(err_buf, err_cap, "unpacked recovery ramdisk missing /init");
        return -10;
    }

    if (out_files_unpacked) *out_files_unpacked = unpacked;
    s1_set_err(err_buf, err_cap, "");
    return 0;
}

int stage1_extract_auto_ota_pkg(const char *stage1_mode,
                                char *out_pkg_path, size_t out_cap) {
    if (!out_pkg_path || out_cap == 0U) return -1;
    if (!stage1_mode || strncmp(stage1_mode, "auto_ota:", 9U) != 0) return 0;
    const char *pkg = stage1_mode + 9U;
    if (pkg[0] != '/' || strstr(pkg, "..") != NULL) return 0;
    size_t len = strlen(pkg);
    while (len > 0U && (pkg[len - 1U] == '\r' || pkg[len - 1U] == '\n')) len--;
    if (len == 0U || len >= out_cap) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') return 0;
    }
    memcpy(out_pkg_path, pkg, len);
    out_pkg_path[len] = '\0';
    return 1;
}

int stage1_select_auto_ota_source(int have_s1_auto_ota,
                                  const char *s1_auto_ota_pkg,
                                  int have_djbc,
                                  uint32_t djbc_target_mode,
                                  const char *djbc_ota_pkg_path,
                                  size_t djbc_ota_pkg_cap,
                                  int djbc_auto_ota_consumed,
                                  int djbc_auto_ota_consume_rc,
                                  int bcb_is_update_pkg,
                                  const char *bcb_update_pkg_path,
                                  char *out_pkg_path,
                                  size_t out_pkg_cap,
                                  int *out_consumed_flag,
                                  int *out_consume_rc) {
    if (!out_pkg_path || out_pkg_cap == 0U || !out_consumed_flag || !out_consume_rc) {
        return -1;
    }
    out_pkg_path[0] = '\0';
    *out_consumed_flag = 1;
    *out_consume_rc = 0;

    if (have_s1_auto_ota && s1_auto_ota_pkg && s1_auto_ota_pkg[0] != '\0') {
        int w = snprintf(out_pkg_path, out_pkg_cap, "%s", s1_auto_ota_pkg);
        if (w < 0 || (size_t)w >= out_pkg_cap) {
            out_pkg_path[0] = '\0';
            return -1;
        }
        return 1;
    }
    if (have_djbc && djbc_target_mode == DJBC_MODE_AUTO_OTA &&
        djbc_ota_pkg_path && djbc_ota_pkg_cap > 0U && djbc_ota_pkg_path[0] != '\0') {
        size_t n = 0U;
        while (n < djbc_ota_pkg_cap && djbc_ota_pkg_path[n] != '\0') {
            n++;
        }
        if (n >= out_pkg_cap) {
            out_pkg_path[0] = '\0';
            return -1;
        }
        memcpy(out_pkg_path, djbc_ota_pkg_path, n);
        out_pkg_path[n] = '\0';
        *out_consumed_flag = djbc_auto_ota_consumed;
        *out_consume_rc = djbc_auto_ota_consume_rc;
        return 1;
    }
    if (bcb_is_update_pkg && bcb_update_pkg_path && bcb_update_pkg_path[0] != '\0') {
        int w = snprintf(out_pkg_path, out_pkg_cap, "%s", bcb_update_pkg_path);
        if (w < 0 || (size_t)w >= out_pkg_cap) {
            out_pkg_path[0] = '\0';
            return -1;
        }
        return 1;
    }
    return 0;
}

int stage1_prepare_recovery_or_fallback(const char *recovery_img_path,
                                        const char *dest_root_dir,
                                        stage1_route_plan_t *io_plan,
                                        char *err_buf, size_t err_cap) {
    if (!io_plan) return -1;
    if (io_plan->route != STAGE1_ROUTE_RECOVERY_UI &&
        io_plan->route != STAGE1_ROUTE_RECOVERY_AUTO_OTA &&
        io_plan->route != STAGE1_ROUTE_FASTBOOTD &&
        io_plan->route != STAGE1_ROUTE_RECOVERY_WIPE_DATA &&
        io_plan->route != STAGE1_ROUTE_CHARGER_UI) {
        return 0;
    }

    uint32_t files = 0;
    int rc = stage1_unpack_recovery_bootimg(recovery_img_path, dest_root_dir,
                                            &files, err_buf, err_cap);
    if (rc != 0) {
        io_plan->route = STAGE1_ROUTE_HMOS_MAIN;
        io_plan->fallback_from_corrupt_recovery = 1;
        snprintf(io_plan->reason, sizeof(io_plan->reason), "fallback_hmos_corrupt_recovery");
        return 1;
    }

    char run_dir[512], mode_file[512];
    snprintf(run_dir, sizeof(run_dir), "%s/run", dest_root_dir);
    (void)mkdir(run_dir, 0755);
    (void)chmod(run_dir, 0755);
    snprintf(mode_file, sizeof(mode_file), "%s/run/dijun_recovery_mode", dest_root_dir);
    int mfd = open(mode_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (mfd >= 0) {
        char mline[192];
        if (io_plan->route == STAGE1_ROUTE_FASTBOOTD) {
            snprintf(mline, sizeof(mline), "fastbootd\n");
        } else if (io_plan->route == STAGE1_ROUTE_RECOVERY_WIPE_DATA) {
            snprintf(mline, sizeof(mline), "wipe_data\n");
        } else if (io_plan->route == STAGE1_ROUTE_RECOVERY_AUTO_OTA) {
            snprintf(mline, sizeof(mline), "auto_ota:%s\n", io_plan->ota_pkg_path);
        } else if (io_plan->route == STAGE1_ROUTE_CHARGER_UI) {
            snprintf(mline, sizeof(mline), "charger\n");
        } else {
            snprintf(mline, sizeof(mline), "ui\n");
        }
        ssize_t wr = write(mfd, mline, strlen(mline));
        (void)wr;
        close(mfd);
    }
    return 0;
}
