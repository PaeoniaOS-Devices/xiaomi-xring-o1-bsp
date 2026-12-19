/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_oobe_common.h - Shared SettingsData OOBE readiness checker and
 * SceneBoard OobePreferences_OobeManager atomic XML synchronizer used by
 * dijun_oobe_prefs_sync and dijun_oobe_datashare_guard.
 */
#ifndef DIJUN_OOBE_COMMON_H
#define DIJUN_OOBE_COMMON_H

#include "dijun_init_sh_common.h"

enum {
    DIJ_OOBE_MAX_XML_BYTES = 128 * 1024,
    DIJ_OOBE_MAX_SUBDIRS   = 4096,
};

struct dij_oobe_sdb_loc {
    int dir_fd;
    char db_name[DIJ_SH_NAME_CAP];
    char full_path[DIJ_SH_PATH_CAP];
};

static inline int dij_is_perm_err(int rc)
{
    return (rc == -EACCES || rc == -EPERM) ? 1 : 0;
}

static inline int dij_oobe_try_sdb_rel(const char *data_root, const char *rel_dir,
                                const char *db_name,
                                struct dij_oobe_sdb_loc *out, int *sym_cnt)
{
    int sym_hit = 0;
    int dfd = dij_open_rel_dir_nofollow(data_root, rel_dir, O_PATH, &sym_hit);
    if (dfd < 0) {
        if (sym_hit && sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        return dij_is_perm_err(dfd) ? dfd : 0;
    }
    struct stat st;
    if (fstatat(dfd, db_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = errno;
        close(dfd);
        return (err == EACCES || err == EPERM) ? -err : 0;
    }
    if (S_ISLNK(st.st_mode)) {
        if (sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        close(dfd);
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(dfd);
        return 0;
    }
    out->dir_fd = dfd;
    snprintf(out->db_name, sizeof(out->db_name), "%s", db_name);
    snprintf(out->full_path, sizeof(out->full_path), "%s%s/%s", data_root, rel_dir, db_name);
    return 1;
}

/* Locate live settingsdata.db in priority order matching R2/OHOS 7.0 Stage model:
 *   1. /app/el1/0/database/com.ohos.settingsdata/entry/rdb/settingsdata.db
 *   2. /app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db
 *   3. /service/el1/public/database/settingsdata/rdb/settingsdata.db
 *   4. /service/el1/public/database/com.ohos.settingsdata/rdb/settingsdata.db
 *   5. bounded single-level subdir scan under /app/el1/0/database/com.ohos.settingsdata
 *      (skipping backup, entry, rdb, hidden .*, and rejecting symlinks).
 * Returns 1 if found, 0 if genuinely absent (ENOENT), or -EACCES/-EPERM if access was denied. */
static inline int dij_oobe_find_settingsdata_db(const char *data_root, const char *explicit_db,
                                         struct dij_oobe_sdb_loc *out, int *sym_cnt)
{
    memset(out, 0, sizeof(*out));
    out->dir_fd = -1;

    if (explicit_db != NULL && explicit_db[0] != '\0') {
        int sym_hit = 0;
        char bname[DIJ_SH_NAME_CAP];
        int pfd = dij_open_parent_of_path(data_root, explicit_db, 0, 0755,
                                          bname, sizeof(bname), &sym_hit);
        if (sym_hit && sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        if (pfd < 0) {
            return dij_is_perm_err(pfd) ? pfd : 0;
        }
        struct stat st;
        if (fstatat(pfd, bname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            int err = errno;
            close(pfd);
            return (err == EACCES || err == EPERM) ? -err : 0;
        }
        if (S_ISLNK(st.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            close(pfd);
            return 0;
        }
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || !dij_is_safe_name(bname)) {
            close(pfd);
            return 0;
        }
        out->dir_fd = pfd;
        snprintf(out->db_name, sizeof(out->db_name), "%s", bname);
        snprintf(out->full_path, sizeof(out->full_path), "%s", explicit_db);
        return 1;
    }

    int first_perm_err = 0;
    const int restricted_init_sh = dij_is_restricted_init_sh_domain(data_root);
    static const char *const k_service_dirs[] = {
        "/service/el1/public/database/settingsdata/rdb",
        "/service/el1/public/database/com.ohos.settingsdata/rdb",
    };
    if (restricted_init_sh) {
        /* M4-P0-7: Under Day-0 Enforcing=1, u:r:dijun_init_sh:s0 is legally allowed
         * on data_service_el1_file but denied on appdat (/app/el1/.../settingsdata).
         * Probe only legal service paths to avoid fruitless appdat/dac_read_search AVCs. */
        for (size_t i = 0U; i < sizeof(k_service_dirs) / sizeof(k_service_dirs[0]); ++i) {
            int trc = dij_oobe_try_sdb_rel(data_root, k_service_dirs[i], "settingsdata.db", out, sym_cnt);
            if (trc > 0) {
                return 1;
            }
            if (dij_is_perm_err(trc) && first_perm_err == 0) {
                first_perm_err = trc;
            }
        }
        return first_perm_err;
    }
    static const char *const k_fixed_dirs[] = {
        "/app/el1/0/database/com.ohos.settingsdata/entry/rdb",
        "/app/el1/0/database/com.ohos.settingsdata/rdb",
        "/service/el1/public/database/settingsdata/rdb",
        "/service/el1/public/database/com.ohos.settingsdata/rdb",
    };
    for (size_t i = 0U; i < sizeof(k_fixed_dirs) / sizeof(k_fixed_dirs[0]); ++i) {
        int trc = dij_oobe_try_sdb_rel(data_root, k_fixed_dirs[i], "settingsdata.db", out, sym_cnt);
        if (trc > 0) {
            return 1;
        }
        if (dij_is_perm_err(trc) && first_perm_err == 0) {
            first_perm_err = trc;
        }
    }

    int sym_hit = 0;
    int sd_fd = dij_open_rel_dir_nofollow(data_root, "/app/el1/0/database/com.ohos.settingsdata",
                                          O_RDONLY, &sym_hit);
    if (sd_fd < 0) {
        if (sym_hit && sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        if (dij_is_perm_err(sd_fd) && first_perm_err == 0) {
            first_perm_err = sd_fd;
        }
        return first_perm_err;
    }
    DIR *dp = fdopendir(sd_fd);
    if (dp == NULL) {
        int err = errno;
        close(sd_fd);
        if ((err == EACCES || err == EPERM) && first_perm_err == 0) {
            first_perm_err = -err;
        }
        return first_perm_err;
    }
    int iter = 0;
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL && iter < DIJ_OOBE_MAX_SUBDIRS) {
        ++iter;
        const char *nm = de->d_name;
        if (nm[0] == '.' || strcmp(nm, "backup") == 0 ||
            strcmp(nm, "entry") == 0 || strcmp(nm, "rdb") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd(dp), nm, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if ((errno == EACCES || errno == EPERM) && first_perm_err == 0) {
                first_perm_err = -errno;
            }
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            continue;
        }
        if (!S_ISDIR(st.st_mode) || !dij_is_safe_name(nm)) {
            continue;
        }
        char sub_rel[DIJ_SH_PATH_CAP];
        int sn = snprintf(sub_rel, sizeof(sub_rel),
                          "/app/el1/0/database/com.ohos.settingsdata/%s/rdb", nm);
        if (sn > 0 && (size_t)sn < sizeof(sub_rel)) {
            int trc = dij_oobe_try_sdb_rel(data_root, sub_rel, "settingsdata.db", out, sym_cnt);
            if (trc > 0) {
                found = 1;
                break;
            }
            if (dij_is_perm_err(trc) && first_perm_err == 0) {
                first_perm_err = trc;
            }
        }
    }
    closedir(dp);
    return found ? 1 : first_perm_err;
}

struct dij_oobe_done_ctx {
    int dp_ok;
    int usc_ok;
    int ota_ok;
};

static inline int dij_oobe_done_sql_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct dij_oobe_done_ctx *ctx = (struct dij_oobe_done_ctx *)arg;
    ctx->dp_ok = 0;
    ctx->usc_ok = 0;
    ctx->ota_ok = 0;
    char val[64];
    int has_row = 0;

    static const char *const k_dp_sqls[] = {
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEYWORD='device_provisioned' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEY='device_provisioned' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEYWORD='device_provisioned' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEY='device_provisioned' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='device_provisioned' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='device_provisioned' LIMIT 1;",
    };
    for (size_t i = 0U; i < sizeof(k_dp_sqls) / sizeof(k_dp_sqls[0]); ++i) {
        if (dij_sql_query_scalar_text(vt, db, k_dp_sqls[i], val, sizeof(val), &has_row) == 0 &&
            has_row && strcmp(val, "1") == 0) {
            ctx->dp_ok = 1;
            break;
        }
    }
    if (!ctx->dp_ok) {
        return 0;
    }

    static const char *const k_usc_sqls[] = {
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='user_setup_complete' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='user_setup_complete' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEYWORD='user_setup_complete' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEY='user_setup_complete' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEYWORD='user_setup_complete' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEY='user_setup_complete' LIMIT 1;",
    };
    for (size_t i = 0U; i < sizeof(k_usc_sqls) / sizeof(k_usc_sqls[0]); ++i) {
        if (dij_sql_query_scalar_text(vt, db, k_usc_sqls[i], val, sizeof(val), &has_row) == 0 &&
            has_row && strcmp(val, "1") == 0) {
            ctx->usc_ok = 1;
            break;
        }
    }
    if (ctx->usc_ok) {
        return 0;
    }

    static const char *const k_ota_sqls[] = {
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEYWORD='is_ota_finished' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM SETTINGSDATA WHERE KEY='is_ota_finished' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEYWORD='is_ota_finished' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_100 WHERE KEY='is_ota_finished' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='is_ota_finished' LIMIT 1;",
        "SELECT COALESCE(VALUE,'') FROM USER_SETTINGSDATA_SECURE_100 WHERE KEY='is_ota_finished' LIMIT 1;",
    };
    for (size_t i = 0U; i < sizeof(k_ota_sqls) / sizeof(k_ota_sqls[0]); ++i) {
        if (dij_sql_query_scalar_text(vt, db, k_ota_sqls[i], val, sizeof(val), &has_row) == 0 &&
            has_row && strcmp(val, "1") == 0) {
            ctx->ota_ok = 1;
            break;
        }
    }
    return 0;
}

static inline int dij_oobe_check_done_in_sdb(const struct dij_sql_vtable *vt,
                                      const char *data_root, int dry_run,
                                      const struct dij_oobe_sdb_loc *sdb,
                                      int *sym_cnt)
{
    if (sdb == NULL || sdb->dir_fd < 0) {
        return 0;
    }
    struct dij_oobe_done_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    int rc = dij_sql_ro_snap_at(vt, data_root, dry_run,
                                sdb->dir_fd, sdb->db_name, "oobe_sdb_snap",
                                dij_oobe_done_sql_cb, &ctx, sym_cnt);
    if (rc < 0) {
        return rc;
    }
    return (ctx.dp_ok && (ctx.usc_ok || ctx.ota_ok)) ? 1 : 0;
}

static inline int dij_xml_has_dp_one(const char *xml, size_t len)
{
    static const char k_pfx[] = "<string";
    static const char k_key[] = "key=\"device_provisioned\">1</string>";
    size_t klen = sizeof(k_key) - 1U;
    size_t i = 0U;
    while (i + (sizeof(k_pfx) - 1U) < len) {
        if (memcmp(xml + i, k_pfx, sizeof(k_pfx) - 1U) == 0) {
            size_t j = i + (sizeof(k_pfx) - 1U);
            if (j < len && (xml[j] == ' ' || xml[j] == '\t' || xml[j] == '\r' || xml[j] == '\n')) {
                while (j < len && (xml[j] == ' ' || xml[j] == '\t' || xml[j] == '\r' || xml[j] == '\n')) {
                    ++j;
                }
                if (j + klen <= len && memcmp(xml + j, k_key, klen) == 0) {
                    return 1;
                }
            }
        }
        ++i;
    }
    return 0;
}

static inline const char *dij_memmem_bounded(const char *hay, size_t hlen,
                                             const char *needle, size_t nlen)
{
    if (nlen == 0U) {
        return hay;
    }
    if (hay == NULL || needle == NULL || hlen < nlen) {
        return NULL;
    }
    size_t limit = hlen - nlen;
    for (size_t i = 0U; i <= limit; ++i) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

static inline int dij_is_ascii_ws(char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n') ? 1 : 0;
}

/* Match <string[ws]+key="device_provisioned">... or self-closing <string[ws]+key="device_provisioned" .../>
 * strictly within [p, end). Returns pointer to '<' and sets *out_end and *out_self_close. */
static inline const char *dij_find_dp_string_tag(const char *p, const char *end,
                                                 const char **out_tag_end,
                                                 int *out_self_close)
{
    static const char k_str[] = "<string";
    static const char k_key[] = "key=\"device_provisioned\"";
    const char *cur = p;
    while (cur < end) {
        const char *hit = dij_memmem_bounded(cur, (size_t)(end - cur), k_str, sizeof(k_str) - 1U);
        if (hit == NULL) {
            return NULL;
        }
        const char *q = hit + (sizeof(k_str) - 1U);
        if (q < end && dij_is_ascii_ws(*q)) {
            while (q < end && dij_is_ascii_ws(*q)) {
                ++q;
            }
            if ((size_t)(end - q) >= (sizeof(k_key) - 1U) &&
                memcmp(q, k_key, sizeof(k_key) - 1U) == 0) {
                q += (sizeof(k_key) - 1U);
                while (q < end && dij_is_ascii_ws(*q)) {
                    ++q;
                }
                if (q < end && *q == '>') {
                    *out_tag_end = q + 1;
                    *out_self_close = 0;
                    return hit;
                }
                if (q + 1 < end && q[0] == '/' && q[1] == '>') {
                    *out_tag_end = q + 2;
                    *out_self_close = 1;
                    return hit;
                }
            }
        }
        cur = hit + 1;
    }
    return NULL;
}

/* Rewrites OobePreferences_OobeManager XML so <string key="device_provisioned">1</string>
 * is present while preserving all sibling keys, handling multiline, minified single-line,
 * multi-whitespace, self-closing tags, and empty/absent/corrupt XML (never reads past in_len).
 * Returns newly allocated buffer (caller frees). */
static inline char *dij_oobe_rewrite_prefs_xml(const char *in, size_t in_len, size_t *out_len)
{
    static const char k_default_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<preferences version=\"1.0\">\n"
        "    <string key=\"device_provisioned\">1</string>\n"
        "</preferences>\n";
    static const char k_tag_close[] = "</string>";
    static const char k_tag_one[] = "<string key=\"device_provisioned\">1</string>";
    static const char k_pref_open[] = "<preferences";
    static const char k_pref_close[] = "</preferences>";

    if (in == NULL || in_len == 0U ||
        dij_memmem_bounded(in, in_len, k_pref_open, sizeof(k_pref_open) - 1U) == NULL) {
        size_t n = sizeof(k_default_xml) - 1U;
        char *buf = (char *)malloc(n + 1U);
        if (buf == NULL) {
            return NULL;
        }
        memcpy(buf, k_default_xml, n + 1U);
        *out_len = n;
        return buf;
    }

    size_t cap = in_len + 256U;
    char *out = (char *)malloc(cap);
    if (out == NULL) {
        return NULL;
    }
    size_t pos = 0U;
    int found_key = 0;
    int wrote_close = 0;

    const char *p = in;
    const char *end = in + in_len;
    while (p < end) {
        const char *tag_end = NULL;
        int self_close = 0;
        const char *hit_dp = dij_find_dp_string_tag(p, end, &tag_end, &self_close);
        const char *hit_pc = dij_memmem_bounded(p, (size_t)(end - p), k_pref_close, sizeof(k_pref_close) - 1U);

        const char *next = end;
        int kind = 0;
        if (hit_dp != NULL && hit_dp < next) { next = hit_dp; kind = self_close ? 2 : 1; }
        if (hit_pc != NULL && hit_pc < next) { next = hit_pc; kind = 3; }

        size_t chunk = (size_t)(next - p);
        if (pos + chunk + 128U > cap) {
            size_t ncap = (pos + chunk + 256U) * 2U;
            char *nb = (char *)realloc(out, ncap);
            if (nb == NULL) {
                free(out);
                return NULL;
            }
            out = nb;
            cap = ncap;
        }
        if (chunk > 0U) {
            memcpy(out + pos, p, chunk);
            pos += chunk;
        }
        if (kind == 0) {
            break;
        }
        if (kind == 1) {
            const char *cl = dij_memmem_bounded(tag_end, (size_t)(end - tag_end),
                                                k_tag_close, sizeof(k_tag_close) - 1U);
            const char *pc_after = dij_memmem_bounded(tag_end, (size_t)(end - tag_end),
                                                      k_pref_close, sizeof(k_pref_close) - 1U);
            if (cl == NULL || (pc_after != NULL && pc_after < cl)) {
                /* Unclosed <string key="device_provisioned"> tag: fail closed to clean XML. */
                free(out);
                size_t n = sizeof(k_default_xml) - 1U;
                char *def = (char *)malloc(n + 1U);
                if (def == NULL) {
                    return NULL;
                }
                memcpy(def, k_default_xml, n + 1U);
                *out_len = n;
                return def;
            }
            memcpy(out + pos, k_tag_one, sizeof(k_tag_one) - 1U);
            pos += sizeof(k_tag_one) - 1U;
            p = cl + (sizeof(k_tag_close) - 1U);
            found_key = 1;
        } else if (kind == 2) {
            memcpy(out + pos, k_tag_one, sizeof(k_tag_one) - 1U);
            pos += sizeof(k_tag_one) - 1U;
            p = tag_end;
            found_key = 1;
        } else {
            if (!found_key) {
                static const char k_ins[] = "    <string key=\"device_provisioned\">1</string>\n";
                memcpy(out + pos, k_ins, sizeof(k_ins) - 1U);
                pos += sizeof(k_ins) - 1U;
                found_key = 1;
            }
            memcpy(out + pos, k_pref_close, sizeof(k_pref_close) - 1U);
            pos += sizeof(k_pref_close) - 1U;
            p = next + (sizeof(k_pref_close) - 1U);
            wrote_close = 1;
        }
    }

    if (!wrote_close) {
        if (pos + 128U > cap) {
            char *nb = (char *)realloc(out, pos + 256U);
            if (nb == NULL) {
                free(out);
                return NULL;
            }
            out = nb;
        }
        if (pos > 0U && out[pos - 1U] != '\n') {
            out[pos++] = '\n';
        }
        if (!found_key) {
            static const char k_ins[] = "    <string key=\"device_provisioned\">1</string>\n";
            memcpy(out + pos, k_ins, sizeof(k_ins) - 1U);
            pos += sizeof(k_ins) - 1U;
        }
        static const char k_end[] = "</preferences>\n";
        memcpy(out + pos, k_end, sizeof(k_end) - 1U);
        pos += sizeof(k_end) - 1U;
    }

    out[pos] = '\0';
    *out_len = pos;
    return out;
}

static inline char *dij_read_reg_file_at_ex(int dir_fd, const char *name, size_t max_bytes,
                                     size_t *out_len, int *out_sym_hit, int *out_err)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (out_err != NULL) {
        *out_err = 0;
    }
    *out_len = 0U;
    int fd = openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (err == ELOOP && out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        if (out_err != NULL) {
            *out_err = err;
        }
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        if (out_err != NULL) {
            *out_err = err;
        }
        return NULL;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        if (out_err != NULL) {
            *out_err = EINVAL;
        }
        return NULL;
    }
    if (st.st_size < 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        if (out_err != NULL) {
            *out_err = EFBIG;
        }
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (buf == NULL) {
        close(fd);
        if (out_err != NULL) {
            *out_err = ENOMEM;
        }
        return NULL;
    }
    size_t off = 0U;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r == 0) {
            break;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            free(buf);
            close(fd);
            if (out_err != NULL) {
                *out_err = err;
            }
            return NULL;
        }
        off += (size_t)r;
    }
    close(fd);
    /* Strip embedded NUL bytes so strstr stays safe over whole buffer. */
    for (size_t i = 0U; i < off; ++i) {
        if (buf[i] == '\0') {
            buf[i] = ' ';
        }
    }
    buf[off] = '\0';
    *out_len = off;
    return buf;
}

static inline char *dij_read_reg_file_at(int dir_fd, const char *name, size_t max_bytes,
                                  size_t *out_len, int *out_sym_hit)
{
    return dij_read_reg_file_at_ex(dir_fd, name, max_bytes, out_len, out_sym_hit, NULL);
}

static inline int dij_oobe_sync_one_prefs_at(int pref_dir_fd, int dry_run,
                                      int *synced_cnt, int *unchanged_cnt, int *sym_cnt)
{
    static const char k_pf[] = "OobePreferences_OobeManager";
    static const char k_bak[] = "OobePreferences_OobeManager.bak";

    struct stat st;
    int exists = 0;
    if (fstatat(pref_dir_fd, k_pf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            return 0;
        }
        if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
            return 0;
        }
        exists = 1;
    } else if (errno != ENOENT) {
        /* Fail closed: never treat EACCES/EPERM/etc. on fstatat as missing file. */
        return -errno;
    }

    int has_stale_bak = 0;
    struct stat bst;
    if (fstatat(pref_dir_fd, k_bak, &bst, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(bst.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
        } else if (S_ISREG(bst.st_mode) && bst.st_nlink == 1) {
            size_t blen = 0U;
            int bsym = 0;
            int berr = 0;
            char *btxt = dij_read_reg_file_at_ex(pref_dir_fd, k_bak, DIJ_OOBE_MAX_XML_BYTES,
                                                 &blen, &bsym, &berr);
            if (bsym && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            if (btxt == NULL && (berr == EACCES || berr == EPERM)) {
                return -berr;
            }
            if (btxt == NULL || !dij_xml_has_dp_one(btxt, blen)) {
                has_stale_bak = 1;
            }
            free(btxt);
        }
    } else if (errno == EACCES || errno == EPERM) {
        return -errno;
    }

    uid_t ou = 0U;
    gid_t og = 0U;
    mode_t om = 0660;
    char *cur_xml = NULL;
    size_t cur_len = 0U;

    if (exists) {
        dij_resolve_nonroot_owner_at(pref_dir_fd, k_pf, &ou, &og);
        om = (st.st_mode & 0777);
        int rsym = 0;
        int rerr = 0;
        cur_xml = dij_read_reg_file_at_ex(pref_dir_fd, k_pf, DIJ_OOBE_MAX_XML_BYTES,
                                          &cur_len, &rsym, &rerr);
        if (rsym) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            return 0;
        }
        if (cur_xml == NULL) {
            /* Fail closed: distinguish permission denial (EACCES/EPERM) from size/IO errors. */
            if (rerr == EACCES || rerr == EPERM) {
                return -rerr;
            }
            return -EIO;
        }
        if (dij_xml_has_dp_one(cur_xml, cur_len)) {
            free(cur_xml);
            if (has_stale_bak) {
                if (!dry_run) {
                    struct stat bst2;
                    if (fstatat(pref_dir_fd, k_bak, &bst2, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISREG(bst2.st_mode) && bst2.st_nlink == 1) {
                        if (unlinkat(pref_dir_fd, k_bak, 0) != 0 &&
                            (errno == EACCES || errno == EPERM)) {
                            return -errno;
                        }
                    }
                }
                if (synced_cnt != NULL) {
                    (*synced_cnt)++;
                }
            } else if (unchanged_cnt != NULL) {
                (*unchanged_cnt)++;
            }
            return 0;
        }
    } else {
        dij_resolve_nonroot_owner_at(pref_dir_fd, NULL, &ou, &og);
    }

    if (dry_run) {
        free(cur_xml);
        if (synced_cnt != NULL) {
            (*synced_cnt)++;
        }
        return 0;
    }

    size_t new_len = 0U;
    char *new_xml = dij_oobe_rewrite_prefs_xml(cur_xml, cur_len, &new_len);
    free(cur_xml);
    if (new_xml == NULL) {
        return -ENOMEM;
    }

    int wsym = 0;
    int wrc = dij_atomic_write_file_at(pref_dir_fd, k_pf, new_xml, new_len,
                                       om, ou, og, 1, &wsym);
    free(new_xml);
    if (wsym && sym_cnt != NULL) {
        (*sym_cnt)++;
    }
    if (wrc != 0) {
        return wrc;
    }
    if (has_stale_bak) {
        struct stat bst2;
        if (fstatat(pref_dir_fd, k_bak, &bst2, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(bst2.st_mode) && bst2.st_nlink == 1) {
            if (unlinkat(pref_dir_fd, k_bak, 0) != 0 &&
                (errno == EACCES || errno == EPERM)) {
                return -errno;
            }
        }
    }
    if (synced_cnt != NULL) {
        (*synced_cnt)++;
    }
    return 0;
}

static inline int dij_oobe_sync_all_sceneboard_prefs(const char *data_root, int dry_run,
                                              int *synced_cnt, int *unchanged_cnt, int *sym_cnt)
{
    int first_perm_err = 0;
    if (dij_is_restricted_init_sh_domain(data_root)) {
        /* M4-P0-7: sceneboard_hap_data_file is neverallow-protected from dijun_init_sh;
         * skip direct XML writes under live dijun_init_sh domain on Day-0 Enforcing=1. */
        return 0;
    }
    static const char *const k_slots[] = { "0", "100" };
    for (size_t s = 0U; s < sizeof(k_slots) / sizeof(k_slots[0]); ++s) {
        char base_rel[160];
        snprintf(base_rel, sizeof(base_rel), "/app/el1/%s/base/com.ohos.sceneboard", k_slots[s]);
        int sym_hit = 0;
        int base_fd = dij_open_rel_dir_nofollow(data_root, base_rel, O_RDONLY, &sym_hit);
        if (base_fd < 0) {
            if (sym_hit && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            if (dij_is_perm_err(base_fd) && first_perm_err == 0) {
                first_perm_err = base_fd;
            }
            continue;
        }

        /* 1. ApplicationContext preferences/ */
        int pfd = openat(base_fd, "preferences", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (pfd >= 0) {
            int orc = dij_oobe_sync_one_prefs_at(pfd, dry_run, synced_cnt, unchanged_cnt, sym_cnt);
            if (dij_is_perm_err(orc) && first_perm_err == 0) {
                first_perm_err = orc;
            }
            close(pfd);
        } else if (errno == EACCES || errno == EPERM) {
            if (first_perm_err == 0) {
                first_perm_err = -errno;
            }
        } else if (errno == ELOOP) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
        } else if (errno == ENOTDIR) {
            struct stat lst;
            if (fstatat(base_fd, "preferences", &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode) && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
        }

        /* 2. Module-scoped haps/<mod>/preferences/ */
        int haps_fd = openat(base_fd, "haps", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (haps_fd >= 0) {
            DIR *dp = fdopendir(haps_fd);
            if (dp != NULL) {
                int iter = 0;
                struct dirent *de = NULL;
                while ((de = readdir(dp)) != NULL && iter < DIJ_OOBE_MAX_SUBDIRS) {
                    ++iter;
                    if (de->d_name[0] == '.') {
                        continue;
                    }
                    struct stat mst;
                    if (fstatat(dirfd(dp), de->d_name, &mst, AT_SYMLINK_NOFOLLOW) != 0) {
                        if ((errno == EACCES || errno == EPERM) && first_perm_err == 0) {
                            first_perm_err = -errno;
                        }
                        continue;
                    }
                    if (S_ISLNK(mst.st_mode)) {
                        if (sym_cnt != NULL) {
                            (*sym_cnt)++;
                        }
                        continue;
                    }
                    if (!S_ISDIR(mst.st_mode)) {
                        continue;
                    }
                    int mfd = openat(dirfd(dp), de->d_name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (mfd < 0) {
                        if ((errno == EACCES || errno == EPERM) && first_perm_err == 0) {
                            first_perm_err = -errno;
                        } else if (errno == ELOOP && sym_cnt != NULL) {
                            (*sym_cnt)++;
                        }
                        continue;
                    }
                    int mpfd = openat(mfd, "preferences", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (mpfd >= 0) {
                        int orc = dij_oobe_sync_one_prefs_at(mpfd, dry_run, synced_cnt, unchanged_cnt, sym_cnt);
                        if (dij_is_perm_err(orc) && first_perm_err == 0) {
                            first_perm_err = orc;
                        }
                        close(mpfd);
                    } else if (errno == EACCES || errno == EPERM) {
                        if (first_perm_err == 0) {
                            first_perm_err = -errno;
                        }
                    } else if (errno == ELOOP) {
                        if (sym_cnt != NULL) {
                            (*sym_cnt)++;
                        }
                    } else if (errno == ENOTDIR) {
                        struct stat plst;
                        if (fstatat(mfd, "preferences", &plst, AT_SYMLINK_NOFOLLOW) == 0 &&
                            S_ISLNK(plst.st_mode) && sym_cnt != NULL) {
                            (*sym_cnt)++;
                        }
                    }
                    close(mfd);
                }
                closedir(dp);
            } else {
                close(haps_fd);
            }
        } else if (errno == EACCES || errno == EPERM) {
            if (first_perm_err == 0) {
                first_perm_err = -errno;
            }
        } else if (errno == ELOOP) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
        } else if (errno == ENOTDIR) {
            struct stat hlst;
            if (fstatat(base_fd, "haps", &hlst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(hlst.st_mode) && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
        }

        close(base_fd);
    }
    return first_perm_err;
}

#endif /* DIJUN_OOBE_COMMON_H */
