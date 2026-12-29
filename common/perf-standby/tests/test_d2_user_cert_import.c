/* SPDX-License-Identifier: Apache-2.0
 * test_d2_user_cert_import.c - Offline unit & CLI integration tests for the D2
 * compliant one-time user re-signing certificate import channel in dijun_data_seed.c.
 *
 * Dynamically synthesizes valid ASN.1 DER + PEM test fixtures at runtime in a
 * temporary sysroot; contains ZERO real private keys or host certificate refs.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"

static int g_pass = 0;
static int g_fail = 0;

#define TCHK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } else { \
        g_pass++; \
    } \
} while (0)

static const char *const k_src_rel = "/data/vendor/dijun/user_certs_import";
static const char *const k_status_rel = "/data/vendor/dijun/user_certs_import.status";
static const char *const k_dst_rel = "/data/service/el1/public/dijun_hap_installd/certs";
static const char *const k_ok_status =
    "status=imported count=5 dest=/data/service/el1/public/dijun_hap_installd/certs\n";

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void remove_tree_safe(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    (void)chmod(path, 0755);
    DIR *d = opendir(path);
    if (!d) {
        (void)rmdir(path);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            remove_tree_safe(child);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static void mkpath(const char *root, const char *rel)
{
    char full[PATH_MAX];
    join_root(full, sizeof(full), root, rel);
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", full);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_raw_file(const char *path, const void *data, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    TCHK(fd >= 0, "open for write_raw_file");
    if (fd < 0) return;
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        TCHK(w > 0, "write_raw_file progress");
        if (w <= 0) break;
        off += (size_t)w;
    }
    (void)fchmod(fd, mode);
    close(fd);
}

static void write_rel_bytes(const char *root, const char *rel, const void *data, size_t len, mode_t mode)
{
    char full[PATH_MAX];
    join_root(full, sizeof(full), root, rel);
    write_raw_file(full, data, len, mode);
}

static void write_rel_str(const char *root, const char *rel, const char *s, mode_t mode)
{
    write_rel_bytes(root, rel, s, strlen(s), mode);
}

static ssize_t read_rel_bytes(const char *root, const char *rel, unsigned char *buf, size_t cap)
{
    char full[PATH_MAX];
    join_root(full, sizeof(full), root, rel);
    int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0u;
    while (off < cap) {
        ssize_t r = read(fd, buf + off, cap - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    return (ssize_t)off;
}

static bool read_status_eq(const char *root, const char *expected)
{
    unsigned char buf[512];
    ssize_t n = read_rel_bytes(root, k_status_rel, buf, sizeof(buf) - 1u);
    if (n < 0) return false;
    buf[n] = '\0';
    return (strcmp((const char *)buf, expected) == 0);
}

static bool status_contains(const char *root, const char *needle)
{
    unsigned char buf[512];
    ssize_t n = read_rel_bytes(root, k_status_rel, buf, sizeof(buf) - 1u);
    if (n < 0) return false;
    buf[n] = '\0';
    return (strstr((const char *)buf, needle) != NULL);
}

static bool path_exists_lstat(const char *root, const char *rel)
{
    char full[PATH_MAX];
    join_root(full, sizeof(full), root, rel);
    struct stat st;
    return (lstat(full, &st) == 0);
}

static mode_t path_mode_lstat(const char *root, const char *rel)
{
    char full[PATH_MAX];
    join_root(full, sizeof(full), root, rel);
    struct stat st;
    if (lstat(full, &st) != 0) return 0;
    return (st.st_mode & 0777);
}

static size_t build_canonical_der_seq(unsigned char *out, size_t cap,
                                      size_t content_len, unsigned char seed_tag)
{
    size_t hdr_len = 0u;
    if (content_len < 128u) {
        hdr_len = 2u;
        if (hdr_len + content_len > cap) return 0u;
        out[0] = 0x30u;
        out[1] = (unsigned char)content_len;
    } else if (content_len < 256u) {
        hdr_len = 3u;
        if (hdr_len + content_len > cap) return 0u;
        out[0] = 0x30u;
        out[1] = 0x81u;
        out[2] = (unsigned char)content_len;
    } else {
        hdr_len = 4u;
        if (hdr_len + content_len > cap) return 0u;
        out[0] = 0x30u;
        out[1] = 0x82u;
        out[2] = (unsigned char)((content_len >> 8) & 0xffu);
        out[3] = (unsigned char)(content_len & 0xffu);
    }
    /* Populate synthetic ASN.1 body (OCTET STRING + deterministic filler) */
    size_t off = hdr_len;
    out[off++] = (unsigned char)(0x04u);
    for (size_t i = 1u; i < content_len; i++) {
        out[off++] = (unsigned char)((seed_tag + (i * 37u)) & 0xffu);
    }
    return off;
}

static size_t b64_encode_pem(char *out, size_t cap,
                             const char *label,
                             const unsigned char *der, size_t der_len,
                             const char *eol,
                             const char *prefix_ws,
                             const char *suffix_ws)
{
    static const char k_alpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t pos = 0u;
    int n = snprintf(out + pos, cap - pos, "%s-----BEGIN %s-----%s",
                     prefix_ws ? prefix_ws : "", label, eol);
    if (n <= 0 || (size_t)n >= cap - pos) return 0u;
    pos += (size_t)n;

    size_t col = 0u;
    for (size_t i = 0u; i < der_len; i += 3u) {
        unsigned int b0 = der[i];
        unsigned int b1 = (i + 1u < der_len) ? der[i + 1u] : 0u;
        unsigned int b2 = (i + 2u < der_len) ? der[i + 2u] : 0u;
        char q[4];
        q[0] = k_alpha[(b0 >> 2) & 0x3fu];
        q[1] = k_alpha[((b0 & 0x03u) << 4) | ((b1 >> 4) & 0x0fu)];
        q[2] = (i + 1u < der_len) ? k_alpha[((b1 & 0x0fu) << 2) | ((b2 >> 6) & 0x03u)] : '=';
        q[3] = (i + 2u < der_len) ? k_alpha[b2 & 0x3fu] : '=';
        for (int k = 0; k < 4; k++) {
            if (pos + 4u >= cap) return 0u;
            out[pos++] = q[k];
            col++;
            if (col == 64u) {
                size_t el = strlen(eol);
                memcpy(out + pos, eol, el);
                pos += el;
                col = 0u;
            }
        }
    }
    if (col != 0u) {
        size_t el = strlen(eol);
        if (pos + el >= cap) return 0u;
        memcpy(out + pos, eol, el);
        pos += el;
    }
    n = snprintf(out + pos, cap - pos, "-----END %s-----%s%s",
                 label, eol, suffix_ws ? suffix_ws : "");
    if (n <= 0 || (size_t)n >= cap - pos) return 0u;
    pos += (size_t)n;
    return pos;
}

struct synth_bundle {
    char pem[DIJ_UCI_COUNT][4096];
    size_t len[DIJ_UCI_COUNT];
};

static void make_valid_bundle(struct synth_bundle *b, bool use_ec_app, bool use_ec_prof,
                              bool use_crlf, bool add_outer_ws, unsigned char base_tag)
{
    memset(b, 0, sizeof(*b));
    const char *eol = use_crlf ? "\r\n" : "\n";
    const char *pre = add_outer_ws ? "\r\n\n" : "";
    const char *suf = add_outer_ws ? " \r\n\t\n" : "";
    /* Mix short form (<128B), 1-byte long form (128..255B), and 2-byte long form (>=256B) */
    static const size_t k_sizes[DIJ_UCI_COUNT] = { 160u, 300u, 96u, 140u, 64u };
    const char *labels[DIJ_UCI_COUNT] = {
        "CERTIFICATE",
        "CERTIFICATE",
        use_ec_app ? "EC PRIVATE KEY" : "PRIVATE KEY",
        "CERTIFICATE",
        use_ec_prof ? "EC PRIVATE KEY" : "PRIVATE KEY",
    };
    unsigned char der[512];
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        size_t dlen = build_canonical_der_seq(der, sizeof(der), k_sizes[i],
                                              (unsigned char)(base_tag + (unsigned char)(i * 19u)));
        TCHK(dlen > 0u, "build_canonical_der_seq");
        b->len[i] = b64_encode_pem(b->pem[i], sizeof(b->pem[i]), labels[i],
                                   der, dlen, eol, pre, suf);
        TCHK(b->len[i] >= 64u && b->len[i] < sizeof(b->pem[i]), "b64_encode_pem valid len");
    }
}

static void init_case_root(const char *root, bool create_dst_public)
{
    remove_tree_safe(root);
    mkpath(root, "/data/vendor/dijun/user_certs_import");
    if (create_dst_public) {
        mkpath(root, "/data/service/el1/public");
    }
}

static void stage_bundle(const char *root, const struct synth_bundle *b)
{
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_src_rel, k_uci_specs[i].name);
        write_rel_bytes(root, rel, b->pem[i], b->len[i], k_uci_specs[i].mode);
    }
}

static void assert_dst_empty(const char *root, const char *ctx)
{
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_dst_rel, k_uci_specs[i].name);
        TCHK(!path_exists_lstat(root, rel), ctx);
    }
}

static void assert_src_intact(const char *root, const struct synth_bundle *b, const char *ctx)
{
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_src_rel, k_uci_specs[i].name);
        unsigned char buf[4096];
        ssize_t n = read_rel_bytes(root, rel, buf, sizeof(buf));
        TCHK(n == (ssize_t)b->len[i] && memcmp(buf, b->pem[i], b->len[i]) == 0, ctx);
    }
}

static void assert_all_zero(const unsigned char *buf, size_t len, const char *ctx)
{
    bool ok = true;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != 0u) {
            ok = false;
            break;
        }
    }
    TCHK(ok, ctx);
}

static void test_positive_and_idempotency(const char *base_dir)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/pos_pkcs8", base_dir);
    struct synth_bundle b;
    make_valid_bundle(&b, false, false, false, false, 1u);

    /* P1: PKCS#8 PRIVATE KEY + mixed short/1B-long/2B-long DER + pre-unlink zero-overwrite check */
    init_case_root(root, true);
    stage_bundle(root, &b);
    char key_path[PATH_MAX];
    snprintf(key_path, sizeof(key_path), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    int hold_fd = open(key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    TCHK(hold_fd >= 0, "P1 hold_fd open");

    unsigned rc = import_user_signing_certs_if_staged(root, false);
    TCHK(rc == 5u, "P1 import returns 5");
    TCHK(!path_exists_lstat(root, k_src_rel), "P1 source dir removed");
    TCHK(read_status_eq(root, k_ok_status), "P1 status=imported");
    TCHK(path_mode_lstat(root, k_status_rel) == 0644, "P1 status mode 0644");

    if (hold_fd >= 0) {
        unsigned char wiped[4096];
        memset(wiped, 0xaa, sizeof(wiped));
        ssize_t rn = pread(hold_fd, wiped, b.len[2], 0);
        close(hold_fd);
        TCHK(rn == (ssize_t)b.len[2], "P1 pread zeroed len matches orig");
        assert_all_zero(wiped, b.len[2], "P1 source private key zero-overwritten before unlink");
    }

    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_dst_rel, k_uci_specs[i].name);
        unsigned char got[4096];
        ssize_t n = read_rel_bytes(root, rel, got, sizeof(got));
        TCHK(n == (ssize_t)b.len[i] && memcmp(got, b.pem[i], b.len[i]) == 0, "P1 dst bytes exact");
        TCHK(path_mode_lstat(root, rel) == k_uci_specs[i].mode, "P1 dst mode exact");
    }

    /* P3: Second run idempotency (ENOENT fast path leaves dst & status intact) */
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "P3 rerun returns 0");
    TCHK(read_status_eq(root, k_ok_status), "P3 status preserved on ENOENT");
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_dst_rel, k_uci_specs[i].name);
        TCHK(path_mode_lstat(root, rel) == k_uci_specs[i].mode, "P3 dst preserved");
    }

    /* P2: EC PRIVATE KEY + mixed PKCS#8 + CRLF + leading blank lines/trailing ws + pre-existing 0644 key tightened to 0600 (P1-1) */
    struct synth_bundle b2;
    make_valid_bundle(&b2, true, false, true, true, 73u);
    mkpath(root, k_src_rel);
    stage_bundle(root, &b2);
    char pre_key_rel[256];
    snprintf(pre_key_rel, sizeof(pre_key_rel), "%s/dijun_app_signing.key.pem", k_dst_rel);
    write_rel_str(root, pre_key_rel, "old-loose-mode-placeholder\n", 0644);
    TCHK(path_mode_lstat(root, pre_key_rel) == 0644, "P1-1 pre-existing dst key starts 0644");
    TCHK(import_user_signing_certs_if_staged(root, false) == 5u, "P2 EC+CRLF+WS overwrite import returns 5");
    TCHK(!path_exists_lstat(root, k_src_rel), "P2 source dir removed");
    TCHK(read_status_eq(root, k_ok_status), "P2 status=imported");
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_dst_rel, k_uci_specs[i].name);
        unsigned char got[4096];
        ssize_t n = read_rel_bytes(root, rel, got, sizeof(got));
        TCHK(n == (ssize_t)b2.len[i] && memcmp(got, b2.pem[i], b2.len[i]) == 0, "P2 dst overwritten exact");
        TCHK(path_mode_lstat(root, rel) == k_uci_specs[i].mode, "P2 dst mode exact (incl P1-1 0644->0600)");
    }

    /* P2-2: 0400 read-only source private key is scrubbed to zero and removed cleanly */
    struct synth_bundle b3;
    make_valid_bundle(&b3, false, true, false, false, 113u);
    mkpath(root, k_src_rel);
    stage_bundle(root, &b3);
    char ro_key_p[PATH_MAX];
    snprintf(ro_key_p, sizeof(ro_key_p), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    TCHK(chmod(ro_key_p, 0400) == 0, "P2-2 chmod 0400 source key");
    int ro_hold_fd = open(ro_key_p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    TCHK(ro_hold_fd >= 0, "P2-2 hold_fd open on 0400 key");
    TCHK(import_user_signing_certs_if_staged(root, false) == 5u, "P2-2 0400 source key import returns 5");
    TCHK(!path_exists_lstat(root, k_src_rel), "P2-2 source dir removed after 0400 scrub");
    if (ro_hold_fd >= 0) {
        unsigned char wiped[4096];
        memset(wiped, 0x55, sizeof(wiped));
        ssize_t rn = pread(ro_hold_fd, wiped, b3.len[2], 0);
        close(ro_hold_fd);
        TCHK(rn == (ssize_t)b3.len[2], "P2-2 pread len matches 0400 key");
        assert_all_zero(wiped, b3.len[2], "P2-2 0400 source private key zero-overwritten before unlink");
    }

    /* P4: ENOENT preserves prior rejected status */
    write_rel_str(root, k_status_rel, "status=rejected reason=incomplete_bundle\n", 0644);
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "P4 ENOENT returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=incomplete_bundle\n"), "P4 old status untouched");

    remove_tree_safe(root);
}

static void run_reject_case_with_mut(const char *base_dir, const char *tag,
                                     const struct synth_bundle *base,
                                     int slot_idx, const void *bad_data, size_t bad_len,
                                     const char *expected_reason)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/%s", base_dir, tag);
    init_case_root(root, true);
    stage_bundle(root, base);
    char rel[256];
    snprintf(rel, sizeof(rel), "%s/%s", k_src_rel, k_uci_specs[slot_idx].name);
    write_rel_bytes(root, rel, bad_data, bad_len, k_uci_specs[slot_idx].mode);

    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, tag);
    char exp[160];
    snprintf(exp, sizeof(exp), "status=rejected reason=%s\n", expected_reason);
    TCHK(read_status_eq(root, exp), tag);
    assert_dst_empty(root, tag);
    TCHK(path_exists_lstat(root, rel), tag);
    remove_tree_safe(root);
}

static void test_dir_and_entry_rejections(const char *base_dir)
{
    struct synth_bundle b;
    make_valid_bundle(&b, false, true, false, false, 11u);
    char root[PATH_MAX];

    /* N2: dijun_root_ca.key.pem */
    const char *unexpected_names[] = {
        "dijun_root_ca.key.pem",
        "dijun_sub_ca.key.pem",
        ".hidden_secret_token",
    };
    for (size_t i = 0; i < 3; i++) {
        snprintf(root, sizeof(root), "%s/unexp_%zu", base_dir, i);
        init_case_root(root, true);
        stage_bundle(root, &b);
        char rel[256];
        snprintf(rel, sizeof(rel), "%s/%s", k_src_rel, unexpected_names[i]);
        write_rel_str(root, rel, b.pem[2], 0600);
        TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N2-N4 returns 0");
        TCHK(read_status_eq(root, "status=rejected reason=unexpected_entry\n"), "N2-N4 unexpected_entry");
        TCHK(!status_contains(root, unexpected_names[i]), "N2-N4 status does not echo filename");
        assert_dst_empty(root, "N2-N4 dst untouched");
        assert_src_intact(root, &b, "N2-N4 source files untouched");
        remove_tree_safe(root);
    }

    /* N5: unexpected subdir */
    snprintf(root, sizeof(root), "%s/unexp_dir", base_dir);
    init_case_root(root, true);
    stage_bundle(root, &b);
    mkpath(root, "/data/vendor/dijun/user_certs_import/sub");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N5 subdir returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=unexpected_entry\n"), "N5 unexpected_entry");
    assert_dst_empty(root, "N5 dst untouched");
    remove_tree_safe(root);

    /* N6: incomplete bundle */
    snprintf(root, sizeof(root), "%s/incomplete", base_dir);
    init_case_root(root, true);
    stage_bundle(root, &b);
    char miss[PATH_MAX];
    snprintf(miss, sizeof(miss), "%s%s/dijun_profile_signing.key.pem", root, k_src_rel);
    TCHK(unlink(miss) == 0, "N6 unlink one file");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N6 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=incomplete_bundle\n"), "N6 incomplete_bundle");
    assert_dst_empty(root, "N6 dst untouched");
    remove_tree_safe(root);

    /* N7: existing empty dir */
    snprintf(root, sizeof(root), "%s/empty_dir", base_dir);
    init_case_root(root, true);
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N7 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=incomplete_bundle\n"), "N7 incomplete_bundle");
    assert_dst_empty(root, "N7 dst untouched");
    remove_tree_safe(root);

    /* N8: user_certs_import is a symlink */
    snprintf(root, sizeof(root), "%s/src_symlink", base_dir);
    remove_tree_safe(root);
    mkpath(root, "/data/vendor/dijun");
    mkpath(root, "/data/vendor/dijun/real_certs");
    mkpath(root, "/data/service/el1/public");
    char real_p[PATH_MAX], link_p[PATH_MAX];
    snprintf(real_p, sizeof(real_p), "%s/data/vendor/dijun/real_certs", root);
    snprintf(link_p, sizeof(link_p), "%s%s", root, k_src_rel);
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        char fp[PATH_MAX];
        snprintf(fp, sizeof(fp), "%s/%s", real_p, k_uci_specs[i].name);
        write_raw_file(fp, b.pem[i], b.len[i], k_uci_specs[i].mode);
    }
    TCHK(symlink(real_p, link_p) == 0, "N8 symlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N8 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=src_dir_invalid\n"), "N8 src_dir_invalid");
    assert_dst_empty(root, "N8 dst untouched");
    remove_tree_safe(root);

    /* N9: user_certs_import is a regular file */
    snprintf(root, sizeof(root), "%s/src_regfile", base_dir);
    remove_tree_safe(root);
    mkpath(root, "/data/vendor/dijun");
    mkpath(root, "/data/service/el1/public");
    write_rel_str(root, k_src_rel, "not-a-directory\n", 0644);
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N9 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=src_dir_invalid\n"), "N9 src_dir_invalid");
    assert_dst_empty(root, "N9 dst untouched");
    remove_tree_safe(root);

    /* N10: parent data/vendor/dijun is a symlink */
    snprintf(root, sizeof(root), "%s/parent_symlink", base_dir);
    remove_tree_safe(root);
    mkpath(root, "/data/vendor");
    mkpath(root, "/data/service/el1/public");
    mkpath(root, "/alt_dijun/user_certs_import");
    char alt_p[PATH_MAX], dijun_l[PATH_MAX];
    snprintf(alt_p, sizeof(alt_p), "%s/alt_dijun", root);
    snprintf(dijun_l, sizeof(dijun_l), "%s/data/vendor/dijun", root);
    TCHK(symlink(alt_p, dijun_l) == 0, "N10 parent symlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N10 returns 0");
    assert_dst_empty(root, "N10 dst untouched");
    remove_tree_safe(root);

    /* N11: source file is a symlink */
    snprintf(root, sizeof(root), "%s/file_symlink", base_dir);
    init_case_root(root, true);
    stage_bundle(root, &b);
    char ext_k[PATH_MAX], tgt_k[PATH_MAX];
    snprintf(ext_k, sizeof(ext_k), "%s/outside.key.pem", root);
    snprintf(tgt_k, sizeof(tgt_k), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    write_raw_file(ext_k, b.pem[2], b.len[2], 0600);
    TCHK(unlink(tgt_k) == 0 && symlink(ext_k, tgt_k) == 0, "N11 file symlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N11 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=src_file_invalid\n"), "N11 src_file_invalid");
    assert_dst_empty(root, "N11 dst untouched");
    remove_tree_safe(root);

    /* N12: source file is a hardlink (st_nlink == 2) */
    snprintf(root, sizeof(root), "%s/file_hardlink", base_dir);
    init_case_root(root, true);
    stage_bundle(root, &b);
    snprintf(ext_k, sizeof(ext_k), "%s/hardlink_copy.pem", root);
    snprintf(tgt_k, sizeof(tgt_k), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    TCHK(link(tgt_k, ext_k) == 0, "N12 hardlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N12 returns 0");
    TCHK(read_status_eq(root, "status=rejected reason=hardlink_rejected\n"), "N12 hardlink_rejected");
    assert_dst_empty(root, "N12 dst untouched");
    remove_tree_safe(root);

    /* P1-2: scrub refuses to zero innocent hardlink / swapped inode after load */
    snprintf(root, sizeof(root), "%s/scrub_swap_guard", base_dir);
    init_case_root(root, false);
    stage_bundle(root, &b);
    int dfd = openat(AT_FDCWD, root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    char dijun_p[PATH_MAX], src_p[PATH_MAX];
    snprintf(dijun_p, sizeof(dijun_p), "%s/data/vendor/dijun", root);
    snprintf(src_p, sizeof(src_p), "%s%s", root, k_src_rel);
    int dij_fd = open(dijun_p, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int src_fd = open(src_p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    TCHK(dfd >= 0 && dij_fd >= 0 && src_fd >= 0, "P1-2 fds opened");
    if (dfd >= 0) close(dfd);
    struct uci_loaded_file mock_items[DIJ_UCI_COUNT];
    memset(mock_items, 0, sizeof(mock_items));
    for (int i = 0; i < DIJ_UCI_COUNT; i++) {
        struct stat st;
        TCHK(fstatat(src_fd, k_uci_specs[i].name, &st, AT_SYMLINK_NOFOLLOW) == 0, "P1-2 capture orig stat");
        mock_items[i].dev = st.st_dev;
        mock_items[i].ino = st.st_ino;
        mock_items[i].orig_size = (size_t)st.st_size;
    }
    char innocent_p[PATH_MAX], swap_p[PATH_MAX];
    snprintf(innocent_p, sizeof(innocent_p), "%s/innocent_keep.txt", root);
    snprintf(swap_p, sizeof(swap_p), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    write_raw_file(innocent_p, "KEEP-INNOCENT-TARGET-DATA\n", 26u, 0600);
    TCHK(unlink(swap_p) == 0 && link(innocent_p, swap_p) == 0, "P1-2 replace key with hardlink to innocent");
    char swap_p2[PATH_MAX];
    snprintf(swap_p2, sizeof(swap_p2), "%s%s/dijun_profile_signing.key.pem", root, k_src_rel);
    TCHK(unlink(swap_p2) == 0, "P1-2 unlink profile key for inode swap");
    write_raw_file(swap_p2, "DIFFERENT-INODE-KEEP\n", 21u, 0600);
    int hold_swap2 = open(swap_p2, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    TCHK(hold_swap2 >= 0, "P1-2 hold_swap2 open");
    if (dij_fd >= 0 && src_fd >= 0) {
        uci_scrub_and_remove_source(dij_fd, &src_fd, mock_items);
    }
    if (src_fd >= 0) close(src_fd);
    if (dij_fd >= 0) close(dij_fd);
    unsigned char inn_buf[64];
    ssize_t inn_n = read_rel_bytes(root, "/innocent_keep.txt", inn_buf, sizeof(inn_buf));
    TCHK(inn_n == 26 && memcmp(inn_buf, "KEEP-INNOCENT-TARGET-DATA\n", 26u) == 0,
         "P1-2 hardlink target NOT overwritten by scrub");
    if (hold_swap2 >= 0) {
        unsigned char s2_buf[64];
        ssize_t s2_n = pread(hold_swap2, s2_buf, 21u, 0);
        close(hold_swap2);
        TCHK(s2_n == 21 && memcmp(s2_buf, "DIFFERENT-INODE-KEEP\n", 21u) == 0,
             "P1-2 swapped inode NOT overwritten by scrub");
    }
    TCHK(!path_exists_lstat(root, k_src_rel), "P1-2 source dir removed after guarded scrub");
    remove_tree_safe(root);

    /* P2-3: pre-existing symlink at user_certs_import.status must NOT be overwritten */
    snprintf(root, sizeof(root), "%s/status_symlink", base_dir);
    init_case_root(root, true);
    char svic_p[PATH_MAX], slnk_p[PATH_MAX];
    snprintf(svic_p, sizeof(svic_p), "%s/status_victim.txt", root);
    snprintf(slnk_p, sizeof(slnk_p), "%s%s", root, k_status_rel);
    write_raw_file(svic_p, "DO_NOT_OVERWRITE\n", 17u, 0644);
    TCHK(symlink(svic_p, slnk_p) == 0, "P2-3 status symlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "P2-3 returns 0 on incomplete bundle");
    struct stat sst;
    TCHK(lstat(slnk_p, &sst) == 0 && S_ISLNK(sst.st_mode), "P2-3 status remains symlink");
    unsigned char sv_buf[64];
    ssize_t sv_n = read_rel_bytes(root, "/status_victim.txt", sv_buf, sizeof(sv_buf));
    TCHK(sv_n == 17 && memcmp(sv_buf, "DO_NOT_OVERWRITE\n", 17u) == 0,
         "P2-3 status symlink target untouched");
    assert_dst_empty(root, "P2-3 dst untouched");
    remove_tree_safe(root);

    /* N13: source file is a FIFO (must not hang!) */
    snprintf(root, sizeof(root), "%s/file_fifo", base_dir);
    init_case_root(root, true);
    stage_bundle(root, &b);
    snprintf(tgt_k, sizeof(tgt_k), "%s%s/dijun_app_signing.key.pem", root, k_src_rel);
    TCHK(unlink(tgt_k) == 0 && mkfifo(tgt_k, 0600) == 0, "N13 fifo created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N13 returns 0 without hang");
    TCHK(read_status_eq(root, "status=rejected reason=src_file_invalid\n"), "N13 src_file_invalid");
    assert_dst_empty(root, "N13 dst untouched");
    remove_tree_safe(root);
}

static void test_pem_b64_der_and_dup_rejections(const char *base_dir)
{
    struct synth_bundle b;
    make_valid_bundle(&b, false, false, false, false, 31u);

    /* N14: too short (< 64B) */
    const char *tiny = "-----BEGIN CERTIFICATE-----\nMDEyMzQ=\n-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "too_short", &b, 0, tiny, strlen(tiny), "size_invalid");

    /* N15: too large (65537B) */
    unsigned char *huge = (unsigned char *)malloc(65537u);
    TCHK(huge != NULL, "N15 malloc");
    if (huge) {
        memset(huge, 'A', 65537u);
        run_reject_case_with_mut(base_dir, "too_large", &b, 0, huge, 65537u, "size_invalid");
        free(huge);
    }

    /* N16: embedded NUL byte */
    char nul_pem[4096];
    memcpy(nul_pem, b.pem[0], b.len[0]);
    nul_pem[b.len[0] / 2u] = '\0';
    run_reject_case_with_mut(base_dir, "embed_nul", &b, 0, nul_pem, b.len[0], "nul_byte");

    /* N17-N20: Base64 errors */
    const char *b64_bad_char =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz!\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_char", &b, 0, b64_bad_char, strlen(b64_bad_char), "b64_invalid");

    const char *b64_space =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIz \n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_space", &b, 0, b64_space, strlen(b64_space), "b64_invalid");

    const char *b64_len30 =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMT\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_len30", &b, 0, b64_len30, strlen(b64_len30), "b64_invalid");

    const char *b64_bad_pad =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwAB=C\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_bad_pad", &b, 0, b64_bad_pad, strlen(b64_bad_pad), "b64_invalid");

    const char *b64_mid_pad =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3AA==AAAA\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_mid_pad", &b, 0, b64_mid_pad, strlen(b64_mid_pad), "b64_invalid");

    const char *b64_nonzero_tail2 =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwAB==\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_tail2", &b, 0, b64_nonzero_tail2, strlen(b64_nonzero_tail2), "b64_invalid");

    const char *b64_nonzero_tail1 =
        "-----BEGIN CERTIFICATE-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwAAB=\n"
        "-----END CERTIFICATE-----\n";
    run_reject_case_with_mut(base_dir, "b64_tail1", &b, 0, b64_nonzero_tail1, strlen(b64_nonzero_tail1), "b64_invalid");

    /* N21: header/footer mismatch & wrong slot label */
    char mismatch[4096];
    unsigned char d_tmp[256];
    size_t d_len = build_canonical_der_seq(d_tmp, sizeof(d_tmp), 48u, 99u);
    size_t m_len = b64_encode_pem(mismatch, sizeof(mismatch), "PRIVATE KEY", d_tmp, d_len, "\n", "", "");
    run_reject_case_with_mut(base_dir, "cert_has_key_lbl", &b, 0, mismatch, m_len, "pem_invalid");

    m_len = b64_encode_pem(mismatch, sizeof(mismatch), "CERTIFICATE", d_tmp, d_len, "\n", "", "");
    run_reject_case_with_mut(base_dir, "key_has_cert_lbl", &b, 2, mismatch, m_len, "pem_invalid");

    const char *hdr_ftr_mismatch =
        "-----BEGIN " "PRIVATE KEY-----\n"
        "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwAAAA\n"
        "-----END EC PRIVATE KEY-----\n";
    run_reject_case_with_mut(base_dir, "hdr_ftr_mismatch", &b, 2, hdr_ftr_mismatch,
                             strlen(hdr_ftr_mismatch), "pem_invalid");

    /* N22: multi-block PEM */
    char multi[8192];
    int mn = snprintf(multi, sizeof(multi), "%.*s%.*s",
                      (int)b.len[0], b.pem[0], (int)b.len[1], b.pem[1]);
    run_reject_case_with_mut(base_dir, "multi_block", &b, 0, multi, (size_t)mn, "pem_invalid");

    /* N23: trailing garbage after END */
    mn = snprintf(multi, sizeof(multi), "%.*strailing\n", (int)b.len[0], b.pem[0]);
    run_reject_case_with_mut(base_dir, "trailing_garbage", &b, 0, multi, (size_t)mn, "pem_invalid");

    /* P2-1: leading horizontal whitespace on -----BEGIN line must be rejected */
    const char *ws_prefixes[] = { " ", "\t", "\v", "\f", "\n  " };
    const char *ws_tags[] = { "ws_sp", "ws_tab", "ws_vtab", "ws_ff", "ws_nl_sp" };
    for (size_t i = 0; i < 5; i++) {
        mn = snprintf(multi, sizeof(multi), "%s%.*s", ws_prefixes[i], (int)b.len[0], b.pem[0]);
        run_reject_case_with_mut(base_dir, ws_tags[i], &b, 0, multi, (size_t)mn, "pem_invalid");
    }

    /* N24: non-SEQUENCE DER tag (0x31 SET) */
    unsigned char bad_der[256];
    size_t bl = build_canonical_der_seq(bad_der, sizeof(bad_der), 40u, 55u);
    bad_der[0] = 0x31u;
    char bad_pem[4096];
    size_t bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, bl, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_not_seq", &b, 0, bad_pem, bp, "der_invalid");

    /* N25: DER shorter than 16 bytes (padded with leading blank lines + trailing spaces so PEM >= 64B) */
    unsigned char short_der[12];
    short_der[0] = 0x30u;
    short_der[1] = 10u;
    memset(short_der + 2, 0x22, 10u);
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", short_der, sizeof(short_der), "\n", "\n\n\n\n", "    ");
    run_reject_case_with_mut(base_dir, "der_too_short", &b, 0, bad_pem, bp, "der_invalid");

    /* N26: DER indefinite length 0x80 */
    bad_der[0] = 0x30u;
    bad_der[1] = 0x80u;
    memset(bad_der + 2, 0x42, 32u);
    bad_der[34] = 0x00u;
    bad_der[35] = 0x00u;
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, 36u, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_indef", &b, 0, bad_pem, bp, "der_invalid");

    /* N27: DER non-minimal long length 0x81 0x40 */
    bad_der[0] = 0x30u;
    bad_der[1] = 0x81u;
    bad_der[2] = 0x40u;
    memset(bad_der + 3, 0x33, 64u);
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, 67u, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_nonminimal", &b, 0, bad_pem, bp, "der_invalid");

    /* N28: DER leading zero length 0x82 0x00 0x80 */
    bad_der[0] = 0x30u;
    bad_der[1] = 0x82u;
    bad_der[2] = 0x00u;
    bad_der[3] = 0x80u;
    memset(bad_der + 4, 0x44, 128u);
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, 132u, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_leadzero", &b, 0, bad_pem, bp, "der_invalid");

    /* N29: DER trailing garbage */
    bl = build_canonical_der_seq(bad_der, sizeof(bad_der), 40u, 61u);
    bad_der[bl++] = 0xffu;
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, bl, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_trailing", &b, 0, bad_pem, bp, "der_invalid");

    /* N30: DER truncated */
    bl = build_canonical_der_seq(bad_der, sizeof(bad_der), 40u, 67u);
    bp = b64_encode_pem(bad_pem, sizeof(bad_pem), "CERTIFICATE", bad_der, bl - 1u, "\n", "", "");
    run_reject_case_with_mut(base_dir, "der_truncated", &b, 0, bad_pem, bp, "der_invalid");

    /* N31: duplicate cert slots (including blank-line/trailing-ws-differing identical DER!) */
    char dup_ws[4096];
    int dn = snprintf(dup_ws, sizeof(dup_ws), "\n\n%.*s  \n", (int)b.len[0], b.pem[0]);
    run_reject_case_with_mut(base_dir, "dup_sub_app_ws", &b, 1, dup_ws, (size_t)dn, "duplicate_slot");
    run_reject_case_with_mut(base_dir, "dup_sub_prof", &b, 3, b.pem[0], b.len[0], "duplicate_slot");
    run_reject_case_with_mut(base_dir, "dup_app_prof", &b, 3, b.pem[1], b.len[1], "duplicate_slot");

    /* N32: duplicate key slots */
    run_reject_case_with_mut(base_dir, "dup_keys", &b, 4, b.pem[2], b.len[2], "duplicate_slot");
}

static void test_dest_write_failures(const char *base_dir)
{
    struct synth_bundle b;
    make_valid_bundle(&b, false, false, false, false, 47u);
    char root[PATH_MAX];

    /* N33a: missing /data/service/el1/public */
    snprintf(root, sizeof(root), "%s/dst_missing_pub", base_dir);
    init_case_root(root, false);
    stage_bundle(root, &b);
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N33a returns 0");
    TCHK(read_status_eq(root, "status=error reason=dest_write_failed\n"), "N33a dest_write_failed");
    TCHK(!path_exists_lstat(root, "/data/service/el1/public"), "N33a does not mkdir public");
    assert_src_intact(root, &b, "N33a source preserved");
    remove_tree_safe(root);

    /* N33b: pre-existing symlink at certs/dijun_app_signing.key.pem */
    snprintf(root, sizeof(root), "%s/dst_file_symlink", base_dir);
    init_case_root(root, true);
    mkpath(root, k_dst_rel);
    stage_bundle(root, &b);
    char victim[PATH_MAX], dlink[PATH_MAX];
    snprintf(victim, sizeof(victim), "%s/victim.txt", root);
    snprintf(dlink, sizeof(dlink), "%s%s/dijun_app_signing.key.pem", root, k_dst_rel);
    write_raw_file(victim, "keep-me\n", 8u, 0600);
    TCHK(symlink(victim, dlink) == 0, "N33b dst symlink created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N33b returns 0");
    TCHK(read_status_eq(root, "status=error reason=dest_write_failed\n"), "N33b dest_write_failed");
    assert_src_intact(root, &b, "N33b source preserved");
    unsigned char vb[32];
    ssize_t vn = read_rel_bytes(root, "/victim.txt", vb, sizeof(vb));
    TCHK(vn == 8 && memcmp(vb, "keep-me\n", 8u) == 0, "N33b symlink target untouched");
    remove_tree_safe(root);

    /* N33c: certs is a regular file */
    snprintf(root, sizeof(root), "%s/dst_certs_regfile", base_dir);
    init_case_root(root, true);
    mkpath(root, "/data/service/el1/public/dijun_hap_installd");
    stage_bundle(root, &b);
    write_rel_str(root, k_dst_rel, "blocker\n", 0600);
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N33c returns 0");
    TCHK(read_status_eq(root, "status=error reason=dest_write_failed\n"), "N33c dest_write_failed");
    assert_src_intact(root, &b, "N33c source preserved");
    remove_tree_safe(root);

    /* N33d (P1-3): pre-existing FIFO at destination cert path must return immediately (ENXIO) */
    snprintf(root, sizeof(root), "%s/dst_file_fifo", base_dir);
    init_case_root(root, true);
    mkpath(root, k_dst_rel);
    stage_bundle(root, &b);
    char dfifo[PATH_MAX];
    snprintf(dfifo, sizeof(dfifo), "%s%s/dijun_app_signing.key.pem", root, k_dst_rel);
    TCHK(mkfifo(dfifo, 0600) == 0, "N33d dst fifo created");
    TCHK(import_user_signing_certs_if_staged(root, false) == 0u, "N33d returns 0 without hang");
    TCHK(read_status_eq(root, "status=error reason=dest_write_failed\n"), "N33d dest_write_failed");
    assert_src_intact(root, &b, "N33d source preserved");
    remove_tree_safe(root);
}

static int run_cli_capture(const char *bin, const char *sysroot, bool pre_el1,
                           char *out_buf, size_t out_cap)
{
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        if (pre_el1) {
            char *argv[] = { (char *)bin, "--sysroot", (char *)sysroot, "--pre-el1", NULL };
            execv(bin, argv);
        } else {
            char *argv[] = { (char *)bin, "--sysroot", (char *)sysroot, NULL };
            execv(bin, argv);
        }
        _exit(127);
    }
    close(pfd[1]);
    size_t off = 0u;
    while (off + 1u < out_cap) {
        ssize_t r = read(pfd[0], out_buf + off, out_cap - 1u - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        off += (size_t)r;
    }
    out_buf[off] = '\0';
    close(pfd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_cli_pre_el1_and_full_pass(const char *base_dir, const char *seed_bin)
{
    struct synth_bundle b;
    make_valid_bundle(&b, false, true, false, false, 89u);
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/cli_e2e", base_dir);
    init_case_root(root, false);
    mkpath(root, "/data/service/el1/public");
    stage_bundle(root, &b);

    char out[2048];
    /* N1: --pre-el1 must NOT touch user_certs_import or /data/service/el1/public/dijun_hap_installd */
    int rc = run_cli_capture(seed_bin, root, true, out, sizeof(out));
    TCHK(rc == 0, "N1 CLI --pre-el1 exits 0");
    TCHK(strstr(out, "pre_el1=1") != NULL && strstr(out, "user_certs_imported=0") != NULL,
         "N1 CLI --pre-el1 stdout reports user_certs_imported=0");
    TCHK(!path_exists_lstat(root, k_status_rel), "N1 --pre-el1 does not write .status");
    TCHK(!path_exists_lstat(root, "/data/service/el1/public/dijun_hap_installd"),
         "N1 --pre-el1 does not touch dijun_hap_installd");
    assert_src_intact(root, &b, "N1 --pre-el1 leaves source untouched");

    /* Full post-el1 pass must import all 5 certs & report user_certs_imported=5 */
    rc = run_cli_capture(seed_bin, root, false, out, sizeof(out));
    TCHK(rc == 0, "CLI full pass exits 0");
    TCHK(strstr(out, "pre_el1=0") != NULL && strstr(out, "user_certs_imported=5") != NULL,
         "CLI full pass stdout reports user_certs_imported=5");
    TCHK(!path_exists_lstat(root, k_src_rel), "CLI full pass removes source dir");
    TCHK(read_status_eq(root, k_ok_status), "CLI full pass writes status=imported");

    /* Also confirm dest write failure does NOT block .seed_ready or exit 0
     * (block certs path with a regular file, since seed_hotspot_conf_if_needed creates /data/service/el1/public) */
    remove_tree_safe(root);
    init_case_root(root, true);
    mkpath(root, "/data/service/el1/public/dijun_hap_installd");
    write_rel_str(root, k_dst_rel, "blocker\n", 0600);
    stage_bundle(root, &b);
    rc = run_cli_capture(seed_bin, root, false, out, sizeof(out));
    TCHK(rc == 0, "CLI dest failure still exits 0");
    TCHK(strstr(out, "ready_rc=0") != NULL && strstr(out, "user_certs_imported=0") != NULL,
         "CLI dest failure preserves .seed_ready & reports 0");
    TCHK(read_status_eq(root, "status=error reason=dest_write_failed\n"),
         "CLI dest failure writes status=error");
    assert_src_intact(root, &b, "CLI dest failure preserves source files");

    remove_tree_safe(root);
}

int main(int argc, char **argv)
{
    const char *tmp_parent = getenv("TMPDIR");
    if (!tmp_parent || !tmp_parent[0]) tmp_parent = "/tmp";
    char base_dir[PATH_MAX];
    int n = snprintf(base_dir, sizeof(base_dir), "%s/dijun_d2_uci_XXXXXX", tmp_parent);
    if (n <= 0 || (size_t)n >= sizeof(base_dir) || !mkdtemp(base_dir)) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 2;
    }

    int fd_before = count_open_fds();
    (void)purge_zero_byte_mali_fallbacks;
    (void)prune_stale_huks_keys_once;
    (void)seed_hotspot_conf_if_needed;
    (void)seed_charging_policy_if_needed;
    test_positive_and_idempotency(base_dir);
    test_dir_and_entry_rejections(base_dir);
    test_pem_b64_der_and_dup_rejections(base_dir);
    test_dest_write_failures(base_dir);
    if (argc > 1 && argv[1][0]) {
        test_cli_pre_el1_and_full_pass(base_dir, argv[1]);
    }
    int fd_after = count_open_fds();
    TCHK(fd_before >= 0 && fd_after == fd_before, "fd_delta == 0");

    remove_tree_safe(base_dir);
    printf("TEST_D2_USER_CERT_IMPORT: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_after - fd_before);
    return (g_fail == 0) ? 0 : 1;
}
