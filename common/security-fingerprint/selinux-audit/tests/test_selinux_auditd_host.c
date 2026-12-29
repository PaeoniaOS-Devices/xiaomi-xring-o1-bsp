/* SPDX-License-Identifier: Apache-2.0
 * test_selinux_auditd_host.c - 3-Mode Host Sanitizer Suite (Normal / ASan+UBSan+LSan / TSan)
 * for #01.2/#01.3/#01.4 dijun_selinux_auditd:
 *   1. Built-in --selftest sandbox (1400->1300->1302->1320, 1400->1300->1302->1327, 1300->1400, 0755/0644, Phase 2 exit)
 *   2. Real Linux 6.18 kauditd_printk_skb multi-AVC single-serial aggregation (no overwrite, no parent/child path cross-talk)
 *   3. Inode map (super_inode_map.tsv) precedence over name=/path=/1302
 *   4. Out-of-order sequences (1302->1400->1300->1320, 1300->1302->1400->1320, 1400->1327->1300->1302->1320, interleaved serials)
 *   5. Missing-EOE TTL expiry, max-age anti-starvation flush, monotonic rollback guard, poll timeout computation
 *   6. Bounded slot table eviction (preferring empty 1300-only slots), per-serial overflow (>32 AVCs), global pending cap (>512 AVCs)
 *   7. Edge/malformed inputs (NULL, empty, rdev/nametype/subtype collision, syscall overflow, no-serial AVC, umask 0077 -> 0755/0644)
 *   8. hilog stream fast exponential backoff (500ms..60s), stable-uptime reset, bare execl & zero-alloc prefilter
 *   9. Streaming hilog line-buffer state machine (chunked half-lines, CRLF split, NUL strip, >4607B truncation, EOF)
 *  10. Userspace hilog o:r: / u:r: structured parsing (real 07:50:00..01 & 07:59:13 lines, sid fallback, >160B MCS)
 *  11. Live fork+exec+pipe2+ppoll+reap persistent stream (single fork, concurrent kmsg, backoff+reset, SIGTERM/SIGKILL)
 *  12. TSan concurrent multi-thread stress (dedup + bsearch + serial aggregation + EOE/TTL/eviction flush)
 *  13. #04-R3 bare-stream prefilter (tag-only, case variants, 2.77M-line FP traps, 32 KiB burst) & filesystem associate path
 */
#define DIJUN_SELINUX_AUDITD_UNIT_TEST 1
#include "../src/dijun_selinux_auditd.c"

#include <assert.h>

static char *make_test_tmpdir(char *buf, size_t cap)
{
    const char *tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) tbase = "/tmp";
    size_t tblen = strlen(tbase);
    while (tblen > 1 && tbase[tblen - 1] == '/') tblen--;
    int n = snprintf(buf, cap, "%.*s/auditd_ut_XXXXXX", (int)tblen, tbase);
    assert(n > 0 && (size_t)n < cap);
    char *wd = mkdtemp(buf);
    assert(wd != NULL);
    return wd;
}

static char *read_all_file(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    assert(fp != NULL);
    assert(fseek(fp, 0, SEEK_END) == 0);
    long sz = ftell(fp);
    assert(sz >= 0);
    assert(fseek(fp, 0, SEEK_SET) == 0);
    char *buf = (char *)malloc((size_t)sz + 1U);
    assert(buf != NULL);
    size_t nr = (sz > 0) ? fread(buf, 1, (size_t)sz, fp) : 0U;
    fclose(fp);
    buf[nr] = '\0';
    if (out_len) *out_len = nr;
    return buf;
}

static size_t count_substr(const char *hay, const char *needle)
{
    size_t cnt = 0;
    size_t nlen = strlen(needle);
    assert(nlen > 0);
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

static void setup_sample_inodes(struct auditd_state *st)
{
    snprintf(st->dm_maps[0].dm_dev, sizeof(st->dm_maps[0].dm_dev), "dm-1");
    snprintf(st->dm_maps[0].part, sizeof(st->dm_maps[0].part), "vendor_b");
    snprintf(st->dm_maps[1].dm_dev, sizeof(st->dm_maps[1].dm_dev), "dm-0");
    snprintf(st->dm_maps[1].part, sizeof(st->dm_maps[1].part), "system_b");
    st->dm_cnt = 2U;
    assert(auditd_push_inode(st, "vendor_b", 446ULL, "/vendor/bin/dijun_fod_touch_bridge") == 0);
    assert(auditd_push_inode(st, "system_b", 154ULL, "/system") == 0);
    assert(auditd_push_inode(st, "system_b", 256ULL, "/system/bin") == 0);
    qsort(st->inodes, st->inode_cnt, sizeof(st->inodes[0]), inode_entry_cmp);
}

static void write_phase_conf(const char *sr, const char *content)
{
    char d[700], f[760];
    snprintf(d, sizeof(d), "%s/data/vendor/dijun", sr);
    assert(mkdir_p_mode(d, 0755) == 0);
    snprintf(f, sizeof(f), "%s/selinux_phase.conf", d);
    FILE *fp = fopen(f, "we");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void cleanup_phase_conf(const char *sr)
{
    char p[760];
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/selinux_phase.conf", sr);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun", sr);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/data/vendor", sr);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/data", sr);
    (void)rmdir(p);
}

static void test_phase2_default_and_override(const char *wd)
{
    char sr[640], out_d[640], km[640], hi[640], conf_p[720], led[720];
    snprintf(sr, sizeof(sr), "%s/p2_def_sr", wd);
    snprintf(out_d, sizeof(out_d), "%s/p2_def_out", wd);
    snprintf(km, sizeof(km), "%s/p2_def_kmsg", wd);
    snprintf(hi, sizeof(hi), "%s/p2_def_hilog", wd);
    snprintf(conf_p, sizeof(conf_p), "%s/data/vendor/dijun/selinux_phase.conf", sr);
    snprintf(led, sizeof(led), "%s/avc_ledger_boot_1.jsonl", out_d);
    assert(mkdir_p_mode(sr, 0755) == 0);
    FILE *fp = fopen(km, "we"); assert(fp); fclose(fp);
    fp = fopen(hi, "we"); assert(fp); fclose(fp);

    /* 1) Missing selinux_phase.conf MUST default to Phase 2 (Day-0 Enforcing) */
    assert(auditd_parse_selinux_phase(conf_p) == 2);
    assert(auditd_run(sr, "", out_d, km, hi, true) == 0);
    assert(access(led, F_OK) != 0);

    /* 2) Empty / comment-only / developer_mode=1-only MUST remain Phase 2 (orthogonal) */
    write_phase_conf(sr, "# comment only\ndeveloper_mode=1\n");
    assert(auditd_parse_selinux_phase(conf_p) == 2);
    assert(auditd_run(sr, "", out_d, km, hi, true) == 0);
    assert(access(led, F_OK) != 0);

    /* 3) Explicit Phase-1 tokens override default cleanly */
    write_phase_conf(sr, "selinux_phase=1\ndeveloper_mode=0\n");
    assert(auditd_parse_selinux_phase(conf_p) == 1);
    write_phase_conf(sr, "phase=1\n");
    assert(auditd_parse_selinux_phase(conf_p) == 1);
    write_phase_conf(sr, "enforcing=0\n");
    assert(auditd_parse_selinux_phase(conf_p) == 1);

    /* 4) Explicit Phase-2 tokens return Phase 2 */
    write_phase_conf(sr, "selinux_phase=2\ndeveloper_mode=1\n");
    assert(auditd_parse_selinux_phase(conf_p) == 2);
    write_phase_conf(sr, "enforcing=1\n");
    assert(auditd_parse_selinux_phase(conf_p) == 2);

    cleanup_phase_conf(sr);
    (void)unlink(km);
    (void)unlink(hi);
    (void)rmdir(out_d);
    (void)rmdir(sr);
}

static void test_real_kernel_order_and_multi_avc(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_real_order.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    setup_sample_inodes(&st);

    /* Real Linux 6.18 kauditd_printk_skb sample (3x 1400 -> 1300 -> 1307 -> 1302 -> 1327, no 1320) */
    auditd_process_kmsg_line_at(&st,
        "5,1,100,-;audit: type=1400 audit(1796143067.453:368463): avc:  denied  { search } for  pid=2319 comm=\"dijun_gnss_brid\" name=\"transparent_hugepage\" dev=\"sysfs\" ino=35050 scontext=u:r:dijun_gnss_bridge:s0 tcontext=u:object_r:sysfs_transparent_hugepage:s0 tclass=dir permissive=1",
        fp, 1000ULL);
    auditd_process_kmsg_line_at(&st,
        "5,2,101,-;audit: type=1400 audit(1796143067.453:368463): avc:  denied  { read } for  pid=2319 comm=\"dijun_gnss_brid\" name=\"enabled\" dev=\"sysfs\" ino=35051 scontext=u:r:dijun_gnss_bridge:s0 tcontext=u:object_r:sysfs_transparent_hugepage:s0 tclass=file permissive=1",
        fp, 1001ULL);
    auditd_process_kmsg_line_at(&st,
        "5,3,102,-;audit: type=1400 audit(1796143067.453:368463): avc:  denied  { open } for  pid=2319 comm=\"dijun_gnss_brid\" path=\"/sys/kernel/mm/transparent_hugepage/enabled\" dev=\"sysfs\" ino=35051 scontext=u:r:dijun_gnss_bridge:s0 tcontext=u:object_r:sysfs_transparent_hugepage:s0 tclass=file permissive=1",
        fp, 1002ULL);
    /* Must still be buffered (not flushed early with syscall=-1) */
    assert(st.kernel_avc_written == 0ULL);
    assert(st.total_pending_avcs == 3U);

    auditd_process_kmsg_line_at(&st,
        "5,4,103,-;audit: type=1300 audit(1796143067.453:368463): arch=c00000b7 syscall=56 success=yes exit=9 items=1 ppid=1 pid=2319 comm=\"dijun_gnss_brid\" exe=\"/vendor/bin/dijun_gnss_bridge\"",
        fp, 1003ULL);
    auditd_process_kmsg_line_at(&st,
        "5,5,104,-;audit: type=1307 audit(1796143067.453:368463): cwd=\"/\"",
        fp, 1004ULL);
    auditd_process_kmsg_line_at(&st,
        "5,6,105,-;audit: type=1302 audit(1796143067.453:368463): item=0 name=\"/sys/kernel/mm/transparent_hugepage/enabled\" inode=35051 dev=00:13 rdev=00:00 nametype=NORMAL",
        fp, 1005ULL);
    assert(st.kernel_avc_written == 0ULL);

    auditd_process_kmsg_line_at(&st,
        "5,7,106,-;audit: type=1327 audit(1796143067.453:368463): proctitle=2F76656E646F72",
        fp, 1006ULL);
    assert(st.kernel_avc_written == 3ULL);
    assert(st.total_pending_avcs == 0U);
    assert(st.serial_eoe_flushes == 1ULL);

    /* Standard 1400 -> 1300 -> 1302 -> 1320 (EOE) with super_inode_map.tsv precedence */
    auditd_process_kmsg_line_at(&st,
        "5,8,200,-;audit: type=1400 audit(1796143068.100:400): avc:  denied  { search } for  pid=584 comm=\"dijun_selinux_a\" name=\"bin\" dev=\"dm-0\" ino=256 scontext=u:r:dijun_sidecar_init:s0 tcontext=u:object_r:system_bin_file:s0 tclass=dir permissive=1",
        fp, 2000ULL);
    auditd_process_kmsg_line_at(&st,
        "5,9,201,-;audit: type=1300 audit(1796143068.100:400): arch=c00000b7 syscall=48 items=1 comm=\"dijun_selinux_a\"",
        fp, 2001ULL);
    auditd_process_kmsg_line_at(&st,
        "5,10,202,-;audit: type=1302 audit(1796143068.100:400): item=0 name=\"/system/bin/hilog\" inode=9999 dev=fe:00",
        fp, 2002ULL);
    assert(st.kernel_avc_written == 3ULL);
    auditd_process_kmsg_line_at(&st,
        "5,11,203,-;audit: type=1320 audit(1796143068.100:400):",
        fp, 2003ULL);
    assert(st.kernel_avc_written == 4ULL);
    assert(st.serial_eoe_flushes == 2ULL);

    fclose(fp);
    auditd_state_destroy(&st);

    char *txt = read_all_file(lp, NULL);
    assert(count_substr(txt, "\"syscall\":-1") == 0U);
    assert(count_substr(txt, "\"syscall\":56") == 3U);
    /* Parent dir ino=35050 must keep its own name, NOT be overwritten with child /enabled path */
    assert(strstr(txt, "\"perms\":\"search\",\"comm\":\"dijun_gnss_brid\",\"dev\":\"sysfs\",\"ino\":35050,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"transparent_hugepage\"") != NULL);
    /* File read ino=35051 MUST be enriched to full path via 1302 inode match */
    assert(strstr(txt, "\"perms\":\"read\",\"comm\":\"dijun_gnss_brid\",\"dev\":\"sysfs\",\"ino\":35051,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/sys/kernel/mm/transparent_hugepage/enabled\"") != NULL);
    /* File open keeps explicit path= */
    assert(strstr(txt, "\"perms\":\"open\",\"comm\":\"dijun_gnss_brid\",\"dev\":\"sysfs\",\"ino\":35051,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/sys/kernel/mm/transparent_hugepage/enabled\"") != NULL);
    /* super_inode_map.tsv resolves (dm-0, 256) -> /system/bin with syscall=48 */
    assert(strstr(txt, "\"dev\":\"dm-0\",\"ino\":256,\"syscall\":48,\"ioctlcmd\":\"\",\"resolved_path\":\"/system/bin\"") != NULL);
    free(txt);
    (void)unlink(lp);
}

static void test_out_of_order_and_interleaved(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_ooo.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    setup_sample_inodes(&st);

    /* Case A: 1302 -> 1400 (no path/name) -> 1300 -> 1320 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(100.1:10): item=0 name=\"/vendor/lib64/libfoo.so\" dev=fe:01",
        fp, 100ULL);
    /* Interleave Case B: 1400 -> 1327 (must NOT flush early!) -> 1300 -> 1302 (basename match) -> 1320 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(100.1:11): avc: denied { map } for pid=2 comm=\"b\" name=\"bar.so\" dev=\"tmpfs\" ino=88 scontext=u:r:isolated_render:s0 tcontext=u:object_r:vendor_file:s0 tclass=file permissive=1",
        fp, 101ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(100.1:11): proctitle=62",
        fp, 102ULL);
    assert(st.kernel_avc_written == 0ULL); /* 1327 arrived before 1300 -> must wait */

    /* Finish Case A (comm inherited from 1300 when absent in 1400) */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(100.1:10): avc: denied { open } for pid=1 dev=\"tmpfs\" ino=77 scontext=u:r:isolated_gpu:s0 tcontext=u:object_r:dev_dri_file:s0 tclass=chr_file permissive=1",
        fp, 103ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(100.1:10): arch=c00000b7 syscall=56 items=1 comm=\"gpu_proc\"",
        fp, 104ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(100.1:10):",
        fp, 105ULL);
    assert(st.kernel_avc_written == 1ULL);

    /* Finish Case B */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(100.1:11): arch=c00000b7 syscall=222 items=1 comm=\"b\"",
        fp, 106ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(100.1:11): item=0 name=\"/vendor/lib64/bar.so\" dev=00:10",
        fp, 107ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(100.1:11):",
        fp, 108ULL);
    assert(st.kernel_avc_written == 2ULL);

    /* Case C: 1300 -> 1302 -> 1400 -> 1320 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(100.1:12): arch=c00000b7 syscall=29 items=1 comm=\"io\"",
        fp, 110ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(100.1:12): item=0 name=\"/dev/dri/renderD128\" inode=55",
        fp, 111ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(100.1:12): avc: denied { ioctl } for pid=3 comm=\"io\" name=\"renderD128\" dev=\"tmpfs\" ino=55 ioctlcmd=0x6400 scontext=u:r:isolated_gpu:s0 tcontext=u:object_r:dev_dri_file:s0 tclass=chr_file permissive=1",
        fp, 112ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(100.1:12):",
        fp, 113ULL);
    assert(st.kernel_avc_written == 3ULL);
    assert(st.total_pending_avcs == 0U);

    fclose(fp);
    auditd_state_destroy(&st);

    char *txt = read_all_file(lp, NULL);
    assert(count_substr(txt, "\"syscall\":-1") == 0U);
    assert(strstr(txt, "\"serial\":\"100.1:10\"") != NULL);
    assert(strstr(txt, "\"comm\":\"gpu_proc\",\"dev\":\"tmpfs\",\"ino\":77,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/vendor/lib64/libfoo.so\"") != NULL);
    assert(strstr(txt, "\"serial\":\"100.1:11\"") != NULL);
    assert(strstr(txt, "\"syscall\":222,\"ioctlcmd\":\"\",\"resolved_path\":\"/vendor/lib64/bar.so\"") != NULL);
    assert(strstr(txt, "\"serial\":\"100.1:12\"") != NULL);
    assert(strstr(txt, "\"syscall\":29,\"ioctlcmd\":\"0x6400\",\"resolved_path\":\"/dev/dri/renderD128\"") != NULL);
    free(txt);
    (void)unlink(lp);
}

static void test_ttl_and_max_age_flush(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_ttl.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    assert(auditd_next_poll_timeout_ms(&st, 1000ULL) == AUDITD_POLL_IDLE_MS);

    /* Missing EOE: 1400 + 1300 at t=1000 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(200.1:1): avc: denied { read } for pid=9 comm=\"t\" path=\"/proc/cpuinfo\" dev=\"proc\" ino=1 scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1",
        fp, 1000ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(200.1:1): arch=c00000b7 syscall=63 items=0 comm=\"t\"",
        fp, 1000ULL);

    /* Non-monotonic rollback guard (now_ms < last_update_ms) must NOT underflow or flush */
    auditd_flush_expired_serials(&st, 500ULL, fp);
    assert(st.kernel_avc_written == 0ULL);

    /* At t=1499 (499ms elapsed < 500ms TTL): still buffered, poll timeout == 1 */
    auditd_flush_expired_serials(&st, 1499ULL, fp);
    assert(st.kernel_avc_written == 0ULL);
    assert(auditd_next_poll_timeout_ms(&st, 1499ULL) == 1);

    /* At t=1500 (500ms elapsed == TTL): flushed! */
    auditd_flush_expired_serials(&st, 1500ULL, fp);
    assert(st.kernel_avc_written == 1ULL);
    assert(st.serial_ttl_flushes == 1ULL);
    assert(st.total_pending_avcs == 0U);
    assert(auditd_next_poll_timeout_ms(&st, 1500ULL) == AUDITD_POLL_IDLE_MS);

    /* Anti-starvation max_age (2000ms): keep updating every 300ms so idle TTL never fires */
    for (int step = 0; step < 7; ++step) {
        char line[512];
        snprintf(line, sizeof(line),
                 "audit: type=1400 audit(200.2:2): avc: denied { read } for pid=9 comm=\"s\" path=\"/f/%d\" dev=\"tmpfs\" ino=%d scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1",
                 step, 100 + step);
        uint64_t t = 2000ULL + (uint64_t)step * 300ULL;
        auditd_process_kmsg_line_at(&st, line, fp, t);
        auditd_flush_expired_serials(&st, t, fp);
        if (t - 2000ULL < AUDITD_SERIAL_MAX_AGE_MS) {
            assert(st.kernel_avc_written == 1ULL);
        }
    }
    /* At t=4000 (2000ms from first_seen=2000, only 200ms since last_update=3800): max_age flushes all 7 */
    auditd_flush_expired_serials(&st, 4000ULL, fp);
    assert(st.kernel_avc_written == 8ULL);
    assert(st.serial_ttl_flushes == 2ULL);
    assert(st.total_pending_avcs == 0U);

    fclose(fp);
    auditd_state_destroy(&st);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"serial\":\"200.1:1\"") != NULL);
    assert(strstr(txt, "\"syscall\":63") != NULL);
    free(txt);
    (void)unlink(lp);
}

static void test_eviction_and_caps(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_evict.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);

    /* 1) Empty (1300-only) noise slots must be evicted BEFORE AVC-bearing slots */
    for (int i = 0; i < 60; ++i) {
        char line[256];
        snprintf(line, sizeof(line),
                 "audit: type=1300 audit(300.0:%d): arch=c00000b7 syscall=56 items=0 comm=\"noise\"", i);
        auditd_process_kmsg_line_at(&st, line, fp, 100ULL + (uint64_t)i);
    }
    for (int i = 0; i < 10; ++i) {
        char line[512];
        snprintf(line, sizeof(line),
                 "audit: type=1400 audit(301.0:%d): avc: denied { read } for pid=1 comm=\"keep\" path=\"/k/%d\" dev=\"tmpfs\" ino=%d scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1",
                 i, i, 1000 + i);
        auditd_process_kmsg_line_at(&st, line, fp, 200ULL + (uint64_t)i);
    }
    /* All 10 AVC slots remain buffered because 6 noise slots were reclaimed without dropping/flushing AVCs */
    assert(st.kernel_avc_written == 0ULL);
    assert(st.serial_evictions == 0ULL);
    assert(st.total_pending_avcs == 10U);
    auditd_flush_all_serials(&st, fp);
    assert(st.kernel_avc_written == 10ULL);
    assert(st.total_pending_avcs == 0U);

    /* 2) Slot table overflow (>64 distinct AVC serials): 80 serials -> >=16 evictions, 0 lost */
    for (int i = 0; i < 80; ++i) {
        char line[512];
        snprintf(line, sizeof(line),
                 "audit: type=1400 audit(302.0:%d): avc: denied { open } for pid=1 comm=\"ov\" path=\"/ov/%d\" dev=\"tmpfs\" ino=%d scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1",
                 i, i, 2000 + i);
        auditd_process_kmsg_line_at(&st, line, fp, 300ULL + (uint64_t)i);
    }
    assert(st.serial_evictions >= 16ULL);
    assert(st.kernel_avc_written == 10ULL + 16ULL);
    assert(st.total_pending_avcs == 64U);
    auditd_flush_all_serials(&st, fp);
    assert(st.kernel_avc_written == 90ULL);
    assert(st.total_pending_avcs == 0U);

    /* 3) Per-serial overflow (>32 AVCs on one serial): 40 AVCs -> 8 evicted early, 32 flushed on 1320 */
    uint64_t ev_before = st.serial_evictions;
    for (int i = 0; i < 40; ++i) {
        char line[512];
        snprintf(line, sizeof(line),
                 "audit: type=1400 audit(303.0:999): avc: denied { search } for pid=2 comm=\"deep\" path=\"/d/%d\" dev=\"tmpfs\" ino=%d scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=dir permissive=1",
                 i, 3000 + i);
        auditd_process_kmsg_line_at(&st, line, fp, 500ULL);
    }
    assert(st.serial_evictions == ev_before + 8ULL);
    assert(st.total_pending_avcs == AUDITD_MAX_AVCS_PER_SERIAL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(303.0:999): arch=c00000b7 syscall=56 items=0 comm=\"deep\"", fp, 501ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(303.0:999):", fp, 502ULL);
    assert(st.kernel_avc_written == 130ULL);
    assert(st.total_pending_avcs == 0U);

    /* 4) Global pending AVC cap (512): 20 serials * 30 AVCs = 600 AVCs -> never exceeds 512, 0 lost */
    for (int s = 0; s < 20; ++s) {
        for (int j = 0; j < 30; ++j) {
            char line[512];
            snprintf(line, sizeof(line),
                     "audit: type=1400 audit(304.%d:%d): avc: denied { getattr } for pid=3 comm=\"g\" path=\"/g/%d/%d\" dev=\"tmpfs\" ino=%d scontext=u:r:a:s0 tcontext=u:object_r:b:s0 tclass=file permissive=1",
                     s, s, s, j, 10000 + s * 100 + j);
            auditd_process_kmsg_line_at(&st, line, fp, 600ULL);
            assert(st.total_pending_avcs <= AUDITD_MAX_PENDING_AVCS);
        }
    }
    auditd_flush_all_serials(&st, fp);
    assert(st.kernel_avc_written == 730ULL);
    assert(st.total_pending_avcs == 0U);

    fclose(fp);
    auditd_state_destroy(&st);
    (void)unlink(lp);
}

static void test_edge_inputs_and_umask_modes(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_edge.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);

    /* NULL / empty / non-audit / empty serial */
    auditd_process_kmsg_line_at(&st, NULL, fp, 10ULL);
    auditd_process_kmsg_line_at(&st, "", fp, 10ULL);
    auditd_process_kmsg_line_at(&st, "random kernel message without marker", fp, 10ULL);
    auditd_process_kmsg_line_at(&st, "audit: type=1300 audit(): syscall=56", fp, 10ULL);
    auditd_process_kmsg_line_at(&st, "audit: subtype=1300 audit(9.1:1): syscall=56", fp, 10ULL);
    assert(st.kernel_avc_written == 0ULL);

    /* rdev= must NOT match dev=, nametype= must NOT match name= */
    char tok[64];
    extract_kv_token("rdev=99:99 dev=\"dm-2\" nametype=NORMAL name=\"ok\"", "dev=", tok, sizeof(tok));
    assert(strcmp(tok, "dm-2") == 0);
    extract_kv_token("rdev=99:99", "dev=", tok, sizeof(tok));
    assert(tok[0] == '\0');
    extract_kv_token("nametype=NORMAL name=\"ok\"", "name=", tok, sizeof(tok));
    assert(strcmp(tok, "ok") == 0);
    assert(extract_audit_record_type("subtype=1300 nametype=1320 type=1400 audit(1:2):") == 1400);

    /* Overflow / non-numeric syscall must safely remain -1 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(9.1:2): avc: denied { read } for pid=1 comm=\"ovf\" path=\"/a\\\"b\\tc\" dev=\"tmpfs\" ino=1 scontext=u:r:x:s0 tcontext=u:object_r:y:s0 tclass=file permissive=1",
        fp, 20ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(9.1:2): arch=c00000b7 syscall=99999999999999999999999 comm=\"ovf\"",
        fp, 21ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(9.1:2):", fp, 22ULL);
    assert(st.kernel_avc_written == 1ULL);

    /* Malformed empty audit() serial on AVC line must still be emitted fail-safe */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(): avc: denied { write } for pid=2 comm=\"noser\" dev=\"tmpfs\" ino=2 scontext=u:r:x:s0 tcontext=u:object_r:y:s0 tclass=file permissive=1",
        fp, 23ULL);
    assert(st.kernel_avc_written == 2ULL);

    fclose(fp);
    auditd_state_destroy(&st);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"serial\":\"9.1:2\"") != NULL);
    assert(strstr(txt, "\"syscall\":-1") != NULL);
    assert(strstr(txt, "\"serial\":\"\"") != NULL);
    free(txt);
    (void)unlink(lp);

    /* Verify restrictive umask(0077) + preexisting 0750 directory are upgraded to 0755 / 0644
     * while parent directory mode is NOT modified! */
    char sr[640], parent_d[640], out_d[640], km[640], hi[640], led[640], seq[640], lat[640];
    snprintf(sr, sizeof(sr), "%s/um_sr", wd);
    snprintf(parent_d, sizeof(parent_d), "%s/parent_priv", wd);
    snprintf(out_d, sizeof(out_d), "%s/selinux_audit", parent_d);
    snprintf(km, sizeof(km), "%s/um_kmsg", wd);
    snprintf(hi, sizeof(hi), "%s/um_hilog", wd);
    assert(mkdir(sr, 0755) == 0);
    write_phase_conf(sr, "selinux_phase=1\n");
    assert(mkdir(parent_d, 0750) == 0);
    assert(chmod(parent_d, 0750) == 0);
    assert(mkdir(out_d, 0750) == 0);
    assert(chmod(out_d, 0750) == 0);
    FILE *kf = fopen(km, "we"); assert(kf); fclose(kf);
    FILE *hf = fopen(hi, "we"); assert(hf); fclose(hf);

    mode_t old_um = umask(0077);
    int r = auditd_run(sr, "", out_d, km, hi, true);
    umask(old_um);
    assert(r == 0);

    struct stat sb;
    assert(stat(parent_d, &sb) == 0 && (sb.st_mode & 0777) == 0750); /* Parent untouched! */
    assert(stat(out_d, &sb) == 0 && (sb.st_mode & 0777) == 0755);
    snprintf(led, sizeof(led), "%s/avc_ledger_boot_1.jsonl", out_d);
    snprintf(seq, sizeof(seq), "%s/boot_seq", out_d);
    snprintf(lat, sizeof(lat), "%s/latest.jsonl", out_d);
    assert(stat(led, &sb) == 0 && (sb.st_mode & 0777) == 0644);
    assert(stat(seq, &sb) == 0 && (sb.st_mode & 0777) == 0644);
    char ltarget[128];
    ssize_t lsz = readlink(lat, ltarget, sizeof(ltarget) - 1U);
    assert(lsz > 0);
    ltarget[lsz] = '\0';
    assert(strcmp(ltarget, "avc_ledger_boot_1.jsonl") == 0); /* Relative symlink */

    (void)unlink(lat);
    (void)unlink(led);
    (void)unlink(seq);
    (void)unlink(km);
    (void)unlink(hi);
    (void)rmdir(out_d);
    (void)rmdir(parent_d);
    cleanup_phase_conf(sr);
    (void)rmdir(sr);
}

static bool wait_file_contains(const char *path, const char *needle, int max_wait_ms)
{
    int waited = 0;
    while (waited <= max_wait_ms) {
        FILE *fp = fopen(path, "rb");
        if (fp) {
            if (fseek(fp, 0, SEEK_END) == 0) {
                long sz = ftell(fp);
                if (sz > 0 && fseek(fp, 0, SEEK_SET) == 0) {
                    char *buf = (char *)malloc((size_t)sz + 1U);
                    if (buf) {
                        size_t nr = fread(buf, 1, (size_t)sz, fp);
                        buf[nr] = '\0';
                        bool hit = (strstr(buf, needle) != NULL);
                        free(buf);
                        if (hit) {
                            fclose(fp);
                            return true;
                        }
                    }
                }
            }
            fclose(fp);
        }
        auditd_sleep_ms(10ULL);
        waited += 10;
    }
    return false;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static bool pid_is_gone(pid_t pid, int max_wait_ms)
{
    if (pid <= 0) return true;
    int waited = 0;
    while (waited <= max_wait_ms) {
        if (kill(pid, 0) != 0 && errno == ESRCH) {
            return true;
        }
        auditd_sleep_ms(10ULL);
        waited += 10;
    }
    return false;
}

static void test_hilog_backoff_and_exec(const char *wd)
{
    /* #04-R3: verify zero-allocation memmem() prefilter covers all #04-R2 must_match lines
     * (replaces the retired #04-R2 -e regex assertions after switching to bare execl("hilog", NULL)). */
    assert(AUDITD_HILOG_READ_BUF_SIZE >= 16384U);
    assert(AUDITD_HILOG_READ_BUF_SIZE == 32768U);
    assert(AUDITD_HILOG_SHUTDOWN_MAX_BYTES == 256U * 1024U);
    const char *must_match[] = {
        "avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1",
        "avc:  denied  { get } for service=nnrt_device_service sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1",
        "avc:  denied  { set } for parameter=vendor.dijun.test pid=10 uid=0 gid=0 scontext=u:r:sh:s0 tcontext=u:object_r:default_param:s0 tclass=parameter_service permissive=1",
        "service_check permission failed for sa=180",
        "param_watcher Check failed param=persist.test",
        "HdfDevMgr SELinux denied service=composer_service",
        "security_component check permission denied",
        "SecComp Check permission failed",
        "SelinuxCheckParam failed",
    };
    for (size_t i = 0; i < sizeof(must_match) / sizeof(must_match[0]); ++i) {
        assert(auditd_hilog_line_may_match(must_match[i], strlen(must_match[i])) == true);
    }
    assert(auditd_hilog_line_may_match("normal periodic heartbeat fps=60", 32U) == false);

    struct audit_hilog_backoff bo;
    hilog_backoff_init(&bo);

    /* First run always allowed */
    assert(hilog_backoff_should_run(&bo, 0ULL));
    assert(hilog_backoff_remaining_ms(&bo, 0ULL) == 0ULL);
    hilog_backoff_record(&bo, 1000ULL, true);
    assert(bo.fail_streak == 0U);
    assert(!hilog_backoff_should_run(&bo, 1000ULL));
    assert(!hilog_backoff_should_run(&bo, 1499ULL));
    assert(hilog_backoff_remaining_ms(&bo, 1200ULL) == 300ULL);
    assert(!hilog_backoff_should_run(&bo, 500ULL)); /* rollback guard */
    assert(hilog_backoff_remaining_ms(&bo, 500ULL) == AUDITD_HILOG_FAIL_BASE_MS);
    assert(hilog_backoff_should_run(&bo, 1500ULL));
    assert(hilog_backoff_remaining_ms(&bo, 1500ULL) == 0ULL);

    /* Fast early-boot exponential failure backoff: 500ms -> 1s -> 2s -> 4s -> 8s -> 16s -> 32s -> 60s -> 60s */
    const uint64_t expected[] = {
        500ULL, 1000ULL, 2000ULL, 4000ULL, 8000ULL, 16000ULL, 32000ULL, 60000ULL, 60000ULL
    };
    uint64_t t = 10000ULL;
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        assert(hilog_backoff_should_run(&bo, t));
        hilog_backoff_record(&bo, t, false);
        assert(bo.fail_streak == (uint32_t)(i + 1U));
        assert(bo.next_allowed_ms == t + expected[i]);
        assert(!hilog_backoff_should_run(&bo, t + expected[i] - 1ULL));
        t += expected[i];
    }

    /* Recovery after stable uptime resets streak back to 500ms min interval */
    assert(hilog_backoff_should_run(&bo, t));
    hilog_backoff_record(&bo, t, true);
    assert(bo.fail_streak == 0U);
    assert(bo.next_allowed_ms == t + AUDITD_HILOG_MIN_INTERVAL_MS);

    /* UINT64_MAX saturation guard (zero wraparound) */
    hilog_backoff_record(&bo, UINT64_MAX - 100ULL, false);
    assert(bo.next_allowed_ms == UINT64_MAX);

    /* Odd cap must not skip intermediate power-of-two step; exp > 10 must still reach cap */
    struct audit_hilog_backoff bo_edge;
    hilog_backoff_init(&bo_edge);
    bo_edge.min_interval_ms = 1ULL;
    bo_edge.fail_base_ms = 1ULL;
    bo_edge.fail_max_ms = 3ULL;
    bo_edge.fail_streak = 1U;
    assert(hilog_backoff_compute_delay(&bo_edge, false) == 2ULL);
    bo_edge.fail_streak = 2U;
    assert(hilog_backoff_compute_delay(&bo_edge, false) == 3ULL);
    bo_edge.fail_base_ms = 10ULL;
    bo_edge.fail_max_ms = 60000ULL;
    bo_edge.fail_streak = 15U;
    assert(hilog_backoff_compute_delay(&bo_edge, false) == 60000ULL);
    bo_edge.fail_base_ms = 1ULL;
    bo_edge.fail_max_ms = UINT64_MAX;
    bo_edge.fail_streak = 100U;
    assert(hilog_backoff_compute_delay(&bo_edge, false) == UINT64_MAX);

    /* Direct stream start: verify missing path returns false, argv has NO -x,
     * parent read fd has O_NONBLOCK|FD_CLOEXEC, and child stdout clears O_NONBLOCK. */
    char arg_sh[640], arg_log[640], miss_sh[640], lp[640];
    snprintf(arg_sh, sizeof(arg_sh), "%s/mock_hilog_args.sh", wd);
    snprintf(arg_log, sizeof(arg_log), "%s/mock_hilog_args.txt", wd);
    snprintf(miss_sh, sizeof(miss_sh), "%s/mock_hilog_missing", wd);
    snprintf(lp, sizeof(lp), "%s/t_hilog_args.jsonl", wd);

    FILE *sf = fopen(arg_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "printf 'ARGC=%%d\\n' \"$#\" > '%s'\n"
            "for a in \"$@\"; do printf 'ARG=%%s\\n' \"$a\" >> '%s'; done\n"
            "python3 -B -c 'import fcntl, os; print(\"CHILD_NONBLOCK=\" + str(bool(fcntl.fcntl(1, fcntl.F_GETFL) & os.O_NONBLOCK)))' >> '%s' 2>/dev/null || true\n"
            "printf '12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1\\n'\n"
            "exit 0\n",
            arg_log, arg_log, arg_log);
    fclose(sf);
    assert(chmod(arg_sh, 0755) == 0);

    struct audit_hilog_stream hs;
    auditd_hilog_stream_init(&hs);
    assert(auditd_hilog_stream_start(&hs, miss_sh, 100ULL, NULL) == false);
    assert(hs.fd == -1 && hs.pid == -1 && hs.spawn_count == 0ULL);

    assert(auditd_hilog_stream_start(&hs, arg_sh, 200ULL, NULL) == true);
    assert(hs.fd >= 0 && hs.pid > 0 && hs.spawn_count == 1ULL);
    int rfl = fcntl(hs.fd, F_GETFL, 0);
    int rfd_fl = fcntl(hs.fd, F_GETFD, 0);
    assert(rfl >= 0 && (rfl & O_NONBLOCK) != 0);
    assert(rfd_fl >= 0 && (rfd_fl & FD_CLOEXEC) != 0);

    FILE *lfp = fopen(lp, "we");
    assert(lfp != NULL);
    struct auditd_state st;
    auditd_state_init(&st);

    bool heof = false;
    for (int i = 0; i < 100 && !heof; ++i) {
        struct pollfd p = { hs.fd, POLLIN, 0 };
        (void)poll(&p, 1, 50);
        (void)auditd_hilog_stream_read(&hs, &st, lfp, &heof);
    }
    assert(heof);
    auditd_hilog_stream_flush_eof(&hs, &st, lfp);
    pid_t child_pid = hs.pid;
    int wst = -1;
    auditd_hilog_stream_stop(&hs, false, &wst);
    assert(hs.fd == -1 && hs.pid == -1);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    assert(pid_is_gone(child_pid, 500));
    assert(st.userspace_avc_written == 1ULL);

    char *atxt = read_all_file(arg_log, NULL);
    assert(strstr(atxt, "-x") == NULL);
    assert(strstr(atxt, "--exit") == NULL);
    assert(strstr(atxt, "ARGC=4\n") != NULL);
    assert(strstr(atxt, "ARG=-t\nARG=" AUDITD_HILOG_SERVER_TYPES "\n"
                        "ARG=-D\nARG=" AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(atxt, "-e") == NULL);
    assert(strstr(atxt, "--regex") == NULL);
    assert(strstr(atxt, "-L") == NULL);
    assert(strstr(atxt, "-T") == NULL);
    assert(strstr(atxt, "CHILD_NONBLOCK=False") != NULL);
    assert(hs.last_spawn_used_filter == true);
    assert(hs.use_bare_fallback == false);
    free(atxt);

    /* Inherited non-CLOEXEC fds >= 3 must be closed across child exec */
    int leak_fds[2] = { -1, -1 };
    assert(pipe(leak_fds) == 0);
    char fd_sh[640], fd_out[640];
    snprintf(fd_sh, sizeof(fd_sh), "%s/mock_fd_check.sh", wd);
    snprintf(fd_out, sizeof(fd_out), "%s/mock_fd_check.txt", wd);
    sf = fopen(fd_sh, "we");
    assert(sf != NULL);
    fprintf(sf, "#!/bin/sh\nls /proc/$$/fd > '%s'\n", fd_out);
    fclose(sf);
    assert(chmod(fd_sh, 0755) == 0);
    assert(auditd_hilog_stream_start(&hs, fd_sh, 300ULL, NULL) == true);
    bool feof_chk = false;
    for (int i = 0; i < 100 && !feof_chk; ++i) {
        struct pollfd p = { hs.fd, POLLIN, 0 };
        (void)poll(&p, 1, 50);
        (void)auditd_hilog_stream_read(&hs, &st, lfp, &feof_chk);
    }
    auditd_hilog_stream_stop(&hs, false, NULL);
    char *fd_txt = read_all_file(fd_out, NULL);
    char lk0[32], lk1[32];
    snprintf(lk0, sizeof(lk0), "\n%d\n", leak_fds[0]);
    snprintf(lk1, sizeof(lk1), "\n%d\n", leak_fds[1]);
    char fd_wrap[1024];
    snprintf(fd_wrap, sizeof(fd_wrap), "\n%s", fd_txt);
    assert(strstr(fd_wrap, lk0) == NULL);
    assert(strstr(fd_wrap, lk1) == NULL);
    free(fd_txt);
    close(leak_fds[0]);
    close(leak_fds[1]);
    (void)unlink(fd_sh);
    (void)unlink(fd_out);

    fclose(lfp);
    auditd_state_destroy(&st);
    (void)unlink(arg_sh);
    (void)unlink(arg_log);
    (void)unlink(lp);
}

static void test_hilog_line_state_machine(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_hilog_sm.jsonl", wd);
    FILE *lfp = fopen(lp, "we");
    assert(lfp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    struct audit_hilog_stream hs;
    auditd_hilog_stream_init(&hs);

    /* 1. Byte-by-byte half-line reassembly across separate feed calls */
    const char *l1 = "12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1\n";
    for (size_t i = 0; i < strlen(l1); ++i) {
        auditd_hilog_stream_feed_bytes(&hs, &st, l1 + i, 1U, lfp);
    }
    assert(st.userspace_avc_written == 1ULL);

    /* 2. Single read with multiple lines + split CRLF + stray NUL byte */
    const char *multi_a =
        "12-04 07:54:07.947 490 3013 E C05A03/samgr/Selinux: avc:  denied  { get } for service=3011 sid=u:r:sh:s0 scontext=u:r:sh:s0 tcontext=u:object_r:sa_av_codec_service:s0 tclass=samgr_class permissive=1\r\n"
        "12-04 07:54:07.978 490 3013 E C05A03/samgr/Selinux: avc:  denied  { get } for service=5100 sid=u:r:sh:s0 scontext=u:r:sh:s0 tcontext=u:object_r:sa_device_service_manager:s0 tclass=samgr_class permissive=1\r";
    auditd_hilog_stream_feed_bytes(&hs, &st, multi_a, strlen(multi_a), lfp);
    assert(st.userspace_avc_written == 2ULL); /* second waits for '\n' */
    auditd_hilog_stream_feed_bytes(&hs, &st, "\n", 1U, lfp);
    assert(st.userspace_avc_written == 3ULL);

    const char with_nul[] = "12-04 07:54:08.000 490 3013 E C05A03/samgr/Selinux: avc:\0 denied { get } for service=7777 sid=u:r:sh:s0 tcontext=u:object_r:sa_nul_test:s0 tclass=samgr_class\n";
    auditd_hilog_stream_feed_bytes(&hs, &st, with_nul, sizeof(with_nul) - 1U, lfp);
    assert(st.userspace_avc_written == 4ULL);

    /* 3. Exact max line length (AUDITD_HILOG_LINE_BUF_SIZE - 1) without truncation */
    size_t exact_cap = AUDITD_HILOG_LINE_BUF_SIZE - 1U;
    char *exact = (char *)malloc(exact_cap + 4U);
    assert(exact != NULL);
    const char *epfx = "12-04 07:55:00.000 1 1 E C05A03/samgr/Selinux: avc: denied { get } for service=exact ";
    const char *esfx = " sid=o:r:exact_dom:s0 tcontext=u:object_r:sa_exact:s0 tclass=samgr_class";
    size_t epfx_l = strlen(epfx), esfx_l = strlen(esfx);
    assert(exact_cap > epfx_l + esfx_l + 2U);
    size_t pad_l = exact_cap - epfx_l - esfx_l - 1U; /* leave 1B for '\r' before '\n' */
    memcpy(exact, epfx, epfx_l);
    memset(exact + epfx_l, 'A', pad_l);
    memcpy(exact + epfx_l + pad_l, esfx, esfx_l);
    exact[epfx_l + pad_l + esfx_l] = '\r';
    exact[epfx_l + pad_l + esfx_l + 1U] = '\n';
    auditd_hilog_stream_feed_bytes(&hs, &st, exact, epfx_l + pad_l + esfx_l + 2U, lfp);
    free(exact);
    assert(hs.skip_long_line == false);
    assert(st.userspace_avc_written == 5ULL);

    /* 4. Overlong line (>9000B) whose dropped tail embeds a fake AVC must NOT desync or emit tail */
    size_t big_sz = AUDITD_HILOG_LINE_BUF_SIZE * 2U + 512U;
    char *big = (char *)malloc(big_sz);
    assert(big != NULL);
    const char *bpfx = "12-04 07:56:00.000 1 1 E C05A03/samgr/Selinux: avc: denied { get } for service=overlong_head sid=u:r:head_dom:s0 tcontext=u:object_r:sa_head:s0 tclass=samgr_class pad=";
    const char *fake_tail = " 12-04 07:56:00.001 1 1 E C05A03/samgr/Selinux: avc: denied { get } for service=FAKE_TAIL sid=u:r:evil_tail:s0 tcontext=u:object_r:sa_fake:s0 tclass=samgr_class\n";
    size_t pos = 0;
    memcpy(big + pos, bpfx, strlen(bpfx)); pos += strlen(bpfx);
    size_t bpad = AUDITD_HILOG_LINE_BUF_SIZE + 200U;
    memset(big + pos, 'X', bpad); pos += bpad;
    memcpy(big + pos, fake_tail, strlen(fake_tail)); pos += strlen(fake_tail);
    auditd_hilog_stream_feed_bytes(&hs, &st, big, pos, lfp);
    free(big);
    assert(hs.skip_long_line == false);
    assert(st.userspace_avc_written == 6ULL);

    /* Line immediately following overlong line must align cleanly */
    const char *after_big = "12-04 07:56:01.000 493 1276 E C05A03/hdf_devmgr/Selinux: avc: denied { get } for service=after_overlong sid=o:r:after_dom:s0:x9 tcontext=u:object_r:hdf_after:s0 tclass=hdf_devmgr_class\n";
    auditd_hilog_stream_feed_bytes(&hs, &st, after_big, strlen(after_big), lfp);
    assert(st.userspace_avc_written == 7ULL);

    /* 5. EOF flush of trailing line without '\n' */
    const char *no_nl = "12-04 07:56:02.000 493 1276 E C05A03/hdf_devmgr/Selinux: avc: denied { get } for service=eof_tail sid=o:r:eof_dom:s0 tcontext=u:object_r:hdf_eof:s0 tclass=hdf_devmgr_class\r";
    auditd_hilog_stream_feed_bytes(&hs, &st, no_nl, strlen(no_nl), lfp);
    assert(st.userspace_avc_written == 7ULL);
    auditd_hilog_stream_flush_eof(&hs, &st, lfp);
    assert(st.userspace_avc_written == 8ULL);

    /* 6. Overlong noise line ending at EOF without '\n' must NOT emit tail */
    char *big_eof = (char *)malloc(AUDITD_HILOG_LINE_BUF_SIZE + 256U);
    assert(big_eof != NULL);
    memset(big_eof, 'Z', AUDITD_HILOG_LINE_BUF_SIZE + 64U);
    const char *eof_fake = " avc: denied { get } for service=EOF_FAKE tclass=samgr_class";
    memcpy(big_eof + AUDITD_HILOG_LINE_BUF_SIZE + 64U, eof_fake, strlen(eof_fake));
    auditd_hilog_stream_feed_bytes(&hs, &st, big_eof, AUDITD_HILOG_LINE_BUF_SIZE + 64U + strlen(eof_fake), lfp);
    free(big_eof);
    assert(hs.skip_long_line == true);
    auditd_hilog_stream_flush_eof(&hs, &st, lfp);
    assert(hs.skip_long_line == false);
    assert(st.userspace_avc_written == 8ULL);

    fclose(lfp);
    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:exact_dom:s0\"") != NULL);
    assert(strstr(txt, "\"service\":\"overlong_head\"") != NULL);
    assert(strstr(txt, "FAKE_TAIL") == NULL);
    assert(strstr(txt, "EOF_FAKE") == NULL);
    assert(strstr(txt, "\"service\":\"after_overlong\"") != NULL);
    assert(strstr(txt, "\"service\":\"eof_tail\"") != NULL);
    assert(strstr(txt, "\"service\":\"7777\"") != NULL);
    assert(strstr(txt, "\\r") == NULL);
    free(txt);

    auditd_state_destroy(&st);
    (void)unlink(lp);
}

static void test_userspace_hilog_o_r_parsing(const char *wd)
{
    /* Domain extraction helper across u:r:, o:r:, s:r:, and invalid inputs */
    char dom[64];
    assert(auditd_extract_selinux_domain("o:r:normal_hap:s0:x61,x334,x512,x868,x1024", dom, sizeof(dom)));
    assert(strcmp(dom, "normal_hap") == 0);
    assert(auditd_extract_selinux_domain("u:r:ui_service:s0", dom, sizeof(dom)));
    assert(strcmp(dom, "ui_service") == 0);
    assert(auditd_extract_selinux_domain("u:r:snapshot_display:s0", dom, sizeof(dom)));
    assert(strcmp(dom, "snapshot_display") == 0);
    assert(auditd_extract_selinux_domain("s:r:custom_dom_1:s0", dom, sizeof(dom)));
    assert(strcmp(dom, "custom_dom_1") == 0);
    assert(auditd_extract_selinux_domain("o:r:normal_hap:s0:c0,c5-s0:c0.c1023", dom, sizeof(dom)));
    assert(strcmp(dom, "normal_hap") == 0);
    assert(!auditd_extract_selinux_domain("", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("unknown", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:foo:", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:foo:s0:", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:foo:s0::c1", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:foo:s0!bad$", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("u:r:foo:s0,x1,", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("12:34:56", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain("0:1:2:3", dom, sizeof(dom)));
    assert(!auditd_extract_selinux_domain(":r:foo:s0", dom, sizeof(dom)));

    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_hilog_or.jsonl", wd);
    FILE *lfp = fopen(lp, "we");
    assert(lfp != NULL);
    struct auditd_state st;
    auditd_state_init(&st);

    /* Real device lines from 2026-12-04 p7_adversarial_readonly_recheck.log */
    auditd_process_hilog_line(&st,
        "12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:50:01.467   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=nnrt_device_service sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:59:13.552   490   858 E C05A03/samgr/Selinux: avc:  denied  { get } for service=5100 sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:sa_device_service_manager:s0 tclass=samgr_class permissive=1",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:59:13.553   493  1276 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=codec_image_service sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:hdf_codec_image_service:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);

    /* sid-only (no scontext=) and scontext=unknown fallback to o:r: sid */
    auditd_process_hilog_line(&st,
        "2026-12-04 07:50:02.000   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=sid_only_svc sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:50:02.100   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { add } for service=unk_fb_svc sid=o:r:system_basic_hap:s0:x10,x20 scontext=unknown tcontext=u:object_r:hdf_fb:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);

    /* Bare line without timestamp prefix must NOT be stripped at colons inside avc:/o:r: */
    auditd_process_hilog_line(&st,
        "avc:  denied  { get } for service=bare_svc sid=o:r:isolated_render:s0:x7 tcontext=u:object_r:sa_bare:s0 tclass=samgr_class permissive=1",
        lfp);

    /* tclass precedence: hdf_devmgr_class referencing a service named param_watcher_proxy */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.000   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=param_watcher_proxy sid=o:r:normal_hap:s0:x1 tcontext=u:object_r:hdf_pw:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);

    /* parameter_service & security_component */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.100     1     1 E C02c02/PARAM: avc:  denied  { set } for parameter=vendor.dijun.p1 pid=9 uid=0 gid=0 scontext=o:r:normal_hap:s0:x5 tcontext=u:object_r:persist_param:s0 tclass=parameter_service permissive=1",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.200   600   600 E C05a02/SecComp: security_component check permission denied extra={not_perm}",
        lfp);

    /* Tag containing ':' and '+08:00' timezone offset must preserve clean msg body */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.300 +08:00   493   497 E C05A03/sub:tag/Selinux: avc:  denied  { get read } for service=colon_tag_svc sid=o:r:normal_hap:s0:x42 tcontext=u:object_r:hdf_ct:s0 tclass=hdf_devmgr_class permissive=1",
        lfp);

    /* Tight "TAG:avc: " (no space after tag colon) must keep "avc:" and extract perms */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.310   490  1003 E C05A03/samgr/Selinux:avc:  denied  { get } for service=tight_avc_svc sid=u:r:ui_service:s0 tcontext=u:object_r:sa_tight:s0 tclass=samgr_class permissive=1",
        lfp);

    /* Timezone + tight "TAG:body" without ": " must NOT split inside "+08:00" or inside sub:tag */
    assert(strcmp(strip_hilog_header("12-04 07:50:00.595 +08:00   490  1003 E C02c02/PARAM:parameter_service permission denied"),
                  "parameter_service permission denied") == 0);
    assert(strcmp(strip_hilog_header("12-04 07:50:00.595 +08:00   490  1003 E C02c02/sub:tag/PARAM:parameter_service denied foo: bar"),
                  "parameter_service denied foo: bar") == 0);
    assert(strcmp(strip_hilog_header("12-04 07:50:00.595   490  1003 E C02c02/sub:tag/PARAM:parameter_service_nospace"),
                  "parameter_service_nospace") == 0);

    /* Real OHOS /system/bin/samgr denial format: lowercase tag, SA:<id>, callSid: / CallSid: */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.320   490  1003 E C01800/samgr: GetSystemAbilityInner selinux permission denied! SA:180,callSid:o:r:normal_hap:s0:x61,x334,x512,x868,x1024",
        lfp);
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.330   490  1003 E C01800/samgr: LoadSystemAbilityInner selinux permission denied!SA:5100,callSid:u:r:ui_service:s0",
        lfp);

    /* tcontext=unknown & tclass=unknown suppressed; braces after " for " ignored */
    auditd_process_hilog_line(&st,
        "12-04 07:50:03.340   490  1003 E C05A03/samgr/Selinux: avc:  denied for service=no_braces_svc sid=o:r:normal_hap:s0:x9 scontext=unknown tcontext=unknown tclass=unknown extra={not_perm}",
        lfp);

    /* Truncated real log line (missing end of tclass) must stay safe & never emit "unknown" */
    auditd_process_hilog_line(&st,
        "12-04 07:50:01.467   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=trunc_svc sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclas",
        lfp);

    /* Long MCS (>160B) context preserved without truncation in both userspace_hilog and kernel_avc */
    const char *long_mcs =
        "o:r:normal_hap:s0:x10,x20,x30,x40,x50,x60,x70,x80,x90,x100,x110,x120,x130,x140,x150,"
        "x160,x170,x180,x190,x200,x210,x220,x230,x240,x250,x260,x270,x280,x290,x300,x310,x320,x1024";
    assert(strlen(long_mcs) > 160U && strlen(long_mcs) < 256U);
    char lm_line[1024];
    snprintf(lm_line, sizeof(lm_line),
             "12-04 07:50:04.000 493 497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=long_mcs_svc sid=%s scontext=%s tcontext=u:object_r:hdf_lm:s0 tclass=hdf_devmgr_class permissive=1",
             long_mcs, long_mcs);
    auditd_process_hilog_line(&st, lm_line, lfp);

    char km_line[1024];
    snprintf(km_line, sizeof(km_line),
             "audit: type=1400 audit(800.1:9): avc:  denied  { ioctl } for pid=99 comm=\"hap\" dev=\"sockfs\" ino=121 ioctlcmd=0x8933 scontext=%s tcontext=%s tclass=unix_dgram_socket permissive=1",
             long_mcs, long_mcs);
    auditd_process_kmsg_line_at(&st, km_line, lfp, 100ULL);
    auditd_flush_all_serials(&st, lfp);

    assert(st.userspace_avc_written == 17ULL);
    assert(st.kernel_avc_written == 1ULL);
    fclose(lfp);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"scontext\":\"unknown\"") == NULL);
    assert(strstr(txt, "\"tcontext\":\"unknown\"") == NULL);
    assert(strstr(txt, "\"tclass\":\"unknown\"") == NULL);
    assert(strstr(txt, "\"perms\":\"not_perm\"") == NULL);
    assert(strstr(txt, "\"perms\":\"get\",\"service\":\"tight_avc_svc\",\"msg\":\"avc:  denied  { get }") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"o:r:normal_hap:s0:x61,x334,x512,x868,x1024\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"180\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:ui_service:s0\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"5100\"") != NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:normal_hap:s0:x9\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"no_braces_svc\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:ui_service:s0\",\"tcontext\":\"u:object_r:sa_foundation_abilityms:s0\",\"tclass\":\"samgr_class\",\"perms\":\"get\",\"service\":\"180\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"hdf_devmgr\",\"scontext\":\"o:r:normal_hap:s0:x61,x334,x512,x868,x1024\",\"tcontext\":\"u:object_r:hdf_socslt_service:s0\",\"tclass\":\"hdf_devmgr_class\",\"perms\":\"get\",\"service\":\"nnrt_device_service\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:snapshot_display:s0\",\"tcontext\":\"u:object_r:sa_device_service_manager:s0\",\"tclass\":\"samgr_class\",\"perms\":\"get\",\"service\":\"5100\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"hdf_devmgr\",\"scontext\":\"u:r:snapshot_display:s0\",\"tcontext\":\"u:object_r:hdf_codec_image_service:s0\",\"tclass\":\"hdf_devmgr_class\",\"perms\":\"get\",\"service\":\"codec_image_service\"") != NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:normal_hap:s0:x61,x334,x512,x868,x1024\",\"tcontext\":\"u:object_r:hdf_socslt_service:s0\",\"tclass\":\"hdf_devmgr_class\",\"perms\":\"get\",\"service\":\"sid_only_svc\"") != NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:system_basic_hap:s0:x10,x20\",\"tcontext\":\"u:object_r:hdf_fb:s0\",\"tclass\":\"hdf_devmgr_class\",\"perms\":\"add\",\"service\":\"unk_fb_svc\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"o:r:isolated_render:s0:x7\",\"tcontext\":\"u:object_r:sa_bare:s0\",\"tclass\":\"samgr_class\",\"perms\":\"get\",\"service\":\"bare_svc\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"hdf_devmgr\",\"scontext\":\"o:r:normal_hap:s0:x1\",\"tcontext\":\"u:object_r:hdf_pw:s0\",\"tclass\":\"hdf_devmgr_class\",\"perms\":\"get\",\"service\":\"param_watcher_proxy\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"param_service\",\"scontext\":\"o:r:normal_hap:s0:x5\",\"tcontext\":\"u:object_r:persist_param:s0\",\"tclass\":\"parameter_service\",\"perms\":\"set\",\"service\":\"vendor.dijun.p1\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"security_component\",\"scontext\":\"\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"\"") != NULL);
    assert(strstr(txt, "\"perms\":\"get read\",\"service\":\"colon_tag_svc\",\"msg\":\"avc:  denied  { get read }") != NULL);
    assert(strstr(txt, "\"service\":\"trunc_svc\"") != NULL);
    assert(count_substr(txt, long_mcs) >= 4U); /* userspace scontext+msg + kernel scontext+tcontext */
    free(txt);

    auditd_state_destroy(&st);
    (void)unlink(lp);
}

static void test_hilog_stream_persistent_single_fork(const char *wd)
{
    /* Verify pure event-driven idle timeout == -1 when stream & kfd are active and no pending serials */
    struct auditd_state dummy_st;
    auditd_state_init(&dummy_st);
    struct audit_hilog_stream dummy_hs;
    auditd_hilog_stream_init(&dummy_hs);
    dummy_hs.fd = 99;
    struct audit_hilog_backoff dummy_bo;
    hilog_backoff_init(&dummy_bo);
    assert(auditd_next_poll_timeout_ms_ex(&dummy_st, &dummy_hs, &dummy_bo, false, true, true, 5000ULL) == -1);
    assert(auditd_next_poll_timeout_ms_ex(&dummy_st, &dummy_hs, &dummy_bo, false, true, false, 5000ULL) == -1);
    dummy_hs.fd = -1;
    hilog_backoff_record(&dummy_bo, 5000ULL, false);
    assert(auditd_next_poll_timeout_ms_ex(&dummy_st, &dummy_hs, &dummy_bo, false, true, true, 5100ULL) == 400);
    auditd_state_destroy(&dummy_st);

    char sr[640], out_d[640], kfifo[640], hfifo[640], hscript[640], spawn_f[640], hpid_f[640], res_f[640];
    snprintf(sr, sizeof(sr), "%s/stream_sr", wd);
    snprintf(out_d, sizeof(out_d), "%s/stream_out", wd);
    snprintf(kfifo, sizeof(kfifo), "%s/stream_kmsg.fifo", wd);
    snprintf(hfifo, sizeof(hfifo), "%s/stream_hilog.fifo", wd);
    snprintf(hscript, sizeof(hscript), "%s/mock_stream_hilog.sh", wd);
    snprintf(spawn_f, sizeof(spawn_f), "%s/stream_spawns.log", wd);
    snprintf(hpid_f, sizeof(hpid_f), "%s/stream_hpid.txt", wd);
    snprintf(res_f, sizeof(res_f), "%s/stream_res.txt", wd);

    assert(mkdir_p_mode(sr, 0755) == 0);
    write_phase_conf(sr, "selinux_phase=1\n");
    assert(mkfifo(kfifo, 0600) == 0);
    assert(mkfifo(hfifo, 0600) == 0);

    /* Mock streaming hilog using exec cat on control FIFO (no lingering subshell sleep) */
    FILE *sf = fopen(hscript, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "for a in \"$@\"; do [ \"$a\" = \"-x\" ] && exit 99; done\n"
            "echo $$ >> '%s'\n"
            "echo $$ > '%s'\n"
            "exec cat '%s'\n",
            spawn_f, hpid_f, hfifo);
    fclose(sf);
    assert(chmod(hscript, 0755) == 0);

    /* Hold write ends (and O_RDWR on hfifo so mock cat blocks waiting across multiple batches) */
    int kwfd = open(kfifo, O_RDWR | O_CLOEXEC);
    int hwfd = open(hfifo, O_RDWR | O_CLOEXEC);
    assert(kwfd >= 0 && hwfd >= 0);

    pid_t apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(kwfd);
        close(hwfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = hscript;
        opts.hilog_fail_base_ms = 50ULL;
        opts.hilog_fail_max_ms = 200ULL;
        opts.hilog_stable_reset_ms = 200ULL;
        opts.hilog_reap_grace_ms = 150ULL;
        opts.out_spawn_count = &scnt;
        int rc = auditd_run_ex(sr, "", out_d, kfifo, NULL, false, &opts);
        FILE *rf = fopen(res_f, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 "\n", scnt);
            fclose(rf);
        }
        _exit(rc);
    }

    assert(wait_file_contains(hpid_f, "\n", 3000));
    char *hpid_txt = read_all_file(hpid_f, NULL);
    pid_t hpid = (pid_t)strtol(hpid_txt, NULL, 10);
    free(hpid_txt);
    assert(hpid > 0);

    char led_p[680], lat_p[680], seq_p[680];
    snprintf(led_p, sizeof(led_p), "%s/avc_ledger_boot_1.jsonl", out_d);
    snprintf(lat_p, sizeof(lat_p), "%s/latest.jsonl", out_d);
    snprintf(seq_p, sizeof(seq_p), "%s/boot_seq", out_d);

    /* Batch 1: early-boot ring buffer lines (ui_service + o:r:normal_hap) */
    const char *b1 =
        "12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1\n"
        "12-04 07:50:01.467   493   497 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=nnrt_device_service sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1\n";
    assert(write(hwfd, b1, strlen(b1)) == (ssize_t)strlen(b1));
    assert(wait_file_contains(led_p, "nnrt_device_service", 3000));

    /* Batch 2: split half-line across two separate writes + concurrent kmsg event */
    const char *b2_a = "12-04 07:59:13.552   490   858 E C05A03/samgr/Selinux: avc:  denied  { get } for service=5100 ";
    const char *b2_b = "sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:sa_device_service_manager:s0 tclass=samgr_class permissive=1\r\n";
    const char *kmsg_ev =
        "audit: type=1400 audit(999.1:1): avc:  denied  { open } for pid=42 comm=\"snap\" name=\"x\" dev=\"tmpfs\" ino=7 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:tmpfs:s0 tclass=file permissive=1\n"
        "audit: type=1300 audit(999.1:1): arch=c00000b7 syscall=56 items=1 comm=\"snap\"\n"
        "audit: type=1302 audit(999.1:1): item=0 name=\"/dev/x\" inode=7 dev=00:01\n"
        "audit: type=1327 audit(999.1:1): proctitle=736E6170\n";
    assert(write(hwfd, b2_a, strlen(b2_a)) == (ssize_t)strlen(b2_a));
    assert(write(kwfd, kmsg_ev, strlen(kmsg_ev)) == (ssize_t)strlen(kmsg_ev));
    auditd_sleep_ms(30ULL);
    assert(write(hwfd, b2_b, strlen(b2_b)) == (ssize_t)strlen(b2_b));
    assert(wait_file_contains(led_p, "sa_device_service_manager", 3000));
    assert(wait_file_contains(led_p, "\"serial\":\"999.1:1\"", 3000));

    /* Batch 3: third delayed push — still the exact same single child process! */
    auditd_sleep_ms(80ULL);
    const char *b3 = "12-04 07:59:13.553   493  1276 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=codec_image_service sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:hdf_codec_image_service:s0 tclass=hdf_devmgr_class permissive=1\n";
    assert(write(hwfd, b3, strlen(b3)) == (ssize_t)strlen(b3));
    assert(wait_file_contains(led_p, "codec_image_service", 3000));

    /* Graceful SIGTERM must reap the streaming child with zero zombie/orphan */
    assert(kill(apid, SIGTERM) == 0);
    int wst = 0;
    assert(waitpid(apid, &wst, 0) == apid);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    assert(pid_is_gone(hpid, 1000));

    close(kwfd);
    close(hwfd);

    char *sp_txt = read_all_file(spawn_f, NULL);
    assert(count_substr(sp_txt, "\n") == 1U); /* Strictly forked ONCE! */
    free(sp_txt);

    char *r_txt = read_all_file(res_f, NULL);
    assert(strstr(r_txt, "spawns=1\n") != NULL);
    free(r_txt);

    char *l_txt = read_all_file(led_p, NULL);
    assert(strstr(l_txt, "\"scontext\":\"u:r:ui_service:s0\"") != NULL);
    assert(strstr(l_txt, "\"scontext\":\"o:r:normal_hap:s0:x61,x334,x512,x868,x1024\"") != NULL);
    assert(strstr(l_txt, "\"service\":\"nnrt_device_service\"") != NULL);
    assert(strstr(l_txt, "\"service\":\"5100\"") != NULL);
    assert(strstr(l_txt, "\"service\":\"codec_image_service\"") != NULL);
    assert(strstr(l_txt, "\"syscall\":56") != NULL);
    assert(strstr(l_txt, "\"resolved_path\":\"/dev/x\"") != NULL);
    free(l_txt);

    (void)unlink(lat_p); (void)unlink(led_p); (void)unlink(seq_p); (void)rmdir(out_d);
    cleanup_phase_conf(sr); (void)rmdir(sr); (void)unlink(kfifo); (void)unlink(hfifo);
    (void)unlink(hscript); (void)unlink(spawn_f); (void)unlink(hpid_f); (void)unlink(res_f);
}

static void test_hilog_stream_backoff_and_stable_reset(const char *wd)
{
    char sr[640], out_d[640], kfile[640], hscript[640], cnt_f[640], ts_f[640], hold_fifo[640], res_f[640];
    snprintf(sr, sizeof(sr), "%s/bo_sr", wd);
    snprintf(out_d, sizeof(out_d), "%s/bo_out", wd);
    snprintf(kfile, sizeof(kfile), "%s/bo_kmsg", wd);
    snprintf(hscript, sizeof(hscript), "%s/mock_bo_hilog.sh", wd);
    snprintf(cnt_f, sizeof(cnt_f), "%s/bo_cnt.txt", wd);
    snprintf(ts_f, sizeof(ts_f), "%s/bo_ts.txt", wd);
    snprintf(hold_fifo, sizeof(hold_fifo), "%s/bo_hold.fifo", wd);
    snprintf(res_f, sizeof(res_f), "%s/bo_res.txt", wd);

    assert(mkdir_p_mode(sr, 0755) == 0);
    write_phase_conf(sr, "selinux_phase=1\n");
    FILE *kf = fopen(kfile, "we"); assert(kf); fclose(kf);
    assert(mkfifo(hold_fifo, 0600) == 0);

    /* Runs 1,2,3: immediate exit 1 (hilogd not ready yet) -> backoff 60ms, 120ms, 240ms.
     * Run 4: stay alive ~280ms (>= stable_reset_ms=200ms), emit AVC #1, exit 0 -> resets fail_streak=0!
     * Run 5: reconnect quickly (~60ms, << 240ms cap!), emit AVC #2, block on hold_fifo until SIGTERM. */
    FILE *sf = fopen(hscript, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "python3 -c 'import time; print(int(time.monotonic()*1000))' >> '%s'\n"
            "if [ \"$n\" -le 3 ]; then\n"
            "  exit 1\n"
            "fi\n"
            "if [ \"$n\" -eq 4 ]; then\n"
            "  printf '12-04 07:50:01.467 493 497 E C05A03/hdf_devmgr/Selinux: avc: denied { get } for service=bo_run4 sid=o:r:normal_hap:s0:x61 tcontext=u:object_r:hdf_r4:s0 tclass=hdf_devmgr_class\\n'\n"
            "  python3 -c 'import time; time.sleep(0.28)'\n"
            "  exit 0\n"
            "fi\n"
            "printf '12-04 07:50:05.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=bo_run5 sid=u:r:ui_service:s0 tcontext=u:object_r:sa_r5:s0 tclass=samgr_class\\n'\n"
            "exec cat '%s'\n",
            cnt_f, cnt_f, cnt_f, ts_f, hold_fifo);
    fclose(sf);
    assert(chmod(hscript, 0755) == 0);

    int hfd = open(hold_fifo, O_RDWR | O_CLOEXEC);
    assert(hfd >= 0);

    pid_t apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(hfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        uint32_t fstreak = 99U;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = hscript;
        opts.hilog_fail_base_ms = 60ULL;
        opts.hilog_fail_max_ms = 600ULL;
        opts.hilog_stable_reset_ms = 200ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.out_spawn_count = &scnt;
        opts.out_final_fail_streak = &fstreak;
        int rc = auditd_run_ex(sr, "", out_d, kfile, NULL, false, &opts);
        FILE *rf = fopen(res_f, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " fail_streak=%u\n", scnt, fstreak);
            fclose(rf);
        }
        _exit(rc);
    }

    char led_p[680], lat_p[680], seq_p[680];
    snprintf(led_p, sizeof(led_p), "%s/avc_ledger_boot_1.jsonl", out_d);
    snprintf(lat_p, sizeof(lat_p), "%s/latest.jsonl", out_d);
    snprintf(seq_p, sizeof(seq_p), "%s/boot_seq", out_d);

    assert(wait_file_contains(led_p, "bo_run5", 6000));
    assert(kill(apid, SIGTERM) == 0);
    int wst = 0;
    assert(waitpid(apid, &wst, 0) == apid);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    close(hfd);

    /* Check fail_streak was reset to 0 after stable Run 4 */
    char *r_txt = read_all_file(res_f, NULL);
    assert(strstr(r_txt, "spawns=5 fail_streak=0") != NULL);
    free(r_txt);

    /* Check exponential backoff intervals between runs 1->2->3->4 */
    char *t_txt = read_all_file(ts_f, NULL);
    long long ts[8] = { 0 };
    size_t tc = 0;
    char *p = t_txt;
    while (*p && tc < 8U) {
        char *ep = NULL;
        long long v = strtoll(p, &ep, 10);
        if (ep > p) {
            ts[tc++] = v;
            p = ep;
        } else {
            p++;
        }
    }
    free(t_txt);
    assert(tc == 5U);
    long long d12 = ts[1] - ts[0];
    long long d23 = ts[2] - ts[1];
    long long d34 = ts[3] - ts[2];
    assert(d12 >= 45);
    assert(d23 >= 100);
    assert(d34 >= 200);
    /* Run 4 lived ~280ms (>= stable_reset_ms=200ms) -> resets fail_streak to 0 so delay is ~60ms
     * (total d45 ~340ms), strictly below what an un-reset 480ms backoff (280+480=760ms) would take! */
    long long d45 = ts[4] - ts[3];
    assert(d45 >= 300 && d45 < 680);

    char *l_txt = read_all_file(led_p, NULL);
    assert(strstr(l_txt, "\"service\":\"bo_run4\"") != NULL);
    assert(strstr(l_txt, "\"service\":\"bo_run5\"") != NULL);
    free(l_txt);

    /* Stubborn child ignoring SIGTERM must be reaped via SIGKILL fallback with zero zombie */
    char stub_sh[640], stub_pid_f[640];
    snprintf(stub_sh, sizeof(stub_sh), "%s/mock_stubborn.sh", wd);
    snprintf(stub_pid_f, sizeof(stub_pid_f), "%s/mock_stubborn.pid", wd);
    sf = fopen(stub_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "exec python3 -c 'import signal, time, os; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "open(\"%s\", \"w\").write(str(os.getpid()) + \"\\n\"); "
            "time.sleep(30)'\n",
            stub_pid_f);
    fclose(sf);
    assert(chmod(stub_sh, 0755) == 0);

    struct audit_hilog_stream shs;
    auditd_hilog_stream_init(&shs);
    shs.reap_grace_ms = 60ULL;
    assert(auditd_hilog_stream_start(&shs, stub_sh, 1000ULL, NULL) == true);
    assert(wait_file_contains(stub_pid_f, "\n", 3000));
    pid_t spid = shs.pid;
    int swst = 0;
    auditd_hilog_stream_stop(&shs, true, &swst);
    assert(shs.last_forced_kill == true);
    assert(WIFSIGNALED(swst) && WTERMSIG(swst) == SIGKILL);
    assert(pid_is_gone(spid, 500));

    /* Early-EOF stubborn child (reap_grace_ms > stable_reset_ms) must NOT reset fail_streak to 0! */
    char eof_sh[640], eof_cnt[640], eof_out[640], eof_res[640];
    snprintf(eof_sh, sizeof(eof_sh), "%s/mock_early_eof_stub.sh", wd);
    snprintf(eof_cnt, sizeof(eof_cnt), "%s/mock_early_eof_cnt.txt", wd);
    snprintf(eof_out, sizeof(eof_out), "%s/eof_out", wd);
    snprintf(eof_res, sizeof(eof_res), "%s/eof_res.txt", wd);
    sf = fopen(eof_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "exec python3 -c 'import os, signal, time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "os.close(1); "
            "p=\"%s\"; n=int(open(p).read()) if os.path.exists(p) else 0; "
            "open(p,\"w\").write(str(n+1)+\"\\n\"); "
            "time.sleep(10)'\n",
            eof_cnt);
    fclose(sf);
    assert(chmod(eof_sh, 0755) == 0);
    pid_t eof_ap = fork();
    assert(eof_ap >= 0);
    if (eof_ap == 0) {
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint32_t efs = 0U;
        uint64_t esc = 0ULL;
        struct auditd_run_opts eopts;
        memset(&eopts, 0, sizeof(eopts));
        eopts.hilog_cmd_override = eof_sh;
        eopts.hilog_fail_base_ms = 40ULL;
        eopts.hilog_fail_max_ms = 400ULL;
        eopts.hilog_stable_reset_ms = 80ULL;
        eopts.hilog_reap_grace_ms = 130ULL;
        eopts.out_spawn_count = &esc;
        eopts.out_final_fail_streak = &efs;
        int rc = auditd_run_ex(sr, "", eof_out, kfile, NULL, false, &eopts);
        FILE *rf = fopen(eof_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " fail_streak=%u\n", esc, efs);
            fclose(rf);
        }
        _exit(rc);
    }
    assert(wait_file_contains(eof_cnt, "2\n", 4000));
    auditd_sleep_ms(30ULL);
    assert(kill(eof_ap, SIGTERM) == 0);
    int ewst = 0;
    assert(waitpid(eof_ap, &ewst, 0) == eof_ap);
    assert(WIFEXITED(ewst) && WEXITSTATUS(ewst) == 0);
    char *er_txt = read_all_file(eof_res, NULL);
    unsigned long long esc_v = 0ULL;
    unsigned int efs_v = 0U;
    assert(sscanf(er_txt, "spawns=%llu fail_streak=%u", &esc_v, &efs_v) == 2);
    assert(esc_v >= 2ULL && efs_v >= 1U);
    free(er_txt);
    char e_lat[680], e_led[680], e_seq[680];
    snprintf(e_lat, sizeof(e_lat), "%s/latest.jsonl", eof_out);
    snprintf(e_led, sizeof(e_led), "%s/avc_ledger_boot_1.jsonl", eof_out);
    snprintf(e_seq, sizeof(e_seq), "%s/boot_seq", eof_out);
    (void)unlink(e_lat); (void)unlink(e_led); (void)unlink(e_seq); (void)rmdir(eof_out);
    (void)unlink(eof_sh); (void)unlink(eof_cnt); (void)unlink(eof_res);

    /* Closed stdin/stdout/stderr edge case for pipe2 fd aliasing in child */
    char alias_sh[640], alias_lp[640];
    snprintf(alias_sh, sizeof(alias_sh), "%s/mock_alias.sh", wd);
    snprintf(alias_lp, sizeof(alias_lp), "%s/alias.jsonl", wd);
    sf = fopen(alias_sh, "we");
    assert(sf != NULL);
    fputs("#!/bin/sh\nprintf '12-04 07:50:00.595 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=alias_ok sid=o:r:alias_dom:s0 tcontext=u:object_r:sa_a:s0 tclass=samgr_class\\n'\n", sf);
    fclose(sf);
    assert(chmod(alias_sh, 0755) == 0);

    pid_t c_alias = fork();
    assert(c_alias >= 0);
    if (c_alias == 0) {
        close(0); close(1); close(2);
        struct audit_hilog_stream ahs;
        auditd_hilog_stream_init(&ahs);
        if (!auditd_hilog_stream_start(&ahs, alias_sh, 10ULL, NULL)) _exit(2);
        FILE *alfp = fopen(alias_lp, "we");
        if (!alfp) _exit(3);
        struct auditd_state ast;
        auditd_state_init(&ast);
        bool aeof = false;
        for (int i = 0; i < 100 && !aeof; ++i) {
            struct pollfd p = { ahs.fd, POLLIN, 0 };
            (void)poll(&p, 1, 50);
            (void)auditd_hilog_stream_read(&ahs, &ast, alfp, &aeof);
        }
        auditd_hilog_stream_flush_eof(&ahs, &ast, alfp);
        auditd_hilog_stream_stop(&ahs, false, NULL);
        fclose(alfp);
        uint64_t got = ast.userspace_avc_written;
        auditd_state_destroy(&ast);
        _exit(got == 1ULL ? 0 : 4);
    }
    int awst = 0;
    assert(waitpid(c_alias, &awst, 0) == c_alias);
    assert(WIFEXITED(awst) && WEXITSTATUS(awst) == 0);
    char *altxt = read_all_file(alias_lp, NULL);
    assert(strstr(altxt, "\"service\":\"alias_ok\"") != NULL);
    assert(strstr(altxt, "\"scontext\":\"o:r:alias_dom:s0\"") != NULL);
    free(altxt);

    /* Verify PR_SET_PDEATHSIG kills streaming child automatically if parent dies via SIGKILL */
    char pdeath_sh[640], pdeath_pid_f[640], pdeath_fifo[640];
    snprintf(pdeath_sh, sizeof(pdeath_sh), "%s/mock_pdeath.sh", wd);
    snprintf(pdeath_pid_f, sizeof(pdeath_pid_f), "%s/mock_pdeath.pid", wd);
    snprintf(pdeath_fifo, sizeof(pdeath_fifo), "%s/mock_pdeath.fifo", wd);
    assert(mkfifo(pdeath_fifo, 0600) == 0);
    int pdfd = open(pdeath_fifo, O_RDWR | O_CLOEXEC);
    assert(pdfd >= 0);
    sf = fopen(pdeath_sh, "we");
    assert(sf != NULL);
    fprintf(sf, "#!/bin/sh\necho $$ > '%s'\nexec cat '%s'\n", pdeath_pid_f, pdeath_fifo);
    fclose(sf);
    assert(chmod(pdeath_sh, 0755) == 0);

    pid_t pd_parent = fork();
    assert(pd_parent >= 0);
    if (pd_parent == 0) {
        close(pdfd);
        /* Deliberately block SIGTERM in parent to verify child explicitly unblocks it! */
        sigset_t blk;
        sigemptyset(&blk);
        sigaddset(&blk, SIGTERM);
        (void)sigprocmask(SIG_BLOCK, &blk, NULL);
        struct audit_hilog_stream phs;
        auditd_hilog_stream_init(&phs);
        if (!auditd_hilog_stream_start(&phs, pdeath_sh, 10ULL, &blk)) _exit(2);
        for (;;) auditd_sleep_ms(100ULL);
    }
    assert(wait_file_contains(pdeath_pid_f, "\n", 3000));
    char *pd_txt = read_all_file(pdeath_pid_f, NULL);
    pid_t pd_child = (pid_t)strtol(pd_txt, NULL, 10);
    free(pd_txt);
    assert(pd_child > 0);
    assert(kill(pd_parent, SIGKILL) == 0);
    int pd_wst = 0;
    assert(waitpid(pd_parent, &pd_wst, 0) == pd_parent);
    assert(pid_is_gone(pd_child, 1500));
    /* Also verify PR_SET_PDEATHSIG kills child when SIGTERM is UNBLOCKED with custom handler */
    (void)unlink(pdeath_pid_f);
    pid_t pd_parent2 = fork();
    assert(pd_parent2 >= 0);
    if (pd_parent2 == 0) {
        close(pdfd);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        struct audit_hilog_stream phs2;
        auditd_hilog_stream_init(&phs2);
        if (!auditd_hilog_stream_start(&phs2, pdeath_sh, 10ULL, NULL)) _exit(2);
        for (;;) auditd_sleep_ms(100ULL);
    }
    assert(wait_file_contains(pdeath_pid_f, "\n", 3000));
    pd_txt = read_all_file(pdeath_pid_f, NULL);
    pid_t pd_child2 = (pid_t)strtol(pd_txt, NULL, 10);
    free(pd_txt);
    assert(pd_child2 > 0);
    assert(kill(pd_parent2, SIGKILL) == 0);
    assert(waitpid(pd_parent2, &pd_wst, 0) == pd_parent2);
    assert(pid_is_gone(pd_child2, 1500));
    close(pdfd);
    (void)unlink(pdeath_sh); (void)unlink(pdeath_pid_f); (void)unlink(pdeath_fifo);

    (void)unlink(alias_sh); (void)unlink(alias_lp);
    (void)unlink(stub_sh); (void)unlink(stub_pid_f);
    (void)unlink(lat_p); (void)unlink(led_p); (void)unlink(seq_p); (void)rmdir(out_d);
    cleanup_phase_conf(sr); (void)rmdir(sr); (void)unlink(kfile); (void)unlink(hscript);
    (void)unlink(cnt_f); (void)unlink(ts_f); (void)unlink(hold_fifo); (void)unlink(res_f);
}

static void test_reviewer_regressions(const char *wd)
{
    /* 1. Stage-1 hmos_* dm/name prefix + -verity suffix + hardlink tie-break + stale dir guard */
    char sr[640], imap[640], lp[640], p[700];
    snprintf(sr, sizeof(sr), "%s/rev_sr", wd);
    snprintf(p, sizeof(p), "%s/sys/block/dm-0/dm", sr);
    assert(mkdir_p_mode(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/sys/block/dm-0/dm/name", sr);
    FILE *fp = fopen(p, "we"); assert(fp); fputs("hmos_system_b\n", fp); fclose(fp);

    snprintf(p, sizeof(p), "%s/sys/block/dm-2/dm", sr);
    assert(mkdir_p_mode(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/sys/block/dm-2/dm/name", sr);
    fp = fopen(p, "we"); assert(fp); fputs("hmos_vendor_b-verity\n", fp); fclose(fp);

    snprintf(p, sizeof(p), "%s/sys/block/dm-3/dm", sr);
    assert(mkdir_p_mode(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/sys/block/dm-3/dm/name", sr);
    fp = fopen(p, "we"); assert(fp); fputs("sys_prod_b\n", fp); fclose(fp);

    snprintf(imap, sizeof(imap), "%s/rev_imap.tsv", wd);
    fp = fopen(imap, "we"); assert(fp);
    fputs("# part\tmnt_prefix\tnid\ttype\tscon\tfull_path\n"
          "system_b\t/\t256\tdir\tu:object_r:system_bin_file:s0\t/system/bin\n"
          "system_b\t/\t376\tdir\tu:object_r:system_usr_file:s0\t/system/usr\n"
          "system_b\t/\t700\treg\tu:object_r:toybox_exec:s0\t/system/bin/ls\n"
          "system_b\t/\t700\treg\tu:object_r:toybox_exec:s0\t/system/bin/toybox\n"
          "system_b\t/\t999\treg\tu:object_r:system_etc_file:s0\t/system/etc/stale_wrong\n"
          "system_b\t/\tbadnid\treg\tu:object_r:system_file:s0\t/system/bad\n"
          "vendor_b\t/vendor\t446\treg\tu:object_r:vendor_file:s0\t/vendor/bin/v_tool\n"
          "sys_prod_b\t/sys_prod\t66\tdir\tu:object_r:sys_prod_file:s0\t/sys_prod/etc\n", fp);
    fclose(fp);

    snprintf(lp, sizeof(lp), "%s/t_rev.jsonl", wd);
    fp = fopen(lp, "we"); assert(fp);

    struct auditd_state st;
    auditd_state_init(&st);
    assert(auditd_load_inode_map(&st, imap) == 7U); /* badnid row skipped */
    auditd_scan_dm_names(&st, sr);
    assert(strcmp(auditd_resolve_inode(&st, "dm-0", 256ULL), "/system/bin") == 0);
    assert(strcmp(auditd_resolve_inode(&st, "dm-2", 446ULL), "/vendor/bin/v_tool") == 0);
    assert(strcmp(auditd_resolve_inode(&st, "dm-3", 66ULL), "/sys_prod/etc") == 0);

    /* hmos_system_b exact dir resolution */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.1:1): avc:  denied  { search } for  pid=10 comm=\"a\" name=\"bin\" dev=\"dm-0\" ino=256 scontext=u:r:dijun_sidecar_init:s0 tcontext=u:object_r:system_bin_file:s0 tclass=dir permissive=1",
        fp, 100ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.1:1): arch=c00000b7 syscall=48 items=1 comm=\"a\"", fp, 101ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(700.1:1): item=0 name=\"/system/bin/hilog\" inode=9999 dev=fe:00", fp, 102ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(700.1:1): proctitle=61", fp, 103ULL);

    /* Stale directory entry (ino=376 name="lib" vs stale /system/usr) must NOT mislabel as /system/usr */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.1:2): avc:  denied  { search } for  pid=10 comm=\"a\" name=\"lib\" dev=\"dm-0\" ino=376 scontext=u:r:dijun_sidecar_init:s0 tcontext=u:object_r:system_lib_file:s0 tclass=dir permissive=1",
        fp, 110ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.1:2): arch=c00000b7 syscall=56 items=0 comm=\"a\"", fp, 111ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(700.1:2): proctitle=61", fp, 112ULL);

    /* Hardlink tie-break (ino=700 name="toybox" picks /system/bin/toybox over /system/bin/ls) */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.1:3): avc:  denied  { read } for  pid=10 comm=\"a\" name=\"toybox\" dev=\"dm-0\" ino=700 scontext=u:r:sh:s0 tcontext=u:object_r:toybox_exec:s0 tclass=file permissive=1",
        fp, 120ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.1:3): arch=c00000b7 syscall=221 items=0 comm=\"a\"", fp, 121ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.1:3):", fp, 122ULL);

    /* Explicit live d_path beats stale super_inode_map.tsv mismatch */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.1:4): avc:  denied  { open } for  pid=10 comm=\"a\" path=\"/system/etc/zoneinfo/tzdata\" dev=\"dm-0\" ino=999 scontext=u:r:h:s0 tcontext=u:object_r:system_etc_file:s0 tclass=file permissive=1",
        fp, 130ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.1:4): arch=c00000b7 syscall=56 items=0 comm=\"a\"", fp, 131ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.1:4):", fp, 132ULL);

    /* 2. Unquoted Linux audit hex decoding (ASCII space + valid UTF-8 + invalid UTF-8 fallback + quoted "DEAD" NOT decoded) */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.2:1): avc:  denied  { read } for  pid=20 comm=4D7920417070 name=6D7920766964656F2E6D7034 dev=\"sdc86\" ino=777 scontext=u:r:normal_hap:s0 tcontext=u:object_r:data_file:s0 tclass=file permissive=1",
        fp, 200ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.2:1): arch=c00000b7 syscall=56 items=1 comm=4D7920417070", fp, 201ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(700.2:1): item=0 name=2F646174612F6D7920766964656F2E6D7034 inode=777 dev=08:56", fp, 202ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(700.2:1): proctitle=61", fp, 203ULL);

    /* Quoted "DEAD" stays literal "DEAD"; UTF-8 hex "/data/测试.mp4" decodes cleanly; invalid UTF-8 2F61FF stays raw hex */
    char ubuf[64];
    bool uq = false;
    extract_audit_untrusted_str("name=\"DEAD\"", "name=", ubuf, sizeof(ubuf), &uq);
    assert(uq && strcmp(ubuf, "DEAD") == 0);
    extract_audit_untrusted_str("name=2F646174612FE6B58BE8AF952E6D7034", "name=", ubuf, sizeof(ubuf), &uq);
    assert(!uq && strcmp(ubuf, "/data/\xe6\xb5\x8b\xe8\xaf\x95.mp4") == 0);
    extract_audit_untrusted_str("name=2F61FF", "name=", ubuf, sizeof(ubuf), &uq);
    assert(!uq && strcmp(ubuf, "2F61FF") == 0);
    extract_audit_untrusted_str("name=2F610062", "name=", ubuf, sizeof(ubuf), &uq);
    assert(!uq && strcmp(ubuf, "2F610062") == 0);

    /* 3. Cross-filesystem inode collision (tmpfs ino=2 name="unix" vs 1302 inode=2 name="/system/bin/hilog") */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.3:1): avc:  denied  { search } for  pid=30 comm=\"c\" name=\"unix\" dev=\"tmpfs\" ino=2 scontext=u:r:x:s0 tcontext=u:object_r:dev_unix_file:s0 tclass=dir permissive=1",
        fp, 300ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.3:1): arch=c00000b7 syscall=203 items=1 comm=\"c\"", fp, 301ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(700.3:1): item=0 name=\"/system/bin/hilog\" inode=2 dev=fe:00", fp, 302ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.3:1):", fp, 303ULL);

    /* 4. Dedup key includes syscall_nr: early syscall=-1 must NOT suppress later syscall=56 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.4:1): avc:  denied  { open } for  pid=40 comm=\"d\" path=\"/dev/dri/card0\" dev=\"tmpfs\" ino=333 scontext=u:r:z:s0 tcontext=u:object_r:dev_dri_file:s0 tclass=chr_file permissive=1",
        fp, 400ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.4:1):", fp, 401ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.4:2): avc:  denied  { open } for  pid=40 comm=\"d\" path=\"/dev/dri/card0\" dev=\"tmpfs\" ino=333 scontext=u:r:z:s0 tcontext=u:object_r:dev_dri_file:s0 tclass=chr_file permissive=1",
        fp, 402ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.4:2): arch=c00000b7 syscall=56 items=0 comm=\"d\"", fp, 403ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.4:2):", fp, 404ULL);
    /* Duplicate with same syscall=56 IS still deduplicated */
    uint64_t before_dup = st.kernel_avc_written;
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.4:3): avc:  denied  { open } for  pid=40 comm=\"d\" path=\"/dev/dri/card0\" dev=\"tmpfs\" ino=333 scontext=u:r:z:s0 tcontext=u:object_r:dev_dri_file:s0 tclass=chr_file permissive=1",
        fp, 405ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.4:3): arch=c00000b7 syscall=56 items=0 comm=\"d\"", fp, 406ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(700.4:3):", fp, 407ULL);
    assert(st.kernel_avc_written == before_dup);

    /* 5. type=1302 name=(null) counts toward expected_items for eager type=1327 flush,
     *    and completed no-AVC serial is reclaimed immediately on type=1327 */
    uint64_t eoe_before = st.serial_eoe_flushes;
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.5:1): avc:  denied  { create } for  pid=50 comm=\"e\" name=\"newf\" dev=\"tmpfs\" ino=501 scontext=u:r:q:s0 tcontext=u:object_r:tmpfs:s0 tclass=file permissive=1",
        fp, 500ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.5:1): arch=c00000b7 syscall=56 items=2 comm=\"e\"", fp, 501ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(700.5:1): item=0 name=\"/data/newf\" inode=501 dev=00:10", fp, 502ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(700.5:1): item=1 name=(null) nametype=UNKNOWN", fp, 503ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(700.5:1): proctitle=65", fp, 504ULL);
    assert(st.serial_eoe_flushes == eoe_before + 1ULL);
    assert(st.total_pending_avcs == 0U);

    /* Completed no-AVC slot freed on 1327 */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(700.5:2): arch=c00000b7 syscall=63 items=0 comm=\"idle\"", fp, 510ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1327 audit(700.5:2): proctitle=69", fp, 511ULL);
    size_t in_use_cnt = 0;
    for (size_t i = 0; i < AUDITD_SERIAL_SLOTS; ++i) {
        if (st.serials[i].in_use) in_use_cnt++;
    }
    assert(in_use_cnt == 0U);

    /* 6. Non-AVC record type (1309 EXECVE) containing "avc: denied" & malformed serial & mkdir_p_mode("") */
    uint64_t written_before_1309 = st.kernel_avc_written;
    auditd_process_kmsg_line_at(&st,
        "audit: type=1309 audit(700.6:1): argc=2 a0=\"grep\" a1=\"avc: denied\"", fp, 600ULL);
    assert(st.kernel_avc_written == written_before_1309);
    char sbuf[48];
    extract_audit_serial("audit(not a serial):", sbuf, sizeof(sbuf));
    assert(sbuf[0] == '\0');
    assert(mkdir_p_mode("", 0755) == -1);
    assert(mkdir_p_mode(NULL, 0755) == -1);

    /* 7. auditd_state_destroy must free pending AVCs WITHOUT bumping kernel_avc_written */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(700.7:1): avc:  denied  { read } for  pid=60 comm=\"u\" path=\"/unflushed\" dev=\"tmpfs\" ino=9999 scontext=u:r:u:s0 tcontext=u:object_r:u:s0 tclass=file permissive=1",
        fp, 700ULL);
    assert(st.total_pending_avcs == 1U);
    uint64_t written_before_destroy = st.kernel_avc_written;
    auditd_state_destroy(&st);
    assert(st.kernel_avc_written == written_before_destroy);
    assert(st.total_pending_avcs == 0U);
    fclose(fp);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"serial\":\"700.1:1\"") != NULL);
    assert(strstr(txt, "\"dev\":\"dm-0\",\"ino\":256,\"syscall\":48,\"ioctlcmd\":\"\",\"resolved_path\":\"/system/bin\"") != NULL);
    assert(strstr(txt, "\"dev\":\"dm-0\",\"ino\":376,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"lib\"") != NULL);
    assert(strstr(txt, "\"dev\":\"dm-0\",\"ino\":700,\"syscall\":221,\"ioctlcmd\":\"\",\"resolved_path\":\"/system/bin/toybox\"") != NULL);
    assert(strstr(txt, "\"dev\":\"dm-0\",\"ino\":999,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/system/etc/zoneinfo/tzdata\"") != NULL);
    assert(strstr(txt, "\"comm\":\"My App\",\"dev\":\"sdc86\",\"ino\":777,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/data/my video.mp4\"") != NULL);
    assert(strstr(txt, "\"dev\":\"tmpfs\",\"ino\":2,\"syscall\":203,\"ioctlcmd\":\"\",\"resolved_path\":\"unix\"") != NULL);
    assert(strstr(txt, "\"serial\":\"700.4:1\"") != NULL);
    assert(strstr(txt, "\"serial\":\"700.4:2\"") != NULL);
    assert(strstr(txt, "\"ino\":333,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/dev/dri/card0\"") != NULL);
    assert(strstr(txt, "\"ino\":501,\"syscall\":56,\"ioctlcmd\":\"\",\"resolved_path\":\"/data/newf\"") != NULL);
    free(txt);
    (void)unlink(lp);

    /* 8. Oversized (>8192B) kmsg line in regular file: tail fragment must NOT spawn bogus line,
     *    and following line must still parse cleanly; also negative boot_seq in file must not wrap */
    char okm[640], ohi[640], odir[640], oseq[640], oled[640], olat[640];
    snprintf(okm, sizeof(okm), "%s/t_long_kmsg", wd);
    snprintf(ohi, sizeof(ohi), "%s/t_long_hilog", wd);
    snprintf(odir, sizeof(odir), "%s/t_long_out", wd);
    write_phase_conf(sr, "selinux_phase=1\n");
    assert(mkdir_p_mode(odir, 0755) == 0);
    snprintf(oseq, sizeof(oseq), "%s/boot_seq", odir);
    fp = fopen(oseq, "we"); assert(fp); fputs("-5\n", fp); fclose(fp);

    fp = fopen(okm, "we"); assert(fp);
    for (int k = 0; k < 9000; ++k) fputc('A', fp);
    /* Tail beyond 8192B contains an embedded fake audit string that must be discarded as part of same line */
    fputs(" audit: type=1400 audit(800.1:99): avc:  denied  { read } for  pid=1 comm=\"fake\" path=\"/fake\" dev=\"tmpfs\" ino=1 scontext=u:r:f:s0 tcontext=u:object_r:f:s0 tclass=file permissive=1\n", fp);
    fputs("audit: type=1400 audit(800.1:1): avc:  denied  { read } for  pid=2 comm=\"real\" path=\"/real\" dev=\"tmpfs\" ino=2 scontext=u:r:r:s0 tcontext=u:object_r:r:s0 tclass=file permissive=1\n", fp);
    fputs("audit: type=1300 audit(800.1:1): arch=c00000b7 syscall=63 items=0 comm=\"real\"\n", fp);
    fputs("audit: type=1320 audit(800.1:1):\n", fp);
    fclose(fp);
    fp = fopen(ohi, "we"); assert(fp); fclose(fp);

    assert(auditd_run(sr, imap, odir, okm, ohi, true) == 0);
    snprintf(oled, sizeof(oled), "%s/avc_ledger_boot_1.jsonl", odir); /* -5 safely ignored -> boot_seq=1 */
    snprintf(olat, sizeof(olat), "%s/latest.jsonl", odir);
    txt = read_all_file(oled, NULL);
    assert(strstr(txt, "\"/fake\"") == NULL);
    assert(strstr(txt, "\"/real\"") != NULL);
    assert(strstr(txt, "\"syscall\":63") != NULL);
    free(txt);

    /* 9. Real daemon-mode SIGTERM test over a FIFO pipe (verifies split reads + graceful flush on stop) */
    char fifo_p[640], fdir[640];
    snprintf(fifo_p, sizeof(fifo_p), "%s/t_kmsg.fifo", wd);
    snprintf(fdir, sizeof(fdir), "%s/t_fifo_out", wd);
    assert(mkfifo(fifo_p, 0600) == 0);
    /* Hold O_RDWR in parent before fork so child O_RDONLY|O_NONBLOCK never sees premature EOF. */
    int wfd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    assert(wfd >= 0);
    pid_t cpid = fork();
    assert(cpid >= 0);
    if (cpid == 0) {
        close(wfd);
        alarm(10);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        int rc = auditd_run(sr, imap, fdir, fifo_p, ohi, false);
        _exit(rc);
    }
    const char *part1 = "audit: type=1400 audit(900.1:1): avc:  denied  { write } for  pid=7 comm=\"sig\" ";
    const char *part2 = "dev=\"dm-0\" ino=256 scontext=u:r:s:s0 tcontext=u:object_r:system_bin_file:s0 tclass=dir permissive=1\n"
                        "audit: type=1300 audit(900.1:1): arch=c00000b7 syscall=64 items=0 comm=\"sig\"\n";
    /* Wait briefly for child to open ledger + FIFO so part1/part2 exercise two separate reads */
    struct timespec ts_short = { 0, 25000000L };
    char fseq[640];
    snprintf(fseq, sizeof(fseq), "%s/boot_seq", fdir);
    for (int tries = 0; tries < 40 && access(fseq, F_OK) != 0; ++tries) {
        nanosleep(&ts_short, NULL);
    }
    assert(write(wfd, part1, strlen(part1)) == (ssize_t)strlen(part1));
    nanosleep(&ts_short, NULL);
    assert(write(wfd, part2, strlen(part2)) == (ssize_t)strlen(part2));
    nanosleep(&ts_short, NULL);
    nanosleep(&ts_short, NULL);
    /* No 1320 EOE sent: SIGTERM must trigger graceful auditd_flush_all_serials()! */
    assert(kill(cpid, SIGTERM) == 0);
    close(wfd);
    int wst = 0;
    assert(waitpid(cpid, &wst, 0) == cpid);
    assert(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);

    char fled[640], flat[640];
    snprintf(fled, sizeof(fled), "%s/avc_ledger_boot_1.jsonl", fdir);
    snprintf(flat, sizeof(flat), "%s/latest.jsonl", fdir);
    txt = read_all_file(fled, NULL);
    assert(strstr(txt, "\"serial\":\"900.1:1\"") != NULL);
    assert(strstr(txt, "\"syscall\":64") != NULL);
    assert(strstr(txt, "\"resolved_path\":\"/system/bin\"") != NULL);
    free(txt);

    (void)unlink(flat); (void)unlink(fled); (void)unlink(fseq); (void)rmdir(fdir); (void)unlink(fifo_p);
    (void)unlink(olat); (void)unlink(oled); (void)unlink(oseq); (void)rmdir(odir);
    (void)unlink(okm); (void)unlink(ohi); (void)unlink(imap);
    snprintf(p, sizeof(p), "%s/sys/block/dm-0/dm/name", sr); (void)unlink(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-0/dm", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-0", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-2/dm/name", sr); (void)unlink(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-2/dm", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-2", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-3/dm/name", sr); (void)unlink(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-3/dm", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block/dm-3", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys/block", sr); (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/sys", sr); (void)rmdir(p);
    cleanup_phase_conf(sr);
    (void)rmdir(sr);
}

static void test_r3_bare_stream_prefilter_and_tag_only(const char *wd)
{
    /* 1. Boundary & short inputs for single-pass zero-alloc prefilter */
    assert(!auditd_hilog_line_may_match(NULL, 0U));
    assert(!auditd_hilog_line_may_match("", 0U));
    assert(!auditd_hilog_line_may_match("avc", 3U));
    assert(!auditd_hilog_line_may_match("enied Selinux", 13U));
    assert(!auditd_hilog_line_may_match("avc:", 4U));
    assert(!auditd_hilog_line_may_match("AVC:", 4U));
    assert(auditd_hilog_line_may_match("avc: denied", 11U));
    assert(auditd_hilog_line_may_match("AVC: DENIED", 11U));
    assert(auditd_hilog_line_may_match("avc: { get } scontext=u:r:a:s0", 30U));
    assert(!auditd_hilog_line_may_match("avc: granted { get } scontext=u:r:a:s0", 38U));
    assert(auditd_hilog_line_may_match("xenied Denied Selinux", 21U));
    assert(auditd_hilog_line_may_match("dlp_permission_service no permission SAMGR", 42U));
    assert(!auditd_hilog_line_may_match("dlp_permission_service permission SAMGR", 39U));
    assert(!auditd_hilog_line_may_match("dlp_permission_service SAMGR", 28U));
    assert(!auditd_hilog_line_may_match("MY_PERMISSION_SVC SAMGR", 23U));
    assert(!auditd_hilog_line_may_match("MY_PERMISSION_SVC PERMISSION SAMGR", 34U));
    assert(auditd_hilog_line_may_match("MY_PERMISSION_SVC NO PERMISSION SAMGR", 37U));

    /* Strict MLS grammar rejects comma-separated trailing key:val corruption */
    assert(!auditd_is_selinux_context("u:r:user_auth_host:s0,ret:fail,spend:1ms"));
    assert(!auditd_is_selinux_context("o:r:normal_hap:s0:x61,x334,ret:fail"));
    assert(!auditd_is_selinux_context("u:r:foo:s0:c0:c1"));
    assert(!auditd_is_selinux_context("u:r:foo:s0-s1-s2"));
    assert(!auditd_is_selinux_context("u:r:foo:s0,x1"));

    /* 2. High-volume real-device non-denial noise exposed once hilog -e is removed */
    const char *must_reject[] = {
        "12-02 00:36:55.840   485   524 W C01800/samgr/SAMGR: CheckCondition:persist.llm.moe.battery_wait, value:true not pass",
        "12-02 00:36:55.840   485   524 W C01800/samgr/SAMGR: CheckCondition:usual.event.SCREEN_OFF, value:0 not pass",
        "11-25 08:05:53.157   455   481 I C01800/samgr/SAMGR: CheckSaIsImmediatelyRecycle is false",
        "11-25 18:50:41.850   444   892 I C01800/samgr/SAMGR: CheckEventUsedLocked name:loopevent,value:1800",
        "11-24 07:33:09.581   452   480 I C01800/samgr/SAMGR: Scheduler proc:dlp_permission_service kill pid:3548,3019_0_0ms",
        "11-25 08:05:44.484 12321 12321 I C05A05/com.huawei.hmos.settings/SecCompEnhanceClient: [RegisterCheckCallback]Register secComp: sessionId=3293707001, seqNum=******912.",
        "11-25 18:50:17.278   445   524 I C02C03/PARAM_WATCHER: ProcessParameterChange key:accesstoken.permission.sec.comp.status pid:634",
        "11-23 16:44:27.749 11898 11898 I C05A03/com.huawei.hmos.settings/Selinux: Hap setcon finish, context for com.huawei.hmos.settings is relabeled to u:r:settings_hap:s0",
        "12-02 16:19:27.895  2042  2042 E C05A03/installs/Selinux: Read /version/etc/selinux/product_config failed, errno: No such file or directory",
        "12-02 16:21:15.991   477  2479 E C02DA0/hiview/NativeLeakInfo: GetFakePss: get fake pss failed, process: dijun_selinux_auditd:573",
        "11-28 19:24:55.306   492   514 D C01800/samgr/SA_SELINUX: GetServiceCheck callingSid:u:r:user_auth_host:s0,SA:5100,ret:suc,spend:0ms",
        "12-04 08:00:00.100   478   765 E C01800/samgr/SAMGR: StartAbility interface token check failed",
        "12-04 08:00:00.110   493   497 I C02510/hdf_devmgr: the hdf_devmgr need not to stop automatically started host audio_host",
        "12-04 08:00:00.120  1200  1200 E C01400/render_service: vsync detail=ok CheckFrame skip=0",
        "12-04 08:00:00.130  1200  1200 E C01400/other: access denied by app acl (unrelated component)",
        "12-04 08:00:00.140  1377  1377 I C02B2B/av_codec_service: libavc: decoder init ok",
        "12-04 08:00:00.150  1377  1377 I C02B2B/av_codec_service: codec_AVC: profile=main",
        "12-04 08:00:00.160  1377  1377 I C02B2B/av_codec_service: mime=video/avc: profile=high level=41",
        "12-04 08:00:00.170  1377  1377 I C02B2B/codec/avc: decoder init ok",
        "12-04 08:00:00.180  1377  1377 I C02B2B/av_codec_service: omx.h264-avc: flush done",
        "12-04 08:00:00.190  1377  1377 I C02B2B/av_codec_service: avc: fps=60 bitrate=14M",
        "12-04 08:00:00.200 18066 18066 I C05A05/security_component_service/SecCompService: [GrantTempPermission]Grant paste permission, scid = 1.",
        "12-04 08:00:00.210 18066 18066 I C05A05/security_component_service/SecCompService: [RevokeTempPermission]revoke save permission after 5000 ms",
        "12-04 08:00:00.220 18066 18066 I C05A05/security_component_service/SecCompService: [Update]tokenId: 12345 current permission apply counts is: 1.",
        "12-04 08:00:00.230 18066 18066 I C05A05/security_component_service/SecCompService: [Grant]grant permission res: 0, permission: ohos.permission.PASTEBOARD, tokenId:12345",
        "12-04 08:00:00.240   493   497 I C02510/hdf_devmgr: permission granted for service=audio_service",
        "12-04 08:00:00.250   490   490 I C05A03/samgr/Selinux: avc:  granted  { get } for service=180 scontext=u:r:ui_service:s0 tclass=samgr_class",
    };

    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_r3_prefilter.jsonl", wd);
    FILE *lfp = fopen(lp, "we");
    assert(lfp != NULL);
    struct auditd_state st;
    auditd_state_init(&st);

    for (size_t i = 0; i < sizeof(must_reject) / sizeof(must_reject[0]); ++i) {
        assert(auditd_hilog_line_may_match(must_reject[i], strlen(must_reject[i])) == false);
        auditd_process_hilog_line(&st, must_reject[i], lfp);
    }
    assert(st.userspace_avc_written == 0ULL);

    /* 3. All 4 userspace enforcement points, tag-only SecComp/hdf_devmgr, real hdf_devmgr
     *    "[selinux] ... haven't ... permission", uppercase AVC:/DENIED/SELINUX/PERMISSION */
    const char *must_capture[] = {
        "12-04 11:16:32.827   478   765 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1",
        "12-04 11:16:34.103   481  1230 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=nnrt_device_service sid=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 scontext=o:r:normal_hap:s0:x61,x334,x512,x868,x1024 tcontext=u:object_r:hdf_socslt_service:s0 tclass=hdf_devmgr_class permissive=1",
        "12-04 11:27:10.089   478  2351 E C05A03/samgr/Selinux: avc:  denied  { get } for service=5100 sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:sa_device_service_manager:s0 tclass=samgr_class permissive=1",
        "12-04 11:27:10.090   481  1218 E C05A03/hdf_devmgr/Selinux: avc:  denied  { get } for service=codec_image_service sid=u:r:snapshot_display:s0 scontext=u:r:snapshot_display:s0 tcontext=u:object_r:hdf_codec_image_service:s0 tclass=hdf_devmgr_class permissive=1",
        "12-04 08:00:01.000   478   765 E C01800/samgr: GetSystemAbilityInner selinux permission denied! SA:180,callSid:u:r:ui_service:s0",
        "12-04 08:00:01.010   478   765 E C01800/samgr: GetLocalSystemAbilityProxyInner permission denied! CallSid:o:r:normal_hap:s0:x99",
        "12-04 08:00:01.020   481   497 E C02510/hdf_devmgr: [selinux] client 123 haven't \"get service\" permission to camera_service",
        "12-04 08:00:01.030   481   497 E C02500/hdf_devmgr: access denied for service=tag_only_hdf_1",
        "12-04 08:00:01.040   481   497 E C02500/hdf_devmgr: DENIED for service=tag_only_hdf_2",
        "12-04 08:00:01.050   481   497 E C02500/hdf_devmgr: missing permission for service=tag_only_hdf_3",
        "12-04 08:00:01.060   600   600 E C05a02/SecComp: access denied for token=tag_only_sc_1",
        "12-04 08:00:01.070   600   600 E C05a02/SecComp: Permission check failed for token=tag_only_sc_2",
        "12-04 08:00:01.080   600   600 E C05a02/SecComp: CheckVerify failed for token=tag_only_sc_3",
        "12-04 08:00:01.090   600   600 I C05a02/SecComp: CheckAccess rejected for token=tag_only_sc_info",
        "12-04 08:00:01.100     1     1 E C02c02/PARAM: avc:  denied  { set } for parameter=persist.dijun.r3 pid=10 scontext=u:r:sh:s0 tcontext=u:object_r:default_param:s0 tclass=parameter_service permissive=1",
        "12-04 08:00:01.110   490   490 E C05A03/SELINUX:AVC: DENIED { read } for service=upper_avc_svc sid=u:r:ui_service:s0 tcontext=u:object_r:sa_upper:s0 tclass=samgr_class",
        "12-04 08:00:01.120   490   490 E C05A03/SELINUX: PERMISSION refused for custom_op",
        "12-04 08:00:01.130   478   514 E C01800/samgr/SA_SELINUX: GetServiceCheck callingSid:u:r:user_auth_host:s0,SA:5100,ret:fail,spend:1ms",
        "12-04 08:00:01.135   478   514 E C01800/samgr/SA_SELINUX: ListServiceCheck callingSid:u:r:user_auth_host:s0,ret:fail,spend:1ms",
        "12-04 08:00:01.136   478   514 E C01800/samgr/SA_SELINUX: ListServiceCheck callingSid:o:r:normal_hap:s0:x61,x334,ret:fail,spend:2ms",
        "12-04 08:00:01.136   478   514 E C01800/samgr/SA_SELINUX: ListServiceCheck callingSid:o:r:normal_hap:s0:c0,c5-s0:c0.c1023,ret:fail,spend:3ms",
        "12-04 08:00:01.137   478   514 E C01800/samgr: GetServiceCheck callingSid:u:r:ui_service:s0,SA:180,ret:fail,spend:1ms",
        "12-04 08:00:01.138 18066 18066 E C05A05/security_component_service/SecCompService: [Verify]enhance check failed",
        "12-04 08:00:01.139 18066 18066 E C05A05/security_component_service/SecCompService: [Verify]This hap has no permissions to save files.",
        "12-04 08:00:01.140   490   490 E C05A03/samgr/Selinux: note=video/avc: avc: denied { get } for service=after_libavc sid=u:r:ui_service:s0 tcontext=u:object_r:sa_la:s0 tclass=samgr_class",
    };
    size_t n_cap = sizeof(must_capture) / sizeof(must_capture[0]);
    for (size_t i = 0; i < n_cap; ++i) {
        assert(auditd_hilog_line_may_match(must_capture[i], strlen(must_capture[i])) == true);
        auditd_process_hilog_line(&st, must_capture[i], lfp);
    }
    assert(st.userspace_avc_written == (uint64_t)n_cap);
    fclose(lfp);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"enforcement_point\":\"hdf_devmgr\"") != NULL);
    assert(strstr(txt, "\"service\":\"tag_only_hdf_1\"") != NULL);
    assert(strstr(txt, "\"service\":\"tag_only_hdf_2\"") != NULL);
    assert(strstr(txt, "\"service\":\"tag_only_hdf_3\"") != NULL);
    assert(strstr(txt, "haven't \\\"get service\\\" permission to camera_service") != NULL);
    assert(strstr(txt, "tag_only_sc_1") != NULL);
    assert(strstr(txt, "tag_only_sc_2") != NULL);
    assert(strstr(txt, "tag_only_sc_3") != NULL);
    assert(strstr(txt, "tag_only_sc_info") != NULL);
    assert(strstr(txt, "\"service\":\"upper_avc_svc\"") != NULL);
    assert(strstr(txt, "\"perms\":\"read\",\"service\":\"upper_avc_svc\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"userspace_selinux\"") != NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:normal_hap:s0:x99\"") != NULL);
    assert(strstr(txt, "\"service\":\"persist.dijun.r3\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:user_auth_host:s0\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"5100\",\"msg\":\"GetServiceCheck callingSid:u:r:user_auth_host:s0,SA:5100,ret:fail") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:user_auth_host:s0\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"\",\"msg\":\"ListServiceCheck callingSid:u:r:user_auth_host:s0,ret:fail,spend:1ms\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"o:r:normal_hap:s0:x61,x334\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"\",\"msg\":\"ListServiceCheck callingSid:o:r:normal_hap:s0:x61,x334,ret:fail,spend:2ms\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"o:r:normal_hap:s0:c0,c5-s0:c0.c1023\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"\",\"msg\":\"ListServiceCheck callingSid:o:r:normal_hap:s0:c0,c5-s0:c0.c1023,ret:fail,spend:3ms\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"samgr_service_check\",\"scontext\":\"u:r:ui_service:s0\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"180\",\"msg\":\"GetServiceCheck callingSid:u:r:ui_service:s0,SA:180,ret:fail,spend:1ms\"") != NULL);
    assert(strstr(txt, "\"enforcement_point\":\"security_component\",\"scontext\":\"\",\"tcontext\":\"\",\"tclass\":\"\",\"perms\":\"\",\"service\":\"\",\"msg\":\"[Verify]enhance check failed\"") != NULL);
    assert(strstr(txt, "This hap has no permissions to save files.") != NULL);
    assert(strstr(txt, "\"perms\":\"get\",\"service\":\"after_libavc\"") != NULL);
    free(txt);
    auditd_state_destroy(&st);
    (void)unlink(lp);

    /* 4. Zero-copy fast-path boundary: 4608B line ending in '\r' before '\n' truncates identically
     *    to slow path; 4609B line with 2 embedded NULs fits cleanly without dropping tail. */
    char lp2[640];
    snprintf(lp2, sizeof(lp2), "%s/t_r3_fastpath.jsonl", wd);
    lfp = fopen(lp2, "we");
    assert(lfp != NULL);
    auditd_state_init(&st);
    struct audit_hilog_stream hs;
    auditd_hilog_stream_init(&hs);

    size_t n4609 = AUDITD_HILOG_LINE_BUF_SIZE + 1U;
    char *nul_fit = (char *)malloc(n4609 + 2U);
    assert(nul_fit != NULL);
    const char *npfx = "12-04 08:01:00.000 1 1 E C05A03/samgr/Selinux: avc: denied { get } for service=nulfit ";
    const char *nsfx = " sid=o:r:nulfit_dom:s0 tcontext=u:object_r:sa_nf:s0 tclass=samgr_class";
    size_t npfx_l = strlen(npfx), nsfx_l = strlen(nsfx);
    size_t npad = (AUDITD_HILOG_LINE_BUF_SIZE - 1U) - npfx_l - nsfx_l;
    size_t pos = 0U;
    memcpy(nul_fit + pos, npfx, npfx_l); pos += npfx_l;
    nul_fit[pos++] = '\0';
    memset(nul_fit + pos, 'B', npad); pos += npad;
    nul_fit[pos++] = '\0';
    memcpy(nul_fit + pos, nsfx, nsfx_l); pos += nsfx_l;
    nul_fit[pos++] = '\n';
    assert(pos == n4609 + 1U);
    auditd_hilog_stream_feed_bytes(&hs, &st, nul_fit, pos, lfp);
    free(nul_fit);
    assert(!hs.skip_long_line);
    assert(st.userspace_avc_written == 1ULL);

    /* Exact 4608B line with '\r' at index 4607 before '\n' truncates safely without desync */
    size_t n4608 = AUDITD_HILOG_LINE_BUF_SIZE;
    char *cr4608 = (char *)malloc(n4608 + 2U);
    assert(cr4608 != NULL);
    const char *cpfx = "12-04 08:01:00.500 1 1 E C05A03/samgr/Selinux: avc: denied { get } for service=cr4608 sid=u:r:cr_dom:s0 tcontext=u:object_r:sa_cr:s0 tclass=samgr_class p=";
    size_t cpfx_l = strlen(cpfx);
    memcpy(cr4608, cpfx, cpfx_l);
    memset(cr4608 + cpfx_l, 'C', (n4608 - 1U) - cpfx_l);
    cr4608[n4608 - 1U] = '\r';
    cr4608[n4608] = '\n';
    auditd_hilog_stream_feed_bytes(&hs, &st, cr4608, n4608 + 1U, lfp);
    free(cr4608);
    assert(!hs.skip_long_line);
    assert(st.userspace_avc_written == 2ULL);

    /* Adversarial 32 KiB NUL flood (no O(n^2) rescan) followed by real AVC */
    char *nul_flood = (char *)calloc(32768U + 2U, 1U);
    assert(nul_flood != NULL);
    auditd_hilog_stream_feed_bytes(&hs, &st, nul_flood, 32768U, lfp); /* no '\n' */
    nul_flood[32768U] = '\n';
    auditd_hilog_stream_feed_bytes(&hs, &st, nul_flood, 32769U, lfp); /* 32KiB NUL + '\n' */
    free(nul_flood);
    assert(hs.line_len == 0U && !hs.skip_long_line);
    assert(st.userspace_avc_written == 2ULL);

    /* 5. Bounded shutdown read cap (<= max_bytes even with 32 KiB rbuf) + >96 KiB multi-read burst */
    int pfd[2] = { -1, -1 };
    assert(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);
    char chunk[16384];
    memset(chunk, 'x', sizeof(chunk));
    int _psz = fcntl(pfd[1], F_GETPIPE_SZ);
    size_t _send_n = (_psz >= 8192 && (size_t)_psz < sizeof(chunk)) ? (size_t)_psz : sizeof(chunk);
    chunk[_send_n - 1U] = '\n';
    ssize_t wr1 = write(pfd[1], chunk, _send_n);
    assert(wr1 == (ssize_t)_send_n && _send_n >= 8192U);
    hs.fd = pfd[0];
    bool beof = false;
    size_t drained = auditd_hilog_stream_read_bounded(&hs, &st, lfp, 64U, 4096U, &beof);
    assert(drained == 4096U);
    assert(!beof);
    close(pfd[0]);
    close(pfd[1]);
    hs.fd = -1;
    hs.line_len = 0U;
    hs.skip_long_line = false;

    /* Live bare-stream child producing >96 KiB (>3x 32 KiB rbuf) of mixed noise + 2 AVCs */
    char burst_sh[640], burst_argv[640];
    snprintf(burst_sh, sizeof(burst_sh), "%s/mock_r3_burst.sh", wd);
    snprintf(burst_argv, sizeof(burst_argv), "%s/mock_r3_burst_argv.txt", wd);
    FILE *bsf = fopen(burst_sh, "we");
    assert(bsf != NULL);
    fprintf(bsf,
            "#!/bin/sh\n"
            "printf 'ARGV0=%%s ARGC=%%d\\n' \"$0\" \"$#\" > '%s'\n"
            "python3 -B -c '\n"
            "import sys\n"
            "sys.stdout.write(\"12-04 08:02:00.001 478 765 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1\\n\")\n"
            "noise = \"12-04 08:02:00.002 485 524 W C01800/samgr/SAMGR: CheckCondition:usual.event.SCREEN_OFF, value:0 not pass\\n\"\n"
            "sys.stdout.write(noise * 1200)\n"
            "sys.stdout.write(\"12-04 08:02:00.099 600 600 E C05a02/SecComp: access denied burst_tail_marker\\n\")\n"
            "sys.stdout.flush()\n"
            "'\n",
            burst_argv);
    fclose(bsf);
    assert(chmod(burst_sh, 0755) == 0);

    assert(auditd_hilog_stream_start(&hs, burst_sh, 500ULL, NULL) == true);
    bool burst_eof = false;
    size_t burst_bytes = 0U;
    for (int i = 0; i < 200 && !burst_eof; ++i) {
        struct pollfd p = { hs.fd, POLLIN, 0 };
        (void)poll(&p, 1, 50);
        burst_bytes += auditd_hilog_stream_read(&hs, &st, lfp, &burst_eof);
    }
    assert(burst_eof);
    assert(burst_bytes > 96U * 1024U);
    auditd_hilog_stream_flush_eof(&hs, &st, lfp);
    int bwst = -1;
    auditd_hilog_stream_stop(&hs, false, &bwst);
    assert(WIFEXITED(bwst) && WEXITSTATUS(bwst) == 0);
    assert(st.userspace_avc_written == 4ULL); /* nulfit + cr4608 + ui_service + burst_tail_marker; 1200 CheckCondition dropped */
    fclose(lfp);

    char *bargv = read_all_file(burst_argv, NULL);
    assert(strstr(bargv, "ARGC=4\n") != NULL);
    free(bargv);

    txt = read_all_file(lp2, NULL);
    assert(strstr(txt, "\"scontext\":\"o:r:nulfit_dom:s0\"") != NULL);
    assert(strstr(txt, "\"service\":\"cr4608\"") != NULL);
    assert(strstr(txt, "\"service\":\"180\"") != NULL);
    assert(strstr(txt, "burst_tail_marker") != NULL);
    assert(strstr(txt, "CheckCondition") == NULL);
    free(txt);

    auditd_state_destroy(&st);
    (void)unlink(burst_sh);
    (void)unlink(burst_argv);
    (void)unlink(lp2);
}

static void test_r3_filesystem_associate_resolved_path(const char *wd)
{
    char lp[640];
    snprintf(lp, sizeof(lp), "%s/t_r3_fs_assoc.jsonl", wd);
    FILE *fp = fopen(lp, "we");
    assert(fp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    setup_sample_inodes(&st);

    /* 1. Exact L10 & L13 pattern from p6_selinux_audit_latest.jsonl: early-boot tmpfs
     *    filesystem { associate } where OHOS /dev/__parameters__/ dentry name is SELinux context.
     *    Must emit resolved_path="" (not bare context string) and keep both rows distinct. */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.104:8): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:atcmdserver_writable_param:s0\" dev=\"tmpfs\" ino=154 scontext=u:object_r:atcmdserver_writable_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 100ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.104:11): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:thp_extra_param:s0\" dev=\"tmpfs\" ino=159 scontext=u:object_r:thp_extra_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 101ULL);

    /* 2. MCS context and hex-encoded context ("u:object_r:hex_param:s0") on tclass=filesystem */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.105:12): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"o:object_r:mcs_param:s0:x61,x334\" dev=\"tmpfs\" ino=160 scontext=o:object_r:mcs_param:s0:x61,x334 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 102ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.105:13): avc:  denied  { associate } for  pid=1 comm=\"init\" name=753A6F626A6563745F723A6865785F706172616D3A7330 dev=\"tmpfs\" ino=161 scontext=u:object_r:hex_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 103ULL);

    /* 3. filesystem associate WITH matching full 1302 PATH MUST resolve to the real full path */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.200:20): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:atcmdserver_writable_param:s0\" dev=\"tmpfs\" ino=154 scontext=u:object_r:atcmdserver_writable_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 200ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.200:20): arch=c00000b7 syscall=5 items=1 comm=\"init\"",
        fp, 201ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.200:20): item=0 name=\"/dev/__parameters__/u:object_r:atcmdserver_writable_param:s0\" inode=154 dev=00:0f",
        fp, 202ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.200:20):", fp, 203ULL);

    /* 4. Relative context 1302 item with matching inode must NOT shadow a later full 1302 PATH */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.210:21): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:shadow_param:s0\" dev=\"tmpfs\" ino=170 scontext=u:object_r:shadow_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 210ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.210:21): arch=c00000b7 syscall=5 items=2 comm=\"init\"",
        fp, 211ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.210:21): item=0 name=\"u:object_r:shadow_param:s0\" inode=170 dev=00:0f",
        fp, 212ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.210:21): item=1 name=\"/dev/__parameters__/u:object_r:shadow_param:s0\"",
        fp, 213ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.210:21):", fp, 214ULL);

    /* 5. Unrelated 1302 PATH must NOT leak when bare context name is suppressed */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.220:22): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:unmatched_param:s0\" dev=\"tmpfs\" ino=171 scontext=u:object_r:unmatched_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 220ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.220:22): arch=c00000b7 syscall=5 items=1 comm=\"init\"",
        fp, 221ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.220:22): item=0 name=\"/dev/unrelated_dir\" inode=999 dev=00:0f",
        fp, 222ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.220:22):", fp, 223ULL);

    /* 6. Empty AVC name + bare context meta->path fallback suppressed */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.230:23): avc:  denied  { associate } for  pid=1 comm=\"init\" dev=\"tmpfs\" ino=172 scontext=u:object_r:meta_only_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 230ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.230:23): arch=c00000b7 syscall=5 items=1 comm=\"init\"",
        fp, 231ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.230:23): item=0 name=\"u:object_r:meta_only_param:s0\"",
        fp, 232ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.230:23):", fp, 233ULL);

    /* 7. >8 type=1302 items where 9th item (meta->path) matches bare context basename */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.240:24): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:ninth_param:s0\" dev=\"tmpfs\" ino=173 scontext=u:object_r:ninth_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 240ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.240:24): arch=c00000b7 syscall=5 items=9 comm=\"init\"",
        fp, 241ULL);
    for (int k = 0; k < 8; ++k) {
        char pl[256];
        snprintf(pl, sizeof(pl),
                 "audit: type=1302 audit(1796354174.240:24): item=%d name=\"/dev/pad_%d\" inode=%d",
                 k, k, 900 + k);
        auditd_process_kmsg_line_at(&st, pl, fp, 242ULL);
    }
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.240:24): item=8 name=\"/dev/__parameters__/u:object_r:ninth_param:s0\" inode=173",
        fp, 243ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.240:24):", fp, 244ULL);

    /* 8. Legitimate filesystem paths & inode-map hit preserved (L93 "/", normal tmp filename, dm-1) */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354537.749:39421): avc:  denied  { getattr } for  pid=7260 comm=\"exe\" name=\"/\" dev=\"erofs\" ino=37 scontext=u:r:dijun_sidecar_bridge:s0 tcontext=u:object_r:labeledfs:s0 tclass=filesystem permissive=1",
        fp, 300ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354537.750:39422): avc:  denied  { associate } for  pid=8351 comm=\"dijun_sec_fp_br\" name=\"b51fcc76.mthw.tmp.8351\" dev=\"sdc86\" ino=555 scontext=u:object_r:fp_file:s0 tcontext=u:object_r:labeledfs:s0 tclass=filesystem permissive=1",
        fp, 301ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354537.751:39423): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:dm_param:s0\" dev=\"dm-1\" ino=446 scontext=u:object_r:dm_param:s0 tcontext=u:object_r:labeledfs:s0 tclass=filesystem permissive=1",
        fp, 302ULL);

    /* 9. tclass=file on /dev/__parameters__/ retains genuine dentry basename & full path (L9/L23) */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.104:7): avc:  denied  { relabelto } for  pid=1 comm=\"init\" name=\"u:object_r:atcmdserver_writable_param:s0\" dev=\"tmpfs\" ino=154 scontext=u:r:init:s0 tcontext=u:object_r:atcmdserver_writable_param:s0 tclass=file permissive=1",
        fp, 303ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354205.272:16873): avc:  denied  { open } for  pid=200 comm=\"param\" path=\"/dev/__parameters__/u:object_r:bootanimiation_optimizing_param:s0\" dev=\"tmpfs\" ino=107 scontext=u:r:sh:s0 tcontext=u:object_r:bootanimiation_optimizing_param:s0 tclass=file permissive=1",
        fp, 304ULL);

    /* 10. Contradicting explicit 1302 inode must NOT match basename; suppressed empty-name 1302
     *     bare context must NOT fall through to leak an unrelated meta->path (different inode). */
    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.250:25): avc:  denied  { associate } for  pid=1 comm=\"init\" name=\"u:object_r:wrong_ino_param:s0\" dev=\"tmpfs\" ino=174 scontext=u:object_r:wrong_ino_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 305ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.250:25): arch=c00000b7 syscall=5 items=1 comm=\"init\"",
        fp, 306ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.250:25): item=0 name=\"/tmp/u:object_r:wrong_ino_param:s0\" inode=999 dev=00:0f",
        fp, 307ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.250:25):", fp, 308ULL);

    auditd_process_kmsg_line_at(&st,
        "audit: type=1400 audit(1796354174.260:26): avc:  denied  { associate } for  pid=1 comm=\"init\" dev=\"tmpfs\" ino=175 scontext=u:object_r:suppressed_ino_param:s0 tcontext=u:object_r:tmpfs:s0 tclass=filesystem permissive=1",
        fp, 309ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1300 audit(1796354174.260:26): arch=c00000b7 syscall=5 items=2 comm=\"init\"",
        fp, 310ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.260:26): item=0 name=\"u:object_r:suppressed_ino_param:s0\" inode=175 dev=00:0f",
        fp, 311ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1302 audit(1796354174.260:26): item=1 name=\"/dev/other_unrelated\" inode=888 dev=00:0f",
        fp, 312ULL);
    auditd_process_kmsg_line_at(&st,
        "audit: type=1320 audit(1796354174.260:26):", fp, 313ULL);

    auditd_flush_all_serials(&st, fp);
    assert(st.kernel_avc_written == 16ULL);
    fclose(fp);
    auditd_state_destroy(&st);

    char *txt = read_all_file(lp, NULL);
    assert(strstr(txt, "\"serial\":\"1796354174.104:8\",\"scontext\":\"u:object_r:atcmdserver_writable_param:s0\",\"tcontext\":\"u:object_r:tmpfs:s0\",\"tclass\":\"filesystem\",\"perms\":\"associate\",\"comm\":\"init\",\"dev\":\"tmpfs\",\"ino\":154,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "\"serial\":\"1796354174.104:11\",\"scontext\":\"u:object_r:thp_extra_param:s0\",\"tcontext\":\"u:object_r:tmpfs:s0\",\"tclass\":\"filesystem\",\"perms\":\"associate\",\"comm\":\"init\",\"dev\":\"tmpfs\",\"ino\":159,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "\"serial\":\"1796354174.105:12\"") != NULL);
    assert(strstr(txt, "\"ino\":160,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "\"ino\":161,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "\"serial\":\"1796354174.200:20\"") != NULL);
    assert(strstr(txt, "\"ino\":154,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"/dev/__parameters__/u:object_r:atcmdserver_writable_param:s0\"") != NULL);
    assert(strstr(txt, "\"ino\":170,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"/dev/__parameters__/u:object_r:shadow_param:s0\"") != NULL);
    assert(strstr(txt, "\"ino\":171,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "unrelated_dir") == NULL);
    assert(strstr(txt, "\"ino\":172,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "\"ino\":173,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"/dev/__parameters__/u:object_r:ninth_param:s0\"") != NULL);
    assert(strstr(txt, "\"ino\":174,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "wrong_ino_param:s0\"") != NULL);
    assert(strstr(txt, "/tmp/u:object_r:wrong_ino_param:s0") == NULL);
    assert(strstr(txt, "\"ino\":175,\"syscall\":5,\"ioctlcmd\":\"\",\"resolved_path\":\"\"") != NULL);
    assert(strstr(txt, "other_unrelated") == NULL);
    assert(strstr(txt, "\"serial\":\"1796354537.749:39421\"") != NULL);
    assert(strstr(txt, "\"ino\":37,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"/\"") != NULL);
    assert(strstr(txt, "\"ino\":555,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"b51fcc76.mthw.tmp.8351\"") != NULL);
    assert(strstr(txt, "\"dev\":\"dm-1\",\"ino\":446,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"/vendor/bin/dijun_fod_touch_bridge\"") != NULL);
    assert(strstr(txt, "\"serial\":\"1796354174.104:7\"") != NULL);
    assert(strstr(txt, "\"tclass\":\"file\",\"perms\":\"relabelto\",\"comm\":\"init\",\"dev\":\"tmpfs\",\"ino\":154,\"syscall\":-1,\"ioctlcmd\":\"\",\"resolved_path\":\"u:object_r:atcmdserver_writable_param:s0\"") != NULL);
    assert(strstr(txt, "\"resolved_path\":\"/dev/__parameters__/u:object_r:bootanimiation_optimizing_param:s0\"") != NULL);
    free(txt);
    (void)unlink(lp);
}

static bool sim_hilogd_condition_match(uint8_t log_type, uint32_t raw_domain,
                                       uint16_t filter_types, const uint32_t *domains, uint8_t dcnt)
{
    /* Exact mirror of hilogd:0x3452c ConditionMatch() from system_b_mod02_fit.img:
     *   - type bitmask check (app=0, init=1, core=3, kmsg=4, only_prerelease=5)
     *   - w9 = (type == 0) ? (domain & 0xffffff) : (0x0d000000 | (domain & 0xffffff))
     *   - domain match: w9 == fd || (((~fd) & 0xff) == 0 && (fd ^ w9) <= 0xff) */
    if (((filter_types >> log_type) & 1U) == 0U) return false;
    if (dcnt == 0U) return true;
    uint32_t w9 = (log_type == 0U) ? (raw_domain & 0x00FFFFFFU)
                                   : (0x0D000000U | (raw_domain & 0x00FFFFFFU));
    for (uint8_t i = 0U; i < dcnt; ++i) {
        uint32_t fd = domains[i];
        if (w9 == fd) return true;
        if (((~fd) & 0xFFU) == 0U && ((fd ^ w9) <= 0xFFU)) return true;
    }
    return false;
}

static void test_r4_server_filter_and_fallback(const char *wd)
{
    /* 1. Static validation of AUDITD_HILOG_SERVER_TYPES & AUDITD_HILOG_SERVER_DOMAINS against
     *    hilog:0xf368 / hilogd:0x2a5e8 limits (<= 5 domains, [0x0D000000, 0x0D0FFFFF]). */
    assert(strcmp(AUDITD_HILOG_SERVER_TYPES, "core,init") == 0);
    uint32_t parsed_doms[8];
    uint8_t dcnt = 0U;
    char dcopy[128];
    snprintf(dcopy, sizeof(dcopy), "%s", AUDITD_HILOG_SERVER_DOMAINS);
    char *tok = dcopy;
    while (tok && *tok) {
        char *comma = strchr(tok, ',');
        if (comma) *comma = '\0';
        assert(dcnt < 8U);
        assert(tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'));
        errno = 0;
        char *ep = NULL;
        unsigned long v = strtoul(tok, &ep, 16);
        assert(errno == 0 && ep > tok + 2 && *ep == '\0');
        assert(v <= 0xFFFFFFFFUL);
        assert(((uint32_t)v & 0xFFF00000U) == 0x0D000000U); /* hilog:0xf3bc..0xf3c4 OS range */
        for (uint8_t j = 0U; j < dcnt; ++j) {
            assert(parsed_doms[j] != (uint32_t)v);
        }
        parsed_doms[dcnt++] = (uint32_t)v;
        tok = comma ? (comma + 1) : NULL;
    }
    assert(dcnt == 5U); /* exact hilogd max 5 slots */

    /* 2. Exact hilogd:0x3452c ConditionMatch() coverage across all 5 enforcement-point classes */
    const uint16_t ft = (uint16_t)((1U << 3) | (1U << 1)); /* core | init = 0x000A */
    assert(sim_hilogd_condition_match(3U, 0x05A03U, ft, parsed_doms, dcnt)); /* C05A03 Selinux */
    assert(sim_hilogd_condition_match(3U, 0x01800U, ft, parsed_doms, dcnt)); /* C01800 SAMGR */
    assert(sim_hilogd_condition_match(3U, 0x02510U, ft, parsed_doms, dcnt)); /* C02510 hdf_devmgr */
    assert(sim_hilogd_condition_match(1U, 0x02C01U, ft, parsed_doms, dcnt)); /* I02C01 init (LOG_INIT) */
    assert(sim_hilogd_condition_match(3U, 0x02C01U, ft, parsed_doms, dcnt)); /* C02C01 init (LOG_CORE) */
    assert(sim_hilogd_condition_match(3U, 0x02C02U, ft, parsed_doms, dcnt)); /* C02C02 PARAM */
    assert(sim_hilogd_condition_match(3U, 0x02C03U, ft, parsed_doms, dcnt)); /* C02C03 PARAM_WATCHER */
    assert(sim_hilogd_condition_match(3U, 0x02C0BU, ft, parsed_doms, dcnt)); /* C02C0B BEGET */
    assert(sim_hilogd_condition_match(3U, 0x02C11U, ft, parsed_doms, dcnt)); /* C02C11 APPSPAWN */
    assert(sim_hilogd_condition_match(3U, 0x02C00U, ft, parsed_doms, dcnt)); /* wildcard low bound */
    assert(sim_hilogd_condition_match(3U, 0x02CFFU, ft, parsed_doms, dcnt)); /* wildcard high bound */
    assert(sim_hilogd_condition_match(3U, 0x05A05U, ft, parsed_doms, dcnt)); /* C05A05 SecComp* */
    /* Negative checks: wrong log type or out-of-scope domain */
    assert(!sim_hilogd_condition_match(0U, 0x05A03U, ft, parsed_doms, dcnt)); /* LOG_APP rejected */
    assert(!sim_hilogd_condition_match(0U, 0x02C01U, ft, parsed_doms, dcnt)); /* LOG_APP even matching 0x2Cxx */
    assert(!sim_hilogd_condition_match(4U, 0x05A03U, ft, parsed_doms, dcnt)); /* LOG_KMSG rejected */
    assert(!sim_hilogd_condition_match(5U, 0x05A03U, ft, parsed_doms, dcnt)); /* LOG_ONLY_PRERELEASE rejected */
    assert(!sim_hilogd_condition_match(3U, 0x02D00U, ft, parsed_doms, dcnt)); /* outside 0xD002CFF */
    assert(!sim_hilogd_condition_match(3U, 0x02B2BU, ft, parsed_doms, dcnt)); /* av_codec dropped */
    assert(!sim_hilogd_condition_match(3U, 0x05A01U, ft, parsed_doms, dcnt)); /* unrelated 0x5Axx dropped */
    assert(!sim_hilogd_condition_match(3U, 0x01406U, ft, parsed_doms, dcnt)); /* render_service dropped */

    /* Verify realistic lines from all 5 donor enforcement points pass both ConditionMatch & in-process pipeline */
    struct {
        uint8_t type;
        uint32_t dom;
        const char *line;
        const char *expect_ep;
    } ep_cases[] = {
        { 3U, 0x05A03U,
          "12-04 07:50:00.595   490  1003 E C05A03/samgr/Selinux: avc:  denied  { get } for service=180 sid=u:r:ui_service:s0 scontext=u:r:ui_service:s0 tcontext=u:object_r:sa_foundation_abilityms:s0 tclass=samgr_class permissive=1",
          "samgr_service_check" },
        { 3U, 0x01800U,
          "11-29 19:15:10.313   489   524 E C01800/samgr/SAMGR: LoadSystemAbilityInner selinux permission denied! SA:6501,callSid:u:r:system_core_hap:s0",
          "samgr_service_check" },
        { 3U, 0x02510U,
          "12-04 08:10:00.100   493   497 E C02510/hdf_devmgr/devsvc_manager_stub: [selinux] demo_svc 493 haven't \"get\" permission",
          "hdf_devmgr" },
        { 3U, 0x02510U,
          "12-04 08:10:00.150   493   497 E C02510/devsvc_manager_stub: [selinux] noproc_svc 493 haven't \"get service\" permission to sensor_service",
          "hdf_devmgr" },
        { 1U, 0x02C01U,
          "12-04 00:00:01.010     1     1 E I02C01/Init: [init_cmds.c:410]SelinuxCheckParam failed for parameter_service label",
          "param_service" },
        { 3U, 0x02C02U,
          "12-04 08:10:00.200     1     1 E C02C02/init/PARAM: parameter_service permission denied key=persist.dijun.test",
          "param_service" },
        { 3U, 0x02C03U,
          "12-04 08:10:00.250   488   501 E C02C03/param_watcher/PARAM_WATCHER: watch parameter permission denied key=const.secure",
          "param_service" },
        { 3U, 0x05A05U,
          "12-04 08:10:00.300   610   611 E C05A05/security_component_service/SecCompPermManager: verify permission denied for caller",
          "security_component" },
    };
    char ep_lp[640];
    snprintf(ep_lp, sizeof(ep_lp), "%s/t_r4_ep.jsonl", wd);
    FILE *ep_fp = fopen(ep_lp, "we");
    assert(ep_fp != NULL);
    struct auditd_state ep_st;
    auditd_state_init(&ep_st);
    for (size_t i = 0; i < sizeof(ep_cases) / sizeof(ep_cases[0]); ++i) {
        assert(sim_hilogd_condition_match(ep_cases[i].type, ep_cases[i].dom, ft, parsed_doms, dcnt));
        assert(auditd_hilog_line_may_match(ep_cases[i].line, strlen(ep_cases[i].line)));
        auditd_process_hilog_line(&ep_st, ep_cases[i].line, ep_fp);
    }
    fclose(ep_fp);
    assert(ep_st.userspace_avc_written == (uint64_t)(sizeof(ep_cases) / sizeof(ep_cases[0])));
    char *ep_txt = read_all_file(ep_lp, NULL);
    assert(strstr(ep_txt, "\"enforcement_point\":\"samgr_service_check\"") != NULL);
    assert(strstr(ep_txt, "\"enforcement_point\":\"hdf_devmgr\"") != NULL);
    assert(strstr(ep_txt, "\"enforcement_point\":\"param_service\"") != NULL);
    assert(strstr(ep_txt, "\"enforcement_point\":\"security_component\"") != NULL);
    free(ep_txt);
    auditd_state_destroy(&ep_st);
    (void)unlink(ep_lp);

    /* 3. Direct 4-state machine tests for auditd_hilog_stream_record_exit() */
    struct audit_hilog_stream sm;
    auditd_hilog_stream_init(&sm);
    assert(sm.filter_fallback_streak == AUDITD_HILOG_FILTER_FALLBACK_STREAK);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE);
    assert(sm.use_bare_fallback == false);
    sm.last_spawn_used_filter = true;
    /* Forced kill or external signal / exec-127 (!normal_exit) must not count as CLI rejection */
    sm.session_bytes = 0ULL;
    sm.last_forced_kill = true;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filtered_fail_streak == 0U && sm.use_bare_fallback == false &&
           sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE);
    sm.last_forced_kill = false;
    for (int k = 0; k < 6; ++k) {
        auditd_hilog_stream_record_exit(&sm, false, false);
    }
    assert(sm.filtered_fail_streak == 0U && sm.use_bare_fallback == false &&
           sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE);
    /* 3 rapid zero-byte normal exits followed by a 10-byte exit -> resets streak to 0 */
    for (int k = 0; k < 3; ++k) {
        sm.session_bytes = 0ULL;
        auditd_hilog_stream_record_exit(&sm, false, true);
    }
    assert(sm.filtered_fail_streak == 3U && sm.use_bare_fallback == false &&
           sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE);
    sm.session_bytes = 10ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filtered_fail_streak == 0U && sm.use_bare_fallback == false &&
           sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE);
    /* 5 consecutive zero-byte normal exits enter BARE_PROBING (use_bare_fallback=true) */
    for (uint32_t k = 0; k < AUDITD_HILOG_FILTER_FALLBACK_STREAK; ++k) {
        sm.session_bytes = 0ULL;
        auditd_hilog_stream_record_exit(&sm, false, true);
    }
    assert(sm.filtered_fail_streak == AUDITD_HILOG_FILTER_FALLBACK_STREAK);
    assert(sm.filter_state == AUDITD_HILOG_BARE_PROBING && sm.use_bare_fallback == true);
    /* UINT32_MAX saturation safety */
    sm.filter_state = AUDITD_HILOG_FILTER_ACTIVE;
    sm.filtered_fail_streak = UINT32_MAX;
    sm.session_bytes = 0ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filtered_fail_streak == UINT32_MAX &&
           sm.filter_state == AUDITD_HILOG_BARE_PROBING && sm.use_bare_fallback == true);
    /* Bare probe failing normally with 0 bytes re-arms FILTER_ACTIVE (hilogd unavailable) */
    sm.last_spawn_used_filter = false;
    sm.session_bytes = 0ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE &&
           sm.use_bare_fallback == false && sm.filtered_fail_streak == 0U);
    /* BARE_PROBING exiting with bytes (>0) schedules FILTER_RECHECK */
    auditd_hilog_stream_set_filter_state(&sm, AUDITD_HILOG_BARE_PROBING);
    sm.last_spawn_used_filter = false;
    sm.session_bytes = 64ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_RECHECK &&
           sm.use_bare_fallback == false && sm.filtered_fail_streak == 0U);
    /* FILTER_RECHECK succeeding with bytes (or stable uptime) promotes back to FILTER_ACTIVE */
    sm.last_spawn_used_filter = true;
    sm.session_bytes = 32ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE && sm.use_bare_fallback == false);
    auditd_hilog_stream_set_filter_state(&sm, AUDITD_HILOG_FILTER_RECHECK);
    sm.last_spawn_used_filter = true;
    sm.session_bytes = 0ULL;
    auditd_hilog_stream_record_exit(&sm, true, true);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_ACTIVE && sm.use_bare_fallback == false);
    /* FILTER_RECHECK dying by signal (!normal_exit) must NOT latch BARE_CONFIRMED */
    auditd_hilog_stream_set_filter_state(&sm, AUDITD_HILOG_FILTER_RECHECK);
    sm.last_spawn_used_filter = true;
    sm.session_bytes = 0ULL;
    auditd_hilog_stream_record_exit(&sm, false, false);
    assert(sm.filter_state == AUDITD_HILOG_FILTER_RECHECK && sm.use_bare_fallback == false);
    /* FILTER_RECHECK failing normally with 0 bytes latches BARE_CONFIRMED permanently */
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filter_state == AUDITD_HILOG_BARE_CONFIRMED && sm.use_bare_fallback == true);
    /* BARE_CONFIRMED stays bare even if hilogd later bounces with 0 bytes */
    sm.last_spawn_used_filter = false;
    sm.session_bytes = 0ULL;
    auditd_hilog_stream_record_exit(&sm, false, true);
    assert(sm.filter_state == AUDITD_HILOG_BARE_CONFIRMED && sm.use_bare_fallback == true);
    auditd_hilog_stream_record_exit(&sm, true, true);
    assert(sm.filter_state == AUDITD_HILOG_BARE_CONFIRMED && sm.use_bare_fallback == true);

    /* 4. Direct bare-fallback child spawn check: hs.use_bare_fallback=true -> ARGC=0 */
    char bare_sh[640], bare_log[640];
    snprintf(bare_sh, sizeof(bare_sh), "%s/mock_r4_bare_only.sh", wd);
    snprintf(bare_log, sizeof(bare_log), "%s/mock_r4_bare_only.txt", wd);
    FILE *sf = fopen(bare_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "printf 'ARGC=%%d\\n' \"$#\" > '%s'\n"
            "for a in \"$@\"; do printf 'ARG=%%s\\n' \"$a\" >> '%s'; done\n"
            "python3 -B -c 'import fcntl, os; print(\"CHILD_NONBLOCK=\" + str(bool(fcntl.fcntl(1, fcntl.F_GETFL) & os.O_NONBLOCK)))' >> '%s' 2>/dev/null || true\n"
            "exit 0\n",
            bare_log, bare_log, bare_log);
    fclose(sf);
    assert(chmod(bare_sh, 0755) == 0);
    struct audit_hilog_stream bhs;
    auditd_hilog_stream_init(&bhs);
    bhs.use_bare_fallback = true;
    assert(auditd_hilog_stream_start(&bhs, bare_sh, 100ULL, NULL) == true);
    assert(bhs.last_spawn_used_filter == false);
    struct auditd_state bst;
    auditd_state_init(&bst);
    bool beof = false;
    for (int i = 0; i < 100 && !beof; ++i) {
        struct pollfd p = { bhs.fd, POLLIN, 0 };
        (void)poll(&p, 1, 50);
        (void)auditd_hilog_stream_read(&bhs, &bst, NULL, &beof);
    }
    assert(beof);
    auditd_hilog_stream_stop(&bhs, false, NULL);
    auditd_state_destroy(&bst);
    char *btxt = read_all_file(bare_log, NULL);
    assert(strstr(btxt, "ARGC=0\n") != NULL);
    assert(strstr(btxt, "ARG=") == NULL);
    assert(strstr(btxt, "CHILD_NONBLOCK=False") != NULL);
    free(btxt);
    (void)unlink(bare_sh);
    (void)unlink(bare_log);

    /* 5. Live E2E confirmed-fallback test: mock hilog always rejects -t/-D with exit code 0
     *    (matching real OHOS hilog:0x195a0!) and succeeds on bare argc==0 -> executes full
     *    FILTER_ACTIVE(x2) -> BARE_PROBING -> FILTER_RECHECK -> BARE_CONFIRMED cycle with 0 loss. */
    char fb_sr[640], fb_out[640], fb_kmsg[640], fb_sh[640], fb_cnt[640], fb_log[640], fb_fifo[640], fb_res[640];
    snprintf(fb_sr, sizeof(fb_sr), "%s/r4_fb_sr", wd);
    snprintf(fb_out, sizeof(fb_out), "%s/r4_fb_out", wd);
    snprintf(fb_kmsg, sizeof(fb_kmsg), "%s/r4_fb_kmsg", wd);
    snprintf(fb_sh, sizeof(fb_sh), "%s/mock_r4_fb.sh", wd);
    snprintf(fb_cnt, sizeof(fb_cnt), "%s/mock_r4_fb_cnt.txt", wd);
    snprintf(fb_log, sizeof(fb_log), "%s/mock_r4_fb_calls.txt", wd);
    snprintf(fb_fifo, sizeof(fb_fifo), "%s/mock_r4_fb_hold.fifo", wd);
    snprintf(fb_res, sizeof(fb_res), "%s/mock_r4_fb_res.txt", wd);
    assert(mkdir_p_mode(fb_sr, 0755) == 0);
    write_phase_conf(fb_sr, "selinux_phase=1\n");
    FILE *fk = fopen(fb_kmsg, "we"); assert(fk); fclose(fk);
    assert(mkfifo(fb_fifo, 0600) == 0);

    sf = fopen(fb_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "printf 'N=%%d ARGC=%%d ARGS=%%s\\n' \"$n\" \"$#\" \"$*\" >> '%s'\n"
            "if [ \"$#\" -gt 0 ]; then\n"
            "  printf 'Invalid parameter\\n' >&2\n"
            "  exit 0\n"
            "fi\n"
            "printf '12-04 09:00:01.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_bare_fallback_%%d sid=u:r:ui_service:s0 tcontext=u:object_r:sa_fb:s0 tclass=samgr_class permissive=1\\n' \"$n\"\n"
            "exec cat '%s'\n",
            fb_cnt, fb_cnt, fb_cnt, fb_log, fb_fifo);
    fclose(sf);
    assert(chmod(fb_sh, 0755) == 0);

    int fhfd = open(fb_fifo, O_RDWR | O_CLOEXEC);
    assert(fhfd >= 0);
    pid_t apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(fhfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        bool used_bare = false;
        bool last_filt = true;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = fb_sh;
        opts.hilog_fail_base_ms = 30ULL;
        opts.hilog_fail_max_ms = 200ULL;
        opts.hilog_stable_reset_ms = 5000ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.hilog_filter_fallback_streak = 2U;
        opts.out_spawn_count = &scnt;
        opts.out_used_bare_fallback = &used_bare;
        opts.out_last_spawn_used_filter = &last_filt;
        int rc = auditd_run_ex(fb_sr, "", fb_out, fb_kmsg, NULL, false, &opts);
        FILE *rf = fopen(fb_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " bare=%d last_filt=%d\n",
                    scnt, used_bare ? 1 : 0, last_filt ? 1 : 0);
            fclose(rf);
        }
        _exit(rc);
    }
    char fb_led[680], fb_lat[680], fb_seq[680];
    snprintf(fb_led, sizeof(fb_led), "%s/avc_ledger_boot_1.jsonl", fb_out);
    snprintf(fb_lat, sizeof(fb_lat), "%s/latest.jsonl", fb_out);
    snprintf(fb_seq, sizeof(fb_seq), "%s/boot_seq", fb_out);
    /* Wait for confirmed bare spawn #5 (after #1,#2 filtered fail -> #3 bare probe -> #4 recheck fail -> #5 bare confirmed) */
    assert(wait_file_contains(fb_led, "r4_bare_fallback_5", 5000));
    assert(kill(apid, SIGTERM) == 0);
    int fwst = 0;
    assert(waitpid(apid, &fwst, 0) == apid);
    assert(WIFEXITED(fwst) && WEXITSTATUS(fwst) == 0);
    close(fhfd);

    char *fres = read_all_file(fb_res, NULL);
    assert(strstr(fres, "spawns=5 bare=1 last_filt=0") != NULL);
    free(fres);
    char *fcalls = read_all_file(fb_log, NULL);
    assert(strstr(fcalls, "N=1 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(fcalls, "N=2 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(fcalls, "N=3 ARGC=0 ARGS=\n") != NULL);
    assert(strstr(fcalls, "N=4 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(fcalls, "N=5 ARGC=0 ARGS=\n") != NULL);
    free(fcalls);
    (void)unlink(fb_led); (void)unlink(fb_lat); (void)unlink(fb_seq);
    (void)rmdir(fb_out); cleanup_phase_conf(fb_sr); (void)rmdir(fb_sr);
    (void)unlink(fb_kmsg); (void)unlink(fb_sh); (void)unlink(fb_cnt); (void)unlink(fb_log);
    (void)unlink(fb_fifo); (void)unlink(fb_res);

    /* 6. Live E2E auto-rearm test: hilogd unavailable for attempts 1..3 (2 filtered + 1 bare probe
     *    all exit 0 with 0 bytes), then recovers on attempt 4 -> must re-arm server-filtered mode! */
    char ra_sr[640], ra_out[640], ra_kmsg[640], ra_sh[640], ra_cnt[640], ra_log[640], ra_fifo[640], ra_res[640];
    snprintf(ra_sr, sizeof(ra_sr), "%s/r4_ra_sr", wd);
    snprintf(ra_out, sizeof(ra_out), "%s/r4_ra_out", wd);
    snprintf(ra_kmsg, sizeof(ra_kmsg), "%s/r4_ra_kmsg", wd);
    snprintf(ra_sh, sizeof(ra_sh), "%s/mock_r4_ra.sh", wd);
    snprintf(ra_cnt, sizeof(ra_cnt), "%s/mock_r4_ra_cnt.txt", wd);
    snprintf(ra_log, sizeof(ra_log), "%s/mock_r4_ra_calls.txt", wd);
    snprintf(ra_fifo, sizeof(ra_fifo), "%s/mock_r4_ra_hold.fifo", wd);
    snprintf(ra_res, sizeof(ra_res), "%s/mock_r4_ra_res.txt", wd);
    assert(mkdir_p_mode(ra_sr, 0755) == 0);
    write_phase_conf(ra_sr, "selinux_phase=1\n");
    fk = fopen(ra_kmsg, "we"); assert(fk); fclose(fk);
    assert(mkfifo(ra_fifo, 0600) == 0);

    sf = fopen(ra_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "printf 'N=%%d ARGC=%%d ARGS=%%s\\n' \"$n\" \"$#\" \"$*\" >> '%s'\n"
            "if [ \"$n\" -le 3 ]; then\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$#\" -eq 4 ] && [ \"$1\" = '-t' ] && [ \"$2\" = '%s' ] && [ \"$3\" = '-D' ] && [ \"$4\" = '%s' ]; then\n"
            "  printf '12-04 09:05:01.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_rearm_ok sid=u:r:ui_service:s0 tcontext=u:object_r:sa_ra:s0 tclass=samgr_class permissive=1\\n'\n"
            "  exec cat '%s'\n"
            "fi\n"
            "exit 1\n",
            ra_cnt, ra_cnt, ra_cnt, ra_log,
            AUDITD_HILOG_SERVER_TYPES, AUDITD_HILOG_SERVER_DOMAINS, ra_fifo);
    fclose(sf);
    assert(chmod(ra_sh, 0755) == 0);

    int rhfd = open(ra_fifo, O_RDWR | O_CLOEXEC);
    assert(rhfd >= 0);
    apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(rhfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        bool used_bare = true;
        bool last_filt = false;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = ra_sh;
        opts.hilog_fail_base_ms = 30ULL;
        opts.hilog_fail_max_ms = 120ULL;
        opts.hilog_stable_reset_ms = 5000ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.hilog_filter_fallback_streak = 2U;
        opts.out_spawn_count = &scnt;
        opts.out_used_bare_fallback = &used_bare;
        opts.out_last_spawn_used_filter = &last_filt;
        int rc = auditd_run_ex(ra_sr, "", ra_out, ra_kmsg, NULL, false, &opts);
        FILE *rf = fopen(ra_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " bare=%d last_filt=%d\n",
                    scnt, used_bare ? 1 : 0, last_filt ? 1 : 0);
            fclose(rf);
        }
        _exit(rc);
    }
    char ra_led[680], ra_lat[680], ra_seq[680];
    snprintf(ra_led, sizeof(ra_led), "%s/avc_ledger_boot_1.jsonl", ra_out);
    snprintf(ra_lat, sizeof(ra_lat), "%s/latest.jsonl", ra_out);
    snprintf(ra_seq, sizeof(ra_seq), "%s/boot_seq", ra_out);
    assert(wait_file_contains(ra_led, "r4_rearm_ok", 5000));
    assert(kill(apid, SIGTERM) == 0);
    int rwst = 0;
    assert(waitpid(apid, &rwst, 0) == apid);
    assert(WIFEXITED(rwst) && WEXITSTATUS(rwst) == 0);
    close(rhfd);

    char *rres = read_all_file(ra_res, NULL);
    assert(strstr(rres, "spawns=4 bare=0 last_filt=1") != NULL);
    free(rres);
    char *rcalls = read_all_file(ra_log, NULL);
    assert(strstr(rcalls, "N=1 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(rcalls, "N=2 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    assert(strstr(rcalls, "N=3 ARGC=0 ARGS=\n") != NULL);
    assert(strstr(rcalls, "N=4 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    free(rcalls);
    (void)unlink(ra_led); (void)unlink(ra_lat); (void)unlink(ra_seq);
    (void)rmdir(ra_out); cleanup_phase_conf(ra_sr); (void)rmdir(ra_sr);
    (void)unlink(ra_kmsg); (void)unlink(ra_sh); (void)unlink(ra_cnt);
    (void)unlink(ra_log); (void)unlink(ra_fifo); (void)unlink(ra_res);

    /* 7. Live E2E SIGKILL (LMKD/OOM) protection test: 2 consecutive SIGKILL deaths with 0 bytes
     *    must NOT trip hilog_filter_fallback_streak=2; attempt 3 must remain server-filtered! */
    char sk_sr[640], sk_out[640], sk_kmsg[640], sk_sh[640], sk_cnt[640], sk_fifo[640], sk_res[640];
    snprintf(sk_sr, sizeof(sk_sr), "%s/r4_sk_sr", wd);
    snprintf(sk_out, sizeof(sk_out), "%s/r4_sk_out", wd);
    snprintf(sk_kmsg, sizeof(sk_kmsg), "%s/r4_sk_kmsg", wd);
    snprintf(sk_sh, sizeof(sk_sh), "%s/mock_r4_sk.sh", wd);
    snprintf(sk_cnt, sizeof(sk_cnt), "%s/mock_r4_sk_cnt.txt", wd);
    snprintf(sk_fifo, sizeof(sk_fifo), "%s/mock_r4_sk_hold.fifo", wd);
    snprintf(sk_res, sizeof(sk_res), "%s/mock_r4_sk_res.txt", wd);
    assert(mkdir_p_mode(sk_sr, 0755) == 0);
    write_phase_conf(sk_sr, "selinux_phase=1\n");
    fk = fopen(sk_kmsg, "we"); assert(fk); fclose(fk);
    assert(mkfifo(sk_fifo, 0600) == 0);

    sf = fopen(sk_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "if [ \"$n\" -le 2 ]; then\n"
            "  kill -9 $$\n"
            "fi\n"
            "if [ \"$#\" -eq 4 ] && [ \"$1\" = '-t' ] && [ \"$2\" = '%s' ] && [ \"$3\" = '-D' ] && [ \"$4\" = '%s' ]; then\n"
            "  printf '12-04 09:10:01.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_sigkill_kept_filter sid=u:r:ui_service:s0 tcontext=u:object_r:sa_sk:s0 tclass=samgr_class permissive=1\\n'\n"
            "  exec cat '%s'\n"
            "fi\n"
            "exit 1\n",
            sk_cnt, sk_cnt, sk_cnt,
            AUDITD_HILOG_SERVER_TYPES, AUDITD_HILOG_SERVER_DOMAINS, sk_fifo);
    fclose(sf);
    assert(chmod(sk_sh, 0755) == 0);

    int shfd = open(sk_fifo, O_RDWR | O_CLOEXEC);
    assert(shfd >= 0);
    apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(shfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        bool used_bare = true;
        bool last_filt = false;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = sk_sh;
        opts.hilog_fail_base_ms = 30ULL;
        opts.hilog_fail_max_ms = 120ULL;
        opts.hilog_stable_reset_ms = 5000ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.hilog_filter_fallback_streak = 2U;
        opts.out_spawn_count = &scnt;
        opts.out_used_bare_fallback = &used_bare;
        opts.out_last_spawn_used_filter = &last_filt;
        int rc = auditd_run_ex(sk_sr, "", sk_out, sk_kmsg, NULL, false, &opts);
        FILE *rf = fopen(sk_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " bare=%d last_filt=%d\n",
                    scnt, used_bare ? 1 : 0, last_filt ? 1 : 0);
            fclose(rf);
        }
        _exit(rc);
    }
    char sk_led[680], sk_lat[680], sk_seq[680];
    snprintf(sk_led, sizeof(sk_led), "%s/avc_ledger_boot_1.jsonl", sk_out);
    snprintf(sk_lat, sizeof(sk_lat), "%s/latest.jsonl", sk_out);
    snprintf(sk_seq, sizeof(sk_seq), "%s/boot_seq", sk_out);
    assert(wait_file_contains(sk_led, "r4_sigkill_kept_filter", 5000));
    assert(kill(apid, SIGTERM) == 0);
    int skwst = 0;
    assert(waitpid(apid, &skwst, 0) == apid);
    assert(WIFEXITED(skwst) && WEXITSTATUS(skwst) == 0);
    close(shfd);
    char *skres = read_all_file(sk_res, NULL);
    assert(strstr(skres, "spawns=3 bare=0 last_filt=1") != NULL);
    free(skres);
    (void)unlink(sk_led); (void)unlink(sk_lat); (void)unlink(sk_seq);
    (void)rmdir(sk_out); cleanup_phase_conf(sk_sr); (void)rmdir(sk_sr);
    (void)unlink(sk_kmsg); (void)unlink(sk_sh); (void)unlink(sk_cnt);
    (void)unlink(sk_fifo); (void)unlink(sk_res);

    /* 8. Live E2E slow-hilogd recovery test: hilogd is down for attempts 1..2 (filtered fails ->
     *    enters BARE_PROBING), then starts right before attempt 3 (bare succeeds & streams!).
     *    Auditd MUST automatically switch to FILTER_RECHECK on attempt 4 and settle back into
     *    low-CPU server-filtered mode (bare=0, last_filt=1) instead of staying stuck in bare! */
    char sb_sr[640], sb_out[640], sb_kmsg[640], sb_sh[640], sb_cnt[640], sb_log[640], sb_fifo[640], sb_res[640];
    snprintf(sb_sr, sizeof(sb_sr), "%s/r4_sb_sr", wd);
    snprintf(sb_out, sizeof(sb_out), "%s/r4_sb_out", wd);
    snprintf(sb_kmsg, sizeof(sb_kmsg), "%s/r4_sb_kmsg", wd);
    snprintf(sb_sh, sizeof(sb_sh), "%s/mock_r4_sb.sh", wd);
    snprintf(sb_cnt, sizeof(sb_cnt), "%s/mock_r4_sb_cnt.txt", wd);
    snprintf(sb_log, sizeof(sb_log), "%s/mock_r4_sb_calls.txt", wd);
    snprintf(sb_fifo, sizeof(sb_fifo), "%s/mock_r4_sb_hold.fifo", wd);
    snprintf(sb_res, sizeof(sb_res), "%s/mock_r4_sb_res.txt", wd);
    assert(mkdir_p_mode(sb_sr, 0755) == 0);
    write_phase_conf(sb_sr, "selinux_phase=1\n");
    fk = fopen(sb_kmsg, "we"); assert(fk); fclose(fk);
    assert(mkfifo(sb_fifo, 0600) == 0);

    sf = fopen(sb_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "printf 'N=%%d ARGC=%%d ARGS=%%s\\n' \"$n\" \"$#\" \"$*\" >> '%s'\n"
            "if [ \"$n\" -le 2 ]; then\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$#\" -eq 0 ]; then\n"
            "  printf '12-04 09:12:00.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_slowboot_bare_probe sid=u:r:ui_service:s0 tcontext=u:object_r:sa_sb:s0 tclass=samgr_class permissive=1\\n'\n"
            "  exec cat '%s'\n"
            "fi\n"
            "if [ \"$#\" -eq 4 ] && [ \"$1\" = '-t' ] && [ \"$2\" = '%s' ] && [ \"$3\" = '-D' ] && [ \"$4\" = '%s' ]; then\n"
            "  printf '12-04 09:12:01.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_slowboot_filter_recovered sid=u:r:ui_service:s0 tcontext=u:object_r:sa_sb:s0 tclass=samgr_class permissive=1\\n'\n"
            "  exec cat '%s'\n"
            "fi\n"
            "exit 1\n",
            sb_cnt, sb_cnt, sb_cnt, sb_log, sb_fifo,
            AUDITD_HILOG_SERVER_TYPES, AUDITD_HILOG_SERVER_DOMAINS, sb_fifo);
    fclose(sf);
    assert(chmod(sb_sh, 0755) == 0);

    int sbfd = open(sb_fifo, O_RDWR | O_CLOEXEC);
    assert(sbfd >= 0);
    apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(sbfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        bool used_bare = true;
        bool last_filt = false;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = sb_sh;
        opts.hilog_fail_base_ms = 30ULL;
        opts.hilog_fail_max_ms = 120ULL;
        opts.hilog_stable_reset_ms = 5000ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.hilog_filter_fallback_streak = 2U;
        opts.out_spawn_count = &scnt;
        opts.out_used_bare_fallback = &used_bare;
        opts.out_last_spawn_used_filter = &last_filt;
        int rc = auditd_run_ex(sb_sr, "", sb_out, sb_kmsg, NULL, false, &opts);
        FILE *rf = fopen(sb_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " bare=%d last_filt=%d\n",
                    scnt, used_bare ? 1 : 0, last_filt ? 1 : 0);
            fclose(rf);
        }
        _exit(rc);
    }
    char sb_led[680], sb_lat[680], sb_seq[680];
    snprintf(sb_led, sizeof(sb_led), "%s/avc_ledger_boot_1.jsonl", sb_out);
    snprintf(sb_lat, sizeof(sb_lat), "%s/latest.jsonl", sb_out);
    snprintf(sb_seq, sizeof(sb_seq), "%s/boot_seq", sb_out);
    assert(wait_file_contains(sb_led, "r4_slowboot_filter_recovered", 5000));
    assert(kill(apid, SIGTERM) == 0);
    int sbwst = 0;
    assert(waitpid(apid, &sbwst, 0) == apid);
    assert(WIFEXITED(sbwst) && WEXITSTATUS(sbwst) == 0);
    close(sbfd);
    char *sbres = read_all_file(sb_res, NULL);
    assert(strstr(sbres, "spawns=4 bare=0 last_filt=1") != NULL);
    free(sbres);
    char *sbcalls = read_all_file(sb_log, NULL);
    assert(strstr(sbcalls, "N=3 ARGC=0 ARGS=\n") != NULL);
    assert(strstr(sbcalls, "N=4 ARGC=4 ARGS=-t " AUDITD_HILOG_SERVER_TYPES " -D " AUDITD_HILOG_SERVER_DOMAINS "\n") != NULL);
    free(sbcalls);
    char *sbled = read_all_file(sb_led, NULL);
    assert(strstr(sbled, "r4_slowboot_bare_probe") != NULL);
    assert(strstr(sbled, "r4_slowboot_filter_recovered") != NULL);
    free(sbled);
    (void)unlink(sb_led); (void)unlink(sb_lat); (void)unlink(sb_seq);
    (void)rmdir(sb_out); cleanup_phase_conf(sb_sr); (void)rmdir(sb_sr);
    (void)unlink(sb_kmsg); (void)unlink(sb_sh); (void)unlink(sb_cnt);
    (void)unlink(sb_log); (void)unlink(sb_fifo); (void)unlink(sb_res);

    /* 9. Live E2E exec-failure (exit 127 / 126) protection test: transient exec failures with
     *    0 bytes must NOT trip hilog_filter_fallback_streak=2; attempt 3 stays server-filtered! */
    char ex_sr[640], ex_out[640], ex_kmsg[640], ex_sh[640], ex_cnt[640], ex_fifo[640], ex_res[640];
    snprintf(ex_sr, sizeof(ex_sr), "%s/r4_ex_sr", wd);
    snprintf(ex_out, sizeof(ex_out), "%s/r4_ex_out", wd);
    snprintf(ex_kmsg, sizeof(ex_kmsg), "%s/r4_ex_kmsg", wd);
    snprintf(ex_sh, sizeof(ex_sh), "%s/mock_r4_ex.sh", wd);
    snprintf(ex_cnt, sizeof(ex_cnt), "%s/mock_r4_ex_cnt.txt", wd);
    snprintf(ex_fifo, sizeof(ex_fifo), "%s/mock_r4_ex_hold.fifo", wd);
    snprintf(ex_res, sizeof(ex_res), "%s/mock_r4_ex_res.txt", wd);
    assert(mkdir_p_mode(ex_sr, 0755) == 0);
    write_phase_conf(ex_sr, "selinux_phase=1\n");
    fk = fopen(ex_kmsg, "we"); assert(fk); fclose(fk);
    assert(mkfifo(ex_fifo, 0600) == 0);

    sf = fopen(ex_sh, "we");
    assert(sf != NULL);
    fprintf(sf,
            "#!/bin/sh\n"
            "n=0\n"
            "[ -f '%s' ] && read n < '%s'\n"
            "n=$((n + 1))\n"
            "echo \"$n\" > '%s'\n"
            "if [ \"$n\" -eq 1 ]; then exit 127; fi\n"
            "if [ \"$n\" -eq 2 ]; then exit 126; fi\n"
            "if [ \"$#\" -eq 4 ] && [ \"$1\" = '-t' ] && [ \"$2\" = '%s' ] && [ \"$3\" = '-D' ] && [ \"$4\" = '%s' ]; then\n"
            "  printf '12-04 09:15:01.000 490 1003 E C05A03/samgr/Selinux: avc: denied { get } for service=r4_exec127_kept_filter sid=u:r:ui_service:s0 tcontext=u:object_r:sa_ex:s0 tclass=samgr_class permissive=1\\n'\n"
            "  exec cat '%s'\n"
            "fi\n"
            "exit 1\n",
            ex_cnt, ex_cnt, ex_cnt,
            AUDITD_HILOG_SERVER_TYPES, AUDITD_HILOG_SERVER_DOMAINS, ex_fifo);
    fclose(sf);
    assert(chmod(ex_sh, 0755) == 0);

    int exfd = open(ex_fifo, O_RDWR | O_CLOEXEC);
    assert(exfd >= 0);
    apid = fork();
    assert(apid >= 0);
    if (apid == 0) {
        close(exfd);
        g_auditd_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = auditd_sig_handler;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGTERM, &sa, NULL);
        uint64_t scnt = 0ULL;
        bool used_bare = true;
        bool last_filt = false;
        struct auditd_run_opts opts;
        memset(&opts, 0, sizeof(opts));
        opts.hilog_cmd_override = ex_sh;
        opts.hilog_fail_base_ms = 30ULL;
        opts.hilog_fail_max_ms = 120ULL;
        opts.hilog_stable_reset_ms = 5000ULL;
        opts.hilog_reap_grace_ms = 120ULL;
        opts.hilog_filter_fallback_streak = 2U;
        opts.out_spawn_count = &scnt;
        opts.out_used_bare_fallback = &used_bare;
        opts.out_last_spawn_used_filter = &last_filt;
        int rc = auditd_run_ex(ex_sr, "", ex_out, ex_kmsg, NULL, false, &opts);
        FILE *rf = fopen(ex_res, "we");
        if (rf) {
            fprintf(rf, "spawns=%" PRIu64 " bare=%d last_filt=%d\n",
                    scnt, used_bare ? 1 : 0, last_filt ? 1 : 0);
            fclose(rf);
        }
        _exit(rc);
    }
    char ex_led[680], ex_lat[680], ex_seq[680];
    snprintf(ex_led, sizeof(ex_led), "%s/avc_ledger_boot_1.jsonl", ex_out);
    snprintf(ex_lat, sizeof(ex_lat), "%s/latest.jsonl", ex_out);
    snprintf(ex_seq, sizeof(ex_seq), "%s/boot_seq", ex_out);
    assert(wait_file_contains(ex_led, "r4_exec127_kept_filter", 5000));
    assert(kill(apid, SIGTERM) == 0);
    int exwst = 0;
    assert(waitpid(apid, &exwst, 0) == apid);
    assert(WIFEXITED(exwst) && WEXITSTATUS(exwst) == 0);
    close(exfd);
    char *exres = read_all_file(ex_res, NULL);
    assert(strstr(exres, "spawns=3 bare=0 last_filt=1") != NULL);
    free(exres);
    (void)unlink(ex_led); (void)unlink(ex_lat); (void)unlink(ex_seq);
    (void)rmdir(ex_out); cleanup_phase_conf(ex_sr); (void)rmdir(ex_sr);
    (void)unlink(ex_kmsg); (void)unlink(ex_sh); (void)unlink(ex_cnt);
    (void)unlink(ex_fifo); (void)unlink(ex_res);
}

struct tsan_worker_arg {
    struct auditd_state *st;
    FILE *ledger_fp;
    int tid;
};

static void *tsan_full_stress_worker(void *arg)
{
    struct tsan_worker_arg *wa = (struct tsan_worker_arg *)arg;
    for (int i = 0; i < 200; ++i) {
        char key[128];
        snprintf(key, sizeof(key), "K|dom_%d|obj_%d|file|read", wa->tid % 2, i % 64);
        (void)dedup_seen_or_insert(&wa->st->dedup, key);
        const char *p = auditd_resolve_inode(wa->st, "dm-1", 446ULL);
        assert(strcmp(p, "/vendor/bin/dijun_fod_touch_bridge") == 0);

        uint64_t now_ms = 10000ULL + (uint64_t)i * 20ULL;
        int ser = wa->tid * 1000 + i;
        char l1[512], l2[256], l3[256], l4[128];
        snprintf(l1, sizeof(l1),
                 "audit: type=1400 audit(500.%d:%d): avc: denied { read } for pid=%d comm=\"w%d\" dev=\"dm-1\" ino=446 scontext=u:r:t%d:s0 tcontext=u:object_r:o%d:s0 tclass=file permissive=1",
                 wa->tid, ser, 100 + wa->tid, wa->tid, wa->tid, i % 32);
        snprintf(l2, sizeof(l2),
                 "audit: type=1300 audit(500.%d:%d): arch=c00000b7 syscall=%d items=1 comm=\"w%d\"",
                 wa->tid, ser, 56 + (i % 10), wa->tid);
        snprintf(l3, sizeof(l3),
                 "audit: type=1302 audit(500.%d:%d): item=0 name=\"/vendor/bin/f_%d\" inode=446",
                 wa->tid, ser, i);
        snprintf(l4, sizeof(l4), "audit: type=1320 audit(500.%d:%d):", wa->tid, ser);
        auditd_process_kmsg_line_at(wa->st, l1, wa->ledger_fp, now_ms);
        auditd_process_kmsg_line_at(wa->st, l2, wa->ledger_fp, now_ms + 1ULL);
        auditd_process_kmsg_line_at(wa->st, l3, wa->ledger_fp, now_ms + 2ULL);
        if ((i % 3) != 0) {
            auditd_process_kmsg_line_at(wa->st, l4, wa->ledger_fp, now_ms + 3ULL);
        }
        if ((i % 17) == 0) {
            auditd_flush_expired_serials(wa->st, now_ms + 600ULL, wa->ledger_fp);
        }
    }
    return NULL;
}

static void test_r3p2_early_kmsg_pre_tsv_snapshot(const char *wd)
{
    char sr[640], dm_d[680], dm_f[700], map_d[680], map_f[700], kf[640], out_d[640], led_p[700];
    snprintf(sr, sizeof(sr), "%s/early_snap_sr", wd);
    snprintf(dm_d, sizeof(dm_d), "%s/sys/block/dm-2/dm", sr);
    snprintf(dm_f, sizeof(dm_f), "%s/name", dm_d);
    snprintf(map_d, sizeof(map_d), "%s/vendor/etc/dijun", sr);
    snprintf(map_f, sizeof(map_f), "%s/super_inode_map.tsv", map_d);
    snprintf(kf, sizeof(kf), "%s/early_kmsg.txt", wd);
    snprintf(out_d, sizeof(out_d), "%s/early_snap_out", wd);
    snprintf(led_p, sizeof(led_p), "%s/avc_ledger_boot_1.jsonl", out_d);

    assert(mkdir_p_mode(dm_d, 0755) == 0);
    assert(mkdir_p_mode(map_d, 0755) == 0);
    write_phase_conf(sr, "selinux_phase=1\n");

    FILE *fp = fopen(dm_f, "we");
    assert(fp != NULL);
    fputs("hmos_vendor_b\n", fp);
    fclose(fp);

    fp = fopen(map_f, "we");
    assert(fp != NULL);
    fputs("# part\tmnt_prefix\tnid\ttype\tscon\tfull_path\n"
          "vendor_b\t/vendor\t777\treg\tu:object_r:dijun_sidecar_file:s0\t/vendor/bin/tee-supplicant\n", fp);
    fclose(fp);

    fp = fopen(kf, "we");
    assert(fp != NULL);
    fputs("5,1,512000,-;audit: type=1400 audit(10.0:1): avc:  denied  { entrypoint } for  pid=401 comm=\"dijun_sidecar_i\" dev=\"dm-2\" ino=777 scontext=u:r:dijun_sidecar_tee:s0 tcontext=u:object_r:dijun_sidecar_file:s0 tclass=file permissive=1\n"
          "5,2,512010,-;audit: type=1300 audit(10.0:1): arch=c00000b7 syscall=221 items=1 comm=\"dijun_sidecar_i\"\n"
          "5,3,512020,-;audit: type=1320 audit(10.0:1):\n"
          "5,4,523000,-;audit: type=1400 audit(10.5:523): avc:  denied  { mounton } for  pid=401 comm=\"dijun_sidecar_i\" path=\"/dev/rpmb0\" dev=\"tmpfs\" ino=88 scontext=u:r:dijun_sidecar_init:s0 tcontext=u:object_r:dijun_sidecar_tmpfs:s0 tclass=chr_file permissive=1\n"
          "5,5,523010,-;audit: type=1320 audit(10.5:523):\n", fp);
    fclose(fp);

    uint64_t snap_lines = 0ULL;
    struct auditd_run_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.force_early_kmsg_snapshot = true;
    opts.out_early_snap_lines = &snap_lines;
    assert(auditd_run_ex(sr, map_f, out_d, kf, NULL, true, &opts) == 0);
    assert(snap_lines == 5ULL);

    char *txt = read_all_file(led_p, NULL);
    assert(strstr(txt, "\"serial\":\"10.0:1\"") != NULL);
    assert(strstr(txt, "\"resolved_path\":\"/vendor/bin/tee-supplicant\"") != NULL);
    assert(strstr(txt, "\"syscall\":221") != NULL);
    assert(strstr(txt, "\"serial\":\"10.5:523\"") != NULL);
    assert(strstr(txt, "\"perms\":\"mounton\"") != NULL);
    free(txt);

    (void)unlink(led_p);
    snprintf(led_p, sizeof(led_p), "%s/latest.jsonl", out_d);
    (void)unlink(led_p);
    snprintf(led_p, sizeof(led_p), "%s/boot_seq", out_d);
    (void)unlink(led_p);
    (void)rmdir(out_d);
    (void)unlink(kf);
    (void)unlink(map_f);
    (void)unlink(dm_f);
}

int main(void)
{
    char wd_buf[512];
    char *wd = make_test_tmpdir(wd_buf, sizeof(wd_buf));

    assert(auditd_selftest_sandbox() == 0);
    test_phase2_default_and_override(wd);
    test_real_kernel_order_and_multi_avc(wd);
    test_out_of_order_and_interleaved(wd);
    test_ttl_and_max_age_flush(wd);
    test_eviction_and_caps(wd);
    test_edge_inputs_and_umask_modes(wd);
    int fds_before = count_open_fds();
    test_hilog_backoff_and_exec(wd);
    test_hilog_line_state_machine(wd);
    test_userspace_hilog_o_r_parsing(wd);
    test_hilog_stream_persistent_single_fork(wd);
    test_hilog_stream_backoff_and_stable_reset(wd);
    int fds_after = count_open_fds();
    assert(fds_before == fds_after);
    test_reviewer_regressions(wd);
    int fds_r3_before = count_open_fds();
    test_r3_bare_stream_prefilter_and_tag_only(wd);
    test_r3_filesystem_associate_resolved_path(wd);
    test_r4_server_filter_and_fallback(wd);
    test_r3p2_early_kmsg_pre_tsv_snapshot(wd);
    int fds_r3_after = count_open_fds();
    assert(fds_r3_before == fds_r3_after);

    /* TSan concurrent ring dedup + bsearch inode resolution + serial aggregation stress */
    char tlp[640];
    snprintf(tlp, sizeof(tlp), "%s/t_tsan.jsonl", wd);
    FILE *tfp = fopen(tlp, "we");
    assert(tfp != NULL);

    struct auditd_state st;
    auditd_state_init(&st);
    setup_sample_inodes(&st);

    pthread_t th[4];
    struct tsan_worker_arg args[4];
    for (int t = 0; t < 4; ++t) {
        args[t].st = &st;
        args[t].ledger_fp = tfp;
        args[t].tid = t;
        assert(pthread_create(&th[t], NULL, tsan_full_stress_worker, &args[t]) == 0);
    }
    for (int t = 0; t < 4; ++t) {
        pthread_join(th[t], NULL);
    }
    auditd_flush_all_serials(&st, tfp);
    assert(st.total_pending_avcs == 0U);
    assert(st.kernel_avc_written > 0ULL);
    fclose(tfp);
    auditd_state_destroy(&st);
    (void)unlink(tlp);
    (void)rmdir(wd);

    printf("TEST_SELINUX_AUDITD_HOST=PASS\n");
    return 0;
}
