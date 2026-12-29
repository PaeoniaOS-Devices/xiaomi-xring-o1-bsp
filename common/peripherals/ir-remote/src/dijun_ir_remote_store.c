/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_remote_store.c - On-demand lazy loader, DJRM v1 / JSON index parser,
 * bounded LRU cache, idle auto-unload, and SEEDED XMRemoteController asset gate.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_remote.h"
#include "dijun_ir_v1_proto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct cache_entry {
    int valid;
    struct dijun_ir_remote_key key;
    uint64_t stamp;
    int32_t carrier_hz;
    uint32_t duty_pct;
    enum dijun_ir_emitter_id emitter;
    int32_t *pulses;
    int pulse_count;
};

struct dijun_ir_remote_store {
    pthread_mutex_t mu;
    char index_path[512];
    char expected_sha256[65];
    uint32_t cache_cap;
    uint32_t idle_unload_ms;

    int loaded;
    uint32_t seeded_private;
    struct dijun_ir_djrm_record *records;
    uint32_t record_count;
    int32_t *pulse_pool;
    uint32_t pool_elems;

    struct cache_entry *cache;
    uint64_t lru_clock;
    uint64_t last_access_ms;
    uint32_t cache_hits;
    uint32_t cache_misses;
    uint32_t unload_count;
};

static uint64_t ir_remote_now_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool path_is_canonical_safe(const char *path)
{
    if (path == NULL || path[0] != '/') {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
        ++p;
    }
    return true;
}

static bool sha256_hex_eq(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    if (strlen(a) != DIJUN_IR_REMOTE_SHA256_HEX_LEN ||
        strlen(b) != DIJUN_IR_REMOTE_SHA256_HEX_LEN) {
        return false;
    }
    unsigned int diff = 0U;
    for (size_t i = 0U; i < DIJUN_IR_REMOTE_SHA256_HEX_LEN; ++i) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        diff |= (unsigned int)(ca ^ cb);
    }
    return diff == 0U;
}

static int read_regular_file_safe(const char *path, uint8_t **out_buf, size_t *out_len)
{
    if (out_buf == NULL || out_len == NULL) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0U;

    if (!path_is_canonical_safe(path)) {
        return -EINVAL;
    }
    struct stat lst;
    memset(&lst, 0, sizeof(lst));
    if (lstat(path, &lst) != 0) {
        return errno ? -errno : -ENOENT;
    }
    if (S_ISLNK(lst.st_mode)) {
        return -ELOOP;
    }
    if (!S_ISREG(lst.st_mode)) {
        return -EINVAL;
    }
    if (lst.st_size < 0 || (uint64_t)lst.st_size > (uint64_t)DIJUN_IR_REMOTE_MAX_BLOB_BYTES) {
        return -E2BIG;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return errno ? -errno : -EIO;
    }
    struct stat fst;
    memset(&fst, 0, sizeof(fst));
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_ino != lst.st_ino) {
        close(fd);
        return -EACCES;
    }
    if (fst.st_size < 0 || (uint64_t)fst.st_size > (uint64_t)DIJUN_IR_REMOTE_MAX_BLOB_BYTES) {
        close(fd);
        return -E2BIG;
    }

    size_t sz = (size_t)fst.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1U);
    if (buf == NULL) {
        close(fd);
        return -ENOMEM;
    }
    size_t got = 0U;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno ? -errno : -EIO;
            free(buf);
            close(fd);
            return err;
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
    }
    close(fd);
    if (got != sz) {
        free(buf);
        return -EIO;
    }
    buf[sz] = '\0';
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

static void clear_loaded_locked(struct dijun_ir_remote_store *s, int count_unload)
{
    int had_state = s->loaded;
    free(s->records);
    s->records = NULL;
    s->record_count = 0U;
    free(s->pulse_pool);
    s->pulse_pool = NULL;
    s->pool_elems = 0U;
    if (s->cache != NULL) {
        for (uint32_t i = 0U; i < s->cache_cap; ++i) {
            free(s->cache[i].pulses);
            memset(&s->cache[i], 0, sizeof(s->cache[i]));
        }
    }
    s->loaded = 0;
    s->seeded_private = 0U;
    if (count_unload && had_state) {
        s->unload_count++;
    }
}

int dijun_ir_djrm_serialize(const struct dijun_ir_djrm_record *records,
                            uint32_t record_count,
                            const int32_t *pulse_pool,
                            uint32_t pool_elems,
                            uint16_t flags,
                            uint8_t **out_buf,
                            size_t *out_len)
{
    if (out_buf == NULL || out_len == NULL) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0U;
    if (record_count > DIJUN_IR_REMOTE_MAX_RECORDS) {
        return -E2BIG;
    }
    if (record_count > 0U && records == NULL) {
        return -EINVAL;
    }
    if (pool_elems > 0U && pulse_pool == NULL) {
        return -EINVAL;
    }
    uint64_t rec_bytes = (uint64_t)record_count * sizeof(struct dijun_ir_djrm_record);
    uint64_t pool_bytes = (uint64_t)pool_elems * sizeof(int32_t);
    uint64_t total = sizeof(struct dijun_ir_djrm_header) + rec_bytes + pool_bytes;
    if (total > (uint64_t)DIJUN_IR_REMOTE_MAX_BLOB_BYTES) {
        return -E2BIG;
    }

    uint8_t *buf = (uint8_t *)calloc(1U, (size_t)total);
    if (buf == NULL) {
        return -ENOMEM;
    }
    uint8_t *body = buf + sizeof(struct dijun_ir_djrm_header);
    if (rec_bytes > 0U) {
        memcpy(body, records, (size_t)rec_bytes);
    }
    if (pool_bytes > 0U) {
        memcpy(body + rec_bytes, pulse_pool, (size_t)pool_bytes);
    }

    struct dijun_ir_djrm_header hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_IR_REMOTE_DJRM_MAGIC;
    hdr.version = DIJUN_IR_REMOTE_DJRM_VERSION;
    hdr.flags = flags;
    hdr.record_count = record_count;
    hdr.pool_bytes = (uint32_t)pool_bytes;
    hdr.crc32 = dijun_ir_crc32(body, (size_t)(rec_bytes + pool_bytes));
    memcpy(buf, &hdr, sizeof(hdr));

    *out_buf = buf;
    *out_len = (size_t)total;
    return 0;
}

static int parse_djrm_locked(struct dijun_ir_remote_store *s, const uint8_t *buf, size_t len)
{
    if (len < sizeof(struct dijun_ir_djrm_header)) {
        return -EPROTO;
    }
    struct dijun_ir_djrm_header hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != DIJUN_IR_REMOTE_DJRM_MAGIC || hdr.version != DIJUN_IR_REMOTE_DJRM_VERSION) {
        return -EPROTO;
    }
    if (hdr.record_count > DIJUN_IR_REMOTE_MAX_RECORDS) {
        return -E2BIG;
    }
    if ((hdr.pool_bytes % sizeof(int32_t)) != 0U) {
        return -EPROTO;
    }
    uint64_t rec_bytes = (uint64_t)hdr.record_count * sizeof(struct dijun_ir_djrm_record);
    uint64_t expected = sizeof(hdr) + rec_bytes + (uint64_t)hdr.pool_bytes;
    if (expected != (uint64_t)len) {
        return -EPROTO;
    }
    const uint8_t *body = buf + sizeof(hdr);
    uint32_t calc_crc = dijun_ir_crc32(body, (size_t)(rec_bytes + (uint64_t)hdr.pool_bytes));
    if (calc_crc != hdr.crc32) {
        return -EPROTO;
    }

    uint32_t pool_elems = hdr.pool_bytes / (uint32_t)sizeof(int32_t);
    struct dijun_ir_djrm_record *recs = NULL;
    int32_t *pool = NULL;
    if (hdr.record_count > 0U) {
        recs = (struct dijun_ir_djrm_record *)malloc((size_t)rec_bytes);
        if (recs == NULL) {
            return -ENOMEM;
        }
        memcpy(recs, body, (size_t)rec_bytes);
    }
    if (pool_elems > 0U) {
        pool = (int32_t *)malloc((size_t)hdr.pool_bytes);
        if (pool == NULL) {
            free(recs);
            return -ENOMEM;
        }
        memcpy(pool, body + rec_bytes, (size_t)hdr.pool_bytes);
    }

    for (uint32_t i = 0U; i < hdr.record_count; ++i) {
        const struct dijun_ir_djrm_record *r = &recs[i];
        if (r->protocol >= (uint16_t)DIJUN_IR_PROTO_COUNT ||
            r->emitter_hint >= (uint16_t)DIJUN_IR_EMITTER_MAX ||
            dijun_ir_validate_duty_pct(r->duty_pct) != 0) {
            free(recs);
            free(pool);
            return -EPROTO;
        }
        if (r->protocol == (uint16_t)DIJUN_IR_PROTO_RAW_PULSE) {
            if (r->pulse_count == 0U || r->pulse_count > (uint32_t)DIJUN_IR_MAX_PATTERN_LEN ||
                (uint64_t)r->pulse_offset + (uint64_t)r->pulse_count > (uint64_t)pool_elems) {
                free(recs);
                free(pool);
                return -EPROTO;
            }
        }
    }

    clear_loaded_locked(s, 0);
    s->records = recs;
    s->record_count = hdr.record_count;
    s->pulse_pool = pool;
    s->pool_elems = pool_elems;
    s->seeded_private = (hdr.flags & 1U) ? 1U : 0U;
    s->loaded = 1;
    s->last_access_ms = ir_remote_now_ms();
    return 0;
}

static int ensure_loaded_locked(struct dijun_ir_remote_store *s)
{
    if (s->loaded) {
        return 0;
    }
    if (s->index_path[0] == '\0') {
        return -ENOENT;
    }
    uint8_t *buf = NULL;
    size_t len = 0U;
    int rc = read_regular_file_safe(s->index_path, &buf, &len);
    if (rc != 0) {
        return rc;
    }
    if (s->expected_sha256[0] != '\0') {
        uint8_t digest[32];
        char hex[65];
        dijun_ir_sha256_bytes(buf, len, digest);
        dijun_ir_sha256_hex(digest, hex);
        if (!sha256_hex_eq(hex, s->expected_sha256)) {
            free(buf);
            return -EACCES;
        }
    }
    rc = parse_djrm_locked(s, buf, len);
    free(buf);
    return rc;
}

struct dijun_ir_remote_store *dijun_ir_remote_store_create(const char *index_path,
                                                           const char *expected_sha256_hex,
                                                           uint32_t cache_cap,
                                                           uint32_t idle_unload_ms)
{
    struct dijun_ir_remote_store *s =
        (struct dijun_ir_remote_store *)calloc(1U, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }
    pthread_mutex_init(&s->mu, NULL);
    if (index_path != NULL && index_path[0] != '\0') {
        if (strlen(index_path) >= sizeof(s->index_path)) {
            pthread_mutex_destroy(&s->mu);
            free(s);
            return NULL;
        }
        memcpy(s->index_path, index_path, strlen(index_path) + 1U);
    }
    if (expected_sha256_hex != NULL && expected_sha256_hex[0] != '\0') {
        if (strlen(expected_sha256_hex) != DIJUN_IR_REMOTE_SHA256_HEX_LEN) {
            pthread_mutex_destroy(&s->mu);
            free(s);
            return NULL;
        }
        memcpy(s->expected_sha256, expected_sha256_hex, DIJUN_IR_REMOTE_SHA256_HEX_LEN + 1U);
    }
    if (cache_cap == 0U || cache_cap > DIJUN_IR_REMOTE_MAX_CACHE) {
        cache_cap = 32U;
    }
    s->cache_cap = cache_cap;
    s->idle_unload_ms = (idle_unload_ms == 0U) ? DIJUN_IR_REMOTE_DEFAULT_IDLE_MS : idle_unload_ms;
    s->cache = (struct cache_entry *)calloc(cache_cap, sizeof(struct cache_entry));
    if (s->cache == NULL) {
        pthread_mutex_destroy(&s->mu);
        free(s);
        return NULL;
    }
    return s;
}

void dijun_ir_remote_store_destroy(struct dijun_ir_remote_store *store)
{
    if (store == NULL) {
        return;
    }
    pthread_mutex_lock(&store->mu);
    clear_loaded_locked(store, 0);
    free(store->cache);
    store->cache = NULL;
    pthread_mutex_unlock(&store->mu);
    pthread_mutex_destroy(&store->mu);
    free(store);
}

int dijun_ir_remote_probe_seeded_blob(const char *blob_path,
                                      const char *expected_sha256_hex)
{
    uint8_t *buf = NULL;
    size_t len = 0U;
    int rc = read_regular_file_safe(blob_path, &buf, &len);
    if (rc != 0) {
        return rc;
    }
    if (expected_sha256_hex != NULL && expected_sha256_hex[0] != '\0') {
        uint8_t digest[32];
        char hex[65];
        dijun_ir_sha256_bytes(buf, len, digest);
        dijun_ir_sha256_hex(digest, hex);
        if (!sha256_hex_eq(hex, expected_sha256_hex)) {
            free(buf);
            return -EACCES;
        }
    }
    if (len >= 4U) {
        uint32_t magic = 0U;
        memcpy(&magic, buf, 4U);
        if (magic == DIJUN_IR_REMOTE_DJRM_MAGIC) {
            free(buf);
            return 0;
        }
    }
    /* Raw SQLite/ZIP/APK proprietary containers require an authorized offline converter
     * into DJRM v1 before runtime lookup; never pretend to parse unverified encrypted blobs. */
    free(buf);
    return -ENOTSUP;
}

static int keys_equal(const struct dijun_ir_remote_key *a, const struct dijun_ir_remote_key *b)
{
    return (a->brand_id == b->brand_id &&
            a->device_type == b->device_type &&
            a->remote_id == b->remote_id &&
            a->key_code == b->key_code);
}

static int clone_waveform_out(int32_t carrier_hz, uint32_t duty_pct,
                              enum dijun_ir_emitter_id emitter,
                              const int32_t *pulses, int pulse_count,
                              struct dijun_ir_waveform *out_wf)
{
    if (pulses == NULL || pulse_count <= 0 || pulse_count > DIJUN_IR_MAX_PATTERN_LEN) {
        return -EINVAL;
    }
    int32_t *copy = (int32_t *)malloc((size_t)pulse_count * sizeof(int32_t));
    if (copy == NULL) {
        return -ENOMEM;
    }
    memcpy(copy, pulses, (size_t)pulse_count * sizeof(int32_t));
    out_wf->carrier_hz = carrier_hz;
    out_wf->duty_pct = duty_pct ? duty_pct : DIJUN_IR_DEFAULT_DUTY_PCT;
    out_wf->emitter = emitter;
    out_wf->pulses = copy;
    out_wf->pulse_count = pulse_count;
    return 0;
}

int dijun_ir_remote_lookup_waveform(struct dijun_ir_remote_store *store,
                                    const struct dijun_ir_remote_key *key,
                                    struct dijun_ir_waveform *out_wf)
{
    if (store == NULL || key == NULL || out_wf == NULL) {
        return -EINVAL;
    }
    memset(out_wf, 0, sizeof(*out_wf));

    pthread_mutex_lock(&store->mu);
    int lrc = ensure_loaded_locked(store);
    if (lrc != 0) {
        pthread_mutex_unlock(&store->mu);
        return lrc;
    }
    store->last_access_ms = ir_remote_now_ms();

    /* Bounded LRU cache lookup */
    for (uint32_t i = 0U; i < store->cache_cap; ++i) {
        if (store->cache[i].valid && keys_equal(&store->cache[i].key, key)) {
            store->cache[i].stamp = ++store->lru_clock;
            store->cache_hits++;
            int crc = clone_waveform_out(store->cache[i].carrier_hz,
                                         store->cache[i].duty_pct,
                                         store->cache[i].emitter,
                                         store->cache[i].pulses,
                                         store->cache[i].pulse_count,
                                         out_wf);
            pthread_mutex_unlock(&store->mu);
            return crc;
        }
    }
    store->cache_misses++;

    const struct dijun_ir_djrm_record *found = NULL;
    for (uint32_t i = 0U; i < store->record_count; ++i) {
        const struct dijun_ir_djrm_record *r = &store->records[i];
        if (r->brand_id == key->brand_id &&
            r->device_type == key->device_type &&
            r->remote_id == key->remote_id &&
            r->key_code == key->key_code) {
            found = r;
            break;
        }
    }
    if (found == NULL) {
        pthread_mutex_unlock(&store->mu);
        return -ENOENT;
    }

    struct dijun_ir_waveform tmp;
    memset(&tmp, 0, sizeof(tmp));
    int rc = 0;
    if (found->protocol == (uint16_t)DIJUN_IR_PROTO_RAW_PULSE) {
        int32_t hz = (found->carrier_hz == 0U) ? 38000 : (int32_t)found->carrier_hz;
        rc = dijun_ir_validate_request(hz,
                                       store->pulse_pool + found->pulse_offset,
                                       (int)found->pulse_count);
        if (rc == 0) {
            rc = clone_waveform_out(hz,
                                    found->duty_pct,
                                    (enum dijun_ir_emitter_id)found->emitter_hint,
                                    store->pulse_pool + found->pulse_offset,
                                    (int)found->pulse_count,
                                    &tmp);
        }
    } else if (found->protocol == (uint16_t)DIJUN_IR_PROTO_PRONTO_HEX) {
        rc = -ENOTSUP;
    } else {
        rc = dijun_ir_encode_protocol((enum dijun_ir_protocol)found->protocol,
                                      found->address, found->command, &tmp);
        if (rc == 0) {
            if (found->carrier_hz != 0U) {
                if (dijun_ir_validate_request((int)found->carrier_hz,
                                              tmp.pulses, tmp.pulse_count) != 0) {
                    dijun_ir_waveform_free(&tmp);
                    rc = -EINVAL;
                } else {
                    tmp.carrier_hz = (int32_t)found->carrier_hz;
                }
            }
            if (rc == 0) {
                tmp.duty_pct = found->duty_pct ? found->duty_pct : DIJUN_IR_DEFAULT_DUTY_PCT;
                tmp.emitter = (enum dijun_ir_emitter_id)found->emitter_hint;
            }
        }
    }
    if (rc != 0) {
        pthread_mutex_unlock(&store->mu);
        return rc;
    }

    /* Insert into LRU cache (evict oldest stamp) */
    uint32_t slot = 0U;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0U; i < store->cache_cap; ++i) {
        if (!store->cache[i].valid) {
            slot = i;
            break;
        }
        if (store->cache[i].stamp < oldest) {
            oldest = store->cache[i].stamp;
            slot = i;
        }
    }
    free(store->cache[slot].pulses);
    store->cache[slot].valid = 1;
    store->cache[slot].key = *key;
    store->cache[slot].stamp = ++store->lru_clock;
    store->cache[slot].carrier_hz = tmp.carrier_hz;
    store->cache[slot].duty_pct = tmp.duty_pct;
    store->cache[slot].emitter = tmp.emitter;
    store->cache[slot].pulses = (int32_t *)malloc((size_t)tmp.pulse_count * sizeof(int32_t));
    if (store->cache[slot].pulses != NULL) {
        memcpy(store->cache[slot].pulses, tmp.pulses, (size_t)tmp.pulse_count * sizeof(int32_t));
        store->cache[slot].pulse_count = tmp.pulse_count;
    } else {
        store->cache[slot].valid = 0;
        store->cache[slot].pulse_count = 0;
    }

    *out_wf = tmp;
    pthread_mutex_unlock(&store->mu);
    return 0;
}

static int parse_json_u32_field(const char *obj, const char *end, const char *key,
                                uint32_t *out_val, int required)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(obj, needle);
    if (p == NULL || p >= end) {
        return required ? -EINVAL : 0;
    }
    p += strlen(needle);
    while (p < end && isspace((unsigned char)*p)) ++p;
    if (p >= end || *p != ':') {
        return -EPROTO;
    }
    ++p;
    while (p < end && isspace((unsigned char)*p)) ++p;
    char *ep = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &ep, 0);
    if (errno != 0 || ep == p || ep > end || v > 0xffffffffUL) {
        return -EPROTO;
    }
    *out_val = (uint32_t)v;
    return 1;
}

static int parse_json_str_field(const char *obj, const char *end, const char *key,
                                char *out_buf, size_t cap)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(obj, needle);
    if (p == NULL || p >= end) {
        return 0;
    }
    p += strlen(needle);
    while (p < end && isspace((unsigned char)*p)) ++p;
    if (p >= end || *p != ':') {
        return -EPROTO;
    }
    ++p;
    while (p < end && isspace((unsigned char)*p)) ++p;
    if (p >= end || *p != '"') {
        return -EPROTO;
    }
    ++p;
    size_t n = 0U;
    while (p < end && *p != '"') {
        if (*p == '\\' || n + 1U >= cap) {
            return -EPROTO;
        }
        out_buf[n++] = *p++;
    }
    if (p >= end || *p != '"') {
        return -EPROTO;
    }
    out_buf[n] = '\0';
    return 1;
}

int dijun_ir_remote_load_json_index(struct dijun_ir_remote_store *store,
                                    const char *json_path,
                                    const char *expected_sha256_hex)
{
    if (store == NULL || json_path == NULL) {
        return -EINVAL;
    }
    uint8_t *buf = NULL;
    size_t len = 0U;
    int rc = read_regular_file_safe(json_path, &buf, &len);
    if (rc != 0) {
        return rc;
    }
    if (expected_sha256_hex != NULL && expected_sha256_hex[0] != '\0') {
        uint8_t digest[32];
        char hex[65];
        dijun_ir_sha256_bytes(buf, len, digest);
        dijun_ir_sha256_hex(digest, hex);
        if (!sha256_hex_eq(hex, expected_sha256_hex)) {
            free(buf);
            return -EACCES;
        }
    }

    const char *text = (const char *)buf;
    const char *arr = strstr(text, "\"records\"");
    if (arr == NULL) {
        free(buf);
        return -EPROTO;
    }
    const char *lb = strchr(arr, '[');
    const char *rb = (lb != NULL) ? strrchr(lb, ']') : NULL;
    if (lb == NULL || rb == NULL || rb <= lb) {
        free(buf);
        return -EPROTO;
    }
    uint16_t flags = (strstr(text, "\"seeded_only\": true") != NULL ||
                      strstr(text, "\"seeded_only\":true") != NULL) ? 1U : 0U;

    struct dijun_ir_djrm_record *recs = NULL;
    uint32_t rcount = 0U;
    uint32_t rcap = 0U;
    const char *cur = lb + 1;
    while (cur < rb) {
        const char *ob = strchr(cur, '{');
        if (ob == NULL || ob >= rb) {
            break;
        }
        const char *cb = strchr(ob, '}');
        if (cb == NULL || cb > rb) {
            free(recs);
            free(buf);
            return -EPROTO;
        }
        if (rcount >= DIJUN_IR_REMOTE_MAX_RECORDS) {
            free(recs);
            free(buf);
            return -E2BIG;
        }
        struct dijun_ir_djrm_record r;
        memset(&r, 0, sizeof(r));
        uint32_t brand_u = 0U, dev_u = 0U, remote_u = 0U, key_u = 0U;
        uint32_t addr_u = 0U, cmd_u = 0U, hz_u = 0U, em_u = 0U, duty_u = 0U;
        char pname[32];
        memset(pname, 0, sizeof(pname));
        int ok = 0;
        ok = parse_json_u32_field(ob, cb, "brand_id", &brand_u, 1);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "device_type", &dev_u, 1);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "remote_id", &remote_u, 1);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "key_code", &key_u, 1);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "address", &addr_u, 0);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "command", &cmd_u, 0);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "carrier_hz", &hz_u, 0);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "emitter", &em_u, 0);
        if (ok >= 0) ok = parse_json_u32_field(ob, cb, "duty_pct", &duty_u, 0);
        if (ok >= 0) ok = parse_json_str_field(ob, cb, "protocol", pname, sizeof(pname));
        if (ok < 0 || pname[0] == '\0' || dev_u > 0xffffU ||
            em_u >= (uint32_t)DIJUN_IR_EMITTER_MAX ||
            dijun_ir_validate_duty_pct(duty_u) != 0) {
            free(recs);
            free(buf);
            return -EPROTO;
        }
        enum dijun_ir_protocol proto = DIJUN_IR_PROTO_NEC;
        if (dijun_ir_protocol_parse(pname, &proto) != 0) {
            free(recs);
            free(buf);
            return -EPROTO;
        }
        r.brand_id = brand_u;
        r.device_type = (uint16_t)dev_u;
        r.remote_id = remote_u;
        r.key_code = key_u;
        r.address = addr_u;
        r.command = cmd_u;
        r.carrier_hz = hz_u;
        r.protocol = (uint16_t)proto;
        r.emitter_hint = (uint16_t)em_u;
        r.duty_pct = (uint16_t)duty_u;
        r.flags = (uint32_t)flags | 1U;

        if (rcount >= rcap) {
            uint32_t nc = (rcap == 0U) ? 16U : (rcap * 2U);
            if (nc > DIJUN_IR_REMOTE_MAX_RECORDS) {
                nc = DIJUN_IR_REMOTE_MAX_RECORDS;
            }
            struct dijun_ir_djrm_record *nr = (struct dijun_ir_djrm_record *)realloc(
                recs, (size_t)nc * sizeof(struct dijun_ir_djrm_record));
            if (nr == NULL) {
                free(recs);
                free(buf);
                return -ENOMEM;
            }
            recs = nr;
            rcap = nc;
        }
        recs[rcount++] = r;
        cur = cb + 1;
    }

    uint8_t *djrm_buf = NULL;
    size_t djrm_len = 0U;
    rc = dijun_ir_djrm_serialize(recs, rcount, NULL, 0U, flags, &djrm_buf, &djrm_len);
    free(recs);
    free(buf);
    if (rc != 0) {
        return rc;
    }

    pthread_mutex_lock(&store->mu);
    rc = parse_djrm_locked(store, djrm_buf, djrm_len);
    pthread_mutex_unlock(&store->mu);
    free(djrm_buf);
    return rc;
}

int dijun_ir_remote_send_key(struct dijun_ir_remote_store *store,
                             const struct dijun_ir_remote_key *key,
                             const char *sock_path,
                             enum dijun_ir_channel chan,
                             enum dijun_ir_emitter_id emitter_override,
                             uint32_t timeout_ms,
                             int allow_direct_fallback,
                             uint32_t *out_spi_bytes)
{
    struct dijun_ir_waveform wf;
    int rc = dijun_ir_remote_lookup_waveform(store, key, &wf);
    if (rc != 0) {
        return rc;
    }
    struct dijun_ir_tx_params params;
    params.emitter = (emitter_override != DIJUN_IR_EMITTER_AUTO)
                         ? emitter_override
                         : wf.emitter;
    params.duty_pct = wf.duty_pct;
    params.timeout_ms = timeout_ms;

    uint32_t spi_bytes = 0U;
    rc = dijun_ir_v1_client_transmit_ex(sock_path, wf.carrier_hz,
                                        wf.pulses, wf.pulse_count,
                                        chan, &params, &spi_bytes);
    if ((rc == -ENOENT || rc == -ECONNREFUSED) && allow_direct_fallback) {
        struct dijun_ir_encode_meta meta;
        memset(&meta, 0, sizeof(meta));
        rc = dijun_ir_transmit_ex(wf.carrier_hz, wf.pulses, wf.pulse_count,
                                  chan, &params, &meta);
        if (rc == 0) {
            spi_bytes = meta.byte_len;
        }
    }
    dijun_ir_waveform_free(&wf);
    if (rc == 0 && out_spi_bytes != NULL) {
        *out_spi_bytes = spi_bytes;
    }
    return rc;
}

int dijun_ir_remote_idle_tick(struct dijun_ir_remote_store *store, uint64_t now_ms)
{
    if (store == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&store->mu);
    if (!store->loaded) {
        pthread_mutex_unlock(&store->mu);
        return 0;
    }
    if (now_ms == 0ULL) {
        now_ms = ir_remote_now_ms();
    }
    if (now_ms >= store->last_access_ms &&
        (now_ms - store->last_access_ms) >= (uint64_t)store->idle_unload_ms) {
        clear_loaded_locked(store, 1);
        pthread_mutex_unlock(&store->mu);
        return 1;
    }
    pthread_mutex_unlock(&store->mu);
    return 0;
}

void dijun_ir_remote_force_unload(struct dijun_ir_remote_store *store)
{
    if (store == NULL) {
        return;
    }
    pthread_mutex_lock(&store->mu);
    clear_loaded_locked(store, 1);
    pthread_mutex_unlock(&store->mu);
}

int dijun_ir_remote_get_status(struct dijun_ir_remote_store *store,
                               struct dijun_ir_remote_status *out_status)
{
    if (store == NULL || out_status == NULL) {
        return -EINVAL;
    }
    memset(out_status, 0, sizeof(*out_status));
    pthread_mutex_lock(&store->mu);
    uint32_t entries = 0U;
    if (store->cache != NULL) {
        for (uint32_t i = 0U; i < store->cache_cap; ++i) {
            if (store->cache[i].valid) {
                entries++;
            }
        }
    }
    out_status->abi_version = DIJUN_IR_REMOTE_ABI_VERSION;
    out_status->loaded = (uint32_t)store->loaded;
    out_status->record_count = store->record_count;
    out_status->cache_entries = entries;
    out_status->cache_hits = store->cache_hits;
    out_status->cache_misses = store->cache_misses;
    out_status->unload_count = store->unload_count;
    out_status->seeded_private = store->seeded_private;
    out_status->last_access_ms = store->last_access_ms;
    out_status->idle_unload_ms = store->idle_unload_ms;
    pthread_mutex_unlock(&store->mu);
    return 0;
}
